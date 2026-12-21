//! Per-command administrator approval for SSH targets.
//!
//! The SSH session holds the client's exec request — the target is not
//! dialed — and asks here. An administrator sees the exact command in the
//! Requests UI and approves or rejects that one command. There is no
//! remembered-approval bypass and no scope: a decision covers the single
//! exec it was made on, and the session forwards nothing else.

use std::net::IpAddr;

use sea_orm::EntityTrait;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{UserSessionId, WarpgateError};
use warpgate_db_entities::CommandApprovalRequest as CAR;
use warpgate_db_entities::SessionApprovalRequest::{ApprovalActor, ApprovalRequestStatus};

use super::wait::POLL_INTERVAL;
use crate::cluster::ClusterNotification;
use crate::config_providers::{ApprovedTarget, TargetAuthorization};
use crate::logging::{AuditEvent, CommandApprovalStep};
use crate::services::Services;

/// The command an administrator is being asked about, exactly as the
/// client sent it.
pub struct CommandApprovalAsk {
    pub command: String,
    /// Environment pairs the client asked to set before the exec
    pub environment: Vec<(String, String)>,
    pub remote_ip: Option<IpAddr>,
}

#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum CommandGateOutcome<O = warpgate_common::TargetOptions> {
    Approved {
        target: ApprovedTarget<O>,
        /// The request row, so the session can stamp it executed once the
        /// command has been forwarded
        request_id: Uuid,
    },
    Refused,
    /// timeout / disconnected / gone from the DB
    Expired,
}

/// Close-on-drop guard for a pending command request, mirroring the
/// session-approval guard: dropping the wait (client disconnect) abandons
/// the request instead of leaving it approvable with nobody waiting.
struct PendingCommandApproval {
    request_id: Uuid,
    db: sea_orm::DatabaseConnection,
    close_as: Option<warpgate_db_entities::SessionApprovalRequest::UndecidedApprovalRequestStatus>,
}

impl Drop for PendingCommandApproval {
    fn drop(&mut self) {
        let Some(status) = self.close_as else {
            return;
        };
        let request_id = self.request_id;
        let db = self.db.clone();
        tokio::spawn(async move {
            let _ = CAR::close_request(&db, request_id, status).await;
        });
    }
}

impl PendingCommandApproval {
    const fn decided(&mut self) {
        self.close_as = None;
    }

    const fn timed_out(&mut self) {
        self.close_as = Some(
            warpgate_db_entities::SessionApprovalRequest::UndecidedApprovalRequestStatus::TimedOut,
        );
    }
}

fn emit_step(row: &CAR::Model, step: CommandApprovalStep) {
    AuditEvent::CommandApproval {
        step,
        request_id: row.id,
        session_id: row.session_id,
        client_ip: row
            .remote_address
            .clone()
            .unwrap_or_else(|| "<unknown>".into()),
        user_id: row.user_id,
        username: row.username.clone(),
        target_name: row.target.clone(),
        command: row.command.clone(),
    }
    .emit();
}

impl Services {
    /// Hold one SSH exec for administrator approval. Dropping the future
    /// cancels the request. `notify_waiting` is called once the request is
    /// visible to administrators.
    pub async fn require_command_approval<E, F, Fut, O>(
        &self,
        authorization: TargetAuthorization<O>,
        session_id: UserSessionId,
        ask: CommandApprovalAsk,
        notify_waiting: F,
    ) -> Result<CommandGateOutcome<O>, E>
    where
        E: From<WarpgateError>,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        let target = authorization.target();
        debug_assert!(target.require_command_approval);

        // Same pre-auth deadline handling as the session gate: the user has
        // authenticated, and the approval wait may outlast the
        // unauthenticated phase.
        if let Some(pre_auth) = self.pre_auth(&session_id).await {
            pre_auth.credential_accepted();
        }

        let user_info = authorization.user_info();
        let row = CAR::create(
            &self.db,
            CAR::NewRequest {
                session_id,
                node_id: self.cluster.node_id,
                username: user_info.username.clone(),
                user_id: user_info.id,
                target_id: target.id,
                target: target.name.clone(),
                remote_address: ask.remote_ip.map(|ip| ip.to_string()),
                command: ask.command,
                environment: ask.environment,
                ticket_id: authorization.ticket_id(),
            },
        )
        .await?;
        emit_step(&row, CommandApprovalStep::Requested);
        self.cluster
            .notify_global(ClusterNotification::CommandApprovalsChanged);

        let mut guard = PendingCommandApproval {
            request_id: row.id,
            db: self.db.clone(),
            close_as: Some(
                warpgate_db_entities::SessionApprovalRequest::UndecidedApprovalRequestStatus::Abandoned,
            ),
        };

        notify_waiting().await?;

        let timeout = self.admin_approval_timeout().await?;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        let decision = loop {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => break None,
                _ = ticker.tick() => {
                    match CAR::Entity::find_by_id(row.id).one(&self.db).await {
                        Ok(Some(current)) => match current.status {
                            ApprovalRequestStatus::Pending => {}
                            ApprovalRequestStatus::Approved => break Some(true),
                            ApprovalRequestStatus::Rejected => break Some(false),
                            ApprovalRequestStatus::TimedOut
                            | ApprovalRequestStatus::Abandoned => {
                                guard.decided();
                                return Ok(CommandGateOutcome::Expired);
                            }
                        },
                        Ok(None) => {
                            guard.decided();
                            return Ok(CommandGateOutcome::Expired);
                        }
                        Err(error) => {
                            // Do not fail the wait because of a single DB error
                            warn!(%error, "Failed to read a command approval request");
                        }
                    }
                }
            }
        };

        let approved = match decision {
            Some(approved) => {
                guard.decided();
                approved
            }
            None => {
                // Timed out. Close before returning so the request cannot
                // still be approved with nobody waiting; a decision that
                // landed in the race wins instead.
                guard.timed_out();
                let closed = CAR::close_request(
                    &self.db,
                    row.id,
                    warpgate_db_entities::SessionApprovalRequest::UndecidedApprovalRequestStatus::TimedOut,
                )
                .await?;
                if closed {
                    emit_step(&row, CommandApprovalStep::TimedOut);
                    self.cluster
                        .notify_global(ClusterNotification::CommandApprovalsChanged);
                    return Ok(CommandGateOutcome::Expired);
                }
                match CAR::Entity::find_by_id(row.id)
                    .one(&self.db)
                    .await
                    .map_err(WarpgateError::from)?
                {
                    Some(current) if current.status == ApprovalRequestStatus::Approved => {
                        guard.decided();
                        true
                    }
                    Some(current) if current.status == ApprovalRequestStatus::Rejected => {
                        guard.decided();
                        false
                    }
                    _ => return Ok(CommandGateOutcome::Expired),
                }
            }
        };

        if approved {
            Ok(CommandGateOutcome::Approved {
                target: ApprovedTarget::new(authorization),
                request_id: row.id,
            })
        } else {
            Ok(CommandGateOutcome::Refused)
        }
    }

    /// Stamp an approved request executed and audit it. Called by the SSH
    /// session once the command has actually been forwarded to the target.
    pub async fn mark_command_executed(&self, request_id: Uuid) {
        if let Err(error) = CAR::mark_executed(&self.db, request_id).await {
            warn!(%error, %request_id, "Failed to stamp command approval executed");
            return;
        }
        if let Ok(Some(row)) = CAR::Entity::find_by_id(request_id).one(&self.db).await {
            AuditEvent::CommandApprovalExecuted {
                request_id: row.id,
                session_id: row.session_id,
                user_id: row.user_id,
                username: row.username,
                target_name: row.target,
                command: row.command,
            }
            .emit();
        }
    }
}

/// Record an administrator's decision on a command request. The decision
/// only lands on the exact command the administrator saw (`command` must
/// match the stored request) and only while it is still pending.
pub async fn record_command_decision(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    command: &str,
    approved: bool,
    actor: ApprovalActor,
) -> Result<bool, WarpgateError> {
    let Some(row) = CAR::record_decision(db, request_id, command, approved, &actor).await? else {
        return Ok(false);
    };
    AuditEvent::CommandApprovalResolved {
        request_id: row.id,
        session_id: row.session_id,
        client_ip: row
            .remote_address
            .clone()
            .unwrap_or_else(|| "<unknown>".into()),
        user_id: row.user_id,
        username: row.username,
        target_name: row.target,
        command: row.command,
        resolved_by: actor.username.unwrap_or_else(|| "<unknown>".into()),
        resolved_by_user_id: actor.user_id,
        approved,
    }
    .emit();
    Ok(true)
}
