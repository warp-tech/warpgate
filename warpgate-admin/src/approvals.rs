use sea_orm::EntityTrait;
use warpgate_common::auth::ApprovalKind;
use warpgate_common::{AdminPermission, UserSessionId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::approvals::{
    ApprovalDecision, record_decision, record_decision_with_oidc_claims, record_self_decision,
};
use warpgate_core::cluster::ClusterNotification;
use warpgate_db_entities::SessionApprovalRequest::ApprovalActor;
use warpgate_db_entities::{Node, SessionApprovalRequest as SAR};

use crate::api::common::has_admin_permission;

pub fn acting_approver(ctx: &AuthenticatedRequestContext) -> ApprovalActor {
    let user_id = ctx.auth.user_id();
    ApprovalActor {
        username: ctx.auth.username().cloned(),
        user_id,
    }
}

/// a known-pending approval request
pub struct PendingApproval {
    session_id: UserSessionId,
    kind: ApprovalKind,
    user_id: warpgate_common::UserId,
    target: String,
}

impl PendingApproval {
    pub fn target(&self) -> &str {
        &self.target
    }

    pub async fn parse(
        ctx: &AuthenticatedRequestContext,
        row: SAR::Model,
    ) -> Result<Option<Self>, WarpgateError> {
        let services = ctx.services();

        if row.node_id != services.cluster.node_id
            && Node::Entity::find_by_id(row.node_id)
                .one(&services.db)
                .await?
                .is_none()
        {
            SAR::close_request(
                &services.db,
                row.session_id,
                row.kind,
                &row.target,
                SAR::UndecidedApprovalRequestStatus::Abandoned,
            )
            .await?;
            return Ok(None);
        }

        Ok(Some(Self {
            session_id: row.session_id,
            kind: row.kind,
            user_id: row.user_id,
            target: row.target,
        }))
    }
}

pub async fn find_pending_approval(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
    kind: ApprovalKind,
    target: &str,
) -> Result<Option<PendingApproval>, WarpgateError> {
    let row = SAR::Entity::find_by_id((session_id, kind, target.to_owned()))
        .one(&ctx.services().db)
        .await?
        .filter(is_pending);

    let Some(row) = row else {
        return Ok(None);
    };

    PendingApproval::parse(ctx, row).await
}

fn is_pending(row: &SAR::Model) -> bool {
    row.status == SAR::ApprovalRequestStatus::Pending
}

/// Admin approvals should refuse self-approval and user-approvals are always self-approvals
pub enum Approver {
    Administrator,
    TheUserThemselves,
}

async fn check_self_approval(
    ctx: &AuthenticatedRequestContext,
    approver: &Approver,
    pending: &PendingApproval,
    decision: ApprovalDecision,
) -> Result<(), WarpgateError> {
    if matches!(approver, Approver::TheUserThemselves) {
        return if ctx.auth.user_id() == pending.user_id {
            Ok(())
        } else {
            Err(WarpgateError::InvalidRequest(
                "approval does not belong to authenticated user".into(),
            ))
        };
    }
    if matches!(decision, ApprovalDecision::Rejected) {
        return Ok(());
    }

    if ctx.auth.username().is_none() {
        // somehow, admin API token -> there is no "own session"
        return Ok(());
    }

    if ctx.auth.user_id() != pending.user_id
        || has_admin_permission(ctx, Some(AdminPermission::TargetsEdit)).await?
    {
        return Ok(());
    }

    Err(WarpgateError::NoAdminPermission(
        AdminPermission::TargetsEdit,
    ))
}

pub async fn resolve_pending_approval(
    ctx: &AuthenticatedRequestContext,
    approver: Approver,
    pending: PendingApproval,
    decision: ApprovalDecision,
) -> Result<bool, WarpgateError> {
    check_self_approval(ctx, &approver, &pending, decision).await?;

    let actor = acting_approver(ctx);
    let decided = match approver {
        Approver::TheUserThemselves => {
            record_self_decision(
                &ctx.services().db,
                pending.session_id,
                pending.kind,
                &pending.target,
                decision,
                actor,
                pending.user_id,
            )
            .await?
        }
        Approver::Administrator => {
            record_decision(
                &ctx.services().db,
                pending.session_id,
                pending.kind,
                &pending.target,
                decision,
                actor,
            )
            .await?
        }
    };
    if decided {
        ctx.services()
            .cluster
            .notify_global(ClusterNotification::SessionApprovalsChanged);
    }
    Ok(decided)
}

/// SSO-only variant: the opaque verified projection cannot be constructed by
/// API input and is bound to the exact pending approval key.
pub async fn resolve_pending_approval_with_oidc_claims(
    ctx: &AuthenticatedRequestContext,
    approver: Approver,
    pending: PendingApproval,
    decision: ApprovalDecision,
    claims: &warpgate_sso::VerifiedOidcClaims,
) -> Result<bool, WarpgateError> {
    check_self_approval(ctx, &approver, &pending, decision).await?;
    let actor = acting_approver(ctx);
    let decided = record_decision_with_oidc_claims(
        &ctx.services().db,
        pending.session_id,
        pending.kind,
        &pending.target,
        decision,
        actor,
        claims,
        pending.user_id,
    )
    .await?;
    if decided {
        ctx.services()
            .cluster
            .notify_global(ClusterNotification::SessionApprovalsChanged);
    }
    Ok(decided)
}
