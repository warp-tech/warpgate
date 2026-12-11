//! Common mechanism for approvals:
//! * Web user approvals (a credential type)
//!   - is a credential type
//!   - for a node-local AuthState
//! * Admin just-in-time approvals
//!   - is a per-target policy setting
//!   - check happens after the user session is running and before target session is started
//!
//! Both states are persisted in DB (source of truth) and can be read by any node (both request and decision which remains there as audit trail)
//! In a cross-node situation, the node with the session polling for admin decision or periodically checking for any settled web user aprovals.
//! There can be max 1 entry of each type for a specific (user session + target) combo
//! Past decision entries are reused for approval bypass ("remember decision" option)
//!
use std::time::Duration;

use sea_orm::sea_query::{Condition, ExprTrait};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use time::OffsetDateTime;
pub use warpgate_common::auth::ApprovalScope;
use warpgate_common::auth::{WebApprovalMatchKey, WebApprovalScopeKey};
use warpgate_common::{Protocol, UserId, UserSessionId, WarpgateError};
use warpgate_db_entities::{Parameters, SessionApprovalRequest};

use crate::auth_state_store::TIMEOUT;
use crate::helpers::i64_seconds_to_duration;

mod gate;
mod self_approval;
mod subject;
mod wait;

pub use gate::*;
pub(crate) use self_approval::*;
use subject::*;
pub use wait::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcSubjectSnapshot {
    pub issuer: String,
    pub sub: String,
    pub groups: Vec<String>,
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) mod tests;

/// A decision delivered to the waiting side
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ApprovalDecision {
    Approved(ApprovalScope),
    Rejected,
}

/// Look for a matching, still acceptable approval in the DB
pub(crate) async fn approval_is_remembered(
    db: &DatabaseConnection,
    key: &WebApprovalMatchKey,
    grace: Duration,
) -> Result<bool, WarpgateError> {
    use SessionApprovalRequest::{ApprovalRequestStatus, Column};

    #[allow(clippy::cast_possible_wrap)]
    let cutoff = OffsetDateTime::now_utc() - time::Duration::seconds(grace.as_secs() as i64);

    let asked_target = match &key.scope() {
        WebApprovalScopeKey::Target(name) => name.as_str(),
        // An untargeted flow stores an empty target name on its rows.
        WebApprovalScopeKey::Untargeted => "",
    };
    let scope_matches = Condition::any()
        .add(
            Column::Scope
                .eq(ApprovalScope::Target)
                .and(Column::Target.eq(asked_target)),
        )
        .add(Column::Scope.eq(ApprovalScope::AllTargets));

    let rows = SessionApprovalRequest::Entity::find()
        .filter(Column::Kind.eq(key.identity().kind()))
        .filter(Column::Status.eq(ApprovalRequestStatus::Approved))
        .filter(Column::ResolvedAt.gte(cutoff))
        .filter(scope_matches)
        .all(db)
        .await?;

    let digest = key.identity().digest();
    Ok(rows
        .into_iter()
        .any(|row| row.match_digest.as_deref() == Some(digest.as_str())))
}

/// Returns the verified OIDC projection from the exact web approval consumed by
/// this SSH session for this target.  Remembered approvals, tickets, admin
/// approvals, other protocols and stale ID-token projections deliberately do
/// not satisfy this lookup.
pub async fn fresh_ssh_authzen_subject(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target: &str,
    expected_user_id: UserId,
) -> Result<Option<OidcSubjectSnapshot>, WarpgateError> {
    fresh_protocol_authzen_subject(db, session_id, target, Protocol::Ssh, expected_user_id).await
}

/// Returns the verified OIDC projection from the exact web approval consumed by
/// this session for this target and protocol. Remembered approvals, tickets,
/// admin approvals, other protocols and stale ID-token projections deliberately
/// do not satisfy this lookup.
pub async fn fresh_protocol_authzen_subject(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target: &str,
    protocol: Protocol,
    expected_user_id: UserId,
) -> Result<Option<OidcSubjectSnapshot>, WarpgateError> {
    fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        target,
        protocol,
        expected_user_id,
        None,
    )
    .await
}

/// Like [`fresh_protocol_authzen_subject`], but for non-SSH native protocols
/// (`MySql`, `Postgres`, `Kubernetes`, `Rdp`, `Vnc`) optionally allows reusing a
/// recently consumed user approval for the exact `(user_id, target, protocol)`
/// within `approval_ttl` as long as its verified OIDC claims have not expired.
/// SSH always remains strict one-shot on `session_id`.
pub async fn fresh_protocol_authzen_subject_with_ttl(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target: &str,
    protocol: Protocol,
    expected_user_id: UserId,
    approval_ttl: Option<Duration>,
) -> Result<Option<OidcSubjectSnapshot>, WarpgateError> {
    use SessionApprovalRequest::{ApprovalRequestStatus, Column};

    if let Some(row) = SessionApprovalRequest::Entity::find()
        .filter(Column::SessionId.eq(session_id))
        .filter(Column::UserId.eq(expected_user_id))
        .filter(Column::Kind.eq(warpgate_common::auth::ApprovalKind::User))
        .filter(Column::Target.eq(target))
        .filter(Column::Protocol.eq(protocol.to_string()))
        .filter(Column::TicketId.is_null())
        .filter(Column::Status.eq(ApprovalRequestStatus::Approved))
        .filter(Column::ConsumedAt.is_not_null())
        .one(db)
        .await?
    {
        return Ok(extract_unexpired_subject(row));
    }

    if protocol == Protocol::Ssh {
        return Ok(None);
    }
    let Some(ttl) = approval_ttl else {
        return Ok(None);
    };

    let now = OffsetDateTime::now_utc();
    #[allow(clippy::cast_possible_wrap)]
    let cutoff = now - time::Duration::seconds(ttl.as_secs() as i64);

    let mut rows = SessionApprovalRequest::Entity::find()
        .filter(Column::UserId.eq(expected_user_id))
        .filter(Column::Kind.eq(warpgate_common::auth::ApprovalKind::User))
        .filter(Column::Target.eq(target))
        .filter(Column::Protocol.eq(protocol.to_string()))
        .filter(Column::TicketId.is_null())
        .filter(Column::Status.eq(ApprovalRequestStatus::Approved))
        .filter(Column::ConsumedAt.is_not_null())
        .filter(Column::ConsumedAt.gte(cutoff))
        .all(db)
        .await?;

    rows.sort_by_key(|a| std::cmp::Reverse(a.consumed_at));
    for row in rows {
        if let Some(subject) = extract_unexpired_subject(row) {
            return Ok(Some(subject));
        }
    }
    Ok(None)
}

fn extract_unexpired_subject(row: SessionApprovalRequest::Model) -> Option<OidcSubjectSnapshot> {
    let (Some(issuer), Some(sub), Some(groups), Some(expires_at)) = (
        row.oidc_issuer,
        row.oidc_subject,
        row.oidc_groups,
        row.oidc_expires_at,
    ) else {
        return None;
    };
    if expires_at <= OffsetDateTime::now_utc() {
        return None;
    }
    let groups = serde_json::from_value::<Vec<String>>(groups).ok()?;
    Some(OidcSubjectSnapshot {
        issuer,
        sub,
        groups,
    })
}

/// Returns the verified OIDC projection from the fresh, untargeted web-user
/// approval consumed by this SSH session. This is intentionally separate from
/// [`fresh_ssh_authzen_subject`]: an empty target is part of this lookup's
/// identity and must not broaden the target-bound lookup above.
pub async fn fresh_untargeted_ssh_session_subject(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    expected_user_id: UserId,
) -> Result<Option<OidcSubjectSnapshot>, WarpgateError> {
    use SessionApprovalRequest::{ApprovalRequestStatus, Column};

    let Some(row) = SessionApprovalRequest::Entity::find()
        .filter(Column::SessionId.eq(session_id))
        .filter(Column::UserId.eq(expected_user_id))
        .filter(Column::Kind.eq(warpgate_common::auth::ApprovalKind::User))
        .filter(Column::Target.eq(""))
        .filter(Column::Protocol.eq(Protocol::Ssh.to_string()))
        .filter(Column::TicketId.is_null())
        .filter(Column::Status.eq(ApprovalRequestStatus::Approved))
        .filter(Column::ConsumedAt.is_not_null())
        .one(db)
        .await?
    else {
        return Ok(None);
    };

    let (Some(issuer), Some(sub), Some(groups), Some(expires_at)) = (
        row.oidc_issuer,
        row.oidc_subject,
        row.oidc_groups,
        row.oidc_expires_at,
    ) else {
        return Ok(None);
    };
    if expires_at <= OffsetDateTime::now_utc() {
        return Ok(None);
    }
    let Ok(groups) = serde_json::from_value::<Vec<String>>(groups) else {
        return Ok(None);
    };

    Ok(Some(OidcSubjectSnapshot {
        issuer,
        sub,
        groups,
    }))
}

pub(crate) async fn web_approval_grace_period(
    db: &DatabaseConnection,
) -> Result<Option<Duration>, WarpgateError> {
    Ok(Parameters::Entity::get(db)
        .await?
        .web_approval_grace_period_seconds
        .and_then(i64_seconds_to_duration))
}

pub(crate) async fn admin_approval_timeout(
    db: &DatabaseConnection,
) -> Result<Duration, WarpgateError> {
    Ok(Parameters::Entity::get(db)
        .await?
        .admin_approval_timeout_seconds
        .and_then(i64_seconds_to_duration)
        //default auth-state timeout when unset
        .unwrap_or(*TIMEOUT))
}

pub(crate) async fn request_lifetime(db: &DatabaseConnection) -> Result<Duration, WarpgateError> {
    // requests may not be cleaned up before their owning AuthState, otherwise that leaves AuthState hanging
    Ok(admin_approval_timeout(db).await?.max(*TIMEOUT))
}

pub(crate) async fn reap_stale(db: &DatabaseConnection) -> Result<(), WarpgateError> {
    let lifetime = request_lifetime(db).await?;
    #[allow(clippy::cast_possible_wrap)]
    let cutoff = OffsetDateTime::now_utc() - time::Duration::seconds(lifetime.as_secs() as i64);
    SessionApprovalRequest::abandon_all_requested_before(db, cutoff).await
}
