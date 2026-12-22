//! A single SSH exec request held for administrator approval.
//!
//! Unlike a session approval, which gates a whole connection, a command
//! approval gates exactly one exec: the row carries the command (and the
//! environment the client asked for) so the administrator approves what will
//! run, and the waiting session forwards that exec only, once. There is no
//! approval caching or scope: every command is its own row and its own
//! decision. Rows are kept after the decision as the audit trail and cleaned
//! up with the session approval requests.

use sea_orm::entity::prelude::*;
use sea_orm::sea_query::IntoCondition;
use sea_orm::{Condition, QueryFilter, Set};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{NodeId, TargetId, UserId, UserSessionId, WarpgateError};

use super::SessionApprovalRequest::{
    ApprovalActor, ApprovalRequestStatus, UndecidedApprovalRequestStatus,
};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "command_approval_requests")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub session_id: UserSessionId,
    /// the node running the waiting SSH session
    pub node_id: NodeId,
    pub username: String,
    pub user_id: UserId,
    pub target_id: TargetId,
    pub target: String,
    pub remote_address: Option<String>,
    /// the exact exec string the client sent
    #[sea_orm(column_type = "Text")]
    pub command: String,
    /// JSON array of `[name, value]` environment pairs the client asked to
    /// set before the exec; forwarded only if the command is approved
    #[sea_orm(column_type = "Text")]
    pub environment: String,
    /// the spent ticket used for this session (for refund)
    pub ticket_id: Option<Uuid>,
    pub started: OffsetDateTime,
    pub status: ApprovalRequestStatus,
    pub resolved_by_username: Option<String>,
    /// None when resolver isn't a user (e.g. API token)
    pub resolved_by_user_id: Option<UserId>,
    pub resolved_at: Option<OffsetDateTime>,
    /// when the approved command was forwarded to the target
    pub executed_at: Option<OffsetDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    /// The environment pairs, as stored. Unparseable storage reads as no
    /// environment rather than failing the approval list.
    pub fn environment_pairs(&self) -> Vec<(String, String)> {
        serde_json::from_str(&self.environment).unwrap_or_default()
    }
}

pub struct NewRequest {
    pub session_id: UserSessionId,
    pub node_id: NodeId,
    pub username: String,
    pub user_id: UserId,
    pub target_id: TargetId,
    pub target: String,
    pub remote_address: Option<String>,
    pub command: String,
    pub environment: Vec<(String, String)>,
    pub ticket_id: Option<Uuid>,
}

/// Create the pending request. One command per session is enforced by the
/// SSH session, so this never reopens or refreshes an earlier row: a second
/// exec in the same session is refused before it can ask.
pub async fn create(
    db: &DatabaseConnection,
    request: NewRequest,
) -> Result<Model, WarpgateError> {
    let model = ActiveModel {
        id: Set(Uuid::new_v4()),
        session_id: Set(request.session_id),
        node_id: Set(request.node_id),
        username: Set(request.username),
        user_id: Set(request.user_id),
        target_id: Set(request.target_id),
        target: Set(request.target),
        remote_address: Set(request.remote_address),
        command: Set(request.command),
        environment: Set(serde_json::to_string(&request.environment)?),
        ticket_id: Set(request.ticket_id),
        started: Set(OffsetDateTime::now_utc()),
        status: Set(ApprovalRequestStatus::Pending),
        resolved_by_username: Set(None),
        resolved_by_user_id: Set(None),
        resolved_at: Set(None),
        executed_at: Set(None),
    };
    Ok(model.insert(db).await?)
}

/// Move a pending request to a terminal status. Only the caller that wins
/// the transition gets `true`, so a decision, a timeout and a disconnect
/// racing each other settle the request exactly once. A request that was
/// not approved refunds its ticket use, like a session approval.
async fn settle(
    db: &DatabaseConnection,
    row: &Model,
    status: ApprovalRequestStatus,
    actor: Option<&ApprovalActor>,
) -> Result<bool, WarpgateError> {
    let mut update = Entity::update_many()
        .col_expr(Column::Status, status.into())
        .col_expr(Column::ResolvedAt, OffsetDateTime::now_utc().into())
        .filter(Column::Id.eq(row.id))
        .filter(Column::Status.eq(ApprovalRequestStatus::Pending));
    if let Some(actor) = actor {
        update = update
            .col_expr(
                Column::ResolvedByUsername,
                actor.username.clone().into(),
            )
            .col_expr(Column::ResolvedByUserId, actor.user_id.into());
    }
    let moved = update.exec(db).await?.rows_affected;
    if moved > 0
        && status != ApprovalRequestStatus::Approved
        && let Some(ticket_id) = row.ticket_id
        && let Err(error) = super::Ticket::refund_use(db, ticket_id).await
    {
        tracing::warn!(%error, %ticket_id, "Failed to refund the ticket of an ended command approval request");
    }
    Ok(moved > 0)
}

/// Record an administrator's decision. `command` is the command the
/// administrator saw; the decision only lands if it still matches the
/// stored request, so an approval can never be redirected onto a different
/// command than the one that was displayed.
pub async fn record_decision(
    db: &DatabaseConnection,
    id: Uuid,
    command: &str,
    approved: bool,
    actor: &ApprovalActor,
) -> Result<Option<Model>, WarpgateError> {
    let Some(row) = Entity::find_by_id(id)
        .one(db)
        .await?
        .filter(|row| row.status == ApprovalRequestStatus::Pending && row.command == command)
    else {
        return Ok(None);
    };
    let status = if approved {
        ApprovalRequestStatus::Approved
    } else {
        ApprovalRequestStatus::Rejected
    };
    if settle(db, &row, status, Some(actor)).await? {
        Ok(Some(row))
    } else {
        Ok(None)
    }
}

/// Close a pending request without a decision (timeout, disconnect).
/// Returns whether this close is what ended it.
pub async fn close_request(
    db: &DatabaseConnection,
    id: Uuid,
    status: UndecidedApprovalRequestStatus,
) -> Result<bool, WarpgateError> {
    let Some(row) = Entity::find_by_id(id)
        .one(db)
        .await?
        .filter(|row| row.status == ApprovalRequestStatus::Pending)
    else {
        return Ok(false);
    };
    settle(db, &row, status.into(), None).await
}

/// Stamp the moment the approved command was forwarded to the target.
pub async fn mark_executed(db: &DatabaseConnection, id: Uuid) -> Result<(), WarpgateError> {
    Entity::update_many()
        .col_expr(Column::ExecutedAt, OffsetDateTime::now_utc().into())
        .filter(Column::Id.eq(id))
        .filter(Column::Status.eq(ApprovalRequestStatus::Approved))
        .filter(Column::ExecutedAt.is_null())
        .exec(db)
        .await?;
    Ok(())
}

pub async fn abandon_requests_for_session(
    db: &DatabaseConnection,
    session_id: UserSessionId,
) -> Result<(), WarpgateError> {
    abandon_each(db, Column::SessionId.eq(session_id).into_condition()).await
}

pub async fn abandon_all_requested_before(
    db: &DatabaseConnection,
    cutoff: OffsetDateTime,
) -> Result<(), WarpgateError> {
    abandon_each(db, Column::Started.lt(cutoff).into_condition()).await
}

async fn abandon_each(db: &DatabaseConnection, which: Condition) -> Result<(), WarpgateError> {
    let pending = Entity::find()
        .filter(which)
        .filter(Column::Status.eq(ApprovalRequestStatus::Pending))
        .all(db)
        .await?;
    for row in pending {
        settle(db, &row, ApprovalRequestStatus::Abandoned, None).await?;
    }
    Ok(())
}

pub async fn delete_all_before(
    db: &DatabaseConnection,
    cutoff: OffsetDateTime,
) -> Result<(), WarpgateError> {
    Entity::delete_many()
        .filter(Column::Started.lt(cutoff))
        .filter(Column::Status.ne(ApprovalRequestStatus::Pending))
        .exec(db)
        .await?;
    Ok(())
}
