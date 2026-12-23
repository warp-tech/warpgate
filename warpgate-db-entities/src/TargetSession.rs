use warpgate_common::TargetId;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::IntoCondition;
use sea_orm::QuerySelect;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{
    NodeId, StoredSecrets, Target, TargetSessionId, UserSessionId, WarpgateError,
};

use crate::{TargetSession, begin_write};

/// Target session owned by a [`super::UserSession`] (in DB only, no handle).
/// One user session can have one or more (for HTTP) target sessions
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "target_sessions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: TargetSessionId,
    pub user_session_id: UserSessionId,
    pub target_snapshot: String,
    pub target_id: TargetId,
    pub started: OffsetDateTime,
    pub ended: Option<OffsetDateTime>,
    pub ticket_id: Option<Uuid>,
    /// The node that served this session, for cluster routing
    pub node_id: Option<NodeId>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    Recordings,
    Ticket,
    UserSession,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::Recordings => Entity::has_many(super::Recording::Entity)
                .from(Column::Id)
                .to(super::Recording::Column::SessionId)
                .into(),
            Self::Ticket => Entity::belongs_to(super::Ticket::Entity)
                .from(Column::TicketId)
                .to(super::Ticket::Column::Id)
                .on_delete(ForeignKeyAction::SetNull)
                .into(),
            // The schema has no foreign key for this relation and no cascade:
            // `cleanup_db` owns the deletion order, since recording files must
            // be removed before their rows and a parent must outlive its
            // children there.
            Self::UserSession => Entity::belongs_to(super::UserSession::Entity)
                .from(Column::UserSessionId)
                .to(super::UserSession::Column::Id)
                .into(),
        }
    }
}

impl Related<super::Ticket::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Ticket.def()
    }
}

impl Related<super::UserSession::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::UserSession.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

pub enum TargetSessionOpenOutcome {
    Created(Model),
    AlreadyExists(Model),
}

/// (user_session, target) is unique, a user session cannot connect to a target twice
pub async fn open_or_lookup(
    db: &DatabaseConnection,
    preferred_id: TargetSessionId,
    user_session_id: UserSessionId,
    target: &Target,
    node_id: Option<NodeId>,
    ticket_id: Option<Uuid>,
) -> Result<TargetSessionOpenOutcome, WarpgateError> {
    use sea_orm::ActiveValue::Set;

    let transaction = begin_write(db).await?;
    let Some(parent) = super::UserSession::lock_for_update(&transaction, user_session_id).await?
    else {
        return Err(WarpgateError::UserSessionEnded);
    };
    if parent.ended.is_some() {
        return Err(WarpgateError::UserSessionEnded);
    }

    let snapshot = serde_json::to_value(target.redacted())?;
    let model = TargetSession::ActiveModel {
        id: Set(preferred_id),
        user_session_id: Set(user_session_id),
        target_snapshot: Set(snapshot.to_string()),
        target_id: Set(target.id),
        started: Set(OffsetDateTime::now_utc()),
        ended: Set(None),
        ticket_id: Set(ticket_id),
        node_id: Set(node_id),
    };

    crate::insert_unless_exists(model, [Column::UserSessionId, Column::TargetId])
        .try_insert()
        .exec_without_returning(&transaction)
        .await?;
    let row = Entity::find()
        .filter(Column::UserSessionId.eq(user_session_id))
        .filter(Column::TargetId.eq(target.id))
        .one(&transaction)
        .await?
        .ok_or_else(|| {
            WarpgateError::InconsistentState("recorded target access not found".into())
        })?;
    transaction.commit().await?;

    if row.id == preferred_id {
        return Ok(TargetSessionOpenOutcome::Created(row));
    }

    // Ended while its user session is still open: an administrator terminated it.
    if row.ended.is_some() {
        return Err(WarpgateError::TargetSessionTerminated);
    }

    Ok(TargetSessionOpenOutcome::AlreadyExists(row))
}

pub async fn is_open(
    db: &DatabaseConnection,
    user_session_id: UserSessionId,
    target_id: TargetId,
) -> Result<bool, WarpgateError> {
    Ok(Entity::find()
        .filter(Column::UserSessionId.eq(user_session_id))
        .filter(Column::TargetId.eq(target_id))
        .filter(Column::Ended.is_null())
        .one(db)
        .await?
        .is_some())
}

/// Whether an administrator terminated this target session while the user
/// session it belongs to is still open. It cannot be reopened in that session.
pub async fn is_terminated(
    db: &DatabaseConnection,
    user_session_id: UserSessionId,
    target_id: TargetId,
) -> Result<bool, WarpgateError> {
    let ended = Entity::find()
        .filter(Column::UserSessionId.eq(user_session_id))
        .filter(Column::TargetId.eq(target_id))
        .filter(Column::Ended.is_not_null())
        .one(db)
        .await?;
    if ended.is_none() {
        return Ok(false);
    }
    Ok(super::UserSession::Entity::find_by_id(user_session_id)
        .one(db)
        .await?
        .is_some_and(|parent| parent.ended.is_none()))
}

pub async fn open_user_sessions_admitted_by_tickets<C: ConnectionTrait>(
    db: &C,
    tickets: impl IntoCondition,
) -> Result<Vec<UserSessionId>, WarpgateError> {
    Ok(Entity::find()
        .inner_join(super::Ticket::Entity)
        .filter(Column::Ended.is_null())
        .filter(tickets)
        .select_only()
        .column(Column::UserSessionId)
        .distinct()
        .into_tuple()
        .all(db)
        .await?)
}
