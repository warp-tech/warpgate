use std::collections::BTreeSet;

use sea_orm::prelude::Expr;
use sea_orm::sea_query::{Alias, ExprTrait, Func, IntoCondition, SimpleExpr};
use sea_orm::{
    ColumnTrait, Condition, DbBackend, EntityTrait, ModelTrait, QueryFilter, QuerySelect,
    QueryTrait,
};
use warpgate_common::{AdminPermission, AdminPermissionSet, TargetId, WarpgateError};
pub use warpgate_common_http::RequestAuthorization;
pub use warpgate_core::db::is_unique_violation;
use warpgate_core::logging::{AuditEvent, CredentialChange, CredentialChangedVia};
use warpgate_core::resources::audit::{Audited, Unaudited};
use warpgate_db_entities::{
    AdminRole, AdminRoleTarget, SessionApprovalRequest, Target, TargetSession, User, UserSession,
};

use super::AdminContext;

pub async fn audited<M: Audited>(admin: &AdminContext, write: Unaudited<M>) -> M {
    write
        .audited(&admin.services().db, admin.changed_by())
        .await
}

pub fn audit_credential(
    admin: &AdminContext,
    change: CredentialChange,
    credential_type: &str,
    credential_name: Option<&str>,
    user: &User::Model,
) {
    AuditEvent::CredentialChanged {
        change,
        credential_type: credential_type.to_owned(),
        credential_name: credential_name.map(str::to_owned),
        via: CredentialChangedVia::Admin,
        user_id: user.id,
        username: user.username.clone(),
        actor_user_id: admin.auth.user_id(),
    }
    .emit();
}

/// The admin permissions the request's principal holds — the single place that resolves the
/// permission model from the DB. `has_admin_permission`, `is_user_admin` and the `/info` UI
/// serialization all read the result instead of re-deriving it three different ways.
///
/// An admin token holds every permission; a ticket, a bare cluster peer, or an unauthenticated
/// caller holds none (a ticket is scoped to one target and must never confer admin rights).
pub async fn admin_permission_set(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<AdminPermissionSet, WarpgateError> {
    if matches!(ctx.auth, RequestAuthorization::AdminToken) {
        return Ok(AdminPermissionSet::all());
    }
    let Some(full) = ctx.auth.as_full_user() else {
        return Ok(AdminPermissionSet::none());
    };

    user_admin_permission_set(&ctx.services().db, full.user_id()).await
}

pub async fn user_admin_permission_set(
    db: &sea_orm::DatabaseConnection,
    user_id: warpgate_common::UserId,
) -> Result<AdminPermissionSet, WarpgateError> {
    let Some(user_model) = User::Entity::find_by_id(user_id).one(db).await? else {
        return Ok(AdminPermissionSet::none());
    };

    let roles = user_model.find_related(AdminRole::Entity).all(db).await?;
    Ok(AdminPermissionSet::from_roles(
        roles.into_iter().map(Into::into),
    ))
}

/// Target access for one permission. An empty selection denies every target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminTargetScope {
    Global,
    Selected(BTreeSet<TargetId>),
}

impl AdminTargetScope {
    pub fn require_target(
        &self,
        target_id: TargetId,
        denied: WarpgateError,
    ) -> Result<(), WarpgateError> {
        if self.contains(target_id) {
            Ok(())
        } else {
            Err(denied)
        }
    }

    pub fn contains(&self, target_id: TargetId) -> bool {
        match self {
            Self::Global => true,
            Self::Selected(ids) => ids.contains(&target_id),
        }
    }
}

pub async fn admin_target_scope(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    permission: AdminPermission,
) -> Result<AdminTargetScope, WarpgateError> {
    authorization_target_scope(&ctx.services().db, &ctx.auth, &[permission]).await
}

// Shared resolver for permission scopes and the legacy union used by target readers.
async fn authorization_target_scope(
    db: &sea_orm::DatabaseConnection,
    auth: &RequestAuthorization,
    permissions: &[AdminPermission],
) -> Result<AdminTargetScope, WarpgateError> {
    if matches!(auth, RequestAuthorization::AdminToken) {
        return Ok(AdminTargetScope::Global);
    }
    let empty = || AdminTargetScope::Selected(BTreeSet::new());
    let Some(full) = auth.as_full_user() else {
        return Ok(empty());
    };
    let Some(user) = User::Entity::find_by_id(full.user_id()).one(db).await? else {
        return Ok(empty());
    };
    let roles = user.find_related(AdminRole::Entity).all(db).await?;
    let mut role_ids = Vec::new();
    for role in roles {
        let role: warpgate_common::AdminRole = role.into();
        if !permissions.iter().any(|p| role.has_permission(*p)) {
            continue;
        }
        if !role.limited_to_targets {
            return Ok(AdminTargetScope::Global);
        }
        role_ids.push(role.id);
    }
    if role_ids.is_empty() {
        return Ok(empty());
    }
    let links = AdminRoleTarget::Entity::find()
        .filter(AdminRoleTarget::Column::AdminRoleId.is_in(role_ids))
        .all(db)
        .await?;
    Ok(AdminTargetScope::Selected(
        links.into_iter().map(|link| link.target_id).collect(),
    ))
}

/// No separate TargetsView permission exists. Target readers share the union of
/// target-related grants. Administrators with only unrelated grants keep legacy visibility.
pub async fn targets_visibility_scope(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<AdminTargetScope, WarpgateError> {
    let related = [
        AdminPermission::TargetsEdit,
        AdminPermission::TargetsDelete,
        AdminPermission::AccessRolesAssign,
        AdminPermission::SessionsView,
        AdminPermission::SessionsTerminate,
        AdminPermission::ApproveSessions,
        AdminPermission::RecordingsView,
    ];
    let permissions = admin_permission_set(ctx).await?;
    if !permissions.is_admin() {
        return Ok(AdminTargetScope::Selected(BTreeSet::new()));
    }
    if !related.iter().any(|p| permissions.contains(*p)) {
        return Ok(AdminTargetScope::Global);
    }
    authorization_target_scope(&ctx.services().db, &ctx.auth, &related).await
}

impl AdminTargetScope {
    pub fn condition(&self, column: impl ColumnTrait) -> Condition {
        match self {
            Self::Global => Condition::all(),
            Self::Selected(ids) => Condition::all().add(column.is_in(ids.iter().copied())),
        }
    }

    pub fn target_names(&self, column: impl ColumnTrait) -> Condition {
        match self {
            Self::Global => Condition::all(),
            Self::Selected(_) => Condition::all().add(
                column.in_subquery(
                    Target::Entity::find()
                        .select_only()
                        .column(Target::Column::Name)
                        .filter(self.condition(Target::Column::Id))
                        .into_query(),
                ),
            ),
        }
    }

    /// Scope parents before count/pagination, including parents awaiting approval
    /// which have not opened a target session yet. For termination every affected
    /// target must be authorized; empty parents cannot be attributed to a scoped caller.
    pub fn user_sessions(&self, all: bool) -> Condition {
        if matches!(self, Self::Global) {
            return Condition::all();
        }
        let children = |allowed: bool| {
            let condition = self.condition(TargetSession::Column::TargetId);
            TargetSession::Entity::find()
                .select_only()
                .column(TargetSession::Column::UserSessionId)
                .filter(if allowed { condition } else { condition.not() })
                .into_query()
        };
        let approvals = |allowed: bool| {
            let condition = self.target_names(SessionApprovalRequest::Column::Target);
            SessionApprovalRequest::Entity::find()
                .select_only()
                .column(SessionApprovalRequest::Column::SessionId)
                .filter(
                    SessionApprovalRequest::Column::Kind
                        .eq(warpgate_common::auth::ApprovalKind::Admin),
                )
                .filter(if allowed { condition } else { condition.not() })
                .into_query()
        };
        let visible = Condition::any()
            .add(UserSession::Column::Id.in_subquery(children(true)))
            .add(UserSession::Column::Id.in_subquery(approvals(true)));
        if all {
            Condition::all()
                .add(visible)
                .add(UserSession::Column::Id.not_in_subquery(children(false)))
                .add(UserSession::Column::Id.not_in_subquery(approvals(false)))
        } else {
            visible
        }
    }

    pub async fn require_user_session(
        &self,
        db: &sea_orm::DatabaseConnection,
        id: warpgate_common::UserSessionId,
        permission: AdminPermission,
        all: bool,
    ) -> Result<(), WarpgateError> {
        if matches!(self, Self::Global)
            || UserSession::Entity::find_by_id(id)
                .filter(self.user_sessions(all))
                .one(db)
                .await?
                .is_some()
        {
            Ok(())
        } else {
            Err(WarpgateError::NoAdminPermission(permission))
        }
    }
}

pub async fn require_target_name(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    permission: AdminPermission,
    name: &str,
) -> Result<(), WarpgateError> {
    require_admin_permission(ctx, Some(permission)).await?;
    let scope = admin_target_scope(ctx, permission).await?;
    if matches!(scope, AdminTargetScope::Global)
        || Target::Entity::find()
            .filter(Target::Column::Name.eq(name))
            .filter(scope.condition(Target::Column::Id))
            .one(&ctx.services().db)
            .await?
            .is_some()
    {
        Ok(())
    } else {
        Err(WarpgateError::NoAdminPermission(permission))
    }
}

/// Scoped termination must recheck after locking each parent: a concurrent
/// target connection also locks that parent, and may have added a foreign child
/// since the list/detail query. End only authorized parents under the same lock.
pub async fn close_scoped_sessions(
    admin: &AdminContext,
    scope: &AdminTargetScope,
    requested: Option<warpgate_common::UserSessionId>,
) -> Result<(), WarpgateError> {
    use warpgate_core::SessionsFilter;
    use warpgate_db_entities::{HttpSession, begin_write};
    let services = admin.services();
    let filter = if matches!(scope, AdminTargetScope::Global) {
        requested.map_or(SessionsFilter::All, |id| SessionsFilter::Sessions {
            ids: vec![id],
        })
    } else {
        let db = &services.db;
        let mut query = UserSession::Entity::find()
            .filter(scope.user_sessions(true))
            .filter(UserSession::Column::Ended.is_null());
        if let Some(id) = requested {
            query = query.filter(UserSession::Column::Id.eq(id));
        }
        let parents = query.all(db).await?;
        let mut ids = parents.into_iter().map(|p| p.id).collect::<Vec<_>>();
        ids.sort_unstable();
        let txn = begin_write(db).await?;
        let mut ended = Vec::new();
        let mut closed_ids = Vec::new();
        for id in ids {
            UserSession::lock_for_update(&txn, id).await?;
            if UserSession::Entity::find_by_id(id)
                .filter(scope.user_sessions(true))
                .one(&txn)
                .await?
                .is_none()
            {
                if requested.is_some() {
                    return Err(WarpgateError::NoAdminPermission(
                        AdminPermission::SessionsTerminate,
                    ));
                }
                continue;
            }
            ended.push(UserSession::mark_ended_in_transaction(&txn, id).await?);
            HttpSession::Entity::delete_many()
                .filter(HttpSession::Column::UserSessionId.eq(id))
                .exec(&txn)
                .await?;
            closed_ids.push(id);
        }
        if requested.is_some() && closed_ids.is_empty() {
            return Err(WarpgateError::NoAdminPermission(
                AdminPermission::SessionsTerminate,
            ));
        }
        txn.commit().await?;
        for ended in ended {
            warpgate_core::user_sessions::settle(ended, db).await;
        }
        SessionsFilter::Sessions { ids: closed_ids }
    };
    services.close_sessions(filter).await
}

pub async fn has_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    specific_permission: Option<AdminPermission>,
) -> Result<bool, WarpgateError> {
    let permissions = admin_permission_set(ctx).await?;
    Ok(match specific_permission {
        Some(permission) => permissions.contains(permission),
        None => permissions.is_admin(),
    })
}

pub async fn require_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    specific_permission: Option<AdminPermission>,
) -> Result<(), WarpgateError> {
    if has_admin_permission(ctx, specific_permission).await? {
        Ok(())
    } else {
        Err(match specific_permission {
            Some(p) => WarpgateError::NoAdminPermission(p),
            None => WarpgateError::NoAdminAccess,
        })
    }
}

/// Gate for endpoints that might have to be forwarded between nodes - so they
/// accept an authenticated cluster peer (the origin node has already authorized
/// the admin before forwarding)
pub async fn require_cluster_or_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    permission: AdminPermission,
) -> Result<(), WarpgateError> {
    if ctx.auth.is_cluster_peer() {
        return Ok(());
    }
    require_admin_permission(ctx, Some(permission)).await
}

pub fn case_insensitive_search<C, I>(search: &str, columns: I) -> impl IntoCondition
where
    C: ColumnTrait,
    I: IntoIterator<Item = C>,
{
    case_insensitive_search_expr(search, columns.into_iter().map(Expr::col))
}

/// [`case_insensitive_search`] over arbitrary expressions, for columns that need
/// to be coerced into text first - see [`json_as_text`].
pub fn case_insensitive_search_expr<I>(search: &str, expressions: I) -> impl IntoCondition
where
    I: IntoIterator<Item = SimpleExpr>,
{
    let search_pattern = format!("%{}%", search.to_lowercase());

    expressions
        .into_iter()
        .fold(Condition::any(), |condition, expression| {
            condition.add(Expr::expr(Func::lower(expression)).like(search_pattern.clone()))
        })
}

/// Casts a JSON column to text so that string functions such as `lower()` can be
/// applied to it.
///
/// Postgres has no `lower(json)` overload and won't coerce implicitly, unlike
/// SQLite and MySQL. MySQL in turn spells the cast target `char`, not `text`.
pub fn json_as_text<C: ColumnTrait>(backend: DbBackend, column: C) -> SimpleExpr {
    Expr::col(column).cast_as(match backend {
        DbBackend::MySql => Alias::new("char"),
        _ => Alias::new("text"),
    })
}

#[cfg(test)]
pub(super) mod tests {
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, Set};
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_db_entities::{Target, UserAdminRoleAssignment};

    use super::*;

    pub async fn database() -> anyhow::Result<DatabaseConnection> {
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await?;
        warpgate_db_migrations::migrate_database(&db).await?;
        Ok(db)
    }

    pub async fn role(db: &DatabaseConnection) -> anyhow::Result<AdminRole::Model> {
        let mut role = AdminRole::Entity::find()
            .filter(AdminRole::Column::Builtin.eq(true))
            .one(db)
            .await?
            .ok_or_else(|| anyhow::anyhow!("built-in role missing"))?;
        role.id = Uuid::new_v4();
        role.name = role.id.to_string();
        role.builtin = false;
        let model: AdminRole::ActiveModel = role.into();
        Ok(model.reset_all().insert(db).await?)
    }

    pub async fn target(db: &DatabaseConnection) -> anyhow::Result<TargetId> {
        let id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(id),
            name: Set(id.to_string()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::json!({"ssh": {"host": "example"}})),
            ..Default::default()
        }
        .insert(db)
        .await?;
        Ok(id)
    }

    pub async fn user_with_roles(
        db: &DatabaseConnection,
        roles: &[Uuid],
    ) -> anyhow::Result<RequestAuthorization> {
        let id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(id),
            username: Set(id.to_string()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::Value::Null),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await?;
        for role_id in roles {
            UserAdminRoleAssignment::ActiveModel {
                user_id: Set(id),
                admin_role_id: Set(*role_id),
            }
            .insert(db)
            .await?;
        }
        Ok(RequestAuthorization::UserToken {
            user_id: id,
            username: id.to_string(),
        })
    }

    pub async fn selected_role(
        db: &DatabaseConnection,
        targets: &[TargetId],
    ) -> anyhow::Result<AdminRole::Model> {
        let mut model: AdminRole::ActiveModel = role(db).await?.into();
        model.limited_to_targets = Set(true);
        let role = model.update(db).await?;
        for id in targets {
            AdminRoleTarget::ActiveModel {
                admin_role_id: Set(role.id),
                target_id: Set(*id),
            }
            .insert(db)
            .await?;
        }
        Ok(role)
    }

    pub async fn request(
        ep: &impl poem::Endpoint,
        method: poem::http::Method,
        path: &str,
        body: serde_json::Value,
    ) -> anyhow::Result<(poem::http::StatusCode, serde_json::Value)> {
        let response = ep
            .get_response(
                poem::Request::builder()
                    .method(method)
                    .uri(path.parse()?)
                    .header("X-Warpgate-Token", "test")
                    .header("Content-Type", "application/json")
                    .body(body.to_string()),
            )
            .await;
        let status = response.status();
        let text = response.into_body().into_string().await?;
        Ok((
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text)),
        ))
    }

    pub async fn parent(
        db: &DatabaseConnection,
        targets: &[TargetId],
    ) -> anyhow::Result<warpgate_common::UserSessionId> {
        use time::OffsetDateTime;
        use warpgate_common::{TargetSessionId, UserSessionId};
        let id = UserSessionId(Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        UserSession::ActiveModel {
            id: Set(id),
            username: Set(Some("alice".into())),
            user_id: Set(None),
            remote_address: Set("127.0.0.1:22".into()),
            started: Set(now),
            ended: Set(None),
            protocol: Set("SSH".into()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(db)
        .await?;
        for target in targets {
            TargetSession::ActiveModel {
                id: Set(TargetSessionId(Uuid::new_v4())),
                user_session_id: Set(id),
                target_id: Set(*target),
                target_snapshot: Set(r#"{"name":"web"}"#.into()),
                started: Set(now),
                ended: Set(None),
                ticket_id: Set(None),
                node_id: Set(None),
            }
            .insert(db)
            .await?;
        }
        Ok(id)
    }

    pub async fn approval(
        db: &DatabaseConnection,
        parent: warpgate_common::UserSessionId,
        target: TargetId,
    ) -> anyhow::Result<()> {
        let request = SessionApprovalRequest::NewRequest {
            session_id: parent,
            target: target.to_string(),
            node_id: warpgate_common::NodeId(Uuid::new_v4()),
            protocol: "SSH".into(),
            username: "alice".into(),
            user_id: UserId(Uuid::new_v4()),
            remote_address: None,
            match_digest: None,
            started: time::OffsetDateTime::now_utc(),
            about: SessionApprovalRequest::RequestAsk::Admin { ticket_id: None },
        };
        SessionApprovalRequest::ActiveModel::from(request)
            .insert(db)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn target_scope_is_resolved_per_permission() -> anyhow::Result<()> {
        let db = database().await?;
        let mut selected = Vec::new();
        let a = target(&db).await?;
        let b = target(&db).await?;
        for target_id in [a, b] {
            let role = selected_role(&db, &[target_id]).await?;
            selected.push(role.id);
        }
        let unrelated = role(&db).await?;
        let mut model: AdminRole::ActiveModel = unrelated.into();
        model.sessions_view = Set(false);
        let unrelated = model.update(&db).await?;
        selected.push(unrelated.id);
        let auth = user_with_roles(&db, &selected).await?;
        let permission = AdminPermission::SessionsView;
        assert_eq!(
            authorization_target_scope(&db, &auth, &[permission]).await?,
            AdminTargetScope::Selected(BTreeSet::from([a, b]))
        );
        let scope = authorization_target_scope(&db, &auth, &[permission]).await?;
        scope.require_target(a, WarpgateError::NoAdminPermission(permission))?;
        scope.require_target(b, WarpgateError::NoAdminPermission(permission))?;
        assert!(!scope.contains(target(&db).await?));
        // Cascading the last link must leave this role limited, with no target access.
        Target::Entity::delete_by_id(a).exec(&db).await?;
        assert_eq!(
            authorization_target_scope(&db, &auth, &[permission]).await?,
            AdminTargetScope::Selected(BTreeSet::from([b]))
        );
        Target::Entity::delete_by_id(b).exec(&db).await?;
        assert_eq!(
            authorization_target_scope(&db, &auth, &[permission]).await?,
            AdminTargetScope::Selected(BTreeSet::new())
        );
        let mut model: AdminRole::ActiveModel = unrelated.into();
        model.sessions_view = Set(true);
        model.update(&db).await?;
        assert_eq!(
            authorization_target_scope(&db, &auth, &[permission]).await?,
            AdminTargetScope::Global
        );

        let privileged_user_id = auth.user_id();
        let empty = selected_role(&db, &[]).await?;
        let auth = user_with_roles(&db, &[empty.id]).await?;
        let scope = authorization_target_scope(&db, &auth, &[permission]).await?;
        assert_eq!(scope, AdminTargetScope::Selected(BTreeSet::new()));
        assert!(matches!(
            scope.require_target(a, WarpgateError::NoAdminPermission(permission)),
            Err(WarpgateError::NoAdminPermission(
                AdminPermission::SessionsView
            ))
        ));
        for auth in [
            RequestAuthorization::ClusterPeer,
            RequestAuthorization::Session(
                warpgate_common_http::auth::SessionAuthorization::Ticket {
                    user_id: privileged_user_id,
                    username: "ticket".into(),
                    target_id: a,
                    ticket_id: None,
                },
            ),
        ] {
            assert_eq!(
                authorization_target_scope(&db, &auth, &[permission]).await?,
                AdminTargetScope::Selected(BTreeSet::new())
            );
        }
        assert_eq!(
            authorization_target_scope(&db, &RequestAuthorization::AdminToken, &[permission])
                .await?,
            AdminTargetScope::Global
        );
        let closed_db = Database::connect("sqlite::memory:").await?;
        closed_db.clone().close().await?;
        assert!(
            authorization_target_scope(&closed_db, &auth, &[permission])
                .await
                .is_err()
        );
        Ok(())
    }
}
