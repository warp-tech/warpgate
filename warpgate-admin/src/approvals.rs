use std::collections::HashSet;

use sea_orm::{ColumnTrait, EntityTrait, ModelTrait, QueryFilter, QueryOrder};
use warpgate_common::auth::ApprovalKind;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{AdminPermission, UserSessionId, WarpgateError};
use warpgate_common_http::{AuthenticatedRequestContext, RequestAuthorization};
use warpgate_core::approvals::{ApprovalDecision, ApprovalScope, record_decision};
use warpgate_core::cluster::ClusterNotification;
use warpgate_db_entities::SessionApprovalRequest::ApprovalActor;
use warpgate_db_entities::{
    AdminRole, AdminRoleApprovalTarget, Node, SessionApprovalRequest as SAR, Target, User,
};

use crate::api::common::has_admin_permission;

/// The union of target scopes of assigned roles that grant session approval.
/// None denotes global access; an empty set grants no access.
struct ApprovalTargets(Option<HashSet<String>>);

impl ApprovalTargets {
    fn require(
        &self,
        target: &str,
        decision: Option<ApprovalDecision>,
    ) -> Result<(), WarpgateError> {
        if let Some(targets) = &self.0
            && (!targets.contains(target)
                || matches!(
                    decision,
                    Some(ApprovalDecision::Approved(ApprovalScope::AllTargets))
                ))
        {
            return Err(WarpgateError::NoAdminPermission(
                AdminPermission::ApproveSessions,
            ));
        }
        Ok(())
    }
}

async fn approval_targets(
    ctx: &AuthenticatedRequestContext,
) -> Result<ApprovalTargets, WarpgateError> {
    if matches!(ctx.auth, RequestAuthorization::AdminToken) {
        return Ok(ApprovalTargets(None));
    }
    let empty = || ApprovalTargets(Some(HashSet::new()));
    let Some(user) = ctx.auth.as_full_user() else {
        return Ok(empty());
    };
    let db = &ctx.services().db;
    let Some(user) = User::Entity::find_by_id(user.user_id()).one(db).await? else {
        return Ok(empty());
    };
    let roles = user
        .find_related(AdminRole::Entity)
        .filter(AdminRole::Column::ApproveSessions.eq(true))
        .all(db)
        .await?;
    if roles.is_empty() {
        return Ok(empty());
    }
    if roles.iter().any(|r| !r.approve_sessions_limited_to_targets) {
        return Ok(ApprovalTargets(None));
    }
    let links = AdminRoleApprovalTarget::Entity::find()
        .filter(AdminRoleApprovalTarget::Column::AdminRoleId.is_in(roles.iter().map(|r| r.id)))
        .all(db)
        .await?;
    let targets = Target::Entity::find()
        .filter(Target::Column::Id.is_in(links.into_iter().map(|l| l.target_id)))
        .all(db)
        .await?;
    Ok(ApprovalTargets(Some(
        targets.into_iter().map(|t| t.name).collect(),
    )))
}

/// Pending requests visible to the REST list, with freshly loaded target permissions.
pub(crate) async fn visible_pending_approvals(
    ctx: &AuthenticatedRequestContext,
) -> Result<Vec<SAR::Model>, WarpgateError> {
    let scope = approval_targets(ctx).await?;
    let mut query = SAR::Entity::find()
        .filter(SAR::Column::Kind.eq(ApprovalKind::Admin))
        .filter(SAR::Column::Status.eq(SAR::ApprovalRequestStatus::Pending));
    if let Some(targets) = scope.0 {
        query = query.filter(SAR::Column::Target.is_in(targets));
    }
    Ok(query
        .order_by_asc(SAR::Column::Started)
        .all(&ctx.services().db)
        .await?)
}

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
    username: String,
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
        if row.kind == ApprovalKind::Admin {
            approval_targets(ctx).await?.require(&row.target, None)?;
        }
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
            username: row.username,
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
    if matches!(approver, Approver::TheUserThemselves)
        || matches!(decision, ApprovalDecision::Rejected)
    {
        return Ok(());
    }

    let Some(username) = ctx.auth.username() else {
        // somehow, admin API token -> there is no "own session"
        return Ok(());
    };

    if !username_eq_ci(&pending.username, username)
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
    if matches!(approver, Approver::Administrator) {
        approval_targets(ctx)
            .await?
            .require(&pending.target, Some(decision))?;
    }
    check_self_approval(ctx, &approver, &pending, decision).await?;

    let actor = acting_approver(ctx);
    let decided = record_decision(
        &ctx.services().db,
        pending.session_id,
        pending.kind,
        &pending.target,
        decision,
        actor,
    )
    .await?;
    if decided {
        ctx.services()
            .cluster
            .notify_global(ClusterNotification::SessionApprovalsChanged);
    }
    Ok(decided)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ApprovalDecision::{Approved, Rejected};
    use ApprovalScope::{AllTargets, Once, Target as ThisTarget};
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection};
    use serde_json::json;
    use tokio::sync::Mutex;
    use uuid::Uuid;
    use warpgate_common::{GlobalParams, TargetId, UserId, WarpgateConfig, WarpgateConfigStore};
    use warpgate_common_http::auth::{SessionAuthorization, UnauthenticatedRequestContext};
    use warpgate_core::cluster::Cluster;
    use warpgate_core::login_protection::LoginProtectionService;
    use warpgate_core::rate_limiting::RateLimiterRegistry;
    use warpgate_core::recordings::SessionRecordings;
    use warpgate_core::{
        ApprovalRequestSink, AuthStateStore, DatabaseConfigProvider, SecretBackendRegistry,
        Services, State,
    };
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::UserAdminRoleAssignment;
    use warpgate_db_migrations::migrate_database;

    use super::*;
    struct Fixture {
        db: DatabaseConnection,
        ctx: UnauthenticatedRequestContext,
    }

    impl Fixture {
        async fn new() -> Self {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let params =
                GlobalParams::new(std::env::temp_dir().join("warpgate.yaml"), false).unwrap();
            let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
            let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
            let services = Services {
                db: db.clone(),
                recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
                config: Arc::new(Mutex::new(WarpgateConfig {
                    store: WarpgateConfigStore::default(),
                })),
                state: State::new(&db, &rate_limiter_registry, cluster.node_id),
                config_provider: Arc::new(DatabaseConfigProvider::new(&db).into()),
                auth_state_store: Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
                    db: db.clone(),
                    cluster: cluster.clone(),
                }))),
                cluster,
                rate_limiter_registry,
                admin_token: Arc::new(None),
                login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
                global_params: Arc::new(params),
                listener_status: Default::default(),
                secret_backends: Arc::new(SecretBackendRegistry::new(db.clone())),
            };
            Self {
                db,
                ctx: UnauthenticatedRequestContext::new(services).await,
            }
        }

        async fn target(&self, name: &str) -> Uuid {
            let id = Uuid::new_v4();
            Target::ActiveModel {
                id: Set(TargetId(id)),
                name: Set(name.into()),
                description: Set(String::new()),
                kind: Set(Target::TargetKind::Ssh),
                options: Set(json!({})),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                require_approval: Set(false),
                ..Default::default()
            }
            .insert(&self.db)
            .await
            .unwrap();
            id
        }

        async fn user_with_role(&self, role_id: Uuid) -> RequestAuthorization {
            let id = UserId(Uuid::new_v4());
            User::ActiveModel {
                id: Set(id),
                username: Set("approver".into()),
                credential_policy: Set(json!({})),
                description: Set(String::new()),
                allowed_ip_ranges: Set(json!(null)),
                ..Default::default()
            }
            .insert(&self.db)
            .await
            .unwrap();
            UserAdminRoleAssignment::ActiveModel {
                user_id: Set(id),
                admin_role_id: Set(role_id),
            }
            .insert(&self.db)
            .await
            .unwrap();
            RequestAuthorization::UserToken {
                user_id: id,
                username: "approver".into(),
            }
        }

        async fn role(
            &self,
            user: Option<UserId>,
            approve: bool,
            limited_to_targets: bool,
            targets: &[TargetId],
        ) -> Uuid {
            let id = Uuid::new_v4();
            AdminRole::ActiveModel {
                id: Set(id),
                name: Set(id.to_string()),
                description: Set(String::new()),
                builtin: Set(false),
                targets_create: Set(false),
                targets_edit: Set(false),
                targets_delete: Set(false),
                users_create: Set(false),
                users_edit: Set(false),
                users_delete: Set(false),
                access_roles_create: Set(false),
                access_roles_edit: Set(false),
                access_roles_delete: Set(false),
                access_roles_assign: Set(false),
                sessions_view: Set(false),
                sessions_terminate: Set(false),
                approve_sessions: Set(approve),
                approve_sessions_limited_to_targets: Set(limited_to_targets),
                recordings_view: Set(false),
                tickets_create: Set(false),
                tickets_delete: Set(false),
                config_edit: Set(false),
                admin_roles_manage: Set(false),
                ticket_requests_manage: Set(false),
            }
            .insert(&self.db)
            .await
            .unwrap();
            if let Some(user_id) = user {
                UserAdminRoleAssignment::ActiveModel {
                    user_id: Set(user_id),
                    admin_role_id: Set(id),
                }
                .insert(&self.db)
                .await
                .unwrap();
            }
            for target in targets {
                AdminRoleApprovalTarget::ActiveModel {
                    admin_role_id: Set(id),
                    target_id: Set(*target),
                }
                .insert(&self.db)
                .await
                .unwrap();
            }
            id
        }

        async fn ask(&self, target: &str, username: &str) -> SAR::Model {
            let row = SAR::ActiveModel::from(SAR::NewRequest {
                session_id: UserSessionId(Uuid::new_v4()),
                target: target.into(),
                node_id: self.ctx.services().cluster.node_id,
                protocol: "ssh".into(),
                username: username.into(),
                user_id: UserId(Uuid::new_v4()),
                remote_address: None,
                match_digest: None,
                started: time::OffsetDateTime::now_utc(),
                about: SAR::RequestAsk::Admin { ticket_id: None },
            });
            row.insert(&self.db).await.unwrap()
        }

        async fn pending(&self, row: &SAR::Model) {
            assert_eq!(
                SAR::Entity::find_by_id((row.session_id, row.kind, row.target.clone()))
                    .one(&self.db)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                SAR::ApprovalRequestStatus::Pending
            );
        }
    }

    async fn assert_visible(ctx: &AuthenticatedRequestContext, expected: &[&SAR::Model]) {
        let rows = visible_pending_approvals(ctx).await.unwrap();
        assert_eq!(rows.len(), expected.len());
        for row in expected {
            assert!(rows.contains(row));
        }
    }

    async fn parse(ctx: &AuthenticatedRequestContext, row: &SAR::Model) -> PendingApproval {
        find_pending_approval(ctx, row.session_id, row.kind, &row.target)
            .await
            .unwrap()
            .unwrap()
    }

    async fn decide(
        ctx: &AuthenticatedRequestContext,
        row: &SAR::Model,
        decision: ApprovalDecision,
    ) -> Result<bool, WarpgateError> {
        resolve_pending_approval(
            ctx,
            Approver::Administrator,
            parse(ctx, row).await,
            decision,
        )
        .await
    }

    #[tokio::test]
    async fn scoped_enforcement_and_filtered_list() {
        let f = Fixture::new().await;
        let a = TargetId(f.target("A").await);
        let b = TargetId(f.target("B").await);
        let role = f.role(None, true, true, &[a]).await;
        let auth = f.user_with_role(role).await;
        let ctx = f.ctx.to_authenticated(auth.clone());
        // Neither a non-approving role nor an unassigned global role broadens access.
        f.role(Some(auth.user_id()), false, false, &[]).await;
        f.role(None, true, false, &[]).await;
        let token = f.ctx.to_authenticated(RequestAuthorization::AdminToken);
        let rb = f.ask("B", "other").await;
        assert_visible(&ctx, &[]).await;
        assert!(
            find_pending_approval(&ctx, rb.session_id, rb.kind, "B")
                .await
                .is_err()
        );
        // A request parsed by a global actor must still be denied at resolution.
        for decision in [Approved(Once), Rejected] {
            let pending = parse(&token, &rb).await;
            assert!(
                resolve_pending_approval(&ctx, Approver::Administrator, pending, decision)
                    .await
                    .is_err()
            );
            f.pending(&rb).await;
        }
        assert!(decide(&token, &rb, Approved(AllTargets)).await.unwrap());
        assert_visible(&ctx, &[]).await;

        let ra = f.ask("A", "other").await;
        assert_visible(&ctx, &[&ra]).await;
        let session_ctx =
            f.ctx
                .to_authenticated(RequestAuthorization::Session(SessionAuthorization::User {
                    user_id: auth.user_id(),
                    username: "approver".into(),
                }));
        assert_visible(&session_ctx, &[&ra]).await;
        assert!(decide(&ctx, &ra, Approved(AllTargets)).await.is_err());
        f.pending(&ra).await;
        assert!(decide(&ctx, &ra, Approved(ThisTarget)).await.unwrap());
        assert_visible(&ctx, &[]).await;

        // Union preserves A while adding B; both targets pass actual resolution.
        f.role(Some(auth.user_id()), true, true, &[b]).await;
        let ra = f.ask("A", "other").await;
        let rb = f.ask("B", "other").await;
        assert_visible(&ctx, &[&ra, &rb]).await;
        assert!(decide(&ctx, &rb, Rejected).await.unwrap());
        assert!(decide(&ctx, &ra, Approved(Once)).await.unwrap());
        let ra = f.ask("A", "other").await;
        let missing = f.ask("deleted-target", "other").await;
        assert!(
            find_pending_approval(&ctx, missing.session_id, missing.kind, &missing.target)
                .await
                .is_err()
        );
        f.pending(&missing).await;
        f.role(Some(auth.user_id()), true, false, &[]).await;
        assert_visible(&ctx, &[&ra, &missing]).await;
        assert!(decide(&ctx, &ra, Approved(AllTargets)).await.unwrap());
        assert_visible(&ctx, &[&missing]).await;
        assert_visible(&token, &[&missing]).await;
        assert!(decide(&ctx, &missing, Approved(Once)).await.unwrap());
        assert_visible(&ctx, &[]).await;
    }

    #[tokio::test]
    async fn resolution_rechecks_current_scope() {
        let f = Fixture::new().await;
        let a = TargetId(f.target("A").await);
        let role = f.role(None, true, true, &[]).await;
        let ctx = f.ctx.to_authenticated(f.user_with_role(role).await);
        let token = f.ctx.to_authenticated(RequestAuthorization::AdminToken);
        let row = f.ask("A", "other").await;
        // Both explicit empty scope and cascade deletion must fail closed.
        for deleted in [false, true] {
            assert_visible(&ctx, &[]).await;
            assert!(
                find_pending_approval(&ctx, row.session_id, row.kind, "A")
                    .await
                    .is_err()
            );
            for decision in [Approved(Once), Rejected] {
                assert!(
                    resolve_pending_approval(
                        &ctx,
                        Approver::Administrator,
                        parse(&token, &row).await,
                        decision
                    )
                    .await
                    .is_err()
                );
                f.pending(&row).await;
            }
            if !deleted {
                AdminRoleApprovalTarget::ActiveModel {
                    admin_role_id: Set(role),
                    target_id: Set(a),
                }
                .insert(&f.db)
                .await
                .unwrap();
                assert_visible(&ctx, &[&row]).await;
                let pending = parse(&ctx, &row).await;
                Target::Entity::delete_by_id(a).exec(&f.db).await.unwrap();
                assert!(
                    AdminRoleApprovalTarget::Entity::find()
                        .filter(AdminRoleApprovalTarget::Column::AdminRoleId.eq(role))
                        .all(&f.db)
                        .await
                        .unwrap()
                        .is_empty()
                );
                assert!(
                    resolve_pending_approval(&ctx, Approver::Administrator, pending, Rejected)
                        .await
                        .is_err()
                );
            }
        }
        let a = TargetId(f.target("A").await);
        AdminRoleApprovalTarget::ActiveModel {
            admin_role_id: Set(role),
            target_id: Set(a),
        }
        .insert(&f.db)
        .await
        .unwrap();
        assert!(decide(&ctx, &row, Rejected).await.unwrap());
        let own = f.ask("A", "ApPrOvEr").await;
        assert!(decide(&ctx, &own, Approved(Once)).await.is_err());
        f.pending(&own).await;
        assert!(decide(&ctx, &own, Rejected).await.unwrap());
        let row = f.ask("A", "other").await;
        let pending = parse(&ctx, &row).await;
        AdminRole::Entity::update_many()
            .col_expr(AdminRole::Column::ApproveSessions, false.into())
            .filter(AdminRole::Column::Id.eq(role))
            .exec(&f.db)
            .await
            .unwrap();
        assert!(
            resolve_pending_approval(&ctx, Approver::Administrator, pending, Rejected)
                .await
                .is_err()
        );
        f.pending(&row).await;
    }

    #[tokio::test]
    async fn user_approval_does_not_require_admin_scope() {
        let f = Fixture::new().await;
        let role = f.role(None, false, false, &[]).await;
        let ctx = f.ctx.to_authenticated(f.user_with_role(role).await);
        let row = SAR::ActiveModel::from(SAR::NewRequest {
            session_id: UserSessionId(Uuid::new_v4()),
            target: "outside-admin-scope".into(),
            node_id: f.ctx.services().cluster.node_id,
            protocol: "ssh".into(),
            username: "approver".into(),
            user_id: ctx.auth.user_id(),
            remote_address: None,
            match_digest: None,
            started: time::OffsetDateTime::now_utc(),
            about: SAR::RequestAsk::User {
                identification_string: "test".into(),
            },
        })
        .insert(&f.db)
        .await
        .unwrap();
        assert!(
            resolve_pending_approval(
                &ctx,
                Approver::TheUserThemselves,
                parse(&ctx, &row).await,
                Approved(Once)
            )
            .await
            .unwrap()
        );
    }
}
