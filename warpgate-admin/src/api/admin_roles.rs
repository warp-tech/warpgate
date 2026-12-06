use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;
use warpgate_common::{AdminPermission, AdminRole as AdminRoleConfig, TargetId, WarpgateError};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::cluster::ClusterNotification;
use warpgate_core::resources::audit;
use warpgate_db_entities::{AdminRole, AdminRoleApprovalTarget, Target, User, begin_write};

use super::AdminContext;
use crate::api::common::{case_insensitive_search, is_unique_violation};

#[derive(Object)]
struct AdminRoleDataRequest {
    name: String,
    description: Option<String>,

    targets_create: bool,
    targets_edit: bool,
    targets_delete: bool,

    users_create: bool,
    users_edit: bool,
    users_delete: bool,

    access_roles_create: bool,
    access_roles_edit: bool,
    access_roles_delete: bool,
    access_roles_assign: bool,

    sessions_view: bool,
    sessions_terminate: bool,
    approve_sessions: bool,
    approve_sessions_limited_to_targets: Option<bool>,

    recordings_view: bool,

    tickets_create: bool,
    tickets_delete: bool,

    config_edit: bool,

    admin_roles_manage: bool,

    ticket_requests_manage: bool,
}

#[derive(ApiResponse)]
enum GetAdminRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AdminRoleConfig>>),
}

#[derive(ApiResponse)]
enum CreateAdminRoleResponse {
    #[oai(status = 201)]
    Created(Json<AdminRoleConfig>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
enum GetAdminRoleResponse {
    #[oai(status = 200)]
    Ok(Json<AdminRoleConfig>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum UpdateAdminRoleResponse {
    #[oai(status = 200)]
    Ok(Json<AdminRoleConfig>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 403)]
    Forbidden,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteAdminRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 403)]
    Forbidden,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetAdminRoleUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<warpgate_common::User>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AdminRoleApprovalTargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<Uuid>>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 403)]
    Forbidden,
    #[oai(status = 404)]
    NotFound,
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/admin-roles",
        method = "get",
        operation_id = "get_admin_roles"
    )]
    async fn api_get_all_admin_roles(
        &self,
        admin: AdminContext,
        search: Query<Option<String>>,
    ) -> Result<GetAdminRolesResponse, WarpgateError> {
        // Obtaining `AdminContext` already proved admin access (the old `None` check).
        let db = &admin.services().db;
        let mut roles = AdminRole::Entity::find().order_by_asc(AdminRole::Column::Name);

        if let Some(ref search) = *search {
            roles = roles.filter(case_insensitive_search(search, [AdminRole::Column::Name]));
        }

        let roles = roles.all(db).await?;
        Ok(GetAdminRolesResponse::Ok(Json(
            roles.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/admin-roles",
        method = "post",
        operation_id = "create_admin_role"
    )]
    async fn api_create_admin_role(
        &self,
        admin: AdminContext,
        body: Json<AdminRoleDataRequest>,
    ) -> Result<CreateAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;

        if body.name.is_empty() {
            return Ok(CreateAdminRoleResponse::BadRequest(invalid_field(
                "name",
                "admin role name is empty",
            )));
        }

        let db = &admin.services().db;
        let values = AdminRole::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(body.name.clone()),
            description: Set(body.description.clone().unwrap_or_default()),
            builtin: Set(false),
            targets_create: Set(body.targets_create),
            targets_edit: Set(body.targets_edit),
            targets_delete: Set(body.targets_delete),
            users_create: Set(body.users_create),
            users_edit: Set(body.users_edit),
            users_delete: Set(body.users_delete),
            access_roles_create: Set(body.access_roles_create),
            access_roles_edit: Set(body.access_roles_edit),
            access_roles_delete: Set(body.access_roles_delete),
            access_roles_assign: Set(body.access_roles_assign),
            sessions_view: Set(body.sessions_view),
            sessions_terminate: Set(body.sessions_terminate),
            approve_sessions: Set(body.approve_sessions),
            approve_sessions_limited_to_targets: Set(body
                .approve_sessions_limited_to_targets
                .unwrap_or(false)),
            recordings_view: Set(body.recordings_view),
            tickets_create: Set(body.tickets_create),
            tickets_delete: Set(body.tickets_delete),
            config_edit: Set(body.config_edit),
            admin_roles_manage: Set(body.admin_roles_manage),
            ticket_requests_manage: Set(body.ticket_requests_manage),
        };

        match values.insert(db).await {
            Ok(role) => {
                audit::created(db, admin.changed_by(), &role).await;
                Ok(CreateAdminRoleResponse::Created(Json(role.into())))
            }
            Err(err) if is_unique_violation(&err) => Err(WarpgateError::NameTaken),
            Err(err) => Err(err.into()),
        }
    }
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/admin-roles/:id/approval-targets",
        method = "get",
        operation_id = "get_admin_role_approval_targets"
    )]
    async fn api_get_admin_role_approval_targets(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<AdminRoleApprovalTargetsResponse, WarpgateError> {
        let db = &admin.services().db;
        if AdminRole::Entity::find_by_id(id.0).one(db).await?.is_none() {
            return Ok(AdminRoleApprovalTargetsResponse::NotFound);
        }
        let targets = AdminRoleApprovalTarget::Entity::find()
            .filter(AdminRoleApprovalTarget::Column::AdminRoleId.eq(id.0))
            .order_by_asc(AdminRoleApprovalTarget::Column::TargetId)
            .all(db)
            .await?;
        Ok(AdminRoleApprovalTargetsResponse::Ok(Json(
            targets
                .into_iter()
                .map(|target| target.target_id.0)
                .collect(),
        )))
    }

    #[oai(
        path = "/admin-roles/:id/approval-targets",
        method = "put",
        operation_id = "update_admin_role_approval_targets"
    )]
    async fn api_update_admin_role_approval_targets(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
        body: Json<Vec<Uuid>>,
    ) -> Result<AdminRoleApprovalTargetsResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;

        let txn = begin_write(&admin.services().db).await?;
        // Serialize replacements for this role on backends with row locks too.
        let Some(role) = AdminRole::Entity::find_by_id(id.0)
            .lock_exclusive()
            .one(&txn)
            .await?
        else {
            return Ok(AdminRoleApprovalTargetsResponse::NotFound);
        };
        if role.builtin {
            return Ok(AdminRoleApprovalTargetsResponse::Forbidden);
        }

        let mut targets = body.0;
        targets.sort_unstable();
        targets.dedup();
        // Validate before replacing; the transaction and role lock serialize writers.
        if Target::Entity::find()
            .filter(Target::Column::Id.is_in(targets.iter().copied().map(TargetId)))
            .count(&txn)
            .await?
            != targets.len() as u64
        {
            return Ok(AdminRoleApprovalTargetsResponse::BadRequest(invalid_field(
                "targets",
                "unknown target",
            )));
        }
        AdminRoleApprovalTarget::Entity::delete_many()
            .filter(AdminRoleApprovalTarget::Column::AdminRoleId.eq(id.0))
            .exec(&txn)
            .await?;
        if !targets.is_empty() {
            AdminRoleApprovalTarget::Entity::insert_many(targets.iter().map(|target| {
                AdminRoleApprovalTarget::ActiveModel {
                    admin_role_id: Set(id.0),
                    target_id: Set(TargetId(*target)),
                }
            }))
            .exec(&txn)
            .await?;
        }
        txn.commit().await?;
        admin
            .services()
            .cluster
            .notify_global(ClusterNotification::SessionApprovalsChanged);
        Ok(AdminRoleApprovalTargetsResponse::Ok(Json(targets)))
    }

    #[oai(
        path = "/admin-roles/:id",
        method = "get",
        operation_id = "get_admin_role"
    )]
    async fn api_get_admin_role(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<GetAdminRoleResponse, WarpgateError> {
        let db = &admin.services().db;
        let role = AdminRole::Entity::find_by_id(id.0).one(db).await?;
        Ok(match role {
            Some(r) => GetAdminRoleResponse::Ok(Json(r.into())),
            None => GetAdminRoleResponse::NotFound,
        })
    }

    #[oai(
        path = "/admin-roles/:id",
        method = "put",
        operation_id = "update_admin_role"
    )]
    async fn api_update_admin_role(
        &self,
        admin: AdminContext,
        body: Json<AdminRoleDataRequest>,
        id: Path<Uuid>,
    ) -> Result<UpdateAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;

        if body.name.is_empty() {
            return Ok(UpdateAdminRoleResponse::BadRequest(invalid_field(
                "name",
                "admin role name is empty",
            )));
        }

        let db = &admin.services().db;
        let Some(role) = AdminRole::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateAdminRoleResponse::NotFound);
        };

        // `create-user --role` and SSO admin role mappings find it by name.
        if role.builtin && body.name != role.name {
            return Ok(UpdateAdminRoleResponse::Forbidden);
        }

        let mut model: AdminRole::ActiveModel = role.clone().into();
        model.name = Set(body.name.clone());
        model.description = Set(body.description.clone().unwrap_or_default());
        model.targets_create = Set(body.targets_create);
        model.targets_edit = Set(body.targets_edit);
        model.targets_delete = Set(body.targets_delete);
        model.users_create = Set(body.users_create);
        model.users_edit = Set(body.users_edit);
        model.users_delete = Set(body.users_delete);
        model.access_roles_create = Set(body.access_roles_create);
        model.access_roles_edit = Set(body.access_roles_edit);
        model.access_roles_delete = Set(body.access_roles_delete);
        model.access_roles_assign = Set(body.access_roles_assign);
        model.sessions_view = Set(body.sessions_view);
        model.sessions_terminate = Set(body.sessions_terminate);
        model.approve_sessions = Set(body.approve_sessions);
        if let Some(limited_to_targets) = body.approve_sessions_limited_to_targets {
            model.approve_sessions_limited_to_targets = Set(limited_to_targets);
        }
        model.recordings_view = Set(body.recordings_view);
        model.tickets_create = Set(body.tickets_create);
        model.tickets_delete = Set(body.tickets_delete);
        model.config_edit = Set(body.config_edit);
        model.admin_roles_manage = Set(body.admin_roles_manage);
        model.ticket_requests_manage = Set(body.ticket_requests_manage);
        match model.update(db).await {
            Ok(updated) => {
                audit::updated(db, admin.changed_by(), &role, &updated).await;
                Ok(UpdateAdminRoleResponse::Ok(Json(updated.into())))
            }
            Err(err) if is_unique_violation(&err) => Err(WarpgateError::NameTaken),
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/admin-roles/:id",
        method = "delete",
        operation_id = "delete_admin_role"
    )]
    async fn api_delete_admin_role(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<DeleteAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;

        let db = &admin.services().db;
        let Some(role) = AdminRole::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteAdminRoleResponse::NotFound);
        };

        if role.builtin {
            return Ok(DeleteAdminRoleResponse::Forbidden);
        }

        role.clone().delete(db).await?;
        audit::deleted(admin.changed_by(), &role);

        Ok(DeleteAdminRoleResponse::Deleted)
    }

    #[oai(
        path = "/admin-roles/:id/users",
        method = "get",
        operation_id = "get_admin_role_users"
    )]
    async fn api_get_admin_role_users(
        &self,
        admin: AdminContext,
        id: Path<Uuid>,
    ) -> Result<GetAdminRoleUsersResponse, WarpgateError> {
        let db = &admin.services().db;
        let Some((_, users)) = AdminRole::Entity::find_by_id(id.0)
            .find_with_related(User::Entity)
            .all(db)
            .await
            .map(|x| x.into_iter().next())
            .map_err(WarpgateError::from)?
        else {
            return Ok(GetAdminRoleUsersResponse::NotFound);
        };
        let users: Vec<warpgate_common::User> = users
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GetAdminRoleUsersResponse::Ok(Json(users)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use poem::http::{Method, StatusCode};
    use poem::{Endpoint, EndpointExt, Request};
    use poem_openapi::OpenApiService;
    use sea_orm::{Database, DatabaseConnection};
    use serde_json::{Value, json};
    use tokio::sync::Mutex;
    use warpgate_common::{GlobalParams, UserId, WarpgateConfig, WarpgateConfigStore};
    use warpgate_common_http::RequestAuthorization;
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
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

        async fn request(
            &self,
            auth: RequestAuthorization,
            method: Method,
            path: &str,
            body: Value,
            status: StatusCode,
        ) -> Value {
            let app = OpenApiService::new((ListApi, DetailApi), "test", "1")
                .data(self.ctx.to_authenticated(auth));
            let response = app
                .get_response(
                    Request::builder()
                        .method(method)
                        .uri(path.parse().unwrap())
                        .header("Content-Type", "application/json")
                        .header("X-Warpgate-Token", "test")
                        .body(body.to_string()),
                )
                .await;
            let actual_status = response.status();
            let body = response.into_body().into_string().await.unwrap();
            assert_eq!(actual_status, status, "{body}");
            serde_json::from_str(&body).unwrap_or(Value::String(body))
        }

        async fn admin(
            &self,
            method: Method,
            path: &str,
            body: Value,
            status: StatusCode,
        ) -> Value {
            self.request(RequestAuthorization::AdminToken, method, path, body, status)
                .await
        }

        async fn create_role(&self, name: &str, manage: bool) -> Uuid {
            let role = self
                .admin(
                    Method::POST,
                    "/admin-roles",
                    role_payload(name, manage),
                    StatusCode::CREATED,
                )
                .await;
            assert_eq!(role["approve_sessions_limited_to_targets"], false);
            Uuid::parse_str(role["id"].as_str().unwrap()).unwrap()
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
    }

    // The existing role payload has no approval-target fields.
    fn role_payload(name: &str, manage: bool) -> Value {
        json!({
            "name": name,
            "targets_create": false, "targets_edit": false, "targets_delete": false,
            "users_create": false, "users_edit": false, "users_delete": false,
            "access_roles_create": false, "access_roles_edit": false,
            "access_roles_delete": false, "access_roles_assign": false,
            "sessions_view": false, "sessions_terminate": false, "approve_sessions": true,
            "recordings_view": false, "tickets_create": false, "tickets_delete": false,
            "config_edit": false, "admin_roles_manage": manage, "ticket_requests_manage": false,
        })
    }

    #[tokio::test]
    async fn approval_targets_round_trip_and_legacy_update_preserves_scope() {
        let f = Fixture::new().await;
        let role = f.create_role("scoped", false).await;
        let role_path = format!("/admin-roles/{role}");
        let mut payload = role_payload("scoped", false);
        payload["approve_sessions_limited_to_targets"] = json!(true);
        assert_eq!(
            f.admin(Method::PUT, &role_path, payload.clone(), StatusCode::OK)
                .await["approve_sessions_limited_to_targets"],
            true
        );
        payload["name"] = json!("explicit scoped");
        assert_eq!(
            f.admin(Method::POST, "/admin-roles", payload, StatusCode::CREATED)
                .await["approve_sessions_limited_to_targets"],
            true
        );
        let path = format!("/admin-roles/{role}/approval-targets");
        let a = f.target("A").await;
        let b = f.target("B").await;
        let mut notifications = f.ctx.services().cluster.subscribe();
        assert_eq!(
            f.admin(Method::GET, &path, Value::Null, StatusCode::OK)
                .await,
            json!([])
        );

        for mut targets in [vec![a], vec![b, a, b], vec![]] {
            let returned = f
                .admin(Method::PUT, &path, json!(targets), StatusCode::OK)
                .await;
            targets.sort_unstable();
            targets.dedup();
            assert_eq!(returned, json!(targets));
            assert!(matches!(
                notifications.try_recv().unwrap(),
                ClusterNotification::SessionApprovalsChanged
            ));
            assert_eq!(
                f.admin(Method::GET, &path, Value::Null, StatusCode::OK)
                    .await,
                returned
            );
        }
        f.admin(Method::PUT, &path, json!([a]), StatusCode::OK)
            .await;
        f.admin(
            Method::PUT,
            &format!("/admin-roles/{role}"),
            role_payload("renamed", false),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            f.admin(Method::GET, &role_path, Value::Null, StatusCode::OK)
                .await["approve_sessions_limited_to_targets"],
            true
        );
        let roles = f
            .admin(Method::GET, "/admin-roles", Value::Null, StatusCode::OK)
            .await;
        assert_eq!(
            roles
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == role.to_string())
                .unwrap()["approve_sessions_limited_to_targets"],
            true
        );
        assert_eq!(
            f.admin(Method::GET, &path, Value::Null, StatusCode::OK)
                .await,
            json!([a])
        );

        for limited_to_targets in [false, true] {
            let mut payload = role_payload(&format!("explicit {limited_to_targets}"), false);
            payload["approve_sessions_limited_to_targets"] = json!(limited_to_targets);
            assert_eq!(
                f.admin(
                    Method::POST,
                    "/admin-roles",
                    payload.clone(),
                    StatusCode::CREATED,
                )
                .await["approve_sessions_limited_to_targets"],
                limited_to_targets
            );
            payload["name"] = json!(format!("updated {limited_to_targets}"));
            assert_eq!(
                f.admin(Method::PUT, &role_path, payload, StatusCode::OK)
                    .await["approve_sessions_limited_to_targets"],
                limited_to_targets
            );
            assert_eq!(
                f.admin(
                    Method::PUT,
                    &role_path,
                    role_payload("legacy update", false),
                    StatusCode::OK,
                )
                .await["approve_sessions_limited_to_targets"],
                limited_to_targets
            );
            assert_eq!(
                f.admin(Method::GET, &role_path, Value::Null, StatusCode::OK)
                    .await["approve_sessions_limited_to_targets"],
                limited_to_targets
            );
        }
    }

    #[tokio::test]
    async fn invalid_updates_preserve_scope_and_do_not_notify() {
        let f = Fixture::new().await;
        let role = f.create_role("scoped", false).await;
        let path = format!("/admin-roles/{role}/approval-targets");
        let a = f.target("A").await;
        let b = f.target("B").await;
        f.admin(Method::PUT, &path, json!([a]), StatusCode::OK)
            .await;
        let mut notifications = f.ctx.services().cluster.subscribe();
        f.admin(
            Method::PUT,
            &path,
            json!([b, Uuid::new_v4()]),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(
            f.admin(Method::GET, &path, Value::Null, StatusCode::OK)
                .await,
            json!([a])
        );
        let unknown = format!("/admin-roles/{}/approval-targets", Uuid::new_v4());
        f.admin(Method::GET, &unknown, Value::Null, StatusCode::NOT_FOUND)
            .await;
        f.admin(Method::PUT, &unknown, json!([]), StatusCode::NOT_FOUND)
            .await;

        let mut model: AdminRole::ActiveModel = AdminRole::Entity::find_by_id(role)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap()
            .into();
        model.builtin = Set(true);
        model.update(&f.db).await.unwrap();
        for targets in [json!([b]), json!([])] {
            f.admin(Method::PUT, &path, targets, StatusCode::FORBIDDEN)
                .await;
            assert_eq!(
                f.admin(Method::GET, &path, Value::Null, StatusCode::OK)
                    .await,
                json!([a])
            );
        }
        assert!(matches!(
            notifications.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn only_admin_roles_manage_is_required_to_change_scope() {
        let f = Fixture::new().await;
        let role = f.create_role("approver", false).await;
        let auth = f.user_with_role(role).await;
        let path = format!("/admin-roles/{role}/approval-targets");
        let a = f.target("A").await;
        f.request(
            auth.clone(),
            Method::GET,
            &path,
            Value::Null,
            StatusCode::OK,
        )
        .await;
        f.request(
            auth.clone(),
            Method::PUT,
            &path,
            json!([a]),
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(
            f.admin(Method::GET, &path, Value::Null, StatusCode::OK)
                .await,
            json!([])
        );

        // Grant scope management without TargetsEdit or other management permissions.
        f.admin(
            Method::PUT,
            &format!("/admin-roles/{role}"),
            role_payload("approver", true),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            f.request(auth, Method::PUT, &path, json!([a]), StatusCode::OK)
                .await,
            json!([a])
        );
    }
}
