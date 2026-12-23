use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, QueryFilter, QueryOrder, Set,
};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, AdminRole as AdminRoleConfig, RoleId, User as UserConfig, UserId,
    UserRequireCredentialsPolicy, WarpgateError,
};
use warpgate_common_http::errors::{bad_request, invalid_field};
use warpgate_core::SessionsFilter;
use warpgate_core::logging::{AuditEvent, format_related_ids};
use warpgate_core::resources::audit;
use warpgate_db_entities::{AdminRole, Role, User, UserAdminRoleAssignment, UserRoleAssignment};

use super::{AdminContext, guard_user_mutation};
use crate::api::common::case_insensitive_search;

#[derive(Object)]
struct CreateUserRequest {
    username: String,
    description: Option<String>,
}

#[derive(Object)]
struct UserDataRequest {
    username: String,
    credential_policy: Option<UserRequireCredentialsPolicy>,
    description: Option<String>,
    rate_limit_bytes_per_second: Option<u32>,
    allowed_ip_ranges: Option<Vec<String>>,
}

#[derive(ApiResponse)]
enum GetUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserConfig>>),
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum CreateUserResponse {
    #[oai(status = 201)]
    Created(Json<UserConfig>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(path = "/users", method = "get", operation_id = "get_users")]
    async fn api_get_all_users(
        &self,
        admin: AdminContext,
        search: poem_openapi::param::Query<Option<String>>,
    ) -> Result<GetUsersResponse, WarpgateError> {
        let db = &admin.services().db;

        let mut users = User::Entity::find().order_by_asc(User::Column::Username);

        if let Some(ref search) = *search {
            users = users.filter(case_insensitive_search(search, [User::Column::Username]));
        }

        let users = users.all(db).await.map_err(WarpgateError::from)?;

        let users: Vec<UserConfig> = users
            .into_iter()
            .map(UserConfig::try_from)
            .collect::<Result<Vec<UserConfig>, _>>()?;

        Ok(GetUsersResponse::Ok(Json(users)))
    }

    #[oai(path = "/users", method = "post", operation_id = "create_user")]
    async fn api_create_user(
        &self,
        admin: AdminContext,
        body: Json<CreateUserRequest>,
    ) -> Result<CreateUserResponse, WarpgateError> {
        admin.require(AdminPermission::UsersCreate)?;

        if body.username.is_empty() {
            return Ok(CreateUserResponse::BadRequest(invalid_field(
                "name",
                "username is empty",
            )));
        }

        let db = &admin.services().db;

        // Usernames are matched case-insensitively, so a name differing from an
        // existing one only by case is the same account. Rejected here to give a
        // field-level error rather than a bare unique-constraint failure.
        if username_taken(db, &body.username, None).await? {
            return Ok(CreateUserResponse::BadRequest(invalid_field(
                "username",
                "a user with this username already exists",
            )));
        }

        let values = User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(body.username.clone()),
            credential_policy: Set(serde_json::to_value(
                admin.parameters().await?.default_credential_policy()?,
            )?),
            description: Set(body.description.clone().unwrap_or_default()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        };

        let user = values.insert(db).await.map_err(WarpgateError::from)?;
        on_user_created(db, &user, admin.auth.user_id()).await?;

        Ok(CreateUserResponse::Created(Json(user.try_into()?)))
    }
}

pub(crate) async fn on_user_created(
    db: &sea_orm::DatabaseConnection,
    user: &User::Model,
    actor_user_id: UserId,
) -> Result<(), WarpgateError> {
    let default_roles = Role::Entity::grant_default_roles(db, user.id).await?;

    AuditEvent::UserCreated {
        user_id: user.id,
        username: user.username.clone(),
        actor_user_id,
    }
    .emit();

    for role in default_roles {
        AuditEvent::AccessRoleGranted {
            grantee_id: user.id,
            grantee_username: user.username.clone(),
            role_id: role.id,
            role_name: role.name,
            expires_at: None,
            actor_user_id,
            related_access_roles: format_related_ids(&[role.id]),
        }
        .emit();
    }
    Ok(())
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum GetUserResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum UpdateUserResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

/// Whether another account already uses this username, compared case-insensitively.
/// `excluding` skips one account so a rename can keep — or re-case — its own name.
async fn username_taken(
    db: &sea_orm::DatabaseConnection,
    username: &str,
    excluding: Option<UserId>,
) -> Result<bool, WarpgateError> {
    let mut query = User::Entity::find().filter(User::Entity::username_eq_ci(username));
    if let Some(id) = excluding {
        query = query.filter(User::Column::Id.ne(id));
    }
    Ok(query.one(db).await?.is_some())
}

#[derive(ApiResponse)]
enum DeleteUserResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum SignOutUserResponse {
    #[oai(status = 201)]
    Ok,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum UnlinkUserFromLdapResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),

    #[oai(status = 404)]
    NotFound,

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

#[derive(ApiResponse)]
#[allow(clippy::large_enum_variant)]
enum AutoLinkUserToLdapResponse {
    #[oai(status = 200)]
    Ok(Json<UserConfig>),

    #[oai(status = 404)]
    NotFound,

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

/// How a user is tied to an LDAP server, for screens that may not read the
/// server itself (that needs `config_edit`).
#[derive(Object)]
struct UserLdapLink {
    /// Absent when the user is not linked.
    server_id: Option<Uuid>,
    /// Absent when not linked, or when the linked server no longer exists.
    server_name: Option<String>,
    /// The user's password is checked by binding to the server, and
    /// Warpgate stores none for them.
    password_authentication: bool,
}

#[derive(ApiResponse)]
enum GetUserLdapLinkResponse {
    #[oai(status = 200)]
    Ok(Json<UserLdapLink>),

    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(path = "/users/:id", method = "get", operation_id = "get_user")]
    async fn api_get_user(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetUserResponse::NotFound);
        };

        Ok(GetUserResponse::Ok(Json(user.try_into()?)))
    }

    #[oai(
        path = "/users/:id/ldap-link",
        method = "get",
        operation_id = "get_user_ldap_link"
    )]
    async fn api_get_user_ldap_link(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserLdapLinkResponse, WarpgateError> {
        use warpgate_db_entities::LdapServer;

        // Readable by any admin, as the user itself is.
        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetUserLdapLinkResponse::NotFound);
        };

        let server = match user.ldap_server_id {
            Some(server_id) => LdapServer::Entity::find_by_id(server_id).one(db).await?,
            None => None,
        };

        Ok(GetUserLdapLinkResponse::Ok(Json(UserLdapLink {
            server_id: user.ldap_server_id,
            server_name: server.as_ref().map(|s| s.name.clone()),
            // As `User::Model::ldap_password_server` decides it.
            password_authentication: server.is_some_and(|s| s.authenticate_users),
        })))
    }

    #[oai(
        path = "/users/:id",
        method = "put",
        operation_id = "update_user",
        transform = "guard_user_mutation"
    )]
    async fn api_update_user(
        &self,
        admin: AdminContext,
        body: Json<UserDataRequest>,
        id: Path<UserId>,
    ) -> Result<UpdateUserResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateUserResponse::NotFound);
        };

        if body.username.is_empty() {
            return Ok(UpdateUserResponse::BadRequest(invalid_field(
                "username",
                "username is empty",
            )));
        }

        // Excludes this account, so re-casing or keeping one's own name is fine.
        if username_taken(db, &body.username, Some(user.id)).await? {
            return Ok(UpdateUserResponse::BadRequest(invalid_field(
                "username",
                "another user already has this username",
            )));
        }

        let allowed_ip_ranges = match body.allowed_ip_ranges.clone() {
            Some(ranges) => match User::parse_allowed_ip_ranges(ranges) {
                Ok(ranges) => {
                    serde_json::to_value(ranges.iter().map(ToString::to_string).collect::<Vec<_>>())
                        .map_err(WarpgateError::from)?
                }
                Err(WarpgateError::InvalidNetworkAddress(range)) => {
                    return Ok(UpdateUserResponse::BadRequest(invalid_field(
                        "allowed_ip_ranges",
                        &format!("not a valid IP network: {range}"),
                    )));
                }
                Err(error) => return Err(error),
            },
            None => serde_json::Value::Null,
        };

        let credential_policy =
            serde_json::to_value(body.credential_policy.clone()).map_err(WarpgateError::from)?;

        let mut model: User::ActiveModel = user.clone().into();

        model.username = Set(body.username.clone());
        model.description = Set(body.description.clone().unwrap_or_default());
        model.credential_policy = Set(credential_policy);
        model.rate_limit_bytes_per_second = Set(body.rate_limit_bytes_per_second.map(i64::from));
        model.allowed_ip_ranges = Set(allowed_ip_ranges);
        let updated = model.update(db).await?;
        audit::updated(db, admin.changed_by(), &user, &updated).await;

        warpgate_core::rate_limiting::apply_new_rate_limits(
            &admin.services().rate_limiter_registry,
            &admin.services().state,
        )
        .await?;

        Ok(UpdateUserResponse::Ok(Json(updated.try_into()?)))
    }

    #[oai(
        path = "/users/:id",
        method = "delete",
        operation_id = "delete_user",
        transform = "guard_user_mutation"
    )]
    async fn api_delete_user(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<DeleteUserResponse, WarpgateError> {
        admin.require(AdminPermission::UsersDelete)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteUserResponse::NotFound);
        };

        admin
            .services()
            .close_sessions(SessionsFilter::User { user_id: user.id })
            .await?;

        UserRoleAssignment::Entity::delete_many()
            .filter(UserRoleAssignment::Column::UserId.eq(user.id))
            .exec(db)
            .await?;

        UserAdminRoleAssignment::Entity::delete_many()
            .filter(UserAdminRoleAssignment::Column::UserId.eq(user.id))
            .exec(db)
            .await?;

        AuditEvent::UserDeleted {
            user_id: user.id,
            username: user.username.clone(),
            actor_user_id: admin.auth.user_id(),
        }
        .emit();

        user.delete(db).await?;

        Ok(DeleteUserResponse::Deleted)
    }

    /// Ends every session of the user, their web sign-ins included. Terminating
    /// a session ends access to targets only and leaves them signed in.
    #[oai(
        path = "/users/:id/sign-out",
        method = "post",
        operation_id = "sign_out_user",
        transform = "guard_user_mutation"
    )]
    async fn api_sign_out_user(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<SignOutUserResponse, WarpgateError> {
        admin.require(AdminPermission::SessionsTerminate)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(SignOutUserResponse::NotFound);
        };

        admin
            .services()
            .close_sessions(SessionsFilter::User { user_id: user.id })
            .await?;

        Ok(SignOutUserResponse::Ok)
    }

    #[oai(
        path = "/users/:id/ldap-link/unlink",
        method = "post",
        operation_id = "unlink_user_from_ldap",
        transform = "guard_user_mutation"
    )]
    async fn api_unlink_user_from_ldap(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<UnlinkUserFromLdapResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UnlinkUserFromLdapResponse::NotFound);
        };

        if user.ldap_server_id.is_none() {
            return Ok(UnlinkUserFromLdapResponse::BadRequest(bad_request(
                "User is not linked to LDAP",
            )));
        }

        let mut model: User::ActiveModel = user.into();
        model.ldap_server_id = Set(None);
        model.ldap_object_uuid = Set(None);
        let user = model.update(db).await?;
        audit_ldap_link(&admin, &user);

        Ok(UnlinkUserFromLdapResponse::Ok(Json(user.try_into()?)))
    }

    #[oai(
        path = "/users/:id/ldap-link/auto-link",
        method = "post",
        operation_id = "auto_link_user_to_ldap",
        transform = "guard_user_mutation"
    )]
    async fn api_auto_link_user_to_ldap(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<AutoLinkUserToLdapResponse, WarpgateError> {
        use warpgate_db_entities::LdapServer;

        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(AutoLinkUserToLdapResponse::NotFound);
        };

        if user.ldap_server_id.is_some() {
            return Ok(AutoLinkUserToLdapResponse::BadRequest(bad_request(
                "User is already linked to LDAP",
            )));
        }

        let ldap_servers: Vec<LdapServer::Model> = LdapServer::Entity::find()
            .filter(LdapServer::Column::Enabled.eq(true))
            .all(db)
            .await?;

        if ldap_servers.is_empty() {
            return Ok(AutoLinkUserToLdapResponse::BadRequest(bad_request(
                "No enabled LDAP servers configured",
            )));
        }

        let username = &user.username;
        let mut ldap_server_id = None;
        let mut ldap_object_uuid = None;

        let crypto_level = super::ldap_servers::ldap_crypto_level(&admin).await?;
        for ldap_server in ldap_servers {
            let ldap_config = ldap_server.ldap_config(crypto_level)?;

            match warpgate_ldap::find_user_by_username(&ldap_config, username).await {
                Ok(Some(ldap_user)) => {
                    ldap_server_id = Some(ldap_server.id);
                    ldap_object_uuid = Some(ldap_user.object_uuid);
                    break;
                }
                Ok(None) => (),
                Err(e) => {
                    warn!("Error searching for LDAP user in {}: {e}", ldap_server.name);
                }
            }
        }

        if ldap_server_id.is_none() {
            return Ok(AutoLinkUserToLdapResponse::BadRequest(bad_request(
                format!("No LDAP user found with username: {username}"),
            )));
        }

        let mut model: User::ActiveModel = user.into();
        model.ldap_server_id = Set(ldap_server_id);
        model.ldap_object_uuid = Set(ldap_object_uuid);
        let user = model.update(db).await?;
        audit_ldap_link(&admin, &user);

        Ok(AutoLinkUserToLdapResponse::Ok(Json(user.try_into()?)))
    }
}

fn audit_ldap_link(admin: &AdminContext, user: &User::Model) {
    AuditEvent::UserLdapLinkChanged {
        user_id: user.id,
        username: user.username.clone(),
        ldap_server_id: user.ldap_server_id,
        actor_user_id: admin.auth.user_id(),
    }
    .emit();
}

// ========== User Role Assignment DTOs ==========

/// Response containing user role assignment with expiry info.
#[derive(Object, Clone, Debug)]
struct UserRoleAssignmentResponse {
    /// Role ID
    id: RoleId,
    /// Role name
    name: String,
    /// Role description
    description: String,
    /// When the role was granted
    granted_at: Option<OffsetDateTime>,
    /// When this role assignment expires (null = permanent)
    expires_at: Option<OffsetDateTime>,
    /// Whether this assignment has expired
    is_expired: bool,
    /// Whether this assignment is currently active (not expired, not revoked)
    is_active: bool,
}

/// Request to add a user role with optional expiry
#[derive(Object, Clone, Debug)]
struct AddUserRoleRequest {
    #[oai(default)]
    expires_at: Option<OffsetDateTime>,
}

/// Request to update user role expiry
#[derive(Object, Clone, Debug)]
struct UpdateUserRoleRequest {
    /// The new expiry timestamp, or null to remove expiry (make permanent)
    expires_at: Option<OffsetDateTime>,
}

#[derive(ApiResponse)]
enum GetUserRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<UserRoleAssignmentResponse>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetUserRoleResponse {
    #[oai(status = 200)]
    Ok(Json<UserRoleAssignmentResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AddUserRoleResponse {
    #[oai(status = 201)]
    Created(Json<UserRoleAssignmentResponse>),
    #[oai(status = 409)]
    AlreadyExists,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteUserRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum UpdateUserRoleResponse {
    #[oai(status = 200)]
    Ok(Json<UserRoleAssignmentResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetUserAdminRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AdminRoleConfig>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AddUserAdminRoleResponse {
    #[oai(status = 201)]
    Created,
    #[oai(status = 409)]
    AlreadyExists,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteUserAdminRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

pub struct RolesApi;

fn build_assignment_response(
    assignment: &UserRoleAssignment::Model,
    role: &Role::Model,
) -> UserRoleAssignmentResponse {
    UserRoleAssignmentResponse {
        id: role.id,
        name: role.name.clone(),
        description: role.description.clone(),
        granted_at: assignment.granted_at,
        expires_at: assignment.expires_at,
        is_expired: assignment.expired(),
        is_active: assignment.active(),
    }
}

#[OpenApi]
impl RolesApi {
    /// Get all role assignments for a user with expiry information
    #[oai(
        path = "/users/:id/roles",
        method = "get",
        operation_id = "get_user_roles"
    )]
    async fn api_get_user_roles(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserRolesResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(_user) = User::Entity::find_by_id(*id).one(db).await? else {
            return Ok(GetUserRolesResponse::NotFound);
        };

        let assignments = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(*id))
            .all(db)
            .await?;

        let mut results = Vec::new();
        for assignment in assignments {
            let Some(role) = Role::Entity::find_by_id(assignment.role_id).one(db).await? else {
                continue;
            };
            results.push(build_assignment_response(&assignment, &role));
        }

        Ok(GetUserRolesResponse::Ok(Json(results)))
    }

    /// Get a single user role assignment with details
    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "get",
        operation_id = "get_user_role"
    )]
    async fn api_get_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
    ) -> Result<GetUserRoleResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(assignment) = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(id.0))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id.0))
            .one(db)
            .await?
        else {
            return Ok(GetUserRoleResponse::NotFound);
        };

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(GetUserRoleResponse::NotFound);
        };

        Ok(GetUserRoleResponse::Ok(Json(build_assignment_response(
            &assignment,
            &role,
        ))))
    }

    /// Add a role to a user with optional expiry
    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "post",
        operation_id = "add_user_role",
        transform = "guard_user_mutation"
    )]
    async fn api_add_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
        body: Json<Option<AddUserRoleRequest>>,
    ) -> Result<AddUserRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let db = &admin.services().db;
        let expires_at = body.0.and_then(|b| b.expires_at);

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(AddUserRoleResponse::NotFound);
        };

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(AddUserRoleResponse::AlreadyExists);
        };

        let assignment =
            UserRoleAssignment::Entity::idempotent_grant(db, id.0, role_id.0, expires_at).await?;

        AuditEvent::AccessRoleGranted {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            role_id: role.id,
            role_name: role.name.clone(),
            // The stored expiry. A re-grant of an active assignment keeps the old one
            expires_at: assignment.expires_at,
            actor_user_id: admin.auth.user_id(),
            related_access_roles: format_related_ids(&[role.id]),
        }
        .emit();

        Ok(AddUserRoleResponse::Created(Json(
            build_assignment_response(&assignment, &role),
        )))
    }

    /// Remove a role from a user (soft delete - sets revoked_at)
    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "delete",
        operation_id = "delete_user_role",
        transform = "guard_user_mutation"
    )]
    async fn api_delete_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
    ) -> Result<DeleteUserRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let db = &admin.services().db;

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteUserRoleResponse::NotFound);
        };

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(DeleteUserRoleResponse::NotFound);
        };

        let Some(model) = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(id.0))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id.0))
            .one(db)
            .await?
        else {
            return Ok(DeleteUserRoleResponse::NotFound);
        };

        // Soft delete - set revoked_at
        let now = OffsetDateTime::now_utc();
        let mut model: UserRoleAssignment::ActiveModel = model.into();
        model.revoked_at = Set(Some(now));
        model.update(db).await?;

        AuditEvent::AccessRoleRevoked {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            role_id: role.id,
            role_name: role.name.clone(),
            actor_user_id: admin.auth.user_id(),
            related_access_roles: format_related_ids(&[role.id]),
        }
        .emit();

        // Sessions this role admitted end now rather than at the next sweep.
        admin.services().close_sessions_without_access().await?;

        Ok(DeleteUserRoleResponse::Deleted)
    }

    #[oai(
        path = "/users/:id/roles/:role_id",
        method = "put",
        operation_id = "update_user_role",
        transform = "guard_user_mutation"
    )]
    async fn api_update_user_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<RoleId>,
        body: Json<UpdateUserRoleRequest>,
    ) -> Result<UpdateUserRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let db = &admin.services().db;

        let Some(role) = Role::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(UpdateUserRoleResponse::NotFound);
        };

        let Some(assignment) = UserRoleAssignment::Entity::find()
            .filter(UserRoleAssignment::Column::UserId.eq(id.0))
            .filter(UserRoleAssignment::Column::RoleId.eq(role_id.0))
            .one(db)
            .await?
        else {
            return Ok(UpdateUserRoleResponse::NotFound);
        };

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateUserRoleResponse::NotFound);
        };

        let revocation_cleared = assignment.revoked_at.is_some();
        let mut model: UserRoleAssignment::ActiveModel = assignment.into();
        model.expires_at = Set(body.expires_at);
        // If renewing an expired role, clear revoked_at
        model.revoked_at = Set(None);
        let updated = model.update(db).await?;

        AuditEvent::AccessRoleExpiryChanged {
            grantee_id: grantee.id,
            grantee_username: grantee.username,
            role_id: role.id,
            role_name: role.name.clone(),
            expires_at: updated.expires_at,
            revocation_cleared,
            actor_user_id: admin.auth.user_id(),
        }
        .emit();

        Ok(UpdateUserRoleResponse::Ok(Json(build_assignment_response(
            &updated, &role,
        ))))
    }

    #[oai(
        path = "/users/:id/admin-roles",
        method = "get",
        operation_id = "get_user_admin_roles"
    )]
    async fn api_get_user_admin_roles(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
    ) -> Result<GetUserAdminRolesResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some((_, roles)) = User::Entity::find_by_id(*id)
            .find_with_related(AdminRole::Entity)
            .all(db)
            .await
            .map(|x| x.into_iter().next())
            .map_err(WarpgateError::from)?
        else {
            return Ok(GetUserAdminRolesResponse::NotFound);
        };

        Ok(GetUserAdminRolesResponse::Ok(Json(
            roles.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/users/:id/admin-roles/:role_id",
        method = "post",
        operation_id = "add_user_admin_role",
        transform = "guard_user_mutation"
    )]
    async fn api_add_user_admin_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<Uuid>,
    ) -> Result<AddUserAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;

        let db = &admin.services().db;

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(AddUserAdminRoleResponse::NotFound);
        };

        let Some(role) = AdminRole::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(AddUserAdminRoleResponse::NotFound);
        };

        if !warpgate_db_entities::UserAdminRoleAssignment::Entity::find()
            .filter(warpgate_db_entities::UserAdminRoleAssignment::Column::UserId.eq(id.0))
            .filter(
                warpgate_db_entities::UserAdminRoleAssignment::Column::AdminRoleId.eq(role_id.0),
            )
            .all(db)
            .await
            .map_err(WarpgateError::from)?
            .is_empty()
        {
            return Ok(AddUserAdminRoleResponse::AlreadyExists);
        }

        let values = warpgate_db_entities::UserAdminRoleAssignment::ActiveModel {
            user_id: Set(id.0),
            admin_role_id: Set(role_id.0),
        };

        values.insert(db).await.map_err(WarpgateError::from)?;

        AuditEvent::AdminRoleGranted {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            admin_role_id: role.id,
            admin_role_name: role.name.clone(),
            actor_user_id: admin.auth.user_id(),
            related_admin_roles: format_related_ids(&[role.id]),
        }
        .emit();

        Ok(AddUserAdminRoleResponse::Created)
    }

    #[oai(
        path = "/users/:id/admin-roles/:role_id",
        method = "delete",
        operation_id = "delete_user_admin_role",
        transform = "guard_user_mutation"
    )]
    async fn api_delete_user_admin_role(
        &self,
        admin: AdminContext,
        id: Path<UserId>,
        role_id: Path<Uuid>,
    ) -> Result<DeleteUserAdminRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AdminRolesManage)?;

        let db = &admin.services().db;

        let Some(grantee) = User::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(DeleteUserAdminRoleResponse::NotFound);
        };

        let Some(role) = AdminRole::Entity::find_by_id(role_id.0).one(db).await? else {
            return Ok(DeleteUserAdminRoleResponse::NotFound);
        };

        let Some(model) = warpgate_db_entities::UserAdminRoleAssignment::Entity::find()
            .filter(warpgate_db_entities::UserAdminRoleAssignment::Column::UserId.eq(id.0))
            .filter(
                warpgate_db_entities::UserAdminRoleAssignment::Column::AdminRoleId.eq(role_id.0),
            )
            .one(db)
            .await
            .map_err(WarpgateError::from)?
        else {
            return Ok(DeleteUserAdminRoleResponse::NotFound);
        };

        model.delete(db).await.map_err(WarpgateError::from)?;

        AuditEvent::AdminRoleRevoked {
            grantee_id: grantee.id,
            grantee_username: grantee.username.clone(),
            admin_role_id: role.id,
            admin_role_name: role.name.clone(),
            actor_user_id: admin.auth.user_id(),
            related_admin_roles: format_related_ids(&[role.id]),
        }
        .emit();

        Ok(DeleteUserAdminRoleResponse::Deleted)
    }
}
