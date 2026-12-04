use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, ModelTrait, QueryFilter, Set};
use uuid::Uuid;
use warpgate_common::{AdminPermission, AdminRole as AdminRoleConfig, WarpgateError, natural_cmp};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::resources::audit;
use warpgate_db_entities::{AdminRole, User};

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
        let mut roles = AdminRole::Entity::find();

        if let Some(ref search) = *search {
            roles = roles.filter(case_insensitive_search(search, [AdminRole::Column::Name]));
        }

        let mut roles = roles.all(db).await?;
        roles.sort_by(|a, b| natural_cmp(&a.name, &b.name));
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
