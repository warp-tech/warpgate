use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, ExprTrait, QueryFilter, QueryOrder, TransactionSession};
use tracing::warn;
use warpgate_common::{
    AdminPermission, Role as RoleConfig, RoleId, StoredSecrets, Target as TargetConfig,
    TargetGroupId, TargetId, TargetOptions, WarpgateError,
};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::logging::AuditEvent;
use warpgate_core::resources::target_accounts::{attribute_primary, show_primaries};
use warpgate_core::resources::targets::{self as store, TargetDataRequest};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::Target::fuzzy_filter_targets;
use warpgate_db_entities::{KnownHost, Role, Target, TargetGroup, begin_write};

use super::AdminContext;
use super::common::audited;

pub fn maybe_redacted_target(
    admin: &AdminContext,
    model: Target::Model,
) -> Result<TargetConfig, WarpgateError> {
    let mut target: TargetConfig = model.try_into()?;
    if !admin.has_permission(AdminPermission::TargetsEdit) {
        target.redact();
    }
    Ok(target)
}

#[derive(ApiResponse)]
enum GetTargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetConfig>>),
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum CreateTargetResponse {
    #[oai(status = 201)]
    Created(Json<TargetConfig>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(path = "/targets", method = "get", operation_id = "get_targets")]
    async fn api_get_all_targets(
        &self,
        admin: AdminContext,
        search: Query<Option<String>>,
        group_id: Query<Option<TargetGroupId>>,
    ) -> Result<GetTargetsResponse, WarpgateError> {
        let db = &admin.services().db;

        let groups: Vec<TargetGroup::Model> = TargetGroup::Entity::find().all(db).await?;

        let mut targets = Target::Entity::find().order_by_asc(Target::Column::Name);
        if let Some(group_id) = *group_id {
            targets = targets.filter(Target::Column::GroupId.eq(group_id));
        }

        let all_targets = targets.all(db).await.map_err(WarpgateError::from)?;

        let targets =
            fuzzy_filter_targets(&all_targets, &groups, search.as_deref().unwrap_or_default());

        let mut targets = targets
            .into_iter()
            .map(|t| maybe_redacted_target(&admin, t.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        // The primary account in the legacy fields, with no secret, for API clients written
        // before target accounts.
        show_primaries(db, &mut targets).await?;

        Ok(GetTargetsResponse::Ok(Json(targets)))
    }

    #[oai(path = "/targets", method = "post", operation_id = "create_target")]
    async fn api_create_target(
        &self,
        admin: AdminContext,
        body: Json<TargetDataRequest>,
    ) -> Result<CreateTargetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsCreate)?;

        // The target and the primary account its settings may name are written together.
        let db = &admin.services().db;
        let txn = begin_write(db).await.map_err(WarpgateError::from)?;
        let result = store::create(&txn, Actor::Admin, &body).await;
        match result {
            Ok(target) => {
                txn.commit().await.map_err(WarpgateError::from)?;
                let target = audited(&admin, target).await;
                attribute_primary(db, target.id.0, admin.auth.user_id().0)
                    .await
                    .map_err(WarpgateError::from)?;
                let mut target = [maybe_redacted_target(&admin, target)?];
                show_primaries(db, &mut target).await?;
                let [target] = target;
                Ok(CreateTargetResponse::Created(Json(target)))
            }
            Err(ResourceError::EmptyName) => Ok(CreateTargetResponse::BadRequest(invalid_field(
                "name",
                "target name is empty",
            ))),
            // The account its settings named cannot be an account of it (see Accounts).
            Err(ResourceError::Invalid(message)) => {
                Ok(CreateTargetResponse::BadRequest(Json(message.into())))
            }
            Err(err @ ResourceError::InvalidTlsCa(_)) => Ok(CreateTargetResponse::BadRequest(
                invalid_field("options.tls.ca", &err.to_string()),
            )),
            Err(err) => Err(err.into()),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetTargetResponse {
    #[oai(status = 200)]
    Ok(Json<TargetConfig>),
    #[oai(status = 404)]
    NotFound,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum UpdateTargetResponse {
    #[oai(status = 200)]
    Ok(Json<TargetConfig>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteTargetResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 409)]
    Conflict(Json<String>),

    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum TargetKnownSshHostKeysResponse {
    #[oai(status = 200)]
    Found(Json<Vec<KnownHost::Model>>),

    #[oai(status = 400)]
    InvalidType,

    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(path = "/targets/:id", method = "get", operation_id = "get_target")]
    async fn api_get_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<GetTargetResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some(target) = Target::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetTargetResponse::NotFound);
        };

        let mut target = [maybe_redacted_target(&admin, target)?];
        show_primaries(db, &mut target).await?;
        let [target] = target;
        Ok(GetTargetResponse::Ok(Json(target)))
    }

    #[oai(
        path = "/targets/:id/release",
        method = "post",
        operation_id = "release_target"
    )]
    async fn api_release_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<GetTargetResponse, WarpgateError> {
        super::gitops::release_managed::<Target::Entity>(&admin, id.0).await?;
        self.api_get_target(admin, id).await
    }

    #[oai(path = "/targets/:id", method = "put", operation_id = "update_target")]
    async fn api_update_target(
        &self,
        admin: AdminContext,
        body: Json<TargetDataRequest>,
        id: Path<TargetId>,
    ) -> Result<UpdateTargetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;

        let services = admin.services();
        let txn = begin_write(&services.db)
            .await
            .map_err(WarpgateError::from)?;
        let result = store::update(&txn, Actor::Admin, id.0, &body).await;
        let target = match result {
            Ok(target) => {
                txn.commit().await.map_err(WarpgateError::from)?;
                audited(&admin, target).await
            }
            Err(err @ ResourceError::EmptyName) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "name",
                    &err.to_string(),
                )));
            }
            Err(err @ ResourceError::ProtocolChange) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "options",
                    &err.to_string(),
                )));
            }
            Err(err @ ResourceError::InvalidTlsCa(_)) => {
                return Ok(UpdateTargetResponse::BadRequest(invalid_field(
                    "options.tls.ca",
                    &err.to_string(),
                )));
            }
            Err(ResourceError::NotFound) => return Ok(UpdateTargetResponse::NotFound),
            Err(ResourceError::Invalid(message)) => {
                warn!("Rejecting request: {message}");
                return Ok(UpdateTargetResponse::BadRequest(Json(message.into())));
            }
            Err(err @ ResourceError::OwnedBy(_)) => {
                return Ok(UpdateTargetResponse::Conflict(Json(err.to_string())));
            }
            Err(err) => return Err(err.into()),
        };

        warpgate_core::rate_limiting::apply_new_rate_limits(
            &services.rate_limiter_registry,
            &services.state,
        )
        .await?;

        let mut target: [TargetConfig; 1] = [target.try_into().map_err(WarpgateError::from)?];
        show_primaries(&services.db, &mut target).await?;
        let [target] = target;
        Ok(UpdateTargetResponse::Ok(Json(target)))
    }

    #[oai(
        path = "/targets/:id",
        method = "delete",
        operation_id = "delete_target"
    )]
    async fn api_delete_target(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<DeleteTargetResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsDelete)?;

        let services = admin.services();
        match store::delete(&services.db, Actor::Admin, id.0).await {
            Ok((target, admitted)) => {
                audited(&admin, target).await;
                services.close_admitted_sessions(admitted).await?;
                Ok(DeleteTargetResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteTargetResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteTargetResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/targets/:id/known-ssh-host-keys",
        method = "get",
        operation_id = "get_ssh_target_known_ssh_host_keys"
    )]
    async fn get_ssh_target_known_ssh_host_keys(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<TargetKnownSshHostKeysResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;

        let db = &admin.services().db;

        let Some(target) = Target::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(TargetKnownSshHostKeysResponse::NotFound);
        };

        let target: TargetConfig = target.try_into()?;

        let TargetOptions::Ssh(options) = target.options else {
            warn!("Rejecting request: known SSH host keys are only kept for SSH targets");
            return Ok(TargetKnownSshHostKeysResponse::InvalidType);
        };

        let known_hosts = KnownHost::Entity::find()
            .filter(
                KnownHost::Column::Host
                    .eq(&options.host)
                    .and(KnownHost::Column::Port.eq(options.port)),
            )
            .all(db)
            .await?;

        Ok(TargetKnownSshHostKeysResponse::Found(Json(known_hosts)))
    }
}

#[derive(ApiResponse)]
enum GetTargetRolesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<RoleConfig>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AddTargetRoleResponse {
    #[oai(status = 201)]
    Created,
    /// The role already grants the target; or the target has accounts and no primary one to
    /// grant, in which case grant one of its accounts in Access Control, Access groups.
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteTargetRoleResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

pub struct RolesApi;

#[OpenApi]
impl RolesApi {
    #[oai(
        path = "/targets/:id/roles",
        method = "get",
        operation_id = "get_target_roles"
    )]
    async fn api_get_target_roles(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
    ) -> Result<GetTargetRolesResponse, WarpgateError> {
        let db = &admin.services().db;

        let Some((_, roles)) = Target::Entity::find_by_id(*id)
            .find_with_related(Role::Entity)
            .all(db)
            .await
            .map(|x| x.into_iter().next())
            .map_err(WarpgateError::from)?
        else {
            return Ok(GetTargetRolesResponse::NotFound);
        };

        Ok(GetTargetRolesResponse::Ok(Json(
            roles.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/targets/:id/roles/:role_id",
        method = "post",
        operation_id = "add_target_role"
    )]
    async fn api_add_target_role(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
        role_id: Path<RoleId>,
    ) -> Result<AddTargetRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        // Translated into Access Control: the role's access group is granted the target's
        // primary account (or the target, on a protocol without accounts), and the change
        // is audited as any other grant.
        let db = &admin.services().db;
        let txn = begin_write(db).await.map_err(WarpgateError::from)?;
        let result = store::add_role(&txn, Actor::Admin, id.0, role_id.0).await;
        match result {
            Ok(change) => {
                txn.commit().await.map_err(WarpgateError::from)?;
                change.audit(admin.changed_by());
                let group_name = Role::Entity::find_by_id(role_id.0)
                    .one(db)
                    .await
                    .map_err(WarpgateError::from)?
                    .map(|role| role.name)
                    .unwrap_or_default();
                let target_name = Target::Entity::find_by_id(id.0)
                    .one(db)
                    .await
                    .map_err(WarpgateError::from)?
                    .map(|target| target.name)
                    .unwrap_or_default();
                for grant in &change.grants {
                    AuditEvent::AccessGroupGrantChanged {
                        action: "added".into(),
                        group_id: grant.role_id,
                        group_name: group_name.clone(),
                        target_id: grant.target_id,
                        target_name: target_name.clone(),
                        account: if grant.target_account_id.is_some() {
                            "the target's primary account".into()
                        } else {
                            String::new()
                        },
                        account_id: grant.target_account_id,
                        affected_users: "the group's members (legacy role API)".into(),
                        actor_user_id: admin.auth.user_id().0,
                    }
                    .emit();
                }
                Ok(AddTargetRoleResponse::Created)
            }
            Err(
                err @ (ResourceError::RoleAlreadyAssigned
                | ResourceError::NoPrimaryAccount
                | ResourceError::OwnedBy(_)),
            ) => Ok(AddTargetRoleResponse::Conflict(Json(err.to_string()))),
            Err(ResourceError::NotFound) => Ok(AddTargetRoleResponse::NotFound),
            Err(ResourceError::Invalid(message)) => {
                Ok(AddTargetRoleResponse::Conflict(Json(message.into())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/targets/:id/roles/:role_id",
        method = "delete",
        operation_id = "delete_target_role"
    )]
    async fn api_delete_target_role(
        &self,
        admin: AdminContext,
        id: Path<TargetId>,
        role_id: Path<RoleId>,
    ) -> Result<DeleteTargetRoleResponse, WarpgateError> {
        admin.require(AdminPermission::AccessRolesAssign)?;

        let services = admin.services();
        let txn = begin_write(&services.db)
            .await
            .map_err(WarpgateError::from)?;
        let result = store::remove_role(&txn, Actor::Admin, id.0, role_id.0).await;
        match result {
            Ok(change) => {
                txn.commit().await.map_err(WarpgateError::from)?;
                change.audit(admin.changed_by());
                for grant in &change.grants {
                    AuditEvent::AccessGroupGrantChanged {
                        action: "removed".into(),
                        group_id: grant.role_id,
                        group_name: String::new(),
                        target_id: grant.target_id,
                        target_name: String::new(),
                        account: String::new(),
                        account_id: grant.target_account_id,
                        affected_users: "the group's members (legacy role API)".into(),
                        actor_user_id: admin.auth.user_id().0,
                    }
                    .emit();
                }
                // Sessions the group admitted end now rather than at the next sweep.
                services.close_sessions_without_access().await?;
                Ok(DeleteTargetRoleResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteTargetRoleResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteTargetRoleResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }
}
