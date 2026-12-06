use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use tracing::warn;
use warpgate_common::{AdminPermission, TargetGroupId, WarpgateError};
use warpgate_common_http::errors::invalid_field;
use warpgate_core::resources::target_groups::{self as store, TargetGroupDataRequest};
use warpgate_core::resources::{Actor, ResourceError};
use warpgate_db_entities::{Target, TargetGroup, begin_write};

use super::AdminContext;
use super::common::audited;

#[derive(ApiResponse)]
enum GetTargetGroupsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetGroup::Model>>),
}

#[derive(ApiResponse)]
enum CreateTargetGroupResponse {
    #[oai(status = 201)]
    Created(Json<TargetGroup::Model>),

    #[oai(status = 400)]
    BadRequest(Json<String>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/target-groups",
        method = "get",
        operation_id = "list_target_groups"
    )]
    async fn api_list_target_groups(
        &self,
        admin: AdminContext,
    ) -> Result<GetTargetGroupsResponse, WarpgateError> {
        let db = &admin.services().db;
        let groups = TargetGroup::Entity::find()
            .order_by_asc(TargetGroup::Column::Name)
            .all(db)
            .await?;

        Ok(GetTargetGroupsResponse::Ok(Json(groups)))
    }

    #[oai(
        path = "/target-groups",
        method = "post",
        operation_id = "create_target_group"
    )]
    async fn api_create_target_group(
        &self,
        admin: AdminContext,
        body: Json<TargetGroupDataRequest>,
    ) -> Result<CreateTargetGroupResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsCreate)?;

        match store::create(&admin.services().db, Actor::Admin, &body).await {
            Ok(group) => Ok(CreateTargetGroupResponse::Created(Json(
                audited(&admin, group).await,
            ))),
            Err(ResourceError::EmptyName) => Ok(CreateTargetGroupResponse::BadRequest(
                invalid_field("name", "target group name is empty"),
            )),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(ApiResponse)]
enum GetTargetGroupResponse {
    #[oai(status = 200)]
    Ok(Json<TargetGroup::Model>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum UpdateTargetGroupResponse {
    #[oai(status = 200)]
    Ok(Json<TargetGroup::Model>),
    #[oai(status = 400)]
    BadRequest,
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum DeleteTargetGroupResponse {
    #[oai(status = 204)]
    Deleted,

    #[oai(status = 409)]
    Conflict(Json<String>),

    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/target-groups/:id",
        method = "get",
        operation_id = "get_target_group"
    )]
    async fn api_get_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
    ) -> Result<GetTargetGroupResponse, WarpgateError> {
        let db = &admin.services().db;
        let group = TargetGroup::Entity::find_by_id(id.0).one(db).await?;

        match group {
            Some(group) => Ok(GetTargetGroupResponse::Ok(Json(group))),
            None => Ok(GetTargetGroupResponse::NotFound),
        }
    }

    #[oai(
        path = "/target-groups/:id/release",
        method = "post",
        operation_id = "release_target_group"
    )]
    async fn api_release_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
    ) -> Result<GetTargetGroupResponse, WarpgateError> {
        super::gitops::release_managed::<TargetGroup::Entity>(&admin, id.0).await?;
        self.api_get_target_group(admin, id).await
    }

    #[oai(
        path = "/target-groups/:id",
        method = "put",
        operation_id = "update_target_group"
    )]
    async fn api_update_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
        body: Json<TargetGroupDataRequest>,
    ) -> Result<UpdateTargetGroupResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;

        match store::update(&admin.services().db, Actor::Admin, id.0, &body).await {
            Ok(group) => Ok(UpdateTargetGroupResponse::Ok(Json(
                audited(&admin, group).await,
            ))),
            Err(ResourceError::EmptyName) => {
                warn!("Rejecting request: target group name is empty");
                Ok(UpdateTargetGroupResponse::BadRequest)
            }
            Err(ResourceError::NotFound) => Ok(UpdateTargetGroupResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(UpdateTargetGroupResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }

    #[oai(
        path = "/target-groups/:id",
        method = "delete",
        operation_id = "delete_target_group"
    )]
    async fn api_delete_target_group(
        &self,
        admin: AdminContext,
        id: Path<TargetGroupId>,
    ) -> Result<DeleteTargetGroupResponse, WarpgateError> {
        let scope = admin.target_scope(AdminPermission::TargetsDelete).await?;
        let txn = begin_write(&admin.services().db).await?;
        match store::lock_membership(&txn, id.0).await {
            Ok(_) => {}
            Err(ResourceError::NotFound) => return Ok(DeleteTargetGroupResponse::NotFound),
            Err(err) => return Err(err.into()),
        }
        let targets = Target::Entity::find()
            .filter(Target::Column::GroupId.eq(id.0))
            .all(&txn)
            .await?;
        for target in targets {
            scope.require_target(
                target.id,
                WarpgateError::NoAdminPermission(AdminPermission::TargetsDelete),
            )?;
        }

        match store::delete(&txn, Actor::Admin, id.0).await {
            Ok(group) => {
                txn.commit().await?;
                audited(&admin, group).await;
                Ok(DeleteTargetGroupResponse::Deleted)
            }
            Err(ResourceError::NotFound) => Ok(DeleteTargetGroupResponse::NotFound),
            Err(err @ ResourceError::OwnedBy(_)) => {
                Ok(DeleteTargetGroupResponse::Conflict(Json(err.to_string())))
            }
            Err(err) => Err(err.into()),
        }
    }
}
