use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{IntoResponse, handler};
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::approvals::record_command_decision;
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_db_entities::SessionApprovalRequest::{
    ApprovalRequestStatus, UndecidedApprovalRequestStatus,
};
use warpgate_db_entities::{CommandApprovalRequest as CAR, Node};

use super::AdminContext;
use crate::api::common::require_admin_permission;
use crate::approvals::{acting_approver, check_not_self_approval};

pub struct Api;

#[derive(Object)]
struct CommandApprovalEnvironmentItem {
    name: String,
    value: String,
}

#[derive(Object)]
struct CommandApprovalItem {
    id: Uuid,
    session_id: String,
    address: Option<String>,
    username: String,
    target: String,
    command: String,
    environment: Vec<CommandApprovalEnvironmentItem>,
    started: OffsetDateTime,
}

#[derive(ApiResponse)]
enum ListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<CommandApprovalItem>>),
}

#[derive(ApiResponse)]
enum ActionResponse {
    #[oai(status = 200)]
    Ok,
    #[oai(status = 404)]
    NotFound,
}

/// The command the administrator saw. The decision only lands if it still
/// matches the stored request, so an approval cannot be redirected onto a
/// different command than the one that was displayed.
#[derive(Object)]
struct ResolveCommandRequest {
    command: String,
}

async fn resolve_inner(
    ctx: &AuthenticatedRequestContext,
    id: Uuid,
    command: &str,
    approved: bool,
) -> poem::Result<ActionResponse> {
    let services = ctx.services();
    let Some(row) = CAR::Entity::find_by_id(id)
        .one(&services.db)
        .await
        .map_err(WarpgateError::from)?
        .filter(|row| row.status == ApprovalRequestStatus::Pending)
    else {
        return Ok(ActionResponse::NotFound);
    };

    // A request whose waiting node is gone can never execute; close it
    // instead of letting it be approved into the void.
    if row.node_id != services.cluster.node_id
        && Node::Entity::find_by_id(row.node_id)
            .one(&services.db)
            .await
            .map_err(WarpgateError::from)?
            .is_none()
    {
        CAR::close_request(
            &services.db,
            row.id,
            UndecidedApprovalRequestStatus::Abandoned,
        )
        .await?;
        return Ok(ActionResponse::NotFound);
    }

    check_not_self_approval(ctx, &row.username, approved).await?;

    let decided =
        record_command_decision(&services.db, id, command, approved, acting_approver(ctx)).await?;
    if decided {
        services
            .cluster
            .notify_global(ClusterNotification::CommandApprovalsChanged);
        Ok(ActionResponse::Ok)
    } else {
        Ok(ActionResponse::NotFound)
    }
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/command-approvals",
        method = "get",
        operation_id = "get_command_approvals"
    )]
    async fn api_list(&self, admin: AdminContext) -> poem::Result<ListResponse> {
        admin.require(AdminPermission::ApproveSessions)?;

        let requests = CAR::Entity::find()
            .filter(CAR::Column::Status.eq(ApprovalRequestStatus::Pending))
            .order_by_asc(CAR::Column::Started)
            .all(&admin.services().db)
            .await
            .map_err(WarpgateError::from)?;

        Ok(ListResponse::Ok(Json(
            requests
                .into_iter()
                .map(|r| CommandApprovalItem {
                    id: r.id,
                    session_id: r.session_id.to_string(),
                    address: r.remote_address.clone(),
                    username: r.username.clone(),
                    target: r.target.clone(),
                    command: r.command.clone(),
                    environment: r
                        .environment_pairs()
                        .into_iter()
                        .map(|(name, value)| CommandApprovalEnvironmentItem { name, value })
                        .collect(),
                    started: r.started,
                })
                .collect(),
        )))
    }

    #[oai(
        path = "/command-approvals/:id/approve",
        method = "post",
        operation_id = "approve_command"
    )]
    async fn api_approve(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        body: Json<ResolveCommandRequest>,
    ) -> poem::Result<ActionResponse> {
        admin.require(AdminPermission::ApproveSessions)?;
        resolve_inner(&admin, id, &body.command, true).await
    }

    #[oai(
        path = "/command-approvals/:id/reject",
        method = "post",
        operation_id = "reject_command"
    )]
    async fn api_reject(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        body: Json<ResolveCommandRequest>,
    ) -> poem::Result<ActionResponse> {
        admin.require(AdminPermission::ApproveSessions)?;
        resolve_inner(&admin, id, &body.command, false).await
    }
}

#[handler]
pub async fn api_get_command_approvals_stream(
    ctx: Data<&AuthenticatedRequestContext>,
    ws: WebSocket,
) -> Result<impl IntoResponse, WarpgateError> {
    require_admin_permission(&ctx, Some(AdminPermission::ApproveSessions)).await?;
    Ok(refresh_notification_stream(
        ws,
        ctx.services().cluster.subscribe(),
        |msg| matches!(msg, ClusterNotification::CommandApprovalsChanged).then(String::new),
    ))
}
