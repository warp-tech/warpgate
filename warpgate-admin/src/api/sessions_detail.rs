use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserSessionId, WarpgateError};
use warpgate_core::{SessionsFilter, UserSessionSnapshot};
use warpgate_db_entities::{Recording, TargetSession, UserSession};

use super::AdminContext;
use super::sessions_list::{Recordings, is_web_sign_in, listed_as_session, user_session_snapshots};

pub struct Api;

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetSessionResponse {
    #[oai(status = 200)]
    Ok(Json<UserSessionSnapshot>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum GetSessionRecordingsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<Recording::Model>>),
}

#[derive(ApiResponse)]
enum CloseSessionResponse {
    #[oai(status = 201)]
    Ok,
    #[oai(status = 404)]
    NotFound,
}

#[OpenApi]
impl Api {
    #[oai(path = "/sessions/:id", method = "get", operation_id = "get_session")]
    async fn api_get_session(
        &self,
        admin: AdminContext,
        id: Path<UserSessionId>,
    ) -> Result<GetSessionResponse, WarpgateError> {
        admin.require(AdminPermission::SessionsView)?;

        let db = &admin.services().db;

        let Some(session) = UserSession::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(GetSessionResponse::NotFound);
        };
        // Every recording of the session, for a viewer allowed to see recordings.
        let recordings = Recordings::for_admin(&admin, None).await;
        let Some(snapshot) = user_session_snapshots(db, vec![session], &recordings)
            .await?
            .into_iter()
            .next()
        else {
            return Ok(GetSessionResponse::NotFound);
        };
        Ok(GetSessionResponse::Ok(Json(snapshot)))
    }

    #[oai(
        path = "/sessions/:id/recordings",
        method = "get",
        operation_id = "get_session_recordings"
    )]
    async fn api_get_session_recordings(
        &self,
        admin: AdminContext,
        id: Path<UserSessionId>,
    ) -> Result<GetSessionRecordingsResponse, WarpgateError> {
        admin.require(AdminPermission::RecordingsView)?;

        let db = &admin.services().db;
        let target_session_ids = TargetSession::Entity::find()
            .select_only()
            .column(TargetSession::Column::Id)
            .filter(TargetSession::Column::UserSessionId.eq(id.0))
            .into_tuple::<Uuid>()
            .all(db)
            .await?;
        let recordings = if target_session_ids.is_empty() {
            vec![]
        } else {
            Recording::Entity::find()
                .order_by_desc(Recording::Column::Started)
                .filter(Recording::Column::SessionId.is_in(target_session_ids))
                .all(db)
                .await?
        };
        Ok(GetSessionRecordingsResponse::Ok(Json(recordings)))
    }

    #[oai(
        path = "/sessions/:id/close",
        method = "post",
        operation_id = "close_session"
    )]
    async fn api_close_session(
        &self,
        admin: AdminContext,
        id: Path<UserSessionId>,
    ) -> poem::Result<CloseSessionResponse> {
        admin.require(AdminPermission::SessionsTerminate)?;

        // A web sign-in with no access open is not a session to terminate.
        let session = UserSession::Entity::find_by_id(id.0)
            .filter(UserSession::Column::Ended.is_null())
            .filter(listed_as_session(true))
            .one(&admin.services().db)
            .await
            .map_err(WarpgateError::from)?;
        let Some(session) = session else {
            return Ok(CloseSessionResponse::NotFound);
        };

        // Terminating a web sign-in's session ends its target access and leaves
        // the user signed in.
        let ids = vec![id.0];
        let scope = if is_web_sign_in(&session.protocol, session.node_id) {
            SessionsFilter::TargetAccess { ids }
        } else {
            SessionsFilter::Sessions { ids }
        };
        admin
            .services()
            .close_sessions(scope)
            .await
            .map_err(poem::error::InternalServerError)?;

        Ok(CloseSessionResponse::Ok)
    }
}
