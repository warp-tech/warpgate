use std::collections::HashMap;
use std::sync::Arc;

use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{IntoResponse, handler};
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{DatabaseConnection, EntityTrait};
use serde::Serialize;
use tokio::sync::Mutex;
use tracing::warn;
use warpgate_common::{Target as TargetConfig, TargetId, TargetOptions, WarpgateError};
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
};
use warpgate_core::ConfigProvider;
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_db_entities::Target::fuzzy_filter_targets;
use warpgate_db_entities::TargetGroup::BootstrapThemeColor;
use warpgate_db_entities::{Target, TargetGroup, TargetSession};

use crate::api::auth_scheme::AuthedSession;

pub struct Api;

#[derive(Debug, Serialize, Clone, Object)]
pub struct GroupInfo {
    pub id: warpgate_common::TargetGroupId,
    pub name: String,
    pub color: Option<BootstrapThemeColor>,
}

#[derive(Debug, Serialize, Clone, Object)]
pub struct TargetSnapshot {
    pub id: warpgate_common::TargetId,
    pub name: String,
    pub description: String,
    pub kind: Target::TargetKind,
    pub external_host: Option<String>,
    /// Initial HTTP path, query and fragment, omitted for the bare root path.
    pub default_http_path: Option<String>,
    pub group: Option<GroupInfo>,
    pub default_database_name: Option<String>,
    /// Sessions currently open through Warpgate, only reported for RDP targets.
    pub active_session_count: Option<i64>,
}

#[derive(ApiResponse)]
enum GetTargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetSnapshot>>),
}

#[OpenApi]
impl Api {
    #[oai(path = "/targets", method = "get", operation_id = "get_targets")]
    async fn api_get_all_targets(
        &self,
        ctx: AuthedSession,
        search: Query<Option<String>>,
    ) -> Result<GetTargetsResponse, WarpgateError> {
        // Fetch target groups for group information
        let services = ctx.services();
        let groups: Vec<TargetGroup::Model> = {
            let db = &services.db;
            TargetGroup::Entity::find().all(db).await
        }?;

        let group_map: HashMap<warpgate_common::TargetGroupId, &TargetGroup::Model> =
            groups.iter().map(|g| (g.id, g)).collect();

        let all_targets: Vec<TargetConfig> = services.config_provider.list_targets().await?;

        let mut targets =
            fuzzy_filter_targets(&all_targets, &groups, search.as_deref().unwrap_or_default());

        retain_authorized_targets(&ctx, &mut targets).await?;
        let active_sessions = count_active_rdp_sessions(&services.db, &targets).await?;

        let result: Vec<TargetSnapshot> = targets
            .into_iter()
            .map(|t| {
                let group = t.group_id.and_then(|group_id| {
                    group_map.get(&group_id).map(|group| GroupInfo {
                        id: group.id,
                        name: group.name.clone(),
                        color: group.color.clone(),
                    })
                });

                TargetSnapshot {
                    id: t.id,
                    name: t.name.clone(),
                    description: t.description.clone(),
                    kind: (&t.options).into(),
                    external_host: t.options.external_host().map(ToString::to_string),
                    default_http_path: match &t.options {
                        TargetOptions::Http(options) => default_http_path(&options.url),
                        _ => None,
                    },
                    default_database_name: t
                        .options
                        .default_database_name()
                        .map(ToString::to_string),
                    group,
                    active_session_count: active_sessions.get(&t.id).copied(),
                }
            })
            .collect();

        Ok(GetTargetsResponse::Ok(Json(result)))
    }
}

async fn retain_authorized_targets(
    ctx: &AuthenticatedRequestContext,
    targets: &mut Vec<&TargetConfig>,
) -> Result<(), WarpgateError> {
    match &ctx.auth {
        RequestAuthorization::Session(SessionAuthorization::Ticket { target_id, .. }) => {
            targets.retain(|t| t.id == *target_id);
        }
        RequestAuthorization::AdminToken => {
            targets.clear();
        }
        auth => {
            let authorized_ids = ctx
                .services()
                .config_provider
                .authorized_target_ids(auth.user_id())
                .await?;
            targets.retain(|t| authorized_ids.contains(&t.id));
        }
    }
    Ok(())
}

/// Has an entry for every RDP target in `targets`, and for no other target
async fn count_active_rdp_sessions(
    db: &DatabaseConnection,
    targets: &[&TargetConfig],
) -> Result<HashMap<TargetId, i64>, WarpgateError> {
    let mut counts: HashMap<_, _> = targets
        .iter()
        .filter(|t| matches!(t.options, TargetOptions::Rdp(_)))
        .map(|t| (t.id, 0))
        .collect();
    if !counts.is_empty() {
        let open = TargetSession::count_open_by_target(db, counts.keys().copied()).await?;
        counts.extend(open);
    }
    Ok(counts)
}

async fn count_visible_rdp_sessions(
    ctx: &AuthenticatedRequestContext,
) -> Result<HashMap<TargetId, i64>, WarpgateError> {
    let all_targets = ctx.services().config_provider.list_targets().await?;
    let mut targets = all_targets.iter().collect();
    retain_authorized_targets(ctx, &mut targets).await?;
    count_active_rdp_sessions(&ctx.services().db, &targets).await
}

/// `SessionsChanged` covers every session in the cluster. Only a change in the
/// counts the user can see is passed on, so as not to reveal other activity
#[handler]
pub async fn api_get_targets_changes_stream(
    ws: WebSocket,
    Data(ctx): Data<&AuthenticatedRequestContext>,
) -> Result<impl IntoResponse, WarpgateError> {
    let ctx = ctx.clone();
    let rx = ctx.services().cluster.subscribe();
    let last_counts = Arc::new(Mutex::new(Some(count_visible_rdp_sessions(&ctx).await?)));

    Ok(refresh_notification_stream(ws, rx, move |msg| {
        let ctx = ctx.clone();
        let last_counts = last_counts.clone();
        async move {
            if !matches!(msg, ClusterNotification::SessionsChanged) {
                return None;
            }
            let counts = count_visible_rdp_sessions(&ctx)
                .await
                .inspect_err(|error| warn!(%error, "Failed to count active RDP sessions"))
                .ok();
            let mut last_counts = last_counts.lock().await;
            if *last_counts == counts {
                return None;
            }
            *last_counts = counts;
            Some(String::new())
        }
    }))
}

fn default_http_path(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    let path = &url[url::Position::BeforePath..url::Position::AfterFragment];
    if path.is_empty() || path == "/" {
        None
    } else {
        Some(path.to_string())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use serde_json::json;
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::{TargetSessionId, UserSessionId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    fn target(kind: &str, options: serde_json::Value) -> TargetConfig {
        serde_json::from_value(json!({
            "id": Uuid::new_v4(),
            "name": kind,
            "description": "",
            "ticket_requests_disabled": false,
            "ticket_require_approval": false,
            "require_approval": false,
            kind: options,
        }))
        .unwrap()
    }

    async fn add_session(db: &DatabaseConnection, target: &TargetConfig, ended: bool) {
        let now = OffsetDateTime::now_utc();
        TargetSession::ActiveModel {
            id: Set(TargetSessionId(Uuid::new_v4())),
            user_session_id: Set(UserSessionId(Uuid::new_v4())),
            target_snapshot: Set("{}".into()),
            target_id: Set(target.id),
            started: Set(now),
            ended: Set(ended.then_some(now)),
            ticket_id: Set(None),
            node_id: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn counts_open_sessions_of_the_given_rdp_targets() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let idle = target("rdp", json!({}));
        let ended = target("rdp", json!({}));
        let one = target("rdp", json!({}));
        let several = target("rdp", json!({}));
        let not_listed = target("rdp", json!({}));
        let http = target("http", json!({ "url": "http://target" }));

        add_session(&db, &ended, true).await;
        add_session(&db, &one, false).await;
        add_session(&db, &one, true).await;
        for _ in 0..3 {
            add_session(&db, &several, false).await;
        }
        add_session(&db, &not_listed, false).await;
        add_session(&db, &http, false).await;

        let counts = count_active_rdp_sessions(&db, &[&idle, &ended, &one, &several, &http])
            .await
            .unwrap();
        assert_eq!(
            counts,
            HashMap::from([(idle.id, 0), (ended.id, 0), (one.id, 1), (several.id, 3)])
        );
    }

    #[test]
    fn extracts_default_http_path() {
        for (url, expected) in [
            ("https://cluster.example.com", None),
            ("https://cluster.example.com/", None),
            ("", None),
            (
                "https://cluster.example.com/prometheus/",
                Some("/prometheus/"),
            ),
            (
                "https://cluster.example.com/prometheus/?view=graph&name=a%2Fb#section",
                Some("/prometheus/?view=graph&name=a%2Fb#section"),
            ),
            (
                "https://cluster.example.com/?view=graph",
                Some("/?view=graph"),
            ),
            ("https://cluster.example.com/#section", Some("/#section")),
        ] {
            assert_eq!(default_http_path(url).as_deref(), expected, "{url}");
        }
    }
}
