use std::collections::HashMap;

use poem::session::Session;
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::EntityTrait;
use serde::Serialize;
use warpgate_common::{Target as TargetConfig, TargetOptions, WarpgateError};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::ConfigProvider;
use warpgate_db_entities::Target::fuzzy_filter_targets;
use warpgate_db_entities::TargetGroup::BootstrapThemeColor;
use warpgate_db_entities::{Target, TargetGroup};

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
        session: &Session,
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

        // Establish the complete locally authorized set before applying the
        // attacker-controlled fuzzy query. Otherwise a query that hides every
        // HTTP target could suppress a required PDP search and reveal whether
        // a matching non-HTTP target exists.
        let mut targets: Vec<&TargetConfig> = all_targets.iter().collect();

        match &ctx.auth {
            RequestAuthorization::Session(SessionAuthorization::Ticket { target_id, .. }) => {
                targets.retain(|t| t.id == *target_id);
            }
            RequestAuthorization::AdminToken => {
                targets.clear();
            }
            auth => {
                if !warpgate_common::authzen::is_external_only_mode() {
                    let authorized_ids = services
                        .config_provider
                        .authorized_target_ids(auth.user_id())
                        .await?;
                    targets.retain(|t| authorized_ids.contains(&t.id));
                }
            }
        }

        // Do not require browser identity or contact the PDP when local
        // authorization left no governed targets (e.g. admin-token or empty
        // lists). Once any governed target is eligible, search failure fails
        // the complete request before anything is exposed.
        if has_governed_target(&targets) {
            let candidates: Vec<warpgate_common::authzen::AuthzenTargetResource> = targets
                .iter()
                .filter_map(|target| {
                    target_protocol(target).map(|protocol| {
                        warpgate_common::authzen::AuthzenTargetResource {
                            target_id: target.id.0,
                            protocol,
                        }
                    })
                })
                .collect();
            let authzen_ids =
                crate::authzen_admission::authorized_target_ids(session, &ctx, &candidates)
                    .await
                    .map_err(|error| WarpgateError::Other(Box::new(error)))?;
            if let Some(authzen_ids) = authzen_ids {
                targets.retain(|target| {
                    !is_governed_target(target) || authzen_ids.contains(&target.id)
                });
            }
        }

        let visible_ids = targets
            .iter()
            .map(|target| target.id)
            .collect::<std::collections::HashSet<_>>();
        let mut targets =
            fuzzy_filter_targets(&all_targets, &groups, search.as_deref().unwrap_or_default());
        targets.retain(|target| visible_ids.contains(&target.id));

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
                }
            })
            .collect();

        Ok(GetTargetsResponse::Ok(Json(result)))
    }
}

fn target_protocol(target: &TargetConfig) -> Option<warpgate_common::Protocol> {
    match &target.options {
        TargetOptions::Http(_) => Some(warpgate_common::Protocol::Http),
        TargetOptions::Ssh(_) => Some(warpgate_common::Protocol::Ssh),
        TargetOptions::MySql(_) => Some(warpgate_common::Protocol::MySql),
        TargetOptions::Postgres(_) => Some(warpgate_common::Protocol::Postgres),
        TargetOptions::Kubernetes(_) => Some(warpgate_common::Protocol::Kubernetes),
        TargetOptions::Vnc(_) => Some(warpgate_common::Protocol::Vnc),
        TargetOptions::Rdp(_) => Some(warpgate_common::Protocol::Rdp),
    }
}

fn is_governed_target(target: &TargetConfig) -> bool {
    target_protocol(target).is_some()
}

fn has_governed_target(targets: &[&TargetConfig]) -> bool {
    targets.iter().any(|target| is_governed_target(target))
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
    use warpgate_common::{
        Target as TargetConfig, TargetHTTPOptions, TargetOptions, TargetSSHOptions,
    };

    use super::{default_http_path, has_governed_target};

    fn target(options: TargetOptions) -> TargetConfig {
        TargetConfig {
            id: Default::default(),
            name: "target".into(),
            description: String::new(),
            allow_roles: vec![],
            options,
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        }
    }

    #[test]
    fn authzen_search_applies_to_all_governed_protocols() {
        let ssh = target(TargetOptions::Ssh(
            serde_json::from_str::<TargetSSHOptions>(r#"{"host":"ssh.example"}"#).unwrap(),
        ));
        let http = target(TargetOptions::Http(
            serde_json::from_str::<TargetHTTPOptions>(r#"{"url":"https://http.example"}"#).unwrap(),
        ));

        assert!(!has_governed_target(&[]));
        assert!(has_governed_target(&[&ssh]));
        assert!(has_governed_target(&[&ssh, &http]));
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
