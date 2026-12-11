use std::collections::HashSet;

use tracing::info;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::authzen::{
    AuthzenBatchEvaluationsRequest, AuthzenDecisionRequest, AuthzenEnvConfig,
    AuthzenEnvConfigError, AuthzenEnvKeys, AuthzenResourceSearchRequest, AuthzenTargetResource,
};
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::{Protocol, TargetId, UserId, UserSessionId};
use warpgate_core::approvals::fresh_protocol_authzen_subject_with_ttl;

const ENDPOINT_ENV: &str = "WARPGATE_SSH_AUTHZEN_ENDPOINT";
const BEARER_ENV: &str = "WARPGATE_SSH_AUTHZEN_BEARER_TOKEN";
const MODEL_HEADER_ENV: &str = "WARPGATE_SSH_AUTHZEN_MODEL_ID_HEADER";
const MODEL_ID_ENV: &str = "WARPGATE_SSH_AUTHZEN_MODEL_ID";
const ALLOW_INSECURE_HTTP_ENV: &str = "WARPGATE_SSH_AUTHZEN_ALLOW_INSECURE_HTTP";
const REQUIRED_ENV: &str = "WARPGATE_SSH_AUTHZEN_REQUIRED";
const SEARCH_ENDPOINT_ENV: &str = "WARPGATE_SSH_AUTHZEN_RESOURCE_SEARCH_ENDPOINT";
const ACTION_ENV: &str = "WARPGATE_SSH_AUTHZEN_ACTION";
const RESOURCE_TYPE_ENV: &str = "WARPGATE_SSH_AUTHZEN_RESOURCE_TYPE";

const ENV_KEYS: AuthzenEnvKeys = AuthzenEnvKeys {
    endpoint: ENDPOINT_ENV,
    bearer: BEARER_ENV,
    model_header: MODEL_HEADER_ENV,
    model_id: MODEL_ID_ENV,
    allow_insecure_http: ALLOW_INSECURE_HTTP_ENV,
    required: REQUIRED_ENV,
    search_endpoint: Some(SEARCH_ENDPOINT_ENV),
    action: ACTION_ENV,
    resource_type: RESOURCE_TYPE_ENV,
};

const SEARCH_PAGE_LIMIT: u64 = 100;
const SEARCH_MAX_PAGES: usize = 10;
const SEARCH_MAX_RESULTS: usize = 1_000;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigError {
    #[error(transparent)]
    Env(#[from] AuthzenEnvConfigError),
    #[error("missing AuthZEN SSH Resource Search endpoint")]
    MissingSearchEndpoint,
    #[error("verified AuthZEN SSH menu identity is unavailable")]
    MissingMenuIdentity,
    #[error("verified AuthZEN SSH menu identity changed during Resource Search")]
    ChangedMenuIdentity,
    #[error("AuthZEN SSH Resource Search failed")]
    SearchFailed,
    #[error("AuthZEN SSH Resource Search returned an invalid target ID")]
    InvalidSearchTargetId,
}

/// Identifies which consumed browser approval an authenticated SSH session may
/// use. Keeping this on the session prevents a menu approval from silently
/// becoming target-bound (or vice versa) later in the connection lifecycle.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionProofKind {
    NamedTarget,
    UntargetedMenu,
}

fn load_config() -> Result<Option<AuthzenEnvConfig>, ConfigError> {
    AuthzenEnvConfig::from_runtime_or_env(&ENV_KEYS, false).map_err(ConfigError::from)
}

/// Search the SSH resources visible to the exact fresh untargeted approval
/// consumed by this user session. `None` means SSH AuthZEN is wholly disabled;
/// once enabled, the menu gets an error (and fails closed) for every unsafe
/// condition.
pub(crate) async fn authorized_menu_target_ids(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    expected_user_id: UserId,
    candidate_ids: &[TargetId],
) -> Result<Option<HashSet<TargetId>>, ConfigError> {
    let Some(config) = load_config()? else {
        return Ok(None);
    };
    search_menu_target_ids_with_candidates(db, session_id, expected_user_id, &config, candidate_ids)
        .await
        .map(Some)
}

#[cfg(test)]
async fn search_menu_target_ids(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    expected_user_id: UserId,
    config: &AuthzenEnvConfig,
) -> Result<HashSet<TargetId>, ConfigError> {
    search_menu_target_ids_with_candidates(db, session_id, expected_user_id, config, &[]).await
}

async fn search_menu_target_ids_with_candidates(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    expected_user_id: UserId,
    config: &AuthzenEnvConfig,
    candidate_ids: &[TargetId],
) -> Result<HashSet<TargetId>, ConfigError> {
    if config.search_endpoint.is_none() && config.evaluations_endpoint.is_none() {
        return Err(ConfigError::MissingSearchEndpoint);
    }
    let approval_ttl = warpgate_core::approvals::authzen::resolve_approval_ttl()
        .map_err(|_| ConfigError::MissingMenuIdentity)?;
    let subject = fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        "",
        Protocol::Ssh,
        expected_user_id,
        Some(approval_ttl),
    )
    .await
    .map_err(|_| ConfigError::MissingMenuIdentity)?
    .ok_or(ConfigError::MissingMenuIdentity)?;
    let parsed_ids: HashSet<TargetId> = if let Some(endpoint) = config.search_endpoint.clone() {
        let ids = config
            .client()?
            .search_resources(&AuthzenResourceSearchRequest {
                endpoint,
                subject: subject.clone(),
                vocabulary: config.vocabulary.clone(),
                page_limit: SEARCH_PAGE_LIMIT,
                max_pages: SEARCH_MAX_PAGES,
                max_results: SEARCH_MAX_RESULTS,
            })
            .await
            .map_err(|_| ConfigError::SearchFailed)?;
        ids.into_iter()
            .map(|id| {
                id.parse::<Uuid>()
                    .map(TargetId)
                    .map_err(|_| ConfigError::InvalidSearchTargetId)
            })
            .collect::<Result<HashSet<_>, _>>()?
    } else if let Some(endpoint) = config.evaluations_endpoint.clone() {
        let resources = candidate_ids
            .iter()
            .map(|id| AuthzenTargetResource {
                target_id: id.0,
                protocol: Protocol::Ssh,
            })
            .collect();
        let ids = config
            .client()?
            .evaluate_batch(&AuthzenBatchEvaluationsRequest {
                endpoint,
                subject: subject.clone(),
                vocabulary: config.vocabulary.clone(),
                resources,
            })
            .await
            .map_err(|_| ConfigError::SearchFailed)?;
        ids.into_iter().map(TargetId).collect()
    } else {
        return Err(ConfigError::MissingSearchEndpoint);
    };

    // Re-read only after every page has arrived, rejecting expiry, row
    // replacement, session/user changes and claim changes during pagination.
    let fresh = fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        "",
        Protocol::Ssh,
        expected_user_id,
        Some(approval_ttl),
    )
    .await
    .map_err(|_| ConfigError::ChangedMenuIdentity)?;
    if fresh.as_ref() != Some(&subject) {
        return Err(ConfigError::ChangedMenuIdentity);
    }
    Ok(parsed_ids)
}

/// `true` means AuthZEN is unconfigured or explicitly allowed the dial.
/// Every configured error and every missing exact verified snapshot fails closed.
pub async fn allows(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    target_id: Uuid,
    target_name: &str,
    user: &AuthStateUserInfo,
) -> bool {
    let outcome = match load_config() {
        Ok(None) => return true,
        Ok(Some(config)) => config,
        Err(error) => {
            audit_operational(session_id, target_id, target_name, user, &error.to_string());
            return false;
        }
    };
    match evaluate_with_config(db, session_id, target_id, target_name, user.id, outcome).await {
        Ok(true) => {
            audit_decision(session_id, target_id, target_name, user, true);
            true
        }
        Ok(false) => {
            audit_decision(session_id, target_id, target_name, user, false);
            false
        }
        Err(reason) => {
            audit_operational(session_id, target_id, target_name, user, reason);
            false
        }
    }
}

/// Evaluate a target selected from the native menu against the same exact
/// untargeted approval snapshot that authorized Resource Search.
pub(crate) async fn allows_menu_selection(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    target_id: Uuid,
    target_name: &str,
    user: &AuthStateUserInfo,
) -> bool {
    let config = match load_config() {
        Ok(None) => return true,
        Ok(Some(config)) => config,
        Err(error) => {
            audit_operational(session_id, target_id, target_name, user, &error.to_string());
            return false;
        }
    };
    let result = evaluate_menu_with_config(db, session_id, target_id, user.id, &config).await;
    match result {
        Ok(allowed) => {
            audit_decision(session_id, target_id, target_name, user, allowed);
            allowed
        }
        Err(reason) => {
            audit_operational(session_id, target_id, target_name, user, reason);
            false
        }
    }
}

/// Whether the menu must apply AuthZEN's additional admission checks.
/// Malformed and required-but-unconfigured settings count as active so callers
/// fail closed; only a wholly disabled configuration preserves legacy flow.
pub(crate) fn menu_admission_checks_required() -> bool {
    !matches!(load_config(), Ok(None))
}

async fn evaluate_menu_with_config(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    target_id: Uuid,
    expected_user_id: UserId,
    config: &AuthzenEnvConfig,
) -> Result<bool, &'static str> {
    let approval_ttl = warpgate_core::approvals::authzen::resolve_approval_ttl()
        .map_err(|_| "invalid AuthZEN approval TTL")?;
    let subject = fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        "",
        Protocol::Ssh,
        expected_user_id,
        Some(approval_ttl),
    )
    .await
    .map_err(|_| "approval snapshot lookup failed")?
    .ok_or("approval snapshot unavailable")?;
    let allowed = config
        .client()
        .map_err(|_| "invalid client configuration")?
        .evaluate(&AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target_id,
            Protocol::Ssh,
            config.vocabulary.clone(),
        ))
        .await
        .map_err(|_| "policy evaluation failed")?;
    if !allowed {
        return Ok(false);
    }
    let fresh = fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        "",
        Protocol::Ssh,
        expected_user_id,
        Some(approval_ttl),
    )
    .await
    .map_err(|_| "approval snapshot recheck failed")?;
    Ok(fresh.as_ref() == Some(&subject))
}

/// Untargeted authentication is supported only with a complete menu-search
/// configuration. The actual proof and search are checked after authentication.
pub fn allows_untargeted_login() -> bool {
    match load_config() {
        Ok(None) => true,
        Ok(Some(config)) => {
            config.search_endpoint.is_some() || config.evaluations_endpoint.is_some()
        }
        Err(_) => false,
    }
}

/// Tickets do not carry the fresh, target-bound browser approval projection
/// required by this POC. This check is intentionally usable before ticket
/// authorization, because that operation consumes one of the ticket's uses.
pub fn allows_ticket_login() -> bool {
    unsupported_path_allowed(load_config())
}

/// Browser SSH uses a separate authentication/session lifecycle and cannot
/// produce the exact consumed SSH approval proof required by this POC. Keep
/// this unsupported path available only when SSH AuthZEN is wholly disabled;
/// partial and malformed configuration must fail closed too.
pub fn allows_browser_clients() -> bool {
    unsupported_path_allowed(load_config())
}

/// Allow Warpgate's short web-approval grace period so repeated SSH
/// connections within `native_approval_ttl_seconds` can reuse the verified
/// OIDC claim snapshot while still re-evaluating the PDP on every dial.
/// Malformed or incomplete configurations fail closed (`false`).
pub fn allows_remembered_web_approval() -> bool {
    load_config().is_ok()
}

fn unsupported_path_allowed(config: Result<Option<AuthzenEnvConfig>, ConfigError>) -> bool {
    matches!(config, Ok(None))
}

async fn evaluate_with_config(
    db: &sea_orm::DatabaseConnection,
    session_id: UserSessionId,
    target_id: Uuid,
    target_name: &str,
    expected_user_id: warpgate_common::UserId,
    config: AuthzenEnvConfig,
) -> Result<bool, &'static str> {
    let client = match config.client() {
        Ok(client) => client,
        Err(_) => return Err("invalid client configuration"),
    };
    let approval_ttl = warpgate_core::approvals::authzen::resolve_approval_ttl()
        .map_err(|_| "invalid AuthZEN approval TTL")?;
    let subject = match fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        target_name,
        Protocol::Ssh,
        expected_user_id,
        Some(approval_ttl),
    )
    .await
    {
        Ok(Some(subject)) => subject,
        Ok(None) => return Ok(false),
        Err(_) => return Err("approval snapshot lookup failed"),
    };
    let allowed = client
        .evaluate(&AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target_id,
            Protocol::Ssh,
            config.vocabulary.clone(),
        ))
        .await
        .map_err(|_| "policy evaluation failed")?;
    if !allowed {
        return Ok(false);
    }

    // The approval TTL may expire while the PDP request is in flight. Read
    // the same immutable approval projection again at the actual allow point.
    match fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        target_name,
        Protocol::Ssh,
        expected_user_id,
        Some(approval_ttl),
    )
    .await
    {
        Ok(Some(fresh_subject)) => Ok(fresh_subject == subject),
        Ok(None) => Ok(false),
        Err(_) => Err("approval snapshot recheck failed"),
    }
}

fn audit_decision(
    session: UserSessionId,
    target_id: Uuid,
    target: &str,
    user: &AuthStateUserInfo,
    allowed: bool,
) {
    info!(target: "audit", _type = "SshAuthzenDecision1", %session,
        user_id = %user.id, username = %user.username, %target_id, target_name = %target,
        related_users = %format_related_ids(&[user.id]),
        decision = if allowed { "allowed" } else { "denied" },
        "SSH AuthZEN admission decision");
}

fn audit_operational(
    session: UserSessionId,
    target_id: Uuid,
    target: &str,
    user: &AuthStateUserInfo,
    reason: &str,
) {
    info!(target: "audit", _type = "SshAuthzenOperationalFailure1", %session,
        user_id = %user.id, username = %user.username, %target_id, target_name = %target, %reason,
        related_users = %format_related_ids(&[user.id]),
        "SSH AuthZEN operational failure; connection denied");
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use time::OffsetDateTime;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;
    use warpgate_common::auth::{ApprovalKind, ApprovalScope};
    use warpgate_common::authzen::AuthzenTargetVocabulary;
    use warpgate_common::{NodeId, Protocol, UserId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::SessionApprovalRequest::{self, ApprovalRequestStatus};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    #[test]
    fn config_parser_defaults_to_deny_http_and_requires_exact_opt_in() {
        let parse = |endpoint: &str, opt_in: Option<&str>| {
            let mut values = HashMap::from([
                (ENDPOINT_ENV, endpoint.to_owned()),
                (BEARER_ENV, "secret".to_owned()),
            ]);
            if let Some(value) = opt_in {
                values.insert(ALLOW_INSECURE_HTTP_ENV, value.to_owned());
            }
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| values.get(name).cloned())
        };

        assert!(matches!(
            parse("http://pdp.example/evaluation", None),
            Err(AuthzenEnvConfigError::InvalidEndpoint)
        ));
        assert!(
            parse("http://pdp.example/evaluation", Some("true"))
                .unwrap()
                .is_some()
        );
        for value in ["", "1", "TRUE", "false", " true"] {
            assert!(matches!(
                parse("http://pdp.example/evaluation", Some(value)),
                Err(AuthzenEnvConfigError::InvalidInsecureHttpOptIn)
            ));
        }
        for endpoint in [
            "https://user:secret@pdp.example/evaluation",
            "https://pdp.example/evaluation#fragment",
        ] {
            assert!(matches!(
                parse(endpoint, None),
                Err(AuthzenEnvConfigError::InvalidEndpoint)
            ));
        }
    }

    #[test]
    fn required_mode_fails_closed_without_configuration_and_unset_is_compatible() {
        assert!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |_| None)
                .unwrap()
                .is_none()
        );

        let required = HashMap::from([(REQUIRED_ENV, "true".to_owned())]);
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| required.get(name).cloned()),
            Err(AuthzenEnvConfigError::Incomplete)
        ));

        let disabled = HashMap::from([(REQUIRED_ENV, "false".to_owned())]);
        assert!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| disabled.get(name).cloned())
                .unwrap()
                .is_none()
        );

        let empty = HashMap::from([(REQUIRED_ENV, String::new())]);
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| empty.get(name).cloned()),
            Err(AuthzenEnvConfigError::InvalidRequired)
        ));

        for invalid in ["1", "TRUE", " true"] {
            let values = HashMap::from([(REQUIRED_ENV, invalid.to_owned())]);
            assert!(matches!(
                AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| values.get(name).cloned()),
                Err(AuthzenEnvConfigError::InvalidRequired)
            ));
        }
    }

    #[test]
    fn menu_search_is_optional_but_must_be_explicit_and_same_origin() {
        let base = HashMap::from([
            (
                ENDPOINT_ENV,
                "https://pdp.example/access/v1/evaluation".to_owned(),
            ),
            (BEARER_ENV, "secret".to_owned()),
        ]);
        let configured = AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| base.get(name).cloned())
            .unwrap()
            .unwrap();
        assert!(configured.search_endpoint.is_none());
        assert_eq!(configured.vocabulary.action().as_str(), "connect");
        assert_eq!(configured.vocabulary.resource_type().as_str(), "target");

        let mut values = base.clone();
        values.insert(
            SEARCH_ENDPOINT_ENV,
            "https://other.example/access/v1/search/resource".to_owned(),
        );
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| values.get(name).cloned()),
            Err(AuthzenEnvConfigError::InvalidSearchEndpoint)
        ));

        values.insert(
            SEARCH_ENDPOINT_ENV,
            "https://pdp.example/access/v1/search/resource".to_owned(),
        );
        values.insert(ACTION_ENV, "dial".to_owned());
        values.insert(RESOURCE_TYPE_ENV, "host".to_owned());
        let configured =
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| values.get(name).cloned())
                .unwrap()
                .unwrap();
        assert_eq!(configured.vocabulary.action().as_str(), "dial");
        assert_eq!(configured.vocabulary.resource_type().as_str(), "host");

        values.insert(ACTION_ENV, " dial".to_owned());
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| values.get(name).cloned()),
            Err(AuthzenEnvConfigError::InvalidVocabulary)
        ));
    }

    #[test]
    fn unsupported_paths_are_denied_for_enabled_required_or_malformed_config() {
        let wrap = |r: Result<Option<AuthzenEnvConfig>, AuthzenEnvConfigError>| {
            r.map_err(ConfigError::from)
        };
        assert!(unsupported_path_allowed(wrap(AuthzenEnvConfig::parse(
            &ENV_KEYS,
            false,
            |_| None
        ))));

        let explicitly_disabled = HashMap::from([(REQUIRED_ENV, "false".to_owned())]);
        assert!(unsupported_path_allowed(wrap(AuthzenEnvConfig::parse(
            &ENV_KEYS,
            false,
            |name| { explicitly_disabled.get(name).cloned() }
        ))));

        let configured = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
        ]);
        assert!(!unsupported_path_allowed(wrap(AuthzenEnvConfig::parse(
            &ENV_KEYS,
            false,
            |name| { configured.get(name).cloned() }
        ))));

        for values in [
            HashMap::from([(REQUIRED_ENV, "true".to_owned())]),
            HashMap::from([(ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned())]),
            HashMap::from([(REQUIRED_ENV, "TRUE".to_owned())]),
        ] {
            assert!(!unsupported_path_allowed(wrap(AuthzenEnvConfig::parse(
                &ENV_KEYS,
                false,
                |name| { values.get(name).cloned() }
            ))));
        }

        // Untargeted login, tickets, and browser SSH deliberately share this
        // same fail-closed configuration gate.
        let required = HashMap::from([(REQUIRED_ENV, "true".to_owned())]);
        assert!(!unsupported_path_allowed(wrap(AuthzenEnvConfig::parse(
            &ENV_KEYS,
            false,
            |name| { required.get(name).cloned() }
        ))));
    }

    #[cfg(unix)]
    #[test]
    fn nonunicode_environment_is_a_configuration_error() {
        use std::os::unix::ffi::OsStringExt;

        assert!(matches!(
            AuthzenEnvConfig::from_os_environment(&ENV_KEYS, false, |name| {
                (name == REQUIRED_ENV).then(|| std::ffi::OsString::from_vec(vec![0xff]))
            }),
            Err(AuthzenEnvConfigError::InvalidEnvironment)
        ));
    }

    async fn admission_fixture() -> (sea_orm::DatabaseConnection, UserSessionId, UserId, Uuid) {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let session_id = UserSessionId(Uuid::new_v4());
        let user_id = UserId(Uuid::new_v4());
        SessionApprovalRequest::ActiveModel {
            session_id: Set(session_id),
            kind: Set(ApprovalKind::User),
            node_id: Set(NodeId(Uuid::new_v4())),
            protocol: Set(Protocol::Ssh.to_string()),
            username: Set("alice".into()),
            user_id: Set(user_id),
            target: Set("prod".into()),
            remote_address: Set(None),
            identification_string: Set(Some("TEST".into())),
            match_digest: Set(None),
            ticket_id: Set(None),
            started: Set(OffsetDateTime::now_utc()),
            status: Set(ApprovalRequestStatus::Approved),
            scope: Set(Some(ApprovalScope::Once)),
            resolved_by_username: Set(Some("alice".into())),
            resolved_by_user_id: Set(None),
            resolved_at: Set(Some(OffsetDateTime::now_utc())),
            consumed_at: Set(Some(OffsetDateTime::now_utc())),
            oidc_issuer: Set(Some("https://issuer.example".into())),
            oidc_subject: Set(Some("issuer-user-42".into())),
            oidc_groups: Set(Some(serde_json::json!(["ops"]))),
            oidc_expires_at: Set(Some(OffsetDateTime::now_utc() + time::Duration::minutes(5))),
        }
        .insert(&db)
        .await
        .unwrap();
        (db, session_id, user_id, Uuid::new_v4())
    }

    async fn mock_pdp() -> (Url, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let count = stream.read(&mut chunk).await.unwrap();
                request.extend_from_slice(&chunk[..count]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + 4 + content_length {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        (
            Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
            task,
        )
    }

    #[tokio::test]
    async fn expired_approval_during_pdp_request_is_not_admitted() {
        changed_approval_during_pdp_request_is_not_admitted(0).await;
    }

    #[tokio::test]
    async fn changed_owner_during_pdp_request_is_not_admitted() {
        changed_approval_during_pdp_request_is_not_admitted(1).await;
    }

    #[tokio::test]
    async fn changed_groups_during_pdp_request_are_not_admitted() {
        changed_approval_during_pdp_request_is_not_admitted(2).await;
    }

    async fn changed_approval_during_pdp_request_is_not_admitted(change: u8) {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let (db, session_id, user_id, target_id) = admission_fixture().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            seen_tx.send(()).unwrap();
            reply_rx.await.unwrap();
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}").await.unwrap();
        });
        let config = AuthzenEnvConfig {
            endpoint: Url::parse(&format!("http://{address}/evaluation")).unwrap(),
            search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: warpgate_common::AuthzenAuthScheme::Bearer,
            bearer: "test".into(),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        };
        let db_for_request = db.clone();
        let request = tokio::spawn(async move {
            evaluate_with_config(
                &db_for_request,
                session_id,
                target_id,
                "prod",
                user_id,
                config,
            )
            .await
        });
        seen_rx.await.unwrap();
        let update = SessionApprovalRequest::Entity::update_many()
            .filter(SessionApprovalRequest::Column::SessionId.eq(session_id));
        let update = if change == 1 {
            update.col_expr(
                SessionApprovalRequest::Column::UserId,
                sea_orm::sea_query::Expr::value(UserId(Uuid::new_v4())),
            )
        } else if change == 2 {
            update.col_expr(
                SessionApprovalRequest::Column::OidcGroups,
                sea_orm::sea_query::Expr::value(serde_json::json!(["lecture"])),
            )
        } else {
            update.col_expr(
                SessionApprovalRequest::Column::OidcExpiresAt,
                sea_orm::sea_query::Expr::value(
                    OffsetDateTime::now_utc() - time::Duration::seconds(1),
                ),
            )
        };
        assert_eq!(update.exec(&db).await.unwrap().rows_affected, 1);
        reply_tx.send(()).unwrap();
        assert!(!request.await.unwrap().unwrap());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn sqlite_approval_and_mock_pdp_admit_only_exact_fresh_target_claims() {
        let (db, session_id, user_id, target_id) = admission_fixture().await;
        let (endpoint, request) = mock_pdp().await;
        let values = HashMap::from([
            (ENDPOINT_ENV, endpoint.to_string()),
            (BEARER_ENV, "secret".to_owned()),
            (ALLOW_INSECURE_HTTP_ENV, "true".to_owned()),
        ]);
        let config = AuthzenEnvConfig::parse(&ENV_KEYS, false, |name| values.get(name).cloned())
            .unwrap()
            .unwrap();
        assert!(
            evaluate_with_config(&db, session_id, target_id, "prod", user_id, config)
                .await
                .unwrap()
        );

        let request = request.await.unwrap();
        let body: serde_json::Value =
            serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            body["subject"]["properties"]["issuer"],
            "https://issuer.example"
        );
        assert_eq!(body["subject"]["id"], "issuer-user-42");
        assert_eq!(body["resource"]["id"], target_id.to_string());

        // A second session for the same user/target within TTL reuses the
        // recent approval's OIDC claims and still re-evaluates the PDP
        // (failing closed when the PDP is unreachable).
        let unreachable = AuthzenEnvConfig {
            endpoint: Url::parse("http://127.0.0.1:1/evaluation").unwrap(),
            search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: warpgate_common::AuthzenAuthScheme::Bearer,
            bearer: "secret".into(),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        };
        assert_eq!(
            evaluate_with_config(
                &db,
                UserSessionId(Uuid::new_v4()),
                target_id,
                "prod",
                user_id,
                unreachable,
            )
            .await,
            Err("policy evaluation failed")
        );
        let unreachable = AuthzenEnvConfig {
            endpoint: Url::parse("http://127.0.0.1:1/evaluation").unwrap(),
            search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: warpgate_common::AuthzenAuthScheme::Bearer,
            bearer: "secret".into(),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        };
        assert!(
            !evaluate_with_config(
                &db,
                session_id,
                target_id,
                "prod",
                UserId(Uuid::new_v4()),
                unreachable,
            )
            .await
            .unwrap()
        );
        let unreachable = AuthzenEnvConfig {
            endpoint: Url::parse("http://127.0.0.1:1/evaluation").unwrap(),
            search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: warpgate_common::AuthzenAuthScheme::Bearer,
            bearer: "secret".into(),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        };
        assert!(
            !evaluate_with_config(&db, session_id, target_id, "", user_id, unreachable)
                .await
                .unwrap()
        );
    }

    async fn menu_fixture() -> (sea_orm::DatabaseConnection, UserSessionId, UserId) {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let (db, session_id, user_id, _) = admission_fixture().await;
        assert_eq!(
            SessionApprovalRequest::Entity::update_many()
                .filter(SessionApprovalRequest::Column::SessionId.eq(session_id))
                .col_expr(
                    SessionApprovalRequest::Column::Target,
                    sea_orm::sea_query::Expr::value(""),
                )
                .exec(&db)
                .await
                .unwrap()
                .rows_affected,
            1
        );
        (db, session_id, user_id)
    }

    fn menu_config(endpoint: Url) -> AuthzenEnvConfig {
        AuthzenEnvConfig {
            endpoint: endpoint.clone(),
            search_endpoint: Some(endpoint),
            evaluations_endpoint: None,
            auth_scheme: warpgate_common::AuthzenAuthScheme::Bearer,
            bearer: "menu-secret".into(),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        }
    }

    async fn search_pdp(responses: Vec<String>) -> (Url, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let count = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..count]);
                    let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|value| value.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if request.len() >= header_end + 4 + length {
                        break;
                    }
                }
                stream.write_all(response.as_bytes()).await.unwrap();
                requests.push(String::from_utf8(request).unwrap());
            }
            requests
        });
        (
            Url::parse(&format!("http://{address}/access/v1/search/resource")).unwrap(),
            task,
        )
    }

    fn json_response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn menu_search_uses_exact_untargeted_user_session_and_all_pages() {
        let (db, session_id, user_id) = menu_fixture().await;
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let (endpoint, requests) = search_pdp(vec![
            json_response(&format!(
                r#"{{"results":[{{"type":"target","id":"{first}"}}],"page":{{"next_token":"next"}}}}"#
            )),
            json_response(&format!(
                r#"{{"results":[{{"type":"target","id":"{second}"}}],"page":{{"next_token":""}}}}"#
            )),
        ])
        .await;
        let ids = search_menu_target_ids(&db, session_id, user_id, &menu_config(endpoint))
            .await
            .unwrap();
        assert_eq!(ids, HashSet::from([TargetId(first), TargetId(second)]));

        let requests = requests.await.unwrap();
        assert_eq!(requests.len(), 2);
        let bodies = requests
            .iter()
            .map(|request| {
                serde_json::from_str::<serde_json::Value>(request.split("\r\n\r\n").nth(1).unwrap())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(bodies[0]["subject"]["id"], "issuer-user-42");
        assert_eq!(
            bodies[0]["subject"]["properties"]["groups"],
            serde_json::json!(["ops"])
        );
        assert_eq!(bodies[1]["page"]["token"], "next");

        let unreachable = menu_config(Url::parse("http://127.0.0.1:1/search").unwrap());
        // A second untargeted SSH session for the same user within TTL reuses
        // the recent approval's OIDC claims and still re-evaluates the PDP
        // (failing closed when the PDP is unreachable).
        assert!(matches!(
            search_menu_target_ids(&db, UserSessionId(Uuid::new_v4()), user_id, &unreachable).await,
            Err(ConfigError::SearchFailed)
        ));
        assert!(matches!(
            search_menu_target_ids(&db, session_id, UserId(Uuid::new_v4()), &unreachable).await,
            Err(ConfigError::MissingMenuIdentity)
        ));
    }

    #[tokio::test]
    async fn menu_search_fails_closed_for_missing_claims_bad_ids_and_search_errors() {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let (db, session_id, user_id) = menu_fixture().await;
        let config_without_search = AuthzenEnvConfig {
            endpoint: Url::parse("http://127.0.0.1:1/evaluation").unwrap(),
            search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: warpgate_common::AuthzenAuthScheme::Bearer,
            bearer: "menu-secret".into(),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        };
        assert!(matches!(
            search_menu_target_ids(&db, session_id, user_id, &config_without_search).await,
            Err(ConfigError::MissingSearchEndpoint)
        ));

        SessionApprovalRequest::Entity::update_many()
            .filter(SessionApprovalRequest::Column::SessionId.eq(session_id))
            .col_expr(
                SessionApprovalRequest::Column::OidcGroups,
                sea_orm::sea_query::Expr::value(Option::<serde_json::Value>::None),
            )
            .exec(&db)
            .await
            .unwrap();
        let unreachable = menu_config(Url::parse("http://127.0.0.1:1/search").unwrap());
        assert!(matches!(
            search_menu_target_ids(&db, session_id, user_id, &unreachable).await,
            Err(ConfigError::MissingMenuIdentity)
        ));

        let (db, session_id, user_id) = menu_fixture().await;
        let (endpoint, server) = search_pdp(vec![json_response(
            r#"{"results":[{"type":"target","id":"not-a-uuid"}]}"#,
        )])
        .await;
        assert!(matches!(
            search_menu_target_ids(&db, session_id, user_id, &menu_config(endpoint)).await,
            Err(ConfigError::InvalidSearchTargetId)
        ));
        server.await.unwrap();

        let (endpoint, server) = search_pdp(vec![
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_owned(),
        ])
        .await;
        assert!(matches!(
            search_menu_target_ids(&db, session_id, user_id, &menu_config(endpoint)).await,
            Err(ConfigError::SearchFailed)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn menu_search_rechecks_identity_after_the_last_page() {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

        let (db, session_id, user_id) = menu_fixture().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let target_id = Uuid::new_v4();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            seen_tx.send(()).unwrap();
            reply_rx.await.unwrap();
            let body = format!(r#"{{"results":[{{"type":"target","id":"{target_id}"}}]}}"#);
            stream
                .write_all(json_response(&body).as_bytes())
                .await
                .unwrap();
        });
        let endpoint = Url::parse(&format!("http://{address}/search")).unwrap();
        let db_for_search = db.clone();
        let search = tokio::spawn(async move {
            search_menu_target_ids(&db_for_search, session_id, user_id, &menu_config(endpoint))
                .await
        });
        seen_rx.await.unwrap();
        SessionApprovalRequest::Entity::update_many()
            .filter(SessionApprovalRequest::Column::SessionId.eq(session_id))
            .col_expr(
                SessionApprovalRequest::Column::OidcGroups,
                sea_orm::sea_query::Expr::value(serde_json::json!(["changed"])),
            )
            .exec(&db)
            .await
            .unwrap();
        reply_tx.send(()).unwrap();
        assert!(matches!(
            search.await.unwrap(),
            Err(ConfigError::ChangedMenuIdentity)
        ));
        server.await.unwrap();
    }
}
