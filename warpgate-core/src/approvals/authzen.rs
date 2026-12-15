use std::time::Duration;

use sea_orm::DatabaseConnection;
use tracing::{info, warn};
use warpgate_common::authzen::{
    AuthorizationDecisionService, AuthzenDecisionRequest, AuthzenEnvConfig, AuthzenEnvConfigError,
    AuthzenEnvKeys, AuthzenTargetVocabulary, runtime_native_approval_ttl,
};
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::{Protocol, TargetId, UserId, UserSessionId};

use super::fresh_protocol_authzen_subject_with_ttl;

const ENDPOINT_ENV: &str = "WARPGATE_AUTHZEN_ENDPOINT";
const BEARER_ENV: &str = "WARPGATE_AUTHZEN_BEARER_TOKEN";
const MODEL_HEADER_ENV: &str = "WARPGATE_AUTHZEN_MODEL_ID_HEADER";
const MODEL_ID_ENV: &str = "WARPGATE_AUTHZEN_MODEL_ID";
const ALLOW_INSECURE_HTTP_ENV: &str = "WARPGATE_AUTHZEN_ALLOW_INSECURE_HTTP";
const REQUIRED_ENV: &str = "WARPGATE_AUTHZEN_REQUIRED";
const ACTION_ENV: &str = "WARPGATE_AUTHZEN_ACTION";
const RESOURCE_TYPE_ENV: &str = "WARPGATE_AUTHZEN_RESOURCE_TYPE";
const APPROVAL_TTL_SECS_ENV: &str = "WARPGATE_AUTHZEN_APPROVAL_TTL_SECS";

const DEFAULT_APPROVAL_TTL_SECS: u64 = 600;
const MIN_APPROVAL_TTL_SECS: u64 = 60;
const MAX_APPROVAL_TTL_SECS: u64 = 3600;

const ENV_KEYS: AuthzenEnvKeys = AuthzenEnvKeys {
    endpoint: ENDPOINT_ENV,
    bearer: BEARER_ENV,
    model_header: MODEL_HEADER_ENV,
    model_id: MODEL_ID_ENV,
    allow_insecure_http: ALLOW_INSECURE_HTTP_ENV,
    required: REQUIRED_ENV,
    search_endpoint: None,
    action: ACTION_ENV,
    resource_type: RESOURCE_TYPE_ENV,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolAuthzenOutcome {
    Disabled,
    Allowed,
    Denied,
}

#[derive(Debug, thiserror::Error)]
enum ApprovalTtlError {
    #[error("invalid AuthZEN environment value")]
    InvalidEnvironment,
    #[error("invalid AuthZEN approval TTL")]
    InvalidApprovalTtl,
}

fn parse_approval_ttl(
    get: impl FnOnce(&str) -> Option<std::ffi::OsString>,
) -> Result<Duration, ApprovalTtlError> {
    let Some(raw) = get(APPROVAL_TTL_SECS_ENV) else {
        return Ok(Duration::from_secs(DEFAULT_APPROVAL_TTL_SECS));
    };
    let s = raw
        .into_string()
        .map_err(|_| ApprovalTtlError::InvalidEnvironment)?;
    let secs = s
        .parse::<u64>()
        .map_err(|_| ApprovalTtlError::InvalidApprovalTtl)?;
    if !(MIN_APPROVAL_TTL_SECS..=MAX_APPROVAL_TTL_SECS).contains(&secs) {
        return Err(ApprovalTtlError::InvalidApprovalTtl);
    }
    Ok(Duration::from_secs(secs))
}

fn load_config() -> Result<Option<AuthzenEnvConfig>, AuthzenEnvConfigError> {
    AuthzenEnvConfig::from_runtime_or_env(&ENV_KEYS, false)
}

/// Resolves the configured native approval TTL (`warpgate.yaml` first, then
/// `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS`, defaulting to 600s). Returns an
/// error on malformed env config so callers fail closed.
pub fn resolve_approval_ttl() -> Result<Duration, &'static str> {
    if let Some(ttl) = runtime_native_approval_ttl() {
        return Ok(ttl);
    }
    parse_approval_ttl(|name| std::env::var_os(name)).map_err(|_| "invalid AuthZEN approval TTL")
}

/// Returns `true` when shared protocol AuthZEN (`warpgate.yaml` or
/// `WARPGATE_AUTHZEN_*`) is enabled, required, or misconfigured (fail-closed).
pub fn protocol_authzen_active() -> bool {
    if let Some(authz) = warpgate_common::authzen::runtime_authorization_config() {
        return authz.mode != warpgate_common::AuthorizationMode::Local;
    }
    !matches!(load_config(), Ok(None)) || parse_approval_ttl(|name| std::env::var_os(name)).is_err()
}

/// Evaluates target admission for native protocols (`Rdp`, `Vnc`, `MySql`,
/// `Postgres`, `Kubernetes`) using the fresh, consumed, target-bound web-approval
/// OIDC projection and the shared `WARPGATE_AUTHZEN_*` PDP configuration.
pub async fn evaluate_protocol_authzen(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target_name: &str,
    target_id: TargetId,
    protocol: Protocol,
    user_id: UserId,
) -> ProtocolAuthzenOutcome {
    let config = match load_config() {
        Ok(None) => return ProtocolAuthzenOutcome::Disabled,
        Ok(Some(config)) => config,
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN configuration error; failing closed");
            audit_protocol_operational(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                "invalid AuthZEN configuration",
            );
            return ProtocolAuthzenOutcome::Denied;
        }
    };
    let approval_ttl = match runtime_native_approval_ttl() {
        Some(ttl) => ttl,
        None => match parse_approval_ttl(|name| std::env::var_os(name)) {
            Ok(ttl) => ttl,
            Err(error) => {
                warn!(%error, %protocol, target = %target_name, "AuthZEN approval TTL error; failing closed");
                audit_protocol_operational(
                    session_id,
                    protocol,
                    user_id,
                    target_id,
                    target_name,
                    "invalid AuthZEN approval TTL",
                );
                return ProtocolAuthzenOutcome::Denied;
            }
        },
    };
    let client = match config.client() {
        Ok(client) => client,
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN client error; failing closed");
            audit_protocol_operational(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                "invalid AuthZEN client configuration",
            );
            return ProtocolAuthzenOutcome::Denied;
        }
    };
    match evaluate_with_service(
        db,
        session_id,
        target_name,
        target_id,
        protocol,
        user_id,
        client.as_ref(),
        config.vocabulary,
        approval_ttl,
    )
    .await
    {
        Ok(allowed) => {
            audit_protocol_decision(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                allowed,
            );
            if allowed {
                ProtocolAuthzenOutcome::Allowed
            } else {
                ProtocolAuthzenOutcome::Denied
            }
        }
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN evaluation failed; failing closed");
            audit_protocol_operational(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                &error,
            );
            ProtocolAuthzenOutcome::Denied
        }
    }
}

fn audit_protocol_decision(
    session_id: UserSessionId,
    protocol: Protocol,
    user_id: UserId,
    target_id: TargetId,
    target_name: &str,
    allowed: bool,
) {
    let related = [user_id];
    info!(
        target: "audit",
        _type = "ProtocolAuthzenDecision1",
        session = %session_id,
        %protocol,
        %user_id,
        target_id = %target_id,
        %target_name,
        related_users = %format_related_ids(&related),
        decision = if allowed { "allowed" } else { "denied" },
        "Protocol AuthZEN admission decision"
    );
}

fn audit_protocol_operational(
    session_id: UserSessionId,
    protocol: Protocol,
    user_id: UserId,
    target_id: TargetId,
    target_name: &str,
    reason: &str,
) {
    let related = [user_id];
    info!(
        target: "audit",
        _type = "ProtocolAuthzenOperationalFailure1",
        session = %session_id,
        %protocol,
        %user_id,
        target_id = %target_id,
        %target_name,
        %reason,
        related_users = %format_related_ids(&related),
        "Protocol AuthZEN operational failure; connection denied"
    );
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_with_service<S: AuthorizationDecisionService>(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target_name: &str,
    target_id: TargetId,
    protocol: Protocol,
    user_id: UserId,
    service: &S,
    vocabulary: AuthzenTargetVocabulary,
    approval_ttl: Duration,
) -> Result<bool, String> {
    let Some(subject) = fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        target_name,
        protocol,
        user_id,
        Some(approval_ttl),
    )
    .await
    .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };

    let allowed = service
        .evaluate(&AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target_id.0,
            protocol,
            vocabulary,
        ))
        .await
        .map_err(|_| "policy evaluation failed".to_owned())?;
    if !allowed {
        return Ok(false);
    }

    let fresh = fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        target_name,
        protocol,
        user_id,
        Some(approval_ttl),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(fresh.is_some_and(|current| current == subject))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use sea_orm::{Database, EntityTrait, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::auth::ApprovalKind;
    use warpgate_common::authzen::AuthzenClientError;
    use warpgate_db_entities::SessionApprovalRequest;

    use super::*;

    struct MockPdp {
        result: Result<bool, AuthzenClientError>,
        seen: Mutex<Vec<AuthzenDecisionRequest>>,
    }

    #[async_trait::async_trait]
    impl AuthorizationDecisionService for MockPdp {
        type Error = AuthzenClientError;

        async fn evaluate(
            &self,
            request: &AuthzenDecisionRequest,
        ) -> Result<bool, AuthzenClientError> {
            self.seen.lock().unwrap().push(request.clone());
            match &self.result {
                Ok(v) => Ok(*v),
                Err(_) => Err(AuthzenClientError::Timeout),
            }
        }
    }

    async fn setup_db() -> DatabaseConnection {
        warpgate_db_entities::Parameters::set_config_migration_values(
            warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        db
    }

    async fn insert_consumed_approval_at(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        user_id: UserId,
        target: &str,
        protocol: Protocol,
        consumed_at: OffsetDateTime,
        oidc_expires_at: OffsetDateTime,
    ) {
        SessionApprovalRequest::Entity::insert(SessionApprovalRequest::ActiveModel {
            session_id: Set(session_id),
            node_id: Set(warpgate_common::NodeId(Uuid::new_v4())),
            kind: Set(ApprovalKind::User),
            target: Set(target.to_owned()),
            user_id: Set(user_id),
            username: Set("alice".into()),
            protocol: Set(protocol.to_string()),
            ticket_id: Set(None),
            status: Set(SessionApprovalRequest::ApprovalRequestStatus::Approved),
            started: Set(consumed_at),
            resolved_at: Set(Some(consumed_at)),
            consumed_at: Set(Some(consumed_at)),
            oidc_issuer: Set(Some("https://idp.example".into())),
            oidc_subject: Set(Some("sub-1".into())),
            oidc_groups: Set(Some(serde_json::json!(["ops"]))),
            oidc_expires_at: Set(Some(oidc_expires_at)),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
    }

    async fn insert_consumed_approval(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        user_id: UserId,
        target: &str,
        protocol: Protocol,
    ) {
        let now = OffsetDateTime::now_utc();
        insert_consumed_approval_at(
            db,
            session_id,
            user_id,
            target,
            protocol,
            now,
            now + Duration::from_secs(300),
        )
        .await;
    }

    #[test]
    fn config_parsing_fails_closed_on_incomplete_or_malformed() {
        assert!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |_| None)
                .unwrap()
                .is_none()
        );
        let req_only = HashMap::from([(REQUIRED_ENV, "true".to_owned())]);
        assert!(AuthzenEnvConfig::parse(&ENV_KEYS, false, |k| req_only.get(k).cloned()).is_err());

        let valid = HashMap::from([
            (
                ENDPOINT_ENV,
                "https://pdp.example/access/v1/evaluation".to_owned(),
            ),
            (BEARER_ENV, "secret".to_owned()),
        ]);
        assert!(
            AuthzenEnvConfig::parse(&ENV_KEYS, false, |k| valid.get(k).cloned())
                .unwrap()
                .is_some()
        );
        assert_eq!(
            parse_approval_ttl(|_| None).unwrap(),
            Duration::from_secs(600)
        );
        assert_eq!(
            parse_approval_ttl(|_| Some("120".into())).unwrap(),
            Duration::from_secs(120)
        );
        for invalid_ttl in ["", "0", "59", "3601", "abc", "-10"] {
            assert!(matches!(
                parse_approval_ttl(|_| Some(invalid_ttl.into())),
                Err(ApprovalTtlError::InvalidApprovalTtl)
            ));
        }
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn evaluates_rdp_postgres_and_kubernetes_with_fresh_approval() {
        let db = setup_db().await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let vocab = AuthzenTargetVocabulary::new("connect", "target").unwrap();

        for protocol in [Protocol::Rdp, Protocol::Postgres, Protocol::Kubernetes] {
            let target_name = format!("target-{protocol}");
            insert_consumed_approval(&db, session_id, user_id, &target_name, protocol).await;

            let allow_pdp = MockPdp {
                result: Ok(true),
                seen: Mutex::new(Vec::new()),
            };
            assert!(
                evaluate_with_service(
                    &db,
                    session_id,
                    &target_name,
                    target_id,
                    protocol,
                    user_id,
                    &allow_pdp,
                    vocab.clone(),
                    Duration::from_secs(600),
                )
                .await
                .unwrap()
            );
            assert_eq!(allow_pdp.seen.lock().unwrap().len(), 1);

            let deny_pdp = MockPdp {
                result: Ok(false),
                seen: Mutex::new(Vec::new()),
            };
            assert!(
                !evaluate_with_service(
                    &db,
                    session_id,
                    &target_name,
                    target_id,
                    protocol,
                    user_id,
                    &deny_pdp,
                    vocab.clone(),
                    Duration::from_secs(600),
                )
                .await
                .unwrap()
            );

            let err_pdp = MockPdp {
                result: Err(AuthzenClientError::Timeout),
                seen: Mutex::new(Vec::new()),
            };
            assert!(
                evaluate_with_service(
                    &db,
                    session_id,
                    &target_name,
                    target_id,
                    protocol,
                    user_id,
                    &err_pdp,
                    vocab.clone(),
                    Duration::from_secs(600),
                )
                .await
                .is_err()
            );
        }

        // Wrong protocol or missing approval must fail closed without calling PDP.
        let uncalled = MockPdp {
            result: Ok(true),
            seen: Mutex::new(Vec::new()),
        };
        assert!(
            !evaluate_with_service(
                &db,
                session_id,
                "target-rdp",
                target_id,
                Protocol::Vnc,
                user_id,
                &uncalled,
                vocab,
                Duration::from_secs(600),
            )
            .await
            .unwrap()
        );
        assert!(uncalled.seen.lock().unwrap().is_empty());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn native_ttl_reuses_recent_approval_with_pdp_reeval_and_enforces_bounds() {
        let db = setup_db().await;
        let first_session = UserSessionId(Uuid::new_v4());
        let second_session = UserSessionId(Uuid::new_v4());
        let user_id = UserId(Uuid::new_v4());
        let other_user = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let vocab = AuthzenTargetVocabulary::new("connect", "target").unwrap();
        let now = OffsetDateTime::now_utc();

        insert_consumed_approval_at(
            &db,
            first_session,
            user_id,
            "pg-prod",
            Protocol::Postgres,
            now - Duration::from_secs(120),
            now + Duration::from_secs(300),
        )
        .await;

        let pdp_allow = MockPdp {
            result: Ok(true),
            seen: Mutex::new(Vec::new()),
        };
        assert!(
            evaluate_with_service(
                &db,
                second_session,
                "pg-prod",
                target_id,
                Protocol::Postgres,
                user_id,
                &pdp_allow,
                vocab.clone(),
                Duration::from_secs(600),
            )
            .await
            .unwrap()
        );
        assert_eq!(pdp_allow.seen.lock().unwrap().len(), 1);

        let pdp_deny = MockPdp {
            result: Ok(false),
            seen: Mutex::new(Vec::new()),
        };
        assert!(
            !evaluate_with_service(
                &db,
                second_session,
                "pg-prod",
                target_id,
                Protocol::Postgres,
                user_id,
                &pdp_deny,
                vocab.clone(),
                Duration::from_secs(600),
            )
            .await
            .unwrap()
        );
        assert_eq!(pdp_deny.seen.lock().unwrap().len(), 1);

        let pdp_uncalled = MockPdp {
            result: Ok(true),
            seen: Mutex::new(Vec::new()),
        };
        assert!(
            !evaluate_with_service(
                &db,
                second_session,
                "pg-prod",
                target_id,
                Protocol::Postgres,
                user_id,
                &pdp_uncalled,
                vocab.clone(),
                Duration::from_secs(60),
            )
            .await
            .unwrap()
        );

        for (u, t, p) in [
            (other_user, "pg-prod", Protocol::Postgres),
            (user_id, "pg-other", Protocol::Postgres),
            (user_id, "pg-prod", Protocol::MySql),
        ] {
            assert!(
                !evaluate_with_service(
                    &db,
                    second_session,
                    t,
                    target_id,
                    p,
                    u,
                    &pdp_uncalled,
                    vocab.clone(),
                    Duration::from_secs(600),
                )
                .await
                .unwrap()
            );
        }

        insert_consumed_approval_at(
            &db,
            first_session,
            user_id,
            "ssh-prod",
            Protocol::Ssh,
            now - Duration::from_secs(30),
            now + Duration::from_secs(300),
        )
        .await;
        assert!(
            evaluate_with_service(
                &db,
                second_session,
                "ssh-prod",
                target_id,
                Protocol::Ssh,
                user_id,
                &pdp_allow,
                vocab.clone(),
                Duration::from_secs(600),
            )
            .await
            .unwrap()
        );
        assert!(
            !evaluate_with_service(
                &db,
                second_session,
                "ssh-prod",
                target_id,
                Protocol::Ssh,
                user_id,
                &pdp_deny,
                vocab.clone(),
                Duration::from_secs(600),
            )
            .await
            .unwrap()
        );

        insert_consumed_approval_at(
            &db,
            first_session,
            user_id,
            "k8s-prod",
            Protocol::Kubernetes,
            now - Duration::from_secs(30),
            now - Duration::from_secs(5),
        )
        .await;
        assert!(
            !evaluate_with_service(
                &db,
                second_session,
                "k8s-prod",
                target_id,
                Protocol::Kubernetes,
                user_id,
                &pdp_uncalled,
                vocab,
                Duration::from_secs(600),
            )
            .await
            .unwrap()
        );
        assert!(pdp_uncalled.seen.lock().unwrap().is_empty());
    }
}
