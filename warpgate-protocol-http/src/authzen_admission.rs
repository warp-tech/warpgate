use std::collections::HashSet;

use poem::session::Session;
use time::OffsetDateTime;
use tracing::info;
use warpgate_common::authzen::{
    AuthorizationDecisionService, AuthzenBatchEvaluationsRequest, AuthzenDecisionRequest,
    AuthzenEnvConfig, AuthzenEnvConfigError, AuthzenEnvKeys, AuthzenResourceSearchRequest,
    AuthzenSubject, AuthzenTargetResource, AuthzenTargetVocabulary,
};
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::{Protocol, Target, TargetId, UserId, UserSessionId};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_sso::VerifiedOidcClaims;

use crate::common::SessionExt;

const ENDPOINT_ENV: &str = "WARPGATE_HTTP_AUTHZEN_ENDPOINT";
const BEARER_ENV: &str = "WARPGATE_HTTP_AUTHZEN_BEARER_TOKEN";
const MODEL_HEADER_ENV: &str = "WARPGATE_HTTP_AUTHZEN_MODEL_ID_HEADER";
const MODEL_ID_ENV: &str = "WARPGATE_HTTP_AUTHZEN_MODEL_ID";
const ALLOW_INSECURE_HTTP_ENV: &str = "WARPGATE_HTTP_AUTHZEN_ALLOW_INSECURE_HTTP";
const REQUIRED_ENV: &str = "WARPGATE_HTTP_AUTHZEN_REQUIRED";
const SEARCH_ENDPOINT_ENV: &str = "WARPGATE_HTTP_AUTHZEN_RESOURCE_SEARCH_ENDPOINT";
const ACTION_ENV: &str = "WARPGATE_HTTP_AUTHZEN_ACTION";
const RESOURCE_TYPE_ENV: &str = "WARPGATE_HTTP_AUTHZEN_RESOURCE_TYPE";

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
    #[error("missing AuthZEN HTTP Resource Search endpoint")]
    MissingSearchEndpoint,
    #[error("AuthZEN HTTP Resource Search failed")]
    SearchFailed,
    #[error("AuthZEN HTTP Resource Search returned an invalid target ID")]
    InvalidSearchTargetId,
    #[error("verified AuthZEN HTTP identity is unavailable")]
    MissingIdentity,
    #[error("verified AuthZEN HTTP identity changed during Resource Search")]
    ChangedIdentity,
}

fn load_config() -> Result<Option<AuthzenEnvConfig>, ConfigError> {
    AuthzenEnvConfig::from_runtime_or_env(&ENV_KEYS, true).map_err(ConfigError::from)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebClientAuthzenOutcome {
    Disabled,
    Allowed,
    Denied,
}

/// Unconfigured HTTP retains its historical behavior. Every configured error,
/// missing verified identity, denial, timeout, and transport error fails closed.
pub async fn allows(session: &Session, ctx: &AuthenticatedRequestContext, target: &Target) -> bool {
    allows_for_protocol(session, ctx, target, Protocol::Http).await
        != WebClientAuthzenOutcome::Denied
}

/// Evaluates an in-browser client target (`ssh`, `rdp`, `vnc`) against the
/// HTTP AuthZEN PDP when configured.
pub async fn allows_web_client(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
) -> WebClientAuthzenOutcome {
    allows_for_protocol(session, ctx, target, protocol).await
}

async fn allows_for_protocol(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
) -> WebClientAuthzenOutcome {
    let config = match load_config() {
        Ok(None) => return WebClientAuthzenOutcome::Disabled,
        Ok(Some(config)) => config,
        Err(error) => {
            audit_operational(ctx, session, target, &error.to_string());
            return WebClientAuthzenOutcome::Denied;
        }
    };
    let client = match config.client() {
        Ok(client) => client,
        Err(error) => {
            audit_operational(ctx, session, target, &error.to_string());
            return WebClientAuthzenOutcome::Denied;
        }
    };
    let result = evaluate(
        session,
        ctx,
        target,
        protocol,
        client.as_ref(),
        config.vocabulary.clone(),
    )
    .await;
    match result {
        Ok(allowed) => {
            audit_decision(ctx, session, target, allowed);
            if allowed {
                WebClientAuthzenOutcome::Allowed
            } else {
                WebClientAuthzenOutcome::Denied
            }
        }
        Err(reason) => {
            audit_operational(ctx, session, target, reason);
            WebClientAuthzenOutcome::Denied
        }
    }
}

async fn evaluate<S: AuthorizationDecisionService>(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
    service: &S,
    vocabulary: AuthzenTargetVocabulary,
) -> Result<bool, &'static str> {
    let Some((user_id, session_id, subject)) = fresh_subject(session, ctx) else {
        return Ok(false);
    };
    let allowed = service
        .evaluate(&AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target.id.0,
            protocol,
            vocabulary,
        ))
        .await
        .map_err(|_| "policy evaluation failed")?;
    if !allowed {
        return Ok(false);
    }

    // Re-check the binding and token expiry at the actual allow point. This
    // also rejects a session projection changed during the PDP round trip.
    Ok(fresh_subject(session, ctx).is_some_and(|fresh| fresh == (user_id, session_id, subject)))
}

/// Return the externally authorized target IDs for the exact browser identity
/// used by HTTP admission. `None` means HTTP AuthZEN is disabled.
pub(crate) async fn authorized_target_ids(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    candidates: &[AuthzenTargetResource],
) -> Result<Option<HashSet<TargetId>>, ConfigError> {
    let config = match load_config() {
        Ok(None) => return Ok(None),
        Ok(Some(config)) => config,
        Err(error) => {
            audit_list_operational(ctx, session, &error.to_string());
            return Err(error);
        }
    };
    let result = search_target_ids(session, ctx, &config, candidates).await;
    if let Err(error) = &result {
        audit_list_operational(ctx, session, &error.to_string());
    }
    result.map(Some)
}

async fn search_target_ids(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    config: &AuthzenEnvConfig,
    candidates: &[AuthzenTargetResource],
) -> Result<HashSet<TargetId>, ConfigError> {
    let binding = fresh_subject(session, ctx).ok_or(ConfigError::MissingIdentity)?;
    let parsed_ids: HashSet<TargetId> = if let Some(endpoint) = config.search_endpoint.clone() {
        let ids = config
            .client()?
            .search_resources(&AuthzenResourceSearchRequest {
                endpoint,
                subject: binding.2.clone(),
                vocabulary: config.vocabulary.clone(),
                page_limit: SEARCH_PAGE_LIMIT,
                max_pages: SEARCH_MAX_PAGES,
                max_results: SEARCH_MAX_RESULTS,
            })
            .await
            .map_err(|_| ConfigError::SearchFailed)?;
        ids.into_iter()
            .map(|id| {
                id.parse::<uuid::Uuid>()
                    .map(TargetId)
                    .map_err(|_| ConfigError::InvalidSearchTargetId)
            })
            .collect::<Result<HashSet<_>, _>>()?
    } else if let Some(endpoint) = config.evaluations_endpoint.clone() {
        let ids = config
            .client()?
            .evaluate_batch(&AuthzenBatchEvaluationsRequest {
                endpoint,
                subject: binding.2.clone(),
                vocabulary: config.vocabulary.clone(),
                resources: candidates.to_vec(),
            })
            .await
            .map_err(|_| ConfigError::SearchFailed)?;
        ids.into_iter().map(TargetId).collect()
    } else {
        return Err(ConfigError::MissingSearchEndpoint);
    };
    if fresh_subject(session, ctx).as_ref() != Some(&binding) {
        return Err(ConfigError::ChangedIdentity);
    }
    Ok(parsed_ids)
}

fn fresh_subject(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
) -> Option<(UserId, UserSessionId, AuthzenSubject)> {
    let user = ctx.auth.as_full_user()?;
    let session_id = session.get_session_id()?;
    let state = session.get_sso_login_state()?;
    let claims = state.claims_for(user.user_id(), session_id)?;
    subject_from_verified_claims(claims).map(|subject| (user.user_id(), session_id, subject))
}

fn subject_from_verified_claims(claims: &VerifiedOidcClaims) -> Option<AuthzenSubject> {
    if claims.expires_at() <= OffsetDateTime::now_utc().unix_timestamp() {
        return None;
    }
    // An absent/malformed configured authorization claim is not equivalent to
    // a verified empty group set and therefore cannot authorize a request.
    let groups = claims.groups()?.to_vec();
    let extra_claims = warpgate_common::authzen::filter_forwarded_claims(
        claims.extra_claims(),
        &warpgate_common::authzen::runtime_forward_claims(),
    );
    Some(AuthzenSubject {
        issuer: claims.issuer().to_owned(),
        sub: claims.subject().to_owned(),
        groups,
        extra_claims,
    })
}

fn audit_identity(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
) -> (Option<UserId>, Option<UserSessionId>, Option<String>) {
    let user = ctx.auth.as_full_user();
    (
        user.as_ref().map(|user| user.user_id()),
        session.get_session_id(),
        user.map(|user| user.username().to_owned()),
    )
}

fn audit_decision(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target: &Target,
    allowed: bool,
) {
    let (user_id, session_id, username) = audit_identity(ctx, session);
    let related = user_id.into_iter().collect::<Vec<_>>();
    info!(target: "audit", _type = "HttpAuthzenDecision1", ?session_id,
        ?user_id, ?username, target_id = %target.id, target_name = %target.name,
        related_users = %format_related_ids(&related),
        decision = if allowed { "allowed" } else { "denied" },
        "HTTP AuthZEN admission decision");
}

fn audit_operational(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target: &Target,
    reason: &str,
) {
    let (user_id, session_id, username) = audit_identity(ctx, session);
    let related = user_id.into_iter().collect::<Vec<_>>();
    info!(target: "audit", _type = "HttpAuthzenOperationalFailure1", ?session_id,
        ?user_id, ?username, target_id = %target.id, target_name = %target.name, %reason,
        related_users = %format_related_ids(&related),
        "HTTP AuthZEN operational failure; request denied");
}

fn audit_list_operational(ctx: &AuthenticatedRequestContext, session: &Session, reason: &str) {
    let (user_id, session_id, username) = audit_identity(ctx, session);
    let related = user_id.into_iter().collect::<Vec<_>>();
    info!(target: "audit", _type = "HttpAuthzenTargetListOperationalFailure1",
        ?session_id, ?user_id, ?username, %reason,
        related_users = %format_related_ids(&related),
        "HTTP AuthZEN target-list search failed; list request denied");
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn claims(value: serde_json::Value) -> VerifiedOidcClaims {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn verified_subject_requires_groups_and_unexpired_verified_claims() {
        let future = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let valid = claims(serde_json::json!({
            "issuer": "https://issuer.example",
            "subject": "subject-42",
            "groups": ["ops"],
            "expires_at": future,
        }));
        assert_eq!(
            subject_from_verified_claims(&valid),
            Some(AuthzenSubject {
                issuer: "https://issuer.example".into(),
                sub: "subject-42".into(),
                groups: vec!["ops".into()],
                extra_claims: Default::default(),
            })
        );

        let missing_groups = claims(serde_json::json!({
            "issuer": "https://issuer.example", "subject": "subject-42",
            "groups": null, "expires_at": future,
        }));
        assert!(subject_from_verified_claims(&missing_groups).is_none());
        let expired = claims(serde_json::json!({
            "issuer": "https://issuer.example", "subject": "subject-42",
            "groups": [], "expires_at": 1,
        }));
        assert!(subject_from_verified_claims(&expired).is_none());
    }

    #[test]
    fn config_is_separate_opt_in_and_malformed_configuration_fails_closed() {
        assert!(
            AuthzenEnvConfig::parse(&ENV_KEYS, true, |_| None)
                .unwrap()
                .is_none()
        );

        let required = HashMap::from([(REQUIRED_ENV, "true".to_owned())]);
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| required.get(name).cloned()),
            Err(AuthzenEnvConfigError::Incomplete)
        ));

        let configured = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
        ]);
        let parsed = AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| configured.get(name).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(parsed.vocabulary.resource_type().as_str(), "target");

        let empty_required = HashMap::from([(REQUIRED_ENV, String::new())]);
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| empty_required.get(name).cloned()),
            Err(AuthzenEnvConfigError::InvalidRequired)
        ));

        let required_without_search = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
            (REQUIRED_ENV, "true".to_owned()),
        ]);
        assert!(matches!(
            AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| required_without_search
                .get(name)
                .cloned()),
            Err(AuthzenEnvConfigError::MissingSearchEndpoint)
        ));

        for invalid in ["1", "TRUE", " true"] {
            let values = HashMap::from([(REQUIRED_ENV, invalid.to_owned())]);
            assert!(matches!(
                AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| values.get(name).cloned()),
                Err(AuthzenEnvConfigError::InvalidRequired)
            ));
        }
    }

    #[test]
    fn evaluation_and_search_share_configured_vocabulary() {
        let values = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
            (
                SEARCH_ENDPOINT_ENV,
                "https://pdp.example/access/v1/search/resource".to_owned(),
            ),
            (ACTION_ENV, "enter".to_owned()),
            (RESOURCE_TYPE_ENV, "gateway_http_target".to_owned()),
        ]);
        let config = AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| values.get(name).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(config.vocabulary.action().as_str(), "enter");
        assert_eq!(
            config.vocabulary.resource_type().as_str(),
            "gateway_http_target"
        );
        assert_eq!(
            config.search_endpoint.as_ref().map(url::Url::as_str),
            Some("https://pdp.example/access/v1/search/resource")
        );
    }

    #[test]
    fn search_endpoint_is_validated_during_configuration() {
        for search in [
            "not a URL",
            "https://other.example/access/v1/search/resource",
            "https://pdp.example/access/v1/search/resource#fragment",
        ] {
            let values = HashMap::from([
                (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
                (BEARER_ENV, "secret".to_owned()),
                (SEARCH_ENDPOINT_ENV, search.to_owned()),
            ]);
            assert!(matches!(
                AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| values.get(name).cloned()),
                Err(AuthzenEnvConfigError::InvalidSearchEndpoint)
            ));
        }
    }

    #[test]
    fn cleartext_pdp_needs_exact_explicit_opt_in() {
        for opt_in in [None, Some("false"), Some("TRUE"), Some("1")] {
            let mut values = HashMap::from([
                (ENDPOINT_ENV, "http://127.0.0.1/evaluation".to_owned()),
                (BEARER_ENV, "secret".to_owned()),
            ]);
            if let Some(value) = opt_in {
                values.insert(ALLOW_INSECURE_HTTP_ENV, value.to_owned());
            }
            assert!(
                AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| values.get(name).cloned()).is_err()
            );
        }
        let values = HashMap::from([
            (ENDPOINT_ENV, "http://127.0.0.1/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
            (ALLOW_INSECURE_HTTP_ENV, "true".to_owned()),
        ]);
        assert!(
            AuthzenEnvConfig::parse(&ENV_KEYS, true, |name| values.get(name).cloned())
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn nonunicode_environment_is_a_configuration_error() {
        use std::os::unix::ffi::OsStringExt;

        assert!(matches!(
            AuthzenEnvConfig::from_os_environment(&ENV_KEYS, true, |name| {
                (name == REQUIRED_ENV).then(|| std::ffi::OsString::from_vec(vec![0xff]))
            }),
            Err(AuthzenEnvConfigError::InvalidEnvironment)
        ));
    }
}
