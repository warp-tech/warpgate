//! A small, policy-agnostic client for the AuthZEN Evaluation API.
//!
//! It does not decide where in an authorization flow an evaluation should be
//! made. Callers provide a typed target and protocol; the private wire
//! projection preserves the existing per-protocol policy resource names.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::Protocol;

/// Environment variable enabling the fail-closed guard for protocols not yet
/// covered by an AuthZEN admission gate (browser desktop, native desktop,
/// MySQL/PostgreSQL, Kubernetes, and browser SSH).
pub const AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV: &str = "WARPGATE_AUTHZEN_DENY_UNCOVERED_PROTOCOLS";

/// Returns `true` when `authorization.mode: external` is active in
/// `warpgate.yaml` (AuthZEN is the sole authority for target access; local
/// `target_roles` are bypassed while bastion `admin_roles` remain local).
pub fn is_external_only_mode() -> bool {
    runtime_authorization_config()
        .is_some_and(|authz| authz.mode == crate::config::AuthorizationMode::External)
}

/// Returns `true` when uncovered protocols must fail closed rather than falling
/// back to local-only RBAC. Checks runtime `warpgate.yaml` `authorization`
/// config first when present, then `WARPGATE_AUTHZEN_DENY_UNCOVERED_PROTOCOLS`.
pub fn deny_uncovered_protocols() -> bool {
    if let Some(authz) = runtime_authorization_config() {
        return match authz.mode {
            crate::config::AuthorizationMode::Local => false,
            crate::config::AuthorizationMode::Hybrid => authz
                .authzen
                .as_ref()
                .is_none_or(|c| c.deny_uncovered_protocols),
            crate::config::AuthorizationMode::External => true,
        };
    }
    deny_uncovered_protocols_from(|name| std::env::var_os(name))
}

pub fn deny_uncovered_protocols_from(get: impl FnOnce(&str) -> Option<std::ffi::OsString>) -> bool {
    match get(AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV) {
        None => false,
        Some(value) => match value.to_str() {
            Some("false") => false,
            Some("true") | Some(_) | None => true,
        },
    }
}

/// Network deadlines applied by [`AuthzenClient`].
#[derive(Clone, Copy, Debug)]
pub struct AuthzenTimeouts {
    /// Maximum time allowed for the complete evaluation request.
    pub request: Duration,
    /// Maximum time allowed to establish a connection.
    pub connect: Duration,
}

/// A verified identity to present to the policy decision point.
///
/// The caller remains responsible for verifying these claims before constructing
/// this value. The client transmits them without deriving or modifying them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenSubject {
    pub issuer: String,
    pub sub: String,
    pub groups: Vec<String>,
    /// Additional allowlisted verified ID-token claims flattened into
    /// `subject.properties` (never overriding `issuer` or `groups`).
    pub extra_claims: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Reserved claim names that cannot be forwarded via `forward_claims`.
pub const RESERVED_AUTHZEN_SUBJECT_CLAIMS: &[&str] = &[
    "issuer",
    "groups",
    "id",
    "type",
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "at_hash",
    "c_hash",
    "s_hash",
    "jti",
    "sid",
    "auth_time",
    "azp",
];

/// Maximum number of additional claims allowed in `authorization.authzen.forward_claims`.
pub const MAX_FORWARDED_CLAIMS: usize = 16;

/// Returns the configured `authorization.authzen.forward_claims` allowlist from
/// runtime `warpgate.yaml` (empty when unset or in `local` mode).
pub fn runtime_forward_claims() -> Vec<crate::config::AuthzenForwardClaim> {
    let Some(authz) = runtime_authorization_config() else {
        return Vec::new();
    };
    if authz.mode == crate::config::AuthorizationMode::Local {
        return Vec::new();
    }
    authz
        .authzen
        .map(|cfg| cfg.forward_claims)
        .unwrap_or_default()
}

/// Filter verified extra OIDC claims through an explicit allowlist, dropping
/// reserved keys, applying optional per-claim defaults when absent, and capping
/// the number of forwarded attributes.
pub fn filter_forwarded_claims(
    claims: &std::collections::BTreeMap<String, serde_json::Value>,
    allowlist: &[crate::config::AuthzenForwardClaim],
) -> std::collections::BTreeMap<String, serde_json::Value> {
    let mut out = std::collections::BTreeMap::new();
    for entry in allowlist.iter().take(MAX_FORWARDED_CLAIMS) {
        let name = entry.name().trim();
        if name.is_empty() || RESERVED_AUTHZEN_SUBJECT_CLAIMS.contains(&name) {
            continue;
        }
        if let Some(value) = claims.get(name) {
            out.insert(name.to_owned(), value.clone());
        } else if let Some(default) = entry.default_value() {
            out.insert(name.to_owned(), default.clone());
        }
    }
    out
}

/// Configured AuthZEN action vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenAction(String);

impl AuthzenAction {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthzenClientError> {
        let value = value.into();
        validate_vocabulary_value(&value, "action")?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Configured AuthZEN resource-type vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenResourceType(String);

impl AuthzenResourceType {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthzenClientError> {
        let value = value.into();
        validate_vocabulary_value(&value, "resource type")?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Policy-neutral action and resource-type names for target authorization.
///
/// The same value is consumed by Evaluation and Resource Search, preventing
/// the two AuthZEN operations from silently using different vocabularies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenTargetVocabulary {
    action: AuthzenAction,
    resource_type: AuthzenResourceType,
}

impl AuthzenTargetVocabulary {
    pub fn new(
        action: impl Into<String>,
        resource_type: impl Into<String>,
    ) -> Result<Self, AuthzenClientError> {
        Ok(Self {
            action: AuthzenAction::new(action)?,
            resource_type: AuthzenResourceType::new(resource_type)?,
        })
    }

    pub fn action(&self) -> &AuthzenAction {
        &self.action
    }

    pub fn resource_type(&self) -> &AuthzenResourceType {
        &self.resource_type
    }

    fn protocol_default(_protocol: Protocol) -> Self {
        Self {
            action: AuthzenAction("connect".to_owned()),
            resource_type: AuthzenResourceType("target".to_owned()),
        }
    }
}

fn validate_vocabulary_value(value: &str, field: &'static str) -> Result<(), AuthzenClientError> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(AuthzenClientError::InvalidVocabularyConfiguration(field));
    }
    Ok(())
}

/// AuthZEN vocabulary and candidate resources for one Access Evaluations Batch
/// operation (`POST /access/v1/evaluations`).
///
/// Used as an explicit alternative to Resource Search for stateless ABAC PDPs
/// (such as Cerbos or OPA adapters) that do not store a resource inventory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenBatchEvaluationsRequest {
    pub endpoint: Url,
    pub subject: AuthzenSubject,
    pub vocabulary: AuthzenTargetVocabulary,
    pub resources: Vec<AuthzenTargetResource>,
}

/// AuthZEN vocabulary and safety limits for one Resource Search operation.
///
/// `vocabulary` is deployment terminology, not a policy-engine concept. The
/// endpoint is the Resource Search endpoint advertised by the PDP (or its
/// standard `/access/v1/search/resource` endpoint).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenResourceSearchRequest {
    pub endpoint: Url,
    pub subject: AuthzenSubject,
    pub vocabulary: AuthzenTargetVocabulary,
    /// Requested maximum number of results in each standard AuthZEN page.
    ///
    /// A zero limit is intentionally unsupported as a local safety constraint,
    /// even if a particular PDP assigns it another meaning.
    pub page_limit: u64,
    /// Maximum number of response pages accepted for this operation.
    pub max_pages: usize,
    /// Maximum number of result entries accepted across all pages.
    pub max_results: usize,
}

/// A protocol-neutral request for a decision about access to one Warpgate
/// target.
///
/// This is the public boundary between protocol admission code and a policy
/// decision service. `target_id` is the stable resource identifier and
/// `vocabulary` supplies the action/resource-type pair. Constructing a request
/// does not activate admission for that protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenDecisionRequest {
    pub subject: AuthzenSubject,
    pub resource: AuthzenTargetResource,
    pub vocabulary: AuthzenTargetVocabulary,
}

/// The typed target resource presented to an authorization decision service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthzenTargetResource {
    pub target_id: Uuid,
    pub protocol: Protocol,
}

/// Protocol-facing decision service contract. Admission code depends only on
/// the typed request and an allow/deny result; AuthZEN transport details stay
/// in the implementation below.
#[async_trait::async_trait]
pub trait AuthorizationDecisionService {
    type Error;

    async fn evaluate(&self, decision: &AuthzenDecisionRequest) -> Result<bool, Self::Error>;
}

impl AuthzenDecisionRequest {
    /// Construct a target decision with the existing per-protocol vocabulary.
    ///
    /// In particular, SSH remains `connect` on `ssh_target`.
    pub fn target(subject: AuthzenSubject, target_id: Uuid, protocol: Protocol) -> Self {
        Self {
            subject,
            resource: AuthzenTargetResource {
                target_id,
                protocol,
            },
            vocabulary: AuthzenTargetVocabulary::protocol_default(protocol),
        }
    }

    /// Construct a target decision with deployment-supplied policy vocabulary.
    pub fn target_with_vocabulary(
        subject: AuthzenSubject,
        target_id: Uuid,
        protocol: Protocol,
        vocabulary: AuthzenTargetVocabulary,
    ) -> Self {
        Self {
            subject,
            resource: AuthzenTargetResource {
                target_id,
                protocol,
            },
            vocabulary,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthzenClientError {
    #[error("invalid AuthZEN bearer token")]
    InvalidBearerToken,
    #[error("invalid AuthZEN model ID header")]
    InvalidModelIdHeader,
    #[error("invalid AuthZEN target-authorization vocabulary: malformed {0}")]
    InvalidVocabularyConfiguration(&'static str),
    #[error("could not configure TLS for AuthZEN HTTP client: {0}")]
    TlsSetup(#[from] warpgate_tls::RustlsSetupError),
    #[error("could not build AuthZEN HTTP client: {0}")]
    ClientBuild(reqwest::Error),
    #[error("AuthZEN request timed out")]
    Timeout,
    #[error("AuthZEN evaluation transport failed: {0}")]
    Transport(reqwest::Error),
    #[error("AuthZEN server returned HTTP {0}")]
    HttpStatus(reqwest::StatusCode),
    #[error("AuthZEN server did not return application/json")]
    InvalidContentType,
    #[error("AuthZEN response body exceeded {0} bytes")]
    ResponseTooLarge(usize),
    #[error("AuthZEN server returned an invalid decision: {0}")]
    InvalidDecision(serde_json::Error),
    #[error("invalid AuthZEN Resource Search configuration: {0}")]
    InvalidSearchConfiguration(&'static str),
    #[error("AuthZEN server returned an invalid Resource Search page: {0}")]
    InvalidSearchPage(serde_json::Error),
    #[error("AuthZEN Resource Search returned an empty resource ID")]
    EmptyResourceId,
    #[error("AuthZEN Resource Search returned resource type {actual:?}, expected {expected:?}")]
    MismatchedResourceType { expected: String, actual: String },
    #[error("AuthZEN Resource Search page declared {declared} results but contained {actual}")]
    SearchCountMismatch { declared: u64, actual: usize },
    #[error("AuthZEN Resource Search repeated a pagination token")]
    PaginationLoop,
    #[error("AuthZEN Resource Search exceeded the {0}-page limit")]
    PageLimitExceeded(usize),
    #[error("AuthZEN Resource Search exceeded the {0}-result limit")]
    ResultLimitExceeded(usize),
    #[error("AuthZEN server returned an invalid batch evaluations response: {0}")]
    InvalidBatchResponse(serde_json::Error),
    #[error("AuthZEN batch evaluations returned {actual} decisions, expected {expected}")]
    BatchCountMismatch { expected: usize, actual: usize },
}

/// AuthZEN implementation of the protocol-neutral target decision service.
pub struct AuthzenClient {
    endpoint: Url,
    bearer: BearerToken,
    http: reqwest::Client,
    timeouts: AuthzenTimeouts,
    model_id_header: Option<(HeaderName, HeaderValue)>,
}

const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;

impl fmt::Debug for AuthzenClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthzenClient")
            .field("endpoint", &self.endpoint)
            .field("bearer", &self.bearer)
            .field("timeouts", &self.timeouts)
            .field(
                "model_id_header",
                &self.model_id_header.as_ref().map(|(name, _)| name),
            )
            .finish_non_exhaustive()
    }
}

impl AuthzenClient {
    pub fn new(
        endpoint: Url,
        bearer_token: impl AsRef<str>,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        Self::new_with_scheme(
            endpoint,
            bearer_token,
            crate::config::AuthzenAuthScheme::Bearer,
            timeouts,
        )
    }

    pub fn new_with_scheme(
        endpoint: Url,
        token: impl AsRef<str>,
        scheme: crate::config::AuthzenAuthScheme,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        #[cfg(test)]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let bearer = BearerToken::with_scheme(token.as_ref(), scheme)?;
        let unencrypted = if endpoint.scheme() == "https" {
            warpgate_tls::UnencryptedHttp::Refuse
        } else {
            warpgate_tls::UnencryptedHttp::Allow
        };
        let http = warpgate_tls::http_client_builder(
            warpgate_tls::ServerVerification::Roots { extra_roots: None },
            warpgate_tls::TlsCryptoLevel::default(),
            unencrypted,
        )?
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.request)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(AuthzenClientError::ClientBuild)?;

        Ok(Self {
            endpoint,
            bearer,
            http,
            timeouts,
            model_id_header: None,
        })
    }

    /// Add a provider-specific header that selects an immutable policy model.
    ///
    /// The header name is deliberately caller-supplied: model selection is not
    /// part of AuthZEN's generic evaluation semantics. The value is treated as
    /// sensitive and is never included in this client's `Debug` output.
    pub fn with_model_id_header(
        mut self,
        header_name: impl AsRef<str>,
        model_id: impl AsRef<str>,
    ) -> Result<Self, AuthzenClientError> {
        let name = HeaderName::from_bytes(header_name.as_ref().as_bytes())
            .map_err(|_| AuthzenClientError::InvalidModelIdHeader)?;
        let mut value = HeaderValue::from_str(model_id.as_ref())
            .map_err(|_| AuthzenClientError::InvalidModelIdHeader)?;
        if value.is_empty() {
            return Err(AuthzenClientError::InvalidModelIdHeader);
        }
        value.set_sensitive(true);
        self.model_id_header = Some((name, value));
        Ok(self)
    }

    /// Request a decision for access to one protocol target.
    ///
    /// Only an explicit JSON boolean in the response's `decision` field is
    /// accepted. All failures are returned as errors, so callers can fail closed.
    pub async fn evaluate(
        &self,
        decision: &AuthzenDecisionRequest,
    ) -> Result<bool, AuthzenClientError> {
        let mut request = self
            .http
            .post(self.endpoint.clone())
            .header(AUTHORIZATION, self.bearer.header.clone());
        if let Some((name, value)) = &self.model_id_header {
            request = request.header(name.clone(), value.clone());
        }
        let mut response = request
            .json(&EvaluationRequest::from(decision))
            .send()
            .await
            .map_err(classify_request_error)?;

        if response.status() != reqwest::StatusCode::OK {
            return Err(AuthzenClientError::HttpStatus(response.status()));
        }
        let is_json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Err(AuthzenClientError::InvalidContentType);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BODY_BYTES as u64)
        {
            return Err(AuthzenClientError::ResponseTooLarge(
                MAX_RESPONSE_BODY_BYTES,
            ));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(classify_request_error)? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                return Err(AuthzenClientError::ResponseTooLarge(
                    MAX_RESPONSE_BODY_BYTES,
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let response: EvaluationResponse =
            serde_json::from_slice(&body).map_err(AuthzenClientError::InvalidDecision)?;
        Ok(response.decision)
    }

    /// Return all resource IDs authorized for the verified subject and action.
    ///
    /// Pagination follows AuthZEN 1.0: the initial request contains a page
    /// limit, and later requests differ only by `page.token`. Repeated results
    /// are de-duplicated, while every received entry counts toward the bound.
    /// Any malformed, partial, cyclic, oversized, or timed-out search fails.
    pub async fn search_resources(
        &self,
        search: &AuthzenResourceSearchRequest,
    ) -> Result<Vec<String>, AuthzenClientError> {
        validate_search(&self.endpoint, search)?;
        tokio::time::timeout(self.timeouts.request, self.search_resources_inner(search))
            .await
            .map_err(|_| AuthzenClientError::Timeout)?
    }

    async fn search_resources_inner(
        &self,
        search: &AuthzenResourceSearchRequest,
    ) -> Result<Vec<String>, AuthzenClientError> {
        let mut token: Option<String> = None;
        let mut seen_tokens = HashSet::new();
        let mut seen_ids = HashSet::new();
        let mut ids = Vec::new();
        let mut received_results = 0usize;

        for page_number in 0..search.max_pages {
            let wire = ResourceSearchRequest::new(search, token.as_deref());
            let mut request = self
                .http
                .post(search.endpoint.clone())
                .header(AUTHORIZATION, self.bearer.header.clone());
            if let Some((name, value)) = &self.model_id_header {
                request = request.header(name.clone(), value.clone());
            }
            let response = request
                .json(&wire)
                .send()
                .await
                .map_err(classify_request_error)?;
            let body = checked_json_body(response).await?;
            let page: ResourceSearchResponse =
                serde_json::from_slice(&body).map_err(AuthzenClientError::InvalidSearchPage)?;

            if let Some(declared) = page.page.as_ref().and_then(|page| page.count)
                && usize::try_from(declared) != Ok(page.results.len())
            {
                return Err(AuthzenClientError::SearchCountMismatch {
                    declared,
                    actual: page.results.len(),
                });
            }

            // Note: `page.limit` is treated as a pagination hint because some
            // AuthZEN PDPs (such as OpenFGA v1.23) ignore `page.limit` and
            // return all matching objects in a single response. Total results
            // remain strictly bounded by `search.max_results` and
            // `MAX_RESPONSE_BODY_BYTES`.
            received_results = received_results
                .checked_add(page.results.len())
                .ok_or(AuthzenClientError::ResultLimitExceeded(search.max_results))?;
            if received_results > search.max_results {
                return Err(AuthzenClientError::ResultLimitExceeded(search.max_results));
            }
            for result in page.results {
                if result.id.is_empty() {
                    return Err(AuthzenClientError::EmptyResourceId);
                }
                if result.kind != search.vocabulary.resource_type().as_str() {
                    return Err(AuthzenClientError::MismatchedResourceType {
                        expected: search.vocabulary.resource_type().as_str().to_string(),
                        actual: result.kind,
                    });
                }
                if seen_ids.insert(result.id.clone()) {
                    ids.push(result.id);
                }
            }

            let Some(next_token) = page.page.map(|page| page.next_token) else {
                return Ok(ids);
            };
            if next_token.is_empty() {
                return Ok(ids);
            }
            if !seen_tokens.insert(next_token.clone()) {
                return Err(AuthzenClientError::PaginationLoop);
            }
            if page_number + 1 == search.max_pages {
                return Err(AuthzenClientError::PageLimitExceeded(search.max_pages));
            }
            token = Some(next_token);
        }

        Err(AuthzenClientError::PageLimitExceeded(search.max_pages))
    }

    /// Evaluate a bounded set of candidate target resources in one or more
    /// AuthZEN Access Evaluations Batch requests (`POST /access/v1/evaluations`),
    /// returning the target UUIDs explicitly allowed by the PDP.
    pub async fn evaluate_batch(
        &self,
        batch: &AuthzenBatchEvaluationsRequest,
    ) -> Result<Vec<Uuid>, AuthzenClientError> {
        const CHUNK_SIZE: usize = 100;
        const MAX_BATCH_RESOURCES: usize = 1_000;

        validate_resource_search_endpoint(&self.endpoint, &batch.endpoint)?;
        if batch.resources.is_empty() {
            return Ok(Vec::new());
        }
        if batch.resources.len() > MAX_BATCH_RESOURCES {
            return Err(AuthzenClientError::ResultLimitExceeded(MAX_BATCH_RESOURCES));
        }

        let work = async {
            let mut allowed_ids = Vec::new();
            for chunk in batch.resources.chunks(CHUNK_SIZE) {
                let wire = BatchEvaluationsRequest::new(batch, chunk);
                let mut request = self
                    .http
                    .post(batch.endpoint.clone())
                    .header(AUTHORIZATION, self.bearer.header.clone());
                if let Some((name, value)) = &self.model_id_header {
                    request = request.header(name.clone(), value.clone());
                }
                let response = request
                    .json(&wire)
                    .send()
                    .await
                    .map_err(classify_request_error)?;
                let body = checked_json_body(response).await?;
                let parsed: BatchEvaluationsResponse = serde_json::from_slice(&body)
                    .map_err(AuthzenClientError::InvalidBatchResponse)?;
                if parsed.evaluations.len() != chunk.len() {
                    return Err(AuthzenClientError::BatchCountMismatch {
                        expected: chunk.len(),
                        actual: parsed.evaluations.len(),
                    });
                }
                for (resource, decision) in chunk.iter().zip(parsed.evaluations) {
                    if decision.decision {
                        allowed_ids.push(resource.target_id);
                    }
                }
            }
            Ok(allowed_ids)
        };

        tokio::time::timeout(self.timeouts.request, work)
            .await
            .map_err(|_| AuthzenClientError::Timeout)?
    }
}

fn validate_search(
    evaluation_endpoint: &Url,
    search: &AuthzenResourceSearchRequest,
) -> Result<(), AuthzenClientError> {
    validate_resource_search_endpoint(evaluation_endpoint, &search.endpoint)?;
    if search.page_limit == 0 {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "page limit is zero",
        ));
    }
    if search.max_pages == 0 {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "page bound is zero",
        ));
    }
    if search.max_results == 0 {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "result bound is zero",
        ));
    }
    Ok(())
}

/// Validate a Resource Search endpoint before any AuthZEN operation is run.
///
/// Keeping this check available to protocol configuration parsers prevents a
/// malformed search endpoint from hiding until the first target-list request.
pub fn validate_resource_search_endpoint(
    evaluation_endpoint: &Url,
    search_endpoint: &Url,
) -> Result<(), AuthzenClientError> {
    if !matches!(search_endpoint.scheme(), "http" | "https") {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint scheme is not HTTP(S)",
        ));
    }
    if !search_endpoint.username().is_empty() || search_endpoint.password().is_some() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint contains userinfo",
        ));
    }
    if search_endpoint.fragment().is_some() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint contains a fragment",
        ));
    }
    // Origin comparison includes scheme, host, and effective port. This keeps
    // an explicitly configured same-origin HTTP lab usable, while preventing
    // HTTPS-to-HTTP downgrade and cross-origin bearer disclosure.
    if search_endpoint.origin() != evaluation_endpoint.origin() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint origin differs from the evaluation endpoint",
        ));
    }
    Ok(())
}

/// Environment variable names for one AuthZEN protocol or shared configuration.
#[derive(Clone, Copy, Debug)]
pub struct AuthzenEnvKeys {
    pub endpoint: &'static str,
    pub bearer: &'static str,
    pub model_header: &'static str,
    pub model_id: &'static str,
    pub allow_insecure_http: &'static str,
    pub required: &'static str,
    pub search_endpoint: Option<&'static str>,
    pub action: &'static str,
    pub resource_type: &'static str,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthzenEnvConfigError {
    #[error("incomplete AuthZEN configuration")]
    Incomplete,
    #[error("invalid AuthZEN endpoint")]
    InvalidEndpoint,
    #[error("invalid AuthZEN client configuration")]
    InvalidClient,
    #[error("invalid AuthZEN insecure-HTTP opt-in")]
    InvalidInsecureHttpOptIn,
    #[error("invalid AuthZEN required-mode value")]
    InvalidRequired,
    #[error("invalid AuthZEN environment value")]
    InvalidEnvironment,
    #[error("invalid AuthZEN Resource Search endpoint")]
    InvalidSearchEndpoint,
    #[error("invalid AuthZEN vocabulary")]
    InvalidVocabulary,
    #[error("missing AuthZEN Resource Search endpoint")]
    MissingSearchEndpoint,
}

#[derive(Clone, Debug)]
pub struct AuthzenEnvConfig {
    pub endpoint: Url,
    pub search_endpoint: Option<Url>,
    pub evaluations_endpoint: Option<Url>,
    pub auth_scheme: crate::config::AuthzenAuthScheme,
    pub bearer: String,
    pub model: Option<(String, String)>,
    pub vocabulary: AuthzenTargetVocabulary,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct ClientPoolKey {
    endpoint: String,
    auth_scheme: crate::config::AuthzenAuthScheme,
    bearer: String,
    model: Option<(String, String)>,
}

static CLIENT_POOL: OnceLock<Mutex<HashMap<ClientPoolKey, Arc<AuthzenClient>>>> = OnceLock::new();
static RUNTIME_AUTHZ_CONFIG: OnceLock<Mutex<Option<crate::config::AuthorizationConfig>>> =
    OnceLock::new();

pub fn set_runtime_authorization_config(config: Option<crate::config::AuthorizationConfig>) {
    let slot = RUNTIME_AUTHZ_CONFIG.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = config;
    }
}

pub fn runtime_authorization_config() -> Option<crate::config::AuthorizationConfig> {
    RUNTIME_AUTHZ_CONFIG
        .get()
        .and_then(|slot| slot.lock().ok())
        .and_then(|guard| guard.clone())
}

pub fn runtime_native_approval_ttl() -> Option<Duration> {
    let authz = runtime_authorization_config()?;
    if authz.mode == crate::config::AuthorizationMode::Local {
        return None;
    }
    let secs = authz.authzen?.native_approval_ttl_seconds;
    (60..=3600)
        .contains(&secs)
        .then(|| Duration::from_secs(secs))
}

impl AuthzenEnvConfig {
    pub fn from_runtime_or_env(
        keys: &AuthzenEnvKeys,
        require_search_when_required: bool,
    ) -> Result<Option<Self>, AuthzenEnvConfigError> {
        if let Some(authz) = runtime_authorization_config() {
            return Self::from_authorization_config(&authz, |name| std::env::var_os(name));
        }
        Self::from_env(keys, require_search_when_required)
    }

    pub fn from_env(
        keys: &AuthzenEnvKeys,
        require_search_when_required: bool,
    ) -> Result<Option<Self>, AuthzenEnvConfigError> {
        Self::from_os_environment(keys, require_search_when_required, |name| {
            std::env::var_os(name)
        })
    }

    pub fn from_os_environment(
        keys: &AuthzenEnvKeys,
        require_search_when_required: bool,
        mut get: impl FnMut(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Option<Self>, AuthzenEnvConfigError> {
        let mut names = vec![
            keys.endpoint,
            keys.bearer,
            keys.model_header,
            keys.model_id,
            keys.allow_insecure_http,
            keys.required,
            keys.action,
            keys.resource_type,
        ];
        if let Some(search) = keys.search_endpoint {
            names.push(search);
        }
        let mut values = HashMap::new();
        for name in names {
            if let Some(raw) = get(name) {
                let value = raw
                    .into_string()
                    .map_err(|_| AuthzenEnvConfigError::InvalidEnvironment)?;
                values.insert(name, value);
            }
        }
        Self::parse(keys, require_search_when_required, |name| {
            values.get(name).cloned()
        })
    }

    pub fn parse(
        keys: &AuthzenEnvKeys,
        require_search_when_required: bool,
        mut get: impl FnMut(&str) -> Option<String>,
    ) -> Result<Option<Self>, AuthzenEnvConfigError> {
        let endpoint = get(keys.endpoint);
        let bearer = get(keys.bearer);
        let model_header = get(keys.model_header);
        let model_id = get(keys.model_id);
        let search_endpoint = keys.search_endpoint.and_then(&mut get);
        let action = get(keys.action);
        let resource_type = get(keys.resource_type);
        let required = match get(keys.required).as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(AuthzenEnvConfigError::InvalidRequired),
        };
        let allow_insecure_http = match get(keys.allow_insecure_http).as_deref() {
            None => false,
            Some("true") => true,
            Some(_) => return Err(AuthzenEnvConfigError::InvalidInsecureHttpOptIn),
        };

        if endpoint.is_none()
            && bearer.is_none()
            && model_header.is_none()
            && model_id.is_none()
            && search_endpoint.is_none()
            && action.is_none()
            && resource_type.is_none()
            && !allow_insecure_http
        {
            return if required {
                Err(AuthzenEnvConfigError::Incomplete)
            } else {
                Ok(None)
            };
        }
        let (Some(endpoint), Some(bearer)) = (endpoint, bearer) else {
            return Err(AuthzenEnvConfigError::Incomplete);
        };
        let model = match (model_header, model_id) {
            (None, None) => None,
            (Some(header), Some(id)) => Some((header, id)),
            _ => return Err(AuthzenEnvConfigError::Incomplete),
        };
        let endpoint = endpoint
            .parse::<Url>()
            .map_err(|_| AuthzenEnvConfigError::InvalidEndpoint)?;
        let permitted_scheme =
            endpoint.scheme() == "https" || (allow_insecure_http && endpoint.scheme() == "http");
        if !permitted_scheme
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(AuthzenEnvConfigError::InvalidEndpoint);
        }
        let search_endpoint = search_endpoint
            .map(|value| {
                value
                    .parse::<Url>()
                    .map_err(|_| AuthzenEnvConfigError::InvalidSearchEndpoint)
            })
            .transpose()?;
        if require_search_when_required && required && search_endpoint.is_none() {
            return Err(AuthzenEnvConfigError::MissingSearchEndpoint);
        }
        if let Some(search_endpoint) = &search_endpoint {
            validate_resource_search_endpoint(&endpoint, search_endpoint)
                .map_err(|_| AuthzenEnvConfigError::InvalidSearchEndpoint)?;
        }
        let vocabulary = AuthzenTargetVocabulary::new(
            action.unwrap_or_else(|| "connect".to_owned()),
            resource_type.unwrap_or_else(|| "target".to_owned()),
        )
        .map_err(|_| AuthzenEnvConfigError::InvalidVocabulary)?;
        Ok(Some(Self {
            endpoint,
            search_endpoint,
            evaluations_endpoint: None,
            auth_scheme: crate::config::AuthzenAuthScheme::Bearer,
            bearer,
            model,
            vocabulary,
        }))
    }

    pub fn client(&self) -> Result<Arc<AuthzenClient>, AuthzenEnvConfigError> {
        let key = ClientPoolKey {
            endpoint: self.endpoint.as_str().to_owned(),
            auth_scheme: self.auth_scheme,
            bearer: self.bearer.clone(),
            model: self.model.clone(),
        };
        let pool = CLIENT_POOL.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = pool.lock()
            && let Some(cached) = guard.get(&key)
        {
            return Ok(Arc::clone(cached));
        }

        let client = AuthzenClient::new_with_scheme(
            self.endpoint.clone(),
            &self.bearer,
            self.auth_scheme,
            AuthzenTimeouts {
                request: Duration::from_secs(5),
                connect: Duration::from_secs(2),
            },
        )
        .map_err(|_| AuthzenEnvConfigError::InvalidClient)?;
        let client = match &self.model {
            Some((header, id)) => client
                .with_model_id_header(header, id)
                .map_err(|_| AuthzenEnvConfigError::InvalidClient)?,
            None => client,
        };
        let client = Arc::new(client);
        if let Ok(mut guard) = pool.lock() {
            guard.insert(key, Arc::clone(&client));
        }
        Ok(client)
    }

    pub fn from_authorization_config(
        authz: &crate::config::AuthorizationConfig,
        mut get_env: impl FnMut(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Option<Self>, AuthzenEnvConfigError> {
        use crate::config::AuthorizationMode;

        match authz.mode {
            AuthorizationMode::Local => return Ok(None),
            AuthorizationMode::Hybrid | AuthorizationMode::External => {}
        }
        let Some(cfg) = authz.authzen.as_ref() else {
            return Err(AuthzenEnvConfigError::Incomplete);
        };
        let bearer = match (&cfg.bearer_token, &cfg.bearer_token_env) {
            (Some(_), Some(_)) | (None, None) => return Err(AuthzenEnvConfigError::Incomplete),
            (Some(secret), None) => secret.expose_secret().clone(),
            (None, Some(var_name)) => {
                let raw = get_env(var_name).ok_or(AuthzenEnvConfigError::Incomplete)?;
                raw.into_string()
                    .map_err(|_| AuthzenEnvConfigError::InvalidEnvironment)?
            }
        };
        if bearer.is_empty() {
            return Err(AuthzenEnvConfigError::Incomplete);
        }
        let model = match (&cfg.model_id_header, &cfg.model_id) {
            (None, None) => None,
            (Some(h), Some(id)) => Some((h.clone(), id.clone())),
            _ => return Err(AuthzenEnvConfigError::Incomplete),
        };
        let endpoint = cfg
            .evaluation_endpoint
            .parse::<Url>()
            .map_err(|_| AuthzenEnvConfigError::InvalidEndpoint)?;
        let permitted_scheme = endpoint.scheme() == "https"
            || (cfg.allow_insecure_http && endpoint.scheme() == "http");
        if !permitted_scheme
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(AuthzenEnvConfigError::InvalidEndpoint);
        }
        let search_endpoint = cfg
            .resource_search_endpoint
            .as_deref()
            .map(|value| {
                value
                    .parse::<Url>()
                    .map_err(|_| AuthzenEnvConfigError::InvalidSearchEndpoint)
            })
            .transpose()?;
        if let Some(search_endpoint) = &search_endpoint {
            validate_resource_search_endpoint(&endpoint, search_endpoint)
                .map_err(|_| AuthzenEnvConfigError::InvalidSearchEndpoint)?;
        }
        let evaluations_endpoint = cfg
            .evaluations_endpoint
            .as_deref()
            .map(|value| {
                value
                    .parse::<Url>()
                    .map_err(|_| AuthzenEnvConfigError::InvalidSearchEndpoint)
            })
            .transpose()?;
        if let Some(evaluations_endpoint) = &evaluations_endpoint {
            validate_resource_search_endpoint(&endpoint, evaluations_endpoint)
                .map_err(|_| AuthzenEnvConfigError::InvalidSearchEndpoint)?;
        }
        if !(60..=3600).contains(&cfg.native_approval_ttl_seconds) {
            return Err(AuthzenEnvConfigError::InvalidEnvironment);
        }
        let vocabulary =
            AuthzenTargetVocabulary::new(cfg.action.clone(), cfg.resource_type.clone())
                .map_err(|_| AuthzenEnvConfigError::InvalidVocabulary)?;

        Ok(Some(Self {
            endpoint,
            search_endpoint,
            evaluations_endpoint,
            auth_scheme: cfg.auth_scheme,
            bearer,
            model,
            vocabulary,
        }))
    }
}

async fn checked_json_body(mut response: reqwest::Response) -> Result<Vec<u8>, AuthzenClientError> {
    if response.status() != reqwest::StatusCode::OK {
        return Err(AuthzenClientError::HttpStatus(response.status()));
    }
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(AuthzenClientError::InvalidContentType);
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BODY_BYTES as u64)
    {
        return Err(AuthzenClientError::ResponseTooLarge(
            MAX_RESPONSE_BODY_BYTES,
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify_request_error)? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
            return Err(AuthzenClientError::ResponseTooLarge(
                MAX_RESPONSE_BODY_BYTES,
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[async_trait::async_trait]
impl AuthorizationDecisionService for AuthzenClient {
    type Error = AuthzenClientError;

    async fn evaluate(&self, decision: &AuthzenDecisionRequest) -> Result<bool, Self::Error> {
        AuthzenClient::evaluate(self, decision).await
    }
}

struct BearerToken {
    header: HeaderValue,
}

impl BearerToken {
    fn with_scheme(
        token: &str,
        scheme: crate::config::AuthzenAuthScheme,
    ) -> Result<Self, AuthzenClientError> {
        if token.is_empty() {
            return Err(AuthzenClientError::InvalidBearerToken);
        }
        let prefix = match scheme {
            crate::config::AuthzenAuthScheme::Bearer => "Bearer",
            crate::config::AuthzenAuthScheme::Basic => "Basic",
        };
        let mut header = HeaderValue::from_str(&format!("{prefix} {token}"))
            .map_err(|_| AuthzenClientError::InvalidBearerToken)?;
        header.set_sensitive(true);
        Ok(Self { header })
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken([REDACTED])")
    }
}

fn classify_request_error(error: reqwest::Error) -> AuthzenClientError {
    if error.is_timeout() {
        AuthzenClientError::Timeout
    } else {
        AuthzenClientError::Transport(error)
    }
}

#[derive(Serialize)]
struct EvaluationRequest<'a> {
    subject: Subject<'a>,
    action: Action<'a>,
    resource: Resource<'a>,
}

impl<'a> From<&'a AuthzenDecisionRequest> for EvaluationRequest<'a> {
    fn from(decision: &'a AuthzenDecisionRequest) -> Self {
        let subject = &decision.subject;
        Self {
            subject: Subject {
                id: &subject.sub,
                kind: "user",
                properties: SubjectProperties {
                    issuer: &subject.issuer,
                    groups: &subject.groups,
                    extra_claims: &subject.extra_claims,
                },
            },
            action: Action {
                name: decision.vocabulary.action().as_str(),
            },
            resource: Resource {
                id: decision.resource.target_id,
                kind: decision.vocabulary.resource_type().as_str(),
                properties: ResourceProperties {
                    protocol: protocol_name(decision.resource.protocol),
                },
            },
        }
    }
}

pub const fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Http => "http",
        Protocol::Ssh => "ssh",
        Protocol::MySql => "mysql",
        Protocol::Postgres => "postgres",
        Protocol::Kubernetes => "kubernetes",
        Protocol::Vnc => "vnc",
        Protocol::Rdp => "rdp",
    }
}

#[derive(Serialize)]
struct Subject<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    properties: SubjectProperties<'a>,
}

#[derive(Serialize)]
struct SubjectProperties<'a> {
    issuer: &'a str,
    groups: &'a [String],
    #[serde(flatten)]
    extra_claims: &'a std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct Action<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct Resource<'a> {
    id: Uuid,
    #[serde(rename = "type")]
    kind: &'a str,
    properties: ResourceProperties,
}

#[derive(Serialize)]
struct ResourceProperties {
    protocol: &'static str,
}

#[derive(Serialize)]
struct ResourceSearchRequest<'a> {
    subject: Subject<'a>,
    action: SearchAction<'a>,
    resource: SearchResource<'a>,
    page: SearchRequestPage<'a>,
}

impl<'a> ResourceSearchRequest<'a> {
    fn new(search: &'a AuthzenResourceSearchRequest, token: Option<&'a str>) -> Self {
        Self {
            subject: Subject {
                id: &search.subject.sub,
                kind: "user",
                properties: SubjectProperties {
                    issuer: &search.subject.issuer,
                    groups: &search.subject.groups,
                    extra_claims: &search.subject.extra_claims,
                },
            },
            action: SearchAction {
                name: search.vocabulary.action().as_str(),
            },
            resource: SearchResource {
                kind: search.vocabulary.resource_type().as_str(),
            },
            page: SearchRequestPage {
                token,
                limit: search.page_limit,
            },
        }
    }
}

#[derive(Serialize)]
struct SearchAction<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct SearchResource<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
}

#[derive(Serialize)]
struct SearchRequestPage<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'a str>,
    limit: u64,
}

#[derive(Deserialize)]
struct ResourceSearchResponse {
    results: Vec<SearchResultResource>,
    #[serde(default, deserialize_with = "deserialize_present_page")]
    page: Option<SearchResponsePage>,
    #[serde(default, rename = "context")]
    _context: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct SearchResultResource {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, rename = "properties")]
    _properties: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct SearchResponsePage {
    next_token: String,
    #[serde(default, rename = "count")]
    count: Option<u64>,
    #[serde(default, rename = "total")]
    _total: Option<u64>,
    #[serde(default, rename = "properties")]
    _properties: Option<serde_json::Map<String, serde_json::Value>>,
}

fn deserialize_present_page<'de, D>(deserializer: D) -> Result<Option<SearchResponsePage>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    SearchResponsePage::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct EvaluationResponse {
    decision: bool,
}

#[derive(Serialize)]
struct BatchEvaluationsRequest<'a> {
    subject: Subject<'a>,
    action: Action<'a>,
    evaluations: Vec<BatchEvaluationItem<'a>>,
}

#[derive(Serialize)]
struct BatchEvaluationItem<'a> {
    resource: Resource<'a>,
}

impl<'a> BatchEvaluationsRequest<'a> {
    fn new(batch: &'a AuthzenBatchEvaluationsRequest, chunk: &[AuthzenTargetResource]) -> Self {
        let subject = &batch.subject;
        let resource_type = batch.vocabulary.resource_type().as_str();
        Self {
            subject: Subject {
                id: &subject.sub,
                kind: "user",
                properties: SubjectProperties {
                    issuer: &subject.issuer,
                    groups: &subject.groups,
                    extra_claims: &subject.extra_claims,
                },
            },
            action: Action {
                name: batch.vocabulary.action().as_str(),
            },
            evaluations: chunk
                .iter()
                .map(|r| BatchEvaluationItem {
                    resource: Resource {
                        id: r.target_id,
                        kind: resource_type,
                        properties: ResourceProperties {
                            protocol: protocol_name(r.protocol),
                        },
                    },
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
struct BatchEvaluationsResponse {
    evaluations: Vec<EvaluationResponse>,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const TOKEN: &str = "test-bearer-secret";

    fn timeouts() -> AuthzenTimeouts {
        AuthzenTimeouts {
            request: Duration::from_secs(2),
            connect: Duration::from_secs(1),
        }
    }

    async fn server(response: &'static str) -> (Url, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let read = stream.read(&mut chunk).await.unwrap();
                request.extend_from_slice(&chunk[..read]);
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
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (
            Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
            task,
        )
    }

    async fn search_server(responses: Vec<String>) -> (Url, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let read = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..read]);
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

    async fn evaluation_and_search_server() -> (Url, Url, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for body in [r#"{"decision":true}"#, r#"{"results":[]}"#] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let read = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..read]);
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
                let response = response(body);
                stream.write_all(response.as_bytes()).await.unwrap();
                requests.push(String::from_utf8(request).unwrap());
            }
            requests
        });
        (
            Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
            Url::parse(&format!("http://{address}/access/v1/search/resource")).unwrap(),
            task,
        )
    }

    fn response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn search(endpoint: Url) -> AuthzenResourceSearchRequest {
        AuthzenResourceSearchRequest {
            endpoint,
            subject: subject(),
            vocabulary: AuthzenTargetVocabulary::new("access", "asset").unwrap(),
            page_limit: 2,
            max_pages: 3,
            max_results: 5,
        }
    }

    #[test]
    fn filter_forwarded_claims_respects_allowlist_and_blocks_reserved_keys() {
        use crate::config::AuthzenForwardClaim;

        let mut raw = std::collections::BTreeMap::new();
        raw.insert("roles".into(), serde_json::json!(["admin", "dba"]));
        raw.insert("department".into(), serde_json::json!("infra"));
        raw.insert("acr".into(), serde_json::json!("mfa"));
        raw.insert("secret_unlisted".into(), serde_json::json!("nope"));
        raw.insert("groups".into(), serde_json::json!(["spoofed"]));
        raw.insert("issuer".into(), serde_json::json!("https://evil.example"));
        raw.insert("nonce".into(), serde_json::json!("n-1"));

        let allowlist = vec![
            AuthzenForwardClaim::WithDefault {
                name: "roles".into(),
                default: Some(serde_json::json!([])),
            },
            AuthzenForwardClaim::Name("department".into()),
            AuthzenForwardClaim::Name("acr".into()),
            AuthzenForwardClaim::WithDefault {
                name: "role".into(),
                default: Some(serde_json::json!("")),
            },
            AuthzenForwardClaim::Name("groups".into()),
            AuthzenForwardClaim::Name("issuer".into()),
            AuthzenForwardClaim::Name("nonce".into()),
            AuthzenForwardClaim::Name("missing_without_default".into()),
        ];
        let filtered = filter_forwarded_claims(&raw, &allowlist);
        assert_eq!(filtered.len(), 4);
        assert_eq!(
            filtered.get("roles"),
            Some(&serde_json::json!(["admin", "dba"]))
        );
        assert_eq!(
            filtered.get("department"),
            Some(&serde_json::json!("infra"))
        );
        assert_eq!(filtered.get("acr"), Some(&serde_json::json!("mfa")));
        assert_eq!(filtered.get("role"), Some(&serde_json::json!("")));
        assert!(!filtered.contains_key("groups"));
        assert!(!filtered.contains_key("issuer"));
        assert!(!filtered.contains_key("nonce"));
        assert!(!filtered.contains_key("secret_unlisted"));
        assert!(!filtered.contains_key("missing_without_default"));
    }

    #[test]
    fn extra_claims_are_flattened_into_subject_properties_in_wire_requests() {
        let mut extra_claims = std::collections::BTreeMap::new();
        extra_claims.insert("roles".into(), serde_json::json!(["admin"]));
        extra_claims.insert("department".into(), serde_json::json!("infra"));
        let subject = AuthzenSubject {
            issuer: "https://issuer.example".into(),
            sub: "user-42".into(),
            groups: vec!["ops".into()],
            extra_claims,
        };
        let target_id = Uuid::new_v4();
        let eval = AuthzenDecisionRequest::target(subject, target_id, Protocol::Ssh);
        let wire = serde_json::to_value(EvaluationRequest::from(&eval)).unwrap();
        assert_eq!(
            wire["subject"]["properties"]["issuer"],
            "https://issuer.example"
        );
        assert_eq!(
            wire["subject"]["properties"]["groups"],
            serde_json::json!(["ops"])
        );
        assert_eq!(
            wire["subject"]["properties"]["roles"],
            serde_json::json!(["admin"])
        );
        assert_eq!(wire["subject"]["properties"]["department"], "infra");
    }

    fn subject() -> AuthzenSubject {
        AuthzenSubject {
            issuer: "https://issuer.example".to_string(),
            sub: "verified-user-42".to_string(),
            groups: vec!["ops".to_string(), "ssh-users".to_string()],
            extra_claims: Default::default(),
        }
    }

    fn decision(target_id: Uuid, protocol: Protocol) -> AuthzenDecisionRequest {
        AuthzenDecisionRequest::target(subject(), target_id, protocol)
    }

    #[test]
    fn generic_request_projects_the_typed_target_and_verified_subject() {
        let target_id = Uuid::parse_str("8d6e5de4-305f-4ade-b76b-2aa92645bdaa").unwrap();
        let request = decision(target_id, Protocol::Http);

        assert_eq!(request.resource.target_id, target_id);
        assert_eq!(request.resource.protocol, Protocol::Http);
        assert_eq!(request.subject, subject());
        assert_eq!(
            serde_json::to_value(EvaluationRequest::from(&request)).unwrap(),
            json!({
                "subject": {
                    "type": "user",
                    "id": "verified-user-42",
                    "properties": {
                        "issuer": "https://issuer.example",
                        "groups": ["ops", "ssh-users"]
                    }
                },
                "action": { "name": "connect" },
                "resource": {
                    "type": "target",
                    "id": "8d6e5de4-305f-4ade-b76b-2aa92645bdaa",
                    "properties": {
                        "protocol": "http"
                    }
                }
            })
        );
    }

    #[test]
    fn every_protocol_mode_has_an_explicit_resource_namespace() {
        let modes = [
            (Protocol::Http, "http"),
            (Protocol::Ssh, "ssh"),
            (Protocol::MySql, "mysql"),
            (Protocol::Postgres, "postgres"),
            (Protocol::Kubernetes, "kubernetes"),
            (Protocol::Vnc, "vnc"),
            (Protocol::Rdp, "rdp"),
        ];

        for (protocol, expected_protocol) in modes {
            let request = decision(Uuid::nil(), protocol);
            let projection = serde_json::to_value(EvaluationRequest::from(&request)).unwrap();
            assert_eq!(projection["resource"]["type"], "target");
            assert_eq!(
                projection["resource"]["properties"]["protocol"],
                expected_protocol
            );
        }
    }

    #[test]
    fn ssh_projection_preserves_the_existing_openfga_contract() {
        let request = decision(Uuid::nil(), Protocol::Ssh);
        let projection = serde_json::to_value(EvaluationRequest::from(&request)).unwrap();

        assert_eq!(projection["action"], json!({ "name": "connect" }));
        assert_eq!(projection["resource"]["type"], "target");
        assert_eq!(projection["resource"]["properties"]["protocol"], "ssh");
        assert!(projection.get("context").is_none());
    }

    #[test]
    fn malformed_target_vocabulary_is_rejected() {
        for action in ["", " connect", "connect ", "con\nnect"] {
            assert!(matches!(
                AuthzenTargetVocabulary::new(action, "target"),
                Err(AuthzenClientError::InvalidVocabularyConfiguration("action"))
            ));
        }
        for resource_type in ["", " target", "target ", "tar\tget"] {
            assert!(matches!(
                AuthzenTargetVocabulary::new("access", resource_type),
                Err(AuthzenClientError::InvalidVocabularyConfiguration(
                    "resource type"
                ))
            ));
        }
    }

    #[tokio::test]
    async fn alternate_vocabulary_is_identical_for_evaluation_and_search() {
        let (evaluation_endpoint, search_endpoint, requests) = evaluation_and_search_server().await;
        let client = AuthzenClient::new(evaluation_endpoint, TOKEN, timeouts()).unwrap();
        let vocabulary = AuthzenTargetVocabulary::new("enter", "managed_asset").unwrap();
        let target_id = Uuid::parse_str("8d6e5de4-305f-4ade-b76b-2aa92645bdaa").unwrap();

        let decision = AuthzenDecisionRequest::target_with_vocabulary(
            subject(),
            target_id,
            Protocol::Ssh,
            vocabulary.clone(),
        );
        assert!(client.evaluate(&decision).await.unwrap());
        let search = AuthzenResourceSearchRequest {
            endpoint: search_endpoint,
            subject: subject(),
            vocabulary,
            page_limit: 2,
            max_pages: 3,
            max_results: 5,
        };
        assert!(client.search_resources(&search).await.unwrap().is_empty());

        let bodies: Vec<Value> = requests
            .await
            .unwrap()
            .iter()
            .map(|request| serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap())
            .collect();
        for body in bodies {
            assert_eq!(body["action"], json!({ "name": "enter" }));
            assert_eq!(body["resource"]["type"], "managed_asset");
        }
    }

    #[tokio::test]
    async fn sends_only_the_fixed_evaluation_shape_and_bearer() {
        let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}";
        let (endpoint, request) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        let target = Uuid::parse_str("8d6e5de4-305f-4ade-b76b-2aa92645bdaa").unwrap();

        assert!(
            client
                .evaluate(&decision(target, Protocol::Ssh))
                .await
                .unwrap()
        );

        let request = request.await.unwrap();
        assert!(request.starts_with("POST /access/v1/evaluation HTTP/1.1\r\n"));
        assert!(request.to_ascii_lowercase().contains(&format!(
            "authorization: bearer {}",
            TOKEN.to_ascii_lowercase()
        )));
        let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "subject": {
                    "type": "user",
                    "id": "verified-user-42",
                    "properties": {
                        "issuer": "https://issuer.example",
                        "groups": ["ops", "ssh-users"]
                    }
                },
                "action": { "name": "connect" },
                "resource": {
                    "type": "target",
                    "id": "8d6e5de4-305f-4ade-b76b-2aa92645bdaa",
                    "properties": {
                        "protocol": "ssh"
                    }
                }
            })
        );
        assert!(body.get("context").is_none());
    }

    #[tokio::test]
    async fn resource_search_sends_verified_subject_vocabulary_and_standard_pages() {
        let (endpoint, requests) = search_server(vec![
            response(r#"{"results":[{"type":"asset","id":"a"},{"type":"asset","id":"b"}],"page":{"next_token":"next"}}"#),
            response(r#"{"results":[{"type":"asset","id":"b"},{"type":"asset","id":"c"}],"page":{"next_token":""}}"#),
        ])
        .await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();

        assert_eq!(
            client.search_resources(&search(endpoint)).await.unwrap(),
            vec!["a", "b", "c"]
        );
        let requests = requests.await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert!(request.starts_with("POST /access/v1/search/resource HTTP/1.1\r\n"));
            assert!(request.to_ascii_lowercase().contains(&format!(
                "authorization: bearer {}",
                TOKEN.to_ascii_lowercase()
            )));
        }
        let bodies: Vec<Value> = requests
            .iter()
            .map(|request| serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap())
            .collect();
        assert_eq!(
            bodies[0],
            json!({
                "subject": {
                    "type": "user",
                    "id": "verified-user-42",
                    "properties": {
                        "issuer": "https://issuer.example",
                        "groups": ["ops", "ssh-users"]
                    }
                },
                "action": { "name": "access" },
                "resource": { "type": "asset" },
                "page": { "limit": 2 }
            })
        );
        assert_eq!(bodies[1]["page"], json!({ "limit": 2, "token": "next" }));
        assert!(bodies[0].get("context").is_none());
        assert!(bodies[0]["resource"].get("id").is_none());
    }

    #[tokio::test]
    async fn resource_search_rejects_malformed_error_and_mismatched_pages() {
        let cases = [
            (r#"{}"#, "malformed"),
            (r#"{"results":{},"page":{"next_token":""}}"#, "malformed"),
            (r#"{"results":[],"page":null}"#, "malformed"),
            (r#"{"results":[],"page":{}}"#, "malformed"),
            (r#"{"results":[],"context":"invalid"}"#, "malformed"),
            (
                r#"{"results":[],"page":{"next_token":"","count":"0"}}"#,
                "malformed",
            ),
            (r#"{"results":[{"type":"other","id":"a"}]}"#, "mismatch"),
        ];
        for (body, expected) in cases {
            let (endpoint, _) = search_server(vec![response(body)]).await;
            let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
            let result = client.search_resources(&search(endpoint)).await;
            match expected {
                "mismatch" => assert!(matches!(
                    result,
                    Err(AuthzenClientError::MismatchedResourceType { .. })
                )),
                _ => assert!(matches!(
                    result,
                    Err(AuthzenClientError::InvalidSearchPage(_))
                )),
            }
        }

        let error =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (endpoint, _) = search_server(vec![error.to_string()]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.search_resources(&search(endpoint)).await,
            Err(AuthzenClientError::HttpStatus(
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            ))
        ));
    }

    #[tokio::test]
    async fn resource_search_accepts_absent_page_and_validates_declared_count() {
        let (endpoint, _) = search_server(vec![response(r#"{"results":[]}"#)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        assert!(
            client
                .search_resources(&search(endpoint))
                .await
                .unwrap()
                .is_empty()
        );

        let body = r#"{"results":[{"type":"asset","id":"a"}],"page":{"next_token":"","count":1}}"#;
        let (endpoint, _) = search_server(vec![response(body)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        assert_eq!(
            client.search_resources(&search(endpoint)).await.unwrap(),
            ["a"]
        );

        let body = r#"{"results":[{"type":"asset","id":"a"}],"page":{"next_token":"","count":0}}"#;
        let (endpoint, _) = search_server(vec![response(body)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.search_resources(&search(endpoint)).await,
            Err(AuthzenClientError::SearchCountMismatch {
                declared: 0,
                actual: 1
            })
        ));
    }

    #[tokio::test]
    async fn resource_search_rejects_unsafe_endpoints_before_network_access() {
        for case in [
            "cross-origin",
            "downgrade",
            "userinfo",
            "fragment",
            "non-http",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let evaluation_endpoint = match case {
                "cross-origin" => Url::parse("http://127.0.0.1:1/access/v1/evaluation").unwrap(),
                "downgrade" => {
                    Url::parse(&format!("https://{address}/access/v1/evaluation")).unwrap()
                }
                _ => Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
            };
            let search_endpoint = match case {
                "userinfo" => Url::parse(&format!(
                    "http://user:password@{address}/access/v1/search/resource"
                ))
                .unwrap(),
                "fragment" => Url::parse(&format!(
                    "http://{address}/access/v1/search/resource#fragment"
                ))
                .unwrap(),
                "non-http" => {
                    Url::parse(&format!("ftp://{address}/access/v1/search/resource")).unwrap()
                }
                _ => Url::parse(&format!("http://{address}/access/v1/search/resource")).unwrap(),
            };
            let client = AuthzenClient::new(evaluation_endpoint, TOKEN, timeouts()).unwrap();

            assert!(matches!(
                client.search_resources(&search(search_endpoint)).await,
                Err(AuthzenClientError::InvalidSearchConfiguration(_))
            ));
            assert!(
                tokio::time::timeout(Duration::from_millis(25), listener.accept())
                    .await
                    .is_err(),
                "{case} rejection unexpectedly made a network connection"
            );
        }
    }

    #[test]
    fn resource_search_origin_uses_effective_ports() {
        let evaluation_endpoint = Url::parse("https://pdp.example/access/v1/evaluation").unwrap();
        let search_endpoint =
            Url::parse("https://pdp.example:443/access/v1/search/resource").unwrap();

        assert!(validate_search(&evaluation_endpoint, &search(search_endpoint)).is_ok());
    }

    #[tokio::test]
    async fn resource_search_rejects_pagination_loops_and_bounds() {
        let loop_page = response(r#"{"results":[],"page":{"next_token":"same"}}"#);
        let (endpoint, _) = search_server(vec![loop_page.clone(), loop_page]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.search_resources(&search(endpoint)).await,
            Err(AuthzenClientError::PaginationLoop)
        ));

        let page = response(r#"{"results":[],"page":{"next_token":"more"}}"#);
        let (endpoint, _) = search_server(vec![page]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        let mut bounded = search(endpoint);
        bounded.max_pages = 1;
        assert!(matches!(
            client.search_resources(&bounded).await,
            Err(AuthzenClientError::PageLimitExceeded(1))
        ));

        let body = r#"{"results":[{"type":"asset","id":"a"},{"type":"asset","id":"a"},{"type":"asset","id":"b"}]}"#;
        let (endpoint, _) = search_server(vec![response(body)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        let mut bounded = search(endpoint);
        bounded.max_results = 2;
        bounded.page_limit = 3;
        assert!(matches!(
            client.search_resources(&bounded).await,
            Err(AuthzenClientError::ResultLimitExceeded(2))
        ));

        bounded.max_results = 0;
        assert!(matches!(
            client.search_resources(&bounded).await,
            Err(AuthzenClientError::InvalidSearchConfiguration(_))
        ));

        // PDPs that ignore `page.limit` (e.g. OpenFGA returning > page_limit in
        // a single page) are accepted as long as `max_results` and response
        // size bounds are respected.
        let body = r#"{"results":[{"type":"asset","id":"a"},{"type":"asset","id":"b"},{"type":"asset","id":"c"}]}"#;
        let (endpoint, requests) = search_server(vec![response(body)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        let ids = client.search_resources(&search(endpoint)).await.unwrap();
        assert_eq!(ids, vec!["a", "b", "c"]);
        assert_eq!(requests.await.unwrap().len(), 1);

        let oversized = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1);
        let (endpoint, _) = search_server(vec![response(&oversized)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.search_resources(&search(endpoint)).await,
            Err(AuthzenClientError::ResponseTooLarge(
                MAX_RESPONSE_BODY_BYTES
            ))
        ));
    }

    #[tokio::test]
    async fn resource_search_has_one_deadline_for_the_complete_pagination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!(
            "http://{}/access/v1/search/resource",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 58\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let client = AuthzenClient::new(
            endpoint.clone(),
            TOKEN,
            AuthzenTimeouts {
                request: Duration::from_millis(50),
                connect: Duration::from_millis(50),
            },
        )
        .unwrap();
        assert!(matches!(
            client.search_resources(&search(endpoint)).await,
            Err(AuthzenClientError::Timeout)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn returns_an_explicit_false_decision() {
        let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"decision\":false}";
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(
            !client
                .evaluate(&decision(Uuid::nil(), Protocol::Ssh))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn rejects_missing_or_non_boolean_decisions() {
        for body in ["{}", "{\"decision\":\"true\"}", "not-json"] {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let response: &'static str = Box::leak(response.into_boxed_str());
            let (endpoint, _) = server(response).await;
            let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
            assert!(matches!(
                client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
                Err(AuthzenClientError::InvalidDecision(_))
            ));
        }
    }

    #[tokio::test]
    async fn accepts_only_http_200_and_never_redirects() {
        for status in ["201 Created", "204 No Content", "206 Partial Content"] {
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"decision\":true}}"
            );
            let response = Box::leak(response.into_boxed_str());
            let (endpoint, _) = server(response).await;
            let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
            assert!(matches!(
                client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
                Err(AuthzenClientError::HttpStatus(_))
            ));
        }

        let response = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/should-not-be-followed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::HttpStatus(reqwest::StatusCode::FOUND))
        ));
    }

    #[tokio::test]
    async fn requires_json_content_type_but_accepts_case_and_parameters() {
        for content_type in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "APPLICATION/JSON ; Charset=UTF-8",
        ] {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"decision\":true}}"
            );
            let response = Box::leak(response.into_boxed_str());
            let (endpoint, _) = server(response).await;
            let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
            assert!(
                client
                    .evaluate(&decision(Uuid::nil(), Protocol::Ssh))
                    .await
                    .unwrap()
            );
        }

        for content_type in [None, Some("text/json"), Some("application/problem+json")] {
            let header = content_type
                .map(|value| format!("Content-Type: {value}\r\n"))
                .unwrap_or_default();
            let response = format!(
                "HTTP/1.1 200 OK\r\n{header}Content-Length: 17\r\nConnection: close\r\n\r\n{{\"decision\":true}}"
            );
            let response = Box::leak(response.into_boxed_str());
            let (endpoint, _) = server(response).await;
            let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
            assert!(matches!(
                client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
                Err(AuthzenClientError::InvalidContentType)
            ));
        }
    }

    #[tokio::test]
    async fn bounds_the_response_body() {
        let body = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let response = Box::leak(response.into_boxed_str());
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::ResponseTooLarge(
                MAX_RESPONSE_BODY_BYTES
            ))
        ));
    }

    #[tokio::test]
    async fn times_out_when_headers_arrive_but_the_body_stalls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let client = AuthzenClient::new(
            endpoint,
            TOKEN,
            AuthzenTimeouts {
                request: Duration::from_millis(50),
                connect: Duration::from_millis(50),
            },
        )
        .unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::Timeout)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn optionally_sends_a_provider_specific_model_id_header_without_leaking_it() {
        const MODEL_ID: &str = "01HZZZ-SENSITIVE-MODEL-ID";
        let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}";
        let (endpoint, request) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts())
            .unwrap()
            .with_model_id_header("openfga-authorization-model-id", MODEL_ID)
            .unwrap();
        assert!(!format!("{client:?}").contains(MODEL_ID));
        assert!(
            client
                .evaluate(&decision(Uuid::nil(), Protocol::Ssh))
                .await
                .unwrap()
        );
        let request = request.await.unwrap();
        assert!(request.contains(&format!("openfga-authorization-model-id: {MODEL_ID}")));

        let endpoint = Url::parse("https://pdp.example/access/v1/evaluation").unwrap();
        assert!(matches!(
            AuthzenClient::new(endpoint.clone(), TOKEN, timeouts())
                .unwrap()
                .with_model_id_header("bad header", MODEL_ID),
            Err(AuthzenClientError::InvalidModelIdHeader)
        ));
        assert!(matches!(
            AuthzenClient::new(endpoint, TOKEN, timeouts())
                .unwrap()
                .with_model_id_header("x-policy-model", ""),
            Err(AuthzenClientError::InvalidModelIdHeader)
        ));
    }

    #[tokio::test]
    async fn distinguishes_http_transport_and_timeout_failures() {
        let response =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::HttpStatus(
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            ))
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let client = AuthzenClient::new(
            endpoint,
            TOKEN,
            AuthzenTimeouts {
                request: Duration::from_millis(50),
                connect: Duration::from_millis(50),
            },
        )
        .unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::Timeout)
        ));

        drop(listener);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let endpoint = Url::parse(&format!("http://{address}/")).unwrap();
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::Transport(_))
        ));
    }

    #[test]
    fn bearer_token_is_validated_and_redacted() {
        let endpoint = Url::parse("https://pdp.example/access/v1/evaluation").unwrap();
        assert!(matches!(
            AuthzenClient::new(endpoint.clone(), "bad\ntoken", timeouts()),
            Err(AuthzenClientError::InvalidBearerToken)
        ));
        assert!(matches!(
            AuthzenClient::new(endpoint.clone(), "", timeouts()),
            Err(AuthzenClientError::InvalidBearerToken)
        ));

        let debug = format!(
            "{:?}",
            AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap()
        );
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(TOKEN));
    }

    #[test]
    fn uncovered_protocols_guard_fails_closed_on_true_or_malformed() {
        use std::ffi::OsString;
        assert!(!deny_uncovered_protocols_from(|_| None));
        assert!(!deny_uncovered_protocols_from(|_| Some(OsString::from(
            "false"
        ))));
        assert!(deny_uncovered_protocols_from(|_| Some(OsString::from(
            "true"
        ))));
        assert!(deny_uncovered_protocols_from(|_| Some(OsString::from(""))));
        assert!(deny_uncovered_protocols_from(|_| Some(OsString::from(
            "yes"
        ))));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(deny_uncovered_protocols_from(|_| Some(OsString::from_vec(
                vec![0xff]
            ))));
        }
    }

    #[test]
    fn authorization_yaml_config_validates_modes_and_secrets() {
        use std::ffi::OsString;

        use crate::config::{AuthorizationConfig, AuthorizationMode, AuthzenYamlConfig};

        let local = AuthorizationConfig::default();
        assert!(
            AuthzenEnvConfig::from_authorization_config(&local, |_| None)
                .unwrap()
                .is_none()
        );

        let hybrid_missing_block = AuthorizationConfig {
            mode: AuthorizationMode::Hybrid,
            authzen: None,
        };
        assert!(matches!(
            AuthzenEnvConfig::from_authorization_config(&hybrid_missing_block, |_| None),
            Err(AuthzenEnvConfigError::Incomplete)
        ));

        let valid_yaml: AuthorizationConfig = serde_json::from_value(json!({
            "mode": "hybrid",
            "authzen": {
                "evaluation_endpoint": "https://pdp.example/access/v1/evaluation",
                "resource_search_endpoint": "https://pdp.example/access/v1/search/resource",
                "bearer_token_env": "MY_PDP_TOKEN"
            }
        }))
        .unwrap();
        let parsed = AuthzenEnvConfig::from_authorization_config(&valid_yaml, |name| {
            (name == "MY_PDP_TOKEN").then(|| OsString::from("secret-token"))
        })
        .unwrap()
        .unwrap();
        assert_eq!(parsed.vocabulary.action().as_str(), "connect");
        assert_eq!(parsed.vocabulary.resource_type().as_str(), "target");
        assert_eq!(parsed.bearer, "secret-token");

        let mut bad_http: AuthzenYamlConfig = valid_yaml.authzen.clone().unwrap();
        bad_http.evaluation_endpoint = "http://pdp.example/access/v1/evaluation".to_owned();
        assert!(matches!(
            AuthzenEnvConfig::from_authorization_config(
                &AuthorizationConfig {
                    mode: AuthorizationMode::Hybrid,
                    authzen: Some(bad_http),
                },
                |_| Some(OsString::from("secret-token")),
            ),
            Err(AuthzenEnvConfigError::InvalidEndpoint)
        ));

        let batch_yaml: AuthorizationConfig = serde_json::from_value(json!({
            "mode": "hybrid",
            "authzen": {
                "evaluation_endpoint": "https://pdp.example/access/v1/evaluation",
                "evaluations_endpoint": "https://pdp.example/access/v1/evaluations",
                "auth_scheme": "basic",
                "bearer_token_env": "MY_PDP_TOKEN"
            }
        }))
        .unwrap();
        let parsed_batch = AuthzenEnvConfig::from_authorization_config(&batch_yaml, |name| {
            (name == "MY_PDP_TOKEN").then(|| OsString::from("secret-token"))
        })
        .unwrap()
        .unwrap();
        assert!(parsed_batch.search_endpoint.is_none());
        assert_eq!(
            parsed_batch.auth_scheme,
            crate::config::AuthzenAuthScheme::Basic
        );
        assert_eq!(
            parsed_batch.evaluations_endpoint.as_ref().map(Url::as_str),
            Some("https://pdp.example/access/v1/evaluations")
        );
    }

    #[tokio::test]
    async fn evaluate_batch_filters_targets_and_checks_length() {
        let allowed_id = Uuid::new_v4();
        let denied_id = Uuid::new_v4();
        let (endpoint, captured) = server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"evaluations\":[{\"decision\":true},{\"decision\":false}]}",
        )
        .await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        let batch_req = AuthzenBatchEvaluationsRequest {
            endpoint: endpoint.clone(),
            subject: AuthzenSubject {
                issuer: "https://idp.example".to_owned(),
                sub: "alice-sub".to_owned(),
                groups: vec!["ops".to_owned()],
                extra_claims: Default::default(),
            },
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
            resources: vec![
                AuthzenTargetResource {
                    target_id: allowed_id,
                    protocol: Protocol::Http,
                },
                AuthzenTargetResource {
                    target_id: denied_id,
                    protocol: Protocol::Postgres,
                },
            ],
        };
        let ids = client.evaluate_batch(&batch_req).await.unwrap();
        assert_eq!(ids, vec![allowed_id]);

        let raw_req = captured.await.unwrap();
        let body = raw_req.split("\r\n\r\n").nth(1).unwrap();
        let sent: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            sent,
            json!({
                "subject": {
                    "id": "alice-sub",
                    "type": "user",
                    "properties": { "issuer": "https://idp.example", "groups": ["ops"] }
                },
                "action": { "name": "connect" },
                "evaluations": [
                    { "resource": { "id": allowed_id, "type": "target", "properties": { "protocol": "http" } } },
                    { "resource": { "id": denied_id, "type": "target", "properties": { "protocol": "postgres" } } }
                ]
            })
        );

        let (mismatch_endpoint, _task) = server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"evaluations\":[{\"decision\":true}]}",
        )
        .await;
        let mismatch_client =
            AuthzenClient::new(mismatch_endpoint.clone(), TOKEN, timeouts()).unwrap();
        let mut mismatch_req = batch_req;
        mismatch_req.endpoint = mismatch_endpoint;
        assert!(matches!(
            mismatch_client.evaluate_batch(&mismatch_req).await,
            Err(AuthzenClientError::BatchCountMismatch {
                expected: 2,
                actual: 1
            })
        ));
    }

    #[tokio::test]
    async fn basic_auth_scheme_sends_basic_authorization_header() {
        let (endpoint, captured) =
            server("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"decision\":true}")
                .await;
        let client = AuthzenClient::new_with_scheme(
            endpoint,
            "topaz-api-key",
            crate::config::AuthzenAuthScheme::Basic,
            timeouts(),
        )
        .unwrap();
        let req = AuthzenDecisionRequest::target(
            AuthzenSubject {
                issuer: "https://idp.example".to_owned(),
                sub: "alice-sub".to_owned(),
                groups: vec!["ops".to_owned()],
                extra_claims: Default::default(),
            },
            Uuid::new_v4(),
            Protocol::Http,
        );
        assert!(client.evaluate(&req).await.unwrap());
        let raw_req = captured.await.unwrap();
        assert!(
            raw_req
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("authorization:")
                    && line.ends_with("Basic topaz-api-key")),
            "expected RFC 7617 Basic auth header, got:\n{raw_req}"
        );
    }

    #[tokio::test]
    async fn evaluate_batch_rejects_oversized_resource_list() {
        let endpoint = Url::parse("http://127.0.0.1:9999/access/v1/evaluation").unwrap();
        let batch_endpoint = Url::parse("http://127.0.0.1:9999/access/v1/evaluations").unwrap();
        let client = AuthzenClient::new(endpoint, "token", timeouts()).unwrap();
        let resources = (0..1_001)
            .map(|_| AuthzenTargetResource {
                target_id: Uuid::new_v4(),
                protocol: Protocol::Http,
            })
            .collect();
        let req = AuthzenBatchEvaluationsRequest {
            endpoint: batch_endpoint,
            subject: AuthzenSubject {
                issuer: "https://idp.example".to_owned(),
                sub: "alice-sub".to_owned(),
                groups: vec!["ops".to_owned()],
                extra_claims: Default::default(),
            },
            vocabulary: AuthzenTargetVocabulary::protocol_default(Protocol::Http),
            resources,
        };
        let err = client.evaluate_batch(&req).await;
        assert!(matches!(
            err,
            Err(AuthzenClientError::ResultLimitExceeded(1_000))
        ));
    }
}
