use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Context;
use poem::Request;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;
use warpgate_aws::EksClusterInfo;
use warpgate_ca::{deserialize_certificate, serialize_certificate_serial};
use warpgate_common::auth::{AuthResult, AuthState, AuthStateUserInfo, CredentialKind};
use warpgate_common::{
    PostQuantumService, Protocol, Secret, Target, TargetKubernetesOptions, TargetOptions, User,
    UserSessionId, WarpgateError,
};
use warpgate_common_http::authorization_token;
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_core::logging::AuditEvent;
use warpgate_core::{
    AuthorizedIdentity, ConfigProvider, Services, TargetAuthorization, ValidatedTicket,
    authorize_for_target, validate_ticket, vet_credential_bearer, wait_for_auth_completion,
};
use warpgate_db_entities::{CertificateCredential, CertificateRevocation, Parameters};
use warpgate_tls::{TlsCryptoLevel, configure_http_tls_connector, set_client_certificate};

use crate::server::client_certs::RequestCertificateExt;

// used to key correlator entries to prevent cross-token/ticket approvals
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransportCredential {
    Ticket(Uuid),
    ApiToken(Uuid),
    /// ID tokens are reissued every few minutes, so the stable issuer-side
    /// identity is the credential, not the token bytes.
    OidcToken {
        provider: String,
        subject: String,
    },
    ClientCertificate(Uuid),
}

impl TransportCredential {
    /// Stable text form for the cross-node session key. The free-text OIDC
    /// fields go last so they cannot be mistaken for a leading segment.
    pub fn key_segment(&self) -> String {
        match self {
            Self::Ticket(id) => format!("ticket:{id}"),
            Self::ApiToken(id) => format!("token:{id}"),
            Self::OidcToken { provider, subject } => format!("oidc:{provider}:{subject}"),
            Self::ClientCertificate(id) => format!("cert:{id}"),
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum KubernetesIdentity {
    User {
        user: User,
        credential: TransportCredential,
    },
    Ticket(ValidatedTicket),
}

impl KubernetesIdentity {
    pub fn user_info(&self) -> AuthStateUserInfo {
        match self {
            Self::User { user, .. } => user.into(),
            Self::Ticket(ticket) => ticket.user_info().clone(),
        }
    }

    pub fn credential(&self) -> TransportCredential {
        match self {
            Self::User { credential, .. } => credential.clone(),
            Self::Ticket(ticket) => TransportCredential::Ticket(ticket.id()),
        }
    }
}

pub fn unauthorized() -> poem::Error {
    poem::Error::from_string(
        "Unauthorized: provide a valid Bearer token or client certificate",
        poem::http::StatusCode::UNAUTHORIZED,
    )
}

/// What kind of credential the client presented, for audit and rate-limiting.
/// `None` means no credential was presented at all — an unauthenticated probe,
/// not a failed login attempt.
fn presented_credential_kind(req: &Request) -> Option<&'static str> {
    if authorization_token(req, "Bearer").is_some() {
        Some("token")
    } else if req.client_certificate().is_some() {
        Some("certificate")
    } else {
        None
    }
}

/// Emit the shared `UserAuthenticationFailed1` audit event. A failed Kubernetes
/// auth has no established session, so a fresh id tags this attempt.
fn emit_authentication_failed(client_ip: Option<IpAddr>, credential_type: &str, reason: &str) {
    AuditEvent::UserAuthenticationFailed {
        session_id: UserSessionId(Uuid::new_v4()),
        client_ip,
        username: String::new(),
        credentials: credential_type.to_owned(),
        reason: reason.to_owned(),
    }
    .emit();
}

/// Resolve and vet the caller's identity from the request's transport credentials
/// (ticket / API token / OIDC token / client certificate). Runs on *every* request — it
/// must, both to attribute the request to a session and to re-check the credential
/// and account status — so it is deliberately cheap: no auth state, no web
/// approval. `Err(unauthorized)` on any failure.
pub async fn authenticate_kubernetes_user(
    req: &Request,
    services: &Services,
) -> poem::Result<KubernetesIdentity> {
    let client_ip = get_client_ip_addr(req, services).await;

    // Fail closed if login protection currently has this source IP blocked.
    if let Some(ip) = client_ip
        && services
            .login_protection
            .check_ip_blocked(&ip)
            .await?
            .is_some()
    {
        warn!(ip = %ip, "Kubernetes auth attempt from blocked IP");
        return Err(unauthorized());
    }

    let credential_kind = presented_credential_kind(req);

    let ticket_secret = authorization_token(req, "Bearer").and_then(|v| v.strip_prefix("ticket-"));
    let identity = if let Some(secret) = ticket_secret {
        // Tickets cannot carry a fresh, verified OIDC identity projection.
        // Fail closed before spending the ticket whenever protocol AuthZEN is
        // active or uncovered protocols are denied.
        if warpgate_core::approvals::protocol_authzen_active()
            || warpgate_common::authzen::deny_uncovered_protocols()
        {
            warn!("Kubernetes ticket authentication refused while AuthZEN is active");
            return Err(unauthorized());
        }
        validate_ticket(
            &services.db,
            &services.login_protection,
            &Secret::new(secret.to_owned()),
            client_ip,
            crate::PROTOCOL_NAME,
            &services.post_quantum_policy().await?,
        )
        .await?
        .map(KubernetesIdentity::Ticket)
    } else {
        authenticate(req, services).await?
    };

    let Some(identity) = identity else {
        // A presented-but-invalid credential counts toward brute-force
        // protection and is audited; a request with no credential at all is a
        // plain unauthenticated probe and is neither recorded nor audited.
        if let (Some(ip), Some(kind)) = (client_ip, credential_kind) {
            services
                .login_protection
                .note_failed_login(ip, "", crate::PROTOCOL_NAME, kind)
                .await;
            emit_authentication_failed(client_ip, kind, "no matching credential");
        }
        return Err(unauthorized());
    };

    // Account lockout and the user's IP allow-list, both fail-closed. A ticket's
    // bearer is vetted the same way inside `validate_ticket`.
    if let KubernetesIdentity::User { user, .. } = &identity
        && !vet_credential_bearer(&services.login_protection, user, client_ip).await?
    {
        return Err(unauthorized());
    }

    // A validated transport credential clears the failed-attempt counter.
    if let Some(ip) = client_ip {
        let _ = services
            .login_protection
            .clear_failed_attempts(&ip, &identity.user_info().username)
            .await;
    }

    Ok(identity)
}

/// Authorize an already-authenticated user for a Kubernetes target, applying the
/// credential policy — in practice a web-approval factor, which may block. This is
/// the expensive step, so the caller caches the result per correlated session so it
/// runs once per session (one approval per `kubectl` command's fan-out of requests)
/// rather than once per request.
///
/// `session_id` is that of the session the caller has registered for this
/// request: the auth state is keyed by it, which is what lets a web approval
/// raised on another node be routed back to the waiting request.
pub async fn authorize_kubernetes_target(
    req: &Request,
    user: &User,
    target: Target,
    session_id: UserSessionId,
    services: &Services,
) -> poem::Result<TargetAuthorization<TargetKubernetesOptions>> {
    if warpgate_common::authzen::deny_uncovered_protocols()
        && !warpgate_core::approvals::protocol_authzen_active()
    {
        return Err(poem::Error::from_status(poem::http::StatusCode::FORBIDDEN));
    }

    let client_ip = get_client_ip_addr(req, services).await;

    // When the user has a Kubernetes credential policy, enforce its web-approval
    // factor on top of the transport identity; otherwise use the identity directly.
    let identity =
        authorize_kubernetes_identity(services, user, client_ip, &target.name, session_id).await?;
    let authorization =
        authorize_k8s_target(services.config_provider.as_ref(), target, &identity).await?;

    match warpgate_core::approvals::evaluate_protocol_authzen(
        &services.db,
        session_id,
        &authorization.target().name,
        authorization.target().id,
        warpgate_common::Protocol::Kubernetes,
        user.id,
    )
    .await
    {
        warpgate_core::approvals::ProtocolAuthzenOutcome::Disabled
        | warpgate_core::approvals::ProtocolAuthzenOutcome::Allowed => Ok(authorization),
        warpgate_core::approvals::ProtocolAuthzenOutcome::Denied => {
            Err(poem::Error::from_status(poem::http::StatusCode::FORBIDDEN))
        }
    }
}

/// For joining a session another node admitted. Re-checks roles but skips the
/// credential policy, which the opener already satisfied.
pub async fn authorize_kubernetes_join(
    user: &User,
    target: Target,
    services: &Services,
) -> poem::Result<TargetAuthorization<TargetKubernetesOptions>> {
    if warpgate_common::authzen::deny_uncovered_protocols()
        || warpgate_core::approvals::protocol_authzen_active()
    {
        return Err(poem::Error::from_status(poem::http::StatusCode::FORBIDDEN));
    }

    let identity = AuthorizedIdentity::for_authenticated_session(user.into(), crate::PROTOCOL_NAME);
    authorize_k8s_target(services.config_provider.as_ref(), target, &identity).await
}

fn target_not_found(target_name: &str) -> poem::Error {
    poem::Error::from_string(
        format!("Kubernetes target not found: {target_name}"),
        poem::http::StatusCode::NOT_FOUND,
    )
}

pub async fn resolve_kubernetes_target(
    services: &Services,
    target_name: &str,
) -> poem::Result<Target> {
    services
        .config_provider
        .get_target_by_name(target_name)
        .await
        .context("looking up target")?
        .filter(|target| matches!(target.options, TargetOptions::Kubernetes(_)))
        .ok_or_else(|| target_not_found(target_name))
}

/// Turn a validated Kubernetes identity into an [`AuthorizedIdentity`], applying
/// the user's Kubernetes credential policy when one is configured.
///
/// Transport authentication (WG API token, OIDC token, or client certificate)
/// establishes *who* the caller is — it is the identity, verified out of band by
/// [`authenticate`]. The Kubernetes credential policy only layers an optional
/// web-approval factor on top, the one factor a non-interactive client can
/// satisfy, so no transport credential is ever submitted to the auth state here.
///
/// With no policy the transport identity is used directly — unless global MFA
/// enforcement adds a factor for Kubernetes (see `mfa_required_factor`).
/// Otherwise a fresh auth state enforces the web approval, cleared either by a
/// cached grace-period bypass or by the user approving the pending request in
/// the Warpgate UI while the request waits (kubectl has no default client
/// timeout; the auth-state TTL bounds the wait).
async fn authorize_kubernetes_identity(
    services: &Services,
    user: &User,
    client_ip: Option<IpAddr>,
    target_name: &str,
    session_id: UserSessionId,
) -> poem::Result<AuthorizedIdentity> {
    let policy_configured = user
        .credential_policy
        .as_ref()
        .and_then(|p| p.kubernetes.as_ref())
        .is_some_and(|kinds| !kinds.is_empty());

    if !policy_configured {
        let parameters = Parameters::Entity::get(&services.db)
            .await
            .map_err(WarpgateError::from)?;
        if services
            .mfa_required_factor(&parameters, user.id, Protocol::Kubernetes)
            .await?
            .is_none()
        {
            return Ok(AuthorizedIdentity::for_authenticated_session(
                user.into(),
                crate::PROTOCOL_NAME,
            ));
        }
    }

    let state_arc = services
        .create_auth_state(
            &session_id,
            &user.username,
            crate::PROTOCOL_NAME,
            target_name,
            &[CredentialKind::WebUserApproval],
            client_ip,
            None,
            true,
        )
        .await?;

    await_kubernetes_web_approval(services, user, &state_arc).await
}

/// Blocks until the pending web approval resolves, either from a cached
/// grace-period bypass or from the user acting on the request in the UI.
async fn await_kubernetes_web_approval(
    services: &Services,
    user: &User,
    state_arc: &Arc<Mutex<AuthState>>,
) -> poem::Result<AuthorizedIdentity> {
    loop {
        let verification = state_arc.lock().await.verify();
        match verification {
            AuthResult::Accepted { .. } => {
                return AuthorizedIdentity::from_auth_state(&*state_arc.lock().await)
                    .ok_or_else(unauthorized);
            }
            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::WebUserApproval) => {
                if services.try_web_approval_bypass(state_arc).await? {
                    continue;
                }
                if !matches!(
                    wait_for_auth_completion(state_arc).await,
                    AuthResult::Accepted { .. }
                ) {
                    warn!(username = %user.username, "Kubernetes web approval not granted");
                    return Err(unauthorized());
                }
            }
            // Kubernetes only enforces web approval on top of transport auth; a
            // policy that requires any other factor can't be collected for a
            // non-interactive client and is denied. The policy editor should not
            // offer such a combination.
            AuthResult::Need(_) | AuthResult::Rejected => {
                warn!(username = %user.username, "Kubernetes credential policy not satisfiable");
                return Err(unauthorized());
            }
        }
    }
}

/// Resolve the caller's identity from the request's transport credentials (WG API
/// token, OIDC bearer token, or client certificate). Each is verified here and
/// establishes *who* the caller is; that transport auth is the identity, so the
/// caller doesn't re-validate it against a credential policy (a policy only layers
/// web approval on top). Returns `None` if no presented credential validated;
/// genuine lookup/verification errors propagate rather than being treated as a
/// failure.
async fn authenticate(
    req: &Request,
    services: &Services,
) -> poem::Result<Option<KubernetesIdentity>> {
    // Bearer token authentication (API tokens, then OIDC ID tokens).
    if let Some(token) = authorization_token(req, "Bearer") {
        if let Ok(Some(token)) = services.config_provider.validate_api_token(token).await {
            return Ok(Some(KubernetesIdentity::User {
                user: token.user,
                credential: TransportCredential::ApiToken(token.id),
            }));
        }

        // API token did not match — try OIDC ID token validation against any SSO
        // provider that has opted into Kubernetes OIDC.
        let sso_providers = {
            let config = services.config.lock().await;
            config.store.sso_providers.clone()
        };

        // Routing hint: only a provider whose issuer matches the token can
        // verify it, so we avoid issuer-discovery network calls to the others.
        let token_issuer = warpgate_sso::unverified_issuer(token);

        for provider_config in sso_providers.iter().filter(|p| p.kubernetes.is_some()) {
            if let Some(ref token_issuer) = token_issuer
                && let Ok(provider_issuer) = provider_config.provider.issuer_url()
                && provider_issuer.url().as_str().trim_end_matches('/')
                    != token_issuer.trim_end_matches('/')
            {
                continue;
            }

            let client = match warpgate_sso::SsoClient::new(
                provider_config.provider.clone(),
                services
                    .service_crypto_level(PostQuantumService::Sso)
                    .await?,
            ) {
                Ok(c) => c,
                Err(e) => {
                    debug!(provider = %provider_config.name, error = %e, "Skipping SSO provider (client init failed)");
                    continue;
                }
            };

            let response = match client.verify_id_token_to_response(token).await {
                Ok(r) => r,
                Err(e) => {
                    // Wrong issuer / audience / signature for this provider — try the next.
                    debug!(provider = %provider_config.name, error = %e, "OIDC token not valid for provider");
                    continue;
                }
            };

            let Some(username) = warpgate_core::resolve_and_map_sso_user(
                services.config_provider.as_ref(),
                provider_config,
                &response,
            )
            .await
            .map_err(|e| {
                poem::Error::from_string(
                    format!("SSO user resolution failed: {e}"),
                    poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                )
            })?
            else {
                continue;
            };

            // The verified OIDC token is the identity; it is not re-checked against
            // the stored-SSO-linkage `validate_credential` arm, which would deny
            // legitimately-authenticated users resolved via preferred-username or
            // role mapping.
            return Ok(Some(KubernetesIdentity::User {
                user: user_for_username(services, &username).await?,
                credential: TransportCredential::OidcToken {
                    provider: provider_config.name.clone(),
                    subject: response.subject,
                },
            }));
        }
    }

    // Client certificate authentication, using the certificate extracted by the
    // middleware if present.
    if let Some(client_cert) = req.client_certificate() {
        debug!("Found client certificate from middleware, validating against database");

        match validate_client_certificate(&client_cert.der_bytes, services).await {
            Ok(Some(identity)) => return Ok(Some(identity)),
            Ok(None) => debug!("Client certificate provided but not found in database"),
            // A rejected certificate returns `Ok(None)`; an `Err` is a fault in the
            // certificate store (DB) or an unparseable cert, not a credential
            // decision. Surfacing it as 500 keeps an outage from masquerading as a
            // bad certificate.
            Err(e) => {
                return Err(poem::Error::from_string(
                    format!("Client certificate validation failed: {e}"),
                    poem::http::StatusCode::INTERNAL_SERVER_ERROR,
                ));
            }
        }
    } else {
        debug!("No client certificate provided in TLS connection");
    }

    Ok(None)
}

/// Checks the identity's roles against a resolved Kubernetes target.
async fn authorize_k8s_target<C: ConfigProvider + Send>(
    config_provider: &C,
    target: Target,
    identity: &AuthorizedIdentity,
) -> poem::Result<TargetAuthorization<TargetKubernetesOptions>> {
    let target_name = target.name.clone();
    authorize_for_target(config_provider, identity, target)
        .await?
        .ok_or_else(|| {
            poem::Error::from_string(
                format!("Access denied to target: {target_name}"),
                poem::http::StatusCode::FORBIDDEN,
            )
        })?
        .narrow()
        .map_err(|_| target_not_found(&target_name))
}

/// Load a resolved SSO user by username.
async fn user_for_username(services: &Services, username: &str) -> poem::Result<User> {
    let db = &services.db;
    let model = warpgate_db_entities::User::Entity::find()
        .filter(warpgate_db_entities::User::Entity::username_eq_ci(username))
        .one(db)
        .await
        .context("looking up user in database")?
        .ok_or_else(|| {
            poem::Error::from_string(
                format!("User not found after SSO resolution: {username}"),
                poem::http::StatusCode::UNAUTHORIZED,
            )
        })?;
    User::try_from(model).map_err(|e| {
        poem::Error::from_string(
            format!("Failed to convert user model: {e}"),
            poem::http::StatusCode::INTERNAL_SERVER_ERROR,
        )
    })
}

pub async fn create_authenticated_client(
    k8s_options: &TargetKubernetesOptions,
    services: &Services,
    http1_only: bool,
) -> anyhow::Result<reqwest::ClientBuilder> {
    debug!(
        server_url = ?k8s_options.cluster_url,
        auth_kind = ?k8s_options.auth,
        tls_config = ?k8s_options.tls,
        "Creating authenticated Kubernetes client"
    );

    let mut client_builder = upstream_client_builder(&k8s_options.cluster_url);
    if http1_only {
        client_builder = client_builder.http1_only();
    }

    // This config replaces reqwest's own TLS setup. Certificate checking and
    // the client certificate must be set on it, not on the builder
    let mut tls = configure_http_tls_connector(
        k8s_options.tls.verification(),
        k8s_options.tls.crypto_level,
        http1_only,
    )
    .context("setting up TLS for the Kubernetes upstream")?;

    // A plain-HTTP cluster URL has no key exchange at all
    if k8s_options.tls.crypto_level == TlsCryptoLevel::PostQuantumOnly {
        client_builder = client_builder.https_only(true);
    }

    match &k8s_options.auth {
        warpgate_common::KubernetesTargetAuth::Token(auth) => {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&format!(
                    "Bearer {}",
                    auth.token
                        .resolve(&*services.secret_backends)
                        .await?
                        .expose_secret()
                ))
                .context("setting Authorization header")?,
            );
            client_builder = client_builder.default_headers(headers);
        }
        warpgate_common::KubernetesTargetAuth::Certificate(auth) => {
            // Expect PEM certificate and PEM private key in the auth config
            let cert_pem = auth.certificate.expose_secret();
            let key_pem = auth.private_key.resolve(&*services.secret_backends).await?;
            set_client_certificate(
                &mut tls,
                cert_pem.as_bytes(),
                key_pem.expose_secret().as_bytes(),
            )
            .context("Invalid client certificate/key for Kubernetes upstream")?;
        }
        warpgate_common::KubernetesTargetAuth::IamRole(_) => {
            // EKS IAM role authentication: generate a token from the cluster URL
            let aws_crypto_level = services
                .service_crypto_level(PostQuantumService::Aws)
                .await?;
            let EksClusterInfo { name, region } =
                warpgate_aws::find_eks_cluster_by_url(&k8s_options.cluster_url, aws_crypto_level)
                    .await
                    .context("EKS cluster lookup")?;

            let token = warpgate_aws::generate_eks_token(&name, &region, aws_crypto_level)
                .await
                .context("EKS token generation")?;

            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                    .context("setting Authorization header for EKS token")?,
            );
            client_builder = client_builder.default_headers(headers);
        }
    }

    Ok(client_builder.tls_backend_preconfigured(tls))
}

/// Retry policy for requests to the Kubernetes API server.
///
/// Keeps reqwest's default (resend after a graceful GOAWAY or REFUSED_STREAM)
/// and adds connections that failed to come up: TCP connect or TLS handshake.
/// Nothing has been sent at that point, so resending is safe for any method.
/// Connect timeouts are not resent: each attempt would wait out the full
/// timeout again against an unreachable server.
/// SNI-routing front ends can miss a ClientHello that spans two TCP segments
/// and answer with their default certificate (kubernetes/ingress-nginx#11491),
/// and a ClientHello with a post-quantum key share is big enough to do that.
pub(super) fn upstream_client_builder(cluster_url: &str) -> reqwest::ClientBuilder {
    // Never follow untrusted redirects. Responses pass through still encoded:
    // reqwest's gzip decoder stops after the first gzip member, and Kubernetes
    // (WatchListCompression) gzips a WatchList response as one member per flush.
    #[allow(clippy::disallowed_methods)] // `create_authenticated_client` sets its TLS
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd();
    match url::Url::parse(cluster_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
    {
        Some(host) => builder.retry(upstream_retry_policy(host)),
        None => builder,
    }
}

fn upstream_retry_policy(host: String) -> reqwest::retry::Builder {
    reqwest::retry::for_host(host).classify_fn(|req_rep| match req_rep.error() {
        Some(error) if is_safe_to_resend(error) => {
            debug!(url = %req_rep.uri(), %error, "Resending Kubernetes upstream request");
            req_rep.retryable()
        }
        _ => req_rep.success(),
    })
}

fn is_safe_to_resend(error: &(dyn std::error::Error + 'static)) -> bool {
    if error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(|error| error.is_connect() && !error.is_timeout())
    {
        return true;
    }
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(error) = cause.downcast_ref::<h2::Error>() {
            return error.is_remote()
                && ((error.is_go_away() && error.reason() == Some(h2::Reason::NO_ERROR))
                    || (error.is_reset() && error.reason() == Some(h2::Reason::REFUSED_STREAM)));
        }
        source = cause.source();
    }
    false
}

/// True if `now` falls within the certificate's `[not_before, not_after]`
/// validity window (bounds inclusive).
fn cert_is_currently_valid(not_before: SystemTime, not_after: SystemTime, now: SystemTime) -> bool {
    now >= not_before && now <= not_after
}

// Helper function to validate client certificate against database
pub async fn validate_client_certificate(
    cert_der: &[u8],
    services: &Services,
) -> anyhow::Result<Option<KubernetesIdentity>> {
    // Convert DER to PEM format for comparison
    let cert_pem = der_to_pem(cert_der);

    let db = &services.db;

    let cert = deserialize_certificate(&cert_pem)?;

    // Reject certificates outside their validity period.
    let validity = &cert.tbs_certificate.validity;
    if !cert_is_currently_valid(
        validity.not_before.to_system_time(),
        validity.not_after.to_system_time(),
        SystemTime::now(),
    ) {
        warn!("Client certificate is outside its validity period");
        return Ok(None);
    }

    // Check if certificate is revoked (by serial number)
    let serial_b64 = serialize_certificate_serial(&cert);
    if CertificateRevocation::Entity::find()
        .filter(CertificateRevocation::Column::SerialNumberBase64.eq(&serial_b64))
        .one(db)
        .await?
        .is_some()
    {
        warn!(serial = %serial_b64, "Client certificate is revoked");
        return Ok(None);
    }

    // Find all certificate credentials and match against the provided certificate
    let cert_credentials = CertificateCredential::Entity::find()
        .find_with_related(warpgate_db_entities::User::Entity)
        .all(db)
        .await?;

    for (cert_credential, users) in cert_credentials {
        if let Some(user) = users.into_iter().next() {
            // Normalize both certificates for comparison
            let stored_cert = normalize_certificate_pem(&cert_credential.certificate_pem);
            let provided_cert = normalize_certificate_pem(&cert_pem);

            if stored_cert == provided_cert {
                debug!(
                    user = user.username,
                    cert_label = cert_credential.label,
                    "Client certificate validated for user"
                );

                let credential_id = cert_credential.id;
                // Update last_used timestamp
                let mut active_model: CertificateCredential::ActiveModel = cert_credential.into();
                active_model.last_used = Set(Some(OffsetDateTime::now_utc()));
                if let Err(e) = active_model.update(db).await {
                    warn!("Failed to update certificate last_used timestamp: {}", e);
                }

                return Ok(Some(KubernetesIdentity::User {
                    user: User::try_from(user)?,
                    credential: TransportCredential::ClientCertificate(credential_id),
                }));
            }
        }
    }

    Ok(None)
}

fn der_to_pem(der_bytes: &[u8]) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose;
    let cert_b64 = general_purpose::STANDARD.encode(der_bytes);
    let cert_lines: Vec<String> = cert_b64
        .chars()
        .collect::<Vec<char>>()
        .chunks(64)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect();

    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        cert_lines.join("\n")
    )
}

fn normalize_certificate_pem(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<Vec<&str>>()
        .join("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{upstream_client_builder, upstream_retry_policy};

    fn client_builder() -> reqwest::ClientBuilder {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        reqwest::Client::builder()
    }

    /// Accepts connections and either closes them straight away or holds them
    /// open without answering, so every TLS handshake fails or stalls.
    /// Returns a URL on it and a count of accepted connections.
    async fn tls_failing_server(stall: bool) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/version", listener.local_addr().unwrap());
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            let mut held = vec![];
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                if stall {
                    held.push(stream);
                }
            }
        });
        (url, accepted)
    }

    /// Plaintext HTTP/2 server that resets every stream with REFUSED_STREAM.
    /// Returns a URL on it and a count of requests seen.
    async fn refusing_server() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/version", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((_, mut respond))) = connection.accept().await {
                        counter.fetch_add(1, Ordering::SeqCst);
                        respond.send_reset(h2::Reason::REFUSED_STREAM);
                    }
                });
            }
        });
        (url, requests)
    }

    async fn attempts(client: reqwest::Client, stall: bool) -> usize {
        let (url, accepted) = tls_failing_server(stall).await;
        let error = client.get(&url).send().await.unwrap_err();
        assert!(error.is_connect(), "{error:?}");
        accepted.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn failed_handshakes_are_resent() {
        let client = client_builder()
            .retry(upstream_retry_policy("127.0.0.1".into()))
            .build()
            .unwrap();
        // The first attempt and two resends.
        assert_eq!(attempts(client, false).await, 3);

        let client = client_builder().build().unwrap();
        assert_eq!(attempts(client, false).await, 1);
    }

    #[tokio::test]
    async fn connect_timeouts_are_not_resent() {
        let client = client_builder()
            .connect_timeout(Duration::from_millis(100))
            .retry(upstream_retry_policy("127.0.0.1".into()))
            .build()
            .unwrap();
        assert_eq!(attempts(client, true).await, 1);
    }

    #[tokio::test]
    async fn refused_streams_are_still_resent() {
        // Setting a classifier replaces reqwest's default protocol-NACK
        // retries, so this checks the h2 branch of is_safe_to_resend keeps them.
        let requests = async |policy| {
            let (url, requests) = refusing_server().await;
            let client = client_builder()
                .http2_prior_knowledge()
                .retry(policy)
                .build()
                .unwrap();
            client.get(&url).send().await.unwrap_err();
            requests.load(Ordering::SeqCst)
        };
        assert_eq!(requests(upstream_retry_policy("127.0.0.1".into())).await, 3);
        assert_eq!(requests(reqwest::retry::never()).await, 1);
    }

    /// Answers every HTTP/1.1 request with `response` and counts requests.
    async fn canned_server(response: String) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (url, requests)
    }

    #[tokio::test]
    async fn redirects_are_passed_through() {
        let (internal, internal_hits) = canned_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret".into(),
        )
        .await;
        let (api, _) = canned_server(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {internal}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ))
        .await;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = upstream_client_builder(&api).build().unwrap();
        let response = client
            .get(format!("{api}/api/v1/namespaces/default/services/x/proxy/"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(internal_hits.load(Ordering::SeqCst), 0);
    }
}
