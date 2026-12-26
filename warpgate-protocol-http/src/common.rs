use core::str;
use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Context;
use http::StatusCode;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use poem::error::InternalServerError;
use poem::session::{CookieConfig, Session};
use poem::web::cookie::CookieJar;
use poem::web::{Data, Redirect};
use poem::{Endpoint, EndpointExt, FromRequest, IntoResponse, Request, Response};
use sea_orm::EntityTrait;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tracing::Instrument;
use uuid::Uuid;
use warpgate_common::auth::{AuthResult, AuthState, AuthStateUserInfo, CredentialKind};
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{Protocol, UserSessionId, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
pub use warpgate_common_http::auth::is_localhost_host;
use warpgate_common_http::ext::is_navigation_request;
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
    X_WARPGATE_CLUSTER_IDENTITY, X_WARPGATE_CLUSTER_IDENTITY_TOKEN, X_WARPGATE_TOKEN,
    is_cluster_peer_request,
};
use warpgate_core::{ConfigProvider, vet_credential_bearer};
use warpgate_db_entities::User;
use warpgate_sso::WarpgateIdToken;

use crate::middleware::{SurfacePath, assert_mfa_setup_gate};
use crate::path_matcher::endpoint_pattern_matches;
use crate::session::SessionStore;
use crate::session_storage::SharedSessionStorage;

pub const PROTOCOL_NAME: Protocol = Protocol::Http;
static TARGET_SESSION_KEY: &str = "target_name";
static AUTH_SESSION_KEY: &str = "auth";
static AUTH_SSO_LOGIN_STATE: &str = "auth_sso_login_state";
static AUTH_VIA_SSO_SESSION_KEY: &str = "auth_via_sso";
pub static SESSION_COOKIE_NAME: &str = "warpgate-http-session";

/// The session cookie's shape — name and (absence of) signing — defined once:
/// the `ServerSession` middleware writes the cookie through this config, and
/// [`storage_session_id`] reads it back through the same one. `max_age` is
/// applied at the middleware wiring, where the write happens.
pub fn session_cookie_config() -> CookieConfig {
    CookieConfig::default()
        .secure(false)
        .name(SESSION_COOKIE_NAME)
}

/// The browser session's storage id from the request's cookie — poem keeps it
/// only there, never inside the session entries.
pub fn storage_session_id(jar: &CookieJar) -> Option<String> {
    session_cookie_config().get_cookie_value(jar)
}

/// Deferred rekey after authorization
pub struct SessionRotation {
    storage: SharedSessionStorage,
    stored_id: Option<String>,
}

impl SessionRotation {
    /// None if rotation not needed
    pub async fn for_request(req: &Request) -> Result<Option<Self>, WarpgateError> {
        // don't try to rotate forwarded reqs
        if is_cluster_peer_request(req) {
            return Ok(None);
        }
        let jar = <&CookieJar>::from_request_without_body(req)
            .await
            .context("CookieJar not in request")?;
        let storage = Data::<&SharedSessionStorage>::from_request_without_body(req)
            .await
            .context("SharedSessionStorage not in request")?;
        Ok(Some(Self {
            storage: (*storage).clone(),
            stored_id: storage_session_id(jar),
        }))
    }

    pub async fn apply(self, session: &Session) -> Result<(), WarpgateError> {
        self.storage
            .rotate_session_id(self.stored_id, session)
            .await
    }
}

pub fn host_is_subdomain_of_or_equal(host: &str, base_domain: &str) -> bool {
    let base = base_domain.trim_start_matches('.');
    host == base || host.ends_with(&format!(".{base}"))
}

/// Whether a request may present a session cookie, given the configured base
/// host: the base host itself, its subdomains, or localhost (for development
/// against a non-localhost deployment). A request whose host cannot be
/// determined proves nothing and is refused — this check must not fail open.
fn session_host_is_authorized(request_host: Option<&str>, base_host: &str) -> bool {
    let Some(host) = request_host else {
        return false;
    };
    host_is_subdomain_of_or_equal(host, base_host)
        || (is_localhost_host(host) && !is_localhost_host(base_host))
}

/// A state-changing or WebSocket request came from a page on another origin.
/// The authorization in its session must not count. The cookie is
/// `SameSite=None` on HTTPS and applies to all subdomains
fn is_cross_origin_request(req: &Request, request_host: Option<&str>) -> bool {
    let headers = req.headers();

    let is_websocket = headers
        .get(http::header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));

    if req.method().is_safe() && !is_websocket {
        return false;
    }

    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"cross-site" || v.as_bytes() == b"same-site")
    {
        return true;
    }

    let Some(source) = headers
        .get(http::header::ORIGIN)
        .or_else(|| headers.get(http::header::REFERER))
    else {
        return false;
    };

    // Only the host is compared. The listener speaks TLS only, so the scheme
    // adds nothing, and the port is routinely stripped or rewritten by reverse
    // proxies while Warpgate serves nothing on another port of the same host.
    match (header_url_host(source), request_host) {
        (Some(host), Some(request_host)) => !host.eq_ignore_ascii_case(request_host),
        // An opaque ("null") or unparsable origin is never ours.
        _ => true,
    }
}

fn header_url_host(value: &http::HeaderValue) -> Option<String> {
    let url = url::Url::parse(value.to_str().ok()?).ok()?;
    url.host_str().map(str::to_owned)
}

/// A state-changing request passes if its page is on this host, the base
/// host or one of its subdomains. That includes a target's page. Use this
/// only for what a target may do to the session anyway. A request without
/// `Origin`, `Referer` or `Sec-Fetch-Site` passes too.
///
/// `Origin: null` is refused. A browser sends it under a `no-referrer` or
/// `same-origin` referrer policy
pub async fn is_request_from_session_host(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> bool {
    let request_host = ctx.trusted_hostname(req);
    if !is_cross_origin_request(req, request_host.as_deref()) {
        return true;
    }
    let Some(origin_host) = req
        .headers()
        .get(http::header::ORIGIN)
        .and_then(header_url_host)
    else {
        return false;
    };
    ctx.services()
        .config
        .lock()
        .await
        .external_host_name()
        .is_some_and(|base_host| host_is_subdomain_of_or_equal(&origin_host, &base_host))
}

/// restricted sessions are only allowed to access the API parts needed for login/logout and captive MFA flow
fn is_session_restricted_on_host(request_host: Option<&str>, control_plane_host: &str) -> bool {
    request_host.is_none_or(|host| {
        !host.eq_ignore_ascii_case(control_plane_host) && !is_localhost_host(host)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum SessionUse {
    Full,
    /// The authorization in the session does not count
    WithoutAuth,
    /// Handlers get an empty session
    Hidden,
    /// The stored session is cleared
    Revoked,
}

/// Target traffic only gets the host check. Targets do their own CSRF checks
fn session_use(
    authorized: bool,
    surface: Option<SurfacePath>,
    request_host: Option<&str>,
    base_host: Option<&str>,
    control_plane_host: Option<&str>,
    cross_origin: bool,
) -> SessionUse {
    if authorized && base_host.is_some_and(|host| !session_host_is_authorized(request_host, host)) {
        return SessionUse::Revoked;
    }
    let Some(surface) = surface else {
        return SessionUse::Full;
    };
    // A session that is not authorized yet can already hold an SSO login
    if surface != SurfacePath::Bootstrap
        && control_plane_host.is_some_and(|host| is_session_restricted_on_host(request_host, host))
    {
        return SessionUse::Hidden;
    }
    if authorized && cross_origin {
        return SessionUse::WithoutAuth;
    }
    SessionUse::Full
}

#[derive(Serialize, Deserialize)]
pub struct SsoLoginState {
    pub token: WarpgateIdToken,
    pub provider: String,
    pub supports_single_logout: bool,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub sid: Option<String>,
}

impl SsoLoginState {
    fn parse(json: &str) -> Option<Self> {
        serde_json::from_str(json).ok()
    }

    // HACK: for getting the session state out of an already serialized session
    pub fn from_session_entries(entries: &BTreeMap<String, serde_json::Value>) -> Option<Self> {
        Self::parse(entries.get(AUTH_SSO_LOGIN_STATE)?.as_str()?)
    }
}

pub trait SessionExt {
    fn get_target_name(&self) -> Option<String>;
    fn set_target_name(&self, target_name: String);
    fn get_auth(&self) -> Option<SessionAuthorization>;
    fn set_auth(&self, auth: SessionAuthorization);
    /// The Warpgate session id of this browser session, once one has been
    /// registered for it. Unlike [`session_id_for_request`] this never creates
    /// one.
    fn get_session_id(&self) -> Option<UserSessionId>;

    fn get_sso_login_state(&self) -> Option<SsoLoginState>;
    fn set_sso_login_state(&self, token: SsoLoginState);

    /// The login that authorized this session included an SSO credential.
    /// [`Self::get_sso_login_state`] is no substitute. It is set as soon as an
    /// SSO credential validates, even if another user ends up authorized
    fn logged_in_via_sso(&self) -> bool;
}

impl SessionExt for Session {
    fn get_target_name(&self) -> Option<String> {
        self.get(TARGET_SESSION_KEY)
    }

    fn set_target_name(&self, target_name: String) {
        self.set(TARGET_SESSION_KEY, target_name);
    }

    fn get_auth(&self) -> Option<SessionAuthorization> {
        self.get(AUTH_SESSION_KEY)
    }

    fn set_auth(&self, auth: SessionAuthorization) {
        self.set(AUTH_SESSION_KEY, auth);
    }

    fn get_session_id(&self) -> Option<UserSessionId> {
        self.get(crate::session::SESSION_ID_SESSION_KEY)
    }

    fn get_sso_login_state(&self) -> Option<SsoLoginState> {
        SsoLoginState::parse(&self.get::<String>(AUTH_SSO_LOGIN_STATE)?)
    }

    fn set_sso_login_state(&self, state: SsoLoginState) {
        if let Ok(json) = serde_json::to_string(&state) {
            self.set(AUTH_SSO_LOGIN_STATE, json);
        }
    }

    fn logged_in_via_sso(&self) -> bool {
        self.get(AUTH_VIA_SSO_SESSION_KEY) == Some(true)
    }
}

pub async fn is_user_admin(ctx: &AuthenticatedRequestContext) -> poem::Result<bool> {
    // A user is an administrator if they hold any admin permission. Resolved through the one
    // shared permission loader so this can't drift from the endpoint gate or the /info UI.
    Ok(warpgate_admin::api::admin_permission_set(ctx)
        .await
        .map_err(InternalServerError)?
        .is_admin())
}

pub async fn _inner_auth<E: Endpoint + 'static>(
    ep: Arc<E>,
    req: Request,
) -> poem::Result<Option<E::Output>> {
    let ctx = Option::<Data<&AuthenticatedRequestContext>>::from_request_without_body(&req).await?;
    if ctx.is_none() {
        return Ok(None);
    }
    return ep.call(req).await.map(Some);
}

// TODO unify both based on the accept header
pub fn endpoint_auth<E: Endpoint + 'static>(e: E) -> impl Endpoint<Output = E::Output> {
    e.around(|ep, req| async move {
        _inner_auth(ep, req)
            .await?
            .ok_or_else(|| poem::Error::from_status(StatusCode::UNAUTHORIZED))
    })
}

pub fn page_auth<E: Endpoint + 'static>(e: E) -> impl Endpoint {
    e.around(|ep, req| async move {
        let err_resp = gateway_redirect(&req).into_response();
        Ok(_inner_auth(ep, req)
            .await?
            .map_or(err_resp, IntoResponse::into_response))
    })
}

pub fn redirect_navigations(
    req: &Request,
    location: String,
    fallback_status: StatusCode,
) -> Response {
    if !is_navigation_request(req) {
        return Response::builder().status(fallback_status).finish();
    }

    Redirect::temporary(location).into_response()
}

pub fn gateway_redirect(req: &Request) -> Response {
    let path = req
        .original_uri()
        .path_and_query()
        .map_or_else(String::new, ToString::to_string);

    redirect_navigations(
        req,
        format!(
            "/@warpgate#/login?next={}",
            utf8_percent_encode(&path, NON_ALPHANUMERIC),
        ),
        StatusCode::UNAUTHORIZED,
    )
}

pub async fn get_or_create_auth_state_for_request(
    req: &Request,
    username: &str,
    ctx: &UnauthenticatedRequestContext,
    rate_limit_credential_type: Option<&str>,
) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
    let client_ip = get_client_ip_addr(req, ctx.services()).await;

    if let Some(state) = get_auth_state_for_request(req, ctx).await? {
        let reusable = {
            let state = state.lock().await;
            // A terminally rejected attempt can never accept another
            // credential, so a retry must start a fresh one.
            username_eq_ci(&state.user_info().username, username)
                && !matches!(state.verify(), AuthResult::Rejected)
        };
        if reusable {
            return Ok(state);
        }
    }

    // Pass the browser session id so the auth state is keyed by it: a web
    // approval landing on another node resolves the owner from the session's
    // `node_id` in the DB (see `api::auth::auth_state_owner`).
    let session_id = session_id_for_request(req, ctx).await?;

    let state = ctx
        .services()
        .create_auth_state(
            &session_id,
            username,
            crate::common::PROTOCOL_NAME,
            "",
            &[
                CredentialKind::Password,
                CredentialKind::Sso,
                CredentialKind::Totp,
            ],
            client_ip,
            rate_limit_credential_type,
        )
        .await?;

    Ok(state)
}

/// The login attempt in progress on this browser session, if any. Auth states
/// are keyed by session id, so the session itself is the lookup key and there is
/// nothing to keep in sync.
pub async fn get_auth_state_for_request(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
) -> Result<Option<Arc<Mutex<AuthState>>>, WarpgateError> {
    let session = <&Session>::from_request_without_body(req)
        .await
        .context("Session not in request")?;

    let Some(session_id) = session.get_session_id() else {
        return Ok(None);
    };

    Ok(ctx
        .services()
        .auth_state_store
        .lock()
        .await
        .get(&session_id))
}

pub async fn session_id_for_request(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
) -> Result<UserSessionId, WarpgateError> {
    let session_middleware = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req)
        .await
        .context("SessionStore not in request")?;

    let server_handle = session_middleware
        .lock()
        .await
        .handle_for_request(req, ctx)
        .await
        .context("creating session handle")?;

    Ok(server_handle.lock().await.user_session_id())
}

pub async fn authorize_session(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    user_info: AuthStateUserInfo,
    login: &AuthState,
) -> Result<(), WarpgateError> {
    let session_middleware = Data::<&Arc<Mutex<SessionStore>>>::from_request_without_body(req)
        .await
        .context("SessionStore not in request")?;
    let session = <&Session>::from_request_without_body(req)
        .await
        .context("Session not in request")?;

    let mut server_handle = session_middleware
        .lock()
        .await
        .handle_for_request(req, ctx)
        .await
        .context("resolving session handle")?;

    // session user cannot be switched, so a second attempt should kill
    // thi session and init a new one
    let attributed = server_handle
        .lock()
        .await
        .set_user_info(user_info.clone())
        .await;
    match attributed {
        Ok(()) => {}
        Err(WarpgateError::UserSessionAlreadyAttributed) => {
            let old_id = server_handle.lock().await.user_session_id();
            {
                let mut store = session_middleware.lock().await;
                store.remove_session(session);
            }
            ctx.services()
                .state
                .lock()
                .await
                .remove_session(old_id)
                .await;
            session.clear();
            server_handle = session_middleware
                .lock()
                .await
                .handle_for_request(req, ctx)
                .await
                .context("registering replacement session")?;
            server_handle
                .lock()
                .await
                .set_user_info(user_info.clone())
                .await?;
        }
        Err(error) => return Err(error),
    }

    if let Some(rotation) = SessionRotation::for_request(req).await? {
        rotation.apply(session).await?;
    }

    session.set_auth(SessionAuthorization::User {
        user_id: user_info.id,
        username: user_info.username,
    });
    session.set(
        AUTH_VIA_SSO_SESSION_KEY,
        login.authenticated_with(CredentialKind::Sso),
    );
    warpgate_common_http::auth::stamp_session_auth_time(session);

    Ok(())
}

/// Authorization for a request from an authenticated cluster peer. The proxying
/// node forwards the acting user's id in `x-warpgate-cluster-identity` (see
/// `cluster_proxy::proxy_or_serve`), so the request runs here as that user.
/// `x-warpgate-cluster-identity-token` marks that user as token-authenticated.
/// Without the identity header the peer acts as a bare cluster peer. An id that no
/// longer resolves to a user fails closed (unauthenticated).
async fn cluster_request_authorization(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> poem::Result<Option<RequestAuthorization>> {
    let Some(header) = req.headers().get(&X_WARPGATE_CLUSTER_IDENTITY) else {
        return Ok(Some(RequestAuthorization::ClusterPeer));
    };
    let Some(user_id) = header.to_str().ok().and_then(|s| s.parse::<Uuid>().ok()) else {
        return Ok(None);
    };
    Ok(User::Entity::find_by_id(warpgate_common::UserId(user_id))
        .one(&ctx.services().db)
        .await
        .map_err(poem::error::InternalServerError)?
        .map(|user| {
            if req
                .headers()
                .contains_key(&X_WARPGATE_CLUSTER_IDENTITY_TOKEN)
            {
                RequestAuthorization::UserToken {
                    user_id: user.id,
                    username: user.username,
                }
            } else {
                RequestAuthorization::Session(SessionAuthorization::User {
                    user_id: user.id,
                    username: user.username,
                })
            }
        }))
}

/// Resolves an API token to its user, applying the same account-status checks a
/// login goes through. `None` for an unknown token or for a user who may not
/// authenticate right now — the caller can't tell the two apart, by design.
async fn user_for_api_token(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    token: &str,
) -> Result<Option<warpgate_common::User>, WarpgateError> {
    let services = ctx.services();
    let remote_ip = get_client_ip_addr(req, services).await;

    // Checked ahead of the lookup so a blocked caller can't use this as a
    // token-existence oracle.
    if let Some(ip) = remote_ip
        && services
            .login_protection
            .check_ip_blocked(&ip)
            .await?
            .is_some()
    {
        tracing::warn!("API token presented from a blocked IP: {ip}");
        return Ok(None);
    }

    let Some(token) = services.config_provider.validate_api_token(token).await? else {
        return Ok(None);
    };
    let user = token.user;

    if !vet_credential_bearer(&services.login_protection, &user, remote_ip).await? {
        return Ok(None);
    }

    Ok(Some(user))
}

async fn token_authorization(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
) -> poem::Result<Option<RequestAuthorization>> {
    let Some(token) = req.headers().get(&X_WARPGATE_TOKEN) else {
        return Ok(None);
    };
    let token = token.to_str().map_err(poem::error::BadRequest)?;

    if (*ctx.services().admin_token)
        .as_ref()
        .is_some_and(|admin_token| {
            // Use constant time comparison to prevent timing attacks
            admin_token
                .expose_secret()
                .as_bytes()
                .ct_eq(token.as_bytes())
                .into()
        })
    {
        return Ok(Some(RequestAuthorization::AdminToken));
    }

    let Some(user) = user_for_api_token(req, ctx, token).await? else {
        return Ok(None);
    };
    let allowed = ctx
        .services()
        .config
        .lock()
        .await
        .store
        .http
        .user_api_token_allowed_endpoints
        .as_ref()
        .is_none_or(|list| {
            list.iter()
                .any(|e| endpoint_pattern_matches(e, req.method().as_str(), req.uri().path()))
        });
    if !allowed {
        tracing::warn!(
            session_username = %user.username,
            "API token denied for {} {}: not in http.user_api_token_allowed_endpoints",
            req.method(),
            req.uri().path(),
        );
        return Err(poem::Error::from_status(StatusCode::FORBIDDEN));
    }
    Ok(Some(RequestAuthorization::UserToken {
        user_id: user.id,
        username: user.username,
    }))
}

pub async fn inject_request_authorization<E: Endpoint + 'static>(
    ep: Arc<E>,
    mut req: Request,
) -> poem::Result<E::Output> {
    // Reinject a per-request copy so the parameter cache is request-scoped
    // rather than shared with the startup singleton.
    let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
        .await?
        .for_request();
    let session = <&Session>::from_request_without_body(&req).await?.clone();
    let is_cluster_peer = is_cluster_peer_request(&req);
    let surface = SurfacePath::classify(req.method(), req.uri().path());

    let mut session_auth = session.get_auth();
    // A forwarded request's Host is the cluster SNI name. The host rules would
    // reject a session that is fine
    if !is_cluster_peer {
        let request_host = ctx.trusted_hostname(&req);
        // Host binding only means something when `external_host` pins an
        // origin. Without it the external URL is derived from Host header
        let (base_host, control_plane_host) = {
            let config = ctx.services().config.lock().await;
            (config.external_host_name(), config.control_plane_host())
        };
        let session_use = session_use(
            session_auth.is_some(),
            surface,
            request_host.as_deref(),
            base_host.as_deref(),
            control_plane_host.as_deref(),
            is_cross_origin_request(&req, request_host.as_deref()),
        );
        match session_use {
            SessionUse::Full => {}
            SessionUse::WithoutAuth => tracing::warn!(
                "Session cookie ignored for cross-origin {} {}",
                req.method(),
                req.uri().path()
            ),
            SessionUse::Hidden => {
                tracing::debug!(
                    "Session cookie ignored for {} {} on non-control-plane host {request_host:?}",
                    req.method(),
                    req.uri().path(),
                );
                req.extensions_mut().insert(Session::default());
            }
            SessionUse::Revoked => {
                tracing::warn!(
                    "Session cookie rejected: request host {request_host:?} is not authorized (base host: {base_host:?}). Clearing session."
                );
                session.clear();
            }
        }
        if session_use != SessionUse::Full {
            session_auth = None;
        }
    }

    let auth = if let Some(auth) = session_auth {
        Some(RequestAuthorization::Session(auth))
    } else if is_cluster_peer {
        cluster_request_authorization(&ctx, &req).await?
    } else {
        token_authorization(&ctx, &req).await?
    };

    let Some(auth) = auth else {
        return Ok(ep.data(ctx).call(req).await?);
    };

    // The only place the user enters the request's log span: before this
    // point the cookie may still be rejected
    let span = match &auth {
        RequestAuthorization::UserToken { username, .. } => {
            tracing::info_span!("API token", session_username = %username)
        }
        RequestAuthorization::Session(auth) => {
            tracing::info_span!("Session", session_username = %auth.username())
        }
        RequestAuthorization::AdminToken | RequestAuthorization::ClusterPeer => {
            tracing::Span::none()
        }
    };
    // build context and attach it instead of raw authorization
    let actx = ctx.to_authenticated(auth);
    // The node that received a forwarded request from the browser has
    // already applied the gate. This node cannot tell whether that
    // session logged in via SSO
    if !is_cluster_peer {
        assert_mfa_setup_gate(&actx, surface, &req, &session).await?;
    }
    Ok(ep.data(actx).data(ctx).call(req).instrument(span).await?)
}

#[cfg(test)]
mod tests {
    use super::{StatusCode, gateway_redirect, host_is_subdomain_of_or_equal};

    const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

    #[test]
    fn gateway_redirect_navigation_redirects_to_login() {
        for mode in [None, Some("navigate")] {
            let mut req = poem::Request::builder()
                .uri_str("/api/data")
                .header("accept", BROWSER_ACCEPT);
            if let Some(mode) = mode {
                req = req.header("sec-fetch-mode", mode);
            }
            let resp = gateway_redirect(&req.finish());
            assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
            let location = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            assert!(location.starts_with("/@warpgate#/login"));
        }
    }

    #[test]
    fn gateway_redirect_fetch_gets_401() {
        // https://github.com/warp-tech/warpgate/issues/1989
        let cases = [
            (None, None),
            (Some("*/*"), None),
            (Some("application/json"), Some("cors")),
            (Some(BROWSER_ACCEPT), Some("cors")),
            (Some(BROWSER_ACCEPT), Some("same-origin")),
            (Some(BROWSER_ACCEPT), Some("no-cors")),
        ];
        for (accept, mode) in cases {
            let mut req = poem::Request::builder().uri_str("/api/data");
            if let Some(accept) = accept {
                req = req.header("accept", accept);
            }
            if let Some(mode) = mode {
                req = req.header("sec-fetch-mode", mode);
            }
            let resp = gateway_redirect(&req.finish());
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{accept:?} {mode:?}"
            );
        }
    }

    #[test]
    fn session_host_check_fails_closed() {
        use super::session_host_is_authorized;

        assert!(session_host_is_authorized(
            Some("example.com"),
            "example.com"
        ));
        assert!(session_host_is_authorized(
            Some("app.example.com"),
            "example.com"
        ));
        assert!(session_host_is_authorized(Some("localhost"), "example.com"));
        assert!(!session_host_is_authorized(
            Some("evil-example.com"),
            "example.com"
        ));
        assert!(session_host_is_authorized(Some("localhost"), "localhost"));
        // The localhost exception is for developing against a real deployment,
        // not a blanket pass when the deployment itself is localhost.
        assert!(!session_host_is_authorized(Some("127.0.0.5"), "localhost"));
        // A host that cannot be determined proves nothing.
        assert!(!session_host_is_authorized(None, "example.com"));
    }

    #[test]
    fn cross_origin_warpgate_requests() {
        use http::Method;

        use super::is_cross_origin_request;

        let check = |method: Method, path: &str, headers: &[(&str, &str)]| {
            let mut req = poem::Request::builder().method(method).uri_str(path);
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            is_cross_origin_request(&req.finish(), Some("example.com"))
        };
        let api = "/@warpgate/admin/api/sessions/x/close";
        let evil = [("origin", "https://evil.example")];

        assert!(check(Method::POST, api, &evil));
        assert!(check(Method::POST, api, &[("origin", "null")]));
        assert!(check(
            Method::POST,
            api,
            &[("sec-fetch-site", "cross-site")]
        ));
        assert!(check(
            Method::GET,
            "/@warpgate/api/x/stream",
            &[("upgrade", "websocket"), ("origin", "https://evil.example")]
        ));
        // Target pages on subdomains share the cookie but not the trust.
        assert!(check(
            Method::POST,
            api,
            &[
                ("origin", "https://app.example.com"),
                ("sec-fetch-site", "same-site")
            ]
        ));
        assert!(check(Method::POST, api, &[("sec-fetch-site", "same-site")]));
        assert!(check(
            Method::POST,
            api,
            &[("referer", "https://evil.example/page")]
        ));
        assert!(!check(
            Method::POST,
            api,
            &[("origin", "https://example.com")]
        ));
        // Proxies strip or rewrite the port, so only the host counts.
        assert!(!check(
            Method::POST,
            api,
            &[
                ("origin", "https://Example.com:8443"),
                ("sec-fetch-site", "same-origin")
            ]
        ));
        assert!(!check(
            Method::POST,
            api,
            &[("referer", "https://example.com/@warpgate")]
        ));
        // Non-browser clients send none of the headers.
        assert!(!check(Method::POST, api, &[]));
        // Navigations and reads are not state changes.
        assert!(!check(Method::GET, api, &evil));
    }

    #[test]
    fn session_use_precedence() {
        use super::{SessionUse, SurfacePath, session_use};

        let base = Some("example.com");
        let check = |authorized, surface, host, cross_origin| {
            session_use(authorized, surface, Some(host), base, base, cross_origin)
        };
        let api = Some(SurfacePath::OtherWarpgate);
        let bootstrap = Some(SurfacePath::Bootstrap);

        assert_eq!(check(true, api, "example.com", false), SessionUse::Full);
        assert_eq!(
            check(true, api, "example.com", true),
            SessionUse::WithoutAuth
        );
        assert_eq!(check(false, api, "example.com", true), SessionUse::Full);

        // A target's host only gets the bootstrap paths
        assert_eq!(check(true, api, "t.example.com", false), SessionUse::Hidden);
        assert_eq!(
            check(false, api, "t.example.com", false),
            SessionUse::Hidden
        );
        assert_eq!(
            check(true, Some(SurfacePath::MfaSetup), "t.example.com", false),
            SessionUse::Hidden
        );
        assert_eq!(
            check(true, bootstrap, "t.example.com", false),
            SessionUse::Full
        );
        assert_eq!(
            check(true, bootstrap, "t.example.com", true),
            SessionUse::WithoutAuth
        );

        // Target traffic is the target's business
        assert_eq!(check(true, None, "t.example.com", true), SessionUse::Full);

        assert_eq!(check(true, api, "evil.test", false), SessionUse::Revoked);
        assert_eq!(check(true, None, "evil.test", false), SessionUse::Revoked);
        assert_eq!(check(false, api, "evil.test", false), SessionUse::Hidden);
        assert_eq!(check(false, None, "evil.test", false), SessionUse::Full);

        // No `external_host`: no host rule applies
        assert_eq!(
            session_use(true, api, Some("anything.test"), None, None, false),
            SessionUse::Full
        );
        assert_eq!(
            session_use(true, api, Some("anything.test"), None, None, true),
            SessionUse::WithoutAuth
        );
    }

    #[test]
    fn session_restricted_off_the_control_plane() {
        use super::is_session_restricted_on_host;

        assert!(!is_session_restricted_on_host(
            Some("example.com"),
            "example.com"
        ));
        assert!(!is_session_restricted_on_host(
            Some("EXAMPLE.com"),
            "example.com"
        ));
        assert!(is_session_restricted_on_host(
            Some("t.example.com"),
            "example.com"
        ));
        assert!(!is_session_restricted_on_host(
            Some("localhost"),
            "example.com"
        ));
        assert!(is_session_restricted_on_host(None, "example.com"));
    }

    #[test]
    fn test_host_is_subdomain_of_or_equal() {
        assert!(host_is_subdomain_of_or_equal("example.com", "example.com"));
        assert!(host_is_subdomain_of_or_equal(
            "foo.example.com",
            "example.com"
        ));
        assert!(host_is_subdomain_of_or_equal(
            "foo.example.com",
            ".example.com"
        ));
        assert!(!host_is_subdomain_of_or_equal(
            "evil-example.com",
            "example.com"
        ));
    }
}
