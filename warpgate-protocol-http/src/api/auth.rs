use std::sync::Arc;

use anyhow::bail;
use poem::session::Session;
use poem::web::Data;
use poem::web::cookie::CookieJar;
use poem::web::websocket::WebSocket;
use poem::{FromRequest, IntoResponse, Request, handler};
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::types::ToJSON;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;
use warpgate_admin::api::cluster_proxy::{
    Owner, ReparseForwardedResponse, forwarded_error, parse_forwarded_body,
    proxy_or_serve_pending_login,
};
use warpgate_admin::approvals::{Approver, PendingApproval, resolve_pending_approval};
use warpgate_common::auth::{ApprovalKind, AuthCredential, AuthResult, AuthState, CredentialKind};
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{Secret, UserSessionId, WarpgateError};
use warpgate_common_http::auth::{AuthenticatedRequestContext, UnauthenticatedRequestContext};
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::approvals::{ApprovalDecision, ApprovalScope};
use warpgate_core::auth::submit_credential;
use warpgate_core::cluster::{ClusterNotification, refresh_notification_stream};
use warpgate_core::login_protection::FailedAttemptInfo;
use warpgate_core::{AuthorizedIdentity, Services};
use warpgate_db_entities::{Parameters, SessionApprovalRequest as SAR, UserSession};

use super::common::{emit_unknown_authentication_failed_event, local_logout_disabled, logout};
use crate::api::auth_scheme::AuthedSession;
use crate::common::{
    SessionExt, authorize_session, get_auth_state_for_request,
    get_or_create_auth_state_for_request, session_id_for_request,
};
use crate::session::SessionStore;
use crate::session_storage::SharedSessionStorage;
pub struct Api;

#[derive(Object)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Object)]
struct OtpLoginRequest {
    otp: String,
}

#[derive(Enum)]
enum ApiAuthState {
    NotStarted,
    Failed,
    PasswordNeeded,
    OtpNeeded,
    SsoNeeded,
    WebUserApprovalNeeded,
    PublicKeyNeeded,
    Success,
    IpBlocked,
    UserLocked,
    IpRejected,
}

#[derive(Object)]
struct LoginFailureResponse {
    state: ApiAuthState,
    /// True when the credential the client just submitted was rejected
    /// (as opposed to merely needing another factor). Lets the UI show an
    /// "incorrect credentials" message and avoid auto-advancing to another
    /// authentication method.
    credential_rejected: bool,
}

impl LoginFailureResponse {
    /// A failure that is not caused by an invalid credential (e.g. blocked IP,
    /// locked user, or simply a credential still being required).
    const fn state(state: ApiAuthState) -> Self {
        Self {
            state,
            credential_rejected: false,
        }
    }

    /// A failure caused by the client submitting an invalid credential.
    const fn credential_rejected(state: ApiAuthState) -> Self {
        Self {
            state,
            credential_rejected: true,
        }
    }
}

#[derive(ApiResponse)]
enum LoginResponse {
    #[oai(status = 201)]
    Success,

    #[oai(status = 401)]
    Failure(Json<LoginFailureResponse>),
}

#[derive(ApiResponse)]
enum LogoutResponse {
    #[oai(status = 201)]
    Success,

    #[oai(status = 403)]
    LocalLogoutDisabled,
}

#[derive(Object)]
struct AuthStateResponseInternal {
    pub id: String,
    pub protocol: String,
    pub address: Option<String>,
    pub started: OffsetDateTime,
    pub state: ApiAuthState,
    pub identification_string: String,
    /// When web-approval caching is enabled, the caching window in seconds;
    /// `None` when caching is disabled.
    pub web_approval_caching_grace_seconds: Option<i64>,
}

#[derive(Object)]
struct ApproveAuthRequest {
    scope: ApprovalScope,
}

#[derive(ApiResponse)]
enum ApprovalActionResponse {
    #[oai(status = 200)]
    Ok,
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AuthStateListResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<AuthStateResponseInternal>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum AuthStateResponse {
    #[oai(status = 200)]
    Ok(Json<AuthStateResponseInternal>),
    #[oai(status = 404)]
    NotFound,
}

const PREFERRED_NEED_CRED_ORDER: &[CredentialKind] = &[
    CredentialKind::PublicKey,
    CredentialKind::Password,
    CredentialKind::Totp,
    CredentialKind::Sso,
    CredentialKind::WebUserApproval,
];

impl From<AuthResult> for ApiAuthState {
    fn from(state: AuthResult) -> Self {
        match state {
            AuthResult::Rejected => Self::Failed,
            AuthResult::Need(kinds) => {
                let kind = PREFERRED_NEED_CRED_ORDER
                    .iter()
                    .find(|x| kinds.contains(x))
                    .or_else(|| kinds.iter().next());
                match kind {
                    Some(CredentialKind::Password) => Self::PasswordNeeded,
                    Some(CredentialKind::Totp) => Self::OtpNeeded,
                    Some(CredentialKind::Sso) => Self::SsoNeeded,
                    Some(CredentialKind::WebUserApproval) => Self::WebUserApprovalNeeded,
                    Some(CredentialKind::PublicKey) => Self::PublicKeyNeeded,
                    Some(CredentialKind::Certificate) => {
                        // Certificate authentication is not supported for HTTP protocol
                        // This credential type is primarily for Kubernetes
                        Self::Failed
                    }
                    None => Self::Failed,
                }
            }
            AuthResult::Accepted { .. } => Self::Success,
        }
    }
}

#[OpenApi]
impl Api {
    #[oai(path = "/auth/login", method = "post", operation_id = "login")]
    async fn api_auth_login(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        body: Json<LoginRequest>,
    ) -> poem::Result<LoginResponse> {
        on_login_owner(req, session, &ctx, Some(&body.to_json()), || {
            serve_login(req, &ctx, &body)
        })
        .await
    }

    #[oai(path = "/auth/otp", method = "post", operation_id = "otpLogin")]
    async fn api_auth_otp_login(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        body: Json<OtpLoginRequest>,
    ) -> poem::Result<LoginResponse> {
        on_login_owner(req, session, &ctx, Some(&body.to_json()), || {
            serve_otp_login(req, &ctx, &body.otp)
        })
        .await
    }

    #[oai(path = "/auth/logout", method = "post", operation_id = "logout")]
    async fn api_auth_logout(
        &self,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        session_middleware: Data<&Arc<Mutex<SessionStore>>>,
    ) -> poem::Result<LogoutResponse> {
        if local_logout_disabled(session, &*ctx.services().config.lock().await) {
            return Ok(LogoutResponse::LocalLogoutDisabled);
        }
        logout(session, &mut *session_middleware.lock().await);
        Ok(LogoutResponse::Success)
    }

    #[oai(
        path = "/auth/state",
        method = "get",
        operation_id = "get_default_auth_state"
    )]
    async fn api_default_auth_state(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<AuthStateResponse> {
        on_login_owner(req, session, &ctx, None::<&()>, || async {
            let services = ctx.services();
            let Some((state_arc, factor)) =
                get_or_restore_step_up_state(req, session, &ctx).await?
            else {
                return Ok(AuthStateResponse::NotFound);
            };
            let mut response = serialize_auth_state_inner(state_arc, services).await?;
            if let Some(factor) = factor {
                response.state = AuthResult::Need(std::iter::once(factor).collect()).into();
            }
            Ok(AuthStateResponse::Ok(Json(response)))
        })
        .await
    }

    #[oai(
        path = "/auth/state",
        method = "delete",
        operation_id = "cancel_default_auth"
    )]
    async fn api_cancel_default_auth(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
    ) -> poem::Result<AuthStateResponse> {
        on_login_owner(req, session, &ctx, None::<&()>, || async {
            let services = ctx.services();
            let Some(state_arc) = get_auth_state_for_request(req, &ctx).await? else {
                return Ok(AuthStateResponse::NotFound);
            };
            // Rejected first, so anything waiting on the state sees the outcome
            // before it is dropped.
            state_arc.lock().await.reject();
            if let Some(session_id) = session.get_session_id() {
                services
                    .auth_state_store
                    .lock()
                    .await
                    .remove_if_same(&session_id, &state_arc);
            }

            serialize_auth_state_inner(state_arc, services)
                .await
                .map(Json)
                .map(AuthStateResponse::Ok)
        })
        .await
    }

    #[oai(
        path = "/auth/web-auth-requests",
        method = "get",
        operation_id = "get_web_auth_requests"
    )]
    async fn get_web_auth_requests(
        &self,
        ctx: AuthedSession,
    ) -> poem::Result<AuthStateListResponse> {
        let services = ctx.services();

        let RequestAuthorization::Session(SessionAuthorization::User { username, .. }) = &ctx.auth
        else {
            return Ok(AuthStateListResponse::NotFound);
        };

        let requests = SAR::Entity::find()
            .filter(SAR::Column::Kind.eq(ApprovalKind::User))
            .filter(SAR::Column::Status.eq(SAR::ApprovalRequestStatus::Pending))
            .order_by_asc(SAR::Column::Started)
            .all(&services.db)
            .await
            .map_err(WarpgateError::from)?;

        let mut results = vec![];
        for request in requests {
            if username_eq_ci(&request.username, username) {
                results.push(request_to_auth_state(services, request).await?);
            }
        }

        Ok(AuthStateListResponse::Ok(Json(results)))
    }

    #[oai(
        path = "/auth/state/:id",
        method = "get",
        operation_id = "get_auth_state"
    )]
    async fn api_auth_state(
        &self,
        ctx: AuthedSession,
        Path(id): Path<UserSessionId>,
    ) -> poem::Result<AuthStateResponse> {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(AuthStateResponse::NotFound);
        };

        match SAR::find_user_approval(&ctx.services().db, user.username(), id).await? {
            Some(row) => request_to_auth_state(ctx.services(), row)
                .await
                .map(Json)
                .map(AuthStateResponse::Ok),
            None => Ok(AuthStateResponse::NotFound),
        }
    }

    #[oai(
        path = "/auth/state/:id/approve",
        method = "post",
        operation_id = "approve_auth"
    )]
    async fn api_approve_auth(
        &self,
        ctx: AuthedSession,
        id: Path<Uuid>,
        body: Json<ApproveAuthRequest>,
    ) -> poem::Result<ApprovalActionResponse> {
        resolve_own_approval(
            &ctx,
            UserSessionId(*id),
            ApprovalDecision::Approved(body.scope),
        )
        .await
    }

    #[oai(
        path = "/auth/state/:id/reject",
        method = "post",
        operation_id = "reject_auth"
    )]
    async fn api_reject_auth(
        &self,
        ctx: AuthedSession,
        id: Path<Uuid>,
    ) -> poem::Result<ApprovalActionResponse> {
        resolve_own_approval(&ctx, UserSessionId(*id), ApprovalDecision::Rejected).await
    }
}

/// Records the user's decision on their own pending approval — on the request
/// row, wherever the click lands: the row is written before the request's id
/// is announced anywhere, so it is always there to decide on, and the node
/// holding the login reads the decision back. When that node is this one, the
/// decision is delivered on the spot rather than left to the sweep's next
/// tick.
async fn resolve_own_approval(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
    decision: ApprovalDecision,
) -> poem::Result<ApprovalActionResponse> {
    let Some(user) = ctx.auth.as_full_user() else {
        return Ok(ApprovalActionResponse::NotFound);
    };

    let Some(row) =
        SAR::find_user_approval(&ctx.services().db, user.username(), session_id).await?
    else {
        return Ok(ApprovalActionResponse::NotFound);
    };
    let Some(pending) = PendingApproval::parse(ctx, row).await? else {
        return Ok(ApprovalActionResponse::NotFound);
    };

    if !resolve_pending_approval(ctx, Approver::TheUserThemselves, pending, decision).await? {
        return Ok(ApprovalActionResponse::NotFound);
    }

    // Best-effort: the decision is recorded, and the sweep delivers within a
    // tick to whichever node holds the login — this only spares a login held
    // *here* that wait.
    if let Err(error) = ctx
        .services()
        .apply_recorded_user_decision(&session_id)
        .await
    {
        warn!(%error, %session_id, "Failed to deliver a freshly recorded approval");
    }
    Ok(ApprovalActionResponse::Ok)
}

pub(crate) async fn record_failed_login_attempt(
    services: &Services,
    client_ip: Option<std::net::IpAddr>,
    username: &str,
    credential_type: &str,
) {
    let Some(ip) = client_ip else { return };
    let _ = services
        .login_protection
        .record_failed_attempt(FailedAttemptInfo {
            username: username.to_string(),
            remote_ip: ip,
            protocol: crate::common::PROTOCOL_NAME,
            credential_type: credential_type.to_string(),
        })
        .await;
}

/// The password step of a login, on the node that owns the browser session.
async fn serve_login(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    body: &LoginRequest,
) -> poem::Result<LoginResponse> {
    let services = ctx.services();
    let client_ip = get_client_ip_addr(req, services).await;

    // Check if IP is blocked
    if let Some(ip) = client_ip
        && let Some(block_info) = services.login_protection.check_ip_blocked(&ip).await?
    {
        warn!(
            ip = %ip,
            expires_at = %block_info.expires_at,
            "Login attempt from blocked IP"
        );
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::IpBlocked,
        ))));
    }

    // Password login can be disabled globally (e.g. SSO-only deployments).
    if ctx.parameters().await?.password_login_mode == Parameters::PasswordLoginMode::Disabled {
        warn!(username = %body.username, "Password login attempt while disabled");
        record_failed_login_attempt(services, client_ip, &body.username, "password").await;
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::Failed,
        ))));
    }

    // Check if user is locked
    if let Some(_lock_info) = services
        .login_protection
        .check_user_locked(&body.username)
        .await?
    {
        warn!(
            username = %body.username,
            "Login attempt for locked user"
        );
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::UserLocked,
        ))));
    }

    let state_arc = match get_or_create_auth_state_for_request(
        req,
        &body.username,
        ctx,
        Some("password"),
    )
    .await
    {
        Err(WarpgateError::UserNotFound(_)) => {
            let session_id = session_id_for_request(req, ctx).await?;
            emit_unknown_authentication_failed_event(
                session_id,
                client_ip,
                &body.username,
                "password",
                "unknown user",
            );
            return Ok(LoginResponse::Failure(Json(
                LoginFailureResponse::credential_rejected(ApiAuthState::Failed),
            )));
        }
        Err(WarpgateError::IpAddrNotAllowed(..)) => {
            let session_id = session_id_for_request(req, ctx).await?;
            emit_unknown_authentication_failed_event(
                session_id,
                client_ip,
                &body.username,
                "password",
                "IP address not allowed",
            );
            return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
                ApiAuthState::IpRejected,
            ))));
        }
        x => x,
    }?;
    let mut state = state_arc.lock().await;
    submit_and_finalize(
        req,
        ctx,
        &mut state,
        AuthCredential::Password(Secret::new(body.password.clone())),
        "password",
    )
    .await
}

/// Recreates a lost login attempt only from an authenticated browser session's
/// verified first factor. Legacy sessions must go through password/SSO again.
/// Returns the pending target factor too, so polling uses the same verdict.
async fn get_or_restore_step_up_state(
    req: &Request,
    session: &Session,
    ctx: &UnauthenticatedRequestContext,
) -> poem::Result<Option<(Arc<Mutex<AuthState>>, Option<CredentialKind>)>> {
    let provider = ctx.services().config_provider.as_ref();

    if let Some(state) = get_auth_state_for_request(req, ctx).await? {
        let identity = AuthorizedIdentity::from_auth_state(&*state.lock().await);
        let factor = pending_target_mfa(session, provider, identity).await?;
        return Ok(Some((state, factor)));
    }
    let Some(actx) = req.data::<AuthenticatedRequestContext>() else {
        return Ok(None);
    };
    let RequestAuthorization::Session(SessionAuthorization::User {
        user_id,
        username,
        verified_credential_kinds,
    }) = &actx.auth
    else {
        return Ok(None);
    };
    if !verified_credential_kinds.contains(&CredentialKind::Password)
        && !verified_credential_kinds.contains(&CredentialKind::Sso)
    {
        return Ok(None);
    }
    if warpgate_common_http::auth::web_reauth_required(actx, session).await? {
        return Ok(None);
    }
    let Some(full) = actx.auth.as_full_user() else {
        return Ok(None);
    };
    let factor = pending_target_mfa(
        session,
        provider,
        Some(full.identity(crate::common::PROTOCOL_NAME)),
    )
    .await?;
    if factor.is_none() {
        return Ok(None);
    }

    // This also validates that the session is live and still belongs to this user.
    let state = get_or_create_auth_state_for_request(req, username, ctx, None).await?;
    let factor = {
        let mut state = state.lock().await;
        if state.user_info().id != *user_id {
            state.reject();
            return Ok(None);
        }
        state.restore_verified_session_factors(verified_credential_kinds.clone());
        // A remaining login-policy requirement takes precedence over target MFA.
        if matches!(state.verify(), AuthResult::Accepted { .. }) {
            factor
        } else {
            None
        }
    };
    Ok(Some((state, factor)))
}

/// Uses the common target verdict, including role checks and the SSO policy.
pub(super) async fn pending_target_mfa(
    session: &Session,
    provider: &(impl warpgate_core::ConfigProvider + Sync),
    identity: Option<AuthorizedIdentity>,
) -> Result<Option<CredentialKind>, WarpgateError> {
    use warpgate_core::authorize_for_target;

    let Some(name) = session.get_target_name() else {
        return Ok(None);
    };
    let Some(identity) = identity else {
        return Ok(None);
    };
    let Some(target) = provider.get_target_by_name(&name).await? else {
        return Ok(None);
    };
    match authorize_for_target(provider, &identity, target).await {
        Err(WarpgateError::TargetMfaRequired(factor)) => Ok(Some(factor)),
        Err(error) => Err(error),
        Ok(_) => Ok(None),
    }
}

/// The shared tail of every login step: submits the credential and applies the
/// one login-outcome policy — authorize the browser session and clear failed
/// attempts on success; record a failed attempt when the credential itself was
/// rejected (a valid credential that merely needs another factor is not a
/// failure); and mask an overall-`Accepted` state left by an invalid extra
/// credential as a failure to the client.
async fn submit_and_finalize(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    state: &mut warpgate_common::auth::AuthState,
    credential: AuthCredential,
    credential_type: &str,
) -> poem::Result<LoginResponse> {
    let services = ctx.services();
    let client_ip = get_client_ip_addr(req, services).await;

    let outcome = submit_credential(
        state,
        credential,
        services.config_provider.as_ref(),
        &services.login_protection,
    )
    .await?;

    match outcome.into_accepted() {
        Ok(user_info) => {
            let username = user_info.username.clone();
            let session = <&Session>::from_request_without_body(req).await?;
            if let Some(factor) = pending_target_mfa(
                session,
                services.config_provider.as_ref(),
                AuthorizedIdentity::from_auth_state(state),
            )
            .await?
            {
                return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
                    AuthResult::Need(std::iter::once(factor).collect()).into(),
                ))));
            }
            authorize_session(req, ctx, state).await?;
            state.emit_authenticated_event_once();
            if let Some(ip) = client_ip {
                let _ = services
                    .login_protection
                    .clear_failed_attempts(&ip, &username)
                    .await;
            }
            Ok(LoginResponse::Success)
        }
        Err(rejection) => {
            if rejection.credential_rejected {
                record_failed_login_attempt(
                    services,
                    client_ip,
                    &state.user_info().username,
                    credential_type,
                )
                .await;
            }
            Ok(LoginResponse::Failure(Json(LoginFailureResponse {
                state: match rejection.state {
                    AuthResult::Accepted { .. } => ApiAuthState::Failed,
                    other => other.into(),
                },
                credential_rejected: rejection.credential_rejected,
            })))
        }
    }
}

/// The OTP step of a login, on the node that owns the browser session.
async fn serve_otp_login(
    req: &Request,
    ctx: &UnauthenticatedRequestContext,
    otp: &str,
) -> poem::Result<LoginResponse> {
    let services = ctx.services();
    let client_ip = get_client_ip_addr(req, services).await;

    // Check if IP is blocked
    if let Some(ip) = client_ip
        && let Some(block_info) = services.login_protection.check_ip_blocked(&ip).await?
    {
        warn!(
            ip = %ip,
            expires_at = %block_info.expires_at,
            "OTP login attempt from blocked IP"
        );
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::IpBlocked,
        ))));
    }

    let session = <&Session>::from_request_without_body(req).await?;
    let state_arc = if let Some(state) = get_auth_state_for_request(req, ctx).await? {
        state
    } else {
        let Some((state, _)) = get_or_restore_step_up_state(req, session, ctx).await? else {
            return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
                ApiAuthState::NotStarted,
            ))));
        };
        state
    };

    let mut state = state_arc.lock().await;

    // Check if user is locked
    if let Some(_lock_info) = services
        .login_protection
        .check_user_locked(&state.user_info().username)
        .await?
    {
        warn!(
            username = %state.user_info().username,
            "OTP login attempt for locked user"
        );
        return Ok(LoginResponse::Failure(Json(LoginFailureResponse::state(
            ApiAuthState::UserLocked,
        ))));
    }

    submit_and_finalize(
        req,
        ctx,
        &mut state,
        AuthCredential::Otp(otp.to_owned().into()),
        "otp",
    )
    .await
}

/// The owner of an auth state: auth states are keyed by session id and held
/// only in memory on the node that created them, and the `user_sessions` row
/// records that node (`auth_state_node_id`, stamped at state creation). Rows
/// written before the stamp existed fall back to the session's lifecycle node.
/// An unknown session or a gone owner node both resolve to `Local`, where the
/// store lookup then reports not-found and the caller retries.
async fn auth_state_owner(
    ctx: &UnauthenticatedRequestContext,
    id: Option<UserSessionId>,
) -> poem::Result<Owner> {
    let Some(id) = id else {
        return Ok(Owner::Local);
    };
    let Some(session) = UserSession::Entity::find_by_id(id)
        .one(&ctx.services().db)
        .await
        .map_err(poem::error::InternalServerError)?
    else {
        return Ok(Owner::Local);
    };
    ctx.services()
        .cluster
        .owner(session.auth_state_node_id.or(session.node_id))
        .await
        .map_err(Into::into)
}

/// Runs a login step (OTP submit, state poll, cancel) for this request's own
/// browser session on the node that owns that session's in-progress login,
/// forwarding the request there when that is another node.
async fn on_login_owner<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    req: &Request,
    session: &Session,
    ctx: &UnauthenticatedRequestContext,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    let owner = auth_state_owner(ctx, session.get_session_id()).await?;
    let forwarded = matches!(owner, Owner::Remote(_));
    let auth_before_hop = session.get_auth();
    let result = proxy_or_serve_pending_login(ctx, req, owner, body, serve_local).await;

    if forwarded {
        // The peer acts on the same browser session - and on success writes the
        // authorization into it - so take its version over the copy this node
        // has been holding since before the hop.
        let jar = <&CookieJar>::from_request_without_body(req).await?;
        let storage = Data::<&SharedSessionStorage>::from_request_without_body(req).await?;
        storage
            .adopt_stored(crate::common::storage_session_id(jar), session)
            .await?;

        let auth_after_hop = session.get_auth();
        if auth_before_hop != auth_after_hop && session.get_auth().is_some() {
            // Rotate after both an initial login and an MFA step-up on the owner.
            if let Some(rotation) = crate::common::SessionRotation::for_request(req).await? {
                rotation.apply(session).await?;
            }
        }
    }

    result
}

impl ReparseForwardedResponse for LoginResponse {
    async fn reparse_forwarded_response(response: poem::Response) -> poem::Result<Self> {
        match response.status() {
            http::StatusCode::CREATED => Ok(Self::Success),
            http::StatusCode::UNAUTHORIZED => {
                Ok(Self::Failure(Json(parse_forwarded_body(response).await?)))
            }
            _ => Err(forwarded_error(response).await),
        }
    }
}

impl ReparseForwardedResponse for AuthStateResponse {
    async fn reparse_forwarded_response(response: poem::Response) -> poem::Result<Self> {
        match response.status() {
            http::StatusCode::NOT_FOUND => Ok(Self::NotFound),
            http::StatusCode::OK => Ok(Self::Ok(Json(parse_forwarded_body(response).await?))),
            _ => Err(forwarded_error(response).await),
        }
    }
}

/// Renders an approval request row into the approval-page response, purely from
/// row fields, so any node can serve it without holding the login.
async fn request_to_auth_state(
    services: &Services,
    request: SAR::Model,
) -> poem::Result<AuthStateResponseInternal> {
    let web_approval_caching_grace_seconds = services
        .web_approval_grace_period()
        .await?
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    Ok(AuthStateResponseInternal {
        id: request.session_id.to_string(),
        protocol: request.protocol,
        address: request.remote_address,
        started: request.started,
        state: ApiAuthState::WebUserApprovalNeeded,
        // Only user-approval rows reach here (both lookups filter on the kind),
        // and those always carry the code the user reads back.
        identification_string: request.identification_string.unwrap_or_default(),
        web_approval_caching_grace_seconds,
    })
}

async fn serialize_auth_state_inner(
    state_arc: Arc<Mutex<AuthState>>,
    services: &Services,
) -> poem::Result<AuthStateResponseInternal> {
    let state = state_arc.lock().await;

    // Clone the session state handle under a brief session-store lock, then
    // release it before locking the per-session mutex, so we never hold the
    // session state store lock across another lock acquisition.
    let session_state = {
        let session_state_store = services.state.lock().await;
        session_state_store
            .user_sessions
            .get(state.session_id())
            .cloned()
    };

    let peer_addr = match session_state {
        Some(x) => x.lock().await.remote_address,
        None => None,
    };

    let web_approval_caching_grace_seconds = services
        .web_approval_grace_period()
        .await?
        .and_then(|d| i64::try_from(d.as_secs()).ok());

    Ok(AuthStateResponseInternal {
        id: state.session_id().to_string(),
        protocol: state.protocol().to_string(),
        address: peer_addr.map(|x| x.ip().to_string()),
        started: *state.started(),
        state: state.verify().into(),
        identification_string: state.identification_string().to_owned(),
        web_approval_caching_grace_seconds,
    })
}

#[handler]
pub fn api_get_web_auth_requests_stream(
    ws: WebSocket,
    Data(ctx): Data<&AuthenticatedRequestContext>,
) -> anyhow::Result<impl IntoResponse> {
    let user_id = match &ctx.auth {
        RequestAuthorization::Session(SessionAuthorization::User { user_id, .. }) => *user_id,
        _ => bail!("Only session-based user auth is supported for this endpoint"),
    };

    Ok(refresh_notification_stream(
        ws,
        ctx.services().cluster.subscribe(),
        move |msg| match msg {
            ClusterNotification::WebAuthRequested {
                session_id,
                user_id: requester,
            } if requester == user_id => Some(session_id.to_string()),
            _ => None,
        },
    ))
}
