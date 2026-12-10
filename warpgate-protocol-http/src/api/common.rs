use poem::session::Session;
use poem::web::websocket::WebSocket;
use poem::{Endpoint, EndpointExt, FromRequest, IntoResponse, Response};
use sea_orm::{DatabaseConnection, EntityTrait};
use tracing::info;
use uuid::Uuid;
use warpgate_admin::api::cluster_proxy::{Owner, forward_websocket};
use warpgate_common::{
    Protocol, TargetId, TargetOptions, UserId, UserSessionId, WarpgateConfig, WarpgateError,
};
use warpgate_common_http::auth::{
    AuthenticatedRequestContext, FullUserAuthorization, web_reauth_required,
};
use warpgate_core::logging::{AuditEvent, CredentialChange, CredentialChangedVia};
use warpgate_core::{ConfigProvider, TargetAuthorization, authorize_for_target};
use warpgate_db_entities as entities;

use crate::common::SessionExt;
use crate::session::SessionStore;

pub fn emit_unknown_authentication_failed_event(
    session_id: UserSessionId,
    remote_ip: Option<std::net::IpAddr>,
    username: &str,
    credentials: &str,
    reason: &str,
) {
    AuditEvent::UserAuthenticationFailed {
        session_id,
        client_ip: remote_ip,
        username: username.to_owned(),
        credentials: credentials.to_owned(),
        reason: reason.to_owned(),
    }
    .emit();
}

pub fn audit_own_credential(
    change: CredentialChange,
    credential_type: &str,
    credential_name: Option<&str>,
    user_id: UserId,
    username: &str,
) {
    AuditEvent::CredentialChanged {
        change,
        credential_type: credential_type.to_owned(),
        credential_name: credential_name.map(str::to_owned),
        via: CredentialChangedVia::SelfService,
        user_id,
        username: username.to_owned(),
        actor_user_id: user_id,
    }
    .emit();
}

pub fn local_logout_disabled(session: &Session, config: &WarpgateConfig) -> bool {
    session.get_sso_login_state().is_some_and(|state| {
        state.supports_single_logout
            && config
                .store
                .sso_providers
                .iter()
                .any(|p| p.name == state.provider && p.disable_local_logout)
    })
}

pub fn logout(session: &Session, session_middleware: &mut SessionStore) {
    session_middleware.remove_session(session);
    session.clear();
    info!("Logged out");
}

/// Outcome of the checks that guard the in-browser clients. Each endpoint maps
/// it onto its own `ApiResponse` enum.
#[allow(clippy::large_enum_variant)]
pub enum WebClientTargetAccess {
    Authorized(TargetAuthorization),
    ReauthRequired,
    Forbidden,
    NotFound,
}

/// Gate for the in-browser SSH and desktop clients: a recent enough web login,
/// the global switch, and the user's authorization for the requested target.
pub async fn authorize_web_client_target(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target_id: TargetId,
) -> poem::Result<WebClientTargetAccess> {
    // A ticket is authorized for exactly one target; it must not be able to open
    // an in-browser client to any target the *user* can reach. Requiring a
    // full-user proof keeps this endpoint off the ticket path entirely.
    let Some(full) = ctx.auth.as_full_user() else {
        return Ok(WebClientTargetAccess::Forbidden);
    };

    if web_reauth_required(ctx, session).await? {
        return Ok(WebClientTargetAccess::ReauthRequired);
    }

    if !ctx.parameters().await?.web_clients_enabled {
        return Ok(WebClientTargetAccess::Forbidden);
    }

    let config_provider = ctx.services().config_provider.as_ref();
    let Some(target) = config_provider.get_target_by_id(target_id).await? else {
        return Ok(WebClientTargetAccess::NotFound);
    };

    let Some(protocol) = web_client_protocol(&target.options) else {
        return Ok(WebClientTargetAccess::NotFound);
    };

    // Browser SSH does not traverse native SSH's target dial gate and cannot
    // carry its exact consumed approval proof. When SSH AuthZEN is active, keep
    // refusing browser SSH; otherwise evaluate through HTTP AuthZEN if configured.
    if ssh_authzen_guards_browser_protocol(protocol)
        && !warpgate_web_ssh::ssh_authzen_allows_browser_clients()
    {
        return Ok(WebClientTargetAccess::Forbidden);
    }

    let identity = full.identity(protocol);
    let Some(authorization) = authorize_for_target(config_provider, &identity, target).await?
    else {
        return Ok(WebClientTargetAccess::Forbidden);
    };

    match crate::authzen_admission::allows_web_client(
        session,
        ctx,
        authorization.target(),
        protocol,
    )
    .await
    {
        crate::authzen_admission::WebClientAuthzenOutcome::Allowed => {
            Ok(WebClientTargetAccess::Authorized(authorization))
        }
        crate::authzen_admission::WebClientAuthzenOutcome::Denied => {
            Ok(WebClientTargetAccess::Forbidden)
        }
        crate::authzen_admission::WebClientAuthzenOutcome::Disabled => {
            if warpgate_common::authzen::deny_uncovered_protocols() {
                Ok(WebClientTargetAccess::Forbidden)
            } else {
                Ok(WebClientTargetAccess::Authorized(authorization))
            }
        }
    }
}

const fn ssh_authzen_guards_browser_protocol(protocol: Protocol) -> bool {
    matches!(protocol, Protocol::Ssh)
}

/// only the protocols that can be proxied through a web client (SSH, RDP, VNC)
const fn web_client_protocol(options: &TargetOptions) -> Option<Protocol> {
    match options {
        TargetOptions::Ssh(_) => Some(Protocol::Ssh),
        TargetOptions::Vnc(_) => Some(Protocol::Vnc),
        TargetOptions::Rdp(_) => Some(Protocol::Rdp),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(value: serde_json::Value) -> TargetOptions {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn web_client_protocol_selects_only_ssh_and_desktop_targets() {
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"ssh": {"host": "ssh.example"}}),
            )),
            Some(Protocol::Ssh)
        );
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"rdp": {"host": "rdp.example"}}),
            )),
            Some(Protocol::Rdp)
        );
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"vnc": {"host": "vnc.example"}}),
            )),
            Some(Protocol::Vnc)
        );
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"http": {"url": "https://app.example"}}),
            )),
            None
        );
    }

    #[test]
    fn ssh_authzen_browser_guard_does_not_cover_desktop_protocols() {
        assert!(ssh_authzen_guards_browser_protocol(Protocol::Ssh));
        assert!(!ssh_authzen_guards_browser_protocol(Protocol::Rdp));
        assert!(!ssh_authzen_guards_browser_protocol(Protocol::Vnc));
    }
}

/// Resolves the model for the authenticated account. Takes a
/// [`FullUserAuthorization`] rather than a raw `RequestAuthorization` so a
/// target-scoped ticket cannot be resolved to a full account here — the callers
/// that manage credentials and tokens all route through this.
///
/// Keyed by id, not username: a username is reusable, so a session issued to a
/// since-deleted account must not resolve to a new account carrying the same name.
pub async fn get_user(
    auth: &FullUserAuthorization,
    db: &DatabaseConnection,
) -> Result<Option<entities::User::Model>, WarpgateError> {
    Ok(entities::User::Entity::find_by_id(auth.user_id())
        .one(db)
        .await?)
}

/// The node holding a web-client session's live state. Web-client sessions
/// are direct-protocol user sessions, so the session id is the user-session
/// id and its row records the owning node. A missing or ended row resolves
/// `Local`, where the manager lookup then reports not-found.
pub async fn web_client_session_owner(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
) -> poem::Result<Owner> {
    let Some(row) = entities::UserSession::Entity::find_by_id(session_id)
        .one(&ctx.services().db)
        .await
        .map_err(WarpgateError::from)?
        .filter(|row| row.ended.is_none())
    else {
        return Ok(Owner::Local);
    };
    Ok(ctx.services().cluster.owner(row.node_id).await?)
}

/// Wraps a web-client websocket endpoint (`:session_id` in its path) with
/// session-owner forwarding: a stream request landing on a node that does not
/// hold the session's live state is forwarded to the node that does.
pub fn forward_ws_to_session_owner<E: Endpoint + 'static>(
    ep: E,
) -> impl Endpoint<Output = Response> {
    ep.around(|ep, req| async move {
        let Some(ctx) = req.data::<AuthenticatedRequestContext>().cloned() else {
            return ep.call(req).await.map(IntoResponse::into_response);
        };
        let session_id = req
            .raw_path_param("session_id")
            .and_then(|raw| raw.parse::<Uuid>().ok())
            .map(UserSessionId);
        let Some(session_id) = session_id else {
            return ep.call(req).await.map(IntoResponse::into_response);
        };
        match web_client_session_owner(&ctx, session_id).await? {
            Owner::Local => ep.call(req).await.map(IntoResponse::into_response),
            Owner::Remote(remote) => {
                let ws = WebSocket::from_request_without_body(&req).await?;
                forward_websocket(&ctx, &req, ws, remote).await
            }
        }
    })
}
