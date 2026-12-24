//! The login flow of the protocols whose client sends a user name and a
//! password inside the protocol's own handshake (MySQL, PostgreSQL, SOCKS).
//!
//! They run the same sequence: IP block, user lockout, credential policy,
//! brute-force accounting, target authorization, administrator approval. They
//! differ in how they talk to the client, which is [`HandshakeLoginTransport`].
//! Everything else is [`run_handshake_login`], so the protocols cannot drift
//! apart on a security-relevant step

use std::net::IpAddr;

use futures::FutureExt;
use tokio::sync::oneshot;
use tracing::{error, info, warn};
use url::Url;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, CredentialKind, RememberApprovalBy,
};
use warpgate_common::{Protocol, Secret, TargetKind, UserSessionId, WarpgateError};

use crate::approvals::{GateOutcome, GatedConnection};
use crate::auth::{submit_credential, unless_refused};
use crate::auth_state_store::TIMEOUT;
use crate::{
    ApprovedTarget, AuthorizedIdentity, Services, TargetAuthorization, authorize_and_spend_ticket,
    authorize_for_target_by_name, wait_for_auth_completion,
};

/// In-browser approval is only offered where the protocol can show the
/// prompt
const fn supported_credential_kinds(web_approval: bool) -> &'static [CredentialKind] {
    if web_approval {
        &[CredentialKind::Password, CredentialKind::WebUserApproval]
    } else {
        &[CredentialKind::Password]
    }
}

/// Proof that the success message has not been sent yet. Exactly one is minted
/// per login and consumed by [`HandshakeLoginTransport::send_auth_ok`], so a second send
/// doesn't compile. MySQL and PostgreSQL clients treat a repeat as a protocol
/// error
#[non_exhaustive]
pub struct AuthOkPermit;

#[allow(async_fn_in_trait)]
pub trait HandshakeLoginTransport {
    /// The owning protocol's error type. Core failures must convert into it so
    /// the flow can propagate rather than fail open.
    type Error: From<WarpgateError>;

    const PROTOCOL: Protocol;

    /// Whether this protocol can present a web-approval prompt mid-authentication.
    /// When false, a policy requiring web approval denies before the success
    /// message is sent, so the client sees a clean denial rather than an OK packet
    /// immediately followed by an error.
    const SUPPORTS_WEB_APPROVAL: bool;

    /// Ask the client for a password. `Ok(None)` means this protocol has no way
    /// to ask again — MySQL sends its password once, inside the handshake — and
    /// the login is denied.
    async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, Self::Error>;

    /// Report a successful authentication. Consumes the login's only
    /// [`AuthOkPermit`], which is what limits it to one call. A protocol that
    /// answers the client after the flow returns sends nothing here
    async fn send_auth_ok(&mut self, permit: AuthOkPermit) -> Result<(), Self::Error>;

    /// The gateway's externally reachable URL. Supplied by the protocol because
    /// deriving it lives in a crate above this one. Only called with
    /// [`Self::SUPPORTS_WEB_APPROVAL`]
    async fn external_url(&mut self) -> Result<Url, Self::Error> {
        Err(no_web_approval_prompt().into())
    }

    /// Show the user the web-approval link. `Ok(false)` denies the login. Only
    /// called with [`Self::SUPPORTS_WEB_APPROVAL`]
    async fn send_web_approval_prompt(
        &mut self,
        _url: &Url,
        _identification_string: &str,
    ) -> Result<bool, Self::Error> {
        Err(no_web_approval_prompt().into())
    }

    /// Tell the client the login was denied. A protocol that answers the
    /// client after the flow returns sends nothing here
    async fn send_denied(&mut self) -> Result<(), Self::Error>;

    /// Completes when the client closes the connection, with the error that
    /// ends the session. A login that waits for an approval is given up then
    async fn client_closed(&mut self) -> Self::Error;

    /// Announce to the client that session is waiting for admin approval.
    /// The impl may take and consume the auth_ok permit at this point.
    async fn notify_awaiting_admin_approval(
        &mut self,
        _auth_ok: &mut Option<AuthOkPermit>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn no_web_approval_prompt() -> WarpgateError {
    WarpgateError::InconsistentState("This protocol has no web approval prompt".into())
}

async fn hold_for_admin_approval<T: HandshakeLoginTransport>(
    transport: &mut T,
    services: &Services,
    authorization: TargetAuthorization,
    session_id: UserSessionId,
    connection: GatedConnection,
    auth_ok: &mut Option<AuthOkPermit>,
) -> Result<GateOutcome, T::Error> {
    // The gate asks for the notice only once it waits. Sending it from here
    // leaves the transport free to watch the client during the wait
    let (waiting_tx, waiting_rx) = oneshot::channel();
    // Boxed: the nested future types are too deep for the compiler to prove
    // `Send` on the session task otherwise
    let mut gate = services
        .require_admin_approval(authorization, session_id, connection, || async move {
            let _ = waiting_tx.send(());
            Ok(())
        })
        .boxed();
    tokio::select! {
        biased;
        outcome = &mut gate => return outcome,
        _ = waiting_rx => {}
    }

    transport.notify_awaiting_admin_approval(auth_ok).await?;
    tokio::select! {
        outcome = &mut gate => outcome,
        // Dropping the gate withdraws the request
        error = transport.client_closed() => Err(error),
    }
}

/// Authorizes a login end to end.
///
/// `Ok(None)` means the login was denied and
/// [`HandshakeLoginTransport::send_denied`] has run. A returned [`ApprovedTarget`] is proof the user
/// may open the target it names *and* that any administrator gate on it let this
/// connection through.
pub async fn run_handshake_login<T: HandshakeLoginTransport>(
    transport: &mut T,
    services: &Services,
    session_id: UserSessionId,
    selector: AuthSelector,
    remote_ip: IpAddr,
) -> Result<Option<ApprovedTarget>, T::Error> {
    match selector {
        AuthSelector::User {
            username,
            target_name,
        } => {
            authorize_user(
                transport,
                services,
                session_id,
                &username,
                &target_name,
                remote_ip,
                AuthOkPermit,
            )
            .await
        }
        AuthSelector::Ticket { secret } => {
            let Some(authorization) = authorize_and_spend_ticket(
                &services.db,
                &services.login_protection,
                &secret,
                Some(remote_ip),
                T::PROTOCOL,
                &services.post_quantum_policy().await?,
            )
            .await?
            else {
                transport.send_denied().await?;
                return Ok(None);
            };

            info!(
                "Authorized for {} with a ticket",
                authorization.target().name
            );
            let mut auth_ok = Some(AuthOkPermit);

            let outcome = hold_for_admin_approval(
                transport,
                services,
                authorization,
                session_id,
                GatedConnection {
                    remote_ip: Some(remote_ip),
                    // tickets aren't stable credential fingerprints
                    credentials: RememberApprovalBy::Nothing,
                },
                &mut auth_ok,
            )
            .await;

            let Some(approved) = outcome?.approved() else {
                warn!("Session was not approved by an administrator");
                transport.send_denied().await?;
                return Ok(None);
            };

            if let Some(permit) = auth_ok.take() {
                transport.send_auth_ok(permit).await?;
            }
            Ok(Some(approved))
        }
    }
}

async fn authorize_user<T: HandshakeLoginTransport>(
    transport: &mut T,
    services: &Services,
    session_id: UserSessionId,
    username: &str,
    target_name: &str,
    remote_ip: IpAddr,
    auth_ok: AuthOkPermit,
) -> Result<Option<ApprovedTarget>, T::Error> {
    let state_arc = services
        .create_auth_state(
            &session_id,
            username,
            T::PROTOCOL,
            target_name,
            supported_credential_kinds(T::SUPPORTS_WEB_APPROVAL),
            Some(remote_ip),
            Some("password"),
        )
        .await;
    let Some(state_arc) = unless_refused(state_arc)? else {
        transport.send_denied().await?;
        return Ok(None);
    };

    // Sent before the approval prompt because some clients discard anything that
    // arrives ahead of it, which spends the permit early.
    let mut auth_ok = Some(auth_ok);

    loop {
        let verification = state_arc.lock().await.verify();

        match verification {
            AuthResult::Accepted { user_info } => {
                let identity = {
                    let state = state_arc.lock().await;
                    AuthorizedIdentity::from_auth_state(&state)
                };
                // Verified `Accepted` a moment ago; a state that no longer is
                // means the login was concurrently rejected — deny.
                let Some(identity) = identity else {
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let authorization = authorize_for_target_by_name(
                    services.config_provider.as_ref(),
                    &identity,
                    target_name,
                )
                .await?
                .filter(|authorization| {
                    T::PROTOCOL.serves(TargetKind::from(&authorization.target().options))
                });
                let Some(authorization) = authorization else {
                    warn!("Target {target_name} not authorized for user {username}");
                    services
                        .login_protection
                        .note_failed_login(remote_ip, username, T::PROTOCOL, "password")
                        .await;
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let credentials = state_arc.lock().await.remembered_by();
                let Some(approved) = hold_for_admin_approval(
                    transport,
                    services,
                    authorization,
                    session_id,
                    GatedConnection {
                        remote_ip: Some(remote_ip),
                        credentials,
                    },
                    &mut auth_ok,
                )
                .await?
                .approved() else {
                    warn!("Session was not approved by an administrator");
                    transport.send_denied().await?;
                    return Ok(None);
                };

                if let Some(permit) = auth_ok.take() {
                    transport.send_auth_ok(permit).await?;
                }

                let _ = services
                    .login_protection
                    .clear_failed_attempts(&remote_ip, &user_info.username)
                    .await;

                return Ok(Some(approved));
            }

            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::Password) => {
                let Some(password) = transport.prompt_password().await? else {
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let outcome = submit_credential(
                    &mut *state_arc.lock().await,
                    AuthCredential::Password(password),
                    services.config_provider.as_ref(),
                    &services.login_protection,
                )
                .await;

                if !unless_refused(outcome)?.is_some_and(|outcome| outcome.is_valid()) {
                    transport.send_denied().await?;
                    return Ok(None);
                }
            }

            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::WebUserApproval) => {
                if services.try_web_approval_bypass(&state_arc).await? {
                    continue;
                }

                // Deny before the success message is sent: a protocol that can't
                // show the prompt would otherwise reach `send_denied` having
                // already spent the permit, sending the client OK then error.
                if !T::SUPPORTS_WEB_APPROVAL {
                    warn!(
                        protocol = %T::PROTOCOL,
                        "Web user approval is required but not supported by this protocol"
                    );
                    transport.send_denied().await?;
                    return Ok(None);
                }

                let identification_string =
                    state_arc.lock().await.identification_string().to_owned();

                let external_url = match transport.external_url().await {
                    Ok(url) => url,
                    Err(error) => {
                        error!("Failed to construct external URL");
                        transport.send_denied().await?;
                        return Err(error);
                    }
                };
                let login_url = state_arc
                    .lock()
                    .await
                    .construct_web_approval_url(external_url);

                if let Some(permit) = auth_ok.take() {
                    transport.send_auth_ok(permit).await?;
                }

                if !transport
                    .send_web_approval_prompt(&login_url, &identification_string)
                    .await?
                {
                    transport.send_denied().await?;
                    return Ok(None);
                }

                state_arc.lock().await.awaiting_web_approval(*TIMEOUT);
                let result = tokio::select! {
                    result = wait_for_auth_completion(&state_arc) => result,
                    // The session ends with this error, which abandons the request
                    error = transport.client_closed() => return Err(error),
                };
                if !matches!(result, AuthResult::Accepted { .. }) {
                    warn!("Web user approval failed");
                    transport.send_denied().await?;
                    return Ok(None);
                }
            }

            // A factor this protocol can't collect.
            AuthResult::Need(_) => {
                transport.send_denied().await?;
                return Ok(None);
            }

            AuthResult::Rejected => {
                services
                    .login_protection
                    .note_failed_login(remote_ip, username, T::PROTOCOL, "password")
                    .await;
                transport.send_denied().await?;
                return Ok(None);
            }
        }
    }
}
