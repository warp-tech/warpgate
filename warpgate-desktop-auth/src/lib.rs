//! Shared viewer authentication for the native desktop protocols (RDP, VNC).
//!
//! Both collect a username and usually a password up front. The rest of the credential
//! policy is collected on a per-protocol hold screen: a password that the client did not
//! send, a TOTP or a web approval. The up-front evaluation, target resolution and
//! web-approval URL live here. Each protocol supplies only its options-variant type
//! (`TargetVncOptions` / `TargetRdpOptions`), which carries the protocol name and narrows
//! the target

mod entry;
mod hold_screen;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
pub use entry::EntryAction;
pub use hold_screen::{
    Deadline, HoldEvent, HoldFrame, HoldInputSource, HoldPainter, hold_while, run_hold_screen,
};
use tokio::sync::Mutex;
use tracing::warn;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, AuthState, CredentialKind, RememberApprovalBy,
};
use warpgate_common::{
    FromTargetOptions, Protocol, Secret, TargetRdpOptions, TargetSessionId, TargetVncOptions,
    UserSessionId, WarpgateError,
};
use warpgate_common_http::ext::construct_external_url;
use warpgate_core::approvals::{GatedConnection, admit_target_session};
use warpgate_core::auth::{submit_credential, unless_refused};
use warpgate_core::recordings::{DesktopRecorder, DesktopRecordingMetadata};
use warpgate_core::{
    AdmittedTarget, AuthorizedIdentity, Services, TargetAuthorization, WarpgateServerHandle,
    authorize_and_spend_ticket, authorize_for_target_by_name,
};
use warpgate_db_entities::Parameters;

pub trait DesktopTargetOptions: FromTargetOptions {
    const PROTOCOL: Protocol;
}

impl DesktopTargetOptions for TargetVncOptions {
    const PROTOCOL: Protocol = Protocol::Vnc;
}

impl DesktopTargetOptions for TargetRdpOptions {
    const PROTOCOL: Protocol = Protocol::Rdp;
}

/// A session that waits for the hold screen to collect the rest of its credentials
pub struct InteractiveAuth {
    pub state_id: UserSessionId,
    pub target_name: String,
    pub remote_ip: IpAddr,
}

/// Result of evaluating the viewer's up-front (password / ticket) credentials.
#[allow(clippy::large_enum_variant)]
pub enum DesktopAuthOutcome<O> {
    /// Fully authenticated (password-only policy, or ticket auth). The target
    /// and its protocol-specific options travel inside the authorization.
    Authorized {
        authorization: TargetAuthorization<O>,
    },
    /// The hold screen has to collect a password, a TOTP or a web approval
    NeedsInteractive(InteractiveAuth),
    /// Rejected, invalid, blocked, or a required factor that can't be collected over the
    /// desktop protocol.
    Failed,
}

/// Evaluate the viewer's submitted credentials for the protocol whose options
/// variant is `O`.
///
/// A password-only policy or a ticket authorises at once. The result is
/// [`DesktopAuthOutcome::NeedsInteractive`] when the hold screen can collect every missing
/// factor, including an empty `password`. Anything else fails
pub async fn authenticate<O: DesktopTargetOptions>(
    services: &Services,
    server_handle: &Arc<Mutex<WarpgateServerHandle>>,
    selector: &str,
    password: String,
    remote_address: SocketAddr,
) -> Result<DesktopAuthOutcome<O>> {
    let selector: AuthSelector = selector.into();

    match selector {
        AuthSelector::User {
            username,
            target_name,
        } => {
            let remote_ip = remote_address.ip();

            let session_id = server_handle.lock().await.user_session_id();

            let state_arc = services
                .create_auth_state(
                    &session_id,
                    &username,
                    O::PROTOCOL,
                    &target_name,
                    &[
                        CredentialKind::Password,
                        CredentialKind::Totp,
                        CredentialKind::WebUserApproval,
                    ],
                    Some(remote_address.ip()),
                    Some("password"),
                )
                .await;
            let Some(state_arc) = unless_refused(state_arc)? else {
                return Ok(DesktopAuthOutcome::Failed);
            };

            // mstsc without NLA sends an empty password and expects a logon screen. With the
            // prompt enabled, the hold screen collects it, and the empty one does not count as a
            // failed attempt. The auth state still requires a password
            let prompt_enabled = Parameters::Entity::get(&services.db)
                .await?
                .desktop_password_prompt_enabled;
            if !password.is_empty() || !prompt_enabled {
                let mut state = state_arc.lock().await;
                let outcome = submit_credential(
                    &mut state,
                    AuthCredential::Password(Secret::new(password)),
                    services.config_provider.as_ref(),
                    &services.login_protection,
                )
                .await;
                if !unless_refused(outcome)?.is_some_and(|outcome| outcome.is_valid()) {
                    return Ok(DesktopAuthOutcome::Failed);
                }
            }

            try_remembered_web_approval(services, &state_arc).await?;

            let verification = state_arc.lock().await.verify();
            match verification {
                AuthResult::Accepted { user_info } => {
                    let _ = services
                        .login_protection
                        .clear_failed_attempts(&remote_ip, &user_info.username)
                        .await;
                    // Verified `Accepted` a moment ago; a state that no longer
                    // is means the login was concurrently rejected — deny.
                    let Some(identity) =
                        AuthorizedIdentity::from_auth_state(&*state_arc.lock().await)
                    else {
                        return Ok(DesktopAuthOutcome::Failed);
                    };
                    let authorization =
                        finalize_user_auth::<O>(services, &identity, &target_name).await?;
                    Ok(DesktopAuthOutcome::Authorized { authorization })
                }
                // Go interactive only when *every* still-needed factor is one the holding
                // screen can collect; otherwise the session could never complete.
                AuthResult::Need(kinds)
                    if kinds.iter().all(|k| {
                        matches!(
                            k,
                            CredentialKind::Password
                                | CredentialKind::Totp
                                | CredentialKind::WebUserApproval
                        )
                    }) =>
                {
                    Ok(DesktopAuthOutcome::NeedsInteractive(InteractiveAuth {
                        state_id: session_id,
                        target_name,
                        remote_ip,
                    }))
                }
                AuthResult::Need(_) | AuthResult::Rejected => Ok(DesktopAuthOutcome::Failed),
            }
        }
        AuthSelector::Ticket { secret } => {
            match authorize_and_spend_ticket(
                &services.db,
                &services.login_protection,
                &secret,
                Some(remote_address.ip()),
                O::PROTOCOL,
                &services.post_quantum_policy().await?,
            )
            .await?
            {
                Some(authorization) => {
                    let target_name = authorization.target().name.clone();
                    let Ok(authorization) = authorization.narrow::<O>() else {
                        bail!("Target {target_name} is not a {} target", O::PROTOCOL);
                    };
                    Ok(DesktopAuthOutcome::Authorized { authorization })
                }
                None => Ok(DesktopAuthOutcome::Failed),
            }
        }
    }
}

/// Authorise an authenticated identity against a target and narrow it to the
/// protocol's options variant. Used after the holding screen completes the
/// interactive factor; taking the sealed [`AuthorizedIdentity`] means the
/// authentication behind it happened by construction.
pub async fn finalize_user_auth<O: DesktopTargetOptions>(
    services: &Services,
    identity: &AuthorizedIdentity,
    target_name: &str,
) -> Result<TargetAuthorization<O>> {
    let Some(authorization) =
        authorize_for_target_by_name(services.config_provider.as_ref(), identity, target_name)
            .await?
    else {
        bail!(
            "Target {target_name} not authorized for {}",
            identity.username
        );
    };
    let Ok(authorization) = authorization.narrow::<O>() else {
        bail!("Target {target_name} is not a {} target", O::PROTOCOL);
    };
    Ok(authorization)
}

/// Hold state (either waiting for admin approval or connecting)
#[derive(Default)]
pub struct AdmissionHold {
    awaiting_approval: AtomicBool,
}

impl AdmissionHold {
    pub fn frame(&self) -> HoldFrame<'static> {
        if self.awaiting_approval.load(Ordering::Relaxed) {
            HoldFrame::AwaitingApproval
        } else {
            HoldFrame::Connecting
        }
    }
}

/// Start a target session, holding for approval if needed
pub async fn admit_desktop_session<O: FromTargetOptions + Send + Sync>(
    services: &Services,
    server_handle: &Arc<Mutex<WarpgateServerHandle>>,
    authorization: TargetAuthorization<O>,
    remote_ip: Option<IpAddr>,
    hold: &AdmissionHold,
) -> Result<AdmittedTarget<O>, WarpgateError> {
    let session_id = server_handle.lock().await.user_session_id();
    let state = services.auth_state_store.lock().await.get(&session_id);
    let credentials = match state {
        Some(state) => state.lock().await.remembered_by(),
        None => RememberApprovalBy::Nothing,
    };

    Box::pin(admit_target_session(
        services,
        server_handle,
        authorization,
        GatedConnection {
            remote_ip,
            credentials,
        },
        || async {
            hold.awaiting_approval.store(true, Ordering::Relaxed);
            Ok(())
        },
    ))
    .await?
    .admitted()
}

/// Build the browser web-approval URL for the current auth state, or `None` if the external
/// URL can't be constructed.
pub(crate) async fn web_approval_url(
    services: &Services,
    state: &Arc<Mutex<AuthState>>,
) -> Option<String> {
    let external_url = {
        let config = services.config.lock().await;
        construct_external_url(None, &config, None)
            .await
            .inspect_err(|error| warn!(%error, "Failed to construct external URL"))
            .ok()?
    };
    let url = state.lock().await.construct_web_approval_url(external_url);
    Some(url.to_string())
}

/// Start a Desktop recording for a native desktop session (RDP / VNC). Returns `None` when
/// recording is disabled, or fails to start (logged against `protocol_label`).
pub async fn start_recording(
    services: &Services,
    target_session_id: &TargetSessionId,
    protocol_label: &str,
) -> Option<DesktopRecorder> {
    match services
        .recordings
        .start::<DesktopRecorder, _>(target_session_id, DesktopRecordingMetadata::Desktop)
        .await
    {
        Ok(recorder) => recorder,
        Err(error) => {
            warn!(%error, protocol = protocol_label, "Failed to start desktop session recording");
            None
        }
    }
}

/// Satisfy a pending web approval from the grace-period cache. Never runs while the password
/// is missing. A remembered approval must not replace the password. Returns `true` if the
/// state changed
pub(crate) async fn try_remembered_web_approval(
    services: &Services,
    state: &Arc<Mutex<AuthState>>,
) -> Result<bool, WarpgateError> {
    let pending = matches!(
        state.lock().await.verify(),
        AuthResult::Need(ref kinds)
            if kinds.contains(&CredentialKind::WebUserApproval)
                && !kinds.contains(&CredentialKind::Password)
    );
    if !pending {
        return Ok(false);
    }
    services.try_web_approval_bypass(state).await
}
