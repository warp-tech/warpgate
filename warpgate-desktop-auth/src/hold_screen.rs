//! The hold-screen loop shared by the native desktop protocols.
//!
//! RDP and VNC show the hold screen before dialing the target. It collects what the
//! credential policy still needs: a password that the client did not send, a TOTP or a web
//! approval. Each protocol supplies input ([`HoldInputSource`]) and painting
//! ([`HoldPainter`]). They are separate objects because the driver's `select!` borrows both
//! mutably at once

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::Semaphore;
use tokio::time::{MissedTickBehavior, Sleep, interval, sleep};
use tracing::warn;
use warpgate_common::UserSessionId;
use warpgate_common::auth::{AuthResult, CredentialKind};
use warpgate_core::{AuthorizedIdentity, Services, TIMEOUT};
use warpgate_desktop_ui::{self as ui, AuthPrompt, Screen};

use crate::entry::{CredentialEntry, EntryAction, EntryKind, EntryOutcome};
use crate::{try_remembered_web_approval, web_approval_url};

/// One viewer event, as the shared driver sees it. Protocol code has already applied any
/// side effects (capability / size updates, repaint requests) to its own state and mapped a
/// keypress to an [`EntryAction`] where one applies.
pub enum HoldEvent {
    Entry(EntryAction),
    /// The desktop size changed, or a VNC viewer requested a frame that it has not received
    Repaint,
    /// Input that leaves the screen unchanged: the pointer, a key release, an unmapped key
    Ignored,
    /// The viewer disconnected.
    Disconnected,
}

/// What the driver asks the painter to render.
pub enum HoldFrame<'a> {
    Prompt(&'a AuthPrompt),
    /// A "connecting to target" screen, shown once authentication completes.
    Connecting,
    /// Waiting on an admin approval
    AwaitingApproval,
}

impl HoldFrame<'_> {
    pub fn render(&self, screen: Screen, tick: u64) -> Vec<u8> {
        match self {
            Self::Prompt(prompt) => ui::render_authentication(screen, prompt),
            Self::Connecting => ui::render_connecting(screen, tick),
            Self::AwaitingApproval => ui::render_awaiting_approval(screen, tick),
        }
    }
}

/// Reads viewer input for the hold screen, mapping the protocol's raw keyboard encoding
/// (RDP scancodes / VNC X11 keysyms) to an [`EntryAction`]. Awaiting `next` must borrow only
/// the event source — never state the painter also touches — so the two can coexist in the
/// driver's `select!`.
pub trait HoldInputSource {
    fn next(&mut self) -> impl Future<Output = HoldEvent> + Send;
}

/// Renders the hold screen to the viewer. Implementations own their pixel format and render
/// cadence, including any protocol-required request-gating (VNC only paints when the viewer
/// has asked for a frame); the driver decides only *what* to show and *when* to tick.
pub trait HoldPainter {
    fn paint(&mut self, frame: HoldFrame<'_>) -> impl Future<Output = Result<()>> + Send;

    /// Deliver the web-approval URL out of band (e.g. VNC cut-text). Default no-op, for
    /// protocols that render the URL inside the prompt.
    fn present_web_approval_url(
        &mut self,
        _url: Option<&str>,
    ) -> impl Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }

    /// The animation repaint interval.
    fn render_interval(&self) -> Duration;
}

/// A single deadline for the whole interactive phase. Constructed once and threaded through so
/// no protocol-level handshake timeout can cap the interactive phase (and thus 2FA) shorter.
pub struct Deadline {
    sleep: Pin<Box<Sleep>>,
}

impl Deadline {
    /// Until the auth state is vacuumed from the store (`TIMEOUT`). Past that an approval can
    /// no longer arrive, so holding the viewer any longer is pointless.
    #[must_use]
    pub fn until_auth_state_expires() -> Self {
        Self {
            sleep: Box::pin(sleep(*TIMEOUT)),
        }
    }

    fn elapsed(&mut self) -> Pin<&mut Sleep> {
        self.sleep.as_mut()
    }
}

/// Limits the prompts painted at once on this node. Viewers that have not authenticated
/// share about one core, however many connect
// ponytail: one permit; scale with the core count if legitimate logins ever queue on it
static PRE_AUTH_PAINTS: Semaphore = Semaphore::const_new(1);

/// Await `until` while sending frames from `frame()` and draining input events
/// Return `None` if the viewer disconnected before `until`
pub async fn hold_while<T, I, P>(
    until: impl Future<Output = T>,
    input: &mut I,
    painter: &mut P,
    frame: impl Fn() -> HoldFrame<'static>,
) -> Result<Option<T>>
where
    I: HoldInputSource,
    P: HoldPainter,
{
    let mut ticker = interval(painter.render_interval());
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tokio::pin!(until);

    loop {
        tokio::select! {
            done = &mut until => return Ok(Some(done)),
            event = input.next() => {
                if matches!(event, HoldEvent::Disconnected) {
                    return Ok(None);
                }
            }
            _ = ticker.tick() => painter.paint(frame()).await?,
        }
    }
}

/// A password is shown only as its length
fn entry_prompt(entry: &CredentialEntry) -> AuthPrompt {
    match entry.kind() {
        EntryKind::Password => AuthPrompt::Password {
            entered_len: entry.entered().chars().count(),
        },
        EntryKind::Otp => AuthPrompt::Otp {
            entered: entry.entered().to_owned(),
        },
    }
}

/// Drive the interactive hold screen until the auth state is accepted.
///
/// Returns the authenticated user on success, or `None` on rejection, timeout, an
/// uncollectable required factor, or viewer disconnect. On success, clears the user's
/// brute-force counters and paints a "connecting" screen before returning, so every protocol
/// clears counters at the same point.
pub async fn run_hold_screen<I, P>(
    services: &Services,
    state_id: UserSessionId,
    remote_ip: IpAddr,
    input: &mut I,
    painter: &mut P,
    mut deadline: Deadline,
) -> Result<Option<AuthorizedIdentity>>
where
    I: HoldInputSource,
    P: HoldPainter,
{
    let state = services
        .auth_state_store
        .lock()
        .await
        .get(&state_id)
        .context("auth state expired")?;
    let mut approval = state.lock().await.subscribe();

    // The attempt budget is per credential kind. A change of kind starts a new field
    let mut entry: Option<CredentialEntry> = None;
    let mut ticker = interval(painter.render_interval());
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    'next_prompt: loop {
        // Bind to a local so the `state` guard drops here — the arms below re-lock the same
        // mutex (web-approval URL, entry validation).
        let need = {
            let state = state.lock().await;
            match state.verify() {
                AuthResult::Accepted { user_info } => {
                    let identity = AuthorizedIdentity::from_auth_state(&state);
                    drop(state);
                    let _ = services
                        .login_protection
                        .clear_failed_attempts(&remote_ip, &user_info.username)
                        .await;
                    // Feedback before the caller blocks on the backend connect
                    let _ = painter.paint(HoldFrame::Connecting).await;
                    return Ok(identity);
                }
                AuthResult::Rejected => return Ok(None),
                AuthResult::Need(need) => need,
            }
        };

        if try_remembered_web_approval(services, &state).await? {
            continue 'next_prompt;
        }

        // When the policy accepts a TOTP or a web approval, the screen asks for the TOTP
        let kind = if need.contains(&CredentialKind::Password) {
            Some(EntryKind::Password)
        } else if need.contains(&CredentialKind::Totp) {
            Some(EntryKind::Otp)
        } else {
            None
        };
        let mut prompt = match kind {
            Some(kind) => {
                let field = entry
                    .take()
                    .filter(|field| field.kind() == kind)
                    .unwrap_or_else(|| CredentialEntry::new(kind));
                let prompt = entry_prompt(&field);
                entry = Some(field);
                prompt
            }
            None if need.contains(&CredentialKind::WebUserApproval) => AuthPrompt::WebApproval {
                url: web_approval_url(services, &state).await,
                security_key: state.lock().await.identification_string().to_owned(),
            },
            None => {
                warn!(
                    "desktop auth policy requires a factor that can't be collected on the hold screen"
                );
                return Ok(None);
            }
        };

        let awaiting_web = matches!(prompt, AuthPrompt::WebApproval { .. });
        // A repaint costs a full-screen render and diff. Input repaints the prompt at most once
        // per tick
        let mut dirty = true;
        if let AuthPrompt::WebApproval { url, .. } = &prompt {
            painter.present_web_approval_url(url.as_deref()).await?;
        }

        loop {
            tokio::select! {
                // Browser approval landed (or the signal lagged); re-verify on the next loop.
                _ = approval.recv(), if awaiting_web => continue 'next_prompt,
                () = deadline.elapsed() => {
                    warn!("desktop interactive authentication timed out");
                    return Ok(None);
                }
                event = input.next() => match event {
                    HoldEvent::Disconnected => return Ok(None),
                    HoldEvent::Ignored => {}
                    HoldEvent::Repaint => dirty = true,
                    HoldEvent::Entry(action) => {
                        dirty = true;
                        if let Some(entry) = entry.as_mut() && !awaiting_web {
                            match entry
                                .apply(action, services, &state)
                                .await
                            {
                                EntryOutcome::Applied => prompt = entry_prompt(entry),
                                EntryOutcome::Validated => continue 'next_prompt,
                                EntryOutcome::TooManyFailures => {
                                    warn!("too many incorrect entries on the holding screen");
                                    return Ok(None);
                                }
                            }
                        }
                    }
                },
                _ = ticker.tick(), if dirty => {
                    let _permit = PRE_AUTH_PAINTS.acquire().await?;
                    painter.paint(HoldFrame::Prompt(&prompt)).await?;
                    dirty = false;
                }
            }
        }
    }
}
