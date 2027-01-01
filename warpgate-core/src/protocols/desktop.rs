//! Protocol-agnostic types for graphical (desktop) sessions such as VNC and RDP.
//!
//! Both the native proxy and the in-browser client paths normalise their backend
//! protocol into these events/inputs so that a single renderer and a single
//! recording format can serve every desktop protocol.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc::{Receiver, Sender, UnboundedSender};
use warpgate_common::{UserFacingReason, WarpgateError, io_connect_reason};

pub const DESKTOP_INPUT_CHANNEL_CAPACITY: usize = 256;

pub const MAX_CLIPBOARD_BYTES: usize = 10 * 1024 * 1024;

pub const MAX_DESKTOP_DIM: u16 = 8192;

pub const fn check_desktop_size(width: u16, height: u16) -> Result<(), DesktopConnectionError> {
    if width > MAX_DESKTOP_DIM || height > MAX_DESKTOP_DIM {
        return Err(DesktopConnectionError::OversizedDesktop { width, height });
    }
    Ok(())
}

/// The longest prefix of `text` that fits in `max` bytes, cut on a char boundary.
pub fn truncate_clipboard_contents(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

pub fn truncate_clipboard_contents_in_place(text: &mut String, max: usize) {
    let end = truncate_clipboard_contents(text, max).len();
    text.truncate(end);
}

// a simple Sync flip (but no flop) for interactive logon tracking
#[derive(Debug, Clone)]
pub struct LogonState(Arc<AtomicBool>);

impl LogonState {
    pub fn at_logon_screen() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }

    pub fn logged_on() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn mark_logged_on(&self) {
        self.0.store(false, Ordering::Relaxed);
    }

    pub fn still_at_logon_screen(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Handles for driving a backend desktop client (RDP / VNC) running on its own task.
pub struct DesktopClientHandles {
    /// Normalised desktop events produced by the backend.
    pub event_rx: Receiver<DesktopEvent>,
    /// Inputs to forward to the backend.
    pub input_tx: Sender<DesktopInput>,
    /// Signal the backend task to disconnect and stop.
    pub abort_tx: UnboundedSender<()>,

    pub logon_state: LogonState,
}

/// A rectangular region of the remote framebuffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

/// Connection lifecycle state of a desktop backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopState {
    Connecting,
    Connected,
    Disconnected,
}

/// An event produced by a desktop backend (server -> client direction).
///
/// Pixel data in [`DesktopEvent::RawImage`] is decoded server-side into 32-bit
/// BGRA, so the consumer (browser canvas or recorder) does not need protocol
/// knowledge.
#[derive(Debug, Clone)]
pub enum DesktopEvent {
    /// Connection state change.
    State(DesktopState),
    /// The remote desktop resolution changed.
    Resize { width: u16, height: u16 },
    /// A region updated with raw BGRA pixels (`width * height * 4` bytes).
    RawImage { rect: DesktopRect, data: Bytes },
    /// A region updated with a JPEG-encoded image.
    JpegImage { rect: DesktopRect, data: Bytes },
    /// A region updated with a lossless PNG.
    PngImage { rect: DesktopRect, data: Bytes },
    /// A region was copied from elsewhere in the framebuffer.
    CopyRect {
        dst: DesktopRect,
        src_x: u16,
        src_y: u16,
    },
    /// The mouse cursor shape changed (BGRA pixels, top row first, for `rect`). As in RFB,
    /// `rect.x` and `rect.y` are the hotspot rather than a position.
    Cursor { rect: DesktopRect, data: Bytes },
    /// The mouse cursor reverted to the viewer's own default arrow.
    CursorDefault,
    /// The mouse cursor was hidden.
    CursorHidden,
    /// The remote clipboard contents changed.
    Clipboard(String),
    /// The remote rang the bell.
    Bell,
    /// The backend failed. Its `Display` may name server-side details, so a viewer is only
    /// ever shown the [`UserFacingReason`].
    Error(Arc<DesktopConnectionError>),
}

/// Deadline for the TCP connect to a desktop target.
pub const DESKTOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for the protocol handshake with a desktop target (for RDP this includes TLS and
/// CredSSP, which may reach out to a KDC). Without it a target that accepts the TCP connection
/// but stalls mid-handshake would wedge the session forever with no event to report.
pub const DESKTOP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Run one step of connecting to a desktop target under `deadline`. An overrun is reported
/// as a timed-out connection.
pub async fn within_deadline<T>(
    deadline: Duration,
    step: impl Future<Output = Result<T, DesktopConnectionError>>,
) -> Result<T, DesktopConnectionError> {
    tokio::time::timeout(deadline, step)
        .await
        .unwrap_or_else(|_| {
            Err(DesktopConnectionError::Io(
                std::io::ErrorKind::TimedOut.into(),
            ))
        })
}

#[derive(Debug, thiserror::Error)]
pub enum DesktopConnectionError {
    #[error(transparent)]
    Warpgate(#[from] WarpgateError),
    #[error("connecting to the target")]
    Io(#[source] std::io::Error),
    #[error("TLS upgrade")]
    Tls(#[source] anyhow::Error),
    #[error("target rejected the credentials")]
    TargetRejectedCredentials(#[source] anyhow::Error),
    #[error("protocol handshake")]
    Handshake(#[source] anyhow::Error),
    #[error("session")]
    Session(#[source] anyhow::Error),
    #[error(
        "target reported a {width}x{height} desktop, above the {MAX_DESKTOP_DIM} per-edge limit"
    )]
    OversizedDesktop { width: u16, height: u16 },
}

impl UserFacingReason for DesktopConnectionError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::Warpgate(e) => e.user_facing_reason(),
            Self::Io(e) => io_connect_reason(e).into(),
            Self::Tls(_) => "TLS negotiation with the target failed".into(),
            Self::TargetRejectedCredentials(_) => "Target rejected the credentials".into(),
            Self::Handshake(_) => "Protocol negotiation with the target failed".into(),
            Self::Session(_) => "The target session failed".into(),
            Self::OversizedDesktop { .. } => "Target reported an unsupported desktop size".into(),
        }
    }
}

/// A physical key position: a PC/AT set-1 "make" code, with `extended` marking the
/// `E0` prefix that distinguishes e.g. the nav cluster from the numeric keypad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scancode {
    pub code: u8,
    pub extended: bool,
}

/// An input sent to a desktop backend (client -> server direction).
#[derive(Debug, Clone)]
pub enum DesktopInput {
    /// Pointer moved / button state changed. `buttons` is the mask of held buttons: bit 0
    /// left, bit 1 middle, bit 2 right, bit 3 back, bit 4 forward. The wheel is not in the
    /// mask. It is reported as [`DesktopInput::Wheel`]
    Pointer { x: u16, y: u16, buttons: u8 },
    /// A key was pressed or released. Viewers report the key in whichever forms they
    /// know: `keysym` is the character the key produces under the *viewer's* keyboard
    /// layout, `scancode` is the layout-independent physical key position. Backends use
    /// the form their protocol speaks — RDP the scancode, so the *target's* layout
    /// decides the character; VNC the keysym, since RFB has no scancode input.
    Key {
        keysym: Option<u32>,
        scancode: Option<Scancode>,
        down: bool,
    },
    /// Mouse wheel turned at `(x, y)` on the axis that `vertical` selects. A notch is
    /// [`WHEEL_UNITS_PER_NOTCH`] units of `rotation`. Positive is up or right
    Wheel {
        x: u16,
        y: u16,
        vertical: bool,
        rotation: i16,
    },
    /// Set the remote clipboard contents.
    Clipboard(String),
    /// Request a full framebuffer refresh.
    Refresh,
    /// The viewer's available display area changed; request the target resize its
    /// desktop to `width`×`height`. Backends without dynamic-resize support ignore it.
    Resize { width: u16, height: u16 },
}

/// Wheel rotation units in one notch of a classic mouse wheel. RDP and Windows count
/// rotation in the same units
pub const WHEEL_UNITS_PER_NOTCH: i16 = 120;

/// Converts wheel rotation to whole notches and keeps the remainder per axis
#[derive(Debug, Default)]
pub struct WheelNotches {
    vertical: i16,
    horizontal: i16,
}

impl WheelNotches {
    /// Returns the whole notches that `rotation` completes on an axis
    pub const fn add(&mut self, vertical: bool, rotation: i16) -> i16 {
        let pending = if vertical {
            &mut self.vertical
        } else {
            &mut self.horizontal
        };
        // A reversal drops the remainder. If it were kept, the first notch back would
        // cancel it and scroll nothing
        if pending.signum() == -rotation.signum() {
            *pending = 0;
        }
        let total = pending.saturating_add(rotation);
        *pending = total % WHEEL_UNITS_PER_NOTCH;
        total / WHEEL_UNITS_PER_NOTCH
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wheel_fractions_add_up_to_notches() {
        let mut wheel = WheelNotches::default();
        let notches: Vec<i16> = (0..8).map(|_| wheel.add(true, 15)).collect();
        assert_eq!(notches, [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(wheel.add(true, 300), 2);
        assert_eq!(wheel.add(true, 60), 1);
    }

    #[test]
    fn wheel_reversal_drops_the_remainder() {
        let mut wheel = WheelNotches::default();
        assert_eq!(wheel.add(true, 100), 0);
        assert_eq!(wheel.add(true, -120), -1);
        assert_eq!(wheel.add(true, -119), 0);
    }

    #[test]
    fn wheel_axes_are_independent() {
        let mut wheel = WheelNotches::default();
        assert_eq!(wheel.add(true, 100), 0);
        assert_eq!(wheel.add(false, 100), 0);
        assert_eq!(wheel.add(false, 20), 1);
        assert_eq!(wheel.add(true, 20), 1);
    }

    #[test]
    fn signing_in_is_one_way() {
        let state = LogonState::at_logon_screen();
        assert!(state.still_at_logon_screen());

        let observer = state.clone();
        state.mark_logged_on();
        assert!(!observer.still_at_logon_screen());

        // Nothing can put the session back at the sign-in screen.
        state.mark_logged_on();
        assert!(!observer.still_at_logon_screen());
    }

    #[test]
    fn a_backend_that_cannot_tell_never_suppresses() {
        assert!(!LogonState::logged_on().still_at_logon_screen());
    }

    #[test]
    fn user_facing_reason_is_not_the_error_text() {
        let secret = WarpgateError::from(warpgate_common::SecretError::Backend(
            "permission denied on kv/app#token".into(),
        ));
        let error = DesktopConnectionError::from(secret);
        assert!(error.to_string().contains("kv/app"));
        assert_eq!(error.user_facing_reason(), "Secret backend error");

        let error = DesktopConnectionError::Io(std::io::ErrorKind::ConnectionRefused.into());
        assert_eq!(error.user_facing_reason(), "Target refused the connection");

        let error = DesktopConnectionError::Session(
            anyhow::anyhow!("vault said: kv/app#token").context("reading PDU"),
        );
        assert_eq!(error.user_facing_reason(), "The target session failed");
    }
}
