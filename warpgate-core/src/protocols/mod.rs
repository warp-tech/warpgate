use std::future::Future;
use std::time::Duration;

use anyhow::Result;
use futures::future::BoxFuture;
use warpgate_common::ListenEndpoint;
use warpgate_tls::TlsCertificateAndPrivateKey;

/// Covers a database target's TCP connect, TLS upgrade and authentication
pub const DATABASE_TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

mod desktop;
pub mod framebuffer;
mod handle;
mod tcp;
mod terminal_screen;

pub use desktop::{
    DESKTOP_CONNECT_TIMEOUT, DESKTOP_HANDSHAKE_TIMEOUT, DESKTOP_INPUT_CHANNEL_CAPACITY,
    DesktopClientHandles, DesktopConnectionError, DesktopEvent, DesktopInput, DesktopRect,
    DesktopState, LogonState, MAX_CLIPBOARD_BYTES, MAX_DESKTOP_DIM, Scancode,
    WHEEL_UNITS_PER_NOTCH, WheelNotches, check_desktop_size, truncate_clipboard_contents,
    truncate_clipboard_contents_in_place, within_deadline,
};
pub use framebuffer::{Framebuffer, PngEncodeError, Rect, decode_png_rgba};
pub use handle::{
    AbortSessionHandle, AdmittedTarget, SessionHandle, TargetSessionStart, WarpgateServerHandle,
};
pub use tcp::{TCP_TARGET_CONNECT_TIMEOUT, connect_tcp_target};
pub use terminal_screen::{
    MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS, TerminalScreen, sane_terminal_size,
};

pub trait ProtocolServer {
    fn name(&self) -> &'static str;

    /// Bind the listening socket(s) for `address`, returning a future that drives
    /// the accept loop. The two phases fail differently for the supervisor:
    ///
    /// * an error while binding (from *this* future) is non-fatal — the listener is
    ///   paused until the config or a certificate changes;
    /// * an error from the returned accept-loop future restarts the listener.
    ///
    /// `tls` is validated TLS pair(s): the main cert + maybe SNI certs.
    fn bind(
        self,
        address: ListenEndpoint,
        proxy_protocol: bool,
        tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> impl Future<Output = Result<BoxFuture<'static, Result<()>>>> + Send;
}
