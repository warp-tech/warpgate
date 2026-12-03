//! Viewer-facing RDP server: runs IronRDP's server state machine (including TLS) over
//! the accepted viewer socket, and bridges everything else to the owning Warpgate session
//! over [`Input`]/[`Event`] channels.
//!
//! Warpgate owns the listening socket, the session, authentication and recording; this
//! module owns only the RDP server protocol and its TLS.

use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;

use anyhow::Result;
use bytes::Bytes;
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_server::{
    BitmapUpdate, CredentialDecision, CredentialValidationError, CredentialValidator, Credentials,
    DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseButton, MouseEvent,
    PixelFormat, RGBAPointer, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates,
    RdpServerInputHandler, ServerResult,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tracing::{Instrument as _, Span, debug, warn};
use warpgate_core::{DesktopInput, Scancode};
#[cfg(test)]
use warpgate_desktop_ui::DEFAULT_SIZE;
use warpgate_tls::PostQuantumPreferringServerConfig;

use super::clipboard::ViewerClipboard;
use super::protocol::{AuthVerdict, Event, Input};
use crate::desktop_size::{MAX_DESKTOP_DIM, bound_desktop_size};
#[cfg(test)]
use crate::desktop_size::{MAX_FRAME_BYTES, MIN_DESKTOP_DIM};

/// Largest message a viewer may send on a static channel. Reassembly otherwise keeps up to
/// the client-declared 32-bit length. Clipboard content arrives as one message, so this has
/// to fit a full-screen bitmap copied at 4K (~33 MB as a DIB).
const MAX_STATIC_CHANNEL_MESSAGE_SIZE: usize = 64 * 1024 * 1024;
/// Largest message a viewer may send on a dynamic channel; the biggest legitimate one is
/// the 65,542-byte EGFX cache import offer.
const MAX_DYNAMIC_CHANNEL_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Run the RDP server on a dedicated thread, resolving to its result.
///
/// `RdpServer::run_connection` holds `Rc`s across await points, so its future is not
/// `Send` and cannot join the multi-threaded runtime. It gets a current-thread runtime of
/// its own instead; everything it exchanges with the session (the duplex transport and the
/// two channels) is `Send`, so only the state machine itself stays pinned here.
pub fn run_on_thread<S>(
    stream: S,
    tls: PostQuantumPreferringServerConfig,
    size: (u16, u16),
    out_tx: mpsc::UnboundedSender<Event>,
    in_rx: mpsc::Receiver<Input>,
) -> oneshot::Receiver<Result<()>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let (done_tx, done_rx) = oneshot::channel();
    // The session span is thread-local, so it has to be carried over by hand: without it
    // nothing this server logs is attributed to the session.
    let span = Span::current();
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                let _ = done_tx.send(Err(anyhow::Error::new(error).context("RDP server runtime")));
                return;
            }
        };
        let result = runtime.block_on(run(stream, tls, size, out_tx, in_rx).instrument(span));
        let _ = done_tx.send(result);
    });
    done_rx
}

/// Run the RDP server state machine against an accepted viewer connection.
async fn run<S>(
    stream: S,
    tls: PostQuantumPreferringServerConfig,
    size: (u16, u16),
    out_tx: mpsc::UnboundedSender<Event>,
    in_rx: mpsc::Receiver<Input>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    let (frame_tx, frame_rx) = mpsc::channel::<DisplayUpdate>(256);
    let size = Arc::new(watch::Sender::new(DesktopSize {
        width: size.0,
        height: size.1,
    }));

    let clipboard = ViewerClipboard::new(out_tx.clone());

    let router = tokio::spawn(
        route_input(
            in_rx,
            frame_tx,
            DisplayRouteState {
                size: Arc::clone(&size),
                out: out_tx.clone(),
            },
            clipboard.clone(),
        )
        .in_current_span(),
    );

    let display = DisplayHandler {
        size,
        initial_size_negotiated: false,
        updates: Arc::new(Mutex::new(frame_rx)),
        out: out_tx.clone(),
    };
    let input = InputHandler {
        out: out_tx.clone(),
        x: 0,
        y: 0,
        buttons: 0,
        wheel_v: 0,
        wheel_h: 0,
    };
    let validator: Arc<dyn CredentialValidator> = Arc::new(Validator {
        out: out_tx.clone(),
    });

    let mut server = RdpServer::builder()
        // `addr` is only used by `RdpServer::run()` (which binds a listener); we drive
        // `run_connection()` directly with the accepted stream, so it's a harmless
        // placeholder here.
        .with_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .with_tls_config_per_client(Arc::new(move |hello| tls.for_client(hello)))
        .with_input_handler(input)
        .with_display_handler(display)
        // Opt in to calling `request_initial_size`; without it the acceptor ignores the
        // viewer's requested resolution and pins the session to `size()`'s seed.
        .with_honor_client_desktop_size(Some(DesktopSize {
            width: MAX_DESKTOP_DIM,
            height: MAX_DESKTOP_DIM,
        }))
        .with_credential_validator(Some(validator))
        .with_cliprdr_factory(Some(Box::new(clipboard)))
        .with_max_static_channel_message_size(MAX_STATIC_CHANNEL_MESSAGE_SIZE)
        .with_max_dynamic_channel_message_size(MAX_DYNAMIC_CHANNEL_MESSAGE_SIZE)
        .build();

    if let Err(error) = server.run_connection(stream).await {
        // A session-level error (e.g. viewer disconnect) is not a failure of the gateway:
        // report it and shut down cleanly.
        warn!(error = %format!("{error:#}"), "RDP session ended with error");
    }

    router.abort();
    Ok(())
}

/// The desktop size last negotiated with the viewer. A `watch` sender needs no receiver to
/// hold a value, and reading it never blocks: ironrdp-server calls
/// [`RdpServerDisplay::request_layout`] on a runtime thread
type SharedSize = Arc<watch::Sender<DesktopSize>>;

/// Shared display state used while routing Warpgate framebuffer messages.
struct DisplayRouteState {
    size: SharedSize,
    out: mpsc::UnboundedSender<Event>,
}

/// Route Warpgate's messages to the display backend (framebuffer updates) and the
/// credential validator (auth decisions).
async fn route_input(
    mut rx: mpsc::Receiver<Input>,
    frame_tx: mpsc::Sender<DisplayUpdate>,
    display: DisplayRouteState,
    clipboard: ViewerClipboard,
) {
    while let Some(msg) = rx.recv().await {
        match msg {
            Input::Frame {
                x,
                y,
                width,
                height,
                data,
            } => {
                if let Some(update) = frame_to_update(x, y, width, height, data)
                    && frame_tx.send(update).await.is_err()
                {
                    break;
                }
            }
            Input::Resize { width, height } => {
                let new = DesktopSize { width, height };
                // A resize costs a deactivation-reactivation: the server tears the session
                // down to the acceptor and renegotiates capabilities with the viewer. Skip
                // it when the size is unchanged so an already-correct session is never
                // disturbed.
                let previous = display.size.send_replace(new);
                if previous == new {
                    continue;
                }
                debug!(?previous, ?new, "viewer surface resized");
                if frame_tx.send(DisplayUpdate::Resize(new)).await.is_err() {
                    break;
                }
                let _ = display.out.send(Event::Size {
                    width: new.width,
                    height: new.height,
                });
            }
            Input::Cursor {
                hotspot_x,
                hotspot_y,
                width,
                height,
                data,
            } => {
                let update = cursor_to_update(hotspot_x, hotspot_y, width, height, &data);
                if frame_tx.send(update).await.is_err() {
                    break;
                }
            }
            Input::CursorDefault => {
                if frame_tx.send(DisplayUpdate::DefaultPointer).await.is_err() {
                    break;
                }
            }
            Input::CursorHidden => {
                if frame_tx.send(DisplayUpdate::HidePointer).await.is_err() {
                    break;
                }
            }
            Input::Clipboard(text) => clipboard.offer(text),
            Input::Shutdown => break,
        }
    }
}

/// Convert a BGRA framebuffer rectangle into an IronRDP bitmap update. Returns `None` for
/// degenerate or short buffers rather than panicking downstream.
fn frame_to_update(x: u16, y: u16, width: u16, height: u16, data: Bytes) -> Option<DisplayUpdate> {
    let nz_width = NonZeroU16::new(width)?;
    let nz_height = NonZeroU16::new(height)?;
    let stride = NonZeroUsize::new(usize::from(width) * 4)?;
    if data.len() < usize::from(width) * usize::from(height) * 4 {
        warn!(width, height, len = data.len(), "ignoring undersized frame");
        return None;
    }
    Some(DisplayUpdate::Bitmap(BitmapUpdate {
        x,
        y,
        width: nz_width,
        height: nz_height,
        // The client emits bytes in B,G,R,A memory order (see its raw-image encoder),
        // which is exactly `PixelFormat::BgrA32`.
        format: PixelFormat::BgrA32,
        data,
        stride,
    }))
}

/// Largest cursor, in pixels per side, sent to the viewer. Bigger ones need the large-pointer
/// capability, which this server doesn't advertise, so a viewer can't be assumed to take them.
const MAX_CURSOR_DIM: u16 = 32;

/// Convert a BGRA cursor image (top row first) into an IronRDP pointer update. A cursor that
/// is malformed or too large for the viewer becomes the viewer's default arrow, so the viewer
/// never keeps showing a shape the target has already left.
fn cursor_to_update(
    hotspot_x: u16,
    hotspot_y: u16,
    width: u16,
    height: u16,
    data: &[u8],
) -> DisplayUpdate {
    let row_len = usize::from(width) * 4;
    if width == 0
        || height == 0
        || width > MAX_CURSOR_DIM
        || height > MAX_CURSOR_DIM
        || data.len() != row_len * usize::from(height)
    {
        warn!(
            width,
            height,
            len = data.len(),
            "unusable cursor, using the default"
        );
        return DisplayUpdate::DefaultPointer;
    }
    // The pointer PDU's 32bpp XOR mask is a bottom-up DIB, hence the reversed rows.
    // `RGBAPointer` is named for its channels, but the mask goes on the wire as given, and
    // the wire order is BGRA.
    let data = data
        .chunks_exact(row_len)
        .rev()
        .flatten()
        .copied()
        .collect();
    DisplayUpdate::RGBAPointer(RGBAPointer {
        // Every update replaces the one slot; the target's own cache isn't mirrored.
        cache_index: 0,
        width,
        height,
        hot_x: hotspot_x,
        hot_y: hotspot_y,
        data,
    })
}

/// Bound a viewer-supplied desktop size with [`bound_desktop_size`]. On this path it arrives
/// during the capability exchange, before the credential validator has run.
fn clamp_desktop_size(requested: DesktopSize) -> DesktopSize {
    let (width, height) = bound_desktop_size(requested.width, requested.height);
    DesktopSize { width, height }
}

fn primary_monitor_size(layout: &DisplayControlMonitorLayout) -> Option<DesktopSize> {
    let monitor = layout
        .monitors()
        .iter()
        .find(|monitor| monitor.is_primary())?;
    let (width, height) = monitor.dimensions();
    Some(clamp_desktop_size(DesktopSize {
        width: u16::try_from(width).unwrap_or(u16::MAX),
        height: u16::try_from(height).unwrap_or(u16::MAX),
    }))
}

/// Display backend: hands the IronRDP server a receiver of framebuffer updates fed by
/// Warpgate.
struct DisplayHandler {
    /// `size()` is re-queried on every deactivation-reactivation to build the new
    /// `UpdateEncoder`, so this has to track the size last renegotiated with the client,
    /// not the one the session started at.
    size: SharedSize,
    /// Whether the initial viewer-driven size has been adopted. Gates
    /// [`Self::request_initial_size`] so reactivations keep the committed size instead of
    /// re-adopting a stale one the viewer echoes.
    initial_size_negotiated: bool,
    // Shared, not `take()`n: ironrdp-server calls `updates()` again after every
    // deactivation-reactivation (e.g. an mstsc / MS Remote Desktop resize), so a
    // one-shot receiver would fail the second connection with "already taken".
    updates: Arc<Mutex<mpsc::Receiver<DisplayUpdate>>>,
    out: mpsc::UnboundedSender<Event>,
}

#[async_trait::async_trait]
impl RdpServerDisplay for DisplayHandler {
    async fn size(&mut self) -> DesktopSize {
        *self.size.borrow()
    }

    /// Whatever this returns is what the session runs at; RDP lets the server dictate, and
    /// the viewer resizes to match.
    ///
    /// ironrdp-server also calls this on every deactivation-reactivation, passing the size
    /// the viewer echoes in its Confirm Active. That echo can lag the resolution Warpgate
    /// just negotiated — mstsc, growing the window, still reports the smaller previous size —
    /// and adopting it would rebuild the encoder below the frames Warpgate is about to send,
    /// so every larger tile hits the "bitmap exceeds desktop size" drop (a grow paints black,
    /// while a shrink still fits and looks fine). So the viewer's size is honoured only for
    /// the initial negotiation; from then on the committed size — driven by the target after
    /// a Display Control resize — is authoritative and the viewer conforms to it.
    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        if self.initial_size_negotiated {
            let committed = *self.size.borrow();
            debug!(
                ?client_size,
                ?committed,
                "reactivation: keeping committed size, viewer echo ignored"
            );
            return committed;
        }
        self.initial_size_negotiated = true;
        let size = clamp_desktop_size(client_size);
        debug!(?client_size, adopted = ?size, "initial viewer size negotiated");
        self.size.send_replace(size);
        let _ = self.out.send(Event::Size {
            width: size.width,
            height: size.height,
        });
        size
    }

    async fn updates(
        &mut self,
        _ctx: DisplayContext,
    ) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        // Hand out a fresh view over the shared receiver. Only one is active at a time
        // (the previous is dropped when its client loop ends before reactivation).
        Ok(Box::new(DisplayUpdatesReceiver {
            rx: self.updates.clone(),
        }))
    }

    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        let Some(size) = primary_monitor_size(&layout) else {
            return;
        };
        if *self.size.borrow() == size {
            return;
        }
        debug!(requested = ?size, "viewer requested a dynamic resize");
        let _ = self.out.send(Event::ResizeRequest {
            width: size.width,
            height: size.height,
        });
    }
}

struct DisplayUpdatesReceiver {
    rx: Arc<Mutex<mpsc::Receiver<DisplayUpdate>>>,
}

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for DisplayUpdatesReceiver {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        // `mpsc::Receiver::recv` is cancellation-safe, as this trait requires; the guard
        // is released on cancel and no message is lost. `Resize` and the frames that follow
        // it share this one ordered channel, so the encoder is always resized before it is
        // handed a frame at the new size.
        Ok(self.rx.lock().await.recv().await)
    }
}

/// Credential validator: forwards the viewer's credentials to Warpgate and awaits its
/// verdict on a per-request reply channel.
struct Validator {
    out: mpsc::UnboundedSender<Event>,
}

#[async_trait::async_trait]
impl CredentialValidator for Validator {
    async fn validate(
        &self,
        credentials: &Credentials,
    ) -> Result<CredentialDecision, CredentialValidationError> {
        let (reply, verdict) = oneshot::channel();
        if self
            .out
            .send(Event::AuthRequest {
                username: credentials.username.clone(),
                password: credentials.password.clone(),
                reply,
            })
            .is_err()
        {
            // Warpgate hung up before we could ask.
            return Ok(CredentialDecision::Reject);
        }
        match verdict.await {
            Ok(AuthVerdict::StartSession) => Ok(CredentialDecision::Accept),
            // Explicit denial, or the control loop dropped the reply without answering.
            Ok(AuthVerdict::Deny) | Err(_) => Ok(CredentialDecision::Reject),
        }
    }
}

/// Input handler: normalises IronRDP keyboard/mouse events onto the shared
/// `DesktopInput` stream.
struct InputHandler {
    out: mpsc::UnboundedSender<Event>,
    x: u16,
    y: u16,
    buttons: u8,
    /// Wheel rotation units received but not yet forwarded (less than one notch).
    wheel_v: i32,
    wheel_h: i32,
}

impl InputHandler {
    /// Forward wheel movement. High-resolution wheels and touchpads send a fraction of a
    /// notch per event (e.g. 15 of 120 units). The exact rotation goes along in `units`
    /// for targets that take it; `delta` counts whole notches, with the remainder carried
    /// over, so eight 15-unit events add up to one notch instead of eight.
    fn wheel(&mut self, vertical: bool, value: i16) {
        let acc = if vertical {
            &mut self.wheel_v
        } else {
            &mut self.wheel_h
        };
        // A change of direction drops what was left over from the other way.
        if (*acc > 0 && value < 0) || (*acc < 0 && value > 0) {
            *acc = 0;
        }
        *acc += i32::from(value);
        let notches = *acc / WHEEL_UNITS_PER_NOTCH;
        tracing::trace!(vertical, value, notches, "wheel");
        if value == 0 {
            return;
        }
        *acc -= notches * WHEEL_UNITS_PER_NOTCH;
        let delta = i16::try_from(notches).unwrap_or(if notches > 0 { i16::MAX } else { i16::MIN });
        let _ = self.out.send(Event::Input(DesktopInput::Wheel {
            x: self.x,
            y: self.y,
            vertical,
            delta,
            units: Some(value),
        }));
    }

    fn emit_pointer(&self) {
        let _ = self.out.send(Event::Input(DesktopInput::Pointer {
            x: self.x,
            y: self.y,
            buttons: self.buttons,
        }));
    }

    fn send_key(&self, keysym: Option<u32>, scancode: Option<Scancode>, down: bool) {
        let _ = self.out.send(Event::Input(DesktopInput::Key {
            keysym,
            scancode,
            down,
        }));
    }

    fn set_button(&mut self, bit: u8, down: bool) {
        if down {
            self.buttons |= 1 << bit;
        } else {
            self.buttons &= !(1 << bit);
        }
        self.emit_pointer();
    }
}

impl RdpServerInputHandler for InputHandler {
    fn keyboard(&mut self, event: KeyboardEvent) {
        match event {
            KeyboardEvent::Pressed { code, extended, .. } => {
                self.send_key(None, Some(Scancode { code, extended }), true);
            }
            KeyboardEvent::Released { code, extended, .. } => {
                self.send_key(None, Some(Scancode { code, extended }), false);
            }
            KeyboardEvent::UnicodePressed(unit) => {
                self.send_key(Some(u32::from(unit)), None, true);
            }
            KeyboardEvent::UnicodeReleased(unit) => {
                self.send_key(Some(u32::from(unit)), None, false);
            }
            // Lock-key (caps/num/scroll) sync state; not propagated to the target.
            KeyboardEvent::Synchronize(_) => {}
        }
    }

    fn mouse(&mut self, event: MouseEvent) {
        match event {
            MouseEvent::Move { x, y } => {
                self.x = x;
                self.y = y;
                self.emit_pointer();
            }
            MouseEvent::Button {
                x,
                y,
                button,
                pressed,
            } => {
                self.x = x;
                self.y = y;
                self.set_button(button_bit(button), pressed);
            }
            MouseEvent::ButtonRel {
                x,
                y,
                button,
                pressed,
            } => {
                self.x = self.x.saturating_add_signed(clamp_to_i16(x));
                self.y = self.y.saturating_add_signed(clamp_to_i16(y));
                self.set_button(button_bit(button), pressed);
            }
            MouseEvent::VerticalScroll { value } => self.wheel(true, value),
            MouseEvent::HorizontalScroll { value } => self.wheel(false, value),
            MouseEvent::Scroll { x, y } => {
                // High-resolution (ainput) 2D scroll: prefer the vertical axis.
                let (vertical, magnitude) = if y != 0 { (true, y) } else { (false, x) };
                if magnitude != 0 {
                    let _ = self.out.send(Event::Input(DesktopInput::Wheel {
                        x: self.x,
                        y: self.y,
                        vertical,
                        delta: i16::try_from(magnitude.signum()).unwrap_or(0),
                        units: None,
                    }));
                }
            }
            MouseEvent::RelMove { x, y } => {
                self.x = self.x.saturating_add_signed(clamp_to_i16(x));
                self.y = self.y.saturating_add_signed(clamp_to_i16(y));
                self.emit_pointer();
            }
            // `MouseEvent` is non-exhaustive; input kinds added upstream have no viewer mapping.
            _ => {}
        }
    }
}

/// RDP carries wheel rotation in units of 120 per detent; Warpgate's shared `Wheel` input
/// is a notch count (re-multiplied by 120 downstream).
const WHEEL_UNITS_PER_NOTCH: i32 = 120;

/// Bit index of `button` in the viewer-side button mask (matches the browser's
/// `MouseEvent.buttons` order).
const fn button_bit(button: MouseButton) -> u8 {
    match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::X1 => 3,
        MouseButton::X2 => 4,
        _ => 5,
    }
}

fn clamp_to_i16(value: i32) -> i16 {
    value.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

#[cfg(test)]
mod desktop_size_tests {
    use std::sync::Arc;

    use ironrdp_displaycontrol::pdu::{DisplayControlMonitorLayout, MonitorLayoutEntry};
    use tokio::sync::{Mutex, mpsc, watch};

    use super::{
        DEFAULT_SIZE, DesktopSize, DisplayHandler, MAX_DESKTOP_DIM, MAX_FRAME_BYTES,
        MIN_DESKTOP_DIM, RdpServerDisplay, clamp_desktop_size, primary_monitor_size,
    };
    use crate::server::protocol::Event;

    fn size(width: u16, height: u16) -> DesktopSize {
        DesktopSize { width, height }
    }

    fn single_primary_layout(width: u32, height: u32) -> DisplayControlMonitorLayout {
        DisplayControlMonitorLayout::new(&[MonitorLayoutEntry::new_primary(width, height).unwrap()])
            .unwrap()
    }

    #[test]
    fn honours_a_reasonable_request() {
        assert_eq!(clamp_desktop_size(size(2560, 1440)), size(2560, 1440));
    }

    #[test]
    fn rounds_an_odd_width_down() {
        assert_eq!(clamp_desktop_size(size(1205, 799)), size(1204, 799));
    }

    #[test]
    fn clamps_degenerate_and_oversized_dimensions() {
        assert_eq!(
            clamp_desktop_size(size(0, 0)),
            size(MIN_DESKTOP_DIM, MIN_DESKTOP_DIM)
        );
        // Clamped per dimension, and the resulting area still has to fit one frame.
        let clamped = clamp_desktop_size(size(u16::MAX, 240));
        assert_eq!(clamped, size(MAX_DESKTOP_DIM, 240));
    }

    #[test]
    fn falls_back_when_a_full_frame_would_not_fit() {
        // 8192x8192 BGRA is 256 MB, past MAX_FRAME_BYTES, so neither dimension is trusted.
        let fallback = clamp_desktop_size(size(MAX_DESKTOP_DIM, MAX_DESKTOP_DIM));
        assert_eq!(fallback, size(DEFAULT_SIZE.0, DEFAULT_SIZE.1));
        let frame_len = usize::from(fallback.width) * usize::from(fallback.height) * 4;
        assert!(frame_len <= MAX_FRAME_BYTES);
    }

    #[test]
    fn uses_primary_monitor_for_dynamic_layout() {
        let layout = DisplayControlMonitorLayout::new(&[
            MonitorLayoutEntry::new_primary(1920, 1080).unwrap(),
            MonitorLayoutEntry::new_secondary(1280, 720)
                .unwrap()
                .with_position(1920, 0)
                .unwrap(),
        ])
        .unwrap();

        assert_eq!(primary_monitor_size(&layout), Some(size(1920, 1080)));
    }

    #[test]
    fn normalizes_dynamic_layout_size() {
        let layout = single_primary_layout(1921, 1080);

        assert_eq!(primary_monitor_size(&layout), Some(size(1920, 1080)));
    }

    fn display_handler(
        committed: DesktopSize,
        initial_size_negotiated: bool,
    ) -> (DisplayHandler, mpsc::UnboundedReceiver<Event>) {
        let (_tx, rx) = mpsc::channel(1);
        let (out, events) = mpsc::unbounded_channel();
        let display = DisplayHandler {
            size: Arc::new(watch::Sender::new(committed)),
            initial_size_negotiated,
            updates: Arc::new(Mutex::new(rx)),
            out,
        };
        (display, events)
    }

    /// A layout at the committed size is noise; a different one is a request for the target.
    /// ironrdp-server calls `request_layout` on a runtime thread, where blocking panics
    #[tokio::test]
    async fn dynamic_layout_request_is_forwarded_to_the_target() {
        let (mut display, mut events) = display_handler(size(800, 600), true);

        display.request_layout(single_primary_layout(800, 600));
        assert!(events.try_recv().is_err());

        display.request_layout(single_primary_layout(1024, 768));
        assert!(matches!(
            events.try_recv(),
            Ok(Event::ResizeRequest {
                width: 1024,
                height: 768,
            })
        ));
    }

    #[tokio::test]
    async fn initial_size_adopts_the_viewer_request() {
        let (mut display, mut events) =
            display_handler(size(DEFAULT_SIZE.0, DEFAULT_SIZE.1), false);

        assert_eq!(
            display.request_initial_size(size(1024, 768)).await,
            size(1024, 768)
        );
        assert_eq!(display.size().await, size(1024, 768));
        assert!(matches!(
            events.try_recv(),
            Ok(Event::Size {
                width: 1024,
                height: 768,
            })
        ));
    }

    /// On reactivation the viewer can echo a size that lags the freshly negotiated one; the
    /// committed (target-driven) size must win, or a grow would rebuild the encoder too small
    /// and drop every oversized tile.
    #[tokio::test]
    async fn reactivation_keeps_the_committed_size() {
        let (mut display, mut events) = display_handler(size(1920, 1080), true);

        assert_eq!(
            display.request_initial_size(size(1024, 768)).await,
            size(1920, 1080)
        );
        assert_eq!(display.size().await, size(1920, 1080));
        assert!(events.try_recv().is_err());
    }
}

#[cfg(test)]
mod cursor_tests {
    use ironrdp_graphics::pointer::{DecodedPointer, PointerBitmapTarget};
    use ironrdp_pdu::pointer::{ColorPointerAttribute, Point16, PointerAttribute};
    use ironrdp_server::DisplayUpdate;

    use super::{MAX_CURSOR_DIM, cursor_to_update};

    /// What a viewer decodes from the update: the target's RGBA pixels come back out.
    #[test]
    fn viewer_decodes_the_cursor_the_target_sent() {
        // 2x2, BGRA, top row first: red, green / blue, translucent white.
        let bgra = [
            [0, 0, 255, 255],
            [0, 255, 0, 255],
            [255, 0, 0, 255],
            [255, 255, 255, 128],
        ]
        .concat();
        let DisplayUpdate::RGBAPointer(pointer) = cursor_to_update(1, 0, 2, 2, &bgra) else {
            panic!("expected a pointer update");
        };
        assert_eq!((pointer.hot_x, pointer.hot_y), (1, 0));

        let decoded = DecodedPointer::decode_pointer_attribute(
            &PointerAttribute {
                xor_bpp: 32,
                color_pointer: ColorPointerAttribute {
                    cache_index: pointer.cache_index,
                    hot_spot: Point16 {
                        x: pointer.hot_x,
                        y: pointer.hot_y,
                    },
                    width: pointer.width,
                    height: pointer.height,
                    xor_mask: &pointer.data,
                    and_mask: &[],
                },
            },
            PointerBitmapTarget::Accelerated,
        )
        .unwrap();
        let rgba = [
            [255, 0, 0, 255],
            [0, 255, 0, 255],
            [0, 0, 255, 255],
            [255, 255, 255, 128],
        ]
        .concat();
        assert_eq!(decoded.bitmap_data, rgba);
    }

    #[test]
    fn unusable_cursors_fall_back_to_the_default() {
        let pixels =
            |width: u16, height: u16| vec![0; usize::from(width) * usize::from(height) * 4];

        assert!(matches!(
            cursor_to_update(0, 0, 0, 0, &[]),
            DisplayUpdate::DefaultPointer
        ));
        assert!(matches!(
            cursor_to_update(0, 0, 2, 2, &pixels(2, 1)),
            DisplayUpdate::DefaultPointer
        ));
        let too_big = MAX_CURSOR_DIM + 1;
        assert!(matches!(
            cursor_to_update(0, 0, too_big, 1, &pixels(too_big, 1)),
            DisplayUpdate::DefaultPointer
        ));
        assert!(matches!(
            cursor_to_update(
                0,
                0,
                MAX_CURSOR_DIM,
                MAX_CURSOR_DIM,
                &pixels(MAX_CURSOR_DIM, MAX_CURSOR_DIM)
            ),
            DisplayUpdate::RGBAPointer(_)
        ));
    }
}

#[cfg(test)]
mod framed_tests {
    use std::time::Duration;

    use ironrdp_pdu::X224_HINT;
    use ironrdp_tokio::TokioFramed;
    use tokio::io::AsyncWriteExt as _;

    /// A fast-path header whose length field is zero is a frame `X224_HINT` neither
    /// matches nor can skip past. The reader has to fail it; looping on it would pin a
    /// core for as long as the process lives, long after the sender has gone away.
    #[tokio::test]
    async fn zero_length_unmatched_frame_fails_instead_of_spinning() {
        let (server_side, mut client_side) = tokio::io::duplex(64);
        client_side.write_all(&[0x00, 0x00]).await.unwrap();
        let mut framed = TokioFramed::new(server_side);
        let result = tokio::time::timeout(Duration::from_secs(5), framed.read_by_hint(&X224_HINT))
            .await
            .expect("read_by_hint spun instead of returning");
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod tls_tests {
    use std::sync::Arc;

    use rustls::ClientConfig;
    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use warpgate_tls::{
        DummyTlsVerifier, PostQuantumPreferringServerConfig, TlsCertificateAndPrivateKey,
        TlsCertificateBundle, TlsPrivateKey,
    };

    use super::run_on_thread;

    #[tokio::test]
    async fn viewer_listing_a_classical_group_first_gets_a_post_quantum_one() {
        let (certificate, key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let tls = PostQuantumPreferringServerConfig::with_single_certificate(
            TlsCertificateAndPrivateKey {
                certificate: TlsCertificateBundle::from_bytes(certificate.into_bytes()).unwrap(),
                private_key: TlsPrivateKey::from_bytes(key.into_bytes()).unwrap(),
            },
            || Box::pin(async { Ok(false) }),
        )
        .unwrap();

        let (mut viewer, server_io) = tokio::io::duplex(65536);
        let (out_tx, _out_rx) = mpsc::unbounded_channel();
        let (_in_tx, in_rx) = mpsc::channel(1);
        let _done = run_on_thread(server_io, tls, (1024, 768), out_tx, in_rx);

        // X.224 Connection Request asking for TLS; the Connection Confirm that
        // answers it is the same length
        let request = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0];
        viewer.write_all(&request).await.unwrap();
        viewer.read_exact(&mut [0; 19]).await.unwrap();

        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519, kx_group::X25519MLKEM768];
        let client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier))
            .with_no_client_auth();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("warpgate").unwrap(), viewer)
            .await
            .unwrap();
        assert_eq!(
            stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}

#[cfg(test)]
mod wheel_tests {
    use super::*;

    fn handler() -> (InputHandler, mpsc::UnboundedReceiver<Event>) {
        let (out, rx) = mpsc::unbounded_channel();
        let h = InputHandler {
            out,
            x: 0,
            y: 0,
            buttons: 0,
            wheel_v: 0,
            wheel_h: 0,
        };
        (h, rx)
    }

    /// (vertical, whole notches, exact units) per forwarded wheel event.
    fn wheels(rx: &mut mpsc::UnboundedReceiver<Event>) -> Vec<(bool, i16, Option<i16>)> {
        let mut v = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if let Event::Input(DesktopInput::Wheel {
                vertical,
                delta,
                units,
                ..
            }) = e
            {
                v.push((vertical, delta, units));
            }
        }
        v
    }

    #[test]
    fn whole_notches_pass_through() {
        let (mut h, mut rx) = handler();
        h.mouse(MouseEvent::VerticalScroll { value: 120 });
        h.mouse(MouseEvent::VerticalScroll { value: -240 });
        assert_eq!(
            wheels(&mut rx),
            vec![(true, 1, Some(120)), (true, -2, Some(-240))]
        );
    }

    #[test]
    fn fractions_keep_their_units_and_add_up_to_one_notch() {
        let (mut h, mut rx) = handler();
        for _ in 0..8 {
            h.mouse(MouseEvent::VerticalScroll { value: 15 });
        }
        let events = wheels(&mut rx);
        assert_eq!(events.len(), 8);
        assert!(events.iter().all(|&(v, _, u)| v && u == Some(15)));
        assert_eq!(events.iter().map(|&(_, d, _)| d).sum::<i16>(), 1);
        assert_eq!(events[7].1, 1);
        for _ in 0..7 {
            h.mouse(MouseEvent::VerticalScroll { value: -15 });
        }
        assert!(
            wheels(&mut rx)
                .iter()
                .all(|&(_, d, u)| d == 0 && u == Some(-15))
        );
    }

    #[test]
    fn direction_change_drops_the_remainder() {
        let (mut h, mut rx) = handler();
        h.mouse(MouseEvent::VerticalScroll { value: 100 });
        h.mouse(MouseEvent::VerticalScroll { value: -120 });
        assert_eq!(
            wheels(&mut rx),
            vec![(true, 0, Some(100)), (true, -1, Some(-120))]
        );
    }

    #[test]
    fn horizontal_is_forwarded() {
        let (mut h, mut rx) = handler();
        h.mouse(MouseEvent::HorizontalScroll { value: 120 });
        assert_eq!(wheels(&mut rx), vec![(false, 1, Some(120))]);
    }
}
