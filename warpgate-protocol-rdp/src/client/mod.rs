//! Target-facing RDP client.
//!
//! Drives IronRDP's connection sequence and active stage against the target host and
//! translates both directions into the shared [`DesktopEvent`]/[`DesktopInput`] vocabulary,
//! so the web-desktop manager and the native RDP server front end both work unchanged.

mod damage;
mod input;
mod kdc;
mod logon;
mod tls;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_connector::connection_activation::{
    ConnectionActivationFactory, ConnectionActivationState,
};
use ironrdp_connector::credssp::KerberosConfig;
use ironrdp_connector::{self as connector, ConnectionResult, Credentials, Sequence};
use ironrdp_core::{MonotonicInstant, WriteBuf};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_egfx::pdu::{Codec1Type, GfxPdu};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_pdu::Action;
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::rdp::capability_sets::{
    MajorPlatformType, RailSupportLevel, client_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver, Sender, UnboundedReceiver, UnboundedSender, unbounded_channel};
use tracing::{debug, warn};
use warpgate_common::{RdpTargetCompression, SecretResolver, TargetRdpOptions, WarpgateError};
use warpgate_core::rdp_account::{StoredCredential, TargetCredentials};
use warpgate_core::{
    DESKTOP_CONNECT_TIMEOUT, DESKTOP_HANDSHAKE_TIMEOUT, DesktopConnectionError, DesktopEvent,
    DesktopInput, DesktopRect, DesktopState, check_desktop_size, within_deadline,
};

use self::damage::Damage;
pub use self::logon::LogonWatcher;
use self::logon::{LogonReport, RefusedLogon, logon_reports};
use crate::client::input::InputHold;
use crate::client::kdc::KdcClient;
use crate::clipboard::{Clipboard, ClipboardSink, TextClipboard};
use crate::desktop_size::bound_desktop_size;

type Framed = TokioFramed<tls::TargetTlsStream>;

/// Signals that the session was aborted from the Warpgate side.
struct Aborted;

/// How long input is held for a target that does not acknowledge a clipboard offer.
const CLIPBOARD_ACK_TIMEOUT: Duration = Duration::from_secs(1);

/// cliprdr passes this to active_loop which owns transport and events
#[derive(Debug)]
enum ClipboardOut {
    Request(ClipboardMessage),
    Text(String),
}

#[derive(Debug, Clone)]
struct ClientClipboardSink(UnboundedSender<ClipboardOut>);

impl ClipboardSink for ClientClipboardSink {
    fn request(&self, message: ClipboardMessage) {
        let _ = self.0.send(ClipboardOut::Request(message));
    }

    fn text_received(&self, text: String) {
        let _ = self.0.send(ClipboardOut::Text(text));
    }
}

/// Connect to `options` and pump the session until it ends or is aborted.
#[expect(clippy::too_many_arguments)]
pub async fn run(
    options: TargetRdpOptions,
    (width, height): (u16, u16),
    keyboard_layout: u32,
    event_tx: Sender<DesktopEvent>,
    input_rx: Receiver<DesktopInput>,
    mut abort_rx: UnboundedReceiver<()>,
    mut logon: LogonWatcher,
    secrets: Arc<dyn SecretResolver>,
    credentials: Option<TargetCredentials>,
    stored: Option<StoredCredential>,
) -> Result<(), DesktopConnectionError> {
    event_tx
        .send(DesktopEvent::State(DesktopState::Connecting))
        .await
        .ok();

    // The viewer-supplied size is untrusted; bound it the same way the native viewer's is,
    // then make it a size the layout PDU accepts (even width), as the resize path does.
    let (width, height) = bound_desktop_size(width, height);
    let (width, height) =
        MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
    // Who the target is signed in to as: an account and its stored (or vaulted) password, or
    // an account the user may use (their own directory account, or one assigned to them)
    // with the password they typed, which is dropped, and wiped, right after. Either way the
    // account Access Control authorized: the target's own settings name none.
    let config = match (credentials, stored) {
        (None, Some(stored)) => {
            let password = stored.password.resolve(&*secrets).await?;
            build_config(
                &options,
                SignInAs {
                    username: &stored.account.username,
                    domain: stored.account.domain.as_deref(),
                    password: password.expose_secret(),
                    interactive: options.interactive_logon,
                },
                width as u16,
                height as u16,
                keyboard_layout,
            )
        }
        (Some(credentials), _) => {
            build_config(
                &options,
                SignInAs {
                    username: &credentials.account().username,
                    domain: credentials.account().domain.as_deref(),
                    password: credentials.password(),
                    // The password the user typed signs the session on, so Windows does not
                    // ask for it again, and its sign-in screen, where another account could
                    // be typed, is not shown.
                    interactive: false,
                },
                width as u16,
                height as u16,
                keyboard_layout,
            )
        }
        (None, None) => {
            return Err(WarpgateError::InvalidRequest(
                "No account was authorized to sign in to this target with".into(),
            )
            .into());
        }
    };

    let (clipboard_tx, clipboard_rx) = unbounded_channel();
    let clipboard = Clipboard::deferred(ClientClipboardSink(clipboard_tx));

    let (connection_result, framed) = within_deadline(
        DESKTOP_HANDSHAKE_TIMEOUT,
        Box::pin(connect(config, &options, clipboard.backend())),
    )
    .await?;

    event_tx
        .send(DesktopEvent::State(DesktopState::Connected))
        .await
        .ok();

    let connected_size = connection_result.desktop_size;
    let mut image = DecodedImage::new(
        PixelFormat::RgbA32,
        connected_size.width,
        connected_size.height,
    );
    // `active_loop` reports an abort or a closed channel as a clean end, so anything it
    // returns as an error is a genuine session failure.
    active_loop(
        connection_result,
        framed,
        &mut image,
        input_rx,
        &event_tx,
        &mut abort_rx,
        &clipboard,
        clipboard_rx,
        &mut logon,
    )
    .await
    .map_err(|error| match error.downcast::<RefusedLogon>() {
        Ok(refused) => DesktopConnectionError::LogonAccountRefused {
            reported: refused.reported,
        },
        Err(error) => DesktopConnectionError::Session(error),
    })
}

#[expect(clippy::too_many_arguments)]
async fn active_loop(
    connection_result: ConnectionResult,
    mut framed: Framed,
    image: &mut DecodedImage,
    mut input_rx: Receiver<DesktopInput>,
    event_tx: &Sender<DesktopEvent>,
    abort_rx: &mut UnboundedReceiver<()>,
    clipboard: &Clipboard<ClientClipboardSink>,
    mut clipboard_rx: UnboundedReceiver<ClipboardOut>,
    logon: &mut LogonWatcher,
) -> Result<()> {
    let activation_factory = connection_result.activation_factory;
    let channel_ids = ChannelIds {
        io: connection_result.io_channel_id,
        user: connection_result.user_channel_id,
    };
    let mut redraw = RedrawSupport {
        refresh_rect: connection_result.refresh_rect_support,
        suppress_output: connection_result.suppress_output_support,
    };
    let mut active_stage = ActiveStageBuilder {
        static_channels: connection_result.static_channels,
        user_channel_id: connection_result.user_channel_id,
        io_channel_id: connection_result.io_channel_id,
        message_channel_id: connection_result.message_channel_id,
        share_id: connection_result.share_id,
        compression_type: connection_result.compression_type,
        enable_server_pointer: connection_result.enable_server_pointer,
        pointer_software_rendering: connection_result.pointer_software_rendering,
    }
    .build();
    let mut input_db = ironrdp_input::Database::new();
    // The Display Control channel only becomes usable once the target has created it and
    // sent its capabilities, which happens after the connection is already active. A
    // resize requested before then (notably the viewer's initial size) is held here and
    // retried each iteration until `encode_resize` accepts it.
    let mut pending_resize: Option<(u32, u32)> = None;
    // The size the target was last asked for, starting with the one it connected at. Asking
    // for it again is dropped: the target would still answer with a reactivation or a
    // graphics reset, and the viewer re-sends its size right after connecting.
    let mut requested_size = (u32::from(image.width()), u32::from(image.height()));
    let mut input_hold = InputHold::new(clipboard.acks(), CLIPBOARD_ACK_TIMEOUT);
    let mut backlog = ViewerBacklog::default();
    let mut deferred = DeferredFrames::new();
    let mut reported_size = None;
    if report_size(image, &mut reported_size, None, event_tx, abort_rx)
        .await
        .is_err()
    {
        return Ok(());
    }

    loop {
        if let Some((width, height)) = pending_resize
            && send_resize(&mut framed, &mut active_stage, width, height).await?
        {
            requested_size = (width, height);
            pending_resize = None;
        }

        // Whether this frame's logon reports were read here, ahead of IronRDP.
        let mut logon_read = false;
        let outputs = tokio::select! {
            biased;
            _ = abort_rx.recv() => return Ok(()),
            ops = input_hold.released() => {
                let events = input_db.apply(ops);
                active_stage
                    .process_fastpath_input(image, &events)
                    .context("processing input")?
            }
            input = input_rx.recv() => {
                let Some(first) = input else {
                    return Ok(());
                };
                // Coalesce whatever else is already queued so a burst of pointer moves
                // becomes one fastpath batch rather than one round trip each. Resizes are
                // pulled out and only the latest is kept — each one costs the target a
                // deactivation-reactivation or a graphics reset, so intermediate sizes from a
                // window drag are wasted work.
                let mut ops = Vec::new();
                let mut resize = None;
                for input in std::iter::once(first)
                    .chain(std::iter::from_fn(|| input_rx.try_recv().ok()))
                {
                    match input {
                        DesktopInput::Resize { width, height } => resize = Some((width, height)),
                        DesktopInput::Clipboard(text) => clipboard.offer(text),
                        other => input::translate(&other, &mut ops),
                    }
                }

                // Flush cliprdr offers enqueued in the loop above ahead of the input that
                // followed them.
                while let Ok(out) = clipboard_rx.try_recv() {
                    if !handle_clipboard_out(out, &mut framed, &mut active_stage, event_tx, abort_rx)
                        .await?
                    {
                        return Ok(());
                    }
                }
                if let Some((width, height)) = resize {
                    // The layout PDU rejects odd widths and sizes outside 200..=8192.
                    let (width, height) = bound_desktop_size(width, height);
                    let size = MonitorLayoutEntry::adjust_display_size(
                        u32::from(width),
                        u32::from(height),
                    );
                    pending_resize = (size != requested_size).then_some(size);
                }
                if ops.is_empty() {
                    continue;
                }
                let Some(ops) = input_hold.admit(ops) else {
                    continue;
                };
                let events = input_db.apply(ops);
                active_stage
                    .process_fastpath_input(image, &events)
                    .context("processing input")?
            }
            out = clipboard_rx.recv() => {
                // The sender is held by `clipboard`, which outlives this loop, so `None`
                // is unreachable; end the session rather than spin if that ever changes.
                let Some(out) = out else {
                    return Ok(());
                };
                if !handle_clipboard_out(out, &mut framed, &mut active_stage, event_tx, abort_rx)
                    .await?
                {
                    return Ok(());
                }
                continue;
            }
            // Ahead of reading the target, so whenever the viewer side has room it gets the
            // desktop as it is now. While it has none, the target is still read — its frame
            // acknowledgements and input keep flowing — and what it changes waits in the
            // backlog, merged with whatever already waits there.
            permit = event_tx.reserve(), if !backlog.is_empty() => {
                let Ok(permit) = permit else {
                    // The viewer side has gone.
                    return Ok(());
                };
                if let Some(event) = backlog.next_event(image) {
                    permit.send(event);
                }
                continue;
            }
            // This arm precedes `read_pdu` to keep the target's frames in arrival order
            Some((frame, received_at)) = async { deferred.pop_front() } => {
                active_stage
                    .process(image, Action::X224, &frame, received_at)
                    .context("processing PDU")?
            }
            pdu = framed.read_pdu() => {
                let (action, payload) = pdu.context("reading PDU")?;
                let received_at = framed.last_read_at();
                // A logon is checked before IronRDP processes the frame, which keeps the
                // account it names to itself; one as an account the user may not use ends
                // the session here.
                for report in logon_reports(action, &payload, channel_ids.io) {
                    logon_read = true;
                    logon.observe(report)?;
                }
                active_stage
                    .process(image, action, &payload, received_at)
                    .context("processing PDU")?
            }
        };

        let should_reactivate = outputs
            .iter()
            .any(|output| matches!(output, ActiveStageOutput::DeactivateAll));

        // A logon IronRDP read and this loop could not: reported without its account.
        if !logon_read
            && outputs.iter().any(|output| {
                matches!(
                    output,
                    ActiveStageOutput::SaveSessionInfo {
                        logon_complete: true
                    }
                )
            })
        {
            logon.observe(LogonReport::Unnamed)?;
        }

        match process_outputs(
            &mut framed,
            image,
            &mut reported_size,
            outputs,
            &mut backlog,
            event_tx,
            abort_rx,
        )
        .await
        {
            Ok(true) | Err(Aborted) => return Ok(()),
            Ok(false) => {}
        }

        // A malformed fast-path bitmap was dropped; only the target can repaint that region.
        if active_stage.take_bitmap_recovery_request() {
            let size = connector::DesktopSize {
                width: image.width(),
                height: image.height(),
            };
            request_full_redraw(&mut framed, &mut active_stage, size, redraw).await?;
        }

        if should_reactivate
            && let Some(size) = reactivate(
                &mut framed,
                &mut active_stage,
                &activation_factory,
                channel_ids,
                &mut redraw,
                image,
                &mut deferred,
            )
            .await
            .context("RDP deactivation-reactivation sequence")?
        {
            // Reactivation resets the viewer's surface; re-seed it with the pre-resize content
            // (overlap kept, new margin black) so it isn't blank until the full refresh lands.
            let keyframe = encode_resized_keyframe(image, size);
            *image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
            // The keyframe covers the whole new desktop; what was waiting was for the old one.
            backlog.damage.clear();
            if report_size(image, &mut reported_size, keyframe, event_tx, abort_rx)
                .await
                .is_err()
            {
                return Ok(());
            }
            request_full_redraw(&mut framed, &mut active_stage, size, redraw).await?;
        }
    }
}

/// Ask the target to resize its desktop over the Display Control DVC. The target replies
/// with a deactivation-reactivation, which `active_loop` funnels through [`reactivate`], or,
/// on the Graphics Pipeline, with a `ResetGraphics` that the session applies to the image
/// itself.
///
/// Returns `false` when the DVC has not finished negotiating yet; the caller keeps the
/// request pending and retries.
async fn send_resize(
    framed: &mut Framed,
    active_stage: &mut ActiveStage,
    width: u32,
    height: u32,
) -> Result<bool> {
    match active_stage.encode_resize(width, height, None, None) {
        Some(frame) => {
            let frame = frame.context("encoding resize request")?;
            framed
                .write_all(&frame)
                .await
                .context("sending resize request")?;
            Ok(true)
        }
        None => Ok(false),
    }
}

async fn handle_clipboard_out(
    out: ClipboardOut,
    framed: &mut Framed,
    active_stage: &mut ActiveStage,
    event_tx: &Sender<DesktopEvent>,
    abort_rx: &mut UnboundedReceiver<()>,
) -> Result<bool> {
    match out {
        ClipboardOut::Request(message) => {
            send_clipboard(framed, active_stage, message).await?;
            Ok(true)
        }
        ClipboardOut::Text(text) => {
            Ok(
                // false = receiver gone
                send_event(event_tx, abort_rx, DesktopEvent::Clipboard(text))
                    .await
                    .is_ok(),
            )
        }
    }
}

async fn send_clipboard(
    framed: &mut Framed,
    active_stage: &mut ActiveStage,
    message: ClipboardMessage,
) -> Result<()> {
    let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>() else {
        return Ok(());
    };
    let encoded = match message {
        ClipboardMessage::SendInitiateCopy(formats) => cliprdr.initiate_copy(&formats),
        ClipboardMessage::SendInitiatePaste(format) => cliprdr.initiate_paste(format),
        ClipboardMessage::SendFormatData(data) => cliprdr.submit_format_data(data),
        // file transfer not supported
        other => {
            warn!(?other, "unsupported clipboard operation");
            return Ok(());
        }
    };
    let messages = match encoded {
        Ok(messages) => messages,
        Err(error) => {
            warn!(%error, "failed to encode clipboard message");
            return Ok(());
        }
    };
    let frame = match active_stage.process_svc_processor_messages(messages) {
        Ok(frame) => frame,
        Err(error) => {
            warn!(%error, "failed to frame clipboard message");
            return Ok(());
        }
    };
    framed
        .write_all(&frame)
        .await
        .context("sending clipboard message")
}

/// MCS channel ids fixed for the life of the connection; a reactivation rebuilds the
/// fast-path processor with them.
#[derive(Clone, Copy)]
struct ChannelIds {
    io: u16,
    user: u16,
}

/// Which full-redraw PDUs the target accepts, from its capability sets; renegotiated on
/// every reactivation.
#[derive(Clone, Copy)]
struct RedrawSupport {
    refresh_rect: bool,
    suppress_output: bool,
}

/// Virtual channel frames received during a reactivation, with their arrival times
type DeferredFrames = VecDeque<(Bytes, Option<MonotonicInstant>)>;

/// A target can send virtual channel data indefinitely without completing the reactivation
const MAX_DEFERRED_BYTES: usize = 16 * 1024 * 1024;

fn is_virtual_channel_pdu(frame: &[u8], io_channel_id: u16) -> bool {
    ironrdp_pdu::mcs::decode_send_data_indication(frame)
        .is_ok_and(|ctx| ctx.channel_id != io_channel_id)
}

/// Drive the deactivation-reactivation sequence. Returns the new desktop size if the target
/// came back at a different one than `image`.
async fn reactivate(
    framed: &mut Framed,
    active_stage: &mut ActiveStage,
    activation_factory: &ConnectionActivationFactory,
    channel_ids: ChannelIds,
    redraw: &mut RedrawSupport,
    image: &DecodedImage,
    deferred: &mut DeferredFrames,
) -> Result<Option<connector::DesktopSize>> {
    let mut activation = activation_factory.create();
    let mut output = WriteBuf::new();

    let mut deferred_bytes = 0_usize;

    loop {
        output.clear();
        let written = match activation.next_pdu_hint() {
            Some(hint) => {
                let frame = framed
                    .read_by_hint(hint)
                    .await
                    .context("reading reactivation PDU")?;
                let received_at = framed.last_read_at();
                // The activation sequence can only parse I/O channel PDUs. Virtual channels
                // stay open during a reactivation, and xrdp sends on them when it resumes a
                // session
                if is_virtual_channel_pdu(&frame, channel_ids.io) {
                    deferred_bytes = deferred_bytes.saturating_add(frame.len());
                    if deferred_bytes > MAX_DEFERRED_BYTES {
                        bail!("too much virtual channel data during reactivation");
                    }
                    deferred.push_back((frame, received_at));
                    continue;
                }
                activation.step(&frame, received_at, &mut output)
            }
            None => activation.step_no_input(&mut output),
        }
        .context("driving connection reactivation")?;
        if written.size().is_some() {
            framed
                .write_all(output.filled())
                .await
                .context("writing reactivation PDU")?;
        }

        let ConnectionActivationState::Finalized {
            desktop_size,
            share_id,
            enable_server_pointer,
            pointer_software_rendering,
            static_channel_chunk_size,
            refresh_rect_support,
            suppress_output_support,
            ..
        } = activation.connection_activation_state()
        else {
            continue;
        };

        *redraw = RedrawSupport {
            refresh_rect: refresh_rect_support,
            suppress_output: suppress_output_support,
        };

        if !active_stage.reactivate(
            channel_ids.io,
            channel_ids.user,
            share_id,
            enable_server_pointer,
            pointer_software_rendering,
            static_channel_chunk_size,
        ) {
            bail!("target negotiated an invalid static channel chunk size");
        }
        check_desktop_size(desktop_size.width, desktop_size.height)?;

        if image.width() != desktop_size.width || image.height() != desktop_size.height {
            debug!(
                from = ?(image.width(), image.height()),
                to = ?(desktop_size.width, desktop_size.height),
                "target reactivated at a new desktop size"
            );
            return Ok(Some(desktop_size));
        }

        return Ok(None);
    }
}

/// Ask the target to repaint the whole desktop. After a resize the target only sends the
/// regions it considers changed, so the freshly-exposed margin of a grow would stay blank;
/// a full redraw forces it to resend everything for the new size. Silently a no-op for a
/// target that advertises neither Refresh Rect nor Suppress Output.
///
/// `&mut` even though only `request_full_redraw(&self)` is needed: `ActiveStage` is `Send`
/// but not `Sync`, so a shared borrow held across the write would make the session future
/// non-`Send`.
#[allow(clippy::needless_pass_by_ref_mut)]
async fn request_full_redraw(
    framed: &mut Framed,
    active_stage: &mut ActiveStage,
    size: connector::DesktopSize,
    redraw: RedrawSupport,
) -> Result<()> {
    if size.width == 0 || size.height == 0 {
        return Ok(());
    }
    let frames = active_stage
        .request_full_redraw(
            size.width,
            size.height,
            redraw.refresh_rect,
            redraw.suppress_output,
        )
        .context("encoding full redraw request")?;
    for frame in frames {
        framed
            .write_all(&frame)
            .await
            .context("requesting full redraw")?;
    }
    Ok(())
}

/// What the target changed that the viewer has not been sent yet: its latest pointer shape
/// and the changed regions of the desktop. Only the newest state of either is worth
/// sending, so neither queues behind updates it supersedes, and the pixels for a region are
/// read from the framebuffer when it is sent, not when it changed.
#[derive(Default)]
struct ViewerBacklog {
    pointer: Option<DesktopEvent>,
    damage: Damage,
}

impl ViewerBacklog {
    const fn is_empty(&self) -> bool {
        self.pointer.is_none() && self.damage.is_empty()
    }

    /// Note what an active-stage output changed for the viewer. Each pointer output replaces
    /// the one before it, whatever that was: IronRDP turns every shape the target sends,
    /// cached or new, into a bitmap, so the latest output is the target's pointer now.
    fn record(&mut self, output: ActiveStageOutput) {
        match output {
            ActiveStageOutput::GraphicsUpdate(region) => self.damage.add(&region),
            ActiveStageOutput::PointerBitmap(pointer) => {
                // A bitmap that cannot be sent is not left to show the shape before it.
                self.pointer =
                    Some(encode_pointer(&pointer).unwrap_or(DesktopEvent::CursorDefault));
            }
            ActiveStageOutput::PointerDefault => self.pointer = Some(DesktopEvent::CursorDefault),
            ActiveStageOutput::PointerHidden => self.pointer = Some(DesktopEvent::CursorHidden),
            // The viewer owns the pointer position; warping it to wherever the target last
            // put its own would fight the user's mouse.
            _ => {}
        }
    }

    /// The next event to send, the pointer first: it is small, and the one the user is
    /// watching.
    fn next_event(&mut self, image: &DecodedImage) -> Option<DesktopEvent> {
        if let Some(pointer) = self.pointer.take() {
            return Some(pointer);
        }
        std::iter::from_fn(|| self.damage.pop()).find_map(|region| encode_region(image, &region))
    }
}

/// Handle a batch of active-stage outputs. Returns `true` if the session should terminate.
///
/// Protocol responses (crucially, the RDP *frame acknowledgements* that gate the server's
/// flow control) are written first. Graphics and pointer updates only go into `backlog`,
/// which `active_loop` sends from when the viewer side has room, so a slow viewer never
/// holds up an acknowledgement or the viewer's input.
async fn process_outputs(
    framed: &mut Framed,
    image: &DecodedImage,
    reported_size: &mut Option<(u16, u16)>,
    outputs: Vec<ActiveStageOutput>,
    backlog: &mut ViewerBacklog,
    event_tx: &Sender<DesktopEvent>,
    abort_rx: &mut UnboundedReceiver<()>,
) -> Result<bool, Aborted> {
    let mut terminate = false;
    for out in &outputs {
        match out {
            ActiveStageOutput::ResponseFrame(frame) => {
                if framed.write_all(frame).await.is_err() {
                    return Err(Aborted);
                }
            }
            ActiveStageOutput::Terminate(_) => terminate = true,
            _ => {}
        }
    }

    // A Graphics Pipeline `ResetGraphics` resizes `image` in place, and the next update
    // covers the whole new surface, so the viewer only needs the new size first. Regions
    // still waiting were for the old surface, which the viewer discards.
    let previous_size = *reported_size;
    report_size(image, reported_size, None, event_tx, abort_rx).await?;
    if *reported_size != previous_size {
        backlog.damage.clear();
    }

    for out in outputs {
        backlog.record(out);
    }
    Ok(terminate)
}

/// Tell the viewer the size of `image` if it changed since the viewer was last told, then
/// send `keyframe` if there is one.
///
/// Every size report goes through here, so the viewer, the recording and the shared
/// framebuffer follow the desktop whichever path resized `image`: the initial connection,
/// a deactivation-reactivation, or a Graphics Pipeline `ResetGraphics`.
async fn report_size(
    image: &DecodedImage,
    reported_size: &mut Option<(u16, u16)>,
    keyframe: Option<DesktopEvent>,
    event_tx: &Sender<DesktopEvent>,
    abort_rx: &mut UnboundedReceiver<()>,
) -> Result<(), Aborted> {
    let size = (image.width(), image.height());
    if *reported_size != Some(size) {
        *reported_size = Some(size);
        send_event(
            event_tx,
            abort_rx,
            DesktopEvent::Resize {
                width: size.0,
                height: size.1,
            },
        )
        .await?;
    }
    if let Some(keyframe) = keyframe {
        send_event(event_tx, abort_rx, keyframe).await?;
    }
    Ok(())
}

/// Send one event, racing the (possibly blocking) send against abort so a slow consumer
/// can't starve abort handling while the target floods us with updates.
async fn send_event(
    event_tx: &Sender<DesktopEvent>,
    abort_rx: &mut UnboundedReceiver<()>,
    event: DesktopEvent,
) -> Result<(), Aborted> {
    tokio::select! {
        biased;
        _ = abort_rx.recv() => Err(Aborted),
        result = event_tx.send(event) => result.map_err(|_| Aborted),
    }
}

/// Build the BGRA update for a changed rectangle.
fn encode_region(image: &DecodedImage, region: &InclusiveRectangle) -> Option<DesktopEvent> {
    let img_w = image.width() as usize;
    let img_h = image.height() as usize;
    if img_w == 0 || img_h == 0 {
        return None;
    }
    // Clamp the (inclusive) region to the framebuffer — a malicious/buggy server could
    // send a rectangle exceeding the image, which would over-allocate the output and
    // overflow the `u16` x/y/width/height below. After clamping, all four fit.
    let left = (region.left as usize).min(img_w - 1);
    let top = (region.top as usize).min(img_h - 1);
    let right = (region.right as usize).min(img_w - 1);
    let bottom = (region.bottom as usize).min(img_h - 1);
    if right < left || bottom < top {
        return None;
    }
    let w = right - left + 1;
    let h = bottom - top + 1;
    let src = image.data();
    // Clamping keeps every row slice below in bounds as long as the backing buffer is the
    // expected RGBA size; bail once here rather than bounds-checking every pixel.
    if src.len() < img_w * img_h * 4 {
        return None;
    }

    let row_len = w * 4;
    let mut data = vec![0; row_len * h];
    #[allow(clippy::indexing_slicing)] // bounds guaranteed by the clamp + length check above
    for (row, dst_row) in data.chunks_exact_mut(row_len).enumerate() {
        let src_start = ((top + row) * img_w + left) * 4;
        rgba_to_opaque_bgra(&src[src_start..src_start + row_len], dst_row);
    }

    Some(DesktopEvent::RawImage {
        rect: DesktopRect {
            x: left as u16,
            y: top as u16,
            width: w as u16,
            height: h as u16,
        },
        data: Bytes::from(data),
    })
}

/// Copy RGBA pixels to `dst` as BGRA with full alpha. Every changed region of the desktop
/// goes through here. Writing whole pixels into a sized buffer leaves the compiler free to
/// process several at once, which pushing one byte at a time, with a capacity check per byte,
/// did not.
fn rgba_to_opaque_bgra(src: &[u8], dst: &mut [u8]) {
    let (dst, _) = dst.as_chunks_mut::<4>();
    let (src, _) = src.as_chunks::<4>();
    for (d, &[r, g, b, _]) in dst.iter_mut().zip(src) {
        *d = [b, g, r, 255];
    }
}

/// Build the cursor shape update for a pointer bitmap. `None` for a degenerate or short
/// bitmap rather than panicking downstream; a zero-sized pointer is how RDP hides one.
fn encode_pointer(pointer: &DecodedPointer) -> Option<DesktopEvent> {
    if pointer.width == 0 || pointer.height == 0 {
        return Some(DesktopEvent::CursorHidden);
    }
    let len = usize::from(pointer.width) * usize::from(pointer.height) * 4;
    if pointer.bitmap_data.len() != len {
        return None;
    }

    // The decoder yields non-premultiplied RGBA for an accelerated target.
    let mut data = Vec::with_capacity(len);
    for px in pointer.bitmap_data.as_chunks::<4>().0 {
        data.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }

    Some(DesktopEvent::Cursor {
        rect: DesktopRect {
            x: pointer.hotspot_x.min(pointer.width - 1),
            y: pointer.hotspot_y.min(pointer.height - 1),
            width: pointer.width,
            height: pointer.height,
        },
        data: Bytes::from(data),
    })
}

/// A full BGRA frame for the resized desktop: opaque black with the pre-resize content copied
/// into the overlap.
fn encode_resized_keyframe(
    image: &DecodedImage,
    size: connector::DesktopSize,
) -> Option<DesktopEvent> {
    let old_w = usize::from(image.width());
    let old_h = usize::from(image.height());
    let new_w = usize::from(size.width);
    let new_h = usize::from(size.height);
    if old_w == 0 || old_h == 0 || new_w == 0 || new_h == 0 {
        return None;
    }
    let src = image.data();
    if src.len() < old_w.checked_mul(old_h)?.checked_mul(4)? {
        return None;
    }

    let mut data = [0u8, 0, 0, 255].repeat(new_w.checked_mul(new_h)?);
    // `zip` stops at the shorter side, so this walks exactly the overlap.
    for (src_row, dst_row) in src
        .chunks_exact(old_w * 4)
        .zip(data.chunks_exact_mut(new_w * 4))
    {
        for (src_px, dst_px) in src_row
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
        {
            *dst_px = [src_px[2], src_px[1], src_px[0], 255];
        }
    }

    Some(DesktopEvent::RawImage {
        rect: DesktopRect {
            x: 0,
            y: 0,
            width: size.width,
            height: size.height,
        },
        data: Bytes::from(data),
    })
}

/// Warpgate's own client configuration, for tests that drive a real RDP client against
/// Warpgate's server. CredSSP is off: the native listener is TLS-only, so that is how
/// mstsc reaches it too.
#[cfg(test)]
pub(crate) fn test_connector_config(username: &str, password: &str) -> connector::Config {
    let options = TargetRdpOptions {
        host: "localhost".to_owned(),
        port: 3389,
        username: username.to_owned(),
        domain: None,
        kdc_url: None,
        auth: warpgate_common::RdpTargetAuth::default(),
        verify_tls: false,
        compression: RdpTargetCompression::default(),
        interactive_logon: false,
        tls_security: warpgate_common::RdpTlsSecurity::default(),
        crypto_level: None,
    };
    let mut config = build_config(
        &options,
        SignInAs {
            username,
            domain: None,
            password,
            interactive: false,
        },
        1024,
        768,
        0,
    );
    config.enable_credssp = false;
    config
}

#[cfg(test)]
pub(crate) use tls::upgrade as upgrade_tls;

/// The network client those tests finish a connection with. With CredSSP off, no KDC is
/// ever asked.
#[cfg(test)]
pub(crate) fn test_network_client() -> impl ironrdp_tokio::NetworkClient {
    KdcClient::new(warpgate_tls::TlsCryptoLevel::Normal)
}

/// The account a connection signs in to the target as.
struct SignInAs<'a> {
    username: &'a str,
    domain: Option<&'a str>,
    password: &'a str,
    /// Leave the session at the target's own sign-in screen: an interactive-logon target
    /// with stored credentials only.
    interactive: bool,
}

fn build_config(
    options: &TargetRdpOptions,
    sign_in_as: SignInAs<'_>,
    width: u16,
    height: u16,
    keyboard_layout: u32,
) -> connector::Config {
    let codec_overrides: &[&str] = match options.compression {
        RdpTargetCompression::RemoteFX | RdpTargetCompression::GraphicsPipeline => &[],
        RdpTargetCompression::Lossless => &["remotefx:off"],
    };
    connector::Config {
        credentials: Credentials::UsernamePassword {
            username: sign_in_as.username.to_owned(),
            password: sign_in_as.password.to_owned(),
        },
        domain: sign_in_as.domain.map(str::to_owned),
        enable_tls: true,
        enable_credssp: true,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        // The viewer's layout when it is a native RDP client, so its scancodes type what
        // its keycaps say; otherwise 0, the target's default.
        keyboard_layout,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: connector::DesktopSize { width, height },
        // The bitmap codec advertisement covers the legacy bitmap path: the default set
        // includes RemoteFX, while a `lossless` target advertises no codecs so it sends
        // losslessly-compressed 32bpp bitmap updates instead. A server that accepts the
        // Graphics Pipeline moves all output onto it and picks its own codecs, so the
        // advertisement then only matters as the fallback. `lossy_compression` stays
        // off in every mode — it would advertise the dynamic-color-fidelity / subsampling
        // drawing flags, inviting the target to dither legacy bitmap updates down to
        // 16bpp. (`client_codecs_capabilities` never fails for these inputs; `None` would
        // just drop the flags.)
        bitmap: client_codecs_capabilities(codec_overrides)
            .ok()
            .map(|codecs| connector::BitmapConfig {
                lossy_compression: false,
                color_depth: 32,
                codecs,
            }),
        client_build: 0,
        client_name: "warpgate".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        platform: MajorPlatformType::UNIX,
        hardware_id: None,
        request_data: None,
        // Warpgate supplies the target credentials, so by default request autologon to
        // skip the server's own login UI (e.g. xrdp honours INFO_AUTOLOGON). An
        // interactive-logon target flips both switches: no autologon flag, and CredSSP
        // delegates no credentials — NLA still authenticates the connection, but the
        // server has nothing to log the session on with and shows its sign-in screen.
        autologon: !sign_in_as.interactive,
        credssp_credentialless: sign_in_as.interactive,
        enable_audio_playback: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        // The target's pointer is relayed to the viewer as shape updates and never drawn into
        // the framebuffer: software rendering would paint a second cursor under the viewer's
        // own, and into recordings.
        enable_server_pointer: true,
        pointer_software_rendering: false,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_layout: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        connection_type: ConnectionType::Lan,
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        enable_audio_capture: false,
        multitransport_flags: None,
        // `connect` registers the Graphics Pipeline channel from this flag: advertising
        // it without a processor leaves the desktop blank.
        support_dyn_vc_gfx_protocol: options.compression == RdpTargetCompression::GraphicsPipeline,
    }
}

/// Graphics Pipeline event sink. Decoded surfaces reach the framebuffer through the
/// session's compositor drain rather than these callbacks, so only PDUs the client leaves
/// unhandled are acted on: the regions they carry are never painted, which is otherwise
/// invisible, so each kind is warned about once per session.
#[derive(Default)]
struct GraphicsPipelineOutput {
    warned: Vec<(std::mem::Discriminant<GfxPdu>, Option<Codec1Type>)>,
}

impl GraphicsPipelineHandler for GraphicsPipelineOutput {
    fn on_unhandled_pdu(&mut self, pdu: &GfxPdu) {
        let codec = match pdu {
            GfxPdu::WireToSurface1(update) => Some(update.codec_id),
            _ => None,
        };
        let kind = (std::mem::discriminant(pdu), codec);
        if self.warned.contains(&kind) {
            return;
        }
        self.warned.push(kind);
        match pdu {
            GfxPdu::WireToSurface1(update) => warn!(
                codec = ?update.codec_id,
                surface_id = update.surface_id,
                "target sent graphics in a codec the client cannot decode; those regions stay unpainted"
            ),
            other => warn!(pdu = ?other, "ignoring an unhandled graphics pipeline PDU"),
        }
    }
}

async fn connect(
    config: connector::Config,
    options: &TargetRdpOptions,
    clipboard: TextClipboard<ClientClipboardSink>,
) -> Result<(ConnectionResult, Framed), DesktopConnectionError> {
    let server_name = options.host.clone();
    // Without a Kerberos config IronRDP runs CredSSP over NTLM only.
    let kerberos_config = options
        .kdc_url
        .clone()
        .filter(|url| !url.is_empty())
        .map(|url| KerberosConfig::new(Some(url), config.client_name.clone()))
        .transpose()
        .map_err(|error| connector_error("kerberos_config", error))?;

    let tcp_stream = within_deadline(DESKTOP_CONNECT_TIMEOUT, async {
        TcpStream::connect((server_name.as_str(), options.port))
            .await
            .map_err(DesktopConnectionError::Io)
    })
    .await?;
    tcp_stream.set_nodelay(true).ok();
    let client_addr = tcp_stream
        .local_addr()
        .map_err(DesktopConnectionError::Io)?;

    let mut framed = TokioFramed::new(tcp_stream);
    // Advertise the Display Control DVC so viewer-driven resolution changes can be pushed
    // to the target mid-session (MS-RDPEDISP). The capabilities callback has nothing to
    // reply with; `ActiveStage::encode_resize` drives the channel once it is ready.
    let mut drdynvc = DrdynvcClient::new()
        .with_dynamic_channel(DisplayControlClient::new(|_caps| Ok(Vec::new())));
    if config.support_dyn_vc_gfx_protocol {
        // With no H.264 decoder the client advertises only the non-AVC capability sets it
        // can actually decode.
        drdynvc = drdynvc.with_dynamic_channel(GraphicsPipelineClient::new(
            Box::new(GraphicsPipelineOutput::default()),
            None,
        ));
    }
    let mut connector = connector::ClientConnector::new(config, client_addr)
        .with_static_channel(drdynvc)
        .with_static_channel(CliprdrClient::new(Box::new(clipboard)));

    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|error| connector_error("connect_begin", error))?;

    let initial_stream = framed.into_inner_no_leftover();
    let (upgraded_stream, server_public_key) = tls::upgrade(
        initial_stream,
        server_name.clone(),
        options.verify_tls,
        options.tls_security,
        options.crypto_level.unwrap_or_default(),
    )
    .await
    .map_err(DesktopConnectionError::Tls)?;

    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut upgraded_framed = TokioFramed::new(upgraded_stream);

    let mut network_client = KdcClient::new(options.crypto_level.unwrap_or_default());
    let connection_result = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut upgraded_framed,
        &mut network_client,
        server_name.into(),
        server_public_key,
        kerberos_config,
    )
    .await
    .and_then(connector::ConnectionOutcome::into_connected)
    .map_err(|error| connector_error("connect_finalize", error))?;

    if connection_result.desktop_size.width == 0 || connection_result.desktop_size.height == 0 {
        warn!("target reported a zero desktop size");
    }
    check_desktop_size(
        connection_result.desktop_size.width,
        connection_result.desktop_size.height,
    )?;

    Ok((connection_result, upgraded_framed))
}

fn connector_error(step: &'static str, error: connector::ConnectorError) -> DesktopConnectionError {
    let rejected = matches!(
        error.kind(),
        connector::ConnectorErrorKind::Credssp(_) | connector::ConnectorErrorKind::AccessDenied
    );
    let chain = anyhow::Error::from(error).context(step);
    if rejected {
        DesktopConnectionError::TargetRejectedCredentials(chain)
    } else {
        DesktopConnectionError::Handshake(chain)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_graphics::pointer::DecodedPointer;
    use ironrdp_pdu::geometry::InclusiveRectangle;
    use ironrdp_session::ActiveStageOutput;
    use ironrdp_session::image::DecodedImage;
    use warpgate_core::{DesktopEvent, DesktopRect};

    use super::{
        GraphicsPipelineOutput, ViewerBacklog, connector, encode_pointer, encode_region,
        encode_resized_keyframe, is_virtual_channel_pdu, rgba_to_opaque_bgra,
    };

    #[test]
    fn only_other_channels_are_kept_from_the_activation_sequence() {
        use std::borrow::Cow;

        use ironrdp_pdu::mcs::SendDataIndication;
        use ironrdp_pdu::x224::X224;

        let frame = |channel_id| {
            // A short message's CHANNEL_PDU_HEADER. The activation sequence would decode it
            // as a Share Control header with `pduType` 0
            let user_data = [8, 0, 0, 0, 3, 0, 0, 0];
            ironrdp_core::encode_vec(&X224(SendDataIndication {
                initiator_id: 1002,
                channel_id,
                user_data: Cow::Borrowed(&user_data),
            }))
            .unwrap()
        };
        assert!(!is_virtual_channel_pdu(&frame(1003), 1003));
        assert!(is_virtual_channel_pdu(&frame(1004), 1003));
        assert!(!is_virtual_channel_pdu(&[3, 0, 0, 4], 1003));
    }

    #[test]
    fn unhandled_graphics_are_reported_once_per_codec() {
        use ironrdp_egfx::client::GraphicsPipelineHandler as _;
        use ironrdp_egfx::pdu::{Codec1Type, GfxPdu, PixelFormat, WireToSurface1Pdu};
        use ironrdp_pdu::geometry::ExclusiveRectangle;

        let update = |codec_id| {
            GfxPdu::WireToSurface1(WireToSurface1Pdu {
                surface_id: 0,
                codec_id,
                pixel_format: PixelFormat::XRgb,
                destination_rectangle: ExclusiveRectangle {
                    left: 0,
                    top: 0,
                    right: 64,
                    bottom: 64,
                },
                bitmap_data: Vec::new(),
            })
        };
        let mut output = GraphicsPipelineOutput::default();
        output.on_unhandled_pdu(&update(Codec1Type::RemoteFx));
        output.on_unhandled_pdu(&update(Codec1Type::RemoteFx));
        output.on_unhandled_pdu(&update(Codec1Type::Alpha));
        assert_eq!(output.warned.len(), 2);
    }

    #[test]
    fn resized_keyframe_covers_the_new_desktop() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 2, 2);
        let event = encode_resized_keyframe(
            &image,
            connector::DesktopSize {
                width: 4,
                height: 3,
            },
        );

        assert!(matches!(
            event,
            Some(DesktopEvent::RawImage {
                rect: DesktopRect {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 3,
                },
                data,
            }) if data.len() == 4 * 3 * 4 && data.iter().skip(3).step_by(4).all(|alpha| *alpha == 255)
        ));
    }

    fn pointer(width: u16, height: u16, bitmap_data: Vec<u8>) -> DecodedPointer {
        DecodedPointer {
            width,
            height,
            hotspot_x: 1,
            hotspot_y: 0,
            bitmap_data,
        }
    }

    #[test]
    fn pointer_bitmap_becomes_a_bgra_cursor_with_its_hotspot() {
        let event = encode_pointer(&pointer(2, 1, vec![1, 2, 3, 4, 5, 6, 7, 8]));

        assert!(matches!(
            event,
            Some(DesktopEvent::Cursor {
                rect: DesktopRect {
                    x: 1,
                    y: 0,
                    width: 2,
                    height: 1,
                },
                data,
            }) if data[..] == [3, 2, 1, 4, 7, 6, 5, 8]
        ));
    }

    #[test]
    fn hotspot_outside_the_pointer_is_clamped() {
        let mut decoded = pointer(1, 1, vec![0; 4]);
        decoded.hotspot_x = 40;
        decoded.hotspot_y = 40;

        assert!(matches!(
            encode_pointer(&decoded),
            Some(DesktopEvent::Cursor {
                rect: DesktopRect { x: 0, y: 0, .. },
                ..
            })
        ));
    }

    #[test]
    fn empty_pointer_hides_the_cursor_and_short_one_is_dropped() {
        assert!(matches!(
            encode_pointer(&DecodedPointer::new_invisible()),
            Some(DesktopEvent::CursorHidden)
        ));
        assert!(encode_pointer(&pointer(2, 2, vec![0; 4])).is_none());
    }

    /// What the viewer side is sent next, reduced to what the tests below compare.
    #[derive(Debug, PartialEq)]
    enum Sent {
        /// A cursor shape, told apart by the colour of its pixels.
        Cursor(u8),
        Default,
        Hidden,
        Region(DesktopRect),
        Nothing,
    }

    fn next(backlog: &mut ViewerBacklog, image: &DecodedImage) -> Sent {
        match backlog.next_event(image) {
            None => Sent::Nothing,
            Some(DesktopEvent::Cursor { data, .. }) => Sent::Cursor(data[0]),
            Some(DesktopEvent::CursorDefault) => Sent::Default,
            Some(DesktopEvent::CursorHidden) => Sent::Hidden,
            Some(DesktopEvent::RawImage { rect, .. }) => Sent::Region(rect),
            Some(other) => panic!("unexpected event {other:?}"),
        }
    }

    /// A 2x2 pointer bitmap of one grey level.
    fn shape(grey: u8) -> ActiveStageOutput {
        ActiveStageOutput::PointerBitmap(Arc::new(pointer(2, 2, vec![grey; 16])))
    }

    const ARROW: u8 = 0x10;
    const TEXT: u8 = 0x20;
    const RESIZE: u8 = 0x30;

    #[test]
    fn every_pointer_change_reaches_the_viewer() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 8, 8);
        let mut backlog = ViewerBacklog::default();
        // Each step is what one batch of IronRDP's output holds. For a pointer the target
        // had sent before (a Cached Pointer Update), IronRDP outputs `PointerHidden` and
        // then the bitmap.
        let steps = [
            (vec![shape(ARROW)], Sent::Cursor(ARROW)),
            (vec![shape(TEXT)], Sent::Cursor(TEXT)),
            (
                vec![ActiveStageOutput::PointerHidden, shape(ARROW)],
                Sent::Cursor(ARROW),
            ),
            (vec![shape(RESIZE)], Sent::Cursor(RESIZE)),
            (
                vec![ActiveStageOutput::PointerHidden, shape(ARROW)],
                Sent::Cursor(ARROW),
            ),
            (vec![ActiveStageOutput::PointerHidden], Sent::Hidden),
            (
                vec![ActiveStageOutput::PointerHidden, shape(TEXT)],
                Sent::Cursor(TEXT),
            ),
            (vec![ActiveStageOutput::PointerDefault], Sent::Default),
            (vec![shape(TEXT)], Sent::Cursor(TEXT)),
        ];
        for (outputs, expected) in steps {
            for output in outputs {
                backlog.record(output);
            }
            assert_eq!(next(&mut backlog, &image), expected);
            assert_eq!(next(&mut backlog, &image), Sent::Nothing);
        }
    }

    /// While the viewer side has no room, the pointer moves over several shapes; once it has,
    /// it is sent the one the target shows now, ahead of the desktop.
    #[test]
    fn a_viewer_that_falls_behind_is_sent_the_pointer_as_it_is_now() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 8, 8);
        let mut backlog = ViewerBacklog::default();
        let region = InclusiveRectangle {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4,
        };
        for output in [
            ActiveStageOutput::GraphicsUpdate(region),
            shape(ARROW),
            shape(TEXT),
            ActiveStageOutput::PointerHidden,
            shape(RESIZE),
            shape(ARROW),
        ] {
            backlog.record(output);
        }

        assert_eq!(next(&mut backlog, &image), Sent::Cursor(ARROW));
        assert_eq!(
            next(&mut backlog, &image),
            Sent::Region(DesktopRect {
                x: 1,
                y: 2,
                width: 3,
                height: 3,
            })
        );
        assert_eq!(next(&mut backlog, &image), Sent::Nothing);
    }

    #[test]
    fn a_pointer_bitmap_that_cannot_be_sent_gives_the_default_pointer() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 8, 8);
        let mut backlog = ViewerBacklog::default();
        backlog.record(shape(TEXT));
        backlog.record(ActiveStageOutput::PointerBitmap(Arc::new(pointer(
            2,
            2,
            vec![0; 4],
        ))));
        assert_eq!(next(&mut backlog, &image), Sent::Default);
    }

    #[test]
    fn the_target_pointer_position_is_left_to_the_viewer() {
        let mut backlog = ViewerBacklog::default();
        backlog.record(ActiveStageOutput::PointerPosition { x: 5, y: 5 });
        assert!(backlog.is_empty());
    }

    /// The pixel copy gives what the byte-at-a-time copy it replaced gave.
    #[test]
    fn pixels_are_copied_as_opaque_bgra() {
        let src: Vec<u8> = (0..4 * 37_usize)
            .map(|i| u8::try_from(i * 37 % 251).unwrap())
            .collect();
        let mut expected = Vec::new();
        for s in src.as_chunks::<4>().0 {
            expected.push(s[2]);
            expected.push(s[1]);
            expected.push(s[0]);
            expected.push(255);
        }

        let mut dst = vec![0; src.len()];
        rgba_to_opaque_bgra(&src, &mut dst);
        assert_eq!(dst, expected);
    }

    #[test]
    fn a_region_is_cut_from_the_desktop() {
        let image = DecodedImage::new(PixelFormat::RgbA32, 13, 7);
        let region = InclusiveRectangle {
            left: 2,
            top: 1,
            right: 10,
            bottom: 5,
        };
        let Some(DesktopEvent::RawImage { rect, data }) = encode_region(&image, &region) else {
            panic!("expected a region");
        };
        assert_eq!(
            rect,
            DesktopRect {
                x: 2,
                y: 1,
                width: 9,
                height: 5,
            }
        );
        assert_eq!(data.len(), 9 * 5 * 4);
        assert!(data.chunks_exact(4).all(|pixel| pixel == [0, 0, 0, 255]));
    }
}
