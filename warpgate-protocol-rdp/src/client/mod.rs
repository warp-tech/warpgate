//! Target-facing RDP client.
//!
//! Drives IronRDP's connection sequence and active stage against the target host and
//! translates both directions into the shared [`DesktopEvent`]/[`DesktopInput`] vocabulary,
//! so the web-desktop manager and the native RDP server front end both work unchanged.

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
use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_connector::connection_activation::{
    ConnectionActivationFactory, ConnectionActivationState,
};
use ironrdp_connector::credssp::{CredsspAuth, CredsspSequence, KerberosConfig};
use ironrdp_connector::{self as connector, ConnectionResult, Credentials, Sequence};
use ironrdp_core::{MonotonicInstant, WriteBuf};
use ironrdp_displaycontrol::client::DisplayControlClient;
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
use ironrdp_pdu::rdp::multitransport::MultitransportResponsePdu;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Receiver, Sender, UnboundedReceiver, UnboundedSender, unbounded_channel};
use tracing::{debug, warn};
use warpgate_common::{RdpTargetAuth, RdpTargetCompression, SecretResolver, TargetRdpOptions};
use warpgate_core::{
    DESKTOP_CONNECT_TIMEOUT, DESKTOP_HANDSHAKE_TIMEOUT, DesktopConnectionError, DesktopEvent,
    DesktopInput, DesktopRect, DesktopState, check_desktop_size, within_deadline,
};

pub use self::logon::LogonWatcher;
use crate::client::input::InputHold;
use crate::client::kdc::KdcClient;
use crate::clipboard::relay::{
    MAX_STATIC_CHANNEL_MESSAGE_SIZE, RelayClipboard, RelayMessage, RelaySide, RelaySink,
};
use crate::clipboard::{Clipboard, ClipboardSink, OfferAcks};
use crate::desktop_size::bound_desktop_size;

type Framed = TokioFramed<tls::TargetTlsStream>;

/// Signals that the session was aborted from the Warpgate side.
struct Aborted;

/// How long input is held for a target that does not acknowledge a clipboard offer.
const CLIPBOARD_ACK_TIMEOUT: Duration = Duration::from_secs(1);
const CLIPBOARD_TIMEOUT_SWEEP: Duration = Duration::from_secs(5);

/// cliprdr passes this to active_loop which owns transport and events
#[derive(Debug)]
enum ClipboardOut {
    Request(ClipboardMessage),
    Text(String),
}

#[derive(Debug, Clone)]
struct ClientClipboardSink {
    out: UnboundedSender<ClipboardOut>,
    relay: Option<UnboundedSender<RelayMessage>>,
}

impl ClipboardSink for ClientClipboardSink {
    fn request(&self, message: ClipboardMessage) {
        let _ = self.out.send(ClipboardOut::Request(message));
    }

    fn text_received(&self, text: String) {
        let _ = self.out.send(ClipboardOut::Text(text));
    }
}

impl RelaySink for ClientClipboardSink {
    fn send(&self, message: ClipboardMessage) -> bool {
        self.out.send(ClipboardOut::Request(message)).is_ok()
    }

    fn relay(&self, message: RelayMessage) -> bool {
        self.relay
            .as_ref()
            .is_some_and(|relay| relay.send(message).is_ok())
    }
}

enum ClientClipboard {
    Text(Clipboard<ClientClipboardSink>),
    Relay(RelayClipboard<ClientClipboardSink>),
}

impl ClientClipboard {
    fn backend(&self) -> Box<dyn CliprdrBackend> {
        match self {
            Self::Text(clipboard) => Box::new(clipboard.backend()),
            Self::Relay(clipboard) => Box::new(clipboard.backend()),
        }
    }

    fn offer(&self, text: String) {
        match self {
            Self::Text(clipboard) => clipboard.offer(text),
            Self::Relay(clipboard) => clipboard.offer_text(text),
        }
    }

    fn acks(&self) -> OfferAcks {
        match self {
            Self::Text(clipboard) => clipboard.acks(),
            Self::Relay(clipboard) => clipboard.acks(),
        }
    }

    fn handle(&self, message: RelayMessage) {
        if let Self::Relay(clipboard) = self {
            clipboard.handle(message);
        }
    }
}

/// Connect to `options` and pump the session until it ends or is aborted.
pub async fn run(
    options: TargetRdpOptions,
    size: (u16, u16),
    event_tx: Sender<DesktopEvent>,
    input_rx: Receiver<DesktopInput>,
    abort_rx: UnboundedReceiver<()>,
    logon: LogonWatcher,
    secrets: Arc<dyn SecretResolver>,
) -> Result<(), DesktopConnectionError> {
    run_inner(
        options, size, event_tx, input_rx, abort_rx, logon, secrets, None,
    )
    .await
}

/// Native RDP viewer sessions use the private binary clipboard relay. Browser and VNC
/// sessions continue through `run` and its String-only DesktopEvent/Input model.
#[expect(clippy::too_many_arguments)]
pub async fn run_native(
    options: TargetRdpOptions,
    size: (u16, u16),
    event_tx: Sender<DesktopEvent>,
    input_rx: Receiver<DesktopInput>,
    abort_rx: UnboundedReceiver<()>,
    logon: LogonWatcher,
    secrets: Arc<dyn SecretResolver>,
    relay_tx: UnboundedSender<RelayMessage>,
    relay_rx: UnboundedReceiver<RelayMessage>,
) -> Result<(), DesktopConnectionError> {
    run_inner(
        options,
        size,
        event_tx,
        input_rx,
        abort_rx,
        logon,
        secrets,
        Some((relay_tx, relay_rx)),
    )
    .await
}

#[expect(clippy::too_many_arguments)]
async fn run_inner(
    options: TargetRdpOptions,
    (width, height): (u16, u16),
    event_tx: Sender<DesktopEvent>,
    input_rx: Receiver<DesktopInput>,
    mut abort_rx: UnboundedReceiver<()>,
    logon: LogonWatcher,
    secrets: Arc<dyn SecretResolver>,
    native_relay: Option<(
        UnboundedSender<RelayMessage>,
        UnboundedReceiver<RelayMessage>,
    )>,
) -> Result<(), DesktopConnectionError> {
    event_tx
        .send(DesktopEvent::State(DesktopState::Connecting))
        .await
        .ok();

    let RdpTargetAuth::Password(auth) = &options.auth;
    let (width, height) = bound_desktop_size(width, height);
    let password = auth.password.resolve(&*secrets).await?;
    let config = build_config(&options, password.expose_secret(), width, height);

    let (clipboard_tx, clipboard_rx) = unbounded_channel();
    let (relay_tx, relay_rx) = native_relay.unzip();
    let sink = ClientClipboardSink {
        out: clipboard_tx,
        relay: relay_tx,
    };
    let clipboard = if relay_rx.is_some() {
        ClientClipboard::Relay(RelayClipboard::deferred(sink, RelaySide::Target))
    } else {
        ClientClipboard::Text(Clipboard::deferred(sink))
    };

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
        relay_rx,
        &logon,
    )
    .await
    .map_err(DesktopConnectionError::Session)
}

#[expect(clippy::too_many_arguments)]
async fn active_loop(
    connection_result: ConnectionResult,
    mut framed: Framed,
    image: &mut DecodedImage,
    mut input_rx: Receiver<DesktopInput>,
    event_tx: &Sender<DesktopEvent>,
    abort_rx: &mut UnboundedReceiver<()>,
    clipboard: &ClientClipboard,
    mut clipboard_rx: UnboundedReceiver<ClipboardOut>,
    mut relay_rx: Option<UnboundedReceiver<RelayMessage>>,
    logon: &LogonWatcher,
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
    let mut static_channels = connection_result.static_channels;
    static_channels.set_max_message_size(MAX_STATIC_CHANNEL_MESSAGE_SIZE);
    let mut active_stage = ActiveStageBuilder {
        static_channels,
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
    let mut deferred = DeferredFrames::new();
    let mut reported_size = None;
    let mut clipboard_timeouts = tokio::time::interval(CLIPBOARD_TIMEOUT_SWEEP);
    clipboard_timeouts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                    let (width, height) = bound_desktop_size(width, height);
                    let size = (u32::from(width), u32::from(height));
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
            message = async {
                match relay_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(message) = message else {
                    return Ok(());
                };
                clipboard.handle(message);
                continue;
            }
            _ = clipboard_timeouts.tick() => {
                drive_clipboard_timeouts(&mut framed, &mut active_stage).await?;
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
                active_stage
                    .process(image, action, &payload, received_at)
                    .context("processing PDU")?
            }
        };

        let should_reactivate = outputs
            .iter()
            .any(|output| matches!(output, ActiveStageOutput::DeactivateAll));

        // `SessionId` precedes the `SaveSessionInfo` of the same notification.
        let mut session_id = None;
        for output in &outputs {
            match output {
                ActiveStageOutput::SessionId(id) => session_id = Some(*id),
                ActiveStageOutput::SaveSessionInfo { logon_complete } => {
                    logon.notify_logon(*logon_complete, session_id.take());
                }
                _ => {}
            }
        }

        match process_outputs(
            &mut framed,
            image,
            &mut reported_size,
            outputs,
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
        ClipboardMessage::SendInitiateFileCopy(files) => cliprdr.initiate_file_copy(files),
        ClipboardMessage::SendInitiatePaste(format) => cliprdr.initiate_paste(format),
        ClipboardMessage::SendFormatData(data) => cliprdr.submit_format_data(data),
        ClipboardMessage::SendFileContentsRequest(request) => {
            cliprdr.request_file_contents(request)
        }
        ClipboardMessage::SendFileContentsResponse(response) => {
            cliprdr.submit_file_contents(response)
        }
        ClipboardMessage::Error(error) => {
            warn!(%error, "clipboard backend error");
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

async fn drive_clipboard_timeouts(
    framed: &mut Framed,
    active_stage: &mut ActiveStage,
) -> Result<()> {
    let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>() else {
        return Ok(());
    };
    let messages = match cliprdr.drive_timeouts() {
        Ok(messages) => Vec::from(messages),
        Err(error) => {
            warn!(%error, "clipboard timeout cleanup failed");
            return Ok(());
        }
    };
    if messages.is_empty() {
        return Ok(());
    }
    let frame = match active_stage.process_svc_processor_messages::<CliprdrClient>(messages.into())
    {
        Ok(frame) => frame,
        Err(error) => {
            warn!(%error, "failed to frame clipboard timeout messages");
            return Ok(());
        }
    };
    framed
        .write_all(&frame)
        .await
        .context("sending clipboard timeout messages")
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

/// Handle a batch of active-stage outputs. Returns `true` if the session should terminate.
///
/// Protocol responses (crucially, the RDP *frame acknowledgements* that gate the server's
/// flow control) are written and flushed **first**, before the framebuffer tiles are
/// emitted. Emitting a tile can block on channel backpressure when anything downstream is
/// momentarily slow; if the ack sat behind that, the server would stop sending and the
/// frame rate would collapse to a few fps while everything sits idle.
async fn process_outputs(
    framed: &mut Framed,
    image: &DecodedImage,
    reported_size: &mut Option<(u16, u16)>,
    outputs: Vec<ActiveStageOutput>,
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
    // covers the whole new surface, so the viewer only needs the new size first.
    report_size(image, reported_size, None, event_tx, abort_rx).await?;

    for out in outputs {
        let event = match out {
            ActiveStageOutput::GraphicsUpdate(region) => encode_region(image, &region),
            ActiveStageOutput::PointerBitmap(pointer) => encode_pointer(&pointer),
            ActiveStageOutput::PointerDefault => Some(DesktopEvent::CursorDefault),
            ActiveStageOutput::PointerHidden => Some(DesktopEvent::CursorHidden),
            // The viewer owns the pointer position; warping it to wherever the target last
            // put its own would fight the user's mouse.
            _ => None,
        };
        if let Some(event) = event {
            send_event(event_tx, abort_rx, event).await?;
        }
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

    let mut data = Vec::with_capacity(w * h * 4);
    #[allow(clippy::indexing_slicing)] // bounds guaranteed by the clamp + length check above
    for row in 0..h {
        let src_start = ((top + row) * img_w + left) * 4;
        let src_row = &src[src_start..src_start + w * 4];
        for s in src_row.as_chunks::<4>().0 {
            data.push(s[2]);
            data.push(s[1]);
            data.push(s[0]);
            data.push(255);
        }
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

fn build_config(
    options: &TargetRdpOptions,
    password: &str,
    width: u16,
    height: u16,
) -> connector::Config {
    let codec_overrides: &[&str] = match options.compression {
        RdpTargetCompression::RemoteFX | RdpTargetCompression::GraphicsPipeline => &[],
        RdpTargetCompression::Lossless => &["remotefx:off"],
    };
    connector::Config {
        credentials: Credentials::UsernamePassword {
            username: options.username.clone(),
            password: password.to_owned(),
        },
        domain: options.domain.clone(),
        enable_tls: true,
        enable_credssp: true,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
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
                drawing_orders: false,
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
        autologon: !options.interactive_logon,
        credssp_credentialless: options.interactive_logon,
        #[expect(deprecated)]
        enable_audio_playback: false,
        audio_playback_mode: None,
        redirect_multiple_audio_devices: false,
        dynamic_time_zone: None,
        rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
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
    clipboard: Box<dyn CliprdrBackend>,
) -> Result<(ConnectionResult, Framed), DesktopConnectionError> {
    let server_name = options.host.clone();
    // Without a Kerberos config IronRDP runs CredSSP over NTLM only.
    let kerberos_config = options
        .kdc_url
        .clone()
        .filter(|url| !url.is_empty())
        .map(|url| KerberosConfig::new_with_kdc_url(Some(url), config.client_name.clone()))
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
        .with_static_channel(CliprdrClient::new(clipboard));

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

    ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut upgraded_framed = TokioFramed::new(upgraded_stream);

    let mut network_client = KdcClient::new(options.crypto_level.unwrap_or_default());
    let connection_result = finalize_connection(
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

/// `ironrdp_tokio::connect_finalize` without multitransport, which the client never advertises:
/// the future of the upstream function goes through an async closure and can't be proven `Send`.
async fn finalize_connection(
    mut connector: connector::ClientConnector,
    framed: &mut Framed,
    network_client: &mut KdcClient,
    server_name: connector::ServerName,
    server_public_key: Vec<u8>,
    kerberos_config: Option<KerberosConfig>,
) -> connector::ConnectorResult<connector::ConnectionOutcome> {
    let mut buf = WriteBuf::new();
    if connector.should_perform_credssp() {
        let (sequence, request) = CredsspSequence::init_for_connector(
            &connector,
            server_name,
            server_public_key,
            kerberos_config.map_or(CredsspAuth::Ntlm, |config| {
                CredsspAuth::Negotiate(Some(config))
            }),
        )?;
        let sequence = ironrdp_tokio::perform_credssp_with_context(
            framed,
            network_client,
            &mut buf,
            sequence,
            request,
        )
        .await?;
        connector.complete_credssp(sequence)?;
    }
    loop {
        if connector.should_perform_multitransport() {
            ironrdp_tokio::complete_multitransport(
                &mut connector,
                framed,
                connector::MultitransportResult::Failure(MultitransportResponsePdu::E_ABORT),
            )
            .await?;
            continue;
        }
        ironrdp_tokio::single_sequence_step(framed, &mut connector, &mut buf).await?;
        if let Some(outcome) = connector.state.take_outcome() {
            return Ok(outcome);
        }
    }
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
    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_graphics::pointer::DecodedPointer;
    use ironrdp_session::image::DecodedImage;
    use warpgate_core::{DesktopEvent, DesktopRect};

    use super::{
        GraphicsPipelineOutput, connector, encode_pointer, encode_resized_keyframe,
        is_virtual_channel_pdu,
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
}
