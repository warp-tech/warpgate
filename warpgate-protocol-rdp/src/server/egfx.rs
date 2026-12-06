//! Graphics Pipeline (MS-RDPEGFX) output toward the viewer, using the RemoteFX
//! Progressive codec.
//!
//! When the `rdp_graphics_pipeline` parameter is on and the viewer opens the EGFX
//! channel, screen updates are sent as progressive-codec frames on an EGFX surface
//! instead of legacy bitmap updates:
//!
//! * The Android and iOS Windows App disable H.264 but accept RemoteFX Progressive,
//!   which is what Windows itself sends them.
//! * EGFX frames are acknowledged by the viewer. While frames are in flight, changed
//!   tiles accumulate and are sent once, at their latest content, instead of queuing
//!   stale updates behind each other on a slow link.
//! * Small changes (typing, menus) are sent at full quality right away. Large changes
//!   (video, scrolling, window moves) start at reduced quality and are refined with
//!   upgrade passes once they stop changing, so motion stays light and still content
//!   ends up sharp.
//!
//! * The frames-in-flight window and the first-pass quality follow the measured
//!   frame-acknowledgement delay (see [`LinkControl`]). Cellular operators buffer deeply:
//!   sending as fast as TCP allows makes acknowledgements arrive a second late, so the
//!   encoder backs off as soon as queueing delay builds up.
//!
//! Viewers that don't open the EGFX channel keep receiving legacy bitmap updates.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ironrdp_egfx::pdu::{CapabilitiesAdvertisePdu, CapabilitySet};
use ironrdp_egfx::server::{GraphicsPipelineHandler, GraphicsPipelineServer};
use ironrdp_graphics::progressive::{
    COEFFICIENTS_PER_COMPONENT, TileState, encode_first_pass, encode_upgrade_pass, rgba_to_ycbcr,
};
use ironrdp_graphics::subband_reconstruction;
use ironrdp_pdu::codecs::rfx::RfxRectangle;
use ironrdp_pdu::codecs::rfx::progressive::{
    ComponentCodecQuant, ProgressiveBlock, ProgressiveCodecQuant, ProgressiveContextPdu,
    ProgressiveFrameBeginPdu, ProgressiveFrameEndPdu, ProgressiveRegion, ProgressiveSyncPdu,
    ProgressiveTile, TileFirst, TileSimple, TileUpgrade, encode_progressive_stream,
};
use ironrdp_server::{
    EgfxServerMessage, GfxContext, GfxDvcBridge, GfxServerFactory, GfxServerHandle, ServerEvent,
    ServerEventSender,
};
use tokio::sync::mpsc;
use tracing::{Span, debug, info, warn};

/// Tile edge in pixels (the progressive codec's only tile size).
const TILE: usize = 64;
const TILE_BYTES: usize = TILE * TILE * 4;
/// Codec context for the progressive stream on our single surface.
const CODEC_CONTEXT_ID: u32 = 1;
/// Upper bound for one RLGR-encoded component of a 64x64 tile.
const COMPONENT_BUF: usize = 16 * 1024;
/// Upper bound for the frames-in-flight window chosen by [`LinkControl`].
const MAX_FRAMES_IN_FLIGHT: f32 = 16.0;
/// Starting frames-in-flight window, before any round-trip measurement.
const INITIAL_FRAMES_IN_FLIGHT: f32 = 4.0;
/// How often [`LinkControl`] re-evaluates the link.
const ADAPT_EVERY: Duration = Duration::from_millis(200);
/// [`LinkControl`] baseline: the lowest smoothed RTT over this many adapt ticks (30 s).
const BASELINE_TICKS: usize = 150;
/// Queueing delay tolerated above the baseline before backing off: half the baseline,
/// at least this much.
const MIN_QUEUE_ALLOWANCE_MS: f32 = 80.0;
/// A change touching at most this many tiles is sent at full quality right away.
const SMALL_CHANGE_TILES: usize = 24;
/// How long a reduced-quality tile must stay unchanged before it is refined.
const SETTLE: Duration = Duration::from_millis(100);
/// A tile that changes again within this long of its previous change is part of ongoing
/// motion (video, animation, scrolling).
const MOTION_GAP: Duration = Duration::from_millis(250);
/// Changes in a row, each within [`MOTION_GAP`] of the previous one, that mark a tile as
/// moving. Moving tiles always get the reduced first pass, so their quality doesn't
/// flicker with the size of each frame.
const MOTION_STREAK: u8 = 3;
/// How long a moving tile and its neighbours must stay unchanged before it is refined.
/// Waiting for the neighbourhood makes a video sharpen as a whole when it pauses, rather
/// than tile by tile wherever its picture happens to hold still for a moment.
const MOTION_SETTLE: Duration = Duration::from_millis(300);
/// Upgrade passes added to one frame, so refinement never crowds out motion.
const UPGRADES_PER_FRAME: usize = 128;
/// Upgrade passes per frame while the link is congested.
const UPGRADES_PER_FRAME_CONGESTED: usize = 8;
/// Encoder thread wake-up while tiles are pending (backpressure or refinement).
const RETRY: Duration = Duration::from_millis(15);
/// Encoder thread wake-up while idle, so a channel that just became ready gets its
/// surface even if the screen doesn't change.
const IDLE_POLL: Duration = Duration::from_millis(250);
const STATS_EVERY: Duration = Duration::from_secs(5);

/// Fractional bits carried through the forward DWT. `rgba_to_ycbcr` produces integer
/// samples, and the library's integer lifting rounds at every step and level, which
/// smears thin text strokes even when nothing is quantized away. Scaling the samples by
/// 2^5 before the DWT and folding the extra shift into quantization (5 bits on top of
/// the base quant) rounds once, at the end, like the 11.5 fixed point of the reference
/// encoders. The stream and the viewer are unchanged.
const DWT_FRACTION_BITS: u8 = 5;

/// `quant` with the DWT fraction bits added, for the encoder side only.
const fn encoder_quant(quant: &ComponentCodecQuant) -> ComponentCodecQuant {
    let f = DWT_FRACTION_BITS;
    ComponentCodecQuant {
        ll3: quant.ll3 + f,
        hl3: quant.hl3 + f,
        lh3: quant.lh3 + f,
        hh3: quant.hh3 + f,
        hl2: quant.hl2 + f,
        lh2: quant.lh2 + f,
        hh2: quant.hh2 + f,
        hl1: quant.hl1 + f,
        lh1: quant.lh1 + f,
        hh1: quant.hh1 + f,
    }
}

/// Base quantization: the final quality of every tile once fully refined. One step finer
/// than the classic RemoteFX table in the level-1/2 bands, which keeps text strokes
/// crisp (36.6 dB vs 34.8 dB on a text test image) for ~20% more bytes per full-quality
/// tile. Finer still gains nothing measurable.
const BASE_QUANT: ComponentCodecQuant = ComponentCodecQuant {
    ll3: 6,
    hl3: 6,
    lh3: 6,
    hh3: 6,
    hl2: 6,
    lh2: 6,
    hh2: 7,
    hl1: 7,
    lh1: 7,
    hh1: 8,
};

/// First-pass quality for large changes (progressive bit positions, on top of
/// [`BASE_QUANT`]). It is about a third of the size of a full-quality tile.
const REDUCED_QUALITY: ComponentCodecQuant = ComponentCodecQuant {
    ll3: 0,
    hl3: 1,
    lh3: 1,
    hh3: 1,
    hl2: 2,
    lh2: 2,
    hh2: 3,
    hl1: 3,
    lh1: 3,
    hh1: 4,
};

/// First-pass quality for large changes while the link is congested. It is about 10%
/// of the size of a full-quality tile.
const COARSE_QUALITY: ComponentCodecQuant = ComponentCodecQuant {
    ll3: 2,
    hl3: 3,
    lh3: 3,
    hh3: 4,
    hl2: 5,
    lh2: 5,
    hh2: 6,
    hl1: 6,
    lh1: 6,
    hh1: 7,
};

/// Index of [`REDUCED_QUALITY`] in each region's `quantProgVals` table.
const REDUCED_QUALITY_INDEX: u8 = 0;
/// Index of [`COARSE_QUALITY`] in each region's `quantProgVals` table.
const COARSE_QUALITY_INDEX: u8 = 1;
/// Quality byte meaning "full quality" (no progressive shift).
const FULL_QUALITY: u8 = 0xFF;

/// (offset, length) of each sub-band in the standard DWT layout, in
/// `ComponentCodecQuant::for_band` order: HL1, LH1, HH1, HL2, LH2, HH2, HL3, LH3, HH3, LL3.
const BANDS: [(usize, usize); 10] = [
    (0, 1024),
    (1024, 1024),
    (2048, 1024),
    (3072, 256),
    (3328, 256),
    (3584, 256),
    (3840, 64),
    (3904, 64),
    (3968, 64),
    (4032, 64),
];
const LL3_BAND: usize = 9;
const LL3_OFFSET: usize = 4032;

/// State shared between the EGFX channel callbacks and the encoder.
#[derive(Default)]
struct ChannelState {
    /// The channel negotiated a capability set we can encode for.
    ready: bool,
    /// Bumped whenever the channel (re)negotiates or closes, so the encoder recreates
    /// its surface.
    generation: u64,
}

/// Handles shared by the factory (wired into `ironrdp-server`) and the encoder.
#[derive(Clone, Default)]
pub struct Egfx {
    state: Arc<StdMutex<ChannelState>>,
    server: Arc<StdMutex<Option<GfxServerHandle>>>,
    events: Arc<StdMutex<Option<mpsc::UnboundedSender<ServerEvent>>>>,
}

impl Egfx {
    pub fn factory(&self) -> Box<dyn GfxServerFactory> {
        Box::new(EgfxFactory { egfx: self.clone() })
    }
}

struct EgfxFactory {
    egfx: Egfx,
}

impl ServerEventSender for EgfxFactory {
    fn set_sender(&mut self, sender: mpsc::UnboundedSender<ServerEvent>) {
        *lock(&self.egfx.events) = Some(sender);
    }
}

impl GfxServerFactory for EgfxFactory {
    fn build_gfx_handler(&self, _ctx: GfxContext) -> Box<dyn GraphicsPipelineHandler> {
        Box::new(EgfxHandler {
            state: Arc::clone(&self.egfx.state),
        })
    }

    fn build_server_with_handle(&self, ctx: GfxContext) -> Option<(GfxDvcBridge, GfxServerHandle)> {
        let mut pipeline = GraphicsPipelineServer::new(self.build_gfx_handler(ctx));
        pipeline.set_max_frames_in_flight(INITIAL_FRAMES_IN_FLIGHT as u32);
        let server: GfxServerHandle = Arc::new(StdMutex::new(pipeline));
        *lock(&self.egfx.server) = Some(Arc::clone(&server));
        Some((GfxDvcBridge::new(Arc::clone(&server)), server))
    }
}

/// Channel callbacks. These run while `ironrdp-server` holds the pipeline server's
/// lock, so they only touch [`ChannelState`].
struct EgfxHandler {
    state: Arc<StdMutex<ChannelState>>,
}

impl GraphicsPipelineHandler for EgfxHandler {
    fn capabilities_advertise(&mut self, pdu: &CapabilitiesAdvertisePdu) {
        debug!(?pdu, "EGFX: viewer advertised capabilities");
    }

    fn on_ready(&mut self, negotiated: &CapabilitySet) {
        // The progressive codec needs RDP 8.1 graphics or later.
        let usable = !matches!(negotiated, CapabilitySet::V8 { .. });
        info!(?negotiated, usable, "EGFX: channel ready");
        let mut state = lock(&self.state);
        state.ready = usable;
        state.generation += 1;
    }

    fn on_close(&mut self) {
        debug!("EGFX: channel closed");
        let mut state = lock(&self.state);
        state.ready = false;
        state.generation += 1;
    }
}

/// Work for the encoder thread.
pub enum EncoderMsg {
    Resize {
        width: u16,
        height: u16,
    },
    Blit {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        data: Bytes,
    },
}

/// Handle to the encoder thread. Encoding runs on its own thread because the RDP
/// session runs on a current-thread runtime, where CPU-bound work would stall I/O.
pub struct EgfxOutput {
    tx: std_mpsc::Sender<EncoderMsg>,
    active: Arc<AtomicBool>,
}

impl EgfxOutput {
    /// Start the encoder thread. Returns `None` (legacy bitmaps only) if the thread
    /// can't be spawned.
    pub fn spawn(egfx: Egfx) -> Option<Self> {
        let (tx, rx) = std_mpsc::channel::<EncoderMsg>();
        let active = Arc::new(AtomicBool::new(false));
        let thread_active = Arc::clone(&active);
        let span = Span::current();
        let spawned = std::thread::Builder::new()
            .name("rdp-egfx".into())
            .spawn(move || {
                let _guard = span.enter();
                let mut encoder = Encoder::new(egfx);
                loop {
                    let wait = if encoder.has_pending_work() {
                        RETRY
                    } else {
                        IDLE_POLL
                    };
                    match rx.recv_timeout(wait) {
                        Ok(msg) => {
                            encoder.apply(msg);
                            while let Ok(msg) = rx.try_recv() {
                                encoder.apply(msg);
                            }
                        }
                        Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    encoder.flush();
                    thread_active.store(encoder.is_active(), Ordering::Relaxed);
                }
                debug!("EGFX: encoder thread finished");
            });
        match spawned {
            Ok(_) => Some(Self { tx, active }),
            Err(error) => {
                warn!(%error, "EGFX: could not start the encoder thread");
                None
            }
        }
    }

    pub fn send(&self, msg: EncoderMsg) {
        let _ = self.tx.send(msg);
    }

    /// The viewer is drawing from EGFX, so legacy bitmap updates can stop.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }
}

struct Surface {
    id: u16,
    generation: u64,
    width: u16,
    height: u16,
    /// At least one frame has been queued on this surface, so the viewer is now
    /// composing from EGFX and legacy bitmap updates can stop.
    painted: bool,
}

/// What the viewer holds for one tile, mirrored with the library's own decoder state so
/// upgrade passes are computed against exactly what the viewer reconstructed.
/// Change history of one tile, kept across refinements.
#[derive(Clone, Copy, Default)]
struct Motion {
    last_change: Option<Instant>,
    streak: u8,
    /// Part of ongoing motion; cleared when the tile is refined.
    moving: bool,
}

impl Motion {
    fn note_change(&mut self, now: Instant) {
        let recent = self
            .last_change
            .is_some_and(|t| now.saturating_duration_since(t) < MOTION_GAP);
        self.streak = if recent {
            self.streak.saturating_add(1)
        } else {
            1
        };
        self.last_change = Some(now);
        self.moving |= self.streak >= MOTION_STREAK;
    }

    fn still_since(&self, now: Instant, period: Duration) -> bool {
        self.last_change
            .is_none_or(|t| now.saturating_duration_since(t) >= period)
    }
}

struct TileMirror {
    state: Box<TileState>,
    full_quality: bool,
    changed_at: Instant,
}

enum EncodedTile {
    Simple {
        x: u16,
        y: u16,
        data: [Vec<u8>; 3],
    },
    First {
        x: u16,
        y: u16,
        quality: u8,
        data: [Vec<u8>; 3],
    },
    Upgrade {
        x: u16,
        y: u16,
        srl: [Vec<u8>; 3],
        raw: [Vec<u8>; 3],
    },
}

/// Per-component (Y, Cb, Cr) encoded data.
type Components = [Vec<u8>; 3];

/// One encoded progressive frame.
struct EncodedFrame {
    stream: Vec<u8>,
    tiles: u64,
    upgrades: u64,
}

#[derive(Default)]
struct Stats {
    frames: u64,
    tiles: u64,
    upgrades: u64,
    bytes: u64,
    encode: Duration,
    backpressured: u64,
    since: Option<Instant>,
}

/// Mirrors the viewer's screen and sends changed tiles over EGFX.
struct Encoder {
    egfx: Egfx,
    width: u16,
    height: u16,
    /// Full screen, BGRA, `width * height * 4`.
    framebuffer: Vec<u8>,
    tiles_x: usize,
    tiles_y: usize,
    dirty: Vec<bool>,
    any_dirty: bool,
    /// Viewer-side state per tile; `None` until the tile has been sent on this surface.
    mirrors: Vec<Option<TileMirror>>,
    motion: Vec<Motion>,
    surface: Option<Surface>,
    frame_index: u32,
    started: Instant,
    stats: Stats,
    link: LinkControl,
}

/// Delay-based flow control.
///
/// Every [`ADAPT_EVERY`] it compares the smoothed frame-acknowledgement round trip with
/// a baseline (the lowest smoothed value over the last 30 s). When queueing delay builds
/// up, it shrinks the frames-in-flight window and switches large changes to a coarse
/// first pass; while the link keeps up, it grows the window back. The baseline is a
/// smoothed low rather than the absolute minimum, which is an outlier: idle frames
/// measured ~120 ms against a 43 ms minimum on the same cellular link.
struct LinkControl {
    window: f32,
    congested: bool,
    last: Instant,
    rtt_ms: f32,
    baseline_ms: f32,
    history: VecDeque<f32>,
}

impl LinkControl {
    fn new() -> Self {
        Self {
            window: INITIAL_FRAMES_IN_FLIGHT,
            congested: false,
            last: Instant::now(),
            rtt_ms: 0.0,
            baseline_ms: 0.0,
            history: VecDeque::with_capacity(BASELINE_TICKS),
        }
    }

    fn adapt(&mut self, pipeline: &mut GraphicsPipelineServer) {
        let now = Instant::now();
        if now.duration_since(self.last) < ADAPT_EVERY {
            return;
        }
        self.last = now;
        let Some(qoe) = pipeline.qoe_snapshot() else {
            return;
        };
        if qoe.total_rtt_samples < 5 {
            return;
        }
        pipeline.set_max_frames_in_flight(self.update(qoe.avg_rtt_ms, qoe.min_rtt_ms));
    }

    /// Feed one smoothed RTT sample; returns the new frames-in-flight window.
    fn update(&mut self, avg_rtt_ms: f32, min_rtt_ms: f32) -> u32 {
        if self.history.len() == BASELINE_TICKS {
            self.history.pop_front();
        }
        self.history.push_back(avg_rtt_ms);
        let baseline = self
            .history
            .iter()
            .copied()
            .fold(f32::MAX, f32::min)
            .max(min_rtt_ms)
            .max(10.0);
        let target = baseline + (baseline * 0.5).max(MIN_QUEUE_ALLOWANCE_MS);
        self.rtt_ms = avg_rtt_ms;
        self.baseline_ms = baseline;
        self.congested = avg_rtt_ms > target;
        self.window = if self.congested {
            (self.window * 0.75).max(1.0)
        } else {
            (self.window + 0.5).min(MAX_FRAMES_IN_FLIGHT)
        };
        self.window.round() as u32
    }
}

impl Encoder {
    fn new(egfx: Egfx) -> Self {
        Self {
            egfx,
            width: 0,
            height: 0,
            framebuffer: Vec::new(),
            tiles_x: 0,
            tiles_y: 0,
            dirty: Vec::new(),
            any_dirty: false,
            mirrors: Vec::new(),
            motion: Vec::new(),
            surface: None,
            frame_index: 0,
            started: Instant::now(),
            stats: Stats::default(),
            link: LinkControl::new(),
        }
    }

    fn apply(&mut self, msg: EncoderMsg) {
        match msg {
            EncoderMsg::Resize { width, height } => self.resize(width, height),
            EncoderMsg::Blit {
                x,
                y,
                width,
                height,
                data,
            } => self.blit(x, y, width, height, &data),
        }
    }

    const fn has_size(&self) -> bool {
        self.width != 0 && self.height != 0
    }

    fn is_active(&self) -> bool {
        lock(&self.egfx.state).ready && self.surface.as_ref().is_some_and(|s| s.painted)
    }

    /// Some tile is below full quality and will need refining.
    fn pending_upgrades(&self) -> bool {
        self.mirrors.iter().flatten().any(|m| !m.full_quality)
    }

    fn has_pending_work(&self) -> bool {
        self.any_dirty || self.pending_upgrades()
    }

    fn resize(&mut self, width: u16, height: u16) {
        if width == self.width && height == self.height {
            return;
        }
        debug!(width, height, "EGFX: framebuffer resized");
        self.width = width;
        self.height = height;
        self.framebuffer = vec![0; usize::from(width) * usize::from(height) * 4];
        self.tiles_x = usize::from(width).div_ceil(TILE);
        self.tiles_y = usize::from(height).div_ceil(TILE);
        self.dirty = vec![true; self.tiles_x * self.tiles_y];
        self.any_dirty = true;
        self.reset_mirrors();
    }

    fn reset_mirrors(&mut self) {
        self.mirrors = (0..self.tiles_x * self.tiles_y).map(|_| None).collect();
        self.motion = vec![Motion::default(); self.tiles_x * self.tiles_y];
    }

    /// Tile `i` is moving and may be refined: it and its neighbours have been unchanged
    /// for [`MOTION_SETTLE`].
    fn motion_settled(&self, i: usize, now: Instant) -> bool {
        let (tx, ty) = (i % self.tiles_x, i / self.tiles_x);
        (ty.saturating_sub(1)..=(ty + 1).min(self.tiles_y - 1)).all(|y| {
            (tx.saturating_sub(1)..=(tx + 1).min(self.tiles_x - 1)).all(|x| {
                self.motion
                    .get(y * self.tiles_x + x)
                    .is_none_or(|m| m.still_since(now, MOTION_SETTLE))
            })
        })
    }

    /// Mark everything for resending, e.g. after the viewer may have lost its state.
    fn resend_all(&mut self) {
        self.dirty.fill(true);
        self.any_dirty = true;
        self.reset_mirrors();
    }

    /// Copy a BGRA rectangle into the framebuffer and mark its tiles dirty.
    fn blit(&mut self, x: u16, y: u16, width: u16, height: u16, data: &[u8]) {
        let (fw, fh) = (usize::from(self.width), usize::from(self.height));
        let (x, y, w, h) = (
            usize::from(x),
            usize::from(y),
            usize::from(width),
            usize::from(height),
        );
        if x >= fw || y >= fh || w == 0 || h == 0 || data.len() < w * h * 4 {
            return;
        }
        let cw = w.min(fw - x);
        let ch = h.min(fh - y);
        // Compare row segments tile by tile and only mark tiles whose pixels changed:
        // the backend often repaints areas that are identical, and resending them would
        // cost encoding time and bandwidth for nothing.
        for (row, src_row) in data.chunks_exact(w * 4).take(ch).enumerate() {
            let dst_off = ((y + row) * fw + x) * 4;
            let (Some(src), Some(dst)) = (
                src_row.get(..cw * 4),
                self.framebuffer.get_mut(dst_off..dst_off + cw * 4),
            ) else {
                continue;
            };
            let tile_row = (y + row) / TILE * self.tiles_x;
            let mut col = 0;
            while col < cw {
                let seg = (TILE - (x + col) % TILE).min(cw - col);
                let range = col * 4..(col + seg) * 4;
                if let (Some(s), Some(d)) = (src.get(range.clone()), dst.get_mut(range))
                    && s != d
                {
                    d.copy_from_slice(s);
                    if let Some(dirty) = self.dirty.get_mut(tile_row + (x + col) / TILE) {
                        *dirty = true;
                        self.any_dirty = true;
                    }
                }
                col += seg;
            }
        }
    }

    /// Encode and queue changed tiles and pending refinements if the channel is ready
    /// and the viewer is keeping up.
    fn flush(&mut self) {
        self.log_stats();
        let (ready, generation) = {
            let state = lock(&self.egfx.state);
            (state.ready, state.generation)
        };
        if !ready || !self.has_size() {
            self.surface = None;
            return;
        }
        let Some(server) = lock(&self.egfx.server).clone() else {
            return;
        };
        let Some(events) = lock(&self.egfx.events).clone() else {
            return;
        };

        let needs_surface = self.surface.as_ref().is_none_or(|s| {
            s.generation != generation || s.width != self.width || s.height != self.height
        });

        let mut pipeline = lock(&server);
        if !pipeline.is_ready() {
            return;
        }
        self.link.adapt(&mut pipeline);
        if needs_surface && !self.create_surface(&mut pipeline, generation) {
            return;
        }

        if self.has_pending_work() {
            if pipeline.should_backpressure() {
                self.stats.backpressured += 1;
            } else {
                self.send_frame(&mut pipeline);
            }
        }

        let Some(channel_id) = pipeline.channel_id() else {
            return;
        };
        let messages = pipeline.drain_output();
        drop(pipeline);
        if messages.is_empty() {
            return;
        }
        match ironrdp_dvc::encode_dvc_messages(
            channel_id,
            messages,
            ironrdp_svc::ChannelFlags::empty(),
        ) {
            Ok(messages) => {
                let _ = events.send(ServerEvent::Egfx(EgfxServerMessage::SendMessages {
                    messages,
                }));
            }
            Err(error) => warn!(%error, "EGFX: encoding DVC messages failed"),
        }
    }

    fn create_surface(&mut self, pipeline: &mut GraphicsPipelineServer, generation: u64) -> bool {
        pipeline.resize(self.width, self.height);
        let Some(id) = pipeline.create_surface(self.width, self.height) else {
            warn!("EGFX: surface creation failed");
            return false;
        };
        pipeline.map_surface_to_output(id, 0, 0);
        info!(
            id,
            width = self.width,
            height = self.height,
            "EGFX: surface created"
        );
        self.surface = Some(Surface {
            id,
            generation,
            width: self.width,
            height: self.height,
            painted: false,
        });
        // The viewer starts from nothing on a new surface.
        self.resend_all();
        true
    }

    fn send_frame(&mut self, pipeline: &mut GraphicsPipelineServer) {
        let started = Instant::now();
        let encoded = self.encode_frame();
        self.stats.encode += started.elapsed();
        let frame = match encoded {
            Ok(Some(frame)) => frame,
            Ok(None) => return,
            Err(error) => {
                warn!(%error, "EGFX: progressive encoding failed, resending the screen");
                self.resend_all();
                return;
            }
        };
        let Some(surface) = self.surface.as_mut() else {
            return;
        };
        let timestamp = u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let len = frame.stream.len() as u64;
        if pipeline
            .send_remotefx_progressive_frame(surface.id, CODEC_CONTEXT_ID, frame.stream, timestamp)
            .is_some()
        {
            surface.painted = true;
            self.frame_index = self.frame_index.wrapping_add(1);
            self.stats.frames += 1;
            self.stats.tiles += frame.tiles;
            self.stats.upgrades += frame.upgrades;
            self.stats.bytes += len;
        } else {
            // The mirrors already advanced; resend everything rather than risk the viewer
            // and the mirrors disagreeing.
            warn!("EGFX: frame rejected, resending the screen");
            self.resend_all();
        }
    }

    /// Load tile (tx, ty) from the BGRA framebuffer into `rgba` and convert it to YCbCr
    /// planes. Edge tiles repeat their last column/row. Returns the tile's rectangle.
    fn load_tile(&self, i: usize, scratch: &mut Scratch) -> anyhow::Result<RfxRectangle> {
        let (tx, ty) = (i % self.tiles_x, i / self.tiles_x);
        let Scratch { rgba, planes, .. } = scratch;
        let (fw, fh) = (usize::from(self.width), usize::from(self.height));
        let (x0, y0) = (tx * TILE, ty * TILE);
        let tw = TILE.min(fw.saturating_sub(x0));
        let th = TILE.min(fh.saturating_sub(y0));
        anyhow::ensure!(tw > 0 && th > 0, "tile outside the screen");
        for (row, out_row) in rgba
            .as_chunks_mut::<{ TILE * 4 }>()
            .0
            .iter_mut()
            .enumerate()
        {
            let src_off = ((y0 + row.min(th - 1)) * fw + x0) * 4;
            let src_row = self
                .framebuffer
                .get(src_off..src_off + tw * 4)
                .ok_or_else(|| anyhow::anyhow!("framebuffer row out of range"))?;
            for (col, out) in out_row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let px = col.min(tw - 1) * 4;
                if let Some(&[b, g, r, _]) = src_row.get(px..px + 4) {
                    *out = [r, g, b, 0xFF];
                }
            }
        }
        let [y, cb, cr] = planes;
        rgba_to_ycbcr(rgba, y, cb, cr);
        for v in y.iter_mut().chain(cb.iter_mut()).chain(cr.iter_mut()) {
            *v <<= DWT_FRACTION_BITS;
        }
        Ok(RfxRectangle {
            x: u16::try_from(x0)?,
            y: u16::try_from(y0)?,
            width: u16::try_from(tw)?,
            height: u16::try_from(th)?,
        })
    }

    /// Build one progressive frame: changed tiles as first passes, plus a bounded number
    /// of upgrade passes for tiles that have settled. Updates the mirrors to match.
    fn encode_frame(&mut self) -> anyhow::Result<Option<EncodedFrame>> {
        self.encode_frame_at(Instant::now())
    }

    fn encode_frame_at(&mut self, now: Instant) -> anyhow::Result<Option<EncodedFrame>> {
        let dirty: Vec<usize> = if self.any_dirty {
            self.dirty
                .iter()
                .enumerate()
                .filter_map(|(i, &d)| d.then_some(i))
                .collect()
        } else {
            Vec::new()
        };
        for &i in &dirty {
            if let Some(m) = self.motion.get_mut(i) {
                m.note_change(now);
            }
        }
        // Moving tiles always get the reduced pass. The other changed tiles are sent at
        // full quality when there are only a few of them, even next to a moving area:
        // typing stays sharp beside a playing video.
        let moving_count = dirty
            .iter()
            .filter(|&&i| self.motion.get(i).is_some_and(|m| m.moving))
            .count();
        let small_change = dirty.len() - moving_count <= SMALL_CHANGE_TILES;
        let jobs: Vec<(usize, bool)> = dirty
            .into_iter()
            .map(|i| {
                let moving = self.motion.get(i).is_some_and(|m| m.moving);
                (i, small_change && !moving)
            })
            .collect();
        let reduced = if self.link.congested {
            (COARSE_QUALITY, COARSE_QUALITY_INDEX)
        } else {
            (REDUCED_QUALITY, REDUCED_QUALITY_INDEX)
        };

        // First passes for changed tiles, spread over the CPU cores.
        let firsts = {
            let this = &*self;
            par_map(jobs, |(i, full_quality), scratch| {
                let (prog, quality) = if full_quality {
                    (ComponentCodecQuant::LOSSLESS, FULL_QUALITY)
                } else {
                    reduced
                };
                let (i, rect, data, state) = this.encode_first(i, prog, quality, scratch)?;
                Ok((i, full_quality, quality, rect, data, state))
            })?
        };
        let mut encoded = Vec::with_capacity(firsts.len());
        let mut rects = Vec::with_capacity(firsts.len());
        for (i, full_quality, quality, rect, data, state) in firsts {
            if let Some(mirror) = self.mirrors.get_mut(i) {
                *mirror = Some(TileMirror {
                    state,
                    full_quality,
                    changed_at: now,
                });
            }
            let (x, y) = self.tile_xy(i)?;
            rects.push(rect);
            encoded.push(if full_quality {
                EncodedTile::Simple { x, y, data }
            } else {
                EncodedTile::First {
                    x,
                    y,
                    quality,
                    data,
                }
            });
        }
        self.dirty.fill(false);
        self.any_dirty = false;
        let tiles = encoded.len() as u64;

        // Refine settled tiles.
        let settled: Vec<usize> = self
            .mirrors
            .iter()
            .enumerate()
            .filter_map(|(i, m)| {
                let m = m.as_ref().filter(|m| !m.full_quality)?;
                let settled = if self.motion.get(i).is_some_and(|m| m.moving) {
                    self.motion_settled(i, now)
                } else {
                    now.saturating_duration_since(m.changed_at) >= SETTLE
                };
                settled.then_some(i)
            })
            .take(if self.link.congested {
                UPGRADES_PER_FRAME_CONGESTED
            } else {
                UPGRADES_PER_FRAME
            })
            .collect();
        let jobs: Vec<(usize, TileMirror)> = settled
            .iter()
            .filter_map(|&i| Some((i, self.mirrors.get_mut(i)?.take()?)))
            .collect();
        let upgraded = {
            let this = &*self;
            par_map(jobs, |(i, mut mirror), scratch| {
                let rect = this.load_tile(i, scratch)?;
                let (srl, raw) =
                    upgrade_to_full(&mut scratch.planes, &mut scratch.out, &mut mirror.state)?;
                mirror.full_quality = true;
                Ok((i, rect, srl, raw, mirror))
            })?
        };
        let upgrades = upgraded.len() as u64;
        for (i, rect, srl, raw, mirror) in upgraded {
            let (x, y) = self.tile_xy(i)?;
            if let Some(slot) = self.mirrors.get_mut(i) {
                *slot = Some(mirror);
            }
            if let Some(m) = self.motion.get_mut(i) {
                *m = Motion {
                    last_change: m.last_change,
                    ..Motion::default()
                };
            }
            rects.push(rect);
            encoded.push(EncodedTile::Upgrade { x, y, srl, raw });
        }

        if encoded.is_empty() {
            return Ok(None);
        }
        let stream = encode_stream(self.frame_index, rects, &encoded)?;
        Ok(Some(EncodedFrame {
            stream,
            tiles,
            upgrades,
        }))
    }

    /// Encode tile `i` as a first pass and decode it into a fresh mirror.
    fn encode_first(
        &self,
        i: usize,
        prog: ComponentCodecQuant,
        quality: u8,
        scratch: &mut Scratch,
    ) -> anyhow::Result<(usize, RfxRectangle, Components, Box<TileState>)> {
        let rect = self.load_tile(i, scratch)?;
        let mut data: Components = Default::default();
        for (plane, data) in scratch.planes.iter_mut().zip(data.iter_mut()) {
            let len = encode_first_pass(
                plane,
                &mut scratch.out,
                &encoder_quant(&BASE_QUANT),
                &prog,
                false,
            )
            .map_err(|e| anyhow::anyhow!("RLGR: {e:?}"))?;
            *data = scratch.out.get(..len).unwrap_or_default().to_vec();
        }
        let mut state = Box::new(TileState::new());
        let [y_data, cb_data, cr_data] = &data;
        state
            .decode_first(
                [y_data.as_slice(), cb_data.as_slice(), cr_data.as_slice()],
                [&BASE_QUANT; 3],
                [prog; 3],
                [0; 3],
                quality,
                false,
            )
            .map_err(|e| anyhow::anyhow!("mirror first pass: {e:?}"))?;
        Ok((i, rect, data, state))
    }

    fn tile_xy(&self, i: usize) -> anyhow::Result<(u16, u16)> {
        Ok((
            u16::try_from(i % self.tiles_x)?,
            u16::try_from(i / self.tiles_x)?,
        ))
    }

    #[allow(clippy::cast_precision_loss, reason = "statistics only")]
    fn log_stats(&mut self) {
        let since = *self.stats.since.get_or_insert_with(Instant::now);
        let elapsed = since.elapsed();
        if elapsed < STATS_EVERY {
            return;
        }
        if self.stats.frames > 0 || self.stats.backpressured > 0 {
            let secs = elapsed.as_secs_f64();
            let frames = self.stats.frames.max(1);
            debug!(
                fps = format!("{:.1}", self.stats.frames as f64 / secs),
                kbytes_per_s = format!("{:.0}", self.stats.bytes as f64 / secs / 1024.0),
                tiles_per_frame = self.stats.tiles / frames,
                upgrades_per_frame = self.stats.upgrades / frames,
                encode_ms_per_frame = format!(
                    "{:.1}",
                    self.stats.encode.as_secs_f64() * 1000.0 / frames as f64
                ),
                backpressured = self.stats.backpressured,
                rtt_ms = format!("{:.0}", self.link.rtt_ms),
                baseline_rtt_ms = format!("{:.0}", self.link.baseline_ms),
                window = format!("{:.1}", self.link.window),
                congested = self.link.congested,
                "EGFX: output stats"
            );
        }
        self.stats = Stats {
            since: Some(Instant::now()),
            ..Stats::default()
        };
    }
}

/// Per-thread encoding buffers.
struct Scratch {
    rgba: Vec<u8>,
    planes: [Vec<i16>; 3],
    out: Vec<u8>,
}

impl Scratch {
    fn new() -> Self {
        Self {
            rgba: vec![0; TILE_BYTES],
            planes: std::array::from_fn(|_| vec![0; COEFFICIENTS_PER_COMPONENT]),
            out: vec![0; COMPONENT_BUF],
        }
    }
}

/// Below this many tiles per worker, extra threads cost more than they save.
const MIN_TILES_PER_WORKER: usize = 8;

/// Map `f` over `items` on up to one thread per CPU core, keeping the order.
fn par_map<T: Send, R: Send>(
    items: Vec<T>,
    f: impl Fn(T, &mut Scratch) -> anyhow::Result<R> + Sync,
) -> anyhow::Result<Vec<R>> {
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(items.len().div_ceil(MIN_TILES_PER_WORKER))
        .max(1);
    if workers == 1 {
        let mut scratch = Scratch::new();
        return items
            .into_iter()
            .map(|item| f(item, &mut scratch))
            .collect();
    }
    let per_worker = items.len().div_ceil(workers);
    let mut items = items.into_iter();
    let mut chunks = Vec::with_capacity(workers);
    loop {
        let chunk: Vec<T> = items.by_ref().take(per_worker).collect();
        if chunk.is_empty() {
            break;
        }
        chunks.push(chunk);
    }
    let f = &f;
    std::thread::scope(|scope| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                scope.spawn(move || {
                    let mut scratch = Scratch::new();
                    chunk
                        .into_iter()
                        .map(|item| f(item, &mut scratch))
                        .collect::<anyhow::Result<Vec<R>>>()
                })
            })
            .collect();
        let mut results = Vec::new();
        for handle in handles {
            results.extend(
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("EGFX encoder worker panicked"))??,
            );
        }
        Ok(results)
    })
}

/// Encode a tile's upgrade pass from its current quality to full quality and advance
/// its mirror. `planes` holds the tile's YCbCr planes and is overwritten.
fn upgrade_to_full(
    planes: &mut [Vec<i16>; 3],
    out: &mut [u8],
    state: &mut TileState,
) -> anyhow::Result<(Components, Components)> {
    let target = ComponentCodecQuant::LOSSLESS;
    let mut srl: [Vec<u8>; 3] = Default::default();
    let mut raw: [Vec<u8>; 3] = Default::default();
    for ((((plane, coefficients), sign), prev_quant), (srl, raw)) in planes
        .iter_mut()
        .zip(&state.coefficients)
        .zip(&state.sign)
        .zip(&state.prog_quant)
        .zip(srl.iter_mut().zip(raw.iter_mut()))
    {
        // Full-resolution, base-quantized DWT coefficients: run the first-pass pipeline
        // without progressive shift, then undo its LL3 delta coding.
        encode_first_pass(
            plane,
            out,
            &encoder_quant(&BASE_QUANT),
            &ComponentCodecQuant::LOSSLESS,
            false,
        )
        .map_err(|e| anyhow::anyhow!("RLGR: {e:?}"))?;
        if let Some(ll3) = plane.get_mut(LL3_OFFSET..) {
            subband_reconstruction::decode(ll3);
        }
        prepare_upgrade_input(plane, coefficients, sign, &target);
        let (s, r) = encode_upgrade_pass(plane, coefficients, prev_quant, &target, sign, false)
            .map_err(|e| anyhow::anyhow!("SRL: {e:?}"))?;
        *srl = s;
        *raw = r;
    }
    let [ys, cbs, crs] = &srl;
    let [yr, cbr, crr] = &raw;
    state
        .decode_upgrade(
            [ys.as_slice(), cbs.as_slice(), crs.as_slice()],
            [yr.as_slice(), cbr.as_slice(), crr.as_slice()],
            [target; 3],
            FULL_QUALITY,
        )
        .map_err(|e| anyhow::anyhow!("mirror upgrade: {e:?}"))?;
    Ok((srl, raw))
}

/// Adjust the target coefficients so `encode_upgrade_pass` emits what the viewer's
/// decoder expects for negative values (Devolutions/IronRDP#2497).
///
/// `encode_upgrade_pass` derives zero-DAS SRL values with an arithmetic shift, which
/// rounds negative coefficients away from zero (-13 at bit position 2 becomes -4, which
/// overflows a 2-bit SRL magnitude). The decoder reconstructs `value << bitpos`, so the
/// right value is the truncation toward zero. For LL3 it uses absolute values, which
/// never refines negative DC terms, while the decoder adds an unsigned delta to the
/// floor-quantized previous value. Pre-rounded inputs give the correct stream from the
/// unmodified library.
fn prepare_upgrade_input(
    curr: &mut [i16],
    prev: &[i16],
    sign: &[i8],
    target: &ComponentCodecQuant,
) {
    for (band, &(offset, len)) in BANDS.iter().enumerate() {
        let bit_pos = u32::from(target.for_band(band));
        let (Some(curr), Some(prev), Some(sign)) = (
            curr.get_mut(offset..offset + len),
            prev.get(offset..offset + len),
            sign.get(offset..offset + len),
        ) else {
            continue;
        };
        for ((c, &p), &s) in curr.iter_mut().zip(prev).zip(sign) {
            let value = i32::from(*c);
            if band == LL3_BAND {
                let delta = (value - i32::from(p)) >> bit_pos;
                let prev_q =
                    i32::try_from(i32::from(p).unsigned_abs() >> bit_pos).unwrap_or(i32::MAX);
                *c = clamp_i16((delta + prev_q) << bit_pos);
            } else if s == 0 && value < 0 {
                let magnitude = (value.unsigned_abs() >> bit_pos) << bit_pos;
                *c = clamp_i16(i32::try_from(magnitude).map_or(i32::MIN, |m| -m));
            }
        }
    }
}

fn clamp_i16(value: i32) -> i16 {
    value.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

/// Serialize tiles as one progressive stream: SYNC, CONTEXT, FRAME_BEGIN, one REGION,
/// FRAME_END.
fn encode_stream(
    frame_index: u32,
    rects: Vec<RfxRectangle>,
    encoded: &[EncodedTile],
) -> anyhow::Result<Vec<u8>> {
    let tiles = encoded
        .iter()
        .map(|tile| match tile {
            EncodedTile::Simple { x, y, data } => {
                let [y_data, cb_data, cr_data] = data;
                ProgressiveTile::Simple(TileSimple {
                    quant_idx_y: 0,
                    quant_idx_cb: 0,
                    quant_idx_cr: 0,
                    x_idx: *x,
                    y_idx: *y,
                    flags: 0,
                    y_data,
                    cb_data,
                    cr_data,
                    tail_data: &[],
                })
            }
            EncodedTile::First {
                x,
                y,
                quality,
                data,
            } => {
                let [y_data, cb_data, cr_data] = data;
                ProgressiveTile::First(TileFirst {
                    quant_idx_y: 0,
                    quant_idx_cb: 0,
                    quant_idx_cr: 0,
                    x_idx: *x,
                    y_idx: *y,
                    flags: 0,
                    quality: *quality,
                    y_data,
                    cb_data,
                    cr_data,
                    tail_data: &[],
                })
            }
            EncodedTile::Upgrade { x, y, srl, raw } => {
                let [y_srl_data, cb_srl_data, cr_srl_data] = srl;
                let [y_raw_data, cb_raw_data, cr_raw_data] = raw;
                ProgressiveTile::Upgrade(TileUpgrade {
                    quant_idx_y: 0,
                    quant_idx_cb: 0,
                    quant_idx_cr: 0,
                    x_idx: *x,
                    y_idx: *y,
                    quality: FULL_QUALITY,
                    y_srl_data,
                    y_raw_data,
                    cb_srl_data,
                    cb_raw_data,
                    cr_srl_data,
                    cr_raw_data,
                })
            }
        })
        .collect::<Vec<_>>();

    let blocks = [
        ProgressiveBlock::Sync(ProgressiveSyncPdu),
        ProgressiveBlock::Context(ProgressiveContextPdu {
            context_id: 0,
            tile_size: TILE as u16,
            flags: 0,
        }),
        ProgressiveBlock::FrameBegin(ProgressiveFrameBeginPdu {
            frame_index,
            region_count: 1,
        }),
        ProgressiveBlock::Region(ProgressiveRegion {
            tile_size: TILE as u8,
            rects,
            quant_vals: vec![BASE_QUANT],
            quant_prog_vals: vec![
                ProgressiveCodecQuant {
                    quality: REDUCED_QUALITY_INDEX,
                    y_quant: REDUCED_QUALITY,
                    cb_quant: REDUCED_QUALITY,
                    cr_quant: REDUCED_QUALITY,
                },
                ProgressiveCodecQuant {
                    quality: COARSE_QUALITY_INDEX,
                    y_quant: COARSE_QUALITY,
                    cb_quant: COARSE_QUALITY,
                    cr_quant: COARSE_QUALITY,
                },
            ],
            flags: 0,
            tiles,
        }),
        ProgressiveBlock::FrameEnd(ProgressiveFrameEndPdu),
    ];
    encode_progressive_stream(&blocks).map_err(|e| anyhow::anyhow!("{e}"))
}

fn lock<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_precision_loss,
    reason = "test fixtures with known sizes"
)]
mod tests {
    use ironrdp_graphics::progressive::{ProgressiveDecoder, decode_upgrade_pass};

    use super::*;

    const W: u16 = 450;
    const H: u16 = 330;

    /// BGRA test image: smooth gradients plus sharp "text-like" stripes.
    fn image(seed: usize) -> Vec<u8> {
        let (w, h) = (usize::from(W), usize::from(H));
        let mut img = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let o = (y * w + x) * 4;
                let stripe = if (x / 3 + y / 7 + seed) % 5 == 0 {
                    0xF0
                } else {
                    0
                };
                img[o] = (x * 255 / w) as u8 ^ stripe;
                img[o + 1] = (y * 255 / h) as u8;
                img[o + 2] = ((x + y + seed * 13) % 256) as u8;
                img[o + 3] = 0xFF;
            }
        }
        img
    }

    /// Decode one stream into an RGBA surface, as the viewer would.
    fn decode(dec: &mut ProgressiveDecoder, surface: &mut [u8], stream: &[u8]) {
        let (w, h) = (usize::from(W), usize::from(H));
        dec.begin_frame();
        let tiles = dec
            .decode_bitmap(0, CODEC_CONTEXT_ID, W, H, stream)
            .unwrap();
        dec.end_frame();
        for t in tiles {
            let (x0, y0) = (usize::from(t.x_idx) * TILE, usize::from(t.y_idx) * TILE);
            for row in 0..TILE.min(h.saturating_sub(y0)) {
                for col in 0..TILE.min(w.saturating_sub(x0)) {
                    let s = (row * TILE + col) * 4;
                    let d = ((y0 + row) * w + x0 + col) * 4;
                    surface[d..d + 4].copy_from_slice(&t.pixels[s..s + 4]);
                }
            }
        }
    }

    fn psnr(bgra: &[u8], rgba: &[u8]) -> f64 {
        let mut se = 0f64;
        let n = bgra.len() / 4;
        for i in 0..n {
            for (a, b) in [
                (bgra[i * 4 + 2], rgba[i * 4]),
                (bgra[i * 4 + 1], rgba[i * 4 + 1]),
                (bgra[i * 4], rgba[i * 4 + 2]),
            ] {
                let d = f64::from(a) - f64::from(b);
                se += d * d;
            }
        }
        let mse = se / (n as f64 * 3.0);
        if mse == 0.0 {
            99.0
        } else {
            10.0 * (255.0f64 * 255.0 / mse).log10()
        }
    }

    fn settle(enc: &mut Encoder) {
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        for m in enc.mirrors.iter_mut().flatten() {
            m.changed_at = past;
        }
    }

    fn encoder_with(img: &[u8]) -> Encoder {
        let mut enc = Encoder::new(Egfx::default());
        enc.resize(W, H);
        enc.blit(0, 0, W, H, img);
        enc
    }

    #[test]
    fn large_change_is_refined_to_single_pass_quality() {
        let img = image(1);
        let mut enc = encoder_with(&img);
        let mut dec = ProgressiveDecoder::new();
        let mut surface = vec![0u8; img.len()];

        let first = enc.encode_frame().unwrap().unwrap();
        assert_eq!((first.tiles, first.upgrades), (48, 0));
        let first_bytes = first.stream.len();
        decode(&mut dec, &mut surface, &first.stream);
        let reduced = psnr(&img, &surface);
        assert!(enc.pending_upgrades());

        settle(&mut enc);
        let upgrade = enc.encode_frame().unwrap().unwrap();
        assert_eq!((upgrade.tiles, upgrade.upgrades), (0, 48));
        decode(&mut dec, &mut surface, &upgrade.stream);
        let refined = psnr(&img, &surface);
        assert!(!enc.pending_upgrades());

        // Reference: the same image sent at full quality, in batches small enough to
        // take the full-quality path.
        let mut reference = encoder_with(&img);
        let mut dec_ref = ProgressiveDecoder::new();
        let mut surface_ref = vec![0u8; img.len()];
        let mut full_bytes = 0;
        for ty in 0..reference.tiles_y {
            reference.dirty.fill(false);
            for tx in 0..reference.tiles_x {
                reference.dirty[ty * reference.tiles_x + tx] = true;
            }
            reference.any_dirty = true;
            let frame = reference.encode_frame().unwrap().unwrap();
            full_bytes += frame.stream.len();
            decode(&mut dec_ref, &mut surface_ref, &frame.stream);
        }
        let full = psnr(&img, &surface_ref);

        println!(
            "reduced {reduced:.1} dB in {first_bytes} B; refined {refined:.1} dB; single pass {full:.1} dB in {full_bytes} B"
        );
        assert!(
            first_bytes * 2 < full_bytes,
            "first pass must be much smaller"
        );
        assert!(refined > reduced + 3.0, "upgrade must improve quality");
        assert!(
            (refined - full).abs() < 0.5,
            "refined must match single-pass quality"
        );
    }

    #[test]
    fn unchanged_pixels_are_not_resent() {
        let img = image(1);
        let mut enc = encoder_with(&img);
        enc.encode_frame().unwrap().unwrap();
        enc.blit(0, 0, W, H, &img);
        assert!(!enc.any_dirty);
        assert!(enc.dirty.iter().all(|d| !d));
        // Nothing changed, so no tile gets a new first pass. The frame may still carry
        // upgrade passes if the first one has had time to settle (slow test runs).
        let second = enc.encode_frame().unwrap();
        assert!(second.is_none_or(|f| f.tiles == 0));
    }

    #[test]
    fn congested_link_uses_coarse_first_pass_and_still_refines() {
        let img = image(1);
        let mut normal = encoder_with(&img);
        let normal_bytes = normal.encode_frame().unwrap().unwrap().stream.len();

        let mut enc = encoder_with(&img);
        enc.link.congested = true;
        let mut dec = ProgressiveDecoder::new();
        let mut surface = vec![0u8; img.len()];
        let first = enc.encode_frame().unwrap().unwrap();
        decode(&mut dec, &mut surface, &first.stream);
        let coarse = psnr(&img, &surface);
        assert!(
            first.stream.len() * 2 < normal_bytes,
            "coarse pass must be smaller"
        );

        // Congested: refinement is rate-limited.
        settle(&mut enc);
        let limited = enc.encode_frame().unwrap().unwrap();
        assert_eq!(limited.upgrades, UPGRADES_PER_FRAME_CONGESTED as u64);
        decode(&mut dec, &mut surface, &limited.stream);

        // Link recovers: the rest is refined.
        enc.link.congested = false;
        settle(&mut enc);
        let rest = enc.encode_frame().unwrap().unwrap();
        decode(&mut dec, &mut surface, &rest.stream);
        assert!(!enc.pending_upgrades());
        let refined = psnr(&img, &surface);
        println!(
            "coarse {coarse:.1} dB in {} B (reduced pass {normal_bytes} B); refined {refined:.1} dB",
            first.stream.len()
        );
        assert!(refined > coarse + 5.0);
    }

    #[test]
    fn link_control_backs_off_on_queueing_delay_and_recovers() {
        let mut link = LinkControl::new();
        // Steady link: idle frames take ~120 ms, one lucky sample was 43 ms.
        let mut window = 0;
        for _ in 0..40 {
            window = link.update(120.0, 43.0);
        }
        assert!(
            !link.congested,
            "a lucky minimum must not mark the link congested"
        );
        assert_eq!(window, MAX_FRAMES_IN_FLIGHT as u32);

        // Operator buffers fill: acks arrive a second late.
        for _ in 0..10 {
            window = link.update(978.0, 43.0);
        }
        assert!(link.congested);
        assert_eq!(window, 1);

        // Queue drains.
        for _ in 0..40 {
            window = link.update(125.0, 43.0);
        }
        assert!(!link.congested);
        assert_eq!(window, MAX_FRAMES_IN_FLIGHT as u32);
    }

    #[test]
    fn small_change_is_sent_at_full_quality() {
        let img = image(1);
        let mut enc = encoder_with(&img);
        let mut dec = ProgressiveDecoder::new();
        let mut surface = vec![0u8; img.len()];
        let first = enc.encode_frame().unwrap().unwrap();
        decode(&mut dec, &mut surface, &first.stream);
        settle(&mut enc);
        let upgrade = enc.encode_frame().unwrap().unwrap();
        decode(&mut dec, &mut surface, &upgrade.stream);

        // Change a 100x64 area (4 tiles) mid-screen.
        let img2 = image(2);
        let w = usize::from(W);
        let patch: Vec<u8> = (0..64)
            .flat_map(|row| {
                let o = ((100 + row) * w + 70) * 4;
                img2[o..o + 100 * 4].to_vec()
            })
            .collect();
        enc.blit(70, 100, 100, 64, &patch);
        let frame = enc.encode_frame().unwrap().unwrap();
        assert_eq!((frame.tiles, frame.upgrades), (4, 0));
        assert!(!enc.pending_upgrades(), "small changes need no refinement");
        decode(&mut dec, &mut surface, &frame.stream);

        let mut expected = img;
        for row in 0..64 {
            let o = ((100 + row) * w + 70) * 4;
            expected[o..o + 400].copy_from_slice(&img2[o..o + 400]);
        }
        assert!(psnr(&expected, &surface) > 30.0);
    }

    /// Regression test for the `encode_upgrade_pass` rounding issue worked around by
    /// `prepare_upgrade_input` (Devolutions/IronRDP#2497).
    #[test]
    fn negative_coefficients_upgrade_correctly() {
        let quant = |hl1: u8, ll3: u8| ComponentCodecQuant {
            hl1,
            ll3,
            ..ComponentCodecQuant::LOSSLESS
        };
        let mut curr = vec![0i16; COEFFICIENTS_PER_COMPONENT];
        curr[0] = -13; // HL1, zero in the previous pass at bit position 4
        curr[LL3_OFFSET] = -13; // LL3, floor-quantized to -16 at bit position 2
        let mut prev = vec![0i16; COEFFICIENTS_PER_COMPONENT];
        prev[LL3_OFFSET] = -16;
        let mut sign = vec![0i8; COEFFICIENTS_PER_COMPONENT];
        sign[LL3_OFFSET] = -1;
        let (prev_q, target) = (quant(4, 2), quant(0, 0));

        let mut input = curr.clone();
        prepare_upgrade_input(&mut input, &prev, &sign, &target);
        let (srl, raw) =
            encode_upgrade_pass(&input, &prev, &prev_q, &target, &sign, false).unwrap();
        let mut decoded = prev.clone();
        let mut decoded_sign = sign.clone();
        decode_upgrade_pass(
            &srl,
            &raw,
            &prev_q,
            &target,
            false,
            &mut decoded,
            &mut decoded_sign,
        )
        .unwrap();
        assert_eq!(decoded[0], -13);
        assert_eq!(decoded[LL3_OFFSET], -13);
    }

    #[test]
    fn moving_tiles_stay_reduced_until_their_neighbourhood_is_still() {
        let mut enc = encoder_with(&image(1));
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        enc.encode_frame_at(at(0)).unwrap().unwrap();
        settle(&mut enc);
        enc.encode_frame_at(at(0)).unwrap().unwrap();
        assert!(!enc.pending_upgrades());

        // A 2x2-tile "video" in the top-left corner: tiles 0, 1, 8, 9.
        let video = [0usize, 1, 8, 9];
        let frame = |v: u8| vec![v; 128 * 128 * 4];
        let full = |enc: &Encoder, i: usize| enc.mirrors[i].as_ref().unwrap().full_quality;
        for n in 0..10u8 {
            enc.blit(0, 0, 128, 128, &frame(n * 20));
            enc.encode_frame_at(at(u64::from(n) * 40)).unwrap().unwrap();
            let expect_full = n < 2; // a small change, until the tiles count as moving
            for &i in &video {
                assert_eq!(full(&enc, i), expect_full, "frame {n} tile {i}");
            }
        }
        // Only tile 0 keeps changing; its neighbours hold still but are not refined.
        for n in 10..20u8 {
            enc.blit(0, 0, 64, 64, &vec![n * 10; 64 * 64 * 4]);
            if n == 12 {
                // A one-off change elsewhere in the same frame goes out at full quality
                // while the moving tiles stay reduced.
                enc.blit(448, 320, 2, 2, &[n; 16]);
            }
            enc.encode_frame_at(at(u64::from(n) * 40)).unwrap().unwrap();
            if n == 12 {
                assert!(full(&enc, 47));
            }
            for &i in &video {
                assert!(!full(&enc, i), "frame {n} tile {i} refined mid-motion");
            }
        }
        // Motion stops at 760 ms: nothing is refined before MOTION_SETTLE, then all
        // four tiles are refined together.
        assert!(enc.encode_frame_at(at(1000)).unwrap().is_none());
        let refined = enc.encode_frame_at(at(1100)).unwrap().unwrap();
        assert_eq!((refined.tiles, refined.upgrades), (0, 4));
        assert!(full(&enc, 47));
        assert!(!enc.pending_upgrades());

        // Afterwards a one-off change is a small change again: full quality at once.
        enc.blit(0, 0, 64, 64, &vec![7; 64 * 64 * 4]);
        enc.encode_frame_at(at(2000)).unwrap().unwrap();
        assert!(full(&enc, 0));
    }
}
