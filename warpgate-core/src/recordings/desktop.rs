use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{Instrument, error};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::Recording::RecordingKind;

use super::{Error, Recorder, Result};
use crate::protocols::framebuffer::{Framebuffer, Rect, encode_png_rgba};
use crate::recordings::RecordingWriterOpener;
use crate::recordings::writer::NDJsonRecordingWriter;
use crate::{DesktopEvent, DesktopInput, DesktopRect, LogonState, WheelNotches};

const MAX_GOP_BYTES: usize = 2_000_000;
const MAX_GOP_SECONDS: f32 = 10.0;
const PNG_OFFLOAD_ENCODING_ABOVE_SIZE: usize = 64 * 1024;
/// Extra pixels that are cheaper to encode than a separate PNG
const MERGE_SLACK: u64 = 64 * 64;
/// Bounds the cost of a target that floods tiny updates
const MAX_PENDING: usize = 1024;

/// A rectangle as serialised in the recording stream. Matches the shape of the
/// `rect` field in the web-desktop WebSocket `ServerMessage`, so the browser can
/// reuse one canvas renderer for both live sessions and recording playback.
#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub struct RecordingRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl From<DesktopRect> for RecordingRect {
    fn from(r: DesktopRect) -> Self {
        Self {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
        }
    }
}

impl From<Rect> for RecordingRect {
    /// The rect must be converted from a `DesktopRect` or clipped to a framebuffer. Larger
    /// sides are truncated
    fn from(r: Rect) -> Self {
        Self {
            x: r.x as u16,
            y: r.y as u16,
            width: r.width as u16,
            height: r.height as u16,
        }
    }
}

/// One timestamped item in a desktop recording.
///
/// The JSON shape (tag + fields, minus `time`) intentionally mirrors the
/// web-desktop `ServerMessage` so the same browser-side canvas-apply function
/// drives both live viewing and playback.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DesktopRecordingItem {
    Resize {
        time: f32,
        width: u16,
        height: u16,
    },
    /// Legacy uncompressed BGRA rectangle (gen-1 recordings only; no longer emitted).
    RawImage {
        time: f32,
        rect: RecordingRect,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    /// A PNG-encoded rectangle. `keyframe` marks a full-canvas snapshot injected between
    /// packets (its `rect` covers the whole framebuffer) — a seek anchor.
    PngImage {
        time: f32,
        rect: RecordingRect,
        #[serde(default)]
        keyframe: bool,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    JpegImage {
        time: f32,
        rect: RecordingRect,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    CopyRect {
        time: f32,
        dst: RecordingRect,
        src_x: u16,
        src_y: u16,
    },
    Cursor {
        time: f32,
        rect: RecordingRect,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    /// A viewer key press/release (client -> server), captured for audit.
    KeyInput {
        time: f32,
        keysym: u32,
        down: bool,
    },
    /// A viewer pointer move / button-state change (client -> server), captured for audit.
    PointerInput {
        time: f32,
        x: u16,
        y: u16,
        buttons: u8,
    },
    /// A viewer clipboard update (client -> server), captured for audit.
    ClipboardInput {
        time: f32,
        text: String,
    },
    /// A viewer raw-scancode key press/release (client -> server), captured for audit.
    /// Emitted by native RDP viewers, which send PC/AT set-1 scancodes rather than keysyms.
    ScancodeInput {
        time: f32,
        code: u8,
        extended: bool,
        down: bool,
    },
    /// A viewer mouse-wheel scroll (client -> server), captured for audit. `delta` is in
    /// whole notches. Positive is up or right
    WheelInput {
        time: f32,
        x: u16,
        y: u16,
        vertical: bool,
        delta: i16,
    },
}

/// Recording metadata for a desktop session. Tagged like `SshRecordingMetadata`
/// so the frontend can discriminate on `type`.
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum DesktopRecordingMetadata {
    #[serde(rename = "desktop")]
    Desktop,
}

/// One line in the append-only `index.ndjson` sidecar. The index is *metadata only* —
/// seek anchors, size changes, and viewer-input timestamps for the scrubber heatmap — so
/// it never grows per-event in the recorder's RAM. The full input events (and all pixels)
/// live in `data.ndjson`; the player sources its click/key overlay from that stream.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum IndexEntry {
    /// Seek anchor: a keyframe's playback time and byte offset into `data.ndjson`.
    Keyframe { time: f32, offset: usize },
    /// A desktop size change; the player uses the first one to size the canvas at t=0.
    Resize { time: f32, width: u16, height: u16 },
    /// A viewer input event — timestamp only (heatmap density; full data is in the stream).
    Input { time: f32 },
    /// Final line, written on finalize, carrying the true total duration.
    End { time: f32 },
}

/// An update waiting for the next frame
struct Pending {
    rect: Rect,
    pixels: Pixels,
}

enum Pixels {
    /// Encoded from the framebuffer when written
    Raw,
    /// Written unchanged. A re-encoded JPEG loses quality, or is larger as PNG
    Jpeg(Bytes),
    Png(Bytes),
}

/// Recorder state and its output files, guarded by one mutex so event, input and timer
/// writes stay ordered and byte offsets always match the file.
///
/// Pixel updates are composited into `fb` right away but held for up to one
/// `frame_interval` before they are written. A window drag emits hundreds of tiny rects
/// per second, and encoding each one would pin a core
struct RecorderState {
    data_writer: NDJsonRecordingWriter,
    index_writer: NDJsonRecordingWriter,
    started_at: Instant,
    frame_interval: Duration,
    fb: Framebuffer,
    /// Current `data.ndjson` byte offset (== bytes written so far).
    offset: usize,
    bytes_since_keyframe: usize,
    last_keyframe_time: f32,
    duration: f32,
    /// Oldest first
    pending: Vec<Pending>,
    flush_scheduled: bool,
    wheel: WheelNotches,
    // reusable scratch buffers (cleared + refilled, never reallocated per frame)
    rgba_scratch: Vec<u8>,
    png_out: Vec<u8>,
}

impl RecorderState {
    fn new(
        data_writer: NDJsonRecordingWriter,
        index_writer: NDJsonRecordingWriter,
        frame_interval: Duration,
    ) -> Self {
        Self {
            data_writer,
            index_writer,
            started_at: Instant::now(),
            frame_interval,
            fb: Framebuffer::default(),
            offset: 0,
            bytes_since_keyframe: 0,
            last_keyframe_time: 0.0,
            duration: 0.0,
            pending: Vec::new(),
            flush_scheduled: false,
            wheel: WheelNotches::default(),
            rgba_scratch: Vec::new(),
            png_out: Vec::new(),
        }
    }

    /// The timestamp for an item about to be written. Taking it under the lock keeps
    /// timestamps in file order
    fn tick(&mut self) -> f32 {
        self.duration = self.started_at.elapsed().as_secs_f32();
        self.duration
    }

    fn add_pending(&mut self, rect: Rect, pixels: Pixels) {
        self.pending.retain(|p| rect.union(p.rect) != rect);
        if let (Pixels::Raw, Some(last)) = (&pixels, self.pending.last_mut())
            && matches!(last.pixels, Pixels::Raw)
        {
            let union = rect.union(last.rect);
            if union.area() <= rect.area() + last.rect.area() + MERGE_SLACK {
                last.rect = union;
                return;
            }
        }
        self.pending.push(Pending { rect, pixels });
    }

    fn too_much_pending(&self) -> bool {
        let bytes = self.pending.iter().map(|p| match &p.pixels {
            Pixels::Raw => 0,
            Pixels::Jpeg(data) | Pixels::Png(data) => data.len(),
        });
        self.pending.len() > MAX_PENDING || bytes.sum::<usize>() > MAX_GOP_BYTES
    }

    async fn write_index_item(&self, item: &IndexEntry) -> Result<()> {
        self.index_writer.write_json_line(item).await?;
        Ok(())
    }

    async fn write_data_item(&mut self, item: &DesktopRecordingItem) -> Result<()> {
        let len = self.data_writer.write_json_line(item).await?;
        self.offset += len;
        self.bytes_since_keyframe += len;
        Ok(())
    }

    /// PNG-encode the RGBA already in `rgba_scratch` (a delta rect or the full framebuffer),
    /// recycling `png_out`. Heavy encodes go to a blocking worker.
    async fn png_encode_scratch_rgba_buffer(&mut self, w: u32, h: u32) -> Result<Bytes> {
        let rgba = std::mem::take(&mut self.rgba_scratch);
        let out = std::mem::take(&mut self.png_out);
        let (rgba, out, result) = png_encode(w, h, rgba, out).await;
        self.rgba_scratch = rgba;
        let png = Bytes::copy_from_slice(&out);
        self.png_out = out;
        result?;
        Ok(png)
    }

    /// Write everything pending as one frame
    async fn flush_pending(&mut self, time: f32) -> Result<()> {
        for Pending { mut rect, pixels } in std::mem::take(&mut self.pending) {
            let data = match pixels {
                Pixels::Jpeg(data) => {
                    let rect = rect.into();
                    self.write_data_item(&DesktopRecordingItem::JpegImage { time, rect, data })
                        .await?;
                    continue;
                }
                Pixels::Png(data) => data,
                Pixels::Raw => {
                    let Some(clipped) = self.fb.copy_region_rgba(rect, &mut self.rgba_scratch)
                    else {
                        continue;
                    };
                    rect = clipped;
                    self.png_encode_scratch_rgba_buffer(rect.width, rect.height)
                        .await?
                }
            };
            self.write_data_item(&DesktopRecordingItem::PngImage {
                time,
                rect: rect.into(),
                keyframe: false,
                data,
            })
            .await?;
        }
        Ok(())
    }

    /// Inject a full-frame keyframe between packets when enough has changed, and flush the
    /// index (keyframes are its only seek anchors, so flushing here bounds crash tail-loss).
    async fn maybe_keyframe(&mut self, time: f32) -> Result<()> {
        if self.fb.is_empty() {
            return Ok(());
        }

        let due = self.bytes_since_keyframe >= MAX_GOP_BYTES
            || (time - self.last_keyframe_time) >= MAX_GOP_SECONDS;
        if !due {
            return Ok(());
        }

        let (width, height) = self.fb.size();
        self.rgba_scratch.clear();
        self.rgba_scratch.extend_from_slice(self.fb.rgba());
        let data = self.png_encode_scratch_rgba_buffer(width, height).await?;

        // Index the checkpoint at the offset where this keyframe line will start.
        let offset = self.offset;
        self.write_data_item(&DesktopRecordingItem::PngImage {
            time,
            rect: Rect {
                x: 0,
                y: 0,
                width,
                height,
            }
            .into(),
            keyframe: true,
            data,
        })
        .await?;
        self.bytes_since_keyframe = 0;
        self.last_keyframe_time = time;
        // The keyframe already contains everything pending
        self.pending.clear();
        self.write_index_item(&IndexEntry::Keyframe { time, offset })
            .await
    }
}

async fn png_encode(
    w: u32,
    h: u32,
    rgba: Vec<u8>,
    mut out: Vec<u8>,
) -> (Vec<u8>, Vec<u8>, Result<()>) {
    if rgba.len() >= PNG_OFFLOAD_ENCODING_ABOVE_SIZE {
        match tokio::task::spawn_blocking(move || {
            let r = encode_png_rgba(w, h, &rgba, &mut out).map_err(Error::PngEncode);
            (rgba, out, r)
        })
        .await
        {
            Ok(t) => t,
            Err(e) => (Vec::new(), Vec::new(), Err(Error::Codec(e.to_string()))),
        }
    } else {
        let r = encode_png_rgba(w, h, &rgba, &mut out).map_err(Error::PngEncode);
        (rgba, out, r)
    }
}

/// Keys and pasted text are what a viewer enters a password with, so neither is kept while
/// the target is at its sign-in screen. Pasted text is otherwise always audited; keys only
/// when keyboard recording is on.
const fn records_input(input: &DesktopInput, record_keyboard: bool, at_logon_screen: bool) -> bool {
    match input {
        DesktopInput::Key { .. } => record_keyboard && !at_logon_screen,
        DesktopInput::Clipboard(_) => !at_logon_screen,
        _ => true,
    }
}

pub struct DesktopRecorder {
    state: Arc<Mutex<RecorderState>>,

    // we do not record keyboard/clipboard inputs at windows logon screen
    sign_in: OnceLock<LogonState>,
    record_keyboard: bool,
}

impl DesktopRecorder {
    pub fn track_logon_state(&self, state: LogonState) {
        let _ = self.sign_in.set(state);
    }

    fn should_record(&self, input: &DesktopInput) -> bool {
        let at_logon_screen = self
            .sign_in
            .get()
            .is_some_and(LogonState::still_at_logon_screen);
        records_input(input, self.record_keyboard, at_logon_screen)
    }

    /// Hold an update already composited into the framebuffer until the next frame
    async fn record_pixels(
        &self,
        st: &mut RecorderState,
        time: f32,
        rect: DesktopRect,
        pixels: Pixels,
    ) -> Result<()> {
        st.add_pending(rect.into(), pixels);
        if st.too_much_pending() {
            return st.flush_pending(time).await;
        }
        if std::mem::replace(&mut st.flush_scheduled, true) {
            return Ok(());
        }
        let interval = st.frame_interval;
        // A sleeping timer must not delay the end of the recording. `Drop` writes what is
        // left
        let state = Arc::downgrade(&self.state);
        tokio::spawn(
            async move {
                tokio::time::sleep(interval).await;
                let Some(state) = state.upgrade() else {
                    return;
                };
                let mut st = state.lock().await;
                st.flush_scheduled = false;
                let time = st.tick();
                if let Err(error) = st.flush_pending(time).await {
                    error!(%error, "Failed to record a desktop frame");
                }
            }
            .in_current_span(),
        );
        Ok(())
    }

    /// Record a renderable desktop event. Non-visual events are ignored
    pub async fn write_event(&self, event: &DesktopEvent) -> Result<()> {
        let mut st = self.state.lock().await;
        let time = st.tick();

        match event {
            DesktopEvent::Resize { width, height } => {
                // Pending pixels belong to the old size
                st.flush_pending(time).await?;
                st.fb.apply(event);
                st.write_data_item(&DesktopRecordingItem::Resize {
                    time,
                    width: *width,
                    height: *height,
                })
                .await?;
                st.write_index_item(&IndexEntry::Resize {
                    time,
                    width: *width,
                    height: *height,
                })
                .await?;
            }
            DesktopEvent::RawImage { rect, .. } => {
                st.fb.apply(event);
                self.record_pixels(&mut st, time, *rect, Pixels::Raw)
                    .await?;
            }
            DesktopEvent::JpegImage { rect, data } => {
                st.fb.apply(event);
                self.record_pixels(&mut st, time, *rect, Pixels::Jpeg(data.clone()))
                    .await?;
            }
            DesktopEvent::PngImage { rect, data } => {
                st.fb.apply(event);
                self.record_pixels(&mut st, time, *rect, Pixels::Png(data.clone()))
                    .await?;
            }
            // Written at once. The item is a few bytes, and holding it would mean encoding
            // the copied pixels
            DesktopEvent::CopyRect { dst, src_x, src_y } => {
                // The copy may read pending pixels
                st.flush_pending(time).await?;
                st.fb.apply(event);
                st.write_data_item(&DesktopRecordingItem::CopyRect {
                    time,
                    dst: (*dst).into(),
                    src_x: *src_x,
                    src_y: *src_y,
                })
                .await?;
            }
            // Cursor isn't composited into the framebuffer (server renders the pointer into
            // it); non-visual events carry no pixels.
            DesktopEvent::Cursor { .. }
            | DesktopEvent::CursorDefault
            | DesktopEvent::CursorHidden
            | DesktopEvent::State(_)
            | DesktopEvent::Clipboard(_)
            | DesktopEvent::Bell
            | DesktopEvent::Error(_) => return Ok(()),
        }

        st.maybe_keyframe(time).await
    }

    /// Record a JPEG tile whose source pixels are still at hand (a tile the gateway itself
    /// re-encoded from raw): composites the keyframe surface from the BGRA directly, with
    /// no decode round-trip
    pub async fn write_jpeg_with_raw(
        &self,
        rect: DesktopRect,
        jpeg: &Bytes,
        raw_bgra: &[u8],
    ) -> Result<()> {
        let mut st = self.state.lock().await;
        let time = st.tick();
        st.fb.blit_bgra(rect.into(), raw_bgra);
        self.record_pixels(&mut st, time, rect, Pixels::Jpeg(jpeg.clone()))
            .await?;
        st.maybe_keyframe(time).await
    }

    /// Record a viewer input (client -> server) for audit: written to the stream and added
    /// to the index input track. `Refresh` is a redraw request, not a user action.
    pub async fn write_input(&self, input: &DesktopInput) -> Result<()> {
        if !self.should_record(input) {
            return Ok(());
        }
        let mut st = self.state.lock().await;
        let time = st.tick();
        let item = match input {
            // Prefer the keysym: it is what the user actually typed, whereas the scancode
            // only names a key position that the target's layout reinterprets.
            DesktopInput::Key {
                keysym: Some(keysym),
                down,
                ..
            } => DesktopRecordingItem::KeyInput {
                time,
                keysym: *keysym,
                down: *down,
            },
            DesktopInput::Key {
                scancode: Some(scancode),
                down,
                ..
            } => DesktopRecordingItem::ScancodeInput {
                time,
                code: scancode.code,
                extended: scancode.extended,
                down: *down,
            },
            DesktopInput::Pointer { x, y, buttons } => DesktopRecordingItem::PointerInput {
                time,
                x: *x,
                y: *y,
                buttons: *buttons,
            },
            DesktopInput::Wheel {
                x,
                y,
                vertical,
                rotation,
            } => {
                // A touchpad gesture is hundreds of events. One item per notch keeps
                // the audit track short
                let delta = st.wheel.add(*vertical, *rotation);
                if delta == 0 {
                    return Ok(());
                }
                DesktopRecordingItem::WheelInput {
                    time,
                    x: *x,
                    y: *y,
                    vertical: *vertical,
                    delta,
                }
            }
            DesktopInput::Clipboard(text) => DesktopRecordingItem::ClipboardInput {
                time,
                text: text.clone(),
            },
            // The target's response to a resize arrives as a recorded DesktopEvent::Resize,
            // so the request itself carries no playback value.
            DesktopInput::Refresh | DesktopInput::Resize { .. } |
            // A key with neither representation carries nothing to replay.
            DesktopInput::Key { .. } => return Ok(()),
        };
        st.write_data_item(&item).await?;
        st.write_index_item(&IndexEntry::Input { time }).await
    }
}

impl Drop for DesktopRecorder {
    fn drop(&mut self) {
        let state = self.state.clone();
        tokio::spawn(async move {
            let mut st = state.lock().await;
            let time = st.duration;
            if let Err(error) = st.flush_pending(time).await {
                error!(%error, "Failed to record the last desktop frame");
            }
            if let Err(error) = st.write_index_item(&IndexEntry::End { time }).await {
                error!(%error, "Failed to write the recording index footer");
            }
        });
    }
}

impl Recorder for DesktopRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::Desktop
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        let parameters = Parameters::Entity::get(&opener.db).await?;
        Ok(Self {
            state: Arc::new(Mutex::new(RecorderState::new(
                opener.open_ndjson_data().await?,
                opener.open_index().await?,
                Duration::from_secs(1)
                    .div_f32(parameters.desktop_recording_frame_rate.max(1).into()),
            ))),
            sign_in: OnceLock::new(),
            record_keyboard: parameters.record_desktop_keyboard_input,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_json_shape_matches_server_message() {
        // The recording item's JSON (minus `time`) must match the web-desktop
        // ServerMessage shape so the browser reuses one canvas renderer.
        let item = DesktopRecordingItem::RawImage {
            time: 1.5,
            rect: RecordingRect {
                x: 1,
                y: 2,
                width: 3,
                height: 4,
            },
            data: Bytes::from_static(&[0, 1, 2, 3]),
        };
        let value: serde_json::Value = serde_json::to_value(&item).unwrap();
        assert_eq!(value["type"], "raw_image");
        assert_eq!(value["time"], 1.5);
        assert_eq!(value["rect"]["width"], 3);
        assert!(value["data"].is_string()); // base64
    }
}
