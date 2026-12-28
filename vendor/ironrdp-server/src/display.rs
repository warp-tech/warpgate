use core::num::{NonZeroU16, NonZeroUsize};
use core::sync::atomic::AtomicBool;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_graphics::diff;
use ironrdp_pdu::geometry::{InclusiveRectangle, Rectangle as _};
use ironrdp_pdu::pointer::PointerPositionAttribute;
use tracing::{debug, warn};

use crate::autodetect::AutoDetectHandles;
use crate::error::ServerResult;
#[cfg(feature = "egfx")]
use crate::gfx::GfxServerHandle;

#[rustfmt::skip]
pub use ironrdp_acceptor::DesktopSize;
pub use ironrdp_graphics::image_processing::PixelFormat;

/// Display Update
///
/// Contains all types of display updates currently supported by the server implementation
/// and the RDP spec
///
#[derive(Debug, Clone)]
pub enum DisplayUpdate {
    /// Resizes the desktop with a Deactivation-Reactivation Sequence ([MS-RDPBCGR 1.3.1.3]), after which the server
    /// asks [`RdpServerDisplay::updates`] for a new display session.
    ///
    /// Use [`Self::GraphicsResize`] instead while the graphics pipeline carries the desktop: [MS-RDPEDISP 1.3] has the
    /// server restart the pipeline with its surface management commands in that case, not reactivate the connection.
    ///
    /// [MS-RDPBCGR 1.3.1.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/dfc234ce-481a-4674-9a5d-2a7bafb14432
    /// [MS-RDPEDISP 1.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpedisp/bdc90b21-4b14-43bc-9c03-b7fecbfc6a1f
    Resize(DesktopSize),
    /// Records that the display session has restarted the graphics pipeline at a new desktop size with its surface
    /// management commands ([MS-RDPEDISP 1.3]): a Reset Graphics PDU and new surfaces ([MS-RDPEGFX 2.2.2.14]).
    ///
    /// The server only takes the new size for its own encoders; nothing goes to the client, and the display session
    /// goes on. Send it only once the pipeline's Reset Graphics PDU for this size is queued.
    ///
    /// When the pipeline isn't ready, or its output isn't at this size, nothing would tell the client the new size, so
    /// the server handles it as a [`Self::Resize`] instead.
    ///
    /// [MS-RDPEDISP 1.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpedisp/bdc90b21-4b14-43bc-9c03-b7fecbfc6a1f
    /// [MS-RDPEGFX 2.2.2.14]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/60c8841c-3288-473b-82c3-340e24f51f98
    GraphicsResize(DesktopSize),
    Bitmap(BitmapUpdate),
    PointerPosition(PointerPositionAttribute),
    ColorPointer(ColorPointer),
    RGBAPointer(RGBAPointer),
    /// A pointer shape up to 384x384, sent as a Fast-Path Large Pointer Update (MS-RDPBCGR 2.2.9.1.2.1.11).
    /// Only usable when the client's negotiated Large Pointer Capability Set (MS-RDPBCGR 2.2.7.2.7)
    /// includes `LARGE_POINTER_FLAG_384x384`; dropped otherwise.
    /// An [`RGBAPointer`] or [`ColorPointer`] above the client's Color/New Pointer Update ceiling
    /// (96x96 with `LARGE_POINTER_FLAG_96x96`, 32x32 otherwise) is promoted to one under the same conditions
    /// and dropped otherwise.
    LargePointer(LargePointer),
    HidePointer,
    DefaultPointer,
    CachedPointer(u16),
}

#[derive(Clone)]
pub struct RGBAPointer {
    pub cache_index: u16,
    pub width: u16,
    pub height: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    pub data: Vec<u8>,
}

impl core::fmt::Debug for RGBAPointer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RGBAPointer")
            .field("with", &self.width)
            .field("height", &self.height)
            .field("hot_x", &self.hot_x)
            .field("hot_y", &self.hot_y)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Same shape as [`RGBAPointer`] (32bpp XOR mask; the encoder derives the AND mask from its alpha channel),
/// for a pointer image up to 384x384.
#[derive(Clone)]
pub struct LargePointer {
    pub cache_index: u16,
    pub width: u16,
    pub height: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    pub data: Vec<u8>,
}

impl core::fmt::Debug for LargePointer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LargePointer")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("hot_x", &self.hot_x)
            .field("hot_y", &self.hot_y)
            .field("data_len", &self.data.len())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ColorPointer {
    pub cache_index: u16,
    pub width: u16,
    pub height: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    pub and_mask: Vec<u8>,
    pub xor_mask: Vec<u8>,
}

pub struct Framebuffer {
    pub width: NonZeroU16,
    pub height: NonZeroU16,
    pub format: PixelFormat,
    pub data: BytesMut,
    pub stride: usize,
}

impl TryInto<Framebuffer> for BitmapUpdate {
    type Error = &'static str;

    fn try_into(self) -> Result<Framebuffer, Self::Error> {
        assert_eq!(self.x, 0);
        assert_eq!(self.y, 0);
        Ok(Framebuffer {
            width: self.width,
            height: self.height,
            format: self.format,
            data: self.data.into(),
            stride: self.stride.get(),
        })
    }
}

impl Framebuffer {
    pub fn new(width: NonZeroU16, height: NonZeroU16, format: PixelFormat) -> Self {
        let mut data = BytesMut::new();
        let w = NonZeroUsize::from(width).get();
        let h = NonZeroUsize::from(height).get();
        let bpp = usize::from(format.bytes_per_pixel());
        data.resize(bpp * w * h, 0);

        Self {
            width,
            height,
            format,
            data,
            stride: bpp * w,
        }
    }

    pub fn update(&mut self, bitmap: &BitmapUpdate) {
        if self.format != bitmap.format {
            warn!("Bitmap format mismatch, unsupported");
            return;
        }
        let bpp = usize::from(self.format.bytes_per_pixel());
        let x = usize::from(bitmap.x);
        let y = usize::from(bitmap.y);
        let width = NonZeroUsize::from(bitmap.width).get();
        let height = NonZeroUsize::from(bitmap.height).get();

        let data = &mut self.data;
        let start = y * self.stride + x * bpp;
        let end = start + (height - 1) * self.stride + width * bpp;
        let dst = &mut data[start..end];

        for y in 0..height {
            let start = y * bitmap.stride.get();
            let end = start + width * bpp;

            let src = bitmap.data.slice(start..end);

            let start = y * self.stride;
            let end = start + width * bpp;
            let dst = &mut dst[start..end];

            dst.copy_from_slice(&src);
        }
    }

    pub(crate) fn update_diffs(&mut self, bitmap: &BitmapUpdate, diffs: &[diff::Rect]) {
        diffs
            .iter()
            .filter_map(|diff| {
                let x = u16::try_from(diff.x).ok()?;
                let y = u16::try_from(diff.y).ok()?;
                let width = u16::try_from(diff.width).ok().and_then(NonZeroU16::new)?;
                let height = u16::try_from(diff.height).ok().and_then(NonZeroU16::new)?;

                bitmap.sub(x, y, width, height)
            })
            .for_each(|sub| self.update(&sub));
    }

    /// A copy of the pixels in `area`, cut to the framebuffer, or `None` when `area` lies outside it.
    #[cfg_attr(feature = "__test", visibility::make(pub))]
    pub(crate) fn copy_area(&self, area: &InclusiveRectangle) -> Option<BitmapUpdate> {
        let frame = InclusiveRectangle {
            left: 0,
            top: 0,
            right: self.width.get() - 1,
            bottom: self.height.get() - 1,
        };
        let area = area.intersect(&frame)?;
        let bpp = usize::from(self.format.bytes_per_pixel());
        let row_len = usize::from(area.width()) * bpp;
        let mut data = Vec::with_capacity(row_len * usize::from(area.height()));
        // `area` lies inside the frame by now, and the frame holds `height` rows of `stride` bytes, so every row slice
        // below is in range.
        for y in area.top..=area.bottom {
            let start = usize::from(y) * self.stride + usize::from(area.left) * bpp;
            data.extend_from_slice(&self.data[start..start + row_len]);
        }

        Some(BitmapUpdate {
            x: area.left,
            y: area.top,
            width: NonZeroU16::new(area.width())?,
            height: NonZeroU16::new(area.height())?,
            format: self.format,
            data: data.into(),
            stride: NonZeroUsize::new(row_len)?,
        })
    }
}

/// Bitmap Display Update
///
/// Bitmap updates are encoded using RDP 6.0 compression, fragmented and sent using
/// Fastpath Server Updates
///
#[derive(Clone)]
pub struct BitmapUpdate {
    pub x: u16,
    pub y: u16,
    pub width: NonZeroU16,
    pub height: NonZeroU16,
    pub format: PixelFormat,
    pub data: Bytes,
    pub stride: NonZeroUsize,
}

impl BitmapUpdate {
    /// Extracts a sub-region of the bitmap update.
    ///
    /// # Parameters
    ///
    /// - `x`: The x-coordinate of the top-left corner of the sub-region.
    /// - `y`: The y-coordinate of the top-left corner of the sub-region.
    /// - `width`: The width of the sub-region.
    /// - `height`: The height of the sub-region.
    ///
    /// # Returns
    ///
    /// An `Option` containing a new `BitmapUpdate` representing the sub-region if the specified
    /// dimensions are within the bounds of the original bitmap update, otherwise `None`.
    ///
    /// # Example
    ///
    /// ```
    /// # use core::num::NonZeroU16;
    /// # use std::num::NonZeroUsize;
    /// # use bytes::Bytes;
    /// # use ironrdp_graphics::image_processing::PixelFormat;
    /// # use ironrdp_server::BitmapUpdate;
    /// let original = BitmapUpdate {
    ///     x: 0,
    ///     y: 0,
    ///     width: NonZeroU16::new(100).unwrap(),
    ///     height: NonZeroU16::new(100).unwrap(),
    ///     format: PixelFormat::ARgb32,
    ///     data: Bytes::from(vec![0; 40000]),
    ///     stride: NonZeroUsize::new(400).unwrap(),
    /// };
    ///
    /// let sub_region = original.sub(10, 10, NonZeroU16::new(50).unwrap(), NonZeroU16::new(50).unwrap());
    /// assert!(sub_region.is_some());
    /// ```
    #[must_use]
    pub fn sub(&self, x: u16, y: u16, width: NonZeroU16, height: NonZeroU16) -> Option<Self> {
        if x + width.get() > self.width.get() || y + height.get() > self.height.get() {
            None
        } else {
            let bpp = usize::from(self.format.bytes_per_pixel());
            let start = usize::from(y) * self.stride.get() + usize::from(x) * bpp;
            let end = start + usize::from(height.get() - 1) * self.stride.get() + usize::from(width.get()) * bpp;
            Some(Self {
                x: self.x + x,
                y: self.y + y,
                width,
                height,
                format: self.format,
                data: self.data.slice(start..end),
                stride: self.stride,
            })
        }
    }
}

impl core::fmt::Debug for BitmapUpdate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BitmapUpdate")
            .field("x", &self.x)
            .field("y", &self.y)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("format", &self.format)
            .field("stride", &self.stride)
            .finish()
    }
}

/// Display Updates receiver for an RDP server
///
/// The RDP server will repeatedly call the `next_update` method to receive
/// display updates which will then be encoded and sent to the client
///
/// See [`RdpServerDisplay`] example.
#[async_trait::async_trait]
pub trait RdpServerDisplayUpdates {
    /// # Cancel safety
    ///
    /// This method MUST be cancellation safe because it is used in a
    /// `tokio::select!` statement. If some other branch completes first, it
    /// MUST be guaranteed that no data is lost.
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>>;
}

/// What a connection publishes to its display backend, handed to
/// [`RdpServerDisplay::updates`].
///
/// The server writes these values while the connection runs; the backend keeps
/// the handles it needs and reads them. Each connection has its own handles,
/// starting from the initial values documented on each field, so nothing the
/// previous connection set or measured carries over. A
/// Deactivation-Reactivation Sequence keeps the connection, so `updates` is
/// then called again with a context holding the same handles.
#[derive(Clone)]
#[non_exhaustive]
pub struct DisplayContext {
    /// `true` while the client has sent `SuppressOutput { desktop_rect: None }`
    /// (e.g., mstsc minimized), `false` at the start of the connection. Cleared
    /// on `SuppressOutput { Some(rect) }` or `RefreshRectangle`.
    ///
    /// A backend can skip frame emission while it's set, so the client doesn't
    /// accumulate a backlog of frames it can't present until refocus.
    /// When a `SuppressOutput { Some(rect) }` clears the flag, the server also draws `rect` again, through
    /// [`RdpServerDisplay::request_redraw`] when it has no copy to draw from.
    ///
    /// **Caveat:** some clients (notably mstsc) send
    /// `SuppressOutput { desktop_rect: None }` during their connect
    /// handshake *before* their display surface is fully initialized; a
    /// backend that honors the flag blindly will block that first frame
    /// and leave the client with a half-initialized surface that doesn't
    /// recover on un-suppress (visible as a frozen desktop on first
    /// connect). Backends are advised to defer acting on the flag until
    /// after the first frame has been delivered to the client, and to
    /// debounce transient flaps (some clients pulse this PDU under wire
    /// pressure on heavy CPU/IO loads) — e.g., only engage the gate once
    /// the flag has been steady-`true` for ~1 s.
    pub display_suppressed: Arc<AtomicBool>,

    /// The connection's auto-detect measurements, for flow control.
    pub autodetect: AutoDetectHandles,

    /// The connection's EGFX server, when a [`GfxServerFactory`](crate::GfxServerFactory) is configured and the client
    /// set RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL in its MS-RDPBCGR [2.2.1.3.2] Client Core Data (TS_UD_CS_CORE).
    /// This is also available when the factory uses the `build_gfx_handler` fallback.
    /// The display calls `send_avc420_frame()` / `send_avc444_frame()` on it and then signals the event loop via
    /// `ServerEvent::Egfx`.
    ///
    /// [2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
    #[cfg(feature = "egfx")]
    pub gfx_handle: Option<GfxServerHandle>,

    /// Number of entries in the client's pointer cache, from its Pointer Capability Set
    /// (MS-RDPBCGR 2.2.7.1.5, `pointerCacheSize`).
    /// The `cache_index` of [`RGBAPointer`], [`LargePointer`], and a [`ColorPointer`] promoted to a Large Pointer
    /// Update must be less than this.
    /// `0` when the client does not support the New Pointer Update.
    ///
    /// mstsc sends 21, FreeRDP 128. The server drops a pointer update whose `cache_index` is out of
    /// range, as mstsc ends the session and FreeRDP drops the connection on one.
    pub pointer_cache_size: u16,

    /// Number of entries in the client's color pointer cache (MS-RDPBCGR 2.2.7.1.5, `colorPointerCacheSize`).
    /// The `cache_index` of a [`ColorPointer`] sent as a Color Pointer Update must be less than this;
    /// one promoted to a Large Pointer Update is checked against [`Self::pointer_cache_size`].
    pub color_pointer_cache_size: u16,

    /// The largest [`ColorPointer`] width and height, in pixels, that the server sends; a larger one is dropped. An
    /// [`RGBAPointer`] gets the same limit while [`Self::pointer_cache_size`] is nonzero, and is dropped at any size
    /// while it is 0.
    ///
    /// It is 384 when the client's MS-RDPBCGR [2.2.7.2.7] Large Pointer Capability Set has
    /// `LARGE_POINTER_FLAG_384x384` and [`Self::pointer_cache_size`] is nonzero, as the Large Pointer Update needs
    /// both; otherwise 96 with `LARGE_POINTER_FLAG_96x96` and 32 without. A [`LargePointer`] needs both as well.
    ///
    /// A [`ColorPointer`] within the Color Pointer Update ceiling (96 or 32) goes as a Color Pointer Update, so its
    /// `cache_index` must also be less than [`Self::color_pointer_cache_size`]; while that is 0, only a larger one,
    /// promoted to a Large Pointer Update, is sent.
    ///
    /// [2.2.7.2.7]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/4ef45f93-42a2-4989-9308-9e1fd5eedd3e
    pub max_pointer_size: u16,
}

impl core::fmt::Debug for DisplayContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DisplayContext")
            .field("display_suppressed", &self.display_suppressed)
            .field("autodetect", &self.autodetect)
            .field("pointer_cache_size", &self.pointer_cache_size)
            .field("max_pointer_size", &self.max_pointer_size)
            .field("color_pointer_cache_size", &self.color_pointer_cache_size)
            .finish_non_exhaustive()
    }
}

/// Display for an RDP server
///
/// # Example
///
/// ```
/// use ironrdp_server::{
///     DesktopSize, DisplayContext, DisplayUpdate, RdpServerDisplay, RdpServerDisplayUpdates, ServerResult,
/// };
///
/// pub struct DisplayUpdates {
///     receiver: tokio::sync::mpsc::Receiver<DisplayUpdate>,
/// }
///
/// #[async_trait::async_trait]
/// impl RdpServerDisplayUpdates for DisplayUpdates {
///     async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
///         Ok(self.receiver.recv().await)
///     }
/// }
///
/// pub struct DisplayHandler {
///     width: u16,
///     height: u16,
/// }
///
/// #[async_trait::async_trait]
/// impl RdpServerDisplay for DisplayHandler {
///     async fn size(&mut self) -> DesktopSize {
///         DesktopSize { width: self.width, height: self.height }
///     }
///
///     async fn updates(&mut self, _ctx: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
///         Ok(Box::new(DisplayUpdates { receiver: todo!() }))
///     }
/// }
/// ```
#[async_trait::async_trait]
pub trait RdpServerDisplay: Send {
    /// This method should return the current size of the display.
    async fn size(&mut self) -> DesktopSize;

    /// Request an initial size for the display.
    ///
    /// The server asks once per connection, with the desktop size of the client's first Confirm Active PDU, and not
    /// again after a [`DisplayUpdate::Resize`]: the reactivation keeps the size the display resized to.
    ///
    /// This method should return the negotiated display size.
    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        debug!(?client_size, "Requesting initial size");
        self.size().await
    }

    /// Return a display updates receiver
    ///
    /// Called when a connection's session starts, and again after each
    /// Deactivation-Reactivation Sequence of that connection. `ctx` carries
    /// what the connection publishes to the display; see [`DisplayContext`].
    ///
    /// On an error, the server closes the connection. Return a
    /// [`ServerErrorKind::ErrorInfo`](crate::ServerErrorKind::ErrorInfo) error to tell the client
    /// why: the server sends its code in a Set Error Info PDU ([MS-RDPBCGR 2.2.5.1.1]), then an MCS
    /// Disconnect Provider Ultimatum ([MS-RDPBCGR 3.1.5.1.1]), so a client that did not opt into the
    /// PDU still knows that the server ended the session, and does not reconnect. With other errors,
    /// the client gets no reason and typically reports a lost network connection, and it may
    /// reconnect: return them for a failure that a new connection can get past.
    ///
    /// [MS-RDPBCGR 2.2.5.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a21a1bd9-2303-49c1-90ec-3932435c248c
    /// [MS-RDPBCGR 3.1.5.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/3efcb3f7-8fa5-488b-8388-bf4d32004b8c
    async fn updates(&mut self, ctx: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>>;

    /// Request a new size for the display
    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        debug!(?layout, "Requesting layout")
    }

    /// Request that `area` of the desktop be sent again, because the client asked and the server can't do it itself.
    ///
    /// The server answers a Refresh Rect PDU ([MS-RDPBCGR] 2.2.11.2) from the desktop it keeps from bitmap updates.
    /// It does the same for a Suppress Output PDU ([MS-RDPBCGR] 2.2.11.3) that resumes display updates.
    /// It calls this instead when it has none to answer from: while the graphics pipeline has a surface, before a
    /// bitmap update has covered the whole desktop, and after pipeline output until another one does.
    /// The display sends the area again the way it draws it, as a bitmap update or through its surfaces.
    /// The default only logs, which leaves the request unanswered.
    ///
    /// `area` bounds every area a Refresh Rect PDU lists, or is the desktop rectangle a Suppress Output PDU gives.
    /// It's in desktop coordinates and can reach past the desktop.
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    fn request_redraw(&mut self, area: InclusiveRectangle) {
        debug!(?area, "Requesting redraw")
    }

    /// The maximum number of monitors this display will honor in a client's
    /// `request_layout()` call for the rest of the session.
    ///
    /// This is a capacity ceiling (MS-RDPEDISP `MaxNumMonitors`), not a report
    /// of the current topology: the client may request any layout up to this
    /// many monitors, and it is validated against this number, not the other
    /// way around. Called once, before the Display Control Virtual Channel
    /// opens, to build the capabilities the server advertises; the display's
    /// actual monitor count may later grow or shrink within that ceiling
    /// without a way to advertise a new one mid-session. Defaults to `1`,
    /// matching every existing implementation's current behavior.
    async fn monitor_count(&mut self) -> u32 {
        1
    }

    /// Whether to offer the Display Control Virtual Channel (MS-RDPEDISP) on
    /// this connection.
    ///
    /// Called once per connection, before the dynamic channels are set up.
    /// Return `false` when the display cannot honor a client layout request,
    /// for example when it mirrors a fixed-size physical screen: MS-RDPEDISP
    /// section 1.3 defines no reject message, so a client that sent a layout
    /// the server cannot apply just waits for a reconfiguration that never
    /// comes. Defaults to `true`, matching every existing implementation.
    ///
    /// A connection binder installs its own display during the capability
    /// exchange, after this is asked. The display given to
    /// `with_display_handler` therefore decides for every connection, and a
    /// display installed by a binder can't withdraw the offer.
    async fn offers_display_control(&mut self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use core::num::{NonZeroU16, NonZeroUsize};

    use ironrdp_graphics::diff::Rect;
    use ironrdp_graphics::image_processing::PixelFormat;

    use super::{BitmapUpdate, Framebuffer};

    #[test]
    fn framebuffer_update() {
        let width = NonZeroU16::new(800).unwrap();
        let height = NonZeroU16::new(600).unwrap();
        let fmt = PixelFormat::ABgr32;
        let bpp = usize::from(fmt.bytes_per_pixel());
        let mut fb = Framebuffer::new(width, height, fmt);

        let width = 15;
        let stride = NonZeroUsize::new(width * bpp).unwrap();
        let height = 20;
        let data = vec![1u8; height * stride.get()];
        let update = BitmapUpdate {
            x: 1,
            y: 2,
            width: NonZeroU16::new(15).unwrap(),
            height: NonZeroU16::new(20).unwrap(),
            format: fmt,
            data: data.into(),
            stride,
        };
        let diffs = vec![Rect::new(2, 3, 4, 5)];
        fb.update_diffs(&update, &diffs);
        let data = fb.data;
        for y in 5..10 {
            for x in 3..7 {
                for b in 0..bpp {
                    assert_eq!(data[y * fb.stride + x * bpp + b], 1);
                }
            }
        }
    }
}
