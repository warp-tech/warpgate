//! Drawing orders ([MS-RDPEGDI] 2.2.2).
//!
//! Primary orders are delta-encoded against the previous order of the same type, so they
//! are decoded with an [`OrderDecoder`] that lives as long as the connection.
//!
//! [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi

mod altsec;
mod fields;
mod limits;
mod primary;
mod secondary;

use ironrdp_core::{DecodeResult, ReadCursor, ensure_size, invalid_field_err};

pub use self::altsec::{AltSecOrder, CreateOffscreenBitmap, FrameMarkerAction, SCREEN_BITMAP_SURFACE};
pub use self::fields::{Brush, DeltaPoint, DeltaRectangle};
pub use self::limits::ClientCacheLimits;
pub use self::primary::{
    Bounds, DrawNineGrid, DstBlt, EllipseCb, EllipseSc, FastGlyph, FastGlyphData, FastIndex, Glyph, GlyphIndex, LineTo,
    Mem3Blt, MemBlt, MultiDrawNineGrid, MultiDstBlt, MultiOpaqueRect, MultiPatBlt, MultiScrBlt, OpaqueRect, PatBlt,
    PolygonCb, PolygonSc, Polyline, PrimaryOrder, SaveBitmap, ScrBlt,
};
pub use self::secondary::{
    BITMAP_CACHE_WAITING_LIST_INDEX, BitmapDataEx, CacheBitmap, CacheBitmapV2, CacheBitmapV3, CacheBrush,
    CacheColorTable, CacheGlyph, CachedGlyph, SecondaryOrder,
};

const TS_STANDARD: u8 = 0x01;
const TS_SECONDARY: u8 = 0x02;
const TS_BOUNDS: u8 = 0x04;
const TS_TYPE_CHANGE: u8 = 0x08;
const TS_DELTA_COORDINATES: u8 = 0x10;
const TS_ZERO_BOUNDS_DELTAS: u8 = 0x20;
const TS_ZERO_FIELD_BYTE_BIT0: u8 = 0x40;
const TS_ZERO_FIELD_BYTE_BIT1: u8 = 0x80;

/// One decoded drawing order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrawingOrder {
    /// A primary order, with the clipping bounds that apply to it (`None` means no clipping).
    Primary {
        bounds: Option<Bounds>,
        order: PrimaryOrder,
    },
    Secondary(SecondaryOrder),
    AltSec(AltSecOrder),
}

/// Decodes drawing orders, keeping the state primary orders are delta-encoded against.
///
/// Use one decoder per connection and feed it every Orders update in the order received.
///
/// An error is not recoverable.
/// Orders carry no length, so the rest of the update cannot be found, and the primary order state may be left
/// partly updated, which would make later primary orders decode against the wrong fields.
/// After an error, every call fails until [`OrderDecoder::reset`], which belongs after the server has reset its own
/// state with a Deactivation-Reactivation Sequence.
#[derive(Debug, Clone)]
pub struct OrderDecoder {
    primary: primary::PrimaryOrderState,
    /// Set when an order fails to decode, until [`OrderDecoder::reset`].
    failed: bool,
}

impl Default for OrderDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl OrderDecoder {
    pub fn new() -> Self {
        Self {
            primary: primary::PrimaryOrderState::new(),
            failed: false,
        }
    }

    /// Forgets all primary order state and any earlier error, as required after a Deactivation-Reactivation
    /// Sequence.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Decodes one drawing order starting at its `controlFlags` byte.
    pub fn decode_order(&mut self, src: &mut ReadCursor<'_>) -> DecodeResult<DrawingOrder> {
        if self.failed {
            return Err(invalid_field_err!(
                "OrderDecoder",
                "state",
                "an earlier order failed to decode; reset the decoder first",
                in: src
            ));
        }
        let result = self.decode_next_order(src);
        self.failed = result.is_err();
        result
    }

    fn decode_next_order(&mut self, src: &mut ReadCursor<'_>) -> DecodeResult<DrawingOrder> {
        let Some(&control_flags) = src.remaining().first() else {
            return Err(invalid_field_err!("controlFlags", "missing order header", in: src));
        };

        if control_flags & TS_STANDARD == 0 {
            // [MS-RDPEGDI] 2.2.2.2.1.3.1.1: the class of an alternate secondary order "MUST contain only the
            // TS_SECONDARY (0x02) flag".
            if control_flags & TS_SECONDARY == 0 {
                return Err(invalid_field_err!(
                    "controlFlags",
                    "order class has neither TS_STANDARD nor TS_SECONDARY",
                    in: src
                ));
            }
            return Ok(DrawingOrder::AltSec(altsec::decode(src, control_flags)?));
        }
        src.advance(1);

        if control_flags & TS_SECONDARY != 0 {
            return decode_secondary(src).map(DrawingOrder::Secondary);
        }

        self.decode_primary(src, control_flags)
    }

    /// Decodes the body of a slow-path Orders update, after its `updateType` field
    /// ([MS-RDPEGDI] 2.2.2.1).
    pub fn decode_slow_path_update(&mut self, src: &mut ReadCursor<'_>) -> DecodeResult<Vec<DrawingOrder>> {
        let count = read_slow_path_order_count(src)?;
        self.decode_orders(src, count)
    }

    /// Decodes the body of a fast-path Orders update ([MS-RDPEGDI] 2.2.2.2).
    pub fn decode_fast_path_update(&mut self, src: &mut ReadCursor<'_>) -> DecodeResult<Vec<DrawingOrder>> {
        let count = read_fast_path_order_count(src)?;
        self.decode_orders(src, count)
    }

    fn decode_orders(&mut self, src: &mut ReadCursor<'_>, count: usize) -> DecodeResult<Vec<DrawingOrder>> {
        // Every order is at least one byte; do not trust the count for the allocation.
        let mut orders = Vec::with_capacity(count.min(src.len()));
        for _ in 0..count {
            orders.push(self.decode_order(src)?);
        }
        Ok(orders)
    }

    fn decode_primary(&mut self, src: &mut ReadCursor<'_>, control_flags: u8) -> DecodeResult<DrawingOrder> {
        if control_flags & TS_TYPE_CHANGE != 0 {
            self.primary.order_type = fields::read_u8(src)?;
        }
        let order_type = self.primary.order_type;
        let Some(mut field_bytes) = primary::field_bytes(order_type) else {
            return Err(invalid_field_err!("orderType", "unknown primary drawing order", in: src));
        };

        if control_flags & TS_ZERO_FIELD_BYTE_BIT0 != 0 {
            field_bytes = field_bytes.saturating_sub(1);
        }
        if control_flags & TS_ZERO_FIELD_BYTE_BIT1 != 0 {
            field_bytes = field_bytes.saturating_sub(2);
        }
        let mut field_flags = 0u32;
        for (index, byte) in fields::read_bytes(src, field_bytes)?.iter().enumerate() {
            field_flags |= u32::from(*byte) << (index * 8);
        }

        let bounds = if control_flags & TS_BOUNDS != 0 {
            if control_flags & TS_ZERO_BOUNDS_DELTAS == 0 {
                self.primary.bounds.read(src)?;
            }
            Some(self.primary.bounds)
        } else {
            None
        };

        let delta = control_flags & TS_DELTA_COORDINATES != 0;
        let order = self.primary.decode_fields(src, field_flags, delta)?;
        Ok(DrawingOrder::Primary { bounds, order })
    }
}

fn decode_secondary(src: &mut ReadCursor<'_>) -> DecodeResult<SecondaryOrder> {
    ensure_size!(in: src, size: 2 /* orderLength */ + 2 /* extraFlags */ + 1 /* orderType */);
    let order_length = src.read_i16();
    let extra_flags = src.read_u16();
    let order_type = src.read_u8();

    // orderLength is the order size minus 13; six header bytes are already read.
    let body_length = usize::try_from(i32::from(order_length) + 7)
        .map_err(|_| invalid_field_err!("orderLength", "negative secondary order length", in: src))?;
    let mut body = ReadCursor::new(fields::read_bytes(src, body_length)?);
    secondary::decode(&mut body, order_type, extra_flags)
}

/// Reads the header of a slow-path Orders update, after its `updateType` field, and returns
/// `numberOrders` ([MS-RDPEGDI] 2.2.2.1).
pub(crate) fn read_slow_path_order_count(src: &mut ReadCursor<'_>) -> DecodeResult<usize> {
    ensure_size!(in: src, size: 2 /* pad2OctetsA */ + 2 /* numberOrders */ + 2 /* pad2OctetsB */);
    src.advance(2);
    let count = usize::from(src.read_u16());
    src.advance(2);
    Ok(count)
}

/// Reads the header of a fast-path Orders update and returns `numberOrders` ([MS-RDPEGDI] 2.2.2.2).
pub(crate) fn read_fast_path_order_count(src: &mut ReadCursor<'_>) -> DecodeResult<usize> {
    ensure_size!(in: src, size: 2 /* numberOrders */);
    Ok(usize::from(src.read_u16()))
}
