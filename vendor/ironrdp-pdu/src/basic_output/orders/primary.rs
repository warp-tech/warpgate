//! Primary Drawing Orders ([MS-RDPEGDI] 2.2.2.2.1.1).
//!
//! Primary orders are delta-encoded against the previous order of the same type: a field that is
//! absent from the wire keeps the value it had in the last order of that type. The
//! [`PrimaryOrderState`] owns those last values.
//!
//! [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi

use ironrdp_core::{DecodeResult, ReadCursor, invalid_field_err};

use super::fields::{
    Brush, DeltaPoint, DeltaRectangle, read_2byte_signed, read_2byte_unsigned, read_bytes, read_color, read_coord,
    read_delta_points, read_delta_rectangles, read_i16, read_u8, read_u16, read_u32, split_u16,
};

pub(super) const ORDER_TYPE_DSTBLT: u8 = 0x00;
pub(super) const ORDER_TYPE_PATBLT: u8 = 0x01;
pub(super) const ORDER_TYPE_SCRBLT: u8 = 0x02;
pub(super) const ORDER_TYPE_DRAW_NINE_GRID: u8 = 0x07;
pub(super) const ORDER_TYPE_MULTI_DRAW_NINE_GRID: u8 = 0x08;
pub(super) const ORDER_TYPE_LINE_TO: u8 = 0x09;
pub(super) const ORDER_TYPE_OPAQUE_RECT: u8 = 0x0A;
pub(super) const ORDER_TYPE_SAVE_BITMAP: u8 = 0x0B;
pub(super) const ORDER_TYPE_MEMBLT: u8 = 0x0D;
pub(super) const ORDER_TYPE_MEM3BLT: u8 = 0x0E;
pub(super) const ORDER_TYPE_MULTI_DSTBLT: u8 = 0x0F;
pub(super) const ORDER_TYPE_MULTI_PATBLT: u8 = 0x10;
pub(super) const ORDER_TYPE_MULTI_SCRBLT: u8 = 0x11;
pub(super) const ORDER_TYPE_MULTI_OPAQUE_RECT: u8 = 0x12;
pub(super) const ORDER_TYPE_FAST_INDEX: u8 = 0x13;
pub(super) const ORDER_TYPE_POLYGON_SC: u8 = 0x14;
pub(super) const ORDER_TYPE_POLYGON_CB: u8 = 0x15;
pub(super) const ORDER_TYPE_POLYLINE: u8 = 0x16;
pub(super) const ORDER_TYPE_FAST_GLYPH: u8 = 0x18;
pub(super) const ORDER_TYPE_ELLIPSE_SC: u8 = 0x19;
pub(super) const ORDER_TYPE_ELLIPSE_CB: u8 = 0x1A;
pub(super) const ORDER_TYPE_GLYPH_INDEX: u8 = 0x1B;

/// Number of field-flag bytes for each primary order type ([MS-RDPEGDI] 2.2.2.2.1.1.2).
pub(super) fn field_bytes(order_type: u8) -> Option<usize> {
    let bytes = match order_type {
        ORDER_TYPE_DSTBLT
        | ORDER_TYPE_SCRBLT
        | ORDER_TYPE_DRAW_NINE_GRID
        | ORDER_TYPE_MULTI_DRAW_NINE_GRID
        | ORDER_TYPE_OPAQUE_RECT
        | ORDER_TYPE_SAVE_BITMAP
        | ORDER_TYPE_MULTI_DSTBLT
        | ORDER_TYPE_POLYGON_SC
        | ORDER_TYPE_POLYLINE
        | ORDER_TYPE_ELLIPSE_SC => 1,
        ORDER_TYPE_PATBLT
        | ORDER_TYPE_LINE_TO
        | ORDER_TYPE_MEMBLT
        | ORDER_TYPE_MULTI_PATBLT
        | ORDER_TYPE_MULTI_SCRBLT
        | ORDER_TYPE_MULTI_OPAQUE_RECT
        | ORDER_TYPE_FAST_INDEX
        | ORDER_TYPE_POLYGON_CB
        | ORDER_TYPE_FAST_GLYPH
        | ORDER_TYPE_ELLIPSE_CB => 2,
        ORDER_TYPE_MEM3BLT | ORDER_TYPE_GLYPH_INDEX => 3,
        _ => return None,
    };
    Some(bytes)
}

/// Reads the fields of one primary order according to its field flags.
struct Fields {
    flags: u32,
    delta: bool,
}

impl Fields {
    fn present(&self, number: u32) -> bool {
        self.flags & (1 << (number - 1)) != 0
    }

    fn coord(&self, src: &mut ReadCursor<'_>, number: u32, value: &mut i32) -> DecodeResult<()> {
        if self.present(number) {
            read_coord(src, value, self.delta)?;
        }
        Ok(())
    }

    fn byte(&self, src: &mut ReadCursor<'_>, number: u32, value: &mut u8) -> DecodeResult<()> {
        if self.present(number) {
            *value = read_u8(src)?;
        }
        Ok(())
    }

    fn word(&self, src: &mut ReadCursor<'_>, number: u32, value: &mut u16) -> DecodeResult<()> {
        if self.present(number) {
            *value = read_u16(src)?;
        }
        Ok(())
    }

    fn signed_word(&self, src: &mut ReadCursor<'_>, number: u32, value: &mut i32) -> DecodeResult<()> {
        if self.present(number) {
            *value = i32::from(read_i16(src)?);
        }
        Ok(())
    }

    fn dword(&self, src: &mut ReadCursor<'_>, number: u32, value: &mut u32) -> DecodeResult<()> {
        if self.present(number) {
            *value = read_u32(src)?;
        }
        Ok(())
    }

    fn color(&self, src: &mut ReadCursor<'_>, number: u32, value: &mut u32) -> DecodeResult<()> {
        if self.present(number) {
            *value = read_color(src)?;
        }
        Ok(())
    }

    /// Reads a color sent as three independent one-byte fields (OpaqueRect, MultiOpaqueRect).
    fn split_color(&self, src: &mut ReadCursor<'_>, first: u32, value: &mut u32) -> DecodeResult<()> {
        for (component, number) in (first..first + 3).enumerate() {
            if self.present(number) {
                let shift = 8 * component;
                *value = (*value & !(0xFF << shift)) | (u32::from(read_u8(src)?) << shift);
            }
        }
        Ok(())
    }

    fn brush(&self, src: &mut ReadCursor<'_>, first: u32, brush: &mut Brush) -> DecodeResult<()> {
        brush.read(src, (self.flags >> (first - 1)) & 0x1F)
    }

    /// Reads the `numRectangles`/`CodedDeltaEntries` pair of a multi-rectangle order.
    ///
    /// A smaller count without new entries keeps the first rectangles, as FreeRDP does.
    fn delta_rectangles(
        &self,
        src: &mut ReadCursor<'_>,
        count_field: u32,
        count: &mut u8,
        rectangles: &mut Vec<DeltaRectangle>,
    ) -> DecodeResult<()> {
        let mut new_count = *count;
        self.byte(src, count_field, &mut new_count)?;
        if self.present(count_field + 1) {
            let cb_data = usize::from(read_u16(src)?);
            let mut data = ReadCursor::new(read_bytes(src, cb_data)?);
            *rectangles = read_delta_rectangles(&mut data, usize::from(new_count))?;
        } else if rectangles.len() < usize::from(new_count) {
            return Err(invalid_field_err!(
                "numRectangles",
                "rectangle count grew without new rectangle data",
                in: src
            ));
        } else {
            rectangles.truncate(usize::from(new_count));
        }
        *count = new_count;
        Ok(())
    }

    /// Reads the `numPoints`/`CodedDeltaList` pair of a polyline or polygon order.
    ///
    /// A smaller count without new points keeps the first points, as FreeRDP does.
    fn delta_points(
        &self,
        src: &mut ReadCursor<'_>,
        count_field: u32,
        count: &mut u8,
        points: &mut Vec<DeltaPoint>,
    ) -> DecodeResult<()> {
        let mut new_count = *count;
        self.byte(src, count_field, &mut new_count)?;
        if self.present(count_field + 1) {
            if new_count == 0 {
                return Err(invalid_field_err!("numPoints", "point list without points", in: src));
            }
            let cb_data = usize::from(read_u8(src)?);
            let mut data = ReadCursor::new(read_bytes(src, cb_data)?);
            *points = read_delta_points(&mut data, usize::from(new_count))?;
        } else if points.len() < usize::from(new_count) {
            return Err(invalid_field_err!(
                "numPoints",
                "point count grew without new point data",
                in: src
            ));
        } else {
            points.truncate(usize::from(new_count));
        }
        *count = new_count;
        Ok(())
    }

    /// Reads the one-byte length-prefixed glyph data of a text order.
    fn glyph_data(&self, src: &mut ReadCursor<'_>, number: u32, data: &mut Vec<u8>) -> DecodeResult<()> {
        if self.present(number) {
            let len = usize::from(read_u8(src)?);
            *data = read_bytes(src, len)?.to_vec();
        }
        Ok(())
    }
}

/// DstBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DstBlt {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
}

/// PatBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PatBlt {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub back_color: u32,
    pub fore_color: u32,
    pub brush: Brush,
}

/// ScrBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.7).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScrBlt {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub src_x: i32,
    pub src_y: i32,
}

/// OpaqueRect ([MS-RDPEGDI] 2.2.2.2.1.1.2.5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpaqueRect {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub color: u32,
}

/// DrawNineGrid ([MS-RDPEGDI] 2.2.2.2.1.1.2.21).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrawNineGrid {
    pub src_left: i32,
    pub src_top: i32,
    pub src_right: i32,
    pub src_bottom: i32,
    pub bitmap_id: u16,
}

/// MultiDstBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiDstBlt {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub num_rectangles: u8,
    pub rectangles: Vec<DeltaRectangle>,
}

/// MultiPatBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiPatBlt {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub back_color: u32,
    pub fore_color: u32,
    pub brush: Brush,
    pub num_rectangles: u8,
    pub rectangles: Vec<DeltaRectangle>,
}

/// MultiScrBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.8).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiScrBlt {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub src_x: i32,
    pub src_y: i32,
    pub num_rectangles: u8,
    pub rectangles: Vec<DeltaRectangle>,
}

/// MultiOpaqueRect ([MS-RDPEGDI] 2.2.2.2.1.1.2.6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiOpaqueRect {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub color: u32,
    pub num_rectangles: u8,
    pub rectangles: Vec<DeltaRectangle>,
}

/// MultiDrawNineGrid ([MS-RDPEGDI] 2.2.2.2.1.1.2.22).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiDrawNineGrid {
    pub src_left: i32,
    pub src_top: i32,
    pub src_right: i32,
    pub src_bottom: i32,
    pub bitmap_id: u16,
    pub num_rectangles: u8,
    pub rectangles: Vec<DeltaRectangle>,
}

/// LineTo ([MS-RDPEGDI] 2.2.2.2.1.1.2.11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LineTo {
    pub back_mode: u16,
    pub start_x: i32,
    pub start_y: i32,
    pub end_x: i32,
    pub end_y: i32,
    pub back_color: u32,
    pub rop2: u8,
    pub pen_style: u8,
    pub pen_width: u8,
    pub pen_color: u32,
}

/// Polyline ([MS-RDPEGDI] 2.2.2.2.1.1.2.18).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Polyline {
    pub start_x: i32,
    pub start_y: i32,
    pub rop2: u8,
    pub brush_cache_entry: u16,
    pub pen_color: u32,
    pub num_delta_entries: u8,
    pub points: Vec<DeltaPoint>,
}

/// MemBlt ([MS-RDPEGDI] 2.2.2.2.1.1.2.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemBlt {
    /// Raw `cacheId` field: the bitmap cache in the low byte, the color table in the high byte.
    pub cache_id: u16,
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub src_x: i32,
    pub src_y: i32,
    pub cache_index: u16,
}

impl MemBlt {
    /// Bitmap cache identifier, or `0xFF` for the offscreen bitmap cache.
    pub fn bitmap_cache_id(&self) -> u8 {
        split_u16(self.cache_id).0
    }

    /// Color table cache index used for 8 bpp bitmaps.
    pub fn color_table_index(&self) -> u8 {
        split_u16(self.cache_id).1
    }
}

/// Mem3Blt ([MS-RDPEGDI] 2.2.2.2.1.1.2.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mem3Blt {
    /// Raw `cacheId` field: the bitmap cache in the low byte, the color table in the high byte.
    pub cache_id: u16,
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub rop: u8,
    pub src_x: i32,
    pub src_y: i32,
    pub back_color: u32,
    pub fore_color: u32,
    pub brush: Brush,
    pub cache_index: u16,
}

impl Mem3Blt {
    /// Bitmap cache identifier, or `0xFF` for the offscreen bitmap cache.
    pub fn bitmap_cache_id(&self) -> u8 {
        split_u16(self.cache_id).0
    }

    /// Color table cache index used for 8 bpp bitmaps.
    pub fn color_table_index(&self) -> u8 {
        split_u16(self.cache_id).1
    }
}

/// SaveBitmap ([MS-RDPEGDI] 2.2.2.2.1.1.2.12).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SaveBitmap {
    pub saved_bitmap_position: u32,
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub operation: u8,
}

/// GlyphIndex ([MS-RDPEGDI] 2.2.2.2.1.1.2.13).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GlyphIndex {
    pub cache_id: u8,
    pub fl_accel: u8,
    pub ul_char_inc: u8,
    pub f_op_redundant: u8,
    /// Text color. The protocol names the colors after the brush, so the text is drawn with
    /// `back_color` and the opaque rectangle is filled with `fore_color`.
    pub back_color: u32,
    pub fore_color: u32,
    pub bk_left: i32,
    pub bk_top: i32,
    pub bk_right: i32,
    pub bk_bottom: i32,
    pub op_left: i32,
    pub op_top: i32,
    pub op_right: i32,
    pub op_bottom: i32,
    pub brush: Brush,
    pub x: i32,
    pub y: i32,
    /// Glyph fragments ([MS-RDPEGDI] 2.2.2.2.1.1.2.13, `VariableBytes`).
    pub data: Vec<u8>,
}

/// FastIndex ([MS-RDPEGDI] 2.2.2.2.1.1.2.14).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FastIndex {
    pub cache_id: u8,
    pub ul_char_inc: u8,
    pub fl_accel: u8,
    pub back_color: u32,
    pub fore_color: u32,
    pub bk_left: i32,
    pub bk_top: i32,
    pub bk_right: i32,
    pub bk_bottom: i32,
    pub op_left: i32,
    pub op_top: i32,
    pub op_right: i32,
    pub op_bottom: i32,
    pub x: i32,
    pub y: i32,
    pub data: Vec<u8>,
}

/// A glyph carried inline by a FastGlyph order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastGlyphData {
    pub cache_index: u8,
    /// The glyph bitmap; `None` when the order reuses the glyph already cached at `cache_index`.
    pub glyph: Option<Glyph>,
}

/// A monochrome glyph bitmap ([MS-RDPEGDI] 2.2.2.2.1.2.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glyph {
    pub x: i16,
    pub y: i16,
    pub cx: u16,
    pub cy: u16,
    /// 1 bpp rows, top row first, each row padded to a byte boundary.
    pub bitmap: Vec<u8>,
}

impl Glyph {
    /// Byte length of a glyph bitmap: byte-aligned rows, with the whole padded to four bytes.
    pub fn bitmap_size(cx: u16, cy: u16) -> usize {
        Self::unpadded_bitmap_size(cx, cy).next_multiple_of(4)
    }

    /// Byte length of the byte-aligned rows of a glyph bitmap, without the padding to four bytes.
    pub(super) fn unpadded_bitmap_size(cx: u16, cy: u16) -> usize {
        usize::from(cx).div_ceil(8) * usize::from(cy)
    }
}

/// FastGlyph ([MS-RDPEGDI] 2.2.2.2.1.1.2.15).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FastGlyph {
    pub cache_id: u8,
    pub ul_char_inc: u8,
    pub fl_accel: u8,
    pub back_color: u32,
    pub fore_color: u32,
    pub bk_left: i32,
    pub bk_top: i32,
    pub bk_right: i32,
    pub bk_bottom: i32,
    pub op_left: i32,
    pub op_top: i32,
    pub op_right: i32,
    pub op_bottom: i32,
    pub x: i32,
    pub y: i32,
    pub glyph: Option<FastGlyphData>,
}

/// PolygonSC ([MS-RDPEGDI] 2.2.2.2.1.1.2.16).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolygonSc {
    pub start_x: i32,
    pub start_y: i32,
    pub rop2: u8,
    pub fill_mode: u8,
    pub brush_color: u32,
    pub num_points: u8,
    pub points: Vec<DeltaPoint>,
}

/// PolygonCB ([MS-RDPEGDI] 2.2.2.2.1.1.2.17).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolygonCb {
    pub start_x: i32,
    pub start_y: i32,
    /// Raw `bRop2` field: the ROP2 in the low five bits, transparent background in bit 7.
    pub rop2: u8,
    pub fill_mode: u8,
    pub back_color: u32,
    pub fore_color: u32,
    pub brush: Brush,
    pub num_points: u8,
    pub points: Vec<DeltaPoint>,
}

/// EllipseSC ([MS-RDPEGDI] 2.2.2.2.1.1.2.19).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EllipseSc {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub rop2: u8,
    pub fill_mode: u8,
    pub color: u32,
}

/// EllipseCB ([MS-RDPEGDI] 2.2.2.2.1.1.2.20).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EllipseCb {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    /// Raw `bRop2` field: the ROP2 in the low five bits, transparent background in bit 7.
    pub rop2: u8,
    pub fill_mode: u8,
    pub back_color: u32,
    pub fore_color: u32,
    pub brush: Brush,
}

/// A decoded primary drawing order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimaryOrder {
    DstBlt(DstBlt),
    PatBlt(PatBlt),
    ScrBlt(ScrBlt),
    DrawNineGrid(DrawNineGrid),
    MultiDrawNineGrid(MultiDrawNineGrid),
    LineTo(LineTo),
    OpaqueRect(OpaqueRect),
    SaveBitmap(SaveBitmap),
    MemBlt(MemBlt),
    Mem3Blt(Mem3Blt),
    MultiDstBlt(MultiDstBlt),
    MultiPatBlt(MultiPatBlt),
    MultiScrBlt(MultiScrBlt),
    MultiOpaqueRect(MultiOpaqueRect),
    FastIndex(FastIndex),
    PolygonSc(PolygonSc),
    PolygonCb(PolygonCb),
    Polyline(Polyline),
    FastGlyph(FastGlyph),
    EllipseSc(EllipseSc),
    EllipseCb(EllipseCb),
    GlyphIndex(GlyphIndex),
}

/// Inclusive clipping bounds of a primary order ([MS-RDPEGDI] 2.2.2.2.1.1.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bounds {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Bounds {
    const LEFT: u8 = 0x01;
    const TOP: u8 = 0x02;
    const RIGHT: u8 = 0x04;
    const BOTTOM: u8 = 0x08;
    const DELTA_LEFT: u8 = 0x10;
    const DELTA_TOP: u8 = 0x20;
    const DELTA_RIGHT: u8 = 0x40;
    const DELTA_BOTTOM: u8 = 0x80;

    pub(super) fn read(&mut self, src: &mut ReadCursor<'_>) -> DecodeResult<()> {
        let flags = read_u8(src)?;
        for (value, absolute, delta) in [
            (&mut self.left, Self::LEFT, Self::DELTA_LEFT),
            (&mut self.top, Self::TOP, Self::DELTA_TOP),
            (&mut self.right, Self::RIGHT, Self::DELTA_RIGHT),
            (&mut self.bottom, Self::BOTTOM, Self::DELTA_BOTTOM),
        ] {
            // [MS-RDPEGDI] 2.2.2.2.1.1.2: "If both the TS_BOUND_XXX and TS_BOUND_DELTA_XXX flags are present, the
            // TS_BOUND_XXX flag is ignored."
            if flags & delta != 0 {
                read_coord(src, value, true)?;
            } else if flags & absolute != 0 {
                read_coord(src, value, false)?;
            }
        }
        Ok(())
    }
}

/// The last field values of every primary order type, against which new orders are decoded.
///
/// Build it with [`PrimaryOrderState::new`], which sets the initial order type.
#[derive(Debug, Clone, Default)]
pub(super) struct PrimaryOrderState {
    pub(super) order_type: u8,
    pub(super) bounds: Bounds,
    dst_blt: DstBlt,
    pat_blt: PatBlt,
    scr_blt: ScrBlt,
    draw_nine_grid: DrawNineGrid,
    multi_draw_nine_grid: MultiDrawNineGrid,
    line_to: LineTo,
    opaque_rect: OpaqueRect,
    save_bitmap: SaveBitmap,
    mem_blt: MemBlt,
    mem3_blt: Mem3Blt,
    multi_dst_blt: MultiDstBlt,
    multi_pat_blt: MultiPatBlt,
    multi_scr_blt: MultiScrBlt,
    multi_opaque_rect: MultiOpaqueRect,
    fast_index: FastIndex,
    polygon_sc: PolygonSc,
    polygon_cb: PolygonCb,
    polyline: Polyline,
    fast_glyph: FastGlyph,
    ellipse_sc: EllipseSc,
    ellipse_cb: EllipseCb,
    glyph_index: GlyphIndex,
}

impl PrimaryOrderState {
    pub(super) fn new() -> Self {
        Self {
            // The order type is PatBlt until the server sends a TS_TYPE_CHANGE ([MS-RDPEGDI] 2.2.2.2.1.1.2).
            order_type: ORDER_TYPE_PATBLT,
            ..Self::default()
        }
    }

    /// Decodes the fields of the current order type and returns the resulting order.
    pub(super) fn decode_fields(
        &mut self,
        src: &mut ReadCursor<'_>,
        field_flags: u32,
        delta: bool,
    ) -> DecodeResult<PrimaryOrder> {
        let f = Fields {
            flags: field_flags,
            delta,
        };

        let order = match self.order_type {
            ORDER_TYPE_DSTBLT => {
                let o = &mut self.dst_blt;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.byte(src, 5, &mut o.rop)?;
                PrimaryOrder::DstBlt(o.clone())
            }
            ORDER_TYPE_PATBLT => {
                let o = &mut self.pat_blt;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.byte(src, 5, &mut o.rop)?;
                f.color(src, 6, &mut o.back_color)?;
                f.color(src, 7, &mut o.fore_color)?;
                f.brush(src, 8, &mut o.brush)?;
                PrimaryOrder::PatBlt(o.clone())
            }
            ORDER_TYPE_SCRBLT => {
                let o = &mut self.scr_blt;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.byte(src, 5, &mut o.rop)?;
                f.coord(src, 6, &mut o.src_x)?;
                f.coord(src, 7, &mut o.src_y)?;
                PrimaryOrder::ScrBlt(o.clone())
            }
            ORDER_TYPE_OPAQUE_RECT => {
                let o = &mut self.opaque_rect;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.split_color(src, 5, &mut o.color)?;
                PrimaryOrder::OpaqueRect(o.clone())
            }
            ORDER_TYPE_DRAW_NINE_GRID => {
                let o = &mut self.draw_nine_grid;
                f.coord(src, 1, &mut o.src_left)?;
                f.coord(src, 2, &mut o.src_top)?;
                f.coord(src, 3, &mut o.src_right)?;
                f.coord(src, 4, &mut o.src_bottom)?;
                f.word(src, 5, &mut o.bitmap_id)?;
                PrimaryOrder::DrawNineGrid(o.clone())
            }
            ORDER_TYPE_MULTI_DSTBLT => {
                let o = &mut self.multi_dst_blt;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.byte(src, 5, &mut o.rop)?;
                f.delta_rectangles(src, 6, &mut o.num_rectangles, &mut o.rectangles)?;
                PrimaryOrder::MultiDstBlt(o.clone())
            }
            ORDER_TYPE_MULTI_PATBLT => {
                let o = &mut self.multi_pat_blt;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.byte(src, 5, &mut o.rop)?;
                f.color(src, 6, &mut o.back_color)?;
                f.color(src, 7, &mut o.fore_color)?;
                f.brush(src, 8, &mut o.brush)?;
                f.delta_rectangles(src, 13, &mut o.num_rectangles, &mut o.rectangles)?;
                PrimaryOrder::MultiPatBlt(o.clone())
            }
            ORDER_TYPE_MULTI_SCRBLT => {
                let o = &mut self.multi_scr_blt;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.byte(src, 5, &mut o.rop)?;
                f.coord(src, 6, &mut o.src_x)?;
                f.coord(src, 7, &mut o.src_y)?;
                f.delta_rectangles(src, 8, &mut o.num_rectangles, &mut o.rectangles)?;
                PrimaryOrder::MultiScrBlt(o.clone())
            }
            ORDER_TYPE_MULTI_OPAQUE_RECT => {
                let o = &mut self.multi_opaque_rect;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.width)?;
                f.coord(src, 4, &mut o.height)?;
                f.split_color(src, 5, &mut o.color)?;
                f.delta_rectangles(src, 8, &mut o.num_rectangles, &mut o.rectangles)?;
                PrimaryOrder::MultiOpaqueRect(o.clone())
            }
            ORDER_TYPE_MULTI_DRAW_NINE_GRID => {
                let o = &mut self.multi_draw_nine_grid;
                f.coord(src, 1, &mut o.src_left)?;
                f.coord(src, 2, &mut o.src_top)?;
                f.coord(src, 3, &mut o.src_right)?;
                f.coord(src, 4, &mut o.src_bottom)?;
                f.word(src, 5, &mut o.bitmap_id)?;
                f.delta_rectangles(src, 6, &mut o.num_rectangles, &mut o.rectangles)?;
                PrimaryOrder::MultiDrawNineGrid(o.clone())
            }
            ORDER_TYPE_LINE_TO => {
                let o = &mut self.line_to;
                f.word(src, 1, &mut o.back_mode)?;
                f.coord(src, 2, &mut o.start_x)?;
                f.coord(src, 3, &mut o.start_y)?;
                f.coord(src, 4, &mut o.end_x)?;
                f.coord(src, 5, &mut o.end_y)?;
                f.color(src, 6, &mut o.back_color)?;
                f.byte(src, 7, &mut o.rop2)?;
                f.byte(src, 8, &mut o.pen_style)?;
                f.byte(src, 9, &mut o.pen_width)?;
                f.color(src, 10, &mut o.pen_color)?;
                PrimaryOrder::LineTo(o.clone())
            }
            ORDER_TYPE_POLYLINE => {
                let o = &mut self.polyline;
                f.coord(src, 1, &mut o.start_x)?;
                f.coord(src, 2, &mut o.start_y)?;
                f.byte(src, 3, &mut o.rop2)?;
                f.word(src, 4, &mut o.brush_cache_entry)?;
                f.color(src, 5, &mut o.pen_color)?;
                f.delta_points(src, 6, &mut o.num_delta_entries, &mut o.points)?;
                PrimaryOrder::Polyline(o.clone())
            }
            ORDER_TYPE_MEMBLT => {
                let o = &mut self.mem_blt;
                f.word(src, 1, &mut o.cache_id)?;
                f.coord(src, 2, &mut o.left)?;
                f.coord(src, 3, &mut o.top)?;
                f.coord(src, 4, &mut o.width)?;
                f.coord(src, 5, &mut o.height)?;
                f.byte(src, 6, &mut o.rop)?;
                f.coord(src, 7, &mut o.src_x)?;
                f.coord(src, 8, &mut o.src_y)?;
                f.word(src, 9, &mut o.cache_index)?;
                PrimaryOrder::MemBlt(o.clone())
            }
            ORDER_TYPE_MEM3BLT => {
                let o = &mut self.mem3_blt;
                f.word(src, 1, &mut o.cache_id)?;
                f.coord(src, 2, &mut o.left)?;
                f.coord(src, 3, &mut o.top)?;
                f.coord(src, 4, &mut o.width)?;
                f.coord(src, 5, &mut o.height)?;
                f.byte(src, 6, &mut o.rop)?;
                f.coord(src, 7, &mut o.src_x)?;
                f.coord(src, 8, &mut o.src_y)?;
                f.color(src, 9, &mut o.back_color)?;
                f.color(src, 10, &mut o.fore_color)?;
                f.brush(src, 11, &mut o.brush)?;
                f.word(src, 16, &mut o.cache_index)?;
                PrimaryOrder::Mem3Blt(o.clone())
            }
            ORDER_TYPE_SAVE_BITMAP => {
                let o = &mut self.save_bitmap;
                f.dword(src, 1, &mut o.saved_bitmap_position)?;
                f.coord(src, 2, &mut o.left)?;
                f.coord(src, 3, &mut o.top)?;
                f.coord(src, 4, &mut o.right)?;
                f.coord(src, 5, &mut o.bottom)?;
                f.byte(src, 6, &mut o.operation)?;
                PrimaryOrder::SaveBitmap(o.clone())
            }
            ORDER_TYPE_GLYPH_INDEX => {
                let o = &mut self.glyph_index;
                f.byte(src, 1, &mut o.cache_id)?;
                f.byte(src, 2, &mut o.fl_accel)?;
                f.byte(src, 3, &mut o.ul_char_inc)?;
                f.byte(src, 4, &mut o.f_op_redundant)?;
                f.color(src, 5, &mut o.back_color)?;
                f.color(src, 6, &mut o.fore_color)?;
                // The rectangle and position fields of GlyphIndex are plain signed 16-bit
                // integers, never delta coordinates.
                f.signed_word(src, 7, &mut o.bk_left)?;
                f.signed_word(src, 8, &mut o.bk_top)?;
                f.signed_word(src, 9, &mut o.bk_right)?;
                f.signed_word(src, 10, &mut o.bk_bottom)?;
                f.signed_word(src, 11, &mut o.op_left)?;
                f.signed_word(src, 12, &mut o.op_top)?;
                f.signed_word(src, 13, &mut o.op_right)?;
                f.signed_word(src, 14, &mut o.op_bottom)?;
                f.brush(src, 15, &mut o.brush)?;
                f.signed_word(src, 20, &mut o.x)?;
                f.signed_word(src, 21, &mut o.y)?;
                f.glyph_data(src, 22, &mut o.data)?;
                PrimaryOrder::GlyphIndex(o.clone())
            }
            ORDER_TYPE_FAST_INDEX => {
                let o = &mut self.fast_index;
                f.byte(src, 1, &mut o.cache_id)?;
                if f.present(2) {
                    o.ul_char_inc = read_u8(src)?;
                    o.fl_accel = read_u8(src)?;
                }
                f.color(src, 3, &mut o.back_color)?;
                f.color(src, 4, &mut o.fore_color)?;
                f.coord(src, 5, &mut o.bk_left)?;
                f.coord(src, 6, &mut o.bk_top)?;
                f.coord(src, 7, &mut o.bk_right)?;
                f.coord(src, 8, &mut o.bk_bottom)?;
                f.coord(src, 9, &mut o.op_left)?;
                f.coord(src, 10, &mut o.op_top)?;
                f.coord(src, 11, &mut o.op_right)?;
                f.coord(src, 12, &mut o.op_bottom)?;
                f.coord(src, 13, &mut o.x)?;
                f.coord(src, 14, &mut o.y)?;
                f.glyph_data(src, 15, &mut o.data)?;
                PrimaryOrder::FastIndex(o.clone())
            }
            ORDER_TYPE_FAST_GLYPH => {
                let o = &mut self.fast_glyph;
                f.byte(src, 1, &mut o.cache_id)?;
                if f.present(2) {
                    o.ul_char_inc = read_u8(src)?;
                    o.fl_accel = read_u8(src)?;
                }
                f.color(src, 3, &mut o.back_color)?;
                f.color(src, 4, &mut o.fore_color)?;
                f.coord(src, 5, &mut o.bk_left)?;
                f.coord(src, 6, &mut o.bk_top)?;
                f.coord(src, 7, &mut o.bk_right)?;
                f.coord(src, 8, &mut o.bk_bottom)?;
                f.coord(src, 9, &mut o.op_left)?;
                f.coord(src, 10, &mut o.op_top)?;
                f.coord(src, 11, &mut o.op_right)?;
                f.coord(src, 12, &mut o.op_bottom)?;
                f.coord(src, 13, &mut o.x)?;
                f.coord(src, 14, &mut o.y)?;
                if f.present(15) {
                    let len = usize::from(read_u8(src)?);
                    let mut data = ReadCursor::new(read_bytes(src, len)?);
                    o.glyph = Some(decode_fast_glyph_data(&mut data)?);
                }
                PrimaryOrder::FastGlyph(o.clone())
            }
            ORDER_TYPE_POLYGON_SC => {
                let o = &mut self.polygon_sc;
                f.coord(src, 1, &mut o.start_x)?;
                f.coord(src, 2, &mut o.start_y)?;
                f.byte(src, 3, &mut o.rop2)?;
                f.byte(src, 4, &mut o.fill_mode)?;
                f.color(src, 5, &mut o.brush_color)?;
                f.delta_points(src, 6, &mut o.num_points, &mut o.points)?;
                PrimaryOrder::PolygonSc(o.clone())
            }
            ORDER_TYPE_POLYGON_CB => {
                let o = &mut self.polygon_cb;
                f.coord(src, 1, &mut o.start_x)?;
                f.coord(src, 2, &mut o.start_y)?;
                f.byte(src, 3, &mut o.rop2)?;
                f.byte(src, 4, &mut o.fill_mode)?;
                f.color(src, 5, &mut o.back_color)?;
                f.color(src, 6, &mut o.fore_color)?;
                f.brush(src, 7, &mut o.brush)?;
                f.delta_points(src, 12, &mut o.num_points, &mut o.points)?;
                PrimaryOrder::PolygonCb(o.clone())
            }
            ORDER_TYPE_ELLIPSE_SC => {
                let o = &mut self.ellipse_sc;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.right)?;
                f.coord(src, 4, &mut o.bottom)?;
                f.byte(src, 5, &mut o.rop2)?;
                f.byte(src, 6, &mut o.fill_mode)?;
                f.color(src, 7, &mut o.color)?;
                PrimaryOrder::EllipseSc(o.clone())
            }
            ORDER_TYPE_ELLIPSE_CB => {
                let o = &mut self.ellipse_cb;
                f.coord(src, 1, &mut o.left)?;
                f.coord(src, 2, &mut o.top)?;
                f.coord(src, 3, &mut o.right)?;
                f.coord(src, 4, &mut o.bottom)?;
                f.byte(src, 5, &mut o.rop2)?;
                f.byte(src, 6, &mut o.fill_mode)?;
                f.color(src, 7, &mut o.back_color)?;
                f.color(src, 8, &mut o.fore_color)?;
                f.brush(src, 9, &mut o.brush)?;
                PrimaryOrder::EllipseCb(o.clone())
            }
            _ => return Err(invalid_field_err!("orderType", "unknown primary drawing order type", in: src)),
        };

        Ok(order)
    }
}

/// Decodes the `data` field of a FastGlyph order ([MS-RDPEGDI] 2.2.2.2.1.1.2.15).
fn decode_fast_glyph_data(src: &mut ReadCursor<'_>) -> DecodeResult<FastGlyphData> {
    let cache_index = read_u8(src)?;
    if src.is_empty() {
        return Ok(FastGlyphData {
            cache_index,
            glyph: None,
        });
    }

    let x = read_2byte_signed(src)?;
    let y = read_2byte_signed(src)?;
    let cx = read_2byte_unsigned(src)?;
    let cy = read_2byte_unsigned(src)?;

    // The bitmap is padded to four bytes and may be followed by a Unicode character; neither
    // carries glyph data, so the bytes after the bitmap are not read.
    let bitmap = read_bytes(src, Glyph::unpadded_bitmap_size(cx, cy))?.to_vec();

    Ok(FastGlyphData {
        cache_index,
        glyph: Some(Glyph { x, y, cx, cy, bitmap }),
    })
}
