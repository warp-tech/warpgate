//! Secondary Drawing Orders ([MS-RDPEGDI] 2.2.2.2.1.2).
//!
//! [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi

use ironrdp_core::{DecodeResult, ReadCursor, invalid_field_err};

use super::fields::{
    read_2byte_signed, read_2byte_unsigned, read_4byte_unsigned, read_bytes, read_i16, read_u8, read_u16, read_u32,
    split_u16,
};
use super::primary::Glyph;

const ORDER_TYPE_BITMAP_UNCOMPRESSED: u8 = 0x00;
const ORDER_TYPE_CACHE_COLOR_TABLE: u8 = 0x01;
const ORDER_TYPE_CACHE_BITMAP_COMPRESSED: u8 = 0x02;
const ORDER_TYPE_CACHE_GLYPH: u8 = 0x03;
const ORDER_TYPE_BITMAP_UNCOMPRESSED_V2: u8 = 0x04;
const ORDER_TYPE_BITMAP_COMPRESSED_V2: u8 = 0x05;
const ORDER_TYPE_CACHE_BRUSH: u8 = 0x07;
const ORDER_TYPE_BITMAP_COMPRESSED_V3: u8 = 0x08;

/// GLYPH_ORDER_REV2 (0x2) in the `flags` nibble of a Cache Glyph order's `extraFlags`.
const GLYPH_ORDER_REV2: u16 = 0x2 << 4;

/// `extraFlags` bit telling that a compressed Cache Bitmap order omits the compression header.
const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;

const CBR2_HEIGHT_SAME_AS_WIDTH: u16 = 0x01;
const CBR2_PERSISTENT_KEY_PRESENT: u16 = 0x02;
const CBR2_NO_BITMAP_COMPRESSION_HDR: u16 = 0x08;
const CBR2_DO_NOT_CACHE: u16 = 0x10;
const CBR3_DO_NOT_CACHE: u16 = 0x10;
/// `flags` bit of TS_BITMAP_DATA_EX telling that `exBitmapDataHeader` is present ([MS-RDPBCGR] 2.2.9.2.1.1).
///
/// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
const EX_COMPRESSED_BITMAP_HEADER_PRESENT: u8 = 0x01;

/// Cache index meaning "store in the waiting list" ([MS-RDPEGDI] 2.2.2.2.1.2.3).
pub const BITMAP_CACHE_WAITING_LIST_INDEX: u16 = 0x7FFF;

/// Cache Bitmap - Revision 1 ([MS-RDPEGDI] 2.2.2.2.1.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBitmap {
    pub compressed: bool,
    pub cache_id: u8,
    pub width: u8,
    pub height: u8,
    pub bpp: u8,
    pub cache_index: u16,
    /// Bitmap data, bottom row first; RLE-compressed when `compressed` is set.
    pub data: Vec<u8>,
}

/// Cache Bitmap - Revision 2 ([MS-RDPEGDI] 2.2.2.2.1.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBitmapV2 {
    pub compressed: bool,
    pub cache_id: u8,
    pub bpp: u8,
    /// Persistent cache key (`key1`, `key2`).
    pub key: Option<(u32, u32)>,
    pub width: u16,
    pub height: u16,
    /// Target entry, or [`BITMAP_CACHE_WAITING_LIST_INDEX`] when the bitmap must not be cached.
    pub cache_index: u16,
    /// Bitmap data, bottom row first; RLE-compressed when `compressed` is set.
    pub data: Vec<u8>,
}

/// Extended Bitmap Data (TS_BITMAP_DATA_EX, [MS-RDPBCGR] 2.2.9.2.1.1).
///
/// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitmapDataEx {
    pub bpp: u8,
    pub codec_id: u8,
    pub width: u16,
    pub height: u16,
    pub data: Vec<u8>,
}

/// Cache Bitmap - Revision 3 ([MS-RDPEGDI] 2.2.2.2.1.2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBitmapV3 {
    pub cache_id: u8,
    pub bpp: u8,
    pub do_not_cache: bool,
    pub cache_index: u16,
    pub key: (u32, u32),
    pub bitmap: BitmapDataEx,
}

/// Cache Color Table ([MS-RDPEGDI] 2.2.2.2.1.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheColorTable {
    pub cache_index: u8,
    /// Colors as `[red, green, blue]`.
    pub colors: Vec<[u8; 3]>,
}

/// A glyph stored by a Cache Glyph order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedGlyph {
    pub cache_index: u16,
    pub glyph: Glyph,
}

/// Cache Glyph - Revision 1 or 2 ([MS-RDPEGDI] 2.2.2.2.1.2.5 and 2.2.2.2.1.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheGlyph {
    pub cache_id: u8,
    pub glyphs: Vec<CachedGlyph>,
}

/// Cache Brush ([MS-RDPEGDI] 2.2.2.2.1.2.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBrush {
    pub cache_index: u8,
    /// Bits per pixel: 1, 8, 16, 24 or 32.
    pub bpp: u8,
    pub width: u8,
    pub height: u8,
    /// Brush pixels, top row first: 8 bytes for 1 bpp brushes, `8 * 8 * bpp / 8` otherwise.
    pub data: Vec<u8>,
}

/// A decoded secondary drawing order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecondaryOrder {
    CacheBitmap(CacheBitmap),
    CacheBitmapV2(CacheBitmapV2),
    CacheBitmapV3(CacheBitmapV3),
    CacheColorTable(CacheColorTable),
    CacheGlyph(CacheGlyph),
    CacheBrush(CacheBrush),
    /// An order type this decoder does not interpret, skipped using its length.
    Unknown {
        order_type: u8,
    },
}

/// Decodes the body of a secondary order whose header (`orderLength`, `extraFlags`, `orderType`)
/// has been read. `src` holds exactly the order body.
pub(super) fn decode(src: &mut ReadCursor<'_>, order_type: u8, extra_flags: u16) -> DecodeResult<SecondaryOrder> {
    let order = match order_type {
        ORDER_TYPE_BITMAP_UNCOMPRESSED | ORDER_TYPE_CACHE_BITMAP_COMPRESSED => SecondaryOrder::CacheBitmap(
            decode_cache_bitmap(src, order_type == ORDER_TYPE_CACHE_BITMAP_COMPRESSED, extra_flags)?,
        ),
        ORDER_TYPE_BITMAP_UNCOMPRESSED_V2 | ORDER_TYPE_BITMAP_COMPRESSED_V2 => SecondaryOrder::CacheBitmapV2(
            decode_cache_bitmap_v2(src, order_type == ORDER_TYPE_BITMAP_COMPRESSED_V2, extra_flags)?,
        ),
        ORDER_TYPE_BITMAP_COMPRESSED_V3 => SecondaryOrder::CacheBitmapV3(decode_cache_bitmap_v3(src, extra_flags)?),
        ORDER_TYPE_CACHE_COLOR_TABLE => SecondaryOrder::CacheColorTable(decode_cache_color_table(src)?),
        // GLYPH_ORDER_REV2 in the flags nibble marks Revision 2 ([MS-RDPEGDI] 2.2.2.2.1.2.6).
        ORDER_TYPE_CACHE_GLYPH if extra_flags & GLYPH_ORDER_REV2 != 0 => {
            SecondaryOrder::CacheGlyph(decode_cache_glyph_v2(src, extra_flags)?)
        }
        ORDER_TYPE_CACHE_GLYPH => SecondaryOrder::CacheGlyph(decode_cache_glyph(src)?),
        ORDER_TYPE_CACHE_BRUSH => SecondaryOrder::CacheBrush(decode_cache_brush(src)?),
        _ => SecondaryOrder::Unknown { order_type },
    };
    Ok(order)
}

/// Maps the `bitsPerPixelId` of a Revision 2 or 3 Cache Bitmap order to a color depth.
fn bpp_from_cbr2(id: u16) -> Option<u8> {
    match id {
        3 => Some(8),
        4 => Some(16),
        5 => Some(24),
        6 => Some(32),
        _ => None,
    }
}

fn decode_cache_bitmap(src: &mut ReadCursor<'_>, compressed: bool, extra_flags: u16) -> DecodeResult<CacheBitmap> {
    let cache_id = read_u8(src)?;
    let _pad = read_u8(src)?;
    let width = read_u8(src)?;
    let height = read_u8(src)?;
    let bpp = read_u8(src)?;
    if !(1..=32).contains(&bpp) {
        return Err(invalid_field_err!("bitmapBpp", "invalid bitmap color depth", in: src));
    }
    let mut length = usize::from(read_u16(src)?);
    let cache_index = read_u16(src)?;

    if compressed && extra_flags & NO_BITMAP_COMPRESSION_HDR == 0 {
        let _compression_header = read_bytes(src, 8)?;
        length = length
            .checked_sub(8)
            .ok_or_else(|| invalid_field_err!("bitmapLength", "shorter than the compression header", in: src))?;
    }
    let data = read_bytes(src, length)?.to_vec();

    Ok(CacheBitmap {
        compressed,
        cache_id,
        width,
        height,
        bpp,
        cache_index,
        data,
    })
}

fn decode_cache_bitmap_v2(src: &mut ReadCursor<'_>, compressed: bool, extra_flags: u16) -> DecodeResult<CacheBitmapV2> {
    let cache_id = split_u16(extra_flags & 0x0007).0;
    let bpp = bpp_from_cbr2((extra_flags & 0x0078) >> 3)
        .ok_or_else(|| invalid_field_err!("bitsPerPixelId", "invalid bitmap color depth", in: src))?;
    let flags = extra_flags >> 7;

    let key = if flags & CBR2_PERSISTENT_KEY_PRESENT != 0 {
        Some((read_u32(src)?, read_u32(src)?))
    } else {
        None
    };
    let width = read_2byte_unsigned(src)?;
    let height = if flags & CBR2_HEIGHT_SAME_AS_WIDTH != 0 {
        width
    } else {
        read_2byte_unsigned(src)?
    };
    let mut length = usize::try_from(read_4byte_unsigned(src)?)
        .map_err(|_| invalid_field_err!("bitmapLength", "bitmap length out of range", in: src))?;
    let encoded_cache_index = read_2byte_unsigned(src)?;
    let cache_index = if flags & CBR2_DO_NOT_CACHE != 0 {
        BITMAP_CACHE_WAITING_LIST_INDEX
    } else {
        encoded_cache_index
    };

    if compressed && flags & CBR2_NO_BITMAP_COMPRESSION_HDR == 0 {
        let _cb_comp_first_row_size = read_u16(src)?;
        let cb_comp_main_body_size = read_u16(src)?;
        let _cb_scan_width = read_u16(src)?;
        let _cb_uncompressed_size = read_u16(src)?;
        length = usize::from(cb_comp_main_body_size);
    }
    let data = read_bytes(src, length)?.to_vec();

    Ok(CacheBitmapV2 {
        compressed,
        cache_id,
        bpp,
        key,
        width,
        height,
        cache_index,
        data,
    })
}

fn decode_cache_bitmap_v3(src: &mut ReadCursor<'_>, extra_flags: u16) -> DecodeResult<CacheBitmapV3> {
    let cache_id = split_u16(extra_flags & 0x0007).0;
    let flags = extra_flags >> 7;
    let cache_index = read_u16(src)?;
    let key = (read_u32(src)?, read_u32(src)?);

    let data_bpp = read_u8(src)?;
    if !(1..=32).contains(&data_bpp) {
        return Err(invalid_field_err!("bpp", "invalid bitmap color depth", in: src));
    }
    // Some servers leave bitsPerPixelId at zero; the bitmap data then carries the depth.
    let bpp = bpp_from_cbr2((extra_flags & 0x0078) >> 3).unwrap_or(data_bpp);
    let data_flags = read_u8(src)?;
    let _reserved = read_u8(src)?;
    let codec_id = read_u8(src)?;
    let width = read_u16(src)?;
    let height = read_u16(src)?;
    let length = usize::try_from(read_u32(src)?)
        .map_err(|_| invalid_field_err!("length", "bitmap length out of range", in: src))?;
    if data_flags & EX_COMPRESSED_BITMAP_HEADER_PRESENT != 0 {
        // TS_COMPRESSED_BITMAP_HEADER_EX carries nothing the bitmap needs.
        let _header = read_bytes(src, 24 /* exBitmapDataHeader */)?;
    }
    let data = read_bytes(src, length)?.to_vec();

    Ok(CacheBitmapV3 {
        cache_id,
        bpp,
        do_not_cache: flags & CBR3_DO_NOT_CACHE != 0,
        cache_index,
        key,
        bitmap: BitmapDataEx {
            bpp: data_bpp,
            codec_id,
            width,
            height,
            data,
        },
    })
}

fn decode_cache_color_table(src: &mut ReadCursor<'_>) -> DecodeResult<CacheColorTable> {
    let cache_index = read_u8(src)?;
    let number_colors = read_u16(src)?;
    if number_colors != 256 {
        return Err(invalid_field_err!("numberColors", "color tables hold 256 entries", in: src));
    }
    let raw = read_bytes(src, usize::from(number_colors) * 4 /* TS_COLOR_QUAD */)?;
    // TS_COLOR_QUAD stores blue, green, red and a pad byte.
    let colors = raw.chunks_exact(4).map(|quad| [quad[2], quad[1], quad[0]]).collect();
    Ok(CacheColorTable { cache_index, colors })
}

fn read_glyph_bitmap(src: &mut ReadCursor<'_>, cx: u16, cy: u16) -> DecodeResult<Vec<u8>> {
    let bytes = read_bytes(src, Glyph::bitmap_size(cx, cy))?;
    Ok(bytes[..Glyph::unpadded_bitmap_size(cx, cy)].to_vec())
}

fn decode_cache_glyph(src: &mut ReadCursor<'_>) -> DecodeResult<CacheGlyph> {
    let cache_id = read_u8(src)?;
    let count = read_u8(src)?;
    let mut glyphs = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let cache_index = read_u16(src)?;
        let x = read_i16(src)?;
        let y = read_i16(src)?;
        let cx = read_u16(src)?;
        let cy = read_u16(src)?;
        let bitmap = read_glyph_bitmap(src, cx, cy)?;
        glyphs.push(CachedGlyph {
            cache_index,
            glyph: Glyph { x, y, cx, cy, bitmap },
        });
    }
    // Optional Unicode characters (CG_GLYPH_UNICODE_PRESENT) may follow. They are diagnostic
    // only, and the order length lets the caller skip them.
    Ok(CacheGlyph { cache_id, glyphs })
}

fn decode_cache_glyph_v2(src: &mut ReadCursor<'_>, extra_flags: u16) -> DecodeResult<CacheGlyph> {
    let [low, count] = extra_flags.to_le_bytes();
    let cache_id = low & 0x0F;
    let mut glyphs = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let cache_index = u16::from(read_u8(src)?);
        let x = read_2byte_signed(src)?;
        let y = read_2byte_signed(src)?;
        let cx = read_2byte_unsigned(src)?;
        let cy = read_2byte_unsigned(src)?;
        let bitmap = read_glyph_bitmap(src, cx, cy)?;
        glyphs.push(CachedGlyph {
            cache_index,
            glyph: Glyph { x, y, cx, cy, bitmap },
        });
    }
    Ok(CacheGlyph { cache_id, glyphs })
}

fn decode_cache_brush(src: &mut ReadCursor<'_>) -> DecodeResult<CacheBrush> {
    const BMF_1BPP: u8 = 1;
    const BMF_8BPP: u8 = 3;
    const BMF_16BPP: u8 = 4;
    const BMF_24BPP: u8 = 5;
    const BMF_32BPP: u8 = 6;

    let cache_index = read_u8(src)?;
    let format = read_u8(src)?;
    let bpp = match format {
        BMF_1BPP => 1,
        BMF_8BPP => 8,
        BMF_16BPP => 16,
        BMF_24BPP => 24,
        BMF_32BPP => 32,
        _ => return Err(invalid_field_err!("iBitmapFormat", "invalid brush color depth", in: src)),
    };
    let width = read_u8(src)?;
    let height = read_u8(src)?;
    let _style = read_u8(src)?;
    let length = usize::from(read_u8(src)?);

    let data = if width != 8 || height != 8 {
        // Only 8x8 brushes exist in practice; keep the raw bytes for anything else.
        read_bytes(src, length)?.to_vec()
    } else if bpp == 1 {
        if length != 8 {
            return Err(invalid_field_err!("iBytes", "monochrome brushes hold 8 bytes", in: src));
        }
        // Rows are sent bottom row first.
        let mut rows = read_bytes(src, 8)?.to_vec();
        rows.reverse();
        rows
    } else {
        let bytes_per_pixel = usize::from(bpp).div_ceil(8);
        let compressed_length = 16 /* 2-bit indices */ + 4 /* palette entries */ * bytes_per_pixel;
        if length == compressed_length {
            // A compressed color brush ([MS-RDPEGDI] 2.2.2.2.1.2.7.1) holds sixteen bytes of 2-bit palette indices,
            // bottom row first, followed by a four-entry palette.
            let (indices, palette) = read_bytes(src, length)?.split_at(16);
            let mut pixels = vec![0u8; 8 /* width */ * 8 /* height */ * bytes_per_pixel];
            for y in 0..8 {
                for x in 0..8 {
                    let byte = indices[y * 2 + x / 4];
                    let index = usize::from((byte >> ((3 - (x % 4)) * 2)) & 0x03);
                    let dst = ((7 - y) * 8 + x) * bytes_per_pixel;
                    let src = index * bytes_per_pixel;
                    pixels[dst..dst + bytes_per_pixel].copy_from_slice(&palette[src..src + bytes_per_pixel]);
                }
            }
            pixels
        } else {
            // An uncompressed brush is always eight full scanlines, so iBytes is not checked:
            // at 32 bpp the 256 bytes do not fit in its eight bits.
            // The order length still bounds the read.
            let scanline = 8 /* width */ * bytes_per_pixel;
            let raw = read_bytes(src, scanline * 8 /* height */)?;
            raw.chunks_exact(scanline).rev().flatten().copied().collect()
        }
    };

    Ok(CacheBrush {
        cache_index,
        bpp,
        width,
        height,
        data,
    })
}
