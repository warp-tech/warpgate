//! Alternate Secondary Drawing Orders ([MS-RDPEGDI] 2.2.2.2.1.3).
//!
//! These orders carry no length field, so every type is parsed even when its content is
//! not used.
//!
//! [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi

use ironrdp_core::{Decode as _, DecodeResult, ReadCursor, invalid_field_err};

use super::fields::{read_bytes, read_u8, read_u16, read_u32};
use crate::basic_output::window::WindowingOrder;

const ORDER_TYPE_SWITCH_SURFACE: u8 = 0x00;
const ORDER_TYPE_CREATE_OFFSCREEN_BITMAP: u8 = 0x01;
const ORDER_TYPE_STREAM_BITMAP_FIRST: u8 = 0x02;
const ORDER_TYPE_STREAM_BITMAP_NEXT: u8 = 0x03;
const ORDER_TYPE_CREATE_NINEGRID_BITMAP: u8 = 0x04;
const ORDER_TYPE_GDIPLUS_FIRST: u8 = 0x05;
const ORDER_TYPE_GDIPLUS_NEXT: u8 = 0x06;
const ORDER_TYPE_GDIPLUS_END: u8 = 0x07;
const ORDER_TYPE_GDIPLUS_CACHE_FIRST: u8 = 0x08;
const ORDER_TYPE_GDIPLUS_CACHE_NEXT: u8 = 0x09;
const ORDER_TYPE_GDIPLUS_CACHE_END: u8 = 0x0A;
const ORDER_TYPE_WINDOW: u8 = 0x0B;
const ORDER_TYPE_COMPDESK_FIRST: u8 = 0x0C;
const ORDER_TYPE_FRAME_MARKER: u8 = 0x0D;

const STREAM_BITMAP_V2: u8 = 0x04;

/// Bitmap identifier of the primary drawing surface in a Switch Surface order.
pub const SCREEN_BITMAP_SURFACE: u16 = 0xFFFF;

/// Create Offscreen Bitmap ([MS-RDPEGDI] 2.2.2.2.1.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOffscreenBitmap {
    pub id: u16,
    pub cx: u16,
    pub cy: u16,
    /// Offscreen bitmaps to delete before creating this one.
    pub delete_list: Vec<u16>,
}

/// Frame Marker ([MS-RDPEGDI] 2.2.2.2.1.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameMarkerAction {
    Begin,
    End,
}

/// A decoded alternate secondary drawing order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltSecOrder {
    /// Switch Surface ([MS-RDPEGDI] 2.2.2.2.1.3.3): later orders draw on this bitmap, or on the
    /// screen for [`SCREEN_BITMAP_SURFACE`].
    SwitchSurface {
        bitmap_id: u16,
    },
    CreateOffscreenBitmap(CreateOffscreenBitmap),
    FrameMarker(FrameMarkerAction),
    /// A Windowing Alternate Secondary Drawing Order ([MS-RDPERP] 2.2.1.3).
    ///
    /// [MS-RDPERP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdperp
    Window(WindowingOrder),
    /// An order parsed only to find where the next one starts: stream bitmaps, nine-grid
    /// bitmaps, GDI+ and desktop composition orders.
    Skipped {
        order_type: u8,
    },
}

/// Decodes one alternate secondary order.
///
/// `src` starts at its `controlFlags` byte, which the caller has already peeked as `control_flags`.
pub(super) fn decode(src: &mut ReadCursor<'_>, control_flags: u8) -> DecodeResult<AltSecOrder> {
    let order_type = control_flags >> 2;

    if order_type == ORDER_TYPE_WINDOW {
        return Ok(AltSecOrder::Window(WindowingOrder::decode(src)?));
    }
    src.advance(1);

    // Orders this crate decodes return from their arm; the others are only read past.
    match order_type {
        ORDER_TYPE_SWITCH_SURFACE => {
            return Ok(AltSecOrder::SwitchSurface {
                bitmap_id: read_u16(src)?,
            });
        }
        ORDER_TYPE_CREATE_OFFSCREEN_BITMAP => {
            return Ok(AltSecOrder::CreateOffscreenBitmap(decode_create_offscreen_bitmap(src)?));
        }
        ORDER_TYPE_FRAME_MARKER => {
            let action = match read_u32(src)? {
                0 => FrameMarkerAction::Begin,
                1 => FrameMarkerAction::End,
                _ => return Err(invalid_field_err!("action", "invalid frame marker action", in: src)),
            };
            return Ok(AltSecOrder::FrameMarker(action));
        }
        ORDER_TYPE_STREAM_BITMAP_FIRST => {
            let flags = read_u8(src)?;
            let _bpp = read_u8(src)?;
            let _bitmap_type = read_u16(src)?;
            let _width = read_u16(src)?;
            let _height = read_u16(src)?;
            if flags & STREAM_BITMAP_V2 != 0 {
                let _bitmap_size = read_u32(src)?;
            } else {
                let _bitmap_size = read_u16(src)?;
            }
            skip_u16_block(src)?;
        }
        ORDER_TYPE_STREAM_BITMAP_NEXT => {
            let _flags = read_u8(src)?;
            let _bitmap_type = read_u16(src)?;
            skip_u16_block(src)?;
        }
        ORDER_TYPE_CREATE_NINEGRID_BITMAP => {
            read_bytes(
                src,
                1 /* BitmapBpp */ + 2 /* BitmapId */ + 2 /* cx */ + 2 /* cy */ + 16, /* nineGridInfo */
            )?;
        }
        ORDER_TYPE_GDIPLUS_FIRST | ORDER_TYPE_GDIPLUS_END => {
            let _pad = read_u8(src)?;
            let size = read_u16(src)?;
            let _total_size = read_u32(src)?;
            let _total_emf_size = read_u32(src)?;
            read_bytes(src, usize::from(size))?;
        }
        ORDER_TYPE_GDIPLUS_NEXT => {
            let _pad = read_u8(src)?;
            skip_u16_block(src)?;
        }
        ORDER_TYPE_GDIPLUS_CACHE_FIRST | ORDER_TYPE_GDIPLUS_CACHE_END => {
            let _flags = read_u8(src)?;
            let _cache_type = read_u16(src)?;
            let _cache_index = read_u16(src)?;
            let size = read_u16(src)?;
            let _total_size = read_u32(src)?;
            read_bytes(src, usize::from(size))?;
        }
        ORDER_TYPE_GDIPLUS_CACHE_NEXT => {
            let _flags = read_u8(src)?;
            let _cache_type = read_u16(src)?;
            let _cache_index = read_u16(src)?;
            skip_u16_block(src)?;
        }
        ORDER_TYPE_COMPDESK_FIRST => {
            // [MS-RDPEDC] 2.2.1: an operation code and the size of the data that follows.
            let _operation = read_u8(src)?;
            skip_u16_block(src)?;
        }
        _ => return Err(invalid_field_err!("controlFlags", "unknown alternate secondary order", in: src)),
    }

    Ok(AltSecOrder::Skipped { order_type })
}

fn skip_u16_block(src: &mut ReadCursor<'_>) -> DecodeResult<()> {
    let size = read_u16(src)?;
    read_bytes(src, usize::from(size))?;
    Ok(())
}

fn decode_create_offscreen_bitmap(src: &mut ReadCursor<'_>) -> DecodeResult<CreateOffscreenBitmap> {
    let flags = read_u16(src)?;
    let id = flags & 0x7FFF;
    let delete_list_present = flags & 0x8000 != 0;
    let cx = read_u16(src)?;
    let cy = read_u16(src)?;
    if cx == 0 || cy == 0 {
        return Err(invalid_field_err!("cx", "offscreen bitmap has no area", in: src));
    }

    let delete_list = if delete_list_present {
        let count = usize::from(read_u16(src)?);
        let raw = read_bytes(src, count * 2 /* indices */)?;
        raw.chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect()
    } else {
        Vec::new()
    };

    Ok(CreateOffscreenBitmap {
        id,
        cx,
        cy,
        delete_list,
    })
}
