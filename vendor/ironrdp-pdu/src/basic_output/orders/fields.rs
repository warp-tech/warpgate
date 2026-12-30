//! Field encodings shared by the drawing orders ([MS-RDPEGDI] 2.2.2.2.1.1.1 and 2.2.2.2.1.2.1).
//!
//! [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi

use ironrdp_core::{DecodeResult, ReadCursor, ensure_size, invalid_field_err};

/// Largest number of delta-encoded rectangles a multi-rectangle order may carry
/// ([MS-RDPEGDI] 2.2.2.2.1.1.2.2, `nDeltaEntries`).
pub(super) const MAX_DELTA_RECTANGLES: usize = 45;

/// Splits a 16-bit field into its low and high bytes.
pub(super) fn split_u16(value: u16) -> (u8, u8) {
    let [low, high] = value.to_le_bytes();
    (low, high)
}

pub(super) fn read_u8(src: &mut ReadCursor<'_>) -> DecodeResult<u8> {
    ensure_size!(in: src, size: 1);
    Ok(src.read_u8())
}

pub(super) fn read_u16(src: &mut ReadCursor<'_>) -> DecodeResult<u16> {
    ensure_size!(in: src, size: 2);
    Ok(src.read_u16())
}

pub(super) fn read_i16(src: &mut ReadCursor<'_>) -> DecodeResult<i16> {
    ensure_size!(in: src, size: 2);
    Ok(src.read_i16())
}

pub(super) fn read_u32(src: &mut ReadCursor<'_>) -> DecodeResult<u32> {
    ensure_size!(in: src, size: 4);
    Ok(src.read_u32())
}

pub(super) fn read_bytes<'a>(src: &mut ReadCursor<'a>, len: usize) -> DecodeResult<&'a [u8]> {
    ensure_size!(in: src, size: len);
    Ok(src.read_slice(len))
}

/// Reads a Coord Field ([MS-RDPEGDI] 2.2.2.2.1.1.1.1).
///
/// Delta coordinates are a signed byte added to the previous value; absolute coordinates are a
/// signed 16-bit value.
pub(super) fn read_coord(src: &mut ReadCursor<'_>, value: &mut i32, delta: bool) -> DecodeResult<()> {
    if delta {
        let byte = read_u8(src)?;
        *value = value.wrapping_add(i32::from(i8::from_le_bytes([byte])));
    } else {
        *value = i32::from(read_i16(src)?);
    }
    Ok(())
}

/// Reads a Generic Color (TS_COLOR, [MS-RDPEGDI] 2.2.2.2.1.1.1.8) into `0x00BBGGRR` form.
///
/// The three bytes hold red (or a palette index), green, and blue, in that order.
pub(super) fn read_color(src: &mut ReadCursor<'_>) -> DecodeResult<u32> {
    let bytes = read_bytes(src, 3)?;
    Ok(u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16))
}

/// Reads a Two-Byte Unsigned Encoding ([MS-RDPEGDI] 2.2.2.2.1.2.1.2).
pub(super) fn read_2byte_unsigned(src: &mut ReadCursor<'_>) -> DecodeResult<u16> {
    let first = read_u8(src)?;
    if first & 0x80 != 0 {
        let second = read_u8(src)?;
        Ok((u16::from(first & 0x7F) << 8) | u16::from(second))
    } else {
        Ok(u16::from(first & 0x7F))
    }
}

/// Reads a Two-Byte Signed Encoding ([MS-RDPEGDI] 2.2.2.2.1.2.1.3).
pub(super) fn read_2byte_signed(src: &mut ReadCursor<'_>) -> DecodeResult<i16> {
    let first = read_u8(src)?;
    let negative = first & 0x40 != 0;
    let mut magnitude = i16::from(first & 0x3F);
    if first & 0x80 != 0 {
        let second = read_u8(src)?;
        magnitude = (magnitude << 8) | i16::from(second);
    }
    Ok(if negative { -magnitude } else { magnitude })
}

/// Reads a Four-Byte Unsigned Encoding ([MS-RDPEGDI] 2.2.2.2.1.2.1.4).
pub(super) fn read_4byte_unsigned(src: &mut ReadCursor<'_>) -> DecodeResult<u32> {
    let first = read_u8(src)?;
    let extra = usize::from(first >> 6);
    let mut value = u32::from(first & 0x3F);
    for byte in read_bytes(src, extra)? {
        value = (value << 8) | u32::from(*byte);
    }
    Ok(value)
}

/// Reads the delta value used by delta-encoded rectangles and points
/// ([MS-RDPEGDI] 2.2.2.2.1.1.1.4 and 2.2.2.2.1.1.1.5).
fn read_delta(src: &mut ReadCursor<'_>) -> DecodeResult<i32> {
    let first = read_u8(src)?;
    // Bit 6 is the sign of the 7-bit or 15-bit two's-complement value.
    let mut value = if first & 0x40 != 0 {
        i32::from(first & 0x3F) - 0x40
    } else {
        i32::from(first & 0x3F)
    };
    if first & 0x80 != 0 {
        let second = read_u8(src)?;
        value = (value << 8) | i32::from(second);
    }
    Ok(value)
}

/// A rectangle of a multi-rectangle order, with absolute coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeltaRectangle {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

/// A point offset of a polyline or polygon order, relative to the previous point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeltaPoint {
    pub x: i32,
    pub y: i32,
}

/// Reads `count` Delta-Encoded Rectangles ([MS-RDPEGDI] 2.2.2.2.1.1.1.5) and resolves them to
/// absolute coordinates.
pub(super) fn read_delta_rectangles(src: &mut ReadCursor<'_>, count: usize) -> DecodeResult<Vec<DeltaRectangle>> {
    if MAX_DELTA_RECTANGLES < count {
        return Err(invalid_field_err!("nDeltaEntries", "too many delta rectangles", in: src));
    }

    let zero_bits = read_bytes(src, count.div_ceil(2))?;
    let mut rectangles: Vec<DeltaRectangle> = Vec::with_capacity(count);
    let mut flags = 0u8;

    for index in 0..count {
        if index % 2 == 0 {
            flags = zero_bits[index / 2];
        }
        let previous = rectangles.last().copied().unwrap_or_default();
        let mut rectangle = DeltaRectangle::default();

        if flags & 0x80 == 0 {
            rectangle.left = read_delta(src)?;
        }
        if flags & 0x40 == 0 {
            rectangle.top = read_delta(src)?;
        }
        rectangle.width = if flags & 0x20 == 0 {
            read_delta(src)?
        } else {
            previous.width
        };
        rectangle.height = if flags & 0x10 == 0 {
            read_delta(src)?
        } else {
            previous.height
        };
        rectangle.left = rectangle.left.wrapping_add(previous.left);
        rectangle.top = rectangle.top.wrapping_add(previous.top);

        rectangles.push(rectangle);
        flags <<= 4;
    }

    Ok(rectangles)
}

/// Reads `count` Delta-Encoded Points ([MS-RDPEGDI] 2.2.2.2.1.1.1.4).
pub(super) fn read_delta_points(src: &mut ReadCursor<'_>, count: usize) -> DecodeResult<Vec<DeltaPoint>> {
    let zero_bits = read_bytes(src, count.div_ceil(4))?;
    let mut points = Vec::with_capacity(count);
    let mut flags = 0u8;

    for index in 0..count {
        if index % 4 == 0 {
            flags = zero_bits[index / 4];
        }
        let x = if flags & 0x80 == 0 { read_delta(src)? } else { 0 };
        let y = if flags & 0x40 == 0 { read_delta(src)? } else { 0 };
        points.push(DeltaPoint { x, y });
        flags <<= 2;
    }

    Ok(points)
}

/// Brush (TS_BRUSH, [MS-RDPEGDI] 2.2.2.2.1.1.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Brush {
    pub org_x: i8,
    pub org_y: i8,
    pub style: u8,
    pub hatch: u8,
    /// The 8x8 monochrome pattern of a BS_PATTERN brush, top row first.
    pub pattern: [u8; 8],
}

impl Brush {
    /// Reads the five brush fields whose presence is given by the low five bits of `field_flags`.
    pub(super) fn read(&mut self, src: &mut ReadCursor<'_>, field_flags: u32) -> DecodeResult<()> {
        if field_flags & 0x01 != 0 {
            self.org_x = i8::from_le_bytes([read_u8(src)?]);
        }
        if field_flags & 0x02 != 0 {
            self.org_y = i8::from_le_bytes([read_u8(src)?]);
        }
        if field_flags & 0x04 != 0 {
            self.style = read_u8(src)?;
        }
        if field_flags & 0x08 != 0 {
            self.hatch = read_u8(src)?;
        }
        if field_flags & 0x10 != 0 {
            // BrushExtra holds rows 6 down to 0; BrushHatch holds the bottom row.
            let extra = read_bytes(src, 7)?;
            for (row, byte) in extra.iter().enumerate() {
                self.pattern[6 - row] = *byte;
            }
        }
        self.pattern[7] = self.hatch;
        Ok(())
    }
}
