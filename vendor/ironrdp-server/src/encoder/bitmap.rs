use ironrdp_core::{Encode as _, WriteCursor, cast_int, cast_length};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::rdp6::{
    ABgrChannels, ARgbChannels, BgrAChannels, BitmapEncodeError, BitmapStreamEncoder, PixelFormat as Channels,
    RgbAChannels,
};
use ironrdp_pdu::bitmap::{self, BitmapData, BitmapUpdateData, Compression};
use ironrdp_pdu::geometry::InclusiveRectangle;

use crate::BitmapUpdate;

// PERF: we could also remove the need for this buffer
#[derive(Clone)]
pub(crate) struct BitmapEncoder {
    buffer: Vec<u8>,
    compression_header: bool,
}

impl BitmapEncoder {
    pub(crate) fn new() -> Self {
        Self {
            buffer: vec![0; usize::from(u16::MAX)],
            compression_header: true,
        }
    }

    /// Leaves the Compressed Data Header out of every bitmap, for a client that advertises it can do without.
    pub(crate) fn omit_compression_header(&mut self) {
        self.compression_header = false;
    }

    /// Largest bitmap tile sent in one TS_BITMAP_DATA.
    ///
    /// FreeRDP refuses a planar bitmap larger than its decoding context ([planar.c]), which it sizes to the desktop
    /// when connecting ([codecs.c], [connection.c]); before [FreeRDP#13668] it kept that size when the server
    /// resized the desktop, so a client disconnected on the first bitmap wider or taller than its first desktop.
    /// A 64x64 tile fits the context of any desktop of at least 64x64.
    ///
    /// [planar.c]: https://github.com/FreeRDP/FreeRDP/blob/d9991b9fa1b6e92f6c19679c6324023f771a38c1/libfreerdp/codec/planar.c#L744-L755
    /// [codecs.c]: https://github.com/FreeRDP/FreeRDP/blob/d9991b9fa1b6e92f6c19679c6324023f771a38c1/libfreerdp/core/codecs.c#L170-L189
    /// [connection.c]: https://github.com/FreeRDP/FreeRDP/blob/d9991b9fa1b6e92f6c19679c6324023f771a38c1/libfreerdp/core/connection.c#L218-L220
    /// [FreeRDP#13668]: https://github.com/FreeRDP/FreeRDP/pull/13668
    const TILE: u16 = 64;

    pub(crate) fn encode(&mut self, bitmap: &BitmapUpdate, output: &mut [u8]) -> Result<usize, BitmapEncodeError> {
        let bytes_per_pixel = usize::from(bitmap.format.bytes_per_pixel());
        let stride = bitmap.stride.get();
        let (width, height) = (bitmap.width.get(), bitmap.height.get());
        let tiles_x = width.div_ceil(Self::TILE);
        let tiles_y = height.div_ceil(Self::TILE);

        let mut cursor = WriteCursor::new(output);
        let total =
            cast_int!("tile count", usize::from(tiles_x) * usize::from(tiles_y)).map_err(BitmapEncodeError::Encode)?;
        BitmapUpdateData::encode_header(total, &mut cursor).map_err(BitmapEncodeError::Encode)?;

        for ty in 0..tiles_y {
            let top = ty * Self::TILE;
            let tile_h = Self::TILE.min(height - top);
            for tx in 0..tiles_x {
                let left = tx * Self::TILE;
                let tile_w = Self::TILE.min(width - left);
                // Bitmap widths must be a multiple of 4 (MS-RDPBCGR 2.2.9.1.1.3.1.2.3).
                // An edge tile of an odd-sized desktop is padded by repeating
                // its last column; the destination rectangle below stays the
                // real area, so the padding is never drawn.
                let enc_w = tile_w.next_multiple_of(4);
                let row_len = usize::from(tile_w) * bytes_per_pixel;
                let col = usize::from(left) * bytes_per_pixel;

                let encoder = BitmapStreamEncoder::new(usize::from(enc_w), usize::from(tile_h));
                let len = {
                    let pad = usize::from(enc_w - tile_w);
                    // Planar bitmaps are bottom-up.
                    let pixels = (usize::from(top)..usize::from(top + tile_h)).rev().flat_map(|y| {
                        let row = &bitmap.data[y * stride + col..y * stride + col + row_len];
                        let last = &row[row_len - bytes_per_pixel..];
                        row.chunks(bytes_per_pixel).chain(core::iter::repeat_n(last, pad))
                    });
                    Self::encode_iter(encoder, bitmap.format, pixels, self.buffer.as_mut_slice())?
                };

                let (compression_flags, compressed_data_header) = if self.compression_header {
                    let header = bitmap::CompressedDataHeader {
                        main_body_size: cast_length!("main body size", len).map_err(BitmapEncodeError::Encode)?,
                        scan_width: enc_w,
                        uncompressed_size: cast_length!(
                            "uncompressed size",
                            usize::from(tile_h) * usize::from(enc_w) * bytes_per_pixel
                        )
                        .map_err(BitmapEncodeError::Encode)?,
                    };
                    (Compression::BITMAP_COMPRESSION, Some(header))
                } else {
                    (
                        Compression::BITMAP_COMPRESSION | Compression::NO_BITMAP_COMPRESSION_HDR,
                        None,
                    )
                };

                let data = BitmapData {
                    rectangle: InclusiveRectangle {
                        left: bitmap.x + left,
                        top: bitmap.y + top,
                        right: bitmap.x + left + tile_w - 1,
                        bottom: bitmap.y + top + tile_h - 1,
                    },
                    width: enc_w,
                    height: tile_h,
                    bits_per_pixel: u16::from(bitmap.format.bytes_per_pixel()) * 8,
                    compression_flags,
                    compressed_data_header,
                    bitmap_data: &self.buffer[..len],
                };

                data.encode(&mut cursor).map_err(BitmapEncodeError::Encode)?;
            }
        }

        Ok(cursor.pos())
    }

    fn encode_iter<'a, P>(
        encoder: BitmapStreamEncoder,
        format: PixelFormat,
        src: P,
        dst: &mut [u8],
    ) -> Result<usize, BitmapEncodeError>
    where
        P: Iterator<Item = &'a [u8]> + Clone,
    {
        match format {
            PixelFormat::ARgb32 | PixelFormat::XRgb32 => Self::encode_opaque::<_, ARgbChannels>(encoder, src, dst),
            PixelFormat::RgbA32 | PixelFormat::RgbX32 => Self::encode_opaque::<_, RgbAChannels>(encoder, src, dst),
            PixelFormat::ABgr32 | PixelFormat::XBgr32 => Self::encode_opaque::<_, ABgrChannels>(encoder, src, dst),
            PixelFormat::BgrA32 | PixelFormat::BgrX32 => Self::encode_opaque::<_, BgrAChannels>(encoder, src, dst),
        }
    }

    /// Encode the colour planes after an opaque alpha plane. Windows App on macOS swaps red and blue in a 32 bpp
    /// planar bitmap without an alpha plane. A desktop bitmap is opaque, whatever its source's alpha bytes hold
    fn encode_opaque<'a, P, C>(
        mut encoder: BitmapStreamEncoder,
        src: P,
        dst: &mut [u8],
    ) -> Result<usize, BitmapEncodeError>
    where
        P: Iterator<Item = &'a [u8]> + Clone,
        C: Channels,
    {
        let r = src.clone().map(C::r);
        let g = src.clone().map(C::g);
        let b = src.clone().map(C::b);
        let a = src.map(|_| 0xFF);
        encoder.encode_channels_stream_alpha((r, g, b, a), dst, true)
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_graphics::rdp6::{BitmapStreamDecoder, BitmapStreamEncoder};
    use ironrdp_pdu::bitmap::rdp6::BitmapStreamHeader;

    use super::BitmapEncoder;

    #[test]
    fn planar_bitmaps_carry_an_opaque_alpha_plane() {
        // B, G, R, A with a transparent alpha byte
        let pixel = [0xE4, 0xC9, 0xC1, 0x00];
        let mut stream = vec![0; 1024];
        let len = BitmapEncoder::encode_iter(
            BitmapStreamEncoder::new(4, 1),
            PixelFormat::BgrA32,
            core::iter::repeat_n(&pixel[..], 4),
            &mut stream,
        )
        .unwrap();

        let header = ironrdp_core::decode::<BitmapStreamHeader>(&stream[..len]).unwrap();
        assert!(header.use_alpha);

        let mut rgb = Vec::new();
        BitmapStreamDecoder::default()
            .decode_bitmap_stream_to_rgb24(&stream[..len], &mut rgb, 4, 1)
            .unwrap();
        assert_eq!(rgb, [0xC1, 0xC9, 0xE4].repeat(4));
    }
}
