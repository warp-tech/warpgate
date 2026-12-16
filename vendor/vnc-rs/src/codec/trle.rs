use crate::{PixelFormat, Rect, VncError, VncEvent};
use std::future::Future;
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::error;

async fn read_run_length<S>(reader: &mut S, remaining: usize) -> Result<usize, VncError>
where
    S: AsyncRead + Unpin,
{
    let mut run_length_part;
    let mut run_length = 1;
    loop {
        run_length_part = reader.read_u8().await?;
        run_length += run_length_part as usize;
        if run_length > remaining {
            return Err(VncError::InvalidImageData);
        }
        if 255 != run_length_part {
            break;
        }
    }
    Ok(run_length)
}

async fn copy_true_color<S>(
    reader: &mut S,
    pixels: &mut Vec<u8>,
    pad: bool,
    compressed_bpp: usize,
    bpp: usize,
) -> Result<(), VncError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [255; 4];
    reader
        .read_exact(&mut buf[pad as usize..pad as usize + compressed_bpp])
        .await?;
    pixels.extend_from_slice(&buf[..bpp]);
    Ok(())
}

fn copy_indexed(
    palette: &[u8],
    pixels: &mut Vec<u8>,
    bpp: usize,
    index: u8,
) -> Result<(), VncError> {
    let start = index as usize * bpp;
    let pixel = palette
        .get(start..start + bpp)
        .ok_or(VncError::InvalidImageData)?;
    pixels.extend_from_slice(pixel);
    Ok(())
}

pub struct Decoder {}

impl Decoder {
    pub fn new() -> Self {
        Self {}
    }

    pub async fn decode<S, F, Fut>(
        &mut self,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        crate::limits::dimensions(rect.width, rect.height)?;
        format.validate()?;
        let bpp = format.bits_per_pixel as usize / 8;
        let pixel_mask = if format.true_color_flag != 0 {
            ((format.red_max as u32) << format.red_shift)
                | ((format.green_max as u32) << format.green_shift)
                | ((format.blue_max as u32) << format.blue_shift)
        } else {
            0
        };

        let (compressed_bpp, alpha_at_first) =
            if format.bits_per_pixel == 32 && format.true_color_flag > 0 && format.depth <= 24 {
                if pixel_mask & 0x000000ff == 0 {
                    // rgb at the most significant bits
                    // if format.big_endian_flag is set
                    // then decompressed data is excepted to be [rgb.0, rgb.1, rgb.2, alpha]
                    // otherwise the decompressed data should be [alpha, rgb.0, rgb.1, rgb.2]
                    (3, format.big_endian_flag == 0)
                } else if pixel_mask & 0xff000000 == 0 {
                    // rgb at the least significant bits
                    // if format.big_endian_flag is set
                    // then decompressed data should be [alpha, rgb.0, rgb.1, rgb.2]
                    // otherwise the decompressed data should be [rgb.0, rgb.1, rgb.2, alpha]
                    (3, format.big_endian_flag > 0)
                } else {
                    (4, false)
                }
            } else {
                (bpp, false)
            };
        let mut palette = Vec::with_capacity(128 * bpp);

        let mut y = 0;
        while y < rect.height {
            let height = if y + 16 > rect.height {
                rect.height - y
            } else {
                16
            };
            let mut x = 0;
            while x < rect.width {
                let width = if x + 16 > rect.width {
                    rect.width - x
                } else {
                    16
                };
                let pixel_count = height as usize * width as usize;

                let control = input.read_u8().await?;
                let is_rle = control & 0x80 > 0;
                let palette_size = if matches!(control, 127 | 129) {
                    let size = palette.len() / bpp;
                    if size < 2 || (control == 127 && size > 16) {
                        return Err(VncError::InvalidImageData);
                    }
                    size
                } else {
                    let size = usize::from(control & 0x7f);
                    match control {
                        2..=16 | 130..=255 => {
                            palette.clear();
                            for _ in 0..size {
                                copy_true_color(
                                    input,
                                    &mut palette,
                                    alpha_at_first,
                                    compressed_bpp,
                                    bpp,
                                )
                                .await?;
                            }
                        }
                        0 | 1 | 128 => {}
                        _ => return Err(VncError::InvalidImageData),
                    }
                    size
                };

                let mut pixels = Vec::with_capacity(pixel_count * bpp);
                match (is_rle, palette_size) {
                    (false, 0) => {
                        // True Color pixels
                        for _ in 0..pixel_count {
                            copy_true_color(input, &mut pixels, alpha_at_first, compressed_bpp, bpp)
                                .await?
                        }
                    }
                    (false, 1) => {
                        // Color fill
                        let mut color = Vec::with_capacity(bpp);
                        copy_true_color(input, &mut color, alpha_at_first, compressed_bpp, bpp)
                            .await?;
                        for _ in 0..pixel_count {
                            pixels.extend_from_slice(&color);
                        }
                    }
                    (false, 2..=16) => {
                        // Indexed pixels
                        let bits_per_index = match palette_size {
                            2 => 1,
                            3..=4 => 2,
                            5..=16 => 4,
                            _ => unreachable!(),
                        };
                        let mut encoded = input.read_u8().await?;
                        let mask = (1 << bits_per_index) - 1;

                        for y in 0..height {
                            let mut shift = 8 - bits_per_index;
                            for _ in 0..width {
                                if shift < 0 {
                                    shift = 8 - bits_per_index;
                                    encoded = input.read_u8().await?;
                                }
                                let idx = (encoded >> shift) & mask;

                                copy_indexed(&palette, &mut pixels, bpp, idx)?;
                                shift -= bits_per_index;
                            }
                            if shift < 8 - bits_per_index && y < height - 1 {
                                encoded = input.read_u8().await?;
                            }
                        }
                    }
                    (true, 0) => {
                        // True Color RLE
                        let mut count = 0;
                        let mut pixel = Vec::new();
                        while count < pixel_count {
                            pixel.clear();
                            copy_true_color(input, &mut pixel, alpha_at_first, compressed_bpp, bpp)
                                .await?;
                            let run_length = read_run_length(input, pixel_count - count).await?;
                            for _ in 0..run_length {
                                pixels.extend(&pixel)
                            }
                            count += run_length;
                        }
                    }
                    (true, 2..=127) => {
                        // Indexed RLE
                        let mut count = 0;
                        while count < pixel_count {
                            let control = input.read_u8().await?;
                            let longer_than_one = control & 0x80 > 0;
                            let index = control & 0x7f;
                            let run_length = if longer_than_one {
                                read_run_length(input, pixel_count - count).await?
                            } else {
                                1
                            };
                            for _ in 0..run_length {
                                copy_indexed(&palette, &mut pixels, bpp, index)?;
                            }
                            count += run_length;
                        }
                    }
                    (x, y) => {
                        error!("TLRE subencoding error {:?}", (x, y));
                        return Err(VncError::InvalidImageData);
                    }
                }
                output_func(VncEvent::RawImage(
                    Rect {
                        x: rect.x + x,
                        y: rect.y + y,
                        width,
                        height,
                    },
                    pixels,
                ))
                .await?;
                x += width;
            }
            y += height;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    async fn decode_tiles(rect: Rect, input: &mut &[u8]) -> Result<Vec<(Rect, Vec<u8>)>, VncError> {
        let output = RefCell::new(Vec::new());
        Decoder::new()
            .decode(&PixelFormat::bgra(), &rect, input, &|event| {
                if let VncEvent::RawImage(rect, pixels) = event {
                    output.borrow_mut().push((rect, pixels));
                } else {
                    panic!("unexpected TRLE event");
                }
                async { Ok(()) }
            })
            .await?;
        Ok(output.into_inner())
    }

    #[tokio::test]
    async fn standard_subencodings_have_no_length_prefix() {
        let rect = Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 1,
        };
        for (mut bytes, expected) in [
            (vec![0, 1, 2, 3, 4, 5, 6], vec![1, 2, 3, 255, 4, 5, 6, 255]),
            (vec![1, 1, 2, 3], [1, 2, 3, 255].repeat(2)),
            (
                vec![2, 1, 2, 3, 4, 5, 6, 0x40],
                vec![1, 2, 3, 255, 4, 5, 6, 255],
            ),
            (vec![128, 1, 2, 3, 1], [1, 2, 3, 255].repeat(2)),
            (
                vec![130, 1, 2, 3, 4, 5, 6, 0x80, 1],
                [1, 2, 3, 255].repeat(2),
            ),
        ] {
            bytes.push(0xa5);
            let mut input = bytes.as_slice();
            let output = decode_tiles(rect, &mut input).await.unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].1, expected);
            assert_eq!(input, &[0xa5]);
        }
    }

    #[tokio::test]
    async fn tiles_are_16_by_16_with_partial_edges() {
        let rect = Rect {
            x: 10,
            y: 20,
            width: 17,
            height: 17,
        };
        let bytes = [1, 1, 2, 3, 1, 4, 5, 6, 1, 7, 8, 9, 1, 10, 11, 12];
        let output = decode_tiles(rect, &mut bytes.as_slice()).await.unwrap();
        assert_eq!(output.len(), 4);
        for ((tile, pixels), (x, y, width, height, color)) in output.iter().zip([
            (10, 20, 16, 16, [1, 2, 3, 255]),
            (26, 20, 1, 16, [4, 5, 6, 255]),
            (10, 36, 16, 1, [7, 8, 9, 255]),
            (26, 36, 1, 1, [10, 11, 12, 255]),
        ]) {
            assert_eq!(
                (tile.x, tile.y, tile.width, tile.height),
                (x, y, width, height)
            );
            assert_eq!(
                *pixels,
                color.repeat(usize::from(width) * usize::from(height))
            );
        }
    }

    #[tokio::test]
    async fn reused_palettes_survive_raw_solid_and_plain_rle_tiles() {
        let rect = Rect {
            x: 0,
            y: 0,
            width: 65,
            height: 1,
        };
        for palette_tile in [
            vec![2, 1, 2, 3, 4, 5, 6, 0, 0],
            vec![130, 1, 2, 3, 4, 5, 6, 0x80, 15],
        ] {
            for reuse in [127, 129] {
                let mut bytes = palette_tile.clone();
                bytes.push(0);
                bytes.extend([4, 5, 6].repeat(16));
                bytes.extend([1, 4, 5, 6]);
                bytes.extend([128, 4, 5, 6, 15]);
                bytes.extend([reuse, 0]);
                let output = decode_tiles(rect, &mut bytes.as_slice()).await.unwrap();
                assert_eq!(output.len(), 5);
                assert_eq!(output[0].1, [1, 2, 3, 255].repeat(16));
                for (_, pixels) in &output[1..4] {
                    assert_eq!(*pixels, [4, 5, 6, 255].repeat(16));
                }
                assert_eq!(output[4].1, [1, 2, 3, 255]);
            }
        }
    }

    #[tokio::test]
    async fn invalid_subencodings_and_missing_reused_palettes_are_rejected() {
        let rect = Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 1,
        };
        for bytes in [
            vec![17],
            vec![126],
            vec![127],
            vec![129],
            vec![3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xc0],
            vec![130, 1, 2, 3, 4, 5, 6, 2],
            vec![128, 1, 2, 3, 2],
        ] {
            assert!(matches!(
                decode_tiles(rect, &mut bytes.as_slice()).await,
                Err(VncError::InvalidImageData)
            ));
        }
        let mut bytes = vec![145];
        bytes.extend([1, 2, 3].repeat(17));
        bytes.extend([0x80, 15, 127]);
        assert!(matches!(
            decode_tiles(Rect { width: 17, ..rect }, &mut bytes.as_slice()).await,
            Err(VncError::InvalidImageData)
        ));
    }

    #[tokio::test]
    async fn run_and_palette_indexes_are_bounded() {
        assert!(read_run_length(&mut &[255, 255][..], 1).await.is_err());
        assert_eq!(read_run_length(&mut &[255, 0][..], 256).await.unwrap(), 256);
        assert!(copy_indexed(&[1, 2, 3, 255], &mut Vec::new(), 4, 1).is_err());
    }
}
