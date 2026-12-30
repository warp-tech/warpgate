//! Cache sizes a client advertises when it decodes drawing orders.

/// The drawing order caches a client advertises in its capability sets, and therefore the cache
/// indices a server may use.
///
/// The order renderer of `ironrdp-session` sizes its caches with [`ClientCacheLimits::DEFAULT`],
/// so a client that renders drawing orders must advertise those values, and the renderer can then
/// reject any index outside what was advertised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientCacheLimits {
    /// Entries of each Revision 2 bitmap cache ([MS-RDPBCGR] 2.2.7.1.4.2).
    /// Cache `n` holds bitmaps of at most `256 << (2 * n)` pixels: the 16x16, 32x32 and 64x64 tile sizes of the
    /// default layout ([MS-RDPEGDI] 3.1.1.1.1 Bitmap Caches).
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
    /// [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi
    pub bitmap_cache_entries: [u16; 3],
    /// Entries of each of the ten glyph caches, and the largest glyph bitmap, in bytes, each holds
    /// ([MS-RDPBCGR] 2.2.7.1.8).
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
    pub glyph_caches: [(u16, u16); 10],
    /// Entries of the glyph fragment cache and the largest fragment in bytes.
    pub fragment_cache: (u16, u16),
    /// Entries of the brush cache, for monochrome and color brushes each.
    pub brush_cache_entries: u16,
    /// Size in kilobytes and entry count of the offscreen bitmap cache ([MS-RDPBCGR] 2.2.7.1.9).
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
    pub offscreen_cache: (u16, u16),
}

impl ClientCacheLimits {
    /// The limits IronRDP advertises.
    ///
    /// The glyph and fragment caches follow the default layout of [MS-RDPEGDI] 3.1.1.1.2, and the offscreen cache
    /// matches FreeRDP's default.
    /// The bitmap caches stop at three cells of at most 2048 entries, so full caches take about 35 MB at 32 bpp.
    ///
    /// [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi
    pub const DEFAULT: Self = Self {
        bitmap_cache_entries: [600, 600, 2048],
        glyph_caches: [
            (254, 4),
            (254, 4),
            (254, 8),
            (254, 8),
            (254, 16),
            (254, 32),
            (254, 64),
            (254, 128),
            (254, 256),
            (64, 256),
        ],
        fragment_cache: (256, 256),
        brush_cache_entries: 64,
        offscreen_cache: (7680, 2000),
    };

    /// The width and height, in pixels, of the Save Bitmap ([MS-RDPEGDI] 3.2.1.2 Save Bitmap: "a 480-by-480-pixel
    /// bitmap").
    ///
    /// [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi
    pub const SAVE_BITMAP_SIZE: u16 = 480;

    /// The `desktopSaveXGranularity` of the Order Capability Set ([MS-RDPBCGR] 2.2.7.1.3).
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
    pub const SAVE_BITMAP_X_GRANULARITY: u16 = 1;

    /// The `desktopSaveYGranularity` of the Order Capability Set ([MS-RDPBCGR] 2.2.7.1.3): the height of the strips a
    /// SaveBitmap order stores its rectangle in ([MS-RDPEGDI] 2.2.2.2.1.1.2.12 SaveBitmap).
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
    /// [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi
    pub const SAVE_BITMAP_Y_GRANULARITY: u16 = 20;

    /// The `desktopSaveSize` of the Order Capability Set ([MS-RDPBCGR] 2.2.7.1.3): the pixels of the Save Bitmap, which
    /// "is ignored by the client and assumed to be 230400 bytes (480 * 480)".
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr
    pub const DESKTOP_SAVE_SIZE: u32 = 480 * 480;

    /// The largest bitmap, in pixels, bitmap cache `cache_id` holds: its tile size ([MS-RDPEGDI] 3.1.1.1.1 Bitmap
    /// Caches).
    ///
    /// [MS-RDPEGDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegdi
    pub fn bitmap_cache_cell_pixels(cache_id: u8) -> usize {
        256 << (2 * usize::from(cache_id.min(4)))
    }
}
