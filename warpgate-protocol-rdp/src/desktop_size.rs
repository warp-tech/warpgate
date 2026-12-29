use tracing::warn;
pub use warpgate_core::MAX_DESKTOP_DIM;
use warpgate_desktop_ui::DEFAULT_SIZE;

pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
pub const MIN_DESKTOP_DIM: u16 = 200; // MS-RDPBCGR limit

/// Bound an untrusted desktop size. The width is even because the Display Control layout
/// PDU rejects odd widths. The viewer and the target must start at the same size, or the
/// target's first frame resizes the viewer
pub fn bound_desktop_size(width: u16, height: u16) -> (u16, u16) {
    // Both limits are even. Rounding down stays in range
    let width = width.clamp(MIN_DESKTOP_DIM, MAX_DESKTOP_DIM) & !1;
    let height = height.clamp(MIN_DESKTOP_DIM, MAX_DESKTOP_DIM);
    if usize::from(width) * usize::from(height) * 4 > MAX_FRAME_BYTES {
        warn!(
            width,
            height, "viewer requested a desktop too large to frame; using the default"
        );
        return DEFAULT_SIZE;
    }
    (width, height)
}
