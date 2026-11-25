//! Stage-44 Integration Tests:
//! 1. Dedicated 12 MiB HD App Snapshot VRAM Pool (`0x47C0_0000`, `540x960` = 40x sharper than `90x144`!)
//!    + 2x2 box-average anti-aliased downsampler (`downsample_fhd_to_hd_preview`).
//! 2. Full-bleed rounded bilinear blitter (`blit_preview_rounded_bilinear`) fills 100% of the rounded
//!    PreviewScreen bubble edge-to-edge while preserving smooth curved corners & anti-aliased gradients!

use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{
    downsample_fhd_to_hd_preview, FHD_APP_SNAPSHOT_BASE, FHD_APP_SNAPSHOT_SIZE_BYTES,
    FHD_APP_SNAPSHOT_STRIDE_BYTES, FHD_SPAN_META_BASE, FHD_SPAN_META_SIZE_BYTES, HD_PREVIEW_H,
    HD_PREVIEW_W, MAX_PREVIEW_SLOTS,
};
use nitrogen_kernel::ui::{blit_preview_rounded_bilinear, PreviewSurface};

#[test]
fn hd_app_snapshot_vram_pool_and_2x2_box_average_downsampler_are_exact() {
    assert_eq!(HD_PREVIEW_W, 540);
    assert_eq!(HD_PREVIEW_H, 960);
    assert_eq!(
        FHD_APP_SNAPSHOT_BASE,
        FHD_SPAN_META_BASE + FHD_SPAN_META_SIZE_BYTES
    );
    assert_eq!(FHD_APP_SNAPSHOT_BASE % (2 * 1024 * 1024), 0);
    assert_eq!(
        FHD_APP_SNAPSHOT_SIZE_BYTES,
        MAX_PREVIEW_SLOTS * FHD_APP_SNAPSHOT_STRIDE_BYTES
    );

    // Verify 2x2 box-average anti-aliased downsampling on a 4x4 -> 2x2 checkerboard!
    let black = Color::rgb(0, 0, 0).to_bgra_u32();
    let white = Color::rgb(200, 120, 40).to_bgra_u32();
    let src = [
        white, black, white, white,
        black, white, white, white,
        black, black, black, white,
        black, black, white, white,
    ];
    let mut dst = [0u32; 4];
    downsample_fhd_to_hd_preview(&src, 4, 4, &mut dst, 2, 2);

    // Top-left 2x2 has 2 white + 2 black -> exact average (100, 60, 20)!
    assert_eq!(dst[0], Color::rgb(100, 60, 20).to_bgra_u32());
    // Top-right 2x2 has 4 white -> exact (200, 120, 40)!
    assert_eq!(dst[1], white);
    // Bottom-left 2x2 has 4 black -> exact (0, 0, 0)!
    assert_eq!(dst[2], black);
    // Bottom-right 2x2 has 3 white + 1 black -> exact (150, 90, 30)!
    assert_eq!(dst[3], Color::rgb(150, 90, 30).to_bgra_u32());
}

#[test]
fn full_bleed_rounded_bilinear_preview_blitter_clips_corners_and_smoothly_interpolates() {
    // Source 2x2 gradient: left column = (0, 0, 0), right column = (200, 100, 50)
    let src = [
        Color::rgb(0, 0, 0).to_bgra_u32(),
        Color::rgb(200, 100, 50).to_bgra_u32(),
        Color::rgb(0, 0, 0).to_bgra_u32(),
        Color::rgb(200, 100, 50).to_bgra_u32(),
    ];
    let surf = PreviewSurface {
        pixels: &src,
        width: 2,
        height: 2,
    };
    let w = 40usize;
    let h = 40usize;
    let sentinel = 0x0012_3456u32;
    let mut fb = vec![sentinel; w * h];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, w, h, w).unwrap();
        blit_preview_rounded_bilinear(&mut canvas, 4, 4, 32, 32, 10, surf);
    }

    // 1. Extreme top-left corner `(4, 4)` of the 32x32 card MUST remain masked out (rounded bubble!)
    assert_eq!(fb[4 * w + 4], sentinel, "Rounded corner outside radius must stay untouched!");
    // 2. Center interior `(20, 20)` MUST be smoothly interpolated (~midway between 0 and 200 -> ~100, NOT jagged 0 or 200!)
    let mid_px = fb[20 * w + 20];
    assert_eq!((mid_px >> 24) as u8, 0xFF);
    let mid_r = ((mid_px >> 16) & 0xFF) as u8;
    assert!(
        (80..=120).contains(&mid_r),
        "Bilinear midpoint red channel must be smooth ~100 (got {})!",
        mid_r
    );
    // 3. Edge-to-edge fill: left center `(4, 20)` and right center `(35, 20)` are filled right up to the bubble edge!
    assert_eq!((fb[20 * w + 4] >> 24) as u8, 0xFF);
    assert_eq!((fb[20 * w + 35] >> 24) as u8, 0xFF);
}
