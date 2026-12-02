//! Stage-42 Integration Tests (Option 1):
//! 1. True Dual-Layer Separation: Layer 0 Static Background stays 100% UNMOVED & UNCUT while
//!    Layer 1 Sparse Transparent Foreground (`alpha == 0xFF` icons/cards) glides smoothly at `(dx, dy)`!
//! 2. `extract_row_spans()` skips empty wallpaper rows (`count == 0`) & marks solid spans branchless!
//! 3. Pure foreground renderers (`render_home_page_foreground_only` & `render_switcher_single_card_foreground_only`)
//!    leave untouched wallpaper gaps transparent (`alpha == 0x00`) while painting crisp `0xFF` UI objects!

use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::ramfb::{
    composite_transparent_layer_xy, extract_row_spans, seed_transparent_from_bg, RowSpanEntry,
};
use nitrogen_kernel::sched::BgKeepAliveTag;
use nitrogen_kernel::ui::{
    render_home_page_foreground_only, render_switcher_single_card_foreground_only, ActiveApp,
    AppSessionSnapshot, HomeAppsState, SystemQuickState, HOME_PAGE_MAIN,
};

#[test]
fn dual_layer_compositor_keeps_background_100_percent_static_while_foreground_glides() {
    let w = 24usize;
    let h = 12usize;
    // Distinct gradient Layer 0 background (every pixel unique -> immediately catches any background cut!)
    let mut bg = vec![0u32; w * h];
    for y in 0..h {
        for x in 0..w {
            bg[y * w + x] = 0xFF00_0000 | ((y as u32) << 12) | ((x as u32) << 4);
        }
    }

    // Build Layer 1 transparent foreground: two opaque 4x3 "icons" on rows 3..6 at x=2..6 and x=10..14
    let mut fg = vec![0u32; w * h];
    seed_transparent_from_bg(&mut fg, &bg);
    for y in 3..6 {
        for x in 2..6 {
            fg[y * w + x] = 0xFFFF_1122;
        }
        for x in 10..14 {
            fg[y * w + x] = 0xFF33_EE44;
        }
    }

    let mut spans = vec![RowSpanEntry::empty(); h];
    extract_row_spans(&fg, w, h, &mut spans);
    // Rows 0..3 and 6..12 are 100% empty wallpaper -> skipped in O(1)!
    assert_eq!(spans[0].count, 0);
    assert_eq!(spans[7].count, 0);
    // Icon rows 3..6 have exactly 2 solid spans: [2..6] and [10..14]
    assert_eq!(spans[4].count, 2);
    assert_eq!(spans[4].start[0], 2);
    assert_eq!(spans[4].end[0], 6);
    assert_eq!(spans[4].start[1], 10);
    assert_eq!(spans[4].end[1], 14);
    assert_eq!(spans[4].solid_mask, 0b11);

    // Composite Layer 1 shifted right by +5 px over static Layer 0 background!
    let mut dst = bg.clone();
    composite_transparent_layer_xy(&mut dst, &fg, &spans, w, h, 0, h, 5, 0);

    // 1. Original icon slot x=2..6 now reveals UNMOVED static background `bg`!
    for y in 3..6 {
        for x in 2..6 {
            assert_eq!(dst[y * w + x], bg[y * w + x], "Background must stay 100% static & uncut!");
        }
        // 2. Shifted icon #1 sits crisply at x=7..11!
        for x in 7..11 {
            assert_eq!(dst[y * w + x], 0xFFFF_1122);
        }
        // 3. Gap between shifted icons (x=11..15) reveals UNMOVED static background `bg`!
        for x in 11..15 {
            assert_eq!(dst[y * w + x], bg[y * w + x], "Gap between icons must show static wallpaper!");
        }
        // 4. Shifted icon #2 sits crisply at x=15..19!
        for x in 15..19 {
            assert_eq!(dst[y * w + x], 0xFF33_EE44);
        }
    }
}

#[test]
fn pure_foreground_home_and_switcher_renderers_preserve_transparent_background_gaps() {
    let w = 360usize;
    let h = 640usize;
    let bg = vec![0xFF10_2030u32; w * h];
    let mut fg_home = vec![0u32; w * h];
    seed_transparent_from_bg(&mut fg_home, &bg);
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fg_home, w, h, w).unwrap();
        let quick = SystemQuickState::default_nominal();
        let apps = HomeAppsState::default_groups();
        render_home_page_foreground_only(&mut canvas, HOME_PAGE_MAIN, 8192, 60_000, &quick, &apps);
    }
    let opaque_home = fg_home.iter().filter(|&&p| (p & 0xFF00_0000) != 0).count();
    let transparent_home = fg_home.len() - opaque_home;
    // Both real foreground objects AND large transparent wallpaper gaps (> 40%) must exist!
    assert!(opaque_home > 20_000, "Home foreground must render Clock Widget & App Icons");
    assert!(
        transparent_home > (w * h * 40) / 100,
        "At least 40% of Home foreground layer must remain transparent wallpaper gaps!"
    );

    // Verify Switcher single-card foreground keeps outer margins transparent!
    let mut fg_sw = vec![0u32; w * h];
    seed_transparent_from_bg(&mut fg_sw, &bg);
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fg_sw, w, h, w).unwrap();
        let mut snap = AppSessionSnapshot::new();
        snap.recent_apps[0] = Some(ActiveApp::Music);
        snap.recent_bg_tags[0] = BgKeepAliveTag::AudioPlayback;
        snap.recent_count = 1;
        render_switcher_single_card_foreground_only(&mut canvas, &snap, None);
    }
    let opaque_sw = fg_sw.iter().filter(|&&p| (p & 0xFF00_0000) != 0).count();
    let transparent_sw = fg_sw.len() - opaque_sw;
    assert!(opaque_sw > 50_000, "Switcher single-card must draw center card & header");
    assert!(transparent_sw > 40_000, "Switcher single-card must leave outer margins transparent");
}
