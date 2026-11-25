//! Stage-70 Verification & FHD `1080×1920` Stress Benchmark:
//! **Nitrogen Aura 2.0 — iOS Crystal Liquid Glass Overhaul + Modern Optical-AA Variable Font +
//! Floating Crystal-Wrapped Vector Icons + Dedicated App Library Dock & Live Search Bar + Drag-to-Group**!

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::font_atlas_generated::{
    FONT_CLOCK_200, FONT_LG_68, FONT_MD_46, FONT_SM_28,
};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{FHD_HEIGHT, FHD_PIXELS, FHD_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::vector_icons::draw_n7_native_vector_icon_i32;
use nitrogen_kernel::ui::{
    hit_test_launcher_with_apps, render_home_page_foreground_only, render_mobile_launcher_full,
    ActiveApp, AppSessionSnapshot, HomeAppsState, LauncherHitAction, SystemQuickState,
    HOME_PAGE_MAIN, HOME_PAGE_TAB2, HOME_PAGE_WIDGETS,
};
use std::time::Instant;

#[test]
fn stage70_modern_variable_font_atlases_packed_cleanly() {
    // Confirm all 4 modern variable optical-AA font atlases are non-empty & cover ASCII + digits
    assert!(FONT_SM_28.glyphs.len() >= 95 && FONT_SM_28.alpha_data.len() > 15_000);
    assert!(FONT_MD_46.glyphs.len() >= 95 && FONT_MD_46.alpha_data.len() > 40_000);
    assert!(FONT_LG_68.glyphs.len() >= 68 && FONT_LG_68.alpha_data.len() > 60_000);
    assert!(FONT_CLOCK_200.glyphs.len() >= 11 && FONT_CLOCK_200.alpha_data.len() > 80_000);
}

#[test]
fn stage70_crystal_search_bar_live_filter_and_drag_to_group_dock() {
    let mut apps = HomeAppsState::default_groups();
    apps.page = HOME_PAGE_TAB2;

    // 1. Tapping Crystal Search Bar (`y = 46..82 dp`) focuses App Library Search!
    assert_eq!(
        hit_test_launcher_with_apps(160, 62, false, &apps),
        Some(LauncherHitAction::FocusAppSearch)
    );

    // 2. Typing "calc" filters across all 14 OS & Native N7 `.app` apps and finds Calculator!
    apps.search_focused = true;
    for &b in b"calc" {
        assert!(apps.push_search_char(b));
    }
    let (results, cnt) = apps.search_results();
    assert_eq!(cnt, 1);
    assert_eq!(results[0].unwrap().label, "Calculator");
    assert_eq!(
        results[0].unwrap().action,
        LauncherHitAction::OpenNativeDotApp(ActiveApp::Calculator)
    );

    // Tapping result slot 0 launches Calculator directly!
    assert_eq!(
        hit_test_launcher_with_apps(68, 140, false, &apps),
        Some(LauncherHitAction::OpenNativeDotApp(ActiveApp::Calculator))
    );

    // Tapping Clear `×` button (`x >= 304, y = 62`) triggers ClearAppSearch!
    assert_eq!(
        hit_test_launcher_with_apps(324, 62, false, &apps),
        Some(LauncherHitAction::ClearAppSearch)
    );
    apps.clear_search();
    assert!(!apps.search_focused);
    assert_eq!(apps.search_len, 0);

    // 3. Searching "wea" finds Weather.app; "cam" finds Camera!
    for &b in b"wea" {
        apps.push_search_char(b);
    }
    let (r_wea, c_wea) = apps.search_results();
    assert_eq!(c_wea, 1);
    assert_eq!(r_wea[0].unwrap().label, "Weather");
    apps.clear_search();

    // 4. Interactive Drag-to-Group: dropping Music (slot 4) onto Security Group Panel (group 2)
    assert_eq!(HomeAppsState::hit_test_group_panel(90, 450), Some(2));
    assert!(apps.add_app_to_group(4, 2));
    assert_eq!(apps.groups[2].icons[0], nitrogen_kernel::ui::assets::AppIconAssetId::Music);

    // 5. CLI `home-search` & `group-app` dispatch cleanly!
    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("home-search calc", &boot, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("group-app 1 4", &boot, 0), ShellAction::Continue);
}

#[test]
fn stage70_crystal_liquid_glass_icons_and_fhd_1080x1920_stress_benchmark() {
    // 1. Verify all 6 pure-vector N7 Native `.app` icons render non-empty crisp crystal pixels
    let mut icon_fb = vec![0u32; 360 * 360];
    let n7_apps = [
        ActiveApp::Calculator,
        ActiveApp::Browser,
        ActiveApp::Clock,
        ActiveApp::Weather,
        ActiveApp::NotesPro,
        ActiveApp::AppManager,
    ];
    for (i, &app) in n7_apps.iter().enumerate() {
        let mut c = FramebufferCanvas::from_slice(&mut icon_fb, 360, 360, 360).unwrap();
        draw_n7_native_vector_icon_i32(&mut c, (20 + (i % 3) * 100) as i32, 20 + (i / 3) * 100, app, false);
    }
    let lit_icon_px = icon_fb.iter().filter(|&&p| p != 0).count();
    assert!(lit_icon_px > 12_000, "All 6 Crystal-Wrapped Vector Icons must render crisply!");

    // 2. REAL FHD `1080×1920` (@3x DPI) FULL-SCREEN CRYSTAL LIQUID GLASS STRESS BENCHMARK!
    let mut fhd_fb = vec![0u32; FHD_PIXELS];
    let mut fhd_blur = vec![0xFF14_1E34u32; FHD_PIXELS];
    // Give blur buffer realistic gradient variation
    for y in 0..FHD_HEIGHT {
        let g = ((y * 80) / FHD_HEIGHT) as u8;
        let px = Color::rgb(18 + g / 2, 28 + g, 64 + g).to_bgra_u32();
        let row = y * FHD_WIDTH;
        fhd_blur[row..row + FHD_WIDTH].fill(px);
    }

    let snap = AppSessionSnapshot::new();
    let quick = SystemQuickState::default_nominal();
    let motion = UiMotionFrame::settled_home();

    // A) FHD Main Home Screen (Floating Crystal-Wrapped Icons + Crystal Clock + Dock) — 20 frames
    let mut home_main = HomeAppsState::default_groups();
    home_main.page = HOME_PAGE_MAIN;
    let t_main = Instant::now();
    for _ in 0..20u32 {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_blur_backdrop(&fhd_blur);
        render_mobile_launcher_full(&mut canvas, true, 8192, 120_000, &quick, &motion, &home_main, 1);
    }
    let main_ms = t_main.elapsed().as_secs_f64() * 1000.0;

    // B) FHD App Library / Large Crystal Glass Panel Dock (Tab 2: Search Bar + 6 Vector Icons + 4 Glass Groups) — 20 frames
    let mut home_lib = HomeAppsState::default_groups();
    home_lib.page = HOME_PAGE_TAB2;
    let t_lib = Instant::now();
    for _ in 0..20u32 {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_blur_backdrop(&fhd_blur);
        render_mobile_launcher_full(&mut canvas, true, 8192, 120_000, &quick, &motion, &home_lib, 1);
    }
    let lib_ms = t_lib.elapsed().as_secs_f64() * 1000.0;

    // C) FHD Live App Search + Crystal Touch QWERTY Keyboard + Drag-to-Group Ghost — 10 frames
    home_lib.search_focused = true;
    for &b in b"ca" {
        home_lib.push_search_char(b);
    }
    let t_search = Instant::now();
    for _ in 0..10u32 {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_blur_backdrop(&fhd_blur);
        render_mobile_launcher_full(&mut canvas, true, 8192, 120_000, &quick, &motion, &home_lib, 0);
    }
    let search_ms = t_search.elapsed().as_secs_f64() * 1000.0;

    // C2) Real Dual-Layer Glass Mask Foreground Only (NO software wallpaper decode — actual ARM64 VRAM path!)
    home_lib.clear_search();
    let t_fg = Instant::now();
    for _ in 0..20u32 {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_glass_mask_mode(true);
        render_home_page_foreground_only(&mut canvas, HOME_PAGE_TAB2, 8192, 120_000, &quick, &home_lib);
    }
    let fg_ms = t_fg.elapsed().as_secs_f64() * 1000.0;

    // D) Live Search Filter Throughput (50,000 queries across all 14 apps!)
    home_lib.search_focused = true;
    for &b in b"ca" {
        home_lib.push_search_char(b);
    }
    let t_filt = Instant::now();
    let mut matched_sum = 0usize;
    for _ in 0..50_000u32 {
        let (_, c) = home_lib.search_results();
        matched_sum += c;
    }
    let filt_us = t_filt.elapsed().as_micros();
    assert!(matched_sum >= 100_000);

    // E) Verify Widgets page renders cleanly at FHD too
    home_lib.clear_search();
    home_lib.page = HOME_PAGE_WIDGETS;
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap()
            .with_blur_backdrop(&fhd_blur);
        render_mobile_launcher_full(&mut canvas, true, 8192, 120_000, &quick, &motion, &home_lib, 0);
    }
    let _ = snap;

    println!("=== STAGE-70 NITROGEN AURA 2.0 (FHD 1080x1920 CRYSTAL LIQUID GLASS) STRESS BENCHMARK ===");
    println!(
        "1. FHD 1080x1920 Main Home (Cold Full+SW Wallpaper)       : {:.2} ms/frame (20 frames = {:.1} ms)",
        main_ms / 20.0,
        main_ms
    );
    println!(
        "2. FHD 1080x1920 App Library (Cold Full+SW Wallpaper)     : {:.2} ms/frame (20 frames = {:.1} ms)",
        lib_ms / 20.0,
        lib_ms
    );
    println!(
        "3. FHD 1080x1920 Dual-Layer Glass Mask Foreground Only    : {:.2} ms/frame (20 frames = {:.1} ms)",
        fg_ms / 20.0,
        fg_ms
    );
    println!(
        "4. FHD 1080x1920 Live Search + Crystal Touch QWERTY       : {:.2} ms/frame (10 frames = {:.1} ms)",
        search_ms / 10.0,
        search_ms
    );
    println!(
        "5. App Library Live Filter (50,000 queries x 14 apps)     : {} us ({:.2} ns/query)",
        filt_us,
        (filt_us as f64 * 1000.0) / 50_000.0
    );
}
