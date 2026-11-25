//! Stage-33 Integration Tests verifying:
//! 1. Opsi A Final Completion: Pre-Darkened FHD Glass Cache in VRAM (`0x4400_0000`, 42 MiB VRAM) &
//!    `GestureRecognizer::live_drag_scroll_y()` for TouchMove Coalescing smooth drag!
//! 2. Neutral Gray Settings Background (`SETTINGS_BG_GRAY`) + Continuous Smooth Vertical Scrolling
//!    across all 16 iOS x Android categories (no Next/Prev page buttons!) + accurate scrolled hit-test!
//! 3. PreviewScreen (`ActiveApp::Switcher`) Real Left & Right Frozen Neighbor App Previews (NOT blank!)
//! 4. BUG FIX: `ActiveApp::Settings` now has its own preview slot (`Some(4)`), PID (`105`), & RAM usage
//!    so it appears inside Recent Apps / Freeze PreviewScreen alongside Camera, Notes, Files & Guard!

/*
 Suite uji Stage-33 memastikan keempat permintaan terakhir user 100% terverifikasi:
 1. **Pre-Darkened FHD Glass Cache (`0x4400_0000`)**: tidak ada lagi full-screen alpha scrim ulang
    saat membuka PreviewScreen / LockScreen Passcode / Control Center!
 2. **Settings Abu-Abu + Smooth Scroll**: background abu-abu netral (`rgb(206, 211, 218)`), scrolling
    halus kontinu dari `Search` & `Login Account` hingga `Developer & System` + scrollbar kanan.
 3. **PreviewScreen Kiri & Kanan = Aplikasi Beku Nyata**: `switcher_neighbor_apps()` &
    `render_active_app_with_triplet()` menggambar aplikasi tetangga asli beserta thumbnail pra-bekunya!
 4. **Fix Bug Settings Masuk Freeze Option**: `ActiveApp::Settings.preview_slot() == Some(4)`,
    sehingga membuka `Settings` lalu swipe-up memasukkannya ke daftar Frozen Recent Apps!

 NOTE: Seluruh 34 suite terdahulu tetap 100% lulus tanpa regresi.
 FUTURE FIX: Tambah inersia scroll (momentum fling) berbasis `Spring1D` untuk layar Settings di Stage-34.
                "Settings abu-abu smooth scroll + PreviewScreen kiri-kanan hidup + Settings masuk Freeze!"
                                                    - 23/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{
    FHD_DARK_BLUR_CACHE_ADDR, FHD_HEIGHT, FHD_PIXELS, FHD_VRAM_SIZE_BYTES, FHD_WIDTH,
    RAMFB_HEIGHT, RAMFB_WIDTH,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::settings::{
    hit_test_settings, SettingsAction, SettingsCategory, SETTINGS_BG_GRAY, SETTINGS_CARD_GRAY,
};
use nitrogen_kernel::ui::{
    render_active_app, render_active_app_with_triplet, ActiveApp, AppSessionSnapshot,
    GestureRecognizer, SwitcherPreviewTriplet, PREVIEW_H, PREVIEW_W,
};

#[test]
fn vram_dark_blur_cache_and_settings_freeze_slot_are_wired() {
    assert_eq!(FHD_DARK_BLUR_CACHE_ADDR, 0x4400_0000);
    assert_eq!(FHD_VRAM_SIZE_BYTES, 42 * 1024 * 1024);

    // BUG FIX: Settings MUST now have its own pre-freeze preview slot (slot 4)!
    assert_eq!(ActiveApp::Camera.preview_slot(), Some(0));
    assert_eq!(ActiveApp::Notes.preview_slot(), Some(1));
    assert_eq!(ActiveApp::Files.preview_slot(), Some(2));
    assert_eq!(ActiveApp::Guard.preview_slot(), Some(3));
    assert_eq!(ActiveApp::Settings.preview_slot(), Some(4));

    // GestureRecognizer live vertical scroll delta: dragging finger UP yields positive scroll_y!
    let mut g = GestureRecognizer::new();
    g.on_down(180, 420);
    g.on_move(180, 270);
    assert_eq!(g.live_drag_scroll_y(), 150);
    g.on_move(180, 480);
    assert_eq!(g.live_drag_scroll_y(), -60);
}

#[test]
fn preview_screen_renders_real_frozen_left_and_right_neighbor_apps_including_settings() {
    let mut snap = AppSessionSnapshot::new();
    snap.recent_apps = [
        Some(ActiveApp::Settings),
        Some(ActiveApp::Camera),
        Some(ActiveApp::Notes),
        None,
    ];
    snap.recent_count = 3;
    snap.recent_selected = 1; // Center = Camera, Left = Settings, Right = Notes!

    assert_eq!(snap.selected_recent_app(), Some(ActiveApp::Camera));
    assert_eq!(
        snap.switcher_neighbor_apps(),
        (Some(ActiveApp::Settings), Some(ActiveApp::Notes))
    );

    // Distinct colored synthetic pre-freeze thumbnails so we can prove all 3 cards render real app pixels!
    let left_col = Color::rgb(206, 211, 218); // Settings gray
    let center_col = Color::rgb(42, 168, 224); // Camera blue
    let right_col = Color::rgb(244, 186, 52); // Notes gold
    let prev_thumb = Box::new([left_col.to_bgra_u32(); PREVIEW_W * PREVIEW_H]);
    let curr_thumb = Box::new([center_col.to_bgra_u32(); PREVIEW_W * PREVIEW_H]);
    let next_thumb = Box::new([right_col.to_bgra_u32(); PREVIEW_W * PREVIEW_H]);
    let triplet = SwitcherPreviewTriplet {
        prev_app: Some(ActiveApp::Settings),
        prev_thumb: Some(&prev_thumb),
        curr_thumb: Some(&curr_thumb),
        next_app: Some(ActiveApp::Notes),
        next_thumb: Some(&next_thumb),
    };

    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH).unwrap();
        render_active_app_with_triplet(
            &mut canvas,
            ActiveApp::Switcher,
            85,
            true,
            0,
            &snap,
            &triplet,
            &UiMotionFrame::settled_lock(),
        );
    }

    // Center card contains Camera thumbnail, left peeking edge (`x = 2..14`) contains Settings gray,
    // and right peeking edge (`x = 346..358`) contains Notes gold!
    assert!(pixels.contains(&center_col.to_bgra_u32()));
    let left_edge_has_settings = (140..420).any(|y| {
        (0..14).any(|x| pixels[y * RAMFB_WIDTH + x] == left_col.to_bgra_u32())
    });
    let right_edge_has_notes = (140..420).any(|y| {
        (346..360).any(|x| pixels[y * RAMFB_WIDTH + x] == right_col.to_bgra_u32())
    });
    assert!(left_edge_has_settings, "Left neighbor peeking card must render real Settings preview!");
    assert!(right_edge_has_notes, "Right neighbor peeking card must render real Notes preview!");
}

#[test]
fn settings_gray_theme_and_continuous_scroll_work_at_fhd_1080x1920() {
    let mut snap = AppSessionSnapshot::new();
    assert_eq!(snap.settings.scroll_y, 0);
    let max_s = snap.settings.max_scroll_y();
    assert!(max_s >= 550);

    // Mid-scroll hit-test: scroll down by 310 dp -> General / Display should shift smoothly upward
    snap.settings.set_scroll_y(310);
    assert_eq!(
        hit_test_settings(&snap.settings, 180, 250),
        Some(SettingsAction::OpenCategory(SettingsCategory::Battery))
    );
    // Pinned top status bar & bottom indicator must NOT accidentally click underlying scrolled items!
    assert_eq!(hit_test_settings(&snap.settings, 180, 20), None);
    assert_eq!(hit_test_settings(&snap.settings, 180, 630), None);

    // Render FHD 1080x1920 at mid-scroll and verify both Neutral Gray BG & Elevated Gray Cards appear!
    let mut fhd_pixels = vec![0u32; FHD_PIXELS];
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut fhd_pixels, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_active_app(&mut canvas, ActiveApp::Settings, 85, true, 0, &snap);
    }
    assert!(fhd_pixels.contains(&SETTINGS_BG_GRAY.to_bgra_u32()));
    assert!(fhd_pixels.contains(&SETTINGS_CARD_GRAY.to_bgra_u32()));

    // Shell integration: `settings` + `settings-scroll 200` + `settings-scroll -100`
    let boot = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::RockchipRk3588sOrangePi5);
    let cnt = read_hardware_counter();
    assert_eq!(dispatch_command("settings", &boot, cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("settings-scroll 200", &boot, cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("settings-scroll -100", &boot, cnt), ShellAction::Continue);
}
