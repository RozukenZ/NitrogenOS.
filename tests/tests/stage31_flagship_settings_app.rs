//! Stage-31 Integration Tests verifying the Complete Flagship iOS x Android Liquid Glass Settings App
//! (`ActiveApp::Settings`): 16 categories across 3 scrollable pages, Search & Mic bar, Login Account
//! card, inline Airplane Mode switch, live Wi-Fi SSID, interactive sub-pages, & FHD 1080x1920 render!

/*
 Suite uji Stage-31 memverifikasi seluruh komponen layar Settings baru sesuai referensi mockup user:
 1. **Layout Mockup Halaman 1**:
    - Pill `Icon` atas + Search Bar (Icon Search + Icon Mic + `Search`) + Kartu `Login Account`
      (avatar lingkaran besar) + tepat 6 baris awal (`Airplane Mode` dgn switch inline, `Wi-Fi` dgn
      `"Nama Wifi"`, `Bluetooth`, `Cellular`, `Personal Hotspot`, `Battery`).
 2. **Kelengkapan 16 Kategori iOS x Android (3 Halaman)**:
    - Halaman 1 (6): Airplane Mode, Wi-Fi, Bluetooth, Cellular, Personal Hotspot, Battery.
    - Halaman 2 (6): Notifications, Sounds & Haptics, Display & Brightness, Wallpaper & Style,
      Home Screen, General.
    - Halaman 3 (4): Privacy & Security, Face ID & Passcode, Apps & Background, Developer & System.
 3. **Pencarian Live (`set_search_query`)**, **Hit-Test Akurat**, **Render Native FHD `1080x1920`**,
    dan perintah shell **`settings`** + **`settings-search <kata>`**!

 NOTE: Seluruh 32 suite lama tetap 100% lulus tanpa regresi (`ActiveApp::Perms` tetap utuh!).
 FUTURE FIX: Hubungkan menu `Sounds & Haptics` langsung ke driver `VirtIO-Sound` di Stage-32!
                "Settings lengkap 16 kategori ala iOS x Android Liquid Glass!"
                                                    - 23/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{FHD_HEIGHT, FHD_PIXELS, FHD_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::settings::{
    hit_test_settings, SettingsAction, SettingsAppState, SettingsCategory, SettingsSubPage,
    SETTINGS_ACCENT_BLUE, SETTINGS_BG_GRAY, SETTINGS_ITEM_COUNT, SETTINGS_TEXT_DARK,
};
use nitrogen_kernel::ui::{render_active_app, ActiveApp, AppSessionSnapshot};

#[test]
fn settings_app_contains_all_16_ios_and_android_categories_and_filters_live() {
    let mut st = SettingsAppState::default_state();
    assert_eq!(SETTINGS_ITEM_COUNT, 16);
    assert_eq!(st.wifi_ssid(), "Nitrogen-5G");

    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // assert_eq!(SETTINGS_ROWS_PER_PAGE, 6);
     // assert_eq!(SETTINGS_TOTAL_PAGES, 3);
     // let (p0, pg0, total_p) = st.visible_page_categories();
     // st.scroll_page = 1; ... st.scroll_page = 2; ...
     // KENAPA DIGANTI DI STAGE-33:
     // Settings kini memakai **Continuous Vertical Scrolling** (`scroll_y` + `filtered_categories()`)
     // tanpa pagination Next/Prev Page sehingga seluruh 16 kategori berurutan mulus!
     */
    let (all, total) = st.filtered_categories();
    assert_eq!(total, 16);
    // Top 6 rows MUST match the exact 6 rows from the user's mockup!
    assert_eq!(all[0], Some(SettingsCategory::AirplaneMode));
    assert_eq!(all[1], Some(SettingsCategory::Wifi));
    assert_eq!(all[2], Some(SettingsCategory::Bluetooth));
    assert_eq!(all[3], Some(SettingsCategory::Cellular));
    assert_eq!(all[4], Some(SettingsCategory::PersonalHotspot));
    assert_eq!(all[5], Some(SettingsCategory::Battery));
    // Rows 6..11: Experience, Display, Sound, Wallpaper, Home Screen & General
    assert_eq!(all[6], Some(SettingsCategory::Notifications));
    assert_eq!(all[7], Some(SettingsCategory::SoundsAndHaptics));
    assert_eq!(all[8], Some(SettingsCategory::DisplayAndBrightness));
    assert_eq!(all[9], Some(SettingsCategory::WallpaperAndStyle));
    assert_eq!(all[10], Some(SettingsCategory::HomeScreenAndGroups));
    assert_eq!(all[11], Some(SettingsCategory::General));
    // Rows 12..15: Privacy, Passcode, Apps/Background, Developer & System
    assert_eq!(all[12], Some(SettingsCategory::PrivacyAndSecurity));
    assert_eq!(all[13], Some(SettingsCategory::FaceIdAndPasscode));
    assert_eq!(all[14], Some(SettingsCategory::AppsAndBackground));
    assert_eq!(all[15], Some(SettingsCategory::DeveloperAndSystem));

    // Continuous smooth vertical scroll bounds check
    assert!(st.max_scroll_y() > 500);
    st.scroll_by(300);
    assert_eq!(st.scroll_y, 300);
    st.scroll_by(5000);
    assert_eq!(st.scroll_y, st.max_scroll_y());
    st.scroll_by(-5000);
    assert_eq!(st.scroll_y, 0);

    // Live case-insensitive search filtering
    st.set_search_query("display");
    let (res, cnt) = st.filtered_categories();
    assert_eq!(cnt, 1);
    assert_eq!(res[0], Some(SettingsCategory::DisplayAndBrightness));

    st.set_search_query("sec");
    let (res2, cnt2) = st.filtered_categories();
    assert_eq!(cnt2, 1);
    assert_eq!(res2[0], Some(SettingsCategory::PrivacyAndSecurity));

    st.clear_search();
    assert_eq!(st.filtered_categories().1, 16);
}

#[test]
fn settings_hit_tests_match_mockup_geometry_and_subpage_navigation() {
    let mut st = SettingsAppState::default_state();

    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // assert_eq!(hit_test_settings(&st, 38, 68), Some(SettingsAction::ToggleSearchCycle));
     // assert_eq!(hit_test_settings(&st, 220, 68), Some(SettingsAction::ToggleSearchCycle));
     // KENAPA DIGANTI DI STAGE-34:
     // Search Settings kini mode ketik bebas (`FocusSearch` + Touch QWERTY Keyboard + keyboard fisik)!
     */
    assert_eq!(hit_test_settings(&st, 38, 68), Some(SettingsAction::FocusSearch));
    assert_eq!(hit_test_settings(&st, 82, 68), Some(SettingsAction::ToggleMic));
    assert_eq!(hit_test_settings(&st, 220, 68), Some(SettingsAction::FocusSearch));

    // Login Account card
    assert_eq!(hit_test_settings(&st, 180, 155), Some(SettingsAction::OpenAccount));

    // Row 0: Airplane Mode (right switch toggles inline; left opens sub-page!)
    assert_eq!(hit_test_settings(&st, 305, 248), Some(SettingsAction::ToggleAirplaneInline));
    assert_eq!(
        hit_test_settings(&st, 140, 248),
        Some(SettingsAction::OpenCategory(SettingsCategory::AirplaneMode))
    );
    // Rows 1..5 visible at scroll_y = 0
    assert_eq!(
        hit_test_settings(&st, 180, 310),
        Some(SettingsAction::OpenCategory(SettingsCategory::Wifi))
    );
    assert_eq!(
        hit_test_settings(&st, 180, 372),
        Some(SettingsAction::OpenCategory(SettingsCategory::Bluetooth))
    );
    assert_eq!(
        hit_test_settings(&st, 180, 434),
        Some(SettingsAction::OpenCategory(SettingsCategory::Cellular))
    );
    assert_eq!(
        hit_test_settings(&st, 180, 496),
        Some(SettingsAction::OpenCategory(SettingsCategory::PersonalHotspot))
    );
    assert_eq!(
        hit_test_settings(&st, 180, 558),
        Some(SettingsAction::OpenCategory(SettingsCategory::Battery))
    );

    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // assert_eq!(hit_test_settings(&st, 310, 602), Some(SettingsAction::NextPage));
     // assert_eq!(hit_test_settings(&st, 50, 602), Some(SettingsAction::PrevPage));
     // KENAPA DIGANTI DI STAGE-33:
     // Di `scroll_y = 0`, area `y = 602` adalah baris ke-7 (`Notifications`) yang mengintip,
     // dan scrolling ke bawah membawa seluruh kategori ke layar!
     */
    assert_eq!(
        hit_test_settings(&st, 180, 602),
        Some(SettingsAction::OpenCategory(SettingsCategory::Notifications))
    );

    // Scrolling all the way down makes DeveloperAndSystem tappable!
    st.set_scroll_y(st.max_scroll_y());
    assert_eq!(
        hit_test_settings(&st, 180, 570),
        Some(SettingsAction::OpenCategory(SettingsCategory::DeveloperAndSystem))
    );

    // Sub-page back pill & interactive rows
    st.page = SettingsSubPage::Category(SettingsCategory::General);
    assert_eq!(hit_test_settings(&st, 60, 64), Some(SettingsAction::BackToRoot));
    assert_eq!(hit_test_settings(&st, 180, 140), Some(SettingsAction::SubPageRow(0)));
    assert_eq!(hit_test_settings(&st, 180, 225), Some(SettingsAction::SubPageRow(1)));
}

#[test]
fn settings_renders_cleanly_at_both_360x640_and_native_fhd_1080x1920_plus_shell_cmds() {
    let mut snap = AppSessionSnapshot::new();
    let mut lo_pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];

    // 1. Render Root (top, middle & bottom scroll positions!), Account, and sample sub-pages at 360x640
    for scroll_pos in [0i32, 260, 608] {
        snap.settings.page = SettingsSubPage::Root;
        snap.settings.set_scroll_y(scroll_pos);
        let mut canvas =
            FramebufferCanvas::from_slice(&mut lo_pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH).unwrap();
        render_active_app(&mut canvas, ActiveApp::Settings, 85, true, 0, &snap);
        assert!(lo_pixels.contains(&SETTINGS_BG_GRAY.to_bgra_u32()));
        assert!(lo_pixels.contains(&SETTINGS_TEXT_DARK.to_bgra_u32()));
    }

    for sub in [
        SettingsSubPage::Account,
        SettingsSubPage::Category(SettingsCategory::DisplayAndBrightness),
        SettingsSubPage::Category(SettingsCategory::General),
        SettingsSubPage::Category(SettingsCategory::PrivacyAndSecurity),
    ] {
        snap.settings.page = sub;
        let mut canvas =
            FramebufferCanvas::from_slice(&mut lo_pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH).unwrap();
        render_active_app(&mut canvas, ActiveApp::Settings, 85, true, 0, &snap);
        assert!(lo_pixels.contains(&SETTINGS_ACCENT_BLUE.to_bgra_u32()));
    }

    // 2. Render native FHD `1080x1920` (`dpi_scale == 3`) with clean Neutral Gray Theme!
    snap.settings.page = SettingsSubPage::Root;
    snap.settings.set_scroll_y(0);
    let mut fhd_pixels = vec![0u32; FHD_PIXELS];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd_pixels, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH)
            .unwrap();
        assert_eq!(canvas.dpi_scale(), 3);
        render_active_app(&mut canvas, ActiveApp::Settings, 85, true, 0, &snap);
    }
    assert!(fhd_pixels.contains(&SETTINGS_BG_GRAY.to_bgra_u32()));
    assert!(fhd_pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));

    // 3. Verify `settings`, `settings-search`, & `settings-scroll` shell commands dispatch cleanly
    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("settings", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(
        dispatch_command("settings-search display", &boot_info, boot_cnt),
        ShellAction::Continue
    );
    assert_eq!(
        dispatch_command("settings-scroll 180", &boot_info, boot_cnt),
        ShellAction::Continue
    );
}
