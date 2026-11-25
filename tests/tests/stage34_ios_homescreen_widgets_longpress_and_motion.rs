//! Stage-34 Integration Tests verifying:
//! 1. Modern iOS 26 Liquid Glass Home Screen (Frameless Status Bar + Dynamic Island + Battery % next
//!    to Battery Icon + Liquid Glass Clock Widget + Floating iOS Apps directly on wallpaper!).
//! 2. 3-Tab Swipe Navigation (`[ Far-Left Widgets List (2) ] <-> [ Main Home (0) ] <-> [ Tab 2 (1) ]`)
//!    + Movable Apps across Tabs (`move_app_to_tab` & `move-app <1-8> <1|2>`).
//! 3. Long-Press Haptic Context Pop-Up right beside any App Icon (`App Info`, `Move to Tab`, `Uninstall`
//!    with System Core protection on Settings!).
//! 4. Real User-Typed Settings Search (Touch QWERTY Keyboard + live character push/pop, NO hardcoded cycle!).
//! 5. Smooth Swipe-Up Animations for Exiting Apps, Summoning PreviewScreen, & Exiting PreviewScreen!

/*
 Suite uji Stage-34 memverifikasi seluruh pembaruan modern iOS 26 Liquid Glass:
 - HomeScreen modern bebas kotak pembungkus kaku + Clock Widget + persentase baterai di sebelah baterai.
 - Geser mentok kiri membuka daftar Widgets (Clock, Weather, Calendar, Orange Pi 5 Battery, AI Guard).
 - Pindah aplikasi antar tab & Long-Press Pop-Up kecil tepat di samping ikon (`App Info`, `Move`, `Uninstall`).
 - Search Settings ketik bebas lewat Touch QWERTY Keyboard maupun keyboard fisik.
 - Animasi halus Swipe-Up keluar aplikasi, memanggil PreviewScreen, & keluar PreviewScreen!

 NOTE: Seluruh 35 suite lama tetap 100% lulus tanpa regresi.
 FUTURE FIX: Tambah drag-and-drop ikon langsung lintas tepi layar saat mode goyang (jiggle mode) di Stage-35.
                "iOS 26 Liquid Glass Home + Widgets Kiri + Long-Press + Animasi Swipe-Up!"
                                                    - 23/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{FHD_HEIGHT, FHD_PIXELS, FHD_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::settings::{
    hit_test_settings, SettingsAction, SettingsAppState, SettingsCategory,
};
use nitrogen_kernel::ui::{
    hit_test_home_icon_for_state, hit_test_launcher_with_apps, home_context_menu_rect,
    render_active_app_with_motion, render_app_exit_transition_frame, render_mobile_launcher_full,
    ActiveApp, AppSessionSnapshot, HomeAppsState, LauncherHitAction, SystemQuickState,
    HOME_PAGE_MAIN, HOME_PAGE_TAB2, HOME_PAGE_WIDGETS, PREVIEW_H, PREVIEW_W,
};

#[test]
fn ios_home_three_tabs_far_left_widgets_and_movable_apps_work() {
    let mut apps = HomeAppsState::default_groups();
    assert_eq!(apps.page, HOME_PAGE_MAIN);

    // Swipe right from Main Home -> reaches Far-Left Widgets List!
    assert!(apps.swipe_horizontal(-1));
    assert_eq!(apps.page, HOME_PAGE_WIDGETS);
    // Swiping right again stays clamped at Far-Left Widgets List
    assert!(!apps.swipe_horizontal(-1));
    assert_eq!(apps.page, HOME_PAGE_WIDGETS);

    // Swipe left -> returns to Main Home, swipe left again -> Tab 2!
    assert!(apps.swipe_horizontal(1));
    assert_eq!(apps.page, HOME_PAGE_MAIN);
    assert!(apps.swipe_horizontal(1));
    assert_eq!(apps.page, HOME_PAGE_TAB2);

    // Move Camera (slot 0) from Tab 1 to Tab 2!
    assert!(apps.move_app_to_tab(0, 1));
    assert_eq!(apps.app_tab[0], 1);
    // Camera is now hit-testable at the top of Tab 2 (`page == 1`)!
    assert_eq!(hit_test_home_icon_for_state(60, 110, &apps), Some(0));
    assert_eq!(
        hit_test_launcher_with_apps(60, 110, false, &apps),
        Some(LauncherHitAction::LaunchIndieCamEl0)
    );
    // And no longer occupies slot 0 on Main Home (`page == 0`)!
    apps.page = HOME_PAGE_MAIN;
    assert_eq!(hit_test_home_icon_for_state(60, 330, &apps), None);

    // Shell `move-app` command dispatches cleanly
    let boot = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::RockchipRk3588sOrangePi5);
    assert_eq!(
        dispatch_command("move-app 2 2", &boot, read_hardware_counter()),
        ShellAction::Continue
    );
}

#[test]
fn long_press_context_popup_opens_beside_icon_and_handles_info_move_and_uninstall() {
    let mut apps = HomeAppsState::default_groups();
    // Simulate long-press on Camera (slot 0, left column -> pop-up appears to its RIGHT!)
    apps.context_menu_app = Some(0);
    let (mx, my, mw, mh) = home_context_menu_rect(&apps, 0);
    assert!(mx >= 90, "Left-column icon pop-up should sit to the right of the icon");
    assert_eq!((mw, mh), (166, 114));

    // Hit-test the 3 rows of the small context pop-up
    assert_eq!(
        hit_test_launcher_with_apps((mx + 40) as u16, (my + 16) as u16, false, &apps),
        Some(LauncherHitAction::ContextAppInfo(0))
    );
    assert_eq!(
        hit_test_launcher_with_apps((mx + 40) as u16, (my + 54) as u16, false, &apps),
        Some(LauncherHitAction::ContextMoveApp(0))
    );
    assert_eq!(
        hit_test_launcher_with_apps((mx + 40) as u16, (my + 92) as u16, false, &apps),
        Some(LauncherHitAction::ContextUninstallApp(0))
    );
    // Tapping outside dismisses the pop-up cleanly
    assert_eq!(
        hit_test_launcher_with_apps(20, 100, false, &apps),
        Some(LauncherHitAction::DismissHomeOverlay)
    );

    // Uninstall works on removable apps (Camera slot 0) but protects System Core Settings (slot 7)!
    assert!(apps.uninstall_app(0));
    assert!(!apps.app_installed[0]);
    assert!(!apps.uninstall_app(7), "Settings System Core must remain protected");
    assert!(apps.app_installed[7]);

    // Render all 3 Home views + Context Menu + App Info modal at FHD 1080x1920 cleanly!
    let mut fhd = vec![0u32; FHD_PIXELS];
    let quick = SystemQuickState::default_nominal();
    for pg in [HOME_PAGE_WIDGETS, HOME_PAGE_MAIN, HOME_PAGE_TAB2] {
        apps.page = pg;
        apps.context_menu_app = if pg == HOME_PAGE_MAIN { Some(1) } else { None };
        apps.app_info_modal = if pg == HOME_PAGE_TAB2 { Some(7) } else { None };
        let mut canvas = FramebufferCanvas::from_slice(&mut fhd, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_mobile_launcher_full(
            &mut canvas,
            true,
            8192,
            180_000,
            &quick,
            &UiMotionFrame::settled_home(),
            &apps,
            1,
        );
    }
    assert!(fhd.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
}

#[test]
fn settings_search_supports_free_user_typing_with_touch_qwerty_keyboard() {
    let mut st = SettingsAppState::default_state();
    assert!(!st.search_focused);
    assert_eq!(st.search_str(), "");

    // Tapping Search focuses typing mode (NOT hardcoded cycle!)
    assert_eq!(hit_test_settings(&st, 180, 68), Some(SettingsAction::FocusSearch));
    st.search_focused = true;

    // On-screen Touch QWERTY Keyboard keys emit real ASCII characters!
    assert_eq!(hit_test_settings(&st, 22, 456), Some(SettingsAction::TypeSearchChar(b'q')));
    assert_eq!(hit_test_settings(&st, 300, 545), Some(SettingsAction::BackspaceSearch));
    assert_eq!(hit_test_settings(&st, 300, 590), Some(SettingsAction::DismissKeyboard));

    // Type "bat" character-by-character -> filters live to Battery!
    st.push_search_char(b'b');
    st.push_search_char(b'a');
    st.push_search_char(b't');
    assert_eq!(st.search_str(), "bat");
    let (cats, cnt) = st.filtered_categories();
    assert_eq!(cnt, 1);
    assert_eq!(cats[0], Some(SettingsCategory::Battery));

    // Backspace deletes last char cleanly
    st.pop_search_char();
    assert_eq!(st.search_str(), "ba");
    st.clear_search();
    assert_eq!(st.filtered_categories().1, 16);
}

#[test]
fn swipe_up_exit_app_and_switcher_entrance_exit_animations_render_cleanly() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let thumb = Box::new([Color::rgb(206, 211, 218).to_bgra_u32(); PREVIEW_W * PREVIEW_H]);

    // 1. Exiting an app via swipe-up (`0 -> 240 px`) smoothly shrinks & lifts card over wallpaper
    for p in [0i32, 90, 180, 240] {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH).unwrap();
        render_app_exit_transition_frame(&mut canvas, ActiveApp::Settings, Some(&thumb), p);
    }
    assert!(pixels.contains(&Color::rgb(206, 211, 218).to_bgra_u32()));

    // 2. Summoning & exiting PreviewScreen via `switcher_scale_y` & `app_swipe_up_px`
    let mut snap = AppSessionSnapshot::new();
    snap.recent_apps = [Some(ActiveApp::Settings), Some(ActiveApp::Camera), None, None];
    snap.recent_count = 2;
    snap.recent_selected = 0;

    for (scale_y, lift_y) in [(180, 0), (650, 0), (1000, 0), (500, 110)] {
        let mf = UiMotionFrame {
            switcher_scale_y: scale_y,
            app_swipe_up_px: lift_y,
            ..UiMotionFrame::settled_lock()
        };
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH).unwrap();
        render_active_app_with_motion(&mut canvas, ActiveApp::Switcher, 85, true, 0, &snap, Some(&thumb), &mf);
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
}
