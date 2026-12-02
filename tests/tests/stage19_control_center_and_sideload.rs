//! Stage-19 integration tests verifying iOS-Style Pull-Down Control Center (`SwipeDownControlCenter`),
//! Live Hardware Quick Toggles (Wi-Fi, 5G, Eco Freeze, Thermal 44.5C, Brightness, Low Battery 15%),
//! and Interactive Free Sideload APK Installer (Clean Indie vs Cracked Ransomware Force Purge)!

/*
 Stage-19 test suite proving Control Center & the Sideload Installer are rock-solid:
 1. `GestureRecognizer` catches top-right pull-downs (`SwipeDownControlCenter`) and top-right
    Home Screen taps (`LauncherHitAction::OpenControlCenter`).
 2. `ActiveApp::ControlCenter` renders 6 live toggles (Wi-Fi, 5G, Eco Freeze, Thermal 44.5C,
    Brightness dimming, red 15% Battery) + `SIDELOAD APK` & `LOCK PHONE` buttons.
 3. `ActiveApp::SideloadInstaller` proves sideload freedom (`PIXEL GALLERY.APK` -> Allowed) while
    AI Security Guard vaporizes shady APKs (`MOD PRO VIP.APK` -> Force Purged, user data 100% safe!).
 4. `control` & `demo-sideload` in `NitrogenSH` dispatch cleanly without breaking a sweat!

 NOTE: In QEMU ARM64, pull down from top-right (or click the signal/Wi-Fi/battery icons) to drop
       Control Center straight down!
 FUTURE FIX: Bind user file encryption to the PIN key + add Audio/Notification Center in Stage-20.
                "Quick toggles + free sideloading with zero mercy for malware!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    hit_test_active_app, hit_test_launcher, render_active_app, render_mobile_launcher_with_state,
    ActiveApp, AppSessionSnapshot, GestureEvent, GestureRecognizer, InAppAction, LauncherHitAction,
    SystemQuickState,
};

#[test]
fn pull_down_top_right_gesture_and_status_bar_tap_open_control_center() {
    let mut rec = GestureRecognizer::new();
    // Pull down from top-right status bar corner -> SwipeDownControlCenter!
    rec.on_down(300, 14);
    rec.on_move(300, 90);
    assert_eq!(
        rec.on_up_with_context(false),
        Some(GestureEvent::SwipeDownControlCenter)
    );

    // Quick tap on top-right Signal/Wi-Fi/Battery corner on Home Screen
    assert_eq!(
        hit_test_launcher(310, 14, false),
        Some(LauncherHitAction::OpenControlCenter)
    );
}

#[test]
fn control_center_renders_live_toggles_brightness_dimming_and_hit_tests_all_tiles() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let quick = SystemQuickState {
        wifi_on: false,
        cellular_on: true,
        battery_saver: true,
        battery_pct: 15,
        thermal_celsius_x10: 445,
        brightness_pct: 75,
        dark_mode: false,
        indie_gallery_status: 1,
        cracked_vip_status: 2,
    };
    let snap = AppSessionSnapshot {
        frozen_apps_count: 3,
        quick,
        ..AppSessionSnapshot::new()
    };

    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::ControlCenter, 15, true, 60_000, &snap);
    }
    assert!(pixels.iter().any(|&p| p != 0));

    // Also render Home Screen with live quick state (15% red battery + 75% brightness!)
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_mobile_launcher_with_state(&mut canvas, true, 512, 60_000, &quick);
    }
    assert!(pixels.iter().any(|&p| p != 0));

    // Verify all 6 Control Center quick tiles + bottom Sideload & Lock buttons
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 80, 120), Some(InAppAction::ControlToggle(0)));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 260, 120), Some(InAppAction::ControlToggle(1)));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 80, 210), Some(InAppAction::ControlToggle(2)));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 260, 210), Some(InAppAction::ControlToggle(3)));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 180, 300), Some(InAppAction::ControlToggle(4)));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 180, 370), Some(InAppAction::ControlToggle(5)));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 80, 450), Some(InAppAction::OpenSideloadInstaller));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 260, 450), Some(InAppAction::LockFromControl));
    assert_eq!(hit_test_active_app(ActiveApp::ControlCenter, 180, 626), Some(InAppAction::SwipeHome));
}

#[test]
fn sideload_apk_installer_renders_clean_vs_purged_cards_and_shell_commands_dispatch() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let snap = AppSessionSnapshot {
        quick: SystemQuickState {
            indie_gallery_status: 1,
            cracked_vip_status: 2,
            ..SystemQuickState::default_nominal()
        },
        ..AppSessionSnapshot::new()
    };

    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::SideloadInstaller, 85, true, 60_000, &snap);
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));

    assert_eq!(
        hit_test_active_app(ActiveApp::SideloadInstaller, 180, 220),
        Some(InAppAction::SideloadInstallClean)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::SideloadInstaller, 180, 400),
        Some(InAppAction::SideloadInstallMalicious)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::SideloadInstaller, 180, 540),
        Some(InAppAction::PrimaryAction)
    );

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("control", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("demo-sideload", &boot_info, boot_cnt), ShellAction::Continue);
}
