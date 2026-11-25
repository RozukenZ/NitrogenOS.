use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::assets::{battery_fill_color_for_pct, packed_asset_summary};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::{
    hit_test_active_app, hit_test_launcher_with_apps, render_active_app_with_motion,
    render_mobile_launcher_full, ActiveApp, AppSessionSnapshot, GestureRecognizer, HomeAppsState,
    InAppAction, LauncherHitAction, SystemQuickState,
};

/*
 Suite Uji Integrasi Stage-29 (3 Custom User Mockups + 14 Real Packed PNG Assets + Smooth Carousel):
 Memastikan:
 1. Seluruh 14 aset PNG buatan user (`BubbleGalaxy.png`, `NitrogenOS.png`, `BatteryIcon.png`,
    `BatteryFillIcon.png`, & 10 ikon aplikasi!) berhasil dikemas dan dimuat oleh `ui::assets`.
 2. Aturan warna **Battery Fill** 100% sesuai spesifikasi user:
    - `100..=80%` -> Biru (`rgb(56, 189, 248)`)
    - `79..=40%`  -> Hijau (`Color::SAFE_EMERALD`)
    - `39..=20%`  -> Oranye (`rgb(249, 115, 22)`)
    - `19..=0%`   -> Merah (`Color::ALERT_CRITICAL_RED`)
 3. HomeScreen (Gambar 1): `ALL APPs here` mendukung swipe halaman (`All Apps` <-> `Groups`),
    pengubahan nama grup kustom (`rename-group 1 Kerja`), & buka/tutup grup!
 4. PreviewScreen (Gambar 2): geser horizontal halus `switcher_offset_x` + `Close All` pill.
 5. LockScreen (Gambar 3): jam raksasa + tombol pill `Clear All` kanan bawah!

 NOTE: Jalankan `.\scripts\run-qemu-aarch64.ps1` untuk melihat seluruh aset asli buatanmu langsung!
 FUTURE FIX: Tambah pemutaran audio `BootUpSounds.mp4` & `Keyboard1Sounds.mp4` via VirtIO-Sound.
                "3 desain mockup + 14 aset asli terverifikasi!"
                                                    - 23/11/2026: RozukenZ
 */

#[test]
fn battery_fill_colors_follow_exact_four_tier_user_specification() {
    let blue = Color::rgb(56, 189, 248);
    let green = Color::SAFE_EMERALD;
    let orange = Color::rgb(249, 115, 22);
    let red = Color::ALERT_CRITICAL_RED;

    assert_eq!(battery_fill_color_for_pct(100), blue);
    assert_eq!(battery_fill_color_for_pct(80), blue);
    assert_eq!(battery_fill_color_for_pct(79), green);
    assert_eq!(battery_fill_color_for_pct(40), green);
    assert_eq!(battery_fill_color_for_pct(39), orange);
    assert_eq!(battery_fill_color_for_pct(20), orange);
    assert_eq!(battery_fill_color_for_pct(19), red);
    assert_eq!(battery_fill_color_for_pct(0), red);
}

#[test]
fn all_fourteen_user_assets_are_packed_into_kernel_registry() {
    let (has_wp, has_emblem, has_battery_pair, icon_count) = packed_asset_summary();
    assert!(has_wp, "BubbleGalaxy.png wallpaper must be packed");
    assert!(has_emblem, "NitrogenOS.png boot logo must be packed");
    assert!(
        has_battery_pair,
        "BatteryIcon.png + BatteryFillIcon.png must both be packed"
    );
    assert!(
        icon_count >= 10,
        "at least 10 custom user app icons must be packed (found {})",
        icon_count
    );
}

#[test]
fn homescreen_groups_preview_carousel_slide_and_lockscreen_clear_all_work_cleanly() {
    // 1. Custom App Group renaming & Page 1 hit-testing inside `ALL APPs here`
    let mut apps = HomeAppsState::default_groups();
    apps.groups[0].set_name("Kerja");
    assert_eq!(apps.groups[0].as_str(), "Kerja");
    apps.page = 1;
    assert_eq!(
        hit_test_launcher_with_apps(90, 350, false, &apps),
        Some(LauncherHitAction::OpenAppGroup(0))
    );
    assert_eq!(
        hit_test_launcher_with_apps(180, 526, false, &apps),
        Some(LauncherHitAction::ToggleAppsPage)
    );
    apps.opened_group = Some(0);
    assert_eq!(
        hit_test_launcher_with_apps(60, 298, false, &apps),
        Some(LauncherHitAction::CloseAppGroup)
    );

    // 2. Render all 3 mockup screens with live horizontal slide & custom assets without panic
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        let mf = UiMotionFrame {
            home_apps_offset_x: -48,
            ..UiMotionFrame::settled_home()
        };
        render_mobile_launcher_full(
            &mut canvas,
            true,
            512,
            120_000,
            &SystemQuickState::default_nominal(),
            &mf,
            &apps,
            2,
        );
    }

    // PreviewScreen (Gambar 2) smooth horizontal slide (`switcher_offset_x = -120` & `+120`)
    let mut rec = GestureRecognizer::new();
    rec.on_down(240, 250);
    rec.on_move(120, 252);
    assert_eq!(rec.live_drag_x(), -120);

    let snap = AppSessionSnapshot {
        recent_apps: [Some(ActiveApp::Camera), Some(ActiveApp::Notes), None, None],
        recent_count: 2,
        recent_selected: 0,
        ram_used_mib: 52,
        ram_total_mib: 512,
        ..AppSessionSnapshot::new()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        let mf = UiMotionFrame {
            switcher_offset_x: -120,
            ..UiMotionFrame::settled_lock()
        };
        render_active_app_with_motion(
            &mut canvas,
            ActiveApp::Switcher,
            85,
            true,
            120_000,
            &snap,
            None,
            &mf,
        );
    }

    // LockScreen (Gambar 3) bottom-right `Clear All` pill hitbox
    assert_eq!(
        hit_test_active_app(ActiveApp::LockScreen, 290, 546),
        Some(InAppAction::LockClearNotifs)
    );

    // `rename-group` shell command dispatches cleanly
    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(
        dispatch_command("rename-group 1 Kerja", &boot, 0),
        ShellAction::Continue
    );
}
