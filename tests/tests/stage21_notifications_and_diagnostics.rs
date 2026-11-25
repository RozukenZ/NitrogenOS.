//! Stage-21 integration tests verifying iOS-Style Top-Left Pull-Down Notification Center,
//! Live Hardware & Kernel Diagnostics (`ActiveApp::AboutDiagnostics`), and `notifs` / `about` commands!

/*
 Test suite Stage-21 memastikan penutup milestone `v1.0-RC1` berjalan mulus tanpa cacat:
 1. `GestureRecognizer`: geser turun dari pojok kiri atas (`start_x < 160, start_y <= 64`)
    memancarkan `SwipeDownNotifications`, terpisah tegas dari pojok kanan atas (`SwipeDownControlCenter`).
 2. `ActiveApp::NotificationCenter`: merender kartu notifikasi kernel & tombol `CLEAR ALL` / `ABOUT PHONE`.
 3. `ActiveApp::AboutDiagnostics`: merender ringkasan ARM64, GICv2 IRQ, 11-Worker Fabric, & EL1 Keystore.
 4. Perintah `notifs` & `about` di `NitrogenSH` lolos dispatch cleanly!

 NOTE: Di QEMU ARM64, geser turun dari pojok kiri atas (atau klik jam di kiri atas Home Screen)
       untuk membuka Notification Center, lalu ketuk `ABOUT PHONE` untuk melihat diagnostik live!
 FUTURE FIX: Fokus selanjutnya pindah ke lapisan kernel mendalam (per-PID TTBR0, ELF loader nyata dari
             disk, SMP multi-core PSCI, dan GPU compositor/font vektor)!
                "Stage-21 v1.0-RC1 lengkap & terverifikasi!"
                                                    - 21/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    hit_test_active_app, hit_test_launcher, render_active_app, ActiveApp, AppSessionSnapshot,
    GestureEvent, GestureRecognizer, InAppAction, LauncherHitAction, NotificationItem,
};

#[test]
fn top_left_pull_down_and_clock_tap_open_notification_center() {
    let mut rec = GestureRecognizer::new();
    rec.on_down(40, 14);
    rec.on_move(40, 96);
    assert_eq!(
        rec.on_up_with_context(false),
        Some(GestureEvent::SwipeDownNotifications)
    );

    assert_eq!(
        hit_test_launcher(40, 12, false),
        Some(LauncherHitAction::OpenNotifications)
    );
}

#[test]
fn notification_center_and_about_diagnostics_render_and_dispatch_cleanly() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let mut snap = AppSessionSnapshot {
        notif_count: 2,
        hw_irq_ticks: 4200,
        worker_total_jobs: 88,
        worker_ram_used_kib: 11,
        threats_halted: 3,
        ..AppSessionSnapshot::new()
    };
    snap.notifications[0] = NotificationItem {
        valid: true,
        category: "AI GUARD ALERT",
        message: "EL0 RANSOM",
        is_alert: true,
    };
    snap.notifications[1] = NotificationItem {
        valid: true,
        category: "WORKERS",
        message: "1A+4S+2G+4H FABRIC ARMED",
        is_alert: false,
    };

    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::NotificationCenter, 85, true, 120_000, &snap);
    }
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));
    assert!(pixels.contains(&Color::NITROGEN_ACCENT.to_bgra_u32()));

    assert_eq!(
        hit_test_active_app(ActiveApp::NotificationCenter, 80, 540),
        Some(InAppAction::PrimaryAction)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::NotificationCenter, 260, 540),
        Some(InAppAction::OpenAboutDiagnostics)
    );

    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::AboutDiagnostics, 85, true, 120_000, &snap);
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert_eq!(
        hit_test_active_app(ActiveApp::AboutDiagnostics, 180, 540),
        Some(InAppAction::PrimaryAction)
    );

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("notifs", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("about", &boot_info, boot_cnt), ShellAction::Continue);
}
