//! Stage-16 integration tests verifying iOS Multitasking App Switcher Cards, Interactive
//! Permissions & BG Micro-Quota Control Center (`ActiveApp::Perms`), and Dual-Slot EL0 (`L2[2]` & `L2[3]`)!

/*
 Test suite Stage-16 memvalidasi 3 fitur flagship terbaru NitrogenOS:
 1. **iOS App Switcher (`ActiveApp::Switcher`)**: merender 4 kartu aplikasi lengkap dengan status
    `FROZEN 0%` vs `BG 2T/4F`, hit-test ketuk kartu -> `SwitchToApp` (Instant Resume), ketuk `[ X ]`
    -> `ForceCloseApp`, tombol `FREEZE ALL APPS NOW`, & pill bawah `SwipeHome`.
 2. **Interactive Permissions & BG Quota Center (`ActiveApp::Perms`)**: merender 4 baris toggle
    (`CAMERA & MIC`, `DOCS & FILES`, `CAM BG QUOTA`, `NOTES BG QUOTA`) + `RESET ALL PERMS`.
 3. **Dual-Slot EL0 Command (`demo-el0-dual`)**: verifikasi dispatch di `NitrogenSH` dan kontrak
    `grant_background_permission` / `revoke_background_permission` di `TaskScheduler`.

 NOTE: Eksekusi nyata biner EL0 di DUA slot MMU terpisah (`0x4040_0000` & `0x4060_0000`) dapat
       diuji langsung lewat `demo-el0-dual` di QEMU ARM64!
 FUTURE FIX: Tambah enkripsi kunci per-user + ARM64 SMP dual-core scheduler di Stage-17.
                "Multitasking visual + dual sandbox silikon!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch;
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::sched::{TaskScheduler, TaskState, DEFAULT_MAX_BG_FRAMES};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    hit_test_active_app, render_active_app, ActiveApp, AppSessionSnapshot, InAppAction,
};

#[test]
fn ios_app_switcher_renders_cards_and_hit_tests_resume_vs_force_close() {
    const W: usize = 360;
    const H: usize = 640;
    let mut pixels = vec![0u32; W * H];
    let snap = AppSessionSnapshot {
        camera_shots: 4,
        camera_resumes: 2,
        notes_saves: 3,
        notes_resumes: 1,
        cam_bg_permitted: true,
        notes_bg_permitted: false,
        recent_apps: [
            Some(ActiveApp::Camera),
            Some(ActiveApp::Notes),
            Some(ActiveApp::Files),
            Some(ActiveApp::Guard),
        ],
        recent_count: 4,
        recent_selected: 0,
        ram_used_mib: 86,
        ram_total_mib: 512,
        ..AppSessionSnapshot::new()
    };

    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
        render_active_app(&mut canvas, ActiveApp::Switcher, 85, true, 240_000, &snap);
    }
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));

    // Center preview card body -> ResumeSelectedRecent; red [x] chip -> CloseSelectedRecent
    assert_eq!(
        hit_test_active_app(ActiveApp::Switcher, 180, 240),
        Some(InAppAction::ResumeSelectedRecent)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Switcher, 296, 70),
        Some(InAppAction::CloseSelectedRecent)
    );

    // Left / right peeking cards slide carousel prev / next (Gambar 2!)
    assert_eq!(
        hit_test_active_app(ActiveApp::Switcher, 16, 240),
        Some(InAppAction::SwitcherPrev)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Switcher, 344, 240),
        Some(InAppAction::SwitcherNext)
    );

    // Bottom `CLOSE ALL` Liquid Glass Pill triggers PrimaryAction, gesture pill triggers SwipeHome
    assert_eq!(
        hit_test_active_app(ActiveApp::Switcher, 180, 580),
        Some(InAppAction::PrimaryAction)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Switcher, 180, 626),
        Some(InAppAction::SwipeHome)
    );
}

#[test]
fn interactive_perms_control_center_and_scheduler_bg_toggle_work_together() {
    const W: usize = 360;
    const H: usize = 640;
    let mut pixels = vec![0u32; W * H];
    let snap = AppSessionSnapshot {
        cam_perm_allowed: true,
        notes_perm_allowed: false,
        cam_bg_permitted: true,
        notes_bg_permitted: false,
        ..AppSessionSnapshot::new()
    };

    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
        render_active_app(&mut canvas, ActiveApp::Perms, 85, true, 240_000, &snap);
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));

    assert_eq!(hit_test_active_app(ActiveApp::Perms, 200, 130), Some(InAppAction::ToggleRow(0)));
    assert_eq!(hit_test_active_app(ActiveApp::Perms, 200, 220), Some(InAppAction::ToggleRow(1)));
    assert_eq!(hit_test_active_app(ActiveApp::Perms, 200, 320), Some(InAppAction::ToggleRow(2)));
    assert_eq!(hit_test_active_app(ActiveApp::Perms, 200, 410), Some(InAppAction::ToggleRow(3)));
    assert_eq!(hit_test_active_app(ActiveApp::Perms, 180, 540), Some(InAppAction::PrimaryAction));

    // Verify revoking background permission immediately freezes background app to 0% CPU!
    let mut sched = TaskScheduler::new();
    let home = ProcessId(1);
    let cam = ProcessId(101);
    assert!(sched.spawn_task(home, BinaryOrigin::SystemCore, false));
    assert!(sched.spawn_task(cam, BinaryOrigin::Sideloaded, false));
    assert!(sched.grant_background_permission(cam, DEFAULT_MAX_BG_FRAMES));
    let _ = sched.focus_foreground_task(home);
    assert_eq!(sched.get_task(cam).unwrap().state, TaskState::Ready);

    assert!(sched.revoke_background_permission(cam));
    let cam_tcb = sched.get_task(cam).unwrap();
    assert_eq!(cam_tcb.state, TaskState::FrozenPreserved);
    assert_eq!(cam_tcb.ticks_remaining, 0);
}

#[test]
fn stage16_dual_slot_el0_shell_command_dispatches_cleanly() {
    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();

    assert_eq!(arch::run_el0_dual_slot_demo(), None);
    assert_eq!(arch::run_el0_slot_b_demo(), None);
    assert_eq!(
        dispatch_command("demo-el0-dual", &boot_info, boot_cnt),
        ShellAction::Continue
    );
}
