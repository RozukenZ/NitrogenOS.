//! Stage-13 integration tests verifying:
//! 1. Deterministic Freeze-on-Switch (`FrozenPreserved`, 0% CPU) & Zero-Restart Instant Resume
//! 2. Opt-in Micro-Quota Background Execution (2 CPU ticks, strict 4-frame RAM cap, zero foreground delay)
//! 3. Persistent Permission Sector (`"NPRM"`) round-tripping across reboots!

/*
 Test suite Stage-13 menguji jantung efisiensi HP ala iOS pada NitrogenOS:
 1. Begitu user pindah dari App A ke App B, App A (tanpa izin background) LANGSUNG dibekukan
    (`FrozenPreserved`, 0 CPU tick, tidak pernah di-dispatch scheduler!) tapi `TaskContext`
    (`instruction_pointer`, `saved_gprs[0] = 42`) tersimpan utuh + cache RAM berlebih dipotong.
 2. Begitu App A dibuka lagi -> langsung lanjut dari step 42 (`resumed_from_freeze = true`)
    TANPA restart/reset!
 3. App C yang diizinkan background hanya boleh berjalan dengan kuota super ketat (2 tick CPU,
    maks 4 frame RAM — percobaan alokasi frame ke-5 langsung ditolak `BackgroundRamCapExceeded`)
    dan selalu kalah prioritas dari foreground agar HP 0 delay!
 4. Izin `[ALLOW]` / `[DENY]` terenkode rapi di sektor 512B `"NPRM"` agar tahan reboot!

 NOTE: Diverifikasi juga secara live di QEMU ARM64 lewat perintah `demo-freeze` & `perms-reset`.
 FUTURE FIX: Tambah zRAM-lite compression untuk halaman `FrozenPreserved` berumur panjang.
                "Ngebut anti lemot!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::context::{TaskContext, AARCH64_USER_SPSR_EL0T};
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::mm::paging::VirtAddr;
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::sandbox::{SANDBOX_CODE_BASE, SANDBOX_STACK_BASE};
use nitrogen_kernel::sched::{
    SchedRamError, TaskScheduler, TaskState, DEFAULT_MAX_BG_FRAMES, MICRO_BG_CPU_BUDGET,
};
use nitrogen_kernel::security::permissions::{
    PermissionDecision, PermissionTable, ResourcePermission,
};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

#[test]
fn freeze_on_switch_halts_background_apps_and_resumes_exact_state_without_restart() {
    let mut sched = TaskScheduler::new();
    let app_a = ProcessId(10);
    let app_b = ProcessId(20);

    assert!(sched.spawn_task(app_a, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(app_b, BinaryOrigin::Sideloaded, false));

    // App A reaches state `step = 42` with 8 allocated frames (6 excess cache frames).
    let mut ctx_a = TaskContext::new_user_entry(
        VirtAddr::new(SANDBOX_CODE_BASE + 0x40),
        VirtAddr::new(SANDBOX_STACK_BASE + 0x1000),
        AARCH64_USER_SPSR_EL0T,
    )
    .unwrap();
    ctx_a.saved_gprs[0] = 42;
    assert!(sched.save_task_context(app_a, ctx_a));
    for _ in 0..8 {
        assert!(sched.account_task_frame_alloc(app_a).is_ok());
    }

    // User switches focus to App B -> App A MUST freeze immediately at 0% CPU & trim cache!
    let sw1 = sched.focus_foreground_task(app_b).expect("switch to B");
    assert_eq!(sw1.focused_pid, app_b);
    assert_eq!(sw1.newly_frozen_apps, 1);
    assert_eq!(sw1.trimmed_ram_frames, 6); // 8 -> 2 core preserved frames

    let frozen_a = sched.get_task(app_a).unwrap();
    assert_eq!(frozen_a.state, TaskState::FrozenPreserved);
    assert_eq!(frozen_a.ticks_remaining, 0);
    assert_eq!(frozen_a.allocated_frames, 2);

    // Frozen app NEVER receives CPU ticks or gets scheduled while in background!
    assert_eq!(sched.on_timer_tick(app_a), Some(TaskState::FrozenPreserved));
    assert_eq!(sched.schedule_next(|_| false), Some(app_b));

    // User re-opens App A -> INSTANT RESUME at exact PC & step=42 (NO restart/reset!)
    let sw2 = sched.focus_foreground_task(app_a).expect("resume A");
    assert!(sw2.resumed_from_freeze);
    let resumed_a = sched.get_task(app_a).unwrap();
    assert_eq!(resumed_a.state, TaskState::Running);
    assert_eq!(resumed_a.resume_count, 1);
    assert_eq!(resumed_a.saved_context.unwrap().saved_gprs[0], 42);
    assert_eq!(
        resumed_a.saved_context.unwrap().instruction_pointer,
        SANDBOX_CODE_BASE + 0x40
    );
    // Meanwhile App B is now frozen cleanly!
    assert_eq!(
        sched.get_task(app_b).unwrap().state,
        TaskState::FrozenPreserved
    );
}

#[test]
fn permitted_background_app_runs_under_strict_micro_cpu_and_ram_quota_with_zero_fg_delay() {
    let mut sched = TaskScheduler::new();
    let fg_app = ProcessId(100);
    let bg_music = ProcessId(200);

    assert!(sched.spawn_task(fg_app, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(bg_music, BinaryOrigin::VerifiedStore, true));

    // Explicitly grant background permission with strict 4-frame RAM ceiling.
    assert!(sched.grant_background_permission(bg_music, DEFAULT_MAX_BG_FRAMES));
    sched.get_task_mut(bg_music).unwrap().allocated_frames = 7;

    let report = sched.focus_foreground_task(fg_app).unwrap();
    assert_eq!(report.permitted_bg_apps_active, 1);
    assert_eq!(report.trimmed_ram_frames, 3); // 7 -> capped at 4 frames!

    let music = sched.get_task(bg_music).unwrap();
    assert_eq!(music.state, TaskState::Ready);
    assert_eq!(music.ticks_remaining, MICRO_BG_CPU_BUDGET); // Only 2 micro-ticks!
    assert_eq!(music.allocated_frames, DEFAULT_MAX_BG_FRAMES);

    // Attempting to allocate a 5th RAM frame in background MUST be rejected!
    assert_eq!(
        sched.account_task_frame_alloc(bg_music),
        Err(SchedRamError::BackgroundRamCapExceeded {
            current: DEFAULT_MAX_BG_FRAMES,
            cap: DEFAULT_MAX_BG_FRAMES,
        })
    );

    // Foreground app ALWAYS gets scheduled ahead of background app (zero delay!).
    assert_eq!(sched.schedule_next(|_| false), Some(fg_app));

    // Revoking background permission immediately freezes the app at 0% CPU!
    assert!(sched.revoke_background_permission(bg_music));
    assert_eq!(
        sched.get_task(bg_music).unwrap().state,
        TaskState::FrozenPreserved
    );
}

#[test]
fn persistent_permission_sector_survives_reboot_and_shell_demo_freeze_works() {
    let mut perms = PermissionTable::new();
    perms.record_user_decision(PackageId(1), ResourcePermission::CameraAndMic, true);
    perms.record_user_decision(PackageId(2), ResourcePermission::LocationGps, false);
    perms.record_user_decision(PackageId(3), ResourcePermission::NetworkBackground, true);

    let sector = perms.encode_to_sector();
    assert_eq!(&sector[0..4], b"NPRM");

    // Simulate full reboot into a fresh PermissionTable!
    let mut rebooted = PermissionTable::new();
    assert_eq!(rebooted.decode_from_sector(&sector), 3);
    assert_eq!(
        rebooted.check_access(PackageId(1), ResourcePermission::CameraAndMic, false),
        PermissionDecision::Allowed {
            fast_path_own_data: false
        }
    );
    assert_eq!(
        rebooted.check_access(PackageId(2), ResourcePermission::LocationGps, false),
        PermissionDecision::Denied
    );
    assert_eq!(
        rebooted.check_access(PackageId(3), ResourcePermission::NetworkBackground, false),
        PermissionDecision::Allowed {
            fast_path_own_data: false
        }
    );

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(
        dispatch_command("demo-freeze", &boot_info, boot_cnt),
        ShellAction::Continue
    );
}
