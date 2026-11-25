//! Stage-20 integration tests verifying:
//! 1. Hierarchical 11-Worker Kernel Fabric (1 Big Admin + 4 Scheduling + 2 Guard + 4 Hidden Core/Thread/Mem/MMU)
//!    with strict ultra-low RAM (44 KiB ceiling, 11 KiB idle) and zero-CPU auto-parking!
//! 2. Authentic iOS-Style Files App (`On My Nitrogen` Browse root + Documents / Photos / Downloads / Containers)!

/*
 Test suite Stage-20 memastikan arsitektur worker baru & iOS Files berjalan presisi:
 1. `KernelWorkerFabric`:
    - Tepat 11 worker (`1 Admin + 4 Sched + 2 Guard + 4 Hidden Core`), 0 heap allocation!
    - `userspace_visible_slots()` hanya mengekspos 7 worker publik dan menyembunyikan 4 worker Core/Thread/Mem/MMU.
    - Total batas RAM maksimal seluruh fabric hanya `44 KiB` (`4 KiB/worker`), dan setelah
      `admin_supervise_cycle()` seluruh 11 worker diparkir ke `ParkedZeroCpu` (`11 KiB` total!).
    - Jalur `GUARD-0` untuk file own-data hanya memakan `1` unit komputasi & `1 KiB` RAM!
 2. iOS Files (`ActiveApp::Files`):
    - Merender `BrowseRoot` (4 folder khas iOS) dan setiap isi folder (`Documents`, `Photos`,
      `Downloads`, `AppContainers`) lengkap dengan hit-test folder & breadcrumb `< BROWSE`.
 3. Perintah `workers` & `demo-workers` di `NitrogenSH` lolos dispatch cleanly!

 NOTE: Di QEMU ARM64, buka ikon `FILES` untuk menjelajah folder khas iOS, dan ketik `demo-workers`
       di terminal untuk menginspeksi seluruh 11 worker (termasuk 4 hidden core worker) secara live!
 FUTURE FIX: Petakan 4 Hidden Core Worker langsung ke 4 core SMP ARM64 via PSCI `CPU_ON`.
                "1 Admin, 4 Sched, 2 Guard, 4 Hidden Core + iOS Files!"
                                                    - 21/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::sched::workers::{
    HiddenCoreJobKind, KernelWorkerFabric, SchedJobKind, WorkerPool, WorkerState,
    TOTAL_KERNEL_WORKERS, TOTAL_VISIBLE_WORKERS,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    hit_test_active_app, render_active_app, ActiveApp, AppSessionSnapshot, InAppAction, IosFolder,
};

#[test]
fn hierarchical_11_worker_fabric_enforces_topology_hidden_isolation_and_minimal_ram() {
    let mut fabric = KernelWorkerFabric::new();
    /*
     KODE LAMA STAGE-20 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // assert_eq!(fabric.total_worker_count(), 11);
     // assert_eq!(fabric.visible_worker_count(), 7); // 1 Big Admin + 4 Sched + 2 Guard
     // assert_eq!(fabric.total_ram_budget_kib(), 44); // 11 x 4 KiB
     // assert_eq!(fabric.total_ram_used_kib(), 11);   // 11 x 1 KiB idle
     //
     // KENAPA DIUBAH DI STAGE-30 (NITROGEN FABRIC V2):
     // Ditambah 2 Graphics Workers (`GFX-0..1`) + 3 Async I/O Workers (`IO-0..2`) agar layar
     // Full HD 1080x1920 & I/O disk/net tidak pernah bikin stutter -> total 16 Worker (64 KiB max / 16 KiB idle)!
     */
    assert_eq!(fabric.total_worker_count(), 16);
    assert_eq!(fabric.visible_worker_count(), 12); // 1 Big Admin + 4 Sched + 2 GFX + 3 IO + 2 Guard
    assert_eq!(fabric.hidden_worker_count(), 4); // 4 Hidden Core/Thread/Mem/MMU
    assert_eq!(fabric.total_ram_budget_kib(), 64); // Ultra-lean 4 KiB max per worker!
    assert_eq!(fabric.total_ram_used_kib(), 16); // Only 1 KiB idle per worker!

    // Userspace-visible list MUST NEVER expose the 4 hidden core workers!
    let visible = fabric.userspace_visible_slots();
    assert_eq!(visible.len(), TOTAL_VISIBLE_WORKERS);
    assert!(visible.iter().all(|w| !w.hidden_from_userspace));

    // All-slots kernel view contains exact 1 Admin + 4 Sched + 2 GFX + 3 IO + 2 Guard + 4 Hidden Core
    let all = fabric.all_slots();
    assert_eq!(all.len(), TOTAL_KERNEL_WORKERS);
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::AdminSupervisor).count(), 1);
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::SchedPool).count(), 4);
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::GraphicsPool).count(), 2);
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::AsyncIoPool).count(), 3);
    assert_eq!(all.iter().filter(|w| w.pool == WorkerPool::GuardPool).count(), 2);
    assert_eq!(
        all.iter()
            .filter(|w| w.pool == WorkerPool::HiddenCorePool && w.hidden_from_userspace)
            .count(),
        4
    );

    // Dispatch across all pools: own-data Guard-0 takes minimal 1 compute unit & 1 KiB RAM!
    let fg = fabric.dispatch_sched_job(SchedJobKind::ForegroundFocus);
    assert_eq!(fg.worker_id, 1);
    assert_eq!(fg.hidden_worker_chained, Some(12)); // Chained CORE-0 SMP-DISPATCH

    let frz = fabric.dispatch_sched_job(SchedJobKind::FreezeOrResume);
    assert_eq!(frz.worker_id, 2);
    assert_eq!(frz.hidden_worker_chained, Some(13)); // Chained CORE-1 THREAD-CTX

    let bg = fabric.dispatch_sched_job(SchedJobKind::BackgroundMicroQuota);
    assert_eq!(bg.worker_id, 3);
    assert_eq!(bg.hidden_worker_chained, Some(14)); // Chained CORE-2 MEM-ALLOC

    let ui = fabric.dispatch_sched_job(SchedJobKind::UiGestureIo);
    assert_eq!(ui.worker_id, 4);

    let g_fast = fabric.dispatch_guard_job(true, false);
    assert_eq!(g_fast.worker_id, 10); // GUARD-0 FAST-PERM
    assert_eq!(g_fast.compute_units, 1);
    assert_eq!(g_fast.ram_used_kib, 1);

    let g_alert = fabric.dispatch_guard_job(false, true);
    assert_eq!(g_alert.worker_id, 11); // GUARD-1 AI-CONTAIN
    assert_eq!(g_alert.hidden_worker_chained, Some(15)); // Chained CORE-3 MMU-TLB

    let _ = fabric.dispatch_hidden_core_job(HiddenCoreJobKind::MemoryFrameAllocReclaim);

    // Big Admin supervision sweep parks ALL 16 workers back to ParkedZeroCpu (0% CPU, 16 KiB RAM)!
    let report = fabric.admin_supervise_cycle();
    assert_eq!(report.admin_cycles, 1);
    assert_eq!(report.workers_parked_zero_cpu, 16);
    assert_eq!(report.total_ram_used_kib, 16);
    assert!(fabric
        .all_slots()
        .iter()
        .all(|w| w.state == WorkerState::ParkedZeroCpu && w.ram_used_kib <= w.ram_budget_kib));
}

#[test]
fn ios_files_app_renders_browse_root_and_all_four_folders_with_breadcrumb_navigation() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];

    for folder in [
        IosFolder::BrowseRoot,
        IosFolder::Documents,
        IosFolder::Photos,
        IosFolder::Downloads,
        IosFolder::AppContainers,
    ] {
        let snap = AppSessionSnapshot {
            files_folder: folder,
            files_rollbacks: 2,
            worker_total_jobs: 14,
            worker_ram_used_kib: 11,
            ..AppSessionSnapshot::new()
        };
        {
            let mut canvas =
                FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                    .unwrap();
            render_active_app(&mut canvas, ActiveApp::Files, 85, true, 60_000, &snap);
        }
        assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
        assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));
    }

    // Verify all 4 iOS folder hit zones + `< BROWSE` back pill + bottom CoW button
    assert_eq!(
        hit_test_active_app(ActiveApp::Files, 180, 140),
        Some(InAppAction::OpenIosFolder(IosFolder::Documents))
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Files, 180, 215),
        Some(InAppAction::OpenIosFolder(IosFolder::Photos))
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Files, 180, 290),
        Some(InAppAction::OpenIosFolder(IosFolder::Downloads))
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Files, 180, 365),
        Some(InAppAction::OpenIosFolder(IosFolder::AppContainers))
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Files, 70, 96),
        Some(InAppAction::FilesBackToBrowse)
    );
    assert_eq!(
        hit_test_active_app(ActiveApp::Files, 180, 540),
        Some(InAppAction::PrimaryAction)
    );

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("workers", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("demo-workers", &boot_info, boot_cnt), ShellAction::Continue);
}
