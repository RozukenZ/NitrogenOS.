//! Stage-1 runtime integration tests covering the bitmap physical frame allocator,
//! iOS-style budgeted scheduler, and inline syscall AI Security Guard enforcement.

use nitrogen_kernel::mm::frame_allocator::{BitmapFrameAllocator, FrameAllocError, PhysFrame};
use nitrogen_kernel::mm::{MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};
use nitrogen_kernel::sched::{
    TaskScheduler, TaskState, DEFAULT_BACKGROUND_BUDGET, DEFAULT_FOREGROUND_BUDGET,
};
use nitrogen_kernel::security::ai_engine::BootstrapNeuralPolicy;
use nitrogen_kernel::security::policy::{
    BinaryOrigin, ProcessId, ProtectedPathClass, SecurityPolicyConfig, ThreatClass,
};
use nitrogen_kernel::security::AiSecurityGuard;
use nitrogen_kernel::syscall::{
    dispatch_syscall, execute_pending_purges, PurgeReport, SyscallError, SyscallOutcome,
    SyscallRequest,
};

#[test]
fn bitmap_frame_allocator_works_on_aarch64_high_base_and_guards_reserved_memory() {
    let mut allocator = BitmapFrameAllocator::new();
    let regions = [
        MemoryRegion {
            base: PhysAddr::new(0x4000_0000),
            length: 16 * PAGE_SIZE,
            kind: MemoryKind::Usable,
        },
        // Overlap first 4 frames with the kernel image — must be carved out!
        MemoryRegion {
            base: PhysAddr::new(0x4000_0000),
            length: 4 * PAGE_SIZE,
            kind: MemoryKind::KernelImage,
        },
    ];

    allocator.init_from_regions(&regions);
    assert_eq!(allocator.total_managed_frames(), 12);
    assert_eq!(allocator.free_frames(), 12);

    let first = allocator.allocate_frame().expect("first frame");
    assert_eq!(first.start_address().as_u64(), 0x4000_0000 + 4 * PAGE_SIZE);
    assert_eq!(allocator.allocated_frames(), 1);
    assert_eq!(allocator.free_frames(), 11);

    // Free and verify double-free is rejected.
    assert_eq!(allocator.deallocate_frame(first), Ok(()));
    assert_eq!(
        allocator.deallocate_frame(first),
        Err(FrameAllocError::AlreadyFree)
    );
    assert_eq!(
        allocator.deallocate_frame(PhysFrame::from_number(0)),
        Err(FrameAllocError::ReservedNullFrame)
    );
}

#[test]
fn scheduler_prioritizes_foreground_and_throttles_runaway_background_tasks() {
    let mut sched = TaskScheduler::new();
    let fg_pid = ProcessId(10);
    let bg_pid = ProcessId(20);

    assert!(sched.spawn_task(bg_pid, BinaryOrigin::VerifiedStore, true));
    assert!(sched.spawn_task(fg_pid, BinaryOrigin::Sideloaded, false));

    // Foreground task is always dispatched first despite background task spawning earlier.
    assert_eq!(sched.schedule_next(|_| false), Some(fg_pid));

    // Exhaust the tight background CPU budget (iOS-style efficiency).
    for _ in 0..DEFAULT_BACKGROUND_BUDGET {
        sched.on_timer_tick(bg_pid);
    }
    assert_eq!(
        sched.get_task(bg_pid).unwrap().state,
        TaskState::BackgroundThrottled
    );

    // Foreground task replenishes its budget across full slices and stays responsive.
    for _ in 0..DEFAULT_FOREGROUND_BUDGET {
        sched.on_timer_tick(fg_pid);
    }
    assert_eq!(sched.get_task(fg_pid).unwrap().state, TaskState::Ready);
}

#[test]
fn end_to_end_syscall_gate_allows_sideload_and_halts_purges_ransomware_crack() {
    let mut sched = TaskScheduler::new();
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let clean_sideload = ProcessId(201);
    let cracked_ransomware = ProcessId(666);

    assert!(sched.spawn_task(clean_sideload, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(cracked_ransomware, BinaryOrigin::Sideloaded, false));

    // 1. Benign sideloaded app writes inside its private app storage freely.
    let ok = dispatch_syscall(
        &mut sched,
        &mut guard,
        clean_sideload,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::AppPrivateData,
            batch_files_modified: 1,
            window_ms: 500,
            high_entropy_ratio_pct: 15,
        },
    );
    assert_eq!(ok, Ok(SyscallOutcome::Allowed));

    // 2. Cracked app unleashes a high-entropy ransomware burst -> blocked BEFORE disk write!
    let blocked = dispatch_syscall(
        &mut sched,
        &mut guard,
        cracked_ransomware,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::UserPhotosAndDocs,
            batch_files_modified: 60,
            window_ms: 900,
            high_entropy_ratio_pct: 94,
        },
    );
    assert!(matches!(
        blocked,
        Err(SyscallError::BlockedAndHalted {
            classification: ThreatClass::Ransomware,
            ..
        })
    ));

    // 3. Malicious PID is immediately frozen in scheduler and rejected on any follow-up syscall.
    assert_eq!(
        sched.get_task(cracked_ransomware).unwrap().state,
        TaskState::HaltedBySecurity
    );
    assert_eq!(
        dispatch_syscall(&mut sched, &mut guard, cracked_ransomware, SyscallRequest::YieldCpu),
        Err(SyscallError::TaskHaltedBySecurity(cracked_ransomware))
    );

    // 4. Scheduler only dispatches the clean sideloaded app, never the halted ransomware.
    let next = sched.schedule_next(|pid| guard.containment().is_task_halted(pid));
    assert_eq!(next, Some(clean_sideload));

    // 5. Force Purge executes cleanly, marking the malware Purged with snapshot rollback requested.
    let mut reports: [Option<PurgeReport>; 4] = [None; 4];
    let purged_count = execute_pending_purges(&mut sched, &mut guard, &mut reports);
    assert_eq!(purged_count, 1);

    let report = reports[0].expect("purge report");
    assert_eq!(report.pid, cracked_ransomware);
    assert_eq!(report.classification, ThreatClass::Ransomware);
    assert!(report.task_marked_purged);
    assert!(report.binary_wiped);
    assert!(report.snapshot_rollback_requested);
    assert_eq!(
        sched.get_task(cracked_ransomware).unwrap().state,
        TaskState::Purged
    );
}
