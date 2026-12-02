//! Stage-3 integration tests covering SlabPool, Security-Aware IPC, Open Package Registry,
//! and the full end-to-end NitrogenOS mission (free sideload + instant halt, CoW rollback,
//! real package wipe, and IPC UI notification).

/*
 Full end-to-end NitrogenOS drama simulation, from sideload to exorcism:
 - User freely sideloads 2 apps (`com.indie.notes` = wholesome angel, `com.crack.free_pro` = Trojan
   carrying ransomware in a trench coat).
 - The clean app runs smooth and chats over IPC with zero drama.
 - The moment the cracked app touches user photos, it gets insta-halted, photos roll back 100%
   bit-for-bit, its package gets nuked from PackageRegistry (no respawn allowed!), and the kernel
   beams a `PurgeCompleted` IPC flex straight to the UI!

 NOTE: Still running on the host test harness (`cargo test -p nitrogen-tests`).
 FUTURE FIX: Run this exact courtroom drama inside QEMU x86_64 & AArch64 after Stage-4.
                "Sideload freely, purge ruthlessly!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::ipc::{IpcChannel, IpcError, IpcMessage};
use nitrogen_kernel::mm::slab::{SlabError, SlabPool};
use nitrogen_kernel::pkg::{
    PackageError, PackageId, PackageRegistry, PackageStatus, CAP_DEFAULT_APP,
};
use nitrogen_kernel::sched::{TaskScheduler, TaskState};
use nitrogen_kernel::security::ai_engine::BootstrapNeuralPolicy;
use nitrogen_kernel::security::policy::{
    BinaryOrigin, ProcessId, ProtectedPathClass, SecurityPolicyConfig, ThreatClass,
};
use nitrogen_kernel::security::AiSecurityGuard;
use nitrogen_kernel::syscall::{
    dispatch_syscall, execute_full_purge_pipeline, PurgeReport, SyscallError, SyscallOutcome,
    SyscallRequest,
};
use nitrogen_kernel::vfs::NitrogenVfs;

#[test]
fn slab_pool_allocates_reuses_wipes_and_rejects_double_free() {
    let mut pool: SlabPool<64, 2> = SlabPool::new();
    assert_eq!(pool.free_blocks(), 2);

    let h1 = pool.alloc().expect("slot 1");
    let h2 = pool.alloc().expect("slot 2");
    assert!(pool.alloc().is_none(), "pool must report full cleanly");

    // Write sensitive bytes into slot 1, then free it -> must be zero-wiped on reuse!
    pool.get_mut(h1).unwrap()[0] = 0xAA;
    assert_eq!(pool.free(h1), Ok(()));
    assert_eq!(pool.free(h1), Err(SlabError::DoubleFree));

    let h1_reused = pool.alloc().expect("reused slot");
    assert_eq!(h1_reused.index(), h1.index());
    assert_eq!(pool.get(h1_reused).unwrap()[0], 0x00);
    assert_eq!(pool.free(h2), Ok(()));
}

#[test]
fn full_nitrogenos_mission_sideload_freedom_and_ransomware_full_purge_pipeline() {
    let mut sched = TaskScheduler::new();
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let mut vfs = NitrogenVfs::new();
    let mut pkgs = PackageRegistry::new();
    let mut alert_ipc: IpcChannel<8> = IpcChannel::new();

    // 1. User's pristine family photo exists in protected storage.
    let original_photo = b"RAW_USER_PHOTO_KENANGAN_2026_UTUH";
    vfs.create_file(
        10,
        "kenangan.jpg",
        ProtectedPathClass::UserPhotosAndDocs,
        original_photo,
    )
    .expect("create user photo");

    // 2. Android-style freedom: user freely sideloads BOTH an indie app and a shady crack APK.
    let indie_pkg = PackageId(1);
    let crack_pkg = PackageId(2);
    pkgs.install_package(
        indie_pkg,
        "com.indie.notes",
        BinaryOrigin::Sideloaded,
        450_000,
        CAP_DEFAULT_APP,
    )
    .expect("sideload indie app freely");
    pkgs.install_package(
        crack_pkg,
        "com.crack.free_pro",
        BinaryOrigin::UnknownUnsigned,
        1_200_000,
        CAP_DEFAULT_APP,
    )
    .expect("sideload unsigned app freely until runtime behavior proves malicious");

    let indie_pid = ProcessId(301);
    let crack_pid = ProcessId(666);
    assert!(sched.spawn_task(indie_pid, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(crack_pid, BinaryOrigin::UnknownUnsigned, false));
    pkgs.bind_process(indie_pkg, indie_pid).unwrap();
    pkgs.bind_process(crack_pkg, crack_pid).unwrap();

    // 3. Clean sideloaded indie app works normally and sends IPC smoothly.
    let indie_write = dispatch_syscall(
        &mut sched,
        &mut guard,
        indie_pid,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::AppPrivateData,
            batch_files_modified: 1,
            window_ms: 400,
            high_entropy_ratio_pct: 10,
        },
    );
    assert_eq!(indie_write, Ok(SyscallOutcome::Allowed));
    let indie_msg = IpcMessage::app_data(indie_pid, 1, b"save_note_ok").unwrap();
    assert!(alert_ipc
        .send_from_task(indie_pid, indie_msg, |pid| {
            guard.containment().is_task_halted(pid)
        })
        .is_ok());
    assert_eq!(alert_ipc.recv(), Some(indie_msg));

    // 4. Cracked app starts encrypting user photo -> CoW keeps pristine copy -> AI Guard halts!
    vfs.write_file_cow(10, b"RANSOMWARE_LOCKED_FILE_SEND_CRYPTO")
        .unwrap();
    let attack = dispatch_syscall(
        &mut sched,
        &mut guard,
        crack_pid,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::UserPhotosAndDocs,
            batch_files_modified: 70,
            window_ms: 600,
            high_entropy_ratio_pct: 95,
        },
    );
    assert!(matches!(
        attack,
        Err(SyscallError::BlockedAndHalted {
            classification: ThreatClass::Ransomware,
            ..
        })
    ));

    // Halted malware is ALSO immediately blocked from sending any rogue IPC messages!
    let rogue_msg = IpcMessage::app_data(crack_pid, 99, b"spawn_helper").unwrap();
    assert_eq!(
        alert_ipc.send_from_task(crack_pid, rogue_msg, |pid| {
            guard.containment().is_task_halted(pid)
        }),
        Err(IpcError::SenderHaltedBySecurity(crack_pid))
    );

    // 5. Run Full Stage-3 Force Purge Pipeline!
    let mut reports: [Option<PurgeReport>; 4] = [None; 4];
    let purged = execute_full_purge_pipeline(
        &mut sched,
        &mut guard,
        &mut vfs,
        &mut pkgs,
        &mut alert_ipc,
        &mut reports,
    );
    assert_eq!(purged, 1);

    let rep = reports[0].expect("purge report");
    assert_eq!(rep.pid, crack_pid);
    assert_eq!(rep.purged_package_id, Some(crack_pkg));
    assert_eq!(rep.restored_files, 1);
    assert!(rep.binary_wiped);

    // Verify end state:
    // a) Cracked package is ForcePurged, 0 bytes, 0 capabilities, and cannot be relaunched!
    let wiped_pkg = pkgs.get(crack_pkg).unwrap();
    assert_eq!(wiped_pkg.status, PackageStatus::ForcePurged);
    assert_eq!(wiped_pkg.binary_bytes_footprint, 0);
    assert_eq!(wiped_pkg.capabilities_mask, 0);
    assert_eq!(
        pkgs.bind_process(crack_pkg, ProcessId(667)),
        Err(PackageError::CannotBindPurgedPackage(crack_pkg))
    );
    assert_eq!(sched.get_task(crack_pid).unwrap().state, TaskState::Purged);

    // b) User's family photo is 100% restored to pristine original bytes!
    assert_eq!(vfs.read_file(10).unwrap(), original_photo);

    // c) UI Alert IPC received `PurgeCompleted` notification!
    assert_eq!(
        alert_ipc.recv(),
        Some(IpcMessage::PurgeCompleted {
            pid: crack_pid,
            package_id: Some(crack_pkg),
            classification: ThreatClass::Ransomware,
            restored_files: 1,
        })
    );

    // d) Clean sideloaded indie app remains completely unaffected & running freely!
    assert_eq!(pkgs.get(indie_pkg).unwrap().status, PackageStatus::Running);
    assert_eq!(
        sched.schedule_next(|pid| guard.containment().is_task_halted(pid)),
        Some(indie_pid)
    );
}
