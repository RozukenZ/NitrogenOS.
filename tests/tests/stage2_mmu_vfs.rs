//! Stage-2 integration tests for Virtual Paging (W^X security) and CoW VFS Anti-Ransomware Rollback.

/*
 Jadi Gini ini dibawah ini adalah test suite Stage-2 buat ngebuktiin 2 hal krusial di NitrogenOS:
 1. Paging MMU bisa mapping/unmapping halaman virtual ke frame fisik DAN langsung nolak halaman
    Writable+Executable (W^X violation) biar malware gak bisa inject kode sembarangan.
 2. CoW VFS Snapshot beneran bisa nyelametin foto/dokumen user yang sempat dirusak aplikasi crack
    berisi ransomware, lalu otomatis nge-rollback file balik ke byte asli pas Force Purge jalan!

 NOTE: Test ini jalan di host (`cargo test -p nitrogen-tests`) jadi bisa dicek cepat tanpa QEMU.
 FUTURE FIX: Tambahin test integrasi multi-core & page fault recovery pas Stage-3 siap.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::mm::frame_allocator::BitmapFrameAllocator;
use nitrogen_kernel::mm::paging::{MapError, PageFlags, Stage2LeafMapper, VirtAddr};
use nitrogen_kernel::mm::{MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};
use nitrogen_kernel::sched::{TaskScheduler, TaskState};
use nitrogen_kernel::security::ai_engine::BootstrapNeuralPolicy;
use nitrogen_kernel::security::policy::{
    BinaryOrigin, ProcessId, ProtectedPathClass, SecurityPolicyConfig, ThreatClass,
};
use nitrogen_kernel::security::AiSecurityGuard;
use nitrogen_kernel::syscall::{
    dispatch_syscall, execute_pending_purges_with_vfs, PurgeReport, SyscallError, SyscallRequest,
};
use nitrogen_kernel::vfs::NitrogenVfs;

#[test]
fn paging_enforces_wx_policy_and_translates_virtual_addresses() {
    let mut allocator = BitmapFrameAllocator::new();
    let regions = [MemoryRegion {
        base: PhysAddr::new(0x0020_0000),
        length: 8 * PAGE_SIZE,
        kind: MemoryKind::Usable,
    }];
    allocator.init_from_regions(&regions);

    let mut mapper = Stage2LeafMapper::new();
    let vaddr = VirtAddr::new(0x0000_0000_0001_2000);
    assert!(vaddr.is_canonical());
    assert_eq!(vaddr.p1_index(), 0x12);

    // Writable WITHOUT No-Execute must be rejected (W^X anti-shellcode enforcement).
    let unsafe_rwx = PageFlags::PRESENT.union(PageFlags::WRITABLE);
    assert_eq!(
        mapper.map_new_frame(vaddr, unsafe_rwx, &mut allocator),
        Err(MapError::WxPolicyViolation)
    );

    // Safe data page (Present + Writable + No-Execute) succeeds and translates with offset.
    let frame = mapper
        .map_new_frame(vaddr, PageFlags::data_rw(), &mut allocator)
        .expect("safe RW+NX mapping should succeed");
    assert_eq!(mapper.mapped_pages(), 1);

    let with_offset = VirtAddr::new(vaddr.as_u64() + 0x0ABC);
    assert_eq!(
        mapper.translate(with_offset),
        Some(PhysAddr::new(frame.start_address().as_u64() + 0x0ABC))
    );

    // Double-mapping same virtual page must fail.
    assert_eq!(
        mapper.map_new_frame(vaddr, PageFlags::data_rw(), &mut allocator),
        Err(MapError::AlreadyMapped)
    );

    // Non-canonical 48-bit address must be rejected.
    let bad_virt = VirtAddr::new(0x0001_0000_0000_1000);
    assert!(!bad_virt.is_canonical());
    assert_eq!(
        mapper.map_new_frame(bad_virt, PageFlags::data_rw(), &mut allocator),
        Err(MapError::NonCanonicalAddress)
    );

    // Unmapping returns the original frame cleanly.
    let unmapped = mapper.unmap_page(vaddr).expect("unmap should succeed");
    assert_eq!(unmapped, frame);
    assert_eq!(mapper.mapped_pages(), 0);
}

#[test]
fn cow_vfs_rescues_user_photo_after_cracked_ransomware_halt_and_purge() {
    let mut sched = TaskScheduler::new();
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let mut vfs = NitrogenVfs::new();
    let original_photo = b"JPEG_RAW_DATA_FOTO_KELUARGA_ASLI_100_PERSEN_AMAN";
    vfs.create_file(
        1,
        "liburan_keluarga.jpg",
        ProtectedPathClass::UserPhotosAndDocs,
        original_photo,
    )
    .expect("create protected user photo");

    let cracked_app = ProcessId(999);
    assert!(sched.spawn_task(cracked_app, BinaryOrigin::Sideloaded, false));

    // Suppose the ransomware manages to corrupt one photo before its burst crosses the AI threshold:
    vfs.write_file_cow(1, b"ENCRYPTED_BY_RANSOMWARE_PAY_BTC_NOW_XXXX")
        .expect("CoW write preserves snapshot before mutating");
    assert_ne!(vfs.read_file(1).unwrap(), original_photo);

    // Then the mass high-entropy burst hits the inline syscall gate -> Instant Halt & Purge!
    let result = dispatch_syscall(
        &mut sched,
        &mut guard,
        cracked_app,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::UserPhotosAndDocs,
            batch_files_modified: 55,
            window_ms: 700,
            high_entropy_ratio_pct: 96,
        },
    );
    assert!(matches!(
        result,
        Err(SyscallError::BlockedAndHalted {
            classification: ThreatClass::Ransomware,
            ..
        })
    ));

    // Force Purge runs with VFS integration: malware is purged AND user photo is restored!
    let mut reports: [Option<PurgeReport>; 4] = [None; 4];
    let count = execute_pending_purges_with_vfs(&mut sched, &mut guard, &mut vfs, &mut reports);
    assert_eq!(count, 1);

    let report = reports[0].expect("purge report");
    assert_eq!(report.pid, cracked_app);
    assert!(report.task_marked_purged);
    assert!(report.snapshot_rollback_requested);
    assert_eq!(report.restored_files, 1);
    assert_eq!(sched.get_task(cracked_app).unwrap().state, TaskState::Purged);

    // User's original family photo is 100% intact again!
    assert_eq!(vfs.read_file(1).unwrap(), original_photo);
}
