//! Stage-6 grand integration test suite verifying 4-Level Higher-Half Page Table Walking,
//! ELF64 `.bss` zero-fill materialization, zero-padding `TaskContext` switching, and the
//! complete end-to-end `NitrogenRuntime` mobile OS simulation on AArch64!

/*
 Ini dia ujian pamungkas Stage-6! Semua potongan puzzle NitrogenOS dari Stage 0 sampai Stage 6
 kita jalankan serentak dalam satu simulasi OS utuh:
 1. `FourLevelPageTable` + HHDM memetakan alamat userspace bawah sekaligus kernel higher-half
    (`0xFFFF_FFFF_8000_0000`) sambil tetap menolak halaman RWX!
 2. `materialize_elf64_segment()` menyalin byte data asli dan meng-nol-kan area `.bss` yang
    sebelumnya kotor `0xFF` (anti bocor data sisa RAM!).
 3. `NitrogenRuntime` nge-boot ARM64, pasang 2 biner ELF64 sideload secara bebas (satu kamera
    indie aman, satu crack pembawa ransomware), melumpuhkan crack-nya dalam 1 transaksi,
    menyedot balik 100% RAM-nya, memulihkan foto keluarga via CoW VFS, mengirim IPC alert,
    dan melukis banner merah/hijau langsung di Framebuffer!

 NOTE: Seluruh 7 suite test (Stage 0..6) siap dieksekusi sekali jalan dengan `cargo test -p nitrogen-tests`.
 FUTURE FIX: Jalankan skenario identik di atas QEMU AArch64 & x86_64 setelah Rust + QEMU terpasang.
                "NitrogenOS bukan wacana!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::context::{host_context_switch_count, switch_context, TaskContext};
use nitrogen_kernel::arch::timer::TickDecision;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::ipc::IpcMessage;
use nitrogen_kernel::loader::{
    materialize_elf64_segment, ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_CLASS_64,
    ELF_DATA_LITTLE_ENDIAN, ELF_MAGIC, ELF_VERSION_CURRENT, EM_AARCH64, ET_EXEC, PF_R, PF_W, PF_X,
    PT_LOAD,
};
use nitrogen_kernel::mm::frame_allocator::BitmapFrameAllocator;
use nitrogen_kernel::mm::paging::{MapError, PageFlags, VirtAddr};
use nitrogen_kernel::mm::walker::{
    DirectMapOffset, FourLevelPageTable, KERNEL_HIGHER_HALF_BASE,
};
use nitrogen_kernel::mm::{MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};
use nitrogen_kernel::pkg::{PackageId, PackageStatus};
use nitrogen_kernel::runtime::{NitrogenRuntime, RuntimeSyscallResult};
use nitrogen_kernel::sandbox::{SandboxState, SANDBOX_CODE_BASE, SANDBOX_DATA_BASE};
use nitrogen_kernel::sched::TaskState;
use nitrogen_kernel::security::policy::{BinaryOrigin, ProtectedPathClass, ThreatClass};
use nitrogen_kernel::syscall::{SyscallOutcome, SyscallRequest};

fn build_arm64_app_elf(payload: &[u8; 8]) -> [u8; 256] {
    let mut buf = [0u8; 256];
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELF_CLASS_64;
    buf[5] = ELF_DATA_LITTLE_ENDIAN;
    buf[6] = ELF_VERSION_CURRENT;
    buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    buf[24..32].copy_from_slice(&SANDBOX_CODE_BASE.to_le_bytes());
    buf[32..40].copy_from_slice(&(ELF64_HEADER_SIZE as u64).to_le_bytes());
    buf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());

    // Segment 0: Code (R+X)
    let ph0 = ELF64_HEADER_SIZE;
    buf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&192u64.to_le_bytes());
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&SANDBOX_CODE_BASE.to_le_bytes());
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&8u64.to_le_bytes());
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&8u64.to_le_bytes());

    // Segment 1: Data (R+W, filesz=8, memsz=24 -> 16 bytes of .bss must be zero-filled!)
    let ph1 = ELF64_HEADER_SIZE + ELF64_PHDR_SIZE;
    buf[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&200u64.to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&SANDBOX_DATA_BASE.to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&8u64.to_le_bytes());
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&24u64.to_le_bytes());

    buf[192..200].copy_from_slice(&[0xD5, 0x03, 0x20, 0x1F, 0xD6, 0x5F, 0x03, 0xC0]); // ARM64 nop; ret
    buf[200..208].copy_from_slice(payload);
    buf
}

#[test]
fn four_level_page_table_maps_lower_user_and_higher_half_kernel_with_hhdm() {
    let hhdm = DirectMapOffset::default_hhdm();
    let sample_phys = PhysAddr::new(0x0010_4000);
    let mapped_virt = hhdm.phys_to_virt(sample_phys);
    assert_eq!(hhdm.virt_to_phys(mapped_virt), Some(sample_phys));

    let mut allocator = BitmapFrameAllocator::new();
    let regions = [MemoryRegion {
        base: PhysAddr::new(0x4008_0000),
        length: 16 * PAGE_SIZE,
        kind: MemoryKind::Usable,
    }];
    allocator.init_from_regions(&regions);

    let mut pt = FourLevelPageTable::new();
    let user_va = VirtAddr::new(0x0000_0000_0040_0000);
    let kernel_va = VirtAddr::new(KERNEL_HIGHER_HALF_BASE + 0x2000);

    // W^X violation rejected even at 4-level walker.
    let bad_flags = PageFlags::PRESENT.union(PageFlags::WRITABLE);
    assert_eq!(
        pt.map_new_4k(user_va, bad_flags, &mut allocator),
        Err(MapError::WxPolicyViolation)
    );

    let user_frame = pt
        .map_new_4k(
            user_va,
            PageFlags::data_rw().union(PageFlags::USER_ACCESSIBLE),
            &mut allocator,
        )
        .expect("map lower-half user page");
    let kernel_frame = pt
        .map_new_4k(kernel_va, PageFlags::code_rx(), &mut allocator)
        .expect("map higher-half kernel page");

    assert_eq!(pt.mapped_leaf_pages(), 2);
    assert_eq!(
        pt.translate(VirtAddr::new(user_va.as_u64() + 0x123)),
        Some(PhysAddr::new(user_frame.start_address().as_u64() + 0x123))
    );
    assert_eq!(
        pt.translate(VirtAddr::new(kernel_va.as_u64() + 0x040)),
        Some(PhysAddr::new(kernel_frame.start_address().as_u64() + 0x040))
    );

    assert_eq!(pt.unmap_4k(user_va), Ok(user_frame));
    assert_eq!(pt.translate(user_va), None);
}

#[test]
fn elf64_materializer_copies_data_and_zero_fills_dirty_bss_memory() {
    let elf = build_arm64_app_elf(b"NITROGEN");
    // Pre-fill target RAM with 0xFF (simulating dirty stale memory from another closed app).
    let mut dirty_ram = [0xFFu8; 64];

    let (copied, zeroed_bss) =
        materialize_elf64_segment(&elf, false, &mut dirty_ram).expect("materialize data segment");

    assert_eq!(copied, 8);
    assert_eq!(zeroed_bss, 16);
    assert_eq!(&dirty_ram[0..8], b"NITROGEN");
    assert!(
        dirty_ram[8..24].iter().all(|&b| b == 0),
        ".bss region MUST be zero-filled to prevent cross-app memory disclosure"
    );
}

#[test]
fn grand_stage6_nitrogenos_runtime_demo_on_aarch64_with_framebuffer_and_full_purge() {
    // 1. Boot NitrogenOS on AArch64 mobile target.
    let boot_info = BootInfo::minimal(BootArch::AArch64);
    let mut os = NitrogenRuntime::boot(&boot_info).expect("NitrogenOS boot");
    let free_frames_after_boot = os.allocator.free_frames();

    // Attach 240x120 linear framebuffer & draw boot splash.
    const W: usize = 240;
    const H: usize = 120;
    let mut fb_mem = [0u32; W * H];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb_mem, W, H, W).unwrap();
    canvas.draw_boot_splash();

    // 2. Store user's precious family photo in CoW-protected VFS.
    let pristine_photo = b"PRISTINE_FAMILY_PHOTO_STAGE6_NITROGENOS_SAFE";
    os.vfs
        .create_file(
            1,
            "keluarga_2026.jpg",
            ProtectedPathClass::UserPhotosAndDocs,
            pristine_photo,
        )
        .unwrap();

    // 3. Freely sideload & launch TWO ARM64 ELF64 binaries (Android freedom!).
    let indie_elf = build_arm64_app_elf(b"INDIEAPP");
    let crack_elf = build_arm64_app_elf(b"CRACKAPP");

    let mut indie_app = os
        .install_and_launch_elf(
            PackageId(1),
            "com.indie.camera",
            BinaryOrigin::Sideloaded,
            &indie_elf,
            false,
        )
        .expect("clean sideloaded ARM64 app launches freely");
    let mut crack_app = os
        .install_and_launch_elf(
            PackageId(2),
            "com.crack.vip_editor",
            BinaryOrigin::UnknownUnsigned,
            &crack_elf,
            false,
        )
        .expect("unsigned crack app allowed at install until behavior proves malicious");

    // Verify zero-padding TaskContext size and host context-switch counter.
    assert_eq!(core::mem::size_of::<TaskContext>(), 128);
    let before_switches = host_context_switch_count();
    unsafe {
        switch_context(&mut indie_app.context, &crack_app.context);
    }
    assert_eq!(host_context_switch_count(), before_switches + 1);

    // 4. Clean sideloaded indie camera runs completely unrestricted!
    let indie_res = os.handle_app_syscall(
        &mut indie_app,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::AppPrivateData,
            batch_files_modified: 1,
            window_ms: 500,
            high_entropy_ratio_pct: 12,
        },
        Some(&mut canvas),
    );
    assert_eq!(indie_res, RuntimeSyscallResult::Executed(SyscallOutcome::Allowed));

    // 5. Cracked app corrupts user photo via CoW & unleashes ransomware mass encryption!
    os.vfs
        .write_file_cow(1, b"ENCRYPTED_RANSOMWARE_GARBAGE_BYTES_9999")
        .unwrap();

    let crack_res = os.handle_app_syscall(
        &mut crack_app,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::UserPhotosAndDocs,
            batch_files_modified: 80,
            window_ms: 500,
            high_entropy_ratio_pct: 97,
        },
        Some(&mut canvas),
    );

    match crack_res {
        RuntimeSyscallResult::ThreatNeutralized {
            purge_report: Some(report),
            reclaimed_frames,
            ..
        } => {
            assert_eq!(report.pid, crack_app.pid);
            assert_eq!(report.classification, ThreatClass::Ransomware);
            assert_eq!(report.purged_package_id, Some(PackageId(2)));
            assert_eq!(report.restored_files, 1);
            // Code page (1) + Data page (1) + Stack page (1) = 3 frames reclaimed!
            assert_eq!(reclaimed_frames, 3);
        }
        other => panic!("expected ThreatNeutralized with full purge report, got {:?}", other),
    }

    // 6. Verify ALL invariants after automatic neutralization:
    // - Cracked app sandbox destroyed, registers scrubbed, task purged, package wiped!
    assert_eq!(crack_app.sandbox.state, SandboxState::Destroyed);
    assert_eq!(crack_app.context.instruction_pointer, 0);
    assert_eq!(os.scheduler.get_task(crack_app.pid).unwrap().state, TaskState::Purged);
    assert_eq!(os.packages.get(PackageId(2)).unwrap().status, PackageStatus::ForcePurged);
    assert_eq!(os.packages.get(PackageId(2)).unwrap().binary_bytes_footprint, 0);

    // - Only indie_app's 3 frames remain allocated (zero RAM leaked from purged malware!).
    assert_eq!(os.allocator.free_frames(), free_frames_after_boot - 3);

    // - User's family photo is 100% restored to original pristine bytes!
    assert_eq!(os.vfs.read_file(1).unwrap(), pristine_photo);

    // - IPC channel received `PurgeCompleted` notification!
    assert_eq!(
        os.alert_ipc.recv(),
        Some(IpcMessage::PurgeCompleted {
            pid: crack_app.pid,
            package_id: Some(PackageId(2)),
            classification: ThreatClass::Ransomware,
            restored_files: 1,
        })
    );

    // - Framebuffer now shows critical red alert & emerald recovery strip!
    drop(canvas);
    assert!(fb_mem.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));
    assert!(fb_mem.contains(&Color::SAFE_EMERALD.to_bgra_u32()));

    // - Next hardware timer tick switches cleanly to our surviving sideloaded indie app!
    assert_eq!(
        os.on_timer_tick(Some(crack_app.pid)),
        TickDecision::PreemptAndSwitch {
            next_pid: Some(indie_app.pid)
        }
    );
}
