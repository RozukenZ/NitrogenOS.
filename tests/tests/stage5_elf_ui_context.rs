//! Stage-5 integration tests covering the ELF64 W^X Loader, Embedded 8x8 Bitmap Font rendering,
//! and Userspace `TaskContext` validation & register scrubbing.

/*
 Di test suite Stage-5 ini kita ngetes 3 komponen paling dekat dengan eksekusi aplikasi nyata:
 1. ELF64 Loader: bikin biner ELF64 sintetis ARM64/x86_64, pastikan segmen bersih (R+X & R+W)
    bisa masuk `AppSandbox`, sedangkan ELF crack nakal dengan segmen RWX (`PF_W | PF_X`) atau
    arsitektur salah langsung ditolak mentah-mentah!
 2. Framebuffer Bitmap Font 8x8: pastikan tulisan `"NITROGENOS"` & `"THREAT HALTED & PURGED!"`
    beneran menggambar pixel teks di atas layar.
 3. `TaskContext`: pastikan stack userspace wajib 16-byte aligned (anti hardware fault di ARM64
    maupun x86_64) dan semua register ter-scrub nol pas Force Purge.

 NOTE: Biner ELF64 di sini dibuat langsung dari array byte di memori biar test tetap mandiri.
 FUTURE FIX: Tambah test meload biner ELF64 kecil hasil kompilasi Rust userspace asli di Stage-6.
                "Gaspol terus!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::context::{
    ContextError, TaskContext, AARCH64_USER_SPSR_EL0T, X86_64_USER_RFLAGS,
};
use nitrogen_kernel::boot::BootArch;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::loader::{
    load_elf64_into_sandbox, ElfError, ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_CLASS_64,
    ELF_DATA_LITTLE_ENDIAN, ELF_MAGIC, ELF_VERSION_CURRENT, EM_AARCH64, EM_X86_64, ET_EXEC, PF_R,
    PF_W, PF_X, PT_LOAD,
};
use nitrogen_kernel::mm::frame_allocator::BitmapFrameAllocator;
use nitrogen_kernel::mm::paging::VirtAddr;
use nitrogen_kernel::mm::{MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::sandbox::{
    AppSandbox, PrivilegeLevel, KERNEL_HIGHER_HALF_START, SANDBOX_CODE_BASE, SANDBOX_DATA_BASE,
    SANDBOX_STACK_BASE,
};
use nitrogen_kernel::security::policy::ProcessId;

/// Helper that synthesizes a minimal valid 2-segment ELF64 binary in memory.
fn build_synthetic_elf64(machine: u16, entry: u64, seg0_flags: u32, seg1_flags: u32) -> [u8; 256] {
    let mut buf = [0u8; 256];
    // ELF64 Header (64 bytes)
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELF_CLASS_64;
    buf[5] = ELF_DATA_LITTLE_ENDIAN;
    buf[6] = ELF_VERSION_CURRENT;
    buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&(ELF64_HEADER_SIZE as u64).to_le_bytes()); // e_phoff = 64
    buf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes()); // e_phentsize = 56
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2

    // Program Header 0 (Code segment) at offset 64
    let ph0 = ELF64_HEADER_SIZE;
    buf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&seg0_flags.to_le_bytes());
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&192u64.to_le_bytes()); // p_offset
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&SANDBOX_CODE_BASE.to_le_bytes()); // p_vaddr
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&16u64.to_le_bytes()); // p_filesz
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&16u64.to_le_bytes()); // p_memsz

    // Program Header 1 (Data segment) at offset 120
    let ph1 = ELF64_HEADER_SIZE + ELF64_PHDR_SIZE;
    buf[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&seg1_flags.to_le_bytes());
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&208u64.to_le_bytes()); // p_offset
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&SANDBOX_DATA_BASE.to_le_bytes()); // p_vaddr
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&16u64.to_le_bytes()); // p_filesz
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&32u64.to_le_bytes()); // p_memsz (.data + .bss)

    buf
}

#[test]
fn elf64_loader_maps_clean_arm64_binary_and_rejects_rwx_or_wrong_arch() {
    let mut allocator = BitmapFrameAllocator::new();
    let regions = [MemoryRegion {
        base: PhysAddr::new(0x4010_0000),
        length: 16 * PAGE_SIZE,
        kind: MemoryKind::Usable,
    }];
    allocator.init_from_regions(&regions);

    // 1. Clean ARM64 sideloaded ELF64 (R+X code segment + R+W data segment) loads cleanly!
    let clean_arm64_elf =
        build_synthetic_elf64(EM_AARCH64, SANDBOX_CODE_BASE, PF_R | PF_X, PF_R | PF_W);
    let mut sandbox = AppSandbox::new_user_sandbox(ProcessId(801), PackageId(81));

    let loaded = load_elf64_into_sandbox(
        &clean_arm64_elf,
        BootArch::AArch64,
        &mut sandbox,
        &mut allocator,
    )
    .expect("valid ARM64 ELF64 should load into sandbox");

    assert_eq!(loaded.entry_point, VirtAddr::new(SANDBOX_CODE_BASE));
    assert_eq!(loaded.loadable_segments, 2);
    assert_eq!(loaded.code_pages_mapped, 1);
    assert_eq!(loaded.data_pages_mapped, 1);

    // 2. Same ARM64 binary fed to an x86_64 kernel MUST fail with ArchitectureMismatch!
    let mut x86_sandbox = AppSandbox::new_user_sandbox(ProcessId(802), PackageId(82));
    assert_eq!(
        load_elf64_into_sandbox(
            &clean_arm64_elf,
            BootArch::X86_64,
            &mut x86_sandbox,
            &mut allocator
        ),
        Err(ElfError::ArchitectureMismatch {
            expected: BootArch::X86_64,
            found_machine: EM_AARCH64,
        })
    );

    // 3. Cracked malware ELF64 requesting RWX (`PF_R | PF_W | PF_X`) MUST be blocked!
    let malicious_rwx_elf = build_synthetic_elf64(
        EM_X86_64,
        SANDBOX_CODE_BASE,
        PF_R | PF_W | PF_X,
        PF_R | PF_W,
    );
    assert_eq!(
        load_elf64_into_sandbox(
            &malicious_rwx_elf,
            BootArch::X86_64,
            &mut x86_sandbox,
            &mut allocator
        ),
        Err(ElfError::WxSegmentForbidden)
    );
}

#[test]
fn framebuffer_renders_bitmap_text_on_boot_splash_and_security_alert_banner() {
    const W: usize = 240;
    const H: usize = 120;
    let mut backbuffer = [0u32; W * H];

    /*
     KODE LAMA YANG KENA BORROW CHECKER ERROR `E0502` (DIKOMEN BUAT BELAJAR):
     // let mut canvas = FramebufferCanvas::from_slice(&mut backbuffer, W, H, W).unwrap();
     // canvas.draw_boot_splash();
     // let has_splash_text = backbuffer.iter().any(|&px| px == white); // <-- ERROR E0502!
     // canvas.draw_security_purge_banner(3);
     //
     // KENAPA RUST MENOLAK INI (`E0502`):
     // `canvas` masih meminjam `&mut backbuffer` (mutable borrow) sampai pemakaian terakhirnya di
     // `draw_security_purge_banner(3)`. Aturan memory-safety Rust melarang membaca `backbuffer`
     // (immutable borrow) di tengah-tengah saat masih ada mutable borrow yang aktif!
     // Solusinya: pisahkan scope `{ ... }` atau drop `canvas` dulu sebelum membaca `backbuffer`.
     */

    // Boot splash draws cyan bar + white "NITROGENOS" bitmap text underneath.
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut backbuffer, W, H, W).unwrap();
        canvas.draw_boot_splash();
    }
    let white = Color::TEXT_PRIMARY.to_bgra_u32();
    let has_splash_text = backbuffer.iter().any(|&px| px == white);
    assert!(has_splash_text, "boot splash must render visible title text");

    // Security purge banner draws red strip + white alert text + emerald bar below.
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut backbuffer, W, H, W).unwrap();
        canvas.draw_security_purge_banner(3);
    }
    let red = Color::ALERT_CRITICAL_RED.to_bgra_u32();
    let emerald = Color::SAFE_EMERALD.to_bgra_u32();
    assert!(backbuffer.iter().any(|&px| px == red));
    assert!(backbuffer.iter().any(|&px| px == emerald));
}

#[test]
fn task_context_enforces_16_byte_stack_alignment_and_scrubs_on_purge() {
    let entry = VirtAddr::new(SANDBOX_CODE_BASE);
    let aligned_sp = VirtAddr::new(SANDBOX_STACK_BASE + PAGE_SIZE);
    let unaligned_sp = VirtAddr::new(SANDBOX_STACK_BASE + PAGE_SIZE - 8);

    // Unaligned stack (not divisible by 16) MUST be rejected before jumping to EL0/Ring-3!
    assert_eq!(
        TaskContext::new_user_entry(entry, unaligned_sp, AARCH64_USER_SPSR_EL0T),
        Err(ContextError::UnalignedStackPointer)
    );

    // Kernel higher-half entry point MUST be rejected for userspace tasks!
    assert_eq!(
        TaskContext::new_user_entry(
            VirtAddr::new(KERNEL_HIGHER_HALF_START),
            aligned_sp,
            X86_64_USER_RFLAGS
        ),
        Err(ContextError::InvalidEntryAddress)
    );

    // Valid userspace context initializes cleanly and scrubs to zero on purge.
    let mut ctx =
        TaskContext::new_user_entry(entry, aligned_sp, X86_64_USER_RFLAGS).expect("valid context");
    assert_eq!(ctx.privilege, PrivilegeLevel::UserEl0Ring3);
    ctx.saved_gprs[0] = 0xCAFE_BABE;
    ctx.scrub_registers();
    assert_eq!(ctx.saved_gprs[0], 0);
    assert_eq!(ctx.instruction_pointer, 0);
    assert_eq!(ctx.stack_pointer, 0);
}
