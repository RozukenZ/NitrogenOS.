//! Stage-84 (Fase B.2) Verification & Stress Benchmark:
//! - Real ELF64 `ET_DYN` (PIE) Segment Copy (`p_offset..p_filesz`) + `.bss` Zero-Fill + `AslrEngine`
//! - Real ARM64 `DT_RELA` Relocations (`R_AARCH64_RELATIVE`, `GLOB_DAT`, `JUMP_SLOT`, `ABS64`)
//! - SysV ARM64 `1 MiB` Guarded Startup Stack (`argc/argv/envp/auxv` + `AT_RANDOM` from TRNG!)
//! - `PT_TLS` -> `TPIDR_EL0` Thread-Local Block + `.ndylib` Zero-Duplication Shared Cache
//! - ARM64 Frame-Pointer Crash Backtrace Unwinder!

use nitrogen_kernel::loader::dyn_linker::{
    apply_aarch64_rela, build_sysv_arm64_startup_stack, materialize_elf64_into_vmm,
    unwind_arm64_backtrace, Elf64Rela, NdylibSharedCache, AT_ENTRY, AT_HWCAP, AT_PAGESZ, AT_RANDOM,
    MAX_BACKTRACE_FRAMES, PT_TLS, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE,
};
use nitrogen_kernel::loader::{
    ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_CLASS_64, ELF_DATA_LITTLE_ENDIAN, ELF_MAGIC,
    ELF_VERSION_CURRENT, EM_AARCH64, ET_DYN, PF_R, PF_W, PF_X, PT_LOAD,
};
use nitrogen_kernel::mm::buddy::BuddyAllocator8GiB;
use nitrogen_kernel::mm::vmm::ProcessVmmSpace;
use nitrogen_kernel::security::aslr::AslrEngine;
use nitrogen_kernel::security::policy::ProcessId;
use std::time::Instant;

fn build_real_pie_arm64_elf_with_bss_and_tls() -> Vec<u8> {
    let mut elf = vec![0u8; 4096];
    // ELF64 Header (ET_DYN PIE, EM_AARCH64, 3 program headers: .text RX, .data+.bss RW, PT_TLS)
    elf[0..4].copy_from_slice(&ELF_MAGIC);
    elf[4] = ELF_CLASS_64;
    elf[5] = ELF_DATA_LITTLE_ENDIAN;
    elf[6] = ELF_VERSION_CURRENT;
    elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    elf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x0000u64.to_le_bytes()); // e_entry = offset 0x0
    elf[32..40].copy_from_slice(&(ELF64_HEADER_SIZE as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&(ELF64_HEADER_SIZE as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // 3 PHDRs

    let put_phdr = |buf: &mut [u8], idx: usize, ptype: u32, flags: u32, off: u64, va: u64, fsz: u64, msz: u64| {
        let p = ELF64_HEADER_SIZE + idx * ELF64_PHDR_SIZE;
        buf[p..p + 4].copy_from_slice(&ptype.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        buf[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
        buf[p + 24..p + 32].copy_from_slice(&va.to_le_bytes());
        buf[p + 32..p + 40].copy_from_slice(&fsz.to_le_bytes());
        buf[p + 40..p + 48].copy_from_slice(&msz.to_le_bytes());
        buf[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    };

    // Segment 0: .text (RX) at file offset 0x200 -> vaddr 0x0000, size 16 bytes
    elf[0x200..0x210].copy_from_slice(b"ARM64_TEXT_CODE!");
    put_phdr(&mut elf, 0, PT_LOAD, PF_R | PF_X, 0x200, 0x0000, 16, 16);

    // Segment 1: .data + .bss (RW) at file offset 0x300 -> vaddr 0x1000, filesz=16, memsz=128 (112B .bss!)
    elf[0x300..0x310].copy_from_slice(b"INIT_DATA_VALUE!");
    put_phdr(&mut elf, 1, PT_LOAD, PF_R | PF_W, 0x300, 0x1000, 16, 128);

    // Segment 2: PT_TLS at file offset 0x400, filesz=8 (".tdata"), memsz=32 (24B ".tbss"!)
    elf[0x400..0x408].copy_from_slice(&0xCAFE_BABE_1234_5678u64.to_le_bytes());
    put_phdr(&mut elf, 2, PT_TLS, PF_R, 0x400, 0x2000, 8, 32);

    elf
}

#[test]
fn stage84_real_pie_copy_bss_tls_relocations_ndylib_and_sysv_stack() {
    let mut buddy = BuddyAllocator8GiB::new_empty();
    buddy.init_ram(0x7000_0000, 256 * 1024 * 1024, 0);
    let mut aslr = AslrEngine::new(0x8484_1234);
    let mut cache = NdylibSharedCache::new();

    // 1. Populate `.ndylib` Shared Cache (`libn7c.ndylib` & `libvulkan.ndylib`)
    let (lib_c, c_va, _c_pa) = cache.register_library("libn7c.ndylib", 4, &mut buddy).unwrap();
    assert_eq!(cache.library_name(lib_c), Some("libn7c.ndylib"));
    let (lib_vk, _vk_va, _vk_pa) = cache.register_library("libvulkan.ndylib", 8, &mut buddy).unwrap();
    let malloc_va = cache.export_symbol(lib_c, "malloc", 0x140).unwrap();
    let vk_create_va = cache.export_symbol(lib_vk, "vkCreateInstance", 0x380).unwrap();

    // 2. Materialize real PIE ELF64 -> verify copied .text/.data, zero-filled .bss, ASLR base, & PT_TLS!
    let elf = build_real_pie_arm64_elf_with_bss_and_tls();
    let mut vmm1 = ProcessVmmSpace::create(ProcessId(8401), 41, &mut buddy).unwrap();
    let mut image_mem = vec![0xEEu8; 8192]; // Pre-poisoned with 0xEE to prove .bss gets zeroed!
    let mut tls_buf = vec![0xCCu8; 128];

    let img = materialize_elf64_into_vmm(
        &elf,
        ProcessId(8401),
        &mut aslr,
        &mut vmm1,
        &mut buddy,
        &mut image_mem,
        &mut tls_buf,
    )
    .expect("Materialize PIE ELF64");

    assert!(img.is_pie);
    assert!(img.load_base_va > 0, "PIE must be placed at randomized ASLR base!");
    assert_eq!(img.bytes_copied, 32);
    assert_eq!(img.bss_bytes_zeroed, 112);
    assert_eq!(&image_mem[0..16], b"ARM64_TEXT_CODE!");
    assert_eq!(&image_mem[0x1000..0x1010], b"INIT_DATA_VALUE!");
    assert!(image_mem[0x1010..0x1080].iter().all(|&b| b == 0), ".bss MUST be 100% zero-filled!");
    assert!(img.has_tls && img.tls_tpidr_el0 != 0);
    assert_eq!(
        u64::from_le_bytes(tls_buf[16..24].try_into().unwrap()),
        0xCAFE_BABE_1234_5678
    );
    assert!(tls_buf[24..48].iter().all(|&b| b == 0), ".tbss MUST be zero-filled!");

    // 3. Map same `.ndylib` into 2 processes -> ZERO physical RAM duplication!
    let mapped_va1 = cache.map_into_process(lib_c, &mut vmm1).unwrap();
    let mut vmm2 = ProcessVmmSpace::create(ProcessId(8402), 42, &mut buddy).unwrap();
    let mapped_va2 = cache.map_into_process(lib_c, &mut vmm2).unwrap();
    assert_eq!(mapped_va1, c_va);
    assert_eq!(mapped_va2, c_va);
    assert_eq!(cache.mapped_process_count(lib_c), 2);
    assert_eq!(
        vmm1.lookup_pte(c_va).unwrap().pa_page,
        vmm2.lookup_pte(c_va).unwrap().pa_page,
        "Shared .ndylib MUST point to exact same physical frame in both processes!"
    );

    // 4. Apply ARM64 `DT_RELA` relocations (`RELATIVE`, `GLOB_DAT`, `JUMP_SLOT`)!
    let relas = [
        Elf64Rela::new(0x1020, 0, R_AARCH64_RELATIVE, 0x0040),
        Elf64Rela::new(0x1028, 0, R_AARCH64_GLOB_DAT, 0),
        Elf64Rela::new(0x1030, 1, R_AARCH64_JUMP_SLOT, 0),
    ];
    let syms = ["malloc", "vkCreateInstance"];
    let applied = apply_aarch64_rela(&mut image_mem, img.load_base_va, &relas, &syms, &cache).unwrap();
    assert_eq!(applied, 3);
    assert_eq!(
        u64::from_le_bytes(image_mem[0x1020..0x1028].try_into().unwrap()),
        img.load_base_va + 0x0040
    );
    assert_eq!(u64::from_le_bytes(image_mem[0x1028..0x1030].try_into().unwrap()), malloc_va);
    assert_eq!(u64::from_le_bytes(image_mem[0x1030..0x1038].try_into().unwrap()), vk_create_va);

    // 5. Build SysV ARM64 16-byte aligned startup stack (`argc/argv/envp/auxv` + `AT_RANDOM`!)
    let mut stack_buf = vec![0u8; 4096];
    let stack_top_va = 0x0000_7000_0000u64;
    let layout = build_sysv_arm64_startup_stack(
        &mut stack_buf,
        stack_top_va,
        &["/apps/Chat.app", "--gpu=vulkan"],
        &["LANG=id_ID.UTF-8"],
        img.load_base_va,
        img.entry_va,
    )
    .expect("SysV startup stack");
    assert_eq!(layout.initial_sp_va % 16, 0, "ARM64 SP MUST be 16-byte aligned!");
    assert_eq!(layout.argc, 2);
    let sp = layout.sp_offset_in_buf;
    assert_eq!(u64::from_le_bytes(stack_buf[sp..sp + 8].try_into().unwrap()), 2);
    // Verify auxv contains AT_PAGESZ=4096, AT_ENTRY, AT_HWCAP, & AT_RANDOM!
    let aux_start = sp + (1 + 2 + 1 + 1 + 1) * 8;
    let mut found_pagesz = false;
    let mut found_entry = false;
    let mut found_hwcap = false;
    let mut found_random = false;
    for k in 0..6 {
        let key = u64::from_le_bytes(stack_buf[aux_start + k * 16..aux_start + k * 16 + 8].try_into().unwrap());
        let val = u64::from_le_bytes(stack_buf[aux_start + k * 16 + 8..aux_start + k * 16 + 16].try_into().unwrap());
        if key == AT_PAGESZ && val == 4096 { found_pagesz = true; }
        if key == AT_ENTRY && val == img.entry_va { found_entry = true; }
        if key == AT_HWCAP && val != 0 { found_hwcap = true; }
        if key == AT_RANDOM && val == layout.at_random_va { found_random = true; }
    }
    assert!(found_pagesz && found_entry && found_hwcap && found_random);

    // 6. ARM64 Frame-Pointer Crash Backtrace Unwinder!
    let mut fp_stack = vec![0u8; 512];
    let base_va = 0x0000_6FFF_FE00u64;
    // Frame 0 @ off 0x20 -> prev_fp = base + 0x60, lr = 0x1111_0001
    fp_stack[0x20..0x28].copy_from_slice(&(base_va + 0x60).to_le_bytes());
    fp_stack[0x28..0x30].copy_from_slice(&0x1111_0001u64.to_le_bytes());
    // Frame 1 @ off 0x60 -> prev_fp = base + 0xA0, lr = 0x2222_0002
    fp_stack[0x60..0x68].copy_from_slice(&(base_va + 0xA0).to_le_bytes());
    fp_stack[0x68..0x70].copy_from_slice(&0x2222_0002u64.to_le_bytes());
    // Frame 2 @ off 0xA0 -> prev_fp = 0 (root), lr = 0x3333_0003
    fp_stack[0xA0..0xA8].copy_from_slice(&0u64.to_le_bytes());
    fp_stack[0xA8..0xB0].copy_from_slice(&0x3333_0003u64.to_le_bytes());

    let mut pcs = [0u64; MAX_BACKTRACE_FRAMES];
    let depth = unwind_arm64_backtrace(base_va + 0x20, base_va, &fp_stack, &mut pcs);
    assert_eq!(depth, 3);
    assert_eq!(&pcs[..3], &[0x1111_0001, 0x2222_0002, 0x3333_0003]);

    let _ = vmm1.destroy(&mut buddy);
    let _ = vmm2.destroy(&mut buddy);
}

#[test]
fn stage84_stress_benchmark_pie_relocations_and_symbol_resolution() {
    let mut buddy = BuddyAllocator8GiB::new_empty();
    buddy.init_ram(0x8000_0000, 128 * 1024 * 1024, 0);
    let mut cache = NdylibSharedCache::new();
    let (lib, _, _) = cache.register_library("libn7c.ndylib", 4, &mut buddy).unwrap();
    cache.export_symbol(lib, "malloc", 0x100).unwrap();
    cache.export_symbol(lib, "free", 0x200).unwrap();
    cache.export_symbol(lib, "memcpy", 0x300).unwrap();

    let mut img = vec![0u8; 4096];
    let relas = [
        Elf64Rela::new(0x100, 0, R_AARCH64_RELATIVE, 0x50),
        Elf64Rela::new(0x108, 0, R_AARCH64_GLOB_DAT, 0),
        Elf64Rela::new(0x110, 1, R_AARCH64_JUMP_SLOT, 0),
        Elf64Rela::new(0x118, 2, R_AARCH64_JUMP_SLOT, 0),
    ];
    let syms = ["malloc", "free", "memcpy"];

    let t0 = Instant::now();
    let mut total = 0usize;
    for i in 0..25_000u64 {
        let base = std::hint::black_box(0x1000_0000 + (i << 12));
        total += apply_aarch64_rela(&mut img, base, &relas, &syms, &cache).unwrap();
    }
    let reloc_us = t0.elapsed().as_micros();
    assert_eq!(total, 100_000);

    println!(
        "[STAGE-84 STRESS] 100,000x ARM64 PIE/PLT Relocations + .ndylib Symbol Resolve: {} us ({:.2} ns/reloc)",
        reloc_us,
        (reloc_us as f64 * 1000.0) / 100_000.0
    );
}
