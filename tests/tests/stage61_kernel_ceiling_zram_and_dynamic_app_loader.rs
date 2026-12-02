//! Stage-61 Verification:
//! 1. **Relocated Kernel Ceiling (`0x4080_0000`, +4 MiB Breathing Room!)**:
//!    `KERNEL_EL1_RAM_END == 0x4080_0000`, `EL0_SLOT_A_ENTRY == 0x4080_0000`, `EL0_SLOT_B_ENTRY == 0x40A0_0000`,
//!    and `AsidAddressSpaceTable` shields the ENTIRE 8 MiB EL1 kernel window (`0x4000_0000..0x407F_FFFF`)!
//! 2. **`zRAM-Lite` Frozen-App RAM Compressor (`mm::zram`)**: Compresses 4 KiB frozen app pages
//!    by >90%, rejects corrupt/tampered streams, restores bit-for-bit identically, & scrubs on `purge_pid`!
//! 3. **Dynamic `.app` Bundle Loader -> Per-PID `TTBR0_EL1` + ASID (`loader::app_dynamic`)**:
//!    Loads our REAL LLVM AOT-compiled `assets/apps/Calculator.app` (`95,184 B`) directly into an
//!    isolated `TTBR0_EL1` + ASID space with strict W^X (`PXN=1`, `.text` RO+X, `.data`/stack RW+NX)
//!    & verifies complete physical disjointness between two simultaneously loaded `.app` instances!

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::loader::app_dynamic::{
    load_dot_app_into_asid, unload_dot_app_from_asid, DYNAMIC_APP_STACK_VA,
};
use nitrogen_kernel::loader::elf_disk::{EL0_SLOT_A_ENTRY, EL0_SLOT_B_ENTRY};
use nitrogen_kernel::mm::asid_space::{
    AsidAddressSpaceTable, AsidMapError, UserPageRole, KERNEL_EL1_RAM_END, KERNEL_EL1_RAM_START,
    L3_PXN, L3_UXN,
};
use nitrogen_kernel::mm::zram::{
    zram_compress_page, zram_decompress_page, ZramError, ZramSwapPool, ZRAM_PAGE_BYTES,
};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

/// Real LLVM AOT-compiled ARM64 `Calculator.app` bundle on disk!
const REAL_CALCULATOR_APP: &[u8] = include_bytes!("../../assets/apps/Calculator.app");

#[test]
fn stage61_relocated_8mib_kernel_ceiling_shields_entire_el1_ram_window() {
    assert_eq!(KERNEL_EL1_RAM_START, 0x4000_0000);
    /*
     LEGACY STAGE-61..88 (8 MiB Kernel Window — COMMENTED OUT FOR LORE!):
     // assert_eq!(KERNEL_EL1_RAM_END, 0x4080_0000);
     // assert_eq!(EL0_SLOT_A_ENTRY, 0x4080_0000);
     // assert_eq!(EL0_SLOT_B_ENTRY, 0x40A0_0000);
     // let _ = tbl.create_space(pid, 0x4100_0000).unwrap();
     // assert!(tbl.map_user_page(pid, 0x0040_0000, 0x4110_0000, UserPageRole::UserCode, false, true).is_ok());
     STAGE-89 UPGRADE: Kernel EL1 RAM window hit the gym and grew 4x to 32 MiB (`0x4000_0000..0x41FF_FFFF`)!
     */
    assert_eq!(KERNEL_EL1_RAM_END, 0x4200_0000); // Stage-89: Full 32 MiB EL1 Kernel Window!
    assert_eq!(EL0_SLOT_A_ENTRY, 0x4B00_0000);
    assert_eq!(EL0_SLOT_B_ENTRY, 0x4B20_0000);

    let mut tbl = AsidAddressSpaceTable::new();
    let pid = ProcessId(610);
    let _ = tbl.create_space(pid, 0x4B40_0000).unwrap();

    // Mapping ANY page inside the 32 MiB kernel window (including 0x4050_0000, 0x407F_F000, & 0x41FF_F000!) MUST be forbidden!
    assert_eq!(
        tbl.map_user_page(pid, 0x0040_0000, 0x4050_0000, UserPageRole::UserData, true, false),
        Err(AsidMapError::KernelMemoryForbidden)
    );
    assert_eq!(
        tbl.map_user_page(pid, 0x0040_0000, 0x407F_F000, UserPageRole::UserData, true, false),
        Err(AsidMapError::KernelMemoryForbidden)
    );
    assert_eq!(
        tbl.map_user_page(pid, 0x0040_0000, 0x41FF_F000, UserPageRole::UserData, true, false),
        Err(AsidMapError::KernelMemoryForbidden)
    );
    // Physical frames in the relocated EL0 dynamic pool (`0x4B60_0000`) succeed cleanly!
    assert!(tbl
        .map_user_page(pid, 0x0040_0000, 0x4B60_0000, UserPageRole::UserCode, false, true)
        .is_ok());
}

#[test]
fn stage61_zram_lite_compresses_frozen_pages_over_90_pct_and_restores_exact_bytes() {
    let mut zram = ZramSwapPool::new();
    let pid = ProcessId(108);

    // Typical sparse mobile app state page (mostly zeros + live state structs)
    let mut page = [0u8; ZRAM_PAGE_BYTES];
    page[0..24].copy_from_slice(b"NITROGEN_FROZEN_APP_DATA");
    page[512..528].copy_from_slice(&[0xAA; 16]);
    page[2048..2060].copy_from_slice(b"CALC_RES=42!");

    let clen = zram
        .store_frozen_page(pid, 0x0060_0000, &page)
        .expect("Sparse 4 KiB page compresses well under 1 KiB!");
    assert!(clen < 200, "Expected tiny compressed size, got {}B", clen);
    assert!(zram.savings_pct() >= 95, "Expected >=95% RAM savings, got {}%", zram.savings_pct());
    assert_eq!(zram.stored_pages(), 1);

    // Exact bit-for-bit restoration on instant resume!
    let mut restored = [0u8; ZRAM_PAGE_BYTES];
    zram.restore_frozen_page(pid, 0x0060_0000, &mut restored).unwrap();
    assert_eq!(restored, page);
    assert_eq!(zram.stored_pages(), 0);

    // Low-level codec rejects truncated/corrupt streams cleanly
    let mut raw_comp = [0u8; 512];
    let n = zram_compress_page(&page, &mut raw_comp).unwrap();
    let mut out2 = [0u8; ZRAM_PAGE_BYTES];
    assert_eq!(zram_decompress_page(&raw_comp[..n - 1], &mut out2), Err(ZramError::CorruptStream));

    // Purge scrubs remaining compressed pages atomically
    let _ = zram.store_frozen_page(pid, 0x0060_1000, &page).unwrap();
    assert_eq!(zram.purge_pid(pid), 1);
    assert_eq!(zram.stored_pages(), 0);
}

#[test]
fn stage61_dynamic_dot_app_loader_maps_real_llvm_calculator_app_into_isolated_asid_spaces() {
    let mut tbl = AsidAddressSpaceTable::new();
    let pid_a = ProcessId(108);
    let pid_b = ProcessId(109);

    // Load the REAL 95 KiB LLVM AOT `assets/apps/Calculator.app` into TWO isolated ASID spaces!
    let app_a = load_dot_app_into_asid(&mut tbl, pid_a, 0, REAL_CALCULATOR_APP)
        .expect("Real Calculator.app must load cleanly into Per-PID ASID space A!");
    let app_b = load_dot_app_into_asid(&mut tbl, pid_b, 1, REAL_CALCULATOR_APP)
        .expect("Second instance of Calculator.app must load cleanly into Per-PID ASID space B!");

    assert_eq!(app_a.manifest.app_name(), "Calculator.app");
    assert_eq!(app_a.entry_va, 0x0040_0000);
    assert_eq!(app_a.stack_top_va, DYNAMIC_APP_STACK_VA + 4096);
    assert!(app_a.code_pages_mapped >= 1);
    assert_ne!(app_a.asid, app_b.asid);
    assert_ne!(app_a.ttbr0_el1, app_b.ttbr0_el1);

    // Prove 100% physical disjointness between the two isolated `.app` spaces!
    let sp_a = tbl.get_space(pid_a).unwrap();
    let sp_b = tbl.get_space(pid_b).unwrap();
    assert!(sp_a.is_disjoint_from(sp_b));
    let (pa_a, desc_a) = sp_a.translate(0x0040_0000).unwrap();
    let (pa_b, desc_b) = sp_b.translate(0x0040_0000).unwrap();
    assert_ne!(desc_a & L3_PXN, 0, "EL1 must NEVER execute user code (PXN=1)");
    assert_eq!(desc_a & L3_UXN, 0, "EL0 code page must be executable (UXN=0)");
    assert_ne!(desc_b & L3_PXN, 0);
    assert_eq!(desc_b & L3_UXN, 0);
    assert_ne!(pa_a, pa_b);

    // Clean unload reclaims all pages & ASIDs!
    assert!(unload_dot_app_from_asid(&mut tbl, pid_a) >= 2);
    assert!(unload_dot_app_from_asid(&mut tbl, pid_b) >= 2);
    assert_eq!(tbl.active_space_count(), 0);

    // Verify Stage-61 CLI commands work cleanly!
    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("zram-demo", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("app-load-asid", &boot, 1), ShellAction::Continue);
}
