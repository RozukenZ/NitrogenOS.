//! Stage-9 ARM64 Hardware MMU with L2 2 MiB Kernel vs EL0 Sandbox Hardware Isolation!

use core::arch::asm;

/*
 Di Stage-9 ini Hardware MMU ARM64 kita naik level dari blok raksasa 1 GiB jadi tabel L1 -> L2
 (blok 2 MiB) supaya memori Kernel dan Userspace EL0 beneran terpisah di level SILIKON CPU:
 - L1[0] (`0x0000_0000..0x3FFF_FFFF`): Device MMIO (PL011, GICv2, fw_cfg) -> EL1 ONLY, PXN+UXN!
 - L1[1] -> menunjuk ke `EARLY_L2_TABLE` (512 x 2 MiB = 1 GiB RAM):
   * L2[0..1] (`0x4000_0000..0x403F_FFFF`, 4 MiB): Kernel + Framebuffer + Stack -> EL1 ONLY (`AP=0b00`, `UXN=1`)!
   * L2[2]    (`0x4040_0000..0x405F_FFFF`, 2 MiB): **Hardware EL0 Userspace Sandbox** -> `AP_EL0_RW` + **`PXN=1`** (Kernel tidak boleh eksekusi kode user, User boleh eksekusi di sini, User TIDAK BISA baca/tulis Kernel!)
   * L2[3..255] (`0x4060_0000..0x5FFF_FFFF`): Sisa 506 MiB RAM HP + QEMU DTB -> EL1 ONLY (`AP=0b00`, `UXN=1`)!

 NOTE: Masih identity-mapped pada `TTBR0_EL1` agar integrasi DMA `ramfb` & EL0 demo mulus.
 FUTURE FIX: Pecah tiap sandbox aplikasi jadi `TTBR0_EL1` 4 KiB terpisah per-PID dengan ASID.
                "Kernel & User terpisah di silikon!"
                                                    - 20/11/2026: RozukenZ
 */

/// `MAIR_EL1`: Attr0 = 0x00 (Device-nGnRnE), Attr1 = 0xFF (Normal WB Inner/Outer RW-Allocate).
const MAIR_VALUE: u64 = 0x0000_0000_0000_FF00;

/// `TCR_EL1`: 39-bit VA (`T0SZ=25`), 4 KiB granule (`TG0=0`), Inner-Shareable WB (`SH0=3, IRGN0=1, ORGN0=1`),
/// `EPD1=1` (disable TTBR1 walks for now), `IPS=0b010` (40-bit PA = 1 TiB).
const TCR_VALUE: u64 =
    (2u64 << 32) | (1u64 << 23) | (0u64 << 14) | (3u64 << 12) | (1u64 << 10) | (1u64 << 8) | 25u64;

const BLOCK_VALID: u64 = 0b01;
const TABLE_VALID: u64 = 0b11;
const PAGE_VALID: u64 = 0b11;
const ATTR_IDX_DEVICE: u64 = 0 << 2;
const ATTR_IDX_NORMAL: u64 = 1 << 2;
const AP_EL0_RW: u64 = 1 << 6; // AP[2:1] = 0b01 -> Read/Write at both EL1 and EL0
const AP_EL0_RO: u64 = 3 << 6; // AP[2:1] = 0b11 -> Read-Only at both EL1 and EL0 (Strict W^X!)
const SH_INNER_SHAREABLE: u64 = 3 << 8;
const ACCESS_FLAG: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

const RAM_BASE: u64 = 0x4000_0000;
const BLOCK_2MIB: u64 = 2 * 1024 * 1024;
const PAGE_4KIB: u64 = 4096;

#[repr(C, align(4096))]
pub struct PageTable512 {
    entries: [u64; 512],
}

#[no_mangle]
pub static mut __nitrogen_early_l1_table: PageTable512 = PageTable512 { entries: [0; 512] };
static mut EARLY_L2_TABLE: PageTable512 = PageTable512 { entries: [0; 512] };
/// Stage-82 (Closes S14 RWX!): Dedicated L3 4 KiB page tables for EL0 Sandbox Slot A & Slot B
/// enforcing SILICON-LEVEL Strict Hardware W^X (NEVER both Writable & Executable!).
static mut EL0_SLOT_A_L3_TABLE: PageTable512 = PageTable512 { entries: [0; 512] };
static mut EL0_SLOT_B_L3_TABLE: PageTable512 = PageTable512 { entries: [0; 512] };

/// Configures L1 -> L2 page tables (with hardware EL1/EL0 isolation) and enables MMU + Caches.
///
/// # Safety
/// Must be called once during single-core EL1 early boot on QEMU `virt` / compatible ARM64 map.
pub unsafe fn enable_early_mmu() {
    let l1 = core::ptr::addr_of_mut!(__nitrogen_early_l1_table);
    let l2 = core::ptr::addr_of_mut!(EARLY_L2_TABLE);

    // L1[0]: 0x0000_0000..0x3FFF_FFFF -> Device MMIO (PL011, GICv2, fw_cfg), EL1 ONLY + PXN + UXN!
    (*l1).entries[0] = 0x0000_0000 | UXN | PXN | ACCESS_FLAG | ATTR_IDX_DEVICE | BLOCK_VALID;

    /*
     KODE LAMA STAGE-8 (DIKOMEN BUAT BELAJAR):
     // (*l1).entries[1] = 0x4000_0000 | ACCESS_FLAG | SH_INNER_SHAREABLE | ATTR_IDX_NORMAL | BLOCK_VALID;
     //
     // KENAPA DI-UPGRADE KE TABEL L2 (2 MiB BLOCKS) DI STAGE-9:
     // Kalau seluruh 1 GiB RAM pakai 1 entry L1 saja, kita gak bisa membedakan mana halaman
     // Kernel (EL1-only) dan mana halaman Userspace (EL0)! Dengan L2 Table di bawah ini,
     // hanya blok L2[2] (`0x4040_0000`) yang diberi izin `AP_EL0_RW` + `PXN=1`, sedangkan memori
     // kernel & MMIO tetap terkunci rapat untuk EL1!
     */
    for idx in 0..512usize {
        let phys = RAM_BASE + (idx as u64) * BLOCK_2MIB;
        /*
         KODE LAMA STAGE-9..60 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
         // if idx == 2 || idx == 3 { // L2[2] 0x4040_0000 & L2[3] 0x4060_0000 (Kernel max hanya 4 MiB!)
         // KENAPA DIRELOKASI DI STAGE-61:
         // Akhir ELF kernel sudah mencapai `0x403F_2AA0` (sisa 53 KiB sebelum 0x4040_0000).
         // Dengan memindahkan Dual EL0 Sandbox ke L2[4] (`0x4080_0000`) & L2[5] (`0x40A0_0000`),
         // Kernel EL1-only kini memiliki jendela lega 8 MiB (`0x4000_0000..0x407F_FFFF`, +4 MiB ruang napas!),
         // tetap 4 MiB aman di bawah ASID tables (`0x4100_0000`) & FHD VRAM (`0x4200_0000`)!
         */
        /*
         KODE LAMA STAGE-61..81 (BLOK L2[4..5] RWX TANPA UXN — MELANGGAR STRICT HARDWARE W^X CELAH S14!):
         // if idx == 4 || idx == 5 {
         //     (*l2).entries[idx] =
         //         phys | PXN | ACCESS_FLAG | SH_INNER_SHAREABLE | AP_EL0_RW | ATTR_IDX_NORMAL | BLOCK_VALID;
         // }
         //
         // CATATAN AUDIT STAGE-82 (JANGAN ULANGI!):
         // Memetakan blok 2 MiB EL0 dengan `AP_EL0_RW` tanpa `UXN` membuat seluruh 2 MiB bersifat RWX
         // (Writable + Executable) di level silikon! Kini L2[4] & L2[5] dipecah menjadi tabel L3 4 KiB
         // dengan penegakan Strict Hardware W^X: seluruh halaman dimulai `RW + UXN=1 + PXN=1`, dan halaman
         // kode hanya di-flip menjadi `AP_EL0_RO + UXN=0 + PXN=1` tepat sebelum `eret`!
         */
        /*
         KODE LAMA STAGE-61..88 (EL0 SANDBOX DI L2[4..5] `0x4080_0000` — JENDELA KERNEL HANYA 8 MiB!):
         // if idx == 4 || idx == 5 { ... }
         //
         // KENAPA DIPERLUAS DI STAGE-89 (JENDELA KERNEL 8 MiB -> 32 MiB!):
         // Kernel EL1-only diperluas 4x menjadi **32 MiB penuh (`0x4000_0000..0x41FF_FFFF`, `L2[0..15]`)**!
         // Dual Hardware EL0 Sandbox Strict-W^X L3 dipindah bersih ke **`L2[88]` (`0x4B00_0000`) &
         // `L2[89]` (`0x4B20_0000`)**, tepat setelah 32 MiB Media RAM (`0x4900_0000..0x4AFF_FFFF`),
         // memberi ruang napas +26.9 MiB bebas untuk pertumbuhan kernel!
         */
        if idx == 88 || idx == 89 {
            let l3_tbl = if idx == 88 {
                core::ptr::addr_of_mut!(EL0_SLOT_A_L3_TABLE)
            } else {
                core::ptr::addr_of_mut!(EL0_SLOT_B_L3_TABLE)
            };
            for p in 0..512usize {
                let page_pa = phys + (p as u64) * PAGE_4KIB;
                // Default Strict W^X: Read-Write + Non-Executable (`UXN=1, PXN=1`)!
                (*l3_tbl).entries[p] = page_pa
                    | UXN
                    | PXN
                    | ACCESS_FLAG
                    | SH_INNER_SHAREABLE
                    | AP_EL0_RW
                    | ATTR_IDX_NORMAL
                    | PAGE_VALID;
            }
            (*l2).entries[idx] = (l3_tbl as u64) | TABLE_VALID;
        } else {
            // Kernel (0x4000_0000..0x41FF_FFFF = 32 MiB!) + VRAM + Media RAM + Rest of 8 GiB: EL1-only, UXN=1!
            (*l2).entries[idx] =
                phys | UXN | ACCESS_FLAG | SH_INNER_SHAREABLE | ATTR_IDX_NORMAL | BLOCK_VALID;
        }
    }

    // L1[1]: Table descriptor pointing to `EARLY_L2_TABLE` covering 0x4000_0000..0x7FFF_FFFF (1st GiB RAM).
    (*l1).entries[1] = (l2 as u64) | TABLE_VALID;

    // Stage-32 Orange Pi 5 (RK3588S 8 GB LPDDR4/4X RAM):
    // Map remaining 7 GiB (`L1[2..=8]`: `0x8000_0000..0x2_3FFF_FFFF`) as 1 GiB Normal Cacheable EL1-only blocks
    // so the full 8192 MiB of Orange Pi 5 RAM is hardware-mapped with ZERO extra page-table memory!
    let mut gb = 2u64;
    while gb <= 8 {
        let phys = gb << 30;
        (*l1).entries[gb as usize] =
            phys | UXN | ACCESS_FLAG | SH_INNER_SHAREABLE | ATTR_IDX_NORMAL | BLOCK_VALID;
        gb += 1;
    }

    let ttbr0 = l1 as u64;
    asm!(
        "msr mair_el1, {mair}",
        "msr tcr_el1, {tcr}",
        "msr ttbr0_el1, {ttbr0}",
        "dsb ish",
        "isb",
        "mrs {sctlr}, sctlr_el1",
        "orr {sctlr}, {sctlr}, #(1 << 0)",   // M: MMU Enable
        "orr {sctlr}, {sctlr}, #(1 << 2)",   // C: Data Cache Enable
        "orr {sctlr}, {sctlr}, #(1 << 12)",  // I: Instruction Cache Enable
        "msr sctlr_el1, {sctlr}",
        "isb",
        mair = in(reg) MAIR_VALUE,
        tcr = in(reg) TCR_VALUE,
        ttbr0 = in(reg) ttbr0,
        sctlr = out(reg) _,
        options(nostack),
    );
}

/// Stage-26: Cleans `L1` & `L2` hardware page tables from Core 0's D-Cache to Point of Coherency
/// (`dc cvac`) BEFORE calling `PSCI CPU_ON` so secondary cores starting with MMU=OFF see 100% valid PTEs!
///
/// # Safety
/// Must be called from Core 0 after [`enable_early_mmu`] and before booting secondary cores.
pub unsafe fn clean_tables_for_smp() {
    let l1_base = core::ptr::addr_of!(__nitrogen_early_l1_table) as usize;
    let l2_base = core::ptr::addr_of!(EARLY_L2_TABLE) as usize;
    let l3a_base = core::ptr::addr_of!(EL0_SLOT_A_L3_TABLE) as usize;
    let l3b_base = core::ptr::addr_of!(EL0_SLOT_B_L3_TABLE) as usize;
    let mut off = 0usize;
    while off < 4096 {
        asm!("dc cvac, {}", in(reg) (l1_base + off), options(nostack));
        asm!("dc cvac, {}", in(reg) (l2_base + off), options(nostack));
        asm!("dc cvac, {}", in(reg) (l3a_base + off), options(nostack));
        asm!("dc cvac, {}", in(reg) (l3b_base + off), options(nostack));
        off += 64;
    }
    asm!("dsb sy", "isb", options(nostack));
}

/// Stage-82/89 (Strict Hardware W^X): Flips an EL0 code page (`0x4B00_0000` / `0x4B20_0000`) to
/// **`RW + UXN=1 + PXN=1`** (writable ONLY, non-executable!) while EL1 loads or wipes opcodes!
pub unsafe fn set_el0_code_page_rw_noexec(code_addr: usize) {
    let (l3_tbl, slot_base) = if code_addr >= 0x4B20_0000 && code_addr < 0x4B40_0000 {
        (core::ptr::addr_of_mut!(EL0_SLOT_B_L3_TABLE), 0x4B20_0000usize)
    } else if code_addr >= 0x4B00_0000 && code_addr < 0x4B20_0000 {
        (core::ptr::addr_of_mut!(EL0_SLOT_A_L3_TABLE), 0x4B00_0000usize)
    } else {
        return;
    };
    let page_idx = (code_addr - slot_base) / (PAGE_4KIB as usize);
    let page_pa = (slot_base + page_idx * (PAGE_4KIB as usize)) as u64;
    (*l3_tbl).entries[page_idx] = page_pa
        | UXN
        | PXN
        | ACCESS_FLAG
        | SH_INNER_SHAREABLE
        | AP_EL0_RW
        | ATTR_IDX_NORMAL
        | PAGE_VALID;
    asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack));
}

/// Stage-82/89 (Strict Hardware W^X): Locks an EL0 code page to **`RO + UXN=0 + PXN=1`** (executable ONLY,
/// read-only — ZERO RWX window!) right before `eret` into EL0!
pub unsafe fn set_el0_code_page_ro_exec(code_addr: usize) {
    let (l3_tbl, slot_base) = if code_addr >= 0x4B20_0000 && code_addr < 0x4B40_0000 {
        (core::ptr::addr_of_mut!(EL0_SLOT_B_L3_TABLE), 0x4B20_0000usize)
    } else if code_addr >= 0x4B00_0000 && code_addr < 0x4B20_0000 {
        (core::ptr::addr_of_mut!(EL0_SLOT_A_L3_TABLE), 0x4B00_0000usize)
    } else {
        return;
    };
    let page_idx = (code_addr - slot_base) / (PAGE_4KIB as usize);
    let page_pa = (slot_base + page_idx * (PAGE_4KIB as usize)) as u64;
    (*l3_tbl).entries[page_idx] = page_pa
        | PXN
        | ACCESS_FLAG
        | SH_INNER_SHAREABLE
        | AP_EL0_RO
        | ATTR_IDX_NORMAL
        | PAGE_VALID;
    asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack));
}

/// Returns `true` if the ARM64 hardware MMU (`SCTLR_EL1.M`, bit 0) is currently active.
pub fn is_mmu_enabled() -> bool {
    let sctlr: u64;
    // SAFETY: Reading `SCTLR_EL1` at EL1 has no side effects.
    unsafe {
        asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack, preserves_flags));
    }
    (sctlr & 1) != 0
}
