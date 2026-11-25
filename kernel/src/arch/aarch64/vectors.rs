//! AArch64 EL1 Exception Vector Table layout and `VBAR_EL1` loader.

use core::arch::asm;

/*
 Jadi Gini ini dibawah ini adalah fondasi Exception Vector Table untuk AArch64 (ARM64) di level
 EL1 (Kernel Mode). Di ARM64, alamat tabel vektor wajib 2048-byte aligned (11 bit bawah harus 0),
 kalau nggak aligned nanti register `VBAR_EL1` mengabaikan bit bawah dan lompat ke alamat nyasar!

 NOTE: Ini baru menyediakan descriptor layout 2 KiB-aligned dan fungsi `load_vbar_el1`.
       Entry assembly `b handler` untuk 16 slot (Sync/IRQ/FIQ/SError x 4 exception levels)
       akan dipasang bareng ARM Generic Timer di Stage-3.
 FUTURE FIX: Tambah blok `.balign 0x80` global_asm! vector stubs + baca `ESR_EL1`/`FAR_EL1`
             biar trap ARM64 langsung masuk ke `arch::interrupts::handle_exception()`.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/// ARM64 mandates 2 KiB alignment (`0x800`) for `VBAR_EL1`.
pub const VBAR_ALIGNMENT: usize = 2048;

/// Placeholder 2 KiB-aligned EL1 vector table region (16 vectors x 128 bytes each).
#[repr(C, align(2048))]
pub struct El1VectorTable {
    slots: [[u8; 128]; 16],
}

impl El1VectorTable {
    pub const fn empty() -> Self {
        Self {
            slots: [[0u8; 128]; 16],
        }
    }

    pub fn base_address(&self) -> usize {
        self as *const Self as usize
    }
}

/// Writes `base_addr` into `VBAR_EL1` and executes an instruction barrier (`isb`).
///
/// # Safety
/// `base_addr` must be 2048-byte aligned and point to a valid EL1 exception vector table
/// containing executable ARM64 vector entries.
pub unsafe fn load_vbar_el1(base_addr: usize) {
    debug_assert_eq!(base_addr & (VBAR_ALIGNMENT - 1), 0);
    asm!(
        "msr vbar_el1, {addr}",
        "isb",
        addr = in(reg) base_addr,
        options(nomem, nostack, preserves_flags),
    );
}
