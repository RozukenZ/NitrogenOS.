//! AArch64 EL1 Exception Vector Table layout and `VBAR_EL1` loader.

use core::arch::asm;

/*
 Foundation for the AArch64 EL1 (Kernel Mode) Exception Vector Table.
 ARM64 demands 2048-byte alignment (bottom 11 bits MUST be zero) — misalign it and `VBAR_EL1`
 silently chops off the low bits and yeets your CPU into random memory on the first trap!

 NOTE: Provides the 2 KiB-aligned descriptor layout and `load_vbar_el1`.
       The 16 assembly `b handler` slots (Sync/IRQ/FIQ/SError x 4 exception levels) land
       alongside the ARM Generic Timer in Stage-3.
 FUTURE FIX: Add `.balign 0x80` `global_asm!` vector stubs + read `ESR_EL1`/`FAR_EL1`
             so ARM64 traps route straight into `arch::interrupts::handle_exception()`.
                "Align to 2 KiB or wake up in EL1 Abort purgatory!"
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
