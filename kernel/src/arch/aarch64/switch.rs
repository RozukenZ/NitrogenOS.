//! Bare-metal AArch64 (ARM64) callee-saved context switch routine.

use core::arch::asm;

use crate::arch::context::TaskContext;

/*
 Kalau yang di atas tadi buat x86_64, yang ini versi ARM64 (target utama HP NitrogenOS)!
 Sesuai AAPCS64, kita simpan semua register callee-saved `x19` sampai `x30` (termasuk `x29` FP
 dan `x30` LR) plus `sp` ke `old` (`x0`), lalu muat ulang semuanya dari `new` (`x1`).
 Offset byte cocok 100% dengan `#[repr(C)] TaskContext`:
 - offset 8   : `stack_pointer` (`sp`)
 - offset 24..112 : `saved_gprs[0..12]` (`x19..x30`, disimpan berpasangan pakai `stp`/`ldp`)

 NOTE: Hanya dikompilasi pada target bare-metal `aarch64-unknown-none`.
 FUTURE FIX: Tambahkan pergantian `ttbr0_el1` + `dsb ish; tlbi vmalle1is; isb` saat beralih
             antar AppSandbox berbeda di hardware mobile.
                "ARM64 mulus jaya!"
                                                    - 20/11/2026: RozukenZ
 */

/// Switches execution from `old` context to `new` context on AArch64 bare-metal.
///
/// # Safety
/// Both `old` and `new` must point to valid, non-aliasing [`TaskContext`] structs,
/// and `new.stack_pointer` must be 16-byte aligned.
#[no_mangle]
pub unsafe extern "C" fn switch_context_aarch64(old: *mut TaskContext, new: *const TaskContext) {
    asm!(
        // Save SP into `old.stack_pointer` (offset 8) via scratch register x9
        "mov x9, sp",
        "str x9, [x0, #8]",
        // Save x19..x30 into `old.saved_gprs` (offset 24..112)
        "stp x19, x20, [x0, #24]",
        "stp x21, x22, [x0, #40]",
        "stp x23, x24, [x0, #56]",
        "stp x25, x26, [x0, #72]",
        "stp x27, x28, [x0, #88]",
        "stp x29, x30, [x0, #104]",

        // Restore x19..x30 from `new.saved_gprs`
        "ldp x19, x20, [x1, #24]",
        "ldp x21, x22, [x1, #40]",
        "ldp x23, x24, [x1, #56]",
        "ldp x25, x26, [x1, #72]",
        "ldp x27, x28, [x1, #88]",
        "ldp x29, x30, [x1, #104]",
        // Restore SP from `new.stack_pointer`
        "ldr x9, [x1, #8]",
        "mov sp, x9",
        in("x0") old,
        in("x1") new,
        out("x9") _,
        options(nostack),
    );
}
