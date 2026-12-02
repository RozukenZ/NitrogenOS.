//! Bare-metal AArch64 (ARM64) callee-saved context switch routine.

use core::arch::asm;

use crate::arch::context::{FullHardwareContext, TaskContext};

/*
 The x86_64 sibling lives next door; this one is the ARM64 main character (NitrogenOS mobile target)!
 Per AAPCS64, we save all callee-saved registers `x19..x30` (including `x29` FP and `x30` LR) plus
 `sp` into `old` (`x0`), then reload the whole crew from `new` (`x1`).
 Byte offsets match `#[repr(C)] TaskContext` down to the last bit (touch the struct, break reality):
 - offset 8       : `stack_pointer` (`sp`)
 - offset 24..112 : `saved_gprs[0..12]` (`x19..x30`, paired neatly via `stp`/`ldp`)

 NOTE: Compiled strictly for bare-metal `aarch64-unknown-none`.
 FUTURE FIX: Add `ttbr0_el1` swap + `dsb ish; tlbi vmalle1is; isb` when hopping across AppSandboxes
             on real mobile silicon.
                "ARM64 context switch smooth as butter!"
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

/// Stage-76: Full ARM64 Hardware Context Switch preserving **Callee-Saved GPRs (`x19..x30 + sp`),
/// Callee-Saved NEON/FP (`d8..d15` + `FPCR`/`FPSR`), Thread-Local Storage (`TPIDR_EL0`), AND
/// Per-PID Address Space (`TTBR0_EL1` + ASID with `dsb ish; isb`)**!
///
/// # Safety
/// Both `old` and `new` must point to valid 16-byte aligned [`FullHardwareContext`] structs.
#[no_mangle]
pub unsafe extern "C" fn switch_full_context_aarch64(
    old: *mut FullHardwareContext,
    new: *const FullHardwareContext,
) {
    asm!(
        ".arch_extension fp",
        // 1. Save SP & x19..x30 into old.gpr (offsets 8, 24..112)
        "mov x9, sp",
        "str x9, [x0, #8]",
        "stp x19, x20, [x0, #24]",
        "stp x21, x22, [x0, #40]",
        "stp x23, x24, [x0, #56]",
        "stp x25, x26, [x0, #72]",
        "stp x27, x28, [x0, #88]",
        "stp x29, x30, [x0, #104]",

        // 2. Save AAPCS64 callee-saved FP/NEON registers d8..d15 into old.neon_v[8..16] (offsets 256..368)
        //    and FPCR/FPSR/TPIDR_EL0 (offsets 640, 648, 664)
        "stp d8,  d9,  [x0, #256]",
        "stp d10, d11, [x0, #288]",
        "stp d12, d13, [x0, #320]",
        "stp d14, d15, [x0, #352]",
        "mrs x10, fpcr",
        "mrs x11, fpsr",
        "str x10, [x0, #640]",
        "str x11, [x0, #648]",
        "mrs x12, tpidr_el0",
        "str x12, [x0, #664]",

        // 3. Switch TTBR0_EL1 + ASID only when new.ttbr0_el1 != 0 and differs from old.ttbr0_el1!
        "ldr x13, [x1, #656]",
        "cbz x13, 2f",
        "ldr x14, [x0, #656]",
        "cmp x13, x14",
        "b.eq 2f",
        "msr ttbr0_el1, x13",
        "dsb ish",
        "isb",
        "2:",

        // 4. Restore FP/NEON d8..d15, FPCR/FPSR, and TPIDR_EL0 from new
        "ldp d8,  d9,  [x1, #256]",
        "ldp d10, d11, [x1, #288]",
        "ldp d12, d13, [x1, #320]",
        "ldp d14, d15, [x1, #352]",
        "ldr x10, [x1, #640]",
        "ldr x11, [x1, #648]",
        "msr fpcr, x10",
        "msr fpsr, x11",
        "ldr x12, [x1, #664]",
        "msr tpidr_el0, x12",

        // 5. Restore x19..x30 & SP from new.gpr
        "ldp x19, x20, [x1, #24]",
        "ldp x21, x22, [x1, #40]",
        "ldp x23, x24, [x1, #56]",
        "ldp x25, x26, [x1, #72]",
        "ldp x27, x28, [x1, #88]",
        "ldp x29, x30, [x1, #104]",
        "ldr x9, [x1, #8]",
        "mov sp, x9",
        in("x0") old,
        in("x1") new,
        out("x9") _,
        out("x10") _,
        out("x11") _,
        out("x12") _,
        out("x13") _,
        out("x14") _,
        options(nostack),
    );
}
