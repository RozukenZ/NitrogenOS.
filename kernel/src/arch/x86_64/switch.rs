//! Bare-metal x86_64 callee-saved context switch routine.

use core::arch::asm;

use crate::arch::context::TaskContext;

/*
 Raw assembly that actually hot-swaps x86_64 CPU registers from `old` to `new` whenever
 `SystemClock` calls time! Byte offsets are hardcoded to `#[repr(C)] TaskContext` (reorder a
 field and enjoy debugging random RIPs at 3 AM):
 - offset 8      : `stack_pointer` (`rsp`)
 - offset 24..64 : `saved_gprs[0..6]` (`rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`)

 NOTE: Compiled strictly for bare-metal `x86_64-unknown-none`.
 FUTURE FIX: Add `cr3` address-space switch + lazy `fxsave`/`fxrstor` FPU save once full
             multi-process userspace goes live in QEMU.
                "Blink and you missed the register swap!"
                                                    - 20/11/2026: RozukenZ
 */

/// Switches execution from `old` context to `new` context on x86_64 bare-metal.
///
/// # Safety
/// Both `old` and `new` must point to valid, non-aliasing [`TaskContext`] structs,
/// and `new.stack_pointer` must point to a valid kernel stack frame with a return address.
#[no_mangle]
pub unsafe extern "C" fn switch_context_x86_64(old: *mut TaskContext, new: *const TaskContext) {
    asm!(
        // Save current task's stack pointer & callee-saved registers into `old` (`rdi`)
        "mov [rdi + 8], rsp",
        "mov [rdi + 24], rbx",
        "mov [rdi + 32], rbp",
        "mov [rdi + 40], r12",
        "mov [rdi + 48], r13",
        "mov [rdi + 56], r14",
        "mov [rdi + 64], r15",

        // Restore next task's callee-saved registers & stack pointer from `new` (`rsi`)
        "mov rbx, [rsi + 24]",
        "mov rbp, [rsi + 32]",
        "mov r12, [rsi + 40]",
        "mov r13, [rsi + 48]",
        "mov r14, [rsi + 56]",
        "mov r15, [rsi + 64]",
        "mov rsp, [rsi + 8]",
        in("rdi") old,
        in("rsi") new,
        options(nostack),
    );
}
