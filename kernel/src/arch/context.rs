//! Stage-5 CPU Context Switch Frame abstraction for x86_64 (`Ring-3`) & AArch64 (`EL0`).

use crate::mm::paging::VirtAddr;
use crate::sandbox::{PrivilegeLevel, KERNEL_HIGHER_HALF_START};

/*
 CPU register bunker (`TaskContext`) saved and restored every time `SystemClock` demands a
 context switch — or when the kernel first kicks an app out of Ring-0/EL1 into Ring-3/EL0!

 NOTE: `TaskContext` stays uniform across architectures (12 callee-saved GPR slots + IP + SP +
       status flags) so host unit tests fly cleanly, while raw `switch_context_asm` plugs in
       per-target in Stage-6.
 FUTURE FIX: Wire naked assembly `switch_context_x86_64` & `switch_context_aarch64` plus lazy
             FPU/NEON save only for userspace apps that actually touch SIMD.
                "Buckle up — dropping into userspace!"
                                                    - 20/11/2026: RozukenZ
 */

/// Default x86_64 user `RFLAGS`: Reserved bit 1 (`0x2`) + Interrupt Enable (`IF = 0x200`).
pub const X86_64_USER_RFLAGS: u64 = 0x0202;

/// Default AArch64 `SPSR_EL1` for returning to `EL0t` with interrupts unmasked (`0x0`).
pub const AARCH64_USER_SPSR_EL0T: u64 = 0x0;

/// Errors emitted while constructing an initial hardware task context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    InvalidEntryAddress,
    InvalidStackAddress,
    UnalignedStackPointer,
}

/// Architecture-neutral saved CPU register snapshot for preemptive context switching.
///
/// Field ordering is deliberately packed without internal padding so bare-metal assembly
/// routines (`switch_context_x86_64` / `switch_context_aarch64`) address fixed byte offsets:
/// - `0`  : `instruction_pointer`
/// - `8`  : `stack_pointer`
/// - `16` : `flags_or_spsr`
/// - `24` : `saved_gprs[0..12]` (96 bytes)
/// - `120`: `privilege` (1 byte + 7 trailing padding bytes = 128 bytes total)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct TaskContext {
    pub instruction_pointer: u64,
    pub stack_pointer: u64,
    pub flags_or_spsr: u64,
    /*
     LEGACY STAGE-5 FIELD ORDER (KEPT AS A CAUTIONARY TALE):
     // pub privilege: PrivilegeLevel, // (1 byte)
     // pub saved_gprs: [u64; 12],     // (8-byte aligned -> compiler sneaks in 7 padding bytes!)
     //
     // WHY THIS OBLITERATES ASSEMBLY CONTEXT SWITCHES:
     // In `#[repr(C)]`, parking a 1-byte `u8` before a `u64` array makes the compiler inject
     // 7 invisible padding bytes, shifting `saved_gprs` from offset 24 to 32! Assembly reading
     // `[rdi + 24]` then loads padding garbage straight into live CPU registers — instant kaboom.
     // Moving `privilege` to the tail kills internal padding dead.
     */
    pub saved_gprs: [u64; 12],
    pub privilege: PrivilegeLevel,
}

const _: () = assert!(core::mem::size_of::<TaskContext>() == 128);

impl TaskContext {
    /// Builds a validated initial userspace (`EL0` / `Ring-3`) execution context.
    ///
    /// Enforces 16-byte stack alignment (mandatory on both System V x86_64 and AAPCS64)
    /// and forbids jumping into kernel higher-half memory from userspace.
    pub fn new_user_entry(
        entry_point: VirtAddr,
        stack_top: VirtAddr,
        flags_or_spsr: u64,
    ) -> Result<Self, ContextError> {
        if entry_point.as_u64() == 0
            || !entry_point.is_canonical()
            || entry_point.as_u64() >= KERNEL_HIGHER_HALF_START
        {
            return Err(ContextError::InvalidEntryAddress);
        }
        if stack_top.as_u64() == 0
            || !stack_top.is_canonical()
            || stack_top.as_u64() >= KERNEL_HIGHER_HALF_START
        {
            return Err(ContextError::InvalidStackAddress);
        }

        /*
         CLASSIC USERSPACE INSTA-CRASH BUG (KEPT FOR ARCHAEOLOGY):
         // // Blindly accepting `stack_top` without checking 16-byte alignment!
         //
         // WHY SILICON IMMEDIATELY SLAPS YOU WITH A FAULT:
         // AArch64 fires an `SP Alignment Fault` the instant `SP` is touched unaligned (`& 0xF != 0`).
         // On x86_64, the first aligned SSE instruction (`movaps`) instantly throws a #GP fault!
         */
        if (stack_top.as_u64() & 0xF) != 0 {
            return Err(ContextError::UnalignedStackPointer);
        }

        Ok(Self {
            instruction_pointer: entry_point.as_u64(),
            stack_pointer: stack_top.as_u64(),
            flags_or_spsr,
            saved_gprs: [0u64; 12],
            privilege: PrivilegeLevel::UserEl0Ring3,
        })
    }

    /// Zeroes all saved general-purpose registers (called on Force Purge to prevent info leaks).
    pub fn scrub_registers(&mut self) {
        self.saved_gprs = [0u64; 12];
        self.instruction_pointer = 0;
        self.stack_pointer = 0;
    }
}

#[cfg(not(target_os = "none"))]
static HOST_CONTEXT_SWITCHES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Architecture-dispatched low-level context switch between `old` and `new`.
///
/// # Safety
/// On bare-metal targets, both pointers must be valid and `new.stack_pointer` must point
/// to a valid, properly aligned kernel/task stack frame.
pub unsafe fn switch_context(old: *mut TaskContext, new: *const TaskContext) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        crate::arch::x86_64::switch::switch_context_x86_64(old, new);
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        crate::arch::aarch64::switch::switch_context_aarch64(old, new);
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = (old, new);
        HOST_CONTEXT_SWITCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Returns the number of simulated host context switches (used by host verification tests).
#[cfg(not(target_os = "none"))]
pub fn host_context_switch_count() -> u64 {
    HOST_CONTEXT_SWITCHES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Stage-76: **Full Hardware Thread Context (`GPR + Full 32×128-bit FP/NEON + TTBR0_EL1/ASID + TLS + Stack Canary`)**!
///
/// Solves Audit Gap #3 (part A):
/// - Preserves 100% backwards-compatibility with the 128-byte `TaskContext` at offset `0..128`.
/// - Adds `neon_v: [[u64; 2]; 32]` (`v0..v31`, offsets `128..640`), `fpcr` (`640`), `fpsr` (`648`),
///   `ttbr0_el1` (`656` for hardware per-PID ASID switching!), `tpidr_el0` (`664` thread-local storage),
///   and `stack_canary` (`672` from `security::aslr`)!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct FullHardwareContext {
    pub gpr: TaskContext,
    pub neon_v: [[u64; 2]; 32],
    pub fpcr: u64,
    pub fpsr: u64,
    pub ttbr0_el1: u64,
    pub tpidr_el0: u64,
    pub stack_canary: u64,
    pub simd_dirty: u8,
    pub _pad: [u8; 7],
}

const _: () = assert!(core::mem::size_of::<FullHardwareContext>() == 688);

impl FullHardwareContext {
    pub fn new_user(
        entry_point: VirtAddr,
        stack_top: VirtAddr,
        flags_or_spsr: u64,
        ttbr0_el1: u64,
        tpidr_el0: u64,
        stack_canary: u64,
    ) -> Result<Self, ContextError> {
        let gpr = TaskContext::new_user_entry(entry_point, stack_top, flags_or_spsr)?;
        Ok(Self {
            gpr,
            neon_v: [[0u64; 2]; 32],
            fpcr: 0,
            fpsr: 0,
            ttbr0_el1,
            tpidr_el0,
            stack_canary,
            simd_dirty: 0,
            _pad: [0u8; 7],
        })
    }

    /// Zero-scrubs all GPR, FP/NEON, TLS, and canary state on Force Purge (0 info leak!).
    pub fn scrub_all(&mut self) {
        self.gpr.scrub_registers();
        self.neon_v = [[0u64; 2]; 32];
        self.fpcr = 0;
        self.fpsr = 0;
        self.ttbr0_el1 = 0;
        self.tpidr_el0 = 0;
        self.stack_canary = 0;
        self.simd_dirty = 0;
    }
}

/// Dispatches full hardware context switch (`GPR + FP/NEON + TTBR0_EL1/ASID + TPIDR_EL0`)!
///
/// # Safety
/// Both `old` and `new` must be valid aligned `FullHardwareContext` pointers.
pub unsafe fn switch_full_context(old: *mut FullHardwareContext, new: *const FullHardwareContext) {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        crate::arch::aarch64::switch::switch_full_context_aarch64(old, new);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        crate::arch::x86_64::switch::switch_context_x86_64(
            core::ptr::addr_of_mut!((*old).gpr),
            core::ptr::addr_of!((*new).gpr),
        );
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = (old, new);
        HOST_CONTEXT_SWITCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}
