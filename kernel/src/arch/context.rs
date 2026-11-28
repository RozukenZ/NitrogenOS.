//! Stage-5 CPU Context Switch Frame abstraction for x86_64 (`Ring-3`) & AArch64 (`EL0`).

use crate::mm::paging::VirtAddr;
use crate::sandbox::{PrivilegeLevel, KERNEL_HIGHER_HALF_START};

/*
 Bagian ini menyiapkan wadah register CPU (`TaskContext`) yang wajib disimpan dan dipulihkan
 setiap kali `SystemClock` memerintahkan perpindahan tugas (context switch), atau saat kernel
 pertama kali menerjunkan aplikasi dari Ring-0/EL1 menuju Ring-3/EL0!

 NOTE: Struct `TaskContext` sengaja didesain seragam lintas arsitektur (12 slot GPR callee-saved
       + IP + SP + status flags) supaya unit test tetap jalan mulus di host, sementara rutin
       assembly mentah `switch_context_asm` akan ditempel per-target di Stage-6.
 FUTURE FIX: Tambah fungsi naked assembly `switch_context_x86_64` & `switch_context_aarch64`
             plus lazy FPU/NEON save hanya untuk aplikasi userspace yang butuh SIMD.
                "Siap terjun ke userspace!"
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
     URUTAN FIELD LAMA STAGE-5 (DIKOMEN BUAT BELAJAR):
     // pub privilege: PrivilegeLevel, // (1 byte)
     // pub saved_gprs: [u64; 12],     // (8-byte aligned -> compiler menyelipkan 7 byte padding!)
     //
     // KENAPA INI BERBAHAYA SAAT DISAMBUNG KE ASSEMBLY CONTEXT SWITCH:
     // Di `#[repr(C)]`, menaruh field 1-byte (`u8`) sebelum array `u64` bikin compiler
     // menyisipkan 7 byte padding tersembunyi sehingga offset `saved_gprs` bergeser dari 24
     // ke 32! Kalau assembly baca `[rdi + 24]`, register CPU bakal ketukar sama sampah padding
     // dan kernel langsung crash total! Menaruh `privilege` di akhir menghilangkan padding internal.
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
         CONTOH BUG KLASIK YANG BIKIN CPU LANGSUNG CRASH DI USERSPACE (DIKOMEN BUAT BELAJAR):
         // // Langsung terima `stack_top` tanpa cek kelipatan 16 byte!
         //
         // KENAPA INI LANGSUNG MEMICU HARDWARE FAULT:
         // Di AArch64, hardware CPU akan langsung melemparkan `SP Alignment Fault` jika register
         // `SP` diakses dalam kondisi tidak kelipatan 16 byte (`stack_top & 0xF != 0`).
         // Di x86_64, instruksi SSE/ABI userspace (`movaps`) juga langsung General Protection Fault!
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
