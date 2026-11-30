//! Hardware architecture abstraction layer (`x86_64`, `aarch64`, and host test stub).

/*
 Nah, modul `arch` ini sengaja dibikin terpisah per arsitektur + dikasih `interrupts` dan `timer`
 supaya logika inti kernel (scheduler, security guard, sandbox) gak perlu pusing mikirin bedanya
 instruksi Intel/AMD vs ARM64 di HP.

 NOTE: Di host test, `arch::stub` aktif otomatis jadi kita bebas ngejalanin `cargo test` di Windows.
 FUTURE FIX: Tambah submodul `context_switch` (simpan/pulihkan register GPR & SP) untuk x86_64 & ARM64.
                "Aman sentosa"
                                                    - 20/11/2026: RozukenZ
 */

pub mod context;
pub mod hypervisor;
pub mod interrupts;
pub mod smp;
pub mod timer;

use crate::boot::BootArch;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod x86_64;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use x86_64 as current;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod aarch64;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use aarch64 as current;

#[cfg(not(target_os = "none"))]
mod stub;
#[cfg(not(target_os = "none"))]
use stub as current;

/// Returns a human-readable identifier for the active target architecture.
pub fn arch_name() -> &'static str {
    current::ARCH_NAME
}

/// Returns the compile-time [`BootArch`] corresponding to the active target.
pub const fn compile_time_arch() -> BootArch {
    #[cfg(target_arch = "x86_64")]
    {
        BootArch::X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        BootArch::AArch64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        BootArch::Unknown
    }
}

/// Performs minimal architecture-specific early initialization (such as diagnostic UART).
pub fn early_init() {
    current::early_init();
}

/// Masks local CPU interrupts.
pub fn disable_interrupts() {
    current::disable_interrupts();
}

/// Stage-22: Atomically saves local IRQ mask state and disables IRQs for `IrqSpinLock`.
#[inline]
pub fn save_and_disable_irq() -> u64 {
    current::save_and_disable_irq()
}

/// Stage-22: Restores local IRQ mask state saved by [`save_and_disable_irq`].
#[inline]
pub fn restore_irq(saved: u64) {
    current::restore_irq(saved);
}

/// Suspends the CPU until the next interrupt/event or low-power wakeup.
pub fn wait_for_interrupt() {
    current::wait_for_interrupt();
}

/// Permanently halts the current CPU core in a safe low-power loop.
pub fn halt_loop() -> ! {
    current::halt_loop()
}

/// Emits a single raw byte to the early architecture diagnostic serial device.
pub fn serial_write_byte(byte: u8) {
    current::serial_write_byte(byte);
}

/// Attempts a non-blocking read of one byte from the architecture serial RX FIFO.
pub fn serial_try_read_byte() -> Option<u8> {
    current::serial_try_read_byte()
}

/// Blocks efficiently using a spin-loop hint until one byte arrives on serial RX.
pub fn serial_read_byte_blocking() -> u8 {
    loop {
        if let Some(b) = serial_try_read_byte() {
            return b;
        }
        core::hint::spin_loop();
    }
}

/// Enables architecture hardware MMU + periodic timer interrupts (active on ARM64 Stage-8).
pub fn enable_hardware_mmu_and_timer() -> bool {
    current::enable_hardware_mmu_and_timer()
}

/// Reports whether the hardware MMU is currently active.
pub fn is_hardware_mmu_active() -> bool {
    current::is_hardware_mmu_active()
}

/// Returns total real hardware timer IRQs handled asynchronously by the CPU.
pub fn hardware_irq_tick_count() -> u64 {
    current::hardware_irq_tick_count()
}

/// Stage-22: Returns total PL011 UART RX hardware IRQs (SPI #33) handled asynchronously.
pub fn uart_irq_count() -> u64 {
    current::uart_irq_count()
}

/// Stage-22: Returns total hardware `wfi` low-power idle sleep entries executed.
pub fn wfi_sleep_count() -> u64 {
    current::wfi_sleep_count()
}

/// Executes the real hardware `EL1 -> EL0` (`eret`) userspace app demo (ARM64 Stage-9).
pub fn run_el0_userspace_demo() -> Option<(u64, u64)> {
    current::run_el0_userspace_demo()
}

/// Executes a real hardware EL0 ransomware app caught live by AI Security Guard via `svc #0`.
pub fn run_el0_ransomware_demo() -> Option<(u64, u64)> {
    current::run_el0_ransomware_demo()
}

/// Executes a real hardware EL0 exploit trying to read EL1-only kernel memory (caught by MMU).
pub fn run_el0_exploit_demo() -> Option<(u64, u64)> {
    current::run_el0_exploit_demo()
}

/// Stage-16: Executes two real hardware EL0 apps across isolated MMU slots `L2[2]` & `L2[3]`.
pub fn run_el0_dual_slot_demo() -> Option<(u64, u64)> {
    current::run_el0_dual_slot_demo()
}

/// Stage-24 report returned after real hardware preemptive EL0 timer-IRQ context switching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreemptDemoReport {
    pub switches: u64,
    pub app_a_count: u64,
    pub app_b_count: u64,
    pub app_a_elr: u64,
    pub app_b_elr: u64,
}

/// Stage-16: Executes a real hardware EL0 app inside isolated MMU Slot B (`L2[3] @ 0x4060_0000`).
pub fn run_el0_slot_b_demo() -> Option<(u64, u64)> {
    current::run_el0_slot_b_demo()
}

/// Stage-24: Executes verified ARM64 ELF64 machine code loaded from `NitrogenFS` v2 directly in EL0!
pub fn exec_el0_elf_words(pid: u64, entry_va: u64, words: &[u32]) -> Option<(u64, u64)> {
    current::exec_el0_elf_words(pid, entry_va, words)
}

/// Stage-24: Runs two infinite-loop EL0 apps preemptively switched by GICv2 100Hz Timer IRQs!
pub fn run_el0_preemptive_demo() -> Option<PreemptDemoReport> {
    current::run_el0_preemptive_demo()
}

/// Stage-26: Powers on secondary ARM64 cores (Cores 1..=3) via PSCI `CPU_ON` (`hvc #0`).
pub fn boot_smp_cores() -> usize {
    current::boot_smp_cores()
}

/// Stage-26: Returns live SMP 4-core cluster telemetry (MPIDR, online status, jobs, WFE sleeps).
pub fn smp_cluster_status() -> smp::SmpClusterStatus {
    current::smp_cluster_status()
}

/// Stage-26: Dispatches one simultaneous parallel batch across all online physical CPU cores!
pub fn run_smp_parallel_batch(seed: u64, iterations_per_core: u32) -> smp::SmpParallelBatchReport {
    current::run_smp_parallel_batch(seed, iterations_per_core)
}

/// Stage-30: Parallel 4-Core SMP `u32` pixel band copy for Full HD `1080x1920` compositor blit!
///
/// # Safety
/// `dst` and `src` must point to valid non-overlapping mapped RAM slices of length `total_pixels`.
pub unsafe fn smp_parallel_copy_u32(dst: *mut u32, src: *const u32, total_pixels: usize) -> usize {
    current::smp_parallel_copy_u32(dst, src, total_pixels)
}

/// Emits a UTF-8 string to the early diagnostic serial device, translating `\n` to `\r\n`.
pub fn serial_write_str(s: &str) {
    for &byte in s.as_bytes() {
        if byte == b'\n' {
            serial_write_byte(b'\r');
        }
        serial_write_byte(byte);
    }
}
