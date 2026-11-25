//! AArch64 (ARM64) bare-metal architecture backend (primary mobile target).

pub mod el0;
pub mod gic;
pub mod mmu;
pub mod serial;
pub mod smp;
pub mod switch;
pub mod vectors;

use core::arch::asm;

pub const ARCH_NAME: &str = "aarch64-unknown-none";

/*
 Jadi Gini ini dibawah ini adalah inisialisasi awal khusus ARM64 (target utama HP/Mobile).
 Modul `vectors` (VBAR_EL1) sudah siap di Stage-2 buat nampung tabel exception EL1.

 NOTE: `vectors::load_vbar_el1()` belum dipanggil otomatis sebelum stub assembly 16 slot terisi.
 FUTURE FIX: Pasang EL1 vector stubs + GICv2/GICv3 & ARM Generic Timer di Stage-3.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */
pub fn early_init() {
    serial::init();
    /*
     KODE YANG BELUM BOLEH DIAKTIFKAN DULU (DIKOMEN BUAT BELAJAR):
     // unsafe { asm!("msr daifclr, #0xf", options(nomem, nostack)); }
     //
     // KENAPA ERROR / CRASH KALAU DINYALAKAN SEKARANG:
     // Membuka mask DAIF sebelum `VBAR_EL1` diisi tabel vektor executable bakal bikin
     // CPU ARM64 lompat ke alamat `0x0` (instruksi nol / undefined) saat IRQ pertama masuk!
     */
}

pub fn disable_interrupts() {
    // SAFETY: Masking DAIF interrupt bits in EL1 kernel mode disables local async exceptions.
    unsafe {
        asm!("msr daifset, #0xf", options(nomem, nostack));
    }
}

/// Stage-22: Saves current `DAIF` state and masks local IRQs (`I` bit) for deadlock-safe `IrqSpinLock`.
#[inline]
pub fn save_and_disable_irq() -> u64 {
    let daif: u64;
    // SAFETY: Reading `DAIF` and masking IRQ bit (`#2`) at EL1 kernel privilege.
    unsafe {
        asm!(
            "mrs {d}, daif",
            "msr daifset, #2",
            d = out(reg) daif,
            options(nomem, nostack),
        );
    }
    daif
}

/// Stage-22: Restores previously saved `DAIF` IRQ mask state when an `IrqSpinLockGuard` drops.
#[inline]
pub fn restore_irq(saved_daif: u64) {
    // Bit 7 of DAIF is `I` (1 = masked, 0 = enabled). Re-enable IRQs only if previously enabled!
    if (saved_daif & (1 << 7)) == 0 {
        // SAFETY: Restoring EL1 IRQ enable state that was active before lock acquisition.
        unsafe {
            asm!("msr daifclr, #2", options(nomem, nostack));
        }
    }
}

pub fn wait_for_interrupt() {
    gic::record_wfi_sleep();
    // SAFETY: `wfi` safely parks the core in low-power sleep until Timer #30 or UART #33 IRQ wakes it!
    unsafe {
        asm!("wfi", options(nomem, nostack, preserves_flags));
    }
}

pub fn halt_loop() -> ! {
    disable_interrupts();
    loop {
        // SAFETY: `wfe` keeps the halted core in a low-power wait state.
        unsafe {
            asm!("wfe", options(nomem, nostack, preserves_flags));
        }
    }
}

pub fn serial_write_byte(byte: u8) {
    serial::write_byte(byte);
}

pub fn serial_try_read_byte() -> Option<u8> {
    serial::try_read_byte()
}

pub fn enable_hardware_mmu_and_timer() -> bool {
    // SAFETY: Invoked once during single-core EL1 early boot after VBAR_EL1 is installed.
    unsafe {
        mmu::enable_early_mmu();
    }
    /*
     KODE LAMA STAGE-8..40 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // gic::init_timer_irq(100); // 100 Hz = 10 ms per wake-up `wfi` (terlalu kasar buat touch/drag!)
     // KENAPA DINAIKKAN KE 250 Hz DI STAGE-41:
     // Loop sentuh `virtio_touch` & pacing animasi memakai `wfi` (0% CPU). Di 100 Hz (10 ms),
     // input drag & animasi 16 ms terkuantisasi ke kelipatan 10-20 ms sehingga terasa patah-patah!
     // Di 250 Hz (4 ms/tick), input kursor & animasi pegas 2.5x lebih presisi namun tetap hemat CPU `wfi`!
     */
    gic::init_timer_irq(250);
    mmu::is_mmu_enabled()
}

pub fn is_hardware_mmu_active() -> bool {
    mmu::is_mmu_enabled()
}

pub fn hardware_irq_tick_count() -> u64 {
    gic::hardware_irq_ticks()
}

pub fn uart_irq_count() -> u64 {
    gic::uart_irq_count()
}

pub fn wfi_sleep_count() -> u64 {
    gic::wfi_sleep_count()
}

pub fn run_el0_userspace_demo() -> Option<(u64, u64)> {
    Some(el0::run_first_el0_userspace_app())
}

pub fn run_el0_ransomware_demo() -> Option<(u64, u64)> {
    Some(el0::run_el0_ransomware_attack_app())
}

pub fn run_el0_exploit_demo() -> Option<(u64, u64)> {
    Some(el0::run_el0_kernel_exploit_app())
}

pub fn run_el0_dual_slot_demo() -> Option<(u64, u64)> {
    Some(el0::run_dual_slot_el0_apps())
}

pub fn run_el0_slot_b_demo() -> Option<(u64, u64)> {
    Some(el0::run_slot_b_el0_app())
}

pub fn exec_el0_elf_words(pid: u64, entry_va: u64, words: &[u32]) -> Option<(u64, u64)> {
    Some(el0::exec_el0_elf_words(pid, entry_va, words))
}

pub fn run_el0_preemptive_demo() -> Option<crate::arch::PreemptDemoReport> {
    Some(el0::run_preemptive_dual_el0_demo())
}

pub fn boot_smp_cores() -> usize {
    smp::boot_secondary_cores()
}

pub fn smp_cluster_status() -> crate::arch::smp::SmpClusterStatus {
    smp::cluster_status()
}

pub fn run_smp_parallel_batch(
    seed: u64,
    iterations_per_core: u32,
) -> crate::arch::smp::SmpParallelBatchReport {
    smp::dispatch_parallel_batch(seed, iterations_per_core)
}

/// Stage-30: 4-Core ARM64 SMP parallel `u32` pixel band copy (`BACK_BUFFER <-> FRONT_FB / WALLPAPER_CACHE`).
pub unsafe fn smp_parallel_copy_u32(dst: *mut u32, src: *const u32, total_pixels: usize) -> usize {
    smp::parallel_copy_u32(dst, src, total_pixels)
}
