//! Stage-8 Real ARM64 GICv2 Interrupt Controller & ARM Generic Physical Timer (100 Hz IRQ).

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::timer::read_counter_freq_hz;

/*
 Bagian ini yang bikin NitrogenOS di QEMU ARM64 punya "detak jantung" hardware sungguhan!
 Kita mengaktifkan GICv2 (Generic Interrupt Controller di 0x0800_0000 / 0x0801_0000) dan
 mengarahkan PPI #30 (ARM EL1 Non-Secure Physical Timer) supaya berdetak 100 kali per detik
 (tiap 10 ms) ke `__el1_irq_trampoline` -> `handle_irq()`!

 NOTE: Memakai GICv2 (`-machine virt,gic-version=2`) agar stabil di semua versi QEMU.
 FUTURE FIX: Tambah driver GICv3 (system register `ICC_*_EL1`) untuk SoC HP modern 2024+
             dan sambungkan `handle_irq()` langsung ke preemptive `switch_context_aarch64`.
                "Detak jantung 100Hz nyala!"
                                                    - 20/11/2026: RozukenZ
 */

const GICD_BASE: usize = 0x0800_0000;
const GICC_BASE: usize = 0x0801_0000;

const GICD_CTLR: usize = GICD_BASE + 0x000;
const GICD_ISENABLER0: usize = GICD_BASE + 0x100;
const GICD_ISENABLER1: usize = GICD_BASE + 0x104;
/// GICD_ITARGETSR8 (`0x800 + 32`) covers SPI IDs 32..35 (byte 1 = IRQ 33 PL011 UART0!).
const GICD_ITARGETSR8: usize = GICD_BASE + 0x820;

const GICC_CTLR: usize = GICC_BASE + 0x000;
const GICC_PMR: usize = GICC_BASE + 0x004;
const GICC_IAR: usize = GICC_BASE + 0x00C;
const GICC_EOIR: usize = GICC_BASE + 0x010;

/// Standard ARMv8 EL1 Non-Secure Physical Timer Private Peripheral Interrupt ID (PPI 14 -> ID 30).
pub const TIMER_IRQ_ID: u32 = 30;
/// QEMU `virt` PL011 UART0 Shared Peripheral Interrupt ID (SPI 1 -> ID 33).
pub const UART0_IRQ_ID: u32 = 33;

static HARDWARE_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
static UART_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static WFI_SLEEP_COUNT: AtomicU64 = AtomicU64::new(0);
static TIMER_RELOAD_CYCLES: AtomicU64 = AtomicU64::new(625_000);

#[inline]
fn mmio_write(addr: usize, value: u32) {
    // SAFETY: Addresses target fixed GICv2 Distributor/CPU MMIO registers mapped as Device-nGnRnE.
    unsafe { write_volatile(addr as *mut u32, value) }
}

#[inline]
fn mmio_read(addr: usize) -> u32 {
    // SAFETY: Addresses target fixed GICv2 Distributor/CPU MMIO registers mapped as Device-nGnRnE.
    unsafe { read_volatile(addr as *const u32) }
}

#[inline]
fn arm_physical_timer(cycles: u64) {
    // SAFETY: Programming `CNTP_TVAL_EL0` and `CNTP_CTL_EL0` (ENABLE=1, IMASK=0) at EL1.
    unsafe {
        asm!(
            "msr cntp_tval_el0, {val}",
            "mov x9, #1",
            "msr cntp_ctl_el0, x9",
            "isb",
            val = in(reg) cycles,
            out("x9") _,
            options(nomem, nostack),
        );
    }
}

/// Initializes GICv2, enables PPI #30 (ARM Physical Timer) at `tick_hz`, and unmasks EL1 IRQs.
pub fn init_timer_irq(tick_hz: u64) {
    let freq = read_counter_freq_hz();
    let reload = (freq / tick_hz.max(1)).max(10_000);
    TIMER_RELOAD_CYCLES.store(reload, Ordering::Relaxed);

    // 1. Enable GICv2 Distributor, unmask PPI #30 (Timer) & SPI #33 (PL011 UART0 -> CPU0)!
    mmio_write(GICD_CTLR, 0x1);
    mmio_write(GICD_ISENABLER0, 1u32 << TIMER_IRQ_ID);
    let targets = mmio_read(GICD_ITARGETSR8);
    mmio_write(GICD_ITARGETSR8, (targets & !(0xFF << 8)) | (0x01 << 8));
    mmio_write(GICD_ISENABLER1, 1u32 << (UART0_IRQ_ID - 32));

    // 2. Configure GICv2 CPU Interface to accept all priorities and signal IRQs.
    mmio_write(GICC_PMR, 0xFF);
    mmio_write(GICC_CTLR, 0x1);

    // 3. Arm the first physical timer countdown.
    arm_physical_timer(reload);

    // 4. Unmask ONLY IRQ bit (`I`, bit 1 = `#2`) in DAIF while keeping FIQ/SError/Debug masked.
    // SAFETY: `VBAR_EL1` is installed with `__el1_irq_trampoline` and GICv2 EOI is wired.
    unsafe {
        asm!("msr daifclr, #2", options(nomem, nostack));
    }
}

/// Hardware IRQ handler called from `__el1_irq_trampoline` & `__el0_irq_trampoline`.
/// Returns the acknowledged GICv2 interrupt ID (`TIMER_IRQ_ID = 30`, `UART0_IRQ_ID = 33`, etc.).
pub fn handle_irq() -> u32 {
    let iar = mmio_read(GICC_IAR);
    let irq_id = iar & 0x3FF;

    if irq_id == TIMER_IRQ_ID {
        let reload = TIMER_RELOAD_CYCLES.load(Ordering::Relaxed);
        arm_physical_timer(reload);
        HARDWARE_IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
    } else if irq_id == UART0_IRQ_ID {
        crate::arch::aarch64::serial::handle_rx_irq();
        UART_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    /*
     CONTOH BUG FATAL KALAU LUPA TULIS `GICC_EOIR` (DIKOMEN BUAT BELAJAR):
     // // Tanpa `mmio_write(GICC_EOIR, iar);`!
     //
     // KENAPA INI BIKIN IRQ BERHENTI SELAMANYA SETELAH TICK PERTAMA:
     // GICv2 menganggap IRQ #30 masih "Active" sampai kernel melapor End-Of-Interrupt ke `GICC_EOIR`.
     // Kalau lupa ditulis, GICv2 tidak akan pernah mengirim tick timer ke-2, ke-3, dst!
     */
    if irq_id < 1020 {
        mmio_write(GICC_EOIR, iar);
    }
    irq_id
}

/// Returns total real hardware timer IRQs received since `init_timer_irq()`.
pub fn hardware_irq_ticks() -> u64 {
    HARDWARE_IRQ_TICKS.load(Ordering::Relaxed)
}

/// Returns total PL011 UART0 RX hardware IRQs (SPI #33) handled asynchronously.
pub fn uart_irq_count() -> u64 {
    UART_IRQ_COUNT.load(Ordering::Relaxed)
}

/// Records one ARM64 `wfi` low-power sleep entry.
pub fn record_wfi_sleep() {
    WFI_SLEEP_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Returns total ARM64 `wfi` low-power idle sleeps executed (proving zero busy-wait waste!).
pub fn wfi_sleep_count() -> u64 {
    WFI_SLEEP_COUNT.load(Ordering::Relaxed)
}
