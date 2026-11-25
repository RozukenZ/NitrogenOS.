//! Minimal AArch64 PL011 UART early diagnostic serial driver (QEMU `virt` MMIO layout).

use core::ptr::{read_volatile, write_volatile};

use crate::sync::IrqSpinLock;

/// Default PL011 UART MMIO base address on QEMU `virt` ARM64 machines.
const PL011_BASE: usize = 0x0900_0000;
const UART_DR_OFFSET: usize = 0x00;
const UART_FR_OFFSET: usize = 0x18;
const UART_CR_OFFSET: usize = 0x30;
const UART_IMSC_OFFSET: usize = 0x38;
const UART_ICR_OFFSET: usize = 0x44;

const FR_RXFE: u32 = 1 << 4;
const FR_TXFF: u32 = 1 << 5;
const CR_UARTEN: u32 = 1 << 0;
const CR_TXE: u32 = 1 << 8;
const CR_RXE: u32 = 1 << 9;
/// Receive interrupt (RXIM, bit 4) + Receive Timeout interrupt (RTIM, bit 6).
const IMSC_RX_AND_RT: u32 = (1 << 4) | (1 << 6);

struct UartRxRing {
    buf: [u8; 64],
    head: usize,
    tail: usize,
}

impl UartRxRing {
    const fn new() -> Self {
        Self {
            buf: [0u8; 64],
            head: 0,
            tail: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        let next = (self.head + 1) % self.buf.len();
        if next != self.tail {
            self.buf[self.head] = byte;
            self.head = next;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.head == self.tail {
            return None;
        }
        let b = self.buf[self.tail];
        self.tail = (self.tail + 1) % self.buf.len();
        Some(b)
    }
}

/// Stage-22 deadlock-safe `IrqSpinLock` protecting the PL011 RX ring buffer shared with GICv2 SPI #33!
static RX_RING: IrqSpinLock<UartRxRing> = IrqSpinLock::new(UartRxRing::new());

#[inline]
fn mmio_read(offset: usize) -> u32 {
    let addr = (PL011_BASE + offset) as *const u32;
    // SAFETY: `PL011_BASE + offset` targets a valid 32-bit aligned PL011 MMIO register
    // during early EL1 bare-metal execution.
    unsafe { read_volatile(addr) }
}

#[inline]
fn mmio_write(offset: usize, value: u32) {
    let addr = (PL011_BASE + offset) as *mut u32;
    // SAFETY: `PL011_BASE + offset` targets a valid 32-bit aligned PL011 MMIO register
    // during early EL1 bare-metal execution.
    unsafe { write_volatile(addr, value) }
}

/// Ensures both PL011 transmitter and receiver are enabled for early console & `NitrogenSH`.
pub fn init() {
    /*
     KODE LAMA STAGE-0..6 (DIKOMEN BUAT BELAJAR):
     // mmio_write(UART_CR_OFFSET, CR_UARTEN | CR_TXE);
     //
     // KENAPA PERLU DITAMBAH `CR_RXE` DI STAGE-7:
     // Tanpa bit `CR_RXE` (bit 9 pada UARTCR), PL011 hanya bisa mencetak output (TX)
     // tapi tidak akan pernah menerima karakter ketikan user dari terminal QEMU!
     */
    mmio_write(UART_CR_OFFSET, CR_UARTEN | CR_TXE | CR_RXE);
    // Stage-22: Enable PL011 RX & RX-Timeout hardware interrupts (GICv2 SPI #33) to wake CPU from `wfi`!
    mmio_write(UART_ICR_OFFSET, 0x7FF);
    mmio_write(UART_IMSC_OFFSET, IMSC_RX_AND_RT);
}

/// Stage-22 hardware IRQ handler called from GICv2 SPI #33: drains PL011 RX FIFO into `RX_RING`!
pub fn handle_rx_irq() {
    let mut ring = RX_RING.lock();
    while (mmio_read(UART_FR_OFFSET) & FR_RXFE) == 0 {
        let byte = (mmio_read(UART_DR_OFFSET) & 0xFF) as u8;
        ring.push(byte);
    }
    mmio_write(UART_ICR_OFFSET, IMSC_RX_AND_RT);
}

/// Writes a single byte to PL011 once the TX FIFO has space available.
pub fn write_byte(byte: u8) {
    while (mmio_read(UART_FR_OFFSET) & FR_TXFF) != 0 {
        core::hint::spin_loop();
    }
    mmio_write(UART_DR_OFFSET, u32::from(byte));
}

/// Non-blocking read of one byte from the IRQ-fed RX ring buffer (with direct FIFO fallback).
pub fn try_read_byte() -> Option<u8> {
    if let Some(b) = RX_RING.lock().pop() {
        return Some(b);
    }
    if (mmio_read(UART_FR_OFFSET) & FR_RXFE) != 0 {
        return None;
    }
    Some((mmio_read(UART_DR_OFFSET) & 0xFF) as u8)
}
