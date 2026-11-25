//! Minimal x86_64 COM1 (UART 16550) early diagnostic serial driver.

use core::arch::asm;

const COM1_BASE: u16 = 0x03F8;
const REG_DATA: u16 = COM1_BASE;
const REG_INT_ENABLE: u16 = COM1_BASE + 1;
const REG_FIFO_CTRL: u16 = COM1_BASE + 2;
const REG_LINE_CTRL: u16 = COM1_BASE + 3;
const REG_MODEM_CTRL: u16 = COM1_BASE + 4;
const REG_LINE_STATUS: u16 = COM1_BASE + 5;

const LSR_DATA_READY: u8 = 1 << 0;
const LSR_TX_EMPTY: u8 = 1 << 5;

#[inline]
fn outb(port: u16, value: u8) {
    // SAFETY: Caller restricts `port` to standard COM1 UART 16550 I/O registers
    // during privileged ring-0 kernel execution.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[inline]
fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Reading from COM1 UART 16550 status ports in ring-0 has no memory side effects.
    unsafe {
        asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Initializes COM1 at 38400 baud, 8N1, with FIFO enabled and interrupts disabled.
pub fn init() {
    outb(REG_INT_ENABLE, 0x00); // Disable all UART interrupts
    outb(REG_LINE_CTRL, 0x80); // Enable DLAB to configure baud divisor
    outb(REG_DATA, 0x03); // Divisor low byte (38400 baud)
    outb(REG_INT_ENABLE, 0x00); // Divisor high byte
    outb(REG_LINE_CTRL, 0x03); // 8 bits, no parity, one stop bit
    outb(REG_FIFO_CTRL, 0xC7); // Enable & clear FIFO with 14-byte threshold
    outb(REG_MODEM_CTRL, 0x0B); // IRQs enabled on modem lines, RTS/DSR set
}

/// Writes one byte to COM1 after waiting for the transmit holding register to become empty.
pub fn write_byte(byte: u8) {
    while (inb(REG_LINE_STATUS) & LSR_TX_EMPTY) == 0 {
        core::hint::spin_loop();
    }
    outb(REG_DATA, byte);
}

/// Non-blocking read of one byte from COM1 when `LSR_DATA_READY` is set.
pub fn try_read_byte() -> Option<u8> {
    if (inb(REG_LINE_STATUS) & LSR_DATA_READY) == 0 {
        return None;
    }
    Some(inb(REG_DATA))
}
