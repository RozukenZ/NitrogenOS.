//! x86_64 Interrupt Descriptor Table (IDT) hardware layout and `lidt` loader.

use core::arch::asm;
use core::mem::size_of;

/*
 Jadi Gini ini dibawah ini adalah struktur hardware IDT (Interrupt Descriptor Table) 64-bit
 buat x86_64. Tanpa IDT yang valid, begitu CPU kena exception (misal Page Fault atau Divide By Zero),
 x86_64 bakal langsung Triple Fault dan reboot paksa tanpa pesan error apapun.

 NOTE: Ini masih menyiapkan layout IDT & loader `lidt`, belum mendaftarkan naked ISR stub assembly
       untuk semua 256 vektor (IRQ timer & syscall int 0x80 / syscall MSR).
 FUTURE FIX: Tambahkan naked assembly ISR stubs (`extern "x86-interrupt"`) + APIC timer di Stage-3
             supaya preemptive multitasking beneran jalan dari hardware timer.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/// Default 64-bit kernel code segment selector.
pub const KERNEL_CS: u16 = 0x08;
/// Present | DPL 0 | 64-bit Interrupt Gate (`0x8E`).
pub const GATE_INTERRUPT_64: u8 = 0x8E;

/// Single 16-byte 64-bit x86_64 IDT gate descriptor.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    pub const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    pub fn set_handler(&mut self, handler_addr: u64, selector: u16, type_attr: u8) {
        self.offset_low = (handler_addr & 0xFFFF) as u16;
        self.selector = selector;
        self.ist = 0;
        self.type_attr = type_attr;
        self.offset_mid = ((handler_addr >> 16) & 0xFFFF) as u16;
        self.offset_high = ((handler_addr >> 32) & 0xFFFF_FFFF) as u32;
        self.reserved = 0;
    }
}

/// 10-byte pointer structure consumed by the x86_64 `lidt` instruction.
#[repr(C, packed)]
pub struct IdtPointer {
    pub limit: u16,
    pub base: u64,
}

/// Full 256-entry Interrupt Descriptor Table aligned to 16 bytes.
#[repr(C, align(16))]
pub struct InterruptDescriptorTable {
    entries: [IdtEntry; 256],
}

impl InterruptDescriptorTable {
    pub const fn new() -> Self {
        Self {
            entries: [IdtEntry::missing(); 256],
        }
    }

    pub fn set_vector(&mut self, vector: u8, handler_addr: u64) {
        self.entries[usize::from(vector)].set_handler(handler_addr, KERNEL_CS, GATE_INTERRUPT_64);
    }

    pub fn pointer(&self) -> IdtPointer {
        IdtPointer {
            limit: (size_of::<Self>() - 1) as u16,
            base: self as *const Self as u64,
        }
    }

    /// Loads this static IDT into the CPU's `IDTR` register.
    ///
    /// # Safety
    /// Every populated vector entry must point to a valid interrupt handler adhering
    /// to the x86_64 interrupt frame convention.
    pub unsafe fn load(&'static self) {
        let ptr = self.pointer();
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}
