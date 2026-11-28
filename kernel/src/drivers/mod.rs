//! Early diagnostic console and linear framebuffer driver hooks.

/*
 Intinya modul `drivers` ini jadi gerbang output kernel — lewat serial UART buat debugging cepat
 di terminal QEMU, dan sekarang ditambah `framebuffer` buat nampilin boot splash + banner merah
 darurat AI Security Guard langsung ke layar!

 NOTE: Framebuffer baru aktif otomatis kalau bootloader ngasih `BootInfo::framebuffer`.
 FUTURE FIX: Tambah driver input sentuh (VirtIO-Input / I2C Touch) biar user bisa langsung tap
             tombol detail di banner notifikasi keamanan.
                "Gasss terus!"
                                                    - 20/11/2026: RozukenZ
 */

pub mod font;
pub mod font_atlas;
pub mod font_atlas_generated;
pub mod font_modern;
pub mod framebuffer;
pub mod gps;
pub mod haptics;
pub mod hw_buttons;
pub mod mobile;
pub mod multitouch;
pub mod ramfb;
pub mod rtc;
pub mod sensors;
pub mod virtio;
pub mod virtio_blk;
pub mod virtio_net;
pub mod virtio_snd;
pub mod virtio_touch;

use core::fmt::{self, Write};

use crate::arch;
use crate::sync::SpinLock;

/// Early console writer backed by architecture-specific diagnostic serial output.
pub struct EarlyConsole {
    initialized: bool,
}

impl EarlyConsole {
    pub const fn new() -> Self {
        Self { initialized: false }
    }

    pub fn mark_ready(&mut self) {
        self.initialized = true;
    }

    pub fn is_ready(&self) -> bool {
        self.initialized
    }
}

impl Write for EarlyConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        arch::serial_write_str(s);
        Ok(())
    }
}

static EARLY_CONSOLE: SpinLock<EarlyConsole> = SpinLock::new(EarlyConsole::new());

/// Marks the early diagnostic console ready after `arch::early_init()`.
pub fn init() {
    EARLY_CONSOLE.lock().mark_ready();
}

/// Formats output through the synchronized early console.
pub fn print_args(args: fmt::Arguments<'_>) {
    let mut console = EARLY_CONSOLE.lock();
    let _ = console.write_fmt(args);
}

/// Lock-free emergency writer used exclusively by the kernel panic handler
/// so panicking while holding `EARLY_CONSOLE` cannot deadlock.
pub fn panic_write_str(s: &str) {
    arch::serial_write_str(s);
}

/// Lock-free emergency formatted writer for panic diagnostics.
pub fn panic_print_args(args: fmt::Arguments<'_>) {
    struct EmergencyWriter;
    impl Write for EmergencyWriter {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            arch::serial_write_str(s);
            Ok(())
        }
    }
    let _ = EmergencyWriter.write_fmt(args);
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {{
        $crate::drivers::print_args(format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kprintln {
    () => {{
        $crate::kprint!("\n");
    }};
    ($($arg:tt)*) => {{
        $crate::drivers::print_args(format_args!("{}\n", format_args!($($arg)*)));
    }};
}
