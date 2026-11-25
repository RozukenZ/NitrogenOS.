//! `nitrogen-kernel`: Bare-metal Rust kernel foundation for NitrogenOS.
//!
//! Designed around two core goals:
//! 1. Minimalist, iOS-grade memory & power efficiency without locking down Android-style freedom.
//! 2. Real-time kernel-level AI Security Guard capable of instant task halt, user-data protection,
//!    and forced removal of ransomware, trojans, and spyware.

#![no_std]

pub mod arch;
pub mod audio;
pub mod boot;
pub mod bsp;
pub mod debug;
pub mod drivers;
pub mod hal;
pub mod ipc;
pub mod loader;
pub mod mm;
pub mod net;
pub mod pkg;
pub mod runtime;
pub mod sandbox;
pub mod sched;
pub mod security;
pub mod shell;
pub mod sync;
pub mod syscall;
pub mod ui;
pub mod vfs;
pub mod vision;

use core::panic::PanicInfo;

use crate::boot::BootInfo;

/// Semantic version of `nitrogen-kernel`.
pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");

/*
 Jadi Gini ini dibawah ini adalah pusat inisialisasi lintas-arsitektur `nitrogen_kernel_main`.
 Semua subsistem inti (UART, Memory Map + Frame Allocator, AI Security Guard, Budgeted Scheduler,
 Syscall Gate, Paging W^X, dan CoW VFS) diaktifkan secara berurutan di sini sebelum masuk idle loop.

 NOTE: Saat ini masih berhenti di `arch::halt_loop()` karena belum masuk ke userspace EL0 / Ring-3.
 FUTURE FIX: Setelah Timer IRQ & Higher-Half Paging aktif di Stage-3, ganti `halt_loop()` jadi
             loop preemptive dispatcher yang menjalankan init daemon & app sandbox pertama!
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/// Architecture-independent early kernel bootstrap routine invoked from `_start`.
pub fn nitrogen_kernel_main(boot_info: &BootInfo) -> ! {
    let boot_counter = arch::timer::read_hardware_counter();
    drivers::ramfb::set_boot_counter(boot_counter);
    arch::early_init();
    drivers::init();

    kprintln!("====================================================");
    /*
     KODE LAMA STAGE-5 (DIKOMEN BUAT BELAJAR):
     // kprintln!(
     //     "  NitrogenOS Kernel v{} (Stage-5 ELF64 Loader + UI Font + Context Ready)",
     //     KERNEL_VERSION
     // );
     //
     // KENAPA DIGANTI:
     // Di Stage-6 semua subsistem sudah menyatu di `NitrogenRuntime` lengkap dengan 4-Level
     // Page Table Walker (HHDM), assembly context switch x86_64/AArch64, dan ELF .bss zero-fill!
     */
    kprintln!(
        "  NitrogenOS Mobile Kernel v{} (ARM64 Smartphone-First)",
        KERNEL_VERSION
    );
    kprintln!("  Target Arch : {}", arch::arch_name());
    kprintln!("  Mobile SoC  : {}", boot_info.soc.as_str());
    let soc_spec = boot_info.soc.hardware_spec();
    kprintln!(
        "  Mainboard   : {} ({}, {}g | {})",
        soc_spec.board_name,
        soc_spec.pcb_dimensions_mm,
        soc_spec.board_weight_grams,
        soc_spec.ram_spec
    );
    kprintln!(
        "  CPU Cluster : {}-Core big.LITTLE ({}x {} @ {}MHz + {}x {} @ {}MHz, {})",
        soc_spec.total_cores(),
        soc_spec.big_cores,
        soc_spec.big_core_name,
        soc_spec.big_max_mhz,
        soc_spec.little_cores,
        soc_spec.little_core_name,
        soc_spec.little_max_mhz,
        soc_spec.process_node
    );
    kprintln!(
        "  GPU & AI    : {} ({}) + {} ({}.{} TOPS {})",
        soc_spec.gpu_name,
        soc_spec.gpu_apis,
        soc_spec.npu_name,
        soc_spec.npu_tops_x10 / 10,
        soc_spec.npu_tops_x10 % 10,
        soc_spec.npu_dtypes
    );
    kprintln!("====================================================");

    if let Err(err) = boot_info.validate() {
        panic!("invalid BootInfo handoff: {:?}", err);
    }

    #[allow(unused_mut)]
    let mut effective_boot = *boot_info;

    #[cfg(target_os = "none")]
    if boot_info.dtb_addr != 0 {
        // SAFETY: On ARM64 bare-metal, `boot_info.dtb_addr` originates from bootloader `x0`
        // or the QEMU `virt` FDT base (`0x4000_0000`).
        match unsafe { boot::dtb::DtbHeader::probe_physical_addr(boot_info.dtb_addr) } {
            Ok(dtb) => {
                kprintln!(
                    "[dtb] ARM64 Smartphone Device Tree detected @ {:#x} (size={} bytes, fdt_ver={})",
                    boot_info.dtb_addr,
                    dtb.total_size,
                    dtb.version
                );
                if (dtb.total_size as usize) <= 2 * 1024 * 1024 {
                    // SAFETY: Verified FDT header with bounded `total_size <= 2 MiB` inside mapped RAM.
                    let blob = unsafe {
                        core::slice::from_raw_parts(
                            boot_info.dtb_addr as *const u8,
                            dtb.total_size as usize,
                        )
                    };
                    if let Some(mem) = dtb.find_memory_region(blob) {
                        kprintln!(
                            "[dtb] Smartphone RAM discovered from FDT: {:#x} ({} MiB)",
                            mem.base,
                            mem.size / (1024 * 1024)
                        );
                        // Wire real FDT smartphone RAM directly into `mm::init`, reserving:
                        // 1. First 8 MiB (4 MiB Kernel + 2 MiB EL0 Sandbox A + 2 MiB Sandbox B)
                        // 2. Stage-30 Dedicated FHD 1080x1920 VRAM Pool @ 0x4200_0000 (34 MiB:
                        //    FrontFB + BackBuf + WallpaperCache + PreBlurredGlassCache + AppPreviews)!
                        effective_boot.region_count = 0;
                        effective_boot.push_region(mm::MemoryRegion {
                            base: mm::PhysAddr::new(mem.base),
                            length: mem.size,
                            kind: mm::MemoryKind::Usable,
                        });
                        /*
                         KODE LAMA STAGE-14..60 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
                         // length: 8 * 1024 * 1024, // 4 MiB Kernel + 4 MiB Dual EL0 Sandboxes
                         // KENAPA DIPERLUAS DI STAGE-61:
                         // 8 MiB Kernel EL1 (`0x4000_0000..0x407F_FFFF`) + 4 MiB Dual EL0 Sandboxes
                         // (`0x4080_0000..0x40BF_FFFF`) = 12 MiB tercadang rapi sebelum ASID (`0x4100_0000`)!
                         */
                        effective_boot.push_region(mm::MemoryRegion {
                            base: mm::PhysAddr::new(mem.base),
                            length: 12 * 1024 * 1024,
                            kind: mm::MemoryKind::KernelImage,
                        });
                        effective_boot.push_region(mm::MemoryRegion {
                            base: mm::PhysAddr::new(drivers::ramfb::FHD_VRAM_BASE as u64),
                            length: (drivers::ramfb::FHD_VRAM_SIZE_BYTES
                                + drivers::ramfb::FHD_PAGE_CACHE_SIZE_BYTES
                                + drivers::ramfb::FHD_SWITCHER_CACHE_SIZE_BYTES
                                + drivers::ramfb::FHD_SPAN_META_SIZE_BYTES
                                + drivers::ramfb::FHD_APP_SNAPSHOT_SIZE_BYTES) as u64,
                            kind: mm::MemoryKind::Reserved,
                        });
                        // Stage-49: Reserve 32 MiB Orange Pi 5 Media RAM (`0x4900_0000..0x4B00_0000`)
                        // for QEMU-loaded real user video (`assets/packed/video_douyin2026.nvid`)!
                        effective_boot.push_region(mm::MemoryRegion {
                            base: mm::PhysAddr::new(ui::video::NVID_MEDIA_RAM_BASE as u64),
                            length: ui::video::NVID_MEDIA_RAM_SIZE_BYTES as u64,
                            kind: mm::MemoryKind::Reserved,
                        });
                    }
                }
            }
            Err(err) => {
                kprintln!(
                    "[dtb] no valid FDT header @ {:#x} ({:?}), continuing with minimal mobile profile",
                    boot_info.dtb_addr,
                    err
                );
            }
        }
    }

    let mmu_on = arch::enable_hardware_mmu_and_timer();
    if mmu_on {
        kprintln!(
            "[hw] ARM64 Hardware MMU: ON (L1->L2 EL1/EL0 Isolated, Cache ON) | GICv2 250Hz IRQ: ACTIVE"
        );
        let online_cores = arch::boot_smp_cores();
        if online_cores > 1 {
            kprintln!(
                "[smp] RK3588S Octa-Core big.LITTLE SMP ACTIVE via PSCI CPU_ON ({}/{} cores online: 4xA55 + 4xA76 WFE/SEV!)",
                online_cores,
                arch::smp::MAX_SMP_CORES
            );
        }
    }

    let mem_summary = mm::init(&effective_boot);
    kprintln!(
        "[mm] early map ready: {} usable regions, {} KiB ({} MiB) usable ({} managed 4KiB frames free, 4-level walker + W^X + slab ready)",
        mem_summary.usable_region_count,
        mem_summary.total_usable_bytes / 1024,
        mem_summary.total_usable_bytes / (1024 * 1024),
        mm::free_frame_count()
    );

    security::init();
    kprintln!(
        "[security] AI Security Guard active (default-allow sideload + instant halt & force purge)"
    );

    if drivers::ramfb::init_portrait_display() {
        let ui = drivers::ramfb::compositor_stats();
        kprintln!(
            "[display] Stage-30 FHD {}x{} (@{}x) Liquid Glass Compositor ACTIVE (VRAM=0x42000000, PreBlur={}, 4-Core SMP Blit=ON)",
            ui.width,
            ui.height,
            ui.dpi_scale,
            ui.preblurred_glass_cache
        );
    }

    if drivers::virtio_touch::init() {
        kprintln!("[touch] VirtIO-Input Touchscreen ACTIVE (Tap icons directly on 360x640 screen!)");
    }

    if let Some(sectors) = drivers::virtio_blk::init() {
        kprintln!(
            "[disk] VirtIO-Blk Persistent Storage ACTIVE ({} KiB / {} sectors @ 512B)",
            sectors / 2,
            sectors
        );
        let restored_perms = security::load_permissions_from_disk();
        if restored_perms > 0 {
            kprintln!(
                "[perm] Restored {} persistent user permissions from VirtIO-Blk sector #11!",
                restored_perms
            );
        }
        if security::load_lock_pin_from_disk() {
            kprintln!("[lock] Restored salted EL1 Lock PIN vault from VirtIO-Blk sector #12!");
        }
    }

    if let Some(mac) = drivers::virtio_net::init() {
        kprintln!(
            "[net] VirtIO-Net Hardware NIC ACTIVE (MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, IP=10.0.2.15, AI Firewall=ARMED)",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
    }

    if drivers::virtio_snd::init() {
        kprintln!("[audio] VirtIO-Sound PCM Audio ACTIVE (44.1kHz Stereo S16_LE -> Speaker Output!)");
    }

    if let Some((_, hdr)) = ui::video::probe_loaded_nvid() {
        kprintln!(
            "[media] Real User Video NVID ACTIVE @ {:#x} ('{}', {}x{} @ {}fps, {} frames, Audio={} KiB @ {}Hz)",
            ui::video::NVID_MEDIA_RAM_BASE,
            ui::video_assets::USER_VIDEO_TITLE,
            hdr.width,
            hdr.height,
            hdr.fps,
            hdr.frame_count,
            hdr.audio_len / 1024,
            hdr.audio_sample_rate
        );
    }

    // [Catatan Belajar] Sebelumnya boot langsung menampilkan Home Screen tanpa mengunci layar,
    // sehingga PIN yang sudah disimpan di sektor #12 terlewati saat HP dinyalakan ulang!
    // Sekarang seperti HP asli (iOS/Android), sistem selalu boot ke Lock Screen terlebih dahulu.
    shell::enter_boot_lock_screen();
    kprintln!("[lock] Smartphone boot terkunci (Lock Screen aktif — geser ke atas & masukkan PIN!).");

    /*
     KODE LAMA STAGE-26 (DIKOMEN BUAT BELAJAR):
     // kprintln!("[runtime] Stage-26 True OS ready (ARM64 SMP 4-Core PSCI + VirtIO-Net + AI Firewall + Preemptive EL0)");
     // kprintln!("[boot] Stage-26 Mobile ARM64 ready. Starting NitrogenSH + WFI Interrupt Loop...");
     // KENAPA DIGANTI:
     // Di Stage-27 layar HP sudah memakai Double-Buffered Tear-Free Compositor + Smooth Anti-Aliased
     // Font & Squircle Corners, plus klien UDP DNS RFC-1035 live ke 10.0.2.3 berpelindung AI Firewall!
     */
    kprintln!(
        "[runtime] Stage-32 Orange Pi 5 (RK3588S) Flagship OS ready (8-Core big.LITTLE + 8GB RAM + SWAR FHD Liquid Glass + 16-Worker v2)"
    );

    kprintln!("[boot] Stage-32 RK3588S ARM64 ready. Starting NitrogenSH + WFI Interrupt Loop...");
    shell::run_interactive_shell(&effective_boot, boot_counter)
}

/// Shared lock-free kernel panic handler implementation.
pub fn panic_handler_impl(info: &PanicInfo<'_>) -> ! {
    arch::disable_interrupts();
    drivers::panic_write_str("\n[KERNEL PANIC] NitrogenOS encountered an unrecoverable error!\n");
    drivers::panic_print_args(format_args!("  {}\n", info));
    drivers::panic_write_str("  action: CPU core halted safely.\n");
    arch::halt_loop()
}
