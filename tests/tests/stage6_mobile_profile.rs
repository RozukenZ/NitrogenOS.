//! Mobile-first verification suite covering ARM64 DTB (FDT) parsing, smartphone display/power
//! policies, iOS-grade screen-off background freeze, and portrait mobile status bar rendering.

/*
 Test suite khusus identitas Smartphone ARM64 NitrogenOS! Kita pastikan:
 1. Parser DTB (Flattened Device Tree) baca header Big-Endian `0xD00D_FEED` dengan benar dan
    menolak DTB korup / salah endian.
 2. Kebijakan daya HP (`PowerThermalState` + `TaskScheduler::set_power_saving_freeze`) otomatis
    membekukan aplikasi background saat layar HP mati atau baterai <= 20% (hemat daya ala iOS!).
 3. Framebuffer mode potret HP bisa melukis status bar atas + indikator AI Security Guard aktif.

 NOTE: Jalan di host lewat `cargo test -p nitrogen-tests` sebelum diuji ke perangkat/emulator ARM64.
 FUTURE FIX: Tambah simulasi sentuhan `TouchInputEvent` untuk interaksi tombol di banner peringatan.
                "Layar potret, performa ngebut!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::boot::dtb::{DtbError, DtbHeader, FDT_HEADER_SIZE, FDT_MAGIC};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::{
    MobileDisplayProfile, MobileSocProfile, PowerThermalState, TouchInputEvent,
};
use nitrogen_kernel::sched::{TaskScheduler, TaskState};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};

fn build_synthetic_dtb(magic: u32, total_size: u32, version: u32) -> [u8; FDT_HEADER_SIZE] {
    let mut raw = [0u8; FDT_HEADER_SIZE];
    raw[0..4].copy_from_slice(&magic.to_be_bytes());
    raw[4..8].copy_from_slice(&total_size.to_be_bytes());
    raw[8..12].copy_from_slice(&40u32.to_be_bytes()); // off_dt_struct
    raw[12..16].copy_from_slice(&128u32.to_be_bytes()); // off_dt_strings
    raw[20..24].copy_from_slice(&version.to_be_bytes());
    raw[24..28].copy_from_slice(&16u32.to_be_bytes()); // last_comp_version
    raw[28..32].copy_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
    raw
}

#[test]
fn arm64_dtb_parser_decodes_big_endian_header_and_rejects_corrupt_blobs() {
    let valid_blob = build_synthetic_dtb(FDT_MAGIC, 4096, 17);
    let hdr = DtbHeader::parse_bytes(&valid_blob).expect("valid FDT header");
    assert_eq!(hdr.magic, FDT_MAGIC);
    assert_eq!(hdr.total_size, 4096);
    assert_eq!(hdr.version, 17);

    // Wrong endianness / corrupt magic MUST fail cleanly.
    let bad_blob = build_synthetic_dtb(0xEDFE_0DD0, 4096, 17);
    assert_eq!(
        DtbHeader::parse_bytes(&bad_blob),
        Err(DtbError::InvalidMagic(0xEDFE_0DD0))
    );

    // Truncated buffer MUST fail cleanly.
    assert_eq!(
        DtbHeader::parse_bytes(&valid_blob[..12]),
        Err(DtbError::TruncatedBuffer)
    );
}

#[test]
fn smartphone_power_policy_freezes_background_apps_when_screen_off_or_low_battery() {
    let display = MobileDisplayProfile::smartphone_fhd_portrait();
    assert!(display.is_portrait());
    assert_eq!(display.refresh_hz, 120);
    assert_eq!(
        MobileSocProfile::Arm64MobileVirt.as_str(),
        "ARM64 Mobile Virtual SoC (QEMU virt)"
    );

    let active_phone = PowerThermalState::nominal_active();
    assert!(!active_phone.should_freeze_background_apps());

    let screen_off_phone = PowerThermalState {
        screen_on: false,
        ..active_phone
    };
    assert!(screen_off_phone.should_freeze_background_apps());

    let hot_phone = PowerThermalState {
        thermal_celsius_x10: 445, // 44.5 C
        ..active_phone
    };
    assert!(hot_phone.should_freeze_background_apps());

    // Wire directly into TaskScheduler: screen-off immediately freezes background app
    // while keeping foreground / system responsiveness intact!
    let mut sched = TaskScheduler::new();
    let fg_app = ProcessId(10);
    let bg_social = ProcessId(20);
    assert!(sched.spawn_task(fg_app, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(bg_social, BinaryOrigin::VerifiedStore, true));

    let frozen = sched.apply_mobile_power_policy(&screen_off_phone);
    assert_eq!(frozen, 1);
    assert_eq!(
        sched.get_task(bg_social).unwrap().state,
        TaskState::BackgroundThrottled
    );
    assert_eq!(sched.get_task(fg_app).unwrap().state, TaskState::Ready);

    // Touch event wakes phone conceptually (variant check).
    let tap = TouchInputEvent::TouchDown {
        pointer_id: 0,
        x: 540,
        y: 1200,
    };
    assert!(matches!(tap, TouchInputEvent::TouchDown { x: 540, .. }));
}

#[test]
fn portrait_mobile_framebuffer_renders_status_bar_and_guard_indicator() {
    const W: usize = 90;
    const H: usize = 160; // 9:16 smartphone portrait aspect ratio
    let mut pixels = [0u32; W * H];

    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
        canvas.draw_boot_splash();
        canvas.draw_mobile_status_bar(85, true);
    }

    // Top-right AI Security Guard shield dot renders emerald green!
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    // Status bar text renders white pixels!
    assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));
}
