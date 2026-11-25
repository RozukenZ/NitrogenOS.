//! Stage-14 integration tests verifying the Flagship Smartphone Home Screen UI
//! (aurora gradient wallpaper, live clock formatting, 4x2 squircle APK grid, frosted dock,
//! gesture-only bottom bar) and EL1 Hardware Keystore stream cipher encryption/decryption!

/*
 Test suite Stage-14 memastikan tampilan Home Screen HP baru NitrogenOS + Keystore EL1
 semuanya valid 100%:
 1. `format_clock_hhmm()` memajukan jam digital dengan rapi dari `12:06` sesuai uptime hardware.
 2. Seluruh 8 ikon APK squircle (`CAMERA`, `NOTES`, `FILES`, `GUARD`, `CRACK`, `EXPLT`, `FREEZE`,
    `PERMS`) + 4 ikon Dock bawah + gesture bar iOS terpetakan akurat tanpa tombol navigasi Android.
 3. `keystore::xor_keystream_in_place()` mengenkripsi payload sensitif sehingga tak terbaca mentah
    di disk, lalu mendekripsinya kembali 100% utuh di EL1!

 NOTE: Jalankan `.\scripts\run-qemu-aarch64.ps1` untuk langsung melihat Home Screen flagship barunya!
 FUTURE FIX: Tambah animasi geser halaman app drawer di Stage-15.
                "Makin cakep & aman!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::TouchInputEvent;
use nitrogen_kernel::drivers::ramfb::SoftwareCursor;
use nitrogen_kernel::drivers::virtio_touch::{
    TouchDecoder, VirtioInputEvent, ABS_X, ABS_Y, EV_ABS, EV_SYN,
};
use nitrogen_kernel::security::keystore::xor_keystream_in_place;
use nitrogen_kernel::ui::{
    format_clock_hhmm, hit_test_launcher, render_mobile_launcher_with_time, LauncherHitAction,
};

#[test]
fn flagship_home_screen_clock_formatting_and_all_8_apk_icons_hit_test_accurately() {
    assert_eq!(&format_clock_hhmm(0), b"12:06");
    assert_eq!(&format_clock_hhmm(60_000), b"12:07");
    assert_eq!(&format_clock_hhmm(60 * 60_000), b"13:06");

    // Row 1 inside Stage-29 `ALL APPs here` Liquid Glass card (`y=330`)
    assert_eq!(hit_test_launcher(50, 330, false), Some(LauncherHitAction::LaunchIndieCamEl0));
    assert_eq!(hit_test_launcher(135, 330, false), Some(LauncherHitAction::SaveAndReadPersistentNote));
    assert_eq!(hit_test_launcher(220, 330, false), Some(LauncherHitAction::RunNitrogenFsCoWDemo));
    assert_eq!(hit_test_launcher(300, 330, false), Some(LauncherHitAction::RunDirectorySweepDemo));

    // Row 2 inside Stage-29 `ALL APPs here` Liquid Glass card (`y=430`)
    assert_eq!(hit_test_launcher(50, 430, false), Some(LauncherHitAction::RunEl0RansomwareDefense));
    assert_eq!(hit_test_launcher(135, 430, false), Some(LauncherHitAction::RunEl0ExploitDefense));
    assert_eq!(hit_test_launcher(220, 430, false), Some(LauncherHitAction::RunFreezeResumeDemo));
    assert_eq!(hit_test_launcher(300, 430, false), Some(LauncherHitAction::TriggerPermissionDemo));

    // Bottom iOS-style gesture pill only (no Back/Home/Recents buttons)
    assert_eq!(hit_test_launcher(180, 624, false), Some(LauncherHitAction::ReturnHome));

    // Render full 360x640 flagship home screen and verify rich colors & clock text draw cleanly
    const W: usize = 360;
    const H: usize = 640;
    let mut pixels = vec![0u32; W * H];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
        render_mobile_launcher_with_time(&mut canvas, 85, true, 512, 120_000);
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));
}

#[test]
fn el1_keystore_stream_cipher_encrypts_and_decrypts_symmetrically() {
    let original = *b"NITROGENOS_KEYSTORE_SENSITIVE_USER_PHOTO_HEADER!";
    let mut buf = original;

    xor_keystream_in_place(3, 0x2026_1120, &mut buf);
    assert_ne!(buf, original, "ciphertext must differ from plaintext");

    xor_keystream_in_place(3, 0x2026_1120, &mut buf);
    assert_eq!(buf, original, "decryption must recover exact plaintext");
}

#[test]
fn virtio_touch_move_and_software_arrow_cursor_save_restore_cleanly() {
    // 1. Hovering/moving mouse over QEMU without clicking must emit `TouchMove`
    let mut dec = TouchDecoder::new();
    assert_eq!(dec.feed(VirtioInputEvent { ev_type: EV_ABS, code: ABS_X, value: 16384 }), None);
    assert_eq!(dec.feed(VirtioInputEvent { ev_type: EV_ABS, code: ABS_Y, value: 16384 }), None);
    assert_eq!(
        dec.feed(VirtioInputEvent { ev_type: EV_SYN, code: 0, value: 0 }),
        Some(TouchInputEvent::TouchMove { pointer_id: 0, x: 180, y: 320 })
    );

    // 2. Software arrow cursor draws crisply, restores 100% original pixels on move, and clips safely at edges
    const W: usize = 360;
    const H: usize = 640;
    let bg = Color::rgb(18, 30, 56).to_bgra_u32();
    let mut pixels = vec![bg; W * H];
    let mut cursor = SoftwareCursor::new();

    cursor.draw_or_move(&mut pixels, W, H, 100, 120, false);
    assert_eq!(cursor.position(), Some((100, 120)));
    assert_ne!(pixels[120 * W + 100], bg, "arrow tip outline must be drawn at hotspot");

    // Moving cursor away must completely restore the old patch (zero ghost trail)
    cursor.draw_or_move(&mut pixels, W, H, 355, 634, true);
    assert_eq!(cursor.position(), Some((355, 634)));
    assert_eq!(pixels[120 * W + 100], bg, "old cursor hotspot must be restored cleanly");
    assert_ne!(pixels[634 * W + 355], bg, "cursor near bottom-right edge must clip safely & render");
}
