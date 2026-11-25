//! Stage-17 integration tests verifying iOS-Style Recent Apps Preview Carousel (with live 90x144
//! pre-freeze thumbnail capture & 2x blitting), horizontal SwipeLeft/SwipeRight + flick-up close
//! gestures, bottom opened-APK strip, live RAM used/total bar, and Lock Screen sleep mode!

/*
 Test suite Stage-17 memastikan pengalaman multitasking ala iOS di NitrogenOS berjalan mulus:
 1. `downsample_to_preview()` menangkap layar asli aplikasi sebelum dibekukan (`360x640` -> `90x144`)
    dan `render_active_app_with_preview()` melukis preview mini 2x (`180x288`) di tengah layar
    Recent Apps lengkap dengan barisan ikon APK bawah + meteran `RAM USED / TOTAL RAM`.
 2. `GestureRecognizer::on_up_with_context()`: mengenali `SwipeUpToSwitcher`, `SwipeLeft`,
    `SwipeRight`, dan `SwipeUpCard` (geser kartu ke atas untuk menutup app & membebaskan RAM!).
 3. Lock Screen (`ActiveApp::LockScreen`): mengetuk Dynamic Island di Home Screen atau perintah
    `lock` di `NitrogenSH` menampilkan layar kunci dengan kebijakan hemat daya tidur!

 NOTE: Di QEMU ARM64, coba buka `CAMERA`, jepret Shutter 2x, lalu geser ke atas dari pill bawah
       (atau dari Home Screen geser ke atas!) untuk melihat preview asli kamera sebelum dibekukan!
 FUTURE FIX: Tambah enkripsi kunci PIN/biometrik saat membuka Lock Screen di Stage-18.
                "Recent Apps + live preview + RAM bar persis flagship!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{downsample_to_preview, RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    hit_test_active_app, hit_test_launcher, render_active_app, render_active_app_with_preview,
    ActiveApp, AppSessionSnapshot, GestureEvent, GestureRecognizer, InAppAction, LauncherHitAction,
    PREVIEW_H, PREVIEW_W,
};

#[test]
fn pre_freeze_app_thumbnail_captures_live_screen_and_blits_onto_ios_recent_apps() {
    let mut app_pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let snap = AppSessionSnapshot {
        camera_shots: 5,
        camera_resumes: 2,
        recent_apps: [Some(ActiveApp::Camera), Some(ActiveApp::Notes), None, None],
        recent_count: 2,
        recent_selected: 0,
        ram_used_mib: 52,
        ram_total_mib: 512,
        frozen_apps_count: 2,
        ..AppSessionSnapshot::new()
    };

    // 1. Render live CAMERA screen and capture its 90x144 pre-freeze thumbnail!
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut app_pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::Camera, 85, true, 60_000, &snap);
    }
    let mut thumb = [0u32; PREVIEW_W * PREVIEW_H];
    downsample_to_preview(&app_pixels, &mut thumb);
    assert!(
        thumb.iter().any(|&p| p == Color::NITROGEN_ACCENT.to_bgra_u32()),
        "downsampled pre-freeze camera preview must preserve live camera accent pixels"
    );

    // 2. Render iOS Recent Apps Switcher with that captured thumbnail + RAM meter + APK strip!
    let mut switcher_pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    {
        let mut canvas = FramebufferCanvas::from_slice(
            &mut switcher_pixels,
            RAMFB_WIDTH,
            RAMFB_HEIGHT,
            RAMFB_WIDTH,
        )
        .unwrap();
        render_active_app_with_preview(
            &mut canvas,
            ActiveApp::Switcher,
            85,
            true,
            60_000,
            &snap,
            Some(&thumb),
        );
    }
    assert!(switcher_pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert!(switcher_pixels.contains(&Color::NITROGEN_ACCENT.to_bgra_u32()));
    assert!(switcher_pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));
}

#[test]
fn ios_recent_apps_gestures_recognize_horizontal_swipes_tall_switcher_swipe_and_card_flick() {
    let mut rec = GestureRecognizer::new();

    // Tall swipe up from bottom gesture pill -> SwipeUpToSwitcher
    rec.on_down(180, 626);
    rec.on_move(180, 460);
    assert_eq!(rec.on_up_with_context(false), Some(GestureEvent::SwipeUpToSwitcher));

    // Horizontal swipe left -> SwipeLeft (next recent app)
    rec.on_down(260, 250);
    rec.on_move(120, 254);
    assert_eq!(rec.on_up_with_context(true), Some(GestureEvent::SwipeLeft));

    // Horizontal swipe right -> SwipeRight (prev recent app)
    rec.on_down(100, 460);
    rec.on_move(240, 462);
    assert_eq!(rec.on_up_with_context(true), Some(GestureEvent::SwipeRight));

    // Flick preview card upward INSIDE switcher -> SwipeUpCard (force-close & free RAM!)
    rec.on_down(180, 280);
    rec.on_move(180, 160);
    assert_eq!(rec.on_up_with_context(true), Some(GestureEvent::SwipeUpCard));
}

#[test]
fn lock_screen_renders_cleanly_and_dynamic_island_plus_shell_lock_command_work() {
    assert_eq!(hit_test_launcher(180, 12, false), Some(LauncherHitAction::LockScreen));
    assert_eq!(hit_test_active_app(ActiveApp::LockScreen, 180, 620), Some(InAppAction::SwipeHome));

    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let snap = AppSessionSnapshot {
        threats_halted: 3,
        ..AppSessionSnapshot::new()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::LockScreen, 85, true, 120_000, &snap);
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("lock", &boot_info, boot_cnt), ShellAction::Continue);
}
