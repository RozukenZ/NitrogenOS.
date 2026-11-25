use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::font_modern::{
    draw_ios_clock_centered, draw_modern_text, measure_ios_clock, measure_modern_text,
};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::motion::{BootPhase, Spring1D, UiMotionFrame, SPRING_SCALE};
use nitrogen_kernel::ui::{
    hit_test_home_icon_index, hit_test_lock_keypad_index, render_active_app_with_motion,
    render_mobile_launcher_with_motion, render_powerup_screen, ActiveApp, AppSessionSnapshot,
    GestureRecognizer, SystemQuickState,
};

/*
 Suite Uji Integrasi Stage-28 (iOS Glass UI Overhaul, Zero System Logs, Modern Typography & Spring Physics):
 Memastikan:
 1. `Spring1D` fixed-point berkonvergensi stabil ke target (untuk Power Up & Home Unlock) dan
    berosilasi bolak-balik negatif-positif sebelum mereda (untuk Wrong-PIN Shake khas iOS!).
 2. `font_modern` bersifat proporsional sejati (`measure_modern_text("iii") < measure_modern_text("MMM")`)
    dan SDF Display Clock (`draw_ios_clock_centered`) merender lengkungan anti-aliased mulus.
 3. Seluruh alur visual `Power Up -> Lockscreen (drag-up & shake) -> Homescreen (staggered glass)`
    serta real backdrop blur (`draw_glass_panel` / `draw_glass_circle`) ter-render aman tanpa panic.
 4. Perintah `demo-boot-ui` & hit-test press-scale (`hit_test_home_icon_index`, `hit_test_lock_keypad_index`)
    berjalan akurat 100%!

 NOTE: Jalankan `.\scripts\run-qemu-aarch64.ps1` untuk langsung menikmati animasi Power Up -> Lock -> Home!
 FUTURE FIX: Muat aset wallpaper & emblem PNG buatan user saat loader PNG bare-metal ditambahkan.
                "Glass UI mulus ala iOS, 0 log di layar!"
                                                    - 22/11/2026: RozukenZ
 */

#[test]
fn ios_spring_physics_converges_cleanly_and_shakes_bidirectionally_on_wrong_pin() {
    let mut unlock = Spring1D::ios_default(0, SPRING_SCALE);
    for _ in 0..80 {
        unlock.step(16);
    }
    assert!(unlock.is_settled());
    assert_eq!(unlock.pos, SPRING_SCALE);

    // Wrong-PIN shake must swing positive AND negative before damping back to 0!
    let mut shake = Spring1D::ios_wrong_pin_shake();
    let mut saw_positive = false;
    let mut saw_negative = false;
    for _ in 0..80 {
        shake.step(16);
        if shake.pos > 60 {
            saw_positive = true;
        }
        if shake.pos < -30 {
            saw_negative = true;
        }
    }
    assert!(saw_positive && saw_negative, "wrong-PIN spring must oscillate both directions");
    assert!(shake.is_settled(), "wrong-PIN spring must settle cleanly back to 0");
    assert_eq!(shake.pos, 0);
}

#[test]
fn modern_proportional_typography_and_sdf_ios_clock_render_smoothly() {
    // Proportional font sanity: narrow 'i'/'l' must be significantly narrower than 'M'/'W'
    assert!(measure_modern_text("iii") < measure_modern_text("MMM"));
    assert!(measure_modern_text("Camera") > 0);
    assert!(measure_ios_clock("12:06", 56) > 100);

    let mut pixels = vec![Color::rgb(8, 12, 26).to_bgra_u32(); 240 * 120];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, 240, 120, 240).unwrap();
        draw_ios_clock_centered(&mut canvas, 120, 14, "12:06", 52, Color::TEXT_PRIMARY, 255, true);
        draw_modern_text(&mut canvas, 40, 86, "Saturday, Nov 22", Color::TEXT_PRIMARY);
    }
    let bg = Color::rgb(8, 12, 26).to_bgra_u32();
    let fg = Color::TEXT_PRIMARY.to_bgra_u32();
    // Anti-aliased SDF curves must produce blended intermediate pixels between bg and fg
    assert!(pixels.contains(&fg));
    assert!(pixels.iter().any(|&p| p != bg && p != fg));
}

#[test]
fn startup_flow_powerup_lockscreen_drag_and_staggered_homescreen_render_with_glass_blur() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];

    // 1. Power Up Stage (OLED bloom + geometric NitrogenOS Glass Emblem)
    let power_mf = UiMotionFrame {
        phase: BootPhase::PowerUp,
        powerup_bloom: 850,
        emblem_sweep_x: 12,
        ..UiMotionFrame::settled_lock()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_powerup_screen(&mut canvas, &power_mf);
    }
    assert!(pixels.iter().any(|&p| p != Color::rgb(3, 5, 11).to_bgra_u32()));

    // 2. Lock Screen Stage with live finger-following upward drag (`lock_drag_up_px = 96`)
    let snap_cover = AppSessionSnapshot::new();
    let drag_mf = UiMotionFrame {
        lock_drag_up_px: 96,
        ..UiMotionFrame::settled_lock()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app_with_motion(
            &mut canvas,
            ActiveApp::LockScreen,
            85,
            true,
            120_000,
            &snap_cover,
            None,
            &drag_mf,
        );
    }
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));

    // 3. Glass Passcode Keypad with live pressed key & wrong-PIN spring shake
    let snap_pin = AppSessionSnapshot {
        pin_keypad_open: true,
        pin_entered_len: 2,
        pin_error_flash: true,
        ..AppSessionSnapshot::new()
    };
    let shake_mf = UiMotionFrame {
        pin_shake_x: -12,
        pressed_keypad_idx: Some(2),
        ..UiMotionFrame::settled_lock()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app_with_motion(
            &mut canvas,
            ActiveApp::LockScreen,
            85,
            true,
            120_000,
            &snap_pin,
            None,
            &shake_mf,
        );
    }
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));

    // 4. Staggered Home Screen Unlock with pressed icon + Floating Glass Dock
    let home_mf = UiMotionFrame {
        phase: BootPhase::HomeScreen,
        home_entrance: 680,
        pressed_home_icon: Some(0),
        ..UiMotionFrame::settled_home()
    };
    let (off0, a0) = home_mf.home_layer_offset_and_alpha(0);
    let (off3, _) = home_mf.home_layer_offset_and_alpha(3);
    assert!(off3 > off0, "Glass Dock (tier 3) must stagger smoothly behind top widget (tier 0)");
    assert!(a0 > 0);
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_mobile_launcher_with_motion(
            &mut canvas,
            true,
            512,
            120_000,
            &SystemQuickState::default_nominal(),
            &home_mf,
        );
    }
    assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));
    assert!(pixels.contains(&Color::NITROGEN_ACCENT.to_bgra_u32()));
}

#[test]
fn interactive_gesture_drag_press_scale_hitboxes_and_demo_boot_ui_command_work() {
    let mut rec = GestureRecognizer::new();
    rec.on_down(180, 610);
    rec.on_move(180, 510);
    assert_eq!(rec.live_drag_up_px(), 100);

    assert_eq!(hit_test_home_icon_index(50, 330), Some(0));
    assert_eq!(hit_test_home_icon_index(300, 430), Some(7));
    assert_eq!(hit_test_lock_keypad_index(180, 250), Some(2));
    assert_eq!(hit_test_lock_keypad_index(180, 490), Some(0));
    assert_eq!(hit_test_lock_keypad_index(90, 490), Some(10));
    assert_eq!(hit_test_lock_keypad_index(268, 490), Some(11));

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("demo-boot-ui", &boot, 0), ShellAction::Continue);
}
