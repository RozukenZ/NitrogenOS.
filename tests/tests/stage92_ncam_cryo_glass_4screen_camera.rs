//! Stage-92 Verification & Honest `--release` Stress Benchmarks:
//! **NitrogenOS Camera App ("N-Cam") — Cryo-Glass & Tactile Rail (All 4 Blueprint Screens)**!
//! 1. **Screen 01 (`N-Cam_01_Photo_Main`):** Top Telemetry Pill + HW privacy dot, right-edge Vertical
//!    Zoom Rail (`0.5x/1x/2x/5x`), 48-tick Optic Ring Shutter, Mode Dock (`PHOTO|VIDEO|PRO|N-LENS`), & Focus Reticle!
//! 2. **Screen 02 (`N-Cam_02_Quick_Drawer`):** 4x2 Quick Settings Tiles including `STRIP EXIF` privacy shield,
//!    13-detent `EV_SLIDER_TRACK` (`-2.0..+2.0 EV`), `ALL_SETTINGS_PILL`, & recording-lock invariant!
//! 3. **Screen 03 (`N-Cam_03_Pro_Manual`):** Live RGB `MINI_HISTOGRAM`, `HORIZON_LEVEL_HUD`, `CURVED_HAPTIC_DIAL`,
//!    5-param `PARAM_PILL_BAR` (`ISO/SS/EV/MF/WB`), `RESET_ALL_BTN`, & amber `AE_AF_LOCK_AMBER`!
//! 4. **Screen 04 (`N-Cam_04_Video_Mode`):** `SAFE_FRAME_16:9`, live `REC_TIMECODE_PILL`, `STEREO_VU_METER`,
//!    `SMOOTH_ZOOM_RAIL`, `CINEMATIC f/2.0` + `MIC FOCUS`, `PAUSE_BTN`, `REC_STOP_MORPH`, & `SNAPSHOT_BTN`!

use core::hint::black_box;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::camera::{
    ev_tenths_for_slider_x, hit_test_camera, render_camera_app, CameraAction, CameraAppState,
    CameraMode, ProParam, CAM_AMBER_LOCK, CAM_NITROGEN_CYAN, CAM_RECORD_CRIMSON, CAM_VU_SAFE,
};
use std::time::Instant;

#[test]
fn stage92_ncam_all_four_screens_render_distinctly_with_cryo_glass_tokens() {
    let mut fb1 = vec![0u32; 360 * 640];
    let mut fb2 = vec![0u32; 360 * 640];
    let mut fb3 = vec![0u32; 360 * 640];
    let mut fb4 = vec![0u32; 360 * 640];

    // Screen 01: Main Photo Viewfinder
    let mut st = CameraAppState::default_state();
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb1, 360, 640, 360).unwrap();
        render_camera_app(&mut c, &st, 3, 100);
    }
    assert!(fb1.contains(&CAM_NITROGEN_CYAN.to_bgra_u32()));

    // Screen 02: Quick Settings Swipe-Up Drawer (`STRIP EXIF` + `RAW+HEIF` cyan tiles + EV slider)
    st.set_drawer_open(true);
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb2, 360, 640, 360).unwrap();
        render_camera_app(&mut c, &st, 3, 100);
    }
    assert_ne!(fb1, fb2);

    // Screen 03: Pro Manual Mode (RGB Histogram + Curved Haptic Dial + Amber AE/AF Lock)
    st.set_drawer_open(false);
    st.mode = CameraMode::Pro;
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb3, 360, 640, 360).unwrap();
        render_camera_app(&mut c, &st, 3, 100);
    }
    assert!(fb3.contains(&CAM_NITROGEN_CYAN.to_bgra_u32()));
    assert!(fb3.contains(&CAM_AMBER_LOCK.to_bgra_u32()));
    assert_ne!(fb1, fb3);

    // Screen 04: Video & Cinematic Recording HUD (Crimson Morph + Stereo VU Meter green/amber/crimson)
    st.mode = CameraMode::Video;
    let _ = st.start_or_stop_recording();
    st.tick_recording_ms(14_280);
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb4, 360, 640, 360).unwrap();
        render_camera_app(&mut c, &st, 3, 100);
    }
    assert!(fb4.contains(&CAM_RECORD_CRIMSON.to_bgra_u32()));
    assert!(fb4.contains(&CAM_VU_SAFE.to_bgra_u32()));
    assert_ne!(fb3, fb4);
}

#[test]
fn stage92_ncam_state_machine_invariants_pro_dial_and_video_hud_hitboxes() {
    let mut st = CameraAppState::default_state();

    // 1. EV Slider 13-detent mapping (`-2.0..+2.0 EV`)
    assert_eq!(ev_tenths_for_slider_x(32), -20);
    assert_eq!(ev_tenths_for_slider_x(180), 0);
    assert_eq!(ev_tenths_for_slider_x(328), 20);

    // 2. Screen 03 Pro Manual Mode hitboxes & Curved Haptic Dial stepping
    st.mode = CameraMode::Pro;
    assert_eq!(hit_test_camera(&st, 40, 442), Some(CameraAction::SelectProParam(ProParam::Iso)));
    assert_eq!(hit_test_camera(&st, 110, 442), Some(CameraAction::SelectProParam(ProParam::ShutterSpeed)));
    assert_eq!(hit_test_camera(&st, 180, 442), Some(CameraAction::SelectProParam(ProParam::Ev)));
    assert_eq!(hit_test_camera(&st, 248, 442), Some(CameraAction::SelectProParam(ProParam::ManualFocus)));
    assert_eq!(hit_test_camera(&st, 316, 442), Some(CameraAction::SelectProParam(ProParam::WhiteBalance)));
    assert_eq!(hit_test_camera(&st, 120, 350), Some(CameraAction::StepProDial(-1)));
    assert_eq!(hit_test_camera(&st, 240, 350), Some(CameraAction::StepProDial(1)));
    assert_eq!(hit_test_camera(&st, 58, 514), Some(CameraAction::ResetProAll));
    assert_eq!(hit_test_camera(&st, 180, 514), Some(CameraAction::ShutterCapture));
    assert_eq!(hit_test_camera(&st, 300, 514), Some(CameraAction::ToggleAeAfLock));

    assert_eq!(st.iso_label(), "400");
    st.step_active_pro_param(1);
    assert_eq!(st.iso_label(), "800");
    st.reset_pro_params();
    assert_eq!(st.iso_label(), "400");
    assert!(!st.ae_af_locked);

    // 3. Screen 04 Video HUD hitboxes & Spec §4 hard invariant (`isDrawerOpen` locked false while recording!)
    st.mode = CameraMode::Video;
    st.set_drawer_open(true);
    assert!(st.controls_drawer_open);
    let finished = st.start_or_stop_recording();
    assert!(!finished);
    assert!(st.recording);
    assert!(!st.controls_drawer_open, "Spec invariant: Drawer MUST close on start recording!");
    st.set_drawer_open(true);
    assert!(!st.controls_drawer_open, "Spec invariant: Drawer MUST stay locked false while recording!");

    assert_eq!(hit_test_camera(&st, 110, 460), Some(CameraAction::ToggleCinematicDof));
    assert_eq!(hit_test_camera(&st, 240, 460), Some(CameraAction::ToggleMicFocus));
    assert_eq!(hit_test_camera(&st, 56, 520), Some(CameraAction::ToggleRecPause));
    assert_eq!(hit_test_camera(&st, 180, 520), Some(CameraAction::ShutterCapture));
    assert_eq!(hit_test_camera(&st, 300, 520), Some(CameraAction::VideoSnapshot));
    // Mode dock locked while recording!
    assert_eq!(hit_test_camera(&st, 60, 580), None);

    // 4. NitrogenSH commands dispatch cleanly for all 4 screens!
    let info = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("ncam", &info, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("ncam-drawer", &info, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("ncam-pro", &info, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("ncam-video", &info, 0), ShellAction::Continue);
}

#[test]
fn stage92_stress_benchmark_ncam_4screen_render_and_hit_testing() {
    let mut fb = vec![0u32; 360 * 640];
    let mut states = [
        CameraAppState::default_state(),
        CameraAppState::default_state(),
        CameraAppState::default_state(),
        CameraAppState::default_state(),
    ];
    states[1].set_drawer_open(true);
    states[2].mode = CameraMode::Pro;
    states[3].mode = CameraMode::Video;
    let _ = states[3].start_or_stop_recording();
    states[3].tick_recording_ms(14_280);

    let t0 = Instant::now();
    for i in 0..80usize {
        let mut c = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_camera_app(&mut c, black_box(&states[i % 4]), 5, 100);
    }
    let render_us = t0.elapsed().as_micros();
    assert_ne!(black_box(fb[300 * 360 + 180]), 0);

    let t1 = Instant::now();
    let mut hits = 0u64;
    for i in 0..50_000u32 {
        let st = &states[(i as usize) % 4];
        let x = black_box(((i % 340) + 10) as u16);
        let y = black_box(((i % 590) + 15) as u16);
        if hit_test_camera(black_box(st), x, y).is_some() {
            hits += 1;
        }
    }
    let hit_us = t1.elapsed().as_micros();
    assert!(black_box(hits) > 10_000);

    println!(
        "[STAGE92-BENCH] 80x N-Cam 4-Screen Frames: {} us ({:.2} ms/frame) | 50,000x 4-Screen Hit-Tests: {} us ({:.2} ns/op)",
        render_us,
        (render_us as f64 / 1000.0) / 80.0,
        hit_us,
        (hit_us as f64 * 1000.0) / 50_000.0
    );
}
