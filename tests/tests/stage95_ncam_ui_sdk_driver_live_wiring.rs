//! Stage-95 End-to-End Integration Verification:
//! **N-Cam UI -> `sdk/ncam-kit` AI-Guarded EL1 Broker (`NCAM_BROKER`) -> `CAMERA_ISP_DRV` Driver**!
//!
//! Permanently locks down the live QEMU fixes:
//! 1. **Video Recording Timer & Animated Stereo VU Mic Meter:** Starting video opens an official
//!    `NCAM_BROKER` SDK session, immediately lights up L/R Stereo VU meters, advances `rec_elapsed_ms`
//!    (`00:00.10..00:01.50`) + encoded 4K60 frames + live oscillating VU levels on every 100 ms tick!
//! 2. **Pause / Resume / In-Recording Snapshot / Stop:** Pausing freezes timecode & drops VU to idle;
//!    in-recording snapshot calls AI Sharpening Hook without interrupting video; Stop finalizes clip!
//! 3. **Photo Countdown Timer (`3s`) + Pro Manual Live RGB Histogram + Clean Lease Release on Exit!**

use nitrogen_kernel::drivers::camera_isp::CAMERA_ISP_DRV;
use nitrogen_kernel::security;
use nitrogen_kernel::shell::{
    ensure_ncam_sdk_session, ncam_ui_dispatch_action, ncam_ui_snapshot, ncam_ui_tick_100ms,
    release_ncam_sdk_session,
};
use nitrogen_kernel::syscall::ncam_broker::NCAM_BROKER;
use nitrogen_kernel::ui::camera::{CameraAction, CameraMode, ProParam};

#[test]
fn stage95_live_ncam_video_timer_moving_vu_meter_pause_snapshot_and_sdk_session() {
    security::init();
    release_ncam_sdk_session();

    // 1. Open N-Cam session via official SDK Broker (`NCAM_BROKER` + AI Guard)
    let sid = ensure_ncam_sdk_session();
    assert!(sid > 0, "N-Cam UI MUST obtain an active N-Cam Kit SDK session!");
    assert!(NCAM_BROKER.lock().active_owner_pid().is_some());

    // 2. Switch to Video mode & tap Record (`ShutterCapture`)
    assert!(ncam_ui_dispatch_action(CameraAction::SelectMode(CameraMode::Video)));
    assert!(ncam_ui_dispatch_action(CameraAction::ShutterCapture));
    let st0 = ncam_ui_snapshot();
    assert!(st0.recording, "Video recording MUST be active after tapping REC!");
    assert_eq!(st0.sdk_session_id, sid);
    assert!(st0.vu_left >= 10 && st0.vu_right >= 10, "Stereo VU mic bars must jump alive immediately!");

    // 3. Tick 15 x 100ms (`1,500 ms` = `00:01.50`) -> confirm timer counts AND mic VU bars actually move!
    let mut vu_samples_l = [0u8; 15];
    for slot in &mut vu_samples_l {
        assert!(ncam_ui_tick_100ms());
        *slot = ncam_ui_snapshot().vu_left;
    }
    let st_rec = ncam_ui_snapshot();
    assert_eq!(st_rec.rec_elapsed_ms, 1_500, "Video recording clock MUST advance 100 ms per tick!");
    let min_vu = vu_samples_l.iter().copied().min().unwrap_or(0);
    let max_vu = vu_samples_l.iter().copied().max().unwrap_or(0);
    assert!(
        max_vu > min_vu,
        "Stereo VU mic meter MUST animate dynamically while recording (min={}, max={})!",
        min_vu,
        max_vu
    );
    assert!(CAMERA_ISP_DRV.lock().telemetry().video.encoded_frames >= 90);

    // 4. Pause -> timecode freezes & VU drops to idle!
    assert!(ncam_ui_dispatch_action(CameraAction::ToggleRecPause));
    assert!(ncam_ui_snapshot().rec_paused);
    for _ in 0..5 {
        let _ = ncam_ui_tick_100ms();
    }
    assert_eq!(ncam_ui_snapshot().rec_elapsed_ms, 1_500, "Paused video MUST freeze timecode!");
    assert!(ncam_ui_snapshot().vu_left <= 4);

    // 5. Simultaneous In-Recording Snapshot works via SDK Broker + AI Sharpening Hook!
    let ai_before = ncam_ui_snapshot().ai_sharpen_calls;
    assert!(ncam_ui_dispatch_action(CameraAction::VideoSnapshot));
    assert!(ncam_ui_snapshot().recording, "Snapshot must NOT stop recording!");
    assert!(ncam_ui_snapshot().ai_sharpen_calls > ai_before);

    // 6. Resume -> tick 500ms -> Stop & finalize!
    assert!(ncam_ui_dispatch_action(CameraAction::ToggleRecPause));
    for _ in 0..5 {
        assert!(ncam_ui_tick_100ms());
    }
    assert_eq!(ncam_ui_snapshot().rec_elapsed_ms, 2_000);
    assert!(ncam_ui_dispatch_action(CameraAction::ShutterCapture));
    assert!(!ncam_ui_snapshot().recording);

    // 7. Photo 3s Countdown Timer + Pro Manual Live RGB Histogram through SDK Broker!
    assert!(ncam_ui_dispatch_action(CameraAction::SelectMode(CameraMode::Photo)));
    // Reset timer to 3s cleanly
    while ncam_ui_snapshot().timer_sec != 3 {
        assert!(ncam_ui_dispatch_action(CameraAction::CycleTimer));
    }
    let seq_before = ncam_ui_snapshot().last_capture_seq;
    assert!(ncam_ui_dispatch_action(CameraAction::ShutterCapture));
    assert_eq!(ncam_ui_snapshot().timer_countdown_ms, 3_000, "3s timer must arm countdown!");
    for _ in 0..30 {
        let _ = ncam_ui_tick_100ms();
    }
    assert_eq!(ncam_ui_snapshot().timer_countdown_ms, 0);
    assert!(
        ncam_ui_snapshot().last_capture_seq > seq_before,
        "Countdown reaching 0 MUST auto-fire capture via SDK Broker!"
    );

    // Pro Manual Mode: ISO/WB dial genuinely shifts live 16-bin RGB histogram via SDK Broker!
    assert!(ncam_ui_dispatch_action(CameraAction::SelectMode(CameraMode::Pro)));
    assert!(ncam_ui_dispatch_action(CameraAction::SelectProParam(ProParam::Iso)));
    for _ in 0..4 {
        let _ = ncam_ui_dispatch_action(CameraAction::StepProDial(-1));
    }
    let hist_low = ncam_ui_snapshot().live_hist_r;
    for _ in 0..7 {
        let _ = ncam_ui_dispatch_action(CameraAction::StepProDial(1));
    }
    let hist_high = ncam_ui_snapshot().live_hist_r;
    assert_ne!(hist_low, hist_high, "Pro ISO dial MUST update live ISP RGB histogram via SDK!");

    // 8. Exiting Camera releases EL1 SDK lease cleanly!
    release_ncam_sdk_session();
    assert_eq!(NCAM_BROKER.lock().active_owner_pid(), None);
    assert_eq!(ncam_ui_snapshot().sdk_session_id, 0);
}
