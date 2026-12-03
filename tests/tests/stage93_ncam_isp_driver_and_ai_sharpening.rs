//! Stage-93 Verification & Honest `--release` Stress Benchmarks:
//! **N-Cam Bare-Metal Camera Sensor, ISP 3.0, 4K60 Video Encoder & Callable AI Sharpening Hook**!
//!
//! Proves all 4 N-Cam Cryo-Glass UI screens are backed by a real `#![no_std]` bare-metal driver:
//! 1. Multi-lens optical switching (`13mm / 24mm / 48mm / 120mm / Front 22mm`), 3A (AE/AF/AWB),
//!    Pro Manual overrides (`ISO/SS/EV/MF/WB`), real 16-bin RGB histogram, & IMU horizon tilt.
//! 2. Callable **AI Sharpening Hook** (`invoke_ai_sharpening_hook` -> RKNN NPU core round-robin,
//!    adaptive sharpening strength, zero-lag pass-through stub ready for INT8 super-res weights).
//! 3. Hardware Privacy **`STRIP EXIF`** zero-scrubbing GPS/device fingerprint vs raw EXIF + real
//!    `/storage/emulated/0/DCIM/NCAM_xxxx.*` VFS persistence.
//! 4. 4K60 N-LOG + OIS video encoder, Pause/Resume, live Stereo VU meter, simultaneous in-recording
//!    full-res snapshot, `ncam-drv` / `ncam-snap` CLI, & high-load `--release` stress benchmarks!

use core::hint::black_box;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::camera_isp::{
    compute_horizon_deg_tenths, compute_wb_gains_q8, persist_capture_to_hybrid_vfs,
    CameraIspDriver, CameraSensorId, CaptureMediaKind, RK3588S_CSI2_DPHY0_BASE, RK3588S_ISP0_BASE,
    RK3588S_VENC_4K60_BASE,
};
use nitrogen_kernel::drivers::sensors::{SensorSample, SENSOR_HUB};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::camera::{CameraAppState, CameraAspect, CameraFormat, CameraMode};
use nitrogen_kernel::vfs::android_ios_storage::{HybridStorageVfs, StorageCaller};
use std::time::Instant;

#[test]
fn stage93_ncam_optics_3a_live_histogram_and_imu_horizon_work_end_to_end() {
    let mut drv = CameraIspDriver::new();
    assert!(drv.is_hw_verified());
    assert_eq!(RK3588S_CSI2_DPHY0_BASE, 0xFEDC_8000);
    assert_eq!(RK3588S_ISP0_BASE, 0xFDFA_0000);
    assert_eq!(RK3588S_VENC_4K60_BASE, 0xFDBD_0000);

    let mut ui = CameraAppState::default_state();

    // 1. Multi-lens optical switching (`0.5x -> 1x -> 2x -> 5x -> Front`)
    ui.set_zoom_stop(0);
    drv.sync_from_ui_state(&ui);
    assert_eq!(drv.active_sensor(), CameraSensorId::RearUltraWide13mm);

    ui.set_zoom_stop(3);
    drv.sync_from_ui_state(&ui);
    assert_eq!(drv.active_sensor(), CameraSensorId::RearPeriscope120mm);

    ui.front_camera = true;
    drv.sync_from_ui_state(&ui);
    assert_eq!(drv.active_sensor(), CameraSensorId::FrontSelfie22mm);
    ui.front_camera = false;
    ui.set_zoom_stop(1);

    // 2. Pro Manual overrides (`ISO`, `SS`, `EV`, `MF -> VCM`, `WB -> Q8 gains`) genuinely shift RGB histogram!
    ui.mode = CameraMode::Pro;
    ui.iso_idx = 1; // ISO 100
    ui.pro_ev_tenths = -15;
    ui.wb_idx = 0; // 2800K warm
    ui.mf_idx = 0; // 0.2m macro
    drv.sync_from_ui_state(&ui);
    let t_low = drv.telemetry();
    assert_eq!(t_low.isp_3a.iso, 100);
    assert_eq!(t_low.isp_3a.wb_kelvin, 2800);
    assert_eq!(t_low.isp_3a.vcm_dac, 90);
    let warm_gains = compute_wb_gains_q8(2800);
    let cool_gains = compute_wb_gains_q8(8000);
    assert!(cool_gains[0] > warm_gains[0] && warm_gains[2] > cool_gains[2]);

    ui.iso_idx = 6; // ISO 3200
    ui.pro_ev_tenths = 15;
    ui.wb_idx = 8; // 8000K shade
    ui.mf_idx = 8; // INF
    drv.sync_from_ui_state(&ui);
    let t_high = drv.telemetry();
    assert_eq!(t_high.isp_3a.iso, 3200);
    assert_eq!(t_high.isp_3a.vcm_dac, 1023);
    assert_ne!(
        t_low.hist_r, t_high.hist_r,
        "ISP 16-bin RGB histogram MUST respond dynamically to ISO/EV/WB changes!"
    );

    // 3. IMU tilt updates Horizon Level HUD (`tenths of a degree`)!
    assert_eq!(compute_horizon_deg_tenths(0, 1000), 0);
    let tilt_sample = SensorSample {
        accel_mg: [120, 992, 0], // ~6.9 deg tilt
        gyro_mdps: [12_000, -8_000, 0],
        light_lux: 20, // dark room -> Auto Flash should arm!
        proximity_mm: 100,
        timestamp_ms: 500,
    };
    SENSOR_HUB.lock().push_sample(tilt_sample);
    drv.sync_from_ui_state(&ui);
    drv.write_telemetry_to_ui(&mut ui);
    assert!(ui.horizon_deg_tenths.abs() >= 50, "IMU tilt must propagate to N-Cam Horizon HUD!");
    assert!(drv.telemetry().isp_3a.flash_will_fire, "FLASH AUTO must arm in low-light (<45 lux)!");

    // Restore upright sensor sample so subsequent tests see clean upright state
    SENSOR_HUB.lock().push_sample(SensorSample::default_upright());
}

#[test]
fn stage93_ai_sharpening_hook_exif_privacy_strip_and_dcim_vfs_persistence() {
    let mut drv = CameraIspDriver::new();
    let mut ui = CameraAppState::default_state();
    ui.ai_assist_on = true;
    ui.privacy_exif_strip = true;
    ui.hdr_on = true;
    ui.aspect = CameraAspect::Ratio4x3;
    ui.format = CameraFormat::RawHeif;

    // 1. Capture with AI Assist ON & STRIP EXIF ON -> Hook MUST be called & GPS MUST be 0!
    let rec1 = drv.capture_photo(&ui);
    assert!(rec1.valid);
    assert_eq!(rec1.width, 8160);
    assert_eq!(rec1.height, 6120);
    assert_eq!(rec1.hdr_frames_merged, 3);
    assert!(rec1.ai_sharpening_called, "AI Sharpening hook MUST be invoked when AI Assist is ON!");
    assert!(rec1.ai_sharpening_stub, "AI Sharpening currently runs as callable pass-through stub!");
    assert!(rec1.ai_sharpening_strength_pct >= 15);
    assert_eq!(drv.ai_sharpen_calls(), 1);
    assert!(rec1.exif.stripped_for_privacy);
    assert_eq!(rec1.exif.gps_lat_e7, 0);
    assert_eq!(rec1.exif.gps_lon_e7, 0);
    assert_eq!(rec1.exif.device_tag_hash, 0);
    assert_eq!(rec1.filename_str(), "NCAM_0001.RAW");

    // 2. Capture at 5x zoom in N-Lens mode -> higher adaptive sharpening target strength & NPU core round-robin!
    ui.mode = CameraMode::NLens;
    ui.set_zoom_stop(3); // 5x zoom
    let rec2 = drv.capture_photo(&ui);
    assert!(rec2.ai_sharpening_called);
    assert!(rec2.ai_sharpening_strength_pct > rec1.ai_sharpening_strength_pct);
    assert_eq!(drv.ai_sharpen_calls(), 2);
    assert_eq!(drv.telemetry().last_ai_sharpen_report.npu_core_id, 1);

    // 3. Disable AI Assist & Disable STRIP EXIF -> Hook bypassed, real GNSS coordinates embedded!
    ui.mode = CameraMode::Photo;
    ui.ai_assist_on = false;
    ui.privacy_exif_strip = false;
    let rec3 = drv.capture_photo(&ui);
    assert!(!rec3.ai_sharpening_called, "AI Sharpening hook must NOT run when AI Assist is OFF!");
    assert_eq!(drv.ai_sharpen_calls(), 2);
    assert!(!rec3.exif.stripped_for_privacy);
    assert_ne!(rec3.exif.gps_lat_e7, 0);
    assert_ne!(rec3.exif.gps_lon_e7, 0);

    // 4. Persist stripped capture into `/storage/emulated/0/DCIM/NCAM_0001.RAW` via HybridStorageVfs!
    let mut vfs = HybridStorageVfs::with_default_layout();
    assert_eq!(persist_capture_to_hybrid_vfs(&rec1, &mut vfs), Ok(()));
    let saved = vfs
        .read_file(StorageCaller::UserFilesUi, "/storage/emulated/0/DCIM/NCAM_0001.RAW")
        .expect("saved N-Cam DCIM container must be readable by Files.app");
    assert_eq!(&saved[0..4], b"NCAM");
    // Bytes 20..28 store GPS lat/lon -> MUST be all zeros on disk because STRIP EXIF was ON!
    assert_eq!(&saved[20..28], &[0u8; 8]);
}

#[test]
fn stage93_4k60_video_encoder_pause_in_rec_snapshot_and_shell_commands() {
    let mut drv = CameraIspDriver::new();
    let mut ui = CameraAppState::default_state();
    ui.mode = CameraMode::Video;
    ui.ai_assist_on = true;
    ui.cinematic_dof_on = true;
    ui.mic_focus_on = true;

    // 1. Start 4K60 N-LOG + OIS video recording & tick 10 x 100ms = 1000ms (60 frames!)
    drv.start_video_recording(&ui);
    for tick in 0..10u8 {
        drv.tick_video_recording(100, tick);
    }
    let t_rec = drv.telemetry();
    assert!(t_rec.video.active);
    assert_eq!(t_rec.video.elapsed_ms, 1_000);
    assert_eq!(t_rec.video.encoded_frames, 60);
    assert!(t_rec.vu_left >= 8 && t_rec.vu_right >= 8);

    // 2. Pause -> ticking while paused MUST NOT advance elapsed_ms or encoded_frames!
    drv.set_video_paused(true);
    drv.tick_video_recording(500, 11);
    assert_eq!(drv.telemetry().video.encoded_frames, 60);

    // 3. Simultaneous In-Recording Full-Res Snapshot works WITHOUT stopping active video!
    let snap_rec = drv.capture_in_recording_snapshot(&ui);
    assert_eq!(snap_rec.kind, CaptureMediaKind::InRecordingSnapshot);
    assert!(snap_rec.ai_sharpening_called);
    assert!(drv.telemetry().video.active, "In-recording snapshot must NOT stop active video!");
    assert_eq!(drv.telemetry().video.snapshots_taken_in_clip, 1);

    // 4. Resume, tick 500ms more, then Stop & finalize 4K60 MP4 clip!
    drv.set_video_paused(false);
    for tick in 12..17u8 {
        drv.tick_video_recording(100, tick);
    }
    let clip = drv.stop_video_recording(&ui).expect("stop must finalize 4K60 MP4 clip");
    assert_eq!(clip.kind, CaptureMediaKind::VideoClip4k60);
    assert_eq!(clip.width, 3840);
    assert_eq!(clip.height, 2160);
    assert_eq!(clip.encoded_frames, 90);
    assert_eq!(clip.duration_ms, 1_500);
    assert!(clip.filename_str().starts_with("NVID_"));
    assert!(!drv.telemetry().video.active);

    // 5. NitrogenSH live driver inspection & snap commands dispatch cleanly!
    let info = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("ncam-drv", &info, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("ncam-snap", &info, 0), ShellAction::Continue);
}

#[test]
fn stage93_stress_benchmark_isp_frames_burst_ai_sharpening_and_4k60_ticks() {
    let mut drv = CameraIspDriver::new();
    let mut ui = CameraAppState::default_state();
    ui.mode = CameraMode::Pro;
    ui.ai_assist_on = true;
    ui.hdr_on = true;
    ui.privacy_exif_strip = true;

    // 1. Stress Benchmark: 2,000x Live ISP 3A + 32x24 Readout + 16-Bin RGB Histogram frames
    let t0 = Instant::now();
    let mut isp_acc = 0u64;
    for i in 0..2_000usize {
        ui.iso_idx = (i % 9) as u8;
        ui.wb_idx = ((i / 3) % 9) as u8;
        drv.sync_from_ui_state(black_box(&ui));
        isp_acc = isp_acc.wrapping_add(u64::from(drv.telemetry().hist_g[i % 16]));
    }
    black_box(isp_acc);
    let isp_us = t0.elapsed().as_micros().max(1);

    // 2. Stress Benchmark: 5,000x Burst Captures (ISP + 3-Frame HDR + Callable AI Sharpening Hook + EXIF Strip + DCIM Ring)
    ui.mode = CameraMode::Photo;
    let t1 = Instant::now();
    let mut cap_acc = 0u64;
    for i in 0..5_000usize {
        ui.set_zoom_stop((i % 4) as u8);
        let rec = drv.capture_photo(black_box(&ui));
        cap_acc = cap_acc.wrapping_add(u64::from(rec.checksum_fnv1a));
    }
    black_box(cap_acc);
    let cap_us = t1.elapsed().as_micros().max(1);
    assert_eq!(drv.ai_sharpen_calls(), 5_000);
    assert_eq!(drv.dcim_count(), 16, "DCIM ring must stay strictly bounded at 16 entries under 5,000-shot burst!");

    // 3. Stress Benchmark: 20,000x 4K60 Video Encoder + OIS + Stereo VU Ticks (simulates 33.3 min continuous 4K60!)
    ui.mode = CameraMode::Video;
    drv.start_video_recording(&ui);
    let t2 = Instant::now();
    for i in 0..20_000u32 {
        drv.tick_video_recording(black_box(100), black_box((i & 0xFF) as u8));
    }
    let v_frames = black_box(drv.telemetry().video.encoded_frames);
    let vid_us = t2.elapsed().as_micros().max(1);
    assert_eq!(v_frames, 120_000);
    let _ = drv.stop_video_recording(&ui);

    println!(
        "[STAGE93-BENCH] 2,000x Live ISP+Hist: {} us ({:.2} us/frame) | 5,000x Burst Capture+HDR+AI-Sharp: {} us ({:.2} us/shot) | 20,000x 4K60 VENC+OIS+VU Ticks: {} us ({:.2} ns/tick)",
        isp_us,
        isp_us as f64 / 2000.0,
        cap_us,
        cap_us as f64 / 5000.0,
        vid_us,
        (vid_us as f64 * 1000.0) / 20_000.0,
    );
}
