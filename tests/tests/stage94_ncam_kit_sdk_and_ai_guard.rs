//! Stage-94 Verification & Honest `--release` Stress Benchmarks:
//! **Dedicated `sdk/ncam-kit` Modular Camera SDK + EL1 AI Security Guard Enforcement**!
//!
//! Verifies:
//! 1. Every single-feature modular kit works independently (`PhotoKit`, `VideoKit`, `OpticsKit`,
//!    `ProKit`, `AiSharpenKit`, `ExifPrivacyKit`) with RAII auto-release on `Drop`!
//! 2. All-in-one composable `NCamSession` (`N7_CAM_CAP_ALL` or custom subset) + strict
//!    Least-Privilege enforcement (both SDK-side and raw EL1 `svc #0` kernel-side!).
//! 3. Real **AI Security Guard** protection:
//!    - First-use `PermissionRequired` gate before user taps `[ALLOW]`
//!    - Covert background camera spyware -> **INSTANT TASK HALT (`AiGuardHalted`)**
//!    - Cross-PID camera session hijack -> **INSTANT TASK HALT (`AiGuardHalted`)**
//!    - Foreground switch -> immediate hardware lease revocation!
//! 4. Honest `--release` `std::hint::black_box` stress benchmarks across modular SDK & EL1 broker!

use core::hint::black_box;
use n7_abi::{
    N7CamCaptureResult, N7CamLens, N7CamTelemetry, N7CamVideoOp, N7Syscall, N7_CAM_CAP_ALL,
    N7_CAM_CAP_OPTICS, N7_CAM_CAP_PHOTO, N7_CAM_CAP_VIDEO, N7_ERR_AI_GUARD_HALTED, N7_ERR_DENIED,
};
use ncam_kit::ai_sharpen::AiSharpenKit;
use ncam_kit::optics::OpticsKit;
use ncam_kit::photo::PhotoKit;
use ncam_kit::privacy::ExifPrivacyKit;
use ncam_kit::pro::{ProKit, ProManualConfig};
use ncam_kit::session::NCamSession;
use ncam_kit::video::VideoKit;
use ncam_kit::{encode_opt_bool, pack_pro_manual_regs, NCamError, NCamTransport};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::security;
use nitrogen_kernel::security::permissions::ResourcePermission;
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::dispatch_el0_n7_syscall;
use nitrogen_kernel::syscall::ncam_broker::NCAM_BROKER;
use std::sync::Mutex;
use std::time::Instant;

/// Serializes global `NCAM_BROKER` tests across parallel Rust host test threads.
static TEST_GATE: Mutex<()> = Mutex::new(());

/// Live host-test transport connecting `sdk/ncam-kit` directly to Kernel EL1 `NCAM_BROKER`!
#[derive(Clone, Copy)]
struct KernelEl1Bridge {
    pid: ProcessId,
}

impl NCamTransport for KernelEl1Bridge {
    fn open_session(&mut self, cap_mask: u32) -> Result<u32, NCamError> {
        NCAM_BROKER
            .lock()
            .open_session(self.pid, cap_mask)
            .map_err(NCamError::from_status)
    }

    fn close_session(&mut self, session_id: u32) -> Result<(), NCamError> {
        let rc = NCAM_BROKER.lock().close_session(self.pid, session_id);
        if rc >= 0 { Ok(()) } else { Err(NCamError::from_status(rc)) }
    }

    fn set_optics(
        &mut self,
        session_id: u32,
        lens: N7CamLens,
        zoom_tenths: u8,
        aspect_idx: u8,
        format_idx: u8,
    ) -> Result<(), NCamError> {
        let rc = NCAM_BROKER.lock().set_optics(
            self.pid,
            session_id,
            lens as u8,
            zoom_tenths,
            aspect_idx,
            format_idx,
        );
        if rc >= 0 { Ok(()) } else { Err(NCamError::from_status(rc)) }
    }

    fn set_pro_manual(
        &mut self,
        session_id: u32,
        cfg: ProManualConfig,
    ) -> Result<(), NCamError> {
        let (a1, a2, a3) = pack_pro_manual_regs(cfg);
        let rc = NCAM_BROKER.lock().set_pro_manual(
            self.pid,
            session_id,
            a1 as u64,
            (a2 as u8) as i8,
            a3 as u64,
        );
        if rc >= 0 { Ok(()) } else { Err(NCamError::from_status(rc)) }
    }

    fn set_privacy_ai(
        &mut self,
        session_id: u32,
        strip_exif: Option<bool>,
        ai_sharpen: Option<bool>,
        hdr_on: Option<bool>,
        flash_mode: Option<u8>,
    ) -> Result<(), NCamError> {
        let a1 = encode_opt_bool(strip_exif) as u64;
        let a2 = encode_opt_bool(ai_sharpen) as u64;
        let flash_enc = match flash_mode {
            None => 0u64,
            Some(m) => ((u64::from(m.min(2))) + 1) << 8,
        };
        let a3 = (encode_opt_bool(hdr_on) as u64) | flash_enc;
        let rc = NCAM_BROKER
            .lock()
            .set_privacy_ai(self.pid, session_id, a1, a2, a3);
        if rc >= 0 { Ok(()) } else { Err(NCamError::from_status(rc)) }
    }

    fn capture_photo(
        &mut self,
        session_id: u32,
        in_recording_snapshot: bool,
        nlens_mode: bool,
    ) -> Result<N7CamCaptureResult, NCamError> {
        NCAM_BROKER
            .lock()
            .capture_photo(self.pid, session_id, in_recording_snapshot, nlens_mode)
            .map_err(NCamError::from_status)
    }

    fn video_control(
        &mut self,
        session_id: u32,
        op: N7CamVideoOp,
        cinematic_dof: bool,
        mic_focus: bool,
    ) -> Result<N7CamCaptureResult, NCamError> {
        NCAM_BROKER
            .lock()
            .video_control(self.pid, session_id, op as u8, cinematic_dof, mic_focus)
            .map_err(NCamError::from_status)
    }

    fn get_telemetry(&mut self, session_id: u32) -> Result<N7CamTelemetry, NCamError> {
        NCAM_BROKER
            .lock()
            .get_telemetry(self.pid, session_id)
            .map_err(NCamError::from_status)
    }
}

#[test]
fn stage94_modular_single_feature_kits_and_all_in_one_session_work_cleanly() {
    let _g = TEST_GATE.lock().unwrap();
    security::init();

    let app_pid = ProcessId(501);
    let _ = security::record_permission_decision(
        PackageId(app_pid.0),
        ResourcePermission::CameraAndMic,
        true,
    );
    NCAM_BROKER.lock().set_foreground_pid(Some(app_pid));
    let bridge = KernelEl1Bridge { pid: app_pid };

    // 1. Single-feature `PhotoKit`: 1-line snap + AI Sharpening Hook + Privacy STRIP EXIF + RAII Drop!
    {
        let mut photo = PhotoKit::open_with(bridge).expect("PhotoKit open must succeed");
        let shot = photo.snap().expect("PhotoKit snap must succeed");
        assert!(shot.seq >= 1);
        assert_eq!(shot.width, 8160);
        assert_eq!(shot.height, 6120);
        assert_eq!(shot.ai_sharpen_called, 1);
        assert_eq!(shot.exif_stripped, 1, "STRIP EXIF must be forced ON by default!");
    }
    assert_eq!(NCAM_BROKER.lock().active_owner_pid(), None, "RAII Drop must release camera lease!");

    // 2. Single-feature `VideoKit`: 4K60 N-LOG Start -> Tick -> Pause -> Resume -> Stop!
    {
        let mut vid = VideoKit::open_with(bridge).expect("VideoKit open must succeed");
        vid.start(true, true).unwrap();
        for _ in 0..8 {
            vid.tick_100ms().unwrap();
        }
        let (vl, vr) = vid.stereo_vu_levels().unwrap();
        assert!(vl >= 8 && vr >= 8);
        vid.pause().unwrap();
        vid.tick_100ms().unwrap(); // frozen while paused!
        vid.resume().unwrap();
        let clip = vid.stop().unwrap();
        assert_eq!(clip.is_video, 1);
        assert_eq!(clip.width, 3840);
        assert_eq!(clip.height, 2160);
        assert_eq!(clip.encoded_frames, 48);
    }

    // 3. Single-feature `OpticsKit`, `ProKit`, `AiSharpenKit`, `ExifPrivacyKit` independently!
    {
        let mut opt = OpticsKit::open_with(bridge).unwrap();
        opt.select_lens(N7CamLens::RearPeriscope120mm).unwrap();
    }
    {
        let mut pro = ProKit::open_with(bridge).unwrap();
        pro.apply_manual(ProManualConfig {
            iso_idx: 5, // ISO 1600
            ss_idx: 3,  // 1/500s
            wb_idx: 6,  // 6500K
            mf_idx: 2,  // 0.8m
            ev_tenths: 6,
            ae_af_lock: true,
            focus_peaking: true,
        })
        .unwrap();
        let tel = pro.telemetry().unwrap();
        assert_eq!(tel.iso, 1600);
        assert_eq!(tel.wb_kelvin, 6500);
        assert_eq!(tel.hw_verified, 1);
    }
    {
        let mut ai = AiSharpenKit::open_with(bridge).unwrap();
        ai.set_enabled(true).unwrap();
        assert!(ai.call_count().unwrap() >= 1);
    }
    {
        let mut priv_kit = ExifPrivacyKit::open_with(bridge).unwrap();
        priv_kit.set_strip_exif(true).unwrap();
    }

    // 4. All-in-one `NCamSession(N7_CAM_CAP_ALL)` combining optics + video + simultaneous snapshot!
    {
        let mut all = NCamSession::open_with(bridge, N7_CAM_CAP_ALL).unwrap();
        all.select_lens(N7CamLens::RearTeleCrop48mm, 20).unwrap();
        all.set_ai_sharpening(true).unwrap();
        all.video_start(true, true).unwrap();
        all.video_tick_100ms().unwrap();
        let in_rec_shot = all.snap_in_recording().unwrap();
        assert_eq!(in_rec_shot.ai_sharpen_called, 1);
        let clip = all.video_stop().unwrap();
        assert_eq!(clip.is_video, 1);
    }

    NCAM_BROKER.lock().set_foreground_pid(None);
}

#[test]
fn stage94_ai_security_guard_blocks_unconsented_bg_spy_hijack_and_cap_escalation() {
    let _g = TEST_GATE.lock().unwrap();
    security::init();

    let legit_pid = ProcessId(601);
    let no_perm_pid = ProcessId(602);
    let bg_spy_pid = ProcessId(603);
    let hijack_pid = ProcessId(604);

    let _ = security::record_permission_decision(
        PackageId(legit_pid.0),
        ResourcePermission::CameraAndMic,
        true,
    );
    let _ = security::record_permission_decision(
        PackageId(bg_spy_pid.0),
        ResourcePermission::CameraAndMic,
        true,
    );
    let _ = security::record_permission_decision(
        PackageId(hijack_pid.0),
        ResourcePermission::CameraAndMic,
        true,
    );

    // 1. First-use unconsented app -> MUST receive `PermissionRequired`!
    NCAM_BROKER.lock().set_foreground_pid(Some(no_perm_pid));
    assert_eq!(
        PhotoKit::open_with(KernelEl1Bridge { pid: no_perm_pid }).err(),
        Some(NCamError::PermissionRequired)
    );

    // 2. Least-Privilege Enforcement (BOTH SDK-side AND raw EL1 `svc #0` syscall-side!):
    NCAM_BROKER.lock().set_foreground_pid(Some(legit_pid));
    let mut restricted =
        NCamSession::open_with(KernelEl1Bridge { pid: legit_pid }, N7_CAM_CAP_PHOTO).unwrap();
    let sid = restricted.session_id();
    // SDK refuses video/optics/strip-exif-off without capabilities:
    assert_eq!(
        restricted.video_start(true, true),
        Err(NCamError::CapabilityNotHeld(N7_CAM_CAP_VIDEO))
    );
    assert_eq!(
        restricted.select_lens(N7CamLens::FrontSelfie22mm, 10),
        Err(NCamError::CapabilityNotHeld(N7_CAM_CAP_OPTICS))
    );
    // Even if a hacked binary bypasses SDK and invokes raw EL1 `svc #0` directly -> EL1 returns DENIED!
    assert_eq!(
        dispatch_el0_n7_syscall(legit_pid, N7Syscall::CamVideoControl as u32, u64::from(sid), 0, 3, 0),
        N7_ERR_DENIED
    );
    assert_eq!(
        dispatch_el0_n7_syscall(legit_pid, N7Syscall::CamSetPrivacyAi as u32, u64::from(sid), 1, 0, 0),
        N7_ERR_DENIED,
        "Raw EL1 syscall MUST block disabling STRIP EXIF without N7_CAM_CAP_PRIVACY_EXIF!"
    );

    // 3. Cross-PID Session Hijacking Attempt -> AI Security Guard INSTANT HALT!
    let hijack_rc =
        dispatch_el0_n7_syscall(hijack_pid, N7Syscall::CamCapturePhoto as u32, u64::from(sid), 0, 0, 0);
    assert_eq!(hijack_rc, N7_ERR_AI_GUARD_HALTED);
    assert!(
        security::is_task_halted(hijack_pid),
        "AI Security Guard MUST halt PID attempting cross-PID camera session hijack!"
    );

    // 4. Covert Background Camera Spyware -> AI Security Guard INSTANT HALT!
    let spy_err = PhotoKit::open_with(KernelEl1Bridge { pid: bg_spy_pid }).err();
    assert_eq!(spy_err, Some(NCamError::AiGuardHalted));
    assert!(
        security::is_task_halted(bg_spy_pid),
        "AI Security Guard MUST halt covert background camera spyware!"
    );

    // 5. Foreground switch automatically revokes previous owner's active camera lease!
    NCAM_BROKER.lock().set_foreground_pid(Some(ProcessId(999)));
    assert_eq!(NCAM_BROKER.lock().active_owner_pid(), None);
    drop(restricted);

    // 6. Verify `ncam-sdk-demo` shell command runs cleanly!
    NCAM_BROKER.lock().set_foreground_pid(None);
    let info = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("ncam-sdk-demo", &info, 0), ShellAction::Continue);
}

#[test]
fn stage94_stress_benchmark_ncam_kit_sdk_and_ai_guard_gate() {
    let _g = TEST_GATE.lock().unwrap();
    security::init();

    let app_pid = ProcessId(701);
    let _ = security::record_permission_decision(
        PackageId(app_pid.0),
        ResourcePermission::CameraAndMic,
        true,
    );
    NCAM_BROKER.lock().set_foreground_pid(Some(app_pid));
    let bridge = KernelEl1Bridge { pid: app_pid };

    // 1. 2,000x Full Modular PhotoKit Cycles (Open -> AI Guard/Perm Check -> ISP+HDR+AI-Sharp Snap -> Drop Close)
    let t0 = Instant::now();
    let mut seq_acc = 0u64;
    for _ in 0..2_000usize {
        let mut pk = PhotoKit::open_with(black_box(bridge)).unwrap();
        let res = pk.snap().unwrap();
        seq_acc = seq_acc.wrapping_add(u64::from(res.checksum_fnv1a));
    }
    black_box(seq_acc);
    let photo_kit_us = t0.elapsed().as_micros().max(1);

    // 2. 20,000x EL1 Raw Telemetry + AI Guard + Ownership Gate Checks via `dispatch_el0_n7_syscall`
    let sid = dispatch_el0_n7_syscall(
        app_pid,
        N7Syscall::CamOpenSession as u32,
        u64::from(N7_CAM_CAP_ALL),
        0,
        0,
        0,
    );
    assert!(sid > 0);
    let t1 = Instant::now();
    let mut gate_acc = 0i64;
    for _ in 0..20_000usize {
        gate_acc = gate_acc.wrapping_add(dispatch_el0_n7_syscall(
            black_box(app_pid),
            N7Syscall::CamGetTelemetry as u32,
            black_box(sid as u64),
            0,
            0,
            0,
        ));
    }
    black_box(gate_acc);
    let gate_us = t1.elapsed().as_micros().max(1);
    let _ = dispatch_el0_n7_syscall(app_pid, N7Syscall::CamCloseSession as u32, sid as u64, 0, 0, 0);
    NCAM_BROKER.lock().set_foreground_pid(None);

    println!(
        "[STAGE94-BENCH] 2,000x Modular PhotoKit Open+Snap+AI-Sharp+Drop: {} us ({:.2} us/cycle) | 20,000x EL1 AI-Guarded CamGetTelemetry Syscalls: {} us ({:.2} ns/call)",
        photo_kit_us,
        photo_kit_us as f64 / 2000.0,
        gate_us,
        (gate_us as f64 * 1000.0) / 20_000.0,
    );
}
