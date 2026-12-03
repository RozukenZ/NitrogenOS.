//! Stage-94: **EL1 N-Cam Security Broker (`syscall::ncam_broker`)** — AI-Guarded Kernel Bridge
//! connecting **`sdk/ncam-kit`** (EL0 apps) directly to **`drivers::camera_isp::CAMERA_ISP_DRV`**!
//!
//! Zero-Trust Defense-in-Depth enforced on EVERY camera syscall (`0x0188..=0x018F`):
//! 1. **AI Security Guard Halt Check:** Quarantined/halted PIDs are rejected instantly (`N7_ERR_AI_GUARD_HALTED`).
//! 2. **User Consent Permission Gate:** Requires `ResourcePermission::CameraAndMic` (`Allowed`);
//!    first-use apps receive `N7_ERR_PROMPT_REQUIRED` until the user explicitly taps `[ALLOW]`.
//! 3. **Foreground-Only Hardware Lease & Covert Background Camera-Spy Trap:**
//!    Any background PID attempting to open/snap/record triggers a REAL `BehaviorEvent::CovertExfiltrationBurst`
//!    in `crate::security::on_behavior_event()` -> **AI Security Guard halts & quarantines the spy!**
//! 4. **Exclusive Hardware Owner + Anti-Hijack Trap:** Only ONE foreground session holds MIPI-CSI2;
//!    another PID trying to forge/hijack an active `session_id` triggers `SuspiciousSyscallBurst` -> HALT!
//! 5. **Strict Least-Privilege Capability Mask (`N7_CAM_CAP_*`):**
//!    A `PhotoKit` session (`N7_CAM_CAP_PHOTO`) CANNOT call video, optics, Pro 3A, or disable `STRIP EXIF`!
//!    And `STRIP EXIF` is **forced ON by default** unless `N7_CAM_CAP_PRIVACY_EXIF` was explicitly granted!
//!
//! /*
//!  "Easy, modular camera SDK for legit devs — instant digital guillotine for hidden camera spyware!"
//!                                                                     - 03/12/2026: RozukenZ
//!  */

use crate::drivers::camera_isp::{CameraIspDriver, CapturedMediaRecord, CAMERA_ISP_DRV};
use crate::pkg::PackageId;
use crate::security::permissions::{PermissionDecision, ResourcePermission};
use crate::security::policy::{
    BehaviorEvent, BinaryOrigin, ProcessId, ProcessSecurityContext,
};
use crate::sync::SpinLock;
use crate::ui::camera::{CameraAppState, CameraAspect, CameraFormat, CameraMode};
use n7_abi::{
    N7CamCaptureResult, N7CamLens, N7CamTelemetry, N7CamVideoOp, N7_CAM_CAP_AI_SHARPEN,
    N7_CAM_CAP_ALL, N7_CAM_CAP_OPTICS, N7_CAM_CAP_PHOTO, N7_CAM_CAP_PRIVACY_EXIF,
    N7_CAM_CAP_PRO_3A, N7_CAM_CAP_VIDEO, N7_ERR_AI_GUARD_HALTED, N7_ERR_BUSY, N7_ERR_DENIED,
    N7_ERR_INVALID, N7_ERR_PROMPT_REQUIRED, N7_STATUS_OK,
};

#[derive(Clone, Copy)]
struct ActiveCamSession {
    in_use: bool,
    session_id: u32,
    owner_pid: ProcessId,
    granted_caps: u32,
    state: CameraAppState,
    vu_tick: u8,
}

impl ActiveCamSession {
    const fn empty() -> Self {
        Self {
            in_use: false,
            session_id: 0,
            owner_pid: ProcessId(0),
            granted_caps: 0,
            state: CameraAppState::default_state(),
            vu_tick: 0,
        }
    }
}

/// Kernel EL1 broker governing exclusive, AI-Guarded, least-privilege camera sessions!
pub struct NCamSecurityBroker {
    foreground_pid: Option<ProcessId>,
    active: ActiveCamSession,
    next_session_id: u32,
    total_sessions_opened: u32,
    total_bg_spy_halts: u32,
    total_cap_escalation_blocks: u32,
    total_hijack_halts: u32,
}

impl NCamSecurityBroker {
    pub const fn new() -> Self {
        Self {
            foreground_pid: None,
            active: ActiveCamSession::empty(),
            next_session_id: 1,
            total_sessions_opened: 0,
            total_bg_spy_halts: 0,
            total_cap_escalation_blocks: 0,
            total_hijack_halts: 0,
        }
    }

    /// Updates which PID currently owns the foreground screen (called by launcher/app switcher).
    pub fn set_foreground_pid(&mut self, pid: Option<ProcessId>) {
        self.foreground_pid = pid;
        // If the previous camera owner was moved to the background, immediately revoke its lease!
        if self.active.in_use && self.foreground_pid != Some(self.active.owner_pid) {
            let owner = self.active.owner_pid;
            self.purge_pid(owner);
        }
    }

    pub const fn foreground_pid(&self) -> Option<ProcessId> {
        self.foreground_pid
    }

    pub const fn active_owner_pid(&self) -> Option<ProcessId> {
        if self.active.in_use {
            Some(self.active.owner_pid)
        } else {
            None
        }
    }

    pub const fn security_stats(&self) -> (u32, u32, u32, u32) {
        (
            self.total_sessions_opened,
            self.total_bg_spy_halts,
            self.total_cap_escalation_blocks,
            self.total_hijack_halts,
        )
    }

    fn trigger_ai_guard_spy_halt(&mut self, pid: ProcessId, tag: &'static str, bg_spy: bool) {
        let ctx = ProcessSecurityContext {
            pid,
            origin: BinaryOrigin::Sideloaded,
            background_mode: bg_spy,
            prior_strikes: 2,
        };
        let ev = if bg_spy {
            BehaviorEvent::CovertExfiltrationBurst {
                bytes_sent: 32 * 1024 * 1024, // 32 MiB covert frame stream exfil signal -> InstantHalt!
                background_state: true,
            }
        } else {
            BehaviorEvent::SuspiciousSyscallBurst {
                syscall_count: 500,
                privilege_escalation_attempts: 5,
            }
        };
        let _ = crate::security::on_behavior_event(&ctx, &ev);
        crate::security::record_quarantine_event(pid.0, tag, 0);
    }

    fn verify_caller_and_foreground(&mut self, pid: ProcessId) -> Result<(), i64> {
        if crate::security::is_task_halted(pid) {
            return Err(N7_ERR_AI_GUARD_HALTED);
        }
        // Check explicit user consent for CameraAndMic!
        match crate::security::check_permission(
            PackageId(pid.0),
            ResourcePermission::CameraAndMic,
            false,
        ) {
            PermissionDecision::Allowed { .. } => {}
            PermissionDecision::PromptRequired => return Err(N7_ERR_PROMPT_REQUIRED),
            PermissionDecision::Denied => return Err(N7_ERR_DENIED),
        }
        // Enforce Foreground-Only Camera Lease: background camera access = covert spyware!
        if let Some(fg) = self.foreground_pid {
            if fg != pid {
                self.total_bg_spy_halts = self.total_bg_spy_halts.saturating_add(1);
                self.trigger_ai_guard_spy_halt(pid, "NCAM_BG_SPY", true);
                return Err(N7_ERR_AI_GUARD_HALTED);
            }
        }
        Ok(())
    }

    fn verify_owned_session(&mut self, pid: ProcessId, session_id: u32, req_cap: u32) -> Result<(), i64> {
        if crate::security::is_task_halted(pid) {
            return Err(N7_ERR_AI_GUARD_HALTED);
        }
        if !self.active.in_use || session_id == 0 || self.active.session_id != session_id {
            return Err(N7_ERR_INVALID);
        }
        if self.active.owner_pid != pid {
            // Another PID attempted to hijack an active camera session handle!
            self.total_hijack_halts = self.total_hijack_halts.saturating_add(1);
            self.trigger_ai_guard_spy_halt(pid, "NCAM_HIJACK", false);
            return Err(N7_ERR_AI_GUARD_HALTED);
        }
        if let Some(fg) = self.foreground_pid {
            if fg != pid {
                self.total_bg_spy_halts = self.total_bg_spy_halts.saturating_add(1);
                self.purge_pid(pid);
                self.trigger_ai_guard_spy_halt(pid, "NCAM_BG_SPY", true);
                return Err(N7_ERR_AI_GUARD_HALTED);
            }
        }
        if req_cap != 0 && (self.active.granted_caps & req_cap) != req_cap {
            self.total_cap_escalation_blocks = self.total_cap_escalation_blocks.saturating_add(1);
            return Err(N7_ERR_DENIED);
        }
        Ok(())
    }

    /// Opens a least-privilege hardware camera session for `pid` with requested `cap_mask`!
    pub fn open_session(&mut self, pid: ProcessId, cap_mask: u32) -> Result<u32, i64> {
        self.verify_caller_and_foreground(pid)?;
        let sanitized = cap_mask & N7_CAM_CAP_ALL;
        if sanitized == 0 {
            return Err(N7_ERR_INVALID);
        }
        if self.active.in_use {
            if self.active.owner_pid != pid {
                return Err(N7_ERR_BUSY);
            }
            // Same foreground PID upgrading/reopening its session cleanly closes old lease first
            let old_id = self.active.session_id;
            let _ = self.close_session(pid, old_id);
        }

        let sid = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);

        let mut st = CameraAppState::default_state();
        // Privacy-by-Default: STRIP EXIF is ALWAYS ON at session open!
        st.privacy_exif_strip = true;
        st.ai_assist_on = (sanitized & (N7_CAM_CAP_AI_SHARPEN | N7_CAM_CAP_PHOTO)) != 0;
        if sanitized == N7_CAM_CAP_VIDEO {
            st.mode = CameraMode::Video;
        } else if sanitized == N7_CAM_CAP_PRO_3A {
            st.mode = CameraMode::Pro;
        }

        self.active = ActiveCamSession {
            in_use: true,
            session_id: sid,
            owner_pid: pid,
            granted_caps: sanitized,
            state: st,
            vu_tick: 0,
        };
        self.total_sessions_opened = self.total_sessions_opened.saturating_add(1);

        CAMERA_ISP_DRV.lock().sync_from_ui_state(&self.active.state);
        Ok(sid)
    }

    pub fn close_session(&mut self, pid: ProcessId, session_id: u32) -> i64 {
        if let Err(e) = self.verify_owned_session(pid, session_id, 0) {
            return e;
        }
        if self.active.state.recording {
            let _ = CAMERA_ISP_DRV.lock().stop_video_recording(&self.active.state);
        }
        self.active = ActiveCamSession::empty();
        N7_STATUS_OK
    }

    pub fn set_optics(
        &mut self,
        pid: ProcessId,
        session_id: u32,
        lens_raw: u8,
        zoom_tenths: u8,
        aspect_idx: u8,
        format_idx: u8,
    ) -> i64 {
        if let Err(e) = self.verify_owned_session(pid, session_id, N7_CAM_CAP_OPTICS) {
            return e;
        }
        let Some(lens) = N7CamLens::from_raw(lens_raw) else {
            return N7_ERR_INVALID;
        };
        match lens {
            N7CamLens::FrontSelfie22mm => {
                self.active.state.front_camera = true;
                self.active.state.set_zoom_stop(1);
            }
            N7CamLens::RearUltraWide13mm => {
                self.active.state.front_camera = false;
                self.active.state.set_zoom_stop(0);
            }
            N7CamLens::RearMain50Mp24mm => {
                self.active.state.front_camera = false;
                self.active.state.set_zoom_stop(1);
            }
            N7CamLens::RearTeleCrop48mm => {
                self.active.state.front_camera = false;
                self.active.state.set_zoom_stop(2);
            }
            N7CamLens::RearPeriscope120mm => {
                self.active.state.front_camera = false;
                self.active.state.set_zoom_stop(3);
            }
        }
        if zoom_tenths >= 5 {
            self.active.state.zoom_tenths = u16::from(zoom_tenths.min(100));
        }
        self.active.state.aspect = match aspect_idx {
            1 => CameraAspect::Ratio16x9,
            2 => CameraAspect::Square1x1,
            _ => CameraAspect::Ratio4x3,
        };
        self.active.state.format = match format_idx {
            1 => CameraFormat::Heif48,
            2 => CameraFormat::Raw48,
            3 => CameraFormat::Jpeg12,
            _ => CameraFormat::RawHeif,
        };
        CAMERA_ISP_DRV.lock().sync_from_ui_state(&self.active.state);
        N7_STATUS_OK
    }

    pub fn set_pro_manual(
        &mut self,
        pid: ProcessId,
        session_id: u32,
        packed_indices: u64,
        ev_tenths: i8,
        lock_flags: u64,
    ) -> i64 {
        if let Err(e) = self.verify_owned_session(pid, session_id, N7_CAM_CAP_PRO_3A) {
            return e;
        }
        self.active.state.mode = CameraMode::Pro;
        self.active.state.iso_idx = ((packed_indices & 0xFF) as u8).min(8);
        self.active.state.ss_idx = (((packed_indices >> 8) & 0xFF) as u8).min(8);
        self.active.state.wb_idx = (((packed_indices >> 16) & 0xFF) as u8).min(8);
        self.active.state.mf_idx = (((packed_indices >> 24) & 0xFF) as u8).min(8);
        self.active.state.pro_ev_tenths = ev_tenths.clamp(-20, 20);
        self.active.state.ae_af_locked = (lock_flags & 1) != 0;
        self.active.state.focus_peaking_on = (lock_flags & 2) != 0;
        CAMERA_ISP_DRV.lock().sync_from_ui_state(&self.active.state);
        N7_STATUS_OK
    }

    pub fn set_privacy_ai(
        &mut self,
        pid: ProcessId,
        session_id: u32,
        strip_exif_enc: u64,
        ai_sharpen_enc: u64,
        hdr_flash_enc: u64,
    ) -> i64 {
        // Validate exact least-privilege capability for each requested field!
        let mut req = 0u32;
        if strip_exif_enc != 0 {
            req |= N7_CAM_CAP_PRIVACY_EXIF;
        }
        if ai_sharpen_enc != 0 {
            req |= N7_CAM_CAP_AI_SHARPEN;
        }
        if (hdr_flash_enc & 0xFF) != 0 || ((hdr_flash_enc >> 8) & 0xFF) != 0 {
            req |= N7_CAM_CAP_PHOTO;
        }
        if let Err(e) = self.verify_owned_session(pid, session_id, req) {
            return e;
        }
        match strip_exif_enc {
            1 => self.active.state.privacy_exif_strip = false,
            2 => self.active.state.privacy_exif_strip = true,
            _ => {}
        }
        match ai_sharpen_enc {
            1 => self.active.state.ai_assist_on = false,
            2 => self.active.state.ai_assist_on = true,
            _ => {}
        }
        match hdr_flash_enc & 0xFF {
            1 => self.active.state.hdr_on = false,
            2 => self.active.state.hdr_on = true,
            _ => {}
        }
        let flash_enc = (hdr_flash_enc >> 8) & 0xFF;
        if flash_enc >= 1 && flash_enc <= 3 {
            self.active.state.flash_mode = (flash_enc - 1) as u8;
        }
        CAMERA_ISP_DRV.lock().sync_from_ui_state(&self.active.state);
        N7_STATUS_OK
    }

    pub fn capture_photo(
        &mut self,
        pid: ProcessId,
        session_id: u32,
        in_recording_snapshot: bool,
        nlens_mode: bool,
    ) -> Result<N7CamCaptureResult, i64> {
        let req = if in_recording_snapshot {
            N7_CAM_CAP_PHOTO | N7_CAM_CAP_VIDEO
        } else {
            N7_CAM_CAP_PHOTO
        };
        self.verify_owned_session(pid, session_id, req)?;

        let prev_mode = self.active.state.mode;
        if nlens_mode {
            self.active.state.mode = CameraMode::NLens;
        }
        let rec = {
            let mut drv = CAMERA_ISP_DRV.lock();
            if in_recording_snapshot {
                drv.capture_in_recording_snapshot(&self.active.state)
            } else {
                drv.capture_photo(&self.active.state)
            }
        };
        if nlens_mode {
            self.active.state.mode = prev_mode;
        }
        Ok(record_to_abi(&rec))
    }

    pub fn video_control(
        &mut self,
        pid: ProcessId,
        session_id: u32,
        op_raw: u8,
        cinematic_dof: bool,
        mic_focus: bool,
    ) -> Result<N7CamCaptureResult, i64> {
        self.verify_owned_session(pid, session_id, N7_CAM_CAP_VIDEO)?;
        let Some(op) = N7CamVideoOp::from_raw(op_raw) else {
            return Err(N7_ERR_INVALID);
        };
        self.active.state.mode = CameraMode::Video;
        self.active.state.cinematic_dof_on = cinematic_dof;
        self.active.state.mic_focus_on = mic_focus;

        let mut drv = CAMERA_ISP_DRV.lock();
        match op {
            N7CamVideoOp::Start => {
                self.active.state.recording = true;
                self.active.state.rec_paused = false;
                drv.start_video_recording(&self.active.state);
                Ok(N7CamCaptureResult::zeroed())
            }
            N7CamVideoOp::Pause => {
                self.active.state.rec_paused = true;
                drv.set_video_paused(true);
                Ok(N7CamCaptureResult::zeroed())
            }
            N7CamVideoOp::Resume => {
                self.active.state.rec_paused = false;
                drv.set_video_paused(false);
                Ok(N7CamCaptureResult::zeroed())
            }
            N7CamVideoOp::Tick100Ms => {
                self.active.vu_tick = self.active.vu_tick.wrapping_add(1);
                drv.tick_video_recording(100, self.active.vu_tick);
                Ok(N7CamCaptureResult::zeroed())
            }
            N7CamVideoOp::Stop => {
                self.active.state.recording = false;
                self.active.state.rec_paused = false;
                match drv.stop_video_recording(&self.active.state) {
                    Some(clip) => Ok(record_to_abi(&clip)),
                    None => Err(N7_ERR_INVALID),
                }
            }
        }
    }

    pub fn get_telemetry(&mut self, pid: ProcessId, session_id: u32) -> Result<N7CamTelemetry, i64> {
        self.verify_owned_session(pid, session_id, 0)?;
        let drv = CAMERA_ISP_DRV.lock();
        Ok(telemetry_to_abi(&drv))
    }

    /// Synchronizes EV slider, tap-to-focus ROI, & Night Mode on the owned session (`N-Cam UI` -> Broker -> ISP).
    pub fn set_ev_and_focus(
        &mut self,
        pid: ProcessId,
        session_id: u32,
        ev_tenths: i8,
        focus_point: Option<(u16, u16)>,
        night_mode: bool,
    ) -> i64 {
        if let Err(e) = self.verify_owned_session(pid, session_id, N7_CAM_CAP_PHOTO) {
            return e;
        }
        self.active.state.set_ev_tenths(ev_tenths);
        self.active.state.focus_point = focus_point;
        self.active.state.night_mode_on = night_mode;
        CAMERA_ISP_DRV.lock().sync_from_ui_state(&self.active.state);
        N7_STATUS_OK
    }

    /// Reclaims camera lease and stops any active recording if `pid` exits, backgrounds, or is purged!
    pub fn purge_pid(&mut self, pid: ProcessId) -> bool {
        if self.active.in_use && self.active.owner_pid == pid {
            if self.active.state.recording {
                let _ = CAMERA_ISP_DRV.lock().stop_video_recording(&self.active.state);
            }
            self.active = ActiveCamSession::empty();
            true
        } else {
            false
        }
    }
}

fn record_to_abi(rec: &CapturedMediaRecord) -> N7CamCaptureResult {
    N7CamCaptureResult {
        seq: rec.seq,
        width: rec.width,
        height: rec.height,
        lens: rec.sensor as u8,
        hdr_frames: rec.hdr_frames_merged,
        ai_sharpen_called: u8::from(rec.ai_sharpening_called),
        ai_sharpen_strength_pct: rec.ai_sharpening_strength_pct,
        exif_stripped: u8::from(rec.exif.stripped_for_privacy),
        flash_fired: u8::from(rec.flash_fired),
        is_video: u8::from(rec.kind == crate::drivers::camera_isp::CaptureMediaKind::VideoClip4k60),
        reserved: 0,
        payload_bytes: rec.payload_bytes,
        checksum_fnv1a: rec.checksum_fnv1a,
        encoded_frames: rec.encoded_frames,
        duration_ms: rec.duration_ms,
    }
}

fn telemetry_to_abi(drv: &CameraIspDriver) -> N7CamTelemetry {
    let t = drv.telemetry();
    N7CamTelemetry {
        hw_verified: u8::from(t.hw_verified),
        active_lens: t.active_sensor as u8,
        recording_active: u8::from(t.video.active),
        recording_paused: u8::from(t.video.paused),
        iso: t.isp_3a.iso,
        wb_kelvin: t.isp_3a.wb_kelvin,
        vcm_dac: t.isp_3a.vcm_dac,
        focus_peaking_score: t.isp_3a.focus_peaking_score,
        shutter_us: t.isp_3a.shutter_us,
        horizon_deg_tenths: t.horizon_deg_tenths,
        ev_tenths: t.isp_3a.ev_comp_tenths,
        vu_left: t.vu_left,
        vu_right: t.vu_right,
        ai_sharpen_stub: u8::from(t.last_ai_sharpen_report.stub_passthrough),
        ai_sharpen_strength_pct: t.last_ai_sharpen_report.target_strength_pct,
        reserved: 0,
        ai_sharpen_calls: t.ai_sharpen_calls,
        total_frames_streamed: t.total_frames_streamed.min(u32::MAX as u64) as u32,
        hist_r: t.hist_r,
        hist_g: t.hist_g,
        hist_b: t.hist_b,
    }
}

/// Global Kernel EL1 AI-Guarded N-Cam SDK Security Broker (`0x0188..=0x018F`).
pub static NCAM_BROKER: SpinLock<NCamSecurityBroker> = SpinLock::new(NCamSecurityBroker::new());
