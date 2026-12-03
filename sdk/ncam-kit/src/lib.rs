//! **N-Cam Kit (`ncam-kit`)** — Dedicated Modular Camera SDK for **NitrogenOS N7 Kit**!
//!
//! Designed so app developers NEVER have to pull a bloated monolithic camera library or request
//! unnecessary permissions:
//! - **Single-Feature Granular Kits (Least-Privilege!):**
//!   - [`photo::PhotoKit`] — Need ONLY quick photo capture (`N7_CAM_CAP_PHOTO`)
//!   - [`video::VideoKit`] — Need ONLY 4K60 N-LOG video recording (`N7_CAM_CAP_VIDEO`)
//!   - [`optics::OpticsKit`] — Need ONLY lens/zoom switching (`N7_CAM_CAP_OPTICS`)
//!   - [`pro::ProKit`] — Need ONLY Pro Manual 3A (`ISO/SS/EV/MF/WB`), RGB Histogram & Horizon (`N7_CAM_CAP_PRO_3A`)
//!   - [`ai_sharpen::AiSharpenKit`] — Need ONLY callable AI Sharpening Hook control (`N7_CAM_CAP_AI_SHARPEN`)
//!   - [`privacy::ExifPrivacyKit`] — Need ONLY hardware `STRIP EXIF` privacy control (`N7_CAM_CAP_PRIVACY_EXIF`)
//! - **All-In-One Flagship Session:**
//!   - [`session::NCamSession`] — Request any custom bitmask or `N7_CAM_CAP_ALL` with RAII auto-close on `Drop`!
//! - **Enforced by Kernel EL1 AI Security Guard:**
//!   - Every `svc #0` call (`0x0188..=0x018F`) passes through NitrogenOS's EL1 Permission Broker,
//!     Foreground-Only Hardware Lease, Exclusive Owner Lock, & **AI Security Guard** (covert
//!     background camera spyware gets halted & quarantined immediately!).
//!
//! /*
//!  "Take ONLY the camera module you need — zero bloat, zero sketchy background snooping!"
//!                                                                  - 03/12/2026: RozukenZ
//!  */

#![no_std]

pub use n7_abi::{
    N7CamCaptureResult, N7CamLens, N7CamTelemetry, N7CamVideoOp, N7Syscall, N7_CAM_CAP_AI_SHARPEN,
    N7_CAM_CAP_ALL, N7_CAM_CAP_OPTICS, N7_CAM_CAP_PHOTO, N7_CAM_CAP_PRIVACY_EXIF,
    N7_CAM_CAP_PRO_3A, N7_CAM_CAP_VIDEO, N7_ERR_AI_GUARD_HALTED, N7_ERR_BUSY, N7_ERR_DENIED,
    N7_ERR_INVALID, N7_ERR_PROMPT_REQUIRED, N7_STATUS_OK,
};

/// Typed error surface returned by every **N-Cam Kit** module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NCamError {
    /// EL1 AI Security Guard halted & quarantined this process (e.g. covert background camera spy!).
    AiGuardHalted,
    /// User has not yet granted `CameraAndMic` permission (`[ALLOW]/[DENY]` prompt required).
    PermissionRequired,
    /// Access denied (policy denial, session mismatch, or unauthorized capability escalation).
    PermissionDenied,
    /// Another active foreground app currently holds the exclusive MIPI-CSI2 hardware lease.
    CameraBusy,
    /// Session was opened without the required least-privilege capability bit (`cap_bit`).
    CapabilityNotHeld(u32),
    /// Invalid lens index, session handle, or parameter range.
    InvalidArg,
    /// Low-level kernel error code.
    KernelCode(i64),
}

impl NCamError {
    pub const fn from_status(code: i64) -> Self {
        match code {
            N7_ERR_AI_GUARD_HALTED => Self::AiGuardHalted,
            N7_ERR_PROMPT_REQUIRED => Self::PermissionRequired,
            N7_ERR_DENIED => Self::PermissionDenied,
            N7_ERR_BUSY => Self::CameraBusy,
            N7_ERR_INVALID => Self::InvalidArg,
            other => Self::KernelCode(other),
        }
    }
}

/// Pluggable EL0 -> EL1 transport (`El0SvcTransport` executes real ARM64 `svc #0` on bare-metal;
/// host simulator & integration tests can plug in a direct `N7KernelRuntime` bridge!).
pub trait NCamTransport {
    fn open_session(&mut self, cap_mask: u32) -> Result<u32, NCamError>;
    fn close_session(&mut self, session_id: u32) -> Result<(), NCamError>;
    fn set_optics(
        &mut self,
        session_id: u32,
        lens: N7CamLens,
        zoom_tenths: u8,
        aspect_idx: u8,
        format_idx: u8,
    ) -> Result<(), NCamError>;
    fn set_pro_manual(
        &mut self,
        session_id: u32,
        cfg: pro::ProManualConfig,
    ) -> Result<(), NCamError>;
    fn set_privacy_ai(
        &mut self,
        session_id: u32,
        strip_exif: Option<bool>,
        ai_sharpen: Option<bool>,
        hdr_on: Option<bool>,
        flash_mode: Option<u8>,
    ) -> Result<(), NCamError>;
    fn capture_photo(
        &mut self,
        session_id: u32,
        in_recording_snapshot: bool,
        nlens_mode: bool,
    ) -> Result<N7CamCaptureResult, NCamError>;
    fn video_control(
        &mut self,
        session_id: u32,
        op: N7CamVideoOp,
        cinematic_dof: bool,
        mic_focus: bool,
    ) -> Result<N7CamCaptureResult, NCamError>;
    fn get_telemetry(&mut self, session_id: u32) -> Result<N7CamTelemetry, NCamError>;
}

/// Default production ARM64 EL0 `svc #0` transport (`x8 = 0x0188..=0x018F`).
#[derive(Debug, Clone, Copy, Default)]
pub struct El0SvcTransport;

impl El0SvcTransport {
    #[inline]
    pub fn raw_svc4(nr: N7Syscall, a0: usize, a1: usize, a2: usize, a3: usize) -> i64 {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let ret: i64;
            unsafe {
                core::arch::asm!(
                    "svc #0",
                    in("x8") nr as u32 as usize,
                    inout("x0") a0 => ret,
                    in("x1") a1,
                    in("x2") a2,
                    in("x3") a3,
                    options(nostack)
                );
            }
            ret
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            let _ = (a0, a1, a2, a3);
            match nr {
                N7Syscall::CamOpenSession => 1,
                N7Syscall::CamCapturePhoto => 1,
                _ => N7_STATUS_OK,
            }
        }
    }
}

/// Packs `ProManualConfig` into `(a1, a2, a3)` registers for zero-pointer `svc #0` dispatch!
pub const fn pack_pro_manual_regs(cfg: pro::ProManualConfig) -> (usize, usize, usize) {
    let a1 = (cfg.iso_idx as usize)
        | ((cfg.ss_idx as usize) << 8)
        | ((cfg.wb_idx as usize) << 16)
        | ((cfg.mf_idx as usize) << 24);
    let a2 = (cfg.ev_tenths as u8) as usize;
    let a3 = (cfg.ae_af_lock as usize) | ((cfg.focus_peaking as usize) << 1);
    (a1, a2, a3)
}

/// Packs tri-state `Option<bool>` privacy/AI/HDR/flash toggles into `(a1, a2, a3)`!
/// Encoding for `Option<bool>`: `0 = unchanged`, `1 = set false`, `2 = set true`.
pub const fn encode_opt_bool(v: Option<bool>) -> usize {
    match v {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    }
}

impl NCamTransport for El0SvcTransport {
    fn open_session(&mut self, cap_mask: u32) -> Result<u32, NCamError> {
        let rc = Self::raw_svc4(N7Syscall::CamOpenSession, cap_mask as usize, 0, 0, 0);
        if rc > 0 { Ok(rc as u32) } else { Err(NCamError::from_status(rc)) }
    }

    fn close_session(&mut self, session_id: u32) -> Result<(), NCamError> {
        let rc = Self::raw_svc4(N7Syscall::CamCloseSession, session_id as usize, 0, 0, 0);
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
        let packed = (aspect_idx as usize) | ((format_idx as usize) << 8);
        let rc = Self::raw_svc4(
            N7Syscall::CamSetOptics,
            session_id as usize,
            lens as usize,
            zoom_tenths as usize,
            packed,
        );
        if rc >= 0 { Ok(()) } else { Err(NCamError::from_status(rc)) }
    }

    fn set_pro_manual(
        &mut self,
        session_id: u32,
        cfg: pro::ProManualConfig,
    ) -> Result<(), NCamError> {
        let (a1, a2, a3) = pack_pro_manual_regs(cfg);
        let rc = Self::raw_svc4(N7Syscall::CamSetProManual, session_id as usize, a1, a2, a3);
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
        let a1 = encode_opt_bool(strip_exif);
        let a2 = encode_opt_bool(ai_sharpen);
        let flash_enc = match flash_mode {
            None => 0usize,
            Some(m) => ((m.min(2) as usize) + 1) << 8,
        };
        let a3 = encode_opt_bool(hdr_on) | flash_enc;
        let rc = Self::raw_svc4(N7Syscall::CamSetPrivacyAi, session_id as usize, a1, a2, a3);
        if rc >= 0 { Ok(()) } else { Err(NCamError::from_status(rc)) }
    }

    fn capture_photo(
        &mut self,
        session_id: u32,
        in_recording_snapshot: bool,
        nlens_mode: bool,
    ) -> Result<N7CamCaptureResult, NCamError> {
        let mut out = N7CamCaptureResult::zeroed();
        let flags = (in_recording_snapshot as usize) | ((nlens_mode as usize) << 1);
        let rc = Self::raw_svc4(
            N7Syscall::CamCapturePhoto,
            session_id as usize,
            flags,
            (&mut out as *mut N7CamCaptureResult) as usize,
            0,
        );
        if rc >= 0 {
            if out.seq == 0 {
                out.seq = rc as u32;
            }
            Ok(out)
        } else {
            Err(NCamError::from_status(rc))
        }
    }

    fn video_control(
        &mut self,
        session_id: u32,
        op: N7CamVideoOp,
        cinematic_dof: bool,
        mic_focus: bool,
    ) -> Result<N7CamCaptureResult, NCamError> {
        let mut out = N7CamCaptureResult::zeroed();
        let flags = (cinematic_dof as usize) | ((mic_focus as usize) << 1);
        let rc = Self::raw_svc4(
            N7Syscall::CamVideoControl,
            session_id as usize,
            op as usize,
            flags,
            (&mut out as *mut N7CamCaptureResult) as usize,
        );
        if rc >= 0 {
            if out.seq == 0 && rc > 0 {
                out.seq = rc as u32;
            }
            Ok(out)
        } else {
            Err(NCamError::from_status(rc))
        }
    }

    fn get_telemetry(&mut self, session_id: u32) -> Result<N7CamTelemetry, NCamError> {
        let mut out = N7CamTelemetry::zeroed();
        let rc = Self::raw_svc4(
            N7Syscall::CamGetTelemetry,
            session_id as usize,
            (&mut out as *mut N7CamTelemetry) as usize,
            0,
            0,
        );
        if rc >= 0 { Ok(out) } else { Err(NCamError::from_status(rc)) }
    }
}

// ============================================================================
// MODULE 1: `photo` — Single-Purpose Quick Photo Capture (`N7_CAM_CAP_PHOTO`)
// ============================================================================

pub mod photo {
    use super::*;

    /// Lightweight single-feature kit for apps that ONLY need to snap photos (e.g. avatar/doc scanner).
    /// Requests ONLY `N7_CAM_CAP_PHOTO`; cannot record video or disable `STRIP EXIF`!
    pub struct PhotoKit<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        transport: T,
    }

    impl PhotoKit<El0SvcTransport> {
        pub fn open() -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport)
        }
    }

    impl<T: NCamTransport> PhotoKit<T> {
        pub fn open_with(mut transport: T) -> Result<Self, NCamError> {
            let session_id = transport.open_session(N7_CAM_CAP_PHOTO)?;
            Ok(Self { session_id, transport })
        }

        pub const fn session_id(&self) -> u32 {
            self.session_id
        }

        /// Snaps a single photo through EL1 `CAMERA_ISP_DRV` (auto-invokes AI Sharpening if enabled!).
        pub fn snap(&mut self) -> Result<N7CamCaptureResult, NCamError> {
            self.transport.capture_photo(self.session_id, false, false)
        }

        /// Snaps an N-Lens AI-enhanced photo (triggers higher sharpening target in `AI Sharpening Hook`).
        pub fn snap_nlens(&mut self) -> Result<N7CamCaptureResult, NCamError> {
            self.transport.capture_photo(self.session_id, false, true)
        }

        pub fn close(mut self) -> Result<(), NCamError> {
            let id = self.session_id;
            self.session_id = 0;
            self.transport.close_session(id)
        }
    }

    impl<T: NCamTransport> Drop for PhotoKit<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// MODULE 2: `video` — Single-Purpose 4K60 N-LOG Video Kit (`N7_CAM_CAP_VIDEO`)
// ============================================================================

pub mod video {
    use super::*;

    /// Single-feature kit for apps that ONLY need 4K60 N-LOG + OIS video recording!
    pub struct VideoKit<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        cinematic_dof: bool,
        mic_focus: bool,
        transport: T,
    }

    impl VideoKit<El0SvcTransport> {
        pub fn open() -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport)
        }
    }

    impl<T: NCamTransport> VideoKit<T> {
        pub fn open_with(mut transport: T) -> Result<Self, NCamError> {
            let session_id = transport.open_session(N7_CAM_CAP_VIDEO)?;
            Ok(Self {
                session_id,
                cinematic_dof: true,
                mic_focus: true,
                transport,
            })
        }

        pub fn start(&mut self, cinematic_dof: bool, mic_focus: bool) -> Result<(), NCamError> {
            self.cinematic_dof = cinematic_dof;
            self.mic_focus = mic_focus;
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Start, cinematic_dof, mic_focus)?;
            Ok(())
        }

        pub fn pause(&mut self) -> Result<(), NCamError> {
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Pause, self.cinematic_dof, self.mic_focus)?;
            Ok(())
        }

        pub fn resume(&mut self) -> Result<(), NCamError> {
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Resume, self.cinematic_dof, self.mic_focus)?;
            Ok(())
        }

        pub fn tick_100ms(&mut self) -> Result<(), NCamError> {
            self.transport.video_control(
                self.session_id,
                N7CamVideoOp::Tick100Ms,
                self.cinematic_dof,
                self.mic_focus,
            )?;
            Ok(())
        }

        pub fn stop(&mut self) -> Result<N7CamCaptureResult, NCamError> {
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Stop, self.cinematic_dof, self.mic_focus)
        }

        pub fn stereo_vu_levels(&mut self) -> Result<(u8, u8), NCamError> {
            let t = self.transport.get_telemetry(self.session_id)?;
            Ok((t.vu_left, t.vu_right))
        }
    }

    impl<T: NCamTransport> Drop for VideoKit<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// MODULE 3: `optics` — Single-Purpose Multi-Lens & Zoom Kit (`N7_CAM_CAP_OPTICS`)
// ============================================================================

pub mod optics {
    use super::*;

    pub struct OpticsKit<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        transport: T,
    }

    impl OpticsKit<El0SvcTransport> {
        pub fn open() -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport)
        }
    }

    impl<T: NCamTransport> OpticsKit<T> {
        pub fn open_with(mut transport: T) -> Result<Self, NCamError> {
            let session_id = transport.open_session(N7_CAM_CAP_OPTICS)?;
            Ok(Self { session_id, transport })
        }

        pub fn select_lens(&mut self, lens: N7CamLens) -> Result<(), NCamError> {
            let zoom_tenths = match lens {
                N7CamLens::RearUltraWide13mm => 5,
                N7CamLens::RearMain50Mp24mm | N7CamLens::FrontSelfie22mm => 10,
                N7CamLens::RearTeleCrop48mm => 20,
                N7CamLens::RearPeriscope120mm => 50,
            };
            self.transport.set_optics(self.session_id, lens, zoom_tenths, 0, 0)
        }

        pub fn set_custom_optics(
            &mut self,
            lens: N7CamLens,
            zoom_tenths: u8,
            aspect_idx: u8,
            format_idx: u8,
        ) -> Result<(), NCamError> {
            self.transport
                .set_optics(self.session_id, lens, zoom_tenths, aspect_idx, format_idx)
        }
    }

    impl<T: NCamTransport> Drop for OpticsKit<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// MODULE 4: `pro` — Single-Purpose Pro Manual 3A & Telemetry Kit (`N7_CAM_CAP_PRO_3A`)
// ============================================================================

pub mod pro {
    use super::*;

    /// Compact Pro Manual exposure, white-balance, & focus parameter bundle.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ProManualConfig {
        pub iso_idx: u8,
        pub ss_idx: u8,
        pub wb_idx: u8,
        pub mf_idx: u8,
        pub ev_tenths: i8,
        pub ae_af_lock: bool,
        pub focus_peaking: bool,
    }

    impl ProManualConfig {
        pub const fn iso400_daylight() -> Self {
            Self {
                iso_idx: 3, // ISO 400
                ss_idx: 4,  // 1/250s
                wb_idx: 4,  // 5200K
                mf_idx: 3,  // 1.2m
                ev_tenths: 0,
                ae_af_lock: true,
                focus_peaking: true,
            }
        }
    }

    pub struct ProKit<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        transport: T,
    }

    impl ProKit<El0SvcTransport> {
        pub fn open() -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport)
        }
    }

    impl<T: NCamTransport> ProKit<T> {
        pub fn open_with(mut transport: T) -> Result<Self, NCamError> {
            let session_id = transport.open_session(N7_CAM_CAP_PRO_3A)?;
            Ok(Self { session_id, transport })
        }

        pub fn apply_manual(&mut self, cfg: ProManualConfig) -> Result<(), NCamError> {
            self.transport.set_pro_manual(self.session_id, cfg)
        }

        pub fn telemetry(&mut self) -> Result<N7CamTelemetry, NCamError> {
            self.transport.get_telemetry(self.session_id)
        }
    }

    impl<T: NCamTransport> Drop for ProKit<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// MODULE 5: `ai_sharpen` — Dedicated Callable AI Sharpening Hook Kit!
// ============================================================================

pub mod ai_sharpen {
    use super::*;

    /// Single-feature kit to toggle & monitor the callable RKNN NPU AI Sharpening Hook!
    pub struct AiSharpenKit<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        transport: T,
    }

    impl AiSharpenKit<El0SvcTransport> {
        pub fn open() -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport)
        }
    }

    impl<T: NCamTransport> AiSharpenKit<T> {
        pub fn open_with(mut transport: T) -> Result<Self, NCamError> {
            let session_id = transport.open_session(N7_CAM_CAP_AI_SHARPEN)?;
            Ok(Self { session_id, transport })
        }

        pub fn set_enabled(&mut self, enabled: bool) -> Result<(), NCamError> {
            self.transport
                .set_privacy_ai(self.session_id, None, Some(enabled), None, None)
        }

        pub fn call_count(&mut self) -> Result<u32, NCamError> {
            Ok(self.transport.get_telemetry(self.session_id)?.ai_sharpen_calls)
        }
    }

    impl<T: NCamTransport> Drop for AiSharpenKit<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// MODULE 6: `privacy` — Dedicated Hardware STRIP EXIF Privacy Kit!
// ============================================================================

pub mod privacy {
    use super::*;

    /// Single-feature kit for explicitly managing hardware `STRIP EXIF` GPS scrubbing!
    pub struct ExifPrivacyKit<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        transport: T,
    }

    impl ExifPrivacyKit<El0SvcTransport> {
        pub fn open() -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport)
        }
    }

    impl<T: NCamTransport> ExifPrivacyKit<T> {
        pub fn open_with(mut transport: T) -> Result<Self, NCamError> {
            let session_id = transport.open_session(N7_CAM_CAP_PRIVACY_EXIF)?;
            Ok(Self { session_id, transport })
        }

        pub fn set_strip_exif(&mut self, strip_exif: bool) -> Result<(), NCamError> {
            self.transport
                .set_privacy_ai(self.session_id, Some(strip_exif), None, None, None)
        }
    }

    impl<T: NCamTransport> Drop for ExifPrivacyKit<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// MODULE 7: `session` — All-In-One Composable `NCamSession` (Custom or ALL!)
// ============================================================================

pub mod session {
    use super::*;

    /// Composable all-in-one (or custom subset) RAII camera session!
    /// Pass `N7_CAM_CAP_ALL` for a full flagship camera app, OR combine only what you need
    /// (e.g. `N7_CAM_CAP_PHOTO | N7_CAM_CAP_OPTICS | N7_CAM_CAP_AI_SHARPEN`).
    pub struct NCamSession<T: NCamTransport = El0SvcTransport> {
        session_id: u32,
        granted_caps: u32,
        transport: T,
    }

    impl NCamSession<El0SvcTransport> {
        pub fn open(cap_mask: u32) -> Result<Self, NCamError> {
            Self::open_with(El0SvcTransport, cap_mask)
        }

        pub fn open_all() -> Result<Self, NCamError> {
            Self::open(N7_CAM_CAP_ALL)
        }
    }

    impl<T: NCamTransport> NCamSession<T> {
        pub fn open_with(mut transport: T, cap_mask: u32) -> Result<Self, NCamError> {
            let session_id = transport.open_session(cap_mask)?;
            Ok(Self {
                session_id,
                granted_caps: cap_mask,
                transport,
            })
        }

        pub const fn session_id(&self) -> u32 {
            self.session_id
        }

        pub const fn granted_caps(&self) -> u32 {
            self.granted_caps
        }

        fn require_cap(&self, bit: u32) -> Result<(), NCamError> {
            if (self.granted_caps & bit) == 0 {
                Err(NCamError::CapabilityNotHeld(bit))
            } else {
                Ok(())
            }
        }

        pub fn select_lens(&mut self, lens: N7CamLens, zoom_tenths: u8) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_OPTICS)?;
            self.transport.set_optics(self.session_id, lens, zoom_tenths, 0, 0)
        }

        pub fn set_pro_manual(&mut self, cfg: pro::ProManualConfig) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_PRO_3A)?;
            self.transport.set_pro_manual(self.session_id, cfg)
        }

        pub fn set_ai_sharpening(&mut self, enabled: bool) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_AI_SHARPEN)?;
            self.transport
                .set_privacy_ai(self.session_id, None, Some(enabled), None, None)
        }

        pub fn set_strip_exif(&mut self, strip: bool) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_PRIVACY_EXIF)?;
            self.transport
                .set_privacy_ai(self.session_id, Some(strip), None, None, None)
        }

        pub fn set_hdr_and_flash(&mut self, hdr_on: bool, flash_mode: u8) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_PHOTO)?;
            self.transport
                .set_privacy_ai(self.session_id, None, None, Some(hdr_on), Some(flash_mode))
        }

        pub fn snap_photo(&mut self) -> Result<N7CamCaptureResult, NCamError> {
            self.require_cap(N7_CAM_CAP_PHOTO)?;
            self.transport.capture_photo(self.session_id, false, false)
        }

        pub fn snap_in_recording(&mut self) -> Result<N7CamCaptureResult, NCamError> {
            self.require_cap(N7_CAM_CAP_PHOTO)?;
            self.require_cap(N7_CAM_CAP_VIDEO)?;
            self.transport.capture_photo(self.session_id, true, false)
        }

        pub fn video_start(&mut self, cinematic_dof: bool, mic_focus: bool) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_VIDEO)?;
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Start, cinematic_dof, mic_focus)?;
            Ok(())
        }

        pub fn video_tick_100ms(&mut self) -> Result<(), NCamError> {
            self.require_cap(N7_CAM_CAP_VIDEO)?;
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Tick100Ms, true, true)?;
            Ok(())
        }

        pub fn video_stop(&mut self) -> Result<N7CamCaptureResult, NCamError> {
            self.require_cap(N7_CAM_CAP_VIDEO)?;
            self.transport
                .video_control(self.session_id, N7CamVideoOp::Stop, true, true)
        }

        pub fn telemetry(&mut self) -> Result<N7CamTelemetry, NCamError> {
            self.transport.get_telemetry(self.session_id)
        }

        pub fn close(mut self) -> Result<(), NCamError> {
            let id = self.session_id;
            self.session_id = 0;
            self.transport.close_session(id)
        }
    }

    impl<T: NCamTransport> Drop for NCamSession<T> {
        fn drop(&mut self) {
            if self.session_id != 0 {
                let _ = self.transport.close_session(self.session_id);
                self.session_id = 0;
            }
        }
    }
}

// ============================================================================
// C99/C11 FFI Exports (Matches `sdk/n7-toolchain/include/ncamkit.h`!)
// ============================================================================

#[no_mangle]
pub extern "C" fn ncam_open_session(cap_mask: u32) -> i64 {
    El0SvcTransport::raw_svc4(N7Syscall::CamOpenSession, cap_mask as usize, 0, 0, 0)
}

#[no_mangle]
pub extern "C" fn ncam_close_session(session_id: u32) -> i64 {
    El0SvcTransport::raw_svc4(N7Syscall::CamCloseSession, session_id as usize, 0, 0, 0)
}

#[no_mangle]
pub extern "C" fn ncam_set_optics(
    session_id: u32,
    lens: u8,
    zoom_tenths: u8,
    aspect_idx: u8,
    format_idx: u8,
) -> i64 {
    let packed = (aspect_idx as usize) | ((format_idx as usize) << 8);
    El0SvcTransport::raw_svc4(
        N7Syscall::CamSetOptics,
        session_id as usize,
        lens as usize,
        zoom_tenths as usize,
        packed,
    )
}

#[no_mangle]
pub extern "C" fn ncam_set_ai_sharpen(session_id: u32, enabled: u8) -> i64 {
    let enc = if enabled != 0 { 2usize } else { 1usize };
    El0SvcTransport::raw_svc4(N7Syscall::CamSetPrivacyAi, session_id as usize, 0, enc, 0)
}

#[no_mangle]
pub extern "C" fn ncam_photo_snap(session_id: u32, out_res: *mut N7CamCaptureResult) -> i64 {
    El0SvcTransport::raw_svc4(N7Syscall::CamCapturePhoto, session_id as usize, 0, out_res as usize, 0)
}

#[no_mangle]
pub extern "C" fn ncam_video_control(
    session_id: u32,
    op: u8,
    cinematic_dof: u8,
    mic_focus: u8,
    out_res: *mut N7CamCaptureResult,
) -> i64 {
    let flags = usize::from(cinematic_dof != 0) | (usize::from(mic_focus != 0) << 1);
    El0SvcTransport::raw_svc4(
        N7Syscall::CamVideoControl,
        session_id as usize,
        op as usize,
        flags,
        out_res as usize,
    )
}

#[no_mangle]
pub extern "C" fn ncam_get_telemetry(session_id: u32, out_tel: *mut N7CamTelemetry) -> i64 {
    El0SvcTransport::raw_svc4(N7Syscall::CamGetTelemetry, session_id as usize, out_tel as usize, 0, 0)
}
