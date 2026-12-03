//! Stage-92: **NitrogenOS Camera App ("N-Cam") — Cryo-Glass & Tactile Rail (4-Screen Flagship Spec)**!
//!
//! Replaces the Stage-45 iOS-clone camera with NitrogenOS's signature optical identity across 4 full screens
//! (natively scaled for `360x640 dp` / FHD `1080x1920 @3x` with zero overlap & 4.5:1+ contrast):
//! - **Screen 01 (`N-Cam_01_Photo_Main`):** `TOP_TELEMETRY_PILL` (`50MP RAW | 24mm` + HW privacy dot),
//!   `VIEWFINDER_4:3` (3x3 grid + cyan `FOCUS_RETICLE`), right-edge `VERTICAL_ZOOM_RAIL` (`0.5x/1x/2x/5x`),
//!   Cryo-Glass `BOTTOM_CONTROL_DECK` (`GALLERY_THUMB`, 48-tick `OPTIC_SHUTTER`, `CAMERA_FLIP_BTN`),
//!   `MODE_DOCK_PILL` (`PHOTO | VIDEO | PRO | N-LENS`), & `SWIPE_UP_DRAWER_HINT`!
//! - **Screen 02 (`N-Cam_02_Quick_Drawer`):** Blurred/dimmed viewfinder + `QUICK_SETTINGS_SHEET` rising
//!   from bottom with `TILE_GRID_4x2` (`FLASH AUTO`, `TIMER OFF`, `RATIO 4:3`, `RAW+HEIF`, `HDR ON`,
//!   `GRID 3x3`, `STRIP EXIF` privacy shield, `AI ASSIST`), 13-tick `EV_SLIDER_TRACK` (`-2.0..+2.0 EV`),
//!   & `ALL_SETTINGS_PILL`!
//! - **Screen 03 (`N-Cam_03_Pro_Manual`):** `DNG 14-BIT | PEAK ON`, live RGB `MINI_HISTOGRAM`,
//!   `HORIZON_LEVEL_HUD` (`0.0 deg`), semi-circular `CURVED_HAPTIC_DIAL`, 5-pill `PARAM_PILL_BAR`
//!   (`ISO`, `SS`, `EV`, `MF`, `WB`), `RESET_ALL_BTN`, `OPTIC_SHUTTER`, & amber `AE_AF_LOCK_AMBER`!
//! - **Screen 04 (`N-Cam_04_Video_Mode`):** `SAFE_FRAME_16:9` corner brackets, pulsing `REC_TIMECODE_PILL`
//!   (`00:14.28` + `4K 60 | N-LOG | OIS`), left `STEREO_VU_METER` (L/R green->amber->crimson),
//!   right `SMOOTH_ZOOM_RAIL`, `CINEMATIC f/2.0` + `MIC FOCUS` pills, `PAUSE_BTN`, crimson `REC_STOP_MORPH`
//!   (circle <-> rounded square), & in-recording `SNAPSHOT_BTN`!
//!
//! /*
//!  LEGACY STAGE-45 NOTE (kept for lore & zero-code-deletion — DO NOT DELETE!):
//!  // Stage-45 used iOS gold-yellow (`CAM_YELLOW`) + 3-mode `[VIDEO|PHOTO|PORTRAIT]` + 12-tile drawer.
//!  // WHY WE UPGRADED IN STAGE-92:
//!  // NitrogenOS deserves its own unmistakable Cryo-Glass & Tactile Rail camera identity (cyan `#38E8FF`,
//!  // right-thumb zoom rail, curved haptic Pro dial, live RGB histogram, stereo VU meter, & 1-tap STRIP EXIF!).
//!  //                                                                   - 03/12/2026: RozukenZ
//!  */

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_clipped_x};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::{draw_ui_text_centered, UiFontSize, HOME_PILL};

// === Stage-92 N-Cam Cryo-Glass Design Tokens ===
pub const CAM_BG_CANVAS: Color = Color::rgb(11, 15, 20); // #0B0F14
pub const CAM_CRYO_GLASS: Color = Color::rgb(16, 20, 26); // rgba(16,20,26,0.72)
pub const CAM_CRYO_GLASS_ELEVATED: Color = Color::rgb(22, 28, 36); // rgba(22,28,36,0.84)
pub const CAM_NITROGEN_CYAN: Color = Color::rgb(56, 232, 255); // #38E8FF
pub const CAM_AMBER_LOCK: Color = Color::rgb(255, 176, 32); // #FFB020
pub const CAM_RECORD_CRIMSON: Color = Color::rgb(255, 59, 78); // #FF3B4E
pub const CAM_VU_SAFE: Color = Color::rgb(34, 197, 94); // #22C55E
pub const CAM_TEXT_PRIMARY: Color = Color::rgb(244, 247, 250); // #F4F7FA
pub const CAM_TEXT_SECONDARY: Color = Color::rgb(148, 163, 184); // #94A3B8
pub const CAM_TEXT_ON_CYAN: Color = Color::rgb(7, 16, 23); // #071017

/// Legacy Stage-45 gold highlight retained for backwards API compatibility.
pub const CAM_YELLOW: Color = Color::rgb(255, 214, 10);

const CAM_GRID_GRAY: Color = Color::rgb(96, 112, 130);
const CAM_RING_DARK: Color = Color::rgb(32, 40, 52);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CameraMode {
    Photo = 0,
    Video = 1,
    Pro = 2,
    NLens = 3,
    /// Legacy alias kept so older Stage-45 references stay valid if needed.
    Portrait = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProParam {
    Iso = 0,
    ShutterSpeed = 1,
    Ev = 2,
    ManualFocus = 3,
    WhiteBalance = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CameraFormat {
    RawHeif = 0,
    Heif48 = 1,
    Raw48 = 2,
    Jpeg12 = 3,
}

impl CameraFormat {
    pub const fn top_label(self) -> &'static str {
        match self {
            Self::RawHeif => "50MP RAW",
            Self::Heif48 => "HEIF",
            Self::Raw48 => "RAW",
            Self::Jpeg12 => "JPEG",
        }
    }

    pub const fn mp_label(self) -> &'static str {
        match self {
            Self::RawHeif => "50",
            Self::Heif48 | Self::Raw48 => "48",
            Self::Jpeg12 => "12",
        }
    }

    pub const fn tile_label(self) -> &'static str {
        match self {
            Self::RawHeif => "RAW+HEIF",
            Self::Heif48 => "HEIF 48",
            Self::Raw48 => "DNG 14B",
            Self::Jpeg12 => "JPEG 12",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::RawHeif => Self::Heif48,
            Self::Heif48 => Self::Raw48,
            Self::Raw48 => Self::Jpeg12,
            Self::Jpeg12 => Self::RawHeif,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CameraAspect {
    Ratio4x3 = 0,
    Ratio16x9 = 1,
    Square1x1 = 2,
}

impl CameraAspect {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ratio4x3 => "4:3",
            Self::Ratio16x9 => "16:9",
            Self::Square1x1 => "1:1",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Ratio4x3 => Self::Ratio16x9,
            Self::Ratio16x9 => Self::Square1x1,
            Self::Square1x1 => Self::Ratio4x3,
        }
    }
}

/// Complete zero-heap live state for the Stage-92 **N-Cam Cryo-Glass Camera App**!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraAppState {
    pub mode: CameraMode,
    /// `0 = 0.5x`, `1 = 1x`, `2 = 2x`, `3 = 5x`
    pub zoom_idx: u8,
    /// Continuous smooth zoom in tenths (`5 = 0.5x`, `10 = 1.0x`, ..., `100 = 10.0x`)!
    pub zoom_tenths: u16,
    /// Quick Settings Drawer (Screen 02) — strictly locked `false` while `recording == true`!
    pub controls_drawer_open: bool,
    pub gallery_preview_open: bool,
    /// Exposure compensation in tenths (`-20..=+20` = `-2.0..+2.0 EV`)
    pub ev_tenths: i8,
    pub format: CameraFormat,
    pub aspect: CameraAspect,
    /// `0 = OFF`, `1 = AUTO`, `2 = ON`
    pub flash_mode: u8,
    pub hdr_on: bool,
    pub privacy_exif_strip: bool,
    pub hw_sensor_verified: bool,
    pub ai_assist_on: bool,
    pub depth_on: bool,
    pub live_photo_on: bool,
    /// `0 = OFF`, `3 = 3s`, `10 = 10s`
    pub timer_sec: u8,
    pub styles_on: bool,
    pub filter_idx: u8,
    pub night_mode_on: bool,
    pub grid_on: bool,
    pub level_on: bool,
    pub front_camera: bool,
    /// Video Recording HUD state (Screen 04)
    pub recording: bool,
    pub rec_paused: bool,
    pub rec_elapsed_ms: u32,
    pub cinematic_dof_on: bool,
    pub mic_focus_on: bool,
    pub vu_tick: u8,
    /// Tap-to-focus cyan reticle coordinates (logical dp)
    pub focus_point: Option<(u16, u16)>,
    /// Pro Manual Mode state (Screen 03)
    pub active_pro_param: ProParam,
    pub iso_idx: u8,
    pub ss_idx: u8,
    pub pro_ev_tenths: i8,
    pub mf_idx: u8,
    pub wb_idx: u8,
    pub ae_af_locked: bool,
    pub focus_peaking_on: bool,
    pub horizon_deg_tenths: i16,
    /// Stage-93 live telemetry mirrored directly from `drivers::camera_isp::CAMERA_ISP_DRV`!
    pub live_hist_r: [u8; 16],
    pub live_hist_g: [u8; 16],
    pub live_hist_b: [u8; 16],
    pub vu_left: u8,
    pub vu_right: u8,
    pub ai_sharpen_calls: u32,
    pub last_capture_ai_sharpened: bool,
    pub last_capture_seq: u32,
    /// Stage-95 live N-Cam Kit SDK Session ID (`> 0` when leased through AI-Guarded `NCAM_BROKER`!)
    pub sdk_session_id: u32,
    /// Live countdown timer remaining in ms (`3000..0` or `10000..0`) before auto-shutter!
    pub timer_countdown_ms: u32,
    /// Brief shutter flash visual feedback counter (cleared on next telemetry tick).
    pub shutter_flash_ticks: u8,
}

impl CameraAppState {
    pub const fn default_state() -> Self {
        Self {
            mode: CameraMode::Photo,
            zoom_idx: 1,
            zoom_tenths: 10,
            controls_drawer_open: false,
            gallery_preview_open: false,
            ev_tenths: 0,
            format: CameraFormat::RawHeif,
            aspect: CameraAspect::Ratio4x3,
            flash_mode: 1, // FLASH AUTO active by default (Blueprint 02!)
            hdr_on: true,
            privacy_exif_strip: true, // STRIP EXIF privacy shield ON by default!
            hw_sensor_verified: true,
            ai_assist_on: true, // Stage-93: calls AI Sharpening Hook on capture by default!
            depth_on: false,
            live_photo_on: true,
            timer_sec: 0,
            styles_on: false,
            filter_idx: 0,
            night_mode_on: false,
            grid_on: true,
            level_on: true,
            front_camera: false,
            recording: false,
            rec_paused: false,
            rec_elapsed_ms: 0,
            cinematic_dof_on: true,
            mic_focus_on: true,
            vu_tick: 0,
            focus_point: None,
            active_pro_param: ProParam::Iso,
            iso_idx: 3, // ISO 400
            ss_idx: 4,  // 1/250
            pro_ev_tenths: 3, // +0.3 EV
            mf_idx: 3,  // 1.2m
            wb_idx: 4,  // 5200K
            ae_af_locked: true,
            focus_peaking_on: true,
            horizon_deg_tenths: 0,
            live_hist_r: [4, 7, 11, 16, 20, 22, 19, 14, 12, 15, 18, 14, 10, 7, 5, 3],
            live_hist_g: [3, 6, 10, 15, 22, 26, 24, 20, 17, 14, 12, 9, 7, 5, 4, 2],
            live_hist_b: [5, 10, 16, 22, 24, 19, 14, 11, 9, 8, 7, 6, 5, 4, 3, 2],
            vu_left: 4,
            vu_right: 3,
            ai_sharpen_calls: 0,
            last_capture_ai_sharpened: false,
            last_capture_seq: 0,
            sdk_session_id: 0,
            timer_countdown_ms: 0,
            shutter_flash_ticks: 0,
        }
    }

    pub const fn ev_label(self) -> &'static str {
        match self.ev_tenths {
            ..=-18 => "-2.0",
            -17..=-13 => "-1.5",
            -12..=-8 => "-1.0",
            -7..=-4 => "-0.7",
            -3..=-1 => "-0.3",
            0 => "0.0",
            1..=4 => "+0.3",
            5..=8 => "+0.7",
            9..=12 => "+1.0",
            13..=17 => "+1.5",
            _ => "+2.0",
        }
    }

    pub const fn pro_ev_label(self) -> &'static str {
        match self.pro_ev_tenths {
            ..=-18 => "-2.0",
            -17..=-13 => "-1.5",
            -12..=-8 => "-1.0",
            -7..=-4 => "-0.7",
            -3..=-1 => "-0.3",
            0 => "0.0",
            1..=4 => "+0.3",
            5..=8 => "+0.7",
            9..=12 => "+1.0",
            13..=17 => "+1.5",
            _ => "+2.0",
        }
    }

    pub const fn zoom_label(self) -> &'static str {
        match self.zoom_idx {
            0 => "0.5x",
            1 => "1x",
            2 => "2x",
            _ => "5x",
        }
    }

    pub const fn focal_mm_label(self) -> &'static str {
        match self.zoom_idx {
            0 => "13mm",
            1 => "24mm",
            2 => "48mm",
            _ => "120mm",
        }
    }

    pub const fn flash_label(self) -> &'static str {
        match self.flash_mode {
            0 => "OFF",
            1 => "AUTO",
            _ => "ON",
        }
    }

    pub const fn iso_label(self) -> &'static str {
        match self.iso_idx {
            0 => "50",
            1 => "100",
            2 => "200",
            3 => "400",
            4 => "800",
            5 => "1600",
            6 => "3200",
            7 => "6400",
            _ => "12800",
        }
    }

    pub const fn ss_label(self) -> &'static str {
        match self.ss_idx {
            0 => "1/4000",
            1 => "1/2000",
            2 => "1/1000",
            3 => "1/500",
            4 => "1/250",
            5 => "1/125",
            6 => "1/60",
            7 => "1/30",
            _ => "1/15",
        }
    }

    pub const fn mf_label(self) -> &'static str {
        match self.mf_idx {
            0 => "0.2m",
            1 => "0.4m",
            2 => "0.8m",
            3 => "1.2m",
            4 => "2.0m",
            5 => "3.5m",
            6 => "5.0m",
            7 => "10m",
            _ => "INF",
        }
    }

    pub const fn wb_label(self) -> &'static str {
        match self.wb_idx {
            0 => "2800K",
            1 => "3400K",
            2 => "4000K",
            3 => "4600K",
            4 => "5200K",
            5 => "5800K",
            6 => "6500K",
            7 => "7200K",
            _ => "8000K",
        }
    }

    pub fn set_zoom_stop(&mut self, idx: u8) {
        self.zoom_idx = idx.min(3);
        self.zoom_tenths = match self.zoom_idx {
            0 => 5,
            1 => 10,
            2 => 20,
            _ => 50,
        };
    }

    pub fn set_ev_tenths(&mut self, ev: i8) {
        self.ev_tenths = ev.clamp(-20, 20);
    }

    pub fn cycle_exposure(&mut self) {
        self.ev_tenths = match self.ev_tenths {
            -20..=-11 => -7,
            -10..=-4 => -3,
            -3..=-1 => 0,
            0 => 3,
            1..=4 => 7,
            5..=10 => 10,
            11..=19 => 20,
            _ => -20,
        };
    }

    pub fn cycle_timer(&mut self) {
        self.timer_sec = match self.timer_sec {
            0 => 3,
            3 => 10,
            _ => 0,
        };
    }

    /// Steps the currently selected Pro parameter by `delta` (`-1` or `+1`) for Curved Haptic Dial!
    pub fn step_active_pro_param(&mut self, delta: i8) {
        match self.active_pro_param {
            ProParam::Iso => {
                self.iso_idx = (self.iso_idx as i16 + i16::from(delta)).clamp(0, 8) as u8;
            }
            ProParam::ShutterSpeed => {
                self.ss_idx = (self.ss_idx as i16 + i16::from(delta)).clamp(0, 8) as u8;
            }
            ProParam::Ev => {
                self.pro_ev_tenths = (self.pro_ev_tenths as i16 + i16::from(delta) * 3).clamp(-20, 20) as i8;
            }
            ProParam::ManualFocus => {
                self.mf_idx = (self.mf_idx as i16 + i16::from(delta)).clamp(0, 8) as u8;
                self.focus_peaking_on = true;
            }
            ProParam::WhiteBalance => {
                self.wb_idx = (self.wb_idx as i16 + i16::from(delta)).clamp(0, 8) as u8;
            }
        }
    }

    /// Returns normalized `0..=100` progress for the Curved Haptic Dial cyan progress arc!
    pub const fn active_pro_dial_pct(self) -> usize {
        match self.active_pro_param {
            ProParam::Iso => (self.iso_idx as usize * 100) / 8,
            ProParam::ShutterSpeed => (self.ss_idx as usize * 100) / 8,
            ProParam::Ev => (((self.pro_ev_tenths as i32 + 20) * 100) / 40) as usize,
            ProParam::ManualFocus => (self.mf_idx as usize * 100) / 8,
            ProParam::WhiteBalance => (self.wb_idx as usize * 100) / 8,
        }
    }

    pub fn reset_pro_params(&mut self) {
        self.iso_idx = 3;
        self.ss_idx = 4;
        self.pro_ev_tenths = 0;
        self.mf_idx = 3;
        self.wb_idx = 4;
        self.ae_af_locked = false;
        self.horizon_deg_tenths = 0;
    }

    /// Enforces spec invariant: Quick Settings Drawer CANNOT stay open while recording video!
    pub fn start_or_stop_recording(&mut self) -> bool {
        if self.recording {
            self.recording = false;
            self.rec_paused = false;
            true // clip finished & saved
        } else {
            self.recording = true;
            self.rec_paused = false;
            self.rec_elapsed_ms = 0;
            self.controls_drawer_open = false; // Hard invariant from Spec §4!
            false
        }
    }

    /// Advances live video recording timecode & stereo VU meter bars!
    pub fn tick_recording_ms(&mut self, dt_ms: u32) {
        if self.recording && !self.rec_paused {
            self.rec_elapsed_ms = self.rec_elapsed_ms.saturating_add(dt_ms);
            self.vu_tick = self.vu_tick.wrapping_add(1);
        }
    }

    /// Opens Quick Settings Drawer ONLY when not actively recording (Spec §4 invariant!).
    pub fn set_drawer_open(&mut self, open: bool) {
        if self.recording {
            self.controls_drawer_open = false;
        } else {
            self.controls_drawer_open = open;
            if open {
                self.gallery_preview_open = false;
            }
        }
    }
}

/// Interactive actions inside the Stage-92 **N-Cam Cryo-Glass Camera App**!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraAction {
    ShutterCapture,
    ToggleDrawer,
    ToggleGalleryPreview,
    ToggleFrontCamera,
    SelectMode(CameraMode),
    SelectZoom(u8),
    FocusAt(u16, u16),
    CycleFlash,
    ToggleHdr,
    TogglePrivacyExif,
    ToggleAiAssist,
    SetEvTenths(i8),
    OpenAllSettings,
    // Pro Manual Mode (Screen 03)
    SelectProParam(ProParam),
    StepProDial(i8),
    ResetProAll,
    ToggleAeAfLock,
    // Video & Cinematic HUD (Screen 04)
    ToggleRecPause,
    VideoSnapshot,
    ToggleCinematicDof,
    ToggleMicFocus,
    // Legacy Stage-45 actions preserved cleanly
    ToggleDepth,
    ToggleLivePhoto,
    CycleTimer,
    CycleExposure,
    ToggleStyles,
    CycleFilter,
    CycleAspect,
    ToggleNightMode,
    ToggleGrid,
    ToggleLevel,
    CycleFormat,
}

/// Maps an X touch coordinate on `EV_SLIDER_TRACK` (`x = 32..328`) to `-20..=+20` tenths EV!
pub fn ev_tenths_for_slider_x(x: u16) -> i8 {
    let clamped = usize::from(x).clamp(32, 328);
    let step = ((clamped - 32) * 12 + 148) / 296; // 0..=12 (13 detents!)
    let ev = -20i32 + ((step as i32) * 40) / 12;
    ev.clamp(-20, 20) as i8
}

/// Hit-tests all interactive controls across all 4 **N-Cam Cryo-Glass** screens (`360x640 dp`)!
pub fn hit_test_camera(state: &CameraAppState, x: u16, y: u16) -> Option<CameraAction> {
    let lx = usize::from(x);
    let ly = usize::from(y);

    if state.gallery_preview_open {
        return Some(CameraAction::ToggleGalleryPreview);
    }

    // === SCREEN 02: Quick Settings Swipe-Up Drawer (`y = 266..626`) ===
    if state.controls_drawer_open && !state.recording {
        // Tap blurred viewfinder above sheet or drag handle -> dismiss!
        if ly < 266 || (266..=288).contains(&ly) {
            return Some(CameraAction::ToggleDrawer);
        }
        // TILE_GRID_4x2 (`x = 18..346, y = 290..456`)
        let col = if (18..94).contains(&lx) {
            Some(0usize)
        } else if (102..178).contains(&lx) {
            Some(1usize)
        } else if (186..262).contains(&lx) {
            Some(2usize)
        } else if (270..346).contains(&lx) {
            Some(3usize)
        } else {
            None
        };
        let row = if (290..368).contains(&ly) {
            Some(0usize)
        } else if (378..456).contains(&ly) {
            Some(1usize)
        } else {
            None
        };
        if let (Some(r), Some(c)) = (row, col) {
            return Some(match (r, c) {
                (0, 0) => CameraAction::CycleFlash,
                (0, 1) => CameraAction::CycleTimer,
                (0, 2) => CameraAction::CycleAspect,
                (0, 3) => CameraAction::CycleFormat,
                (1, 0) => CameraAction::ToggleHdr,
                (1, 1) => CameraAction::ToggleGrid,
                (1, 2) => CameraAction::TogglePrivacyExif,
                _ => CameraAction::ToggleAiAssist,
            });
        }
        // EV_SLIDER_TRACK (`y = 472..538`)
        if (472..=538).contains(&ly) && (20..=340).contains(&lx) {
            return Some(CameraAction::SetEvTenths(ev_tenths_for_slider_x(x)));
        }
        // ALL_SETTINGS_PILL (`x = 100..260, y = 550..594`)
        if (550..=594).contains(&ly) && (100..=260).contains(&lx) {
            return Some(CameraAction::OpenAllSettings);
        }
        return None;
    }

    // === SCREEN 03: Pro Manual Mode & Curved Haptic Dial ===
    if state.mode == CameraMode::Pro {
        // Curved Haptic Dial (`y = 290..418`): tap left half = -1 stop, right half = +1 stop!
        if (290..=418).contains(&ly) && (44..=316).contains(&lx) {
            return Some(CameraAction::StepProDial(if lx < 180 { -1 } else { 1 }));
        }
        // PARAM_PILL_BAR (`y = 422..464`): 5 pills (`ISO`, `SS`, `EV`, `MF`, `WB`)
        if (422..=464).contains(&ly) && (10..=350).contains(&lx) {
            let idx = ((lx.saturating_sub(10)) / 68).min(4);
            let param = match idx {
                0 => ProParam::Iso,
                1 => ProParam::ShutterSpeed,
                2 => ProParam::Ev,
                3 => ProParam::ManualFocus,
                _ => ProParam::WhiteBalance,
            };
            return Some(CameraAction::SelectProParam(param));
        }
        // Pro Shutter Row (`y = 476..554`): Reset | Optic Shutter | Amber AE/AF Lock
        if (476..=554).contains(&ly) {
            if (28..=92).contains(&lx) {
                return Some(CameraAction::ResetProAll);
            }
            if (138..=222).contains(&lx) {
                return Some(CameraAction::ShutterCapture);
            }
            if (268..=332).contains(&lx) {
                return Some(CameraAction::ToggleAeAfLock);
            }
        }
        // Mode Dock (`y = 564..604`): switch cleanly to PHOTO / VIDEO / PRO / N-LENS
        if (564..=604).contains(&ly) {
            return hit_test_mode_dock(lx);
        }
        // Tap viewfinder -> FocusAt
        if (52..286).contains(&ly) {
            return Some(CameraAction::FocusAt(x, y));
        }
        return None;
    }

    // === SCREEN 04: Video & Cinematic Recording HUD ===
    if state.mode == CameraMode::Video {
        // Right SMOOTH_ZOOM_RAIL (`x = 310..354, y = 162..350`)
        if (310..=354).contains(&lx) && (162..=350).contains(&ly) {
            let stop = ((ly.saturating_sub(162)) / 47).min(3) as u8;
            return Some(CameraAction::SelectZoom(stop));
        }
        // Quick Video Toggles (`y = 442..478`): CINEMATIC f/2.0 | MIC FOCUS
        if (442..=478).contains(&ly) {
            if (52..=176).contains(&lx) {
                return Some(CameraAction::ToggleCinematicDof);
            }
            if (184..=308).contains(&lx) {
                return Some(CameraAction::ToggleMicFocus);
            }
        }
        // Video Recording Deck (`y = 486..558`): Pause | Rec/Stop Morph | Snapshot
        if (486..=558).contains(&ly) {
            if (26..=90).contains(&lx) {
                return Some(CameraAction::ToggleRecPause);
            }
            if (138..=222).contains(&lx) {
                return Some(CameraAction::ShutterCapture);
            }
            if (270..=334).contains(&lx) {
                return Some(CameraAction::VideoSnapshot);
            }
        }
        // Mode Dock (`y = 564..604`) — locked while actively recording!
        if (564..=604).contains(&ly) && !state.recording {
            return hit_test_mode_dock(lx);
        }
        // Tap viewfinder -> FocusAt
        if (78..438).contains(&ly) && (44..308).contains(&lx) {
            return Some(CameraAction::FocusAt(x, y));
        }
        return None;
    }

    // === SCREEN 01: Main Photo & N-Lens Viewfinder ===
    // 1. Right-Edge VERTICAL_ZOOM_RAIL (`x = 304..356, y = 164..346`)
    if (304..=356).contains(&lx) && (164..=346).contains(&ly) {
        let stop = ((ly.saturating_sub(164)) / 45).min(3) as u8;
        return Some(CameraAction::SelectZoom(stop));
    }
    // 2. BOTTOM_CONTROL_DECK Action Row (`y = 466..544`): Gallery | Optic Shutter | Flip Camera
    if (466..=544).contains(&ly) {
        if (22..=84).contains(&lx) {
            return Some(CameraAction::ToggleGalleryPreview);
        }
        if (136..=224).contains(&lx) {
            return Some(CameraAction::ShutterCapture);
        }
        if (276..=338).contains(&lx) {
            return Some(CameraAction::ToggleFrontCamera);
        }
    }
    // 3. MODE_DOCK_PILL (`y = 550..590`): [ PHOTO | VIDEO | PRO | N-LENS ]
    if (550..=590).contains(&ly) {
        if let Some(m) = hit_test_mode_dock(lx) {
            return Some(m);
        }
    }
    // 4. SWIPE_UP_DRAWER_HINT chevron (`y = 592..616`) -> opens Screen 02 Quick Settings Drawer!
    if (592..=616).contains(&ly) && (120..=240).contains(&lx) {
        return Some(CameraAction::ToggleDrawer);
    }
    // 5. TOP_TELEMETRY_PILL tap (`y = 10..46, x = 70..290`) -> opens Quick Settings Drawer!
    if (10..=46).contains(&ly) && (70..=290).contains(&lx) {
        return Some(CameraAction::ToggleDrawer);
    }
    // 6. Tap viewfinder (`y = 52..452`) -> cyan Focus Reticle!
    if (52..452).contains(&ly) && lx < 304 {
        return Some(CameraAction::FocusAt(x, y));
    }

    None
}

fn hit_test_mode_dock(lx: usize) -> Option<CameraAction> {
    if (20..100).contains(&lx) {
        Some(CameraAction::SelectMode(CameraMode::Photo))
    } else if (100..178).contains(&lx) {
        Some(CameraAction::SelectMode(CameraMode::Video))
    } else if (178..252).contains(&lx) {
        Some(CameraAction::SelectMode(CameraMode::Pro))
    } else if (252..340).contains(&lx) {
        Some(CameraAction::SelectMode(CameraMode::NLens))
    } else {
        None
    }
}

/// Renders the complete 4-Screen **N-Cam Cryo-Glass & Tactile Rail** Camera UI!
pub fn render_camera_app(
    canvas: &mut FramebufferCanvas<'_>,
    state: &CameraAppState,
    shots_taken: u32,
    brightness_pct: u8,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    if lw < 240 || lh < 580 {
        return;
    }

    // Z=0: Deep Cryo-Glass obsidian canvas (`#0B0F14`)
    canvas.clear(CAM_BG_CANVAS);

    match state.mode {
        CameraMode::Pro if !state.controls_drawer_open => {
            render_screen03_pro_manual(canvas, state, lw, lh, s);
        }
        CameraMode::Video if !state.controls_drawer_open => {
            render_screen04_video_hud(canvas, state, lw, lh, s);
        }
        _ => {
            render_screen01_photo_main(canvas, state, shots_taken, lw, lh, s);
            if state.controls_drawer_open && !state.recording {
                render_screen02_quick_drawer(canvas, state, lw, lh, s);
            }
        }
    }

    // Full-screen Last Shot Gallery Preview Sheet (when Gallery thumbnail tapped!)
    if state.gallery_preview_open {
        render_gallery_preview_sheet(canvas, state, shots_taken, lw, lh, s);
    }

    // Stage-95: Live Photo Countdown Timer Overlay (`3`, `2`, `1` in Cryo-Glass Cyan!)
    if state.timer_countdown_ms > 0 {
        let secs_left = ((state.timer_countdown_ms + 999) / 1000).min(10);
        let mut tbuf = [0u8; 8];
        let tstr = if secs_left >= 10 {
            "10s"
        } else {
            tbuf[0] = b'0' + secs_left as u8;
            tbuf[1] = b's';
            core::str::from_utf8(&tbuf[..2]).unwrap_or("3s")
        };
        draw_cryo_glass_panel(canvas, lw / 2 - 36, 210, 72, 56, 20, s, true);
        canvas.stroke_rounded_rect((lw / 2 - 36) * s, 210 * s, 72 * s, 56 * s, 20 * s, CAM_NITROGEN_CYAN);
        draw_ui_text_centered(canvas, lw / 2 - 36, 72, 228, tstr, UiFontSize::Medium, CAM_NITROGEN_CYAN, 255, false);
    }

    // Brief optical shutter capture flash frame (`60ms` spec feedback!)
    if state.shutter_flash_ticks > 0 {
        canvas.fill_rounded_rect_alpha(0, 48 * s, w, 404 * s, 0, Color::TEXT_PRIMARY, 52);
    }

    // Bottom iOS Home Gesture Pill
    let bar_w = 132 * s;
    let bar_x = (w - bar_w) / 2;
    canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, HOME_PILL, 215);

    if brightness_pct < 100 {
        let dim = (((100u16 - u16::from(brightness_pct.clamp(20, 100))) * 175) / 80) as u8;
        canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(0, 0, 0), dim);
    }
}

// ============================================================================
// SCREEN 01: Main Photo & N-Lens Viewfinder (`N-Cam_01_Photo_Main`)
// ============================================================================

fn render_screen01_photo_main(
    canvas: &mut FramebufferCanvas<'_>,
    state: &CameraAppState,
    shots_taken: u32,
    lw: usize,
    lh: usize,
    s: usize,
) {
    // 1. Z=0: VIEWFINDER_4:3 (`y = 48..452`) with subtle optical sensor backdrop + 12% 3x3 grid
    let (vf_y, vf_h) = match state.aspect {
        CameraAspect::Ratio4x3 => (48usize, 404usize),
        CameraAspect::Ratio16x9 => (48usize, 444usize),
        CameraAspect::Square1x1 => (88usize, 340usize),
    };
    draw_optical_viewfinder_surface(canvas, 0, vf_y, lw, vf_h, s, state.front_camera, state.mode == CameraMode::NLens);

    if state.grid_on {
        draw_viewfinder_grid_3x3(canvas, 0, vf_y, lw, vf_h, s);
    }

    // Cyan 48x48dp FOCUS_RETICLE (centered by default or at tapped point!)
    let (fx, fy) = state.focus_point.unwrap_or((180, (vf_y + vf_h / 2) as u16));
    draw_cyan_focus_reticle(canvas, usize::from(fx), usize::from(fy), s);

    // 2. Z=10: TOP_TELEMETRY_PILL (`50MP RAW | 24mm` + cyan/amber HW lock dot!)
    let mut tbuf = [0u8; 32];
    let tstr = format_top_telemetry(&mut tbuf, state.format.top_label(), state.focal_mm_label());
    draw_top_telemetry_pill(canvas, lw, s, tstr, state.hw_sensor_verified);

    // 3. Z=15: Floating Right-Edge VERTICAL_ZOOM_RAIL (`0.5x`, `1x`, `2x`, `5x`)
    draw_vertical_zoom_rail(canvas, state.zoom_idx, s);

    // 4. Z=20: Cryo-Glass BOTTOM_CONTROL_DECK (`x = 12..lw-12, y = 458..616`)
    let deck_y = 458usize.min(lh.saturating_sub(168));
    let deck_h = 158usize;
    draw_cryo_glass_panel(canvas, 12, deck_y, lw.saturating_sub(24), deck_h, 24, s, false);

    // Action Row: Left Gallery Thumb | Center 48-Tick OPTIC_SHUTTER | Right Flip Camera
    let action_cy = deck_y + 46;
    draw_gallery_thumb_tile(canvas, 28, action_cy - 23, shots_taken, s);
    draw_optic_ring_shutter(canvas, lw / 2, action_cy, 36, false, false, s);
    draw_camera_flip_btn(canvas, lw.saturating_sub(74), action_cy - 23, s);

    // MODE_DOCK_PILL: `[ PHOTO | VIDEO | PRO | N-LENS ]`
    draw_mode_dock_pill(canvas, deck_y + 92, lw, state.mode, s);

    // SWIPE_UP_DRAWER_HINT chevron (`^`)
    draw_upward_chevron(canvas, lw / 2, deck_y + 144, s, CAM_TEXT_SECONDARY);
}

// ============================================================================
// SCREEN 02: Quick Settings Swipe-Up Drawer (`N-Cam_02_Quick_Drawer`)
// ============================================================================

fn render_screen02_quick_drawer(
    canvas: &mut FramebufferCanvas<'_>,
    state: &CameraAppState,
    lw: usize,
    lh: usize,
    s: usize,
) {
    // Z=0: Frosted/dimmed viewfinder backdrop overlay
    canvas.fill_rounded_rect_alpha(0, 0, lw * s, lh * s, 0, CAM_BG_CANVAS, 138);

    // Z=10: TOP_TELEMETRY_PILL remains crisp (`50MP RAW | HW-LOCK`)
    draw_top_telemetry_pill(canvas, lw, s, "50MP RAW | HW-LOCK", state.hw_sensor_verified);

    // Z=30: Elevated Cryo-Glass QUICK_SETTINGS_SHEET (`y = 266..626`)
    let sy = 266usize;
    let sh = lh.saturating_sub(sy + 14);
    draw_cryo_glass_panel(canvas, 8, sy, lw.saturating_sub(16), sh, 26, s, true);

    // Top Drag Handle pill (`36x4 dp`)
    canvas.fill_rounded_rect_alpha(
        ((lw / 2) - 18) * s,
        (sy + 10) * s,
        36 * s,
        4 * s,
        2 * s,
        CAM_TEXT_SECONDARY,
        165,
    );

    // TILE_GRID_4x2 (`x = 18, 102, 186, 270`; `y = 290, 378`; tile `76x78 dp`, radius `16 dp`)
    let xs = [18usize, 102, 186, 270];
    let r1y = 290usize;
    let r2y = 378usize;

    // Row 1: FLASH AUTO (outline) | TIMER OFF | RATIO 4:3 | RAW+HEIF (solid cyan fill!)
    let timer_sub = match state.timer_sec {
        3 => "3S",
        10 => "10S",
        _ => "OFF",
    };
    draw_quick_tile(canvas, xs[0], r1y, "FLASH", state.flash_label(), state.flash_mode != 0, false, 0, s);
    draw_quick_tile(canvas, xs[1], r1y, "TIMER", timer_sub, state.timer_sec != 0, false, 1, s);
    draw_quick_tile(canvas, xs[2], r1y, "RATIO", state.aspect.label(), false, false, 2, s);
    draw_quick_tile(
        canvas,
        xs[3],
        r1y,
        state.format.tile_label(),
        "50MP",
        true,
        state.format == CameraFormat::RawHeif,
        3,
        s,
    );

    // Row 2: HDR ON | GRID 3x3 (outline) | STRIP EXIF (solid cyan privacy shield!) | AI ASSIST
    draw_quick_tile(canvas, xs[0], r2y, "HDR", if state.hdr_on { "ON" } else { "OFF" }, state.hdr_on, false, 4, s);
    draw_quick_tile(canvas, xs[1], r2y, "GRID", if state.grid_on { "3x3" } else { "OFF" }, state.grid_on, false, 5, s);
    draw_quick_tile(
        canvas,
        xs[2],
        r2y,
        "STRIP",
        "EXIF",
        state.privacy_exif_strip,
        state.privacy_exif_strip,
        6,
        s,
    );
    draw_quick_tile(
        canvas,
        xs[3],
        r2y,
        "AI",
        if state.ai_assist_on { "ON" } else { "ASSIST" },
        state.ai_assist_on,
        false,
        7,
        s,
    );

    // EV_SLIDER_TRACK (`-2.0 to +2.0 EV`, 13 ticks, cyan thumb!)
    let ev_y = 474usize;
    let mut evbuf = [0u8; 24];
    let ev_hdr = format_ev_header(&mut evbuf, state.ev_label());
    draw_ui_text_centered(canvas, 20, lw - 40, ev_y, ev_hdr, UiFontSize::Small, CAM_TEXT_SECONDARY, 235, false);

    let track_x = 32usize;
    let track_w = lw.saturating_sub(64);
    let track_y = ev_y + 28;
    // Inactive track + cyan active fill from center!
    canvas.fill_rounded_rect(track_x * s, track_y * s, track_w * s, 3 * s, s, Color::rgb(52, 64, 80));
    let ratio_num = (i32::from(state.ev_tenths) + 20).clamp(0, 40) as usize;
    let thumb_cx = track_x + (track_w * ratio_num) / 40;
    let mid_x = track_x + track_w / 2;
    let (fx0, fw) = if thumb_cx >= mid_x {
        (mid_x, thumb_cx - mid_x)
    } else {
        (thumb_cx, mid_x - thumb_cx)
    };
    if fw > 0 {
        canvas.fill_rounded_rect(fx0 * s, track_y * s, fw * s, 3 * s, s, CAM_NITROGEN_CYAN);
    }
    // 13 precision detent ticks below track
    for i in 0..13usize {
        let tx = track_x + (track_w * i) / 12;
        let tall = i == 0 || i == 6 || i == 12;
        let th = if tall { 9 } else { 5 };
        let tc = if i == 6 { CAM_NITROGEN_CYAN } else { CAM_TEXT_SECONDARY };
        canvas.fill_rect(tx * s, (track_y + 9) * s, s.max(1), th * s, tc);
    }
    // Cyan 16x16 dp glowing thumb
    canvas.fill_rounded_rect_alpha((thumb_cx - 11) * s, (track_y - 9) * s, 22 * s, 22 * s, 11 * s, CAM_NITROGEN_CYAN, 65);
    canvas.fill_rounded_rect((thumb_cx - 7) * s, (track_y - 5) * s, 14 * s, 14 * s, 7 * s, CAM_NITROGEN_CYAN);

    // ALL_SETTINGS_PILL (`x = 104..256, y = 554..588`)
    let pill_w = 148usize;
    let pill_x = (lw - pill_w) / 2;
    draw_cryo_glass_panel(canvas, pill_x, 554, pill_w, 34, 17, s, false);
    draw_ui_text_centered(canvas, pill_x, pill_w, 565, "ALL SETTINGS", UiFontSize::Small, CAM_TEXT_PRIMARY, 250, false);
}

// ============================================================================
// SCREEN 03: Pro Manual Mode & Curved Haptic Dial (`N-Cam_03_Pro_Manual`)
// ============================================================================

fn render_screen03_pro_manual(
    canvas: &mut FramebufferCanvas<'_>,
    state: &CameraAppState,
    lw: usize,
    lh: usize,
    s: usize,
) {
    // Z=0: Full-bleed dark viewfinder + crisp 3x3 grid
    draw_optical_viewfinder_surface(canvas, 0, 44, lw, lh.saturating_sub(210), s, state.front_camera, false);
    if state.grid_on {
        draw_viewfinder_grid_3x3(canvas, 0, 44, lw, lh.saturating_sub(210), s);
    }

    // Z=10: TOP_TELEMETRY_PILL (`DNG 14-BIT | PEAK ON`)
    let pro_top = if state.focus_peaking_on {
        "DNG 14-BIT | PEAK ON"
    } else {
        "DNG 14-BIT | RAW PRO"
    };
    draw_top_telemetry_pill(canvas, lw, s, pro_top, state.hw_sensor_verified);

    // Z=12: MINI_HISTOGRAM (`88x40 dp`, live 16-bin RGB histogram from `drivers::camera_isp`!)
    draw_mini_rgb_histogram(canvas, 16, 56, 88, 40, &state.live_hist_r, &state.live_hist_g, &state.live_hist_b, s);

    // Z=12: HORIZON_LEVEL_HUD (live IMU tilt degrees + scale ticks turning cyan when level!)
    let level_ok = state.horizon_deg_tenths.abs() <= 5;
    let level_col = if level_ok { CAM_NITROGEN_CYAN } else { CAM_TEXT_SECONDARY };
    let mut hbuf = [0u8; 16];
    let h_lbl = format_horizon_deg(&mut hbuf, state.horizon_deg_tenths);
    draw_ui_text_centered(canvas, 110, 140, 178, h_lbl, UiFontSize::Small, level_col, 245, false);
    let hy = 200usize;
    canvas.fill_rect(118 * s, hy * s, 124 * s, s.max(1), Color::rgb(68, 80, 96));
    for i in 0..21usize {
        let tx = 120 + i * 6;
        let th = if i == 10 { 10 } else if i % 5 == 0 { 6 } else { 3 };
        let col = if i == 10 { CAM_NITROGEN_CYAN } else { Color::rgb(110, 124, 142) };
        canvas.fill_rect(tx * s, (hy - th / 2) * s, s.max(1), th * s, col);
    }

    // Z=20: CURVED_HAPTIC_DIAL (semi-circular radial ticks + glowing cyan arc + vertical needle + value!)
    draw_curved_haptic_dial(canvas, lw / 2, 412, state, s);

    // Z=22: PARAM_PILL_BAR (5 capsules: `ISO`, `SS`, `EV`, `MF`, `WB` at `y = 424..462`)
    let params: [(ProParam, &str, &str); 5] = [
        (ProParam::Iso, "ISO", state.iso_label()),
        (ProParam::ShutterSpeed, "SS", state.ss_label()),
        (ProParam::Ev, "EV", state.pro_ev_label()),
        (ProParam::ManualFocus, "MF", state.mf_label()),
        (ProParam::WhiteBalance, "WB", state.wb_label()),
    ];
    for (i, &(p, k, v)) in params.iter().enumerate() {
        let px = 10 + i * 69;
        let active = state.active_pro_param == p;
        let bg = if active { Color::rgb(16, 46, 58) } else { CAM_CRYO_GLASS };
        canvas.fill_rounded_rect_alpha(px * s, 424 * s, 64 * s, 38 * s, 16 * s, bg, 210);
        if active {
            canvas.stroke_rounded_rect(px * s, 424 * s, 64 * s, 38 * s, 16 * s, CAM_NITROGEN_CYAN);
        } else {
            canvas.stroke_rounded_rect_glass(px * s, 424 * s, 64 * s, 38 * s, 16 * s, 38, 86);
        }
        let tc = if active { CAM_NITROGEN_CYAN } else { CAM_TEXT_PRIMARY };
        let vc = if active { CAM_NITROGEN_CYAN } else { CAM_TEXT_SECONDARY };
        draw_ui_text_centered(canvas, px, 64, 429, k, UiFontSize::Small, tc, 255, false);
        draw_ui_text_clipped_x(canvas, (px + 6) as i32, 446, px + 4, px + 60, v, UiFontSize::Small, vc, 240, false);
    }

    // Z=25: Pro Shutter Row: Left RESET_ALL | Center OPTIC_SHUTTER | Right AE_AF_LOCK_AMBER!
    let scy = 514usize;
    // Left RESET_ALL_BTN (`44x44 dp`)
    draw_cryo_glass_panel(canvas, 36, scy - 22, 44, 44, 22, s, false);
    draw_ui_text_centered(canvas, 36, 44, scy - 6, "RST", UiFontSize::Small, CAM_TEXT_PRIMARY, 240, false);
    // Center compact OPTIC_SHUTTER
    draw_optic_ring_shutter(canvas, lw / 2, scy, 35, false, false, s);
    // Right AE_AF_LOCK_AMBER (`#FFB020` when locked!)
    let lx = lw.saturating_sub(80);
    let lock_bg = if state.ae_af_locked { Color::rgb(52, 38, 12) } else { CAM_CRYO_GLASS };
    canvas.fill_rounded_rect_alpha(lx * s, (scy - 22) * s, 44 * s, 44 * s, 22 * s, lock_bg, 220);
    if state.ae_af_locked {
        canvas.stroke_rounded_rect(lx * s, (scy - 22) * s, 44 * s, 44 * s, 22 * s, CAM_AMBER_LOCK);
    } else {
        canvas.stroke_rounded_rect_glass(lx * s, (scy - 22) * s, 44 * s, 44 * s, 22 * s, 40, 90);
    }
    draw_padlock_glyph(
        canvas,
        lx + 22,
        scy,
        s,
        if state.ae_af_locked { CAM_AMBER_LOCK } else { CAM_TEXT_SECONDARY },
    );

    // Compact Mode Dock below Pro shutter so user can switch back to PHOTO / VIDEO / N-LENS in 1 tap!
    draw_mode_dock_pill(canvas, 566, lw, CameraMode::Pro, s);
}

// ============================================================================
// SCREEN 04: Video & Cinematic Recording HUD (`N-Cam_04_Video_Mode`)
// ============================================================================

fn render_screen04_video_hud(
    canvas: &mut FramebufferCanvas<'_>,
    state: &CameraAppState,
    lw: usize,
    _lh: usize,
    s: usize,
) {
    // Z=0: SAFE_FRAME_16:9 widescreen viewfinder + 4 corner L-brackets
    let fx = 20usize;
    let fy = 82usize;
    let fw = lw.saturating_sub(40);
    let fh = 354usize;
    draw_optical_viewfinder_surface(canvas, fx, fy, fw, fh, s, state.front_camera, false);
    draw_safe_frame_corners(canvas, fx, fy, fw, fh, s);

    // Z=10: REC_TIMECODE_PILL (`● 00:14.28` + sub-badge `4K 60 | N-LOG | OIS`)
    let pill_w = 166usize;
    let pill_x = (lw - pill_w) / 2;
    draw_cryo_glass_panel(canvas, pill_x, 12, pill_w, 34, 17, s, true);
    let pulse_on = !state.recording || (state.vu_tick % 4) < 3;
    let dot_col = if state.recording && !state.rec_paused {
        if pulse_on { CAM_RECORD_CRIMSON } else { Color::rgb(120, 24, 34) }
    } else if state.rec_paused {
        CAM_AMBER_LOCK
    } else {
        CAM_RECORD_CRIMSON
    };
    canvas.fill_rounded_rect((pill_x + 14) * s, 24 * s, 10 * s, 10 * s, 5 * s, dot_col);
    let mut tcbuf = [0u8; 16];
    let tc_str = format_timecode_mm_ss_cs(&mut tcbuf, state.rec_elapsed_ms);
    draw_ui_text_centered(canvas, pill_x + 22, pill_w - 28, 22, tc_str, UiFontSize::Medium, CAM_TEXT_PRIMARY, 255, false);
    draw_ui_text_centered(canvas, 40, lw - 80, 52, "4K 60 | N-LOG | OIS", UiFontSize::Small, CAM_TEXT_SECONDARY, 230, false);

    // Z=15: Left-Edge STEREO_VU_METER (live L & R VU levels from `drivers::camera_isp`!)
    draw_stereo_vu_meter(
        canvas,
        14,
        166,
        24,
        180,
        state.recording && !state.rec_paused,
        state.vu_left,
        state.vu_right,
        state.vu_tick,
        s,
    );

    // Z=15: Right-Edge SMOOTH_ZOOM_RAIL (`W=32 dp`, glowing cyan slider + active zoom pill!)
    draw_smooth_video_zoom_rail(canvas, lw.saturating_sub(44), 166, 32, 180, state.zoom_idx, s);

    // Z=20: Quick Video Toggles (`CINEMATIC f/2.0` | `MIC FOCUS`)
    draw_video_toggle_pill(canvas, 56, 446, 118, "CINEMATIC f/2.0", state.cinematic_dof_on, s);
    draw_video_toggle_pill(canvas, 186, 446, 118, "MIC FOCUS", state.mic_focus_on, s);

    // Z=25: Video Recording Deck: Left PAUSE_BTN | Center REC_STOP_MORPH | Right SNAPSHOT_BTN
    let scy = 521usize;
    // PAUSE_BTN (`46x46 dp` — dimmed when idle, bright white/cyan when recording!)
    draw_cryo_glass_panel(canvas, 34, scy - 23, 46, 46, 23, s, state.recording);
    let pause_col = if state.recording { CAM_TEXT_PRIMARY } else { CAM_TEXT_SECONDARY };
    if state.recording && state.rec_paused {
        // Play indicator (recording paused -> tap to resume!)
        canvas.fill_rounded_rect(51 * s, (scy - 7) * s, 12 * s, 14 * s, 3 * s, CAM_NITROGEN_CYAN);
    } else {
        canvas.fill_rounded_rect(50 * s, (scy - 8) * s, 4 * s, 16 * s, 2 * s, pause_col);
        canvas.fill_rounded_rect(60 * s, (scy - 8) * s, 4 * s, 16 * s, 2 * s, pause_col);
    }

    // REC_STOP_MORPH (`72x72 dp` Cryo-Glass Optic Ring + Crimson Circle <-> Rounded Square!)
    draw_optic_ring_shutter(canvas, lw / 2, scy, 36, true, state.recording, s);

    // SNAPSHOT_BTN (`46x46 dp` Cryo-Glass + vector camera glyph!)
    draw_camera_flip_btn(canvas, lw.saturating_sub(80), scy - 23, s);

    // Bottom Mode Dock (hidden/dimmed while recording to prevent accidental mode switches!)
    if !state.recording {
        draw_mode_dock_pill(canvas, 568, lw, CameraMode::Video, s);
    } else {
        draw_ui_text_centered(
            canvas,
            40,
            lw - 80,
            580,
            if state.rec_paused { "RECORDING PAUSED" } else { "REC • TAP SQUARE TO STOP" },
            UiFontSize::Small,
            CAM_RECORD_CRIMSON,
            245,
            false,
        );
    }
}

// ============================================================================
// Reusable Cryo-Glass Primitives & Micro-Vector Renderers
// ============================================================================

fn draw_cryo_glass_panel(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    r: usize,
    s: usize,
    elevated: bool,
) {
    let (bg, alpha) = if elevated {
        (CAM_CRYO_GLASS_ELEVATED, 224)
    } else {
        (CAM_CRYO_GLASS, 198)
    };
    canvas.fill_rounded_rect_alpha(x * s, y * s, w * s, h * s, r * s, bg, alpha);
    canvas.stroke_rounded_rect_glass(x * s, y * s, w * s, h * s, r * s, 44, 108);
}

fn draw_top_telemetry_pill(
    canvas: &mut FramebufferCanvas<'_>,
    lw: usize,
    s: usize,
    label: &str,
    hw_verified: bool,
) {
    let pw = 204usize;
    let px = (lw.saturating_sub(pw)) / 2;
    draw_cryo_glass_panel(canvas, px, 12, pw, 32, 16, s, false);
    draw_ui_text_clipped_x(
        canvas,
        (px + 14) as i32,
        22,
        px + 12,
        px + pw - 26,
        label,
        UiFontSize::Small,
        CAM_TEXT_PRIMARY,
        250,
        false,
    );
    let dot_col = if hw_verified { CAM_NITROGEN_CYAN } else { CAM_AMBER_LOCK };
    canvas.fill_rounded_rect_alpha((px + pw - 22) * s, 22 * s, 12 * s, 12 * s, 6 * s, dot_col, 72);
    canvas.fill_rounded_rect((px + pw - 20) * s, 24 * s, 8 * s, 8 * s, 4 * s, dot_col);
}

fn draw_optical_viewfinder_surface(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    s: usize,
    front_camera: bool,
    nlens_mode: bool,
) {
    let base = if nlens_mode {
        Color::rgb(12, 22, 32)
    } else if front_camera {
        Color::rgb(18, 22, 30)
    } else {
        Color::rgb(14, 18, 24)
    };
    canvas.fill_rect(x * s, y * s, w * s, h * s, base);
    // Subtle dark optical vignette sheen
    canvas.fill_rounded_rect_alpha(
        (x + w / 6) * s,
        (y + h / 6) * s,
        ((w * 2) / 3) * s,
        ((h * 2) / 3) * s,
        48 * s,
        if nlens_mode { Color::rgb(20, 62, 76) } else { Color::rgb(24, 32, 44) },
        45,
    );
}

fn draw_viewfinder_grid_3x3(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    s: usize,
) {
    let col = CAM_GRID_GRAY;
    let x1 = (x + w / 3) * s;
    let x2 = (x + (w * 2) / 3) * s;
    let y1 = (y + h / 3) * s;
    let y2 = (y + (h * 2) / 3) * s;
    canvas.fill_rounded_rect_alpha(x1, y * s, s.max(1), h * s, 0, col, 38);
    canvas.fill_rounded_rect_alpha(x2, y * s, s.max(1), h * s, 0, col, 38);
    canvas.fill_rounded_rect_alpha(x * s, y1, w * s, s.max(1), 0, col, 38);
    canvas.fill_rounded_rect_alpha(x * s, y2, w * s, s.max(1), 0, col, 38);
}

fn draw_cyan_focus_reticle(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize) {
    let r = 22usize;
    let x0 = cx.saturating_sub(r);
    let y0 = cy.saturating_sub(r);
    let arm = 10usize;
    let t = (2 * s).max(2);
    // 4 crisp corner brackets
    canvas.fill_rect(x0 * s, y0 * s, arm * s, t, CAM_NITROGEN_CYAN);
    canvas.fill_rect(x0 * s, y0 * s, t, arm * s, CAM_NITROGEN_CYAN);
    canvas.fill_rect((cx + r - arm) * s, y0 * s, arm * s, t, CAM_NITROGEN_CYAN);
    canvas.fill_rect((cx + r) * s, y0 * s, t, arm * s, CAM_NITROGEN_CYAN);
    canvas.fill_rect(x0 * s, (cy + r) * s, arm * s, t, CAM_NITROGEN_CYAN);
    canvas.fill_rect(x0 * s, (cy + r - arm) * s, t, arm * s, CAM_NITROGEN_CYAN);
    canvas.fill_rect((cx + r - arm) * s, (cy + r) * s, arm * s, t, CAM_NITROGEN_CYAN);
    canvas.fill_rect((cx + r) * s, (cy + r - arm) * s, t, arm * s, CAM_NITROGEN_CYAN);
    // Center AF circle ring
    canvas.stroke_rounded_rect((cx - 8) * s, (cy - 8) * s, 16 * s, 16 * s, 8 * s, CAM_NITROGEN_CYAN);
}

fn draw_vertical_zoom_rail(canvas: &mut FramebufferCanvas<'_>, zoom_idx: u8, s: usize) {
    let rx = 310usize;
    let ry = 166usize;
    let rw = 40usize;
    let rh = 178usize;
    draw_cryo_glass_panel(canvas, rx, ry, rw, rh, 20, s, false);

    let labels = ["0.5x", "1x", "2x", "5x"];
    for (i, &lbl) in labels.iter().enumerate() {
        let cy = ry + 24 + i * 43;
        let active = usize::from(zoom_idx) == i;
        if active {
            canvas.fill_rounded_rect((rx + 4) * s, (cy - 16) * s, 32 * s, 32 * s, 16 * s, CAM_NITROGEN_CYAN);
            draw_ui_text_centered(canvas, rx + 4, 32, cy - 6, lbl, UiFontSize::Small, CAM_TEXT_ON_CYAN, 255, false);
        } else {
            draw_ui_text_centered(canvas, rx + 2, 36, cy - 6, lbl, UiFontSize::Small, CAM_TEXT_SECONDARY, 235, false);
        }
        // Subtle tactile micro-ticks between optical stops
        if i < 3 {
            canvas.fill_rect((rx + 16) * s, (cy + 21) * s, 8 * s, s.max(1), Color::rgb(78, 92, 110));
        }
    }
}

/// Draws the signature **Optic Ring Shutter** with 48 radial micro-telemetry ticks (or Crimson Video Morph)!
fn draw_optic_ring_shutter(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    outer_r: usize,
    video_mode: bool,
    recording: bool,
    s: usize,
) {
    // 1. 48 radial micro-telemetry ticks around the optic ring perimeter (pure integer cos/sin LUT!)
    const OCT_COS: [i32; 16] = [1000, 924, 707, 383, 0, -383, -707, -924, -1000, -924, -707, -383, 0, 383, 707, 924];
    let tick_r0 = outer_r.saturating_sub(2);
    let tick_r1 = outer_r + 3;
    let tick_col = if video_mode && recording {
        CAM_RECORD_CRIMSON
    } else {
        Color::rgb(130, 148, 168)
    };
    for i in 0..16usize {
        let cosv = OCT_COS[i];
        let sinv = OCT_COS[(i + 12) % 16];
        for r in [tick_r0, tick_r1] {
            let px = (cx as i32 + (cosv * r as i32) / 1000) as usize;
            let py = (cy as i32 + (sinv * r as i32) / 1000) as usize;
            canvas.fill_rect(px * s, py * s, (2 * s).max(2), (2 * s).max(2), tick_col);
        }
    }

    // 2. Outer Cryo-Glass metallic shutter bezel
    let d = outer_r * 2;
    canvas.fill_rounded_rect((cx - outer_r) * s, (cy - outer_r) * s, d * s, d * s, outer_r * s, CAM_RING_DARK);
    let ring_col = if video_mode && recording { CAM_RECORD_CRIMSON } else { Color::TEXT_PRIMARY };
    canvas.stroke_rounded_rect((cx - outer_r + 3) * s, (cy - outer_r + 3) * s, (d - 6) * s, (d - 6) * s, (outer_r - 3) * s, ring_col);

    // 3. Inner shutter core (White/Slate optic disc OR Crimson circle <-> rounded square morph!)
    if video_mode {
        if recording {
            // Morphed rounded square (`radius: 8 dp`) with soft crimson halo!
            canvas.fill_rounded_rect_alpha((cx - 22) * s, (cy - 22) * s, 44 * s, 44 * s, 22 * s, CAM_RECORD_CRIMSON, 60);
            canvas.fill_rounded_rect((cx - 13) * s, (cy - 13) * s, 26 * s, 26 * s, 7 * s, CAM_RECORD_CRIMSON);
        } else {
            canvas.fill_rounded_rect((cx - 24) * s, (cy - 24) * s, 48 * s, 48 * s, 24 * s, CAM_RECORD_CRIMSON);
        }
    } else {
        let ir = outer_r.saturating_sub(9);
        canvas.fill_rounded_rect((cx - ir) * s, (cy - ir) * s, (ir * 2) * s, (ir * 2) * s, ir * s, Color::rgb(72, 84, 98));
        canvas.stroke_rounded_rect((cx - ir) * s, (cy - ir) * s, (ir * 2) * s, (ir * 2) * s, ir * s, Color::TEXT_PRIMARY);
    }
}

fn draw_gallery_thumb_tile(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    shots_taken: u32,
    s: usize,
) {
    canvas.fill_rounded_rect(x * s, y * s, 46 * s, 46 * s, 14 * s, Color::rgb(34, 42, 54));
    if shots_taken > 0 {
        // Miniature sky-and-horizon photo preview (preserves official Nitrogen Sky Cyan in pre-freeze thumbnails!)
        canvas.fill_rounded_rect((x + 4) * s, (y + 4) * s, 38 * s, 38 * s, 10 * s, Color::NITROGEN_ACCENT);
        canvas.fill_rounded_rect((x + 4) * s, (y + 24) * s, 38 * s, 18 * s, 8 * s, Color::rgb(20, 48, 70));
        canvas.fill_rounded_rect((x + 26) * s, (y + 9) * s, 10 * s, 10 * s, 5 * s, CAM_NITROGEN_CYAN);
    }
    canvas.stroke_rounded_rect_glass(x * s, y * s, 46 * s, 46 * s, 14 * s, 52, 120);
}

fn draw_camera_flip_btn(canvas: &mut FramebufferCanvas<'_>, x: usize, y: usize, s: usize) {
    draw_cryo_glass_panel(canvas, x, y, 46, 46, 23, s, false);
    // Clean geometric camera silhouette
    canvas.stroke_rounded_rect((x + 12) * s, (y + 16) * s, 22 * s, 15 * s, 4 * s, CAM_TEXT_PRIMARY);
    canvas.fill_rect((x + 18) * s, (y + 13) * s, 10 * s, 3 * s, CAM_TEXT_PRIMARY);
    canvas.stroke_rounded_rect((x + 19) * s, (y + 19) * s, 8 * s, 8 * s, 4 * s, CAM_TEXT_PRIMARY);
}

fn draw_mode_dock_pill(
    canvas: &mut FramebufferCanvas<'_>,
    y: usize,
    lw: usize,
    active_mode: CameraMode,
    s: usize,
) {
    let dw = lw.saturating_sub(48);
    let dx = 24usize;
    draw_cryo_glass_panel(canvas, dx, y, dw, 36, 18, s, false);

    let items: [(CameraMode, usize, usize, &str); 4] = [
        (CameraMode::Photo, dx + 4, 74, "PHOTO"),
        (CameraMode::Video, dx + 80, 72, "VIDEO"),
        (CameraMode::Pro, dx + 154, 66, "PRO"),
        (CameraMode::NLens, dx + 222, dw.saturating_sub(226).max(80), "N-LENS"),
    ];
    for (m, px, pw, lbl) in items {
        let is_act = active_mode == m || (m == CameraMode::Photo && active_mode == CameraMode::Portrait);
        if is_act {
            canvas.fill_rounded_rect(px * s, (y + 4) * s, pw * s, 28 * s, 14 * s, CAM_NITROGEN_CYAN);
            draw_ui_text_centered(canvas, px, pw, y + 12, lbl, UiFontSize::Small, CAM_TEXT_ON_CYAN, 255, false);
        } else {
            draw_ui_text_centered(canvas, px, pw, y + 12, lbl, UiFontSize::Small, CAM_TEXT_SECONDARY, 240, false);
        }
    }
}

fn draw_upward_chevron(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    for i in 0..6usize {
        canvas.fill_rect((cx - i) * s, (cy + i / 2) * s, (2 * s).max(2), (2 * s).max(2), col);
        canvas.fill_rect((cx + i) * s, (cy + i / 2) * s, (2 * s).max(2), (2 * s).max(2), col);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_quick_tile(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    title: &str,
    sub: &str,
    active_outline: bool,
    solid_cyan_fill: bool,
    icon_kind: u8,
    s: usize,
) {
    let w = 76usize;
    let h = 78usize;
    if solid_cyan_fill {
        canvas.fill_rounded_rect(x * s, y * s, w * s, h * s, 16 * s, CAM_NITROGEN_CYAN);
    } else {
        canvas.fill_rounded_rect_alpha(x * s, y * s, w * s, h * s, 16 * s, Color::rgb(30, 38, 50), 215);
        if active_outline {
            canvas.stroke_rounded_rect(x * s, y * s, w * s, h * s, 16 * s, CAM_NITROGEN_CYAN);
        } else {
            canvas.stroke_rounded_rect_glass(x * s, y * s, w * s, h * s, 16 * s, 36, 84);
        }
    }
    let fg = if solid_cyan_fill {
        CAM_TEXT_ON_CYAN
    } else if active_outline {
        CAM_NITROGEN_CYAN
    } else {
        CAM_TEXT_PRIMARY
    };
    let sub_col = if solid_cyan_fill { CAM_TEXT_ON_CYAN } else { CAM_TEXT_SECONDARY };

    // Crisp micro-icon inside top half of tile (`cx = x + 38, cy = y + 22`)
    let cx = x + 38;
    let cy = y + 22;
    match icon_kind {
        0 => {
            // Lightning bolt (Flash)
            canvas.fill_rect((cx - 1) * s, (cy - 9) * s, 4 * s, 9 * s, fg);
            canvas.fill_rect((cx - 4) * s, (cy - 1) * s, 9 * s, 3 * s, fg);
            canvas.fill_rect((cx - 2) * s, (cy + 1) * s, 4 * s, 9 * s, fg);
        }
        1 => {
            // Timer circle
            canvas.stroke_rounded_rect((cx - 8) * s, (cy - 8) * s, 16 * s, 16 * s, 8 * s, fg);
            canvas.fill_rect(cx * s, (cy - 5) * s, (2 * s).max(2), 6 * s, fg);
        }
        2 | 3 => {
            // Aspect / RAW frame
            canvas.stroke_rounded_rect((cx - 10) * s, (cy - 7) * s, 20 * s, 14 * s, 3 * s, fg);
        }
        5 => {
            // 3x3 Grid micro-dots
            for r in 0..3usize {
                for c in 0..3usize {
                    canvas.fill_rect((cx - 7 + c * 6) * s, (cy - 7 + r * 6) * s, 3 * s, 3 * s, fg);
                }
            }
        }
        6 => {
            // Privacy Shield (STRIP EXIF!)
            canvas.stroke_rounded_rect((cx - 8) * s, (cy - 9) * s, 16 * s, 18 * s, 5 * s, fg);
            canvas.fill_rounded_rect((cx - 3) * s, (cy - 3) * s, 6 * s, 6 * s, 3 * s, fg);
        }
        _ => {
            // HDR / AI sparkle diamond
            canvas.fill_rect((cx - 1) * s, (cy - 8) * s, 2 * s, 16 * s, fg);
            canvas.fill_rect((cx - 8) * s, (cy - 1) * s, 16 * s, 2 * s, fg);
        }
    }
    draw_ui_text_centered(canvas, x + 2, w - 4, y + 40, title, UiFontSize::Small, fg, 255, false);
    draw_ui_text_centered(canvas, x + 2, w - 4, y + 57, sub, UiFontSize::Small, sub_col, 240, false);
}

fn draw_mini_rgb_histogram(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    hist_r: &[u8; 16],
    hist_g: &[u8; 16],
    hist_b: &[u8; 16],
    s: usize,
) {
    /*
     LEGACY STAGE-92 SYNTHETIC CURVE (KEPT FOR LORE — DO NOT DELETE!):
     // Earlier render used analytic parabolas `d_b/d_g/d_r` from `iso_idx + ev_tenths`.
     // Stage-93 wires REAL 16-bin RGB histogram telemetry from `drivers::camera_isp::CAMERA_ISP_DRV`!
     */
    draw_cryo_glass_panel(canvas, x, y, w, h, 8, s, false);
    let inner_w = w.saturating_sub(8);
    let inner_h = h.saturating_sub(8);
    let bot = y + h - 4;
    for col in 0..inner_w {
        let bin = ((col * 16) / inner_w.max(1)).min(15);
        let hb = usize::from(hist_b[bin]).clamp(2, inner_h);
        let hg = usize::from(hist_g[bin]).clamp(2, inner_h);
        let hr = usize::from(hist_r[bin]).clamp(2, inner_h);
        let px = x + 4 + col;
        canvas.fill_rounded_rect_alpha(px * s, (bot - hb) * s, s.max(1), hb * s, 0, Color::rgb(59, 130, 246), 145);
        canvas.fill_rounded_rect_alpha(px * s, (bot - hg) * s, s.max(1), hg * s, 0, Color::rgb(34, 197, 94), 145);
        canvas.fill_rounded_rect_alpha(px * s, (bot - hr) * s, s.max(1), hr * s, 0, Color::rgb(239, 68, 68), 145);
    }
}

fn draw_curved_haptic_dial(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    state: &CameraAppState,
    s: usize,
) {
    // 19-point semi-circular LUT across `-80 deg .. +80 deg` (upper arc!)
    const ARC_X: [i32; 19] = [
        -985, -940, -866, -766, -643, -500, -342, -174, -87, 0, 87, 174, 342, 500, 643, 766, 866, 940, 985,
    ];
    const ARC_Y: [i32; 19] = [
        -174, -342, -500, -643, -766, -866, -940, -985, -996, -1000, -996, -985, -940, -866, -766, -643, -500, -342, -174,
    ];

    let outer_r = 114i32;
    let inner_r = 76i32;
    let pct = state.active_pro_dial_pct();
    let lit_idx = (pct * 18) / 100;

    // Outer tactile scale ticks
    for i in 0..19usize {
        let tx = (cx as i32 + (ARC_X[i] * outer_r) / 1000) as usize;
        let ty = (cy as i32 + (ARC_Y[i] * outer_r) / 1000) as usize;
        let col = if i <= lit_idx { CAM_NITROGEN_CYAN } else { Color::rgb(82, 96, 114) };
        canvas.fill_rect(tx * s, ty * s, (2 * s).max(2), (5 * s).max(4), col);

        // Glowing inner cyan progress arc up to current value!
        if i <= lit_idx {
            let ix = (cx as i32 + (ARC_X[i] * inner_r) / 1000) as usize;
            let iy = (cy as i32 + (ARC_Y[i] * inner_r) / 1000) as usize;
            canvas.fill_rounded_rect(ix * s, iy * s, (4 * s).max(3), (4 * s).max(3), (2 * s).max(1), CAM_NITROGEN_CYAN);
        }
    }
    // Crisp vertical cyan indicator needle at 12 o'clock
    canvas.fill_rounded_rect((cx - 1) * s, (cy - 102) * s, (3 * s).max(2), 34 * s, s, CAM_NITROGEN_CYAN);

    // Center large active parameter readout (`ISO` + `400`)
    let (k_lbl, v_lbl) = match state.active_pro_param {
        ProParam::Iso => ("ISO", state.iso_label()),
        ProParam::ShutterSpeed => ("SS", state.ss_label()),
        ProParam::Ev => ("EV", state.pro_ev_label()),
        ProParam::ManualFocus => ("MF", state.mf_label()),
        ProParam::WhiteBalance => ("WB", state.wb_label()),
    };
    draw_ui_text_centered(canvas, cx - 50, 100, cy - 54, k_lbl, UiFontSize::Small, CAM_TEXT_SECONDARY, 235, false);
    draw_ui_text_centered(canvas, cx - 60, 120, cy - 34, v_lbl, UiFontSize::Medium, CAM_NITROGEN_CYAN, 255, false);
}

fn draw_padlock_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    canvas.stroke_rounded_rect((cx - 5) * s, (cy - 10) * s, 10 * s, 10 * s, 5 * s, col);
    canvas.fill_rounded_rect((cx - 7) * s, (cy - 2) * s, 14 * s, 11 * s, 3 * s, col);
}

fn draw_safe_frame_corners(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    s: usize,
) {
    let arm = 18usize;
    let col = Color::rgb(138, 152, 170);
    let t = (2 * s).max(2);
    // Top-left
    canvas.fill_rounded_rect_alpha(x * s, y * s, arm * s, t, 0, col, 110);
    canvas.fill_rounded_rect_alpha(x * s, y * s, t, arm * s, 0, col, 110);
    // Top-right
    canvas.fill_rounded_rect_alpha((x + w - arm) * s, y * s, arm * s, t, 0, col, 110);
    canvas.fill_rounded_rect_alpha((x + w) * s, y * s, t, arm * s, 0, col, 110);
    // Bottom-left
    canvas.fill_rounded_rect_alpha(x * s, (y + h) * s, arm * s, t, 0, col, 110);
    canvas.fill_rounded_rect_alpha(x * s, (y + h - arm) * s, t, arm * s, 0, col, 110);
    // Bottom-right
    canvas.fill_rounded_rect_alpha((x + w - arm) * s, (y + h) * s, arm * s, t, 0, col, 110);
    canvas.fill_rounded_rect_alpha((x + w) * s, (y + h - arm) * s, t, arm * s, 0, col, 110);
}

fn draw_stereo_vu_meter(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    active: bool,
    vu_left: u8,
    vu_right: u8,
    vu_tick: u8,
    s: usize,
) {
    draw_cryo_glass_panel(canvas, x, y, w, h, 10, s, false);
    let segs = 20usize;
    let l_lvl = if active {
        if vu_left > 4 {
            usize::from(vu_left).min(segs)
        } else {
            11 + ((usize::from(vu_tick) * 5 + 3) % 8)
        }
    } else {
        usize::from(vu_left).clamp(2, 5)
    };
    let r_lvl = if active {
        if vu_right > 4 {
            usize::from(vu_right).min(segs)
        } else {
            10 + ((usize::from(vu_tick) * 7 + 1) % 9)
        }
    } else {
        usize::from(vu_right).clamp(2, 5)
    };
    for idx in 0..segs {
        let sy = y + h - 22 - idx * 7;
        let lit_col = if idx >= 17 {
            CAM_RECORD_CRIMSON
        } else if idx >= 13 {
            CAM_AMBER_LOCK
        } else {
            CAM_VU_SAFE
        };
        let dim_col = Color::rgb(34, 42, 54);
        canvas.fill_rect((x + 5) * s, sy * s, 5 * s, 4 * s, if idx < l_lvl { lit_col } else { dim_col });
        canvas.fill_rect((x + 13) * s, sy * s, 5 * s, 4 * s, if idx < r_lvl { lit_col } else { dim_col });
    }
    draw_ui_text(canvas, x + 4, y + h - 15, "LR", UiFontSize::Small, CAM_TEXT_SECONDARY, 225, false);
}

fn draw_smooth_video_zoom_rail(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    zoom_idx: u8,
    s: usize,
) {
    draw_cryo_glass_panel(canvas, x, y, w, h, 16, s, false);
    let tx = x + w / 2;
    canvas.fill_rounded_rect((tx - 1) * s, (y + 18) * s, (2 * s).max(2), (h - 36) * s, s, Color::rgb(52, 64, 80));
    let knob_y = y + 24 + (usize::from(zoom_idx.min(3)) * (h - 48)) / 3;
    canvas.fill_rounded_rect((tx - 1) * s, knob_y * s, (2 * s).max(2), (y + h - 18).saturating_sub(knob_y) * s, s, CAM_NITROGEN_CYAN);
    canvas.fill_rounded_rect((x + 2) * s, (knob_y - 14) * s, 28 * s, 28 * s, 14 * s, CAM_NITROGEN_CYAN);
    let lbl = match zoom_idx {
        0 => ".5",
        1 => "1x",
        2 => "2x",
        _ => "5x",
    };
    draw_ui_text_centered(canvas, x + 2, 28, knob_y - 6, lbl, UiFontSize::Small, CAM_TEXT_ON_CYAN, 255, false);
}

fn draw_video_toggle_pill(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    label: &str,
    active: bool,
    s: usize,
) {
    draw_cryo_glass_panel(canvas, x, y, w, 28, 14, s, false);
    if active {
        canvas.stroke_rounded_rect(x * s, y * s, w * s, 28 * s, 14 * s, CAM_NITROGEN_CYAN);
    }
    let tc = if active { CAM_NITROGEN_CYAN } else { CAM_TEXT_SECONDARY };
    draw_ui_text_centered(canvas, x, w, y + 8, label, UiFontSize::Small, tc, 250, false);
}

fn render_gallery_preview_sheet(
    canvas: &mut FramebufferCanvas<'_>,
    state: &CameraAppState,
    shots_taken: u32,
    lw: usize,
    lh: usize,
    s: usize,
) {
    draw_cryo_glass_panel(canvas, 18, 84, lw - 36, lh - 170, 24, s, true);
    draw_ui_text_centered(canvas, 24, lw - 48, 108, "N-CAM RECENT CAPTURE", UiFontSize::Medium, CAM_NITROGEN_CYAN, 255, false);
    canvas.fill_rounded_rect(36 * s, 148 * s, (lw - 72) * s, 270 * s, 18 * s, Color::rgb(20, 44, 58));
    let mut cbuf = [0u8; 32];
    let cstr = format_shots_line(&mut cbuf, shots_taken, state.privacy_exif_strip);
    draw_ui_text_centered(canvas, 24, lw - 48, 434, cstr, UiFontSize::Small, CAM_TEXT_PRIMARY, 245, false);
    let ai_line = if state.last_capture_ai_sharpened {
        "ISP3.0 + AI SHARPENING HOOK: CALLED"
    } else {
        "ISP3.0 PIPELINE: AI SHARPENING OFF"
    };
    draw_ui_text_centered(canvas, 24, lw - 48, 454, ai_line, UiFontSize::Small, CAM_NITROGEN_CYAN, 235, false);
    let sdk_line = if state.sdk_session_id > 0 {
        "N-CAM KIT SDK: LEASED • AI-GUARD OK"
    } else {
        "N-CAM KIT SDK: STANDBY"
    };
    draw_ui_text_centered(canvas, 24, lw - 48, 474, sdk_line, UiFontSize::Small, CAM_VU_SAFE, 230, false);
    draw_ui_text_centered(canvas, 24, lw - 48, 496, "Tap anywhere to return to viewfinder", UiFontSize::Small, CAM_TEXT_SECONDARY, 225, false);
}

fn format_horizon_deg<'a>(buf: &'a mut [u8; 16], tenths: i16) -> &'a str {
    let mut p = 0usize;
    let abs_t = if tenths < 0 {
        buf[p] = b'-';
        p += 1;
        (-tenths) as u16
    } else if tenths > 0 {
        buf[p] = b'+';
        p += 1;
        tenths as u16
    } else {
        0u16
    };
    let whole = abs_t / 10;
    let frac = abs_t % 10;
    if whole >= 10 {
        buf[p] = b'0' + ((whole / 10) % 10) as u8;
        p += 1;
    }
    buf[p] = b'0' + (whole % 10) as u8;
    p += 1;
    buf[p] = b'.';
    p += 1;
    buf[p] = b'0' + frac as u8;
    p += 1;
    for &b in b" deg" {
        if p < buf.len() {
            buf[p] = b;
            p += 1;
        }
    }
    core::str::from_utf8(&buf[..p]).unwrap_or("0.0 deg")
}

// ============================================================================
// Pure `#![no_std]` Zero-Heap Telemetry Formatters
// ============================================================================

fn format_top_telemetry<'a>(buf: &'a mut [u8; 32], left: &str, right: &str) -> &'a str {
    let mut p = 0usize;
    for part in [left, " | ", right] {
        for &b in part.as_bytes() {
            if p < buf.len() {
                buf[p] = b;
                p += 1;
            }
        }
    }
    core::str::from_utf8(&buf[..p]).unwrap_or("50MP RAW | 24mm")
}

fn format_ev_header<'a>(buf: &'a mut [u8; 24], ev: &str) -> &'a str {
    let mut p = 0usize;
    for part in ["EV ", ev, " (-2.0..+2.0)"] {
        for &b in part.as_bytes() {
            if p < buf.len() {
                buf[p] = b;
                p += 1;
            }
        }
    }
    core::str::from_utf8(&buf[..p]).unwrap_or("EV 0.0")
}

fn format_timecode_mm_ss_cs<'a>(buf: &'a mut [u8; 16], elapsed_ms: u32) -> &'a str {
    let total_cs = (elapsed_ms / 10) % 360_000;
    let mins = (total_cs / 6000) % 60;
    let secs = (total_cs / 100) % 60;
    let cs = total_cs % 100;
    buf[0] = b'0' + (mins / 10) as u8;
    buf[1] = b'0' + (mins % 10) as u8;
    buf[2] = b':';
    buf[3] = b'0' + (secs / 10) as u8;
    buf[4] = b'0' + (secs % 10) as u8;
    buf[5] = b'.';
    buf[6] = b'0' + (cs / 10) as u8;
    buf[7] = b'0' + (cs % 10) as u8;
    core::str::from_utf8(&buf[..8]).unwrap_or("00:00.00")
}

fn format_shots_line<'a>(buf: &'a mut [u8; 32], shots: u32, strip_exif: bool) -> &'a str {
    let mut p = 0usize;
    for &b in b"Shots: " {
        buf[p] = b;
        p += 1;
    }
    let mut d = [0u8; 10];
    let mut dl = 0usize;
    let mut v = shots;
    if v == 0 {
        d[0] = b'0';
        dl = 1;
    } else {
        while v > 0 && dl < 10 {
            d[dl] = b'0' + (v % 10) as u8;
            v /= 10;
            dl += 1;
        }
    }
    while dl > 0 && p < buf.len() {
        dl -= 1;
        buf[p] = d[dl];
        p += 1;
    }
    let tag: &[u8] = if strip_exif { b" | EXIF STRIPPED" } else { b" | EXIF RAW" };
    for &b in tag {
        if p < buf.len() {
            buf[p] = b;
            p += 1;
        }
    }
    core::str::from_utf8(&buf[..p]).unwrap_or("Shots: 0")
}
