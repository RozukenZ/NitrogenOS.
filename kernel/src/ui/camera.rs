//! Stage-45 Modern iOS 27 Beta OLED Liquid Glass Camera App (`ActiveApp::Camera`)!
//! Matches the user's 2 uploaded reference screenshots natively at Full HD `1080x1920` (`@3x` DPI):
//! - View 1: Pure OLED Jet-Black Camera with top compact control strip (`-0.3 EV`, `HEIF 48`, Flash,
//!   Live, Night), crisp 3x3 Rule-of-Thirds Grid viewfinder (+ tap-to-focus yellow AF reticle & optional
//!   Horizon Level), `.5 / 1x / 2 / 3` optical zoom pills, iconic white iOS Shutter button, `::::`
//!   Controls Drawer trigger, circular Gallery Preview, `[ VIDEO | PHOTO | PORTRAIT ]` glass mode pill,
//!   and circular Flip Camera button!
//! - View 2: Floating Dark Frosted Liquid Glass **12-Control Drawer** (`FLASH`, `DEPTH`, `LIVE`,
//!   `TIMER`, `EXPOSURE`, `STYLES`, `FILTER`, `ASPECT`, `NIGHT MODE`, `GRID`, `LEVEL`, `FORMAT`)!

use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::{draw_ui_text_centered, UiFontSize, APP_CAM, HOME_PILL};

/// Iconic Apple iOS Camera Gold-Yellow active highlight (`#FFD60A`).
pub const CAM_YELLOW: Color = Color::rgb(255, 214, 10);
const CAM_PURE_BLACK: Color = Color::rgb(0, 0, 0);
const CAM_PILL_DARK: Color = Color::rgb(26, 26, 30);
const CAM_CIRCLE_DARK: Color = Color::rgb(34, 34, 38);
const CAM_DRAWER_BG: Color = Color::rgb(24, 24, 28);
const CAM_GRID_GRAY: Color = Color::rgb(78, 80, 86);
const CAM_SUBTLE: Color = Color::rgb(168, 170, 178);
const CAM_RECORD_RED: Color = Color::rgb(255, 59, 48);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CameraMode {
    Video = 0,
    Photo = 1,
    Portrait = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CameraFormat {
    Heif48 = 0,
    Raw48 = 1,
    Jpeg12 = 2,
}

impl CameraFormat {
    pub const fn top_label(self) -> &'static str {
        match self {
            Self::Heif48 => "HEIF",
            Self::Raw48 => "RAW",
            Self::Jpeg12 => "JPEG",
        }
    }

    pub const fn mp_label(self) -> &'static str {
        match self {
            Self::Heif48 | Self::Raw48 => "48",
            Self::Jpeg12 => "12",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Heif48 => Self::Raw48,
            Self::Raw48 => Self::Jpeg12,
            Self::Jpeg12 => Self::Heif48,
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

/// Complete zero-heap live state for the Stage-45 iOS 27 Beta Camera App!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraAppState {
    pub mode: CameraMode,
    /// `0 = .5`, `1 = 1x`, `2 = 2`, `3 = 3`
    pub zoom_idx: u8,
    pub controls_drawer_open: bool,
    pub gallery_preview_open: bool,
    /// Exposure value in tenths (`-3` = `-0.3 EV`, matching the reference image!)
    pub ev_tenths: i8,
    pub format: CameraFormat,
    pub aspect: CameraAspect,
    /// `0 = OFF`, `1 = AUTO`, `2 = ON`
    pub flash_mode: u8,
    pub depth_on: bool,
    pub live_photo_on: bool,
    /// `0 = OFF`, `3 = 3s`, `10 = 10s`
    pub timer_sec: u8,
    pub styles_on: bool,
    /// `0 = Original`, `1 = Vivid`, `2 = Noir`
    pub filter_idx: u8,
    pub night_mode_on: bool,
    pub grid_on: bool,
    pub level_on: bool,
    pub front_camera: bool,
    pub recording: bool,
    pub focus_point: Option<(u16, u16)>,
}

impl CameraAppState {
    pub const fn default_state() -> Self {
        Self {
            mode: CameraMode::Photo,
            zoom_idx: 1,
            controls_drawer_open: false,
            gallery_preview_open: false,
            ev_tenths: -3,
            format: CameraFormat::Heif48,
            aspect: CameraAspect::Ratio4x3,
            flash_mode: 0,
            depth_on: false,
            live_photo_on: true,
            timer_sec: 0,
            styles_on: false,
            filter_idx: 0,
            night_mode_on: false,
            grid_on: true,
            level_on: false,
            front_camera: false,
            recording: false,
            focus_point: None,
        }
    }

    pub const fn ev_label(self) -> &'static str {
        match self.ev_tenths {
            -7 => "-0.7",
            -3 => "-0.3",
            0 => "0.0",
            3 => "+0.3",
            _ => "+0.7",
        }
    }

    pub const fn zoom_label(self) -> &'static str {
        match self.zoom_idx {
            0 => "0.5x",
            1 => "1x",
            2 => "2x",
            _ => "3x",
        }
    }

    pub fn cycle_exposure(&mut self) {
        self.ev_tenths = match self.ev_tenths {
            -3 => 0,
            0 => 3,
            3 => 7,
            7 => -7,
            _ => -3,
        };
    }

    pub fn cycle_timer(&mut self) {
        self.timer_sec = match self.timer_sec {
            0 => 3,
            3 => 10,
            _ => 0,
        };
    }
}

/// Interactive actions inside the Stage-45 iOS 27 Beta Camera App!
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

/// Hit-tests all interactive controls on the Stage-45 iOS 27 Beta Camera screen (logical `360x640 dp`).
pub fn hit_test_camera(state: &CameraAppState, x: u16, y: u16) -> Option<CameraAction> {
    let lx = usize::from(x);
    let ly = usize::from(y);

    if state.gallery_preview_open {
        return Some(CameraAction::ToggleGalleryPreview);
    }

    // 1. When the 12-control Liquid Glass Drawer is open (`y = 194..584 dp`, Gambar 2!):
    if state.controls_drawer_open {
        if ly < 194 || ly > 588 || lx < 18 || lx > 342 {
            return Some(CameraAction::ToggleDrawer);
        }
        // Top grab handle dismisses drawer cleanly
        if ly <= 216 {
            return Some(CameraAction::ToggleDrawer);
        }
        let col = if (28..126).contains(&lx) {
            Some(0usize)
        } else if (132..228).contains(&lx) {
            Some(1usize)
        } else if (234..332).contains(&lx) {
            Some(2usize)
        } else {
            None
        };
        let row = if (218..304).contains(&ly) {
            Some(0usize)
        } else if (308..394).contains(&ly) {
            Some(1usize)
        } else if (398..484).contains(&ly) {
            Some(2usize)
        } else if (488..576).contains(&ly) {
            Some(3usize)
        } else {
            None
        };
        if let (Some(r), Some(c)) = (row, col) {
            return Some(match (r, c) {
                (0, 0) => CameraAction::CycleFlash,
                (0, 1) => CameraAction::ToggleDepth,
                (0, 2) => CameraAction::ToggleLivePhoto,
                (1, 0) => CameraAction::CycleTimer,
                (1, 1) => CameraAction::CycleExposure,
                (1, 2) => CameraAction::ToggleStyles,
                (2, 0) => CameraAction::CycleFilter,
                (2, 1) => CameraAction::CycleAspect,
                (2, 2) => CameraAction::ToggleNightMode,
                (3, 0) => CameraAction::ToggleGrid,
                (3, 1) => CameraAction::ToggleLevel,
                _ => CameraAction::CycleFormat,
            });
        }
        return Some(CameraAction::ToggleDrawer);
    }

    // 2. Top Compact Control Strip (`y = 36..74 dp`): `-0.3 EV` | `HEIF 48` | Flash | Live | Night
    if (36..74).contains(&ly) {
        if (48..106).contains(&lx) {
            return Some(CameraAction::CycleExposure);
        }
        if (108..168).contains(&lx) {
            return Some(CameraAction::CycleFormat);
        }
        if (172..216).contains(&lx) {
            return Some(CameraAction::CycleFlash);
        }
        if (218..262).contains(&lx) {
            return Some(CameraAction::ToggleLivePhoto);
        }
        if (264..314).contains(&lx) {
            return Some(CameraAction::ToggleNightMode);
        }
    }

    // 3. Zoom Lens Selector Pill Row (`y = 432..470 dp`): `.5`, `1x`, `2`, `3`
    if (432..470).contains(&ly) {
        if (102..140).contains(&lx) {
            return Some(CameraAction::SelectZoom(0));
        }
        if (140..180).contains(&lx) {
            return Some(CameraAction::SelectZoom(1));
        }
        if (180..220).contains(&lx) {
            return Some(CameraAction::SelectZoom(2));
        }
        if (220..260).contains(&lx) {
            return Some(CameraAction::SelectZoom(3));
        }
    }

    // 4. Main Shutter Row (`y = 478..554 dp`): Center Shutter | Right `::::` Controls Drawer!
    if (478..554).contains(&ly) {
        if (140..220).contains(&lx) {
            return Some(CameraAction::ShutterCapture);
        }
        if (284..342).contains(&lx) {
            return Some(CameraAction::ToggleDrawer);
        }
    }

    // 5. Bottom Navigation Row (`y = 556..608 dp`): Gallery | [ VIDEO | PHOTO | PORTRAIT ] | Flip!
    if (556..608).contains(&ly) {
        if (18..70).contains(&lx) {
            return Some(CameraAction::ToggleGalleryPreview);
        }
        if (80..146).contains(&lx) {
            return Some(CameraAction::SelectMode(CameraMode::Video));
        }
        if (146..214).contains(&lx) {
            return Some(CameraAction::SelectMode(CameraMode::Photo));
        }
        if (214..280).contains(&lx) {
            return Some(CameraAction::SelectMode(CameraMode::Portrait));
        }
        if (290..344).contains(&lx) {
            return Some(CameraAction::ToggleFrontCamera);
        }
    }

    // 6. Tap inside Viewfinder (`y = 78..430 dp`) -> Yellow iOS Tap-to-Focus AF square!
    if (78..430).contains(&ly) && (12..348).contains(&lx) {
        return Some(CameraAction::FocusAt(x, y));
    }

    None
}

/// Renders the Stage-45 iOS 27 Beta Camera UI natively at Full HD `1080x1920` (`@3x`) or `360x640`!
pub fn render_camera_app(
    canvas: &mut FramebufferCanvas<'_>,
    cam: &CameraAppState,
    camera_shots: u32,
    brightness_pct: u8,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;

    // 1. Pure OLED Jet-Black Camera Canvas (zero light bleed!)
    canvas.clear(CAM_PURE_BLACK);

    // 2. Top Minimal Dynamic Island with Green Camera Privacy Indicator LED (`y = 10..32 dp`)
    let isl_w = 108usize;
    let isl_x = (lw.saturating_sub(isl_w)) / 2;
    canvas.fill_rounded_rect(isl_x * s, 10 * s, isl_w * s, 22 * s, 11 * s, Color::rgb(12, 12, 14));
    canvas.fill_rounded_rect((isl_x + isl_w - 18) * s, 18 * s, 6 * s, 6 * s, 3 * s, Color::SAFE_EMERALD);

    // 3. Top Compact iOS 27 Beta Control Strip (`y = 42..70 dp`): `-0.3 EV` | `HEIF 48` | Flash | Live | Night
    let ev_col = if cam.ev_tenths != 0 { Color::TEXT_PRIMARY } else { CAM_SUBTLE };
    draw_ui_text_centered(canvas, 50, 54, 42, cam.ev_label(), UiFontSize::Small, ev_col, 245, false);
    draw_ui_text_centered(
        canvas,
        50,
        54,
        56,
        "EV",
        UiFontSize::Small,
        if cam.ev_tenths != 0 { CAM_YELLOW } else { CAM_SUBTLE },
        215,
        false,
    );

    draw_ui_text_centered(
        canvas,
        110,
        56,
        42,
        cam.format.top_label(),
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        245,
        false,
    );
    draw_ui_text_centered(
        canvas,
        110,
        56,
        56,
        cam.format.mp_label(),
        UiFontSize::Small,
        CAM_SUBTLE,
        215,
        false,
    );

    // Flash icon (`cx = 194, cy = 54`)
    let flash_col = if cam.flash_mode == 2 {
        CAM_YELLOW
    } else if cam.flash_mode == 1 {
        Color::TEXT_PRIMARY
    } else {
        CAM_SUBTLE
    };
    draw_icon_flash(canvas, 194 * s, 54 * s, s, flash_col, cam.flash_mode == 0);

    // Live Photo icon (`cx = 240, cy = 54`)
    let live_col = if cam.live_photo_on { CAM_YELLOW } else { CAM_SUBTLE };
    draw_icon_live(canvas, 240 * s, 54 * s, s, live_col, !cam.live_photo_on);

    // Night / Exposure quick icon (`cx = 286, cy = 54`)
    let night_col = if cam.night_mode_on { CAM_YELLOW } else { CAM_SUBTLE };
    draw_icon_night(canvas, 286 * s, 54 * s, s, night_col);

    // 4. Full-Bleed Camera Viewfinder (`y = 78..430 dp`) with 3x3 Rule-of-Thirds Grid!
    let vf_top = 78usize;
    let vf_bot = 430usize;
    let vf_h = vf_bot - vf_top;

    // Subtle dark optical sensor depth gradient + delicate tint when filter/night active
    if cam.filter_idx == 1 {
        canvas.fill_rect_alpha_fast(0, vf_top * s, w, vf_h * s, Color::rgb(16, 12, 26), 90);
    } else if cam.night_mode_on {
        canvas.fill_rect_alpha_fast(0, vf_top * s, w, vf_h * s, Color::rgb(10, 18, 28), 95);
    }

    // Crisp 3x3 Rule-of-Thirds Grid (matching reference image!)
    if cam.grid_on {
        let gx1 = lw / 3;
        let gx2 = (lw * 2) / 3;
        let gy1 = vf_top + vf_h / 3;
        let gy2 = vf_top + (vf_h * 2) / 3;
        let line_t = s.max(1);
        canvas.fill_rect_alpha_fast(gx1 * s, vf_top * s, line_t, (vf_bot + 38 - vf_top) * s, CAM_GRID_GRAY, 130);
        canvas.fill_rect_alpha_fast(gx2 * s, vf_top * s, line_t, (vf_bot + 38 - vf_top) * s, CAM_GRID_GRAY, 130);
        canvas.fill_rect_alpha_fast(0, gy1 * s, w, line_t, CAM_GRID_GRAY, 130);
        canvas.fill_rect_alpha_fast(0, gy2 * s, w, line_t, CAM_GRID_GRAY, 130);
    }

    // Optional Center Horizon Level Line (`LEVEL` toggle from drawer!)
    if cam.level_on {
        let cy = vf_top + vf_h / 2;
        canvas.fill_rect_alpha_fast((lw / 2 - 42) * s, cy * s, 30 * s, s.max(1), CAM_YELLOW, 210);
        canvas.fill_rect_alpha_fast((lw / 2 + 12) * s, cy * s, 30 * s, s.max(1), CAM_YELLOW, 210);
        canvas.fill_rounded_rect((lw / 2 - 4) * s, (cy - 1) * s, 8 * s, 3 * s, s, Color::TEXT_PRIMARY);
    }

    // Active Video Recording badge (`REC`) or Front Lens subtle badge
    if cam.recording {
        canvas.fill_rounded_rect((lw / 2 - 36) * s, (vf_top + 10) * s, 72 * s, 22 * s, 11 * s, CAM_RECORD_RED);
        draw_ui_text_centered(canvas, lw / 2 - 36, 72, vf_top + 15, "REC 00:01", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    } else if cam.front_camera {
        canvas.fill_rounded_rect_alpha((lw / 2 - 42) * s, (vf_top + 10) * s, 84 * s, 20 * s, 10 * s, CAM_PILL_DARK, 195);
        draw_ui_text_centered(canvas, lw / 2 - 42, 84, vf_top + 14, "FRONT CAM", UiFontSize::Small, CAM_YELLOW, 235, false);
    }

    // Live Yellow Tap-to-Focus Autofocus Reticle Square!
    if let Some((fx, fy)) = cam.focus_point {
        let fcx = usize::from(fx).clamp(36, lw.saturating_sub(36));
        let fcy = usize::from(fy).clamp(vf_top + 30, vf_bot.saturating_sub(30));
        let sz = 52usize;
        let x0 = (fcx - sz / 2) * s;
        let y0 = (fcy - sz / 2) * s;
        let t = (s + 1).max(2);
        canvas.fill_rect(x0, y0, sz * s, t, CAM_YELLOW);
        canvas.fill_rect(x0, y0 + (sz * s).saturating_sub(t), sz * s, t, CAM_YELLOW);
        canvas.fill_rect(x0, y0, t, sz * s, CAM_YELLOW);
        canvas.fill_rect(x0 + (sz * s).saturating_sub(t), y0, t, sz * s, CAM_YELLOW);
    }

    // 5. Optical Zoom Selector Pill Row (`y = 434..466 dp`): `.5`, `1x`, `2`, `3`
    let zoom_labels = [".5", "1x", "2", "3"];
    let zoom_xs = [108usize, 146, 186, 224];
    for (i, &lbl) in zoom_labels.iter().enumerate() {
        let active = usize::from(cam.zoom_idx) == i;
        let zx = zoom_xs[i];
        if active {
            canvas.fill_rounded_rect(zx * s, 434 * s, 32 * s, 32 * s, 16 * s, CAM_CIRCLE_DARK);
            canvas.stroke_rounded_rect_glass(zx * s, 434 * s, 32 * s, 32 * s, 16 * s, 35, 60);
        }
        draw_ui_text_centered(
            canvas,
            zx,
            32,
            444,
            lbl,
            UiFontSize::Small,
            if active { CAM_YELLOW } else { Color::TEXT_PRIMARY },
            if active { 255 } else { 225 },
            false,
        );
    }

    // 6. Main Shutter Row (`y = 484..550 dp`): Center Iconic iOS Shutter + Right `::::` Drawer Button!
    let sh_d = 66usize;
    let sh_x = (lw - sh_d) / 2;
    let sh_y = 484usize;
    // Outer thin crisp white ring
    canvas.fill_rounded_rect(sh_x * s, sh_y * s, sh_d * s, sh_d * s, (sh_d / 2) * s, Color::TEXT_PRIMARY);
    canvas.fill_rounded_rect((sh_x + 3) * s, (sh_y + 3) * s, (sh_d - 6) * s, (sh_d - 6) * s, ((sh_d - 6) / 2) * s, CAM_PURE_BLACK);
    if cam.mode == CameraMode::Video {
        if cam.recording {
            // Pulsing red stop square while recording video
            canvas.fill_rounded_rect((sh_x + 20) * s, (sh_y + 20) * s, 26 * s, 26 * s, 6 * s, CAM_RECORD_RED);
        } else {
            canvas.fill_rounded_rect((sh_x + 6) * s, (sh_y + 6) * s, (sh_d - 12) * s, (sh_d - 12) * s, ((sh_d - 12) / 2) * s, CAM_RECORD_RED);
        }
    } else {
        // Pure white iOS shutter disc
        canvas.fill_rounded_rect((sh_x + 6) * s, (sh_y + 6) * s, (sh_d - 12) * s, (sh_d - 12) * s, ((sh_d - 12) / 2) * s, Color::TEXT_PRIMARY);
    }

    // Right circular `::::` 3x3 Controls Drawer trigger (`x = 290, y = 495, d = 44 dp`) — exact iOS 27 Beta!
    let dr_x = 290usize;
    let dr_y = 495usize;
    canvas.fill_rounded_rect(dr_x * s, dr_y * s, 44 * s, 44 * s, 22 * s, CAM_CIRCLE_DARK);
    canvas.stroke_rounded_rect_glass(dr_x * s, dr_y * s, 44 * s, 44 * s, 22 * s, 34, 72);
    let dot_col = if cam.controls_drawer_open { CAM_YELLOW } else { Color::TEXT_PRIMARY };
    for r in 0..3usize {
        for c in 0..3usize {
            canvas.fill_rounded_rect(
                (dr_x + 14 + c * 6) * s,
                (dr_y + 14 + r * 6) * s,
                3 * s,
                3 * s,
                s,
                dot_col,
            );
        }
    }

    // 7. Bottom Row (`y = 560..602 dp`): Circular Gallery Thumbnail | [ VIDEO | PHOTO | PORTRAIT ] | Flip!
    // Left: Circular Scenic Photo Thumbnail (`x = 22, y = 561, d = 40 dp`) with `APP_CAM` sky accent!
    let gx = 22usize;
    let gy = 561usize;
    canvas.fill_rounded_rect(gx * s, gy * s, 40 * s, 40 * s, 20 * s, APP_CAM);
    // Warm sunset horizon + green meadow silhouette inside circular gallery preview
    canvas.fill_rounded_rect((gx + 3) * s, (gy + 19) * s, 34 * s, 10 * s, 5 * s, Color::rgb(245, 198, 122));
    canvas.fill_rounded_rect((gx + 5) * s, (gy + 25) * s, 30 * s, 12 * s, 6 * s, Color::rgb(34, 62, 42));
    canvas.stroke_rounded_rect_glass(gx * s, gy * s, 40 * s, 40 * s, 20 * s, 55, 110);
    if camera_shots > 0 {
        // Subtle tiny counter dot when user has captured shots
        let mut cbuf = [0u8; 12];
        let cstr = fmt_u32_tiny(&mut cbuf, camera_shots);
        canvas.fill_rounded_rect((gx + 26) * s, (gy - 2) * s, 16 * s, 14 * s, 7 * s, CAM_YELLOW);
        draw_ui_text_centered(canvas, gx + 26, 16, gy, cstr, UiFontSize::Small, CAM_PURE_BLACK, 255, false);
    }

    // Center: Dark Frosted Mode Segmented Pill (`x = 80..280, y = 563..599 dp`): VIDEO | PHOTO | PORTRAIT
    canvas.fill_rounded_rect(80 * s, 563 * s, 200 * s, 36 * s, 18 * s, CAM_PILL_DARK);
    canvas.stroke_rounded_rect_glass(80 * s, 563 * s, 200 * s, 36 * s, 18 * s, 28, 64);
    let modes = [
        (CameraMode::Video, "VIDEO", 84usize, 62usize),
        (CameraMode::Photo, "PHOTO", 148usize, 64usize),
        (CameraMode::Portrait, "PORTRAIT", 214usize, 62usize),
    ];
    for &(m, label, mx, mw) in &modes {
        let active = cam.mode == m;
        if active {
            canvas.fill_rounded_rect(mx * s, 566 * s, mw * s, 30 * s, 15 * s, Color::rgb(46, 46, 52));
            canvas.stroke_rounded_rect_glass(mx * s, 566 * s, mw * s, 30 * s, 15 * s, 42, 90);
        }
        draw_ui_text_centered(
            canvas,
            mx,
            mw,
            575,
            label,
            UiFontSize::Small,
            if active { CAM_YELLOW } else { CAM_SUBTLE },
            250,
            false,
        );
    }

    // Right: Circular Flip Camera Button (`x = 296, y = 561, d = 40 dp`) with curved arrows!
    let fx = 296usize;
    let fy = 561usize;
    canvas.fill_rounded_rect(fx * s, fy * s, 40 * s, 40 * s, 20 * s, CAM_CIRCLE_DARK);
    canvas.stroke_rounded_rect_glass(fx * s, fy * s, 40 * s, 40 * s, 20 * s, 34, 72);
    draw_icon_flip_camera(canvas, (fx + 20) * s, (fy + 20) * s, s, if cam.front_camera { CAM_YELLOW } else { Color::TEXT_PRIMARY });

    // 8. Floating Dark Frosted Liquid Glass 12-Control Drawer (Gambar 2 — iOS 27 Beta!)
    if cam.controls_drawer_open {
        render_controls_drawer(canvas, cam);
    }

    // 9. Quick Gallery Review Overlay when tapping bottom-left thumbnail
    if cam.gallery_preview_open {
        canvas.fill_rounded_rect_alpha(24 * s, 128 * s, (lw - 48) * s, 340 * s, 26 * s, Color::rgb(18, 20, 26), 240);
        canvas.stroke_rounded_rect_glass(24 * s, 128 * s, (lw - 48) * s, 340 * s, 26 * s, 56, 120);
        draw_ui_text_centered(canvas, 24, lw - 48, 150, "Recent Capture", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, true);
        // Mini scenic photo card inside preview
        canvas.fill_rounded_rect(44 * s, 190 * s, (lw - 88) * s, 170 * s, 16 * s, APP_CAM);
        canvas.fill_rounded_rect(44 * s, 286 * s, (lw - 88) * s, 38 * s, 8 * s, Color::rgb(245, 198, 122));
        canvas.fill_rounded_rect(44 * s, 314 * s, (lw - 88) * s, 46 * s, 12 * s, Color::rgb(30, 56, 38));
        let mut sbuf = [0u8; 24];
        let sstr = fmt_shots_label(&mut sbuf, camera_shots);
        draw_ui_text_centered(canvas, 24, lw - 48, 378, sstr, UiFontSize::Small, CAM_YELLOW, 250, false);
        draw_ui_text_centered(canvas, 24, lw - 48, 404, cam.zoom_label(), UiFontSize::Small, CAM_SUBTLE, 230, false);
        draw_ui_text_centered(canvas, 24, lw - 48, 434, "Tap anywhere to close", UiFontSize::Small, Color::TEXT_PRIMARY, 210, false);
    }

    // 10. Bottom iOS Home Indicator Bar (`y = 626 dp`)
    let pill_w = 132 * s;
    let pill_x = (w - pill_w) / 2;
    canvas.fill_rounded_rect_alpha(pill_x, lh.saturating_sub(10) * s, pill_w, 4 * s, 2 * s, HOME_PILL, 215);

    if brightness_pct < 95 {
        let dim = (((100u16.saturating_sub(u16::from(brightness_pct))) * 155) / 100) as u8;
        if dim > 4 {
            canvas.fill_rect_alpha_fast(0, 0, w, h, CAM_PURE_BLACK, dim);
        }
    }
}

/// Renders the exact 4x3 = 12-control Dark Frosted Liquid Glass Sheet from Gambar 2 (`iOS 27 Beta`)!
fn render_controls_drawer(canvas: &mut FramebufferCanvas<'_>, cam: &CameraAppState) {
    let s = canvas.dpi_scale();
    let dx = 18usize;
    let dy = 194usize;
    let dw = 324usize;
    let dh = 390usize;

    // Translucent dark-charcoal Liquid Glass sheet over viewfinder
    canvas.fill_rounded_rect_alpha(dx * s, dy * s, dw * s, dh * s, 30 * s, CAM_DRAWER_BG, 232);
    canvas.stroke_rounded_rect_glass(dx * s, dy * s, dw * s, dh * s, 30 * s, 48, 110);
    // Top grab handle pill
    canvas.fill_rounded_rect((dx + dw / 2 - 20) * s, (dy + 8) * s, 40 * s, 4 * s, 2 * s, Color::rgb(112, 114, 122));

    let cols = [76usize, 180, 284];
    let rows = [252usize, 342, 432, 522];
    let labels: [[&str; 3]; 4] = [
        ["FLASH", "DEPTH", "LIVE"],
        ["TIMER", "EXPOSURE", "STYLES"],
        ["FILTER", "ASPECT", "NIGHT MODE"],
        ["GRID", "LEVEL", "FORMAT"],
    ];
    let actives: [[bool; 3]; 4] = [
        [cam.flash_mode > 0, cam.depth_on, cam.live_photo_on],
        [cam.timer_sec > 0, cam.ev_tenths != 0, cam.styles_on],
        [cam.filter_idx > 0, cam.aspect != CameraAspect::Ratio4x3, cam.night_mode_on],
        [cam.grid_on, cam.level_on, cam.format != CameraFormat::Heif48],
    ];

    for r in 0..4usize {
        for c in 0..3usize {
            let cx = cols[c];
            let cy = rows[r];
            let active = actives[r][c];
            let icon_col = if active { CAM_YELLOW } else { Color::TEXT_PRIMARY };
            let circle_bg = if active {
                Color::rgb(46, 44, 34)
            } else {
                Color::rgb(42, 42, 46)
            };
            let btn_d = 52usize;
            let bx = cx - btn_d / 2;
            let by = cy - btn_d / 2;
            canvas.fill_rounded_rect(bx * s, by * s, btn_d * s, btn_d * s, (btn_d / 2) * s, circle_bg);
            canvas.stroke_rounded_rect_glass(bx * s, by * s, btn_d * s, btn_d * s, (btn_d / 2) * s, 28, 68);

            match (r, c) {
                (0, 0) => draw_icon_flash(canvas, cx * s, cy * s, s, icon_col, cam.flash_mode == 0),
                (0, 1) => draw_ui_text_centered(canvas, bx, btn_d, cy - 6, "f/", UiFontSize::Medium, icon_col, 250, false),
                (0, 2) => draw_icon_live(canvas, cx * s, cy * s, s, icon_col, !cam.live_photo_on),
                (1, 0) => {
                    let tlbl = match cam.timer_sec {
                        3 => "3s",
                        10 => "10s",
                        _ => "0s",
                    };
                    draw_ui_text_centered(canvas, bx, btn_d, cy - 5, tlbl, UiFontSize::Small, icon_col, 250, false);
                }
                (1, 1) => {
                    // Exposure `±` icon
                    canvas.fill_rect((cx - 6) * s, (cy - 5) * s, 12 * s, 2 * s, icon_col);
                    canvas.fill_rect((cx - 1) * s, (cy - 10) * s, 2 * s, 12 * s, icon_col);
                    canvas.fill_rect((cx - 6) * s, (cy + 5) * s, 12 * s, 2 * s, icon_col);
                }
                (1, 2) => {
                    // Stacked Photographic Styles frames
                    canvas.fill_rounded_rect((cx - 9) * s, (cy - 7) * s, 12 * s, 14 * s, 2 * s, icon_col);
                    canvas.fill_rounded_rect((cx - 7) * s, (cy - 5) * s, 8 * s, 10 * s, s, circle_bg);
                    canvas.fill_rounded_rect((cx - 2) * s, (cy - 3) * s, 11 * s, 13 * s, 2 * s, icon_col);
                }
                (2, 0) => {
                    // Tri-circle Filter Venn icon
                    canvas.fill_rounded_rect_alpha((cx - 6) * s, (cy - 9) * s, 12 * s, 12 * s, 6 * s, icon_col, 165);
                    canvas.fill_rounded_rect_alpha((cx - 10) * s, (cy - 2) * s, 12 * s, 12 * s, 6 * s, icon_col, 165);
                    canvas.fill_rounded_rect_alpha((cx - 2) * s, (cy - 2) * s, 12 * s, 12 * s, 6 * s, icon_col, 165);
                }
                (2, 1) => draw_ui_text_centered(canvas, bx, btn_d, cy - 5, cam.aspect.label(), UiFontSize::Small, icon_col, 250, false),
                (2, 2) => draw_icon_night(canvas, cx * s, cy * s, s, icon_col),
                (3, 0) => {
                    // Crisp `#` Grid icon (glows gold-yellow when Grid ON, matching Gambar 2!)
                    canvas.fill_rect((cx - 9) * s, (cy - 4) * s, 18 * s, 2 * s, icon_col);
                    canvas.fill_rect((cx - 9) * s, (cy + 3) * s, 18 * s, 2 * s, icon_col);
                    canvas.fill_rect((cx - 4) * s, (cy - 9) * s, 2 * s, 18 * s, icon_col);
                    canvas.fill_rect((cx + 3) * s, (cy - 9) * s, 2 * s, 18 * s, icon_col);
                }
                (3, 1) => {
                    // Horizon Level circle + horizontal bar
                    canvas.fill_rounded_rect((cx - 8) * s, (cy - 8) * s, 16 * s, 16 * s, 8 * s, icon_col);
                    canvas.fill_rounded_rect((cx - 6) * s, (cy - 6) * s, 12 * s, 12 * s, 6 * s, circle_bg);
                    canvas.fill_rect((cx - 12) * s, (cy - 1) * s, 24 * s, 2 * s, icon_col);
                }
                _ => {
                    draw_ui_text_centered(canvas, bx, btn_d, cy - 9, cam.format.top_label(), UiFontSize::Small, icon_col, 250, false);
                    draw_ui_text_centered(canvas, bx, btn_d, cy + 3, cam.format.mp_label(), UiFontSize::Small, CAM_SUBTLE, 225, false);
                }
            }

            draw_ui_text_centered(
                canvas,
                cx.saturating_sub(48),
                96,
                cy + 32,
                labels[r][c],
                UiFontSize::Small,
                if active { CAM_YELLOW } else { CAM_SUBTLE },
                240,
                false,
            );
        }
    }
}

fn draw_icon_flash(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color, slashed: bool) {
    // Crisp lightning bolt
    canvas.fill_rect(cx.saturating_sub(2 * s), cy.saturating_sub(9 * s), 5 * s, 3 * s, col);
    canvas.fill_rect(cx.saturating_sub(5 * s), cy.saturating_sub(6 * s), 8 * s, 3 * s, col);
    canvas.fill_rect(cx.saturating_sub(4 * s), cy.saturating_sub(3 * s), 9 * s, 3 * s, col);
    canvas.fill_rect(cx.saturating_sub(1 * s), cy, 6 * s, 3 * s, col);
    canvas.fill_rect(cx.saturating_sub(2 * s), cy + 3 * s, 5 * s, 3 * s, col);
    canvas.fill_rect(cx.saturating_sub(3 * s), cy + 6 * s, 3 * s, 3 * s, col);
    if slashed {
        for i in 0..14usize {
            let px = cx.saturating_sub(7 * s) + i * s;
            let py = cy.saturating_sub(7 * s) + i * s;
            canvas.fill_rect(px, py, 2 * s, 2 * s, col);
        }
    }
}

fn draw_icon_live(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color, slashed: bool) {
    canvas.fill_rounded_rect(cx.saturating_sub(8 * s), cy.saturating_sub(8 * s), 16 * s, 16 * s, 8 * s, col);
    canvas.fill_rounded_rect(cx.saturating_sub(6 * s), cy.saturating_sub(6 * s), 12 * s, 12 * s, 6 * s, CAM_PURE_BLACK);
    canvas.fill_rounded_rect(cx.saturating_sub(3 * s), cy.saturating_sub(3 * s), 6 * s, 6 * s, 3 * s, col);
    if slashed {
        for i in 0..14usize {
            let px = cx.saturating_sub(7 * s) + i * s;
            let py = cy.saturating_sub(7 * s) + i * s;
            canvas.fill_rect(px, py, 2 * s, 2 * s, col);
        }
    }
}

fn draw_icon_night(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    canvas.fill_rounded_rect(cx.saturating_sub(7 * s), cy.saturating_sub(7 * s), 14 * s, 14 * s, 7 * s, col);
    canvas.fill_rounded_rect(cx.saturating_sub(2 * s), cy.saturating_sub(9 * s), 12 * s, 12 * s, 6 * s, CAM_PURE_BLACK);
}

fn draw_icon_flip_camera(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    // Clean circular arrows silhouette
    canvas.fill_rounded_rect(cx.saturating_sub(9 * s), cy.saturating_sub(7 * s), 18 * s, 14 * s, 7 * s, col);
    canvas.fill_rounded_rect(cx.saturating_sub(6 * s), cy.saturating_sub(4 * s), 12 * s, 8 * s, 4 * s, CAM_CIRCLE_DARK);
    // Horizontal cutout split to form two opposing curved arrows
    canvas.fill_rect(cx.saturating_sub(10 * s), cy.saturating_sub(s), 20 * s, 2 * s, CAM_CIRCLE_DARK);
    canvas.fill_rect(cx + 5 * s, cy.saturating_sub(5 * s), 4 * s, 4 * s, col);
    canvas.fill_rect(cx.saturating_sub(9 * s), cy + s, 4 * s, 4 * s, col);
}

fn fmt_u32_tiny<'a>(buf: &'a mut [u8; 12], mut v: u32) -> &'a str {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if v == 0 {
        buf[0] = b'0';
        return core::str::from_utf8(&buf[..1]).unwrap_or("0");
    }
    while v > 0 && n < tmp.len() {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    for i in 0..n {
        buf[i] = tmp[n - 1 - i];
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("1")
}

fn fmt_shots_label<'a>(buf: &'a mut [u8; 24], shots: u32) -> &'a str {
    let prefix = b"Captured: ";
    let mut out = 0usize;
    for &b in prefix {
        buf[out] = b;
        out += 1;
    }
    let mut tmp = [0u8; 12];
    let num = fmt_u32_tiny(&mut tmp, shots);
    for &b in num.as_bytes() {
        if out < buf.len() {
            buf[out] = b;
            out += 1;
        }
    }
    let suffix = b" shots";
    for &b in suffix {
        if out < buf.len() {
            buf[out] = b;
            out += 1;
        }
    }
    core::str::from_utf8(&buf[..out]).unwrap_or("Captured: 0 shots")
}
