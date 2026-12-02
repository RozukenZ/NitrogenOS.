//! Stage-46 Modern iOS 26/27 Photos + AI Editor (`ActiveApp::Photos`) with Light & Dark Mode!
//! Matches the 3-screen user reference:
//! 1. `PhotosView::Editor`        — `Cancel` | Dynamic Island | `Done`, `[Undo|Redo]` `TOOLS` `[Markup|•••]`,
//!                                  Full-Bleed Photo Canvas (Louvre Marble Horse Hall & 5 more curated photos),
//!                                  `[Clean Up]` `[Extend]` `[Reframe]`, Bottom Glass Pill `[Styles|Live|Adjust|Crop|Tools]`.
//! 2. `PhotosView::ExtendPreview` — Top-left `[×]`, Golden-Blurred AI Outpainting Margin with Crisp Corner
//!                                  Crop Brackets + Lock Icon (`🔒`), Prominent Gold-Yellow `[ Extend ]` Pill!
//! 3. `PhotosView::ExtendResult`  — Top-left `[×]` + Top-right Gold `[✓]`, Full-Width Seamlessly Extended
//!                                  Photo Canvas, Footer `"Your photo has been extended."` + `(✓)` badge!
//! 4. `PhotosView::Gallery`       — Clean 3-column adaptive Light/Dark Photo Library grid.

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_centered, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::video::{self, VideoPlayerAction, VideoPlayerState, VIDEO_LIBRARY, VIDEO_LIBRARY_COUNT};
use crate::ui::SystemQuickState;

/*
 Stage-46 Native iOS 26/27 Photos + AI Generative Extend Editor + System Light/Dark Mode!
 Every single procedural masterpiece (including the Louvre Marble Horse Statue in the Golden
 Checkerboard Hall straight from the reference mockup!), the AI Extend Outpainting UI (crop
 brackets + lock icon + warm golden blur + gold `[ Extend ]` pill), the seamless full-width
 extended reveal (`"Your photo has been extended."`), and instant **Light / Dark Mode** switching
 all run 100% bare-metal `#![no_std]` pure integer with ZERO heap allocations and razor-sharp
 Full HD `1080x1920 @3x` visuals — no Python ML server harmed in the making!
                                                     - 24/11/2026: RozukenZ
 */

pub const PHOTO_LIBRARY_COUNT: usize = 6;

/// Active screen inside `ActiveApp::Photos`:
/// - `Gallery` (DEFAULT start page!): Complete collection of Photos + Playable Videos!
/// - `Editor` / `ExtendPreview` / `ExtendResult`: iOS 26/27 3-screen AI Photo Editor!
/// - `VideoPlayer`: Full-Screen iOS AVPlayer with Background Dynamic Island PiP!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PhotosView {
    Gallery = 0,
    /// Left reference phone: Full Photos AI Editor (`TOOLS` / `Clean Up` / `Extend` / `Reframe`).
    Editor = 1,
    /// Middle reference phone: AI Outpainting Extend Preview with blurred border, brackets, lock & gold `[ Extend ]`.
    ExtendPreview = 2,
    /// Right reference phone: Full-width extended result with gold `[ ✓ ]` and `"Your photo has been extended."`.
    ExtendResult = 3,
    /// Stage-48 Full-Screen iOS Video Player (supports background Dynamic Island PiP!).
    VideoPlayer = 4,
}

/// Bottom floating Liquid Glass pill tabs (`Styles | Live | Adjust | Crop | Tools`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EditorTab {
    Styles = 0,
    Live = 1,
    Adjust = 2,
    Crop = 3,
    Tools = 4,
}

impl EditorTab {
    pub const ALL: [Self; 5] = [
        Self::Styles,
        Self::Live,
        Self::Adjust,
        Self::Crop,
        Self::Tools,
    ];

    pub const fn header_label(self) -> &'static str {
        match self {
            Self::Styles => "STYLES",
            Self::Live => "LIVE",
            Self::Adjust => "ADJUST",
            Self::Crop => "CROP",
            Self::Tools => "TOOLS",
        }
    }

    pub const fn tab_label(self) -> &'static str {
        match self {
            Self::Styles => "Styles",
            Self::Live => "Live",
            Self::Adjust => "Adjust",
            Self::Crop => "Crop",
            Self::Tools => "Tools",
        }
    }
}

/// Color style filter presets inside `EditorTab::Styles`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PhotoStylePreset {
    Standard = 0,
    AmberGold = 1,
    Vivid = 2,
    Noir = 3,
}

impl PhotoStylePreset {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::AmberGold => "Amber",
            Self::Vivid => "Vivid",
            Self::Noir => "Noir",
        }
    }
}

/// Interactive touch actions emitted by `hit_test_photos()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhotosAction {
    /// Tap a photo thumbnail (`0..6`) in Gallery to open it in the Editor.
    OpenPhoto(u8),
    /// Open Editor for the currently selected photo from Gallery header.
    OpenEditor,
    /// Cancel edit (or back from Editor to Gallery).
    CancelEdit,
    /// Save edit & return to Gallery.
    DoneEdit,
    /// Top-left `↶` Undo button.
    Undo,
    /// Top-left `↷` Redo button.
    Redo,
    /// Top-right Markup pen toggle.
    ToggleMarkup,
    /// Top-right `•••` button (cycles photo preview inside Editor for quick demo!).
    NextPhotoInEditor,
    /// Tool button 1: AI Clean Up toggle.
    ToggleCleanUp,
    /// Tool button 2: Enter `PhotosView::ExtendPreview` (Middle reference phone!).
    StartExtendPreview,
    /// Tool button 3: Cycle AI Reframe composition (`0=Standard, 1=Wide, 2=Focus`).
    CycleReframe,
    /// Bottom floating Liquid Glass tab pill selection.
    SelectTab(EditorTab),
    /// Select style preset (`0..4`) when `Styles` tab is active.
    SelectStyle(u8),
    /// Toggle Live Photo when `Live` tab is active.
    ToggleLive,
    /// Adjust exposure/brilliance step (`0..3`) when `Adjust` tab is active.
    CycleAdjust,
    /// Cycle crop aspect ratio (`0=Free, 1=1:1, 2=4:3, 3=16:9`) when `Crop` tab is active.
    CycleCropRatio,
    /// Middle phone: Toggle aspect lock icon (`🔒`) on Extend Preview frame.
    ToggleExtendLock,
    /// Middle phone: Gold-yellow `[ Extend ]` button -> runs AI extend & opens `ExtendResult`!
    ConfirmExtend,
    /// Middle/Right phone: Top-left `[ × ]` button -> discards extend & returns to `Editor`.
    CancelExtend,
    /// Right phone: Top-right gold `[ ✓ ]` (or bottom `(✓)`) -> commits extended photo & returns to `Editor`.
    AcceptExtendResult,
    /// Stage-48: Tap one of the 3 videos in the Photos Gallery to launch the iOS Video Player!
    OpenVideo(u8),
    /// Stage-48: Interactive control inside the Full-Screen iOS Video Player!
    VideoAction(VideoPlayerAction),
}

/// Zero-heap persistent state for the Stage-46/48 iOS 26/27 Photos, AI Editor & Video Player!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhotosAppState {
    pub view: PhotosView,
    pub selected_photo: u8,
    pub active_tab: EditorTab,
    pub cleaned_up: bool,
    pub extended: bool,
    pub extend_aspect_locked: bool,
    pub reframe_mode: u8,
    pub style: PhotoStylePreset,
    pub live_on: bool,
    pub adjust_level: u8,
    pub crop_ratio: u8,
    pub markup_on: bool,
    pub undo_depth: u8,
    pub redo_depth: u8,
    /// Stage-48: Live iOS Video Player & Background Dynamic Island PiP state!
    pub video: VideoPlayerState,
}

impl PhotosAppState {
    pub const fn default_state() -> Self {
        /*
         LEGACY STAGE-46 CODE (BOOTED STRAIGHT INTO 1 PHOTO EDITOR — KEPT FOR LORE, DO NOT DELETE!):
         // view: PhotosView::Editor,
         // WHY WE CHANGED IT IN STAGE-48:
         // Dropping users straight into a single photo editor felt like opening a gallery blindfolded.
         // Photos now lands on the full **Photos & Videos Gallery** (`PhotosView::Gallery`) first —
         // tap a photo for the AI Editor, or tap a video for the iOS Video Player!
         */
        Self {
            view: PhotosView::Gallery,
            selected_photo: 0,
            active_tab: EditorTab::Tools,
            cleaned_up: false,
            extended: false,
            extend_aspect_locked: true,
            reframe_mode: 0,
            style: PhotoStylePreset::Standard,
            live_on: true,
            adjust_level: 1,
            crop_ratio: 0,
            markup_on: false,
            undo_depth: 0,
            redo_depth: 0,
            video: VideoPlayerState::default_idle(),
        }
    }

    pub const fn photo_title(&self, idx: u8) -> &'static str {
        match idx % (PHOTO_LIBRARY_COUNT as u8) {
            0 => "Louvre Horse",
            1 => "Bubble Galaxy",
            2 => "Golden Sunset",
            3 => "Alpine Lake",
            4 => "Neon Studio",
            _ => "Kyoto Hall",
        }
    }

    pub fn apply_action(&mut self, action: PhotosAction) {
        match action {
            PhotosAction::OpenPhoto(idx) => {
                self.selected_photo = idx % (PHOTO_LIBRARY_COUNT as u8);
                self.view = PhotosView::Editor;
                self.active_tab = EditorTab::Tools;
            }
            PhotosAction::OpenEditor => {
                self.view = PhotosView::Editor;
            }
            PhotosAction::CancelEdit => {
                self.view = PhotosView::Gallery;
            }
            PhotosAction::DoneEdit => {
                self.view = PhotosView::Gallery;
            }
            PhotosAction::Undo => {
                if self.undo_depth > 0 {
                    self.undo_depth -= 1;
                    self.redo_depth = self.redo_depth.saturating_add(1).min(8);
                    if self.extended {
                        self.extended = false;
                    } else if self.cleaned_up {
                        self.cleaned_up = false;
                    } else if self.markup_on {
                        self.markup_on = false;
                    } else if self.reframe_mode > 0 {
                        self.reframe_mode = 0;
                    }
                }
            }
            PhotosAction::Redo => {
                if self.redo_depth > 0 {
                    self.redo_depth -= 1;
                    self.undo_depth = self.undo_depth.saturating_add(1).min(8);
                    if !self.cleaned_up {
                        self.cleaned_up = true;
                    } else if !self.extended {
                        self.extended = true;
                    }
                }
            }
            PhotosAction::ToggleMarkup => {
                self.markup_on = !self.markup_on;
                self.record_edit_step();
            }
            PhotosAction::NextPhotoInEditor => {
                self.selected_photo = (self.selected_photo + 1) % (PHOTO_LIBRARY_COUNT as u8);
            }
            PhotosAction::ToggleCleanUp => {
                self.cleaned_up = !self.cleaned_up;
                self.record_edit_step();
            }
            PhotosAction::StartExtendPreview => {
                self.view = PhotosView::ExtendPreview;
            }
            PhotosAction::CycleReframe => {
                self.reframe_mode = (self.reframe_mode + 1) % 3;
                self.record_edit_step();
            }
            PhotosAction::SelectTab(tab) => {
                self.active_tab = tab;
            }
            PhotosAction::SelectStyle(idx) => {
                self.style = match idx % 4 {
                    0 => PhotoStylePreset::Standard,
                    1 => PhotoStylePreset::AmberGold,
                    2 => PhotoStylePreset::Vivid,
                    _ => PhotoStylePreset::Noir,
                };
                self.record_edit_step();
            }
            PhotosAction::ToggleLive => {
                self.live_on = !self.live_on;
                self.record_edit_step();
            }
            PhotosAction::CycleAdjust => {
                self.adjust_level = (self.adjust_level + 1) % 4;
                self.record_edit_step();
            }
            PhotosAction::CycleCropRatio => {
                self.crop_ratio = (self.crop_ratio + 1) % 4;
                self.record_edit_step();
            }
            PhotosAction::ToggleExtendLock => {
                self.extend_aspect_locked = !self.extend_aspect_locked;
            }
            PhotosAction::ConfirmExtend => {
                self.extended = true;
                self.record_edit_step();
                self.view = PhotosView::ExtendResult;
            }
            PhotosAction::CancelExtend => {
                if self.view == PhotosView::ExtendResult {
                    self.extended = false;
                }
                self.view = PhotosView::Editor;
            }
            PhotosAction::AcceptExtendResult => {
                self.extended = true;
                self.view = PhotosView::Editor;
            }
            PhotosAction::OpenVideo(idx) => {
                self.video.open_and_play(idx);
                self.view = PhotosView::VideoPlayer;
            }
            PhotosAction::VideoAction(va) => match va {
                VideoPlayerAction::CloseToGallery => {
                    self.video.stop_and_reset();
                    self.view = PhotosView::Gallery;
                }
                VideoPlayerAction::MinimizeToIslandPiP => {
                    self.video.session_active = true;
                    self.video.island_controls_visible = false;
                }
                VideoPlayerAction::ToggleMute => {
                    self.video.muted = !self.video.muted;
                }
                VideoPlayerAction::ToggleFullscreenControls => {
                    self.video.fullscreen_controls_visible = !self.video.fullscreen_controls_visible;
                }
                VideoPlayerAction::PlayPause => {
                    self.video.toggle_play_pause();
                }
                VideoPlayerAction::SeekDeltaSec(sec) => {
                    self.video.skip_seconds(sec);
                }
                VideoPlayerAction::SeekRatioX1000(ratio) => {
                    self.video.seek_ratio_x1000(ratio);
                }
                VideoPlayerAction::NextVideo => {
                    self.video.next_video();
                }
            },
        }
    }

    fn record_edit_step(&mut self) {
        self.undo_depth = self.undo_depth.saturating_add(1).min(8);
        self.redo_depth = 0;
    }
}

/// Adaptive Light / Dark Mode palette for the Photos app.
#[derive(Clone, Copy)]
pub struct PhotosTheme {
    pub dark: bool,
    pub bg: Color,
    pub bg_warm_glow: Color,
    pub surface: Color,
    pub surface_active: Color,
    pub border: Color,
    pub text_primary: Color,
    pub text_muted: Color,
    pub gold: Color,
    pub gold_ink: Color,
    pub bracket: Color,
    pub home_bar: Color,
}

pub const PHOTOS_LIGHT_BG: Color = Color::rgb(250, 250, 252);
pub const PHOTOS_DARK_BG: Color = Color::rgb(12, 13, 18);
pub const PHOTOS_EXTEND_GOLD: Color = Color::rgb(255, 204, 0);

impl PhotosTheme {
    pub const fn for_dark_mode(dark: bool) -> Self {
        if dark {
            Self {
                dark: true,
                bg: PHOTOS_DARK_BG,
                bg_warm_glow: Color::rgb(46, 36, 20),
                surface: Color::rgb(32, 35, 44),
                surface_active: Color::rgb(54, 59, 74),
                border: Color::rgb(56, 62, 78),
                text_primary: Color::rgb(244, 246, 252),
                text_muted: Color::rgb(148, 156, 174),
                gold: PHOTOS_EXTEND_GOLD,
                gold_ink: Color::rgb(20, 18, 12),
                bracket: Color::rgb(242, 245, 252),
                home_bar: Color::rgb(226, 232, 240),
            }
        } else {
            Self {
                dark: false,
                bg: PHOTOS_LIGHT_BG,
                bg_warm_glow: Color::rgb(246, 238, 222),
                surface: Color::rgb(240, 242, 246),
                surface_active: Color::rgb(222, 226, 235),
                border: Color::rgb(218, 222, 230),
                text_primary: Color::rgb(18, 20, 26),
                text_muted: Color::rgb(112, 118, 132),
                gold: PHOTOS_EXTEND_GOLD,
                gold_ink: Color::rgb(20, 18, 12),
                bracket: Color::rgb(24, 26, 32),
                home_bar: Color::rgb(28, 30, 38),
            }
        }
    }
}

/// Hit-tests logical `360x640 dp` touch coordinates for all 4 Photos views!
pub fn hit_test_photos(state: &PhotosAppState, x: u16, y: u16) -> Option<PhotosAction> {
    let x = usize::from(x);
    let y = usize::from(y);
    if y >= 618 {
        return None;
    }

    match state.view {
        PhotosView::Gallery => {
            // Top-right `Edit` pill (`x: 274..346, y: 44..78`)
            if (44..=80).contains(&y) && (274..=346).contains(&x) {
                return Some(PhotosAction::OpenEditor);
            }
            // Section 1: 3x2 Photos Grid (`y = 100..336`, 3 cols x 2 rows)
            if (100..=338).contains(&y) && (14..=346).contains(&x) {
                let col = (x - 14) / 112;
                let row = (y - 100) / 118;
                if col < 3 && row < 2 {
                    return Some(PhotosAction::OpenPhoto((row * 3 + col) as u8));
                }
            }
            // Section 2: 3x1 Playable Videos Strip (`y = 368..518`, 3 video cards!)
            if (368..=522).contains(&y) && (14..=346).contains(&x) {
                let col = (x - 14) / 112;
                if col < VIDEO_LIBRARY_COUNT {
                    return Some(PhotosAction::OpenVideo(col as u8));
                }
            }
            // Bottom Dual Quick Action Pills (`y = 548..598`): Left = AI Editor, Right = Play Video!
            if (548..=598).contains(&y) {
                if (16..176).contains(&x) {
                    return Some(PhotosAction::OpenEditor);
                }
                if (184..=344).contains(&x) {
                    return Some(PhotosAction::OpenVideo(state.video.active_video));
                }
            }
            None
        }
        PhotosView::Editor => {
            // 1. Top Row: Cancel (`14..94, 8..38`) & Done (`272..346, 8..38`)
            if (8..=40).contains(&y) {
                if (14..=94).contains(&x) {
                    return Some(PhotosAction::CancelEdit);
                }
                if (272..=346).contains(&x) {
                    return Some(PhotosAction::DoneEdit);
                }
            }
            // 2. Sub-toolbar (`y = 44..80`): [Undo | Redo] ... [Markup | •••]
            if (44..=80).contains(&y) {
                if (14..52).contains(&x) {
                    return Some(PhotosAction::Undo);
                }
                if (52..=92).contains(&x) {
                    return Some(PhotosAction::Redo);
                }
                if (264..304).contains(&x) {
                    return Some(PhotosAction::ToggleMarkup);
                }
                if (304..=346).contains(&x) {
                    return Some(PhotosAction::NextPhotoInEditor);
                }
            }
            // 3. Contextual Tool Row (`y = 466..544`)
            if (466..=544).contains(&y) {
                match state.active_tab {
                    EditorTab::Tools => {
                        if (72..144).contains(&x) {
                            return Some(PhotosAction::ToggleCleanUp);
                        }
                        if (144..216).contains(&x) {
                            return Some(PhotosAction::StartExtendPreview);
                        }
                        if (216..288).contains(&x) {
                            return Some(PhotosAction::CycleReframe);
                        }
                    }
                    EditorTab::Styles => {
                        if (20..=340).contains(&x) {
                            let idx = ((x - 20) / 80).min(3) as u8;
                            return Some(PhotosAction::SelectStyle(idx));
                        }
                    }
                    EditorTab::Live => {
                        if (60..=300).contains(&x) {
                            return Some(PhotosAction::ToggleLive);
                        }
                    }
                    EditorTab::Adjust => {
                        if (28..=332).contains(&x) {
                            return Some(PhotosAction::CycleAdjust);
                        }
                    }
                    EditorTab::Crop => {
                        if (28..=332).contains(&x) {
                            return Some(PhotosAction::CycleCropRatio);
                        }
                    }
                }
            }
            // 4. Bottom Floating Liquid Glass Pill (`x: 36..324, y: 550..610`, 5 tabs)
            if (550..=612).contains(&y) && (36..=324).contains(&x) {
                let idx = ((x - 36) * 5) / 288;
                let tab = EditorTab::ALL[idx.min(4)];
                return Some(PhotosAction::SelectTab(tab));
            }
            None
        }
        PhotosView::ExtendPreview => {
            // Top-left circular `[ × ]` (`x: 14..60, y: 42..88`)
            if (42..=88).contains(&y) && (14..=60).contains(&x) {
                return Some(PhotosAction::CancelExtend);
            }
            // Top-right Lock icon inside frame (`x: 298..342, y: 136..182`)
            if (136..=182).contains(&y) && (298..=342).contains(&x) {
                return Some(PhotosAction::ToggleExtendLock);
            }
            // Bottom Gold-Yellow `[ Extend ]` pill button (`x: 112..248, y: 542..598`)
            if (542..=598).contains(&y) && (112..=248).contains(&x) {
                return Some(PhotosAction::ConfirmExtend);
            }
            None
        }
        PhotosView::ExtendResult => {
            // Top-left circular `[ × ]` (`x: 14..60, y: 42..88`)
            if (42..=88).contains(&y) && (14..=60).contains(&x) {
                return Some(PhotosAction::CancelExtend);
            }
            // Top-right Gold-Yellow `[ ✓ ]` circle (`x: 300..346, y: 42..88`)
            if (42..=88).contains(&y) && (300..=346).contains(&x) {
                return Some(PhotosAction::AcceptExtendResult);
            }
            // Bottom `( ✓ )` confirmation circle (`x: 150..210, y: 558..608`)
            if (558..=608).contains(&y) && (150..=210).contains(&x) {
                return Some(PhotosAction::AcceptExtendResult);
            }
            None
        }
        PhotosView::VideoPlayer => {
            video::hit_test_ios_video_player(&state.video, x as u16, y as u16)
                .map(PhotosAction::VideoAction)
        }
    }
}

/// Renders the Stage-46/48 Modern iOS 26/27 Photos, AI Editor & Video Player (`ActiveApp::Photos`)!
pub fn render_photos_app(
    canvas: &mut FramebufferCanvas<'_>,
    state: &PhotosAppState,
    camera_shots: u32,
    quick: &SystemQuickState,
) {
    if state.view == PhotosView::VideoPlayer {
        video::render_ios_video_player(canvas, &state.video);
        return;
    }

    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let theme = PhotosTheme::for_dark_mode(quick.dark_mode);

    canvas.clear(theme.bg);
    if lw < 240 || lh < 580 {
        return;
    }

    match state.view {
        PhotosView::Gallery => render_gallery_view(canvas, state, camera_shots, &theme),
        PhotosView::Editor => render_editor_view(canvas, state, &theme),
        PhotosView::ExtendPreview => render_extend_preview_view(canvas, state, &theme),
        PhotosView::ExtendResult => render_extend_result_view(canvas, state, &theme),
        PhotosView::VideoPlayer => {}
    }

    // Bottom iOS Home Indicator Pill
    let bar_w = 132 * s;
    let bar_x = (w - bar_w) / 2;
    canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, theme.home_bar, 220);
}

fn draw_dynamic_island(canvas: &mut FramebufferCanvas<'_>, lw: usize, s: usize) {
    let iw = 104usize;
    let ix = (lw.saturating_sub(iw)) / 2;
    canvas.fill_rounded_rect(ix * s, 10 * s, iw * s, 22 * s, 11 * s, Color::rgb(6, 7, 10));
    // Subtle front lens dot inside island
    canvas.fill_rounded_rect((ix + 78) * s, 17 * s, 8 * s, 8 * s, 4 * s, Color::rgb(22, 30, 48));
}

fn draw_surface_pill(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    r: usize,
    theme: &PhotosTheme,
    highlighted: bool,
) {
    let s = canvas.dpi_scale();
    let fill = if highlighted { theme.surface_active } else { theme.surface };
    canvas.fill_rounded_rect(x * s, y * s, w * s, h * s, r * s, theme.border);
    if w > 2 && h > 2 {
        canvas.fill_rounded_rect((x + 1) * s, (y + 1) * s, (w - 2) * s, (h - 2) * s, r.saturating_sub(1) * s, fill);
    }
}

/// Screen 1 (Left Reference Phone): Clean iOS 26/27 Photos AI Editor!
fn render_editor_view(
    canvas: &mut FramebufferCanvas<'_>,
    state: &PhotosAppState,
    theme: &PhotosTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;

    // 1. Top Row: [ Cancel ]   [ Dynamic Island ]   [ Done ]
    draw_surface_pill(canvas, 16, 10, 74, 26, 13, theme, false);
    draw_ui_text_centered(canvas, 16, 74, 16, "Cancel", UiFontSize::Small, theme.text_primary, 255, false);

    draw_dynamic_island(canvas, lw, s);

    let has_edits = state.undo_depth > 0 || state.extended || state.cleaned_up || state.markup_on;
    if has_edits {
        canvas.fill_rounded_rect((lw - 82) * s, 10 * s, 66 * s, 26 * s, 13 * s, theme.gold);
        draw_ui_text_centered(canvas, lw - 82, 66, 16, "Done", UiFontSize::Small, theme.gold_ink, 255, false);
    } else {
        draw_surface_pill(canvas, lw - 82, 10, 66, 26, 13, theme, false);
        draw_ui_text_centered(canvas, lw - 82, 66, 16, "Done", UiFontSize::Small, theme.text_muted, 220, false);
    }

    // 2. Sub-Toolbar: [ ↶ | ↷ ]    TOOLS    [ Markup | ••• ]
    draw_surface_pill(canvas, 16, 46, 74, 28, 14, theme, false);
    let undo_col = if state.undo_depth > 0 { theme.text_primary } else { theme.text_muted };
    let redo_col = if state.redo_depth > 0 { theme.text_primary } else { theme.text_muted };
    draw_undo_redo_glyph(canvas, 35, 60, s, undo_col, false);
    draw_undo_redo_glyph(canvas, 71, 60, s, redo_col, true);

    draw_ui_text_centered(
        canvas,
        96,
        lw.saturating_sub(192),
        54,
        state.active_tab.header_label(),
        UiFontSize::Small,
        theme.text_muted,
        245,
        false,
    );

    draw_surface_pill(canvas, lw - 92, 46, 76, 28, 14, theme, false);
    // Markup circle-pen glyph
    let mk_col = if state.markup_on { theme.gold } else { theme.text_primary };
    canvas.fill_rounded_rect((lw - 82) * s, 52 * s, 16 * s, 16 * s, 8 * s, mk_col);
    canvas.fill_rounded_rect((lw - 79) * s, 55 * s, 10 * s, 10 * s, 5 * s, theme.surface);
    canvas.fill_rounded_rect((lw - 75) * s, 57 * s, 3 * s, 6 * s, s, mk_col);
    // `•••` More dots (cycles photo!)
    for d in 0..3usize {
        canvas.fill_rounded_rect((lw - 46 + d * 6) * s, 58 * s, 3 * s, 3 * s, s, theme.text_primary);
    }

    // 3. Full-Bleed Center Photo Canvas (`x = 0..360, y = 84..456 dp`)
    render_photo_artwork(
        canvas,
        0,
        84,
        lw,
        372,
        state.selected_photo,
        state,
        state.extended,
        false,
    );

    // Optional clean golden markup stroke when Markup tool is active
    if state.markup_on {
        for i in 0..48usize {
            let mx = 84 + i * 4;
            let my = 144 + ((i * i) / 96);
            canvas.fill_rounded_rect(mx * s, my * s, 4 * s, 4 * s, 2 * s, theme.gold);
        }
    }

    // 4. Contextual Tool Row (`y = 468..540 dp`)
    match state.active_tab {
        EditorTab::Tools => {
            // Exact 3 circular tool buttons from Left Reference Phone: `Clean Up`, `Extend`, `Reframe`!
            let btns: [(usize, &str, bool); 3] = [
                (108, "Clean Up", state.cleaned_up),
                (180, "Extend", state.extended),
                (252, "Reframe", state.reframe_mode > 0),
            ];
            for (i, &(cx, lbl, active)) in btns.iter().enumerate() {
                let bx = cx - 22;
                let by = 472;
                if active {
                    canvas.fill_rounded_rect(bx * s, by * s, 44 * s, 44 * s, 22 * s, theme.gold);
                } else {
                    draw_surface_pill(canvas, bx, by, 44, 44, 22, theme, false);
                }
                let ink = if active { theme.gold_ink } else { theme.text_primary };
                match i {
                    0 => draw_cleanup_glyph(canvas, cx, by + 22, s, ink),
                    1 => draw_extend_glyph(canvas, cx, by + 22, s, ink),
                    _ => draw_reframe_glyph(canvas, cx, by + 22, s, ink),
                }
                draw_ui_text_centered(
                    canvas,
                    cx.saturating_sub(36),
                    72,
                    522,
                    lbl,
                    UiFontSize::Small,
                    if active { theme.text_primary } else { theme.text_muted },
                    250,
                    false,
                );
            }
        }
        EditorTab::Styles => {
            let presets = [
                (0u8, PhotoStylePreset::Standard, Color::rgb(180, 186, 198)),
                (1u8, PhotoStylePreset::AmberGold, Color::rgb(235, 178, 62)),
                (2u8, PhotoStylePreset::Vivid, Color::rgb(52, 168, 255)),
                (3u8, PhotoStylePreset::Noir, Color::rgb(72, 76, 86)),
            ];
            for &(idx, preset, swatch) in &presets {
                let cx = 60 + usize::from(idx) * 80;
                let active = state.style == preset;
                if active {
                    canvas.fill_rounded_rect((cx - 22) * s, 472 * s, 44 * s, 44 * s, 22 * s, theme.gold);
                }
                canvas.fill_rounded_rect((cx - 18) * s, 476 * s, 36 * s, 36 * s, 18 * s, swatch);
                draw_ui_text_centered(
                    canvas,
                    cx.saturating_sub(34),
                    68,
                    522,
                    preset.label(),
                    UiFontSize::Small,
                    if active { theme.text_primary } else { theme.text_muted },
                    250,
                    false,
                );
            }
        }
        EditorTab::Live => {
            let bx = 92;
            if state.live_on {
                canvas.fill_rounded_rect(bx * s, 482 * s, 176 * s, 38 * s, 19 * s, theme.gold);
            } else {
                draw_surface_pill(canvas, bx, 482, 176, 38, 19, theme, false);
            }
            draw_ui_text_centered(
                canvas,
                bx,
                176,
                494,
                if state.live_on { "LIVE PHOTO ON" } else { "LIVE PHOTO OFF" },
                UiFontSize::Small,
                if state.live_on { theme.gold_ink } else { theme.text_primary },
                255,
                false,
            );
        }
        EditorTab::Adjust => {
            draw_surface_pill(canvas, 34, 480, lw - 68, 42, 21, theme, false);
            let lbl = match state.adjust_level % 4 {
                0 => "Exposure  -0.3 EV",
                1 => "Exposure   0.0 EV",
                2 => "Exposure  +0.5 EV",
                _ => "Exposure  +1.0 EV",
            };
            draw_ui_text_centered(canvas, 34, lw - 68, 486, lbl, UiFontSize::Small, theme.text_primary, 255, false);
            // Precision tick marks
            for t in 0..17usize {
                let tx = 64 + t * 14;
                let active_tick = t == (4 + usize::from(state.adjust_level % 4) * 3);
                canvas.fill_rect(
                    tx * s,
                    (if active_tick { 504 } else { 508 }) * s,
                    (if active_tick { 3 } else { 2 }) * s,
                    (if active_tick { 12 } else { 8 }) * s,
                    if active_tick { theme.gold } else { theme.text_muted },
                );
            }
        }
        EditorTab::Crop => {
            let ratios = ["Free", "1:1", "4:3", "16:9"];
            for (i, &r_lbl) in ratios.iter().enumerate() {
                let rx = 32 + i * 76;
                let active = usize::from(state.crop_ratio % 4) == i;
                if active {
                    canvas.fill_rounded_rect(rx * s, 484 * s, 68 * s, 34 * s, 17 * s, theme.gold);
                } else {
                    draw_surface_pill(canvas, rx, 484, 68, 34, 17, theme, false);
                }
                draw_ui_text_centered(
                    canvas,
                    rx,
                    68,
                    494,
                    r_lbl,
                    UiFontSize::Small,
                    if active { theme.gold_ink } else { theme.text_primary },
                    255,
                    false,
                );
            }
        }
    }

    // 5. Bottom Floating Liquid Glass Pill (`[ Styles | Live | Adjust | Crop | Tools ]`)
    draw_surface_pill(canvas, 34, 552, lw - 68, 56, 28, theme, false);
    let tab_w = (lw - 76) / 5;
    for (i, &tab) in EditorTab::ALL.iter().enumerate() {
        let tx = 38 + i * tab_w;
        let is_active = state.active_tab == tab;
        if is_active {
            canvas.fill_rounded_rect((tx + 2) * s, 556 * s, (tab_w - 4) * s, 48 * s, 24 * s, theme.surface_active);
            // Tiny golden indicator dot right above the active tab glyph (exact Left Reference Phone detail!)
            canvas.fill_rounded_rect((tx + tab_w / 2 - 2) * s, 559 * s, 4 * s, 4 * s, 2 * s, theme.gold);
        }
        let ink = if is_active { theme.text_primary } else { theme.text_muted };
        draw_bottom_tab_glyph(canvas, tab, tx + tab_w / 2, 574, s, ink);
        draw_ui_text_centered(
            canvas,
            tx,
            tab_w,
            588,
            tab.tab_label(),
            UiFontSize::Small,
            ink,
            245,
            false,
        );
    }
}

/// Screen 2 (Middle Reference Phone): AI Generative Extend Preview with Warm Blur Margin,
/// Crisp Corner Brackets, Top-Right Aspect Lock (`🔒`), and Prominent Gold `[ Extend ]` Button!
fn render_extend_preview_view(
    canvas: &mut FramebufferCanvas<'_>,
    state: &PhotosAppState,
    theme: &PhotosTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let lh = canvas.height() / s;

    // Soft warm-ambient outpainting halo across the top & bottom of the phone
    canvas.draw_radial_glow(
        ((lw / 2) * s) as isize,
        (160 * s) as isize,
        (220 * s) as isize,
        if theme.dark { Color::rgb(96, 70, 28) } else { Color::rgb(236, 214, 174) },
        if theme.dark { 72 } else { 95 },
    );
    canvas.draw_radial_glow(
        ((lw / 2) * s) as isize,
        (520 * s) as isize,
        (200 * s) as isize,
        if theme.dark { Color::rgb(72, 58, 30) } else { Color::rgb(230, 218, 194) },
        if theme.dark { 62 } else { 80 },
    );

    draw_dynamic_island(canvas, lw, s);

    // Top-left circular `[ × ]` dismiss button (`x = 16, y = 46, dia = 36 dp`)
    draw_surface_pill(canvas, 16, 46, 36, 36, 18, theme, false);
    draw_x_glyph(canvas, 34, 64, s, theme.text_primary);

    // Extended Generative Outpainting Frame (`x = 16..344, y = 132..486 dp`, `328x354 dp`)
    let fx = 16usize;
    let fy = 132usize;
    let fw = lw.saturating_sub(32);
    let fh = 354usize;

    // 1. Soft Golden-Blurred Generative Outpainting Margin filling the expanded bounding box!
    render_outpainting_blur_margin(canvas, fx, fy, fw, fh, state.selected_photo, theme.dark);

    // 2. Centered Sharp Original Photo Inset (`x = 64..296, y = 186..436 dp`)
    render_photo_artwork(
        canvas,
        fx + 46,
        fy + 54,
        fw.saturating_sub(92),
        fh.saturating_sub(104),
        state.selected_photo,
        state,
        false,
        true,
    );

    // Subtle soft blend feather around the original photo edge so it looks organically diffused!
    let feather_col = if theme.dark { Color::rgb(74, 58, 32) } else { Color::rgb(220, 188, 126) };
    canvas.fill_rounded_rect_alpha((fx + 42) * s, (fy + 50) * s, (fw - 84) * s, 8 * s, 4 * s, feather_col, 110);
    canvas.fill_rounded_rect_alpha((fx + 42) * s, (fy + fh - 58) * s, (fw - 84) * s, 8 * s, 4 * s, feather_col, 110);

    // 3. Thin bounding hairline + crisp Apple Crop Corner Brackets (`┌ ┐ └ ┘` + mid ticks)
    let br = theme.bracket;
    canvas.fill_rect(fx * s, fy * s, fw * s, s, br);
    canvas.fill_rect(fx * s, (fy + fh - 1) * s, fw * s, s, br);
    canvas.fill_rect(fx * s, fy * s, s, fh * s, br);
    canvas.fill_rect((fx + fw - 1) * s, fy * s, s, fh * s, br);

    let bl = 18usize; // bracket arm length
    let bt = 3usize; // bracket thickness
    // Top-left
    canvas.fill_rect(fx * s, fy * s, bl * s, bt * s, br);
    canvas.fill_rect(fx * s, fy * s, bt * s, bl * s, br);
    // Top-right
    canvas.fill_rect((fx + fw - bl) * s, fy * s, bl * s, bt * s, br);
    canvas.fill_rect((fx + fw - bt) * s, fy * s, bt * s, bl * s, br);
    // Bottom-left
    canvas.fill_rect(fx * s, (fy + fh - bt) * s, bl * s, bt * s, br);
    canvas.fill_rect(fx * s, (fy + fh - bl) * s, bt * s, bl * s, br);
    // Bottom-right
    canvas.fill_rect((fx + fw - bl) * s, (fy + fh - bt) * s, bl * s, bt * s, br);
    canvas.fill_rect((fx + fw - bt) * s, (fy + fh - bl) * s, bt * s, bl * s, br);
    // Mid-edge ticks (top, bottom, left, right)
    canvas.fill_rect((fx + fw / 2 - 9) * s, fy * s, 18 * s, bt * s, br);
    canvas.fill_rect((fx + fw / 2 - 9) * s, (fy + fh - bt) * s, 18 * s, bt * s, br);
    canvas.fill_rect(fx * s, (fy + fh / 2 - 9) * s, bt * s, 18 * s, br);
    canvas.fill_rect((fx + fw - bt) * s, (fy + fh / 2 - 9) * s, bt * s, 18 * s, br);

    // 4. Top-Right White Lock Icon (`🔒`) inside the Extend Frame (exact Middle Reference Phone!)
    let lx = fx + fw - 26;
    let ly = fy + 24;
    let lock_col = if state.extend_aspect_locked {
        Color::rgb(252, 253, 255)
    } else {
        Color::rgb(190, 198, 212)
    };
    // Shackle
    canvas.fill_rounded_rect((lx - 4) * s, (ly - 9) * s, 8 * s, 8 * s, 4 * s, lock_col);
    canvas.fill_rounded_rect((lx - 2) * s, (ly - 7) * s, 4 * s, 6 * s, 2 * s, Color::rgb(122, 92, 46));
    // Lock body
    canvas.fill_rounded_rect((lx - 6) * s, (ly - 2) * s, 12 * s, 10 * s, 3 * s, lock_col);

    // 5. Bottom Prominent Gold-Yellow `[ Extend ]` Pill Button (`x = 122..238, y = 548..592 dp`)
    let btn_w = 116usize;
    let btn_x = (lw.saturating_sub(btn_w)) / 2;
    let btn_y = (lh.saturating_sub(92)).max(536);
    canvas.fill_rounded_rect(btn_x * s, btn_y * s, btn_w * s, 44 * s, 22 * s, theme.gold);
    draw_ui_text_centered(canvas, btn_x, btn_w, btn_y + 13, "Extend", UiFontSize::Medium, theme.gold_ink, 255, false);
}

/// Screen 3 (Right Reference Phone): Seamlessly Extended Full-Width Result + Gold `[ ✓ ]` +
/// `"Your photo has been extended."` & `(✓)` badge!
fn render_extend_result_view(
    canvas: &mut FramebufferCanvas<'_>,
    state: &PhotosAppState,
    theme: &PhotosTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;

    draw_dynamic_island(canvas, lw, s);

    // Top-left circular `[ × ]` button
    draw_surface_pill(canvas, 16, 46, 36, 36, 18, theme, false);
    draw_x_glyph(canvas, 34, 64, s, theme.text_primary);

    // Top-right circular Gold-Yellow `[ ✓ ]` confirm button (`x = lw - 52, y = 46, dia = 36 dp`)
    canvas.fill_rounded_rect((lw - 52) * s, 46 * s, 36 * s, 36 * s, 18 * s, theme.gold);
    draw_check_glyph(canvas, lw - 34, 64, s, theme.gold_ink);

    // Full-Width Seamlessly Extended Photo Canvas (`x = 0..lw, y = 108..496 dp`)
    render_photo_artwork(canvas, 0, 108, lw, 388, state.selected_photo, state, true, false);

    // Soft luminous mist fade below the extended photo
    for step in 0..16usize {
        let a = ((16 - step) * 6) as u8;
        canvas.fill_rounded_rect_alpha(
            0,
            (496 + step * 2) * s,
            lw * s,
            2 * s,
            0,
            theme.bg_warm_glow,
            a,
        );
    }

    // Bottom Confirmation Message: `"Your photo has been extended."` + `( ✓ )` circle!
    draw_ui_text_centered(
        canvas,
        16,
        lw.saturating_sub(32),
        544,
        "Your photo has been extended.",
        UiFontSize::Small,
        theme.text_muted,
        245,
        false,
    );

    let cx = lw / 2;
    let cy = 582usize;
    canvas.fill_rounded_rect((cx - 12) * s, (cy - 12) * s, 24 * s, 24 * s, 12 * s, theme.text_muted);
    canvas.fill_rounded_rect((cx - 10) * s, (cy - 10) * s, 20 * s, 20 * s, 10 * s, theme.bg);
    draw_check_glyph(canvas, cx, cy, s, theme.text_muted);
}

/// Screen 4 (DEFAULT Start Page!): Complete iOS Photos & Videos Collection Library!
fn render_gallery_view(
    canvas: &mut FramebufferCanvas<'_>,
    state: &PhotosAppState,
    camera_shots: u32,
    theme: &PhotosTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;

    draw_dynamic_island(canvas, lw, s);

    draw_ui_text(canvas, 18, 44, "Photos", UiFontSize::Large, theme.text_primary, 255, false);

    // Top-right `Edit` pill
    canvas.fill_rounded_rect((lw - 78) * s, 46 * s, 60 * s, 28 * s, 14 * s, theme.gold);
    draw_ui_text_centered(canvas, lw - 78, 60, 52, "Edit", UiFontSize::Small, theme.gold_ink, 255, false);

    // Library collection summary (photos + videos + camera shots!)
    let mut cbuf = [0u8; 32];
    let sub_lbl = if camera_shots > 0 {
        format_shots_label(&mut cbuf, camera_shots)
    } else if theme.dark {
        "6 Photos  3 Videos | Dark"
    } else {
        "6 Photos  3 Videos | Light"
    };
    draw_ui_text(canvas, 18, 78, sub_lbl, UiFontSize::Small, theme.text_muted, 235, false);

    // Section 1: 3x2 Curated Photos Collection (`y = 100..332 dp`)
    let tile_w = 104usize;
    let tile_h = 92usize;
    for idx in 0..PHOTO_LIBRARY_COUNT {
        let col = idx % 3;
        let row = idx / 3;
        let tx = 16 + col * 112;
        let ty = 100 + row * 116;
        let selected = usize::from(state.selected_photo) == idx;
        if selected {
            canvas.fill_rounded_rect((tx - 2) * s, (ty - 2) * s, (tile_w + 4) * s, (tile_h + 4) * s, 12 * s, theme.gold);
        }
        render_photo_artwork(canvas, tx, ty, tile_w, tile_h, idx as u8, state, false, false);
        draw_ui_text_centered(
            canvas,
            tx,
            tile_w,
            ty + tile_h + 4,
            state.photo_title(idx as u8),
            UiFontSize::Small,
            if selected { theme.text_primary } else { theme.text_muted },
            240,
            false,
        );
    }

    // Section 2: Videos Collection (`y = 342..516 dp`) — Tap any video for iOS Video Player & Dynamic Island PiP!
    draw_ui_text(canvas, 18, 344, "Videos", UiFontSize::Medium, theme.text_primary, 255, false);
    draw_ui_text(canvas, lw - 154, 348, "iOS Player & PiP", UiFontSize::Small, theme.text_muted, 220, false);

    let v_h = 112usize;
    for vidx in 0..VIDEO_LIBRARY_COUNT {
        let clip = VIDEO_LIBRARY[vidx];
        let vx = 16 + vidx * 112;
        let vy = 372usize;
        let is_playing_this = state.video.session_active && usize::from(state.video.active_video) == vidx;
        if is_playing_this {
            canvas.fill_rounded_rect((vx - 2) * s, (vy - 2) * s, (tile_w + 4) * s, (v_h + 4) * s, 16 * s, clip.accent);
        }
        video::render_video_frame(canvas, vx, vy, tile_w, v_h, 14, vidx as u8, if is_playing_this { state.video.elapsed_ms } else { 4_200 });
        // Center mini play badge (matched to Music Red-Orange accent!)
        canvas.fill_rounded_rect_alpha((vx + tile_w / 2 - 14) * s, (vy + v_h / 2 - 14) * s, 28 * s, 28 * s, 14 * s, crate::ui::music::MUSIC_ACCENT_RED_ORANGE, 225);
        video::draw_play_or_pause_icon(canvas, vx + tile_w / 2, vy + v_h / 2, false, 5, s, Color::TEXT_PRIMARY);
        // Bottom-right duration pill (`0:45`, `1:12`, `0:30`)
        canvas.fill_rounded_rect_alpha((vx + tile_w - 42) * s, (vy + v_h - 22) * s, 36 * s, 16 * s, 8 * s, Color::rgb(8, 10, 16), 180);
        draw_ui_text_centered(canvas, vx + tile_w - 42, 36, vy + v_h - 19, clip.duration_label, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

        draw_ui_text_centered(
            canvas,
            vx,
            tile_w,
            vy + v_h + 6,
            clip.title,
            UiFontSize::Small,
            if is_playing_this { theme.text_primary } else { theme.text_muted },
            245,
            false,
        );
    }

    // Bottom Dual Quick Action Pills (`y = 548..596 dp`): Left = AI Photo Editor, Right = iOS Video Player!
    canvas.fill_rounded_rect(16 * s, 550 * s, 158 * s, 44 * s, 22 * s, theme.gold);
    draw_ui_text_centered(canvas, 16, 158, 564, "AI Photo Edit", UiFontSize::Small, theme.gold_ink, 255, false);

    canvas.fill_rounded_rect(186 * s, 550 * s, 158 * s, 44 * s, 22 * s, Color::rgb(37, 99, 235));
    draw_ui_text_centered(canvas, 186, 158, 564, "Play Video", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
}

/// Renders rich, deterministic bare-metal procedural photography artwork (`#0 = Louvre Marble Horse Hall`
/// matching the user reference photo, plus 5 curated scenic photos!) reacting live to AI Edits!
#[allow(clippy::too_many_arguments)]
fn render_photo_artwork(
    canvas: &mut FramebufferCanvas<'_>,
    dp_x: usize,
    dp_y: usize,
    dp_w: usize,
    dp_h: usize,
    photo_idx: u8,
    state: &PhotosAppState,
    extended_wide: bool,
    is_inset: bool,
) {
    let s = canvas.dpi_scale();
    let px = dp_x * s;
    let py = dp_y * s;
    let pw = dp_w * s;
    let ph = dp_h * s;

    let style = state.style;
    let tint = |c: Color| apply_photo_style(c, style, state.adjust_level);

    match photo_idx % (PHOTO_LIBRARY_COUNT as u8) {
        0 => {
            // Iconic Reference Photo: Louvre Marble Horse Statue in Golden Vaulted Checkerboard Hall!
            // 1. Warm Golden Vaulted Ceiling + Ochre Gallery Walls
            let ceil_top = tint(Color::rgb(236, 214, 152));
            let wall_gold = tint(Color::rgb(212, 168, 86));
            let wall_deep = tint(Color::rgb(154, 108, 44));
            let floor_top = py + (ph * 58) / 100;

            canvas.fill_rect(px, py, pw, floor_top - py, wall_gold);
            // Coffered arched ceiling dome (wider when `extended_wide`!)
            let arch_h = (ph * 26) / 100;
            canvas.fill_rounded_rect(px, py, (pw * 62) / 100, arch_h, (18 * s).min(pw / 4), ceil_top);
            // Coffered golden grid details on vaulted ceiling
            let vault_grid = tint(Color::rgb(176, 134, 58));
            for gy in 0..4usize {
                let y_line = py + (gy * arch_h) / 4;
                canvas.fill_rect(px, y_line, (pw * 58) / 100, s, vault_grid);
            }
            for gx in 1..6usize {
                let x_line = px + (gx * pw) / 10;
                canvas.fill_rect(x_line, py, s, arch_h, vault_grid);
            }

            // Left classical framed museum painting
            let paint_x = px + (pw * if extended_wide { 4 } else { 6 }) / 100;
            let paint_y = py + (ph * 24) / 100;
            let paint_w = (pw * 28) / 100;
            let paint_h = (ph * 26) / 100;
            canvas.fill_rect(paint_x, paint_y, paint_w, paint_h, tint(Color::rgb(132, 92, 34)));
            if paint_w > 6 * s && paint_h > 6 * s {
                canvas.fill_rect(
                    paint_x + 3 * s,
                    paint_y + 3 * s,
                    paint_w - 6 * s,
                    paint_h - 6 * s,
                    tint(Color::rgb(52, 46, 38)),
                );
                canvas.fill_rect(
                    paint_x + 5 * s,
                    paint_y + 5 * s,
                    paint_w - 10 * s,
                    (paint_h - 10 * s) / 2,
                    tint(Color::rgb(96, 84, 62)),
                );
            }

            // Right ornate golden doorway / museum gallery portal (expanded with window + chandelier when extended!)
            let door_x = px + (pw * if extended_wide { 74 } else { 78 }) / 100;
            let door_y = py + (ph * 26) / 100;
            let door_w = (pw * if extended_wide { 24 } else { 20 }) / 100;
            let door_h = floor_top.saturating_sub(door_y);
            canvas.fill_rect(door_x.saturating_sub(4 * s), door_y.saturating_sub(6 * s), door_w + 4 * s, door_h + 6 * s, wall_deep);
            canvas.fill_rect(door_x, door_y, door_w, door_h, tint(Color::rgb(68, 42, 22)));
            if extended_wide && door_w > 12 * s {
                // Bright sunlit gallery window revealed by AI Extend!
                canvas.fill_rect(door_x + 4 * s, door_y + 8 * s, door_w - 8 * s, (door_h * 55) / 100, tint(Color::rgb(138, 198, 212)));
                // Chandelier glow inside extended right hall
                canvas.fill_rounded_rect(
                    door_x + door_w / 2 - 4 * s,
                    door_y + 4 * s,
                    8 * s,
                    8 * s,
                    4 * s,
                    tint(Color::rgb(252, 238, 186)),
                );
            }

            // Optional background museum visitor silhouette on left (removed when `Clean Up` is ON!)
            if !state.cleaned_up && !is_inset && pw >= 160 * s {
                let vx = px + (pw * 10) / 100;
                let vy = floor_top.saturating_sub(26 * s);
                canvas.fill_rounded_rect(vx, vy, 8 * s, 8 * s, 4 * s, tint(Color::rgb(24, 22, 20)));
                canvas.fill_rounded_rect(vx.saturating_sub(2 * s), vy + 8 * s, 12 * s, 22 * s, 4 * s, tint(Color::rgb(18, 18, 20)));
            }

            // 2. Crisp Perspective Black-and-White Checkerboard Marble Floor!
            let floor_h = (py + ph).saturating_sub(floor_top);
            let cols = if extended_wide { 12usize } else { 9usize };
            let rows = 6usize;
            let marble_w = tint(Color::rgb(232, 226, 212));
            let marble_b = tint(Color::rgb(34, 32, 34));
            for r in 0..rows {
                let ry0 = floor_top + (r * floor_h) / rows;
                let ry1 = floor_top + ((r + 1) * floor_h) / rows;
                let rh = ry1.saturating_sub(ry0).max(1);
                for c in 0..cols {
                    let cx0 = px + (c * pw) / cols;
                    let cx1 = px + ((c + 1) * pw) / cols;
                    let cw = cx1.saturating_sub(cx0).max(1);
                    let col = if (r + c) % 2 == 0 { marble_w } else { marble_b };
                    canvas.fill_rect(cx0, ry0, cw, rh, col);
                }
            }

            // 3. Sculptural White Marble Rearing Horse Statue on Pedestal (centerpiece!)
            let shift_x = match state.reframe_mode % 3 {
                1 => (pw as i32) / 16,
                2 => -(pw as i32) / 16,
                _ => 0,
            };
            let cx = ((px + (pw * 54) / 100) as i32 + shift_x).clamp(px as i32 + 20, (px + pw) as i32 - 20) as usize;
            let marble_hi = tint(Color::rgb(240, 235, 226));
            let marble_mid = tint(Color::rgb(208, 200, 188));
            let marble_sh = tint(Color::rgb(164, 156, 144));

            // Sculptural rocky marble base & pedestal
            let base_y = py + (ph * 82) / 100;
            let base_w = (pw * 46) / 100;
            let base_h = (ph * 14) / 100;
            canvas.fill_rounded_rect(cx.saturating_sub(base_w / 2), base_y, base_w, base_h, (8 * s).min(base_h / 2), marble_mid);
            canvas.fill_rounded_rect(
                cx.saturating_sub((base_w * 42) / 100),
                base_y + 2 * s,
                (base_w * 84) / 100,
                (base_h * 60) / 100,
                (6 * s).min(base_h / 2),
                marble_hi,
            );
            // Rock pillar under horse belly
            canvas.fill_rounded_rect(
                cx.saturating_sub((pw * 10) / 100),
                py + (ph * 54) / 100,
                (pw * 14) / 100,
                (ph * 30) / 100,
                (10 * s).min(pw / 10),
                marble_sh,
            );
            // Horse hindquarters & barrel torso
            let body_w = (pw * 34) / 100;
            let body_h = (ph * 22) / 100;
            canvas.fill_rounded_rect(
                cx.saturating_sub((body_w * 42) / 100),
                py + (ph * 42) / 100,
                body_w,
                body_h,
                (body_h / 2).max(2),
                marble_hi,
            );
            // Sculpted shadow belly
            canvas.fill_rounded_rect(
                cx.saturating_sub((body_w * 30) / 100),
                py + (ph * 52) / 100,
                (body_w * 72) / 100,
                (body_h * 45) / 100,
                (body_h / 4).max(2),
                marble_mid,
            );
            // Muscular arched neck & noble horse head facing left!
            let neck_w = (pw * 15) / 100;
            let neck_h = (ph * 26) / 100;
            canvas.fill_rounded_rect(
                cx.saturating_sub((pw * 16) / 100),
                py + (ph * 20) / 100,
                neck_w,
                neck_h,
                (neck_w / 2).max(2),
                marble_hi,
            );
            // Head + muzzle pointing left
            canvas.fill_rounded_rect(
                cx.saturating_sub((pw * 22) / 100),
                py + (ph * 18) / 100,
                (pw * 16) / 100,
                (ph * 9) / 100,
                (6 * s).min(pw / 16).max(2),
                marble_hi,
            );
            // Flowing marble mane
            canvas.fill_rounded_rect(
                cx.saturating_sub((pw * 4) / 100),
                py + (ph * 19) / 100,
                (pw * 5) / 100,
                (ph * 22) / 100,
                (4 * s).min(pw / 24).max(1),
                marble_mid,
            );
            // Raised left foreleg
            canvas.fill_rounded_rect(
                cx.saturating_sub((pw * 28) / 100),
                py + (ph * 44) / 100,
                (pw * 16) / 100,
                (ph * 5) / 100,
                (3 * s).max(1),
                marble_hi,
            );
            // Hind standing legs & sweeping marble tail on right!
            canvas.fill_rounded_rect(
                cx + (pw * 6) / 100,
                py + (ph * 56) / 100,
                (pw * 8) / 100,
                (ph * 28) / 100,
                (4 * s).max(1),
                marble_hi,
            );
            canvas.fill_rounded_rect(
                cx + (pw * 18) / 100,
                py + (ph * 54) / 100,
                (pw * 7) / 100,
                (ph * 32) / 100,
                (4 * s).max(1),
                marble_mid,
            );
        }
        1 => {
            // Photo #1: Bubble Galaxy Nebula
            canvas.fill_rect(px, py, pw, ph, tint(Color::rgb(16, 22, 48)));
            canvas.draw_radial_glow(
                (px + pw / 3) as isize,
                (py + ph / 3) as isize,
                (pw / 2) as isize,
                tint(Color::rgb(56, 189, 248)),
                145,
            );
            canvas.draw_radial_glow(
                (px + (pw * 2) / 3) as isize,
                (py + (ph * 2) / 3) as isize,
                (pw / 2) as isize,
                tint(Color::rgb(192, 132, 252)),
                140,
            );
        }
        2 => {
            // Photo #2: Golden Sunset Horizon
            canvas.fill_rect(px, py, pw, ph / 2, tint(Color::rgb(245, 148, 72)));
            canvas.fill_rect(px, py + ph / 2, pw, ph - ph / 2, tint(Color::rgb(42, 48, 84)));
            canvas.draw_radial_glow(
                (px + pw / 2) as isize,
                (py + ph / 2) as isize,
                (pw / 3) as isize,
                tint(Color::rgb(255, 228, 128)),
                190,
            );
        }
        3 => {
            // Photo #3: Alpine Lake Reflection
            canvas.fill_rect(px, py, pw, (ph * 55) / 100, tint(Color::rgb(122, 186, 232)));
            canvas.fill_rect(px, py + (ph * 55) / 100, pw, ph - (ph * 55) / 100, tint(Color::rgb(26, 76, 108)));
            canvas.fill_rounded_rect(px + pw / 6, py + (ph * 32) / 100, (pw * 2) / 3, (ph * 24) / 100, 12 * s, tint(Color::rgb(78, 96, 114)));
        }
        4 => {
            // Photo #4: Neon Studio Portrait Abstract
            canvas.fill_rect(px, py, pw, ph, tint(Color::rgb(22, 16, 36)));
            canvas.draw_radial_glow((px + pw / 2) as isize, (py + ph / 2) as isize, (pw / 2) as isize, tint(Color::rgb(236, 72, 153)), 165);
        }
        _ => {
            // Photo #5: Kyoto Autumn Hall
            canvas.fill_rect(px, py, pw, ph, tint(Color::rgb(198, 86, 48)));
            canvas.fill_rect(px, py + (ph * 60) / 100, pw, ph - (ph * 60) / 100, tint(Color::rgb(58, 36, 26)));
            canvas.fill_rounded_rect(px + pw / 4, py + ph / 5, pw / 2, (ph * 42) / 100, 10 * s, tint(Color::rgb(242, 206, 146)));
        }
    }
}

/// Renders the smooth golden-amber blurred generative outpainting field for `ExtendPreview`!
fn render_outpainting_blur_margin(
    canvas: &mut FramebufferCanvas<'_>,
    dp_x: usize,
    dp_y: usize,
    dp_w: usize,
    dp_h: usize,
    photo_idx: u8,
    dark: bool,
) {
    let s = canvas.dpi_scale();
    let px = dp_x * s;
    let py = dp_y * s;
    let pw = dp_w * s;
    let ph = dp_h * s;

    let base = match photo_idx % (PHOTO_LIBRARY_COUNT as u8) {
        0 => if dark { Color::rgb(138, 108, 56) } else { Color::rgb(214, 186, 130) },
        1 => Color::rgb(48, 82, 142),
        2 => Color::rgb(212, 142, 86),
        3 => Color::rgb(98, 148, 182),
        4 => Color::rgb(122, 54, 118),
        _ => Color::rgb(174, 98, 62),
    };
    canvas.fill_rect(px, py, pw, ph, base);
    // Warm sunlit top-left glow + deep ochre right glow + soft marble bottom glow (matches Middle Reference Phone!)
    canvas.draw_radial_glow(
        (px + pw / 4) as isize,
        (py + ph / 6) as isize,
        (pw / 2) as isize,
        Color::rgb(248, 224, 162),
        145,
    );
    canvas.draw_radial_glow(
        (px + (pw * 4) / 5) as isize,
        (py + (ph * 2) / 5) as isize,
        (pw / 2) as isize,
        Color::rgb(142, 92, 34),
        140,
    );
    canvas.draw_radial_glow(
        (px + pw / 2) as isize,
        (py + (ph * 5) / 6) as isize,
        (pw / 2) as isize,
        Color::rgb(218, 210, 198),
        125,
    );
    canvas.draw_radial_glow(
        (px + (pw * 5) / 6) as isize,
        (py + (ph * 3) / 4) as isize,
        (pw / 3) as isize,
        Color::rgb(196, 118, 72),
        110,
    );
}

fn apply_photo_style(c: Color, style: PhotoStylePreset, adjust_level: u8) -> Color {
    let delta: i16 = match adjust_level % 4 {
        0 => -18,
        1 => 0,
        2 => 14,
        _ => 26,
    };
    let mut r = (i16::from(c.r) + delta).clamp(0, 255) as u8;
    let mut g = (i16::from(c.g) + delta).clamp(0, 255) as u8;
    let mut b = (i16::from(c.b) + delta).clamp(0, 255) as u8;

    match style {
        PhotoStylePreset::Standard => Color::rgb(r, g, b),
        PhotoStylePreset::AmberGold => {
            r = r.saturating_add(16);
            g = g.saturating_add(6);
            b = b.saturating_sub(18);
            Color::rgb(r, g, b)
        }
        PhotoStylePreset::Vivid => {
            let avg = ((u16::from(r) + u16::from(g) + u16::from(b)) / 3) as i16;
            r = (i16::from(r) + (i16::from(r) - avg) / 3).clamp(0, 255) as u8;
            g = (i16::from(g) + (i16::from(g) - avg) / 3).clamp(0, 255) as u8;
            b = (i16::from(b) + (i16::from(b) - avg) / 3).clamp(0, 255) as u8;
            Color::rgb(r, g, b)
        }
        PhotoStylePreset::Noir => {
            let luma = ((u16::from(r) * 77 + u16::from(g) * 150 + u16::from(b) * 29) >> 8) as u8;
            Color::rgb(luma, luma, luma)
        }
    }
}

fn draw_undo_redo_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color, redo: bool) {
    // Curved horizontal arrow (`↶` or `↷`)
    canvas.fill_rounded_rect((cx - 5) * s, (cy - 3) * s, 10 * s, 2 * s, s, col);
    canvas.fill_rounded_rect((cx - 4) * s, (cy + 2) * s, 8 * s, 2 * s, s, col);
    if redo {
        canvas.fill_rect((cx + 3) * s, (cy - 5) * s, 2 * s, 5 * s, col);
        canvas.fill_rect((cx + 4) * s, (cy - 2) * s, 2 * s, 5 * s, col);
    } else {
        canvas.fill_rect((cx - 5) * s, (cy - 5) * s, 2 * s, 5 * s, col);
        canvas.fill_rect((cx - 6) * s, (cy - 2) * s, 2 * s, 5 * s, col);
    }
}

fn draw_cleanup_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    // Tilted eraser capsule + sparkle dot
    canvas.fill_rounded_rect((cx - 7) * s, (cy - 5) * s, 12 * s, 10 * s, 3 * s, col);
    canvas.fill_rect((cx - 3) * s, (cy + 6) * s, 10 * s, 2 * s, col);
    canvas.fill_rounded_rect((cx + 5) * s, (cy - 7) * s, 3 * s, 3 * s, s, col);
}

fn draw_extend_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    // Inner square + outer dashed expand ticks (matches Left Reference Phone `Extend` icon!)
    canvas.fill_rounded_rect((cx - 6) * s, (cy - 6) * s, 12 * s, 12 * s, 2 * s, col);
    canvas.fill_rect((cx - 4) * s, (cy - 4) * s, 8 * s, 8 * s, Color::rgb(236, 238, 244));
    // Outer dashed ticks
    for d in [-8i32, 7] {
        let ux = (cx as i32 + d) as usize;
        canvas.fill_rect(ux * s, (cy - 3) * s, 2 * s, 2 * s, col);
        canvas.fill_rect(ux * s, (cy + 2) * s, 2 * s, 2 * s, col);
        let uy = (cy as i32 + d) as usize;
        canvas.fill_rect((cx - 3) * s, uy * s, 2 * s, 2 * s, col);
        canvas.fill_rect((cx + 2) * s, uy * s, 2 * s, 2 * s, col);
    }
}

fn draw_reframe_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    // Outward 3-way framing arrows (matches Left Reference Phone `Reframe` icon!)
    canvas.fill_rect((cx - 1) * s, (cy - 7) * s, 2 * s, 9 * s, col);
    canvas.fill_rect((cx - 3) * s, (cy - 6) * s, 6 * s, 2 * s, col);
    canvas.fill_rect((cx - 7) * s, (cy + 2) * s, 14 * s, 2 * s, col);
    canvas.fill_rect((cx - 7) * s, (cy + 1) * s, 2 * s, 5 * s, col);
    canvas.fill_rect((cx + 5) * s, (cy + 1) * s, 2 * s, 5 * s, col);
}

fn draw_bottom_tab_glyph(
    canvas: &mut FramebufferCanvas<'_>,
    tab: EditorTab,
    cx: usize,
    cy: usize,
    s: usize,
    col: Color,
) {
    match tab {
        EditorTab::Styles => {
            for r in 0..3usize {
                for c in 0..3usize {
                    canvas.fill_rect((cx - 5 + c * 4) * s, (cy - 5 + r * 4) * s, 2 * s, 2 * s, col);
                }
            }
        }
        EditorTab::Live => {
            canvas.fill_rounded_rect((cx - 6) * s, (cy - 6) * s, 12 * s, 12 * s, 6 * s, col);
            canvas.fill_rounded_rect((cx - 4) * s, (cy - 4) * s, 8 * s, 8 * s, 4 * s, Color::rgb(228, 232, 240));
            canvas.fill_rounded_rect((cx - 2) * s, (cy - 2) * s, 4 * s, 4 * s, 2 * s, col);
        }
        EditorTab::Adjust => {
            canvas.fill_rounded_rect((cx - 5) * s, (cy - 5) * s, 10 * s, 10 * s, 5 * s, col);
            canvas.fill_rect((cx - 1) * s, (cy - 8) * s, 2 * s, 2 * s, col);
            canvas.fill_rect((cx - 1) * s, (cy + 6) * s, 2 * s, 2 * s, col);
            canvas.fill_rect((cx - 8) * s, (cy - 1) * s, 2 * s, 2 * s, col);
            canvas.fill_rect((cx + 6) * s, (cy - 1) * s, 2 * s, 2 * s, col);
        }
        EditorTab::Crop => {
            canvas.fill_rect((cx - 5) * s, (cy - 7) * s, 2 * s, 12 * s, col);
            canvas.fill_rect((cx - 7) * s, (cy + 3) * s, 14 * s, 2 * s, col);
            canvas.fill_rect((cx - 7) * s, (cy - 5) * s, 12 * s, 2 * s, col);
            canvas.fill_rect((cx + 3) * s, (cy - 5) * s, 2 * s, 12 * s, col);
        }
        EditorTab::Tools => {
            // Crisp gear/tool wheel icon matching Left Reference Phone!
            canvas.fill_rounded_rect((cx - 5) * s, (cy - 5) * s, 10 * s, 10 * s, 5 * s, col);
            canvas.fill_rounded_rect((cx - 2) * s, (cy - 2) * s, 4 * s, 4 * s, 2 * s, Color::rgb(220, 224, 234));
            canvas.fill_rect((cx - 1) * s, (cy - 7) * s, 2 * s, 2 * s, col);
            canvas.fill_rect((cx - 1) * s, (cy + 5) * s, 2 * s, 2 * s, col);
            canvas.fill_rect((cx - 7) * s, (cy - 1) * s, 2 * s, 2 * s, col);
            canvas.fill_rect((cx + 5) * s, (cy - 1) * s, 2 * s, 2 * s, col);
        }
    }
}

fn draw_x_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    for d in -5i32..=5 {
        let x1 = (cx as i32 + d) as usize;
        let y1 = (cy as i32 + d) as usize;
        let y2 = (cy as i32 - d) as usize;
        canvas.fill_rect(x1 * s, y1 * s, 2 * s, 2 * s, col);
        canvas.fill_rect(x1 * s, y2 * s, 2 * s, 2 * s, col);
    }
}

fn draw_check_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    for i in 0..4usize {
        canvas.fill_rect((cx - 5 + i) * s, (cy + i) * s, 2 * s, 2 * s, col);
    }
    for i in 0..8usize {
        canvas.fill_rect((cx - 2 + i) * s, (cy + 3 - i) * s, 2 * s, 2 * s, col);
    }
}

fn format_shots_label<'a>(buf: &'a mut [u8; 32], shots: u32) -> &'a str {
    let prefix = b"Camera Captures: ";
    let mut n = prefix.len();
    buf[..n].copy_from_slice(prefix);
    let mut digits = [0u8; 10];
    let mut dlen = 0usize;
    let mut v = shots;
    if v == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while v > 0 && dlen < 10 {
            digits[dlen] = b'0' + (v % 10) as u8;
            v /= 10;
            dlen += 1;
        }
    }
    while dlen > 0 && n < buf.len() {
        dlen -= 1;
        buf[n] = digits[dlen];
        n += 1;
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("Camera Captures: 0")
}
