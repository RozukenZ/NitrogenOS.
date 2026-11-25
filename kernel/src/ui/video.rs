//! Stage-48 Native iOS-Style Video Player & Background Dynamic Island Video PiP!
//! Features:
//! 1. Full-Screen iOS AVPlayer (`PhotosView::VideoPlayer`) with live animated procedural video,
//!    top floating glass Close / PiP-Minimize / Mute buttons, tap-to-toggle center `-5s / Play-Pause / +5s`,
//!    and draggable bottom duration scrubber bar!
//! 2. Background Dynamic Island Video PiP (exact match to user mockup!):
//!    - Rounded frosted card at top of Home Screen (`x = 58..302, y = 6..182 dp`)
//!    - Top draggable/tappable video duration scrubber pill (`"Durasi video yang bisa digeser geser"`)
//!    - Rounded live video viewport underneath (`"Video disini"`)
//!    - **Tap-to-Reveal Controls:** Clean unobstructed video by default (`island_controls_visible == false`);
//!      tapping the video reveals circular `-5s`, `Play/Pause`, `+5s`, Expand (`⤢`), and Close (`×`)!

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_centered, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::music::{MUSIC_ACCENT_CORAL, MUSIC_ACCENT_RED_ORANGE};
use crate::ui::video_assets;
use crate::ui::SystemQuickState;

pub const VIDEO_LIBRARY_COUNT: usize = 3;

/// Stage-49: Dedicated 32 MiB Orange Pi 5 Media RAM region (`0x4900_0000..0x4B00_0000`),
/// mapped inside the first 1 GiB EL1 RAM table (`0x4000_0000..0x7FFF_FFFF`) and reserved
/// away from `BitmapFrameAllocator` + FHD VRAM (`0x4200_0000..0x48A0_0000`).
/// QEMU loads `assets/packed/video_douyin2026.nvid` straight here via `-device loader`
/// with **0 bytes** added to kernel `.rodata`!
pub const NVID_MEDIA_RAM_BASE: usize = 0x4900_0000;
pub const NVID_MEDIA_RAM_SIZE_BYTES: usize = 32 * 1024 * 1024;
pub const NVID_HEADER_BYTES: usize = 40;

/// Parsed header of a `NVID v1` packed video + IMA-ADPCM audio container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvidHeader {
    pub version: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub frame_count: u32,
    pub duration_ms: u32,
    pub audio_offset: u32,
    pub audio_len: u32,
    pub audio_sample_rate: u32,
}

impl NvidHeader {
    #[inline]
    fn read_le_u32(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    }

    /// Parses and bounds-validates a `NVID v1` container header against `bytes.len()`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < NVID_HEADER_BYTES || &bytes[0..4] != b"NVID" {
            return None;
        }
        let version = Self::read_le_u32(bytes, 4);
        let width = Self::read_le_u32(bytes, 8);
        let height = Self::read_le_u32(bytes, 12);
        let fps = Self::read_le_u32(bytes, 16);
        let frame_count = Self::read_le_u32(bytes, 20);
        let duration_ms = Self::read_le_u32(bytes, 24);
        let audio_offset = Self::read_le_u32(bytes, 28);
        let audio_len = Self::read_le_u32(bytes, 32);
        let audio_sample_rate = Self::read_le_u32(bytes, 36);

        if version != 1
            || width == 0
            || width > 1920
            || height == 0
            || height > 1920
            || fps == 0
            || fps > 60
            || frame_count == 0
        {
            return None;
        }

        let frame_bytes = (width as usize).checked_mul(height as usize)?.checked_mul(2)?;
        let video_end = NVID_HEADER_BYTES.checked_add(frame_bytes.checked_mul(frame_count as usize)?)?;
        if video_end > bytes.len() {
            return None;
        }
        let audio_end = (audio_offset as usize).checked_add(audio_len as usize)?;
        if audio_end > bytes.len() {
            return None;
        }

        Some(Self {
            version,
            width,
            height,
            fps,
            frame_count,
            duration_ms,
            audio_offset,
            audio_len,
            audio_sample_rate,
        })
    }

    #[inline]
    pub const fn frame_bytes_size(&self) -> usize {
        (self.width as usize) * (self.height as usize) * 2
    }

    #[inline]
    pub const fn frame_index_for_ms(&self, elapsed_ms: u32) -> u32 {
        if self.frame_count == 0 {
            return 0;
        }
        (((elapsed_ms as u64) * (self.fps as u64) / 1000) as u32) % self.frame_count
    }

    /// Returns the raw little-endian RGB565 slice for `frame_idx`.
    pub fn frame_rgb565<'a>(&self, bytes: &'a [u8], frame_idx: u32) -> Option<&'a [u8]> {
        if self.frame_count == 0 {
            return None;
        }
        let idx = (frame_idx % self.frame_count) as usize;
        let fbytes = self.frame_bytes_size();
        let start = NVID_HEADER_BYTES.checked_add(idx.checked_mul(fbytes)?)?;
        let end = start.checked_add(fbytes)?;
        bytes.get(start..end)
    }

    /// Returns the packed 4-bit IMA-ADPCM soundtrack slice (may be empty if muted/silent).
    pub fn audio_adpcm<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let start = self.audio_offset as usize;
        let end = start.saturating_add(self.audio_len as usize);
        bytes.get(start..end).unwrap_or(&[])
    }
}

/// Probes Orange Pi 5 Media RAM (`0x4900_0000`) for a pre-loaded `NVID v1` user video container.
/// Returns `None` cleanly on host tests or if QEMU was started without the `.nvid` loader file.
pub fn probe_loaded_nvid() -> Option<(&'static [u8], NvidHeader)> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        // SAFETY: `NVID_MEDIA_RAM_BASE..+32 MiB` is identity-mapped Normal Cacheable RAM in
        // `arch/aarch64/mmu.rs` and marked `MemoryKind::Reserved` in `lib.rs` before `mm::init`.
        let hdr_probe = unsafe {
            core::slice::from_raw_parts(NVID_MEDIA_RAM_BASE as *const u8, NVID_HEADER_BYTES)
        };
        if &hdr_probe[0..4] != b"NVID" {
            return None;
        }
        let width = NvidHeader::read_le_u32(hdr_probe, 8) as usize;
        let height = NvidHeader::read_le_u32(hdr_probe, 12) as usize;
        let frame_count = NvidHeader::read_le_u32(hdr_probe, 20) as usize;
        let audio_offset = NvidHeader::read_le_u32(hdr_probe, 28) as usize;
        let audio_len = NvidHeader::read_le_u32(hdr_probe, 32) as usize;

        let video_end = NVID_HEADER_BYTES
            .checked_add(width.checked_mul(height)?.checked_mul(2)?.checked_mul(frame_count)?)?;
        let audio_end = audio_offset.checked_add(audio_len)?;
        let total_len = video_end.max(audio_end);
        if total_len < NVID_HEADER_BYTES || total_len > NVID_MEDIA_RAM_SIZE_BYTES {
            return None;
        }
        let blob = unsafe {
            core::slice::from_raw_parts(NVID_MEDIA_RAM_BASE as *const u8, total_len)
        };
        let hdr = NvidHeader::parse(blob)?;
        Some((blob, hdr))
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        None
    }
}

/// Returns the loaded user video's IMA-ADPCM soundtrack slice + sample rate (e.g. `22050 Hz`), if present!
pub fn active_user_video_audio() -> Option<(&'static [u8], u32)> {
    let (blob, hdr) = probe_loaded_nvid()?;
    let adpcm = hdr.audio_adpcm(blob);
    if adpcm.is_empty() || hdr.audio_sample_rate == 0 {
        None
    } else {
        Some((adpcm, hdr.audio_sample_rate))
    }
}

/// Metadata for each playable video clip in the NitrogenOS Photos & Videos library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoClipMeta {
    pub title: &'static str,
    pub duration_ms: u32,
    pub duration_label: &'static str,
    pub accent: Color,
}

/*
 KODE LAMA STAGE-48 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const VIDEO_LIBRARY: [VideoClipMeta; VIDEO_LIBRARY_COUNT] = [
 //     VideoClipMeta { title: "Aurora Drift", duration_ms: 45_000, duration_label: "0:45", accent: Color::rgb(56, 189, 248) },
 //     VideoClipMeta { title: "Sunset Coast", duration_ms: 72_000, duration_label: "1:12", accent: Color::rgb(251, 146, 60) },
 //     VideoClipMeta { title: "Cyber Neon", duration_ms: 30_000, duration_label: "0:30", accent: Color::rgb(232, 121, 249) },
 // ];
 // KENAPA DIGANTI DI STAGE-49:
 // User menaruh video asli `assets/video/Douyin 2026.mp4` (`1280x720`, 0:32)! Kita masukkan sebagai
 // Clip #0 (`"Douyin 2026"`) supaya langsung jadi video utama di Photos Gallery, Full-Screen iOS
 // Video Player, dan Background Dynamic Island Video PiP lengkap dengan frame video & suara aslinya!
 */
pub const VIDEO_LIBRARY: [VideoClipMeta; VIDEO_LIBRARY_COUNT] = [
    VideoClipMeta {
        title: video_assets::USER_VIDEO_TITLE,
        duration_ms: video_assets::USER_VIDEO_DURATION_MS,
        duration_label: video_assets::USER_VIDEO_DURATION_LABEL,
        accent: Color::rgb(244, 63, 94),
    },
    VideoClipMeta {
        title: "Aurora Drift",
        duration_ms: 45_000,
        duration_label: "0:45",
        accent: Color::rgb(56, 189, 248),
    },
    VideoClipMeta {
        title: "Sunset Coast",
        duration_ms: 72_000,
        duration_label: "1:12",
        accent: Color::rgb(251, 146, 60),
    },
];

/// Interactive actions for the full-screen iOS Video Player (`PhotosView::VideoPlayer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoPlayerAction {
    CloseToGallery,
    MinimizeToIslandPiP,
    ToggleMute,
    ToggleFullscreenControls,
    PlayPause,
    SeekDeltaSec(i8),
    SeekRatioX1000(u32),
    NextVideo,
}

/// Interactive actions for the Home Screen Background Dynamic Island Video PiP!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoIslandAction {
    /// Drag or tap the top duration scrubber pill (`0..=1000`).
    ScrubRatioX1000(u32),
    /// Tap the live video area to reveal (or hide) `-5s / Play-Pause / +5s` controls!
    ToggleControls,
    /// Center Play / Pause button (only active after tapping to reveal controls!).
    PlayPause,
    /// Rewind `-5s` or Forward `+5s` (only active after tapping to reveal controls!).
    SeekDeltaSec(i8),
    /// Expand back into full-screen iOS Video Player (`ActiveApp::Photos`).
    ExpandFullscreen,
    /// Stop background video & collapse Dynamic Island.
    CloseBackgroundVideo,
}

/// Zero-heap persistent playback state shared between full-screen iOS Video Player & Dynamic Island PiP!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoPlayerState {
    pub active_video: u8,
    /// `true` while a video session is active (continues playing in Dynamic Island when minimized to Home!).
    pub session_active: bool,
    pub playing: bool,
    pub muted: bool,
    pub elapsed_ms: u32,
    pub duration_ms: u32,
    /// Full-screen iOS AVPlayer HUD visibility (tap canvas to show/hide).
    pub fullscreen_controls_visible: bool,
    /// Background Dynamic Island Video PiP overlay controls (`false` by default -> user MUST tap video first!).
    pub island_controls_visible: bool,
}

impl VideoPlayerState {
    pub const fn default_idle() -> Self {
        Self {
            active_video: 0,
            session_active: false,
            playing: false,
            muted: false,
            elapsed_ms: 0,
            duration_ms: VIDEO_LIBRARY[0].duration_ms,
            fullscreen_controls_visible: true,
            island_controls_visible: false,
        }
    }

    pub const fn current_clip(&self) -> VideoClipMeta {
        VIDEO_LIBRARY[(self.active_video as usize) % VIDEO_LIBRARY_COUNT]
    }

    /// Returns `true` when the Home Screen should display the expanded Dynamic Island Video PiP!
    pub const fn show_in_dynamic_island(&self) -> bool {
        self.session_active
    }

    pub fn open_and_play(&mut self, idx: u8) {
        let i = (idx as usize) % VIDEO_LIBRARY_COUNT;
        self.active_video = i as u8;
        self.duration_ms = VIDEO_LIBRARY[i].duration_ms;
        self.elapsed_ms = 0;
        self.session_active = true;
        self.playing = true;
        self.fullscreen_controls_visible = true;
        self.island_controls_visible = false;
    }

    pub fn toggle_play_pause(&mut self) {
        if !self.session_active {
            self.session_active = true;
        }
        self.playing = !self.playing;
    }

    /// Seeks forward or backward by `delta_sec` seconds (e.g. `-5` or `+5`), clamped to `0..=duration_ms`.
    pub fn skip_seconds(&mut self, delta_sec: i8) {
        let delta_ms = i64::from(delta_sec) * 1000;
        let next = (i64::from(self.elapsed_ms) + delta_ms).clamp(0, i64::from(self.duration_ms));
        self.elapsed_ms = next as u32;
    }

    pub fn seek_ratio_x1000(&mut self, ratio: u32) {
        let r = ratio.min(1000) as u64;
        self.elapsed_ms = ((u64::from(self.duration_ms) * r) / 1000) as u32;
    }

    pub fn advance_ms(&mut self, dt_ms: u32) {
        if !self.playing || self.duration_ms == 0 {
            return;
        }
        let next = self.elapsed_ms.saturating_add(dt_ms);
        if next >= self.duration_ms {
            self.elapsed_ms = next % self.duration_ms;
        } else {
            self.elapsed_ms = next;
        }
    }

    pub fn progress_x1000(&self) -> u32 {
        if self.duration_ms == 0 {
            return 0;
        }
        ((u64::from(self.elapsed_ms) * 1000) / u64::from(self.duration_ms)).min(1000) as u32
    }

    pub fn stop_and_reset(&mut self) {
        self.playing = false;
        self.session_active = false;
        self.elapsed_ms = 0;
        self.island_controls_visible = false;
    }

    pub fn next_video(&mut self) {
        let next = (self.active_video + 1) % (VIDEO_LIBRARY_COUNT as u8);
        self.open_and_play(next);
    }
}

/// Geometry constants for the Background Dynamic Island Video PiP (exact mockup proportions in logical dp!).
pub const ISLAND_CARD_X: usize = 58;
pub const ISLAND_CARD_Y: usize = 6;
pub const ISLAND_CARD_W: usize = 244;
pub const ISLAND_CARD_H: usize = 176;

pub const ISLAND_SCRUB_X: usize = 66;
pub const ISLAND_SCRUB_Y: usize = 12;
pub const ISLAND_SCRUB_W: usize = 228;
pub const ISLAND_SCRUB_H: usize = 24;

pub const ISLAND_VIDEO_X: usize = 82;
pub const ISLAND_VIDEO_Y: usize = 44;
pub const ISLAND_VIDEO_W: usize = 196;
pub const ISLAND_VIDEO_H: usize = 128;

/// Hit-tests the Home Screen Background Dynamic Island Video PiP (`x, y` in logical `360x640 dp`).
/// Enforces the exact UX requested by the user:
/// - Top pill (`y = 10..40`): ALWAYS draggable/tappable to scrub video duration!
/// - Video box (`y = 42..176`):
///   - When `island_controls_visible == false`: ANY tap reveals the controls (`ToggleControls`)!
///   - When `island_controls_visible == true`: hits `-5s`, `Play/Pause`, `+5s`, Expand (`⤢`), Close (`×`), or hides controls!
pub fn hit_test_dynamic_island_video_pip(
    video: &VideoPlayerState,
    x: u16,
    y: u16,
) -> Option<VideoIslandAction> {
    if !video.show_in_dynamic_island() {
        return None;
    }
    let x = usize::from(x);
    let y = usize::from(y);
    if !(ISLAND_CARD_X..=ISLAND_CARD_X + ISLAND_CARD_W).contains(&x)
        || !(ISLAND_CARD_Y..=ISLAND_CARD_Y + ISLAND_CARD_H).contains(&y)
    {
        return None;
    }

    // 1. Top draggable duration scrubber pill ("Durasi video yang bisa digeser geser")
    if (ISLAND_SCRUB_Y.saturating_sub(2)..=ISLAND_SCRUB_Y + ISLAND_SCRUB_H + 4).contains(&y)
        && (ISLAND_SCRUB_X..=ISLAND_SCRUB_X + ISLAND_SCRUB_W).contains(&x)
    {
        let ratio = (((x - ISLAND_SCRUB_X) * 1000) / ISLAND_SCRUB_W.max(1)).min(1000) as u32;
        return Some(VideoIslandAction::ScrubRatioX1000(ratio));
    }

    // 2. Rounded Video Viewport ("Video disini")
    if (ISLAND_VIDEO_Y..=ISLAND_VIDEO_Y + ISLAND_VIDEO_H).contains(&y)
        && (ISLAND_VIDEO_X..=ISLAND_VIDEO_X + ISLAND_VIDEO_W).contains(&x)
    {
        if !video.island_controls_visible {
            // Must tap first before Play/+5s/-5s icons appear!
            return Some(VideoIslandAction::ToggleControls);
        }
        // Top-left `[ × ]` stop & collapse background video (`x: 86..118, y: 48..76`)
        if (48..=76).contains(&y) && (86..=118).contains(&x) {
            return Some(VideoIslandAction::CloseBackgroundVideo);
        }
        // Top-right `[ ⤢ ]` expand back to full-screen iOS Video Player (`x: 242..274, y: 48..76`)
        if (48..=76).contains(&y) && (242..=274).contains(&x) {
            return Some(VideoIslandAction::ExpandFullscreen);
        }
        // Center transport row (`y = 84..134`): [ -5s ]  [ Play/Pause ]  [ +5s ]
        if (84..=134).contains(&y) {
            if (96..154).contains(&x) {
                return Some(VideoIslandAction::SeekDeltaSec(-5));
            }
            if (154..206).contains(&x) {
                return Some(VideoIslandAction::PlayPause);
            }
            if (206..264).contains(&x) {
                return Some(VideoIslandAction::SeekDeltaSec(5));
            }
        }
        // Tapping empty space inside video hides controls cleanly again!
        return Some(VideoIslandAction::ToggleControls);
    }

    // Tapping outer card margin toggles controls off if open
    if video.island_controls_visible {
        Some(VideoIslandAction::ToggleControls)
    } else {
        Some(VideoIslandAction::ToggleControls)
    }
}

/// Computes `0..=1000` scrubber ratio when user drags horizontally across the Dynamic Island top duration pill!
pub fn island_scrub_ratio_for_x(x: u16) -> u32 {
    let ux = usize::from(x);
    let clamped = ux.clamp(ISLAND_SCRUB_X, ISLAND_SCRUB_X + ISLAND_SCRUB_W);
    (((clamped - ISLAND_SCRUB_X) * 1000) / ISLAND_SCRUB_W.max(1)).min(1000) as u32
}

/// Hit-tests the full-screen iOS Video Player (`PhotosView::VideoPlayer`).
pub fn hit_test_ios_video_player(
    video: &VideoPlayerState,
    x: u16,
    y: u16,
) -> Option<VideoPlayerAction> {
    let x = usize::from(x);
    let y = usize::from(y);
    if y >= 618 {
        return None;
    }

    if !video.fullscreen_controls_visible {
        // Any tap on clean cinema screen brings back iOS HUD controls!
        return Some(VideoPlayerAction::ToggleFullscreenControls);
    }

    // 1. Top floating iOS glass buttons (`y = 42..84`): [ × ] [ PiP ] ... [ Next ] [ Mute ]
    if (42..=84).contains(&y) {
        if (14..=56).contains(&x) {
            return Some(VideoPlayerAction::CloseToGallery);
        }
        if (62..=114).contains(&x) {
            return Some(VideoPlayerAction::MinimizeToIslandPiP);
        }
        if (254..=298).contains(&x) {
            return Some(VideoPlayerAction::NextVideo);
        }
        if (302..=346).contains(&x) {
            return Some(VideoPlayerAction::ToggleMute);
        }
    }

    // 2. Center Transport Row (`y = 280..360`): [ -5s ]  [ Play/Pause ]  [ +5s ]
    if (280..=360).contains(&y) {
        if (56..136).contains(&x) {
            return Some(VideoPlayerAction::SeekDeltaSec(-5));
        }
        if (140..220).contains(&x) {
            return Some(VideoPlayerAction::PlayPause);
        }
        if (224..304).contains(&x) {
            return Some(VideoPlayerAction::SeekDeltaSec(5));
        }
    }

    // 3. Bottom iOS Glass Duration Scrubber (`x = 28..332, y = 550..596`)
    if (550..=598).contains(&y) && (24..=336).contains(&x) {
        let clamped = x.clamp(32, 328);
        let ratio = (((clamped - 32) * 1000) / 296).min(1000) as u32;
        return Some(VideoPlayerAction::SeekRatioX1000(ratio));
    }

    // 4. Tapping cinema viewport toggles HUD visibility cleanly!
    Some(VideoPlayerAction::ToggleFullscreenControls)
}

/// Renders the **Background Dynamic Island Video PiP** at the top of the Home Screen
/// (exact visual structure of user's mockup: rounded light/dark frosted card + top draggable
/// duration scrubber pill + rounded live video box + tap-to-reveal `-5s / Play-Pause / +5s`!).
pub fn render_dynamic_island_video_pip(
    canvas: &mut FramebufferCanvas<'_>,
    video: &VideoPlayerState,
    quick: &SystemQuickState,
) {
    if !video.show_in_dynamic_island() {
        return;
    }
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    if lw < 320 {
        return;
    }

    /*
     KODE LAMA STAGE-48 (BG ABU-ABU TERANG & TOMBOL PLAY PUTIH — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
     // let dark = quick.dark_mode;
     // let card_bg = if dark { Color::rgb(26, 30, 42) } else { Color::rgb(206, 214, 224) };
     // let card_border = if dark { Color::rgb(58, 66, 86) } else { Color::rgb(232, 238, 246) };
     // let scrub_bg = if dark { Color::rgb(46, 50, 64) } else { Color::rgb(106, 108, 114) };
     // let scrub_fill = if dark { Color::NITROGEN_ACCENT } else { Color::rgb(245, 247, 252) };
     // canvas.fill_rounded_rect_alpha(158 * s, 86 * s, 44 * s, 44 * s, 22 * s, Color::rgb(245, 248, 255), 76);
     //
     // KENAPA DIGANTI DI STAGE-49 POLISH:
     // User meminta Dynamic Island Video PiP menggunakan background **Hitam OLED Dynamic Island asli**
     // (`Color::rgb(6, 9, 16)`) agar menyatu elegan dengan notch/Dynamic Island, serta tombol Play/Pause
     // (dan aksen bar durasi) memakai **warna merah-oranye / coral khas aplikasi Music**
     // (`MUSIC_ACCENT_RED_ORANGE` & `MUSIC_ACCENT_CORAL`) agar seluruh media player NitrogenOS serasi!
     */
    let _ = quick;
    let card_bg = Color::rgb(6, 9, 16); // Authentic OLED Dynamic Island Pitch Black!
    let card_border = Color::rgb(34, 38, 50);
    let scrub_bg = Color::rgb(24, 26, 36);
    let scrub_fill = MUSIC_ACCENT_CORAL;

    // 1. Soft elevation shadow + Pure Black Dynamic Island Container (`58..302, 6..182 dp`)
    canvas.fill_rounded_rect_alpha(
        (ISLAND_CARD_X + 2) * s,
        (ISLAND_CARD_Y + 5) * s,
        ISLAND_CARD_W * s,
        ISLAND_CARD_H * s,
        26 * s,
        Color::rgb(0, 0, 0),
        115,
    );
    canvas.fill_rounded_rect(
        ISLAND_CARD_X * s,
        ISLAND_CARD_Y * s,
        ISLAND_CARD_W * s,
        ISLAND_CARD_H * s,
        26 * s,
        card_border,
    );
    canvas.fill_rounded_rect(
        (ISLAND_CARD_X + 1) * s,
        (ISLAND_CARD_Y + 1) * s,
        (ISLAND_CARD_W - 2) * s,
        (ISLAND_CARD_H - 2) * s,
        25 * s,
        card_bg,
    );

    // 2. Top Draggable Duration Scrubber Pill ("Durasi video yang bisa digeser geser"!)
    canvas.fill_rounded_rect(
        ISLAND_SCRUB_X * s,
        ISLAND_SCRUB_Y * s,
        ISLAND_SCRUB_W * s,
        ISLAND_SCRUB_H * s,
        12 * s,
        scrub_bg,
    );
    let prog = video.progress_x1000();
    let track_x = ISLAND_SCRUB_X + 10;
    let track_w = ISLAND_SCRUB_W - 76;
    let track_y = ISLAND_SCRUB_Y + 10;
    canvas.fill_rounded_rect(track_x * s, track_y * s, track_w * s, 4 * s, 2 * s, Color::rgb(54, 46, 52));
    let fill_w = ((track_w * (prog as usize)) / 1000).clamp(4, track_w);
    canvas.fill_rounded_rect(track_x * s, track_y * s, fill_w * s, 4 * s, 2 * s, scrub_fill);
    // Draggable circular scrubber handle with Music Red-Orange ring + crisp white core!
    let knob_x = (track_x + fill_w).saturating_sub(6).clamp(track_x, track_x + track_w - 10);
    canvas.fill_rounded_rect(knob_x * s, (ISLAND_SCRUB_Y + 6) * s, 12 * s, 12 * s, 6 * s, MUSIC_ACCENT_RED_ORANGE);
    canvas.fill_rounded_rect((knob_x + 3) * s, (ISLAND_SCRUB_Y + 9) * s, 6 * s, 6 * s, 3 * s, Color::TEXT_PRIMARY);

    // Live `M:SS` elapsed duration label on right end of scrubber pill
    let mut tbuf = [0u8; 8];
    let tstr = format_m_ss(&mut tbuf, video.elapsed_ms / 1000);
    draw_ui_text(
        canvas,
        ISLAND_SCRUB_X + ISLAND_SCRUB_W - 56,
        ISLAND_SCRUB_Y + 6,
        tstr,
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        245,
        false,
    );

    // 3. Rounded Live Video Viewport ("Video disini" — `82..278, 44..172 dp`)
    render_video_frame(
        canvas,
        ISLAND_VIDEO_X,
        ISLAND_VIDEO_Y,
        ISLAND_VIDEO_W,
        ISLAND_VIDEO_H,
        20,
        video.active_video,
        video.elapsed_ms,
    );

    // 4. Tap-to-Reveal Controls Overlay (HIDDEN until user taps the video!)
    if video.island_controls_visible {
        canvas.fill_rounded_rect_alpha(
            ISLAND_VIDEO_X * s,
            ISLAND_VIDEO_Y * s,
            ISLAND_VIDEO_W * s,
            ISLAND_VIDEO_H * s,
            20 * s,
            Color::rgb(6, 8, 14),
            126,
        );

        // Top-left `[ × ]` close & collapse Dynamic Island
        canvas.fill_rounded_rect_alpha(90 * s, 50 * s, 24 * s, 24 * s, 12 * s, Color::rgb(28, 32, 44), 210);
        draw_mini_x(canvas, 102, 62, s, Color::TEXT_PRIMARY);

        // Top-right `[ ⤢ ]` expand back to full-screen iOS Video Player
        canvas.fill_rounded_rect_alpha(246 * s, 50 * s, 24 * s, 24 * s, 12 * s, Color::rgb(28, 32, 44), 210);
        draw_mini_expand(canvas, 258, 62, s, Color::TEXT_PRIMARY);

        // Center Row: `[ -5s ]`   `[ Play / Pause (Music Red-Orange Hero!) ]`   `[ +5s ]`
        // Left `-5s` button (`cx = 124, cy = 108, dia = 36 dp`)
        canvas.fill_rounded_rect_alpha(106 * s, 90 * s, 36 * s, 36 * s, 18 * s, Color::rgb(28, 22, 26), 205);
        draw_ui_text_centered(canvas, 106, 36, 102, "-5s", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

        // Center Play/Pause button (`cx = 180, cy = 108, dia = 44 dp`) — matched to Music App Red-Orange/Coral!
        let play_bg = if video.playing {
            MUSIC_ACCENT_RED_ORANGE
        } else {
            MUSIC_ACCENT_CORAL
        };
        canvas.fill_rounded_rect_alpha(155 * s, 83 * s, 50 * s, 50 * s, 25 * s, MUSIC_ACCENT_RED_ORANGE, 85);
        canvas.fill_rounded_rect(158 * s, 86 * s, 44 * s, 44 * s, 22 * s, play_bg);
        draw_play_or_pause_icon(canvas, 180, 108, video.playing, 7, s, Color::TEXT_PRIMARY);

        // Right `+5s` button (`cx = 236, cy = 108, dia = 36 dp`)
        canvas.fill_rounded_rect_alpha(218 * s, 90 * s, 36 * s, 36 * s, 18 * s, Color::rgb(28, 22, 26), 205);
        draw_ui_text_centered(canvas, 218, 36, 102, "+5s", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    } else if !video.playing {
        // Tiny unobtrusive paused pill in bottom-right corner so user knows playback is paused
        canvas.fill_rounded_rect_alpha(232 * s, 148 * s, 38 * s, 16 * s, 8 * s, Color::rgb(8, 10, 16), 175);
        draw_ui_text_centered(canvas, 232, 38, 151, "PAUSED", UiFontSize::Small, MUSIC_ACCENT_CORAL, 240, false);
    }
}

/// Renders the Full-Screen **iOS AVPlayer-Style Video Player** (`PhotosView::VideoPlayer`)!
pub fn render_ios_video_player(
    canvas: &mut FramebufferCanvas<'_>,
    video: &VideoPlayerState,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;

    // Pure OLED cinema canvas
    canvas.clear(Color::rgb(6, 7, 10));
    if lw < 240 || lh < 580 {
        return;
    }

    // Center 16:9 / 4:3 Cinema Viewport (`y = 128..492 dp`, `360x364 dp`)
    render_video_frame(canvas, 0, 128, lw, 364, 0, video.active_video, video.elapsed_ms);

    // Subtle top Dynamic Island bezel
    let iw = 104usize;
    canvas.fill_rounded_rect(((lw - iw) / 2) * s, 10 * s, iw * s, 22 * s, 11 * s, Color::rgb(4, 5, 8));

    if video.fullscreen_controls_visible {
        // 1. Top Floating iOS Glass Controls (`y = 44..80 dp`)
        // `[ × ]` Close to Gallery
        canvas.fill_rounded_rect_alpha(16 * s, 44 * s, 36 * s, 36 * s, 18 * s, Color::rgb(36, 40, 52), 215);
        draw_mini_x(canvas, 34, 62, s, Color::TEXT_PRIMARY);

        // `[ PiP ]` Minimize straight to Home Screen Background Dynamic Island Video PiP!
        canvas.fill_rounded_rect_alpha(60 * s, 44 * s, 52 * s, 36 * s, 18 * s, Color::rgb(36, 40, 52), 215);
        draw_ui_text_centered(canvas, 60, 52, 56, "PiP", UiFontSize::Small, Color::TEXT_PRIMARY, 250, false);

        // Center Title Pill
        let clip = video.current_clip();
        draw_ui_text_centered(canvas, 118, lw.saturating_sub(236), 55, clip.title, UiFontSize::Small, Color::TEXT_PRIMARY, 240, true);

        // Right `[ >> ]` Next Video & `[ Vol ]` Mute toggle
        canvas.fill_rounded_rect_alpha((lw - 102) * s, 44 * s, 42 * s, 36 * s, 18 * s, Color::rgb(36, 40, 52), 215);
        draw_ui_text_centered(canvas, lw - 102, 42, 56, "Next", UiFontSize::Small, Color::TEXT_PRIMARY, 240, false);

        let mute_bg = if video.muted { Color::ALERT_CRITICAL_RED } else { Color::rgb(36, 40, 52) };
        canvas.fill_rounded_rect_alpha((lw - 52) * s, 44 * s, 36 * s, 36 * s, 18 * s, mute_bg, 220);
        draw_ui_text_centered(
            canvas,
            lw - 52,
            36,
            56,
            if video.muted { "M" } else { "Vol" },
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            255,
            false,
        );

        // 2. Center iOS Transport Controls (`y = 286..354 dp`): [ -5s ]  [ Play/Pause (Music Red-Orange!) ]  [ +5s ]
        canvas.fill_rounded_rect_alpha(66 * s, 294 * s, 54 * s, 54 * s, 27 * s, Color::rgb(28, 22, 26), 190);
        draw_ui_text_centered(canvas, 66, 54, 314, "-5s", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, false);

        let fs_play_bg = if video.playing {
            MUSIC_ACCENT_RED_ORANGE
        } else {
            MUSIC_ACCENT_CORAL
        };
        canvas.fill_rounded_rect_alpha(142 * s, 282 * s, 76 * s, 76 * s, 38 * s, MUSIC_ACCENT_RED_ORANGE, 85);
        canvas.fill_rounded_rect(146 * s, 286 * s, 68 * s, 68 * s, 34 * s, fs_play_bg);
        draw_play_or_pause_icon(canvas, 180, 320, video.playing, 10, s, Color::TEXT_PRIMARY);

        canvas.fill_rounded_rect_alpha(240 * s, 294 * s, 54 * s, 54 * s, 27 * s, Color::rgb(28, 22, 26), 190);
        draw_ui_text_centered(canvas, 240, 54, 314, "+5s", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, false);

        // 3. Bottom iOS Floating Glass Scrubber Pill (`x = 16..344, y = 520..604 dp`)
        canvas.fill_rounded_rect_alpha(16 * s, 520 * s, (lw - 32) * s, 84 * s, 24 * s, Color::rgb(28, 22, 28), 220);
        canvas.stroke_rounded_rect_glass(16 * s, 520 * s, (lw - 32) * s, 84 * s, 24 * s, 50, 120);

        let mut el_buf = [0u8; 8];
        let mut rem_buf = [0u8; 8];
        let el_s = format_m_ss(&mut el_buf, video.elapsed_ms / 1000);
        let rem_sec = video.duration_ms.saturating_sub(video.elapsed_ms) / 1000;
        let rem_s = format_m_ss(&mut rem_buf, rem_sec);
        draw_ui_text(canvas, 32, 534, el_s, UiFontSize::Small, Color::rgb(220, 228, 242), 245, false);
        draw_ui_text_centered(canvas, 92, lw - 184, 534, "Swipe up for Dynamic Island PiP", UiFontSize::Small, Color::rgb(168, 178, 198), 220, false);
        draw_ui_text(canvas, lw - 66, 534, rem_s, UiFontSize::Small, Color::rgb(220, 228, 242), 245, false);

        // Interactive draggable duration track (`x = 32..328, y = 568..576`) — matched to Music Red-Orange Glow!
        let track_x = 32usize;
        let track_w = lw.saturating_sub(64);
        let prog = video.progress_x1000();
        let fill_w = ((track_w * (prog as usize)) / 1000).clamp(6, track_w);
        canvas.fill_rounded_rect(track_x * s, 568 * s, track_w * s, 8 * s, 4 * s, Color::rgb(68, 48, 54));
        canvas.fill_rounded_rect(track_x * s, 568 * s, fill_w * s, 8 * s, 4 * s, MUSIC_ACCENT_CORAL);
        let knob_x = (track_x + fill_w).saturating_sub(9).clamp(track_x, track_x + track_w - 18);
        canvas.fill_rounded_rect(knob_x * s, 563 * s, 18 * s, 18 * s, 9 * s, MUSIC_ACCENT_RED_ORANGE);
        canvas.fill_rounded_rect((knob_x + 4) * s, 567 * s, 10 * s, 10 * s, 5 * s, Color::TEXT_PRIMARY);
    }

    // Bottom iOS Home Indicator Pill
    let bar_w = 132 * s;
    let bar_x = (w - bar_w) / 2;
    canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, Color::rgb(226, 232, 240), 215);
}

/// Stage-49: Zero-division 16.16 fixed-point RGB565 LE blitter with rounded corner clipping!
/// - `letterbox == true`: preserves exact 16:9 aspect ratio inside OLED black bars (Full-Screen Cinema).
/// - `letterbox == false`: aspect-preserving center-crop cover fill (Dynamic Island PiP & Gallery cards).
#[allow(clippy::too_many_arguments)]
pub fn blit_rgb565_rounded(
    canvas: &mut FramebufferCanvas<'_>,
    px: usize,
    py: usize,
    pw: usize,
    ph: usize,
    r: usize,
    src_rgb565: &[u8],
    src_w: usize,
    src_h: usize,
    letterbox: bool,
) {
    if pw == 0 || ph == 0 || src_w == 0 || src_h == 0 || src_rgb565.len() < src_w * src_h * 2 {
        return;
    }
    let rad = r.min(pw / 2).min(ph / 2);

    let (dst_x0, dst_y0, dst_w, dst_h, src_x0, src_y0, src_crop_w, src_crop_h) = if letterbox {
        // Pure OLED black backdrop for crisp cinema letterboxing
        canvas.fill_rounded_rect(px, py, pw, ph, rad, Color::rgb(6, 7, 10));
        if pw * src_h <= ph * src_w {
            let dh = ((pw * src_h) / src_w).max(1).min(ph);
            let oy = (ph - dh) / 2;
            (px, py + oy, pw, dh, 0, 0, src_w, src_h)
        } else {
            let dw = ((ph * src_w) / src_h).max(1).min(pw);
            let ox = (pw - dw) / 2;
            (px + ox, py, dw, ph, 0, 0, src_w, src_h)
        }
    } else {
        // Center-crop aspect-preserving cover fill (zero distortion, zero black borders!)
        if src_w * ph > pw * src_h {
            let cw = ((pw * src_h) / ph).max(1).min(src_w);
            let sx = (src_w - cw) / 2;
            (px, py, pw, ph, sx, 0, cw, src_h)
        } else {
            let ch = ((ph * src_w) / pw).max(1).min(src_h);
            let sy = (src_h - ch) / 2;
            (px, py, pw, ph, 0, sy, src_w, ch)
        }
    };

    let step_x = ((src_crop_w as u64) << 16) / (dst_w as u64).max(1);
    let step_y = ((src_crop_h as u64) << 16) / (dst_h as u64).max(1);
    let r_i64 = rad as i64;
    let r_sq = r_i64 * r_i64;

    let mut sy_fp: u64 = (src_y0 as u64) << 16;
    for dy in 0..dst_h {
        let out_y = dst_y0 + dy;
        let row_y = (sy_fp >> 16) as usize;
        sy_fp += step_y;
        let src_row = row_y.min(src_h - 1) * src_w;

        // Compute horizontal rounded-corner inset relative to the outer `(px, py, pw, ph)` box
        let mut inset = 0usize;
        if rad > 0 {
            let local_y = out_y.saturating_sub(py);
            let dist_edge = if local_y < rad {
                Some(rad - local_y)
            } else if local_y + rad >= ph {
                Some(local_y + rad + 1 - ph)
            } else {
                None
            };
            if let Some(d_edge) = dist_edge {
                let d_i64 = d_edge as i64;
                let rem = (r_sq - d_i64 * d_i64).max(0);
                // Integer sqrt via short binary search (at most 10 iterations, 1x per scanline!)
                let mut lo = 0i64;
                let mut hi = r_i64;
                while lo < hi {
                    let mid = (lo + hi + 1) >> 1;
                    if mid * mid <= rem {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                inset = (r_i64 - lo).max(0) as usize;
            }
        }

        let min_x = px + inset;
        let max_x = (px + pw).saturating_sub(inset);
        let mut sx_fp: u64 = (src_x0 as u64) << 16;
        for dx in 0..dst_w {
            let out_x = dst_x0 + dx;
            let sx = (sx_fp >> 16) as usize;
            sx_fp += step_x;
            if out_x < min_x || out_x >= max_x {
                continue;
            }
            let off = (src_row + sx.min(src_w - 1)) * 2;
            let lo = src_rgb565[off] as u16;
            let hi = src_rgb565[off + 1] as u16;
            let p565 = lo | (hi << 8);
            let r5 = ((p565 >> 11) & 0x1F) as u8;
            let g6 = ((p565 >> 5) & 0x3F) as u8;
            let b5 = (p565 & 0x1F) as u8;
            let r8 = (r5 << 3) | (r5 >> 2);
            let g8 = (g6 << 2) | (g6 >> 4);
            let b8 = (b5 << 3) | (b5 >> 2);
            canvas.put_pixel(out_x, out_y, Color::rgb(r8, g8, b8));
        }
    }
}

/// Renders one live video frame at `(dp_x, dp_y, dp_w, dp_h)` with optional rounded frame!
/// - Clip 0 (`"Douyin 2026"`): Plays REAL decoded `240x134 @ 10 FPS` RGB565 frames directly from
///   Orange Pi 5 Media RAM (`0x4900_0000`), with embedded `96x54` real poster fallback on host tests!
/// - Clip 1 (`"Aurora Drift"`) & Clip 2 (`"Sunset Coast"`): Smooth real-time procedural demo clips.
#[allow(clippy::too_many_arguments)]
pub fn render_video_frame(
    canvas: &mut FramebufferCanvas<'_>,
    dp_x: usize,
    dp_y: usize,
    dp_w: usize,
    dp_h: usize,
    dp_r: usize,
    video_idx: u8,
    elapsed_ms: u32,
) {
    let s = canvas.dpi_scale();
    let px = dp_x * s;
    let py = dp_y * s;
    let pw = dp_w * s;
    let ph = dp_h * s;
    let r = dp_r * s;
    let t = (elapsed_ms / 80) as usize; // smooth ~12.5 Hz phase counter

    match (video_idx as usize) % VIDEO_LIBRARY_COUNT {
        0 => {
            // Clip 0: User's REAL video `assets/video/Douyin 2026.mp4` (`NVID v1` @ 0x4900_0000)!
            let letterbox = dp_r == 0;
            if let Some((blob, hdr)) = probe_loaded_nvid() {
                let frame_idx = hdr.frame_index_for_ms(elapsed_ms);
                if let Some(frame_rgb565) = hdr.frame_rgb565(blob, frame_idx) {
                    blit_rgb565_rounded(
                        canvas,
                        px,
                        py,
                        pw,
                        ph,
                        r,
                        frame_rgb565,
                        hdr.width as usize,
                        hdr.height as usize,
                        letterbox,
                    );
                    return;
                }
            }
            // Fallback (host unit tests or QEMU launched without `.nvid`): render embedded real Douyin 2026 poster!
            blit_rgb565_rounded(
                canvas,
                px,
                py,
                pw,
                ph,
                r,
                video_assets::USER_VIDEO_THUMB_RGB565,
                video_assets::USER_VIDEO_THUMB_W,
                video_assets::USER_VIDEO_THUMB_H,
                letterbox,
            );
        }
        1 => {
            // Clip 1: "Aurora Drift" — deep midnight sky + animated drifting aurora waves + alpine ridge
            canvas.fill_rounded_rect(px, py, pw, ph, r, Color::rgb(12, 18, 38));
            let wave1_x = px + (((t * 7) % 100) * pw) / 100;
            let wave2_x = px + ((((t * 5) + 45) % 100) * pw) / 100;
            canvas.draw_radial_glow(
                wave1_x as isize,
                (py + (ph * 34) / 100) as isize,
                (pw / 2) as isize,
                Color::rgb(34, 211, 238),
                140,
            );
            canvas.draw_radial_glow(
                wave2_x as isize,
                (py + (ph * 46) / 100) as isize,
                (pw / 2) as isize,
                Color::rgb(16, 185, 129),
                130,
            );
            // Animated twinkling stars
            for st in 0..8usize {
                let sx = px + (((st * 37 + 13) % 86 + 7) * pw) / 100;
                let sy = py + (((st * 23 + 9) % 44 + 8) * ph) / 100;
                let bright = ((t + st * 3) % 6) < 4;
                if bright {
                    canvas.fill_rect(sx, sy, 2 * s, 2 * s, Color::rgb(240, 248, 255));
                }
            }
            // Dark alpine silhouette along lower 26%
            let ridge_y = py + (ph * 74) / 100;
            canvas.fill_rounded_rect(
                px + pw / 12,
                ridge_y,
                (pw * 10) / 12,
                (ph * 20) / 100,
                (8 * s).min(pw / 8),
                Color::rgb(10, 14, 26),
            );
        }
        _ => {
            // Clip 2: "Sunset Coast" — warm twilight sky + animated setting sun + shimmering ocean ripples
            canvas.fill_rounded_rect(px, py, pw, ph, r, Color::rgb(52, 34, 68));
            let horizon = py + (ph * 54) / 100;
            canvas.fill_rounded_rect(px + 2 * s, py + 2 * s, pw.saturating_sub(4 * s), horizon.saturating_sub(py), r / 2, Color::rgb(232, 118, 66));
            // Moving golden sun bobbing smoothly near horizon
            let sun_x = px + (pw * (35 + ((t * 2) % 30))) / 100;
            let sun_y = horizon.saturating_sub((ph * 10) / 100);
            canvas.draw_radial_glow(sun_x as isize, sun_y as isize, (pw / 3) as isize, Color::rgb(255, 214, 102), 185);
            // Deep ocean + animated golden water shimmer bars!
            canvas.fill_rounded_rect(px + 2 * s, horizon, pw.saturating_sub(4 * s), (py + ph).saturating_sub(horizon + 2 * s), r / 2, Color::rgb(24, 46, 78));
            for row in 0..4usize {
                let ry = horizon + ((row + 1) * (ph * 9)) / 100;
                let rw = ((pw * (38 - row * 7)) / 100).max(8 * s);
                let wobble = (((t + row * 5) % 10) as isize - 5) * (s as isize);
                let rx = ((sun_x as isize - (rw / 2) as isize + wobble).max(px as isize + 4 * s as isize)) as usize;
                canvas.fill_rounded_rect(rx, ry, rw.min(pw.saturating_sub(8 * s)), 3 * s, s, Color::rgb(252, 206, 112));
            }
        }
    }
}

pub fn draw_play_or_pause_icon(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    playing: bool,
    half: usize,
    s: usize,
    col: Color,
) {
    if playing {
        let bw = (half / 2).max(2);
        canvas.fill_rounded_rect((cx - half + 1) * s, (cy - half) * s, bw * s, (half * 2) * s, s, col);
        canvas.fill_rounded_rect((cx + 2) * s, (cy - half) * s, bw * s, (half * 2) * s, s, col);
    } else {
        // Crisp right-pointing triangle (`▶`)
        let rows = (half * 2).max(6);
        for dy in 0..rows {
            let dist = dy.abs_diff(rows / 2);
            let span = (rows / 2).saturating_sub(dist) + 1;
            let bar_w = (span * (half + 3)) / (rows / 2).max(1);
            if bar_w > 0 {
                canvas.fill_rect(
                    (cx - half / 2) * s,
                    (cy - rows / 2 + dy) * s,
                    bar_w * s,
                    s,
                    col,
                );
            }
        }
    }
}

fn draw_mini_x(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    for d in -4i32..=4 {
        let x1 = (cx as i32 + d) as usize;
        let y1 = (cy as i32 + d) as usize;
        let y2 = (cy as i32 - d) as usize;
        canvas.fill_rect(x1 * s, y1 * s, 2 * s, 2 * s, col);
        canvas.fill_rect(x1 * s, y2 * s, 2 * s, 2 * s, col);
    }
}

fn draw_mini_expand(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize, col: Color) {
    // Crisp top-right / bottom-left expand brackets (`⤢`)
    canvas.fill_rect((cx + 1) * s, (cy - 4) * s, 4 * s, 2 * s, col);
    canvas.fill_rect((cx + 3) * s, (cy - 4) * s, 2 * s, 4 * s, col);
    canvas.fill_rect((cx - 5) * s, (cy + 3) * s, 4 * s, 2 * s, col);
    canvas.fill_rect((cx - 5) * s, (cy + 1) * s, 2 * s, 4 * s, col);
}

pub fn format_m_ss<'a>(buf: &'a mut [u8; 8], total_sec: u32) -> &'a str {
    let mins = (total_sec / 60).min(99);
    let secs = total_sec % 60;
    let mut n = 0usize;
    if mins >= 10 {
        buf[n] = b'0' + (mins / 10) as u8;
        n += 1;
    }
    buf[n] = b'0' + (mins % 10) as u8;
    n += 1;
    buf[n] = b':';
    n += 1;
    buf[n] = b'0' + (secs / 10) as u8;
    n += 1;
    buf[n] = b'0' + (secs % 10) as u8;
    n += 1;
    core::str::from_utf8(&buf[..n]).unwrap_or("0:00")
}
