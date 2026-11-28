//! Stage-38 Native NitrogenOS Music App UI (`ActiveApp::Music`) — Matches User Reference Mockups:
//! - Gambar 1 (`MusicViewMode::NowPlaying`): Top Icon Pill + Playlist Pop-Up Oval + 2 Option Circles +
//!   Large Album Art Thumbnail + Centered Title/Artist + Interactive Duration Seek Bar + Prev/Play/Next Pill!
//! - Gambar 2 (`MusicViewMode::Library`): Pop-Up Sheet with `[ Playlist | Music ]` Segmented Pills,
//!   Smooth Vertical Scroll List, Spotify-Style `+ Create Playlist` (Touch QWERTY), & Add-to-Playlist!

use crate::audio::assets_audio::{packed_cover_for_track, PackedCoverArt};
use crate::audio::{
    format_mm_ss, LibraryTab, MusicState, MusicViewMode, MAX_PLAYLISTS, MAX_TRACKS_PER_PLAYLIST,
};
use crate::drivers::font_atlas::{
    draw_ui_text, draw_ui_text_centered, draw_ui_text_clipped_x, draw_ui_text_marquee, UiFontSize,
};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::{assets, SystemQuickState};

/*
 Desain layar Music bawaan NitrogenOS mengikuti 100% sketsa referensi user (Gambar 1 & 2):
 - Palet cerah elegan abu-abu perak (`MUSIC_BG`, `MUSIC_PILL`) + tombol bulat gelap (`MUSIC_BTN_DARK`)
   + sampul album gradien penuh warna & visualizer beat live + lencana format (`MP3`, `MP4`, `FLAC`,
   `WAV`, `OGG`)!
 - Gambar 1: Now Playing (tombol oval kiri untuk buka pop-up Playlist/Music, 2 tombol bulat kanan
   untuk Add-to-Playlist & Opsi `•••`, kotak besar thumbnail musik, Judul & Penyanyi di tengah,
   pill durasi + slider geser/tap interaktif, dan pill tombol Skip Prev / Play-Pause / Skip Next).
 - Gambar 2: Pop-up Sheet berujung bulat dengan tab segmented `[ Playlist | Music ]` di atas +
   daftar panjang yang bisa di-scroll vertikal mulus ke atas/bawah + fitur buat playlist kustom
   ala Spotify langsung dengan Touch QWERTY Keyboard di layar!

 NOTE: Nol alokasi heap (`#![no_std]`), sangat ringan di Full HD 1080x1920 (`@3x` DPI)!
 FUTURE FIX: Tambah ekstraksi sampul album JPEG/PNG tertanam dari tag ID3v2 APIC di Stage-39.
                "Tampilan bersih ala referensi user + fitur playlist Spotify!"
                                                    - 24/11/2026: RozukenZ
 */

/*
 KODE LAMA STAGE-38 (PALET ABU-ABU TERANG — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
 // pub const MUSIC_BG: Color = Color::rgb(240, 243, 248);
 // pub const MUSIC_PILL: Color = Color::rgb(198, 206, 218);
 // pub const MUSIC_CARD: Color = Color::rgb(226, 232, 240);
 // pub const MUSIC_BTN_DARK: Color = Color::rgb(82, 85, 92);
 // pub const MUSIC_TEXT_DARK: Color = Color::rgb(20, 24, 34);
 // pub const MUSIC_TEXT_SUBTLE: Color = Color::rgb(84, 94, 112);
 //
 // KENAPA DIMODERNISASI DI STAGE-39:
 // User meminta tema Music lebih modern mengikuti warna logo `MusicIcon.png` (**merah keoranyean**
 // `rgb(237, 110, 77)` / `rgb(236, 91, 69)`) dengan permukaan kaca gelap obsidian-crimson
 // ala Apple Music x Liquid Glass sehingga jauh lebih elegan, kontras tinggi, & modern!
 */
/// Stage-39 Modern Apple Music x Liquid Glass Red-Orange Palette (matched to `MusicIcon.png`!)
pub const MUSIC_BG: Color = Color::rgb(18, 10, 14);
pub const MUSIC_BG_GLOW: Color = Color::rgb(64, 22, 26);
pub const MUSIC_PILL: Color = Color::rgb(34, 22, 28);
pub const MUSIC_CARD: Color = Color::rgb(44, 30, 36);

/// Stage-52: Geometry constants for the Double-Tap Expanded Full Music Dynamic Island Card
/// (exact proportions matching user mockup + OLED Black Dynamic Island + Music Red-Orange palette!).
pub const MUSIC_ISLAND_CARD_X: usize = 58;
pub const MUSIC_ISLAND_CARD_Y: usize = 6;
pub const MUSIC_ISLAND_CARD_W: usize = 244;
pub const MUSIC_ISLAND_CARD_H: usize = 176;

pub const MUSIC_ISLAND_SCRUB_X: usize = 66;
pub const MUSIC_ISLAND_SCRUB_Y: usize = 128;
pub const MUSIC_ISLAND_SCRUB_W: usize = 228;
pub const MUSIC_ISLAND_SCRUB_H: usize = 40;

pub const MUSIC_ISLAND_TRACK_X: usize = 108;
pub const MUSIC_ISLAND_TRACK_W: usize = 144;

/// Computes `0..=1000` seek ratio when tapping or dragging the Expanded Music Dynamic Island scrubber bar!
pub fn music_island_scrub_ratio_for_x(x: u16) -> u32 {
    let ux = usize::from(x).clamp(MUSIC_ISLAND_TRACK_X, MUSIC_ISLAND_TRACK_X + MUSIC_ISLAND_TRACK_W);
    (((ux - MUSIC_ISLAND_TRACK_X) * 1000) / MUSIC_ISLAND_TRACK_W.max(1)).min(1000) as u32
}

/// Stage-79: Pure `#![no_std]` zero-division 16.16 DDA rounded-corner blitter for real MP3 ID3v2 `APIC`
/// embedded cover art (`128x128 RGB565 LE` -> BGRA framebuffer pixels with crisp rounded corners)!
pub fn blit_rgb565_cover_rounded(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    radius: usize,
    cover: PackedCoverArt,
) {
    let src_w = usize::from(cover.width);
    let src_h = usize::from(cover.height);
    if w == 0 || h == 0 || src_w == 0 || src_h == 0 || cover.rgb565_le.len() < src_w * src_h * 2 {
        return;
    }
    let cw = canvas.width();
    let ch = canvas.height();
    let r = radius.min(w / 2).min(h / 2);
    let r_sq = (r as i64) * (r as i64);

    let step_x_fp = ((src_w as u64) << 16) / (w as u64);
    let step_y_fp = ((src_h as u64) << 16) / (h as u64);

    let max_dy = h.min(ch.saturating_sub(y));
    let max_dx = w.min(cw.saturating_sub(x));

    for dy in 0..max_dy {
        let sy = ((((dy as u64) * step_y_fp) >> 16) as usize).min(src_h - 1);
        let row_base = sy * src_w;
        let py = y + dy;

        let in_top_corner = r > 0 && dy < r;
        let in_bot_corner = r > 0 && dy >= h - r;
        let cy_off = if in_top_corner {
            (r - 1 - dy) as i64
        } else if in_bot_corner {
            (dy - (h - r)) as i64
        } else {
            0
        };
        let cy_sq = cy_off * cy_off;

        let mut sx_fp = 0u64;
        for dx in 0..max_dx {
            if in_top_corner || in_bot_corner {
                if dx < r {
                    let cx_off = (r - 1 - dx) as i64;
                    if cx_off * cx_off + cy_sq > r_sq {
                        sx_fp += step_x_fp;
                        continue;
                    }
                } else if dx >= w - r {
                    let cx_off = (dx - (w - r)) as i64;
                    if cx_off * cx_off + cy_sq > r_sq {
                        sx_fp += step_x_fp;
                        continue;
                    }
                }
            }
            let sx = ((sx_fp >> 16) as usize).min(src_w - 1);
            let off = (row_base + sx) * 2;
            let px565 = u16::from_le_bytes([cover.rgb565_le[off], cover.rgb565_le[off + 1]]);
            let r5 = ((px565 >> 11) & 0x1F) as u8;
            let g6 = ((px565 >> 5) & 0x3F) as u8;
            let b5 = (px565 & 0x1F) as u8;
            let r8 = (r5 << 3) | (r5 >> 2);
            let g8 = (g6 << 2) | (g6 >> 4);
            let b8 = (b5 << 3) | (b5 >> 2);
            canvas.put_pixel(x + dx, py, Color::rgb(r8, g8, b8));
            sx_fp += step_x_fp;
        }
    }
}

/// Stage-52: Renders the **Double-Tap Expanded Full Music Dynamic Island** on the Home Screen!
/// Matches user's mockup (`media_1795519408297_cd9a0d82.png`) with OLED Black Dynamic Island styling:
/// - Top-left: Large rounded Album Art Thumbnail + live pulsing vinyl beat disc (`70..162, 18..112 dp`)
/// - Top-right: Track Title (`Judul Musik`) + Artist (`Nama Penyanyi`) + Rounded Live Visualizer &
///   Play/Pause/Next Pill (`"Animasi yang sama di musik"`, `170..294, 72..110 dp`)
/// - Bottom: Full-width draggable duration scrubber pill (`66..294, 128..168 dp`) in Music Red-Orange/Coral!
pub fn render_expanded_music_dynamic_island(
    canvas: &mut FramebufferCanvas<'_>,
    music: &MusicState,
) {
    if !music.show_in_dynamic_island() || !music.island_expanded {
        return;
    }
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    if lw < 320 {
        return;
    }

    let tr = *music.current();

    // 1. Soft elevation shadow + Pure OLED Pitch-Black Dynamic Island Container (`58..302, 6..182 dp`)
    canvas.fill_rounded_rect_alpha(
        (MUSIC_ISLAND_CARD_X + 2) * s,
        (MUSIC_ISLAND_CARD_Y + 5) * s,
        MUSIC_ISLAND_CARD_W * s,
        MUSIC_ISLAND_CARD_H * s,
        26 * s,
        Color::rgb(0, 0, 0),
        120,
    );
    canvas.fill_rounded_rect(
        MUSIC_ISLAND_CARD_X * s,
        MUSIC_ISLAND_CARD_Y * s,
        MUSIC_ISLAND_CARD_W * s,
        MUSIC_ISLAND_CARD_H * s,
        26 * s,
        Color::rgb(34, 38, 50),
    );
    canvas.fill_rounded_rect(
        (MUSIC_ISLAND_CARD_X + 1) * s,
        (MUSIC_ISLAND_CARD_Y + 1) * s,
        (MUSIC_ISLAND_CARD_W - 2) * s,
        (MUSIC_ISLAND_CARD_H - 2) * s,
        25 * s,
        Color::rgb(6, 9, 16),
    );

    // 2. Top-Left Rounded Album Art Thumbnail (`"Thumbnail Musik"`, `70..162, 18..112 dp`, `92x94 dp`)
    let tx = 70usize;
    let ty = 18usize;
    let tw = 92usize;
    let th = 94usize;
    if let Some(cov) = tr.cover_asset_idx.and_then(packed_cover_for_track) {
        // Stage-79: Real MP3 ID3v2 APIC embedded album cover art blitted with crisp rounded corners!
        blit_rgb565_cover_rounded(canvas, tx * s, ty * s, tw * s, th * s, 20 * s, cov);
        canvas.stroke_rounded_rect_glass(tx * s, ty * s, tw * s, th * s, 20 * s, 45, 95);
    } else {
        // Graceful vinyl disc fallback ONLY when MP3 file has no embedded APIC image (e.g. Nitrogen_Zenith.mp3)
        canvas.fill_rounded_rect(tx * s, ty * s, tw * s, th * s, 20 * s, tr.cover_primary);
        canvas.fill_rounded_rect_alpha(
            (tx + 4) * s,
            (ty + th / 2) * s,
            (tw - 8) * s,
            (th / 2 - 4) * s,
            16 * s,
            tr.cover_secondary,
            175,
        );
        canvas.fill_rounded_rect_alpha(
            (tx + 8) * s,
            (ty + 6) * s,
            (tw - 16) * s,
            26 * s,
            12 * s,
            Color::TEXT_PRIMARY,
            36,
        );
        // Mini pulsing beat-reactive vinyl disc inside thumbnail (exact signature of Music app!)
        let vcx = tx + tw / 2;
        let vcy = ty + th / 2;
        let beat_boost = if music.playing {
            usize::from(music.spectrum_bars[0]) / 20
        } else {
            0
        };
        let vr = 24 + beat_boost;
        canvas.fill_rounded_rect_alpha(
            (vcx - vr) * s,
            (vcy - vr) * s,
            (vr * 2) * s,
            (vr * 2) * s,
            vr * s,
            Color::TEXT_PRIMARY,
            46,
        );
        canvas.fill_rounded_rect_alpha(
            (vcx - 19) * s,
            (vcy - 19) * s,
            38 * s,
            38 * s,
            19 * s,
            Color::rgb(14, 18, 30),
            205,
        );
        canvas.fill_rounded_rect(
            (vcx - 8) * s,
            (vcy - 8) * s,
            16 * s,
            16 * s,
            8 * s,
            tr.cover_secondary,
        );
        canvas.fill_rounded_rect((vcx - 3) * s, (vcy - 3) * s, 6 * s, 6 * s, 3 * s, Color::TEXT_PRIMARY);
    }

    // 3. Top-Right: Track Title (`Judul Musik`) & Artist (`Nama Penyanyi`) (`x = 170..294`, `w = 124 dp`)
    /*
     KODE LAMA STAGE-52..78 (UNCLIPPED `draw_ui_text_centered` — JUDUL LAGU TEMBUS KELUAR KOTAK DYNAMIC ISLAND!):
     // let title_full = tr.title_str();
     // let title_disp = if title_full.len() > 14 { &title_full[..14] } else { title_full };
     // let artist_full = tr.artist_str();
     // let artist_disp = if artist_full.len() > 16 { &artist_full[..16] } else { artist_full };
     // draw_ui_text_centered(canvas, 170, 124, 24, title_disp, UiFontSize::Medium, Color::TEXT_PRIMARY, 255, false);
     // draw_ui_text_centered(canvas, 170, 124, 48, artist_disp, UiFontSize::Small, Color::rgb(174, 182, 198), 240, false);
     //
     // KENAPA DIGANTI DI STAGE-79:
     // `UiFontSize::Medium` untuk 14 karakter lebarnya ~168 dp > kotak 124 dp, sehingga piksel huruf tembus keluar
     // ke kanan melewati batas kartu Dynamic Island (`x = 302`)! Kini memakai `draw_ui_text_marquee()` dengan
     // strict pixel-exact horizontal clipping `[170..294)` + animasi berjalan halus kanan -> kiri looping terus!
     */
    let anim_ms = music.marquee_anim_ms();
    let _ = draw_ui_text_marquee(
        canvas,
        170,
        124,
        24,
        tr.title_str(),
        UiFontSize::Medium,
        Color::TEXT_PRIMARY,
        255,
        false,
        anim_ms,
    );
    let _ = draw_ui_text_marquee(
        canvas,
        170,
        124,
        48,
        tr.artist_str(),
        UiFontSize::Small,
        Color::rgb(174, 182, 198),
        240,
        false,
        anim_ms,
    );

    // 4. Top-Right Animated Pill (`"Animasi yang sama di musik"`, `x = 170..294, y = 72..110 dp`)
    canvas.fill_rounded_rect(170 * s, 72 * s, 124 * s, 38 * s, 19 * s, Color::rgb(26, 20, 26));
    canvas.stroke_rounded_rect_glass(170 * s, 72 * s, 124 * s, 38 * s, 19 * s, 35, 85);

    // Left: Signature Music Red-Orange/Coral Play-Pause Circle (`x = 175..205, y = 76..106`)
    let play_col = if music.playing {
        MUSIC_ACCENT_RED_ORANGE
    } else {
        MUSIC_ACCENT_CORAL
    };
    canvas.fill_rounded_rect(175 * s, 76 * s, 30 * s, 30 * s, 15 * s, play_col);
    draw_play_pause_glyph(canvas, 190, 91, music.playing, 5, Color::TEXT_PRIMARY);

    // Center: Exact same live 5-band PCM beat-reactive visualizer bars as Music (`x = 212..258`)!
    let bar_base_y = 102usize;
    for (i, &lvl) in music.spectrum_bars.iter().enumerate() {
        let bh = if music.playing {
            ((usize::from(lvl) * 22) / 100).clamp(4, 22)
        } else {
            5
        };
        let bx = 214 + i * 9;
        let bcol = if i == 2 {
            MUSIC_ACCENT_RED_ORANGE
        } else {
            MUSIC_ACCENT_CORAL
        };
        canvas.fill_rounded_rect(bx * s, (bar_base_y - bh) * s, 5 * s, bh * s, 2 * s, bcol);
    }

    // Right: Crisp Skip Next (`>|`) button (`cx = 277, cy = 91`)
    canvas.fill_rounded_rect(264 * s, 77 * s, 26 * s, 28 * s, 13 * s, MUSIC_BTN_DARK);
    draw_skip_glyph(canvas, 277, 91, true, Color::TEXT_PRIMARY);

    // 5. Bottom Full-Width Draggable Duration Scrubber Pill (`x = 66..294, y = 128..168 dp`)
    canvas.fill_rounded_rect(
        MUSIC_ISLAND_SCRUB_X * s,
        MUSIC_ISLAND_SCRUB_Y * s,
        MUSIC_ISLAND_SCRUB_W * s,
        MUSIC_ISLAND_SCRUB_H * s,
        20 * s,
        Color::rgb(24, 26, 36),
    );
    canvas.stroke_rounded_rect_glass(
        MUSIC_ISLAND_SCRUB_X * s,
        MUSIC_ISLAND_SCRUB_Y * s,
        MUSIC_ISLAND_SCRUB_W * s,
        MUSIC_ISLAND_SCRUB_H * s,
        20 * s,
        35,
        85,
    );

    let mut ebuf = [0u8; 8];
    let el_s = format_mm_ss(&mut ebuf, music.elapsed_ms / 1000);
    let mut dbuf = [0u8; 8];
    let dur_s = format_mm_ss(&mut dbuf, tr.duration_sec);
    draw_ui_text(canvas, 73, 143, el_s, UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
    draw_ui_text(canvas, 256, 143, dur_s, UiFontSize::Small, Color::rgb(168, 178, 198), 235, false);

    // Interactive Red-Orange/Coral Seek Track (`x = 108..252`, `w = 144 dp`)
    let ty_bar = 145usize;
    canvas.fill_rounded_rect(
        MUSIC_ISLAND_TRACK_X * s,
        ty_bar * s,
        MUSIC_ISLAND_TRACK_W * s,
        6 * s,
        3 * s,
        Color::rgb(64, 46, 52),
    );
    let dur_ms = tr.duration_sec.saturating_mul(1000).max(1000);
    let fill_w = ((u64::from(music.elapsed_ms.min(dur_ms)) * (MUSIC_ISLAND_TRACK_W as u64))
        / u64::from(dur_ms)) as usize;
    if fill_w > 0 {
        canvas.fill_rounded_rect(
            MUSIC_ISLAND_TRACK_X * s,
            ty_bar * s,
            fill_w.max(4) * s,
            6 * s,
            3 * s,
            MUSIC_ACCENT_CORAL,
        );
    }
    let knob_x = (MUSIC_ISLAND_TRACK_X + fill_w)
        .saturating_sub(7)
        .clamp(MUSIC_ISLAND_TRACK_X, MUSIC_ISLAND_TRACK_X + MUSIC_ISLAND_TRACK_W - 14);
    canvas.fill_rounded_rect(knob_x * s, 141 * s, 14 * s, 14 * s, 7 * s, MUSIC_ACCENT_RED_ORANGE);
    canvas.fill_rounded_rect((knob_x + 4) * s, 145 * s, 6 * s, 6 * s, 3 * s, Color::TEXT_PRIMARY);
}
pub const MUSIC_CARD_BORDER: Color = Color::rgb(88, 56, 62);
pub const MUSIC_BTN_DARK: Color = Color::rgb(52, 36, 42);
pub const MUSIC_ACCENT_RED_ORANGE: Color = Color::rgb(236, 91, 69);
pub const MUSIC_ACCENT_CORAL: Color = Color::rgb(237, 110, 77);
pub const MUSIC_ACCENT_GLOW: Color = Color::rgb(252, 148, 92);
pub const MUSIC_TEXT_DARK: Color = Color::rgb(248, 244, 246);
pub const MUSIC_TEXT_SUBTLE: Color = Color::rgb(194, 168, 174);
const HOME_PILL_DARK: Color = Color::rgb(232, 216, 220);

/// Interactive touch actions inside `ActiveApp::Music`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MusicAction {
    ToggleLibraryView,
    ToggleAddToPlaylistPopup,
    ToggleOptionsPopup,
    PlayPause,
    PrevTrack,
    NextTrack,
    /// Seek current song to `ratio_x1000` (`0..=1000`).
    SeekRatio(u32),
    SelectLibraryTab(LibraryTab),
    OpenPlaylist(u8),
    CloseOpenedPlaylist,
    PlayPlaylistAll(u8),
    PlayTrackFromAll(u8),
    PlayTrackFromPlaylist(u8, u8),
    QuickAddTrackToPlaylist(u8),
    RemoveTrackFromPlaylist(u8, u8),
    AddCurrentTrackToPlaylist(u8),
    StartCreatePlaylist,
    TypePlaylistChar(u8),
    BackspacePlaylist,
    CommitCreatePlaylist,
    CancelCreatePlaylist,
    CycleRepeat,
    ToggleShuffle,
    DismissPopups,
}

/// Renders the complete Stage-38 Native Music App (Gambar 1 `NowPlaying` & Gambar 2 `Library`)!
pub fn render_music_screen(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
    music: &MusicState,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    if lw < 240 || lh < 580 {
        return;
    }

    // 1. Modern Deep Obsidian-Crimson Gradient Canvas + Soft Red-Orange Ambient Glow!
    canvas.clear(MUSIC_BG);
    canvas.fill_rounded_rect_alpha(
        0,
        0,
        w,
        (lh * 58 / 100) * s,
        0,
        MUSIC_BG_GLOW,
        155,
    );
    canvas.fill_rounded_rect_alpha(
        24 * s,
        90 * s,
        (lw - 48) * s,
        290 * s,
        90 * s,
        MUSIC_ACCENT_RED_ORANGE,
        36,
    );

    // 2. Top `Icon` Status Pill (`y = 6..38 dp`)
    draw_music_status_pill(canvas, clock_str, guard_active, quick);

    // 3. Top Action Bar (`y = 46..94 dp`): Left Playlist Pop-Up Oval + Right 2 Option Circles!
    draw_music_top_action_bar(canvas, music);

    // 4. Main Body: Gambar 1 (`NowPlaying`) OR Gambar 2 (`Library` Playlist/Music Sheet)!
    match music.view {
        MusicViewMode::NowPlaying => draw_now_playing_view(canvas, music),
        MusicViewMode::Library => draw_library_sheet_view(canvas, music),
    }

    // 5. Optional Overlays (Add-to-Playlist Picker or `•••` Options Menu)
    if music.add_to_playlist_popup_open {
        draw_add_to_playlist_popup(canvas, music);
    } else if music.options_popup_open {
        draw_options_popup(canvas, music);
    }

    // 6. Bottom iOS Gesture Indicator Pill (`y = 626..630 dp`)
    let pill_w = 132 * s;
    let pill_x = (w - pill_w) / 2;
    canvas.fill_rounded_rect_alpha(pill_x, h - 10 * s, pill_w, 4 * s, 2 * s, HOME_PILL_DARK, 210);
}

fn draw_music_status_pill(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    canvas.fill_rounded_rect(10 * s, 6 * s, (lw - 20) * s, 32 * s, 16 * s, MUSIC_PILL);
    canvas.stroke_rounded_rect_glass(10 * s, 6 * s, (lw - 20) * s, 32 * s, 16 * s, 40, 90);

    draw_ui_text(canvas, 24, 16, clock_str, UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);

    let dot = if guard_active {
        Color::SAFE_EMERALD
    } else {
        Color::ALERT_CRITICAL_RED
    };
    canvas.fill_rounded_rect((lw / 2 - 6) * s, 16 * s, 12 * s, 12 * s, 6 * s, Color::rgb(36, 42, 56));
    canvas.fill_rounded_rect((lw / 2 - 3) * s, 19 * s, 6 * s, 6 * s, 3 * s, dot);

    // Signal + Wi-Fi + Battery % + Dynamic Battery Icon
    let sig_x = lw - 122;
    let sig_col = if quick.cellular_on { MUSIC_TEXT_DARK } else { MUSIC_TEXT_SUBTLE };
    canvas.fill_rounded_rect(sig_x * s, 23 * s, 3 * s, 4 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 5) * s, 21 * s, 3 * s, 6 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 10) * s, 18 * s, 3 * s, 9 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 15) * s, 15 * s, 3 * s, 12 * s, s, sig_col);

    let wifi_x = lw - 98;
    let wifi_col = if quick.wifi_on { MUSIC_TEXT_DARK } else { MUSIC_TEXT_SUBTLE };
    canvas.fill_rounded_rect(wifi_x * s, 16 * s, 12 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 2) * s, 20 * s, 8 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 5) * s, 24 * s, 2 * s, 2 * s, s, wifi_col);

    let mut pbuf = [0u8; 8];
    let pstr = format_pct_short(&mut pbuf, quick.battery_pct);
    draw_ui_text(canvas, lw - 80, 16, pstr, UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);

    let bat_x = (lw - 46) * s;
    let bat_y = 10 * s;
    if !assets::draw_battery_asset_if_present(canvas, bat_x, bat_y, 28 * s, 24 * s, quick.battery_pct) {
        let fill_col = assets::battery_fill_color_for_pct(quick.battery_pct);
        canvas.fill_rounded_rect(bat_x, 16 * s, 22 * s, 11 * s, 3 * s, MUSIC_TEXT_DARK);
        canvas.fill_rounded_rect(bat_x + s, 17 * s, 20 * s, 9 * s, 2 * s, MUSIC_BG);
        let fill_w = (usize::from(quick.battery_pct.min(100)) * 18 * s) / 100;
        canvas.fill_rect(bat_x + 2 * s, 18 * s, fill_w.max(2 * s), 7 * s, fill_col);
    }
}

fn draw_music_top_action_bar(canvas: &mut FramebufferCanvas<'_>, music: &MusicState) {
    let s = canvas.dpi_scale();
    let white = Color::TEXT_PRIMARY;
    let tr = music.current();

    // Left Oval Button (`x = 22..96, y = 46..90`, `74x44 dp`) — Pop-Up Playlist & Library (Gambar 1 & 2!)
    let left_col = if music.view == MusicViewMode::Library {
        MUSIC_ACCENT_RED_ORANGE
    } else {
        MUSIC_BTN_DARK
    };
    canvas.fill_rounded_rect(22 * s, 46 * s, 74 * s, 44 * s, 22 * s, left_col);
    canvas.stroke_rounded_rect_glass(22 * s, 46 * s, 74 * s, 44 * s, 22 * s, 45, 95);
    // Sleek playlist bars glyph (`≡`) + label
    canvas.fill_rounded_rect(42 * s, 58 * s, 20 * s, 3 * s, s, white);
    canvas.fill_rounded_rect(42 * s, 66 * s, 26 * s, 3 * s, s, white);
    canvas.fill_rounded_rect(42 * s, 74 * s, 16 * s, 3 * s, s, white);
    canvas.fill_rounded_rect(64 * s, 72 * s, 7 * s, 7 * s, 3 * s, white);

    // Center live Hi-Fi / Audio status badge
    if music.playing {
        let tag = if music.hw_audio_online { "HI-FI 44kHz" } else { "Now Playing" };
        canvas.fill_rounded_rect_alpha(110 * s, 56 * s, 100 * s, 24 * s, 12 * s, MUSIC_ACCENT_RED_ORANGE, 52);
        draw_ui_text_centered(canvas, 110, 100, 61, tag, UiFontSize::Small, MUSIC_ACCENT_GLOW, 255, false);
    }

    // Right-Inner Circle (`x = 222..266, y = 46..90`, `44x44 dp`): Quick `+` Add-to-Playlist / Create!
    let mid_col = if music.add_to_playlist_popup_open || music.creating_playlist {
        MUSIC_ACCENT_RED_ORANGE
    } else {
        MUSIC_BTN_DARK
    };
    canvas.fill_rounded_rect(222 * s, 46 * s, 44 * s, 44 * s, 22 * s, mid_col);
    canvas.stroke_rounded_rect_glass(222 * s, 46 * s, 44 * s, 44 * s, 22 * s, 45, 95);
    // Crisp `+` icon inside circle (Add to Playlist on NowPlaying, Create Playlist on Library!)
    canvas.fill_rounded_rect(242 * s, 58 * s, 4 * s, 20 * s, 2 * s, white);
    canvas.fill_rounded_rect(234 * s, 66 * s, 20 * s, 4 * s, 2 * s, white);

    // Right-Outer Circle (`x = 286..330, y = 46..90`, `44x44 dp`): 3-Dot Options (`• • •`)!
    let right_col = if music.options_popup_open {
        MUSIC_ACCENT_RED_ORANGE
    } else {
        MUSIC_BTN_DARK
    };
    canvas.fill_rounded_rect(286 * s, 46 * s, 44 * s, 44 * s, 22 * s, right_col);
    canvas.stroke_rounded_rect_glass(286 * s, 46 * s, 44 * s, 44 * s, 22 * s, 45, 95);
    let _ = tr;
    canvas.fill_rounded_rect(297 * s, 65 * s, 5 * s, 5 * s, 2 * s, white);
    canvas.fill_rounded_rect(306 * s, 65 * s, 5 * s, 5 * s, 2 * s, white);
    canvas.fill_rounded_rect(315 * s, 65 * s, 5 * s, 5 * s, 2 * s, white);
}

/// Gambar 1 — Now Playing View: Large Album Art Thumbnail + Title/Artist + Duration Scrubber + Controls!
fn draw_now_playing_view(canvas: &mut FramebufferCanvas<'_>, music: &MusicState) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let tr = music.current();

    // 1. Large Rounded Album Art Thumbnail (`x = 26..334, y = 102..392 dp`, `308x290 dp`)
    let tx = 26usize;
    let ty = 102usize;
    let tw = lw.saturating_sub(52);
    let th = 290usize;
    // Soft ambient shadow
    canvas.fill_rounded_rect_alpha((tx + 2) * s, (ty + 5) * s, tw * s, th * s, 26 * s, Color::rgb(12, 16, 28), 48);
    let cx = tx + tw / 2;
    if let Some(cov) = tr.cover_asset_idx.and_then(packed_cover_for_track) {
        // Stage-79: Render REAL embedded MP3 ID3v2 APIC cover art directly in Now Playing!
        blit_rgb565_cover_rounded(canvas, tx * s, ty * s, tw * s, th * s, 26 * s, cov);
        // Subtle bottom dark glass scrim so live 5-bar beat visualizer pops cleanly over bright covers
        canvas.fill_rounded_rect_alpha(
            (tx + 8) * s,
            (ty + th - 58) * s,
            (tw - 16) * s,
            50 * s,
            18 * s,
            Color::rgb(8, 10, 18),
            125,
        );
        canvas.stroke_rounded_rect_glass(tx * s, ty * s, tw * s, th * s, 26 * s, 45, 95);
    } else {
        // Base cover gradient card + stylized vinyl disc fallback ONLY when MP3 has no APIC cover
        canvas.fill_rounded_rect(tx * s, ty * s, tw * s, th * s, 26 * s, tr.cover_primary);
        canvas.fill_rounded_rect_alpha(
            (tx + 8) * s,
            (ty + th / 2) * s,
            (tw - 16) * s,
            (th / 2 - 8) * s,
            22 * s,
            tr.cover_secondary,
            165,
        );
        // Subtle frosted highlight sheen on upper half
        canvas.fill_rounded_rect_alpha((tx + 14) * s, (ty + 14) * s, (tw - 28) * s, 72 * s, 18 * s, Color::TEXT_PRIMARY, 32);

        // Center stylized vinyl / reactive beat disc inside thumbnail!
        let cy = ty + th / 2 - 6;
        let beat_boost = if music.playing {
            usize::from(music.spectrum_bars[0]) / 10
        } else {
            0
        };
        let outer_r = 68 + beat_boost;
        canvas.fill_rounded_rect_alpha(
            (cx - outer_r) * s,
            (cy - outer_r) * s,
            (outer_r * 2) * s,
            (outer_r * 2) * s,
            outer_r * s,
            Color::TEXT_PRIMARY,
            42,
        );
        canvas.fill_rounded_rect_alpha(
            (cx - 52) * s,
            (cy - 52) * s,
            104 * s,
            104 * s,
            52 * s,
            Color::rgb(14, 18, 30),
            195,
        );
        canvas.fill_rounded_rect(
            (cx - 20) * s,
            (cy - 20) * s,
            40 * s,
            40 * s,
            20 * s,
            tr.cover_secondary,
        );
        canvas.fill_rounded_rect((cx - 6) * s, (cy - 6) * s, 12 * s, 12 * s, 6 * s, Color::TEXT_PRIMARY);
    }

    // Mini 5-bar live beat visualizer at bottom of thumbnail
    let vis_base_y = ty + th - 26;
    let vis_x0 = cx - 42;
    for (i, &lvl) in music.spectrum_bars.iter().enumerate() {
        let bh = ((usize::from(lvl) * 26) / 100).clamp(5, 26);
        let bx = vis_x0 + i * 18;
        canvas.fill_rounded_rect_alpha(
            bx * s,
            (vis_base_y - bh) * s,
            10 * s,
            bh * s,
            5 * s,
            Color::TEXT_PRIMARY,
            215,
        );
    }

    // Format badge top-right (`MP3`, `MP4`, `FLAC`, `WAV`, `OGG`)
    canvas.fill_rounded_rect_alpha((tx + tw - 66) * s, (ty + 14) * s, 52 * s, 24 * s, 12 * s, Color::rgb(12, 16, 28), 135);
    draw_ui_text_centered(
        canvas,
        tx + tw - 66,
        52,
        ty + 20,
        tr.format.badge(),
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        255,
        false,
    );

    // Active Playlist tag top-left (when playing from a playlist!)
    if let Some(pi) = music.active_playlist {
        let p = &music.playlists[usize::from(pi).min(MAX_PLAYLISTS - 1)];
        if p.valid {
            canvas.fill_rounded_rect_alpha((tx + 14) * s, (ty + 14) * s, 124 * s, 24 * s, 12 * s, Color::rgb(12, 16, 28), 125);
            draw_ui_text(canvas, tx + 24, ty + 20, p.name_str(), UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
        }
    }

    // 2. Centered / Clipped Looping Marquee Track Title (`Judul Musik`) & Artist (`Nama Penyanyi`) (`y = 406..472 dp`)
    /*
     KODE LAMA STAGE-38..78 (UNCLIPPED `draw_ui_text_centered` — JUDUL PANJANG KELUAR LAYAR!):
     // draw_ui_text_centered(canvas, 16, lw - 32, 406, tr.title_str(), UiFontSize::Large, MUSIC_TEXT_DARK, 255, false);
     // draw_ui_text_centered(canvas, 16, lw - 32, 444, tr.artist_str(), UiFontSize::Medium, MUSIC_TEXT_SUBTLE, 245, false);
     // KENAPA DIGANTI DI STAGE-79:
     // Judul MP3 asli hingga 64 karakter kini digulirkan halus kanan->kiri (marquee looping) & terpotong rapi!
     */
    let anim_ms = music.marquee_anim_ms();
    let _ = draw_ui_text_marquee(
        canvas,
        18,
        lw.saturating_sub(36),
        406,
        tr.title_str(),
        UiFontSize::Large,
        MUSIC_TEXT_DARK,
        255,
        false,
        anim_ms,
    );
    let _ = draw_ui_text_marquee(
        canvas,
        18,
        lw.saturating_sub(36),
        444,
        tr.artist_str(),
        UiFontSize::Medium,
        MUSIC_TEXT_SUBTLE,
        245,
        false,
        anim_ms,
    );

    // 3. Modern Frosted Duration & Seek Bar Pill (`x = 12..348, y = 486..534 dp`) — Red-Orange Glow!
    canvas.fill_rounded_rect(12 * s, 486 * s, (lw - 24) * s, 48 * s, 24 * s, MUSIC_PILL);
    canvas.stroke_rounded_rect_glass(12 * s, 486 * s, (lw - 24) * s, 48 * s, 24 * s, 40, 90);
    let mut ebuf = [0u8; 8];
    let elapsed_str = format_mm_ss(&mut ebuf, music.elapsed_ms / 1000);
    let mut dbuf = [0u8; 8];
    let dur_str = format_mm_ss(&mut dbuf, tr.duration_sec);
    draw_ui_text(canvas, 24, 504, elapsed_str, UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
    draw_ui_text(canvas, lw - 58, 504, dur_str, UiFontSize::Small, MUSIC_TEXT_SUBTLE, 245, false);

    // Seek Bar Track (`x = 76..294`, `w = 218 dp`) + Glowing Red-Orange Progress + Sleek White/Coral Knob!
    let bar_x = 76usize;
    let bar_w = lw.saturating_sub(142);
    let bar_y = 507usize;
    canvas.fill_rounded_rect(bar_x * s, bar_y * s, bar_w * s, 7 * s, 3 * s, Color::rgb(68, 48, 54));
    let dur_ms = tr.duration_sec.saturating_mul(1000).max(1000);
    let ratio = ((u64::from(music.elapsed_ms.min(dur_ms)) * (bar_w as u64)) / u64::from(dur_ms)) as usize;
    if ratio > 0 {
        canvas.fill_rounded_rect(bar_x * s, bar_y * s, ratio.max(6) * s, 7 * s, 3 * s, MUSIC_ACCENT_CORAL);
    }
    let knob_cx = bar_x + ratio.min(bar_w);
    canvas.fill_rounded_rect(
        knob_cx.saturating_sub(11) * s,
        (bar_y - 7) * s,
        22 * s,
        22 * s,
        11 * s,
        MUSIC_ACCENT_RED_ORANGE,
    );
    canvas.fill_rounded_rect(
        knob_cx.saturating_sub(6) * s,
        (bar_y - 2) * s,
        12 * s,
        12 * s,
        6 * s,
        Color::TEXT_PRIMARY,
    );

    // 4. Modern Frosted Transport Controls Pill (`x = 12..348, y = 544..612 dp`)!
    canvas.fill_rounded_rect(12 * s, 544 * s, (lw - 24) * s, 68 * s, 34 * s, MUSIC_PILL);
    canvas.stroke_rounded_rect_glass(12 * s, 544 * s, (lw - 24) * s, 68 * s, 34 * s, 45, 95);

    // Left: Skip Previous (`|<`) circular dark-glass button (`x = 22..76, y = 551..605`)
    canvas.fill_rounded_rect(22 * s, 551 * s, 54 * s, 54 * s, 27 * s, MUSIC_BTN_DARK);
    draw_skip_glyph(canvas, 49, 578, false, Color::TEXT_PRIMARY);

    // Center: Large Vibrant Red-Orange Hero Play / Pause circular button (`x = 150..210, y = 548..608`)
    let play_bg = if music.playing {
        MUSIC_ACCENT_RED_ORANGE
    } else {
        MUSIC_ACCENT_CORAL
    };
    canvas.fill_rounded_rect_alpha((lw / 2 - 33) * s, 545 * s, 66 * s, 66 * s, 33 * s, MUSIC_ACCENT_RED_ORANGE, 75);
    canvas.fill_rounded_rect((lw / 2 - 30) * s, 548 * s, 60 * s, 60 * s, 30 * s, play_bg);
    draw_play_pause_glyph(canvas, lw / 2, 578, music.playing, 10, Color::TEXT_PRIMARY);

    // Right: Skip Next (`>|`) circular dark-glass button (`x = 284..338, y = 551..605`)
    canvas.fill_rounded_rect((lw - 76) * s, 551 * s, 54 * s, 54 * s, 27 * s, MUSIC_BTN_DARK);
    draw_skip_glyph(canvas, lw - 49, 578, true, Color::TEXT_PRIMARY);
}

/// Gambar 2 — Pop-Up Playlist & Music Library Sheet (`[ Playlist | Music ]` + Smooth Scroll List!)
fn draw_library_sheet_view(canvas: &mut FramebufferCanvas<'_>, music: &MusicState) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let sheet_x = 10usize;
    let sheet_w = lw.saturating_sub(20);
    let sheet_y = 100usize;
    let sheet_h = 516usize;

    // Main Large Rounded Dark-Glass Sheet (`MUSIC_PILL` + crisp glass border!)
    canvas.fill_rounded_rect(sheet_x * s, sheet_y * s, sheet_w * s, sheet_h * s, 26 * s, MUSIC_PILL);
    canvas.stroke_rounded_rect_glass(sheet_x * s, sheet_y * s, sheet_w * s, sheet_h * s, 26 * s, 45, 95);

    // Top Dual Segmented Pill Tabs (`y = 110..152 dp`): Left = `Playlist` | Right = `Music`
    let tab_w = (sheet_w - 24) / 2;
    let pl_active = music.library_tab == LibraryTab::Playlist;
    let pl_bg = if pl_active { MUSIC_ACCENT_RED_ORANGE } else { MUSIC_CARD };
    let pl_fg = if pl_active { Color::TEXT_PRIMARY } else { MUSIC_TEXT_SUBTLE };
    let mu_bg = if !pl_active { MUSIC_ACCENT_RED_ORANGE } else { MUSIC_CARD };
    let mu_fg = if !pl_active { Color::TEXT_PRIMARY } else { MUSIC_TEXT_SUBTLE };

    canvas.fill_rounded_rect((sheet_x + 8) * s, 110 * s, tab_w * s, 42 * s, 21 * s, pl_bg);
    draw_ui_text_centered(canvas, sheet_x + 8, tab_w, 124, "Playlist", UiFontSize::Small, pl_fg, 255, false);

    let right_tab_x = sheet_x + 16 + tab_w;
    canvas.fill_rounded_rect(right_tab_x * s, 110 * s, tab_w * s, 42 * s, 21 * s, mu_bg);
    draw_ui_text_centered(canvas, right_tab_x, tab_w, 124, "Music", UiFontSize::Small, mu_fg, 255, false);

    // Inline Spotify-Style "Create New Playlist" Composer + Touch QWERTY Keyboard!
    if music.creating_playlist {
        draw_create_playlist_composer(canvas, music);
        return;
    }

    let list_top = 162usize;
    let list_bottom = 604usize;
    let row_x = sheet_x + 10;
    let row_w = sheet_w - 20;

    if music.library_tab == LibraryTab::Playlist {
        if let Some(pi) = music.opened_playlist {
            let p_idx = usize::from(pi).min(MAX_PLAYLISTS - 1);
            let pl = &music.playlists[p_idx];
            /*
             KODE LAMA STAGE-38..50 (TOMBOL `< Back` — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
             // canvas.fill_rounded_rect(row_x * s, list_top * s, 72 * s, 32 * s, 16 * s, MUSIC_BTN_DARK);
             // draw_ui_text_centered(canvas, row_x, 72, list_top + 10, "< Back", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
             // draw_ui_text(canvas, row_x + 82, list_top + 9, pl.name_str(), UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
             // KENAPA DIGANTI DI STAGE-51:
             // Navigasi kembali di seluruh NitrogenOS kini murni gestur swipe kiri -> kanan ala iOS (tanpa tombol Back!).
             */
            draw_ui_text(canvas, row_x + 6, list_top + 8, pl.name_str(), UiFontSize::Medium, MUSIC_TEXT_DARK, 255, false);
            canvas.fill_rounded_rect((row_x + row_w - 76) * s, list_top * s, 76 * s, 32 * s, 16 * s, pl.accent);
            draw_ui_text_centered(canvas, row_x + row_w - 76, 76, list_top + 10, "Play All", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

            let cnt = usize::from(pl.track_count).min(MAX_TRACKS_PER_PLAYLIST);
            if cnt == 0 {
                canvas.fill_rounded_rect(row_x * s, 214 * s, row_w * s, 74 * s, 18 * s, MUSIC_CARD);
                draw_ui_text_centered(canvas, row_x, row_w, 232, "Playlist is empty", UiFontSize::Medium, MUSIC_TEXT_DARK, 255, false);
                draw_ui_text_centered(canvas, row_x, row_w, 258, "Open Music tab and tap + to add songs", UiFontSize::Small, MUSIC_TEXT_SUBTLE, 240, false);
            } else {
                for pos in 0..cnt {
                    let y_i32 = (204 + pos * 62) as i32 - music.scroll_y;
                    if y_i32 < (list_top + 36) as i32 || (y_i32 as usize) + 56 > list_bottom {
                        continue;
                    }
                    let ry = y_i32 as usize;
                    let tid = usize::from(pl.tracks[pos]).min(usize::from(music.track_count).saturating_sub(1));
                    let tr = &music.tracks[tid];
                    draw_track_row(canvas, row_x, ry, row_w, tr, tid as u8 == music.current_track, true);
                }
            }
        } else {
            // Row 0: Spotify-style `+ Create New Playlist` CTA card with Red-Orange glow!
            let create_y = (list_top as i32) - music.scroll_y;
            if create_y >= list_top as i32 && (create_y as usize) + 52 <= list_bottom {
                let ry = create_y as usize;
                canvas.fill_rounded_rect(row_x * s, ry * s, row_w * s, 52 * s, 16 * s, Color::rgb(58, 28, 34));
                canvas.fill_rounded_rect((row_x + 12) * s, (ry + 10) * s, 32 * s, 32 * s, 16 * s, MUSIC_ACCENT_RED_ORANGE);
                canvas.fill_rounded_rect((row_x + 26) * s, (ry + 18) * s, 4 * s, 16 * s, 2 * s, Color::TEXT_PRIMARY);
                canvas.fill_rounded_rect((row_x + 20) * s, (ry + 24) * s, 16 * s, 4 * s, 2 * s, Color::TEXT_PRIMARY);
                draw_ui_text(canvas, row_x + 56, ry + 18, "Create New Playlist", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
            }

            let pcount = usize::from(music.playlist_count).min(MAX_PLAYLISTS);
            for i in 0..pcount {
                let y_i32 = (list_top + 60 + i * 64) as i32 - music.scroll_y;
                if y_i32 < list_top as i32 || (y_i32 as usize) + 56 > list_bottom {
                    continue;
                }
                let ry = y_i32 as usize;
                let pl = &music.playlists[i];
                canvas.fill_rounded_rect(row_x * s, ry * s, row_w * s, 56 * s, 16 * s, MUSIC_CARD);
                // Colored Spotify-style playlist square art
                canvas.fill_rounded_rect((row_x + 10) * s, (ry + 8) * s, 40 * s, 40 * s, 10 * s, pl.accent);
                draw_ui_text_centered(canvas, row_x + 10, 40, ry + 20, "PL", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
                draw_ui_text(canvas, row_x + 60, ry + 12, pl.name_str(), UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);

                let mut sbuf = [0u8; 16];
                let cnt_s = format_songs_count(&mut sbuf, pl.track_count);
                draw_ui_text(canvas, row_x + 60, ry + 32, cnt_s, UiFontSize::Small, MUSIC_TEXT_SUBTLE, 240, false);
                draw_ui_text(canvas, row_x + row_w - 22, ry + 20, ">", UiFontSize::Small, MUSIC_TEXT_SUBTLE, 240, false);
            }
        }
    } else {
        // `Music` Tab: Scrollable All Songs list (MP3, MP4, FLAC, WAV, OGG) with `+` add to playlist!
        let tcount = usize::from(music.track_count).min(crate::audio::MAX_MUSIC_TRACKS);
        for i in 0..tcount {
            let y_i32 = (list_top + i * 62) as i32 - music.scroll_y;
            if y_i32 < list_top as i32 || (y_i32 as usize) + 56 > list_bottom {
                continue;
            }
            let ry = y_i32 as usize;
            let tr = &music.tracks[i];
            draw_track_row(canvas, row_x, ry, row_w, tr, i as u8 == music.current_track, false);
        }
    }

    // Subtle iOS Vertical Scrollbar on right edge of sheet when scrollable
    let max_sc = music.max_scroll_y();
    if max_sc > 0 {
        let track_h = list_bottom - list_top;
        let thumb_h = 56usize;
        let thumb_y = list_top + ((music.scroll_y.clamp(0, max_sc) as usize) * (track_h - thumb_h)) / (max_sc as usize);
        canvas.fill_rounded_rect_alpha((lw - 16) * s, thumb_y * s, 3 * s, thumb_h * s, 2 * s, MUSIC_BTN_DARK, 150);
    }
}

fn draw_track_row(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    tr: &crate::audio::MusicTrack,
    is_current: bool,
    in_playlist: bool,
) {
    let s = canvas.dpi_scale();
    let card_bg = if is_current { Color::rgb(72, 34, 40) } else { MUSIC_CARD };
    canvas.fill_rounded_rect(x * s, y * s, w * s, 56 * s, 16 * s, card_bg);
    if is_current {
        canvas.stroke_rounded_rect_glass(x * s, y * s, w * s, 56 * s, 16 * s, 55, 110);
    }
    // Mini album cover art square (`40x40 dp`) — real embedded MP3 cover art when available!
    if let Some(cov) = tr.cover_asset_idx.and_then(packed_cover_for_track) {
        blit_rgb565_cover_rounded(canvas, (x + 10) * s, (y + 8) * s, 40 * s, 40 * s, 10 * s, cov);
    } else {
        canvas.fill_rounded_rect((x + 10) * s, (y + 8) * s, 40 * s, 40 * s, 10 * s, tr.cover_primary);
        draw_ui_text_centered(
            canvas,
            x + 10,
            40,
            y + 21,
            tr.format.badge(),
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            255,
            false,
        );
    }
    // Track Title + Artist strictly clipped before duration (`x + w - 90`) so long titles never collide!
    let text_clip_max = x + w.saturating_sub(90);
    draw_ui_text_clipped_x(
        canvas,
        (x + 58) as i32,
        y + 10,
        x + 58,
        text_clip_max,
        tr.title_str(),
        UiFontSize::Small,
        MUSIC_TEXT_DARK,
        255,
        false,
    );
    draw_ui_text_clipped_x(
        canvas,
        (x + 58) as i32,
        y + 32,
        x + 58,
        text_clip_max,
        tr.artist_str(),
        UiFontSize::Small,
        MUSIC_TEXT_SUBTLE,
        240,
        false,
    );

    // Duration + Action Circle (`+` Add to Playlist OR `-` Remove from Playlist)
    let mut dbuf = [0u8; 8];
    let dstr = format_mm_ss(&mut dbuf, tr.duration_sec);
    draw_ui_text(canvas, x + w - 84, y + 21, dstr, UiFontSize::Small, MUSIC_TEXT_SUBTLE, 230, false);

    let act_col = if in_playlist {
        Color::ALERT_CRITICAL_RED
    } else {
        MUSIC_BTN_DARK
    };
    canvas.fill_rounded_rect((x + w - 40) * s, (y + 14) * s, 28 * s, 28 * s, 14 * s, act_col);
    draw_ui_text_centered(
        canvas,
        x + w - 40,
        28,
        y + 20,
        if in_playlist { "-" } else { "+" },
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        255,
        false,
    );
}

fn draw_create_playlist_composer(canvas: &mut FramebufferCanvas<'_>, music: &MusicState) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let bx = 22usize;
    let bw = lw - 44;

    draw_ui_text(canvas, bx, 170, "New Playlist Name", UiFontSize::Medium, MUSIC_TEXT_DARK, 255, false);
    canvas.fill_rounded_rect(bx * s, 200 * s, bw * s, 44 * s, 14 * s, MUSIC_CARD);
    canvas.stroke_rounded_rect_glass(bx * s, 200 * s, bw * s, 44 * s, 14 * s, 55, 110);
    let draft = music.draft_playlist_str();
    if draft.is_empty() {
        draw_ui_text(canvas, bx + 14, 214, "Type playlist name...| ", UiFontSize::Small, MUSIC_TEXT_SUBTLE, 210, false);
    } else {
        draw_ui_text(canvas, bx + 14, 214, draft, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    }

    // Create & Cancel buttons (`y = 256..298 dp`)
    let btn_w = (bw - 12) / 2;
    canvas.fill_rounded_rect(bx * s, 256 * s, btn_w * s, 40 * s, 14 * s, MUSIC_CARD);
    draw_ui_text_centered(canvas, bx, btn_w, 269, "Cancel", UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
    canvas.fill_rounded_rect((bx + btn_w + 12) * s, 256 * s, btn_w * s, 40 * s, 14 * s, MUSIC_ACCENT_RED_ORANGE);
    draw_ui_text_centered(canvas, bx + btn_w + 12, btn_w, 269, "Create", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

    // Compact On-Screen Touch QWERTY Keyboard (`y = 338..598 dp`)
    draw_music_qwerty_keyboard(canvas);
}

fn draw_music_qwerty_keyboard(canvas: &mut FramebufferCanvas<'_>) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    canvas.fill_rounded_rect(14 * s, 332 * s, (lw - 28) * s, 268 * s, 20 * s, Color::rgb(26, 18, 22));
    let rows: [&[u8]; 3] = [b"QWERTYUIOP", b"ASDFGHJKL", b"ZXCVBNM"];
    let row_y = [346usize, 408, 470];
    for (r, keys) in rows.iter().enumerate() {
        let kw = 30usize;
        let gap = 3usize;
        let total_w = keys.len() * kw + (keys.len() - 1) * gap;
        let start_x = (lw - total_w) / 2;
        for (i, &ch) in keys.iter().enumerate() {
            let kx = start_x + i * (kw + gap);
            canvas.fill_rounded_rect(kx * s, row_y[r] * s, kw * s, 48 * s, 8 * s, MUSIC_CARD);
            let ks = [ch];
            let lbl = core::str::from_utf8(&ks[..1]).unwrap_or("A");
            draw_ui_text_centered(canvas, kx, kw, row_y[r] + 16, lbl, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        }
    }
    // Bottom Row: `[ Space ]` + `[ Del ]` + `[ Done ]` (`y = 532..582 dp`)
    canvas.fill_rounded_rect(26 * s, 532 * s, 150 * s, 46 * s, 10 * s, MUSIC_CARD);
    draw_ui_text_centered(canvas, 26, 150, 548, "Space", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

    canvas.fill_rounded_rect(184 * s, 532 * s, 68 * s, 46 * s, 10 * s, MUSIC_BTN_DARK);
    draw_ui_text_centered(canvas, 184, 68, 548, "Del", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

    canvas.fill_rounded_rect(260 * s, 532 * s, 74 * s, 46 * s, 10 * s, MUSIC_ACCENT_RED_ORANGE);
    draw_ui_text_centered(canvas, 260, 74, 548, "Done", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
}

fn draw_add_to_playlist_popup(canvas: &mut FramebufferCanvas<'_>, music: &MusicState) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    canvas.fill_rounded_rect_alpha(0, 0, canvas.width(), canvas.height(), 0, Color::rgb(12, 16, 26), 110);
    let px = 34usize;
    let pw = lw - 68;
    let py = 148usize;
    let ph = 320usize;
    canvas.fill_rounded_rect(px * s, py * s, pw * s, ph * s, 22 * s, MUSIC_BG);
    draw_ui_text_centered(canvas, px, pw, py + 16, "Add to Playlist", UiFontSize::Medium, MUSIC_TEXT_DARK, 255, false);

    let pcount = usize::from(music.playlist_count).min(5);
    for i in 0..pcount {
        let ry = py + 52 + i * 44;
        let pl = &music.playlists[i];
        let has = pl.contains_track(music.current_track);
        canvas.fill_rounded_rect((px + 14) * s, ry * s, (pw - 28) * s, 38 * s, 12 * s, MUSIC_CARD);
        canvas.fill_rounded_rect((px + 22) * s, (ry + 9) * s, 20 * s, 20 * s, 6 * s, pl.accent);
        draw_ui_text(canvas, px + 50, ry + 11, pl.name_str(), UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
        draw_ui_text(
            canvas,
            px + pw - 56,
            ry + 11,
            if has { "Added" } else { "+ Add" },
            UiFontSize::Small,
            if has { Color::SAFE_EMERALD } else { Color::rgb(14, 116, 218) },
            255,
            false,
        );
    }

    canvas.fill_rounded_rect((px + 14) * s, (py + ph - 48) * s, (pw - 28) * s, 36 * s, 14 * s, MUSIC_BTN_DARK);
    draw_ui_text_centered(canvas, px + 14, pw - 28, py + ph - 37, "Close", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
}

fn draw_options_popup(canvas: &mut FramebufferCanvas<'_>, music: &MusicState) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let px = lw - 216;
    let py = 96usize;
    let pw = 200usize;
    let ph = 188usize;
    canvas.fill_rounded_rect_alpha((px + 2) * s, (py + 4) * s, pw * s, ph * s, 18 * s, Color::rgb(6, 4, 8), 140);
    canvas.fill_rounded_rect(px * s, py * s, pw * s, ph * s, 18 * s, Color::rgb(38, 26, 32));
    canvas.stroke_rounded_rect_glass(px * s, py * s, pw * s, ph * s, 18 * s, 60, 120);

    draw_ui_text(canvas, px + 16, py + 14, "Add to Playlist", UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
    canvas.fill_rect((px + 12) * s, (py + 42) * s, (pw - 24) * s, s, MUSIC_CARD_BORDER);

    draw_ui_text(canvas, px + 16, py + 54, "+ Create Playlist", UiFontSize::Small, MUSIC_ACCENT_GLOW, 255, false);
    canvas.fill_rect((px + 12) * s, (py + 82) * s, (pw - 24) * s, s, MUSIC_CARD_BORDER);

    let rep_lbl = music.repeat.label();
    draw_ui_text(canvas, px + 16, py + 94, rep_lbl, UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
    canvas.fill_rect((px + 12) * s, (py + 122) * s, (pw - 24) * s, s, MUSIC_CARD_BORDER);

    let sh_lbl = if music.shuffle { "Shuffle: On" } else { "Shuffle: Off" };
    draw_ui_text(canvas, px + 16, py + 134, sh_lbl, UiFontSize::Small, MUSIC_TEXT_DARK, 255, false);
    canvas.fill_rect((px + 12) * s, (py + 158) * s, (pw - 24) * s, s, MUSIC_CARD_BORDER);

    draw_ui_text(canvas, px + 16, py + 166, music.current().format.codec_desc(), UiFontSize::Small, MUSIC_TEXT_SUBTLE, 230, false);
}

/// Hit-tests all interactive elements in `ActiveApp::Music` (Gambar 1, Gambar 2, QWERTY, & Pop-Ups)!
pub fn hit_test_music(music: &MusicState, x: u16, y: u16) -> Option<MusicAction> {
    let x = usize::from(x);
    let y = usize::from(y);

    // 1. Add-to-Playlist Picker Modal
    if music.add_to_playlist_popup_open {
        let px = 34usize;
        let pw = 292usize;
        let py = 148usize;
        let ph = 320usize;
        if (px..px + pw).contains(&x) && (py..py + ph).contains(&y) {
            if y >= py + ph - 52 {
                return Some(MusicAction::DismissPopups);
            }
            let pcount = usize::from(music.playlist_count).min(5);
            for i in 0..pcount {
                let ry = py + 52 + i * 44;
                if (ry..ry + 40).contains(&y) {
                    return Some(MusicAction::AddCurrentTrackToPlaylist(i as u8));
                }
            }
            return None;
        }
        return Some(MusicAction::DismissPopups);
    }

    // 2. Options `•••` Pop-Up
    if music.options_popup_open {
        let px = 144usize;
        let py = 96usize;
        let pw = 200usize;
        let ph = 188usize;
        if (px..px + pw).contains(&x) && (py..py + ph).contains(&y) {
            let rel = y - py;
            return if rel < 42 {
                Some(MusicAction::ToggleAddToPlaylistPopup)
            } else if rel < 82 {
                Some(MusicAction::StartCreatePlaylist)
            } else if rel < 122 {
                Some(MusicAction::CycleRepeat)
            } else if rel < 160 {
                Some(MusicAction::ToggleShuffle)
            } else {
                Some(MusicAction::DismissPopups)
            };
        }
        return Some(MusicAction::DismissPopups);
    }

    // 3. Top Action Bar (`y = 44..94`)
    if (44..94).contains(&y) {
        if (18..102).contains(&x) {
            return Some(MusicAction::ToggleLibraryView);
        }
        if (218..272).contains(&x) {
            return if music.view == MusicViewMode::Library {
                Some(MusicAction::StartCreatePlaylist)
            } else {
                Some(MusicAction::ToggleAddToPlaylistPopup)
            };
        }
        if (282..338).contains(&x) {
            return Some(MusicAction::ToggleOptionsPopup);
        }
    }

    // 4. Gambar 1: Now Playing View
    if music.view == MusicViewMode::NowPlaying {
        // Duration & Seek Bar Pill (`y = 482..538`)
        if (482..538).contains(&y) && (70..310).contains(&x) {
            let ratio = (((x.saturating_sub(76)) * 1000) / 218).min(1000) as u32;
            return Some(MusicAction::SeekRatio(ratio));
        }
        // Bottom Transport Controls Pill (`y = 540..616`)
        if (540..616).contains(&y) {
            if (14..100).contains(&x) {
                return Some(MusicAction::PrevTrack);
            } else if (136..224).contains(&x) {
                return Some(MusicAction::PlayPause);
            } else if (260..346).contains(&x) {
                return Some(MusicAction::NextTrack);
            }
        }
        return None;
    }

    // 5. Gambar 2: Library Sheet (`Playlist` / `Music`)
    if (106..156).contains(&y) {
        if (14..178).contains(&x) {
            return Some(MusicAction::SelectLibraryTab(LibraryTab::Playlist));
        } else if (182..346).contains(&x) {
            return Some(MusicAction::SelectLibraryTab(LibraryTab::Music));
        }
    }

    // Inline Create Playlist Composer + Touch QWERTY Keyboard
    if music.creating_playlist {
        if (252..302).contains(&y) {
            if (20..176).contains(&x) {
                return Some(MusicAction::CancelCreatePlaylist);
            } else if (184..340).contains(&x) {
                return Some(MusicAction::CommitCreatePlaylist);
            }
        }
        return hit_test_music_qwerty(x, y);
    }

    let list_top = 162usize;
    if !(list_top..608).contains(&y) {
        return None;
    }

    if music.library_tab == LibraryTab::Playlist {
        if let Some(pi) = music.opened_playlist {
            if (list_top..list_top + 36).contains(&y) {
                if (18..96).contains(&x) {
                    return Some(MusicAction::CloseOpenedPlaylist);
                } else if (256..344).contains(&x) {
                    return Some(MusicAction::PlayPlaylistAll(pi));
                }
            }
            let pl = &music.playlists[usize::from(pi).min(MAX_PLAYLISTS - 1)];
            let cnt = usize::from(pl.track_count).min(MAX_TRACKS_PER_PLAYLIST);
            for pos in 0..cnt {
                let ry = (204 + pos * 62) as i32 - music.scroll_y;
                if ry >= (list_top + 36) as i32 && y >= ry as usize && y < (ry as usize) + 56 {
                    let tid = pl.tracks[pos];
                    if x >= 294 {
                        return Some(MusicAction::RemoveTrackFromPlaylist(pi, tid));
                    }
                    return Some(MusicAction::PlayTrackFromPlaylist(pi, tid));
                }
            }
        } else {
            let create_y = (list_top as i32) - music.scroll_y;
            if create_y >= list_top as i32 && y >= create_y as usize && y < (create_y as usize) + 54 {
                return Some(MusicAction::StartCreatePlaylist);
            }
            let pcount = usize::from(music.playlist_count).min(MAX_PLAYLISTS);
            for i in 0..pcount {
                let ry = (list_top + 60 + i * 64) as i32 - music.scroll_y;
                if ry >= list_top as i32 && y >= ry as usize && y < (ry as usize) + 58 {
                    return Some(MusicAction::OpenPlaylist(i as u8));
                }
            }
        }
    } else {
        let tcount = usize::from(music.track_count).min(crate::audio::MAX_MUSIC_TRACKS);
        for i in 0..tcount {
            let ry = (list_top + i * 62) as i32 - music.scroll_y;
            if ry >= list_top as i32 && y >= ry as usize && y < (ry as usize) + 58 {
                if x >= 294 {
                    return Some(MusicAction::QuickAddTrackToPlaylist(i as u8));
                }
                return Some(MusicAction::PlayTrackFromAll(i as u8));
            }
        }
    }

    None
}

fn hit_test_music_qwerty(x: usize, y: usize) -> Option<MusicAction> {
    let rows: [&[u8]; 3] = [b"QWERTYUIOP", b"ASDFGHJKL", b"ZXCVBNM"];
    let row_y = [346usize, 408, 470];
    for (r, keys) in rows.iter().enumerate() {
        if (row_y[r]..row_y[r] + 50).contains(&y) {
            let kw = 30usize;
            let gap = 3usize;
            let total_w = keys.len() * kw + (keys.len() - 1) * gap;
            let start_x = (360 - total_w) / 2;
            for (i, &ch) in keys.iter().enumerate() {
                let kx = start_x + i * (kw + gap);
                if (kx..kx + kw + 2).contains(&x) {
                    return Some(MusicAction::TypePlaylistChar(ch));
                }
            }
        }
    }
    if (530..584).contains(&y) {
        if (24..178).contains(&x) {
            return Some(MusicAction::TypePlaylistChar(b' '));
        } else if (182..254).contains(&x) {
            return Some(MusicAction::BackspacePlaylist);
        } else if (258..338).contains(&x) {
            return Some(MusicAction::CommitCreatePlaylist);
        }
    }
    None
}

/// Crisp vector Play (`▶`) or Pause (`❚❚`) glyph usable both in Music App & Dynamic Island!
pub fn draw_play_pause_glyph(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    playing: bool,
    half_h: usize,
    col: Color,
) {
    let s = canvas.dpi_scale();
    if playing {
        let bw = (half_h / 3).max(2);
        let gap = (half_h / 4).max(2);
        canvas.fill_rounded_rect(
            (cx - gap - bw) * s,
            (cy - half_h) * s,
            bw * s,
            (half_h * 2) * s,
            s,
            col,
        );
        canvas.fill_rounded_rect(
            (cx + gap) * s,
            (cy - half_h) * s,
            bw * s,
            (half_h * 2) * s,
            s,
            col,
        );
    } else {
        // Right-pointing solid triangle built with crisp horizontal scan strips
        let h_px = (half_h * 2) * s;
        let w_px = (half_h * 3 / 2).max(4) * s;
        let x0 = cx.saturating_sub(half_h / 2) * s;
        let y0 = cy.saturating_sub(half_h) * s;
        let mid = h_px / 2;
        for dy in 0..h_px {
            let dist = dy.abs_diff(mid);
            let span = (w_px * (mid.saturating_sub(dist))) / mid.max(1);
            if span > 0 {
                canvas.fill_rect(x0, y0 + dy, span, 1, col);
            }
        }
    }
}

/// Crisp vector Skip Previous (`|<`) or Skip Next (`>|`) glyph usable in Music App & Dynamic Island!
pub fn draw_skip_glyph(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    is_next: bool,
    col: Color,
) {
    let s = canvas.dpi_scale();
    let half_h = 7usize;
    let h_px = (half_h * 2) * s;
    let w_px = 9 * s;
    let y0 = cy.saturating_sub(half_h) * s;
    let mid = h_px / 2;
    if is_next {
        let x0 = cx.saturating_sub(6) * s;
        for dy in 0..h_px {
            let dist = dy.abs_diff(mid);
            let span = (w_px * (mid.saturating_sub(dist))) / mid.max(1);
            if span > 0 {
                canvas.fill_rect(x0, y0 + dy, span, 1, col);
            }
        }
        canvas.fill_rounded_rect((cx + 4) * s, y0, 3 * s, h_px, s, col);
    } else {
        canvas.fill_rounded_rect((cx - 7) * s, y0, 3 * s, h_px, s, col);
        let x_right = (cx + 7) * s;
        for dy in 0..h_px {
            let dist = dy.abs_diff(mid);
            let span = (w_px * (mid.saturating_sub(dist))) / mid.max(1);
            if span > 0 {
                canvas.fill_rect(x_right - span, y0 + dy, span, 1, col);
            }
        }
    }
}

fn format_pct_short<'a>(buf: &'a mut [u8; 8], pct: u8) -> &'a str {
    let n = if pct >= 100 {
        buf[0] = b'1';
        buf[1] = b'0';
        buf[2] = b'0';
        3
    } else if pct >= 10 {
        buf[0] = b'0' + (pct / 10);
        buf[1] = b'0' + (pct % 10);
        2
    } else {
        buf[0] = b'0' + pct;
        1
    };
    buf[n] = b'%';
    core::str::from_utf8(&buf[..n + 1]).unwrap_or("85%")
}

fn format_songs_count<'a>(buf: &'a mut [u8; 16], count: u8) -> &'a str {
    let mut n = 0usize;
    if count >= 10 {
        buf[n] = b'0' + (count / 10);
        n += 1;
        buf[n] = b'0' + (count % 10);
        n += 1;
    } else {
        buf[n] = b'0' + count;
        n += 1;
    }
    let suffix = if count == 1 { b" song" as &[u8] } else { b" songs" as &[u8] };
    for &b in suffix {
        if n < buf.len() {
            buf[n] = b;
            n += 1;
        }
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("0 songs")
}
