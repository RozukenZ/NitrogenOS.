//! Stage-79 Verification & Stress Benchmark:
//! 1. Real MP3 ID3v2 (`TIT2`, `TPE1`, `TALB`, `APIC` PNG/JPEG) extraction in pure `#![no_std]` AND
//!    build-time packed `128x128 RGB565` real embedded album art thumbnails (`assets/packed/scanned_cover_*.rgb565`).
//! 2. Real thumbnail blitting inside Expanded Dynamic Island, Music Now Playing, & Library Rows.
//! 3. Strict horizontal pixel clipping (`ZERO` pixels leaking outside the Expanded Dynamic Island box on BOTH
//!    `360x640` 1x AND `1080x1920` 3x FHD!) + smooth Right-to-Left continuous looping marquee animation!

use nitrogen_kernel::audio::assets_audio::{packed_cover_for_track, SCANNED_ASSET_TRACKS};
use nitrogen_kernel::audio::{parse_mp3_id3v2, MusicState, MusicTrack, MusicViewMode};
use nitrogen_kernel::drivers::font_atlas::{draw_ui_text_marquee, UiFontSize};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::ui::music::{
    blit_rgb565_cover_rounded, render_expanded_music_dynamic_island, render_music_screen,
    MUSIC_ISLAND_CARD_W, MUSIC_ISLAND_CARD_X,
};
use nitrogen_kernel::ui::SystemQuickState;
use std::time::Instant;

fn make_synchsafe(n: u32) -> [u8; 4] {
    [
        ((n >> 21) & 0x7F) as u8,
        ((n >> 14) & 0x7F) as u8,
        ((n >> 7) & 0x7F) as u8,
        (n & 0x7F) as u8,
    ]
}

fn push_id3_frame_v23(out: &mut Vec<u8>, id: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(id);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
}

fn push_id3_frame_v24(out: &mut Vec<u8>, id: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(id);
    out.extend_from_slice(&make_synchsafe(payload.len() as u32));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
}

fn build_synthetic_mp3_id3v23(title: &str, artist: &str, album: &str, png_cover: bool) -> Vec<u8> {
    let mut frames = Vec::new();
    // TIT2 UTF-16 LE with BOM (`FF FE`)
    let mut tit = vec![0x01, 0xFF, 0xFE];
    for ch in title.encode_utf16() {
        tit.extend_from_slice(&ch.to_le_bytes());
    }
    push_id3_frame_v23(&mut frames, b"TIT2", &tit);

    // TPE1 UTF-8 (`0x03`)
    let mut tpe = vec![0x03];
    tpe.extend_from_slice(artist.as_bytes());
    push_id3_frame_v23(&mut frames, b"TPE1", &tpe);

    // TALB ISO-8859-1 (`0x00`)
    let mut talb = vec![0x00];
    talb.extend_from_slice(album.as_bytes());
    push_id3_frame_v23(&mut frames, b"TALB", &talb);

    // APIC embedded PNG or JPEG cover art
    let mut apic = Vec::new();
    apic.push(0x00); // ISO-8859-1
    if png_cover {
        apic.extend_from_slice(b"image/png\0");
    } else {
        apic.extend_from_slice(b"image/jpeg\0");
    }
    apic.push(0x03); // Front Cover
    apic.extend_from_slice(b"Cover\0");
    if png_cover {
        apic.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4]);
    } else {
        apic.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46]);
    }
    push_id3_frame_v23(&mut frames, b"APIC", &apic);

    let mut mp3 = Vec::new();
    mp3.extend_from_slice(b"ID3");
    mp3.push(3); // v2.3
    mp3.push(0);
    mp3.push(0);
    mp3.extend_from_slice(&make_synchsafe(frames.len() as u32));
    mp3.extend_from_slice(&frames);
    // Fake MPEG-1 Layer III audio sync bytes after tag
    mp3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x64, 0x00, 0x00]);
    mp3
}

#[test]
fn stage79_real_scanned_mp3_assets_have_id3_artist_and_embedded_cover_art() {
    assert!(
        SCANNED_ASSET_TRACKS.len() >= 3,
        "Expected at least 3 real scanned MP3 assets"
    );

    // Track 1: SYNN - MONTAGEM ADEUS.mp3 (real ID3v2 TIT2/TPE1 + 128x128 APIC PNG cover!)
    let t1 = SCANNED_ASSET_TRACKS[1];
    assert_eq!(t1.title, "MONTAGEM ADEUS");
    assert_eq!(t1.artist, "SYNN");
    let cov1 = packed_cover_for_track(1).expect("Track 1 must have real embedded APIC cover art!");
    assert_eq!(cov1.width, 128);
    assert_eq!(cov1.height, 128);
    assert_eq!(cov1.rgb565_le.len(), 128 * 128 * 2);

    // Track 2: The Laid-Off Cheat-Granting Mage...mp3 (real ID3v2 artist "Noyami Music" + 128x128 APIC!)
    let t2 = SCANNED_ASSET_TRACKS[2];
    assert_eq!(t2.artist, "Noyami Music");
    assert!(
        t2.title.len() > 24,
        "Long MP3 title should no longer be brutally truncated to 24 bytes: {}",
        t2.title
    );
    let cov2 = packed_cover_for_track(2).expect("Track 2 must have real embedded APIC cover art!");
    assert_eq!(cov2.width, 128);
    assert_eq!(cov2.height, 128);
    assert_eq!(cov2.rgb565_le.len(), 128 * 128 * 2);

    // Verify cover pixels are real varied photographic/artwork pixels (not a flat solid color!)
    let mut unique_samples = std::collections::HashSet::new();
    for chunk in cov1.rgb565_le.chunks_exact(2).step_by(17) {
        unique_samples.insert(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    assert!(
        unique_samples.len() > 40,
        "Embedded cover art must contain real artwork detail, got {} unique samples",
        unique_samples.len()
    );

    // Verify MusicState::default_library wires `cover_asset_idx` properly
    let lib = MusicState::default_library();
    assert_eq!(lib.tracks[0].cover_asset_idx, None); // Nitrogen_Zenith has no APIC -> vinyl fallback
    assert_eq!(lib.tracks[1].cover_asset_idx, Some(1));
    assert_eq!(lib.tracks[2].cover_asset_idx, Some(2));
    assert_eq!(lib.tracks[2].artist_str(), "Noyami Music");
}

#[test]
fn stage79_no_std_id3v2_parser_and_import_track_extract_title_artist_and_apic() {
    // ID3v2.3 with UTF-16LE TIT2, UTF-8 TPE1, ISO-8859-1 TALB, & PNG APIC
    let mp3_v23 = build_synthetic_mp3_id3v23(
        "Midnight Neon Horizon (Extended Mix)",
        "Hauzan Synthwave",
        "Nitrogen OST",
        true,
    );
    let meta = parse_mp3_id3v2(&mp3_v23).expect("Must parse ID3v2.3");
    assert_eq!(meta.version_major, 3);
    assert_eq!(meta.title_str(), "Midnight Neon Horizon (Extended Mix)");
    assert_eq!(meta.artist_str(), "Hauzan Synthwave");
    assert_eq!(meta.album_str(), "Nitrogen OST");
    assert!(meta.has_apic);
    assert!(meta.apic_is_png);
    assert!(!meta.apic_is_jpeg);
    assert_eq!(meta.apic_image_len, 12);
    assert_eq!(
        &mp3_v23[meta.apic_image_offset..meta.apic_image_offset + 4],
        &[0x89, 0x50, 0x4E, 0x47]
    );

    // ID3v2.4 synchsafe frames with JPEG APIC
    let mut frames = Vec::new();
    let mut tit = vec![0x03];
    tit.extend_from_slice(b"Starlight Symphony");
    push_id3_frame_v24(&mut frames, b"TIT2", &tit);
    let mut tpe = vec![0x03];
    tpe.extend_from_slice(b"Luna Aria");
    push_id3_frame_v24(&mut frames, b"TPE1", &tpe);
    let mut apic = vec![0x00];
    apic.extend_from_slice(b"image/jpeg\0\x03\0");
    apic.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1, 0x11, 0x22]);
    push_id3_frame_v24(&mut frames, b"APIC", &apic);

    let mut mp3_v24 = vec![b'I', b'D', b'3', 4, 0, 0];
    mp3_v24.extend_from_slice(&make_synchsafe(frames.len() as u32));
    mp3_v24.extend_from_slice(&frames);
    let m24 = parse_mp3_id3v2(&mp3_v24).expect("Must parse ID3v2.4");
    assert_eq!(m24.title_str(), "Starlight Symphony");
    assert_eq!(m24.artist_str(), "Luna Aria");
    assert!(m24.has_apic && m24.apic_is_jpeg);

    // MusicState::import_track must automatically pick up ID3v2 title & artist!
    let mut state = MusicState::default_library();
    let tid = state
        .import_track("unknown_raw_file.mp3", "Fallback Artist", &mp3_v23)
        .expect("import_track must succeed");
    assert_eq!(
        state.tracks[usize::from(tid)].title_str(),
        "Midnight Neon Horizon (Extended Mix)"
    );
    assert_eq!(state.tracks[usize::from(tid)].artist_str(), "Hauzan Synthwave");
}

#[test]
fn stage79_expanded_dynamic_island_never_bleeds_outside_card_and_marquees_right_to_left() {
    let sentinel = Color::rgb(17, 193, 91); // Distinct sentinel background to detect ANY leaked pixel!
    let sentinel_u32 = sentinel.to_bgra_u32();

    // Test BOTH 1x (360x640) AND 3x FHD (1080x1920 TrueType Font Atlas)!
    for &(w, h, s) in &[(360usize, 640usize, 1usize), (1080usize, 1920usize, 3usize)] {
        let mut fb = vec![0u32; w * h];
        let mut music = MusicState::default_library();
        // Track 2 has a very long 64-char title + real embedded APIC cover art!
        music.play_track(2, None);
        music.island_expanded = true;

        // Sweep multiple marquee timestamps across a full right-to-left loop cycle!
        for &t_ms in &[0u32, 800, 2200, 4500, 8000, 12500, 18000] {
            music.marquee_ms = t_ms;
            {
                let mut canvas = FramebufferCanvas::from_slice(&mut fb, w, h, w).unwrap();
                canvas.clear(sentinel);
                render_expanded_music_dynamic_island(&mut canvas, &music);
            }

            // Card outer boundary including 2dp drop shadow on the right is `(MUSIC_ISLAND_CARD_X + MUSIC_ISLAND_CARD_W + 2) * s`
            // Card left boundary is `MUSIC_ISLAND_CARD_X * s` (`58 * s`), right edge is `(58 + 244 + 2) * s = 304 * s`.
            let left_guard_end = MUSIC_ISLAND_CARD_X * s;
            let right_guard_start = (MUSIC_ISLAND_CARD_X + MUSIC_ISLAND_CARD_W + 2) * s;

            // Scan entire title & artist band (`y = 14..70 dp`) outside the card: ZERO pixels may leak!
            let mut leaked = 0usize;
            for py in (14 * s)..(70 * s) {
                for px in 0..left_guard_end {
                    if fb[py * w + px] != sentinel_u32 {
                        leaked += 1;
                    }
                }
                for px in right_guard_start..w {
                    if fb[py * w + px] != sentinel_u32 {
                        leaked += 1;
                    }
                }
            }
            assert_eq!(
                leaked, 0,
                "Dynamic Island title/artist leaked {} pixels outside card at {}x{} t={}ms!",
                leaked, w, h, t_ms
            );
        }
    }

    // Verify monotonic right-to-left marquee motion & clean looping back to the right edge!
    let mut fb = vec![0u32; 1080 * 1920];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 1080, 1920, 1080).unwrap();
    let long_title = "The Laid-Off Cheat-Granting Mage - Ending Full Roleplaying Life";
    let x0 = draw_ui_text_marquee(
        &mut canvas,
        170,
        124,
        24,
        long_title,
        UiFontSize::Medium,
        Color::TEXT_PRIMARY,
        255,
        false,
        0,
    );
    let x1 = draw_ui_text_marquee(
        &mut canvas,
        170,
        124,
        24,
        long_title,
        UiFontSize::Medium,
        Color::TEXT_PRIMARY,
        255,
        false,
        1000,
    );
    let x2 = draw_ui_text_marquee(
        &mut canvas,
        170,
        124,
        24,
        long_title,
        UiFontSize::Medium,
        Color::TEXT_PRIMARY,
        255,
        false,
        2000,
    );
    assert!(x1 < x0, "Marquee must move right-to-left: x0={}, x1={}", x0, x1);
    assert!(x2 < x1, "Marquee must keep moving left: x1={}, x2={}", x1, x2);

    // Advance past full exit -> must wrap cleanly back to the right edge (`> 170 * 3`)!
    let mut wrapped_to_right = false;
    for step in 1..400u32 {
        let xt = draw_ui_text_marquee(
            &mut canvas,
            170,
            124,
            24,
            long_title,
            UiFontSize::Medium,
            Color::TEXT_PRIMARY,
            255,
            false,
            step * 100,
        );
        if xt > (170 * 3 + 200) {
            wrapped_to_right = true;
            break;
        }
    }
    assert!(
        wrapped_to_right,
        "Marquee must loop smoothly back to enter from the right edge!"
    );
}

#[test]
fn stage79_now_playing_and_island_render_real_embedded_artwork_pixels() {
    let w = 360usize;
    let h = 640usize;
    let mut fb_cover = vec![0u32; w * h];
    let mut fb_fallback = vec![0u32; w * h];

    let mut music = MusicState::default_library();
    music.play_track(1, None); // SYNN - MONTAGEM ADEUS (has REAL embedded cover art!)
    music.view = MusicViewMode::NowPlaying;
    let quick = SystemQuickState::default_nominal();

    {
        let mut c1 = FramebufferCanvas::from_slice(&mut fb_cover, w, h, w).unwrap();
        render_music_screen(&mut c1, "12:00", true, &quick, &music);
    }

    // Compare against a clone with cover_asset_idx forced to None (manual vinyl fallback)
    let mut music_no_cover = music;
    music_no_cover.tracks[1].cover_asset_idx = None;
    {
        let mut c2 = FramebufferCanvas::from_slice(&mut fb_fallback, w, h, w).unwrap();
        render_music_screen(&mut c2, "12:00", true, &quick, &music_no_cover);
    }

    // Hero thumbnail region (`x = 40..320, y = 120..360`) MUST differ significantly because real photo is blitted!
    let mut diff_px = 0usize;
    for py in 120..360 {
        for px in 40..320 {
            if fb_cover[py * w + px] != fb_fallback[py * w + px] {
                diff_px += 1;
            }
        }
    }
    assert!(
        diff_px > 40_000,
        "Real embedded MP3 cover art must replace manual vinyl disc in Now Playing (diff={})",
        diff_px
    );
}

#[test]
fn stage79_stress_benchmark_id3_cover_blit_and_clipped_marquee() {
    let mp3 = build_synthetic_mp3_id3v23(
        "The Laid-Off Cheat-Granting Mage - Ending Full Roleplaying Life",
        "Noyami Music",
        "Single",
        true,
    );
    let t0 = Instant::now();
    let mut ok_count = 0usize;
    for _ in 0..10_000 {
        if let Some(m) = parse_mp3_id3v2(&mp3) {
            if m.has_apic && m.title_len > 0 {
                ok_count += 1;
            }
        }
    }
    let id3_us = t0.elapsed().as_micros();
    assert_eq!(ok_count, 10_000);

    let cov = packed_cover_for_track(1).expect("cover 1");
    let mut fb = vec![0u32; 360 * 640];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
    let t1 = Instant::now();
    for _ in 0..1_000 {
        blit_rgb565_cover_rounded(&mut canvas, 70, 18, 92, 94, 20, cov);
    }
    let blit_us = t1.elapsed().as_micros();

    let tr = MusicTrack::new(
        "The Laid-Off Cheat-Granting Mage - Ending Full Roleplaying Life",
        "Noyami Music",
        nitrogen_kernel::audio::AudioFormat::Mp3,
        60,
        320,
        118,
        0,
        Color::rgb(87, 83, 78),
        Color::rgb(138, 119, 121),
    );
    let t2 = Instant::now();
    let mut acc = 0i64;
    for i in 0..10_000u32 {
        acc += i64::from(draw_ui_text_marquee(
            &mut canvas,
            170,
            124,
            24,
            tr.title_str(),
            UiFontSize::Medium,
            Color::TEXT_PRIMARY,
            255,
            false,
            i * 33,
        ));
    }
    let marquee_us = t2.elapsed().as_micros();
    assert!(acc != 0);

    println!(
        "[STAGE-79 STRESS] 10,000x ID3v2 parse: {} us ({:.2} us/op) | 1,000x 92x94 RGB565 rounded cover blit: {} us ({:.2} us/blit) | 10,000x clipped marquee draw: {} us ({:.2} us/draw)",
        id3_us,
        id3_us as f64 / 10_000.0,
        blit_us,
        blit_us as f64 / 1_000.0,
        marquee_us,
        marquee_us as f64 / 10_000.0
    );
}
