//! Stage-49 Integration Tests: Real User Video (`assets/video/Douyin 2026.mp4` -> `NVID v1`)
//! Container Parser, RGB565 Rounded Blitter (Letterbox & Cover), Embedded Real Poster,
//! External 22.05 kHz IMA-ADPCM Audio Decoder, & Non-Overlapping Orange Pi 5 Media RAM!

use nitrogen_kernel::audio::IntegerMusicSynth;
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::ramfb;
use nitrogen_kernel::ui::photos::{render_photos_app, PhotosAction, PhotosAppState};
use nitrogen_kernel::ui::video::{
    blit_rgb565_rounded, render_dynamic_island_video_pip, render_ios_video_player, NvidHeader,
    VideoPlayerState, NVID_HEADER_BYTES, NVID_MEDIA_RAM_BASE, NVID_MEDIA_RAM_SIZE_BYTES,
    VIDEO_LIBRARY,
};
use nitrogen_kernel::ui::video_assets;
use nitrogen_kernel::ui::SystemQuickState;

#[test]
fn real_user_video_metadata_and_embedded_poster_are_valid() {
    assert_eq!(VIDEO_LIBRARY[0].title, "Douyin 2026");
    assert_eq!(VIDEO_LIBRARY[0].duration_label, "0:32");
    assert_eq!(VIDEO_LIBRARY[0].duration_ms, video_assets::USER_VIDEO_DURATION_MS);
    assert_eq!(
        video_assets::USER_VIDEO_THUMB_RGB565.len(),
        video_assets::USER_VIDEO_THUMB_W * video_assets::USER_VIDEO_THUMB_H * 2
    );
    // Real decoded Douyin 2026 poster must contain rich non-zero RGB565 pixel data!
    let non_zero = video_assets::USER_VIDEO_THUMB_RGB565.iter().filter(|&&b| b != 0).count();
    assert!(non_zero > 500, "Embedded Douyin 2026 RGB565 poster must contain real video pixels!");
}

#[test]
fn nvid_v1_container_parser_slices_frames_and_adpcm_audio_safely() {
    let w: u32 = 4;
    let h: u32 = 2;
    let fps: u32 = 10;
    let frame_count: u32 = 3;
    let duration_ms: u32 = 300;
    let frame_bytes = (w * h * 2) as usize;
    let audio_offset = (NVID_HEADER_BYTES + frame_bytes * (frame_count as usize)) as u32;
    let audio_bytes: [u8; 8] = [0x37, 0x5A, 0x1E, 0x4C, 0x29, 0x6B, 0x0D, 0x72];

    let mut blob = Vec::new();
    blob.extend_from_slice(b"NVID");
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&w.to_le_bytes());
    blob.extend_from_slice(&h.to_le_bytes());
    blob.extend_from_slice(&fps.to_le_bytes());
    blob.extend_from_slice(&frame_count.to_le_bytes());
    blob.extend_from_slice(&duration_ms.to_le_bytes());
    blob.extend_from_slice(&audio_offset.to_le_bytes());
    blob.extend_from_slice(&(audio_bytes.len() as u32).to_le_bytes());
    blob.extend_from_slice(&22_050u32.to_le_bytes());
    assert_eq!(blob.len(), NVID_HEADER_BYTES);

    // 3 distinct RGB565 frames (pure red, pure green, pure blue)
    for &p565 in &[0xF800u16, 0x07E0u16, 0x001Fu16] {
        for _ in 0..(w * h) {
            blob.extend_from_slice(&p565.to_le_bytes());
        }
    }
    blob.extend_from_slice(&audio_bytes);

    let hdr = NvidHeader::parse(&blob).expect("Valid NVID v1 container must parse");
    assert_eq!(hdr.width, 4);
    assert_eq!(hdr.height, 2);
    assert_eq!(hdr.fps, 10);
    assert_eq!(hdr.frame_count, 3);
    assert_eq!(hdr.frame_index_for_ms(0), 0);
    assert_eq!(hdr.frame_index_for_ms(120), 1);
    assert_eq!(hdr.frame_index_for_ms(250), 2);
    assert_eq!(hdr.frame_index_for_ms(350), 0); // wraps cleanly

    let f1 = hdr.frame_rgb565(&blob, 1).expect("Frame 1 slice");
    assert_eq!(f1.len(), frame_bytes);
    assert_eq!(u16::from_le_bytes([f1[0], f1[1]]), 0x07E0);

    let adpcm = hdr.audio_adpcm(&blob);
    assert_eq!(adpcm, &audio_bytes);

    // Corrupt magic must be rejected cleanly
    let mut bad = blob.clone();
    bad[0] = b'X';
    assert!(NvidHeader::parse(&bad).is_none());

    // Stream external IMA-ADPCM soundtrack -> 44.1 kHz Stereo S16_LE PCM
    let mut synth = IntegerMusicSynth::new();
    let mut pcm = [0i16; 64];
    synth.reset_for_external_adpcm(adpcm, hdr.audio_sample_rate, 0);
    synth.fill_pcm_stereo_from_external_adpcm(adpcm, hdr.audio_sample_rate, true, &mut pcm);
    assert!(
        pcm.iter().any(|&s| s != 0),
        "External NVID IMA-ADPCM decoder must output non-zero stereo PCM audio!"
    );
}

#[test]
fn rgb565_rounded_blitter_and_media_ram_layout_are_safe() {
    // 1. Orange Pi 5 Media RAM (`0x4900_0000..0x4B00_0000`) MUST NOT overlap FHD VRAM + App Snapshots!
    let vram_end = ramfb::FHD_VRAM_BASE
        + ramfb::FHD_VRAM_SIZE_BYTES
        + ramfb::FHD_PAGE_CACHE_SIZE_BYTES
        + ramfb::FHD_SWITCHER_CACHE_SIZE_BYTES
        + ramfb::FHD_SPAN_META_SIZE_BYTES
        + ramfb::FHD_APP_SNAPSHOT_SIZE_BYTES;
    assert!(
        NVID_MEDIA_RAM_BASE >= vram_end,
        "Media RAM ({:#x}) must stay strictly above FHD VRAM end ({:#x})!",
        NVID_MEDIA_RAM_BASE,
        vram_end
    );
    assert!(
        NVID_MEDIA_RAM_BASE + NVID_MEDIA_RAM_SIZE_BYTES <= 0x8000_0000,
        "Media RAM must remain inside the first 1 GiB mapped ARM64 RAM window!"
    );

    // 2. Test both Letterbox (Full-Screen Cinema) and Cover (Dynamic Island / Gallery) blitting!
    let mut buf = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        blit_rgb565_rounded(
            &mut c,
            0,
            128,
            360,
            364,
            0,
            video_assets::USER_VIDEO_THUMB_RGB565,
            video_assets::USER_VIDEO_THUMB_W,
            video_assets::USER_VIDEO_THUMB_H,
            true,
        );
        blit_rgb565_rounded(
            &mut c,
            82,
            44,
            196,
            128,
            20,
            video_assets::USER_VIDEO_THUMB_RGB565,
            video_assets::USER_VIDEO_THUMB_W,
            video_assets::USER_VIDEO_THUMB_H,
            false,
        );
    }
    assert!(buf.iter().any(|&p| p != 0));

    // 3. Render Photos Gallery, Full-Screen iOS Video Player, & Dynamic Island PiP with Clip #0 ("Douyin 2026")
    let mut photos = PhotosAppState::default_state();
    let quick = SystemQuickState::default_nominal();
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        render_photos_app(&mut c, &photos, 1, &quick);
    }
    photos.apply_action(PhotosAction::OpenVideo(0));
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        render_ios_video_player(&mut c, &photos.video);
    }
    let mut island_vid = VideoPlayerState::default_idle();
    island_vid.open_and_play(0);
    island_vid.island_controls_visible = true;
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        render_dynamic_island_video_pip(&mut c, &island_vid, &quick);
    }
    // Dynamic Island Video PiP card background must be pure OLED black (`rgb(6, 9, 16)`)!
    let bg_px = buf[80 * 360 + 68];
    assert_eq!(
        bg_px,
        nitrogen_kernel::drivers::framebuffer::Color::rgb(6, 9, 16).to_bgra_u32(),
        "Dynamic Island Video PiP background must be pitch-black OLED!"
    );
    // Play/Pause button background inside revealed controls must match Music Red-Orange (`MUSIC_ACCENT_RED_ORANGE`)!
    let play_btn_px = buf[92 * 360 + 180];
    assert_eq!(
        play_btn_px,
        nitrogen_kernel::ui::music::MUSIC_ACCENT_RED_ORANGE.to_bgra_u32(),
        "Video Play/Pause button must match Music Red-Orange accent!"
    );
}
