//! Stage-67 Verification:
//! 1. **Real Assets & Music Folder Only Scanner**: Confirms `MusicState::default_library()` loads
//!    STRICTLY real user songs scanned from `assets/audio/` (ZERO fake dummy tracks!) and
//!    `scan_storage_music_folder()` imports real audio files from `/storage/emulated/0/Music` without duplicates!
//! 2. **Silky-Smooth 30 FPS Compact Dynamic Island Animation**: Confirms `update_rhythm_spectrum()`
//!    evolves smoothly across 33 ms steps (continuous sine-wave easing, bounded per-frame delta!)
//!    and `blend_real_spectrum()` blends hardware peaks smoothly without violent snapping!
//! 3. **Zero-Freeze Dynamic Island During Swipes & Gestures**: Confirms rendering Home Screen
//!    while dragging horizontally (`home_apps_offset_x = -120`) renders live-changing Dynamic Island
//!    pixels at `y = 6..38` across consecutive frames!

use nitrogen_kernel::audio::assets_audio::{packed_adpcm_for_track, SCANNED_ASSET_TRACKS};
use nitrogen_kernel::audio::MusicState;
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::{render_mobile_launcher_with_media, HomeAppsState, SystemQuickState};
use nitrogen_kernel::vfs::android_ios_storage::{HybridStorageVfs, StorageCaller};

#[test]
fn stage67_music_library_scans_strictly_real_user_assets_and_music_folder() {
    let mut music = MusicState::default_library();
    assert_eq!(usize::from(music.track_count), SCANNED_ASSET_TRACKS.len());
    assert!(music.track_count >= 3, "Expected all 3 user MP3s from assets/audio/");

    // Ensure NO fake hardcoded dummy songs or system SFX exist in the music library!
    for i in 0..usize::from(music.track_count) {
        let title = music.tracks[i].title_str();
        assert_ne!(title, "Midnight Aurora");
        assert_ne!(title, "Skyline Breeze");
        assert_ne!(title, "Starlight Echo");
        assert_ne!(title, "Boot Up Overture");
        assert_ne!(title, "Neon Pulse Key");
        // Every scanned asset track must have real decoded IMA-ADPCM bytes!
        let adpcm = packed_adpcm_for_track(i as u8).expect("Real packed ADPCM missing");
        assert!(!adpcm.data.is_empty());
    }

    // Scanning `/storage/emulated/0/Music` adds newly placed real audio files & deduplicates existing ones!
    let mut vfs = HybridStorageVfs::with_default_layout();
    let mp3_bytes = [b'I', b'D', b'3', 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xFF, 0xFB];
    vfs.write_user_file(
        StorageCaller::UserFilesUi,
        "/storage/emulated/0/Music/User_Custom_Beat.mp3",
        &mp3_bytes,
    )
    .unwrap();
    let before = music.track_count;
    let added = music.scan_storage_music_folder(&mut vfs);
    assert_eq!(added, 1);
    assert_eq!(music.track_count, before + 1);
    assert_eq!(
        music.tracks[usize::from(before)].title_str(),
        "User_Custom_Beat"
    );
    // Re-scanning must not duplicate already imported tracks!
    assert_eq!(music.scan_storage_music_folder(&mut vfs), 0);
}

#[test]
fn stage67_compact_dynamic_island_bars_animate_smoothly_and_never_freeze_during_swipe() {
    let mut music = MusicState::default_library();
    music.play_track(0, None);

    // 1. Verify smooth 33 ms frame-to-frame easing (no sudden 70-point snaps!)
    let mut prev = music.spectrum_bars;
    let mut total_motion = 0u32;
    for _ in 0..20 {
        assert!(music.advance_ms(33));
        let cur = music.spectrum_bars;
        for b in 0..5 {
            let diff = (i32::from(cur[b]) - i32::from(prev[b])).unsigned_abs();
            assert!(
                diff <= 32,
                "Compact Dynamic Island bar {} jumped too sharply ({} -> {}, diff={})",
                b,
                prev[b],
                cur[b],
                diff
            );
            total_motion += diff;
        }
        prev = cur;
    }
    assert!(total_motion > 40, "Visualizer bars must animate fluidly over time");

    // 2. Verify `blend_real_spectrum` eases gently instead of snapping to 100 in 1 step
    music.spectrum_bars = [20, 20, 20, 20, 20];
    music.blend_real_spectrum([100, 100, 100, 100, 100]);
    assert!(music.spectrum_bars[0] > 20 && music.spectrum_bars[0] < 80);

    // 3. Render TWO consecutive Home Screen frames WHILE SWIPING (`home_apps_offset_x = -120`)
    //    and confirm the compact Dynamic Island strip (`y = 6..38`) ACTUALLY ANIMATES during the swipe!
    let quick = SystemQuickState::default_nominal();
    let home = HomeAppsState::default_groups();
    let swipe_motion = UiMotionFrame {
        home_apps_offset_x: -120,
        ..UiMotionFrame::settled_home()
    };

    let mut fb1 = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb1, 360, 640, 360).unwrap();
        render_mobile_launcher_with_media(
            &mut c,
            true,
            8192,
            100_000,
            &quick,
            &swipe_motion,
            &home,
            0,
            Some(&music),
            None,
        );
    }

    // Advance music by 165 ms (5 smooth 33 ms frames) while STILL mid-swipe!
    for _ in 0..5 {
        music.advance_ms(33);
    }
    let mut fb2 = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb2, 360, 640, 360).unwrap();
        render_mobile_launcher_with_media(
            &mut c,
            true,
            8192,
            100_165,
            &quick,
            &swipe_motion,
            &home,
            0,
            Some(&music),
            None,
        );
    }

    // Compare pixels specifically inside the compact Music Dynamic Island equalizer area (`x=170..248, y=10..34`)!
    let mut changed_island_pixels = 0usize;
    for y in 10..34 {
        for x in 170..248 {
            if fb1[y * 360 + x] != fb2[y * 360 + x] {
                changed_island_pixels += 1;
            }
        }
    }
    assert!(
        changed_island_pixels > 0,
        "Compact Dynamic Island visualizer must animate live during horizontal Home swipe!"
    );
}
