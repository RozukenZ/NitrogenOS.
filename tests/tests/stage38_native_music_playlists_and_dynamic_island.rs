//! Stage-38 Integration Tests:
//! 1. Universal Audio Container Parser (`MP3`, `MP4/M4A`, `WAV`, `FLAC`, `OGG/OPUS`) + Integer PCM Synth.
//! 2. Spotify-Style Playlist Manager (`create_playlist`, add/remove tracks, play playlist, repeat/shuffle, seek).
//! 3. Native Music App UI (`ActiveApp::Music` Gambar 1 NowPlaying & Gambar 2 `[ Playlist | Music ]` Sheet).
//! 4. Live Reactive Music Dynamic Island on Home Screen (Gambar 3: Play/Pause + Duration + 5 Beat Bars + Skip!).

use nitrogen_kernel::audio::{
    format_mm_ss, parse_audio_container, AudioFormat, IntegerMusicSynth, LibraryTab, MusicState,
    MusicViewMode, RepeatMode,
};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::ramfb::{FHD_HEIGHT, FHD_PIXELS, FHD_WIDTH};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::music::{hit_test_music, render_music_screen, MusicAction};
use nitrogen_kernel::ui::{
    hit_test_launcher_full, render_mobile_launcher_with_music, HomeAppsState, LauncherHitAction,
    SystemQuickState,
};

#[test]
fn universal_audio_parser_supports_mp3_mp4_wav_flac_ogg_and_m4a() {
    // 1. Real MP3 ID3v2 header
    let mp3_hdr = [b'I', b'D', b'3', 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xFF, 0xFB];
    let p_mp3 = parse_audio_container("Nitrogen_Zenith.mp3", &mp3_hdr).unwrap();
    assert_eq!(p_mp3.format, AudioFormat::Mp3);
    assert_eq!(p_mp3.format.badge(), "MP3");

    // 2. Real ISO BMFF MP4 `ftyp` header (`isom`)
    let mp4_hdr = [
        0, 0, 0, 20, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0, 0, 2, 0, b'm', b'p', b'4',
        b'1',
    ];
    let p_mp4 = parse_audio_container("BootUpSounds.mp4", &mp4_hdr).unwrap();
    assert_eq!(p_mp4.format, AudioFormat::Mp4);
    assert_eq!(p_mp4.format.badge(), "MP4");

    // 3. Real WAV RIFF header (44.1 kHz, 2ch, 16-bit, 176400 bytes = 1 sec)
    let mut wav = [0u8; 44];
    wav[0..4].copy_from_slice(b"RIFF");
    wav[8..12].copy_from_slice(b"WAVE");
    wav[12..16].copy_from_slice(b"fmt ");
    wav[16..20].copy_from_slice(&16u32.to_le_bytes());
    wav[22..24].copy_from_slice(&2u16.to_le_bytes());
    wav[24..28].copy_from_slice(&44_100u32.to_le_bytes());
    wav[34..36].copy_from_slice(&16u16.to_le_bytes());
    wav[36..40].copy_from_slice(b"data");
    wav[40..44].copy_from_slice(&(176_400u32 * 5).to_le_bytes());
    let p_wav = parse_audio_container("sample.wav", &wav).unwrap();
    assert_eq!(p_wav.format, AudioFormat::Wav);
    assert_eq!(p_wav.sample_rate_hz, 44_100);
    assert_eq!(p_wav.duration_sec, 5);

    // 4. Real FLAC `fLaC` magic + OGG `OggS` magic + extension fallback for `.m4a`
    let flac = [b'f', b'L', b'a', b'C', 0, 0, 0, 34, 0, 0, 0, 0];
    assert_eq!(parse_audio_container("hi_res.flac", &flac).unwrap().format, AudioFormat::Flac);
    let ogg = [b'O', b'g', b'g', b'S', 0, 2, 0, 0, 0, 0, 0, 0];
    assert_eq!(parse_audio_container("lofi.ogg", &ogg).unwrap().format, AudioFormat::Ogg);
    assert_eq!(parse_audio_container("track.m4a", &[]).unwrap().format, AudioFormat::M4a);

    // 5. Pure integer stereo PCM synthesizer produces non-silent waveform when playing & silence when paused!
    let state = MusicState::default_library();
    let mut synth = IntegerMusicSynth::new();
    let mut pcm = [0i16; 256];
    synth.fill_pcm_stereo(state.current(), true, &mut pcm);
    assert!(pcm.iter().any(|&s| s != 0), "Synth must output real PCM waveform when playing!");
    synth.fill_pcm_stereo(state.current(), false, &mut pcm);
    assert!(pcm.iter().all(|&s| s == 0), "Synth must output silence when paused!");
}

#[test]
fn spotify_style_playlists_and_track_import_work_cleanly() {
    let mut music = MusicState::default_library();
    let initial_tracks = music.track_count;
    assert!(initial_tracks >= 1, "Scanned real assets/audio/ must provide at least 1 track");
    let initial_playlists = music.playlist_count;
    assert_eq!(initial_playlists, 2);

    // Import an additional `.mp4` track into library
    let new_tid = music.import_track("NightDrive.mp4", "SynthWave", &[]).unwrap();
    assert_eq!(new_tid, initial_tracks);
    assert_eq!(music.tracks[usize::from(new_tid)].format, AudioFormat::Mp4);
    assert_eq!(music.tracks[usize::from(new_tid)].title_str(), "NightDrive");

    // Create custom Spotify-style playlist & add songs to it
    let pid = music.create_playlist("Workout Mix").unwrap();
    assert_eq!(pid, initial_playlists);
    assert_eq!(music.playlists[usize::from(pid)].name_str(), "Workout Mix");
    assert!(music.add_track_to_playlist(pid, 0));
    assert!(music.add_track_to_playlist(pid, new_tid));
    assert!(!music.add_track_to_playlist(pid, 0), "Duplicate track in same playlist must be ignored");
    assert_eq!(music.playlists[usize::from(pid)].track_count, 2);

    // Play playlist, advance time, check reactive rhythm bars & seek!
    music.play_track(0, Some(pid));
    assert!(music.playing);
    assert!(music.show_in_dynamic_island());
    let bars_t0 = music.spectrum_bars;
    assert!(music.advance_ms(320));
    assert_eq!(music.elapsed_ms, 320);
    assert!(music.spectrum_bars.iter().all(|&b| (16..=100).contains(&b)));
    assert_ne!(bars_t0, music.spectrum_bars, "Reactive rhythm bars must animate with elapsed time!");

    let expected_mid_sec = music.current().duration_sec / 2;
    music.seek_ratio_x1000(500);
    let mut tbuf = [0u8; 8];
    let mut exp_buf = [0u8; 8];
    assert_eq!(
        format_mm_ss(&mut tbuf, music.elapsed_ms / 1000),
        format_mm_ss(&mut exp_buf, expected_mid_sec)
    );

    // Skip next inside playlist moves to `new_tid`, then wraps back to 0!
    music.skip_next();
    assert_eq!(music.current_track, new_tid);
    music.skip_next();
    assert_eq!(music.current_track, 0);

    // Repeat mode cycles cleanly
    assert_eq!(music.repeat, RepeatMode::All);
    assert_eq!(music.repeat.next(), RepeatMode::One);
    assert_eq!(music.repeat.next().next(), RepeatMode::Off);

    // Remove track from playlist
    assert!(music.remove_track_from_playlist(pid, new_tid));
    assert_eq!(music.playlists[usize::from(pid)].track_count, 1);
}

#[test]
fn native_music_app_ui_and_home_reactive_dynamic_island_render_and_hit_test() {
    let quick = SystemQuickState::default_nominal();
    let mut music = MusicState::default_library();
    let mut fb = vec![0u32; FHD_PIXELS];

    // 1. Gambar 1 (`NowPlaying`): hit-testing all controls + rendering cleanly at FHD 1080x1920!
    assert_eq!(hit_test_music(&music, 55, 68), Some(MusicAction::ToggleLibraryView));
    assert_eq!(hit_test_music(&music, 244, 68), Some(MusicAction::ToggleAddToPlaylistPopup));
    assert_eq!(hit_test_music(&music, 308, 68), Some(MusicAction::ToggleOptionsPopup));
    assert_eq!(hit_test_music(&music, 48, 578), Some(MusicAction::PrevTrack));
    assert_eq!(hit_test_music(&music, 180, 578), Some(MusicAction::PlayPause));
    assert_eq!(hit_test_music(&music, 310, 578), Some(MusicAction::NextTrack));
    assert!(matches!(hit_test_music(&music, 185, 510), Some(MusicAction::SeekRatio(_))));

    {
        let mut c = FramebufferCanvas::from_slice(&mut fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_music_screen(&mut c, "12:06", true, &quick, &music);
    }
    let now_playing_px = fb[600 * FHD_WIDTH + 540];

    // 2. Gambar 2 (`Library` Pop-Up Sheet): switch tabs `[ Playlist | Music ]`, create playlist, & render!
    music.view = MusicViewMode::Library;
    assert_eq!(hit_test_music(&music, 90, 130), Some(MusicAction::SelectLibraryTab(LibraryTab::Playlist)));
    assert_eq!(hit_test_music(&music, 260, 130), Some(MusicAction::SelectLibraryTab(LibraryTab::Music)));
    assert_eq!(hit_test_music(&music, 140, 184), Some(MusicAction::StartCreatePlaylist));
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_music_screen(&mut c, "12:06", true, &quick, &music);
    }
    assert_ne!(fb[600 * FHD_WIDTH + 540], now_playing_px);

    // 3. Gambar 3 (Home Screen Expanded Reactive Dynamic Island when music runs in background!)
    let apps = HomeAppsState::default_groups();
    // Before playback: Dynamic Island is compact, top center tap locks screen as usual
    assert_eq!(hit_test_launcher_full(180, 20, false, &apps, &music), Some(LauncherHitAction::LockScreen));

    let mut fb_idle = vec![0u32; FHD_PIXELS];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_idle, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_mobile_launcher_with_music(
            &mut c,
            true,
            8192,
            0,
            &quick,
            &UiMotionFrame::settled_home(),
            &apps,
            0,
            Some(&music),
        );
    }

    // Start background music -> Dynamic Island expands with Play/Pause, Duration + 5 Beat Bars, & Skip!
    music.toggle_play_pause();
    music.advance_ms(1250);
    assert_eq!(hit_test_launcher_full(86, 22, false, &apps, &music), Some(LauncherHitAction::MusicIslandPlayPause));
    assert_eq!(hit_test_launcher_full(180, 22, false, &apps, &music), Some(LauncherHitAction::MusicIslandOpenApp));
    assert_eq!(hit_test_launcher_full(274, 22, false, &apps, &music), Some(LauncherHitAction::MusicIslandSkipNext));

    let mut fb_island = vec![0u32; FHD_PIXELS];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_island, FHD_WIDTH, FHD_HEIGHT, FHD_WIDTH).unwrap();
        render_mobile_launcher_with_music(
            &mut c,
            true,
            8192,
            0,
            &quick,
            &UiMotionFrame::settled_home(),
            &apps,
            0,
            Some(&music),
        );
    }

    // Top Dynamic Island strip (`y = 8..36 dp`, `x = 70..290 dp`) must differ dramatically from idle Home!
    let mut island_diff = 0usize;
    for y in (24..108).step_by(4) {
        for x in (210..870).step_by(6) {
            if fb_idle[y * FHD_WIDTH + x] != fb_island[y * FHD_WIDTH + x] {
                island_diff += 1;
            }
        }
    }
    assert!(
        island_diff > 600,
        "Expanded Reactive Music Dynamic Island must render visibly at top of Home Screen (diff={})",
        island_diff
    );

    // Stage-39: Verify Pure Jet-Black Dynamic Island color & real IMA-ADPCM + Hi-Fi 808 Bass PCM streams!
    let island_bg = fb_island[(22 * 3) * FHD_WIDTH + (101 * 3)];
    let ir = (island_bg >> 16) & 0xFF;
    let ig = (island_bg >> 8) & 0xFF;
    let ib = island_bg & 0xFF;
    assert!(
        ir < 32 && ig < 32 && ib < 40,
        "Expanded Music Dynamic Island MUST be pure jet-black (got rgb({},{},{}))",
        ir,
        ig,
        ib
    );

    let mut streamer = IntegerMusicSynth::new();
    let mut pcm = [0i16; 1024];
    // Track 0 = Real decoded `Nitrogen_Zenith.mp3` IMA-ADPCM!
    streamer.fill_pcm_stereo_for_track(0, &music.tracks[0], true, &mut pcm);
    assert!(pcm.iter().any(|&s| s.abs() > 200), "Real Nitrogen_Zenith.mp3 ADPCM stream must output audio!");
    assert!(streamer.live_spectrum().iter().all(|&b| b >= 16));
    // Track 3 = Studio Hi-Fi 808 Deep Sub-Bass + Warm Rhodes Synth!
    streamer.fill_pcm_stereo_for_track(3, &music.tracks[3], true, &mut pcm);
    assert!(pcm.iter().any(|&s| s.abs() > 200), "Hi-Fi 808 Bass Synth must output rich audio!");
}
