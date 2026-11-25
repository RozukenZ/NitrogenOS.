//! Stage-52 Integration Tests: Double-Tap Expanded Full Music Dynamic Island
//! (Matches User Mockup: Album Art Thumbnail + Track Title + Artist + Live Beat Visualizer Pill +
//! Draggable Duration Scrubber Bar in OLED Black + Music Red-Orange Styling!)

use nitrogen_kernel::audio::MusicState;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::music::{
    music_island_scrub_ratio_for_x, render_expanded_music_dynamic_island, MUSIC_ACCENT_RED_ORANGE,
};
use nitrogen_kernel::ui::video::VideoPlayerState;
use nitrogen_kernel::ui::{
    hit_test_launcher_with_owner, render_mobile_launcher_with_media, DynamicIslandOwner,
    HomeAppsState, LauncherHitAction, SystemQuickState,
};

#[test]
fn expanded_music_dynamic_island_hitboxes_and_scrubber_match_mockup_layout() {
    let mut music = MusicState::default_library();
    music.play_track(0, None);
    let video = VideoPlayerState::default_idle();
    let apps = HomeAppsState::default_groups();

    // 1. Default compact mode (`island_expanded == false`): tapping center returns MusicIslandOpenApp (double-tap target!)
    assert!(!music.island_expanded);
    assert_eq!(
        hit_test_launcher_with_owner(
            180,
            22,
            false,
            &apps,
            &music,
            &video,
            DynamicIslandOwner::Music
        ),
        Some(LauncherHitAction::MusicIslandOpenApp)
    );

    // 2. Expanded mode (`island_expanded == true` after double-tap!):
    music.island_expanded = true;

    // Top-left Album Thumbnail -> opens Music App!
    assert_eq!(
        hit_test_launcher_with_owner(
            116,
            64,
            false,
            &apps,
            &music,
            &video,
            DynamicIslandOwner::Music
        ),
        Some(LauncherHitAction::MusicIslandExpandOpenApp)
    );

    // Top-right Animated Pill left/center -> Play/Pause; right -> Skip Next!
    assert_eq!(
        hit_test_launcher_with_owner(
            190,
            91,
            false,
            &apps,
            &music,
            &video,
            DynamicIslandOwner::Music
        ),
        Some(LauncherHitAction::MusicIslandPlayPause)
    );
    assert_eq!(
        hit_test_launcher_with_owner(
            277,
            91,
            false,
            &apps,
            &music,
            &video,
            DynamicIslandOwner::Music
        ),
        Some(LauncherHitAction::MusicIslandSkipNext)
    );

    // Bottom Full-Width Draggable Duration Pill (`y = 148`, `x = 180` = ~50%!)
    let scrub = hit_test_launcher_with_owner(
        180,
        148,
        false,
        &apps,
        &music,
        &video,
        DynamicIslandOwner::Music,
    );
    assert!(matches!(
        scrub,
        Some(LauncherHitAction::MusicIslandScrubRatioX1000(r)) if (450..=550).contains(&r)
    ));
    let r50 = music_island_scrub_ratio_for_x(180);
    assert!((450..=550).contains(&r50));

    // Tapping outside the expanded card collapses cleanly back to compact pill!
    assert_eq!(
        hit_test_launcher_with_owner(
            180,
            340,
            false,
            &apps,
            &music,
            &video,
            DynamicIslandOwner::Music
        ),
        Some(LauncherHitAction::MusicIslandCollapse)
    );
}

#[test]
fn expanded_music_dynamic_island_renders_oled_black_card_with_music_red_orange_controls() {
    let mut music = MusicState::default_library();
    music.play_track(0, None);
    let quick = SystemQuickState::default_nominal();
    let motion = UiMotionFrame::settled_home();
    let apps = HomeAppsState::default_groups();

    let mut compact_buf = vec![0u32; 360 * 640];
    let mut expanded_buf = vec![0u32; 360 * 640];

    music.island_expanded = false;
    {
        let mut c = FramebufferCanvas::from_slice(&mut compact_buf, 360, 640, 360).unwrap();
        render_mobile_launcher_with_media(
            &mut c,
            true,
            8192,
            0,
            &quick,
            &motion,
            &apps,
            0,
            Some(&music),
            None,
        );
    }

    music.island_expanded = true;
    {
        let mut c = FramebufferCanvas::from_slice(&mut expanded_buf, 360, 640, 360).unwrap();
        render_mobile_launcher_with_media(
            &mut c,
            true,
            8192,
            0,
            &quick,
            &motion,
            &apps,
            0,
            Some(&music),
            None,
        );
        render_expanded_music_dynamic_island(&mut c, &music);
    }

    assert_ne!(
        compact_buf, expanded_buf,
        "Double-tapping Music Dynamic Island must visually expand into the full info card!"
    );
    // Card background must be OLED Pitch-Black (`rgb(6, 9, 16)`)!
    assert_eq!(
        expanded_buf[120 * 360 + 64],
        Color::rgb(6, 9, 16).to_bgra_u32(),
        "Expanded Music Dynamic Island background must be pitch-black OLED!"
    );
    // Play/Pause button inside animated pill must use Music Red-Orange (`MUSIC_ACCENT_RED_ORANGE`)!
    assert_eq!(
        expanded_buf[80 * 360 + 190],
        MUSIC_ACCENT_RED_ORANGE.to_bgra_u32(),
        "Play/Pause button inside Expanded Music Dynamic Island must match Music Red-Orange!"
    );
}
