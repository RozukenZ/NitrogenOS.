//! Stage-50 Integration Tests: Dynamic Island Single-Owner Arbitration by Most-Recent History
//! (Video vs Music NEVER collide visually, on touch, or on audio!) + Automatic Close of ALL
//! Dynamic Islands when entering ANY other application!

use nitrogen_kernel::audio::MusicState;
use nitrogen_kernel::ui::video::{VideoIslandAction, VideoPlayerState};
use nitrogen_kernel::ui::{
    hit_test_launcher_with_owner, resolve_dynamic_island_owner, ActiveApp, DynamicIslandOwner,
    HomeAppsState, LauncherHitAction,
};

#[test]
fn dynamic_island_picks_strictly_most_recent_media_app_in_history_with_zero_collision() {
    let mut music = MusicState::default_library();
    music.play_track(0, None);
    assert!(music.show_in_dynamic_island());

    let mut video = VideoPlayerState::default_idle();
    video.open_and_play(0);
    assert!(video.show_in_dynamic_island());

    let apps = HomeAppsState::default_groups();

    // 1. History = [Photos (newest), Music (older)] -> ONLY Video owns Dynamic Island!
    let recent_video_first = [Some(ActiveApp::Photos), Some(ActiveApp::Music), None, None];
    let owner_v = resolve_dynamic_island_owner(&recent_video_first, 2, &music, &video);
    assert_eq!(owner_v, DynamicIslandOwner::Video);

    // Tapping Video area (180, 108) hits ONLY VideoIsland, NEVER Music!
    assert_eq!(
        hit_test_launcher_with_owner(180, 108, false, &apps, &music, &video, owner_v),
        Some(LauncherHitAction::VideoIsland(VideoIslandAction::ToggleControls))
    );
    // Tapping top bar (80, 22) hits Video scrubber pill, NEVER MusicIslandPlayPause!
    assert!(matches!(
        hit_test_launcher_with_owner(80, 22, false, &apps, &music, &video, owner_v),
        Some(LauncherHitAction::VideoIsland(VideoIslandAction::ScrubRatioX1000(_)))
    ));

    // 2. History = [Music (newest), Photos (older)] -> ONLY Music owns Dynamic Island!
    let recent_music_first = [Some(ActiveApp::Music), Some(ActiveApp::Photos), None, None];
    let owner_m = resolve_dynamic_island_owner(&recent_music_first, 2, &music, &video);
    assert_eq!(owner_m, DynamicIslandOwner::Music);

    // Tapping top bar left button (80, 22) hits ONLY MusicIslandPlayPause, NEVER Video scrubber!
    assert_eq!(
        hit_test_launcher_with_owner(80, 22, false, &apps, &music, &video, owner_m),
        Some(LauncherHitAction::MusicIslandPlayPause)
    );
    // Tapping below status bar (180, 108) does NOT trigger invisible VideoIsland!
    assert!(!matches!(
        hit_test_launcher_with_owner(180, 108, false, &apps, &music, &video, owner_m),
        Some(LauncherHitAction::VideoIsland(_))
    ));

    // 3. Closing Video while [Photos, Music] -> falls back cleanly to Music (next in history)!
    video.stop_and_reset();
    let owner_fallback = resolve_dynamic_island_owner(&recent_video_first, 2, &music, &video);
    assert_eq!(owner_fallback, DynamicIslandOwner::Music);
}

#[test]
fn entering_any_other_app_automatically_closes_all_dynamic_islands() {
    let mut music = MusicState::default_library();
    music.play_track(0, None);
    let mut video = VideoPlayerState::default_idle();
    video.open_and_play(0);

    let apps = HomeAppsState::default_groups();

    /*
     LEGACY STAGE-50..90 RULE (COMMENTED OUT FOR HISTORY — DO NOT DELETE!):
     // assert_eq!(owner, DynamicIslandOwner::None, "Entering {:?} MUST automatically close ALL Dynamic Islands!", other_app);
     // WHY WE NUKED IT IN STAGE-91 (USER REQUEST):
     // Killing background Music or Video PiP just because you opened Settings was pure villain behavior!
     // Dynamic Island media MUST stay alive across any non-media app (Camera, Notes, Files, Settings,
     // Guard, Store, Chat, etc.) and only swap exclusively when you switch media (Video <-> Music)!
     */
    for &other_app in &[
        ActiveApp::Camera,
        ActiveApp::Notes,
        ActiveApp::Files,
        ActiveApp::Settings,
        ActiveApp::Guard,
    ] {
        let recent = [
            Some(other_app),
            Some(ActiveApp::Photos),
            Some(ActiveApp::Music),
            None,
        ];
        let owner = resolve_dynamic_island_owner(&recent, 3, &music, &video);
        assert_eq!(
            owner,
            DynamicIslandOwner::Video,
            "Entering non-media {:?} MUST keep most-recent active media (Video) alive in Dynamic Island!",
            other_app
        );
        // Video PiP remains interactive while Music does NOT collide!
        assert!(matches!(
            hit_test_launcher_with_owner(180, 108, false, &apps, &music, &video, owner),
            Some(LauncherHitAction::VideoIsland(_))
        ));
    }
}
