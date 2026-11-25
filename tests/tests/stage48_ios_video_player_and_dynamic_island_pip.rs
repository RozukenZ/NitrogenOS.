//! Stage-48 Integration Tests: iOS-Style Video Player, Background Dynamic Island Video PiP
//! (Draggable Duration Scrubber + Tap-to-Reveal `-5s / Play-Pause / +5s`), & Photos Gallery Start Page!

use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::ui::photos::{
    hit_test_photos, render_photos_app, PhotosAction, PhotosAppState, PhotosView,
};
use nitrogen_kernel::ui::video::{
    hit_test_dynamic_island_video_pip, hit_test_ios_video_player, island_scrub_ratio_for_x,
    render_dynamic_island_video_pip, render_ios_video_player, VideoIslandAction,
    VideoPlayerAction, VideoPlayerState,
};
use nitrogen_kernel::ui::{
    hit_test_launcher_with_media, render_mobile_launcher_with_media, HomeAppsState,
    LauncherHitAction, SystemQuickState,
};
use nitrogen_kernel::ui::motion::UiMotionFrame;

#[test]
fn photos_opens_on_gallery_collection_and_launches_ios_video_player_on_video_tap() {
    let mut photos = PhotosAppState::default_state();
    // 1. Photos MUST start on the Photos & Videos Collection Grid (NOT directly on 1 photo!)
    assert_eq!(photos.view, PhotosView::Gallery);

    // 2. Tapping a Video card in the Videos section opens the Full-Screen iOS Video Player!
    assert_eq!(hit_test_photos(&photos, 68, 420), Some(PhotosAction::OpenVideo(0)));
    photos.apply_action(PhotosAction::OpenVideo(0));
    assert_eq!(photos.view, PhotosView::VideoPlayer);
    assert!(photos.video.session_active);
    assert!(photos.video.playing);
    assert_eq!(photos.video.current_clip().title, "Douyin 2026");

    // 3. Full-Screen iOS Video Player controls: +5s, -5s, Play/Pause, Scrubber, & PiP Minimize!
    assert_eq!(
        hit_test_ios_video_player(&photos.video, 266, 320),
        Some(VideoPlayerAction::SeekDeltaSec(5))
    );
    photos.apply_action(PhotosAction::VideoAction(VideoPlayerAction::SeekDeltaSec(5)));
    assert_eq!(photos.video.elapsed_ms, 5_000);

    assert_eq!(
        hit_test_ios_video_player(&photos.video, 92, 320),
        Some(VideoPlayerAction::SeekDeltaSec(-5))
    );
    photos.apply_action(PhotosAction::VideoAction(VideoPlayerAction::SeekDeltaSec(-5)));
    assert_eq!(photos.video.elapsed_ms, 0);

    assert_eq!(
        hit_test_ios_video_player(&photos.video, 180, 320),
        Some(VideoPlayerAction::PlayPause)
    );
    photos.apply_action(PhotosAction::VideoAction(VideoPlayerAction::PlayPause));
    assert!(!photos.video.playing);

    // Render Gallery & iOS Video Player cleanly at 360x640
    let mut buf = vec![0u32; 360 * 640];
    let quick = SystemQuickState::default_nominal();
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        render_ios_video_player(&mut c, &photos.video);
    }
    assert!(buf.iter().any(|&p| p != 0));
    photos.view = PhotosView::Gallery;
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        render_photos_app(&mut c, &photos, 2, &quick);
    }
    assert!(buf.iter().any(|&p| p != 0));
}

#[test]
fn background_dynamic_island_video_requires_tap_before_revealing_play_and_5s_controls() {
    let mut video = VideoPlayerState::default_idle();
    video.open_and_play(0); // 45s "Aurora Drift" playing in background!
    assert!(video.show_in_dynamic_island());
    assert!(!video.island_controls_visible, "Controls MUST be hidden until user taps the video!");

    let apps = HomeAppsState::default_groups();
    let music = nitrogen_kernel::audio::MusicState::default_library();

    // 1. BEFORE tapping video: tapping center `(180, 108)` or `+5s` spot `(236, 108)` MUST ONLY reveal controls!
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 180, 108),
        Some(VideoIslandAction::ToggleControls)
    );
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 236, 108),
        Some(VideoIslandAction::ToggleControls)
    );
    assert_eq!(
        hit_test_launcher_with_media(180, 108, false, &apps, &music, &video),
        Some(LauncherHitAction::VideoIsland(VideoIslandAction::ToggleControls))
    );

    // 2. Top duration bar ("Durasi video yang bisa digeser geser") is ALWAYS scrubbable!
    let scrub_hit = hit_test_dynamic_island_video_pip(&video, 180, 24);
    assert!(matches!(scrub_hit, Some(VideoIslandAction::ScrubRatioX1000(r)) if (450..=550).contains(&r)));
    video.seek_ratio_x1000(island_scrub_ratio_for_x(180));
    assert!((14_000..=18_500).contains(&video.elapsed_ms));

    // 3. AFTER tapping video -> `island_controls_visible = true` -> `-5s`, `Play/Pause`, `+5s`, Expand, & Close work!
    video.island_controls_visible = true;
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 124, 108),
        Some(VideoIslandAction::SeekDeltaSec(-5))
    );
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 180, 108),
        Some(VideoIslandAction::PlayPause)
    );
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 236, 108),
        Some(VideoIslandAction::SeekDeltaSec(5))
    );
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 258, 62),
        Some(VideoIslandAction::ExpandFullscreen)
    );
    assert_eq!(
        hit_test_dynamic_island_video_pip(&video, 102, 62),
        Some(VideoIslandAction::CloseBackgroundVideo)
    );

    // Verify +5s / -5s math
    let before = video.elapsed_ms;
    video.skip_seconds(5);
    assert_eq!(video.elapsed_ms, before + 5_000);
    video.skip_seconds(-5);
    assert_eq!(video.elapsed_ms, before);

    // Render Home Screen with Video Dynamic Island (clean vs tapped controls revealed!) -> must visually differ!
    let mut clean_buf = vec![0u32; 360 * 640];
    let mut ctrl_buf = vec![0u32; 360 * 640];
    let quick = SystemQuickState::default_nominal();
    let motion = UiMotionFrame::settled_home();

    video.island_controls_visible = false;
    {
        let mut c = FramebufferCanvas::from_slice(&mut clean_buf, 360, 640, 360).unwrap();
        render_mobile_launcher_with_media(&mut c, true, 8192, 0, &quick, &motion, &apps, 0, None, Some(&video));
    }
    video.island_controls_visible = true;
    {
        let mut c = FramebufferCanvas::from_slice(&mut ctrl_buf, 360, 640, 360).unwrap();
        render_mobile_launcher_with_media(&mut c, true, 8192, 0, &quick, &motion, &apps, 0, None, Some(&video));
        render_dynamic_island_video_pip(&mut c, &video, &quick);
    }
    assert_ne!(clean_buf, ctrl_buf, "Tapping Video Dynamic Island must reveal visual Play/+5s/-5s controls!");
}
