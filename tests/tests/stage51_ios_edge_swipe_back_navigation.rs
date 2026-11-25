//! Stage-51 Integration Tests: Pure iOS-Style Left-Edge Swipe-Back (`kiri -> kanan`)
//! Across ALL NitrogenOS Apps (Zero Back Buttons + Live Emerging Glass Edge Pill + Stay on App Root)!

use nitrogen_kernel::audio::MusicViewMode;
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::ui::photos::{PhotosAction, PhotosView};
use nitrogen_kernel::ui::settings::{SettingsCategory, SettingsSubPage};
use nitrogen_kernel::ui::{
    app_can_edge_swipe_back, apply_ios_edge_swipe_back, draw_ios_edge_back_pill, ActiveApp,
    AppSessionSnapshot, GestureEvent, GestureRecognizer, IosFolder,
};

#[test]
fn gesture_recognizer_detects_ios_edge_swipe_back_without_breaking_switcher_swipe_right() {
    let mut rec = GestureRecognizer::new();

    // 1. Inside an app (`allow_edge_back = true`): left-edge swipe right -> EdgeSwipeBack!
    rec.on_down(18, 280);
    rec.on_move(96, 286);
    assert_eq!(
        rec.on_up_for_screen(false, true),
        Some(GestureEvent::EdgeSwipeBack)
    );

    // 2. Starting from middle/right side (`x = 180`) -> regular SwipeRight, NOT EdgeSwipeBack!
    rec.on_down(180, 280);
    rec.on_move(270, 284);
    assert_eq!(
        rec.on_up_for_screen(false, true),
        Some(GestureEvent::SwipeRight)
    );

    // 3. Inside Switcher (`in_switcher = true, allow_edge_back = false`) -> regular SwipeRight!
    rec.on_down(20, 280);
    rec.on_move(110, 282);
    assert_eq!(
        rec.on_up_for_screen(true, false),
        Some(GestureEvent::SwipeRight)
    );
}

#[test]
fn pure_ios_edge_swipe_back_navigates_every_app_subpage_and_stays_on_app_root() {
    let mut snap = AppSessionSnapshot::new();

    // 1. Settings: Sub-page -> Root -> stays on Root (`None`)!
    snap.settings.page = SettingsSubPage::Category(SettingsCategory::DisplayAndBrightness);
    assert!(app_can_edge_swipe_back(ActiveApp::Settings, &snap));
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Settings, &mut snap),
        Some(ActiveApp::Settings)
    );
    assert_eq!(snap.settings.page, SettingsSubPage::Root);
    assert!(!app_can_edge_swipe_back(ActiveApp::Settings, &snap));
    assert_eq!(apply_ios_edge_swipe_back(ActiveApp::Settings, &mut snap), None);

    // Settings Search keyboard open -> closes keyboard cleanly!
    snap.settings.search_focused = true;
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Settings, &mut snap),
        Some(ActiveApp::Settings)
    );
    assert!(!snap.settings.search_focused);

    // 2. Photos: ExtendResult -> Editor -> Gallery -> stays on Gallery (`None`)!
    snap.photos.view = PhotosView::ExtendResult;
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Photos, &mut snap),
        Some(ActiveApp::Photos)
    );
    assert_eq!(snap.photos.view, PhotosView::Editor);
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Photos, &mut snap),
        Some(ActiveApp::Photos)
    );
    assert_eq!(snap.photos.view, PhotosView::Gallery);
    assert_eq!(apply_ios_edge_swipe_back(ActiveApp::Photos, &mut snap), None);

    // Photos VideoPlayer -> closes back to Gallery cleanly!
    snap.photos.apply_action(PhotosAction::OpenVideo(0));
    assert_eq!(snap.photos.view, PhotosView::VideoPlayer);
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Photos, &mut snap),
        Some(ActiveApp::Photos)
    );
    assert_eq!(snap.photos.view, PhotosView::Gallery);

    // 3. Music: Opened Playlist -> Library -> NowPlaying -> stays on NowPlaying (`None`)!
    snap.music.view = MusicViewMode::Library;
    snap.music.opened_playlist = Some(0);
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Music, &mut snap),
        Some(ActiveApp::Music)
    );
    assert_eq!(snap.music.opened_playlist, None);
    assert_eq!(snap.music.view, MusicViewMode::Library);
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Music, &mut snap),
        Some(ActiveApp::Music)
    );
    assert_eq!(snap.music.view, MusicViewMode::NowPlaying);
    assert_eq!(apply_ios_edge_swipe_back(ActiveApp::Music, &mut snap), None);

    // 4. Files: Documents -> BrowseRoot -> stays on BrowseRoot (`None`)!
    snap.files_folder = IosFolder::Documents;
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Files, &mut snap),
        Some(ActiveApp::Files)
    );
    assert_eq!(snap.files_folder, IosFolder::BrowseRoot);
    assert_eq!(apply_ios_edge_swipe_back(ActiveApp::Files, &mut snap), None);

    // 5. Camera: Controls Drawer -> Viewfinder -> stays on Viewfinder (`None`)!
    snap.camera.controls_drawer_open = true;
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::Camera, &mut snap),
        Some(ActiveApp::Camera)
    );
    assert!(!snap.camera.controls_drawer_open);
    assert_eq!(apply_ios_edge_swipe_back(ActiveApp::Camera, &mut snap), None);

    // 6. AboutDiagnostics -> returns to NotificationCenter!
    assert_eq!(
        apply_ios_edge_swipe_back(ActiveApp::AboutDiagnostics, &mut snap),
        Some(ActiveApp::NotificationCenter)
    );

    // 7. Live Liquid Glass Edge-Back Pill renders cleanly on left bezel
    let mut buf = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut buf, 360, 640, 360).unwrap();
        draw_ios_edge_back_pill(&mut c, 54, 320);
    }
    assert!(buf.iter().any(|&p| p != 0));
}
