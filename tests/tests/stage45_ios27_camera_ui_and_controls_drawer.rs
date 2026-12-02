//! Stage-45 Integration Tests:
//! Modern iOS 27 Beta OLED Camera UI (`ActiveApp::Camera`), Top Control Strip (`-0.3 EV`, `HEIF 48`),
//! 3x3 Viewfinder Grid, `.5 / 1x / 2 / 3` Zoom Pills, `[ VIDEO | PHOTO | PORTRAIT ]` Modes,
//! and the 12-Control Liquid Glass Drawer (`FLASH`, `DEPTH`, `LIVE`, `TIMER`, `EXPOSURE`, `STYLES`,
//! `FILTER`, `ASPECT`, `NIGHT MODE`, `GRID`, `LEVEL`, `FORMAT`)!

use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::ui::camera::{
    hit_test_camera, render_camera_app, CameraAction, CameraAppState, CameraAspect, CameraFormat,
    CameraMode, CAM_YELLOW,
};
use nitrogen_kernel::ui::{render_active_app, ActiveApp, AppSessionSnapshot};

#[test]
fn ios27_camera_main_viewfinder_and_12_control_drawer_render_cleanly_at_fhd() {
    let mut fb = vec![0u32; 360 * 640];
    let mut snap = AppSessionSnapshot::new();
    snap.camera_shots = 2;

    // 1. Main Camera View (Mockup 1): pure OLED black + gold-yellow active `1x` & `PHOTO`!
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_active_app(&mut canvas, ActiveApp::Camera, 85, true, 60_000, &snap);
    }
    assert!(fb.contains(&Color::rgb(0, 0, 0).to_bgra_u32()), "Camera must use pure OLED black canvas");
    assert!(fb.contains(&CAM_YELLOW.to_bgra_u32()), "Active zoom `1x` & `PHOTO` must glow iOS gold-yellow");
    assert!(fb.contains(&Color::TEXT_PRIMARY.to_bgra_u32()), "White shutter disc must render");

    // 2. Open 12-Control Liquid Glass Drawer (Mockup 2) and verify drawer sheet pixels appear!
    let main_non_black = fb.iter().filter(|&&p| (p & 0x00FF_FFFF) != 0).count();
    snap.camera.controls_drawer_open = true;
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_camera_app(&mut canvas, &snap.camera, snap.camera_shots, 100);
    }
    let drawer_non_black = fb.iter().filter(|&&p| (p & 0x00FF_FFFF) != 0).count();
    assert!(
        drawer_non_black > main_non_black + 15_000,
        "Opening the 12-control Liquid Glass drawer must render over the viewfinder"
    );
}

#[test]
fn ios27_camera_hit_tests_all_controls_zoom_modes_and_12_drawer_buttons() {
    let mut st = CameraAppState::default_state();
    assert_eq!(st.ev_label(), "-0.3");
    assert_eq!(st.format, CameraFormat::Heif48);
    assert_eq!(st.aspect, CameraAspect::Ratio4x3);
    assert!(st.grid_on);

    // Main screen hitboxes (Mockup 1)
    assert_eq!(hit_test_camera(&st, 180, 520), Some(CameraAction::ShutterCapture));
    assert_eq!(hit_test_camera(&st, 310, 515), Some(CameraAction::ToggleDrawer));
    assert_eq!(hit_test_camera(&st, 120, 450), Some(CameraAction::SelectZoom(0))); // .5
    assert_eq!(hit_test_camera(&st, 160, 450), Some(CameraAction::SelectZoom(1))); // 1x
    assert_eq!(hit_test_camera(&st, 200, 450), Some(CameraAction::SelectZoom(2))); // 2
    assert_eq!(hit_test_camera(&st, 240, 450), Some(CameraAction::SelectZoom(3))); // 3
    assert_eq!(hit_test_camera(&st, 110, 580), Some(CameraAction::SelectMode(CameraMode::Video)));
    assert_eq!(hit_test_camera(&st, 180, 580), Some(CameraAction::SelectMode(CameraMode::Photo)));
    assert_eq!(hit_test_camera(&st, 246, 580), Some(CameraAction::SelectMode(CameraMode::Portrait)));
    assert_eq!(hit_test_camera(&st, 42, 580), Some(CameraAction::ToggleGalleryPreview));
    assert_eq!(hit_test_camera(&st, 316, 580), Some(CameraAction::ToggleFrontCamera));
    assert_eq!(hit_test_camera(&st, 180, 240), Some(CameraAction::FocusAt(180, 240)));

    // 12-Control Liquid Glass Drawer hitboxes (Mockup 2)
    st.controls_drawer_open = true;
    assert_eq!(hit_test_camera(&st, 76, 252), Some(CameraAction::CycleFlash));
    assert_eq!(hit_test_camera(&st, 180, 252), Some(CameraAction::ToggleDepth));
    assert_eq!(hit_test_camera(&st, 284, 252), Some(CameraAction::ToggleLivePhoto));
    assert_eq!(hit_test_camera(&st, 76, 342), Some(CameraAction::CycleTimer));
    assert_eq!(hit_test_camera(&st, 180, 342), Some(CameraAction::CycleExposure));
    assert_eq!(hit_test_camera(&st, 284, 342), Some(CameraAction::ToggleStyles));
    assert_eq!(hit_test_camera(&st, 76, 432), Some(CameraAction::CycleFilter));
    assert_eq!(hit_test_camera(&st, 180, 432), Some(CameraAction::CycleAspect));
    assert_eq!(hit_test_camera(&st, 284, 432), Some(CameraAction::ToggleNightMode));
    assert_eq!(hit_test_camera(&st, 76, 522), Some(CameraAction::ToggleGrid));
    assert_eq!(hit_test_camera(&st, 180, 522), Some(CameraAction::ToggleLevel));
    assert_eq!(hit_test_camera(&st, 284, 522), Some(CameraAction::CycleFormat));
    // Tapping above drawer dismisses it
    assert_eq!(hit_test_camera(&st, 180, 140), Some(CameraAction::ToggleDrawer));
}
