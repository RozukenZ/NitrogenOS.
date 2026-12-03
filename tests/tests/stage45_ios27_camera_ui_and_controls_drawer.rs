//! Stage-45 -> Stage-92 Camera Integration Tests:
//! Updated for NitrogenOS's signature **N-Cam Cryo-Glass & Tactile Rail** 4-screen Camera UI
//! (keeping Stage-45 assertions preserved in lore comments — zero code deletion!).

use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::ui::camera::{
    hit_test_camera, render_camera_app, CameraAction, CameraAppState, CameraAspect, CameraFormat,
    CameraMode, CAM_BG_CANVAS, CAM_NITROGEN_CYAN, CAM_TEXT_PRIMARY,
};
use nitrogen_kernel::ui::{render_active_app, ActiveApp, AppSessionSnapshot};

#[test]
fn ios27_camera_main_viewfinder_and_12_control_drawer_render_cleanly_at_fhd() {
    let mut fb = vec![0u32; 360 * 640];
    let mut snap = AppSessionSnapshot::new();
    snap.camera_shots = 2;

    /*
     LEGACY STAGE-45 ASSERTIONS (kept for lore — DO NOT DELETE!):
     // assert!(fb.contains(&Color::rgb(0, 0, 0).to_bgra_u32()));
     // assert!(fb.contains(&CAM_YELLOW.to_bgra_u32()));
     // WHY WE UPGRADED IN STAGE-92:
     // N-Cam ditched iOS gold-yellow for Cryo-Glass `#0B0F14` + Nitrogen Cyan `#38E8FF`!
     */
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_active_app(&mut canvas, ActiveApp::Camera, 85, true, 60_000, &snap);
    }
    assert!(fb.contains(&CAM_BG_CANVAS.to_bgra_u32()), "N-Cam must use Cryo-Glass #0B0F14 canvas");
    assert!(fb.contains(&CAM_NITROGEN_CYAN.to_bgra_u32()), "Active zoom & PHOTO pill must glow Nitrogen Cyan #38E8FF");
    assert!(fb.contains(&CAM_TEXT_PRIMARY.to_bgra_u32()), "Optic Ring Shutter bezel must render cleanly");

    // Open Screen 02 Quick Settings Swipe-Up Drawer (`4x2` tiles + STRIP EXIF + EV slider)
    let mut fb_drawer = vec![0u32; 360 * 640];
    snap.camera.set_drawer_open(true);
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb_drawer, 360, 640, 360).unwrap();
        render_camera_app(&mut canvas, &snap.camera, snap.camera_shots, 100);
    }
    assert_ne!(fb, fb_drawer, "Opening Screen 02 Quick Settings Drawer must visually transform the screen");
}

#[test]
fn ios27_camera_hit_tests_all_controls_zoom_modes_and_12_drawer_buttons() {
    let mut st = CameraAppState::default_state();
    assert_eq!(st.ev_label(), "0.0");
    assert_eq!(st.format, CameraFormat::RawHeif);
    assert_eq!(st.aspect, CameraAspect::Ratio4x3);
    assert!(st.grid_on);
    assert!(st.privacy_exif_strip);

    // Screen 01 hitboxes: Optic Shutter, Right-Edge Vertical Zoom Rail, 4 Modes, Gallery, Flip, Focus, Drawer Hint
    assert_eq!(hit_test_camera(&st, 180, 505), Some(CameraAction::ShutterCapture));
    assert_eq!(hit_test_camera(&st, 180, 602), Some(CameraAction::ToggleDrawer));
    assert_eq!(hit_test_camera(&st, 330, 180), Some(CameraAction::SelectZoom(0))); // 0.5x
    assert_eq!(hit_test_camera(&st, 330, 225), Some(CameraAction::SelectZoom(1))); // 1x
    assert_eq!(hit_test_camera(&st, 330, 270), Some(CameraAction::SelectZoom(2))); // 2x
    assert_eq!(hit_test_camera(&st, 330, 315), Some(CameraAction::SelectZoom(3))); // 5x
    assert_eq!(hit_test_camera(&st, 60, 570), Some(CameraAction::SelectMode(CameraMode::Photo)));
    assert_eq!(hit_test_camera(&st, 140, 570), Some(CameraAction::SelectMode(CameraMode::Video)));
    assert_eq!(hit_test_camera(&st, 210, 570), Some(CameraAction::SelectMode(CameraMode::Pro)));
    assert_eq!(hit_test_camera(&st, 290, 570), Some(CameraAction::SelectMode(CameraMode::NLens)));
    assert_eq!(hit_test_camera(&st, 50, 505), Some(CameraAction::ToggleGalleryPreview));
    assert_eq!(hit_test_camera(&st, 310, 505), Some(CameraAction::ToggleFrontCamera));
    assert_eq!(hit_test_camera(&st, 160, 240), Some(CameraAction::FocusAt(160, 240)));

    // Screen 02 Quick Settings Drawer (`TILE_GRID_4x2` + EV Slider + ALL SETTINGS)
    st.set_drawer_open(true);
    assert_eq!(hit_test_camera(&st, 56, 330), Some(CameraAction::CycleFlash));
    assert_eq!(hit_test_camera(&st, 140, 330), Some(CameraAction::CycleTimer));
    assert_eq!(hit_test_camera(&st, 224, 330), Some(CameraAction::CycleAspect));
    assert_eq!(hit_test_camera(&st, 308, 330), Some(CameraAction::CycleFormat));
    assert_eq!(hit_test_camera(&st, 56, 416), Some(CameraAction::ToggleHdr));
    assert_eq!(hit_test_camera(&st, 140, 416), Some(CameraAction::ToggleGrid));
    assert_eq!(hit_test_camera(&st, 224, 416), Some(CameraAction::TogglePrivacyExif));
    assert_eq!(hit_test_camera(&st, 308, 416), Some(CameraAction::ToggleAiAssist));
    assert_eq!(hit_test_camera(&st, 180, 570), Some(CameraAction::OpenAllSettings));
    // Tapping blurred viewfinder above drawer dismisses it cleanly
    assert_eq!(hit_test_camera(&st, 180, 140), Some(CameraAction::ToggleDrawer));
}
