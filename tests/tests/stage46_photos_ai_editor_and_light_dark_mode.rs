//! Stage-46 Integration Tests: Modern iOS 26/27 Photos + AI Generative Extend Editor
//! AND System-Wide Light & Dark Mode across Photos, Settings, Control Center & Home Screen!

use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::ramfb::MAX_PREVIEW_SLOTS;
use nitrogen_kernel::ui::photos::{
    hit_test_photos, render_photos_app, EditorTab, PhotoStylePreset, PhotosAction, PhotosAppState,
    PhotosView, PHOTOS_DARK_BG, PHOTOS_EXTEND_GOLD, PHOTOS_LIGHT_BG,
};
use nitrogen_kernel::ui::settings::{
    render_settings_screen, SETTINGS_BG_DARK, SETTINGS_BG_GRAY,
};
use nitrogen_kernel::ui::{
    hit_test_active_app, render_active_app, render_mobile_launcher_with_music, ActiveApp,
    AppSessionSnapshot, HomeAppsState, InAppAction, SystemQuickState,
};
use nitrogen_kernel::ui::motion::UiMotionFrame;

#[test]
fn photos_three_screen_extend_workflow_and_ai_tools_work_end_to_end() {
    let mut state = PhotosAppState::default_state();
    // 1. Stage-48: Starts cleanly on the Photos & Videos Collection Grid (`Gallery`), then tapping Photo #0 opens Editor!
    assert_eq!(state.view, PhotosView::Gallery);
    assert_eq!(hit_test_photos(&state, 60, 140), Some(PhotosAction::OpenPhoto(0)));
    state.apply_action(PhotosAction::OpenPhoto(0));
    assert_eq!(state.view, PhotosView::Editor);
    assert_eq!(state.active_tab, EditorTab::Tools);
    assert_eq!(state.photo_title(state.selected_photo), "Louvre Horse");
    assert_eq!(ActiveApp::Photos.preview_slot(), Some(6));
    assert!(MAX_PREVIEW_SLOTS >= 7);

    // 2. Tap `Clean Up` circular tool button -> toggles clean-up & records undo step
    assert_eq!(hit_test_photos(&state, 108, 494), Some(PhotosAction::ToggleCleanUp));
    state.apply_action(PhotosAction::ToggleCleanUp);
    assert!(state.cleaned_up);
    assert_eq!(state.undo_depth, 1);

    // 3. Tap `Extend` circular tool button -> opens Middle Reference Phone (`ExtendPreview`)!
    assert_eq!(hit_test_photos(&state, 180, 494), Some(PhotosAction::StartExtendPreview));
    state.apply_action(PhotosAction::StartExtendPreview);
    assert_eq!(state.view, PhotosView::ExtendPreview);

    // 4. Tap top-right Lock icon inside Extend Preview frame -> toggles aspect lock
    assert_eq!(hit_test_photos(&state, 318, 156), Some(PhotosAction::ToggleExtendLock));
    state.apply_action(PhotosAction::ToggleExtendLock);
    assert!(!state.extend_aspect_locked);

    // 5. Tap bottom Gold-Yellow `[ Extend ]` button -> opens Right Reference Phone (`ExtendResult`)!
    assert_eq!(hit_test_photos(&state, 180, 568), Some(PhotosAction::ConfirmExtend));
    state.apply_action(PhotosAction::ConfirmExtend);
    assert_eq!(state.view, PhotosView::ExtendResult);
    assert!(state.extended);

    // 6. Tap top-right Gold-Yellow `[ ✓ ]` circle -> accepts extended photo & returns to Editor!
    assert_eq!(hit_test_photos(&state, 324, 64), Some(PhotosAction::AcceptExtendResult));
    state.apply_action(PhotosAction::AcceptExtendResult);
    assert_eq!(state.view, PhotosView::Editor);
    assert!(state.extended);

    // 7. Tap `Styles` tab in bottom glass pill & select `AmberGold`
    assert_eq!(hit_test_photos(&state, 64, 580), Some(PhotosAction::SelectTab(EditorTab::Styles)));
    state.apply_action(PhotosAction::SelectTab(EditorTab::Styles));
    assert_eq!(state.active_tab, EditorTab::Styles);
    state.apply_action(PhotosAction::SelectStyle(1));
    assert_eq!(state.style, PhotoStylePreset::AmberGold);

    // 8. Tap `Done` -> opens Gallery grid, tap Photo #1 -> returns to Editor on Bubble Galaxy!
    assert_eq!(hit_test_photos(&state, 310, 22), Some(PhotosAction::DoneEdit));
    state.apply_action(PhotosAction::DoneEdit);
    assert_eq!(state.view, PhotosView::Gallery);
    assert_eq!(hit_test_photos(&state, 180, 150), Some(PhotosAction::OpenPhoto(1)));
    state.apply_action(PhotosAction::OpenPhoto(1));
    assert_eq!(state.view, PhotosView::Editor);
    assert_eq!(state.photo_title(state.selected_photo), "Bubble Galaxy");
}

#[test]
fn photos_renders_all_three_reference_screens_in_light_and_dark_mode() {
    let mut light_buf = vec![0u32; 360 * 640];
    let mut dark_buf = vec![0u32; 360 * 640];
    let light_quick = SystemQuickState::default_nominal();
    let mut dark_quick = SystemQuickState::default_nominal();
    dark_quick.dark_mode = true;

    for view in [
        PhotosView::Editor,
        PhotosView::ExtendPreview,
        PhotosView::ExtendResult,
        PhotosView::Gallery,
    ] {
        let mut st = PhotosAppState::default_state();
        st.view = view;
        {
            let mut c_light = FramebufferCanvas::from_slice(&mut light_buf, 360, 640, 360).unwrap();
            render_photos_app(&mut c_light, &st, 3, &light_quick);
        }
        {
            let mut c_dark = FramebufferCanvas::from_slice(&mut dark_buf, 360, 640, 360).unwrap();
            render_photos_app(&mut c_dark, &st, 3, &dark_quick);
        }
        assert!(
            light_buf.contains(&PHOTOS_LIGHT_BG.to_bgra_u32()),
            "Light Mode {:?} should use crisp white-alabaster background!",
            view
        );
        assert!(
            dark_buf.contains(&PHOTOS_DARK_BG.to_bgra_u32()),
            "Dark Mode {:?} should use deep OLED obsidian background!",
            view
        );
        assert_ne!(light_buf, dark_buf, "{:?} must visually differ between Light & Dark Mode!", view);
        if matches!(view, PhotosView::ExtendPreview | PhotosView::ExtendResult | PhotosView::Gallery) {
            assert!(
                light_buf.contains(&PHOTOS_EXTEND_GOLD.to_bgra_u32()),
                "{:?} should render the iconic Apple gold-yellow accent!",
                view
            );
        }
    }
}

#[test]
fn system_wide_light_and_dark_mode_switches_settings_control_center_and_home() {
    let mut light_px = vec![0u32; 360 * 640];
    let mut dark_px = vec![0u32; 360 * 640];

    let mut snap_light = AppSessionSnapshot::new();
    let mut snap_dark = AppSessionSnapshot::new();
    snap_dark.quick.dark_mode = true;
    snap_dark.settings.dark_mode_on = true;

    // 1. Settings switches cleanly between Light (`SETTINGS_BG_GRAY`) and Dark (`SETTINGS_BG_DARK`)!
    {
        let mut cl = FramebufferCanvas::from_slice(&mut light_px, 360, 640, 360).unwrap();
        render_settings_screen(&mut cl, "12:06", true, &snap_light.quick, &snap_light, &snap_light.settings);
    }
    {
        let mut cd = FramebufferCanvas::from_slice(&mut dark_px, 360, 640, 360).unwrap();
        render_settings_screen(&mut cd, "12:06", true, &snap_dark.quick, &snap_dark, &snap_dark.settings);
    }
    assert!(light_px.contains(&SETTINGS_BG_GRAY.to_bgra_u32()));
    assert!(dark_px.contains(&SETTINGS_BG_DARK.to_bgra_u32()));
    assert_ne!(light_px, dark_px);

    // 2. Control Center includes the new `ControlToggle(6)` Light/Dark Appearance switch & visually changes!
    assert_eq!(
        hit_test_active_app(ActiveApp::ControlCenter, 180, 520),
        Some(InAppAction::ControlToggle(6))
    );
    {
        let mut cl = FramebufferCanvas::from_slice(&mut light_px, 360, 640, 360).unwrap();
        render_active_app(&mut cl, ActiveApp::ControlCenter, 85, true, 0, &snap_light);
    }
    {
        let mut cd = FramebufferCanvas::from_slice(&mut dark_px, 360, 640, 360).unwrap();
        render_active_app(&mut cd, ActiveApp::ControlCenter, 85, true, 0, &snap_dark);
    }
    assert_ne!(light_px, dark_px, "Control Center must visually transform between Light & Dark Mode!");

    // 3. Home Screen Liquid Glass (Clock Widget, Page Pill & Dock) adapts to Light vs Dark Mode!
    let apps = HomeAppsState::default_groups();
    let motion = UiMotionFrame::settled_home();
    {
        let mut cl = FramebufferCanvas::from_slice(&mut light_px, 360, 640, 360).unwrap();
        render_mobile_launcher_with_music(&mut cl, true, 8192, 0, &snap_light.quick, &motion, &apps, 0, None);
    }
    {
        let mut cd = FramebufferCanvas::from_slice(&mut dark_px, 360, 640, 360).unwrap();
        render_mobile_launcher_with_music(&mut cd, true, 8192, 0, &snap_dark.quick, &motion, &apps, 0, None);
    }
    assert_ne!(light_px, dark_px, "Home Screen Liquid Glass must visually transform between Light & Dark Mode!");
    // Also verify `snap_light.quick.dark_mode` defaults to Light Mode (`false`)!
    assert!(!snap_light.quick.dark_mode);
    snap_light.photos.view = PhotosView::ExtendResult;
    assert_eq!(snap_light.photos.view, PhotosView::ExtendResult);
}
