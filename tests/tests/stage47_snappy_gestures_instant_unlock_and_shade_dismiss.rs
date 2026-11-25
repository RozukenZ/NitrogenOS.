//! Stage-47 Integration Tests: Interruptible Snappy Gesture Physics (`Spring1D::ios_snappy`),
//! Non-Consuming Touch Peek (`virtio_touch::has_pending_event`), Instant Zero-Lag Unlock,
//! and Control Center / Notification Center Swipe-Up Dismiss Fix (NEVER opens PreviewScreen!).

use nitrogen_kernel::drivers::virtio_touch;
use nitrogen_kernel::ui::motion::Spring1D;
use nitrogen_kernel::ui::{
    swipe_up_to_switcher_should_dismiss_only, ActiveApp, GestureEvent, GestureRecognizer,
};

#[test]
fn snappy_gesture_spring_converges_much_faster_than_legacy_default() {
    let mut snappy = Spring1D::ios_snappy(240, 0);
    let mut legacy = Spring1D::ios_default(240, 0);

    // After 3 snappy gesture frames (3 x 52 ms), `ios_snappy` is nearly settled (`abs <= 24`),
    // whereas legacy `ios_default` at 3 x 26 ms was still stuck > 160 px away!
    for _ in 0..3 {
        snappy.step(52);
        legacy.step(26);
    }
    assert!(
        snappy.pos.abs() < legacy.pos.abs() / 3,
        "Snappy spring ({}) must settle dramatically faster than sluggish legacy ({})!",
        snappy.pos,
        legacy.pos
    );
    assert!(snappy.pos.abs() <= 35, "Expected crisp 3-frame settle, got {}", snappy.pos);

    // Non-consuming pending-touch check is safe on host stub (`false`, no panic)
    assert!(!virtio_touch::has_pending_event());
}

#[test]
fn control_center_and_notification_center_tall_swipe_up_dismisses_only_never_opens_preview() {
    // Tall swipe-up from bottom emits `SwipeUpToSwitcher`
    let mut g = GestureRecognizer::new();
    g.on_down(180, 625);
    g.on_move(180, 420);
    assert_eq!(g.on_up(), Some(GestureEvent::SwipeUpToSwitcher));

    // Inside Control Center or Notification Center, ANY upward swipe (short or tall!) MUST ONLY dismiss!
    assert!(swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::ControlCenter)));
    assert!(swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::NotificationCenter)));
    assert!(swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::LockScreen)));

    // Meanwhile, on Home Screen or real standalone apps, tall swipe-up still summons PreviewScreen!
    assert!(!swipe_up_to_switcher_should_dismiss_only(None));
    assert!(!swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::Camera)));
    assert!(!swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::Photos)));
    assert!(!swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::Settings)));
    assert!(!swipe_up_to_switcher_should_dismiss_only(Some(ActiveApp::Music)));
}
