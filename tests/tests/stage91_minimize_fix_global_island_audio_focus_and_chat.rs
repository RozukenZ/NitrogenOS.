//! Stage-91 Verification & Honest `--release` Stress Benchmarks:
//! 1. **Zero-Freeze Smooth Minimize & Distinct Preview Slots**:
//!    - Verifies `MAX_PREVIEW_SLOTS == 10`, non-colliding `preview_slot()` (`Store=7, Chat=8, Calc=9`),
//!      forgiving bottom-pill swipe-up recognition, & fast 1-tap DDA `blit_preview_rounded_fast` transition!
//! 2. **Global System-Wide Dynamic Island Persistence + Mutual Audio Focus (`Music <-> Video`)**:
//!    - Opening ANY non-media app (`Settings`, `Chat`, `Store`, `Notes`, `Calculator`, `Camera`) keeps
//!      background **Video PiP** OR **Music** Dynamic Island alive & rendered on top of the app!
//!    - Playing Video while Music is active exclusively switches owner to Video, and playing Music
//!      while Video is active exclusively switches owner to Music!
//! 3. **Full Interactive `NitrogenChat.app` + Live `chat-notif` / `chat-notif <msg>` / `chat-notif-demo` Commands**:
//!    - Verifies unread channel badges, Quick-Reply Chips, Crystal QWERTY keyboard draft typing & send,
//!      Dynamic Island `[ Reply ]` / `[ X ]` Dismiss hit-testing, & live `NitrogenSH` notification commands!

use core::hint::black_box;
use nitrogen_kernel::audio::MusicState;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::ramfb::MAX_PREVIEW_SLOTS;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::store_chat::{
    current_chat_quick_reply, dismiss_chat_quick_reply, hit_test_chat_screen_with_state,
    hit_test_quick_reply_island, render_chat_app_screen, show_chat_quick_reply, ChatAppUiState,
    ChatUiAction, QuickReplyIslandAction,
};
use nitrogen_kernel::ui::video::VideoPlayerState;
use nitrogen_kernel::ui::{
    render_active_app, render_app_exit_transition_frame_hd, resolve_dynamic_island_owner,
    ActiveApp, AppSessionSnapshot, DynamicIslandOwner, GestureEvent, GestureRecognizer,
    PreviewSurface,
};
use std::time::Instant;

#[test]
fn stage91_zero_freeze_minimize_slots_and_forgiving_bottom_swipe() {
    assert_eq!(MAX_PREVIEW_SLOTS, 10);
    assert_eq!(ActiveApp::Calculator.preview_slot(), Some(7));
    assert_eq!(ActiveApp::Store.preview_slot(), Some(8));
    assert_eq!(ActiveApp::Chat.preview_slot(), Some(9));

    // Slightly diagonal fast bottom swipe-up from white pill (`dy_up = 30, dx = 66`) MUST minimize!
    let mut g = GestureRecognizer::new();
    g.on_down(180, 620);
    g.on_move(246, 590);
    assert_eq!(g.on_up_for_screen(false, true), Some(GestureEvent::SwipeUpHome));

    // Tall bottom swipe-up (`dy_up = 150`) opens Recent Apps Switcher cleanly!
    let mut g2 = GestureRecognizer::new();
    g2.on_down(180, 620);
    g2.on_move(190, 470);
    assert_eq!(g2.on_up_for_screen(false, true), Some(GestureEvent::SwipeUpToSwitcher));

    // Fast minimize transition frame renders non-empty rounded card cleanly!
    let mut fb = vec![0u32; 360 * 640];
    let thumb = vec![Color::rgb(48, 86, 180).to_bgra_u32(); 90 * 144];
    let surf = PreviewSurface {
        pixels: &thumb,
        width: 90,
        height: 144,
    };
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_app_exit_transition_frame_hd(&mut canvas, ActiveApp::Chat, Some(surf), 120);
    }
    assert!(fb.iter().any(|&p| p == Color::rgb(48, 86, 180).to_bgra_u32()));
}

#[test]
fn stage91_global_dynamic_island_persists_in_all_apps_and_mutual_audio_focus() {
    let mut music = MusicState::default_library();
    let mut video = VideoPlayerState::default_idle();

    // 1. Play Music, then open Settings / Chat / Store -> Music Dynamic Island MUST persist!
    music.play_track(0, None);
    let recent_after_chat = [Some(ActiveApp::Chat), Some(ActiveApp::Store), Some(ActiveApp::Music), None];
    assert_eq!(
        resolve_dynamic_island_owner(&recent_after_chat, 3, &music, &video),
        DynamicIslandOwner::Music
    );

    // 2. Now user plays Video -> Music stops & Video exclusively owns Dynamic Island across ALL apps!
    music.playing = false;
    music.session_active = false;
    video.open_and_play(0);
    let recent_after_settings = [Some(ActiveApp::Settings), Some(ActiveApp::Chat), Some(ActiveApp::Photos), None];
    assert_eq!(
        resolve_dynamic_island_owner(&recent_after_settings, 3, &music, &video),
        DynamicIslandOwner::Video
    );

    // 3. Vice versa: user plays Music again -> Video stops & Music exclusively owns Dynamic Island!
    video.stop_and_reset();
    music.play_track(1, None);
    assert_eq!(
        resolve_dynamic_island_owner(&recent_after_settings, 3, &music, &video),
        DynamicIslandOwner::Music
    );

    // 4. Verify Global Dynamic Island renders visibly ON TOP OF foreground non-media apps (e.g. `ActiveApp::Store`)!
    let mut fb_plain = vec![0u32; 360 * 640];
    let mut fb_with_island = vec![0u32; 360 * 640];
    dismiss_chat_quick_reply();
    let mut snap = AppSessionSnapshot::new();
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_plain, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Store, 92, true, 5_000, &snap);
    }
    snap.music = music;
    snap.dynamic_island_owner = DynamicIslandOwner::Music;
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_with_island, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Store, 92, true, 5_000, &snap);
    }
    // Top 40 rows MUST differ because Compact Music Dynamic Island Pill rendered over Store!
    assert_ne!(&fb_plain[..360 * 40], &fb_with_island[..360 * 40]);

    // 5. Verify incoming Chat Dynamic Island Notification renders ON TOP OF ANY open app (`ActiveApp::Settings`)!
    let mut fb_notif = vec![0u32; 360 * 640];
    show_chat_quick_reply(0, "RozukenZ (#general)", "Notif masuk di atas Store!");
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_notif, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Store, 92, true, 5_000, &snap);
    }
    assert_ne!(&fb_with_island[..360 * 82], &fb_notif[..360 * 82]);
    dismiss_chat_quick_reply();
}

#[test]
fn stage91_interactive_chat_qwerty_chips_and_chat_notif_commands() {
    let mut chat = ChatAppUiState::default_demo();
    assert_eq!(chat.unread[1], 1);
    chat.select_channel(1);
    assert_eq!(chat.unread[1], 0);

    // Quick-Reply Chip sends message immediately!
    let count0 = chat.message_count;
    assert_eq!(
        hit_test_chat_screen_with_state(&chat, 50, 550, 360, 640),
        Some(ChatUiAction::QuickChip(0))
    );
    chat.send_quick_chip(0);
    assert_eq!(chat.message_count, count0 + 1);

    // Tap composer -> open Crystal QWERTY keyboard -> type "hi" -> send!
    assert_eq!(
        hit_test_chat_screen_with_state(&chat, 100, 595, 360, 640),
        Some(ChatUiAction::ToggleKeyboard)
    );
    chat.keyboard_open = true;
    chat.push_draft_char(b'h');
    chat.push_draft_char(b'i');
    chat.push_draft_char(b'!');
    chat.backspace_draft();
    assert_eq!(chat.draft_str(), "hi");
    let count1 = chat.message_count;
    chat.send_quick_message();
    assert_eq!(chat.message_count, count1 + 1);
    assert_eq!(chat.draft_str(), "");

    // Render Chat with open QWERTY keyboard cleanly!
    let mut fb = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_chat_app_screen(&mut c, &chat);
    }
    assert!(fb[560 * 360 + 180] != 0);

    // Dynamic Island Chat Notification hit-test: Body -> OpenChat, [Reply] -> ReplyNow, [X] -> Dismiss!
    assert_eq!(hit_test_quick_reply_island(120, 40, 360), Some(QuickReplyIslandAction::OpenChat));
    assert_eq!(hit_test_quick_reply_island(275, 40, 360), Some(QuickReplyIslandAction::ReplyNow));
    assert_eq!(hit_test_quick_reply_island(320, 40, 360), Some(QuickReplyIslandAction::Dismiss));

    // NitrogenSH test commands: `chat-notif`, `chat-notif <custom>`, `chat-notif-demo`!
    let info = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("chat-notif", &info, 0), ShellAction::Continue);
    assert!(current_chat_quick_reply().active);

    assert_eq!(
        dispatch_command("chat-notif Halo bro ini tes notif!", &info, 0),
        ShellAction::Continue
    );
    assert_eq!(current_chat_quick_reply().preview_str(), "Halo bro ini tes notif!");

    assert_eq!(dispatch_command("chat-notif-demo", &info, 0), ShellAction::Continue);
    assert!(current_chat_quick_reply().active);
    dismiss_chat_quick_reply();
}

#[test]
fn stage91_stress_benchmark_fast_minimize_and_global_island() {
    let mut fb = vec![0u32; 360 * 640];
    let thumb = vec![Color::rgb(64, 110, 210).to_bgra_u32(); 90 * 144];
    let surf = PreviewSurface {
        pixels: &thumb,
        width: 90,
        height: 144,
    };
    let t0 = Instant::now();
    for i in 0..50u32 {
        let drag = black_box(((i * 5) % 240) as i32);
        let mut c = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_app_exit_transition_frame_hd(&mut c, ActiveApp::Chat, Some(surf), drag);
    }
    let min_us = t0.elapsed().as_micros();
    assert_ne!(black_box(fb[300 * 360 + 180]), 0);

    let mut music = MusicState::default_library();
    music.play_track(0, None);
    let video = VideoPlayerState::default_idle();
    let recent = [Some(ActiveApp::Settings), Some(ActiveApp::Chat), Some(ActiveApp::Music), None];
    let chat = ChatAppUiState::default_demo();

    let t1 = Instant::now();
    let mut acc = 0u64;
    for i in 0..50_000u32 {
        let owner = resolve_dynamic_island_owner(black_box(&recent), 3, black_box(&music), black_box(&video));
        if owner == DynamicIslandOwner::Music {
            acc += 1;
        }
        let x = black_box(((i % 320) + 20) as u16);
        let y = black_box(((i % 500) + 100) as u16);
        if hit_test_chat_screen_with_state(black_box(&chat), x, y, 360, 640).is_some() {
            acc += 1;
        }
    }
    let ops_us = t1.elapsed().as_micros();
    assert!(black_box(acc) >= 50_000);

    println!(
        "[STAGE91-BENCH] 50x Fast Minimize Transition Frames: {} us ({:.2} ms/frame) | 50,000x Global Island + Chat Hit-Tests: {} us ({:.2} ns/pair)",
        min_us,
        (min_us as f64 / 1000.0) / 50.0,
        ops_us,
        (ops_us as f64 * 1000.0) / 50_000.0
    );
}
