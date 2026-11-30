//! Stage-90 Verification & Honest `--release` Stress Benchmarks:
//! 1. **Home Screen Tab 2 + App Library Integration**:
//!    `ActiveApp::Store` & `ActiveApp::Chat` appear in `N7_TAB2_NATIVE_APPS` (8 native apps),
//!    match App Library searches (`"Store"`, `"Chat"`), & render Crystal Liquid Glass vector icons!
//! 2. **Interactive `Store.app` & `NitrogenChat.app` Touch Pipelines**:
//!    Verifies `hit_test_store_screen` (`[ Get ] -> Ed25519 Verified Install -> [ Open ]`),
//!    `hit_test_chat_screen` (channel switching `#general`/`#dev-kernel`/`#gaming` + `[ Send ]`),
//!    & full `render_active_app` rendering!
//! 3. **Home Screen Dynamic Island Quick Reply (`ACTIVE_CHAT_QUICK_REPLY`)**:
//!    Verifies `chat-ping` activates live Quick Reply island, renders on Home Screen, hit-tests `[ Reply ]`,
//!    & dispatches `store-ui`, `chat-ui`, `chat-ping`, and `hyp-demo` in `NitrogenSH`!

use core::hint::black_box;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::store_chat::{
    current_chat_quick_reply, dismiss_chat_quick_reply, hit_test_chat_screen,
    hit_test_quick_reply_island, hit_test_store_screen, render_chat_app_screen,
    render_chat_quick_reply_island, render_store_app_screen, show_chat_quick_reply,
    ChatAppUiState, ChatUiAction, QuickReplyIslandAction, StoreAppUiState, StoreUiAction,
};
use nitrogen_kernel::ui::vector_icons::draw_n7_native_vector_icon_i32;
use nitrogen_kernel::ui::{
    render_active_app, ActiveApp, AppSessionSnapshot, HomeAppsState, N7_TAB2_NATIVE_APPS,
};
use std::time::Instant;

#[test]
fn stage90_store_and_chat_wired_in_tab2_search_and_vector_icons() {
    assert_eq!(N7_TAB2_NATIVE_APPS.len(), 8);
    assert!(N7_TAB2_NATIVE_APPS.iter().any(|t| t.app == ActiveApp::Store));
    assert!(N7_TAB2_NATIVE_APPS.iter().any(|t| t.app == ActiveApp::Chat));
    assert_eq!(ActiveApp::Store.title(), "NITROGEN STORE");
    assert_eq!(ActiveApp::Chat.title(), "NITROGEN CHAT");
    assert_eq!(ActiveApp::Store.preview_slot(), Some(8));
    assert_eq!(ActiveApp::Chat.preview_slot(), Some(9));

    // App Library search finds BOTH `Store` & `Chat`!
    let mut home = HomeAppsState::default_groups();
    for ch in "store".bytes() {
        home.push_search_char(ch);
    }
    let (res_store, n_store) = home.search_results();
    assert!(n_store >= 1);
    assert_eq!(res_store[0].unwrap().label, "Store");

    home.clear_search();
    for ch in "chat".bytes() {
        home.push_search_char(ch);
    }
    let (res_chat, n_chat) = home.search_results();
    assert!(n_chat >= 1);
    assert_eq!(res_chat[0].unwrap().label, "Chat");

    // Crystal Liquid Glass Vector Icons render non-empty distinct pixels for BOTH Store & Chat!
    let mut fb_a = vec![0u32; 80 * 80];
    let mut fb_b = vec![0u32; 80 * 80];
    {
        let mut ca = FramebufferCanvas::from_slice(&mut fb_a, 80, 80, 80).unwrap();
        draw_n7_native_vector_icon_i32(&mut ca, 10, 10, ActiveApp::Store, false);
        let mut cb = FramebufferCanvas::from_slice(&mut fb_b, 80, 80, 80).unwrap();
        draw_n7_native_vector_icon_i32(&mut cb, 10, 10, ActiveApp::Chat, false);
    }
    assert!(fb_a.iter().any(|&p| p != 0));
    assert!(fb_b.iter().any(|&p| p != 0));
    assert_ne!(fb_a, fb_b);
}

#[test]
fn stage90_interactive_store_chat_hit_testing_and_dynamic_island_quick_reply() {
    // 1. Store.app hit-testing: Select card 1 vs Tap `[ Get ]` button on card 0!
    assert_eq!(hit_test_store_screen(120, 220, 360), Some(StoreUiAction::SelectApp(1)));
    assert_eq!(hit_test_store_screen(300, 145, 360), Some(StoreUiAction::InstallOrOpen(0)));

    let mut store = StoreAppUiState::new();
    assert!(!store.installed[0]);
    store.mark_installed(0);
    assert!(store.installed[0]);
    assert_eq!(store.verified_installs, 1);

    // 2. NitrogenChat.app hit-testing: Switch channel `#dev-kernel`, `#gaming`, & tap `[ Send ]`!
    assert_eq!(hit_test_chat_screen(160, 110, 360, 640), Some(ChatUiAction::SelectChannel(1)));
    assert_eq!(hit_test_chat_screen(280, 110, 360, 640), Some(ChatUiAction::SelectChannel(2)));
    assert_eq!(hit_test_chat_screen(310, 595, 360, 640), Some(ChatUiAction::SendQuickMessage));

    let mut chat = ChatAppUiState::default_demo();
    let before = chat.message_count;
    chat.active_channel = 1;
    assert_eq!(chat.channel_name(), "#dev-kernel");
    chat.send_quick_message();
    assert_eq!(chat.message_count, before + 1);

    // 3. Home Screen Dynamic Island Quick Reply banner lifecycle + hit-testing!
    show_chat_quick_reply(0, "RozukenZ", "EL2 SPTM + Store/Chat LIVE!");
    let qr = current_chat_quick_reply();
    assert!(qr.active);
    assert_eq!(qr.sender_str(), "RozukenZ");
    assert_eq!(hit_test_quick_reply_island(120, 40, 360), Some(QuickReplyIslandAction::OpenChat));
    assert_eq!(hit_test_quick_reply_island(290, 40, 360), Some(QuickReplyIslandAction::ReplyNow));

    // Render BOTH apps + Quick Reply island through full `render_active_app`!
    let mut fb = vec![0u32; 360 * 640];
    let mut snap = AppSessionSnapshot::new();
    snap.store_ui = store;
    snap.chat_ui = chat;
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_active_app(&mut canvas, ActiveApp::Store, 96, true, 12_000, &snap);
    }
    let store_px = fb
        .iter()
        .filter(|&&p| p != Color::rgb(10, 14, 24).to_bgra_u32())
        .count();
    assert!(store_px > 10_000);

    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_active_app(&mut canvas, ActiveApp::Chat, 96, true, 12_000, &snap);
        render_chat_quick_reply_island(&mut canvas, qr.sender_str(), qr.preview_str());
    }
    let chat_px = fb
        .iter()
        .filter(|&&p| p != Color::rgb(12, 14, 24).to_bgra_u32())
        .count();
    assert!(chat_px > 10_000);

    dismiss_chat_quick_reply();
    assert!(!current_chat_quick_reply().active);
}

#[test]
fn stage90_nitrogensh_store_chat_ping_and_hyp_demo_commands() {
    let info = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("store-ui", &info, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("chat-ui", &info, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("chat-ping", &info, 0), ShellAction::Continue);
    assert!(current_chat_quick_reply().active);
    dismiss_chat_quick_reply();
    assert_eq!(dispatch_command("hyp-demo", &info, 0), ShellAction::Continue);
}

#[test]
fn stage90_stress_benchmark_interactive_store_chat_and_quick_reply() {
    let t0 = Instant::now();
    let mut hits = 0u64;
    for i in 0..50_000u32 {
        let x = black_box(((i % 300) + 20) as u16);
        let y = black_box(((i % 500) + 100) as u16);
        if hit_test_store_screen(x, y, 360).is_some() {
            hits += 1;
        }
        if hit_test_chat_screen(x, y, 360, 640).is_some() {
            hits += 1;
        }
    }
    let hit_us = t0.elapsed().as_micros();
    assert!(black_box(hits) > 10_000);

    let mut fb = vec![0u32; 360 * 640];
    let mut store = StoreAppUiState::new();
    store.mark_installed(0);
    let chat = ChatAppUiState::default_demo();

    let t1 = Instant::now();
    for frame in 0..100u32 {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        if black_box(frame) % 2 == 0 {
            render_store_app_screen(&mut canvas, black_box(&store));
        } else {
            render_chat_app_screen(&mut canvas, black_box(&chat));
            render_chat_quick_reply_island(&mut canvas, "RozukenZ", "120Hz Live!");
        }
    }
    let render_us = t1.elapsed().as_micros();
    assert_ne!(black_box(fb[150 * 360 + 100]), 0);

    println!(
        "[STAGE90-BENCH] 50,000x Store+Chat Hit-Tests: {} us ({:.2} ns/pair) | 100x Full Store+Chat+QuickReply Frames: {} us ({:.2} ms/frame)",
        hit_us,
        (hit_us as f64 * 1000.0) / 50_000.0,
        render_us,
        (render_us as f64 / 1000.0) / 100.0
    );
}
