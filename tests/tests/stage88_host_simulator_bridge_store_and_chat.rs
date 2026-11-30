//! Stage-88 (Fase C.3) Verification & Stress Benchmark:
//! - Interactive Desktop Host Simulator (`N7HostSimulator`) + `N7BridgeProtocol` (`push`/`pull`/`logcat`/`forward`/`profile`)
//! - Live Crystal Liquid Glass **`Store.app`** & **`NitrogenChat.app`** (+ **Dynamic Island Quick Reply**!)

use n_core::simulator::N7HostSimulator;
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::ui::store_chat::{
    render_chat_app_screen, render_chat_quick_reply_island, render_store_app_screen,
    ChatAppUiState, StoreAppUiState,
};
use std::time::Instant;

#[test]
fn stage88_host_simulator_n7_bridge_and_crystal_glass_store_chat_ui() {
    // 1. Desktop Host Simulator + `n7 bridge` (push, pull, logcat, port-forward, frame profiler)
    let mut sim = N7HostSimulator::new();
    assert!(sim.bridge_push("/storage/emulated/0/Download/test.napp", b"NAPP_V2_PAYLOAD"));
    assert_eq!(
        sim.bridge_pull("/storage/emulated/0/Download/test.napp"),
        Some(&b"NAPP_V2_PAYLOAD"[..])
    );
    sim.logcat_push("[INFO] NitrogenChat WS TLS1.3 connected (120Hz)");
    assert_eq!(sim.logcat_latest(), Some("[INFO] NitrogenChat WS TLS1.3 connected (120Hz)"));
    assert!(sim.bridge_port_forward(8080, 443));
    assert_eq!(sim.lookup_forwarded_port(8080), Some(443));
    sim.record_frame_profile(405, 1450, 24_576);
    assert_eq!(sim.profiler.frames_rendered, 1);
    assert_eq!(sim.profiler.heap_peak_bytes, 24_576);

    // 2. Render Live Crystal Liquid Glass `Store.app` (Ed25519 Verified Catalog)
    let (w, h) = (360usize, 640usize);
    let mut fb = vec![0u32; w * h];
    let mut store_ui = StoreAppUiState::new();
    store_ui.mark_installed(0); // NitrogenChat.app installed!
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, w, h, w).unwrap();
        render_store_app_screen(&mut canvas, &store_ui);
    }
    let non_black_store = fb.iter().filter(|&&px| (px & 0x00FF_FFFF) > 0x0018_1818).count();
    assert!(non_black_store > 20_000, "Store.app must render full Crystal Glass cards!");

    // 3. Render Live Crystal Liquid Glass `NitrogenChat.app` + Dynamic Island Quick Reply!
    let mut chat_ui = ChatAppUiState::default_demo();
    chat_ui.push_message("Hauzan", "Ready for Phase D Orange Pi 5!", true);
    fb.fill(0);
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, w, h, w).unwrap();
        render_chat_app_screen(&mut canvas, &chat_ui);
        render_chat_quick_reply_island(&mut canvas, "RozukenZ", "Deploy Stage 88 live!");
    }
    let non_black_chat = fb.iter().filter(|&&px| (px & 0x00FF_FFFF) > 0x0018_1818).count();
    assert!(non_black_chat > 15_000, "NitrogenChat.app + Quick Reply Island must render cleanly!");
}

#[test]
fn stage88_stress_benchmark_simulator_bridge_and_store_chat_render() {
    let mut sim = N7HostSimulator::new();
    let t0 = Instant::now();
    for i in 0..10_000u32 {
        assert!(sim.bridge_push("/tmp/bench.bin", std::hint::black_box(b"BENCH_PAYLOAD_88")));
        let got = sim.bridge_pull("/tmp/bench.bin").unwrap();
        std::hint::black_box(got);
        sim.record_frame_profile(256, 800, 16_384 + (i as usize & 4095));
    }
    let sim_us = t0.elapsed().as_micros();

    let (w, h) = (360usize, 640usize);
    let mut fb = vec![0u32; w * h];
    let store_ui = StoreAppUiState::new();
    let chat_ui = ChatAppUiState::default_demo();
    let t1 = Instant::now();
    for _ in 0..200 {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, w, h, w).unwrap();
        render_store_app_screen(&mut canvas, &store_ui);
        render_chat_app_screen(&mut canvas, &chat_ui);
        render_chat_quick_reply_island(&mut canvas, "RozukenZ", "Ping!");
    }
    let ui_us = t1.elapsed().as_micros();

    println!(
        "[STAGE-88 STRESS] 10,000x HostSim Bridge Push+Pull+Profile: {} us ({:.2} ns/op) | 200x Store+Chat+Island Frames: {} us ({:.2} us/frame-pair)",
        sim_us,
        (sim_us as f64 * 1000.0) / 10_000.0,
        ui_us,
        ui_us as f64 / 200.0
    );
}
