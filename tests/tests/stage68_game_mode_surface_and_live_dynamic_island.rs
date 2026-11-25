//! Stage-68 Verification & High-Load Stress Benchmark:
//! 1. **`NGameMode` Performance Boost Governor (`hal::game_mode`)**:
//!    Big-Core RK3588S `Cortex-A76` pinning (`0xF0`), aggressive `zRAM-Lite` background freeze stats,
//!    cross-PID anti-hijack, dynamic thermal scaling (`Nominal -> Warm -> Throttling -> Critical`),
//!    and automatic `purge_pid()` restoration!
//! 2. **Zero-Copy Double-Buffered `AuraSurfacePool` (`ui::surface_pool`)**:
//!    Direct back-buffer pixel writes, O(1) atomic front/back flip (`0 memcpy`), strict per-PID ACL,
//!    2× integer upscale blit onto `FramebufferCanvas`, and zero-scrub `purge_pid()` reclamation!
//! 3. **Live 3rd-Party Dynamic Island v2 (`ui::live_activity` + Home Screen)**:
//!    30 Hz anti-spam rate limiter, interactive action button queue (`dispatch_user_action` ->
//!    `poll_action_for_pid`), expanded interactive card rendering, and live Home Screen rendering!
//! 4. **Stage-68 High-Load Stress Test (`stage68_sdk_v2_high_load_stress_benchmark`)**:
//!    Real measured latency, throughput, p99 frame time, and 1,000-cycle leak/reclamation audit!

use aura_ui::AuraLiveActivity;
use n7_abi::{
    AuraColor, N7GameProfile, N7Syscall, N7ThermalState, N7_ERR_DENIED, N7_ERR_WOULD_BLOCK,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::hal::game_mode::{
    GameModeError, GameModeGovernor, RK3588S_BIG_CORE_MASK, RK3588S_LITTLE_CORE_MASK,
};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use nitrogen_kernel::ui::live_activity::{LiveActivityError, LiveActivityRegistry, LIVE_ACTIVITIES};
use nitrogen_kernel::ui::surface_pool::{AuraSurfacePool, SurfaceError, SURFACE_BACKING_W};
use nitrogen_kernel::ui::{render_home_status_bar_only, SystemQuickState};
use std::time::Instant;

#[test]
fn stage68_game_mode_big_core_pinning_thermal_scaling_and_anti_hijack() {
    let mut gov = GameModeGovernor::new();
    let game_pid = ProcessId(680);
    let rogue_pid = ProcessId(689);

    // 1. Game enters `MaxFps120` -> pins 4× Cortex-A76 (`0xF0`), migrates workers to A55 (`0x0F`)!
    let s = gov
        .request_profile(game_pid, N7GameProfile::MaxFps120, 5, 1920)
        .unwrap();
    assert_eq!(s.active_pid, Some(game_pid));
    assert_eq!(s.game_core_mask, RK3588S_BIG_CORE_MASK);
    assert_eq!(s.kernel_worker_mask, RK3588S_LITTLE_CORE_MASK);
    assert_eq!(s.target_fps, 120);
    assert_eq!(s.big_core_mhz, 2400);
    assert_eq!(s.gpu_mhz, 1000);
    assert_eq!(s.bg_frozen_count, 5);
    assert_eq!(s.zram_saved_kib, 1920);

    // 2. Rogue app cannot hijack or turn off the active game's Game Mode!
    assert_eq!(
        gov.request_profile(rogue_pid, N7GameProfile::Normal, 0, 0),
        Err(GameModeError::OwnedByAnotherGame)
    );

    // 3. Thermal safety loop smoothly scales FPS before overheating!
    let b_warm = gov.update_silicon_temp(80);
    assert_eq!(b_warm.state, N7ThermalState::Warm as u8);
    assert_eq!(b_warm.recommended_fps, 90);

    let b_throt = gov.update_silicon_temp(88);
    assert_eq!(b_throt.state, N7ThermalState::Throttling as u8);
    assert_eq!(b_throt.recommended_fps, 60);

    let b_crit = gov.update_silicon_temp(96);
    assert_eq!(b_crit.state, N7ThermalState::Critical as u8);
    assert_eq!(b_crit.recommended_fps, 30);

    // 4. Crash / purge_pid automatically restores balanced power & releases ownership!
    assert!(gov.purge_pid(game_pid));
    assert_eq!(gov.session().active_pid, None);
    assert_eq!(gov.session().profile, N7GameProfile::Normal);
}

#[test]
fn stage68_aura_surface_double_buffer_atomic_flip_acl_and_2x_blit() {
    let mut pool = AuraSurfacePool::new();
    let engine_pid = ProcessId(681);
    let intruder = ProcessId(682);

    let desc = pool.acquire(engine_pid, 96, 96).unwrap();
    assert_eq!(desc.width, 96);
    assert_eq!(desc.height, 96);
    assert_eq!(desc.format_bgra8888, 1);

    // Intruder cannot write or flip another app's surface!
    assert_eq!(
        pool.back_buffer_mut(intruder, desc.surface_id).err(),
        Some(SurfaceError::NotOwner)
    );
    assert_eq!(
        pool.present(intruder, desc.surface_id),
        Err(SurfaceError::NotOwner)
    );

    // Engine paints vivid cyan onto BACK buffer, then performs atomic `0 memcpy` swap!
    let cyan = Color::rgb(56, 189, 248).to_bgra_u32();
    {
        let back = pool.back_buffer_mut(engine_pid, desc.surface_id).unwrap();
        back.fill(cyan);
    }
    assert_eq!(pool.present(engine_pid, desc.surface_id), Ok(1));

    // Blit FRONT buffer with 2× integer upscale (`96×96 -> 192×192`) onto a 360×240 canvas!
    let mut fb = vec![0u32; 360 * 240];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 240, 360).unwrap();
        assert!(pool.blit_front_to_canvas(desc.surface_id, &mut canvas, 20, 16, 2));
    }
    assert_eq!(fb[16 * 360 + 20], cyan);
    assert_eq!(fb[(16 + 191) * 360 + (20 + 191)], cyan);

    // Purge zero-scrubs & frees the slot cleanly!
    assert_eq!(pool.purge_pid(engine_pid), 1);
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn stage68_live_dynamic_island_v2_rate_limit_action_callbacks_and_home_render() {
    let mut reg = LiveActivityRegistry::new();
    let chat_pid = ProcessId(685);
    let other_pid = ProcessId(686);

    let act = AuraLiveActivity::new(777, "Nitrogen Chat", "New message from Alex")
        .progress(50)
        .priority(2)
        .accent(AuraColor::rgb(56, 189, 248));

    // Initial publish at t = 1000 ms succeeds
    assert!(reg.publish_at_ms(chat_pid, *act.payload(), 1000).is_ok());
    // Spam update only 5 ms later (< 33 ms anti-spam limit) -> RATE LIMITED!
    assert_eq!(
        reg.publish_at_ms(chat_pid, *act.payload(), 1005),
        Err(LiveActivityError::RateLimited)
    );
    assert_eq!(reg.rate_limited_drops(), 1);
    // Update 40 ms later (>= 33 ms) -> ALLOWED!
    assert!(reg.publish_at_ms(chat_pid, *act.payload(), 1040).is_ok());

    // User taps Action Button #1 on the expanded Dynamic Island -> ONLY owner PID receives callback!
    let dispatched = reg.dispatch_user_action(1).unwrap();
    assert_eq!(dispatched.activity_id, 777);
    assert_eq!(dispatched.action_id, 1);
    assert_eq!(reg.poll_action_for_pid(other_pid), None);
    let recv = reg.poll_action_for_pid(chat_pid).unwrap();
    assert_eq!(recv.activity_id, 777);
    assert_eq!(recv.action_id, 1);
    assert_eq!(reg.poll_action_for_pid(chat_pid), None);

    // Render expanded interactive card + live Home status bar with global LIVE_ACTIVITIES!
    let mut fb_card = vec![0u32; 360 * 180];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_card, 360, 180, 360).unwrap();
        assert!(reg.render_expanded_live_activity_card(&mut c));
    }
    assert!(fb_card.iter().any(|&p| p != 0));

    {
        let mut g = LIVE_ACTIVITIES.lock();
        let _ = g.publish(chat_pid, *act.payload());
    }
    let mut fb_home = vec![0u32; 360 * 60];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_home, 360, 60, 360).unwrap();
        let quick = SystemQuickState::default_nominal();
        render_home_status_bar_only(&mut c, true, 120_000, &quick, 0, None);
    }
    assert!(fb_home.iter().any(|&p| p != 0));
    LIVE_ACTIVITIES.lock().purge_pid(chat_pid);
}

#[test]
fn stage68_el1_syscalls_cli_and_sdk_v2_high_load_stress_benchmark() {
    // 1. Verify raw EL0 syscalls & CLI commands (`game-mode`, `surface-demo`)
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(688);
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::GameModeRequest as u32, 3, 0, 0, 0),
        120
    );
    assert_eq!(
        rt.dispatch_raw_el0(ProcessId(999), N7Syscall::GameModeRequest as u32, 0, 0, 0, 0),
        N7_ERR_DENIED
    );
    let packed_thermal =
        rt.dispatch_raw_el0(pid, N7Syscall::ThermalBudgetQuery as u32, 0, 0, 0, 0);
    assert!(packed_thermal > 0);
    let sid = rt.dispatch_raw_el0(pid, N7Syscall::SurfaceAcquire as u32, 96, 96, 0, 0);
    assert!(sid > 0);
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::SurfacePresent as u32, sid as u64, 0, 0, 0),
        1
    );
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::LiveActivityActionPoll as u32, 0, 0, 0, 0),
        N7_ERR_WOULD_BLOCK
    );
    let _ = rt.purge_pid(pid);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("game-mode", &boot, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("surface-demo", &boot, 0), ShellAction::Continue);

    // 2. REAL HIGH-LOAD STRESS BENCHMARK (N7 Kit SDK v2 — Game Mode + AuraSurface + Dynamic Island!)
    let mut gov = GameModeGovernor::new();
    let t_gm = Instant::now();
    for i in 0..20_000u32 {
        let p = ProcessId(1000 + (i % 8));
        let _ = gov.request_profile(p, N7GameProfile::MaxFps120, 4, 1500);
        let _ = gov.update_silicon_temp(36 + ((i % 60) as u8));
        let _ = gov.purge_pid(p);
    }
    let gm_us = t_gm.elapsed().as_micros();

    // Stress-test AuraSurface: 120 full frames of 96x96 write + atomic flip + 2x upscale blit (192x192)!
    let mut pool = AuraSurfacePool::new();
    let sdesc = pool.acquire(pid, 96, 96).unwrap();
    let mut fb = vec![0u32; 360 * 640];
    let mut frame_times_us = [0u128; 120];
    let t_surf_total = Instant::now();
    for f in 0..120usize {
        let tf = Instant::now();
        {
            let back = pool.back_buffer_mut(pid, sdesc.surface_id).unwrap();
            let color = 0xFF00_0000 | (((f as u32 * 7) & 0xFF) << 16) | 0x0080_F0;
            for y in 0..SURFACE_BACKING_W {
                let row_off = y * SURFACE_BACKING_W;
                back[row_off..row_off + SURFACE_BACKING_W].fill(color);
            }
        }
        let _ = pool.present(pid, sdesc.surface_id).unwrap();
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        assert!(pool.blit_front_to_canvas(sdesc.surface_id, &mut canvas, 84, 180, 2));
        frame_times_us[f] = tf.elapsed().as_micros();
    }
    let surf_total_us = t_surf_total.elapsed().as_micros();
    frame_times_us.sort_unstable();
    let p99_us = frame_times_us[118];
    let _ = pool.purge_pid(pid);

    // Stress-test LiveActivity v2: 10,000 publish + anti-spam + action roundtrips + 1,000 leak-free purges!
    let mut reg = LiveActivityRegistry::new();
    let act = AuraLiveActivity::new(1, "Cogent Game", "Boss Raid • 120Hz").progress(80);
    let t_la = Instant::now();
    for i in 0..10_000u64 {
        let _ = reg.publish_at_ms(pid, *act.payload(), i * 40 + 100);
        let _ = reg.dispatch_user_action(1);
        let _ = reg.poll_action_for_pid(pid);
    }
    let la_us = t_la.elapsed().as_micros();
    assert_eq!(reg.purge_pid(pid), 1);

    for i in 0..1_000u32 {
        let tp = ProcessId(2000 + i);
        let _ = reg.publish(tp, *act.payload());
        let _ = gov.request_profile(tp, N7GameProfile::MaxFps120, 3, 900);
        let sd = pool.acquire(tp, 64, 64).unwrap();
        let _ = pool.present(tp, sd.surface_id);
        reg.purge_pid(tp);
        gov.purge_pid(tp);
        pool.purge_pid(tp);
    }
    assert_eq!(reg.active_count(), 0);
    assert_eq!(pool.active_count(), 0);
    assert_eq!(gov.session().active_pid, None);

    println!("=== STAGE-68 N7 KIT SDK v2 STRESS BENCHMARK ===");
    println!(
        "1. GameMode Enter+Thermal+Purge (20,000 cycles): {} us ({:.2} ns/cycle)",
        gm_us,
        (gm_us as f64 * 1000.0) / 20_000.0
    );
    println!(
        "2. AuraSurface 96x96->192x192 Flip+Blit (120 frames): {} us (avg {:.3} ms/frame | p99 {} us)",
        surf_total_us,
        (surf_total_us as f64) / 120_000.0,
        p99_us
    );
    println!(
        "3. LiveActivity Publish+Action Roundtrip (10,000 ops): {} us ({:.2} ns/op)",
        la_us,
        (la_us as f64 * 1000.0) / 10_000.0
    );
    println!("4. 1,000-Cycle Multi-PID Reclamation Audit: 0 leaks (active surfaces=0, activities=0, game_pid=None)");
}
