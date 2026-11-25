//! Stage-72 Verification & High-Load `--release` Stress Benchmark:
//! 1. **Live EL0 `.app` Execution Host (`loader::el0_host`)**:
//!    Launches real LLVM AOT `Calculator.app` & `NitrogenSuite.app` (`NAPP v1`) AND multi-asset
//!    `NAPP v2` Vulkan/GLES `.app` bundles into isolated hardware `TTBR0_EL1` + ASID + Open WSI!
//! 2. **Open WSI Swapchain Bridge (`ui::wsi_bridge`)**:
//!    Synchronized `submit_and_present` (GPU command -> scoped fence -> atomic double-buffer flip
//!    -> `FramebufferCanvas` composite) + strict per-PID ACL isolation!
//! 3. **iOS Freeze/Resume (`0% CPU`) & Rogue EL0 GPU Watchdog Instant Halt + 0-Leak Reclamation**!
//! 4. **High-Load `--release` Stress Benchmark (`1,000` full lifecycle + `10,000` WSI frames + `500` rogue halts)**!

use n7_abi::{
    N7GfxBackend, N7GfxCommandPacket, N7Syscall, N7_GFX_CAP_DIRECT_SURFACE, N7_GFX_CAP_GLES_3_2,
    N7_GFX_CAP_VULKAN_1_2,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::loader::el0_host::{El0AppHost, El0AppState, El0HostError};
use nitrogen_kernel::pkg::app_bundle::{
    build_demo_app_bundle, build_napp_v2_bundle, AppBundleV2, NappAssetKind,
};
use nitrogen_kernel::pkg::CAP_DEFAULT_APP;
use nitrogen_kernel::security::policy::BinaryOrigin;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::wsi_bridge::WsiError;
use std::time::Instant;

fn make_napp_v2_sample(name: &str, bid: &str, gfx_mask: u32) -> Vec<u8> {
    let mut v1 = [0u8; 512];
    let v1_len = build_demo_app_bundle("Seed.app", "org.nitro.seed", CAP_DEFAULT_APP, &mut v1);
    let elf = AppBundleV2::parse_and_verify(&v1[..v1_len])
        .unwrap()
        .elf_bytes;
    let mut out = vec![0u8; 1024];
    let n = build_napp_v2_bundle(
        name,
        bid,
        CAP_DEFAULT_APP,
        gfx_mask,
        elf,
        &[
            ("main.spv", NappAssetKind::VulkanSpirV, b"\x03\x02\x23\x07SPIRV_BIN"),
            ("frag.glsl", NappAssetKind::OpenGlesShader, b"#version 320 es"),
        ],
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}

#[test]
fn stage72_live_el0_host_loads_real_calculator_and_suite_dot_app_and_v2_bundles() {
    let mut host = El0AppHost::new(true);

    // 1. Load REAL LLVM AOT `assets/apps/Calculator.app` & `NitrogenSuite.app` directly into EL0 ASID!
    let calc_bytes = std::fs::read("../assets/apps/Calculator.app")
        .expect("assets/apps/Calculator.app must exist");
    let suite_bytes = std::fs::read("../assets/apps/NitrogenSuite.app")
        .expect("assets/apps/NitrogenSuite.app must exist");

    let calc = host
        .launch_bundle(&calc_bytes, BinaryOrigin::Sideloaded, 16, true)
        .unwrap();
    assert_eq!(calc.app_name(), "Calculator.app");
    assert_eq!(calc.state, El0AppState::Running);
    assert!(calc.loaded.unwrap().asid >= 1);
    assert!(calc.swapchain.unwrap().surface_id.is_some());

    let suite = host
        .launch_bundle(&suite_bytes, BinaryOrigin::Sideloaded, 24, true)
        .unwrap();
    assert_eq!(suite.app_name(), "NitrogenSuite.app");
    assert_ne!(calc.loaded.unwrap().asid, suite.loaded.unwrap().asid);

    // 2. Load a Stage-71/72 `NAPP v2` Vulkan 1.2 Multi-Asset `.app` concurrently!
    let vk_bundle = make_napp_v2_sample(
        "VkWorld.app",
        "org.open.vkworld",
        N7_GFX_CAP_VULKAN_1_2 | N7_GFX_CAP_DIRECT_SURFACE,
    );
    let vk = host
        .launch_bundle(&vk_bundle, BinaryOrigin::Sideloaded, 64, false)
        .unwrap();
    assert_eq!(vk.format_version, 2);
    assert_eq!(vk.asset_count, 2);
    assert_eq!(vk.primary_backend, N7GfxBackend::Vulkan12);

    // Dispatch live EL0 syscall through hosted app
    assert!(host
        .dispatch_app_syscall(vk.pid, N7Syscall::AbiVersion as u32, 0, 0, 0, 0)
        .unwrap()
        > 0);

    // 3. Paint onto Calculator's double-buffered back buffer, submit Open WSI present, & composite to screen!
    let calc_sw = calc.swapchain.unwrap();
    let calc_sid = calc_sw.surface_id.unwrap();
    {
        let back = host.surfaces.back_buffer_mut(calc.pid, calc_sid).unwrap();
        back.fill(0xFF00_AAFF);
    }
    let calc_pkt = N7GfxCommandPacket::new(calc_sw.gfx_ctx_id, calc.primary_backend, 1, 32);
    let (fence, seq) = host.present_gfx_frame(calc.pid, &calc_pkt).unwrap();
    assert!(fence > 0 && seq == 1);

    let mut screen = vec![0u32; 360 * 360];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut screen, 360, 360, 360).unwrap();
        assert!(host
            .wsi
            .composite_window(&host.surfaces, calc_sw.window_id, &mut canvas, 40, 40, 2));
    }
    assert_eq!(screen[50 * 360 + 50], 0xFF00_AAFF);

    // 4. Cross-PID WSI hijack blocked cleanly!
    assert_eq!(
        host.wsi.submit_and_present(
            &mut host.gfx_mgr,
            &mut host.surfaces,
            suite.pid,
            calc_sw.window_id,
            &calc_pkt,
        ),
        Err(WsiError::NotOwner)
    );

    // 5. Freeze-on-Switch (`0% CPU`) pauses frame presentation until resumed!
    host.freeze_app(vk.pid).unwrap();
    let vk_pkt = N7GfxCommandPacket::new(vk.swapchain.unwrap().gfx_ctx_id, vk.primary_backend, 2, 128);
    assert_eq!(host.present_gfx_frame(vk.pid, &vk_pkt), Err(El0HostError::AppFrozen));
    host.resume_app(vk.pid).unwrap();
    assert!(host.present_gfx_frame(vk.pid, &vk_pkt).is_ok());

    // 6. Clean termination reclaims 100% of ASIDs, WSI windows, GPU VRAM, & Surfaces!
    assert!(host.terminate_and_reclaim(calc.pid));
    assert!(host.terminate_and_reclaim(suite.pid));
    assert!(host.terminate_and_reclaim(vk.pid));
    assert_eq!(host.active_instance_count(), 0);
    assert_eq!(host.wsi.active_window_count(), 0);
    assert_eq!(host.gfx_mgr.active_context_count(), 0);
    assert_eq!(host.gfx_mgr.reserved_vram_mib(), 0);
}

#[test]
fn stage72_rogue_el0_gpu_exploit_halt_cli_and_high_load_stress_benchmark() {
    let mut host = El0AppHost::new(true);
    let vk_bundle = make_napp_v2_sample(
        "VkStress.app",
        "org.open.vkstress",
        N7_GFX_CAP_VULKAN_1_2,
    );
    let gl_bundle = make_napp_v2_sample(
        "GlesStress.app",
        "org.open.glesstress",
        N7_GFX_CAP_GLES_3_2,
    );

    // 1. CLI verification (`el0-host-demo`, `wsi-demo`)
    let boot = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["el0-host-demo", "wsi-demo"] {
        assert_eq!(dispatch_command(cmd, &boot, 0), ShellAction::Continue);
    }

    // 2. REAL `--release` STRESS #1: 1,000 Full NAPP v2 Launch -> ASID -> WSI -> Present -> Reclaim Cycles!
    let t_life = Instant::now();
    for i in 0..1_000u32 {
        let blob = if (i & 1) == 0 { &vk_bundle } else { &gl_bundle };
        let inst = host
            .launch_bundle(blob, BinaryOrigin::Sideloaded, 32, true)
            .unwrap();
        let sw = inst.swapchain.unwrap();
        let pkt = N7GfxCommandPacket::new(sw.gfx_ctx_id, inst.primary_backend, 1, 64);
        let _ = host.present_gfx_frame(inst.pid, &pkt).unwrap();
        assert!(host.terminate_and_reclaim(inst.pid));
    }
    let life_us = t_life.elapsed().as_micros();
    assert_eq!(host.active_instance_count(), 0);
    assert_eq!(host.gfx_mgr.reserved_vram_mib(), 0);
    assert_eq!(host.wsi.active_window_count(), 0);

    // 3. REAL `--release` STRESS #2: 10,000 Concurrent Vulkan 1.2 + OpenGL ES 3.2 WSI Submit+Fence+Flip Frames!
    let inst_vk = host
        .launch_bundle(&vk_bundle, BinaryOrigin::Sideloaded, 64, true)
        .unwrap();
    let inst_gl = host
        .launch_bundle(&gl_bundle, BinaryOrigin::Sideloaded, 64, true)
        .unwrap();
    let pkt_vk = N7GfxCommandPacket::new(inst_vk.swapchain.unwrap().gfx_ctx_id, N7GfxBackend::Vulkan12, 1, 256);
    let pkt_gl = N7GfxCommandPacket::new(inst_gl.swapchain.unwrap().gfx_ctx_id, N7GfxBackend::OpenGles32, 2, 128);
    let t_wsi = Instant::now();
    for _ in 0..5_000u32 {
        let _ = host.present_gfx_frame(inst_vk.pid, &pkt_vk).unwrap();
        let _ = host.present_gfx_frame(inst_gl.pid, &pkt_gl).unwrap();
    }
    let wsi_us = t_wsi.elapsed().as_micros();
    assert!(host.terminate_and_reclaim(inst_vk.pid));
    assert!(host.terminate_and_reclaim(inst_gl.pid));

    // 4. REAL `--release` STRESS #3: 500 Rogue GPU Watchdog Hang-Exploit Attacks -> Instant Halt & 0-Leak Purge!
    let t_rogue = Instant::now();
    for _ in 0..500u32 {
        let rogue = host
            .launch_bundle(&vk_bundle, BinaryOrigin::UnknownUnsigned, 32, true)
            .unwrap();
        let mut evil = N7GfxCommandPacket::new(
            rogue.swapchain.unwrap().gfx_ctx_id,
            N7GfxBackend::Vulkan12,
            99,
            100_000, // Draw-call flood DoS!
        );
        evil.timeout_ms = 9999; // Infinite shader hang attempt!
        assert_eq!(host.present_gfx_frame(rogue.pid, &evil), Err(El0HostError::AppHalted));
    }
    let rogue_us = t_rogue.elapsed().as_micros();
    assert_eq!(host.total_guard_halts(), 500);
    assert_eq!(host.active_instance_count(), 0);
    assert_eq!(host.gfx_mgr.reserved_vram_mib(), 0);
    assert_eq!(host.wsi.active_window_count(), 0);

    println!("=== STAGE-72 LIVE EL0 .APP HOST + OPEN WSI SWAPCHAIN STRESS BENCHMARK ===");
    println!(
        "1. Full NAPP v2 Launch+ASID+WSI+Present+Reclaim (1,000) : {} us ({:.2} us/cycle, 0 leaks)",
        life_us,
        (life_us as f64) / 1_000.0
    );
    println!(
        "2. Concurrent Vulkan+GLES WSI Submit+Fence+Flip (10,000): {} us ({:.2} ns/frame)",
        wsi_us,
        (wsi_us as f64 * 1000.0) / 10_000.0
    );
    println!(
        "3. Rogue GPU Exploit Instant Halt + 100% Purge (500)    : {} us ({:.2} us/attack, 0 leaks)",
        rogue_us,
        (rogue_us as f64) / 500.0
    );
}
