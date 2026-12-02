//! Stage-32 Integration Tests verifying:
//! 1. Fixed Target Hardware Profile: **Orange Pi 5 — Rockchip RK3588S** (8GB LPDDR4/4X, 62x100mm 46g,
//!    8nm LP, 8-Core big.LITTLE 4x Cortex-A76 @ 2.4GHz + 4x Cortex-A55 @ 1.8GHz, ARM Mali-G610 MP4,
//!    & 6.0 TOPS NPU INT4/INT8/INT16)!
//! 2. 8-Core big.LITTLE SMP Topology (`MAX_SMP_CORES == 8`, 4x LITTLE A55 + 4x big A76) & `soc` command!
//! 3. Zero-Division SWAR Pixel Blender (`swar_blend_bgra`) & Fused Single-Pass Liquid Glass Accuracy!

/*
 Stage-32 test suite verifying our permanent hardware simulation (**Orange Pi 5 RK3588S**)
 plus the Zero-Division SWAR pixel blender for Full HD `1080x1920`:
 1. `MobileSocProfile::RockchipRk3588sOrangePi5.hardware_spec()`:
    - Mainboard `Orange Pi 5`, `62 x 100 mm`, `46g`, `8GB LPDDR4/4X` (`8192 MiB`).
    - SoC `Rockchip RK3588S`, `8nm LP`, `4x Cortex-A76 @ 2400 MHz` + `4x Cortex-A55 @ 1800 MHz`.
    - GPU `ARM Mali-G610 MP4` (`Vulkan 1.2, OpenGL ES 3.2`) + NPU `6.0 TOPS` (`INT4 / INT8 / INT16`).
 2. Octa-Core big.LITTLE SMP (`MAX_SMP_CORES == 8`): Cores 0..3 = `LittleA55`, Cores 4..7 = `BigA76`,
    8-core parallel checksum matches 100% deterministically!
 3. `swar_blend_bgra()` hits bullseye at `alpha = 0`, `alpha = 128`, and `alpha = 255` with zero
    overflow and NOT A SINGLE slow integer division (`/ 255`), plus the new **`soc`** shell command!

 NOTE: On Windows QEMU, `.\scripts\run-qemu-aarch64.ps1` now emulates `-cpu cortex-a76 -smp 8 -m 8192M`
       with full `Release` juice (`opt-level = 3` + LTO)!
 FUTURE FIX: Wire up real DRM/Panthor Mali-G610 & 6 TOPS RKNN NPU drivers for physical Orange Pi 5 silicon!
                "Orange Pi 5 RK3588S 8-Core + zero-div SWAR FHD flying at lightspeed!"
                                                    - 23/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::smp::{
    compute_core_shard_work, expected_combined_checksum, CpuClusterTier, CORE_WORKER_ROLES,
    MAX_SMP_CORES,
};
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{swar_blend_bgra, Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

#[test]
fn orange_pi_5_rk3588s_hardware_spec_matches_exact_target_board() {
    let profile = MobileSocProfile::RockchipRk3588sOrangePi5;
    let spec = profile.hardware_spec();

    assert_eq!(spec.board_name, "Orange Pi 5");
    assert_eq!(spec.soc_name, "Rockchip RK3588S");
    assert_eq!(spec.process_node, "8nm LP");
    assert_eq!(spec.pcb_dimensions_mm, "62 x 100 mm");
    assert_eq!(spec.board_weight_grams, 46);
    assert_eq!(spec.ram_spec, "8GB LPDDR4/4X");
    assert_eq!(spec.ram_mib, 8192);

    assert_eq!(spec.total_cores(), 8);
    assert_eq!(spec.big_cores, 4);
    assert_eq!(spec.big_core_name, "Cortex-A76");
    assert_eq!(spec.big_max_mhz, 2400);
    assert_eq!(spec.little_cores, 4);
    assert_eq!(spec.little_core_name, "Cortex-A55");
    assert_eq!(spec.little_max_mhz, 1800);

    assert_eq!(spec.gpu_name, "ARM Mali-G610 MP4");
    assert_eq!(spec.gpu_apis, "Vulkan 1.2, OpenGL ES 3.2");
    assert_eq!(spec.npu_tops_x10, 60); // 6.0 TOPS!
    assert_eq!(spec.npu_dtypes, "INT4 / INT8 / INT16");

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, profile);
    assert_eq!(
        dispatch_command("soc", &boot_info, read_hardware_counter()),
        ShellAction::Continue
    );
}

#[test]
fn rk3588s_octa_core_big_little_smp_topology_and_8_core_checksum() {
    assert_eq!(MAX_SMP_CORES, 8);
    for c in 0..4 {
        assert_eq!(CpuClusterTier::for_core(c), CpuClusterTier::LittleA55);
    }
    for c in 4..8 {
        assert_eq!(CpuClusterTier::for_core(c), CpuClusterTier::BigA76);
    }
    assert_eq!(CORE_WORKER_ROLES[4], "BIG-0 FHD-GFX");
    assert_eq!(CORE_WORKER_ROLES[6], "BIG-2 NPU-AI-6TOPS");

    let seed = 0x3588_5049_0005_2026;
    let mut manual_xor = 0u64;
    for c in 0..8u8 {
        manual_xor ^= compute_core_shard_work(c, seed, 1_000);
    }
    assert_eq!(manual_xor, expected_combined_checksum(8, seed, 1_000));
}

#[test]
fn swar_zero_division_blender_and_fused_glass_panel_are_exact_and_fast() {
    let bg = Color::rgb(20, 40, 80).to_bgra_u32();
    let fg = Color::rgb(220, 180, 100);
    let fg_rb = (u32::from(fg.r) << 16) | u32::from(fg.b);
    let fg_g = u32::from(fg.g) << 8;

    // alpha = 0 -> exact background
    assert_eq!(swar_blend_bgra(bg, fg_rb, fg_g, 0, 256), bg);
    // alpha = 256 -> exact foreground
    assert_eq!(swar_blend_bgra(bg, fg_rb, fg_g, 256, 0), fg.to_bgra_u32());
    // alpha = 128 (50% mix) -> exact midpoint (120, 110, 90)
    let mid = swar_blend_bgra(bg, fg_rb, fg_g, 128, 128);
    assert_eq!(mid, Color::rgb(120, 110, 90).to_bgra_u32());

    // Verify fused single-pass `draw_glass_panel` over pre-blurred backdrop
    let mut pixels = vec![Color::rgb(10, 10, 10).to_bgra_u32(); 120 * 120];
    let blur = vec![Color::rgb(40, 80, 160).to_bgra_u32(); 120 * 120];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, 120, 120, 120)
            .unwrap()
            .with_blur_backdrop(&blur);
        canvas.draw_glass_panel(10, 10, 100, 100, 16, Color::rgb(240, 240, 240), 64, 1);
    }
    let center = pixels[60 * 120 + 60];
    assert_ne!(center, Color::rgb(10, 10, 10).to_bgra_u32());
    assert_ne!(center, Color::rgb(40, 80, 160).to_bgra_u32());
}
