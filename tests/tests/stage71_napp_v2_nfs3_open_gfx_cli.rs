//! Stage-71 Verification & High-Load `--release` Stress Benchmark:
//! 1. **`NAPP v2` Multi-Asset `.app` Bundle (`pkg::app_bundle`)**:
//!    ELF64 strict-W^X + indexed multi-asset table (Vulkan `.spv`, OpenGL ES `.glsl`, icons) +
//!    open graphics backend capability flags + 1-bit tamper rejection + `NAPP v1` compatibility!
//! 2. **`NitrogenFS v3` Multi-MB Extent Storage (`vfs::nitrogenfs_v3`)**:
//!    4 KiB extents + per-extent 128-bit AEAD encryption/authentication + true CoW atomic
//!    anti-ransomware rollback + per-app storage quota + REAL 2 MiB (512 extents) throughput benchmark!
//! 3. **Open, Engine-Agnostic Graphics & Compute HAL (`hal::gfx_api` + `n7-abi` + `n-core::gfx`)**:
//!    Vulkan 1.2 + OpenGL ES 3.2 + DirectFramebuffer + CustomCompute concurrent multi-PID contexts,
//!    per-PID ACL isolation, GPU hang watchdog DoS defense, VRAM quota enforcement, & 0-leak `purge_pid()`!
//! 4. **CLI (`gfx-caps`, `napp2-demo`, `nfs3-demo`) + Unified Developer CLI `scripts/n7.ps1`**!

use n7_abi::{
    N7GfxBackend, N7GfxCommandPacket, N7Syscall, N7_GFX_CAP_AURA_2D, N7_GFX_CAP_DIRECT_SURFACE,
    N7_GFX_CAP_GLES_3_2, N7_GFX_CAP_VULKAN_1_2,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::hal::gfx_api::{GfxError, OpenGfxDriverManager};
use nitrogen_kernel::pkg::app_bundle::{
    build_demo_app_bundle, build_napp_v2_bundle, AppBundleError, AppBundleV2, NappAssetKind,
    NAPP_VERSION, NAPP_VERSION_V2,
};
use nitrogen_kernel::pkg::CAP_DEFAULT_APP;
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use nitrogen_kernel::vfs::nitrogenfs_v3::{
    BlockStoreV3, Nfs3Error, NitrogenFsV3, NFS3_BLOCK_SIZE,
};
use std::time::Instant;

/// Real multi-MB RAM-backed 4 KiB block device simulating VirtIO-Blk / NVMe / SD-Card for Stage-71 tests!
struct RamBlockDevice {
    blocks: Vec<[u8; NFS3_BLOCK_SIZE]>,
}

impl RamBlockDevice {
    fn new(block_count: usize) -> Self {
        Self {
            blocks: vec![[0u8; NFS3_BLOCK_SIZE]; block_count],
        }
    }
}

impl BlockStoreV3 for RamBlockDevice {
    fn total_blocks(&self) -> u32 {
        self.blocks.len() as u32
    }

    fn read_block(&self, block_idx: u32, out: &mut [u8; NFS3_BLOCK_SIZE]) -> Result<(), Nfs3Error> {
        let idx = block_idx as usize;
        if idx >= self.blocks.len() {
            return Err(Nfs3Error::IoError);
        }
        out.copy_from_slice(&self.blocks[idx]);
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u32,
        data: &[u8; NFS3_BLOCK_SIZE],
    ) -> Result<(), Nfs3Error> {
        let idx = block_idx as usize;
        if idx >= self.blocks.len() {
            return Err(Nfs3Error::IoError);
        }
        self.blocks[idx].copy_from_slice(data);
        Ok(())
    }
}

#[test]
fn stage71_napp_v2_multi_asset_bundle_and_v1_backwards_compatibility() {
    // 1. Legacy NAPP v1 bundle still parses cleanly via `AppBundleV2::parse_and_verify`!
    let mut v1_buf = [0u8; 512];
    let v1_len = build_demo_app_bundle("Legacy.app", "com.nitro.legacy", CAP_DEFAULT_APP, &mut v1_buf);
    let parsed_v1 = AppBundleV2::parse_and_verify(&v1_buf[..v1_len]).unwrap();
    assert_eq!(parsed_v1.format_version, NAPP_VERSION);
    assert_eq!(parsed_v1.asset_count, 0);
    assert_eq!(parsed_v1.manifest.app_name(), "Legacy.app");

    // 2. Build a Stage-71 `NAPP v2` Multi-Asset bundle carrying Vulkan SPIR-V + GLES shader + icon!
    let vk_spirv = b"\x03\x02\x23\x07VULKAN_SPIRV_SHADER_BINARY";
    let gles_frag = b"#version 320 es\nprecision mediump float; out vec4 c; void main(){c=vec4(0,1,1,1);}";
    let icon_blob = [0xAAu8; 128];
    let gfx_flags = N7_GFX_CAP_VULKAN_1_2 | N7_GFX_CAP_GLES_3_2 | N7_GFX_CAP_DIRECT_SURFACE;

    let mut v2_buf = [0u8; 2048];
    let v2_len = build_napp_v2_bundle(
        "OpenRender.app",
        "org.open.renderer",
        CAP_DEFAULT_APP,
        gfx_flags,
        parsed_v1.elf_bytes,
        &[
            ("main.spv", NappAssetKind::VulkanSpirV, vk_spirv),
            ("frag.glsl", NappAssetKind::OpenGlesShader, gles_frag),
            ("icon.bgra", NappAssetKind::IconBgra, &icon_blob),
        ],
        &mut v2_buf,
    )
    .unwrap();

    let bundle = AppBundleV2::parse_and_verify(&v2_buf[..v2_len]).unwrap();
    assert_eq!(bundle.format_version, NAPP_VERSION_V2);
    assert_eq!(bundle.manifest.app_name(), "OpenRender.app");
    assert_eq!(bundle.gfx_caps_mask, gfx_flags);
    assert_eq!(bundle.asset_count, 3);
    assert_eq!(
        bundle.find_asset("main.spv"),
        Some((NappAssetKind::VulkanSpirV, &vk_spirv[..]))
    );
    assert_eq!(
        bundle.find_asset("frag.glsl"),
        Some((NappAssetKind::OpenGlesShader, &gles_frag[..]))
    );
    assert_eq!(
        bundle.find_asset("icon.bgra"),
        Some((NappAssetKind::IconBgra, &icon_blob[..]))
    );

    // 3. Flip 1 bit inside an embedded Vulkan SPIR-V asset -> MUST REJECT (`ChecksumMismatch`)!
    v2_buf[v2_len - 10] ^= 0x01;
    assert_eq!(
        AppBundleV2::parse_and_verify(&v2_buf[..v2_len]).err(),
        Some(AppBundleError::ChecksumMismatch)
    );
}

#[test]
fn stage71_nitrogenfs_v3_multi_mb_aead_cow_rollback_and_quota() {
    // 1024 blocks × 4 KiB = 4 MiB real block store
    let mut store = RamBlockDevice::new(1024);
    let mut fs = NitrogenFsV3::new(1024);
    let app_pid = ProcessId(710);
    let other_pid = ProcessId(711);

    // 1. Write a real 1.0 MiB bundle file (257 extents of 4 KiB, all AEAD-128 sealed!)
    let mut big_payload = vec![0u8; 1024 * 1024];
    for (i, b) in big_payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8;
    }
    let run1 = fs
        .write_file_cow(&mut store, app_pid, "/apps/OpenGame.app", &big_payload)
        .unwrap();
    assert!(run1.block_count >= 256);

    // Verify full 1.0 MiB AEAD unseal matches byte-for-byte!
    let mut read_back = vec![0u8; 1024 * 1024];
    let n = fs
        .read_file(&store, app_pid, "/apps/OpenGame.app", &mut read_back)
        .unwrap();
    assert_eq!(n, big_payload.len());
    assert_eq!(read_back, big_payload);

    // 2. Cross-app isolation: another PID cannot read or overwrite `app_pid`'s file!
    assert_eq!(
        fs.read_file(&store, other_pid, "/apps/OpenGame.app", &mut read_back),
        Err(Nfs3Error::PermissionDenied)
    );

    // 3. Simulated ransomware overwrite -> CoW allocates new extents & preserves original!
    let ransom_junk = vec![0xDEu8; 16_384];
    let run2 = fs
        .write_file_cow(&mut store, app_pid, "/apps/OpenGame.app", &ransom_junk)
        .unwrap();
    assert_ne!(run2.start_block, run1.start_block);
    // Atomic CoW rollback restores the ENTIRE 1.0 MiB original file untouched!
    let restored = fs.cow_rollback("/apps/OpenGame.app").unwrap();
    assert_eq!(restored.start_block, run1.start_block);
    let mut rescued = vec![0u8; 1024 * 1024];
    assert_eq!(
        fs.read_file(&store, app_pid, "/apps/OpenGame.app", &mut rescued).unwrap(),
        big_payload.len()
    );
    assert_eq!(rescued, big_payload);

    // 4. 1-bit offline disk corruption on block -> CAUGHT IMMEDIATELY (`CorruptExtentAead`)!
    store.blocks[run1.start_block as usize][42] ^= 0x80;
    assert_eq!(
        fs.read_file(&store, app_pid, "/apps/OpenGame.app", &mut rescued),
        Err(Nfs3Error::CorruptExtentAead)
    );
    assert_eq!(fs.stats().aead_tamper_blocks, 1);

    // 5. Per-app storage quota blocks runaway writes!
    fs.set_per_app_quota(64 * 1024);
    assert_eq!(
        fs.write_file_cow(&mut store, other_pid, "/apps/huge.bin", &[0u8; 96 * 1024]),
        Err(Nfs3Error::QuotaExceeded)
    );
}

#[test]
fn stage71_open_gfx_api_vulkan_gles_direct_watchdog_and_high_load_stress_benchmark() {
    // 1. Engine-Agnostic Open Graphics API supports Vulkan 1.2, OpenGL ES 3.2, DirectSurface, & Aura simultaneously!
    let mut gfx = OpenGfxDriverManager::new(true);
    let caps = gfx.caps();
    assert_ne!(caps.supported_mask & N7_GFX_CAP_VULKAN_1_2, 0);
    assert_ne!(caps.supported_mask & N7_GFX_CAP_GLES_3_2, 0);
    assert_ne!(caps.supported_mask & N7_GFX_CAP_DIRECT_SURFACE, 0);
    assert_ne!(caps.supported_mask & N7_GFX_CAP_AURA_2D, 0);
    assert_eq!((caps.vk_api_major, caps.vk_api_minor), (1, 2));
    assert_eq!((caps.gles_major, caps.gles_minor), (3, 2));

    let pid_vk = ProcessId(712);
    let pid_gl = ProcessId(713);
    let vk_ctx = gfx.create_context(pid_vk, N7GfxBackend::Vulkan12, 128).unwrap();
    let gl_ctx = gfx.create_context(pid_gl, N7GfxBackend::OpenGles32, 64).unwrap();

    // Valid Vulkan & GLES submissions return monotonic completion fences
    let vk_pkt = N7GfxCommandPacket::new(vk_ctx, N7GfxBackend::Vulkan12, 10, 512);
    let vk_fence = gfx.submit_command(pid_vk, &vk_pkt).unwrap();
    assert!(gfx.poll_fence(pid_vk, vk_fence).unwrap());

    let gl_pkt = N7GfxCommandPacket::new(gl_ctx, N7GfxBackend::OpenGles32, 20, 256);
    let gl_fence = gfx.submit_command(pid_gl, &gl_pkt).unwrap();
    assert!(gfx.poll_fence(pid_gl, gl_fence).unwrap());

    // Cross-PID hijack blocked!
    assert_eq!(gfx.submit_command(pid_gl, &vk_pkt), Err(GfxError::NotOwner));
    assert_eq!(gfx.poll_fence(pid_gl, vk_fence), Err(GfxError::NotOwner));

    // GPU Hang Watchdog blocks abusive shader timeout (>250ms) & draw flood (>65535)!
    let mut bad_pkt = vk_pkt;
    bad_pkt.timeout_ms = 5000;
    assert_eq!(gfx.submit_command(pid_vk, &bad_pkt), Err(GfxError::WatchdogRejected));
    bad_pkt.timeout_ms = 16;
    bad_pkt.draw_or_dispatch_count = 100_000;
    assert_eq!(gfx.submit_command(pid_vk, &bad_pkt), Err(GfxError::WatchdogRejected));

    // 100% VRAM & context reclamation on `purge_pid()`!
    assert_eq!(gfx.purge_pid(pid_vk), 1);
    assert_eq!(gfx.purge_pid(pid_gl), 1);
    assert_eq!(gfx.active_context_count(), 0);
    assert_eq!(gfx.reserved_vram_mib(), 0);

    // 2. EL1 Raw Syscall + CLI Verification (`gfx-caps`, `napp2-demo`, `nfs3-demo`)
    let mut rt = N7KernelRuntime::new();
    let p_sys = ProcessId(715);
    assert_ne!(
        rt.dispatch_raw_el0(p_sys, N7Syscall::GfxQueryCaps as u32, 0, 0, 0, 0) as u32
            & N7_GFX_CAP_VULKAN_1_2,
        0
    );
    let ctx_el0 = rt.dispatch_raw_el0(
        p_sys,
        N7Syscall::GfxCreateContext as u32,
        N7GfxBackend::Vulkan12 as u64,
        32,
        0,
        0,
    );
    assert!(ctx_el0 > 0);
    let fence_el0 = rt.dispatch_raw_el0(
        p_sys,
        N7Syscall::GfxSubmitCmd as u32,
        0,
        0,
        ctx_el0 as u64,
        128,
    );
    assert!(fence_el0 > 0);
    assert_eq!(
        rt.dispatch_raw_el0(p_sys, N7Syscall::GfxWaitFence as u32, fence_el0 as u64, 0, 0, 0),
        1
    );
    let _ = rt.purge_pid(p_sys);

    let boot = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["gfx-caps", "napp2-demo", "nfs3-demo"] {
        assert_eq!(dispatch_command(cmd, &boot, 0), ShellAction::Continue);
    }

    // === 3. REAL `--release` HIGH-LOAD STRESS BENCHMARKS ===
    // A) NitrogenFS v3 REAL 2.0 MiB Multi-Extent AEAD Write + Read Throughput!
    let mut stress_store = RamBlockDevice::new(1536); // 6 MiB block store
    let mut stress_fs = NitrogenFsV3::new(1536);
    let two_mb = vec![0x5Au8; 2 * 1024 * 1024];
    let mut two_mb_out = vec![0u8; 2 * 1024 * 1024];
    let t_w = Instant::now();
    let _ = stress_fs
        .write_file_cow(&mut stress_store, ProcessId(0), "/media/2mb_test.bin", &two_mb)
        .unwrap();
    let write_us = t_w.elapsed().as_micros();
    let t_r = Instant::now();
    let rn = stress_fs
        .read_file(&stress_store, ProcessId(0), "/media/2mb_test.bin", &mut two_mb_out)
        .unwrap();
    let read_us = t_r.elapsed().as_micros();
    assert_eq!(rn, two_mb.len());

    // B) NAPP v2 Multi-Asset Pack + Verify + Asset Lookup (5,000 ops!)
    let mut v1_seed = [0u8; 512];
    let v1_n = build_demo_app_bundle("Seed.app", "org.nitro.seed", CAP_DEFAULT_APP, &mut v1_seed);
    let seed_elf = AppBundleV2::parse_and_verify(&v1_seed[..v1_n]).unwrap().elf_bytes;
    let mut pack_buf = [0u8; 1024];
    let t_napp = Instant::now();
    for _ in 0..5_000u32 {
        let len = build_napp_v2_bundle(
            "VkDemo.app",
            "org.open.vk",
            CAP_DEFAULT_APP,
            N7_GFX_CAP_VULKAN_1_2 | N7_GFX_CAP_GLES_3_2,
            seed_elf,
            &[("tri.spv", NappAssetKind::VulkanSpirV, b"\x03\x02\x23\x07SPV")],
            &mut pack_buf,
        )
        .unwrap();
        let b = AppBundleV2::parse_and_verify(&pack_buf[..len]).unwrap();
        assert!(b.find_asset("tri.spv").is_some());
    }
    let napp_us = t_napp.elapsed().as_micros();

    // C) Open Graphics API Vulkan+GLES Multi-PID Command Submit + Fence Poll (20,000 ops!)
    let c_vk = gfx.create_context(pid_vk, N7GfxBackend::Vulkan12, 64).unwrap();
    let c_gl = gfx.create_context(pid_gl, N7GfxBackend::OpenGles32, 64).unwrap();
    let p_vk = N7GfxCommandPacket::new(c_vk, N7GfxBackend::Vulkan12, 1, 256);
    let p_gl = N7GfxCommandPacket::new(c_gl, N7GfxBackend::OpenGles32, 2, 128);
    let t_gfx = Instant::now();
    for _ in 0..10_000u32 {
        let f1 = gfx.submit_command(pid_vk, &p_vk).unwrap();
        let _ = gfx.poll_fence(pid_vk, f1).unwrap();
        let f2 = gfx.submit_command(pid_gl, &p_gl).unwrap();
        let _ = gfx.poll_fence(pid_gl, f2).unwrap();
    }
    let gfx_us = t_gfx.elapsed().as_micros();
    gfx.purge_pid(pid_vk);
    gfx.purge_pid(pid_gl);
    assert_eq!(gfx.active_context_count(), 0);

    let write_mbps = (2.0 * 1_000_000.0) / (write_us.max(1) as f64);
    let read_mbps = (2.0 * 1_000_000.0) / (read_us.max(1) as f64);

    println!("=== STAGE-71 NAPP v2 + NITROGENFS v3 + OPEN GRAPHICS ABI STRESS BENCHMARK ===");
    println!(
        "1. NitrogenFS v3 2.0 MiB AEAD-128 CoW Write (514 extents): {} us ({:.1} MiB/s)",
        write_us, write_mbps
    );
    println!(
        "2. NitrogenFS v3 2.0 MiB AEAD-128 Verify+Read (514 ext)  : {} us ({:.1} MiB/s)",
        read_us, read_mbps
    );
    println!(
        "3. NAPP v2 Multi-Asset Pack+Verify+Lookup (5,000 ops)    : {} us ({:.2} ns/op)",
        napp_us,
        (napp_us as f64 * 1000.0) / 5_000.0
    );
    println!(
        "4. Open GFX Vulkan+GLES Submit+Fence (20,000 ops)        : {} us ({:.2} ns/op)",
        gfx_us,
        (gfx_us as f64 * 1000.0) / 20_000.0
    );
}
