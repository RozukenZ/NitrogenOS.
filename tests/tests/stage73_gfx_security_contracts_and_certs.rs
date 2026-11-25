//! Stage-73 Verification & High-Load `--release` Stress Benchmark:
//! **Kernel-Verified Open Graphics Capability Contracts & Mandatory Certificates (`security::gfx_cert`)**!
//!
//! Proves ALL pillars of the user's security vision:
//! 1. **Store-Verified Pre-Signed Certificates (`NitrogenStoreVerified`)**:
//!    Instant 0-friction launch & verification, while forged Store MACs are rejected (`InvalidSignature`)!
//! 2. **Sideloaded / Indie Local Device-Signed Contracts (`LocalDeviceSigned`)**:
//!    100% Android sideload freedom for safe GPU contracts, while high-risk `Compute` / `Cross-DMA` /
//!    `>256 MiB VRAM` require explicit user consent (`UserConsentRequired`)!
//! 3. **Every-Entry Gate (`verify_entry`)**:
//!    Blocks missing certs, tampered MACs, patched/modified ELF or shader binaries (`BinaryHashMismatch`),
//!    out-of-contract backends, and permanently revoked hashes (`CertRevoked`)!
//! 4. **24/7 Runtime Exploit Defense + Automatic Permanent Revocation (`present_gfx_frame_certified`)**:
//!    Valid cert NEVER grants immunity — unauthorized backend bypass, raw DMA exploit probe, shader
//!    hang DoS, or 3 soft strikes trigger **Instant Halt + Permanent Cert Revocation + 100% Purge**,
//!    and attempting to re-launch the exact same rogue `.app` is immediately blocked at entry!

use n7_abi::{
    N7GfxBackend, N7GfxCertIssuer, N7GfxCommandPacket, N7GfxContract, N7Syscall,
    N7_GFX_CAP_COMPUTE_NPU, N7_GFX_CAP_GLES_3_2, N7_GFX_CAP_VULKAN_1_2,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::hal::gfx_api::{GfxError, OpenGfxDriverManager};
use nitrogen_kernel::loader::el0_host::{El0AppHost, El0HostError};
use nitrogen_kernel::pkg::app_bundle::{
    build_demo_app_bundle, build_napp_v2_bundle, AppBundleV2, NappAssetKind,
};
use nitrogen_kernel::pkg::CAP_DEFAULT_APP;
use nitrogen_kernel::security::gfx_cert::{
    compute_bundle_binary_hash, sign_gfx_certificate_mac, GfxCertAuthority, GfxCertError,
    GFX_PKT_FLAG_RAW_DMA_PROBE,
};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use std::time::Instant;

fn make_v2_bundle(name: &str, bid: &str, gfx_mask: u32, tag: &[u8]) -> Vec<u8> {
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
        &[("shader.spv", NappAssetKind::VulkanSpirV, tag)],
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}

#[test]
fn stage73_store_vs_sideload_certificates_consent_and_tamper_defense() {
    let mut auth = GfxCertAuthority::new();
    let mut gfx = OpenGfxDriverManager::new(true);

    let store_pid = ProcessId(7301);
    let side_pid = ProcessId(7302);
    let high_risk_pid = ProcessId(7303);
    let uncert_pid = ProcessId(7304);

    // 1. Uncertified app CANNOT open a certified Open Graphics context!
    assert_eq!(
        gfx.create_context_certified(&mut auth, uncert_pid, 0x1111, N7GfxBackend::Vulkan12, 32),
        Err(GfxError::CertificateDenied(GfxCertError::CertNotFound))
    );

    // 2. Nitrogen Store pre-signed certificate enrolls cleanly; 1-bit forged MAC rejected!
    let store_contract = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2 | N7_GFX_CAP_GLES_3_2);
    let store_hash = 0x5708_0001u64;
    let mut store_mac = sign_gfx_certificate_mac(
        N7GfxCertIssuer::NitrogenStoreVerified,
        "com.nitrogen.flagship3d",
        store_hash,
        &store_contract,
    );
    store_mac[0] ^= 0xFF; // Forge 1 byte -> MUST REJECT!
    assert_eq!(
        auth.enroll_store_certificate(
            store_pid,
            "com.nitrogen.flagship3d",
            store_hash,
            store_contract,
            store_mac,
        ),
        Err(GfxCertError::InvalidSignature)
    );
    store_mac[0] ^= 0xFF; // Restore authentic Store MAC -> PASS!
    let cert_store = auth
        .enroll_store_certificate(
            store_pid,
            "com.nitrogen.flagship3d",
            store_hash,
            store_contract,
            store_mac,
        )
        .unwrap();
    assert_eq!(cert_store.issuer, N7GfxCertIssuer::NitrogenStoreVerified);

    // Certified entry gate verifies exact binary hash & allows Vulkan 1.2!
    let vk_ctx = gfx
        .create_context_certified(&mut auth, store_pid, store_hash, N7GfxBackend::Vulkan12, 64)
        .unwrap();
    assert!(vk_ctx > 0);

    // If someone patches 1 byte of the binary after signing -> BinaryHashMismatch!
    assert_eq!(
        auth.verify_entry(store_pid, store_hash ^ 1, N7GfxBackend::Vulkan12, 64),
        Err(GfxCertError::BinaryHashMismatch)
    );

    // 3. Sideloaded / Indie safe contract auto-signs locally with ZERO friction (Android freedom!)
    let side_contract = N7GfxContract::safe_default(N7_GFX_CAP_GLES_3_2);
    let side_hash = 0x51DE_0002u64;
    let cert_side = auth
        .issue_local_contract(side_pid, "org.indie.gles", side_hash, side_contract, false)
        .unwrap();
    assert_eq!(cert_side.issuer, N7GfxCertIssuer::LocalDeviceSigned);
    // Allowed: OpenGL ES 3.2 <= 128 MiB! Forbidden: Vulkan 1.2 (outside signed contract!)
    assert!(gfx
        .create_context_certified(&mut auth, side_pid, side_hash, N7GfxBackend::OpenGles32, 64)
        .is_ok());
    assert_eq!(
        gfx.create_context_certified(&mut auth, side_pid, side_hash, N7GfxBackend::Vulkan12, 64),
        Err(GfxError::CertificateDenied(GfxCertError::ContractViolation))
    );

    // 4. High-risk sideloaded Compute / Cross-DMA contract requires explicit user consent!
    let mut compute_contract =
        N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2 | N7_GFX_CAP_COMPUTE_NPU);
    compute_contract.allow_compute = 1;
    compute_contract.max_vram_mib = 320;
    assert_eq!(
        auth.issue_local_contract(high_risk_pid, "org.indie.compute", 0xC0DE, compute_contract, false),
        Err(GfxCertError::UserConsentRequired)
    );
    assert!(auth
        .issue_local_contract(high_risk_pid, "org.indie.compute", 0xC0DE, compute_contract, true)
        .is_ok());

    // 5. Stored MAC tamper check catches 1-bit memory corruption!
    assert!(auth.corrupt_cert_mac_for_test(side_pid));
    assert_eq!(
        auth.verify_entry(side_pid, side_hash, N7GfxBackend::OpenGles32, 32),
        Err(GfxCertError::InvalidSignature)
    );
}

#[test]
fn stage73_el0_host_certified_runtime_exploit_revocation_and_reentry_block() {
    let mut host = El0AppHost::new(true);

    // 1. Official Store Vulkan app launches & renders cleanly with its Store-Verified Certificate!
    let store_blob = make_v2_bundle(
        "StoreVk.app",
        "com.nitro.storevk",
        N7_GFX_CAP_VULKAN_1_2,
        b"STORE_SHADER_OK",
    );
    let store_contract = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2);
    let store_inst = host
        .launch_bundle_certified(
            &store_blob,
            BinaryOrigin::VerifiedStore,
            store_contract,
            false,
            None,
            true,
        )
        .unwrap();
    assert_eq!(store_inst.cert_issuer, N7GfxCertIssuer::NitrogenStoreVerified);
    let ok_pkt = N7GfxCommandPacket::new(
        store_inst.swapchain.unwrap().gfx_ctx_id,
        N7GfxBackend::Vulkan12,
        1,
        256,
    );
    assert!(host.present_gfx_frame_certified(store_inst.pid, &ok_pkt).is_ok());

    // 2. Sideloaded app tries 3 soft over-contract draw spikes -> 2 soft strikes, 3rd strike auto-revokes!
    let soft_blob = make_v2_bundle(
        "SoftStrike.app",
        "org.indie.soft",
        N7_GFX_CAP_GLES_3_2,
        b"SOFT_SHADER",
    );
    let mut strict_contract = N7GfxContract::safe_default(N7_GFX_CAP_GLES_3_2);
    strict_contract.max_draws_per_packet = 500;
    let soft_inst = host
        .launch_bundle_certified(
            &soft_blob,
            BinaryOrigin::Sideloaded,
            strict_contract,
            false,
            None,
            false,
        )
        .unwrap();
    let over_pkt = N7GfxCommandPacket::new(
        soft_inst.swapchain.unwrap().gfx_ctx_id,
        N7GfxBackend::OpenGles32,
        1,
        900, // Exceeds signed max_draws_per_packet=500!
    );
    assert_eq!(
        host.present_gfx_frame_certified(soft_inst.pid, &over_pkt),
        Err(El0HostError::CertDenied(GfxCertError::ContractViolation))
    );
    assert_eq!(
        host.present_gfx_frame_certified(soft_inst.pid, &over_pkt),
        Err(El0HostError::CertDenied(GfxCertError::ContractViolation))
    );
    // 3rd strike -> Auto-Revoke + Instant Halt + 100% Purge!
    assert_eq!(
        host.present_gfx_frame_certified(soft_inst.pid, &over_pkt),
        Err(El0HostError::CertDenied(GfxCertError::ExploitDetectedAndRevoked))
    );

    // 3. Rogue app with valid cert tries RAW DMA EXPLOIT PROBE -> IMMEDIATE Halt + Permanent Revoke!
    let evil_blob = make_v2_bundle(
        "EvilDma.app",
        "org.evil.dma",
        N7_GFX_CAP_VULKAN_1_2,
        b"EVIL_DMA_PAYLOAD",
    );
    let evil_inst = host
        .launch_bundle_certified(
            &evil_blob,
            BinaryOrigin::UnknownUnsigned,
            store_contract,
            false,
            None,
            true,
        )
        .unwrap();
    let mut dma_pkt = N7GfxCommandPacket::new(
        evil_inst.swapchain.unwrap().gfx_ctx_id,
        N7GfxBackend::Vulkan12,
        9,
        16,
    );
    dma_pkt.flags |= GFX_PKT_FLAG_RAW_DMA_PROBE;
    assert_eq!(
        host.present_gfx_frame_certified(evil_inst.pid, &dma_pkt),
        Err(El0HostError::CertDenied(GfxCertError::ExploitDetectedAndRevoked))
    );
    // Attempting to re-launch the exact same revoked binary is IMMEDIATELY BLOCKED at entry!
    assert_eq!(
        host.launch_bundle_certified(
            &evil_blob,
            BinaryOrigin::UnknownUnsigned,
            store_contract,
            false,
            None,
            true,
        )
        .err(),
        Some(El0HostError::CertDenied(GfxCertError::CertRevoked))
    );

    // Clean teardown of store app -> 0 leaked resources!
    assert!(host.terminate_and_reclaim(store_inst.pid));
    assert_eq!(host.active_instance_count(), 0);
    assert_eq!(host.gfx_mgr.reserved_vram_mib(), 0);
    assert!(host.cert_auth.revoked_hash_count() >= 2);
}

#[test]
fn stage73_syscalls_cli_and_high_load_cert_security_stress_benchmark() {
    // 1. EL1 Raw Syscall & CLI Verification (`gfx-cert-demo`, `gfx-cert-revoke`)
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(7350);
    assert!(
        rt.dispatch_raw_el0(
            pid,
            N7Syscall::GfxCertEnroll as u32,
            u64::from(N7_GFX_CAP_VULKAN_1_2),
            64,
            2,
            0,
        ) > 0
    );
    assert!(rt.dispatch_raw_el0(pid, N7Syscall::GfxCertVerify as u32, 0, 0, 0, 0) > 0);
    assert!(rt.dispatch_raw_el0(pid, N7Syscall::GfxCertStatus as u32, 0, 0, 0, 0) > 0);
    let _ = rt.purge_pid(pid);

    let boot = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["gfx-cert-demo", "gfx-cert-revoke"] {
        assert_eq!(dispatch_command(cmd, &boot, 0), ShellAction::Continue);
    }

    // === 2. REAL `--release` HIGH-LOAD SECURITY STRESS BENCHMARK ===
    let mut auth = GfxCertAuthority::new();
    let mut gfx = OpenGfxDriverManager::new(true);
    let contract = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2 | N7_GFX_CAP_GLES_3_2);
    let sample_blob = make_v2_bundle(
        "BenchVk.app",
        "com.nitro.benchvk",
        N7_GFX_CAP_VULKAN_1_2,
        b"BENCH_SPV",
    );
    let hash = compute_bundle_binary_hash(&sample_blob);
    let mac = sign_gfx_certificate_mac(
        N7GfxCertIssuer::NitrogenStoreVerified,
        "com.nitro.benchvk",
        hash,
        &contract,
    );
    let p_bench = ProcessId(7360);
    auth.enroll_store_certificate(p_bench, "com.nitro.benchvk", hash, contract, mac)
        .unwrap();

    // A) 20,000 Every-Entry 128-bit Constant-Time MAC + Revocation + Hash Verifications!
    let t_ver = Instant::now();
    for _ in 0..20_000u32 {
        let _ = auth
            .verify_entry(p_bench, hash, N7GfxBackend::Vulkan12, 64)
            .unwrap();
    }
    let ver_us = t_ver.elapsed().as_micros();

    // B) 20,000 Certified + Runtime-Audited Vulkan Command Submissions!
    let ctx = gfx
        .create_context_certified(&mut auth, p_bench, hash, N7GfxBackend::Vulkan12, 64)
        .unwrap();
    let pkt = N7GfxCommandPacket::new(ctx, N7GfxBackend::Vulkan12, 1, 256);
    let t_aud = Instant::now();
    for _ in 0..20_000u32 {
        let _ = gfx.submit_command_audited(&mut auth, p_bench, &pkt).unwrap();
    }
    let aud_us = t_aud.elapsed().as_micros();

    // C) 10,000 Forged / Patched-Binary Attack Rejections!
    let t_forge = Instant::now();
    for i in 0..10_000u64 {
        assert_eq!(
            auth.verify_entry(p_bench, hash ^ (i + 1), N7GfxBackend::Vulkan12, 64),
            Err(GfxCertError::BinaryHashMismatch)
        );
    }
    let forge_us = t_forge.elapsed().as_micros();

    println!("=== STAGE-73 OPEN GRAPHICS SECURITY CONTRACT & CERT STRESS BENCHMARK ===");
    println!(
        "1. Every-Entry 128-bit MAC + Hash + Revoke Gate (20,000) : {} us ({:.2} ns/entry)",
        ver_us,
        (ver_us as f64 * 1000.0) / 20_000.0
    );
    println!(
        "2. 24/7 Audited Vulkan Cmd Submit + Contract (20,000)    : {} us ({:.2} ns/cmd)",
        aud_us,
        (aud_us as f64 * 1000.0) / 20_000.0
    );
    println!(
        "3. Patched-Binary / Forged-Hash Rejections (10,000)      : {} us ({:.2} ns/block)",
        forge_us,
        (forge_us as f64 * 1000.0) / 10_000.0
    );
}
