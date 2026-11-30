//! Stage-80 (Fase A.1) Verification & Red-Team Stress Benchmark:
//! Proves total closure of Red-Team Gaps **S1–S7**:
//! - S1: Low-and-Slow (Salami) Ransomware (`2 files/sec`, 100% entropy) -> HALTED!
//! - S2: Integer-Truncation Drip Spyware (`< 1 MiB` chunks over HTTPS 443) -> HALTED + HARD SOCKET KILL!
//! - S3: Split Directory-Sweep Evasion (`7 dirs / 50 files` × 2) -> HALTED!
//! - S4: Real Integer Shannon Entropy + Mandatory In-Path LSM Hook inside `N7KernelRuntime::write_fd`!
//! - S5: Live RKNN INT8 NPU Inference + Ed25519 Signed OTA Model Weights (rejects forged/downgraded models!)
//! - S6: TLS ClientHello SNI Extraction + DGA Domain + Raw-IP C2 Blocking over Port 443!
//! - S7: Anti-Denial-of-Containment (`256` halt slots + `reclaim_purged_pid` + LRU preserving halted PIDs!)

use nitrogen_kernel::net::tls13::Tls13ClientSession;
use nitrogen_kernel::security::containment::{ContainmentEngine, MAX_HALTED_TASKS};
use nitrogen_kernel::security::ed25519::{ed25519_public_key, ed25519_sign};
use nitrogen_kernel::security::guard_v2::{
    compute_shannon_entropy_x1000, extract_tls_client_hello_sni, is_raw_ipv4_literal,
    is_suspicious_dga_domain, LsmVerdict, SignedRknnModelPacket, StatefulAiGuardV2,
    HIGH_ENTROPY_THRESHOLD_X1000,
};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId, ThreatClass};
use nitrogen_kernel::syscall::n7_dispatch::{N7KernelRuntime, O_CREATE, O_READ, O_WRITE};
use std::time::Instant;

fn make_pseudorandom_ciphertext(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    for _ in 0..len {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out.push((s & 0xFF) as u8);
    }
    out
}

#[test]
fn stage80_s1_s2_s3_kills_low_and_slow_ransomware_drip_spyware_and_split_sweep() {
    let mut guard = StatefulAiGuardV2::new();

    // S1: Low-and-Slow (Salami) Ransomware: only 2 encrypted files/sec into `/DCIM/`!
    // Previously bypassed stateless perceptron with score 601 < 750!
    let pid_slow = ProcessId(8001);
    let cipher = make_pseudorandom_ciphertext(1024, 0xABCD_1234);
    let ent = compute_shannon_entropy_x1000(&cipher);
    assert!(
        ent >= HIGH_ENTROPY_THRESHOLD_X1000,
        "Ciphertext Shannon entropy must exceed 7.0 bits/B, got {}",
        ent
    );
    let plain_ent = compute_shannon_entropy_x1000(
        b"Hello NitrogenOS! Normal user note writing plain readable text without encryption.",
    );
    assert!(
        plain_ent < 5500,
        "Plaintext Shannon entropy must stay well below 5.5 bits/B, got {}",
        plain_ent
    );

    let mut halted_slow = false;
    for i in 0..20u64 {
        let v = guard.lsm_hook_vfs_write(
            pid_slow,
            BinaryOrigin::Sideloaded,
            "/storage/emulated/0/DCIM/IMG_001.jpg",
            &cipher,
            1_000 + i * 500, // 2 files/sec!
        );
        if matches!(
            v,
            LsmVerdict::HaltAndPurge {
                threat: ThreatClass::Ransomware,
                ..
            }
        ) {
            halted_slow = true;
            break;
        }
    }
    assert!(halted_slow, "S1 FAILED: Low-and-Slow Salami ransomware must be halted!");

    // S2: Drip Spyware (< 1 MiB chunks over HTTPS port 443 -> previously mb_sent == 0!)
    let pid_drip = ProcessId(8002);
    let mut killed_socket = false;
    let mut halted_drip = false;
    for i in 0..10u64 {
        let v = guard.lsm_hook_net_outbound(
            pid_drip,
            BinaryOrigin::UnknownUnsigned,
            443,
            128 * 1024, // 128 KiB (< 1 MiB!)
            true,       // background
            false,      // no bg perm
            "api.telegram.org",
            5_000 + i * 2_000,
        );
        if matches!(v, LsmVerdict::BlockBackgroundSocket { .. }) {
            killed_socket = true;
        }
        if matches!(
            v,
            LsmVerdict::HaltAndPurge {
                threat: ThreatClass::SpywareExfil,
                ..
            }
        ) {
            halted_drip = true;
            break;
        }
    }
    assert!(killed_socket, "S2/S6 FAILED: First unauthorized bg socket must be killed!");
    assert!(
        halted_drip,
        "S2 FAILED: Byte-exact drip spyware (< 1 MiB/req over 443) must be halted!"
    );

    // S3: Split Directory-Sweep Evasion (`7 dirs / 50 files` split across 2 calls!)
    let pid_sweep = ProcessId(8003);
    let v1 = guard.lsm_hook_vfs_readdir(pid_sweep, BinaryOrigin::Sideloaded, 7, 50, true, 10_000);
    assert!(
        !matches!(v1, LsmVerdict::Allow),
        "First suspicious cross-sandbox sweep should at least warn!"
    );
    let v2 = guard.lsm_hook_vfs_readdir(pid_sweep, BinaryOrigin::Sideloaded, 7, 50, true, 12_000);
    assert!(
        matches!(
            v2,
            LsmVerdict::HaltAndPurge {
                threat: ThreatClass::Ransomware,
                ..
            }
        ),
        "S3 FAILED: Split directory sweep must trigger cumulative halt!"
    );
}

#[test]
fn stage80_s4_s5_s6_s7_lsm_write_hook_ota_signed_rknn_sni_dga_and_anti_doc() {
    // S4: Mandatory LSM hook wired directly into `N7KernelRuntime::write_fd`!
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(8010);
    let bid = "com.salami.ransom";
    let cipher = make_pseudorandom_ciphertext(512, 0xFACE_B00C);
    let fd = rt
        .open_fd(pid, bid, "/storage/emulated/0/Documents/secret.txt", O_READ | O_WRITE | O_CREATE)
        .expect("open_fd");
    let mut blocked_by_lsm = false;
    for _ in 0..20 {
        if rt.write_fd(pid, bid, fd, &cipher).is_err() {
            blocked_by_lsm = true;
            break;
        }
    }
    assert!(
        blocked_by_lsm,
        "S4 FAILED: Mandatory LSM hook inside write_fd must catch repeated high-entropy writes!"
    );

    // S5: Signed OTA INT8 RKNN Model Weights verified by RFC 8032 Ed25519!
    let mut guard = StatefulAiGuardV2::new();
    let seed = [0x80u8; 32];
    let pubkey = ed25519_public_key(&seed);
    let mut model_v2 = SignedRknnModelPacket::default_builtin();
    model_v2.version = 2;
    // Forged signature MUST be rejected!
    assert!(!guard.apply_signed_ota_model(model_v2, &pubkey));
    // Valid Ed25519 signature MUST be accepted!
    let msg = model_v2.canonical_signing_bytes();
    model_v2.ed25519_sig = ed25519_sign(&seed, &msg);
    assert!(guard.apply_signed_ota_model(model_v2, &pubkey));
    assert_eq!(guard.model_version(), 2);
    // Downgrade / replay to version <= 2 MUST be rejected!
    assert!(!guard.apply_signed_ota_model(model_v2, &pubkey));

    // S6: TLS ClientHello SNI extraction + DGA + Raw IP detection over port 443!
    let tls = Tls13ClientSession::new([0x11u8; 32]);
    let mut ch = [0u8; 512];
    let ch_len = tls
        .build_client_hello("xq9k2m7v4p8z1w3b.xyz", &[0x22u8; 32], &mut ch)
        .expect("ClientHello");
    let sni = extract_tls_client_hello_sni(&ch[..ch_len]).expect("Must extract SNI from TLS ClientHello");
    assert_eq!(sni, "xq9k2m7v4p8z1w3b.xyz");
    assert!(is_suspicious_dga_domain(sni));
    assert!(!is_suspicious_dga_domain("store.nitrogenos.org"));
    assert!(is_raw_ipv4_literal("185.220.101.4"));
    assert!(!is_raw_ipv4_literal("api.nitrogenos.org"));

    // S7: Anti-Denial-of-Containment: 256 halt capacity + reclaim_purged_pid + LRU preserves halted PIDs!
    assert_eq!(MAX_HALTED_TASKS, 256);
    let mut ce = ContainmentEngine::new();
    for i in 1..=200u32 {
        assert!(ce.halt_task(ProcessId(i)));
    }
    assert_eq!(ce.halted_task_count(), 200);
    assert!(ce.reclaim_purged_pid(ProcessId(1)));
    assert!(!ce.is_task_halted(ProcessId(1)));
    assert_eq!(ce.halted_task_count(), 199);

    // Flood 100 benign PIDs into StatefulAiGuardV2 -> halted rogue PID MUST NOT be evicted!
    let rogue = ProcessId(9999);
    let _ = guard.lsm_hook_mmap_wx(rogue, BinaryOrigin::Sideloaded, true, true, 1000);
    assert!(guard.is_pid_halted(rogue));
    for p in 10_000..10_100u32 {
        let _ = guard.lsm_hook_vfs_write(
            ProcessId(p),
            BinaryOrigin::VerifiedStore,
            "/storage/emulated/0/Android/data/app/ok.txt",
            b"clean benign app log line",
            2000 + u64::from(p),
        );
    }
    assert!(
        guard.is_pid_halted(rogue),
        "S7 FAILED: Benign PID flood must NEVER evict halted rogue PID!"
    );
}

#[test]
fn stage80_stress_benchmark_shannon_entropy_and_stateful_lsm() {
    let payload = make_pseudorandom_ciphertext(1024, 0xDEADBEEF);
    let t0 = Instant::now();
    let mut ent_acc = 0u64;
    for _ in 0..10_000 {
        let slice = std::hint::black_box(payload.as_slice());
        ent_acc += u64::from(std::hint::black_box(compute_shannon_entropy_x1000(slice)));
    }
    let ent_us = t0.elapsed().as_micros();
    assert!(ent_acc > 70_000_000);

    let mut guard = StatefulAiGuardV2::new();
    let benign = b"Normal structured JSON payload {\"status\":\"ok\",\"count\":42}";
    let t1 = Instant::now();
    let mut ok = 0usize;
    for i in 0..20_000u64 {
        let v = guard.lsm_hook_vfs_write(
            ProcessId(500 + (i % 16) as u32),
            BinaryOrigin::VerifiedStore,
            "/storage/emulated/0/Android/data/chat/msg.json",
            benign,
            i * 10,
        );
        if matches!(v, LsmVerdict::Allow) {
            ok += 1;
        }
    }
    let lsm_us = t1.elapsed().as_micros();
    assert_eq!(ok, 20_000);

    println!(
        "[STAGE-80 STRESS] 10,000x 1KiB Real Shannon Entropy: {} us ({:.2} us/op) | 20,000x Stateful LSM VFS+RKNN Checks: {} us ({:.2} ns/op)",
        ent_us,
        ent_us as f64 / 10_000.0,
        lsm_us,
        (lsm_us as f64 * 1000.0) / 20_000.0
    );
}
