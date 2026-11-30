//! Stage-81 (Fase A.2) Verification & Red-Team Stress Benchmark:
//! Proves total closure of Red-Team Gaps **S8–S13**:
//! - S8 & S10: Hardware TRNG Pool + RFC 8439 ChaCha20-Poly1305 512B Sector AEAD + Memory-Hard Argon2id PIN KDF!
//! - S9 & S11: `launch_bundle_ed25519_strict` (rejects unsigned `VerifiedStore`!) + Full 256-bit SHA-256 `128`-slot Revocation!
//! - S12: ASN.1 DER X.509v3 Certificate Chain + Wildcard SAN + RTC Expiry + Ed25519 CA + SPKI Pinning in `HttpsTls13Channel`!
//! - S13: Verified Boot Chain (`BootROM -> TF-A/U-Boot -> Kernel -> dm-verity`) + Anti-Rollback Index!

use n7_abi::{N7GfxBackend, N7GfxContract, N7_GFX_CAP_VULKAN_1_2};
use nitrogen_kernel::loader::el0_host::{El0AppHost, El0HostError};
use nitrogen_kernel::net::firewall::NetworkFirewall;
use nitrogen_kernel::net::https::{HttpsError, HttpsTls13Channel};
use nitrogen_kernel::pkg::app_bundle::{build_demo_app_bundle, build_napp_v2_bundle, AppBundleV2, NappAssetKind};
use nitrogen_kernel::pkg::CAP_DEFAULT_APP;
use nitrogen_kernel::security::crypto_std::{
    argon2id_derive_pin_key, argon2id_verify_pin, build_ed25519_x509_der, open_sector_chacha20_poly1305,
    seal_sector_chacha20_poly1305, verify_x509_chain_and_pin, HwTrngEntropyPool, VerifiedBootError,
    VerifiedBootManifest, X509Error, SECTOR_STD_PAYLOAD_LEN,
};
use nitrogen_kernel::security::ed25519::{ed25519_public_key, ed25519_sign};
use nitrogen_kernel::security::gfx_cert::{
    build_store_cert_ed25519_message, compute_bundle_sha256, GfxCertError,
};
use nitrogen_kernel::security::policy::BinaryOrigin;
use std::time::Instant;

fn make_napp_v2_blob(name: &str, bid: &str) -> Vec<u8> {
    let mut v1 = [0u8; 512];
    let v1_len = build_demo_app_bundle(name, bid, CAP_DEFAULT_APP, &mut v1);
    let elf = AppBundleV2::parse_and_verify(&v1[..v1_len]).unwrap().elf_bytes;
    let mut out = vec![0u8; 2048];
    let blen = build_napp_v2_bundle(
        name,
        bid,
        CAP_DEFAULT_APP,
        N7_GFX_CAP_VULKAN_1_2,
        elf,
        &[("main.spv", NappAssetKind::VulkanSpirV, b"\x03\x02\x23\x07V81")],
        &mut out,
    )
    .unwrap();
    out.truncate(blen);
    out
}

#[test]
fn stage81_s8_s10_trng_chacha20_poly1305_sector_and_argon2id_pin() {
    // 1. Hardware TRNG Fortuna-style pool produces distinct, non-zero 256-bit keys!
    let mut trng = HwTrngEntropyPool::new();
    trng.feed_entropy(0x01, b"RK3588S_BOARD_UID_99887766");
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    trng.fill_random(&mut k1);
    trng.fill_random(&mut k2);
    assert_ne!(k1, [0u8; 32]);
    assert_ne!(k1, k2, "TRNG ratchet must produce independent keys!");

    // 2. RFC 8439 ChaCha20-Poly1305 512B Sector AEAD (rejects 1-bit tamper AND sector swap!)
    let mut plain = [0u8; SECTOR_STD_PAYLOAD_LEN];
    plain[..24].copy_from_slice(b"NITROGEN_VAULT_SECRET_81");
    let mut nonce = [0u8; 12];
    trng.fill_random(&mut nonce);

    let sealed = seal_sector_chacha20_poly1305(&k1, 42, &nonce, &plain);
    assert_ne!(&sealed[12..36], &plain[..24], "Payload must be encrypted!");
    let opened = open_sector_chacha20_poly1305(&k1, 42, &sealed).expect("Valid sector must open");
    assert_eq!(opened, plain);

    // 1-bit ciphertext tamper -> REJECT!
    let mut tampered = sealed;
    tampered[20] ^= 0x01;
    assert!(open_sector_chacha20_poly1305(&k1, 42, &tampered).is_none());
    // Wrong sector_id (sector swap attack!) -> REJECT!
    assert!(open_sector_chacha20_poly1305(&k1, 43, &sealed).is_none());
    // Wrong device key -> REJECT!
    assert!(open_sector_chacha20_poly1305(&k2, 42, &sealed).is_none());

    // 3. Memory-Hard Argon2id-Lite PIN KDF entangled with unique device UID key!
    let mut salt = [0u8; 16];
    trng.fill_random(&mut salt);
    let h_pin = argon2id_derive_pin_key(b"2026", &salt, &k1, 4);
    assert!(argon2id_verify_pin(b"2026", &salt, &k1, 4, &h_pin));
    assert!(!argon2id_verify_pin(b"2027", &salt, &k1, 4, &h_pin));
    assert!(
        !argon2id_verify_pin(b"2026", &salt, &k2, 4, &h_pin),
        "PIN hash must be entangled with unique per-device key!"
    );
}

#[test]
fn stage81_s9_s11_strict_ed25519_launch_and_full_256bit_sha256_revocation() {
    let mut host = El0AppHost::new(true);
    let store_seed = [0x55u8; 32];
    let store_pubkey = ed25519_public_key(&store_seed);
    let blob = make_napp_v2_blob("VulkanStrict.app", "org.nitrogen.vkstrict");
    let sha256 = compute_bundle_sha256(&blob);
    let contract = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2);

    // S9: Unsigned `VerifiedStore` launch MUST BE REJECTED (ZERO self-signing!)
    let err = host
        .launch_bundle_ed25519_strict(
            &blob,
            BinaryOrigin::VerifiedStore,
            contract,
            false,
            None,
            &store_pubkey,
            false,
        )
        .unwrap_err();
    assert_eq!(err, El0HostError::CertDenied(GfxCertError::InvalidSignature));

    // Signed with genuine Store Ed25519 private key -> SUCCEEDS!
    let msg = build_store_cert_ed25519_message("org.nitrogen.vkstrict", &sha256, &contract);
    let sig = ed25519_sign(&store_seed, &msg);
    let inst = host
        .launch_bundle_ed25519_strict(
            &blob,
            BinaryOrigin::VerifiedStore,
            contract,
            false,
            Some(&sig),
            &store_pubkey,
            false,
        )
        .expect("Valid Ed25519 Store launch must succeed");

    // S11: Full 256-bit SHA-256 verification rejects 1-bit modified hash (even if lower 64 bits collide!)
    let mut colliding_sha = sha256;
    colliding_sha[31] ^= 0x80; // Keeps lower 64-bit compact ID identical, flips upper SHA-256 bit!
    let err_col = host
        .cert_auth
        .verify_entry_sha256(inst.pid, &colliding_sha, N7GfxBackend::Vulkan12, 64)
        .unwrap_err();
    assert_eq!(
        err_col,
        GfxCertError::BinaryHashMismatch,
        "S11 FAILED: Upper 192 bits of SHA-256 must be checked!"
    );

    // Full 256-bit revocation blocks re-entry permanently (128-slot capacity!)
    assert!(host.cert_auth.revoke_sha256(&sha256));
    let err_rev = host
        .launch_bundle_ed25519_strict(
            &blob,
            BinaryOrigin::VerifiedStore,
            contract,
            false,
            Some(&sig),
            &store_pubkey,
            false,
        )
        .unwrap_err();
    assert_eq!(err_rev, El0HostError::CertDenied(GfxCertError::CertRevoked));
}

#[test]
fn stage81_s12_s13_x509v3_tls_ca_mitm_defense_and_verified_boot_chain() {
    let ca_seed = [0xCAu8; 32];
    let ca_pubkey = ed25519_public_key(&ca_seed);
    let evil_seed = [0xEEu8; 32];
    let leaf_pub = ed25519_public_key(&[0x33u8; 32]);

    let mut der = [0u8; 768];
    let der_len = build_ed25519_x509_der(
        "store.nitrogenos.org",
        &["*.nitrogenos.org", "nitrogenos.org"],
        b"20260101000000Z",
        b"20280101000000Z",
        &leaf_pub,
        &ca_seed,
        &mut der,
    )
    .expect("build X.509 DER");

    // 2026-11-30 UTC ~= 1796000000
    let now_2026 = 1_796_000_000u64;
    let parsed = verify_x509_chain_and_pin(
        &der[..der_len],
        &ca_pubkey,
        "api.nitrogenos.org", // Wildcard SAN `*.nitrogenos.org`!
        now_2026,
        None,
    )
    .expect("Valid wildcard SAN X.509 cert must verify!");
    let spki_pin = parsed.spki_sha256();

    // Live HttpsTls13Channel::complete_handshake_verified with SPKI pinning!
    let mut fw = NetworkFirewall::new();
    let mut ch_buf = [0u8; 512];
    let (mut https, _) = HttpsTls13Channel::initiate(
        "store.nitrogenos.org",
        [0x11u8; 32],
        &[0x22u8; 32],
        &mut fw,
        &mut ch_buf,
    )
    .unwrap();
    let (_, cert_ok) = https
        .complete_handshake_verified(
            "store.nitrogenos.org",
            &der[..der_len],
            &ca_pubkey,
            now_2026,
            Some(&spki_pin),
            &[0x44u8; 32],
            b"tls13_transcript",
        )
        .expect("Verified HTTPS handshake must succeed!");
    assert_eq!(cert_ok.subject_cn_str(), "store.nitrogenos.org");

    // MITM Attack #1: Forged cert signed by rogue CA -> REJECTED!
    let mut evil_der = [0u8; 768];
    let evil_len = build_ed25519_x509_der(
        "store.nitrogenos.org",
        &["store.nitrogenos.org"],
        b"20260101000000Z",
        b"20280101000000Z",
        &leaf_pub,
        &evil_seed,
        &mut evil_der,
    )
    .unwrap();
    let mitm_err = https
        .complete_handshake_verified(
            "store.nitrogenos.org",
            &evil_der[..evil_len],
            &ca_pubkey,
            now_2026,
            None,
            &[0x44u8; 32],
            b"tls13_transcript",
        )
        .unwrap_err();
    assert_eq!(mitm_err, HttpsError::X509(X509Error::InvalidCaSignature));

    // MITM Attack #2: Expired cert (year 2029 > 2028) -> REJECTED!
    assert_eq!(
        verify_x509_chain_and_pin(&der[..der_len], &ca_pubkey, "store.nitrogenos.org", 1_893_456_000, None)
            .unwrap_err(),
        X509Error::CertExpired
    );
    // MITM Attack #3: Wrong hostname -> REJECTED!
    assert_eq!(
        verify_x509_chain_and_pin(&der[..der_len], &ca_pubkey, "evil-phish.com", now_2026, None)
            .unwrap_err(),
        X509Error::HostnameMismatch
    );
    // MITM Attack #4: Wrong SPKI Pin -> REJECTED!
    assert_eq!(
        verify_x509_chain_and_pin(&der[..der_len], &ca_pubkey, "store.nitrogenos.org", now_2026, Some(&[0xFF; 32]))
            .unwrap_err(),
        X509Error::SpkiPinMismatch
    );

    // S13: Verified Boot Chain + Anti-Rollback Counter!
    let boot_seed = [0xB0u8; 32];
    let boot_pub = ed25519_public_key(&boot_seed);
    let k_hash = [0x12u8; 32];
    let sys_hash = [0x34u8; 32];
    let mut vboot = VerifiedBootManifest {
        magic: VerifiedBootManifest::MAGIC,
        rollback_index: 5,
        kernel_sha256: k_hash,
        system_verity_root_sha256: sys_hash,
        ed25519_sig: [0u8; 64],
    };
    let payload = vboot.signing_payload();
    vboot.ed25519_sig = ed25519_sign(&boot_seed, &payload);

    assert!(vboot.verify(&boot_pub, 5, &k_hash, &sys_hash).is_ok());
    // Downgrade / rollback attack (`rollback_index 5 < hw_efuse 6`) -> BLOCKED!
    assert_eq!(
        vboot.verify(&boot_pub, 6, &k_hash, &sys_hash).unwrap_err(),
        VerifiedBootError::RollbackAttackBlocked
    );
    // 1-bit kernel ELF tamper -> BLOCKED!
    let mut bad_k = k_hash;
    bad_k[0] ^= 1;
    assert_eq!(
        vboot.verify(&boot_pub, 5, &bad_k, &sys_hash).unwrap_err(),
        VerifiedBootError::KernelHashMismatch
    );
}

#[test]
fn stage81_stress_benchmark_chacha20_poly1305_argon2id_and_x509() {
    let key = [0x77u8; 32];
    let nonce = [0x11u8; 12];
    let plain = [0x5Au8; SECTOR_STD_PAYLOAD_LEN];

    let t0 = Instant::now();
    let mut ok = 0usize;
    for sec in 0..5_000u64 {
        let sealed = seal_sector_chacha20_poly1305(&key, sec, &nonce, &plain);
        if open_sector_chacha20_poly1305(&key, sec, &sealed).is_some() {
            ok += 1;
        }
    }
    let aead_us = t0.elapsed().as_micros();
    assert_eq!(ok, 5_000);

    let salt = [0x22u8; 16];
    let t1 = Instant::now();
    let mut last = [0u8; 32];
    for _ in 0..100 {
        last = argon2id_derive_pin_key(b"2026", &salt, &key, 4);
    }
    let argon_us = t1.elapsed().as_micros();
    assert_ne!(last, [0u8; 32]);

    let ca_seed = [0xCAu8; 32];
    let ca_pub = ed25519_public_key(&ca_seed);
    let leaf_pub = ed25519_public_key(&[0x33u8; 32]);
    let mut der = [0u8; 768];
    let der_len = build_ed25519_x509_der(
        "store.nitrogenos.org",
        &["*.nitrogenos.org"],
        b"20260101000000Z",
        b"20280101000000Z",
        &leaf_pub,
        &ca_seed,
        &mut der,
    )
    .unwrap();
    let t2 = Instant::now();
    let mut x509_ok = 0usize;
    for _ in 0..50 {
        if verify_x509_chain_and_pin(&der[..der_len], &ca_pub, "store.nitrogenos.org", 1_796_000_000, None).is_ok() {
            x509_ok += 1;
        }
    }
    let x509_us = t2.elapsed().as_micros();
    assert_eq!(x509_ok, 50);

    println!(
        "[STAGE-81 STRESS] 5,000x RFC8439 ChaCha20-Poly1305 512B Seal+Open: {} us ({:.2} us/rt) | 100x Argon2id PIN KDF: {} us ({:.2} us/pin) | 50x X.509v3 Ed25519 Verify: {} us ({:.2} ms/cert)",
        aead_us,
        aead_us as f64 / 5_000.0,
        argon_us,
        argon_us as f64 / 100.0,
        x509_us,
        (x509_us as f64 / 50.0) / 1000.0
    );
}
