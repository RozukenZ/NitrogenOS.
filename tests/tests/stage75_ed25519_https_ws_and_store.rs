use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::net::firewall::NetworkFirewall;
use nitrogen_kernel::net::https::{HttpsError, HttpsTls13Channel};
use nitrogen_kernel::net::tls13::{Sha256, Tls13ClientSession};
use nitrogen_kernel::net::websocket::{
    build_ws_upgrade_request, compute_ws_accept_key, decode_ws_frame, encode_ws_frame,
    verify_ws_upgrade_response, WebSocketManager, WsError, WsOpcode,
};
use nitrogen_kernel::pkg::app_bundle::AppEcosystemRegistry;
use nitrogen_kernel::pkg::store::{
    build_and_sign_store_package, nitrogen_store_root_pubkey, NitrogenStoreClient, StoreError,
    NITROGEN_STORE_CATALOG, NITROGEN_STORE_TEST_SEED,
};
use nitrogen_kernel::security::ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify};
use nitrogen_kernel::security::gfx_cert::{GfxCertAuthority, GfxCertError};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use n7_abi::{N7GfxBackend, N7GfxCertIssuer, N7Syscall, N7_ERR_DENIED, N7_ERR_WOULD_BLOCK};
use std::time::Instant;

fn hex_decode<const N: usize>(hex: &str) -> [u8; N] {
    let b = hex.as_bytes();
    assert_eq!(b.len(), N * 2);
    let mut out = [0u8; N];
    let val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex"),
        }
    };
    for i in 0..N {
        out[i] = (val(b[i * 2]) << 4) | val(b[i * 2 + 1]);
    }
    out
}

#[test]
fn stage75_rfc8032_official_ed25519_test_vectors_and_tamper_defense() {
    // Official RFC 8032 Section 7.1 Test Vector 1 (empty message)
    let sk1: [u8; 32] =
        hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk1_expected: [u8; 32] =
        hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig1_expected: [u8; 64] = hex_decode(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(ed25519_public_key(&sk1), pk1_expected);
    let sig1 = ed25519_sign(&sk1, b"");
    assert_eq!(sig1, sig1_expected);
    assert!(ed25519_verify(&pk1_expected, b"", &sig1));

    // Official RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72)
    let sk2: [u8; 32] =
        hex_decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let pk2_expected: [u8; 32] =
        hex_decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let sig2_expected: [u8; 64] = hex_decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    assert_eq!(ed25519_public_key(&sk2), pk2_expected);
    let sig2 = ed25519_sign(&sk2, &[0x72]);
    assert_eq!(sig2, sig2_expected);
    assert!(ed25519_verify(&pk2_expected, &[0x72], &sig2));

    // Official RFC 8032 Section 7.1 Test Vector 3 (2-byte message 0xaf82)
    let sk3: [u8; 32] =
        hex_decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    let pk3_expected: [u8; 32] =
        hex_decode("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let sig3_expected: [u8; 64] = hex_decode(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );
    assert_eq!(ed25519_public_key(&sk3), pk3_expected);
    let sig3 = ed25519_sign(&sk3, &[0xaf, 0x82]);
    assert_eq!(sig3, sig3_expected);
    assert!(ed25519_verify(&pk3_expected, &[0xaf, 0x82], &sig3));

    // 1-bit tamper checks: message, signature, pubkey, AND non-canonical S >= L!
    assert!(!ed25519_verify(&pk3_expected, &[0xaf, 0x83], &sig3));
    let mut bad_sig = sig3;
    bad_sig[17] ^= 0x01;
    assert!(!ed25519_verify(&pk3_expected, &[0xaf, 0x82], &bad_sig));
    assert!(!ed25519_verify(&pk1_expected, &[0xaf, 0x82], &sig3));
    let mut non_canon = sig3;
    non_canon[63] = 0xFF;
    assert!(!ed25519_verify(&pk3_expected, &[0xaf, 0x82], &non_canon));
}

#[test]
fn stage75_rfc6455_websocket_and_live_https_tls13_with_firewall() {
    // 1. Official RFC 6455 Section 1.3 Sec-WebSocket-Accept test vector!
    let accept = compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==").expect("rfc6455 key");
    assert_eq!(&accept, b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    let mut req = [0u8; 256];
    let rlen = build_ws_upgrade_request("chat.nitrogenos.org", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", &mut req)
        .expect("upgrade req");
    assert!(core::str::from_utf8(&req[..rlen]).unwrap().contains("Upgrade: websocket"));
    let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    assert_eq!(verify_ws_upgrade_response(resp, "dGhlIHNhbXBsZSBub25jZQ=="), Ok(()));
    assert_eq!(
        verify_ws_upgrade_response(b"HTTP/1.1 101 OK\r\nSec-WebSocket-Accept: WRONG\r\n\r\n", "dGhlIHNhbXBsZSBub25jZQ=="),
        Err(WsError::InvalidHandshake)
    );

    // 2. Masked & 16-bit Extended Payload RFC 6455 Framing!
    let mut wire = [0u8; 300];
    let big_payload = [0x5Au8; 200];
    let wlen = encode_ws_frame(WsOpcode::Binary, &big_payload, Some([0x12, 0x34, 0x56, 0x78]), &mut wire)
        .expect("encode 200B");
    let mut plain = [0u8; 256];
    let dec = decode_ws_frame(&wire[..wlen], &mut plain).expect("decode 200B");
    assert!(dec.fin && dec.masked && dec.opcode == WsOpcode::Binary && dec.payload_len == 200);
    assert_eq!(&plain[..200], &big_payload);

    // 3. WebSocketManager gated by AI Network Firewall!
    let mut fw = NetworkFirewall::new();
    let mut wsm = WebSocketManager::new();
    let pid = ProcessId(750);
    assert_eq!(wsm.connect(pid, "evil-c2.steal-otp.ru", &mut fw), Err(WsError::FirewallBlocked));
    let ws_id = wsm.connect(pid, "chat.nitrogenos.org", &mut fw).expect("ws connect");
    assert_eq!(wsm.send_frame(pid, ws_id, WsOpcode::Text, b"Ping Nitrogen Chat!", true), Ok(19));
    let mut rx = [0u8; 64];
    let (op, n) = wsm.recv_frame(pid, ws_id, &mut rx).expect("ws recv");
    assert_eq!(op, WsOpcode::Text);
    assert_eq!(&rx[..n], b"Ping Nitrogen Chat!");
    assert_eq!(wsm.purge_pid(pid), 1);

    // 4. Live HTTPS (TLS 1.3 X25519 + HKDF-SHA256 + ChaCha20-Poly1305) + Tamper Rejection!
    let mut ch = [0u8; 256];
    assert!(matches!(
        HttpsTls13Channel::initiate("evil-c2.steal-otp.ru", [1u8; 32], &[2u8; 32], &mut fw, &mut ch),
        Err(HttpsError::FirewallBlocked)
    ));
    let (mut cli, ch_len) =
        HttpsTls13Channel::initiate("store.nitrogenos.org", [0x11u8; 32], &[0x22u8; 32], &mut fw, &mut ch)
            .expect("https init");
    let mut srv = Tls13ClientSession::new([0x33u8; 32]);
    let mut th = Sha256::new();
    th.update(&ch[..ch_len]);
    let digest = th.finalize();
    let cli_shared = cli.complete_handshake(&srv.client_pub, &ch[..ch_len]).expect("cli dh");
    let srv_shared = srv.complete_key_schedule(&cli.tls.client_pub, &digest, false).expect("srv dh");
    assert_eq!(cli_shared, srv_shared);

    let mut req_rec = [0u8; 320];
    let req_len = cli.seal_https_get("store.nitrogenos.org", "/v1/catalog.json", &mut req_rec).expect("seal get");
    let mut srv_buf = [0u8; 320];
    let srv_n = srv.open_record(&req_rec[..req_len], &mut srv_buf).expect("srv open");
    assert!(core::str::from_utf8(&srv_buf[..srv_n]).unwrap().starts_with("GET /v1/catalog.json HTTP/1.1"));

    let mut resp_rec = [0u8; 320];
    let resp_len = srv
        .seal_record(b"HTTP/1.1 200 OK\r\nX-Store: Nitrogen\r\n\r\n{\"verified\":true}", &mut resp_rec)
        .expect("srv seal");
    let mut cli_buf = [0u8; 320];
    let parsed = cli.open_https_response(&resp_rec[..resp_len], &mut cli_buf).expect("cli open");
    assert_eq!(parsed.status_code, 200);
    assert_eq!(&cli_buf[parsed.body_offset..parsed.body_offset + parsed.body_len], b"{\"verified\":true}");

    // 1-bit tamper in TLS 1.3 record MUST fail AEAD MAC!
    resp_rec[10] ^= 0x01;
    assert!(cli.open_https_response(&resp_rec[..resp_len], &mut cli_buf).is_err());
}

#[test]
fn stage75_nitrogen_store_ed25519_verified_install_and_anti_forgery() {
    let root_pk = nitrogen_store_root_pubkey();
    let mut store = NitrogenStoreClient::new(root_pk);
    let mut fw = NetworkFirewall::new();
    let mut auth = GfxCertAuthority::new();
    let mut reg = AppEcosystemRegistry::with_builtin_apps();

    // 1. Official Store build & Ed25519 sign for `NitrogenChat.app` ("chat") & `VulkanBench.app` ("vkbench")
    let chat = NITROGEN_STORE_CATALOG[0];
    let mut chat_blob = [0u8; 1024];
    let (chat_len, chat_sha256, chat_sig) =
        build_and_sign_store_package(&chat, &NITROGEN_STORE_TEST_SEED, &mut chat_blob)
            .expect("sign chat");

    let pid_chat = ProcessId(752);
    let res = store
        .install_verified_package(
            "chat",
            pid_chat,
            &chat_blob[..chat_len],
            &chat_sig,
            &mut fw,
            &mut auth,
            &mut reg,
        )
        .expect("verified store install");
    assert_eq!(res.cert.issuer, N7GfxCertIssuer::NitrogenStoreVerified);
    assert_eq!(res.sha256, chat_sha256);
    assert!(store.is_slug_installed("chat"));
    // Auto-enrolled Store Certificate immediately passes every-entry GPU verification!
    let hash_id = u64::from_le_bytes(chat_sha256[..8].try_into().unwrap());
    assert!(auth
        .verify_entry(pid_chat, hash_id, N7GfxBackend::OpenGles32, 64)
        .is_ok());

    // 2. Forged signature using an attacker's private key MUST be rejected!
    let vk = NITROGEN_STORE_CATALOG[1];
    let mut vk_blob = [0u8; 1024];
    let attacker_seed = [0x99u8; 32];
    let (vk_len, _, forged_sig) =
        build_and_sign_store_package(&vk, &attacker_seed, &mut vk_blob).expect("attacker sign");
    assert_eq!(
        store.install_verified_package(
            "vkbench",
            ProcessId(753),
            &vk_blob[..vk_len],
            &forged_sig,
            &mut fw,
            &mut auth,
            &mut reg,
        ),
        Err(StoreError::CertRejected(GfxCertError::InvalidSignature))
    );
    assert!(!store.is_slug_installed("vkbench"));
    assert_eq!(store.total_rejected_forgeries(), 1);

    // 3. 1-bit tamper in legitimately signed Store bundle MUST fail checksum/Ed25519!
    let (vk_len2, _, real_sig) =
        build_and_sign_store_package(&vk, &NITROGEN_STORE_TEST_SEED, &mut vk_blob).expect("real sign");
    vk_blob[vk_len2 - 1] ^= 0x01;
    assert!(store
        .install_verified_package(
            "vkbench",
            ProcessId(754),
            &vk_blob[..vk_len2],
            &real_sig,
            &mut fw,
            &mut auth,
            &mut reg,
        )
        .is_err());

    // 4. Revoked exploit hash cannot be re-installed even with a valid signature!
    assert!(auth.revoke_pid(pid_chat));
    assert_eq!(
        store.install_verified_package(
            "chat",
            ProcessId(755),
            &chat_blob[..chat_len],
            &chat_sig,
            &mut fw,
            &mut auth,
            &mut reg,
        ),
        Err(StoreError::CertRejected(GfxCertError::CertRevoked))
    );
}

#[test]
fn stage75_el1_syscalls_and_shell_cli_commands() {
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(758);

    // Firewall blocks C2 host via WsConnect syscall
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::WsConnect as u32, 1, 0, 0, 0),
        N7_ERR_DENIED
    );

    // Legit WebSocket connect -> send -> recv -> empty WOULD_BLOCK -> purge
    let ws_id = rt.dispatch_raw_el0(pid, N7Syscall::WsConnect as u32, 0, 0, 0, 0);
    assert!(ws_id > 0);
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::WsSend as u32, ws_id as u64, 0, 0, 0),
        13
    );
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::WsRecv as u32, ws_id as u64, 0, 0, 0),
        13
    );
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::WsRecv as u32, ws_id as u64, 0, 0, 0),
        N7_ERR_WOULD_BLOCK
    );

    // Ed25519-verified StoreInstall syscall for catalog slot 0 ("chat")
    let cert_id = rt.dispatch_raw_el0(pid, N7Syscall::StoreInstall as u32, 0, 0, 0, 0);
    assert!(cert_id > 0);
    let _ = rt.purge_pid(pid);

    // All 5 new Stage-75 CLI commands execute cleanly!
    let info = BootInfo::minimal(BootArch::AArch64);
    for cmd in [
        "ed25519-demo",
        "ws-demo",
        "https-demo",
        "store-list",
        "store-install vkbench",
    ] {
        assert_eq!(dispatch_command(cmd, &info, 0), ShellAction::Continue);
    }
}

#[test]
fn stage75_stress_benchmark_ed25519_ws_https_and_store_install() {
    // 1. 200x Real RFC 8032 Ed25519 Asymmetric Verifications!
    let pk = ed25519_public_key(&NITROGEN_STORE_TEST_SEED);
    let msg = b"NSTORE75_BENCH_BUNDLE_SHA256_AND_VULKAN_CONTRACT_PAYLOAD";
    let sig = ed25519_sign(&NITROGEN_STORE_TEST_SEED, msg);
    let t_ed = Instant::now();
    let mut ed_ok = 0usize;
    for _ in 0..200 {
        if ed25519_verify(&pk, msg, &sig) {
            ed_ok += 1;
        }
    }
    let ed_us = t_ed.elapsed().as_micros().max(1);
    let ed_per_op_us = ed_us as f64 / 200.0;
    assert_eq!(ed_ok, 200);

    // 2. 20,000x RFC 6455 WebSocket Masked Encode + Decode Roundtrips!
    let payload = b"{\"room\":\"general\",\"user\":\"Hauzan\",\"text\":\"NitrogenOS Chat Live!\"}";
    let mut wire = [0u8; 128];
    let mut dec_buf = [0u8; 128];
    let t_ws = Instant::now();
    let mut ws_bytes = 0usize;
    for i in 0..20_000u32 {
        let mask = [(i & 0xFF) as u8, 0xA5, 0x5A, 0x75];
        let wlen = encode_ws_frame(WsOpcode::Text, payload, Some(mask), &mut wire).unwrap();
        let d = decode_ws_frame(&wire[..wlen], &mut dec_buf).unwrap();
        ws_bytes += d.payload_len;
    }
    let ws_us = t_ws.elapsed().as_micros().max(1);
    let ws_ns = (ws_us * 1000) as f64 / 20_000.0;
    assert_eq!(ws_bytes, 20_000 * payload.len());

    // 3. 10,000x Live HTTPS TLS 1.3 ChaCha20-Poly1305 Record Seal + Open + HTTP/1.1 Parse!
    let mut fw = NetworkFirewall::new();
    let mut ch = [0u8; 256];
    let (mut cli, ch_len) =
        HttpsTls13Channel::initiate("store.nitrogenos.org", [7u8; 32], &[8u8; 32], &mut fw, &mut ch)
            .unwrap();
    let mut srv = Tls13ClientSession::new([9u8; 32]);
    let mut th = Sha256::new();
    th.update(&ch[..ch_len]);
    let digest = th.finalize();
    cli.complete_handshake(&srv.client_pub, &ch[..ch_len]).unwrap();
    srv.complete_key_schedule(&cli.tls.client_pub, &digest, false).unwrap();

    let mut rec = [0u8; 256];
    let mut out = [0u8; 256];
    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nNITROGEN_OK!";
    let t_tls = Instant::now();
    let mut tls_ok = 0usize;
    for _ in 0..10_000 {
        let slen = srv.seal_record(http_resp, &mut rec).unwrap();
        let p = cli.open_https_response(&rec[..slen], &mut out).unwrap();
        if p.status_code == 200 {
            tls_ok += 1;
        }
    }
    let tls_us = t_tls.elapsed().as_micros().max(1);
    let tls_ns = (tls_us * 1000) as f64 / 10_000.0;
    assert_eq!(tls_ok, 10_000);

    // 4. 50x Full Nitrogen Store Install Pipeline (NAPP v2 + SHA-256 + Ed25519 Verify + Cert + Install)!
    let listing = NITROGEN_STORE_CATALOG[0];
    let mut blob = [0u8; 1024];
    let (blen, _, store_sig) =
        build_and_sign_store_package(&listing, &NITROGEN_STORE_TEST_SEED, &mut blob).unwrap();
    let mut store = NitrogenStoreClient::new(pk);
    let t_store = Instant::now();
    for i in 0..50u32 {
        let mut auth = GfxCertAuthority::new();
        let mut reg = AppEcosystemRegistry::with_builtin_apps();
        let ok = store
            .install_verified_package(
                "chat",
                ProcessId(900 + i),
                &blob[..blen],
                &store_sig,
                &mut fw,
                &mut auth,
                &mut reg,
            )
            .unwrap();
        assert_eq!(ok.cert.issuer, N7GfxCertIssuer::NitrogenStoreVerified);
    }
    let store_us = t_store.elapsed().as_micros().max(1);
    let store_per_op_us = store_us as f64 / 50.0;

    println!("\n=== STAGE 75 ED25519 + WEBSOCKET + HTTPS TLS 1.3 + STORE STRESS REPORT ===");
    println!(
        "    200x RFC 8032 Ed25519 Asymmetric Verify          : {} us ({:.1} us/verify)",
        ed_us, ed_per_op_us
    );
    println!(
        " 20,000x RFC 6455 WebSocket Masked Encode+Decode     : {} us ({:.2} ns/frame)",
        ws_us, ws_ns
    );
    println!(
        " 10,000x HTTPS TLS 1.3 ChaCha20-Poly1305+HTTP Parse  : {} us ({:.2} ns/record)",
        tls_us, tls_ns
    );
    println!(
        "     50x Full Store Install (NAPPv2+SHA256+Ed25519)  : {} us ({:.1} us/install)",
        store_us, store_per_op_us
    );
    println!("==========================================================================\n");
}
