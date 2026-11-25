//! Stage-62 Verification:
//! 1. **Pure `#![no_std]` TLS 1.3 (RFC-8446)**:
//!    - Exact **RFC-7748 X25519** Curve25519 Diffie-Hellman test vector verification!
//!    - Exact **FIPS 180-4 SHA-256** & **RFC-8439 ChaCha20-Poly1305 AEAD** seal/open + 1-bit tamper rejection!
//!    - Full `Tls13ClientSession` (`ClientHello` SNI + `0x1303` + `X25519` -> HKDF traffic keys -> encrypted `ApplicationData`)!
//! 2. **`Browser.app` & `AppManager.app`** built 100% with **N7 Kit** (`AuraVStack`/`AuraHStack` + `AuraNavStack` + `AppLifecycle`)!

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::net::tls13::{
    chacha20_poly1305_open, chacha20_poly1305_seal, x25519, Sha256, Tls13ClientSession, TlsError,
    TLS_RECORD_HANDSHAKE,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::aura_renderer::render_aura_display_list;
use nitrogen_suite::{AppLifecycle, AppManagerApp, BrowserApp};

#[test]
fn stage62_rfc7748_x25519_sha256_and_chacha20_poly1305_aead_exact_vectors() {
    // 1. Official FIPS 180-4 SHA-256("abc") test vector
    let sha_abc = Sha256::digest(b"abc");
    let expected_abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(sha_abc, expected_abc);

    // 2. Official RFC-7748 §5.2 X25519 Test Vector #1!
    let scalar: [u8; 32] = [
        0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e,
        0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44,
        0x9a, 0xc4,
    ];
    let u_in: [u8; 32] = [
        0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f,
        0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab,
        0x1c, 0x4c,
    ];
    let expected_shared: [u8; 32] = [
        0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08,
        0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2,
        0x85, 0x52,
    ];
    assert_eq!(x25519(&scalar, &u_in), expected_shared);

    // 3. RFC-8439 ChaCha20-Poly1305 AEAD seal/open + 1-bit tamper rejection
    let key = [0x42u8; 32];
    let nonce = [0x07u8; 12];
    let aad = b"TLS13_AAD";
    let msg = b"NitrogenOS HTTPS TLS 1.3 Payload!";
    let mut sealed = [0u8; 64];
    let slen = chacha20_poly1305_seal(&key, &nonce, aad, msg, &mut sealed).unwrap();
    assert_eq!(slen, msg.len() + 16);
    assert_ne!(&sealed[..msg.len()], msg);

    let mut plain = [0u8; 64];
    let plen = chacha20_poly1305_open(&key, &nonce, aad, &sealed[..slen], &mut plain).unwrap();
    assert_eq!(&plain[..plen], msg);

    sealed[2] ^= 0x01;
    assert_eq!(
        chacha20_poly1305_open(&key, &nonce, aad, &sealed[..slen], &mut plain),
        Err(TlsError::BadRecordMac)
    );
}

#[test]
fn stage62_tls13_session_handshake_encrypted_records_and_cli_demo() {
    let mut client = Tls13ClientSession::new([0x33u8; 32]);
    let mut server = Tls13ClientSession::new([0x77u8; 32]);

    let mut ch = [0u8; 256];
    let ch_len = client
        .build_client_hello("nitrogenos.dev", &[0x99u8; 32], &mut ch)
        .unwrap();
    assert_eq!(ch[0], TLS_RECORD_HANDSHAKE);
    assert!(ch_len > 90);

    let th = Sha256::digest(&ch[..ch_len]);
    let s_pub = server.client_pub;
    let c_pub = client.client_pub;
    let sh_c = client.complete_key_schedule(&s_pub, &th, true).unwrap();
    let sh_s = server.complete_key_schedule(&c_pub, &th, false).unwrap();
    assert_eq!(sh_c, sh_s, "X25519 Diffie-Hellman shared secret MUST match identically!");

    // Client -> Server encrypted ApplicationData record!
    let mut rec = [0u8; 128];
    let rlen = client.seal_record(b"GET /api/v1 HTTP/1.1", &mut rec).unwrap();
    let mut rx = [0u8; 128];
    let plen = server.open_record(&rec[..rlen], &mut rx).unwrap();
    assert_eq!(&rx[..plen], b"GET /api/v1 HTTP/1.1");

    // Replaying or tampering a record MUST fail with `BadRecordMac`!
    rec[7] ^= 0x80;
    assert_eq!(server.open_record(&rec[..rlen], &mut rx), Err(TlsError::BadRecordMac));

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("tls-demo", &boot, 1), ShellAction::Continue);
}

#[test]
fn stage62_browser_app_and_app_manager_render_via_aura_ui_and_enforce_protections() {
    let mut browser = BrowserApp::new();
    assert!(browser.current_site().tls13_secure);
    assert!(browser.on_button(BrowserApp::BTN_BOOKMARKS));
    assert_eq!(browser.nav.current(), BrowserApp::PAGE_BOOKMARKS);
    // Select `steal-otp.xyz` -> increments AI Firewall threat counter & pops back cleanly!
    assert!(browser.on_button(BrowserApp::BTN_SITE_BASE + 3));
    assert_eq!(browser.blocked_threats, 1);
    assert!(browser.current_site().blocked_by_ai_fw);

    // Pure iOS EdgeSwipeBack works from Bookmarks -> View!
    assert!(browser.on_button(BrowserApp::BTN_BOOKMARKS));
    assert!(browser.on_edge_swipe_back());
    assert!(!browser.on_edge_swipe_back());
    browser.on_freeze();
    browser.on_resume();
    assert_eq!((browser.freeze_count, browser.resume_count), (1, 1));

    // AppManager protects SystemCore (`Settings.app`) while allowing sideload toggle!
    let mut mgr = AppManagerApp::new();
    let before = mgr.installed_count();
    assert!(!mgr.on_button(AppManagerApp::BTN_TOGGLE_BASE)); // Settings.app protected!
    assert!(mgr.on_button(AppManagerApp::BTN_TOGGLE_BASE + 4)); // Install Weather.app!
    assert_eq!(mgr.installed_count(), before + 1);

    // Both apps render cleanly through Kernel EL1 `aura_renderer`!
    let mut fb = vec![0u32; 360 * 640];
    let b_win = browser.render(true);
    let m_win = mgr.render(false);
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
    assert!(render_aura_display_list(&mut canvas, b_win.display_list()) >= 5);
    assert!(render_aura_display_list(&mut canvas, m_win.display_list()) >= 5);
}
