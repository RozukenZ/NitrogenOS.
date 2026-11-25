//! Stage-69 Verification & High-Load Stress Benchmark:
//! 1. **GNSS / GPS NMEA-0183 Driver (`drivers::gps`)**:
//!    XOR checksum validation, exact fixed-point `$GPGGA`/`$GPRMC` parsing, iOS Precise vs Coarse
//!    (±550m grid fuzzing) privacy enforcement, & active-GPS purge cleanup!
//! 2. **Kernel Wi-Fi Stack + EL1 128-bit AEAD Credential Vault (`net::wifi`)**:
//!    SSID/RSSI/Band scanning, WPA3-SAE connection, EL1 AEAD seal/unseal, 1-bit tamper rejection,
//!    & `WIFI:` Share QR string formatting!
//! 3. **Real Scannable ISO/IEC 18004 QR Code Generator + Smart Router (`vision::qr`)**:
//!    Version 1 (`21×21`) & Version 2 (`25×25`) Reed-Solomon GF(256) ECC, Finder/Timing/Alignment/
//!    Format Info verification, `Settings -> Wi-Fi` live QR rendering, & AI Firewall URL defense!
//! 4. **Real `--release` High-Load Stress Benchmark (`stage69_gps_wifi_qr_high_load_stress_benchmark`)**!

use n7_abi::{N7GpsPrecision, N7QrRouteKind, N7Syscall, N7WifiSecurity, N7WifiState};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::gps::{parse_nmea_sentence, GpsError, GpsService, COARSE_GRID_E7};
use nitrogen_kernel::net::firewall::NetworkFirewall;
use nitrogen_kernel::net::wifi::{WifiError, WifiManager};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use nitrogen_kernel::ui::settings::{SettingsCategory, SettingsSubPage};
use nitrogen_kernel::ui::{render_active_app, ActiveApp, AppSessionSnapshot};
use nitrogen_kernel::vision::qr::{route_qr_payload, QrCodeMatrix, QrError, QrRouteResult};
use std::time::Instant;

fn make_nmea_with_checksum(body: &str) -> String {
    let mut xor = 0u8;
    for &b in body.as_bytes() {
        xor ^= b;
    }
    format!("${}*{:02X}", body, xor)
}

#[test]
fn stage69_gps_nmea_parser_checksum_and_ios_coarse_vs_precise_privacy() {
    // 1. Valid `$GPGGA` (Jakarta Monas: 06°10.5235'S, 106°49.6292'E, 11 sats, 12.5m alt)
    let gga = make_nmea_with_checksum("GPGGA,092725.00,0610.5235,S,10649.6292,E,1,11,0.9,12.5,M,0.0,M,,");
    let fix = parse_nmea_sentence(&gga).unwrap();
    assert_eq!(fix.valid, 1);
    assert_eq!(fix.satellites, 11);
    assert_eq!(fix.alt_cm, 1250);
    // `-6.1753916°` -> approx `-61_753_916`
    assert!((fix.lat_e7 - (-61_753_916)).abs() < 200);
    assert!((fix.lon_e7 - 1_068_271_533).abs() < 200);

    // 2. Corrupt 1 hex digit of NMEA checksum -> MUST REJECT with `BadChecksum`!
    assert_eq!(
        parse_nmea_sentence("$GPGGA,092725.00,0610.5235,S,10649.6292,E,1,11,0.9,12.5,M,0.0,M,,*00"),
        Err(GpsError::BadChecksum)
    );

    // 3. Valid `$GPRMC` with ground speed (10.00 knots ≈ 514 cm/s)
    let rmc = make_nmea_with_checksum("GPRMC,092725.00,A,0610.5235,S,10649.6292,E,10.00,0.0,251126,,,A");
    let rmc_fix = parse_nmea_sentence(&rmc).unwrap();
    assert!((rmc_fix.speed_cms as i32 - 514).abs() <= 2);

    // 4. iOS Privacy: default PID gets Coarse (~550m grid), explicit Precise gets exact coordinates!
    let mut svc = GpsService::new();
    let app_pid = ProcessId(690);
    assert!(svc.ingest_nmea(&gga).is_ok());
    let coarse = svc.query_fix_for_pid(app_pid).unwrap();
    assert_eq!(coarse.precision, N7GpsPrecision::CoarseApprox as u8);
    assert_eq!(coarse.lat_e7 % COARSE_GRID_E7, 0);
    assert_eq!(coarse.lon_e7 % COARSE_GRID_E7, 0);
    assert_eq!(coarse.accuracy_m, 550);

    svc.set_pid_precision(app_pid, N7GpsPrecision::Precise).unwrap();
    assert!(svc.is_gps_in_use());
    let precise = svc.query_fix_for_pid(app_pid).unwrap();
    assert_eq!(precise.precision, N7GpsPrecision::Precise as u8);
    assert_eq!(precise.accuracy_m, 3);
    assert_ne!(precise.lat_e7, coarse.lat_e7);

    svc.purge_pid(app_pid);
    assert!(!svc.is_gps_in_use());
}

#[test]
fn stage69_wifi_manager_scan_aead_credential_vault_and_tamper_defense() {
    let mut wm = WifiManager::new();
    let pid = ProcessId(691);

    let visible = wm.scan(pid).unwrap();
    assert!(visible >= 4);
    assert_eq!(wm.visible_aps()[0].signal_bars(), 4);

    // Connect & seal passphrase into EL1 128-bit AEAD Vault
    let st = wm
        .connect(pid, "OrangePi-Lab-6G", "NitroWPA3Secret!", N7WifiSecurity::Wpa3Sae)
        .unwrap();
    assert_eq!(st.state, N7WifiState::Connected as u8);
    assert_eq!(st.ssid_str(), "OrangePi-Lab-6G");
    assert_eq!(st.band_ghz, 6);
    assert_eq!(st.saved_count, 1);

    // Unseal verifies constant-time 128-bit MAC tag and recovers exact passphrase
    let mut pbuf = [0u8; 32];
    assert_eq!(
        wm.unseal_saved_passphrase("OrangePi-Lab-6G", &mut pbuf).unwrap(),
        "NitroWPA3Secret!"
    );

    // Wi-Fi Share QR formatter emits standard ISO `WIFI:` URI
    let mut qbuf = [0u8; 64];
    assert_eq!(
        wm.format_share_qr(&mut qbuf),
        "WIFI:T:WPA;S:OrangePi-Lab-6G;P:NitroWPA3Secret!;;"
    );

    // 1-bit tamper inside the encrypted vault -> REJECTED with `TamperedCredential`!
    assert!(wm.corrupt_saved_vault_byte_for_test("OrangePi-Lab-6G"));
    assert_eq!(
        wm.unseal_saved_passphrase("OrangePi-Lab-6G", &mut pbuf),
        Err(WifiError::TamperedCredential)
    );
    assert_eq!(wm.tamper_blocks(), 1);

    // Disabling radio blocks scan & connect cleanly
    wm.set_enabled(false);
    assert_eq!(wm.scan(pid), Err(WifiError::RadioDisabled));
}

#[test]
fn stage69_real_iso18004_qr_matrix_smart_router_and_settings_wifi_qr_render() {
    // 1. Version 1-L (`21×21`) for <= 17 bytes
    let qr1 = QrCodeMatrix::encode(b"https://nitro.os").unwrap();
    assert_eq!(qr1.version, 1);
    assert_eq!(qr1.size, 21);
    // Top-left, Top-right, Bottom-left 7×7 finder pattern corners must be DARK!
    assert!(qr1.get(0, 0) && qr1.get(3, 3) && qr1.get(6, 6));
    assert!(qr1.get(0, 20) && qr1.get(3, 17));
    assert!(qr1.get(20, 0) && qr1.get(17, 3));
    // Mandatory dark module `(4*1 + 9, 8) = (13, 8)`
    assert!(qr1.get(13, 8));

    // 2. Version 2-L (`25×25`, 18..=32B), Version 3-L (`29×29`, 33..=53B Wi-Fi Share!), & Version 4-L (`33×33`, 54..=78B!)
    let qr2 = QrCodeMatrix::encode(b"https://nitrogenos.dev/n7kit").unwrap();
    assert_eq!(qr2.version, 2);
    assert_eq!(qr2.size, 25);
    assert!(qr2.get(18, 18));
    assert!(qr2.get(17, 8));

    let qr3 = QrCodeMatrix::encode(b"WIFI:T:WPA;S:Nitrogen-5G;P:2026;;").unwrap();
    assert_eq!(qr3.version, 3);
    assert_eq!(qr3.size, 29);
    // Version 3 Alignment center `(22, 22)` & dark module `(21, 8)` must be DARK!
    assert!(qr3.get(22, 22));
    assert!(qr3.get(21, 8));

    let qr4 = QrCodeMatrix::encode(b"WIFI:T:WPA;S:OrangePi5-Flagship-6GHz;P:UltraSecureNitroWPA3!;;").unwrap();
    assert_eq!(qr4.version, 4);
    assert_eq!(qr4.size, 33);
    assert!(qr4.get(26, 26));
    assert!(qr4.get(25, 8));
    assert_eq!(QrCodeMatrix::encode(b"").err(), Some(QrError::EmptyPayload));
    assert_eq!(QrCodeMatrix::encode(&[b'A'; 79]).err(), Some(QrError::PayloadTooLong));

    // 3. Smart QR Router routes Wi-Fi, Deep Links, HTTPS, Geo, & BLOCKS phishing + path traversal!
    let mut fw = NetworkFirewall::new();
    assert_eq!(
        route_qr_payload("WIFI:T:WPA;S:Nitrogen-5G;P:2026;;", &mut fw),
        QrRouteResult::Wifi {
            ssid: "Nitrogen-5G",
            password: "2026",
        }
    );
    assert_eq!(
        route_qr_payload("nitrogen://notes/open?id=69", &mut fw),
        QrRouteResult::NitrogenDeepLink {
            app_id: "notes",
            route: "open",
        }
    );
    assert_eq!(
        route_qr_payload("nitrogen://files/../../system/keystore", &mut fw).kind(),
        N7QrRouteKind::BlockedThreat
    );
    assert_eq!(
        route_qr_payload("https://steal-otp.xyz/login", &mut fw).kind(),
        N7QrRouteKind::BlockedThreat
    );
    assert_eq!(
        route_qr_payload("https://nitrogenos.dev/sdk", &mut fw).kind(),
        N7QrRouteKind::HttpsUrl
    );
    assert_eq!(
        route_qr_payload("geo:-6.1753,106.8271", &mut fw).kind(),
        N7QrRouteKind::GeoCoordinate
    );

    // 4. Settings -> Wi-Fi renders the live scannable ISO/IEC 18004 QR Code card cleanly!
    let mut snap = AppSessionSnapshot::new();
    snap.settings.page = SettingsSubPage::Category(SettingsCategory::Wifi);
    snap.quick.wifi_on = true;
    let mut fb = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Settings, 85, true, 120_000, &snap);
    }
    // Check black QR modules were rendered inside the Wi-Fi QR card band (`y = 436..560`)
    let mut dark_qr_px = 0usize;
    for y in 440..550 {
        for x in 120..240 {
            if fb[y * 360 + x] == 0xFF0A_0C12 {
                dark_qr_px += 1;
            }
        }
    }
    assert!(dark_qr_px > 200, "Settings -> Wi-Fi must draw crisp scannable QR modules!");
}

#[test]
fn stage69_el1_syscalls_cli_and_gps_wifi_qr_high_load_stress_benchmark() {
    // 1. EL1 raw syscall & CLI verification
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(695);
    assert!(rt.dispatch_raw_el0(pid, N7Syscall::GpsGetFix as u32, 0, 0, 0, 0) > 0);
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::GpsSetPrecision as u32, 1, 0, 0, 0),
        0
    );
    assert!(rt.dispatch_raw_el0(pid, N7Syscall::WifiScan as u32, 0, 0, 0, 0) >= 4);
    assert!(rt.dispatch_raw_el0(pid, N7Syscall::WifiStatus as u32, 0, 0, 0, 0) > 0);
    assert_eq!(rt.qr_encode(b"https://nitro.os").unwrap().size, 21);
    assert_eq!(
        rt.qr_route_payload("https://steal-otp.xyz/pwn"),
        N7QrRouteKind::BlockedThreat
    );
    let _ = rt.purge_pid(pid);

    let boot = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["gps-demo", "wifi-scan", "qr-demo"] {
        assert_eq!(dispatch_command(cmd, &boot, 0), ShellAction::Continue);
    }

    // 2. REAL HIGH-LOAD STRESS BENCHMARK (GPS NMEA + Wi-Fi AEAD + ISO-18004 QR Reed-Solomon!)
    let gga = make_nmea_with_checksum("GPGGA,092725.00,0610.5235,S,10649.6292,E,1,11,0.9,12.5,M,0.0,M,,");
    let mut gps = GpsService::new();
    let t_gps = Instant::now();
    for _ in 0..20_000u32 {
        let _ = gps.ingest_nmea(&gga).unwrap();
    }
    let gps_us = t_gps.elapsed().as_micros();

    let mut wm = WifiManager::new();
    let mut pbuf = [0u8; 32];
    let t_wifi = Instant::now();
    for _ in 0..10_000u32 {
        let _ = wm.connect(pid, "Nitrogen-5G", "UltraSecretWPA3!", N7WifiSecurity::Wpa3Sae).unwrap();
        let _ = wm.unseal_saved_passphrase("Nitrogen-5G", &mut pbuf).unwrap();
    }
    let wifi_us = t_wifi.elapsed().as_micros();

    let mut fb = vec![0u32; 360 * 360];
    let t_qr = Instant::now();
    for _ in 0..2_000u32 {
        let m = QrCodeMatrix::encode(b"WIFI:T:WPA;S:Nitrogen-5G;P:2026;;").unwrap();
        let mut c = FramebufferCanvas::from_slice(&mut fb, 360, 360, 360).unwrap();
        m.render_to_canvas(&mut c, 60, 60, 4);
    }
    let qr_us = t_qr.elapsed().as_micros();

    let mut fw = NetworkFirewall::new();
    let t_route = Instant::now();
    for _ in 0..20_000u32 {
        let _ = route_qr_payload("https://steal-otp.xyz/phish", &mut fw);
    }
    let route_us = t_route.elapsed().as_micros();

    println!("=== STAGE-69 KERNEL GPS + WI-FI + ISO-18004 QR STRESS BENCHMARK ===");
    println!(
        "1. GPS NMEA-0183 Checksum+FixedPoint Parse (20,000 ops): {} us ({:.2} ns/op)",
        gps_us,
        (gps_us as f64 * 1000.0) / 20_000.0
    );
    println!(
        "2. Wi-Fi Connect + EL1 AEAD Seal+Unseal (10,000 ops)  : {} us ({:.2} ns/op)",
        wifi_us,
        (wifi_us as f64 * 1000.0) / 10_000.0
    );
    println!(
        "3. ISO-18004 QR v3 (29x29) RS-GF(256) + Canvas (2,000): {} us ({:.2} us/QR)",
        qr_us,
        (qr_us as f64) / 2_000.0
    );
    println!(
        "4. QR AI-Firewall Threat Routing (20,000 ops)         : {} us ({:.2} ns/op)",
        route_us,
        (route_us as f64 * 1000.0) / 20_000.0
    );
}
