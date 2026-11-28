use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::haptics::{HapticEngine, HapticPreset, HapticWaveform, HAPTIC_MAX_DURATION_MS};
use nitrogen_kernel::ipc::binder::{BinderError, BinderIntentBroker, IntentAction};
use nitrogen_kernel::ipc::clipboard::{
    ClipboardError, ClipboardMime, SecureClipboard, SENSITIVE_CLIPBOARD_TTL_MS,
};
use nitrogen_kernel::security::enclave::{
    BiometricKind, EnclaveError, SecureEnclaveKeymaster, SECURE_ENCLAVE,
};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use n7_abi::{N7Syscall, N7_ERR_AUTH_FAILED, N7_ERR_DENIED};
use std::time::Instant;

#[test]
fn stage78_secure_enclave_unique_keymaster_and_biometric_lockout() {
    let mut dev_a = SecureEnclaveKeymaster::new_unprovisioned();
    let mut dev_b = SecureEnclaveKeymaster::new_unprovisioned();

    // 1. Two distinct devices MUST get completely different Hardware UID keys!
    let fp_a = dev_a.provision_unique_device_key(0x1111_2222);
    let fp_b = dev_b.provision_unique_device_key(0x3333_4444);
    assert_ne!(fp_a, fp_b);
    let sub_a = dev_a.derive_app_subkey(ProcessId(100), b"chat_db").unwrap();
    let sub_b = dev_b.derive_app_subkey(ProcessId(100), b"chat_db").unwrap();
    let sub_a2 = dev_a.derive_app_subkey(ProcessId(101), b"chat_db").unwrap();
    assert_ne!(sub_a, sub_b);
    assert_ne!(sub_a, sub_a2);

    // 2. AEAD-128 Provisioning Sector #14 survives cold reboot & rejects 1-bit tamper!
    let mut sec = dev_a.seal_key_sector().expect("seal key");
    let mut restored = SecureEnclaveKeymaster::new_unprovisioned();
    restored.load_key_sector(&sec).expect("load key");
    assert_eq!(restored.derive_app_subkey(ProcessId(100), b"chat_db").unwrap(), sub_a);
    sec[10] ^= 0x01;
    assert_eq!(restored.load_key_sector(&sec), Err(EnclaveError::SectorTampered));

    // 3. Biometric Auth Broker: template enroll -> valid token -> 5-fail hardware lockout -> PIN reset!
    dev_a.enroll_biometric(BiometricKind::FaceId, b"3D_DEPTH_FACE_MESH", 78).unwrap();
    let tok = dev_a
        .authenticate_biometric(ProcessId(200), BiometricKind::FaceId, b"3D_DEPTH_FACE_MESH", 1000)
        .expect("face ok");
    assert_eq!(dev_a.validate_bio_token(ProcessId(200), tok.token_id, 15_000), Ok(()));
    assert_eq!(dev_a.validate_bio_token(ProcessId(201), tok.token_id, 15_000), Err(EnclaveError::TokenExpiredOrInvalid));
    assert_eq!(dev_a.validate_bio_token(ProcessId(200), tok.token_id, 40_000), Err(EnclaveError::TokenExpiredOrInvalid));

    for attempt in 0..4 {
        assert_eq!(
            dev_a.authenticate_biometric(ProcessId(200), BiometricKind::FaceId, b"FAKE_PHOTO", 2000 + attempt),
            Err(EnclaveError::BiometricMismatch)
        );
    }
    // 5th failed attempt triggers hardware lockout!
    assert_eq!(
        dev_a.authenticate_biometric(ProcessId(200), BiometricKind::FaceId, b"FAKE_PHOTO", 2005),
        Err(EnclaveError::BiometricLockedOut)
    );
    assert!(dev_a.is_locked_out());
    // Even real face is rejected until Lock Screen PIN resets lockout!
    assert_eq!(
        dev_a.authenticate_biometric(ProcessId(200), BiometricKind::FaceId, b"3D_DEPTH_FACE_MESH", 2006),
        Err(EnclaveError::BiometricLockedOut)
    );
    dev_a.reset_lockout_with_pin();
    assert!(dev_a
        .authenticate_biometric(ProcessId(200), BiometricKind::FaceId, b"3D_DEPTH_FACE_MESH", 2007)
        .is_ok());
}

#[test]
fn stage78_anti_snoop_clipboard_binder_fd_passing_and_haptics() {
    // 1. Anti-Snoop Clipboard: blocks background snoop, fires iOS paste banner, auto-scrubs password after 60s!
    let mut cb = SecureClipboard::new();
    let app_bank = ProcessId(301);
    let app_chat = ProcessId(302);
    let spyware_bg = ProcessId(666);

    cb.set_foreground_pid(Some(app_bank));
    cb.write(app_bank, ClipboardMime::SensitivePassword, b"OTP-778899", 1000).unwrap();

    let mut buf = [0u8; 32];
    // Background spyware MUST be blocked!
    assert_eq!(cb.read(spyware_bg, 1005, &mut buf), Err(ClipboardError::BackgroundSnoopBlocked));
    assert_eq!(cb.snoop_blocks(), 1);

    // Same app reads -> NO cross-app banner
    let r_same = cb.read(app_bank, 1010, &mut buf).unwrap();
    assert!(!r_same.notify_user_banner);
    assert_eq!(&buf[..r_same.bytes_copied], b"OTP-778899");

    // Different foreground app reads -> iOS-style Paste Attribution Banner = true!
    cb.set_foreground_pid(Some(app_chat));
    let r_cross = cb.read(app_chat, 5000, &mut buf).unwrap();
    assert!(r_cross.notify_user_banner);
    assert_eq!(r_cross.source_pid, app_bank);

    // After 60s TTL -> sensitive password is automatically zero-scrubbed!
    assert_eq!(
        cb.read(app_chat, 1000 + SENSITIVE_CLIPBOARD_TTL_MS, &mut buf),
        Err(ClipboardError::EmptyOrExpired)
    );

    // 2. Zero-Trust Binder/XPC Intent + Single-File Scoped FD Passing!
    let mut binder = BinderIntentBroker::new();
    let (iid, gid) = binder
        .send_intent(
            app_bank,
            app_chat,
            IntentAction::ShareFile,
            "nitrogen://share/receipt",
            Some(("/storage/emulated/0/Documents/receipt.pdf", true, 50_000)),
        )
        .expect("send intent");
    let gid = gid.expect("grant id");
    let intent = binder.recv_intent(app_chat).expect("recv");
    assert_eq!(intent.intent_id, iid);
    assert_eq!(intent.attached_grant_id, Some(gid));

    // Target reads shared file cleanly, CANNOT write (read_only), CANNOT use after expiry, and 3rd party spyware DENIED!
    assert_eq!(
        binder.verify_fd_grant(app_chat, gid, false, 10_000).unwrap().path_str(),
        "/storage/emulated/0/Documents/receipt.pdf"
    );
    assert_eq!(binder.verify_fd_grant(app_chat, gid, true, 10_000), Err(BinderError::AccessDeniedOrExpired));
    assert_eq!(binder.verify_fd_grant(spyware_bg, gid, false, 10_000), Err(BinderError::AccessDeniedOrExpired));
    assert_eq!(binder.verify_fd_grant(app_chat, gid, false, 50_001), Err(BinderError::AccessDeniedOrExpired));
    let _ = binder.purge_pid(app_bank);

    // 3. LRA Haptic Waveform Engine (presets + safety cap + Haptics-Off mute)!
    let mut hap = HapticEngine::new();
    let wf = hap.play_preset(HapticPreset::CustomButtonDetent).expect("detent");
    assert_eq!(wf.duration_ms, 10);
    let capped = hap
        .play_custom(HapticWaveform {
            duration_ms: 9999,
            amplitude_pct: 255,
            freq_hz: 500,
            pulses: 99,
        })
        .expect("capped");
    assert_eq!(capped.duration_ms, HAPTIC_MAX_DURATION_MS);
    assert_eq!(capped.amplitude_pct, 100);
    assert_eq!(capped.pulses, 5);
    hap.set_enabled(false);
    assert_eq!(hap.play_preset(HapticPreset::LightClick), None);
}

#[test]
fn stage78_el1_syscalls_and_shell_cli_commands() {
    // Provision & enroll global enclave for syscall test
    {
        let mut enc = SECURE_ENCLAVE.lock();
        enc.provision_unique_device_key(0x7878_0001);
        enc.enroll_biometric(BiometricKind::Fingerprint, b"USER_BIO_TEMPLATE_OK", 99).unwrap();
        enc.reset_lockout_with_pin();
    }

    let mut rt = N7KernelRuntime::new();
    let pid_a = ProcessId(788);
    let pid_b = ProcessId(789);

    // Biometric auth syscall (0 = valid, 1 = mismatch)
    let tok = rt.dispatch_raw_el0(pid_a, N7Syscall::BioAuthenticate as u32, 0, 0, 0, 0);
    assert!(tok > 0);
    assert_eq!(
        rt.dispatch_raw_el0(pid_a, N7Syscall::BioAuthenticate as u32, 0, 1, 0, 0),
        N7_ERR_AUTH_FAILED
    );

    // Clipboard foreground write -> background read DENIED -> foreground cross-app read sets banner bit!
    nitrogen_kernel::ipc::clipboard::SECURE_CLIPBOARD
        .lock()
        .set_foreground_pid(Some(pid_a));
    assert!(rt.dispatch_raw_el0(pid_a, N7Syscall::ClipboardWrite as u32, 0, 0, 0, 0) > 0);
    assert_eq!(
        rt.dispatch_raw_el0(pid_b, N7Syscall::ClipboardRead as u32, 0, 0, 0, 0),
        N7_ERR_DENIED
    );
    nitrogen_kernel::ipc::clipboard::SECURE_CLIPBOARD
        .lock()
        .set_foreground_pid(Some(pid_b));
    let packed_clip = rt.dispatch_raw_el0(pid_b, N7Syscall::ClipboardRead as u32, 0, 0, 0, 0);
    assert_eq!((packed_clip >> 16) & 1, 1); // iOS-style Paste Banner flag set!

    // BinderSendIntent + HapticPlay syscalls
    let binder_res = rt.dispatch_raw_el0(pid_a, N7Syscall::BinderSendIntent as u32, u64::from(pid_b.0), 1, 1, 0);
    assert!(binder_res > 0 && (binder_res >> 16) > 0);
    assert_eq!(rt.dispatch_raw_el0(pid_a, N7Syscall::HapticPlay as u32, 3, 0, 0, 0), 12);

    let _ = rt.purge_pid(pid_a);
    let _ = rt.purge_pid(pid_b);

    let info = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["enclave-demo", "clip-demo", "binder-demo", "haptic-demo"] {
        assert_eq!(dispatch_command(cmd, &info, 0), ShellAction::Continue);
    }
}

#[test]
fn stage78_stress_benchmark_enclave_clipboard_binder_and_haptics() {
    // 1. 10,000x Secure Enclave SHA-256 Per-App Subkey Derivations + Bio Verifies!
    let mut enc = SecureEnclaveKeymaster::new_unprovisioned();
    enc.provision_unique_device_key(0x7800_9999);
    enc.enroll_biometric(BiometricKind::Fingerprint, b"REAL_THUMB_TEMPLATE", 1).unwrap();
    let t_enc = Instant::now();
    let mut acc = 0u64;
    for i in 0..10_000u32 {
        let tok = enc
            .authenticate_biometric(ProcessId(i), BiometricKind::Fingerprint, b"REAL_THUMB_TEMPLATE", u64::from(i))
            .unwrap();
        acc ^= u64::from(tok.token_id);
    }
    let enc_us = t_enc.elapsed().as_micros().max(1);
    let enc_ns = (enc_us * 1000) as f64 / 10_000.0;
    assert_ne!(acc, 0);

    // 2. 20,000x Anti-Snoop Clipboard Write + Cross-App Read + Snoop Block!
    let mut cb = SecureClipboard::new();
    let mut buf = [0u8; 64];
    let t_cb = Instant::now();
    for i in 0..20_000u64 {
        cb.set_foreground_pid(Some(ProcessId(1)));
        cb.write(ProcessId(1), ClipboardMime::PlainText, b"https://nitrogenos.org", i).unwrap();
        let _ = cb.read(ProcessId(666), i, &mut buf); // Snoop blocked!
        cb.set_foreground_pid(Some(ProcessId(2)));
        let r = cb.read(ProcessId(2), i, &mut buf).unwrap();
        assert!(r.notify_user_banner);
    }
    let cb_us = t_cb.elapsed().as_micros().max(1);
    let cb_ns = (cb_us * 1000) as f64 / 20_000.0;

    // 3. 20,000x Binder/XPC Intent + Scoped FD Grant + Verify + Purge Cycles!
    let mut binder = BinderIntentBroker::new();
    let t_bi = Instant::now();
    for i in 0..20_000u64 {
        let (_, gid) = binder
            .send_intent(
                ProcessId(10),
                ProcessId(20),
                IntentAction::ShareFile,
                "nitrogen://share/f",
                Some(("/storage/emulated/0/DCIM/a.jpg", true, i + 1000)),
            )
            .unwrap();
        let _ = binder.recv_intent(ProcessId(20)).unwrap();
        let _ = binder.verify_fd_grant(ProcessId(20), gid.unwrap(), false, i).unwrap();
        let _ = binder.purge_pid(ProcessId(10));
    }
    let bi_us = t_bi.elapsed().as_micros().max(1);
    let bi_ns = (bi_us * 1000) as f64 / 20_000.0;

    // 4. 50,000x LRA Haptic Waveform Preset Dispatches (black_box)!
    let mut hap = HapticEngine::new();
    let t_hap = Instant::now();
    let mut dur_sum = 0u64;
    for i in 0..50_000u32 {
        let p = HapticPreset::from_raw((i % 6) as u8).unwrap();
        if let Some(wf) = hap.play_preset(std::hint::black_box(p)) {
            dur_sum += u64::from(wf.duration_ms);
        }
    }
    let hap_us = t_hap.elapsed().as_micros().max(1);
    let hap_ns = (hap_us * 1000) as f64 / 50_000.0;
    assert!(dur_sum > 0);

    println!("\n=== STAGE 78 SECURE ENCLAVE, CLIPBOARD, BINDER/XPC & HAPTICS STRESS REPORT ===");
    println!(
        " 10,000x Secure Enclave Salted SHA-256 Biometric Auth : {} us ({:.2} ns/auth)",
        enc_us, enc_ns
    );
    println!(
        " 20,000x Anti-Snoop Clipboard Write+Block+Paste Cycle : {} us ({:.2} ns/cycle)",
        cb_us, cb_ns
    );
    println!(
        " 20,000x Binder/XPC Intent+Scoped FD Grant+Verify     : {} us ({:.2} ns/cycle)",
        bi_us, bi_ns
    );
    println!(
        " 50,000x LRA Taptic Haptic Waveform Preset Dispatch   : {} us ({:.2} ns/play)",
        hap_us, hap_ns
    );
    println!("==============================================================================\n");
}
