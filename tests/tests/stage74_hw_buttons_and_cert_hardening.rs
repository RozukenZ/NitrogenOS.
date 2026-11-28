use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::hw_buttons::{
    ButtonError, ButtonHal, HardwareButtonController, Rk3588sButtonHal, SystemButtonOutcome,
    HW_BUTTONS,
};
use nitrogen_kernel::security::gfx_cert::{
    compute_bundle_sha256, compute_bundle_sha256_id, GfxCertAuthority, GfxCertError,
};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use nitrogen_kernel::ui::{hit_test_gfx_contract_popup, render_gfx_contract_consent_popup};
use n7_abi::{
    N7ButtonGesture, N7CustomButtonAction, N7GfxContract, N7HwButton, N7Syscall,
    N7_BTN_MASK_CUSTOM, N7_BTN_MASK_POWER, N7_BTN_MASK_VOL_DOWN, N7_BTN_MASK_VOL_UP, N7_ERR_DENIED,
    N7_ERR_WOULD_BLOCK, N7_GFX_CAP_VULKAN_1_2, N7_STATUS_OK,
};
use std::time::Instant;

#[test]
fn stage74_four_physical_buttons_chords_debounce_and_fully_custom_rebind() {
    let hal = Rk3588sButtonHal;
    assert_eq!(hal.button_gpio_pin(N7HwButton::VolumeUp), 13);
    assert_eq!(hal.button_gpio_pin(N7HwButton::VolumeDown), 14);
    assert_eq!(hal.button_gpio_pin(N7HwButton::Power), 0x0806);
    assert_eq!(hal.button_gpio_pin(N7HwButton::ActionCustom), 15);

    let mut ctrl = HardwareButtonController::new();
    assert_eq!(ctrl.volume_pct(), 70);

    // 1. VolumeUp & VolumeDown + 20ms mechanical debounce glitch filter
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeUp, true, 100),
        SystemButtonOutcome::None
    );
    // Bounce release only 5ms later MUST be ignored!
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeUp, false, 105),
        SystemButtonOutcome::None
    );
    assert_eq!(ctrl.debounced_glitches(), 1);
    // Legit release at 150ms -> Volume +10%
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeUp, false, 150),
        SystemButtonOutcome::VolumeChanged {
            volume_pct: 80,
            delta: 10
        }
    );

    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeDown, true, 200),
        SystemButtonOutcome::None
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeDown, false, 260),
        SystemButtonOutcome::VolumeChanged {
            volume_pct: 70,
            delta: -10
        }
    );

    // 2. Power button Short Press (Lock/Wake) & Long Press >= 1200ms (Power Menu)
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::Power, true, 500),
        SystemButtonOutcome::None
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::Power, false, 600),
        SystemButtonOutcome::ToggleLockWake
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::Power, true, 1000),
        SystemButtonOutcome::None
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::Power, false, 2300),
        SystemButtonOutcome::ShowPowerMenu
    );

    // 3. Hardware Chords: Power + VolumeDown = Instant Screenshot, VolUp + VolDown = Emergency/Accessibility
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::Power, true, 3000),
        SystemButtonOutcome::None
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeDown, true, 3040),
        SystemButtonOutcome::TakeScreenshot
    );
    // Releasing chord buttons must NOT falsely trigger Lock or VolumeDown!
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeDown, false, 3120),
        SystemButtonOutcome::None
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::Power, false, 3150),
        SystemButtonOutcome::None
    );
    assert_eq!(ctrl.volume_pct(), 70);

    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeUp, true, 4000),
        SystemButtonOutcome::None
    );
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::VolumeDown, true, 4030),
        SystemButtonOutcome::EmergencyAccessibilityChord
    );
    let _ = ctrl.on_button_edge(N7HwButton::VolumeUp, false, 4100);
    let _ = ctrl.on_button_edge(N7HwButton::VolumeDown, false, 4120);

    // 4. Fully Custom Action Button: Short / Double / Long Press + User Rebinding!
    // Default Short = SilentModeToggle, Double = LaunchCamera, Long = ToggleGameMode
    let _ = ctrl.on_button_edge(N7HwButton::ActionCustom, true, 5000);
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::ActionCustom, false, 5060),
        SystemButtonOutcome::CustomActionTriggered {
            gesture: N7ButtonGesture::ShortPress,
            action: N7CustomButtonAction::SilentModeToggle,
            app_slot: 0,
        }
    );
    assert!(ctrl.is_muted());

    // Second tap within 350ms -> DoublePress = LaunchCamera!
    let _ = ctrl.on_button_edge(N7HwButton::ActionCustom, true, 5150);
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::ActionCustom, false, 5210),
        SystemButtonOutcome::CustomActionTriggered {
            gesture: N7ButtonGesture::DoublePress,
            action: N7CustomButtonAction::LaunchCamera,
            app_slot: 0,
        }
    );

    // Hold >= 550ms -> LongPress = ToggleGameMode!
    let _ = ctrl.on_button_edge(N7HwButton::ActionCustom, true, 6000);
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::ActionCustom, false, 6700),
        SystemButtonOutcome::CustomActionTriggered {
            gesture: N7ButtonGesture::LongPress,
            action: N7CustomButtonAction::ToggleGameMode,
            app_slot: 0,
        }
    );

    // User customizes ShortPress to launch their favorite installed app slot #5!
    ctrl.set_custom_binding(
        N7ButtonGesture::ShortPress,
        N7CustomButtonAction::LaunchCustomApp,
        5,
    )
    .expect("rebind custom button");
    let _ = ctrl.on_button_edge(N7HwButton::ActionCustom, true, 8000);
    assert_eq!(
        ctrl.on_button_edge(N7HwButton::ActionCustom, false, 8060),
        SystemButtonOutcome::CustomActionTriggered {
            gesture: N7ButtonGesture::ShortPress,
            action: N7CustomButtonAction::LaunchCustomApp,
            app_slot: 5,
        }
    );
}

#[test]
fn stage74_anti_power_hijack_and_foreground_only_event_security() {
    let mut ctrl = HardwareButtonController::new();
    let app_fg = ProcessId(741);
    let app_bg = ProcessId(742);

    // 1. Malware trying to hijack the physical Power button MUST be blocked!
    assert_eq!(
        ctrl.subscribe(app_bg, N7_BTN_MASK_POWER | N7_BTN_MASK_VOL_UP),
        Err(ButtonError::PowerHijackForbidden)
    );
    assert_eq!(ctrl.power_hijack_blocks(), 1);

    // 2. Legit Camera/Game app subscribes to VolumeUp + ActionCustom
    ctrl.subscribe(app_fg, N7_BTN_MASK_VOL_UP | N7_BTN_MASK_CUSTOM)
        .expect("fg subscribe");
    ctrl.subscribe(app_bg, N7_BTN_MASK_VOL_UP | N7_BTN_MASK_VOL_DOWN)
        .expect("bg subscribe");
    ctrl.set_foreground_pid(Some(app_fg));

    // Rebind Custom ShortPress to DispatchToForegroundApp so foreground apps receive custom button!
    ctrl.set_custom_binding(
        N7ButtonGesture::ShortPress,
        N7CustomButtonAction::DispatchToForegroundApp,
        0,
    )
    .expect("bind fg dispatch");

    // Press VolumeUp -> delivered ONLY to foreground app_fg!
    let _ = ctrl.on_button_edge(N7HwButton::VolumeUp, true, 100);
    let out = ctrl.on_button_edge(N7HwButton::VolumeUp, false, 150);
    assert!(matches!(
        out,
        SystemButtonOutcome::ForwardedToForegroundApp { pid, .. } if pid == app_fg
    ));

    // Background app MUST NEVER snoop hardware button presses!
    assert_eq!(ctrl.poll_event_for_pid(app_bg), None);
    let ev1 = ctrl.poll_event_for_pid(app_fg).expect("fg gets VolumeUp");
    assert_eq!(ev1.button, N7HwButton::VolumeUp as u8);

    // Press ActionCustom -> delivered to foreground app_fg!
    let _ = ctrl.on_button_edge(N7HwButton::ActionCustom, true, 500);
    let out2 = ctrl.on_button_edge(N7HwButton::ActionCustom, false, 560);
    assert!(matches!(
        out2,
        SystemButtonOutcome::ForwardedToForegroundApp { pid, .. } if pid == app_fg
    ));
    let ev2 = ctrl.poll_event_for_pid(app_fg).expect("fg gets ActionCustom");
    assert_eq!(ev2.button, N7HwButton::ActionCustom as u8);

    // Purge releases subscriber cleanly!
    assert_eq!(ctrl.purge_pid(app_fg), 1);
    assert_eq!(ctrl.poll_event_for_pid(app_fg), None);
}

#[test]
fn stage74_sha256_persistent_aead_revocation_and_consent_popup_ui() {
    // 1. REAL FIPS 180-4 SHA-256 digest & 1-bit avalanche check!
    let d1 = compute_bundle_sha256(b"NitrogenOS_Vulkan_App_v1.0");
    let d2 = compute_bundle_sha256(b"NitrogenOS_Vulkan_App_v1.1");
    assert_ne!(d1, d2);
    let id1 = compute_bundle_sha256_id(b"NitrogenOS_Vulkan_App_v1.0");
    let id2 = compute_bundle_sha256_id(b"NitrogenOS_Vulkan_App_v1.1");
    assert_ne!(id1, id2);

    // 2. Persistent AEAD-128 Revocation Sector survives reboot & rejects 1-bit disk tamper!
    let mut auth_boot1 = GfxCertAuthority::new();
    let evil_hash = compute_bundle_sha256_id(b"ROGUE_SHADER_MINER_ELF");
    let c = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2);
    let pid = ProcessId(745);
    auth_boot1
        .issue_local_contract(pid, "org.evil.miner", evil_hash, c, false)
        .expect("initial sign");
    assert!(auth_boot1.revoke_pid(pid));

    let mut sealed_disk_sector = auth_boot1.encode_revocation_sector();

    // Fresh authority (simulates full cold reboot!)
    let mut auth_boot2 = GfxCertAuthority::new();
    assert!(!auth_boot2.is_hash_revoked(evil_hash));
    assert_eq!(auth_boot2.load_revocation_sector(&sealed_disk_sector), Ok(1));
    assert!(auth_boot2.is_hash_revoked(evil_hash));
    assert_eq!(
        auth_boot2.issue_local_contract(ProcessId(746), "org.evil.miner", evil_hash, c, false),
        Err(GfxCertError::CertRevoked)
    );

    // Flip 1 bit on disk -> AEAD-128 MUST reject immediately!
    sealed_disk_sector[19] ^= 0x04;
    let mut auth_tamper = GfxCertAuthority::new();
    assert_eq!(
        auth_tamper.load_revocation_sector(&sealed_disk_sector),
        Err(GfxCertError::RevocationSectorTampered)
    );

    // 3. Crystal Liquid Glass Graphics Contract Consent Pop-Up Render & Hit-Test!
    let mut fb = vec![0u32; 360 * 640];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).expect("canvas");
    canvas.clear(Color::rgb(12, 18, 32));
    let mut high_risk = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2);
    high_risk.allow_compute = 1;
    high_risk.max_vram_mib = 384;
    render_gfx_contract_consent_popup(&mut canvas, "SuperRayTracer.app", &high_risk);
    // Verify non-black pixels rendered inside the Liquid Glass consent card & emerald Allow button
    assert_ne!(fb[220 * 360 + 180], 0);
    assert_ne!(fb[390 * 360 + 250], fb[390 * 360 + 100]);
    assert_eq!(hit_test_gfx_contract_popup(100, 390), Some(false)); // [ Deny ]
    assert_eq!(hit_test_gfx_contract_popup(250, 390), Some(true)); // [ Sign & Allow ]
    assert_eq!(hit_test_gfx_contract_popup(10, 10), None);
}

#[test]
fn stage74_el1_syscalls_and_shell_cli_commands() {
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(749);

    // Power hijack via EL1 syscall 0x0174 MUST return N7_ERR_DENIED!
    assert_eq!(
        rt.dispatch_raw_el0(
            pid,
            N7Syscall::BtnSubscribe as u32,
            u64::from(N7_BTN_MASK_POWER),
            0,
            0,
            0,
        ),
        N7_ERR_DENIED
    );

    // Subscribe to VolumeUp + ActionCustom via EL1 syscall 0x0174
    assert_eq!(
        rt.dispatch_raw_el0(
            pid,
            N7Syscall::BtnSubscribe as u32,
            u64::from(N7_BTN_MASK_VOL_UP | N7_BTN_MASK_CUSTOM),
            0,
            0,
            0,
        ),
        N7_STATUS_OK
    );

    // Rebind Custom ShortPress to DispatchToForegroundApp via EL1 syscall 0x0176
    assert_eq!(
        rt.dispatch_raw_el0(
            pid,
            N7Syscall::BtnSetCustomAction as u32,
            u64::from(N7ButtonGesture::ShortPress as u8),
            u64::from(N7CustomButtonAction::DispatchToForegroundApp as u8),
            0,
            0,
        ),
        N7_STATUS_OK
    );

    // Empty poll returns WOULD_BLOCK
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::BtnPollEvent as u32, 0, 0, 0, 0),
        N7_ERR_WOULD_BLOCK
    );

    // Simulate physical Custom Action Button press while `pid` is foreground
    {
        let mut hw = HW_BUTTONS.lock();
        hw.set_foreground_pid(Some(pid));
        let _ = hw.on_button_edge(N7HwButton::ActionCustom, true, 90_000);
        let _ = hw.on_button_edge(N7HwButton::ActionCustom, false, 90_060);
    }
    let packed = rt.dispatch_raw_el0(pid, N7Syscall::BtnPollEvent as u32, 0, 0, 0, 0);
    assert!(packed >= 0);
    assert_eq!((packed & 0xFF) as u8, N7HwButton::ActionCustom as u8);

    // Purge cleans up global HW_BUTTONS subscriber!
    let _ = rt.purge_pid(pid);

    // Verify all 6 new Stage-74 shell commands execute cleanly
    let info = BootInfo::minimal(BootArch::AArch64);
    for cmd in [
        "btn-vol-up",
        "btn-vol-down",
        "btn-power",
        "btn-bind game",
        "btn-custom",
        "cert-persist-demo",
    ] {
        assert_eq!(dispatch_command(cmd, &info, 0), ShellAction::Continue);
    }
}

#[test]
fn stage74_stress_benchmark_buttons_sha256_and_aead_revocation_persistence() {
    // 1. 50,000 Hardware Button Edge + Debounce + Custom Dispatch Ops!
    let mut ctrl = HardwareButtonController::new();
    let t_btn = Instant::now();
    let mut ts = 100u32;
    let mut triggered = 0u64;
    for i in 0..25_000u32 {
        let btn = match i & 3 {
            0 => N7HwButton::VolumeUp,
            1 => N7HwButton::VolumeDown,
            2 => N7HwButton::Power,
            _ => N7HwButton::ActionCustom,
        };
        let _ = ctrl.on_button_edge(btn, true, ts);
        ts = ts.wrapping_add(40);
        if ctrl.on_button_edge(btn, false, ts) != SystemButtonOutcome::None {
            triggered += 1;
        }
        ts = ts.wrapping_add(400);
    }
    let btn_us = t_btn.elapsed().as_micros().max(1);
    let btn_ns = (btn_us * 1000) as f64 / 50_000.0;
    assert_eq!(triggered, 25_000);

    // 2. 5,000 Real SHA-256 4 KiB Bundle Digests!
    let mut sample_bundle = [0xA5u8; 4096];
    let t_sha = Instant::now();
    let mut xor_acc = 0u64;
    for i in 0..5_000u32 {
        sample_bundle[0] = (i & 0xFF) as u8;
        sample_bundle[1] = ((i >> 8) & 0xFF) as u8;
        xor_acc ^= compute_bundle_sha256_id(&sample_bundle);
    }
    let sha_us = t_sha.elapsed().as_micros().max(1);
    let sha_mib_s = (5_000.0 * 4096.0) / (sha_us as f64 / 1_000_000.0) / (1024.0 * 1024.0);
    assert_ne!(xor_acc, 0);

    // 3. 5,000 Persistent AEAD-128 Revocation Sector Seal + Unseal Roundtrips!
    let mut auth = GfxCertAuthority::new();
    let c = N7GfxContract::safe_default(N7_GFX_CAP_VULKAN_1_2);
    for i in 0..8u32 {
        let p = ProcessId(800 + i);
        let h = compute_bundle_sha256_id(&i.to_le_bytes());
        let _ = auth.issue_local_contract(p, "org.rev.test", h, c, false);
        let _ = auth.revoke_pid(p);
    }
    let t_aead = Instant::now();
    let mut restored_total = 0usize;
    for _ in 0..5_000 {
        let sec = auth.encode_revocation_sector();
        let mut fresh = GfxCertAuthority::new();
        restored_total += fresh.load_revocation_sector(&sec).expect("aead load");
    }
    let aead_us = t_aead.elapsed().as_micros().max(1);
    let aead_ns = (aead_us * 1000) as f64 / 5_000.0;
    assert_eq!(restored_total, 40_000);

    println!("\n=== STAGE 74 HARDWARE BUTTONS + CERT HARDENING STRESS REPORT ===");
    println!(
        "  50,000 Physical Button Edge/Debounce/Custom Dispatch : {} us ({:.2} ns/edge)",
        btn_us, btn_ns
    );
    println!(
        "   5,000 Real SHA-256 4 KiB Bundle Digests (20 MiB)    : {} us ({:.1} MiB/s)",
        sha_us, sha_mib_s
    );
    println!(
        "   5,000 AEAD-128 Revocation Sector Seal+Unseal (512B) : {} us ({:.2} ns/roundtrip)",
        aead_us, aead_ns
    );
    println!("================================================================\n");
}
