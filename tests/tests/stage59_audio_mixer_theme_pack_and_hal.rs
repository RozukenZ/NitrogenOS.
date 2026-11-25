//! Stage-59 Verification:
//! 1. **Unified Low-Latency Audio Graph Mixer**: `<10 ms` (`5.80 ms`) 4-bus stereo mixing,
//!    Q8 gain + soft saturation clipping, & microphone capture ring!
//! 2. **Global On-the-Fly Theme Pack Engine (`.ntheme`)**: Binary `NTHM` v1 encode/parse, FNV-1a
//!    integrity check (rejects tampered blobs!), & zero-restart preset switching!
//! 3. **Zero-Cost HAL Traits & Capability-Gated `DirectHwCapController`**: Allows `SystemCore`
//!    DVFS / 120Hz tuning while strictly blocking untrusted/sideloaded apps!

use n7_abi::{N7Syscall, N7_STATUS_OK};
use n_core::peripheral::{NAudioStream, NDirectHw};
use nitrogen_kernel::audio::mixer::{AudioBusId, UnifiedAudioGraphMixer, MIXER_QUANTUM_FRAMES};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::hal::{
    DirectHwCapController, DirectHwError, DvfsProfile, CAP_DIRECT_HW_DISPLAY_HZ, CAP_DIRECT_HW_DVFS,
};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::theme_engine::{
    apply_ntheme_blob, apply_preset, current_theme, BuiltinThemePreset, GlobalThemePack,
    ThemePackError, NTHEME_PACK_BYTES,
};

#[test]
fn stage59_unified_low_latency_audio_mixer_under_10ms_and_mic_capture() {
    // 256 stereo frames @ 44.1 kHz = 5.8 ms (< 10.0 ms!)
    let latency_tenths = UnifiedAudioGraphMixer::quantum_latency_tenths_ms();
    assert!(latency_tenths < 100, "Mixer quantum must be < 10.0 ms, got {}.{} ms", latency_tenths / 10, latency_tenths % 10);
    assert_eq!(MIXER_QUANTUM_FRAMES, 256);

    let mut mx = UnifiedAudioGraphMixer::new();
    mx.configure_bus(AudioBusId::Music, true, 128, false); // 0.5x gain
    mx.configure_bus(AudioBusId::SystemUiHaptics, true, 256, false); // 1.0x gain
    mx.configure_bus(AudioBusId::AppSfx, true, 256, true); // muted!

    let music = [20_000i16; 32]; // 0.5x -> 10_000
    let ui = [25_000i16; 32]; // 1.0x -> 25_000 -> sum = 35_000 -> clamps cleanly to i16::MAX (32767)!
    let sfx = [-10_000i16; 32]; // muted -> ignored!
    let mut out = [0i16; 32];
    let n = mx.mix_quantum([Some(&music), None, Some(&ui), Some(&sfx)], &mut out);
    assert_eq!(n, 32);
    assert_eq!(out[0], i16::MAX);
    assert_eq!(mx.total_quanta_mixed(), 1);

    // Microphone capture ring works cleanly
    let mic_in = [100i16, -200, 300, -400];
    assert_eq!(mx.push_mic_capture(&mic_in), 4);
    assert_eq!(mx.read_mic_capture(), &mic_in);
}

#[test]
fn stage59_global_ntheme_pack_on_the_fly_roundtrip_and_tamper_rejection() {
    let neon = GlobalThemePack::preset(BuiltinThemePreset::CyberNeon);
    let mut blob = neon.encode_ntheme();
    assert_eq!(blob.len(), NTHEME_PACK_BYTES);

    let parsed = GlobalThemePack::parse_ntheme(&blob).expect("Valid .ntheme must parse cleanly!");
    assert_eq!(parsed.name_str(), "Cyber Neon");
    assert_eq!(parsed.accent_rgb, [56, 189, 248]);
    assert_eq!(parsed.anim_speed_pct, 135);

    // Apply on-the-fly with zero restart!
    let applied = apply_ntheme_blob(&blob).unwrap();
    assert_eq!(current_theme().name_str(), applied.name_str());

    // 1-bit tamper in `.ntheme` pack MUST fail checksum verification!
    blob[23] ^= 0x01;
    assert_eq!(
        GlobalThemePack::parse_ntheme(&blob),
        Err(ThemePackError::ChecksumMismatch)
    );

    // Restore default preset cleanly
    let _ = apply_preset(BuiltinThemePreset::NitrogenDefault);
    assert_eq!(current_theme().name_str(), "Nitrogen Default");
}

#[test]
fn stage59_direct_hw_cap_controller_enforces_system_only_and_cli_commands() {
    let mut ctrl = DirectHwCapController::new();
    let sys_pid = ProcessId(1);
    let app_pid = ProcessId(205);

    // SystemCore with explicit capabilities succeeds!
    let st = ctrl
        .set_dvfs_profile(
            sys_pid,
            BinaryOrigin::SystemCore,
            CAP_DIRECT_HW_DVFS,
            DvfsProfile::Flagship120Hz,
        )
        .unwrap();
    assert_eq!(st.profile, DvfsProfile::Flagship120Hz);
    assert_eq!(st.profile.big_core_mhz(), 2400);
    assert_eq!(st.profile.gpu_mhz(), 1000);

    let st2 = ctrl
        .set_display_refresh_hz(sys_pid, BinaryOrigin::SystemCore, CAP_DIRECT_HW_DISPLAY_HZ, 120)
        .unwrap();
    assert_eq!(st2.display_hz, 120);

    // Invalid refresh rate rejected!
    assert_eq!(
        ctrl.set_display_refresh_hz(sys_pid, BinaryOrigin::SystemCore, CAP_DIRECT_HW_DISPLAY_HZ, 75),
        Err(DirectHwError::InvalidRefreshRate)
    );

    // Sideloaded app denied even if it claims capabilities!
    assert_eq!(
        ctrl.set_dvfs_profile(
            app_pid,
            BinaryOrigin::Sideloaded,
            CAP_DIRECT_HW_DVFS,
            DvfsProfile::EcoBattery
        ),
        Err(DirectHwError::CapabilityDenied)
    );

    // Verify new Stage-59 syscalls, N-Core wrappers, & CLI commands!
    assert_eq!(N7Syscall::from_raw(0x0114), Some(N7Syscall::ThemeApply));
    assert_eq!(N7Syscall::from_raw(0x0145), Some(N7Syscall::AudioMixWrite));
    assert_eq!(N7Syscall::from_raw(0x0156), Some(N7Syscall::DirectHwConfig));
    assert_eq!(NAudioStream::write_mixed_bus(0, &[0i16; 8]), N7_STATUS_OK);
    assert_eq!(NDirectHw::set_dvfs_and_refresh(2, 120), N7_STATUS_OK);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("mixer-demo", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("theme-pack neon", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("theme-pack default", &boot, 1), ShellAction::Continue);
    assert_eq!(dispatch_command("hw-cap", &boot, 1), ShellAction::Continue);
}
