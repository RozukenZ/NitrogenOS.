//! Stage-63 Verification:
//! 1. **Visual Live `.ntheme` Picker in `Settings -> Wallpaper & Style`**:
//!    Renders all 4 presets (`Nitrogen Default`, `Cyber Neon`, `Emerald Forest`, `Midnight Gold`),
//!    switches live accent color on-the-fly with ZERO restart, and restores clean default!
//! 2. **On-Device `RKNN 6.0 TOPS` INT8 Quantized Neural Inference Engine (`bsp::rknn_npu`)**:
//!    Runs real `i8 × i8 -> i32` 2-layer MLP threat classification across 3 NPU cores + offline
//!    Nitrogen Intelligence intent router + CLI `rknn-demo`!

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::bsp::rk3588s::RK3588S_RKNN_NPU_BASE;
use nitrogen_kernel::bsp::rknn_npu::{
    AiAssistantIntent, RknnNpuEngine, RknnThreatClass, RKNN_CORE_COUNT, RKNN_PEAK_TOPS_X10,
};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::settings::{SettingsCategory, SettingsSubPage};
use nitrogen_kernel::ui::theme_engine::{apply_preset, current_theme, BuiltinThemePreset};
use nitrogen_kernel::ui::{render_active_app, ActiveApp, AppSessionSnapshot};

#[test]
fn stage63_live_visual_ntheme_picker_updates_settings_accent_without_restart() {
    let mut snap = AppSessionSnapshot::new();
    snap.settings.page = SettingsSubPage::Category(SettingsCategory::WallpaperAndStyle);

    // Apply `CyberNeon` on-the-fly and verify Settings Wallpaper & Style renders with live accent!
    let neon = apply_preset(BuiltinThemePreset::CyberNeon);
    assert_eq!(neon.name_str(), "Cyber Neon");
    assert_eq!(current_theme().accent_rgb, [56, 189, 248]);

    let mut fb_neon = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_neon, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Settings, 85, true, 720_000, &snap);
    }

    // Switch to `MidnightGold` on-the-fly -> framebuffer accent pixels change immediately!
    let gold = apply_preset(BuiltinThemePreset::MidnightGold);
    assert_eq!(gold.name_str(), "Midnight Gold");
    snap.quick.dark_mode = true;
    let mut fb_gold = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_gold, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Settings, 85, true, 720_000, &snap);
    }
    assert_ne!(fb_neon, fb_gold);

    // Always restore default theme so other tests stay deterministic!
    let _ = apply_preset(BuiltinThemePreset::NitrogenDefault);
    assert_eq!(current_theme().name_str(), "Nitrogen Default");
}

#[test]
fn stage63_rknn_6_tops_int8_neural_inference_and_offline_assistant_intents() {
    let mut npu = RknnNpuEngine::new();
    assert_eq!(npu.mmio_base(), RK3588S_RKNN_NPU_BASE);
    assert_eq!(RKNN_CORE_COUNT, 3);
    assert_eq!(RKNN_PEAK_TOPS_X10, 60); // 6.0 TOPS

    // 1. Clean sideloaded app -> BenignApp on NPU Core 0!
    let benign = npu.infer_threat_int8(&[5, 12, 0, 0, 10, 0, 2, 0]);
    assert_eq!(benign.class, RknnThreatClass::BenignApp);
    assert_eq!(benign.npu_core_used, 0);
    assert!(benign.confidence_pct >= 55);

    // 2. Ransomware (high file writes + 96% entropy) -> CriticalMalware on NPU Core 1!
    let ransom = npu.infer_threat_int8(&[100, 96, 30, 10, 80, 20, 40, 25]);
    assert_eq!(ransom.class, RknnThreatClass::CriticalMalware);
    assert_eq!(ransom.npu_core_used, 1);

    // 3. Kernel W^X exploit -> CriticalMalware on NPU Core 2!
    let exploit = npu.infer_threat_int8(&[0, 10, 90, 20, 90, 100, 30, 100]);
    assert_eq!(exploit.class, RknnThreatClass::CriticalMalware);
    assert_eq!(exploit.npu_core_used, 2);

    // 4. Offline Nitrogen Intelligence zero-cloud intent classification!
    assert_eq!(npu.classify_assistant_intent("Aktifkan Dark Mode"), AiAssistantIntent::ToggleDarkMode);
    assert_eq!(npu.classify_assistant_intent("Buka Calculator dong"), AiAssistantIntent::OpenCalculator);
    assert_eq!(npu.classify_assistant_intent("Open HTTPS Browser"), AiAssistantIntent::OpenBrowser);
    assert_eq!(npu.classify_assistant_intent("Hemat battery eco"), AiAssistantIntent::EnableBatteryEco);
    assert_eq!(npu.classify_assistant_intent("Clean frozen zRAM"), AiAssistantIntent::CleanFrozenRam);
    assert_eq!(npu.classify_assistant_intent("Cek AI Guard aman?"), AiAssistantIntent::CheckSecurityStatus);
    assert!(npu.total_inferences() >= 9);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("rknn-demo", &boot, 1), ShellAction::Continue);
}
