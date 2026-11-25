//! Stage-55 Verification: First Real Native `.app` Bundle (`Calculator.app`)
//! Built 100% with **N7 Kit** (`Aura UI` + `N-Core Framework`), Compiled via LLVM AOT
//! (`aarch64-unknown-none --release` + `n7-app-aarch64.ld`), & Packed by `scripts/n7-pack.ps1`!

use calculator_app::{
    AppLifecycle, CalculatorApp, BUNDLE_ID, BUNDLE_NAME, BTN_0, BTN_1, BTN_2, BTN_3, BTN_4,
    BTN_AC, BTN_ADD, BTN_BKSP, BTN_DIV, BTN_EQ, BTN_HISTORY, BTN_MOD, BTN_MUL, BTN_NEG,
    PAGE_HISTORY, PAGE_MAIN,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::pkg::app_bundle::{
    AppBundleManifest, AppEcosystemRegistry, NAPP_HEADER_BYTES, NITROGEN_SDK_ABI_V1,
};
use nitrogen_kernel::security::policy::BinaryOrigin;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    app_can_edge_swipe_back, apply_ios_edge_swipe_back, render_active_app, ActiveApp,
    AppSessionSnapshot,
};

/// Real ARM64 LLVM-compiled `Calculator.app` bundle packed on disk by `scripts/n7-pack.ps1`!
const REAL_CALCULATOR_APP_BUNDLE: &[u8] = include_bytes!("../../assets/apps/Calculator.app");

#[test]
fn stage55_real_llvm_aot_calculator_app_bundle_parses_and_installs_in_kernel() {
    assert!(
        REAL_CALCULATOR_APP_BUNDLE.len() > NAPP_HEADER_BYTES + 256,
        "Calculator.app must contain the real LLVM-compiled ARM64 ELF64 binary!"
    );

    // 1. Parse, verify FNV-1a checksum, & enforce strict W^X ARM64 ELF64 on the real packed `.app`!
    let (manifest, elf_bytes) = AppBundleManifest::parse_and_verify(REAL_CALCULATOR_APP_BUNDLE)
        .expect("Real LLVM AOT Calculator.app MUST pass NAPP v1 + W^X ELF64 verification!");

    assert_eq!(manifest.app_name(), BUNDLE_NAME);
    assert_eq!(manifest.bundle_id(), BUNDLE_ID);
    assert_eq!(manifest.sdk_min_version, NITROGEN_SDK_ABI_V1);
    assert_eq!(manifest.entry_point, 0x0040_0000);
    assert_eq!(elf_bytes.len(), manifest.elf_len as usize);
    assert_eq!(&elf_bytes[0..4], b"\x7fELF");

    // 2. Install the real bundle directly into NitrogenOS `AppEcosystemRegistry`!
    let mut reg = AppEcosystemRegistry::with_builtin_apps();
    let before = reg.installed_count();
    let installed = reg
        .install_app_bundle(REAL_CALCULATOR_APP_BUNDLE, BinaryOrigin::Sideloaded)
        .expect("Calculator.app must install cleanly into NitrogenOS AppEcosystemRegistry!");

    assert_eq!(reg.installed_count(), before + 1);
    assert_eq!(installed.manifest.app_name(), "Calculator.app");
    assert_eq!(installed.manifest.bundle_id(), "com.nitrogen.calculator");
    assert_eq!(installed.manifest.entry_point, 0x0040_0000);
    assert_eq!(installed.origin, BinaryOrigin::Sideloaded);
}

#[test]
fn stage55_calculator_app_arithmetic_history_edge_swipe_back_and_lifecycle() {
    let mut app = CalculatorApp::new();
    assert_eq!(app.current, 0);
    assert_eq!(app.nav.current(), PAGE_MAIN);
    assert!(!app.can_go_back());

    // 12 + 30 = 42
    assert!(app.on_button(BTN_1));
    assert!(app.on_button(BTN_2));
    assert_eq!(app.current, 12);
    assert!(app.on_button(BTN_ADD));
    assert!(app.on_button(BTN_3));
    assert!(app.on_button(BTN_0));
    assert!(app.on_button(BTN_EQ));
    assert_eq!(app.current, 42);
    assert_eq!(app.history_count, 1);

    // 42 * 2 = 84
    assert!(app.on_button(BTN_MUL));
    assert!(app.on_button(BTN_2));
    assert!(app.on_button(BTN_EQ));
    assert_eq!(app.current, 84);
    assert_eq!(app.history_count, 2);

    // 84 % 10 -> backspace & +/- & div-by-zero safety
    assert!(app.on_button(BTN_MOD));
    assert!(app.on_button(BTN_4));
    assert!(app.on_button(BTN_EQ));
    assert_eq!(app.current, 0);

    assert!(app.on_button(BTN_4));
    assert!(app.on_button(BTN_2));
    assert!(app.on_button(BTN_NEG));
    assert_eq!(app.current, -42);
    assert!(app.on_button(BTN_BKSP));
    assert_eq!(app.current, -4);

    assert!(app.on_button(BTN_DIV));
    assert!(app.on_button(BTN_0));
    assert!(app.on_button(BTN_EQ));
    assert!(app.div_by_zero);

    assert!(app.on_button(BTN_AC));
    assert_eq!(app.current, 0);
    assert!(!app.div_by_zero);

    // Freeze-on-Switch lifecycle hooks preserve state cleanly!
    app.on_freeze();
    app.on_resume();
    assert_eq!(app.freeze_count, 1);
    assert_eq!(app.resume_count, 1);
    assert_eq!(app.history_count, 3);

    // Pure iOS Left-Edge Swipe-Back (`History -> Main`, stays on `Main`!)
    let mut snap = AppSessionSnapshot::new();
    snap.calculator = app;
    assert!(snap.calculator.on_button(BTN_HISTORY));
    assert_eq!(snap.calculator.nav.current(), PAGE_HISTORY);
    assert!(app_can_edge_swipe_back(ActiveApp::Calculator, &snap));

    let next = apply_ios_edge_swipe_back(ActiveApp::Calculator, &mut snap);
    assert_eq!(next, Some(ActiveApp::Calculator));
    assert_eq!(snap.calculator.nav.current(), PAGE_MAIN);
    assert!(!app_can_edge_swipe_back(ActiveApp::Calculator, &snap));
    assert_eq!(apply_ios_edge_swipe_back(ActiveApp::Calculator, &mut snap), None);
}

#[test]
fn stage55_calculator_app_renders_light_and_dark_mode_via_aura_renderer_and_cli() {
    assert_eq!(ActiveApp::Calculator.title(), "CALCULATOR");
    assert_eq!(ActiveApp::Calculator.preview_slot(), Some(7));

    // Render `ActiveApp::Calculator` in Light Mode vs Dark Mode via kernel `aura_renderer`!
    let mut light_buf = vec![0u32; 360 * 640];
    let mut dark_buf = vec![0u32; 360 * 640];

    let mut snap = AppSessionSnapshot::new();
    // Simulate tapping `7` (`x = 18..92, y = 310..370`) via AuraWindow hit-testing!
    assert!(snap.calculator.handle_tap(false, 55, 340));
    assert_eq!(snap.calculator.current, 7);

    snap.quick.dark_mode = false;
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut light_buf, 360, 640, 360).unwrap();
        render_active_app(&mut canvas, ActiveApp::Calculator, 85, true, 720_000, &snap);
    }

    snap.quick.dark_mode = true;
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut dark_buf, 360, 640, 360).unwrap();
        render_active_app(&mut canvas, ActiveApp::Calculator, 85, true, 720_000, &snap);
    }

    // Background pixel at (8, 120) must be bright in Light Mode and OLED-dark in Dark Mode!
    let light_px = light_buf[120 * 360 + 8];
    let dark_px = dark_buf[120 * 360 + 8];
    let light_luma = ((light_px >> 16) & 0xFF) + ((light_px >> 8) & 0xFF) + (light_px & 0xFF);
    let dark_luma = ((dark_px >> 16) & 0xFF) + ((dark_px >> 8) & 0xFF) + (dark_px & 0xFF);
    assert!(light_luma > 600, "Light mode background must be bright, got luma={}", light_luma);
    assert!(dark_luma < 120, "Dark mode background must be OLED dark, got luma={}", dark_luma);

    // CLI `"calc"` command launches `ActiveApp::Calculator` cleanly!
    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("calc", &boot, 1), ShellAction::Continue);
}
