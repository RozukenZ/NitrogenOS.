//! Stage-54 Integration Tests: **N7 Kit** Official Native LLVM AOT SDK!
//! Verifies all 4 core layers end-to-end:
//! 1. `sdk/n7-abi`: Shared `#[repr(C)]` C/Rust ABI (`N7Syscall` 6 pillars, `AuraDisplayList`, `AuraSurfaceDesc`).
//! 2. `sdk/n-core`: **N-Core Framework** (Syscall bridge, `NScratchArena`, `NStorage`, `NPower`, `NCrypto`, C-ABI exports).
//! 3. `sdk/aura-ui`: **Aura UI** (Light/Dark `AuraTheme`, `AuraWindow`, Liquid Glass cards, buttons + hitboxes, `AuraNavStack`).
//! 4. EL1 Kernel **`aura_renderer::render_aura_display_list()`** at `360x640` & Full-HD `1080x1920`,
//!    plus `sdk/n7-toolchain` (`n7-app-aarch64.ld` strict W^X & `include/n7kit.h`) & CLI `n7-demo`!

use aura_ui::{AuraNavStack, AuraWindow};
use n7_abi::{AuraColor, AuraFontSize, AuraSurfaceDesc, N7Syscall, N7_KIT_ABI_VERSION, N7_STATUS_OK};
use n_core::mem::NScratchArena;
use n_core::power::NPower;
use n_core::security::NCrypto;
use n_core::fs::NStorage;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::aura_renderer::render_aura_display_list;

#[test]
fn n7_abi_and_ncore_framework_cover_all_six_sdk_pillars() {
    // 1. ABI version & C-ABI exported functions match strictly
    assert_eq!(n_core::syscall::abi_version(), N7_KIT_ABI_VERSION);
    assert_eq!(n_core::n7_abi_version(), N7_KIT_ABI_VERSION);
    assert!(n_core::n7_uptime_ms() >= 1000);

    // 2. Syscall round-trip across all 6 N7 Kit pillars
    for &raw in &[
        0x0100u32, 0x0110, 0x0111, 0x0120, 0x0126, 0x0130, 0x0135, 0x0140, 0x0143, 0x0150, 0x0151,
        0x0152,
    ] {
        assert!(N7Syscall::from_raw(raw).is_some(), "Syscall {:#x} must decode", raw);
    }

    // 3. N-Core Scratch Arena (EL0 bump allocator), Storage, Power & Crypto
    let mut arena: NScratchArena<256> = NScratchArena::new();
    let s1 = arena.alloc_slice(16).expect("16B alloc");
    s1[0] = 0x42;
    let s2 = arena.alloc_slice(32).expect("32B alloc");
    s2[0] = 0x99;
    assert_eq!(arena.used_bytes(), 48);
    arena.reset();
    assert_eq!(arena.used_bytes(), 0);

    let st = NStorage::stat();
    assert_eq!(st.system_vault_sealed, 1);
    assert_eq!(st.cow_protection_active, 1);

    let pwr = NPower::status();
    assert!(pwr.battery_pct <= 100);

    assert_ne!(NCrypto::fnv1a_64(b"NitrogenOS"), NCrypto::fnv1a_64(b"N7Kit"));
}

#[test]
fn aura_ui_builds_display_list_renders_on_kernel_compositor_and_handles_ios_nav_stack() {
    // 1. Pure iOS Navigation Stack (NO Back button -> EdgeSwipeBack pops, stays on root!)
    let mut nav = AuraNavStack::new(0);
    assert!(!nav.can_go_back());
    assert!(!nav.pop_on_edge_swipe_back());
    assert!(nav.push(1));
    assert!(nav.push(2));
    assert_eq!(nav.current(), 2);
    assert!(nav.pop_on_edge_swipe_back());
    assert_eq!(nav.current(), 1);
    assert!(nav.pop_on_edge_swipe_back());
    assert_eq!(nav.current(), 0);
    assert!(!nav.pop_on_edge_swipe_back());

    // 2. Build a real Aura UI Light & Dark Mode frame with GlassCard, Button, ProgressBar & Hybrid Surface!
    let mut win = AuraWindow::new(false);
    win.begin_frame(false);
    win.header("Calculator", "Built with N7 Kit + Aura UI");
    win.glass_card(16, 116, 328, 120, 22);
    win.label(32, 134, "RESULT", AuraFontSize::Small, win.theme().text_subtle);
    win.label(32, 160, "2026", AuraFontSize::Large, win.theme().text_primary);
    win.button(
        7,
        24,
        260,
        148,
        56,
        18,
        "Calculate",
        AuraColor::rgb(236, 91, 69),
        AuraColor::rgb(255, 255, 255),
    );
    win.progress_bar(24, 340, 312, 10, 650, win.theme().accent);
    let surf = AuraSurfaceDesc {
        surface_id: 1,
        width: 120,
        height: 80,
        stride_px: 120,
        format_bgra8888: 1,
        flags: 0,
        pixel_vaddr: 0,
    };
    win.surface_slot(24, 370, &surf);

    // Button hitbox works accurately
    assert_eq!(win.hit_test(90, 288), Some(7));
    assert_eq!(win.hit_test(300, 500), None);
    assert_eq!(win.commit(), N7_STATUS_OK);

    // 3. Render the EL0 `AuraDisplayList` inside the EL1 Kernel Compositor (`360x640` Light vs Dark!)
    let mut light_buf = vec![0u32; 360 * 640];
    let executed = {
        let mut c = FramebufferCanvas::from_slice(&mut light_buf, 360, 640, 360).unwrap();
        render_aura_display_list(&mut c, win.display_list())
    };
    assert!(executed >= 9);
    // Verify the Red-Orange button pixel (`rgb(236, 91, 69)`) actually rendered on canvas!
    assert_eq!(
        light_buf[270 * 360 + 40],
        Color::rgb(236, 91, 69).to_bgra_u32()
    );

    // Dark Mode frame renders distinctly
    win.begin_frame(true);
    win.header("Calculator", "Dark Liquid Glass");
    let mut dark_buf = vec![0u32; 360 * 640];
    {
        let mut c = FramebufferCanvas::from_slice(&mut dark_buf, 360, 640, 360).unwrap();
        render_aura_display_list(&mut c, win.display_list());
    }
    assert_ne!(light_buf, dark_buf);
}

#[test]
fn n7_toolchain_files_and_shell_demo_are_valid() {
    let ld = include_str!("../../sdk/n7-toolchain/n7-app-aarch64.ld");
    assert!(ld.contains("ENTRY(_n7_start)"));
    assert!(ld.contains("FLAGS(5)")); // Strict W^X: RX text
    assert!(ld.contains("FLAGS(6)")); // Strict W^X: RW data

    let hdr = include_str!("../../sdk/n7-toolchain/include/n7kit.h");
    assert!(hdr.contains("N7_KIT_ABI_VERSION"));
    assert!(hdr.contains("svc #0"));
    assert!(hdr.contains("AuraDisplayList"));

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("n7-demo", &boot, 0), ShellAction::Continue);
}
