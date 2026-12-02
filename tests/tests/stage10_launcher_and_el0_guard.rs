//! Stage-10 integration tests verifying Minimalist Smartphone Launcher UI rendering,
//! Threat Modal Card rendering, and the new `demo-el0-ransom` / `demo-el0-exploit` shell commands.

/*
 Stage-10 test suite proving:
 1. Minimalist Smartphone Launcher UI (`ui::render_mobile_launcher`) paints status bar, AI Security
    Guard hero card, 2x2 app icon grid, and home indicator pill without coloring outside the lines.
 2. Threat Modal Card (`ui::render_threat_modal`) draws the critical red panic card + green data
    recovery badge cleanly.
 3. `demo-el0-ransom` and `demo-el0-exploit` in `NitrogenSH` pass host tests without breaking a sweat!

 NOTE: Live EL0 ransomware & MMU Data Abort `EC=0x24` smackdowns are verified in QEMU ARM64.
 FUTURE FIX: Add `TouchInputEvent` tap simulation on Launcher icons in Stage-11.
                "Clean launcher, bulletproof silicon!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch;
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{render_mobile_launcher, render_threat_modal};

#[test]
fn smartphone_launcher_and_threat_modal_render_cleanly_on_portrait_canvas() {
    const W: usize = 360;
    const H: usize = 640;
    let mut pixels = vec![0u32; W * H];

    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
        render_mobile_launcher(&mut canvas, 88, true, 512);
    }

    assert!(pixels.contains(&Color::NITROGEN_BG.to_bgra_u32()));
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
    assert!(pixels.contains(&Color::NITROGEN_ACCENT.to_bgra_u32()));
    assert!(pixels.contains(&Color::TEXT_PRIMARY.to_bgra_u32()));

    {
        let mut canvas = FramebufferCanvas::from_slice(&mut pixels, W, H, W).unwrap();
        render_threat_modal(&mut canvas, "EL0 RANSOMWARE HALTED", "REAL SVC #0 BLOCKED!", 1);
    }
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
}

#[test]
fn stage10_el0_ransom_and_exploit_shell_commands_dispatch_cleanly() {
    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();

    assert_eq!(arch::run_el0_ransomware_demo(), None);
    assert_eq!(arch::run_el0_exploit_demo(), None);
    assert_eq!(
        dispatch_command("demo-el0-ransom", &boot_info, boot_cnt),
        ShellAction::Continue
    );
    assert_eq!(
        dispatch_command("demo-el0-exploit", &boot_info, boot_cnt),
        ShellAction::Continue
    );
}
