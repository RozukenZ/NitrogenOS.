//! Stage-9 integration tests verifying `ramfb` portrait display constants/hooks and `demo-el0`/`screen-home` shell commands.

/*
 Stage-9 test suite making sure all `ramfb` (360x640 XRGB8888) display hooks plus the new
 `demo-el0` and `screen-home` commands in `NitrogenSH` pass clean on host before yeeting them
 onto QEMU ARM64!

 NOTE: Real hardware `EL1 -> EL0` drop (`eret` + `svc #0`) and the 360x640 portrait phone window
       are verified live via `.\scripts\run-qemu-aarch64.ps1`.
 FUTURE FIX: Add VirtIO-Input touch simulation in Stage-10 so we can actually poke the UI!
                "Screen lit, EL0 launched!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch;
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{
    DRM_FORMAT_XRGB8888, RAMFB_HEIGHT, RAMFB_STRIDE_BYTES, RAMFB_WIDTH,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

#[test]
fn stage9_ramfb_portrait_geometry_and_el0_shell_commands_work_cleanly() {
    assert_eq!(RAMFB_WIDTH, 360);
    assert_eq!(RAMFB_HEIGHT, 640);
    assert_eq!(RAMFB_STRIDE_BYTES, 360 * 4);
    assert_eq!(DRM_FORMAT_XRGB8888, 0x3432_5258); // FourCC "XR24"

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();

    assert_eq!(arch::run_el0_userspace_demo(), None);
    assert_eq!(
        dispatch_command("demo-el0", &boot_info, boot_cnt),
        ShellAction::Continue
    );
    assert_eq!(
        dispatch_command("screen-home", &boot_info, boot_cnt),
        ShellAction::Continue
    );
}
