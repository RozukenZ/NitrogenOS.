//! Stage-9 integration tests verifying `ramfb` portrait display constants/hooks and `demo-el0`/`screen-home` shell commands.

/*
 Test suite Stage-9 memastikan seluruh hook grafis `ramfb` (360x640 XRGB8888) serta command baru
 `demo-el0` dan `screen-home` di `NitrogenSH` lolos bersih di host sebelum dijalankan langsung
 pada QEMU ARM64!

 NOTE: Lompatan hardware nyata `EL1 -> EL0` (`eret` + `svc #0`) dan jendela layar HP potret
       360x640 diverifikasi live saat menjalankan `.\scripts\run-qemu-aarch64.ps1`.
 FUTURE FIX: Tambah simulasi sentuhan VirtIO-Input di Stage-10 untuk navigasi UI layar sentuh!
                "Layar nyala, EL0 meluncur!"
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
