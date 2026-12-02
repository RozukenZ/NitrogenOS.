//! Stage-8 integration tests verifying Hardware MMU/GICv2 abstraction hooks & `irq` shell command.

/*
 Stage-8 test suite confirming hardware MMU hooks (`is_hardware_mmu_active`), GICv2 IRQ counter
 (`hardware_irq_tick_count`), and the shiny `irq` command in `NitrogenSH` play nice without
 blowing up the host test suite!

 NOTE: Real bare-metal `SCTLR_EL1.M=1` & 100Hz `GICv2 PPI #30` ignition is verified live in
       QEMU ARM64 via `.\scripts\run-qemu-aarch64.ps1`.
 FUTURE FIX: Add preemptive IRQ context-switch tests between 2 EL0 tasks in Stage-9.
                "MMU + 100Hz GICv2 locked and loaded!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch;
use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

#[test]
fn stage8_hw_mmu_and_gic_irq_hooks_and_shell_irq_command_work_cleanly() {
    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();

    // On host stub, MMU/GIC hooks safely report inactive/0 without executing EL1 assembly.
    assert!(!arch::is_hardware_mmu_active());
    assert_eq!(arch::hardware_irq_tick_count(), 0);

    // `irq` and upgraded `sysinfo` commands dispatch cleanly in NitrogenSH.
    assert_eq!(dispatch_command("irq", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(
        dispatch_command("sysinfo", &boot_info, boot_cnt),
        ShellAction::Continue
    );
}
