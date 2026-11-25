//! Stage-8 integration tests verifying Hardware MMU/GICv2 abstraction hooks & `irq` shell command.

/*
 Test suite Stage-8 memastikan API hardware MMU (`is_hardware_mmu_active`), counter IRQ GICv2
 (`hardware_irq_tick_count`), serta perintah `irq` baru di `NitrogenSH` terintegrasi rapi tanpa
 merusak host test suite!

 NOTE: Pengujian nyala fisik `SCTLR_EL1.M=1` & `GICv2 PPI #30` 100Hz diverifikasi langsung di
       QEMU ARM64 lewat `.\scripts\run-qemu-aarch64.ps1`.
 FUTURE FIX: Tambah simulasi IRQ preemptive context switch antar 2 task EL0 di Stage-9.
                "MMU + GICv2 100Hz ready!"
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
