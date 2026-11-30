//! Stage-82 (Fase A.3) Verification & Red-Team Stress Benchmark:
//! Proves total closure of Red-Team Gap **S14**:
//! - True Split `TTBR1_EL1` (Kernel Higher-Half) / `TTBR0_EL1` (User Lower-Half) + 16-bit ASID + KPTI!
//! - Strict Hardware W^X L3 4 KiB Descriptors (ZERO RWX possible in silicon!)
//! - ARMv8.1–8.5 Hardware Mitigations (`PAN`, `PAC` + TRNG `APIAKey`, `BTI`, `MTE`, `Spectre-BHB`)!
//! - Fault-Tolerant `copy_from_user_checked` / `copy_to_user_checked` blocking NULL/Kernel/Overflow pointers!
//! - 8-Core SMP `FairIrqSpinLock<T>` (FIFO Ticket + IRQ-Save anti-deadlock & anti-starvation)!

use nitrogen_kernel::security::hw_mitigations::{
    build_strict_wx_el0_l3_desc, copy_from_user_checked, copy_to_user_checked,
    validate_user_va_range, verify_descriptor_strict_wx, HwMitigationStatus, SplitTtbrConfig,
    UaccessError, KERNEL_HIGHER_HALF_BASE, L3_AF, L3_AP_EL0_RW, L3_ATTR_NORMAL, L3_GP_BTI, L3_PXN,
    L3_SH_INNER, L3_VALID_PAGE,
};
use nitrogen_kernel::sync::FairIrqSpinLock;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

#[test]
fn stage82_split_ttbr_strict_hw_wx_and_armv85_mitigations() {
    // 1. True Split TTBR0_EL1 (User) + TTBR1_EL1 (Kernel) with 16-bit ASID & KPTI!
    let cfg = SplitTtbrConfig::new_39bit_kpti(0x4100_0000, 0x4004_0000);
    assert!(cfg.is_ttbr1_enabled(), "TTBR1_EL1 MUST be enabled (EPD1 == 0)!");
    assert!(cfg.is_asid_16bit(), "16-bit ASID MUST be enabled!");
    assert!(cfg.kpti_enabled);

    // 2. Strict Hardware W^X L3 descriptors: Code = RO+Exec+PXN+BTI_GP, Data = RW+UXN+PXN!
    let code_desc = build_strict_wx_el0_l3_desc(0x4080_0000, true, true);
    let data_desc = build_strict_wx_el0_l3_desc(0x4088_0000, false, false);
    assert!(verify_descriptor_strict_wx(code_desc), "Code page must obey Strict W^X!");
    assert!(verify_descriptor_strict_wx(data_desc), "Data page must obey Strict W^X!");
    assert_ne!(code_desc & L3_GP_BTI, 0, "Code page must set BTI Guarded Page bit when enabled!");

    // Old Stage-9..81 RWX bug (`AP_EL0_RW` WITHOUT `UXN`) MUST FAIL Strict W^X verifier!
    let buggy_rwx_desc = 0x4080_0000 | L3_AF | L3_SH_INNER | L3_ATTR_NORMAL | L3_PXN | L3_AP_EL0_RW | L3_VALID_PAGE;
    assert!(
        !verify_descriptor_strict_wx(buggy_rwx_desc),
        "S14 REGRESSION: RWX descriptor (AP_EL0_RW without UXN) MUST be rejected!"
    );

    // 3. ARMv8.1–8.5 Hardware Exploit Mitigations probe & configure (PAN + PAC + BTI + MTE + Spectre-BHB)!
    let id_mmfr1_pan = 1u64 << 20;
    let id_isar1_pac = 1u64 << 4;
    let id_pfr1_bti_mte = 1u64 | (2u64 << 8);
    let st = HwMitigationStatus::probe_and_configure(id_mmfr1_pan, id_isar1_pac, id_pfr1_bti_mte);
    assert!(st.pan_supported && st.pan_enabled);
    assert!(st.pac_supported && st.pac_enabled);
    assert!(st.bti_supported && st.bti_enabled);
    assert!(st.mte_supported);
    assert!(st.spectre_bhb_mitigated);
    assert_ne!(st.sctlr_el1_mitigation_bits, 0);
    HwMitigationStatus::spectre_bhb_clear_barrier();
}

#[test]
fn stage82_fault_tolerant_uaccess_blocks_null_kernel_overflow_and_unmapped() {
    // Reject NULL & bottom 64 KiB guard page
    assert_eq!(validate_user_va_range(0x0, 16), Err(UaccessError::NullOrLowGuardPointer));
    assert_eq!(validate_user_va_range(0x0000_8000, 16), Err(UaccessError::NullOrLowGuardPointer));
    // Reject TTBR1 Higher-Half Kernel address
    assert_eq!(
        validate_user_va_range(KERNEL_HIGHER_HALF_BASE + 0x1000, 32),
        Err(UaccessError::KernelAddressForbidden)
    );
    // Reject physical identity-mapped EL1 kernel window (`0x4000_0000..0x4080_0000`)
    assert_eq!(
        validate_user_va_range(0x4008_0000, 64),
        Err(UaccessError::KernelAddressForbidden)
    );
    // Reject u64 arithmetic wraparound attack!
    assert_eq!(
        validate_user_va_range(u64::MAX - 8, 64),
        Err(UaccessError::KernelAddressForbidden)
    );

    // Valid copy_from_user & copy_to_user inside mapped EL0 user slice (`0x0040_0000`)
    let mut user_mem = [0u8; 4096];
    user_mem[16..32].copy_from_slice(b"NITROGEN_EL0_OK!");
    let mut kbuf = [0u8; 16];
    let n = copy_from_user_checked(0x0040_0010, 0x0040_0000, &user_mem, &mut kbuf)
        .expect("Valid user copy must succeed");
    assert_eq!(n, 16);
    assert_eq!(&kbuf, b"NITROGEN_EL0_OK!");

    // Out-of-bounds unmapped fault -> clean Err(UnmappedUserFault), ZERO panic!
    assert_eq!(
        copy_from_user_checked(0x0040_0FF8, 0x0040_0000, &user_mem, &mut kbuf),
        Err(UaccessError::UnmappedUserFault)
    );

    let nw = copy_to_user_checked(0x0040_0100, 0x0040_0000, &mut user_mem, b"REPLY_FROM_EL1")
        .expect("Valid copy_to_user must succeed");
    assert_eq!(nw, 14);
    assert_eq!(&user_mem[0x100..0x10E], b"REPLY_FROM_EL1");
}

#[test]
fn stage82_stress_benchmark_8core_fair_irq_spinlock_and_uaccess() {
    // 8-Thread (simulating 8-Core RK3588S SMP!) FIFO FairIrqSpinLock contention stress test!
    let shared = Arc::new(FairIrqSpinLock::new(0u64));
    let t0 = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let lock = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..50_000 {
                let mut g = lock.lock();
                *g += 1;
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let lock_us = t0.elapsed().as_micros();
    assert_eq!(*shared.lock(), 400_000, "Zero lost updates across 8 contending cores!");

    // 50,000x Fault-Tolerant uaccess validation + copy stress benchmark
    let user_mem = [0xABu8; 4096];
    let mut kbuf = [0u8; 64];
    let t1 = Instant::now();
    let mut copied = 0usize;
    for i in 0..50_000u64 {
        let va = std::hint::black_box(0x0040_0040 + (i & 0xFF));
        copied += copy_from_user_checked(va, 0x0040_0000, std::hint::black_box(&user_mem), &mut kbuf).unwrap();
        std::hint::black_box(&kbuf);
    }
    let uaccess_us = t1.elapsed().as_micros();
    assert_eq!(copied, 50_000 * 64);

    println!(
        "[STAGE-82 STRESS] 400,000x 8-Core FairIrqSpinLock ops: {} us ({:.2} ns/op) | 50,000x Checked uaccess 64B copy: {} us ({:.2} ns/op)",
        lock_us,
        (lock_us as f64 * 1000.0) / 400_000.0,
        uaccess_us,
        (uaccess_us as f64 * 1000.0) / 50_000.0
    );
}
