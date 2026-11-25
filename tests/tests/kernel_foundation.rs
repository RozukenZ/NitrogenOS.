//! Integration tests verifying Stage-0 NitrogenOS kernel foundations and AI Security Guard policy.

use nitrogen_kernel::boot::{BootArch, BootError, BootInfo, BOOT_INFO_MAGIC};
use nitrogen_kernel::mm::{EarlyMemorySummary, MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};
use nitrogen_kernel::security::ai_engine::BootstrapNeuralPolicy;
use nitrogen_kernel::security::policy::{
    BehaviorEvent, BinaryOrigin, EnforcementVerdict, ProcessId, ProcessSecurityContext,
    ProtectedPathClass, SecurityPolicyConfig, ThreatClass,
};
use nitrogen_kernel::security::AiSecurityGuard;
use nitrogen_kernel::sync::SpinLock;

#[test]
fn boot_info_validation_accepts_valid_and_rejects_corrupt_handoff() {
    let valid = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(valid.magic, BOOT_INFO_MAGIC);
    assert!(valid.validate().is_ok());

    let mut bad_magic = valid;
    bad_magic.magic = 0xDEAD_BEEF;
    assert_eq!(bad_magic.validate(), Err(BootError::InvalidMagic(0xDEAD_BEEF)));

    let mut bad_arch = valid;
    bad_arch.arch = BootArch::Unknown;
    assert_eq!(bad_arch.validate(), Err(BootError::UnsupportedArch));
}

#[test]
fn early_memory_map_computes_usable_frames_and_alignment() {
    let addr = PhysAddr::new(0x0010_0123);
    assert!(!addr.is_page_aligned());
    assert_eq!(addr.align_down().as_u64(), 0x0010_0000);
    assert_eq!(addr.align_up().as_u64(), 0x0010_0000 + PAGE_SIZE);

    let regions = [
        MemoryRegion {
            base: PhysAddr::new(0x0010_0000),
            length: 4 * 1024 * 1024,
            kind: MemoryKind::Usable,
        },
        MemoryRegion {
            base: PhysAddr::new(0x0050_0000),
            length: 512 * 1024,
            kind: MemoryKind::KernelImage,
        },
        MemoryRegion {
            base: PhysAddr::new(0x0100_0000),
            length: 8 * 1024 * 1024,
            kind: MemoryKind::Usable,
        },
    ];

    let summary = EarlyMemorySummary::from_regions(&regions);
    assert_eq!(summary.usable_region_count, 2);
    assert_eq!(summary.total_usable_bytes, 12 * 1024 * 1024);
    assert_eq!(summary.total_reserved_bytes, 512 * 1024);
    assert_eq!(summary.usable_frames, (12 * 1024 * 1024) / PAGE_SIZE);
}

#[test]
fn spinlock_provides_exclusive_access_and_try_lock_semantics() {
    let lock = SpinLock::new(41u32);
    {
        let mut guard = lock.lock();
        assert!(lock.try_lock().is_none());
        *guard += 1;
    }
    assert_eq!(*lock.try_lock().expect("lock should be free after drop"), 42);
}

#[test]
fn sideloaded_normal_app_runs_freely_without_restriction() {
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let sideloaded_app = ProcessSecurityContext {
        pid: ProcessId(101),
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        prior_strikes: 0,
    };

    let resp = guard.evaluate_and_enforce(&sideloaded_app, &BehaviorEvent::NormalActivity);
    assert_eq!(resp.assessment.verdict, EnforcementVerdict::Allow);
    assert_eq!(resp.assessment.classification, ThreatClass::Benign);
    assert!(!resp.containment.task_halted);
    assert!(!guard.containment().is_task_halted(sideloaded_app.pid));
    assert!(guard
        .containment()
        .can_write_protected_path(sideloaded_app.pid, ProtectedPathClass::UserPhotosAndDocs));
}

#[test]
fn cracked_app_with_ransomware_triggers_instant_halt_vault_lock_and_force_purge() {
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let cracked_ransomware = ProcessSecurityContext {
        pid: ProcessId(666),
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        prior_strikes: 0,
    };

    // Rapid high-entropy mass file encryption burst.
    let attack = BehaviorEvent::MassFileOverwrite {
        files_modified: 48,
        window_ms: 800,
        high_entropy_ratio_pct: 92,
    };

    let resp = guard.evaluate_and_enforce(&cracked_ransomware, &attack);
    assert_eq!(resp.assessment.verdict, EnforcementVerdict::InstantHaltAndPurge);
    assert_eq!(resp.assessment.classification, ThreatClass::Ransomware);
    assert!(resp.containment.task_halted);
    assert!(resp.containment.vault_write_locked);
    assert!(resp.containment.purge_enqueued);

    // Process is immediately halted and blocked from touching user data.
    assert!(guard.containment().is_task_halted(cracked_ransomware.pid));
    assert!(!guard.containment().can_write_protected_path(
        cracked_ransomware.pid,
        ProtectedPathClass::UserPhotosAndDocs
    ));

    // A force-purge order with binary wipe and snapshot rollback is queued.
    assert_eq!(guard.containment().pending_purge_count(), 1);
    let order = guard
        .containment_mut()
        .pop_next_purge()
        .expect("purge order must be queued");
    assert_eq!(order.pid, cracked_ransomware.pid);
    assert_eq!(order.classification, ThreatClass::Ransomware);
    assert!(order.wipe_binary);
    assert!(order.revoke_capabilities);
    assert!(order.request_snapshot_rollback);
}

#[test]
fn trojan_dropper_and_kernel_tamper_trigger_halt_and_purge() {
    let mut guard = AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    );
    guard.activate();

    let trojan_ctx = ProcessSecurityContext {
        pid: ProcessId(701),
        origin: BinaryOrigin::UnknownUnsigned,
        background_mode: true,
        prior_strikes: 0,
    };
    let trojan_resp = guard.evaluate_and_enforce(
        &trojan_ctx,
        &BehaviorEvent::UnauthorizedPayloadDrop {
            executable_mem_write: true,
            persistence_hook: true,
        },
    );
    assert_eq!(
        trojan_resp.assessment.verdict,
        EnforcementVerdict::InstantHaltAndPurge
    );
    assert_eq!(
        trojan_resp.assessment.classification,
        ThreatClass::TrojanDropper
    );
    assert!(guard.containment().is_task_halted(trojan_ctx.pid));

    let tamper_ctx = ProcessSecurityContext {
        pid: ProcessId(702),
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        prior_strikes: 0,
    };
    let tamper_resp = guard.evaluate_and_enforce(
        &tamper_ctx,
        &BehaviorEvent::ProtectedPathAccess {
            path_class: ProtectedPathClass::SecurityGuardCore,
            write_attempt: true,
        },
    );
    assert_eq!(
        tamper_resp.assessment.verdict,
        EnforcementVerdict::InstantHaltAndPurge
    );
    assert_eq!(
        tamper_resp.assessment.classification,
        ThreatClass::KernelTamper
    );
    assert!(guard.containment().is_task_halted(tamper_ctx.pid));
    assert_eq!(guard.containment().pending_purge_count(), 2);
}
