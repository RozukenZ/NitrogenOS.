//! NitrogenOS Active AI Security Guard subsystem.
//!
//! Preserves Android-like freedom to install and run sideloaded software while
//! continuously monitoring runtime behavior and enforcing instant process halt,
//! data vault write-protection, and force purge on detected malware or ransomware.

pub mod ai_engine;
pub mod aslr;
pub mod containment;
pub mod crypto_std;
pub mod ed25519;
pub mod enclave;
pub mod gfx_cert;
pub mod guard_v2;
pub mod hw_mitigations;
pub mod keystore;
pub mod permissions;
pub mod policy;

/*
 KODE LAMA STAGE-0..79 (SPINLOCK BIASA NON-IRQ-SAFE — RISIKO ISR DEADLOCK CELAH S14!):
 // use crate::sync::SpinLock;
 // static GLOBAL_SECURITY_GUARD: SpinLock<AiSecurityGuard<BootstrapNeuralPolicy>> = ...;
 // static GLOBAL_PERMISSIONS: SpinLock<permissions::PermissionTable> = ...;
 //
 // CATATAN AUDIT STAGE-82 (JANGAN ULANGI!):
 // Lock keamanan global yang dapat disentuh dari syscall/IRQ wajib memakai `IrqSpinLock`
 // agar `DAIF.I` di-mask selama critical section (0% risiko self-deadlock!).
 */
use crate::sync::IrqSpinLock;

use self::ai_engine::{BootstrapNeuralPolicy, ThreatClassifier};
use self::containment::{ContainmentEngine, ContainmentOutcome, PurgeOrder};
use self::policy::{
    BehaviorEvent, EnforcementVerdict, ProcessId, ProcessSecurityContext, ProtectedPathClass,
    SecurityPolicyConfig, ThreatAssessment, ThreatClass,
};

/// Combined result returned to kernel hooks after evaluating a behavioral event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardResponse {
    pub assessment: ThreatAssessment,
    pub containment: ContainmentOutcome,
}

/// Core kernel AI Security Guard combining pluggable classification and active containment.
pub struct AiSecurityGuard<C> {
    classifier: C,
    config: SecurityPolicyConfig,
    containment: ContainmentEngine,
    active: bool,
}

impl<C> AiSecurityGuard<C> {
    pub const fn new(classifier: C, config: SecurityPolicyConfig) -> Self {
        Self {
            classifier,
            config,
            containment: ContainmentEngine::new(),
            active: false,
        }
    }

    /// Activates active monitoring and containment hooks.
    pub fn activate(&mut self) {
        self.active = true;
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn config(&self) -> &SecurityPolicyConfig {
        &self.config
    }

    pub fn containment(&self) -> &ContainmentEngine {
        &self.containment
    }

    pub fn containment_mut(&mut self) -> &mut ContainmentEngine {
        &mut self.containment
    }
}

impl<C: ThreatClassifier> AiSecurityGuard<C> {
    /// Evaluates a runtime telemetry event and triggers immediate halt + vault lock + purge
    /// whenever the threat score crosses the critical enforcement threshold.
    pub fn evaluate_and_enforce(
        &mut self,
        ctx: &ProcessSecurityContext,
        event: &BehaviorEvent,
    ) -> GuardResponse {
        // Already-halted processes are never allowed to resume execution.
        if self.containment.is_task_halted(ctx.pid) {
            return GuardResponse {
                assessment: ThreatAssessment {
                    risk_score: 1000,
                    confidence_pct: 100,
                    classification: ThreatClass::Anomalous,
                    verdict: EnforcementVerdict::InstantHaltAndPurge,
                },
                containment: ContainmentOutcome {
                    task_halted: true,
                    vault_write_locked: self.containment.is_user_vault_locked(),
                    purge_enqueued: false,
                },
            };
        }

        let assessment = self.classifier.evaluate(ctx, event, &self.config);

        let containment = if matches!(assessment.verdict, EnforcementVerdict::InstantHaltAndPurge) {
            let task_halted = self.containment.halt_task(ctx.pid);
            let vault_write_locked = self
                .containment
                .lock_protected_domains(assessment.classification);
            let purge_enqueued = self.containment.enqueue_purge(PurgeOrder {
                pid: ctx.pid,
                origin: ctx.origin,
                classification: assessment.classification,
                risk_score: assessment.risk_score,
                wipe_binary: true,
                revoke_capabilities: true,
                request_snapshot_rollback: matches!(
                    assessment.classification,
                    ThreatClass::Ransomware
                ),
            });

            ContainmentOutcome {
                task_halted,
                vault_write_locked,
                purge_enqueued,
            }
        } else {
            ContainmentOutcome::none()
        };

        GuardResponse {
            assessment,
            containment,
        }
    }
}

static GLOBAL_SECURITY_GUARD: IrqSpinLock<AiSecurityGuard<BootstrapNeuralPolicy>> = IrqSpinLock::new(
    AiSecurityGuard::new(
        BootstrapNeuralPolicy::new(),
        SecurityPolicyConfig::default_balanced(),
    ),
);

static GLOBAL_PERMISSIONS: IrqSpinLock<permissions::PermissionTable> =
    IrqSpinLock::new(permissions::PermissionTable::new());

/// Checks first-use permission for `(pkg, resource)` with an O(1) fast path for app-owned files.
pub fn check_permission(
    pkg: crate::pkg::PackageId,
    resource: permissions::ResourcePermission,
    is_file_owned_by_app: bool,
) -> permissions::PermissionDecision {
    GLOBAL_PERMISSIONS
        .lock()
        .check_access(pkg, resource, is_file_owned_by_app)
}

/// Records the user's `[ALLOW]` or `[DENY]` tap from the interactive permission popup.
pub fn record_permission_decision(
    pkg: crate::pkg::PackageId,
    resource: permissions::ResourcePermission,
    allow: bool,
) -> bool {
    GLOBAL_PERMISSIONS
        .lock()
        .record_user_decision(pkg, resource, allow)
}

/// Revokes all stored permissions when a malicious package is Force-Purged.
pub fn revoke_package_permissions(pkg: crate::pkg::PackageId) -> usize {
    GLOBAL_PERMISSIONS.lock().revoke_all_for_package(pkg)
}

/// Persistent VirtIO-Blk sector reserved for user `[ALLOW]/[DENY]` permission decisions.
pub const PERMISSION_DISK_SECTOR: u64 = 11;

/// Returns total O(1) low-compute fast-path own-data checks processed by the permission guard.
pub fn permission_fast_path_count() -> u64 {
    GLOBAL_PERMISSIONS.lock().fast_path_count()
}

/// Persists all current `[ALLOW]/[DENY]` user permission choices to VirtIO-Blk sector #11.
pub fn save_permissions_to_disk() -> bool {
    let sec = GLOBAL_PERMISSIONS.lock().encode_to_sector();
    crate::drivers::virtio_blk::write_sector(PERMISSION_DISK_SECTOR, &sec).is_ok()
}

/// Restores previously saved user permission choices from VirtIO-Blk sector #11 during boot.
pub fn load_permissions_from_disk() -> usize {
    let mut sec = [0u8; crate::drivers::virtio_blk::SECTOR_SIZE];
    if crate::drivers::virtio_blk::read_sector(PERMISSION_DISK_SECTOR, &mut sec).is_err() {
        return 0;
    }
    GLOBAL_PERMISSIONS.lock().decode_from_sector(&sec)
}

/// Resets all stored permissions in RAM and wipes persistent sector #11 (for re-testing popups).
pub fn reset_all_permissions() {
    *GLOBAL_PERMISSIONS.lock() = permissions::PermissionTable::new();
    let blank = [0u8; crate::drivers::virtio_blk::SECTOR_SIZE];
    let _ = crate::drivers::virtio_blk::write_sector(PERMISSION_DISK_SECTOR, &blank);
}

/// Activates the global kernel AI Security Guard during early boot.
pub fn init() {
    GLOBAL_SECURITY_GUARD.lock().activate();
}

/// Returns `true` once the global kernel AI Security Guard is active.
pub fn is_active() -> bool {
    GLOBAL_SECURITY_GUARD.lock().is_active()
}

/// Global hook invoked by future syscall, VFS, and scheduler telemetry paths.
pub fn on_behavior_event(
    ctx: &ProcessSecurityContext,
    event: &BehaviorEvent,
) -> GuardResponse {
    GLOBAL_SECURITY_GUARD
        .lock()
        .evaluate_and_enforce(ctx, event)
}

/// Global fast check for the scheduler/syscall dispatcher to enforce instant task halt.
pub fn is_task_halted(pid: ProcessId) -> bool {
    GLOBAL_SECURITY_GUARD.lock().containment().is_task_halted(pid)
}

/// Global VFS write-gate enforcing anti-ransomware and system-integrity shields.
pub fn can_write_protected_path(pid: ProcessId, domain: ProtectedPathClass) -> bool {
    GLOBAL_SECURITY_GUARD
        .lock()
        .containment()
        .can_write_protected_path(pid, domain)
}

/*
 Stage-18: Live Threat Quarantine History Ring-Buffer + Persistent EL1 PIN Vault State!
 Menyimpan 4 serangan terakhir yang berhasil di-Halt/Purge (PID, label ancaman, file CoW pulih)
 untuk ditampilkan langsung di layar `AI GUARD` & perintah `guard`, plus memverifikasi & menyimpan
 PIN 4-digit layar kunci dalam bentuk hash tersalt di sektor #12 `VirtIO-Blk`.

 NOTE: Ring-buffer statis 4 entri (`no_std`, nol heap) + fallback default PIN `2026` bila belum di-set.
 FUTURE FIX: Tambah enkripsi log karantina ke sektor disk persisten agar audit keamanan tahan reboot.
                "Riwayat ancaman transparan, PIN aman!"
                                                    - 20/11/2026: RozukenZ
 */

pub const MAX_QUARANTINE_LOG: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub valid: bool,
    pub pid: u32,
    pub tag: &'static str,
    pub restored_files: u16,
}

impl QuarantineEntry {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            pid: 0,
            tag: "",
            restored_files: 0,
        }
    }
}

pub struct ThreatQuarantineLog {
    entries: [QuarantineEntry; MAX_QUARANTINE_LOG],
    total_count: u32,
}

impl ThreatQuarantineLog {
    pub const fn new() -> Self {
        Self {
            entries: [QuarantineEntry::empty(); MAX_QUARANTINE_LOG],
            total_count: 0,
        }
    }

    pub fn push(&mut self, pid: u32, tag: &'static str, restored_files: u16) {
        for i in (1..MAX_QUARANTINE_LOG).rev() {
            self.entries[i] = self.entries[i - 1];
        }
        self.entries[0] = QuarantineEntry {
            valid: true,
            pid,
            tag,
            restored_files,
        };
        self.total_count = self.total_count.saturating_add(1);
    }

    pub const fn entries(&self) -> [QuarantineEntry; MAX_QUARANTINE_LOG] {
        self.entries
    }

    pub const fn total_count(&self) -> u32 {
        self.total_count
    }
}

struct LockPinVault {
    salt: u32,
    digest: [u8; 16],
    initialized: bool,
    custom_pin_set: bool,
}

impl LockPinVault {
    const fn new() -> Self {
        Self {
            salt: 0x2026_1818,
            digest: [0u8; 16],
            initialized: false,
            custom_pin_set: false,
        }
    }

    fn ensure_default(&mut self) {
        if !self.initialized {
            self.digest = keystore::hash_pin_salted(&keystore::DEFAULT_LOCK_PIN, self.salt);
            self.initialized = true;
        }
    }
}

static QUARANTINE_LOG: IrqSpinLock<ThreatQuarantineLog> = IrqSpinLock::new(ThreatQuarantineLog::new());
static LOCK_PIN_VAULT: IrqSpinLock<LockPinVault> = IrqSpinLock::new(LockPinVault::new());

/// Records a neutralized attack into the global 4-slot Quarantine History ring buffer.
pub fn record_quarantine_event(pid: u32, tag: &'static str, restored_files: u16) {
    QUARANTINE_LOG.lock().push(pid, tag, restored_files);
}

/// Returns a copy of the latest 4 quarantined threat entries + total halted count.
pub fn quarantine_snapshot() -> ([QuarantineEntry; MAX_QUARANTINE_LOG], u32) {
    let log = QUARANTINE_LOG.lock();
    (log.entries(), log.total_count())
}

/// Verifies a 4-digit candidate PIN against the EL1 salted vault (constant-time).
/// When verified, derives & unlocks the live EL1 Vault Session Key!
pub fn verify_lock_pin(candidate: &[u8; 4]) -> bool {
    let (ok, salt) = {
        let mut vault = LOCK_PIN_VAULT.lock();
        vault.ensure_default();
        let computed = keystore::hash_pin_salted(candidate, vault.salt);
        (keystore::ct_eq_16(&vault.digest, &computed), vault.salt)
    };
    if ok {
        keystore::unlock_vault_session(candidate, salt);
    }
    ok
}

/// Locks the EL1 Vault Session and zero-scrubs the derived session key from kernel RAM!
pub fn lock_and_scrub_vault() {
    keystore::lock_vault_and_scrub();
}

/// Reports whether the PIN-derived EL1 vault session key is currently unlocked.
pub fn is_vault_unlocked() -> bool {
    keystore::is_vault_unlocked()
}

/// Updates the 4-digit Lock Screen PIN with fresh hardware entropy salt and saves to sector #12!
pub fn set_lock_pin(new_pin: &[u8; 4]) -> bool {
    let salt = keystore::mix_hardware_entropy(0x5049_4E38);
    let sec = keystore::encode_pin_sector(new_pin, salt);
    {
        let mut vault = LOCK_PIN_VAULT.lock();
        vault.salt = salt;
        vault.digest = keystore::hash_pin_salted(new_pin, salt);
        vault.initialized = true;
        vault.custom_pin_set = true;
    }
    crate::drivers::virtio_blk::write_sector(keystore::PIN_DISK_SECTOR, &sec).is_ok()
}

/// Returns `true` if a custom user PIN has been configured or restored from disk sector #12.
pub fn has_custom_lock_pin() -> bool {
    LOCK_PIN_VAULT.lock().custom_pin_set
}

/// Loads any custom salted PIN hash from persistent VirtIO-Blk sector #12 during boot.
pub fn load_lock_pin_from_disk() -> bool {
    let mut sec = [0u8; crate::drivers::virtio_blk::SECTOR_SIZE];
    if crate::drivers::virtio_blk::read_sector(keystore::PIN_DISK_SECTOR, &mut sec).is_err() {
        return false;
    }
    if sec[0..4] != keystore::PIN_MAGIC {
        return false;
    }
    let salt = u32::from_le_bytes([sec[4], sec[5], sec[6], sec[7]]);
    let mut digest = [0u8; 16];
    digest.copy_from_slice(&sec[8..24]);
    let mut vault = LOCK_PIN_VAULT.lock();
    vault.salt = salt;
    vault.digest = digest;
    vault.initialized = true;
    vault.custom_pin_set = true;
    true
}
