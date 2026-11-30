//! Active threat containment: Instant Task Halt, Data Vault Write-Shield, and Force Purge Queue.

use crate::security::policy::{BinaryOrigin, ProcessId, ProtectedPathClass, ThreatClass};

/*
 KODE LAMA STAGE-0..79 (TABEL HALT & PURGE HANYA 64 SLOT — RENTAN DENIAL-OF-CONTAINMENT CELAH S7!):
 // pub const MAX_HALTED_TASKS: usize = 64;
 // pub const MAX_PURGE_QUEUE: usize = 64;
 //
 // CATATAN AUDIT STAGE-80 (JANGAN ULANGI!):
 // Jika 64 PID sempat di-halt dan tidak pernah di-reclaim, `halt_task()` gagal menghentikan malware ke-65!
 // Kini kapasitas diperluas 4x ke 256 slot + tersedia `reclaim_purged_pid()` untuk reklamasi PID mati!
 */
/// Maximum concurrently halted malicious tasks tracked in the fixed-size kernel table.
pub const MAX_HALTED_TASKS: usize = 256;

/// Maximum pending force-purge orders queued for the privileged VFS/package cleaner.
pub const MAX_PURGE_QUEUE: usize = 256;

/// Actionable order emitted by the kernel to forcibly remove a malicious package or payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeOrder {
    pub pid: ProcessId,
    pub origin: BinaryOrigin,
    pub classification: ThreatClass,
    pub risk_score: u16,
    pub wipe_binary: bool,
    pub revoke_capabilities: bool,
    pub request_snapshot_rollback: bool,
}

/// Summary of immediate containment actions applied to an offending task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainmentOutcome {
    pub task_halted: bool,
    pub vault_write_locked: bool,
    pub purge_enqueued: bool,
}

impl ContainmentOutcome {
    pub const fn none() -> Self {
        Self {
            task_halted: false,
            vault_write_locked: false,
            purge_enqueued: false,
        }
    }
}

/// Zero-allocation kernel state machine enforcing instant halt, data protection, and force purge.
pub struct ContainmentEngine {
    halted_tasks: [Option<ProcessId>; MAX_HALTED_TASKS],
    halted_count: usize,
    user_vault_write_locked: bool,
    keystore_write_locked: bool,
    system_write_locked: bool,
    purge_queue: [Option<PurgeOrder>; MAX_PURGE_QUEUE],
    purge_head: usize,
    purge_tail: usize,
    purge_count: usize,
}

impl ContainmentEngine {
    pub const fn new() -> Self {
        Self {
            halted_tasks: [None; MAX_HALTED_TASKS],
            halted_count: 0,
            user_vault_write_locked: false,
            keystore_write_locked: false,
            system_write_locked: true, // Boot/SecurityGuardCore writes are locked by default.
            purge_queue: [None; MAX_PURGE_QUEUE],
            purge_head: 0,
            purge_tail: 0,
            purge_count: 0,
        }
    }

    /// Freezes a malicious task ID immediately at the scheduler/syscall boundary.
    pub fn halt_task(&mut self, pid: ProcessId) -> bool {
        if self.is_task_halted(pid) {
            return true;
        }
        for slot in &mut self.halted_tasks {
            if slot.is_none() {
                *slot = Some(pid);
                self.halted_count += 1;
                return true;
            }
        }
        false
    }

    /// Returns `true` if `pid` has been frozen by the AI Security Guard.
    pub fn is_task_halted(&self, pid: ProcessId) -> bool {
        self.halted_tasks
            .iter()
            .any(|entry| matches!(entry, Some(existing) if *existing == pid))
    }

    /// Number of tasks currently frozen in containment.
    pub fn halted_task_count(&self) -> usize {
        self.halted_count
    }

    /// Stage-80 (Anti-Denial-of-Containment S7): Reclaims a halted PID slot once its binary & address
    /// space have been completely purged so the containment table never saturates permanently!
    pub fn reclaim_purged_pid(&mut self, pid: ProcessId) -> bool {
        for slot in &mut self.halted_tasks {
            if matches!(slot, Some(existing) if *existing == pid) {
                *slot = None;
                self.halted_count = self.halted_count.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Engages emergency write-shields on sensitive user/system storage domains.
    pub fn lock_protected_domains(&mut self, threat: ThreatClass) -> bool {
        match threat {
            ThreatClass::Ransomware => {
                self.user_vault_write_locked = true;
                self.keystore_write_locked = true;
                true
            }
            ThreatClass::KernelTamper => {
                self.user_vault_write_locked = true;
                self.keystore_write_locked = true;
                self.system_write_locked = true;
                true
            }
            ThreatClass::TrojanDropper | ThreatClass::SpywareExfil => {
                self.keystore_write_locked = true;
                self.system_write_locked = true;
                true
            }
            ThreatClass::Benign | ThreatClass::Anomalous => false,
        }
    }

    /// Returns whether `pid` is permitted to write/modify `domain`.
    ///
    /// Checked by the future VFS write/unlink path to stop mass encryption or tampering
    /// even if a rogue thread is mid-flight.
    pub fn can_write_protected_path(&self, pid: ProcessId, domain: ProtectedPathClass) -> bool {
        if self.is_task_halted(pid) {
            return false;
        }
        match domain {
            ProtectedPathClass::AppPrivateData => true,
            ProtectedPathClass::UserPhotosAndDocs => !self.user_vault_write_locked,
            ProtectedPathClass::Keystore => !self.keystore_write_locked,
            ProtectedPathClass::BootPartition | ProtectedPathClass::SecurityGuardCore => {
                !self.system_write_locked
            }
        }
    }

    /// Releases emergency user vault write-locks after verified purge and recovery.
    pub fn release_user_vault_lock(&mut self) {
        self.user_vault_write_locked = false;
        self.keystore_write_locked = false;
    }

    /// Returns whether the emergency anti-ransomware user vault write-shield is active.
    pub fn is_user_vault_locked(&self) -> bool {
        self.user_vault_write_locked
    }

    /// Queues a force-purge order for the privileged cleaner to erase malicious binaries/hooks.
    pub fn enqueue_purge(&mut self, order: PurgeOrder) -> bool {
        if self.purge_count >= MAX_PURGE_QUEUE {
            return false;
        }
        self.purge_queue[self.purge_tail] = Some(order);
        self.purge_tail = (self.purge_tail + 1) % MAX_PURGE_QUEUE;
        self.purge_count += 1;
        true
    }

    /// Pops the oldest pending force-purge order (FIFO).
    pub fn pop_next_purge(&mut self) -> Option<PurgeOrder> {
        if self.purge_count == 0 {
            return None;
        }
        let order = self.purge_queue[self.purge_head].take();
        self.purge_head = (self.purge_head + 1) % MAX_PURGE_QUEUE;
        self.purge_count -= 1;
        order
    }

    /// Number of malicious payloads awaiting force deletion.
    pub fn pending_purge_count(&self) -> usize {
        self.purge_count
    }
}
