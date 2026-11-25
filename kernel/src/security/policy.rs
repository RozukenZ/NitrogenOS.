//! Security telemetry models, threat classifications, and enforcement verdicts.

/// Unique kernel-assigned process/task identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ProcessId(pub u32);

/// Provenance of an executable binary or app package.
///
/// NitrogenOS follows an open-ecosystem policy: `Sideloaded` and `UnknownUnsigned`
/// apps are permitted to install and run freely unless their runtime behavior
/// exhibits malicious indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BinaryOrigin {
    SystemCore = 0,
    VerifiedStore = 1,
    Sideloaded = 2,
    UnknownUnsigned = 3,
}

/// Sensitivity tier of a filesystem or storage path targeted by a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtectedPathClass {
    AppPrivateData = 0,
    UserPhotosAndDocs = 1,
    Keystore = 2,
    BootPartition = 3,
    SecurityGuardCore = 4,
}

/// Runtime context attached to a process at the kernel security hook boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSecurityContext {
    pub pid: ProcessId,
    pub origin: BinaryOrigin,
    pub background_mode: bool,
    pub prior_strikes: u8,
}

/// Behavioral telemetry events observed at kernel syscall, VFS, or memory hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehaviorEvent {
    /// Routine benign execution activity.
    NormalActivity,
    /// Rapid bulk file modification, optionally with high-entropy ciphertext payloads.
    MassFileOverwrite {
        files_modified: u32,
        window_ms: u32,
        high_entropy_ratio_pct: u8,
    },
    /// Access targeting a sensitive storage or system domain.
    ProtectedPathAccess {
        path_class: ProtectedPathClass,
        write_attempt: bool,
    },
    /// Abnormal syscall flood or unauthorized privilege escalation attempts.
    SuspiciousSyscallBurst {
        syscall_count: u32,
        privilege_escalation_attempts: u16,
    },
    /// Executable memory injection or hidden persistence installation (trojan/dropper).
    UnauthorizedPayloadDrop {
        executable_mem_write: bool,
        persistence_hook: bool,
    },
    /// Large covert network upload occurring in the background (spyware exfiltration).
    CovertExfiltrationBurst {
        bytes_sent: u64,
        background_state: bool,
    },
    /// Directory traversal / file-searching activity.
    ///
    /// When `outside_own_sandbox == false` (searching only files created by the app itself),
    /// the kernel takes an ultra-low-compute fast path (`Benign` / `Allow`).
    /// Rapid cross-directory sweeps outside the app's own data trigger pre-encryption
    /// ransomware reconnaissance alerts & instant halt!
    DirectorySweepAnomaly {
        dirs_scanned: u16,
        files_enumerated: u32,
        outside_own_sandbox: bool,
    },
}

/// High-level threat category inferred by the AI Security Guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThreatClass {
    Benign = 0,
    Anomalous = 1,
    Ransomware = 2,
    TrojanDropper = 3,
    SpywareExfil = 4,
    KernelTamper = 5,
}

/// Enforcement decision returned to the kernel scheduler, VFS, and purge subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnforcementVerdict {
    /// Permit execution without restriction.
    Allow = 0,
    /// Permit execution while keeping telemetry audit active.
    Observe = 1,
    /// Throttle suspicious activity and surface a security alert to the user.
    ThrottleAndWarn = 2,
    /// Immediately freeze the process, lock user data vaults, and schedule force purge.
    InstantHaltAndPurge = 3,
}

/// Deterministic fixed-point threat evaluation produced by a [`crate::security::ai_engine::ThreatClassifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreatAssessment {
    /// Risk score scaled `0..=1000` (fixed-point, no FPU required in kernel space).
    pub risk_score: u16,
    /// Classifier confidence percentage (`0..=100`).
    pub confidence_pct: u8,
    pub classification: ThreatClass,
    pub verdict: EnforcementVerdict,
}

/// Tunable policy thresholds balancing Android-like freedom with instant threat containment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityPolicyConfig {
    pub observe_threshold: u16,
    pub warn_threshold: u16,
    pub halt_and_purge_threshold: u16,
    pub allow_sideloaded_by_default: bool,
}

impl SecurityPolicyConfig {
    pub const fn default_balanced() -> Self {
        Self {
            observe_threshold: 250,
            warn_threshold: 450,
            halt_and_purge_threshold: 750,
            allow_sideloaded_by_default: true,
        }
    }
}
