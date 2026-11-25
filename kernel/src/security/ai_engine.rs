//! Pluggable kernel-space AI threat classifier interface and fixed-point bootstrap model.
//!
//! All arithmetic is strictly integer fixed-point (`i32`/`u16`) to avoid FPU/SIMD
//! register saves on the kernel fast path and align with future INT8 NPU inference.

use crate::security::policy::{
    BehaviorEvent, BinaryOrigin, EnforcementVerdict, ProcessSecurityContext, ProtectedPathClass,
    SecurityPolicyConfig, ThreatAssessment, ThreatClass,
};

/// Normalized fixed-point feature vector (`0..=1000` per channel) extracted from telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureVector {
    pub file_mutation_intensity: i32,
    pub entropy_anomaly: i32,
    pub privilege_tamper_signal: i32,
    pub payload_drop_signal: i32,
    pub exfil_signal: i32,
    pub origin_context_bias: i32,
}

impl FeatureVector {
    /// Extracts deterministic behavioral features without heap allocation or floating point.
    pub fn extract(ctx: &ProcessSecurityContext, event: &BehaviorEvent) -> (Self, ThreatClass) {
        let base_origin_bias = match ctx.origin {
            BinaryOrigin::SystemCore => 0,
            BinaryOrigin::VerifiedStore => 10,
            BinaryOrigin::Sideloaded => 40,
            BinaryOrigin::UnknownUnsigned => 60,
        };
        let strike_bias = i32::from(ctx.prior_strikes).saturating_mul(60).min(180);
        let origin_context_bias = (base_origin_bias + strike_bias).min(240);

        let mut features = Self {
            file_mutation_intensity: 0,
            entropy_anomaly: 0,
            privilege_tamper_signal: 0,
            payload_drop_signal: 0,
            exfil_signal: 0,
            origin_context_bias,
        };

        let candidate_class = match *event {
            BehaviorEvent::NormalActivity => ThreatClass::Benign,
            BehaviorEvent::MassFileOverwrite {
                files_modified,
                window_ms,
                high_entropy_ratio_pct,
            } => {
                let safe_window_ms = u64::from(window_ms.max(1));
                let rate_per_sec =
                    u64::from(files_modified).saturating_mul(1000) / safe_window_ms;
                features.file_mutation_intensity = (rate_per_sec.min(100) * 10) as i32;
                features.entropy_anomaly =
                    (u32::from(high_entropy_ratio_pct.min(100)) * 10) as i32;
                if features.entropy_anomaly >= 700 && features.file_mutation_intensity >= 300 {
                    ThreatClass::Ransomware
                } else {
                    ThreatClass::Anomalous
                }
            }
            BehaviorEvent::ProtectedPathAccess {
                path_class,
                write_attempt,
            } => {
                features.privilege_tamper_signal = match (path_class, write_attempt) {
                    (ProtectedPathClass::AppPrivateData, _) => 0,
                    (ProtectedPathClass::UserPhotosAndDocs, false) => 50,
                    (ProtectedPathClass::UserPhotosAndDocs, true) => 350,
                    (ProtectedPathClass::Keystore, false) => 400,
                    (ProtectedPathClass::Keystore, true) => 850,
                    (
                        ProtectedPathClass::BootPartition | ProtectedPathClass::SecurityGuardCore,
                        false,
                    ) => 450,
                    (
                        ProtectedPathClass::BootPartition | ProtectedPathClass::SecurityGuardCore,
                        true,
                    ) => 950,
                };
                if features.privilege_tamper_signal >= 800 {
                    ThreatClass::KernelTamper
                } else if features.privilege_tamper_signal >= 350 {
                    ThreatClass::Anomalous
                } else {
                    ThreatClass::Benign
                }
            }
            BehaviorEvent::SuspiciousSyscallBurst {
                syscall_count,
                privilege_escalation_attempts,
            } => {
                let esc_score = i32::from(privilege_escalation_attempts.min(5)) * 200;
                let burst_score = (syscall_count.min(2000) / 10) as i32;
                features.privilege_tamper_signal = (esc_score + burst_score).min(1000);
                if privilege_escalation_attempts >= 3 {
                    ThreatClass::KernelTamper
                } else {
                    ThreatClass::Anomalous
                }
            }
            BehaviorEvent::UnauthorizedPayloadDrop {
                executable_mem_write,
                persistence_hook,
            } => {
                features.payload_drop_signal = match (executable_mem_write, persistence_hook) {
                    (true, true) => 900,
                    (false, true) => 550,
                    (true, false) => 480,
                    (false, false) => 0,
                };
                if features.payload_drop_signal >= 700 {
                    ThreatClass::TrojanDropper
                } else if features.payload_drop_signal > 0 {
                    ThreatClass::Anomalous
                } else {
                    ThreatClass::Benign
                }
            }
            BehaviorEvent::CovertExfiltrationBurst {
                bytes_sent,
                background_state,
            } => {
                let mb_sent = (bytes_sent / (1024 * 1024)).min(50) as i32;
                let bg_penalty = if background_state || ctx.background_mode {
                    350
                } else {
                    0
                };
                features.exfil_signal = (mb_sent * 25 + bg_penalty).min(1000);
                if features.exfil_signal >= 700 {
                    ThreatClass::SpywareExfil
                } else if features.exfil_signal >= 300 {
                    ThreatClass::Anomalous
                } else {
                    ThreatClass::Benign
                }
            }
            BehaviorEvent::DirectorySweepAnomaly {
                dirs_scanned,
                files_enumerated,
                outside_own_sandbox,
            } => {
                /*
                 Prinsip efisiensi & akurasi NitrogenOS:
                 - Kalau aplikasi cuma nyari file di folder datanya sendiri (`outside_own_sandbox == false`),
                   langsung lewat jalur super enteng (skor perilaku = 0, Benign) — tidak makan CPU & tidak
                   bikin false positive!
                 - Tapi kalau aplikasi tiba-tiba nge-scan banyak direktori & file milik user di luar
                   sandbox-nya (`dirs >= 8` & `files >= 60`), itu ciri khas pre-enkripsi RANSOMWARE ->
                   langsung dorong skor ke ambang InstantHaltAndPurge sebelum file pertama sempat dikunci!
                 */
                if !outside_own_sandbox {
                    ThreatClass::Benign
                } else {
                    let dir_score = i32::from(dirs_scanned.min(20)) * 40;
                    let file_score = (files_enumerated.min(200) * 2) as i32;
                    features.file_mutation_intensity = (dir_score + file_score).min(1000);
                    features.entropy_anomaly = if dirs_scanned >= 8 && files_enumerated >= 60 {
                        800
                    } else if dirs_scanned >= 4 && files_enumerated >= 30 {
                        350
                    } else {
                        150
                    };
                    if dirs_scanned >= 8 && files_enumerated >= 60 {
                        ThreatClass::Ransomware
                    } else if features.file_mutation_intensity >= 350 {
                        ThreatClass::Anomalous
                    } else {
                        ThreatClass::Benign
                    }
                }
            }
        };

        (features, candidate_class)
    }
}

/// Trait implemented by kernel-space or NPU-backed AI threat evaluators.
pub trait ThreatClassifier {
    fn evaluate(
        &self,
        ctx: &ProcessSecurityContext,
        event: &BehaviorEvent,
        config: &SecurityPolicyConfig,
    ) -> ThreatAssessment;
}

/// Deterministic Stage-0 fixed-point linear/perceptron baseline classifier.
///
/// Designed as a drop-in placeholder until quantized INT8 TinyML/NPU weights
/// are wired in later milestones.
#[derive(Debug, Clone, Copy)]
pub struct BootstrapNeuralPolicy;

impl BootstrapNeuralPolicy {
    pub const fn new() -> Self {
        Self
    }
}

impl ThreatClassifier for BootstrapNeuralPolicy {
    fn evaluate(
        &self,
        ctx: &ProcessSecurityContext,
        event: &BehaviorEvent,
        config: &SecurityPolicyConfig,
    ) -> ThreatAssessment {
        let (f, candidate_class) = FeatureVector::extract(ctx, event);

        // Fixed-point weighted scoring (weights expressed in hundredths).
        let raw_score: i32 = (f.file_mutation_intensity * 55
            + f.entropy_anomaly * 55
            + f.privilege_tamper_signal * 95
            + f.payload_drop_signal * 95
            + f.exfil_signal * 95
            + f.origin_context_bias * 100)
            / 100;

        let risk_score = raw_score.clamp(0, 1000) as u16;

        let verdict = if risk_score >= config.halt_and_purge_threshold {
            EnforcementVerdict::InstantHaltAndPurge
        } else if risk_score >= config.warn_threshold {
            EnforcementVerdict::ThrottleAndWarn
        } else if risk_score >= config.observe_threshold {
            EnforcementVerdict::Observe
        } else {
            EnforcementVerdict::Allow
        };

        let classification = if matches!(verdict, EnforcementVerdict::Allow) {
            ThreatClass::Benign
        } else {
            candidate_class
        };

        let confidence_pct = match verdict {
            EnforcementVerdict::InstantHaltAndPurge => ((risk_score / 10).clamp(80, 99)) as u8,
            EnforcementVerdict::ThrottleAndWarn => ((risk_score / 10).clamp(60, 89)) as u8,
            EnforcementVerdict::Observe => 55,
            EnforcementVerdict::Allow => 95,
        };

        ThreatAssessment {
            risk_score,
            confidence_pct,
            classification,
            verdict,
        }
    }
}
