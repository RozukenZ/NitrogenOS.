//! Kernel syscall security gate integrating `TaskScheduler` and `AiSecurityGuard`.
//!
//! Every sensitive VFS, memory-execution, network, or privilege syscall passes through
//! [`dispatch_syscall`], stopping ransomware/trojans BEFORE destructive writes hit storage
//! while keeping normal and sideloaded apps fast and unrestricted.

pub mod io_uring;
pub mod n7_dispatch;
pub mod posix_compat;
pub mod sdk_v1;

use crate::ipc::{IpcChannel, IpcMessage};
use crate::pkg::{PackageId, PackageRegistry};
use crate::sched::{TaskScheduler, TaskState};
use crate::security::ai_engine::ThreatClassifier;
use crate::security::policy::{
    BehaviorEvent, EnforcementVerdict, ProcessId, ProtectedPathClass, ThreatClass,
};
use crate::security::AiSecurityGuard;
use crate::vfs::NitrogenVfs;

/// Normalized Stage-1 syscall requests inspected at the kernel boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallRequest {
    ReadFile {
        path_class: ProtectedPathClass,
    },
    WriteFile {
        path_class: ProtectedPathClass,
        batch_files_modified: u32,
        window_ms: u32,
        high_entropy_ratio_pct: u8,
    },
    MapExecutableMemory {
        installs_persistence: bool,
    },
    NetworkSend {
        bytes: u64,
    },
    PrivilegeOp {
        escalation_attempts: u16,
        recent_syscall_burst: u32,
    },
    YieldCpu,
}

/// Permitted syscall execution result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallOutcome {
    Allowed,
    AllowedWithAudit { risk_score: u16 },
    ThrottledWarning { risk_score: u16 },
}

/// Denied syscall reason returned immediately to the caller/kernel boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallError {
    UnknownTask(ProcessId),
    TaskHaltedBySecurity(ProcessId),
    TaskPurged(ProcessId),
    ProtectedPathWriteDenied(ProtectedPathClass),
    BlockedAndHalted {
        classification: ThreatClass,
        risk_score: u16,
    },
}

/// Result produced when draining queued force-purge orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    pub pid: ProcessId,
    pub classification: ThreatClass,
    pub task_marked_purged: bool,
    pub binary_wiped: bool,
    pub snapshot_rollback_requested: bool,
    pub restored_files: usize,
    pub purged_package_id: Option<PackageId>,
}

/// Evaluates and enforces AI Security Guard policies inline at the kernel syscall boundary.
pub fn dispatch_syscall<C: ThreatClassifier>(
    scheduler: &mut TaskScheduler,
    guard: &mut AiSecurityGuard<C>,
    pid: ProcessId,
    request: SyscallRequest,
) -> Result<SyscallOutcome, SyscallError> {
    let tcb = scheduler
        .get_task(pid)
        .ok_or(SyscallError::UnknownTask(pid))?;

    match tcb.state {
        TaskState::HaltedBySecurity => return Err(SyscallError::TaskHaltedBySecurity(pid)),
        TaskState::Purged => return Err(SyscallError::TaskPurged(pid)),
        _ => {}
    }

    if guard.containment().is_task_halted(pid) {
        scheduler.mark_halted_by_security(pid);
        return Err(SyscallError::TaskHaltedBySecurity(pid));
    }

    let ctx = tcb.security_context();
    let event = map_syscall_to_behavior(&request, ctx.background_mode);
    let response = guard.evaluate_and_enforce(&ctx, &event);

    if matches!(
        response.assessment.verdict,
        EnforcementVerdict::InstantHaltAndPurge
    ) {
        scheduler.mark_halted_by_security(pid);
        return Err(SyscallError::BlockedAndHalted {
            classification: response.assessment.classification,
            risk_score: response.assessment.risk_score,
        });
    }

    if let SyscallRequest::WriteFile { path_class, .. } = request {
        if !guard.containment().can_write_protected_path(pid, path_class) {
            return Err(SyscallError::ProtectedPathWriteDenied(path_class));
        }
    }

    match response.assessment.verdict {
        EnforcementVerdict::Allow => Ok(SyscallOutcome::Allowed),
        EnforcementVerdict::Observe => Ok(SyscallOutcome::AllowedWithAudit {
            risk_score: response.assessment.risk_score,
        }),
        EnforcementVerdict::ThrottleAndWarn => {
            scheduler.record_security_strike(pid);
            Ok(SyscallOutcome::ThrottledWarning {
                risk_score: response.assessment.risk_score,
            })
        }
        EnforcementVerdict::InstantHaltAndPurge => unreachable!(),
    }
}

/*
 Jadi Gini ini dibawah ini adalah eksekutor Force Purge buat bersih-bersih proses jahat yang
 udah dibekukan AI Security Guard. Versi Stage-1 dulu cuma bisa nandain task jadi `Purged`,
 sekarang di Stage-2 kita sambungin ke `NitrogenVfs` supaya kalau ancamannya Ransomware,
 file user yang sempat disentuh langsung di-rollback balik ke snapshot asli!

 NOTE: `execute_pending_purges` lama tetap dipertahankan biar test Stage-1 gak rusak, tapi
       untuk alur lengkap Stage-2+ pakai `execute_pending_purges_with_vfs`.
 FUTURE FIX: Sambungkan `binary_wiped` ke Package Manager / VFS unlink biner APK beneran.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/// Executes pending force-purge orders without a VFS backend (Stage-1 compatibility wrapper).
pub fn execute_pending_purges<C: ThreatClassifier>(
    scheduler: &mut TaskScheduler,
    guard: &mut AiSecurityGuard<C>,
    out_reports: &mut [Option<PurgeReport>],
) -> usize {
    let mut processed = 0usize;
    for slot in out_reports.iter_mut() {
        let Some(order) = guard.containment_mut().pop_next_purge() else {
            break;
        };
        let task_marked_purged = scheduler.mark_purged(order.pid);
        /*
         KODE LAMA STAGE-1 (DIKOMEN BUAT BELAJAR):
         // *slot = Some(PurgeReport {
         //     pid: order.pid,
         //     classification: order.classification,
         //     task_marked_purged,
         //     binary_wiped: order.wipe_binary,
         //     snapshot_rollback_requested: order.request_snapshot_rollback,
         // });
         //
         // KENAPA PERLU DI-UPGRADE DI STAGE-2:
         // Dulu cuma ada flag `snapshot_rollback_requested: true`, tapi belum ada field
         // `restored_files` maupun pemanggilan VFS beneran -> jadi cuma "minta rollback"
         // tanpa benar-benar mengembalikan byte file user!
         */
        *slot = Some(PurgeReport {
            pid: order.pid,
            classification: order.classification,
            task_marked_purged,
            binary_wiped: order.wipe_binary,
            snapshot_rollback_requested: order.request_snapshot_rollback,
            restored_files: 0,
            purged_package_id: None,
        });
        processed += 1;
    }
    processed
}

/// Executes pending force-purge orders AND automatically triggers CoW VFS rollback
/// whenever a ransomware threat requested snapshot recovery.
pub fn execute_pending_purges_with_vfs<C: ThreatClassifier>(
    scheduler: &mut TaskScheduler,
    guard: &mut AiSecurityGuard<C>,
    vfs: &mut NitrogenVfs,
    out_reports: &mut [Option<PurgeReport>],
) -> usize {
    let mut processed = 0usize;
    for slot in out_reports.iter_mut() {
        let Some(order) = guard.containment_mut().pop_next_purge() else {
            break;
        };
        let task_marked_purged = scheduler.mark_purged(order.pid);
        let restored_files = if order.request_snapshot_rollback {
            vfs.rollback_protected_domains()
        } else {
            0
        };
        *slot = Some(PurgeReport {
            pid: order.pid,
            classification: order.classification,
            task_marked_purged,
            binary_wiped: order.wipe_binary,
            snapshot_rollback_requested: order.request_snapshot_rollback,
            restored_files,
            purged_package_id: None,
        });
        processed += 1;
    }
    processed
}

/*
 Jadi Gini ini dibawah ini adalah Pipeline Force Purge lengkap Stage-3!
 Kalau Stage-2 dulu cuma bisa rollback VFS tanpa benar-benar mencopot aplikasi crack dari
 PackageRegistry dan tanpa ngabarin UI lewat IPC, sekarang semuanya jalan dalam 1 transaksi:
 Halt -> Purge Task -> Hapus Paksa Paket & Cabut Kapabilitas -> CoW Rollback -> Kirim IPC Alert!

 NOTE: Jika `alert_channel` penuh, purge tetap berjalan sukses (notifikasi non-blocking agar
       keamanan kernel tidak pernah terhambat cuma gara-gara antrean UI penuh).
 FUTURE FIX: Tambahkan persistent audit log terenkripsi di partisi `/var/log/guard` saat
             driver storage fisik sudah aktif.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/// Full Stage-3 Force Purge orchestrator combining Scheduler, CoW VFS, PackageRegistry, and IPC.
pub fn execute_full_purge_pipeline<C: ThreatClassifier, const IPC_CAP: usize>(
    scheduler: &mut TaskScheduler,
    guard: &mut AiSecurityGuard<C>,
    vfs: &mut NitrogenVfs,
    packages: &mut PackageRegistry,
    alert_channel: &mut IpcChannel<IPC_CAP>,
    out_reports: &mut [Option<PurgeReport>],
) -> usize {
    let mut processed = 0usize;
    for slot in out_reports.iter_mut() {
        let Some(order) = guard.containment_mut().pop_next_purge() else {
            break;
        };

        let task_marked_purged = scheduler.mark_purged(order.pid);
        let restored_files = if order.request_snapshot_rollback {
            vfs.rollback_protected_domains()
        } else {
            0
        };

        /*
         KODE LAMA STAGE-2 (DIKOMEN BUAT BELAJAR):
         // let binary_wiped = order.wipe_binary;
         //
         // KENAPA KURANG LENGKAP SEBELUM STAGE-3:
         // Di Stage-2 `binary_wiped` cuma menyalin flag boolean dari `PurgeOrder`, paket APK/biner
         // jahatnya sendiri belum benar-benar dicabut dari `PackageRegistry`, jadi user masih
         // bisa tidak sengaja membuka lagi aplikasi crack yang sama!
         */
        let purged_pkg = if order.wipe_binary {
            packages.force_purge_by_pid(order.pid)
        } else {
            None
        };
        let purged_package_id = purged_pkg.map(|info| info.package_id);
        let binary_wiped = purged_pkg.is_some() || order.wipe_binary;

        let _ = alert_channel.send_kernel_event(IpcMessage::PurgeCompleted {
            pid: order.pid,
            package_id: purged_package_id,
            classification: order.classification,
            restored_files,
        });

        *slot = Some(PurgeReport {
            pid: order.pid,
            classification: order.classification,
            task_marked_purged,
            binary_wiped,
            snapshot_rollback_requested: order.request_snapshot_rollback,
            restored_files,
            purged_package_id,
        });
        processed += 1;
    }
    processed
}

fn map_syscall_to_behavior(request: &SyscallRequest, background_mode: bool) -> BehaviorEvent {
    match *request {
        SyscallRequest::YieldCpu => BehaviorEvent::NormalActivity,
        SyscallRequest::ReadFile { path_class } => match path_class {
            ProtectedPathClass::AppPrivateData => BehaviorEvent::NormalActivity,
            other => BehaviorEvent::ProtectedPathAccess {
                path_class: other,
                write_attempt: false,
            },
        },
        SyscallRequest::WriteFile {
            path_class,
            batch_files_modified,
            window_ms,
            high_entropy_ratio_pct,
        } => {
            if matches!(
                path_class,
                ProtectedPathClass::BootPartition
                    | ProtectedPathClass::SecurityGuardCore
                    | ProtectedPathClass::Keystore
            ) {
                BehaviorEvent::ProtectedPathAccess {
                    path_class,
                    write_attempt: true,
                }
            } else if batch_files_modified > 1 || high_entropy_ratio_pct >= 50 {
                BehaviorEvent::MassFileOverwrite {
                    files_modified: batch_files_modified,
                    window_ms,
                    high_entropy_ratio_pct,
                }
            } else if path_class == ProtectedPathClass::AppPrivateData {
                BehaviorEvent::NormalActivity
            } else {
                BehaviorEvent::ProtectedPathAccess {
                    path_class,
                    write_attempt: true,
                }
            }
        }
        SyscallRequest::MapExecutableMemory {
            installs_persistence,
        } => BehaviorEvent::UnauthorizedPayloadDrop {
            executable_mem_write: true,
            persistence_hook: installs_persistence,
        },
        SyscallRequest::NetworkSend { bytes } => BehaviorEvent::CovertExfiltrationBurst {
            bytes_sent: bytes,
            background_state: background_mode,
        },
        SyscallRequest::PrivilegeOp {
            escalation_attempts,
            recent_syscall_burst,
        } => BehaviorEvent::SuspiciousSyscallBurst {
            syscall_count: recent_syscall_burst,
            privilege_escalation_attempts: escalation_attempts,
        },
    }
}
