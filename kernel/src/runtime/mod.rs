//! Stage-6 Unified NitrogenOS Kernel Runtime Orchestrator.
//!
//! Connects every core subsystem — BootInfo, BitmapFrameAllocator, FourLevelPageTable,
//! TaskScheduler, SystemClock, AiSecurityGuard, NitrogenVfs (CoW), PackageRegistry,
//! ELF64 Loader, AppSandbox, TaskContext, IpcChannel, and FramebufferCanvas — into one
//! cohesive mobile OS execution engine.

use crate::arch::context::{ContextError, TaskContext, AARCH64_USER_SPSR_EL0T, X86_64_USER_RFLAGS};
use crate::arch::timer::{SystemClock, TickDecision, TimerConfig};
use crate::boot::{BootArch, BootError, BootInfo};
use crate::drivers::framebuffer::FramebufferCanvas;
use crate::ipc::IpcChannel;
use crate::loader::{load_elf64_into_sandbox, ElfError, LoadedElfImage};
use crate::mm::frame_allocator::BitmapFrameAllocator;
use crate::mm::paging::VirtAddr;
use crate::mm::PAGE_SIZE;
use crate::pkg::{PackageError, PackageId, PackageRegistry, CAP_DEFAULT_APP};
use crate::sandbox::{AppSandbox, SandboxError, SANDBOX_STACK_BASE};
use crate::sched::TaskScheduler;
use crate::security::ai_engine::BootstrapNeuralPolicy;
use crate::security::policy::{BinaryOrigin, ProcessId, SecurityPolicyConfig};
use crate::security::AiSecurityGuard;
use crate::syscall::{
    dispatch_syscall, execute_full_purge_pipeline, PurgeReport, SyscallError, SyscallOutcome,
    SyscallRequest,
};
use crate::vfs::NitrogenVfs;

/*
 Akhirnya nyampe juga ke inti orkestrator NitrogenOS! `NitrogenRuntime` nyatuin SEMUA subsistem
 yang sudah kita bangun dari Stage 0 sampai Stage 6 jadi satu mesin OS utuh:
 - Install & jalankan biner ELF64 bebas (termasuk sideload) langsung ke `AppSandbox` + `TaskContext`.
 - Setiap syscall lewat AI Security Guard; kalau aplikasi crack berulah (ransomware/trojan/tamper),
   runtime langsung nge-halt task, menyedot balik 100% RAM sandbox, meng-scrub register CPU-nya,
   menghapus paketnya, me-rollback foto user via CoW VFS, mengirim IPC alert, SEKALIGUS melukis
   banner merah darurat + strip hijau pemulihan langsung ke layar Framebuffer!

 NOTE: Dipisahkan dari global `static` supaya mudah di-instantiate untuk simulasi multi-skenario
       dan pengujian deterministik di host test.
 FUTURE FIX: Hubungkan instance global `NITROGEN_RUNTIME` ke interrupt timer hardware asli di QEMU.
                "Full combo NitrogenOS!"
                                                    - 20/11/2026: RozukenZ
 */

/// Unified launch artifact returned when an application ELF64 is installed and sandboxed.
pub struct LaunchedApp {
    pub pid: ProcessId,
    pub package_id: PackageId,
    pub elf: LoadedElfImage,
    pub sandbox: AppSandbox,
    pub context: TaskContext,
}

/// Errors emitted while launching an application through [`NitrogenRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchError {
    Package(PackageError),
    Elf(ElfError),
    Sandbox(SandboxError),
    Context(ContextError),
    SchedulerFull,
}

/// Result of handling a syscall with automatic end-to-end containment & optional UI banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeSyscallResult {
    Executed(SyscallOutcome),
    Denied(SyscallError),
    ThreatNeutralized {
        error: SyscallError,
        purge_report: Option<PurgeReport>,
        reclaimed_frames: usize,
    },
}

/// Complete Stage-6 NitrogenOS kernel runtime state.
pub struct NitrogenRuntime {
    pub arch: BootArch,
    pub allocator: BitmapFrameAllocator,
    pub clock: SystemClock,
    pub scheduler: TaskScheduler,
    pub guard: AiSecurityGuard<BootstrapNeuralPolicy>,
    pub vfs: NitrogenVfs,
    pub packages: PackageRegistry,
    pub alert_ipc: IpcChannel<16>,
    next_pid: u32,
}

impl NitrogenRuntime {
    /// Boots and initializes all Stage-6 NitrogenOS subsystems from a validated [`BootInfo`].
    pub fn boot(boot_info: &BootInfo) -> Result<Self, BootError> {
        boot_info.validate()?;

        let mut allocator = BitmapFrameAllocator::new();
        allocator.init_from_regions(boot_info.regions());

        let mut guard = AiSecurityGuard::new(
            BootstrapNeuralPolicy::new(),
            SecurityPolicyConfig::default_balanced(),
        );
        guard.activate();

        Ok(Self {
            arch: boot_info.arch,
            allocator,
            clock: SystemClock::new(TimerConfig::default_mobile()),
            scheduler: TaskScheduler::new(),
            guard,
            vfs: NitrogenVfs::new(),
            packages: PackageRegistry::new(),
            alert_ipc: IpcChannel::new(),
            next_pid: 100,
        })
    }

    /// Installs any package freely (Android-grade openness), loads its ELF64 into an isolated
    /// W^X `AppSandbox`, allocates a 16-byte aligned user stack, and registers it in the scheduler.
    pub fn install_and_launch_elf(
        &mut self,
        package_id: PackageId,
        name: &str,
        origin: BinaryOrigin,
        elf_binary: &[u8],
        background_mode: bool,
    ) -> Result<LaunchedApp, LaunchError> {
        self.packages
            .install_package(package_id, name, origin, elf_binary.len(), CAP_DEFAULT_APP)
            .map_err(LaunchError::Package)?;

        let pid = ProcessId(self.next_pid);
        self.next_pid = self.next_pid.saturating_add(1);

        let mut sandbox = AppSandbox::new_user_sandbox(pid, package_id);
        let elf = load_elf64_into_sandbox(elf_binary, self.arch, &mut sandbox, &mut self.allocator)
            .map_err(|err| {
                sandbox.destroy_and_reclaim_frames(&mut self.allocator);
                LaunchError::Elf(err)
            })?;

        // Map 1 isolated stack page (4 KiB) above the permanently unmapped Guard Page.
        let stack_base = sandbox.map_stack_page(0, &mut self.allocator).map_err(|err| {
            sandbox.destroy_and_reclaim_frames(&mut self.allocator);
            LaunchError::Sandbox(err)
        })?;
        let stack_top = VirtAddr::new(stack_base.as_u64() + PAGE_SIZE);
        debug_assert_eq!(stack_base.as_u64(), SANDBOX_STACK_BASE);

        let initial_flags = match self.arch {
            BootArch::AArch64 => AARCH64_USER_SPSR_EL0T,
            BootArch::X86_64 | BootArch::Unknown => X86_64_USER_RFLAGS,
        };
        let context = TaskContext::new_user_entry(elf.entry_point, stack_top, initial_flags)
            .map_err(|err| {
                sandbox.destroy_and_reclaim_frames(&mut self.allocator);
                LaunchError::Context(err)
            })?;

        if !self.scheduler.spawn_task(pid, origin, background_mode) {
            sandbox.destroy_and_reclaim_frames(&mut self.allocator);
            return Err(LaunchError::SchedulerFull);
        }

        self.packages
            .bind_process(package_id, pid)
            .map_err(LaunchError::Package)?;

        Ok(LaunchedApp {
            pid,
            package_id,
            elf,
            sandbox,
            context,
        })
    }

    /// Processes a syscall for `app`, automatically executing full Force Purge, RAM reclamation,
    /// register scrubbing, CoW rollback, IPC alert, and Framebuffer warning banner on threat!
    pub fn handle_app_syscall(
        &mut self,
        app: &mut LaunchedApp,
        request: SyscallRequest,
        mut framebuffer: Option<&mut FramebufferCanvas<'_>>,
    ) -> RuntimeSyscallResult {
        match dispatch_syscall(&mut self.scheduler, &mut self.guard, app.pid, request) {
            Ok(outcome) => RuntimeSyscallResult::Executed(outcome),
            Err(err @ SyscallError::BlockedAndHalted { .. }) => {
                // 1. Freeze & destroy malware sandbox -> reclaim 100% physical RAM frames.
                app.sandbox.freeze();
                let reclaimed_frames = app.sandbox.destroy_and_reclaim_frames(&mut self.allocator);
                // 2. Scrub malware CPU registers so zero sensitive bytes survive.
                app.context.scrub_registers();
                // 3. Execute full Force Purge pipeline (VFS CoW rollback + Package wipe + IPC).
                let mut reports: [Option<PurgeReport>; 4] = [None; 4];
                execute_full_purge_pipeline(
                    &mut self.scheduler,
                    &mut self.guard,
                    &mut self.vfs,
                    &mut self.packages,
                    &mut self.alert_ipc,
                    &mut reports,
                );
                let purge_report = reports[0];
                // 4. Render critical red alert + emerald recovery bar onto framebuffer if attached.
                if let Some(canvas) = framebuffer.as_deref_mut() {
                    let restored = purge_report.map(|r| r.restored_files).unwrap_or(0);
                    canvas.draw_security_purge_banner(restored);
                }

                RuntimeSyscallResult::ThreatNeutralized {
                    error: err,
                    purge_report,
                    reclaimed_frames,
                }
            }
            Err(other) => RuntimeSyscallResult::Denied(other),
        }
    }

    /// Advances the hardware timer by one tick and returns the preemption decision.
    pub fn on_timer_tick(&mut self, current_pid: Option<ProcessId>) -> TickDecision {
        let guard_ref = &self.guard;
        self.clock.on_hardware_tick(&mut self.scheduler, current_pid, |pid| {
            guard_ref.containment().is_task_halted(pid)
        })
    }
}
