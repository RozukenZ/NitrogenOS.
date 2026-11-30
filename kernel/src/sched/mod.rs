//! Minimalist, iOS-inspired budgeted task scheduler with AI Security Guard halt integration.
//!
//! Prioritizes foreground responsiveness and enforces strict CPU budgets on background
//! tasks while honoring instant security halts (`TaskState::HaltedBySecurity`) before any
//! task is dispatched.

pub mod eas_smp;
pub mod fabric128;
pub mod workers;

use crate::arch::context::TaskContext;
use crate::drivers::mobile::PowerThermalState;
use crate::security::policy::{BinaryOrigin, ProcessId, ProcessSecurityContext};

/*
 Ini rahasia inti kenapa HP NitrogenOS bisa terasa sehalus & seirit iOS meskipun bebas sideload:
 1. **Freeze-on-Switch & Instant Resume Tanpa Restart:**
    Begitu user pindah dari App A ke App B, kalau App A tidak punya izin background, App A
    LANGSUNG DI-HALT (`TaskState::FrozenPreserved`, 0% CPU!) sambil menyimpan seluruh
    `TaskContext` (PC, SP, register) + memotong cache RAM berlebih. Saat user balik ke App A,
    langsung lanjut dari posisi persis terakhir tanpa reload/restart!
 2. **Micro-Quota Background Execution (Opt-In Only):**
    Hanya app yang diizinkan user (`background_permitted == true`) yang boleh hidup di balik
    layar — itu pun dicekik ketat dengan `MICRO_BG_CPU_BUDGET` (2 tick) & batas RAM `max_bg_frames`
    (4 frame) supaya aplikasi foreground yang sedang dibuka tetap 100% mulus tanpa delay!

 NOTE: Transisi context disimpan langsung di TCB (`saved_context: Option<TaskContext>`).
 FUTURE FIX: Tambahkan kompresi halaman RAM (zRAM-lite) untuk app `FrozenPreserved` yang sudah
             lama tidak dibuka > 30 menit agar kapasitas multitasking makin luas.
                "Ngebut tanpa delay, hemat RAM maksimal!"
                                                    - 20/11/2026: RozukenZ
 */

/// Maximum concurrent tasks managed in the zero-allocation Stage-1/13 task table.
pub const MAX_TASKS: usize = 64;

/// Default CPU tick budget per slice for the single focused foreground app.
pub const DEFAULT_FOREGROUND_BUDGET: u32 = 20;

/// Tight iOS-style CPU tick budget for legacy background tasks.
pub const DEFAULT_BACKGROUND_BUDGET: u32 = 4;

/// Ultra-lean micro-quota CPU budget for explicitly permitted background apps (zero foreground lag!).
pub const MICRO_BG_CPU_BUDGET: u32 = 2;

/// Strict default RAM frame ceiling for background-permitted apps (4 x 4 KiB = 16 KiB early cap).
pub const DEFAULT_MAX_BG_FRAMES: usize = 4;

/// Lifecycle state of a kernel-managed task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskState {
    Ready = 0,
    Running = 1,
    BackgroundThrottled = 2,
    HaltedBySecurity = 3,
    Purged = 4,
    /// Suspended cleanly in background (0% CPU) with full `TaskContext` preserved for instant resume!
    FrozenPreserved = 5,
}

/// Stage-41 Explicit Background Keep-Alive Tag (iOS `UIBackgroundModes` / Android `ForegroundServiceType`).
///
/// Only tasks carrying a non-`None` tag are exempted from Freeze-on-Switch when moved to the background;
/// all untagged apps (`None`) freeze immediately at 0% CPU while preserving exact state!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BgKeepAliveTag {
    /// Default: freeze immediately in background (`0% CPU`, `FrozenPreserved`).
    None = 0,
    /// Core UI Compositor / Gesture / Launcher — never frozen!
    SystemCompositor = 1,
    /// Active audio playback (e.g., Native Music App playing in Dynamic Island).
    AudioPlayback = 2,
    /// Kernel AI Security Guard real-time monitor — never frozen!
    AiSecurityGuard = 3,
    /// User-approved micro-quota background sync / download task.
    BackgroundSync = 4,
}

impl BgKeepAliveTag {
    pub const fn allows_bg_run(self) -> bool {
        !matches!(self, Self::None)
    }

    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::None => "FROZEN 0%",
            Self::SystemCompositor => "SYS LIVE",
            Self::AudioPlayback => "LIVE AUDIO",
            Self::AiSecurityGuard => "AI GUARD",
            Self::BackgroundSync => "LIVE SYNC",
        }
    }
}

/// Result returned when switching foreground focus to another app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusSwitchReport {
    pub focused_pid: ProcessId,
    pub resumed_from_freeze: bool,
    pub newly_frozen_apps: usize,
    pub permitted_bg_apps_active: usize,
    pub trimmed_ram_frames: usize,
}

/// Errors returned when enforcing strict background RAM quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedRamError {
    UnknownTask,
    TaskFrozenOrHalted,
    BackgroundRamCapExceeded { current: usize, cap: usize },
}

/// Compact fixed-size task control block (TCB) with Freeze/Resume snapshot & RAM quota tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskControlBlock {
    pub pid: ProcessId,
    pub origin: BinaryOrigin,
    pub state: TaskState,
    pub background_mode: bool,
    pub background_permitted: bool,
    /// Stage-41 explicit background keep-alive tag (`None` = auto-freeze 0% CPU!).
    pub bg_tag: BgKeepAliveTag,
    pub ticks_remaining: u32,
    pub total_ticks_used: u64,
    pub prior_strikes: u8,
    pub allocated_frames: usize,
    pub max_bg_frames: usize,
    pub saved_context: Option<TaskContext>,
    pub resume_count: u32,
}

impl TaskControlBlock {
    pub const fn new(pid: ProcessId, origin: BinaryOrigin, background_mode: bool) -> Self {
        let budget = if background_mode {
            DEFAULT_BACKGROUND_BUDGET
        } else {
            DEFAULT_FOREGROUND_BUDGET
        };
        Self {
            pid,
            origin,
            state: TaskState::Ready,
            background_mode,
            background_permitted: false,
            bg_tag: BgKeepAliveTag::None,
            ticks_remaining: budget,
            total_ticks_used: 0,
            prior_strikes: 0,
            allocated_frames: 0,
            max_bg_frames: DEFAULT_MAX_BG_FRAMES,
            saved_context: None,
            resume_count: 0,
        }
    }

    pub const fn security_context(&self) -> ProcessSecurityContext {
        ProcessSecurityContext {
            pid: self.pid,
            origin: self.origin,
            background_mode: self.background_mode,
            prior_strikes: self.prior_strikes,
        }
    }
}

/// Foreground-first budgeted scheduler integrated with instant security containment.
pub struct TaskScheduler {
    tasks: [Option<TaskControlBlock>; MAX_TASKS],
    active_count: usize,
    cursor: usize,
}

impl TaskScheduler {
    pub const fn new() -> Self {
        Self {
            tasks: [None; MAX_TASKS],
            active_count: 0,
            cursor: 0,
        }
    }

    /// Registers a new task in the fixed-capacity scheduler table.
    pub fn spawn_task(
        &mut self,
        pid: ProcessId,
        origin: BinaryOrigin,
        background_mode: bool,
    ) -> bool {
        if self.get_task(pid).is_some() {
            return false;
        }
        for slot in &mut self.tasks {
            if slot.is_none() {
                *slot = Some(TaskControlBlock::new(pid, origin, background_mode));
                self.active_count += 1;
                return true;
            }
        }
        false
    }

    pub fn get_task(&self, pid: ProcessId) -> Option<&TaskControlBlock> {
        self.tasks
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|tcb| tcb.pid == pid)
    }

    pub fn get_task_mut(&mut self, pid: ProcessId) -> Option<&mut TaskControlBlock> {
        self.tasks
            .iter_mut()
            .filter_map(|slot| slot.as_mut())
            .find(|tcb| tcb.pid == pid)
    }

    pub fn security_context_for(&self, pid: ProcessId) -> Option<ProcessSecurityContext> {
        self.get_task(pid).map(TaskControlBlock::security_context)
    }

    /// Immediately freezes a task so it will never be scheduled again.
    pub fn mark_halted_by_security(&mut self, pid: ProcessId) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            tcb.state = TaskState::HaltedBySecurity;
            tcb.ticks_remaining = 0;
            true
        } else {
            false
        }
    }

    /// Marks a halted malicious task as permanently purged after cleaner execution.
    pub fn mark_purged(&mut self, pid: ProcessId) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            tcb.state = TaskState::Purged;
            tcb.ticks_remaining = 0;
            true
        } else {
            false
        }
    }

    /// Records a security warning strike against a task for contextual risk elevation.
    pub fn record_security_strike(&mut self, pid: ProcessId) {
        if let Some(tcb) = self.get_task_mut(pid) {
            tcb.prior_strikes = tcb.prior_strikes.saturating_add(1);
        }
    }

    /// Updates foreground/background state and adjusts the remaining CPU tick budget.
    pub fn set_background_mode(&mut self, pid: ProcessId, background: bool) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            if matches!(tcb.state, TaskState::HaltedBySecurity | TaskState::Purged) {
                return false;
            }
            tcb.background_mode = background;
            tcb.ticks_remaining = if background {
                DEFAULT_BACKGROUND_BUDGET
            } else {
                DEFAULT_FOREGROUND_BUDGET
            };
            if !background && tcb.state == TaskState::BackgroundThrottled {
                tcb.state = TaskState::Ready;
            }
            true
        } else {
            false
        }
    }

    /// Accounts one timer tick against `pid`, throttling runaway background tasks automatically.
    pub fn on_timer_tick(&mut self, pid: ProcessId) -> Option<TaskState> {
        let tcb = self.get_task_mut(pid)?;
        if matches!(
            tcb.state,
            TaskState::HaltedBySecurity
                | TaskState::Purged
                | TaskState::BackgroundThrottled
                | TaskState::FrozenPreserved
        ) {
            return Some(tcb.state);
        }

        tcb.total_ticks_used = tcb.total_ticks_used.saturating_add(1);
        tcb.ticks_remaining = tcb.ticks_remaining.saturating_sub(1);

        if tcb.ticks_remaining == 0 {
            if tcb.background_mode {
                tcb.state = TaskState::BackgroundThrottled;
            } else {
                tcb.ticks_remaining = DEFAULT_FOREGROUND_BUDGET;
                tcb.state = TaskState::Ready;
            }
        }
        Some(tcb.state)
    }

    /// Saves a task's live CPU registers (`TaskContext`) so freezing & resuming preserves exact state.
    pub fn save_task_context(&mut self, pid: ProcessId, ctx: TaskContext) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            tcb.saved_context = Some(ctx);
            true
        } else {
            false
        }
    }

    /// Grants explicit user-approved background execution permission under a strict micro-RAM cap.
    pub fn grant_background_permission(&mut self, pid: ProcessId, max_bg_frames: usize) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            if matches!(tcb.state, TaskState::HaltedBySecurity | TaskState::Purged) {
                return false;
            }
            tcb.background_permitted = true;
            if tcb.bg_tag == BgKeepAliveTag::None {
                tcb.bg_tag = BgKeepAliveTag::BackgroundSync;
            }
            tcb.max_bg_frames = max_bg_frames.max(1);
            true
        } else {
            false
        }
    }

    /// Stage-41: Assigns an explicit `BgKeepAliveTag` to a task!
    /// - Non-`None` tag (`AudioPlayback`, `SystemCompositor`, `AiSecurityGuard`, `BackgroundSync`):
    ///   exempts ONLY this task from Freeze-on-Switch under micro-quota RAM cap!
    /// - `BgKeepAliveTag::None`: immediately restores strict 0% CPU Freeze-on-Switch.
    pub fn set_bg_keep_alive_tag(&mut self, pid: ProcessId, tag: BgKeepAliveTag) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            if matches!(tcb.state, TaskState::HaltedBySecurity | TaskState::Purged) {
                return false;
            }
            tcb.bg_tag = tag;
            if tag.allows_bg_run() {
                tcb.background_permitted = true;
                if tcb.background_mode && tcb.state == TaskState::FrozenPreserved {
                    tcb.state = TaskState::Ready;
                    tcb.ticks_remaining = MICRO_BG_CPU_BUDGET;
                }
            } else {
                tcb.background_permitted = false;
                if tcb.background_mode
                    && matches!(tcb.state, TaskState::Ready | TaskState::Running)
                {
                    tcb.state = TaskState::FrozenPreserved;
                    tcb.ticks_remaining = 0;
                }
            }
            true
        } else {
            false
        }
    }

    /// Returns the explicit Stage-41 `BgKeepAliveTag` assigned to `pid`.
    pub fn bg_keep_alive_tag(&self, pid: ProcessId) -> BgKeepAliveTag {
        self.get_task(pid)
            .map(|t| t.bg_tag)
            .unwrap_or(BgKeepAliveTag::None)
    }

    /// Revokes background execution permission — immediately freezes the task if it is in background!
    pub fn revoke_background_permission(&mut self, pid: ProcessId) -> bool {
        if let Some(tcb) = self.get_task_mut(pid) {
            tcb.background_permitted = false;
            tcb.bg_tag = BgKeepAliveTag::None;
            if tcb.background_mode
                && matches!(tcb.state, TaskState::Ready | TaskState::Running)
            {
                tcb.state = TaskState::FrozenPreserved;
                tcb.ticks_remaining = 0;
            }
            true
        } else {
            false
        }
    }

    /// Allocates 1 additional RAM frame for `pid`, strictly enforcing `max_bg_frames` when in background!
    pub fn account_task_frame_alloc(&mut self, pid: ProcessId) -> Result<usize, SchedRamError> {
        let tcb = self.get_task_mut(pid).ok_or(SchedRamError::UnknownTask)?;
        if matches!(
            tcb.state,
            TaskState::FrozenPreserved | TaskState::HaltedBySecurity | TaskState::Purged
        ) {
            return Err(SchedRamError::TaskFrozenOrHalted);
        }
        if tcb.background_mode && tcb.allocated_frames >= tcb.max_bg_frames {
            return Err(SchedRamError::BackgroundRamCapExceeded {
                current: tcb.allocated_frames,
                cap: tcb.max_bg_frames,
            });
        }
        tcb.allocated_frames = tcb.allocated_frames.saturating_add(1);
        Ok(tcb.allocated_frames)
    }

    /// Switches smartphone foreground focus to `focus_pid`:
    /// - All OTHER apps without `background_permitted` are **instantly frozen (`FrozenPreserved`)**
    ///   at 0% CPU while preserving their exact `TaskContext` for zero-restart instant resume!
    /// - Apps WITH `background_permitted` stay alive under strict `MICRO_BG_CPU_BUDGET` (2 ticks)
    ///   and `max_bg_frames` RAM trim so the focused foreground app experiences ZERO delay!
    /// - `focus_pid` resumes seamlessly from its preserved context without resetting!
    pub fn focus_foreground_task(&mut self, focus_pid: ProcessId) -> Option<FocusSwitchReport> {
        // Verify target exists and is not security-halted/purged.
        {
            let target = self.get_task(focus_pid)?;
            if matches!(target.state, TaskState::HaltedBySecurity | TaskState::Purged) {
                return None;
            }
        }

        let mut resumed_from_freeze = false;
        let mut newly_frozen_apps = 0usize;
        let mut permitted_bg_apps_active = 0usize;
        let mut trimmed_ram_frames = 0usize;

        for tcb in self.tasks.iter_mut().flatten() {
            if matches!(tcb.state, TaskState::HaltedBySecurity | TaskState::Purged) {
                continue;
            }

            if tcb.pid == focus_pid {
                if matches!(
                    tcb.state,
                    TaskState::FrozenPreserved | TaskState::BackgroundThrottled
                ) {
                    resumed_from_freeze = true;
                    tcb.resume_count = tcb.resume_count.saturating_add(1);
                }
                tcb.background_mode = false;
                tcb.state = TaskState::Running;
                tcb.ticks_remaining = DEFAULT_FOREGROUND_BUDGET;
            } else if tcb.background_permitted {
                // Permitted background app: strictly constrained to micro CPU & RAM cap!
                tcb.background_mode = true;
                tcb.state = TaskState::Ready;
                tcb.ticks_remaining = MICRO_BG_CPU_BUDGET;
                if tcb.allocated_frames > tcb.max_bg_frames {
                    trimmed_ram_frames += tcb.allocated_frames - tcb.max_bg_frames;
                    tcb.allocated_frames = tcb.max_bg_frames;
                }
                permitted_bg_apps_active += 1;
            } else {
                // Non-permitted app: INSTANT FREEZE (0% CPU) with full TaskContext preserved!
                tcb.background_mode = true;
                if tcb.state != TaskState::FrozenPreserved {
                    newly_frozen_apps += 1;
                }
                tcb.state = TaskState::FrozenPreserved;
                tcb.ticks_remaining = 0;
                // Trim non-essential cache frames down to minimal core state (keep at least 1 core state frame)
                if tcb.allocated_frames > 2 {
                    trimmed_ram_frames += tcb.allocated_frames - 2;
                    tcb.allocated_frames = 2;
                }
            }
        }

        Some(FocusSwitchReport {
            focused_pid: focus_pid,
            resumed_from_freeze,
            newly_frozen_apps,
            permitted_bg_apps_active,
            trimmed_ram_frames,
        })
    }

    /*
     Fitur wajib buat OS HP biar baterai irit sekelas iOS: begitu layar HP mati (`screen_on = false`),
     baterai tinggal <= 20% tanpa cas, atau suhu SoC tembus 43°C, semua aplikasi background langsung
     dibekukan (`BackgroundThrottled`) — tapi aplikasi foreground & AI Security Guard tetap jalan!

     NOTE: Belum menyimpan wakeup timer untuk push notification background tertentu.
     FUTURE FIX: Tambah whitelist push-wakeup singkat (1-2 detik) untuk pesan chat/telepon masuk.
                    "Baterai awet seharian!"
                                                        - 20/11/2026: RozukenZ
     */

    /// Applies smartphone screen-off, low-battery, and thermal background freezing.
    /// Stage-41: Respects explicit `BgKeepAliveTag` (`SystemCompositor`, `AiSecurityGuard`, &
    /// `AudioPlayback` unless battery is critically low `<= 15%`), while freezing all untagged BG apps!
    /// Returns the number of background tasks newly frozen.
    pub fn apply_mobile_power_policy(&mut self, power: &PowerThermalState) -> usize {
        if !power.should_freeze_background_apps() {
            return 0;
        }
        let critical_battery = !power.charging && power.battery_pct <= 15;
        let mut frozen_count = 0usize;
        for tcb in self.tasks.iter_mut().flatten() {
            let tag_exempt = match tcb.bg_tag {
                BgKeepAliveTag::SystemCompositor | BgKeepAliveTag::AiSecurityGuard => true,
                BgKeepAliveTag::AudioPlayback => !critical_battery,
                BgKeepAliveTag::BackgroundSync | BgKeepAliveTag::None => false,
            };
            if tcb.background_mode
                && !tag_exempt
                && matches!(tcb.state, TaskState::Ready | TaskState::Running)
            {
                tcb.state = TaskState::BackgroundThrottled;
                tcb.ticks_remaining = 0;
                frozen_count += 1;
            }
        }
        frozen_count
    }

    /// Selects the next runnable task:
    /// 1. Synchronizes with the AI Security Guard halt table before dispatch.
    /// 2. Always prefers foreground tasks over background tasks (iOS-like UI responsiveness).
    pub fn schedule_next<F>(&mut self, is_task_halted: F) -> Option<ProcessId>
    where
        F: Fn(ProcessId) -> bool,
    {
        // Pass 0: Enforce security halts across all slots.
        for tcb in self.tasks.iter_mut().flatten() {
            if matches!(tcb.state, TaskState::Ready | TaskState::Running)
                && is_task_halted(tcb.pid)
            {
                tcb.state = TaskState::HaltedBySecurity;
                tcb.ticks_remaining = 0;
            } else if tcb.state == TaskState::Running {
                tcb.state = TaskState::Ready;
            }
        }

        // Pass 1: Foreground tasks first.
        if let Some(pid) = self.pick_next_matching(|tcb| {
            tcb.state == TaskState::Ready && !tcb.background_mode
        }) {
            return Some(pid);
        }

        // Pass 2: Eligible background tasks with remaining budget.
        self.pick_next_matching(|tcb| {
            tcb.state == TaskState::Ready && tcb.background_mode && tcb.ticks_remaining > 0
        })
    }

    pub const fn total_tasks(&self) -> usize {
        self.active_count
    }

    fn pick_next_matching<P>(&mut self, predicate: P) -> Option<ProcessId>
    where
        P: Fn(&TaskControlBlock) -> bool,
    {
        for offset in 0..MAX_TASKS {
            let idx = (self.cursor + offset) % MAX_TASKS;
            if let Some(tcb) = self.tasks[idx].as_mut() {
                if predicate(tcb) {
                    tcb.state = TaskState::Running;
                    self.cursor = (idx + 1) % MAX_TASKS;
                    return Some(tcb.pid);
                }
            }
        }
        None
    }
}
