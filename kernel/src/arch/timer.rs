//! Stage-4 hardware timer abstraction & preemptive tick bridge to `TaskScheduler`.

use crate::sched::{TaskScheduler, TaskState};
use crate::security::policy::ProcessId;

/*
 Secret sauce for making iOS-grade efficiency actually happen on real silicon!
 `SystemClock` ingests hardware timer ticks (PIT/APIC on x86_64, ARM Generic Timer on AArch64),
 tracks millisecond uptime, and snitches straight to `TaskScheduler` so greedy background hogs get
 throttled and anything flagged by AI Security Halt gets booted off the CPU on sight.

 NOTE: Raw counter reads (`rdtsc` / `cntpct_el0`) are wired per-target; auto timer IRQ routing
       goes full-auto once the IDT/VBAR assembly stubs are live.
 FUTURE FIX: Auto-calibrate `tick_hz` from `CNTFRQ_EL0` (ARM64) & LAPIC timer (x86_64), plus add
             tickless-idle mode so battery drain hits rock bottom with the screen off.
                "Chill on power, ferocious on latency!"
                                                    - 20/11/2026: RozukenZ
 */

/// Hardware timer configuration (default 100 Hz = 10 ms per tick).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerConfig {
    pub tick_hz: u32,
    pub preempt_quantum_ticks: u32,
}

impl TimerConfig {
    pub const fn default_mobile() -> Self {
        Self {
            tick_hz: 100,
            preempt_quantum_ticks: 5,
        }
    }
}

/// Decision returned on every hardware timer interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickDecision {
    /// Current task still has budget and remains running.
    KeepRunning,
    /// Current task was throttled, halted by security, or finished its quantum — switch now!
    PreemptAndSwitch { next_pid: Option<ProcessId> },
}

/// Monotonic kernel clock + preemption driver wired directly into `TaskScheduler`.
pub struct SystemClock {
    config: TimerConfig,
    total_ticks: u64,
    quantum_elapsed: u32,
}

impl SystemClock {
    pub const fn new(config: TimerConfig) -> Self {
        Self {
            config,
            total_ticks: 0,
            quantum_elapsed: 0,
        }
    }

    /// Processes a single hardware timer tick and decides whether to preempt `current_pid`.
    pub fn on_hardware_tick<F>(
        &mut self,
        scheduler: &mut TaskScheduler,
        current_pid: Option<ProcessId>,
        is_task_halted: F,
    ) -> TickDecision
    where
        F: Fn(ProcessId) -> bool,
    {
        self.total_ticks = self.total_ticks.saturating_add(1);
        self.quantum_elapsed = self.quantum_elapsed.saturating_add(1);

        let Some(pid) = current_pid else {
            self.quantum_elapsed = 0;
            let next_pid = scheduler.schedule_next(is_task_halted);
            return TickDecision::PreemptAndSwitch { next_pid };
        };

        /*
         EXAMPLE BUG — TIMER TICK WITHOUT SECURITY HALT CHECK (KEPT FOR LORE):
         // if self.quantum_elapsed < self.config.preempt_quantum_ticks {
         //     return TickDecision::KeepRunning;
         // }
         //
         // WHY THIS LETS MALWARE SNEAK IN EXTRA SHOTS BEFORE PREEMPTION:
         // Politely waiting for a process's quantum to expire instead of checking `is_task_halted(pid)`
         // and `on_timer_tick()` right away gives a flagged ransomware process free extra milliseconds
         // to trash files! The instant check below cuts its mic mid-sentence.
         */
        if is_task_halted(pid) {
            scheduler.mark_halted_by_security(pid);
            self.quantum_elapsed = 0;
            let next_pid = scheduler.schedule_next(is_task_halted);
            return TickDecision::PreemptAndSwitch { next_pid };
        }

        let new_state = scheduler.on_timer_tick(pid);
        let force_switch = matches!(
            new_state,
            None | Some(TaskState::BackgroundThrottled)
                | Some(TaskState::HaltedBySecurity)
                | Some(TaskState::Purged)
        );

        if force_switch || self.quantum_elapsed >= self.config.preempt_quantum_ticks {
            self.quantum_elapsed = 0;
            let next_pid = scheduler.schedule_next(is_task_halted);
            TickDecision::PreemptAndSwitch { next_pid }
        } else {
            TickDecision::KeepRunning
        }
    }

    pub const fn total_ticks(&self) -> u64 {
        self.total_ticks
    }

    /// Monotonic uptime in milliseconds computed strictly with integer math.
    pub const fn uptime_ms(&self) -> u64 {
        let hz = if self.config.tick_hz == 0 {
            1
        } else {
            self.config.tick_hz as u64
        };
        self.total_ticks.saturating_mul(1000) / hz
    }
}

/// Reads the raw hardware cycle/timestamp counter (`rdtsc` on x86_64, `cntpct_el0` on AArch64).
pub fn read_hardware_counter() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: `rdtsc` is a non-modifying read of the CPU timestamp counter.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        ((u64::from(hi)) << 32) | u64::from(lo)
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let cnt: u64;
        // SAFETY: Reading `CNTPCT_EL0` returns the ARM Generic Timer physical counter.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntpct_el0",
                out(reg) cnt,
                options(nomem, nostack, preserves_flags),
            );
        }
        cnt
    }

    #[cfg(not(target_os = "none"))]
    {
        use core::sync::atomic::{AtomicU64, Ordering};
        static STUB_COUNTER: AtomicU64 = AtomicU64::new(1);
        STUB_COUNTER.fetch_add(1, Ordering::Relaxed)
    }
}

/// Reads the hardware timer frequency in Hz (`CNTFRQ_EL0` on ARM64 smartphones).
pub fn read_counter_freq_hz() -> u64 {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let freq: u64;
        // SAFETY: `CNTFRQ_EL0` is a read-only system register reporting ARM Generic Timer Hz.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) freq,
                options(nomem, nostack, preserves_flags),
            );
        }
        if freq == 0 {
            1_000_000
        } else {
            freq
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        1_000_000
    }
}

/// Computes live elapsed milliseconds since `boot_counter` using integer fixed-point math.
pub fn hardware_uptime_ms(boot_counter: u64) -> u64 {
    let now = read_hardware_counter();
    let delta = now.saturating_sub(boot_counter);
    let freq = read_counter_freq_hz().max(1);
    delta.saturating_mul(1000) / freq
}
