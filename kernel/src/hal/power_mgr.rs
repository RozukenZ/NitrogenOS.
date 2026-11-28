//! Stage-77: **Mobile Power Management — Tickless Idle (`NO_HZ`), Wakelocks / Power Assertions,
//! & Deep Sleep (`Suspend-to-RAM`) State Machine (`hal::power_mgr`)**!
//!
//! Solves Audit Gap #4:
//! - Previously, GIC Timer fired 250 IRQs/sec (`250 Hz`) NON-STOP even with the screen off in a pocket!
//! - `MobilePowerManager` implements iOS *Power Assertions* + Android *Wakelocks + Doze*:
//!   1. Per-PID typed Wakelocks (`ScreenOn`, `AudioPlayback`, `NetworkTransfer`, `AlarmWakeup`, `KernelSync`)
//!      with **mandatory max lease timeout** (buggy/rogue apps can NEVER hold a wakelock forever!).
//!   2. **Tickless Idle (`NO_HZ`) Planner**: when screen is off and zero active wakelocks remain,
//!      suspends periodic `250 Hz` ticks completely and arms a single one-shot wakeup strictly at
//!      `min(next_alarm_ms, next_thread_wake_ms)` — entering `DeepSleepSuspendToRam`!
//!   3. `purge_pid()` automatically releases all wakelocks on process exit or Force Purge.

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;

pub const MAX_WAKELOCKS: usize = 16;
pub const MAX_WAKELOCK_LEASE_MS: u64 = 60_000; // Hard 60s cap per lease so rogue apps cannot drain battery!
pub const ACTIVE_TICK_PERIOD_MS: u64 = 4; // 250 Hz when screen active
pub const MAX_TICKLESS_SLEEP_MS: u64 = 3_600_000; // 1 hour max single deep-sleep slice

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PowerState {
    ActiveScreenOn = 0,
    IdleLightDoze = 1,
    DeepSleepSuspendToRam = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WakelockKind {
    ScreenOn = 0,
    AudioPlayback = 1,
    NetworkTransfer = 2,
    AlarmWakeup = 3,
    KernelSync = 4,
}

impl WakelockKind {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ScreenOn),
            1 => Some(Self::AudioPlayback),
            2 => Some(Self::NetworkTransfer),
            3 => Some(Self::AlarmWakeup),
            4 => Some(Self::KernelSync),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WakeupReason {
    None = 0,
    PowerButton = 1,
    RtcAlarm = 2,
    ModemOrPush = 3,
    UsbCharger = 4,
    TouchWake = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerError {
    WakelockTableFull,
    WakelockNotFound,
    InvalidTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicklessPlan {
    pub target_state: PowerState,
    pub disable_periodic_250hz: bool,
    pub next_wakeup_ms: u64,
    pub ticks_saved: u64,
}

#[derive(Debug, Clone, Copy)]
struct WakelockSlot {
    active: bool,
    id: u32,
    owner_pid: ProcessId,
    kind: WakelockKind,
    expires_at_ms: u64,
}

impl WakelockSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            owner_pid: ProcessId(0),
            kind: WakelockKind::KernelSync,
            expires_at_ms: 0,
        }
    }
}

/// Complete Zero-Heap Mobile Power Manager (Tickless `NO_HZ` + Wakelocks + Deep Sleep)!
pub struct MobilePowerManager {
    state: PowerState,
    screen_on: bool,
    wakelocks: [WakelockSlot; MAX_WAKELOCKS],
    next_wl_id: u32,
    last_wakeup: WakeupReason,
    total_deep_sleep_entries: u64,
    total_ticks_saved: u64,
    total_expired_wakelocks: u64,
}

impl MobilePowerManager {
    pub const fn new() -> Self {
        Self {
            state: PowerState::ActiveScreenOn,
            screen_on: true,
            wakelocks: [WakelockSlot::empty(); MAX_WAKELOCKS],
            next_wl_id: 1,
            last_wakeup: WakeupReason::None,
            total_deep_sleep_entries: 0,
            total_ticks_saved: 0,
            total_expired_wakelocks: 0,
        }
    }

    pub const fn state(&self) -> PowerState {
        self.state
    }

    pub const fn is_screen_on(&self) -> bool {
        self.screen_on
    }

    pub const fn last_wakeup(&self) -> WakeupReason {
        self.last_wakeup
    }

    pub fn set_screen_on(&mut self, on: bool) {
        self.screen_on = on;
        if on {
            self.state = PowerState::ActiveScreenOn;
        }
    }

    /// Acquires a bounded-lease Wakelock / Power Assertion (capped at `60,000 ms` anti-drain!).
    pub fn acquire_wakelock(
        &mut self,
        pid: ProcessId,
        kind: WakelockKind,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<u32, PowerError> {
        if lease_ms == 0 {
            return Err(PowerError::InvalidTimeout);
        }
        let capped = lease_ms.min(MAX_WAKELOCK_LEASE_MS);
        let slot = self
            .wakelocks
            .iter_mut()
            .find(|w| !w.active)
            .ok_or(PowerError::WakelockTableFull)?;
        let id = self.next_wl_id;
        self.next_wl_id = self.next_wl_id.wrapping_add(1).max(1);
        *slot = WakelockSlot {
            active: true,
            id,
            owner_pid: pid,
            kind,
            expires_at_ms: now_ms.saturating_add(capped),
        };
        Ok(id)
    }

    pub fn release_wakelock(&mut self, pid: ProcessId, wl_id: u32) -> Result<(), PowerError> {
        let slot = self
            .wakelocks
            .iter_mut()
            .find(|w| w.active && w.id == wl_id && w.owner_pid == pid)
            .ok_or(PowerError::WakelockNotFound)?;
        *slot = WakelockSlot::empty();
        Ok(())
    }

    /// Reaps any expired wakelock leases so leaked assertions can NEVER keep CPU awake forever!
    pub fn expire_wakelocks(&mut self, now_ms: u64) -> usize {
        let mut expired = 0usize;
        for w in &mut self.wakelocks {
            if w.active && now_ms >= w.expires_at_ms {
                *w = WakelockSlot::empty();
                expired += 1;
                self.total_expired_wakelocks = self.total_expired_wakelocks.saturating_add(1);
            }
        }
        expired
    }

    pub fn active_wakelock_count(&self) -> usize {
        self.wakelocks.iter().filter(|w| w.active).count()
    }

    pub fn has_wakelock_kind(&self, kind: WakelockKind) -> bool {
        self.wakelocks.iter().any(|w| w.active && w.kind == kind)
    }

    /// Computes the **Tickless Idle (`NO_HZ`)** sleep plan for the ARM Generic Timer / PMIC:
    /// - Screen ON -> `ActiveScreenOn`, `250 Hz` (`4 ms` tick).
    /// - Screen OFF + active wakelock (e.g. background audio) -> `IdleLightDoze` (wakes at next timer/lease).
    /// - Screen OFF + ZERO wakelocks -> **`DeepSleepSuspendToRam`** with periodic 250 Hz ticks **DISABLED**!
    pub fn evaluate_tickless_plan(
        &mut self,
        now_ms: u64,
        next_rtc_alarm_delay_ms: Option<u64>,
        next_thread_sleep_delay_ms: Option<u64>,
    ) -> TicklessPlan {
        self.expire_wakelocks(now_ms);
        if self.screen_on {
            self.state = PowerState::ActiveScreenOn;
            return TicklessPlan {
                target_state: PowerState::ActiveScreenOn,
                disable_periodic_250hz: false,
                next_wakeup_ms: ACTIVE_TICK_PERIOD_MS,
                ticks_saved: 0,
            };
        }

        let mut next_wake = MAX_TICKLESS_SLEEP_MS;
        if let Some(a) = next_rtc_alarm_delay_ms {
            next_wake = next_wake.min(a.max(1));
        }
        if let Some(t) = next_thread_sleep_delay_ms {
            next_wake = next_wake.min(t.max(1));
        }

        let has_wl = self.active_wakelock_count() > 0;
        if has_wl {
            // Wake no later than earliest wakelock expiration
            for w in &self.wakelocks {
                if w.active {
                    let rem = w.expires_at_ms.saturating_sub(now_ms).max(1);
                    next_wake = next_wake.min(rem);
                }
            }
            self.state = PowerState::IdleLightDoze;
            let saved = (next_wake / ACTIVE_TICK_PERIOD_MS).saturating_sub(1);
            self.total_ticks_saved = self.total_ticks_saved.saturating_add(saved);
            TicklessPlan {
                target_state: PowerState::IdleLightDoze,
                disable_periodic_250hz: true,
                next_wakeup_ms: next_wake,
                ticks_saved: saved,
            }
        } else {
            self.state = PowerState::DeepSleepSuspendToRam;
            self.total_deep_sleep_entries = self.total_deep_sleep_entries.saturating_add(1);
            let saved = (next_wake / ACTIVE_TICK_PERIOD_MS).saturating_sub(1);
            self.total_ticks_saved = self.total_ticks_saved.saturating_add(saved);
            TicklessPlan {
                target_state: PowerState::DeepSleepSuspendToRam,
                disable_periodic_250hz: true,
                next_wakeup_ms: next_wake,
                ticks_saved: saved,
            }
        }
    }

    /// Wakes the device cleanly from `IdleLightDoze` or `DeepSleepSuspendToRam` on hardware IRQ!
    pub fn wake_device(&mut self, reason: WakeupReason, turn_screen_on: bool) {
        self.last_wakeup = reason;
        if turn_screen_on {
            self.screen_on = true;
            self.state = PowerState::ActiveScreenOn;
        } else if self.state == PowerState::DeepSleepSuspendToRam {
            self.state = PowerState::IdleLightDoze;
        }
    }

    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for w in &mut self.wakelocks {
            if w.active && w.owner_pid == pid {
                *w = WakelockSlot::empty();
                freed += 1;
            }
        }
        freed
    }

    pub const fn total_ticks_saved(&self) -> u64 {
        self.total_ticks_saved
    }

    pub const fn total_deep_sleep_entries(&self) -> u64 {
        self.total_deep_sleep_entries
    }
}

pub static POWER_MGR: SpinLock<MobilePowerManager> = SpinLock::new(MobilePowerManager::new());
