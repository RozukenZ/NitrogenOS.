//! Stage-68: **Kernel-Arbitrated Game Mode & Performance Boost Governor (`NGameMode`)**!
//!
//! Safely grants ANY non-halted `.app` or Game Engine (e.g. **Cogent Engine**) flagship hardware
//! performance without exposing raw privileged registers:
//! - **RK3588S big.LITTLE Pinning**: Pins the foreground game to **4× Cortex-A76 @ 2.4 GHz**
//!   (`BIG_CORE_MASK = 0xF0`) while migrating background kernel workers to **4× Cortex-A55** (`0x0F`).
//! - **Aggressive Background Freeze + `zRAM-Lite` Reclamation**: Compresses idle frozen pages on
//!   entry so the game receives maximum RAM & L2/L3 cache bandwidth with zero background jitter!
//! - **Thermal Safety Loop (`N7ThermalBudget`)**: Dynamically scales recommended FPS & clock
//!   headroom (`>= 78°C` Warm -> 90Hz, `>= 86°C` Throttling -> 60Hz, `>= 94°C` Critical -> 30Hz)
//!   so games smoothly lower quality BEFORE silicon thermal shutdown!
//! - **Strict Ownership & Auto-Exit on `purge_pid()`**: Only the active game PID (or kernel) can
//!   modify/exit its boost session; crashing or force-closing automatically restores balanced power!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{N7GameProfile, N7ThermalBudget, N7ThermalState};

/// RK3588S 8-core affinity bitmasks: Cores `0..=3` = Cortex-A55 (Little), `4..=7` = Cortex-A76 (Big).
pub const RK3588S_LITTLE_CORE_MASK: u8 = 0x0F;
pub const RK3588S_BIG_CORE_MASK: u8 = 0xF0;
pub const RK3588S_ALL_CORES_MASK: u8 = 0xFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameModeError {
    TaskHalted,
    OwnedByAnotherGame,
    InvalidProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameModeSession {
    pub active_pid: Option<ProcessId>,
    pub profile: N7GameProfile,
    pub game_core_mask: u8,
    pub kernel_worker_mask: u8,
    pub target_fps: u16,
    pub big_core_mhz: u16,
    pub gpu_mhz: u16,
    pub bg_frozen_count: u16,
    pub zram_saved_kib: u16,
    pub temp_celsius: u8,
    pub thermal_state: N7ThermalState,
    pub total_entries: u64,
}

impl GameModeSession {
    pub const fn balanced_idle() -> Self {
        Self {
            active_pid: None,
            profile: N7GameProfile::Normal,
            game_core_mask: RK3588S_ALL_CORES_MASK,
            kernel_worker_mask: RK3588S_ALL_CORES_MASK,
            target_fps: 60,
            big_core_mhz: 1800,
            gpu_mhz: 700,
            bg_frozen_count: 0,
            zram_saved_kib: 0,
            temp_celsius: 36,
            thermal_state: N7ThermalState::Nominal,
            total_entries: 0,
        }
    }
}

/// Zero-heap EL1 Game Mode Governor orchestrating big.LITTLE affinity, thermal safety, & zRAM boost!
pub struct GameModeGovernor {
    session: GameModeSession,
}

impl GameModeGovernor {
    pub const fn new() -> Self {
        Self {
            session: GameModeSession::balanced_idle(),
        }
    }

    pub const fn session(&self) -> GameModeSession {
        self.session
    }

    /// Requests entering/updating/exiting Game Mode for `pid` (rejects halted tasks & cross-PID hijacks!).
    pub fn request_profile(
        &mut self,
        pid: ProcessId,
        profile: N7GameProfile,
        frozen_bg_apps: u16,
        zram_saved_kib: u16,
    ) -> Result<GameModeSession, GameModeError> {
        if crate::security::is_task_halted(pid) {
            return Err(GameModeError::TaskHalted);
        }
        if let Some(owner) = self.session.active_pid {
            if owner != pid {
                return Err(GameModeError::OwnedByAnotherGame);
            }
        }
        if profile == N7GameProfile::Normal {
            let temp = self.session.temp_celsius;
            let entries = self.session.total_entries;
            self.session = GameModeSession::balanced_idle();
            self.session.temp_celsius = temp;
            self.session.total_entries = entries;
            self.recompute_thermal_caps();
            return Ok(self.session);
        }

        if self.session.active_pid.is_none() {
            self.session.total_entries = self.session.total_entries.saturating_add(1);
        }
        self.session.active_pid = Some(pid);
        self.session.profile = profile;
        self.session.bg_frozen_count = frozen_bg_apps;
        self.session.zram_saved_kib = zram_saved_kib;
        match profile {
            N7GameProfile::Normal => {}
            N7GameProfile::Balanced60 => {
                self.session.game_core_mask = RK3588S_BIG_CORE_MASK;
                self.session.kernel_worker_mask = RK3588S_LITTLE_CORE_MASK;
                self.session.big_core_mhz = 2000;
                self.session.gpu_mhz = 800;
            }
            N7GameProfile::Performance90 => {
                self.session.game_core_mask = RK3588S_BIG_CORE_MASK;
                self.session.kernel_worker_mask = RK3588S_LITTLE_CORE_MASK;
                self.session.big_core_mhz = 2200;
                self.session.gpu_mhz = 900;
            }
            N7GameProfile::MaxFps120 => {
                self.session.game_core_mask = RK3588S_BIG_CORE_MASK;
                self.session.kernel_worker_mask = RK3588S_LITTLE_CORE_MASK;
                self.session.big_core_mhz = 2400;
                self.session.gpu_mhz = 1000;
            }
        }
        self.recompute_thermal_caps();
        Ok(self.session)
    }

    /// Updates live silicon temperature (°C) and smoothly scales FPS/clock budget before overheating!
    pub fn update_silicon_temp(&mut self, temp_celsius: u8) -> N7ThermalBudget {
        self.session.temp_celsius = temp_celsius;
        self.recompute_thermal_caps();
        self.thermal_budget()
    }

    fn recompute_thermal_caps(&mut self) {
        let req_fps = self.session.profile.target_fps();
        let t = self.session.temp_celsius;
        if t >= 94 {
            self.session.thermal_state = N7ThermalState::Critical;
            self.session.target_fps = 30;
            self.session.big_core_mhz = self.session.big_core_mhz.min(1200);
            self.session.gpu_mhz = self.session.gpu_mhz.min(400);
        } else if t >= 86 {
            self.session.thermal_state = N7ThermalState::Throttling;
            self.session.target_fps = req_fps.min(60);
            self.session.big_core_mhz = self.session.big_core_mhz.min(1800);
            self.session.gpu_mhz = self.session.gpu_mhz.min(700);
        } else if t >= 78 {
            self.session.thermal_state = N7ThermalState::Warm;
            self.session.target_fps = req_fps.min(90);
            self.session.big_core_mhz = self.session.big_core_mhz.min(2200);
            self.session.gpu_mhz = self.session.gpu_mhz.min(900);
        } else {
            self.session.thermal_state = N7ThermalState::Nominal;
            self.session.target_fps = req_fps;
        }
    }

    pub const fn thermal_budget(&self) -> N7ThermalBudget {
        N7ThermalBudget {
            state: self.session.thermal_state as u8,
            temp_celsius: self.session.temp_celsius,
            recommended_fps: self.session.target_fps,
            big_core_mhz: self.session.big_core_mhz,
            gpu_mhz: self.session.gpu_mhz,
            bg_frozen_count: self.session.bg_frozen_count,
            zram_saved_kib: self.session.zram_saved_kib,
        }
    }

    /// Automatically exits Game Mode and restores balanced big.LITTLE clocks if the game PID exits/crashes!
    pub fn purge_pid(&mut self, pid: ProcessId) -> bool {
        if self.session.active_pid == Some(pid) {
            let temp = self.session.temp_celsius;
            let entries = self.session.total_entries;
            self.session = GameModeSession::balanced_idle();
            self.session.temp_celsius = temp;
            self.session.total_entries = entries;
            self.recompute_thermal_caps();
            true
        } else {
            false
        }
    }
}

pub static GAME_MODE_GOV: SpinLock<GameModeGovernor> = SpinLock::new(GameModeGovernor::new());
