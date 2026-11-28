//! Stage-59: **Zero-Cost Rust HAL Traits** & Capability-Gated **Direct Hardware Access API**!
//!
//! Solves Audit Points #1 (*Zero-Cost Abstraction HAL*) and #3 (*Direct Hardware Access API*):
//! - All hardware traits (`UartHal`, `DisplayHal`, `GpuCommandHal`, `VpuCodecHal`, `DvfsPowerHal`)
//!   are monomorphized statically at compile time (ZERO vtable / ZERO runtime overhead!).
//! - `DirectHwCapController` strictly restricts DVFS CPU/GPU frequency & Display Refresh Rate
//!   (`60/90/120 Hz`) tuning to explicitly authorized System/Launcher PIDs (`CAP_DIRECT_HW_*`),
//!   blocking untrusted/sideloaded apps cleanly with `DirectHwError::CapabilityDenied`!

use crate::security::policy::{BinaryOrigin, ProcessId};
use crate::sync::SpinLock;

pub mod game_mode;
pub mod gfx_api;
pub mod power_mgr;

/// Zero-cost UART hardware abstraction (implemented by QEMU PL011 & RK3588S DW-APB UART2!).
pub trait UartHal {
    fn base_mmio(&self) -> usize;
    fn baud_rate(&self) -> u32;
    fn write_byte(&mut self, byte: u8);
    fn try_read_byte(&mut self) -> Option<u8>;
}

/// Zero-cost Display scanout & refresh-rate abstraction (implemented by QEMU ramfb & RK3588S VOP2!).
pub trait DisplayHal {
    fn width_px(&self) -> u16;
    fn height_px(&self) -> u16;
    fn refresh_hz(&self) -> u16;
    fn set_refresh_hz(&mut self, hz: u16) -> bool;
}

/// Zero-cost GPU command submission abstraction (implemented by `MaliG610GpuBridge`!).
pub trait GpuCommandHal {
    type Packet;
    fn submit_packet(&mut self, pkt: Self::Packet) -> bool;
    fn flush_queue(&mut self) -> usize;
    fn pending_packets(&self) -> usize;
}

/// Zero-cost Hardware Video Codec (VPU) abstraction (implemented by `RkmppVpuCodecBridge`!).
pub trait VpuCodecHal {
    type Job;
    type Surface;
    fn decode_hardware_frame(&mut self, job: &Self::Job) -> Result<Self::Surface, VpuError>;
    fn max_supported_resolution(&self) -> (u16, u16);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpuError {
    UnsupportedCodec,
    ResolutionExceedsHardware,
    InvalidBitstream,
    QueueBusy,
}

/// RK3588S big.LITTLE DVFS performance profile configurable via capability-gated Direct HW API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DvfsProfile {
    /// Cortex-A55 @ 1.2 GHz, Cortex-A76 parked — ultra-low power!
    EcoBattery = 0,
    /// Cortex-A55 @ 1.8 GHz + Cortex-A76 @ 1.8 GHz — smooth everyday mobile balance.
    Balanced = 1,
    /// Cortex-A76 @ 2.4 GHz + Mali-G610 @ 1000 MHz + 120Hz VOP2 — max flagship gaming/UI!
    Flagship120Hz = 2,
}

impl DvfsProfile {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::EcoBattery),
            1 => Some(Self::Balanced),
            2 => Some(Self::Flagship120Hz),
            _ => None,
        }
    }

    pub const fn big_core_mhz(self) -> u16 {
        match self {
            Self::EcoBattery => 1200,
            Self::Balanced => 1800,
            Self::Flagship120Hz => 2400,
        }
    }

    pub const fn gpu_mhz(self) -> u16 {
        match self {
            Self::EcoBattery => 400,
            Self::Balanced => 700,
            Self::Flagship120Hz => 1000,
        }
    }
}

/// Direct Hardware Access Capability bitmask (only granted to System Launcher / Settings / Core!).
pub const CAP_DIRECT_HW_DVFS: u32 = 1 << 0;
pub const CAP_DIRECT_HW_DISPLAY_HZ: u32 = 1 << 1;
pub const CAP_DIRECT_HW_THERMAL_FAN: u32 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectHwError {
    CapabilityDenied,
    TaskHalted,
    InvalidRefreshRate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectHwState {
    pub profile: DvfsProfile,
    pub display_hz: u16,
    pub fan_pwm_pct: u8,
    pub updates_applied: u32,
}

/// Capability-gated kernel controller for Direct Hardware Access API.
pub struct DirectHwCapController {
    state: DirectHwState,
}

impl DirectHwCapController {
    pub const fn new() -> Self {
        Self {
            state: DirectHwState {
                profile: DvfsProfile::Balanced,
                display_hz: 60,
                fan_pwm_pct: 30,
                updates_applied: 0,
            },
        }
    }

    pub const fn state(&self) -> DirectHwState {
        self.state
    }

    fn verify_cap(
        pid: ProcessId,
        origin: BinaryOrigin,
        granted_caps: u32,
        required_cap: u32,
    ) -> Result<(), DirectHwError> {
        if crate::security::is_task_halted(pid) {
            return Err(DirectHwError::TaskHalted);
        }
        if origin != BinaryOrigin::SystemCore || (granted_caps & required_cap) != required_cap {
            return Err(DirectHwError::CapabilityDenied);
        }
        Ok(())
    }

    pub fn set_dvfs_profile(
        &mut self,
        pid: ProcessId,
        origin: BinaryOrigin,
        granted_caps: u32,
        profile: DvfsProfile,
    ) -> Result<DirectHwState, DirectHwError> {
        Self::verify_cap(pid, origin, granted_caps, CAP_DIRECT_HW_DVFS)?;
        self.state.profile = profile;
        self.state.updates_applied = self.state.updates_applied.saturating_add(1);
        Ok(self.state)
    }

    pub fn set_display_refresh_hz(
        &mut self,
        pid: ProcessId,
        origin: BinaryOrigin,
        granted_caps: u32,
        hz: u16,
    ) -> Result<DirectHwState, DirectHwError> {
        Self::verify_cap(pid, origin, granted_caps, CAP_DIRECT_HW_DISPLAY_HZ)?;
        if hz != 60 && hz != 90 && hz != 120 {
            return Err(DirectHwError::InvalidRefreshRate);
        }
        self.state.display_hz = hz;
        self.state.updates_applied = self.state.updates_applied.saturating_add(1);
        Ok(self.state)
    }
}

pub static DIRECT_HW_CTRL: SpinLock<DirectHwCapController> =
    SpinLock::new(DirectHwCapController::new());
