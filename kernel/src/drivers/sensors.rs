//! Stage-77: **Kernel Sensor Hub (`drivers::sensors`)** — Fixed-Point Accelerometer, Gyroscope,
//! Ambient Light, Proximity, **Auto-Rotate (with Hysteresis)**, & **Auto-Brightness**!
//!
//! Solves Audit Gap #6:
//! - Pure integer fixed-point (`milli-g`, `milli-deg/s`, `lux`, `mm` — ZERO FPU traps in EL1!).
//! - Supports iOS *CoreMotion* & Android *SensorManager* core mobile ergonomics:
//!   1. **Auto-Rotate (`Portrait0` / `Landscape90` / `Portrait180` / `Landscape270`)** with anti-jitter
//!      hysteresis deadzone so the UI never flickers at 45° tilt!
//!   2. **Auto-Brightness Curve (`0..10000+ lux` -> `12%..100%`)**!
//!   3. **Proximity Ear-Detect (`< 30 mm`)** to disable screen/touch during voice calls!
//!   4. Bounded zero-heap `32`-sample sensor ring buffer with per-PID subscriptions & `purge_pid()`!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;

pub const MAX_SENSOR_SUBSCRIBERS: usize = 8;
pub const SENSOR_RING_CAP: usize = 32;
pub const PROXIMITY_EAR_THRESHOLD_MM: u16 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScreenOrientation {
    Portrait0 = 0,
    Landscape90 = 1,
    PortraitUpsideDown180 = 2,
    Landscape270 = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorSample {
    /// Accelerometer in milli-g (`1000 mg = 1.0 G`, portrait upright = `(0, +1000, 0)`).
    pub accel_mg: [i16; 3],
    /// Gyroscope in milli-deg/sec.
    pub gyro_mdps: [i32; 3],
    /// Ambient light in lux (`0` = pitch dark, `300` = office, `10000` = sunlight).
    pub light_lux: u32,
    /// Proximity distance in millimeters (`0..29` = ear near, `>= 50` = far).
    pub proximity_mm: u16,
    pub timestamp_ms: u32,
}

impl SensorSample {
    pub const fn default_upright() -> Self {
        Self {
            accel_mg: [0, 1000, 0],
            gyro_mdps: [0, 0, 0],
            light_lux: 250,
            proximity_mm: 100,
            timestamp_ms: 0,
        }
    }
}

/// Computes smooth auto-brightness percentage (`12%..100%`) from ambient light `lux` using pure integer math!
pub const fn compute_auto_brightness_pct(lux: u32) -> u8 {
    if lux <= 5 {
        12
    } else if lux <= 50 {
        (12 + ((lux - 5) * 26) / 45) as u8 // 12%..38%
    } else if lux <= 300 {
        (38 + ((lux - 50) * 30) / 250) as u8 // 38%..68%
    } else if lux <= 1200 {
        (68 + ((lux - 300) * 32) / 900) as u8 // 68%..100%
    } else {
        100
    }
}

/// Zero-Heap Kernel Sensor Hub managing IMU, Light, Proximity, Auto-Rotate, & Auto-Brightness!
pub struct SensorHub {
    latest: SensorSample,
    ring: [SensorSample; SENSOR_RING_CAP],
    ring_head: usize,
    ring_len: usize,
    orientation: ScreenOrientation,
    rotation_locked: bool,
    auto_brightness_enabled: bool,
    subscribers: [Option<ProcessId>; MAX_SENSOR_SUBSCRIBERS],
    total_samples: u64,
}

impl SensorHub {
    pub const fn new() -> Self {
        Self {
            latest: SensorSample::default_upright(),
            ring: [SensorSample::default_upright(); SENSOR_RING_CAP],
            ring_head: 0,
            ring_len: 0,
            orientation: ScreenOrientation::Portrait0,
            rotation_locked: false,
            auto_brightness_enabled: true,
            subscribers: [None; MAX_SENSOR_SUBSCRIBERS],
            total_samples: 0,
        }
    }

    pub const fn latest(&self) -> SensorSample {
        self.latest
    }

    pub const fn orientation(&self) -> ScreenOrientation {
        self.orientation
    }

    pub const fn is_ear_near(&self) -> bool {
        self.latest.proximity_mm < PROXIMITY_EAR_THRESHOLD_MM
    }

    pub const fn recommended_brightness_pct(&self) -> u8 {
        compute_auto_brightness_pct(self.latest.light_lux)
    }

    pub fn set_rotation_locked(&mut self, locked: bool) {
        self.rotation_locked = locked;
    }

    pub fn set_auto_brightness(&mut self, enabled: bool) {
        self.auto_brightness_enabled = enabled;
    }

    pub fn subscribe(&mut self, pid: ProcessId) -> bool {
        if self.subscribers.iter().any(|s| *s == Some(pid)) {
            return true;
        }
        if let Some(slot) = self.subscribers.iter_mut().find(|s| s.is_none()) {
            *slot = Some(pid);
            true
        } else {
            false
        }
    }

    /// Pushes a new hardware sensor sample, updating Auto-Rotate (with 650 mg hysteresis threshold!).
    pub fn push_sample(&mut self, sample: SensorSample) -> ScreenOrientation {
        self.latest = sample;
        self.ring[self.ring_head] = sample;
        self.ring_head = (self.ring_head + 1) % SENSOR_RING_CAP;
        if self.ring_len < SENSOR_RING_CAP {
            self.ring_len += 1;
        }
        self.total_samples = self.total_samples.saturating_add(1);

        if !self.rotation_locked {
            let ax = sample.accel_mg[0];
            let ay = sample.accel_mg[1];
            let abs_x = ax.abs();
            let abs_y = ay.abs();
            // Hysteresis: dominant axis must exceed 650 mg AND beat the other axis by >= 250 mg!
            if abs_y >= 650 && abs_y >= abs_x + 250 {
                self.orientation = if ay >= 0 {
                    ScreenOrientation::Portrait0
                } else {
                    ScreenOrientation::PortraitUpsideDown180
                };
            } else if abs_x >= 650 && abs_x >= abs_y + 250 {
                self.orientation = if ax >= 0 {
                    ScreenOrientation::Landscape90
                } else {
                    ScreenOrientation::Landscape270
                };
            }
        }
        self.orientation
    }

    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for s in &mut self.subscribers {
            if *s == Some(pid) {
                *s = None;
                freed += 1;
            }
        }
        freed
    }

    pub const fn total_samples(&self) -> u64 {
        self.total_samples
    }
}

pub static SENSOR_HUB: SpinLock<SensorHub> = SpinLock::new(SensorHub::new());
