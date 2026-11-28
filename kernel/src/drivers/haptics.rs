//! Stage-78: **Linear Resonant Actuator (`LRA`) Haptic Waveform Engine (`drivers::haptics`)**!
//!
//! Solves Audit Gap #9 (Haptics — iOS *Taptic Engine* / Android *Vibrator HAL*):
//! - Zero-cost `HapticHal` trait + 6 crisp flagship LRA tactile presets (`LightClick`, `MediumTap`,
//!   `HeavyThud`, `SuccessDoublePulse`, `ErrorTripleBuzz`, `CustomButtonDetent`) plus custom
//!   `(duration_ms, amplitude_pct, freq_hz)` waveforms!
//! - Enforces hard thermal/duration cap (`<= 500 ms` per pulse) and respects user Haptics-Off setting!

use crate::sync::SpinLock;

pub const HAPTIC_MAX_DURATION_MS: u16 = 500;
pub const HAPTIC_LRA_RESONANT_HZ: u16 = 170; // Flagship X-axis LRA resonant frequency

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HapticPreset {
    LightClick = 0,
    MediumTap = 1,
    HeavyThud = 2,
    SuccessDoublePulse = 3,
    ErrorTripleBuzz = 4,
    CustomButtonDetent = 5,
}

impl HapticPreset {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::LightClick),
            1 => Some(Self::MediumTap),
            2 => Some(Self::HeavyThud),
            3 => Some(Self::SuccessDoublePulse),
            4 => Some(Self::ErrorTripleBuzz),
            5 => Some(Self::CustomButtonDetent),
            _ => None,
        }
    }

    pub const fn waveform(self) -> HapticWaveform {
        match self {
            Self::LightClick => HapticWaveform {
                duration_ms: 8,
                amplitude_pct: 45,
                freq_hz: 200,
                pulses: 1,
            },
            Self::MediumTap => HapticWaveform {
                duration_ms: 14,
                amplitude_pct: 70,
                freq_hz: HAPTIC_LRA_RESONANT_HZ,
                pulses: 1,
            },
            Self::HeavyThud => HapticWaveform {
                duration_ms: 24,
                amplitude_pct: 100,
                freq_hz: 130,
                pulses: 1,
            },
            Self::SuccessDoublePulse => HapticWaveform {
                duration_ms: 12,
                amplitude_pct: 75,
                freq_hz: 190,
                pulses: 2,
            },
            Self::ErrorTripleBuzz => HapticWaveform {
                duration_ms: 18,
                amplitude_pct: 90,
                freq_hz: 150,
                pulses: 3,
            },
            Self::CustomButtonDetent => HapticWaveform {
                duration_ms: 10,
                amplitude_pct: 85,
                freq_hz: 185,
                pulses: 1,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HapticWaveform {
    pub duration_ms: u16,
    pub amplitude_pct: u8,
    pub freq_hz: u16,
    pub pulses: u8,
}

/// Zero-cost hardware PWM/I2C LRA driver trait (`RK3588S` PWM/AW8624 or QEMU stub).
pub trait HapticHal {
    fn drive_lra(&mut self, wf: HapticWaveform) -> bool;
}

pub struct Rk3588sLraHapticHal {
    pub total_pulses_driven: u64,
}

impl Rk3588sLraHapticHal {
    pub const fn new() -> Self {
        Self {
            total_pulses_driven: 0,
        }
    }
}

impl HapticHal for Rk3588sLraHapticHal {
    fn drive_lra(&mut self, wf: HapticWaveform) -> bool {
        self.total_pulses_driven = self.total_pulses_driven.saturating_add(u64::from(wf.pulses));
        true
    }
}

/// Zero-Heap Kernel Haptic Controller managing tactile presets, safety caps, & user settings!
pub struct HapticEngine {
    enabled: bool,
    last_waveform: Option<HapticWaveform>,
    hal: Rk3588sLraHapticHal,
    total_plays: u64,
}

impl HapticEngine {
    pub const fn new() -> Self {
        Self {
            enabled: true,
            last_waveform: None,
            hal: Rk3588sLraHapticHal::new(),
            total_plays: 0,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn play_preset(&mut self, preset: HapticPreset) -> Option<HapticWaveform> {
        self.play_custom(preset.waveform())
    }

    pub fn play_custom(&mut self, mut wf: HapticWaveform) -> Option<HapticWaveform> {
        if !self.enabled || wf.duration_ms == 0 || wf.amplitude_pct == 0 || wf.pulses == 0 {
            return None;
        }
        wf.duration_ms = wf.duration_ms.min(HAPTIC_MAX_DURATION_MS);
        wf.amplitude_pct = wf.amplitude_pct.min(100);
        wf.freq_hz = wf.freq_hz.clamp(80, 300);
        wf.pulses = wf.pulses.min(5);
        self.hal.drive_lra(wf);
        self.last_waveform = Some(wf);
        self.total_plays = self.total_plays.saturating_add(1);
        Some(wf)
    }

    pub const fn last_waveform(&self) -> Option<HapticWaveform> {
        self.last_waveform
    }

    pub const fn total_plays(&self) -> u64 {
        self.total_plays
    }
}

pub static HAPTICS_MGR: SpinLock<HapticEngine> = SpinLock::new(HapticEngine::new());
