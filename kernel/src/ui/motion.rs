//! Stage-28 Fixed-Point iOS Spring Physics & `Power Up -> Lockscreen -> Homescreen` Motion Engine!

/*
 Supaya interaksi NitrogenOS gak lagi patah-patah atau linear kaku, modul `ui::motion` ini
 menjalankan mesin fisika pegas harmonis teredam (*Damped Harmonic Spring*, skala fixed-point 1000,
 nol FPU, `#![no_std]`) untuk seluruh siklus hidup visual HP:
 1. **Power Up Stage (`BootPhase::PowerUp`)**:
    Layar OLED hitam menyala perlahan dengan cahaya aurora + emblem kaca **NitrogenOS** yang
    memekar halus lewat pegas (`0.82 -> 1.00`) + sapuan kilau lembut (TANPA log console!).
 2. **Lock Screen Stage (`BootPhase::LockScreen`)**:
    Masuk mulus dari Power Up, mendukung **geser naik mengikuti jari/kursor secara live**
    (`lock_drag_y`), pegas bukaan panel kaca Passcode, **press-scale** pada tiap tombol angka,
    dan **getaran pegas horizontal (`pin_shake`)** khas iOS saat PIN salah!
 3. **Home Screen Stage (`BootPhase::HomeScreen`)**:
    Transisi *staggered spring* saat PIN benar — widget jam kaca, baris ikon 1, baris ikon 2,
    dan Floating Glass Dock meluncur masuk bertahap secara organik!

 NOTE: Menggunakan sub-stepping fixed-point `dt <= 20ms` agar stabil 100% tanpa overflow.
 FUTURE FIX: Tambah velocity carry-over dari kecepatan swipe jari saat transisi App Switcher!
                "Gerakan pegas halus ala iOS, 100% murni integer!"
                                                    - 22/11/2026: RozukenZ
 */

pub const SPRING_SCALE: i32 = 1000;

/// Startup & primary presentation phase of NitrogenOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPhase {
    PowerUp,
    LockScreen,
    HomeScreen,
}

/// Pure-integer fixed-point damped harmonic oscillator (`position` & `target` scaled by `1000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spring1D {
    pub pos: i32,
    pub vel: i32,
    pub target: i32,
    pub stiffness: i32,
    pub damping: i32,
}

impl Spring1D {
    pub const fn new(initial: i32, target: i32, stiffness: i32, damping: i32) -> Self {
        Self {
            pos: initial,
            vel: 0,
            target,
            stiffness,
            damping,
        }
    }

    /// Standard responsive iOS sheet / unlock spring (`k=220, c=26`).
    pub const fn ios_default(initial: i32, target: i32) -> Self {
        Self::new(initial, target, 220, 26)
    }

    /// Stage-47: Ultra-responsive critically-damped gesture settle spring (`k=520, c=44`).
    /// Settles crisp horizontal swipes & switcher transitions in ~3-4 frames with zero sluggish tail!
    pub const fn ios_snappy(initial: i32, target: i32) -> Self {
        Self::new(initial, target, 520, 44)
    }

    /// Calm flagship Power Up bloom spring (`k=140, c=22`).
    pub const fn ios_powerup(initial: i32, target: i32) -> Self {
        Self::new(initial, target, 140, 22)
    }

    /// Rapid under-damped horizontal shake spring for invalid passcode entry (`k=620, c=14`).
    pub const fn ios_wrong_pin_shake() -> Self {
        Self {
            pos: 0,
            vel: 9_500,
            target: 0,
            stiffness: 620,
            damping: 14,
        }
    }

    /// Advances the spring physics by `dt_ms` milliseconds using clamped Euler sub-steps.
    pub fn step(&mut self, dt_ms: u32) {
        let mut remaining = dt_ms.min(120);
        while remaining > 0 {
            let dt = remaining.min(16) as i64;
            remaining -= dt as u32;

            let disp = (self.pos - self.target) as i64;
            let force = -(self.stiffness as i64) * disp - (self.damping as i64) * (self.vel as i64);
            // Acceleration in units/s^2 -> integrate over `dt` ms (`dt / 1000`) with zero-stall rounding
            let dv_num = force * dt;
            let dv = if dv_num != 0 && dv_num.abs() < 1000 {
                dv_num.signum()
            } else {
                dv_num / 1000
            };
            self.vel = (self.vel as i64 + dv).clamp(-40_000, 40_000) as i32;
            let dp_num = (self.vel as i64) * dt;
            let dp = if dp_num != 0 && dp_num.abs() < 1000 {
                dp_num.signum()
            } else {
                dp_num / 1000
            };
            self.pos = (self.pos as i64 + dp).clamp(-20_000, 20_000) as i32;
        }
        if self.is_settled() {
            self.pos = self.target;
            self.vel = 0;
        }
    }

    /// Returns `true` once displacement and velocity are negligible.
    pub const fn is_settled(&self) -> bool {
        let d = self.pos - self.target;
        let abs_d = if d < 0 { -d } else { d };
        let abs_v = if self.vel < 0 { -self.vel } else { self.vel };
        abs_d <= 4 && abs_v <= 65
    }
}

/// Complete real-time motion parameters consumed by the iOS Glass UI renderer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiMotionFrame {
    pub phase: BootPhase,
    /// `0..=1000`: Power Up ambient bloom & emblem scale progress.
    pub powerup_bloom: i32,
    /// Horizontal specular light sweep offset (`-50..=50`) across the Power Up emblem.
    pub emblem_sweep_x: isize,
    /// Live finger/cursor vertical drag upward (`0..=260` px) on Lock Screen cover!
    pub lock_drag_up_px: i32,
    /// Horizontal spring shake offset (`-16..=16` px) on wrong 4-digit passcode!
    pub pin_shake_x: i32,
    /// Currently pressed keypad digit (`0..=9`), `10` = Clear, `11` = Delete, for tactile press highlight.
    pub pressed_keypad_idx: Option<u8>,
    /// Currently pressed Home Screen icon index (`0..=7`) for tactile press-scale compression.
    pub pressed_home_icon: Option<usize>,
    /// `0..=1000`: Staggered Home Screen spring entrance (`1000` = fully settled at rest).
    pub home_entrance: i32,
    /// Stage-29: Smooth horizontal slide offset (pixels) for PreviewScreen (`Switcher`) carousel!
    pub switcher_offset_x: i32,
    /// Stage-29: Smooth horizontal slide offset (pixels) for HomeScreen pages / Widgets swipe!
    pub home_apps_offset_x: i32,
    /// Stage-34: Live upward swipe-to-exit / minimize progress (`0..=260` dp) when leaving an app!
    pub app_swipe_up_px: i32,
    /// Stage-34: Spring entrance/exit scale & glide progress (`0..=1000`, `1000` = settled!) for PreviewScreen!
    pub switcher_scale_y: i32,
    /// Stage-37: Live interactive pull-down curtain height (`0..=640` dp, `640` = fully open!)
    /// for Control Center (top-right pull) & Notification Center (top-left pull)!
    pub shade_pull_y: i32,
}

impl UiMotionFrame {
    pub const fn settled_home() -> Self {
        Self {
            phase: BootPhase::HomeScreen,
            powerup_bloom: SPRING_SCALE,
            emblem_sweep_x: 0,
            lock_drag_up_px: 0,
            pin_shake_x: 0,
            pressed_keypad_idx: None,
            pressed_home_icon: None,
            home_entrance: SPRING_SCALE,
            switcher_offset_x: 0,
            home_apps_offset_x: 0,
            app_swipe_up_px: 0,
            switcher_scale_y: SPRING_SCALE,
            shade_pull_y: 640,
        }
    }

    pub const fn settled_lock() -> Self {
        Self {
            phase: BootPhase::LockScreen,
            powerup_bloom: SPRING_SCALE,
            emblem_sweep_x: 0,
            lock_drag_up_px: 0,
            pin_shake_x: 0,
            pressed_keypad_idx: None,
            pressed_home_icon: None,
            home_entrance: 0,
            switcher_offset_x: 0,
            home_apps_offset_x: 0,
            app_swipe_up_px: 0,
            switcher_scale_y: SPRING_SCALE,
            shade_pull_y: 640,
        }
    }

    /// Computes staggered vertical offset & alpha (`0..=255`) for Home Screen unlock layer `tier` (`0..=3`).
    pub fn home_layer_offset_and_alpha(&self, tier: i32) -> (i32, u8) {
        let p = self.home_entrance.clamp(0, SPRING_SCALE);
        if p >= SPRING_SCALE - 4 {
            return (0, 255);
        }
        // Stagger delay per tier: Widget(0) -> Row1(1) -> Row2(2) -> Glass Dock(3)
        let delay = tier * 110;
        let local = (((p - delay).max(0) * SPRING_SCALE) / (SPRING_SCALE - delay).max(1))
            .clamp(0, SPRING_SCALE);
        let offset_y = ((SPRING_SCALE - local) * (28 + tier * 8)) / SPRING_SCALE;
        let alpha = ((local * 255) / SPRING_SCALE).clamp(0, 255) as u8;
        (offset_y, alpha)
    }
}
