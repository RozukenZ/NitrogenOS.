//! Stage-74: **Physical Smartphone Hardware Buttons Driver & SDK Controller (`drivers::hw_buttons`)**!
//!
//! Manages all **4 physical chassis buttons** for NitrogenOS / Orange Pi 5 (`RK3588S` GPIO/PMIC):
//! 1. **`VolumeUp` (`GPIO0_B5`)**: +10% system volume (`0..=100%`) OR foreground-app trigger (e.g. camera shutter)
//! 2. **`VolumeDown` (`GPIO0_B6`)**: -10% system volume, plus **`Power + VolumeDown` chord = Instant Screenshot!**
//! 3. **`Power` (`RK806 PMIC PWRON`)**: Short press = Lock/Wake Screen, Long press (`>= 1200 ms`) = Power Menu!
//!    **SECURITY RULE:** 3rd-party EL0 apps can NEVER hijack or suppress the `Power` button!
//! 4. **`ActionCustom` (100% Fully Customizable User Button!)**:
//!    User freely binds **Short Press**, **Double Press (`<= 350 ms`)**, AND **Long Press (`>= 550 ms`)**
//!    to ANY action: Silent Mode, Flashlight, Camera, Game Mode 120Hz, App Search, Desktop Mode,
//!    QR Scanner, Launch ANY installed `.app` slot, OR dispatch directly to the foreground `.app`!
//!
//! Pure `#![no_std]`, zero-heap, hardware debounce (`20 ms`), zero background snooping!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{
    N7ButtonEvent, N7ButtonGesture, N7CustomButtonAction, N7HwButton, N7_BTN_MASK_POWER,
};

pub const HW_BTN_DEBOUNCE_MS: u32 = 20;
pub const HW_BTN_DOUBLE_CLICK_MS: u32 = 350;
pub const HW_BTN_LONG_PRESS_MS: u32 = 550;
pub const HW_BTN_POWER_LONG_MS: u32 = 1200;
pub const MAX_BTN_SUBSCRIBERS: usize = 8;
pub const MAX_BTN_EVENT_QUEUE: usize = 16;

/// Zero-cost hardware GPIO/PMIC button reader trait (implemented by RK3588S GPIO & QEMU stub!).
pub trait ButtonHal {
    fn read_raw_pressed_mask(&self) -> u8;
    fn button_gpio_pin(&self, btn: N7HwButton) -> u16;
}

/// Orange Pi 5 (`RK3588S` GPIO0 + `RK806` PMIC) default button pin mapping!
pub struct Rk3588sButtonHal;
impl ButtonHal for Rk3588sButtonHal {
    fn read_raw_pressed_mask(&self) -> u8 {
        0
    }

    fn button_gpio_pin(&self, btn: N7HwButton) -> u16 {
        match btn {
            N7HwButton::VolumeUp => 13,     // GPIO0_B5
            N7HwButton::VolumeDown => 14,   // GPIO0_B6
            N7HwButton::Power => 0x0806,    // RK806 PMIC PWRON IRQ
            N7HwButton::ActionCustom => 15, // GPIO0_B7 (User Fully Custom Action Button!)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonError {
    PowerHijackForbidden,
    InvalidButtonOrAction,
    SubscriberTableFull,
    NotForegroundApp,
}

/// OS-level action resolved by `HardwareButtonController` on every physical press/release!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemButtonOutcome {
    None,
    VolumeChanged { volume_pct: u8, delta: i8 },
    ToggleLockWake,
    ShowPowerMenu,
    TakeScreenshot,
    EmergencyAccessibilityChord,
    CustomActionTriggered {
        gesture: N7ButtonGesture,
        action: N7CustomButtonAction,
        app_slot: u8,
    },
    ForwardedToForegroundApp {
        pid: ProcessId,
        event: N7ButtonEvent,
    },
}

#[derive(Debug, Clone, Copy)]
struct ButtonTrackState {
    pressed: bool,
    down_at_ms: u32,
    last_change_ms: u32,
    last_short_up_ms: u32,
    chord_consumed: bool,
}

impl ButtonTrackState {
    const fn idle() -> Self {
        Self {
            pressed: false,
            down_at_ms: 0,
            last_change_ms: 0,
            last_short_up_ms: 0,
            chord_consumed: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CustomBindingSlot {
    action: N7CustomButtonAction,
    app_slot: u8,
}

#[derive(Debug, Clone, Copy)]
struct ButtonSubscriber {
    active: bool,
    pid: ProcessId,
    mask: u32,
}

impl ButtonSubscriber {
    const fn empty() -> Self {
        Self {
            active: false,
            pid: ProcessId(0),
            mask: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedButtonEvent {
    target_pid: ProcessId,
    event: N7ButtonEvent,
}

/// Complete Zero-Heap EL1 Hardware Button State Machine & Foreground App Event Broker!
pub struct HardwareButtonController {
    tracks: [ButtonTrackState; 4],
    /// Independent bindings for `ActionCustom`: `[0]=ShortPress, [1]=DoublePress, [2]=LongPress`!
    custom_bindings: [CustomBindingSlot; 3],
    volume_pct: u8,
    muted: bool,
    foreground_pid: Option<ProcessId>,
    subscribers: [ButtonSubscriber; MAX_BTN_SUBSCRIBERS],
    queue: [Option<QueuedButtonEvent>; MAX_BTN_EVENT_QUEUE],
    q_head: usize,
    q_tail: usize,
    q_len: usize,
    total_events: u64,
    debounced_glitches: u64,
    power_hijack_blocks: u64,
}

impl HardwareButtonController {
    pub const fn new() -> Self {
        Self {
            tracks: [ButtonTrackState::idle(); 4],
            custom_bindings: [
                // Short Press default: Silent Mode Toggle
                CustomBindingSlot {
                    action: N7CustomButtonAction::SilentModeToggle,
                    app_slot: 0,
                },
                // Double Press default: Instant Quick Camera!
                CustomBindingSlot {
                    action: N7CustomButtonAction::LaunchCamera,
                    app_slot: 0,
                },
                // Long Press default: Toggle Game Mode 120Hz!
                CustomBindingSlot {
                    action: N7CustomButtonAction::ToggleGameMode,
                    app_slot: 0,
                },
            ],
            volume_pct: 70,
            muted: false,
            foreground_pid: None,
            subscribers: [ButtonSubscriber::empty(); MAX_BTN_SUBSCRIBERS],
            queue: [None; MAX_BTN_EVENT_QUEUE],
            q_head: 0,
            q_tail: 0,
            q_len: 0,
            total_events: 0,
            debounced_glitches: 0,
            power_hijack_blocks: 0,
        }
    }

    pub const fn volume_pct(&self) -> u8 {
        self.volume_pct
    }

    pub const fn is_muted(&self) -> bool {
        self.muted
    }

    pub fn set_foreground_pid(&mut self, pid: Option<ProcessId>) {
        self.foreground_pid = pid;
    }

    pub fn custom_binding(&self, gesture: N7ButtonGesture) -> (N7CustomButtonAction, u8) {
        let idx = match gesture {
            N7ButtonGesture::ShortPress => 0,
            N7ButtonGesture::DoublePress => 1,
            _ => 2,
        };
        let b = self.custom_bindings[idx];
        (b.action, b.app_slot)
    }

    /// Rebinds Short, Double, or Long press of the **Fully Custom Button** to ANY user-chosen action!
    pub fn set_custom_binding(
        &mut self,
        gesture: N7ButtonGesture,
        action: N7CustomButtonAction,
        app_slot: u8,
    ) -> Result<(), ButtonError> {
        let idx = match gesture {
            N7ButtonGesture::ShortPress => 0,
            N7ButtonGesture::DoublePress => 1,
            N7ButtonGesture::LongPress => 2,
            _ => return Err(ButtonError::InvalidButtonOrAction),
        };
        self.custom_bindings[idx] = CustomBindingSlot { action, app_slot };
        Ok(())
    }

    /// Cycles the Short-Press Custom Button action cleanly (for 1-tap Settings UI toggle!).
    pub fn cycle_short_custom_action(&mut self) -> N7CustomButtonAction {
        let next_raw = ((self.custom_bindings[0].action as u8) + 1) % 9;
        let next = N7CustomButtonAction::from_raw(next_raw)
            .unwrap_or(N7CustomButtonAction::SilentModeToggle);
        self.custom_bindings[0].action = next;
        next
    }

    /// Subscribes an EL0 app to `VolumeUp`, `VolumeDown`, and/or `ActionCustom`!
    /// **STRICT SECURITY:** Attempting to subscribe/hijack `Power` is ALWAYS REJECTED (`PowerHijackForbidden`)!
    pub fn subscribe(&mut self, pid: ProcessId, mask: u32) -> Result<(), ButtonError> {
        if (mask & N7_BTN_MASK_POWER) != 0 {
            self.power_hijack_blocks = self.power_hijack_blocks.saturating_add(1);
            return Err(ButtonError::PowerHijackForbidden);
        }
        if let Some(sub) = self.subscribers.iter_mut().find(|s| s.active && s.pid == pid) {
            sub.mask = mask;
            return Ok(());
        }
        let slot = self
            .subscribers
            .iter_mut()
            .find(|s| !s.active)
            .ok_or(ButtonError::SubscriberTableFull)?;
        *slot = ButtonSubscriber {
            active: true,
            pid,
            mask,
        };
        Ok(())
    }

    /// Polls the next queued hardware button event ONLY if `pid` is the active foreground app!
    pub fn poll_event_for_pid(&mut self, pid: ProcessId) -> Option<N7ButtonEvent> {
        if self.foreground_pid != Some(pid) || self.q_len == 0 {
            return None;
        }
        let mut scanned = 0usize;
        while scanned < self.q_len {
            let idx = (self.q_head + scanned) % MAX_BTN_EVENT_QUEUE;
            if let Some(item) = self.queue[idx] {
                if item.target_pid == pid {
                    // Pop when at head, else clear slot and compact cleanly
                    if scanned == 0 {
                        self.queue[idx] = None;
                        self.q_head = (self.q_head + 1) % MAX_BTN_EVENT_QUEUE;
                        self.q_len -= 1;
                    } else {
                        self.queue[idx] = None;
                    }
                    return Some(item.event);
                }
            }
            scanned += 1;
        }
        None
    }

    fn enqueue_for_foreground(&mut self, pid: ProcessId, ev: N7ButtonEvent) {
        if self.q_len == MAX_BTN_EVENT_QUEUE {
            // Drop oldest to stay bounded zero-heap
            self.q_head = (self.q_head + 1) % MAX_BTN_EVENT_QUEUE;
            self.q_len -= 1;
        }
        self.queue[self.q_tail] = Some(QueuedButtonEvent {
            target_pid: pid,
            event: ev,
        });
        self.q_tail = (self.q_tail + 1) % MAX_BTN_EVENT_QUEUE;
        self.q_len += 1;
    }

    fn fg_subscribes(&self, btn: N7HwButton) -> Option<ProcessId> {
        let fg = self.foreground_pid?;
        let m = btn.mask();
        if self
            .subscribers
            .iter()
            .any(|s| s.active && s.pid == fg && (s.mask & m) != 0)
        {
            Some(fg)
        } else {
            None
        }
    }

    /// Processes a raw hardware press (`pressed = true`) or release (`pressed = false`) edge at `now_ms`!
    /// Enforces 20 ms hardware debounce, hardware chords (`Power + VolDown` = Screenshot),
    /// Short/Double/Long press detection, and strict foreground-only event routing!
    pub fn on_button_edge(
        &mut self,
        btn: N7HwButton,
        pressed: bool,
        now_ms: u32,
    ) -> SystemButtonOutcome {
        let idx = btn as usize;
        let tr = self.tracks[idx];

        // 1. Hardware mechanical switch debounce (`< 20 ms` bounce glitch filtered cleanly!)
        if tr.last_change_ms != 0 && now_ms.saturating_sub(tr.last_change_ms) < HW_BTN_DEBOUNCE_MS {
            self.debounced_glitches = self.debounced_glitches.saturating_add(1);
            return SystemButtonOutcome::None;
        }
        if tr.pressed == pressed {
            return SystemButtonOutcome::None;
        }

        self.tracks[idx].pressed = pressed;
        self.tracks[idx].last_change_ms = now_ms;

        if pressed {
            self.tracks[idx].down_at_ms = now_ms;
            self.tracks[idx].chord_consumed = false;

            // 2. Check Hardware Chords on press!
            // `Power + VolumeDown` -> Instant Screenshot!
            if (btn == N7HwButton::Power && self.tracks[N7HwButton::VolumeDown as usize].pressed)
                || (btn == N7HwButton::VolumeDown && self.tracks[N7HwButton::Power as usize].pressed)
            {
                self.tracks[N7HwButton::Power as usize].chord_consumed = true;
                self.tracks[N7HwButton::VolumeDown as usize].chord_consumed = true;
                self.total_events = self.total_events.saturating_add(1);
                return SystemButtonOutcome::TakeScreenshot;
            }
            // `VolumeUp + VolumeDown` -> Accessibility / Emergency Chord!
            if (btn == N7HwButton::VolumeUp && self.tracks[N7HwButton::VolumeDown as usize].pressed)
                || (btn == N7HwButton::VolumeDown && self.tracks[N7HwButton::VolumeUp as usize].pressed)
            {
                self.tracks[N7HwButton::VolumeUp as usize].chord_consumed = true;
                self.tracks[N7HwButton::VolumeDown as usize].chord_consumed = true;
                self.total_events = self.total_events.saturating_add(1);
                return SystemButtonOutcome::EmergencyAccessibilityChord;
            }
            return SystemButtonOutcome::None;
        }

        // Release edge: ignore if already consumed by a chord!
        if self.tracks[idx].chord_consumed {
            self.tracks[idx].chord_consumed = false;
            return SystemButtonOutcome::None;
        }

        let held_ms = now_ms.saturating_sub(self.tracks[idx].down_at_ms);
        self.total_events = self.total_events.saturating_add(1);

        match btn {
            N7HwButton::Power => {
                // EL1-LOCKED: NEVER routed to 3rd-party EL0 apps!
                if held_ms >= HW_BTN_POWER_LONG_MS {
                    SystemButtonOutcome::ShowPowerMenu
                } else {
                    SystemButtonOutcome::ToggleLockWake
                }
            }
            N7HwButton::VolumeUp | N7HwButton::VolumeDown => {
                let gesture = if held_ms >= HW_BTN_LONG_PRESS_MS {
                    N7ButtonGesture::LongPress
                } else {
                    N7ButtonGesture::ShortPress
                };
                if let Some(fg_pid) = self.fg_subscribes(btn) {
                    let ev = N7ButtonEvent {
                        button: btn as u8,
                        gesture: gesture as u8,
                        volume_pct: self.volume_pct,
                        custom_action: 0,
                        custom_app_slot: 0,
                        reserved: [0; 3],
                        timestamp_ms: now_ms,
                    };
                    self.enqueue_for_foreground(fg_pid, ev);
                    return SystemButtonOutcome::ForwardedToForegroundApp {
                        pid: fg_pid,
                        event: ev,
                    };
                }
                let delta: i8 = if btn == N7HwButton::VolumeUp { 10 } else { -10 };
                let next_v = (i16::from(self.volume_pct) + i16::from(delta)).clamp(0, 100) as u8;
                self.volume_pct = next_v;
                self.muted = next_v == 0;
                SystemButtonOutcome::VolumeChanged {
                    volume_pct: next_v,
                    delta,
                }
            }
            N7HwButton::ActionCustom => {
                let gesture = if held_ms >= HW_BTN_LONG_PRESS_MS {
                    self.tracks[idx].last_short_up_ms = 0;
                    N7ButtonGesture::LongPress
                } else if self.tracks[idx].last_short_up_ms != 0
                    && now_ms.saturating_sub(self.tracks[idx].last_short_up_ms)
                        <= HW_BTN_DOUBLE_CLICK_MS
                {
                    self.tracks[idx].last_short_up_ms = 0;
                    N7ButtonGesture::DoublePress
                } else {
                    self.tracks[idx].last_short_up_ms = now_ms;
                    N7ButtonGesture::ShortPress
                };

                let (action, app_slot) = self.custom_binding(gesture);
                if action == N7CustomButtonAction::DispatchToForegroundApp {
                    if let Some(fg_pid) = self.fg_subscribes(N7HwButton::ActionCustom) {
                        let ev = N7ButtonEvent {
                            button: N7HwButton::ActionCustom as u8,
                            gesture: gesture as u8,
                            volume_pct: self.volume_pct,
                            custom_action: action as u8,
                            custom_app_slot: app_slot,
                            reserved: [0; 3],
                            timestamp_ms: now_ms,
                        };
                        self.enqueue_for_foreground(fg_pid, ev);
                        return SystemButtonOutcome::ForwardedToForegroundApp {
                            pid: fg_pid,
                            event: ev,
                        };
                    }
                }
                if action == N7CustomButtonAction::SilentModeToggle {
                    self.muted = !self.muted;
                }
                SystemButtonOutcome::CustomActionTriggered {
                    gesture,
                    action,
                    app_slot,
                }
            }
        }
    }

    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for s in &mut self.subscribers {
            if s.active && s.pid == pid {
                *s = ButtonSubscriber::empty();
                freed += 1;
            }
        }
        if self.foreground_pid == Some(pid) {
            self.foreground_pid = None;
        }
        for q in &mut self.queue {
            if let Some(item) = q {
                if item.target_pid == pid {
                    *q = None;
                }
            }
        }
        freed
    }

    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    pub const fn debounced_glitches(&self) -> u64 {
        self.debounced_glitches
    }

    pub const fn power_hijack_blocks(&self) -> u64 {
        self.power_hijack_blocks
    }
}

pub static HW_BUTTONS: SpinLock<HardwareButtonController> =
    SpinLock::new(HardwareButtonController::new());
