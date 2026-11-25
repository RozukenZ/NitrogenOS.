//! Stage-65: **Desktop Mode (`HDMI 2.1 Continuity Display`) Auto-Layout & Window Manager**!
//!
//! Built specifically for **Orange Pi 5 (RK3588S)**'s physical **HDMI 2.1** output:
//! - Automatically transitions NitrogenOS from **Mobile Portrait (`1080×1920 @ 120Hz`, `360×640 dp`)**
//!   to **Desktop Landscape (`1920×1080 @ 60Hz`, `960×540 dp`)** the instant an external monitor
//!   is plugged in (Samsung DeX-style continuity without rebooting apps!).
//! - Manages up to `MAX_DESKTOP_WINDOWS = 4` floating/snapped `.app` windows with Z-order focus,
//!   Left/Right Split-Screen Snap, Maximize, and bottom macOS/iPadOS-style Taskbar Dock!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{N7DisplayMode, N7DisplayTopology};

pub const MAX_DESKTOP_WINDOWS: usize = 4;
pub const DESKTOP_TASKBAR_H_DP: u16 = 52;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopSnapPreset {
    Floating,
    LeftHalf,
    RightHalf,
    Maximized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopWindow {
    pub active: bool,
    pub owner_pid: ProcessId,
    pub window_id: u32,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub z_order: u32,
    pub snap: DesktopSnapPreset,
    pub title: [u8; 20],
    pub title_len: u8,
}

impl DesktopWindow {
    pub const fn empty() -> Self {
        Self {
            active: false,
            owner_pid: ProcessId(0),
            window_id: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            z_order: 0,
            snap: DesktopSnapPreset::Floating,
            title: [0u8; 20],
            title_len: 0,
        }
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..usize::from(self.title_len).min(20)]).unwrap_or("")
    }
}

/// Zero-heap Orange Pi 5 HDMI 2.1 Desktop Continuity Manager!
pub struct DesktopModeManager {
    topology: N7DisplayTopology,
    windows: [DesktopWindow; MAX_DESKTOP_WINDOWS],
    next_win_id: u32,
    z_counter: u32,
    mode_switches: u32,
}

impl DesktopModeManager {
    pub const fn new() -> Self {
        Self {
            topology: N7DisplayTopology::mobile_portrait(),
            windows: [DesktopWindow::empty(); MAX_DESKTOP_WINDOWS],
            next_win_id: 1,
            z_counter: 1,
            mode_switches: 0,
        }
    }

    pub const fn topology(&self) -> N7DisplayTopology {
        self.topology
    }

    pub const fn is_desktop_active(&self) -> bool {
        self.topology.mode == N7DisplayMode::DesktopHdmi as u8
    }

    pub const fn mode_switches(&self) -> u32 {
        self.mode_switches
    }

    /// Simulates or handles a real RK3588S HDMI 2.1 HPD (Hot-Plug Detect) interrupt!
    pub fn on_hdmi_hotplug(&mut self, connected: bool) -> N7DisplayTopology {
        let next = if connected {
            N7DisplayTopology::desktop_hdmi()
        } else {
            N7DisplayTopology::mobile_portrait()
        };
        if next.mode != self.topology.mode {
            self.topology = next;
            self.mode_switches = self.mode_switches.saturating_add(1);
            // Automatically clamp/reflow existing windows when switching display geometry!
            self.reflow_all_windows();
        }
        self.topology
    }

    /// Opens a floating window for an `.app` in Desktop Mode (staggered cascade placement!).
    pub fn open_window(&mut self, owner_pid: ProcessId, title: &str) -> Option<u32> {
        let idx = self.windows.iter().position(|w| !w.active)?;
        let id = self.next_win_id;
        self.next_win_id = self.next_win_id.saturating_add(1);
        self.z_counter = self.z_counter.saturating_add(1);

        let usable_h = self.topology.logical_h.saturating_sub(DESKTOP_TASKBAR_H_DP);
        let cascade = (idx as u16) * 28;
        let w = if self.is_desktop_active() { 440 } else { self.topology.logical_w };
        let h = if self.is_desktop_active() { 340 } else { usable_h };
        let x = if self.is_desktop_active() { 40 + cascade } else { 0 };
        let y = if self.is_desktop_active() { 24 + cascade } else { 0 };

        let mut win = DesktopWindow::empty();
        win.active = true;
        win.owner_pid = owner_pid;
        win.window_id = id;
        win.x = x;
        win.y = y;
        win.w = w;
        win.h = h;
        win.z_order = self.z_counter;
        win.snap = DesktopSnapPreset::Floating;
        let tl = title.len().min(20);
        win.title[..tl].copy_from_slice(&title.as_bytes()[..tl]);
        win.title_len = tl as u8;
        self.windows[idx] = win;
        Some(id)
    }

    /// Snaps a desktop window to Left Half, Right Half, or Maximized (DeX/iPadOS Stage Manager!).
    pub fn snap_window(&mut self, window_id: u32, preset: DesktopSnapPreset) -> bool {
        let usable_w = self.topology.logical_w;
        let usable_h = self.topology.logical_h.saturating_sub(DESKTOP_TASKBAR_H_DP);
        for win in &mut self.windows {
            if win.active && win.window_id == window_id {
                self.z_counter = self.z_counter.saturating_add(1);
                win.z_order = self.z_counter;
                win.snap = preset;
                match preset {
                    DesktopSnapPreset::LeftHalf => {
                        win.x = 8;
                        win.y = 8;
                        win.w = usable_w / 2 - 12;
                        win.h = usable_h.saturating_sub(16);
                    }
                    DesktopSnapPreset::RightHalf => {
                        win.x = usable_w / 2 + 4;
                        win.y = 8;
                        win.w = usable_w / 2 - 12;
                        win.h = usable_h.saturating_sub(16);
                    }
                    DesktopSnapPreset::Maximized => {
                        win.x = 0;
                        win.y = 0;
                        win.w = usable_w;
                        win.h = usable_h;
                    }
                    DesktopSnapPreset::Floating => {
                        win.x = 60;
                        win.y = 32;
                        win.w = usable_w.min(440);
                        win.h = usable_h.min(340);
                    }
                }
                return true;
            }
        }
        false
    }

    pub fn focus_window(&mut self, window_id: u32) -> bool {
        for win in &mut self.windows {
            if win.active && win.window_id == window_id {
                self.z_counter = self.z_counter.saturating_add(1);
                win.z_order = self.z_counter;
                return true;
            }
        }
        false
    }

    pub fn top_focused_window(&self) -> Option<&DesktopWindow> {
        self.windows
            .iter()
            .filter(|w| w.active)
            .max_by_key(|w| w.z_order)
    }

    pub fn window(&self, window_id: u32) -> Option<&DesktopWindow> {
        self.windows
            .iter()
            .find(|w| w.active && w.window_id == window_id)
    }

    pub fn active_window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.active).count()
    }

    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut closed = 0usize;
        for win in &mut self.windows {
            if win.active && win.owner_pid == pid {
                *win = DesktopWindow::empty();
                closed += 1;
            }
        }
        closed
    }

    fn reflow_all_windows(&mut self) {
        let usable_w = self.topology.logical_w;
        let usable_h = self.topology.logical_h.saturating_sub(DESKTOP_TASKBAR_H_DP);
        let is_desktop = self.is_desktop_active();
        for win in &mut self.windows {
            if !win.active {
                continue;
            }
            if !is_desktop {
                win.x = 0;
                win.y = 0;
                win.w = usable_w;
                win.h = usable_h;
            } else {
                win.w = win.w.min(usable_w);
                win.h = win.h.min(usable_h);
                if win.x + win.w > usable_w {
                    win.x = usable_w.saturating_sub(win.w);
                }
                if win.y + win.h > usable_h {
                    win.y = usable_h.saturating_sub(win.h);
                }
            }
        }
    }
}

pub static DESKTOP_MODE: SpinLock<DesktopModeManager> = SpinLock::new(DesktopModeManager::new());
