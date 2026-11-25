//! Stage-65: **3rd-Party Dynamic Island Live Activities Registry (`AuraLiveActivity`)**!
//!
//! Opens NitrogenOS's signature Dynamic Island to native `.app` bundles securely:
//! - Up to `MAX_LIVE_ACTIVITIES = 4` concurrent app-owned live activities (zero heap!).
//! - Strict **Per-PID Ownership**: App A cannot overwrite, spoof, or end App B's activity!
//! - **Single-Owner Dynamic Island Arbitration**: Highest-priority (`2 > 1 > 0`), most-recently
//!   updated activity wins the live Dynamic Island pill; lower-priority slots remain queued and
//!   automatically promote when the active one finishes or its PID is purged!
//! - **Direct FHD Liquid Glass Renderer (`render_live_activity_pill`)**: Renders compact rounded
//!   Dynamic Island pill with live accent progress bar directly onto `FramebufferCanvas`!

use crate::drivers::font_atlas::{draw_ui_text, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::N7LiveActivityPayload;

pub const MAX_LIVE_ACTIVITIES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveActivityError {
    RegistryFull,
    NotOwner,
    NotFound,
    TaskHalted,
    InvalidPayload,
}

#[derive(Debug, Clone, Copy)]
pub struct LiveActivitySlot {
    pub active: bool,
    pub owner_pid: ProcessId,
    pub updated_seq: u64,
    pub payload: N7LiveActivityPayload,
}

impl LiveActivitySlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            owner_pid: ProcessId(0),
            updated_seq: 0,
            payload: N7LiveActivityPayload::empty(),
        }
    }
}

/// Zero-heap kernel registry arbitrating 3rd-party `.app` Dynamic Island Live Activities!
pub struct LiveActivityRegistry {
    slots: [LiveActivitySlot; MAX_LIVE_ACTIVITIES],
    seq_counter: u64,
    total_updates: u64,
}

impl LiveActivityRegistry {
    pub const fn new() -> Self {
        Self {
            slots: [LiveActivitySlot::empty(); MAX_LIVE_ACTIVITIES],
            seq_counter: 0,
            total_updates: 0,
        }
    }

    /// Publishes or updates a Live Activity owned by `pid` (rejects halted tasks & cross-PID spoofing!).
    pub fn publish(
        &mut self,
        pid: ProcessId,
        payload: N7LiveActivityPayload,
    ) -> Result<u64, LiveActivityError> {
        if crate::security::is_task_halted(pid) {
            return Err(LiveActivityError::TaskHalted);
        }
        if payload.activity_id == 0 || payload.title_len == 0 {
            return Err(LiveActivityError::InvalidPayload);
        }

        // Check if `activity_id` already exists — enforce strict per-PID ownership!
        for slot in &mut self.slots {
            if slot.active && slot.payload.activity_id == payload.activity_id {
                if slot.owner_pid != pid {
                    return Err(LiveActivityError::NotOwner);
                }
                self.seq_counter = self.seq_counter.saturating_add(1);
                self.total_updates = self.total_updates.saturating_add(1);
                slot.payload = payload;
                slot.payload.progress_pct = slot.payload.progress_pct.min(100);
                slot.updated_seq = self.seq_counter;
                return Ok(self.seq_counter);
            }
        }

        // Allocate a free slot
        let free = self
            .slots
            .iter_mut()
            .find(|s| !s.active)
            .ok_or(LiveActivityError::RegistryFull)?;
        self.seq_counter = self.seq_counter.saturating_add(1);
        self.total_updates = self.total_updates.saturating_add(1);
        free.active = true;
        free.owner_pid = pid;
        free.updated_seq = self.seq_counter;
        free.payload = payload;
        free.payload.progress_pct = free.payload.progress_pct.min(100);
        Ok(self.seq_counter)
    }

    /// Ends a Live Activity if and only if `pid` owns it!
    pub fn end(&mut self, pid: ProcessId, activity_id: u32) -> Result<(), LiveActivityError> {
        for slot in &mut self.slots {
            if slot.active && slot.payload.activity_id == activity_id {
                if slot.owner_pid != pid {
                    return Err(LiveActivityError::NotOwner);
                }
                *slot = LiveActivitySlot::empty();
                return Ok(());
            }
        }
        Err(LiveActivityError::NotFound)
    }

    /// Reclaims all Live Activities belonging to a terminated or quarantined `.app`!
    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = LiveActivitySlot::empty();
                removed += 1;
            }
        }
        removed
    }

    /// Selects the single active winner for the Dynamic Island pill (highest priority, latest update).
    pub fn current_island_winner(&self) -> Option<&LiveActivitySlot> {
        let mut best: Option<&LiveActivitySlot> = None;
        for slot in &self.slots {
            if !slot.active {
                continue;
            }
            best = match best {
                None => Some(slot),
                Some(cur) => {
                    if slot.payload.priority > cur.payload.priority
                        || (slot.payload.priority == cur.payload.priority
                            && slot.updated_seq > cur.updated_seq)
                    {
                        Some(slot)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
        best
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    pub const fn total_updates(&self) -> u64 {
        self.total_updates
    }

    /// Renders the currently winning 3rd-party Live Activity onto the top Dynamic Island pill!
    pub fn render_live_activity_pill(&self, canvas: &mut FramebufferCanvas) -> bool {
        let Some(winner) = self.current_island_winner() else {
            return false;
        };
        let cw = canvas.width();
        let pill_w = (cw * 46 / 100).clamp(180, 460);
        let pill_h = if cw >= 900 { 64 } else { 26 };
        let px = cw.saturating_sub(pill_w) / 2;
        let py = if cw >= 900 { 16 } else { 6 };
        let radius = pill_h / 2;

        let accent = Color::rgb(
            winner.payload.accent.r,
            winner.payload.accent.g,
            winner.payload.accent.b,
        );
        // Pure OLED jet-black Dynamic Island body + glowing accent dot + live progress bar
        canvas.fill_rounded_rect(px, py, pill_w, pill_h, radius, Color::rgb(6, 9, 16));
        let dot = if cw >= 900 { 12 } else { 5 };
        canvas.fill_rounded_rect(
            px + radius / 2,
            py + (pill_h.saturating_sub(dot)) / 2,
            dot,
            dot,
            dot / 2,
            accent,
        );

        let text_x = px + radius / 2 + dot + 8;
        let font = if cw >= 900 {
            UiFontSize::Small
        } else {
            UiFontSize::Small
        };
        draw_ui_text(
            canvas,
            text_x,
            py + (pill_h / 4),
            winner.payload.title_str(),
            font,
            Color::rgb(245, 248, 255),
            255,
            false,
        );

        // Live progress track inside the right edge of the Dynamic Island
        let bar_w = (pill_w / 4).max(36);
        let bar_h = if cw >= 900 { 8 } else { 4 };
        let bar_x = px + pill_w - bar_w - (radius / 2);
        let bar_y = py + (pill_h.saturating_sub(bar_h)) / 2;
        canvas.fill_rounded_rect(bar_x, bar_y, bar_w, bar_h, bar_h / 2, Color::rgb(36, 42, 56));
        let fill_w = (bar_w * usize::from(winner.payload.progress_pct)) / 100;
        if fill_w > 0 {
            canvas.fill_rounded_rect(bar_x, bar_y, fill_w, bar_h, bar_h / 2, accent);
        }
        true
    }
}

pub static LIVE_ACTIVITIES: SpinLock<LiveActivityRegistry> =
    SpinLock::new(LiveActivityRegistry::new());
