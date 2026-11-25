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

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_centered, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{N7LiveActivityActionEvent, N7LiveActivityPayload};

pub const MAX_LIVE_ACTIVITIES: usize = 4;
pub const MAX_ACTION_QUEUE: usize = 8;
/// Stage-68 anti-spam rate limit: minimum `33 ms` (~30 Hz) between updates from the same activity!
pub const LIVE_ACTIVITY_MIN_INTERVAL_MS: u64 = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveActivityError {
    RegistryFull,
    NotOwner,
    NotFound,
    TaskHalted,
    InvalidPayload,
    RateLimited,
}

#[derive(Debug, Clone, Copy)]
pub struct LiveActivitySlot {
    pub active: bool,
    pub owner_pid: ProcessId,
    pub updated_seq: u64,
    pub last_update_ms: u64,
    pub payload: N7LiveActivityPayload,
}

impl LiveActivitySlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            owner_pid: ProcessId(0),
            updated_seq: 0,
            last_update_ms: 0,
            payload: N7LiveActivityPayload::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedAction {
    valid: bool,
    owner_pid: ProcessId,
    event: N7LiveActivityActionEvent,
}

impl QueuedAction {
    const fn empty() -> Self {
        Self {
            valid: false,
            owner_pid: ProcessId(0),
            event: N7LiveActivityActionEvent::empty(),
        }
    }
}

/// Zero-heap kernel registry arbitrating 3rd-party `.app` Dynamic Island Live Activities!
pub struct LiveActivityRegistry {
    slots: [LiveActivitySlot; MAX_LIVE_ACTIVITIES],
    seq_counter: u64,
    total_updates: u64,
    rate_limited_drops: u64,
    expanded: bool,
    actions: [QueuedAction; MAX_ACTION_QUEUE],
}

impl LiveActivityRegistry {
    pub const fn new() -> Self {
        Self {
            slots: [LiveActivitySlot::empty(); MAX_LIVE_ACTIVITIES],
            seq_counter: 0,
            total_updates: 0,
            rate_limited_drops: 0,
            expanded: false,
            actions: [QueuedAction::empty(); MAX_ACTION_QUEUE],
        }
    }

    pub const fn is_expanded(&self) -> bool {
        self.expanded
    }

    pub fn set_expanded(&mut self, exp: bool) {
        self.expanded = exp;
    }

    pub const fn rate_limited_drops(&self) -> u64 {
        self.rate_limited_drops
    }

    /// Publishes or updates a Live Activity owned by `pid` (rejects halted tasks & cross-PID spoofing!).
    pub fn publish(
        &mut self,
        pid: ProcessId,
        payload: N7LiveActivityPayload,
    ) -> Result<u64, LiveActivityError> {
        self.publish_at_ms(pid, payload, 0)
    }

    /// Stage-68: Rate-limited publish (`now_ms > 0` enforces `<= 30 updates/sec` anti-spam guard!).
    pub fn publish_at_ms(
        &mut self,
        pid: ProcessId,
        payload: N7LiveActivityPayload,
        now_ms: u64,
    ) -> Result<u64, LiveActivityError> {
        if crate::security::is_task_halted(pid) {
            return Err(LiveActivityError::TaskHalted);
        }
        if payload.activity_id == 0 || payload.title_len == 0 {
            return Err(LiveActivityError::InvalidPayload);
        }

        // Check if `activity_id` already exists — enforce strict per-PID ownership & rate limit!
        for slot in &mut self.slots {
            if slot.active && slot.payload.activity_id == payload.activity_id {
                if slot.owner_pid != pid {
                    return Err(LiveActivityError::NotOwner);
                }
                if now_ms > 0
                    && slot.last_update_ms > 0
                    && now_ms.saturating_sub(slot.last_update_ms) < LIVE_ACTIVITY_MIN_INTERVAL_MS
                {
                    self.rate_limited_drops = self.rate_limited_drops.saturating_add(1);
                    return Err(LiveActivityError::RateLimited);
                }
                self.seq_counter = self.seq_counter.saturating_add(1);
                self.total_updates = self.total_updates.saturating_add(1);
                slot.payload = payload;
                slot.payload.progress_pct = slot.payload.progress_pct.min(100);
                slot.updated_seq = self.seq_counter;
                slot.last_update_ms = now_ms;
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
        free.last_update_ms = now_ms;
        free.payload = payload;
        free.payload.progress_pct = free.payload.progress_pct.min(100);
        Ok(self.seq_counter)
    }

    /// Stage-68: Enqueues an interactive action button click (`action_id`: 1=Primary, 2=Dismiss/Secondary)
    /// for the currently active Dynamic Island owner PID!
    pub fn dispatch_user_action(&mut self, action_id: u8) -> Option<N7LiveActivityActionEvent> {
        let winner = *self.current_island_winner()?;
        let ev = N7LiveActivityActionEvent {
            activity_id: winner.payload.activity_id,
            action_id,
            reserved: [0; 3],
        };
        if let Some(slot) = self.actions.iter_mut().find(|a| !a.valid) {
            slot.valid = true;
            slot.owner_pid = winner.owner_pid;
            slot.event = ev;
            Some(ev)
        } else {
            None
        }
    }

    /// Stage-68: Polls the next queued Dynamic Island action button event belonging strictly to `pid`!
    pub fn poll_action_for_pid(&mut self, pid: ProcessId) -> Option<N7LiveActivityActionEvent> {
        for slot in &mut self.actions {
            if slot.valid && slot.owner_pid == pid {
                let ev = slot.event;
                *slot = QueuedAction::empty();
                return Some(ev);
            }
        }
        None
    }

    /// Stage-68: Renders the expanded interactive 3rd-party Live Activity card with 2 action buttons!
    pub fn render_expanded_live_activity_card(&self, canvas: &mut FramebufferCanvas) -> bool {
        let Some(winner) = self.current_island_winner() else {
            return false;
        };
        let s = canvas.dpi_scale();
        let accent = Color::rgb(
            winner.payload.accent.r,
            winner.payload.accent.g,
            winner.payload.accent.b,
        );
        // Pure OLED Dynamic Island Expanded Card (`x=58..302, y=6..158 dp`)
        canvas.fill_rounded_rect(58 * s, 6 * s, 244 * s, 152 * s, 26 * s, Color::rgb(6, 9, 16));
        canvas.stroke_rounded_rect_glass(58 * s, 6 * s, 244 * s, 152 * s, 26 * s, 36, 86);
        // Accent badge + Title + Subtitle
        canvas.fill_rounded_rect(74 * s, 22 * s, 12 * s, 12 * s, 6 * s, accent);
        draw_ui_text(canvas, 94, 21, winner.payload.title_str(), UiFontSize::Medium, Color::TEXT_PRIMARY, 255, false);
        draw_ui_text(canvas, 74, 46, winner.payload.subtitle_str(), UiFontSize::Small, Color::rgb(174, 184, 202), 240, false);
        // Progress bar (`x=74..286, y=74..82 dp`)
        canvas.fill_rounded_rect(74 * s, 74 * s, 212 * s, 8 * s, 4 * s, Color::rgb(32, 38, 52));
        let fill_w = (212 * usize::from(winner.payload.progress_pct)) / 100;
        if fill_w > 0 {
            canvas.fill_rounded_rect(74 * s, 74 * s, fill_w * s, 8 * s, 4 * s, accent);
        }
        // Interactive Action Buttons (`Action 1: [Boost/Ack]` left, `Action 2: [Dismiss]` right)
        canvas.fill_rounded_rect(74 * s, 102 * s, 100 * s, 38 * s, 16 * s, accent);
        draw_ui_text_centered(canvas, 74, 100, 114, "Action", UiFontSize::Small, Color::rgb(255, 255, 255), 255, false);
        canvas.fill_rounded_rect(186 * s, 102 * s, 100 * s, 38 * s, 16 * s, Color::rgb(36, 40, 52));
        draw_ui_text_centered(canvas, 186, 100, 114, "Dismiss", UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
        true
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

    /// Reclaims all Live Activities & queued actions belonging to a terminated or quarantined `.app`!
    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = LiveActivitySlot::empty();
                removed += 1;
            }
        }
        for act in &mut self.actions {
            if act.valid && act.owner_pid == pid {
                *act = QueuedAction::empty();
            }
        }
        if self.active_count() == 0 {
            self.expanded = false;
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
