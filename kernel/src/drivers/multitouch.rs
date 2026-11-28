//! Stage-77: **Capacitive Multi-Touch Protocol B (`MT-B`, 5-Finger Slots + Pinch-to-Zoom & 2-Finger Pan)**!
//!
//! Solves Audit Gap #7 (Multi-Touch):
//! - Replaces single-finger limitation with a genuine Linux/Android `EV_ABS` **Protocol B (`MT-B`)**
//!   state machine (`ABS_MT_SLOT`, `ABS_MT_TRACKING_ID`, `ABS_MT_POSITION_X`, `ABS_MT_POSITION_Y`, `SYN_REPORT`)!
//! - Tracks up to **5 simultaneous fingers (`MAX_MT_SLOTS = 5`)**, computes exact integer Euclidean
//!   distance (`isqrt_u64`), live **Pinch-to-Zoom (`scale_permille`: `1000 = 1.00x`, `2000 = 2.00x`)**,
//!   pinch center `(cx, cy)`, and 2-finger pan delta `(dx, dy)` — ZERO heap, ZERO FPU!

use crate::sync::SpinLock;

pub const MAX_MT_SLOTS: usize = 5;

pub const EV_SYN: u16 = 0x00;
pub const EV_ABS: u16 = 0x03;
pub const SYN_REPORT: u16 = 0x00;
pub const ABS_MT_SLOT: u16 = 0x2F;
pub const ABS_MT_POSITION_X: u16 = 0x35;
pub const ABS_MT_POSITION_Y: u16 = 0x36;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchFingerSlot {
    pub active: bool,
    pub tracking_id: i32,
    pub x: u16,
    pub y: u16,
}

impl TouchFingerSlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            tracking_id: -1,
            x: 0,
            y: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiTouchGestureSnapshot {
    pub active_fingers: u8,
    pub pinch_active: bool,
    /// Fixed-point zoom scale where `1000 = 1.00x`, `2000 = 2.00x`, `500 = 0.50x`.
    pub zoom_permille: u16,
    pub center_x: u16,
    pub center_y: u16,
    pub pan_dx: i16,
    pub pan_dy: i16,
}

impl MultiTouchGestureSnapshot {
    pub const fn idle() -> Self {
        Self {
            active_fingers: 0,
            pinch_active: false,
            zoom_permille: 1000,
            center_x: 0,
            center_y: 0,
            pan_dx: 0,
            pan_dy: 0,
        }
    }
}

const fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) >> 1;
    while y < x {
        x = y;
        y = (x + n / x) >> 1;
    }
    x
}

/// Complete Zero-Heap Multi-Touch Protocol B (`MT-B`) Decoder + Pinch-to-Zoom Engine!
pub struct MultiTouchController {
    slots: [TouchFingerSlot; MAX_MT_SLOTS],
    current_slot: usize,
    pinch_base_dist: u32,
    prev_center_x: u16,
    prev_center_y: u16,
    latest_gesture: MultiTouchGestureSnapshot,
    total_syn_frames: u64,
}

impl MultiTouchController {
    pub const fn new() -> Self {
        Self {
            slots: [TouchFingerSlot::empty(); MAX_MT_SLOTS],
            current_slot: 0,
            pinch_base_dist: 0,
            prev_center_x: 0,
            prev_center_y: 0,
            latest_gesture: MultiTouchGestureSnapshot::idle(),
            total_syn_frames: 0,
        }
    }

    pub const fn latest_gesture(&self) -> MultiTouchGestureSnapshot {
        self.latest_gesture
    }

    pub fn active_finger_count(&self) -> u8 {
        self.slots.iter().filter(|s| s.active).count() as u8
    }

    pub fn slot(&self, idx: usize) -> Option<TouchFingerSlot> {
        self.slots.get(idx).copied()
    }

    /// Processes a raw Linux/VirtIO `EV_ABS` / `EV_SYN` MT-B event packet!
    /// Returns `Some(MultiTouchGestureSnapshot)` whenever `SYN_REPORT` commits a multi-touch frame.
    pub fn push_event(&mut self, ev_type: u16, code: u16, value: i32) -> Option<MultiTouchGestureSnapshot> {
        match (ev_type, code) {
            (EV_ABS, ABS_MT_SLOT) => {
                if (0..(MAX_MT_SLOTS as i32)).contains(&value) {
                    self.current_slot = value as usize;
                }
                None
            }
            (EV_ABS, ABS_MT_TRACKING_ID) => {
                let s = &mut self.slots[self.current_slot];
                if value < 0 {
                    *s = TouchFingerSlot::empty();
                } else {
                    s.active = true;
                    s.tracking_id = value;
                }
                None
            }
            (EV_ABS, ABS_MT_POSITION_X) => {
                self.slots[self.current_slot].x = value.clamp(0, u16::MAX as i32) as u16;
                None
            }
            (EV_ABS, ABS_MT_POSITION_Y) => {
                self.slots[self.current_slot].y = value.clamp(0, u16::MAX as i32) as u16;
                None
            }
            (EV_SYN, SYN_REPORT) => {
                self.total_syn_frames = self.total_syn_frames.saturating_add(1);
                let snap = self.recompute_gesture();
                self.latest_gesture = snap;
                Some(snap)
            }
            _ => None,
        }
    }

    fn recompute_gesture(&mut self) -> MultiTouchGestureSnapshot {
        let mut active_indices = [0usize; MAX_MT_SLOTS];
        let mut count = 0usize;
        for (i, s) in self.slots.iter().enumerate() {
            if s.active {
                active_indices[count] = i;
                count += 1;
            }
        }

        if count < 2 {
            self.pinch_base_dist = 0;
            let (cx, cy) = if count == 1 {
                let s = self.slots[active_indices[0]];
                (s.x, s.y)
            } else {
                (0, 0)
            };
            self.prev_center_x = cx;
            self.prev_center_y = cy;
            return MultiTouchGestureSnapshot {
                active_fingers: count as u8,
                pinch_active: false,
                zoom_permille: 1000,
                center_x: cx,
                center_y: cy,
                pan_dx: 0,
                pan_dy: 0,
            };
        }

        let f0 = self.slots[active_indices[0]];
        let f1 = self.slots[active_indices[1]];
        let dx = i64::from(f1.x) - i64::from(f0.x);
        let dy = i64::from(f1.y) - i64::from(f0.y);
        let dist = isqrt_u64((dx * dx + dy * dy) as u64).max(1) as u32;
        let cx = ((u32::from(f0.x) + u32::from(f1.x)) / 2) as u16;
        let cy = ((u32::from(f0.y) + u32::from(f1.y)) / 2) as u16;

        let (zoom_permille, pan_dx, pan_dy) = if self.pinch_base_dist == 0 {
            self.pinch_base_dist = dist;
            self.prev_center_x = cx;
            self.prev_center_y = cy;
            (1000u16, 0i16, 0i16)
        } else {
            let scaled = ((u64::from(dist) * 1000) / u64::from(self.pinch_base_dist)).clamp(250, 4000) as u16;
            let pdx = (i32::from(cx) - i32::from(self.prev_center_x)).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let pdy = (i32::from(cy) - i32::from(self.prev_center_y)).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            self.prev_center_x = cx;
            self.prev_center_y = cy;
            (scaled, pdx, pdy)
        };

        MultiTouchGestureSnapshot {
            active_fingers: count as u8,
            pinch_active: true,
            zoom_permille,
            center_x: cx,
            center_y: cy,
            pan_dx,
            pan_dy,
        }
    }

    pub const fn total_syn_frames(&self) -> u64 {
        self.total_syn_frames
    }
}

pub static MULTI_TOUCH: SpinLock<MultiTouchController> = SpinLock::new(MultiTouchController::new());
