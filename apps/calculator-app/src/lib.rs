//! **Calculator.app** (`com.nitrogen.calculator`) — First Native NitrogenOS `.app` Bundle!
//!
//! Built 100% with **N7 Kit** (`Aura UI` + `N-Core Framework`, ZERO direct kernel imports!):
//! - Zero-FPU 64-bit integer arithmetic (`+`, `-`, `*`, `/`, `+/-`, `%`, `AC`, `C`, `=`)
//! - Pure iOS Liquid Glass Light & Dark Mode UI emitted via `AuraWindow` -> `AuraDisplayList`
//! - Multi-page History stack powered by `AuraNavStack` (Pure iOS Left-Edge Swipe-Back, ZERO Back buttons!)
//! - Cooperates with NitrogenOS Freeze-on-Switch via `n_core::power::AppLifecycle`!

#![no_std]

use aura_ui::{AuraNavStack, AuraWindow};
use n7_abi::{AuraColor, AuraFontSize};
pub use n_core::power::AppLifecycle;

pub const BUNDLE_NAME: &str = "Calculator.app";
pub const BUNDLE_ID: &str = "com.nitrogen.calculator";

pub const PAGE_MAIN: u16 = 0;
pub const PAGE_HISTORY: u16 = 1;

// Widget IDs registered with `AuraWindow::button(...)`
pub const BTN_0: u16 = 0;
pub const BTN_1: u16 = 1;
pub const BTN_2: u16 = 2;
pub const BTN_3: u16 = 3;
pub const BTN_4: u16 = 4;
pub const BTN_5: u16 = 5;
pub const BTN_6: u16 = 6;
pub const BTN_7: u16 = 7;
pub const BTN_8: u16 = 8;
pub const BTN_9: u16 = 9;
pub const BTN_ADD: u16 = 10;
pub const BTN_SUB: u16 = 11;
pub const BTN_MUL: u16 = 12;
pub const BTN_DIV: u16 = 13;
pub const BTN_EQ: u16 = 14;
pub const BTN_AC: u16 = 20;
pub const BTN_NEG: u16 = 21;
pub const BTN_MOD: u16 = 22;
pub const BTN_BKSP: u16 = 23;
pub const BTN_HISTORY: u16 = 100;
pub const BTN_CLEAR_HISTORY: u16 = 101;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalcOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

impl CalcOp {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "x",
            Self::Div => "/",
            Self::Mod => "%",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalcHistoryEntry {
    pub valid: bool,
    pub lhs: i64,
    pub rhs: i64,
    pub op: CalcOp,
    pub result: i64,
}

impl CalcHistoryEntry {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            lhs: 0,
            rhs: 0,
            op: CalcOp::Add,
            result: 0,
        }
    }
}

/// Complete zero-heap persistent state of `Calculator.app`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalculatorApp {
    pub current: i64,
    pub accumulator: Option<i64>,
    pub pending_op: Option<CalcOp>,
    pub entering_new: bool,
    pub div_by_zero: bool,
    pub nav: AuraNavStack,
    pub history: [CalcHistoryEntry; 4],
    pub history_count: usize,
    pub freeze_count: u32,
    pub resume_count: u32,
}

impl CalculatorApp {
    pub const fn new() -> Self {
        Self {
            current: 0,
            accumulator: None,
            pending_op: None,
            entering_new: true,
            div_by_zero: false,
            nav: AuraNavStack::new(PAGE_MAIN),
            history: [CalcHistoryEntry::empty(); 4],
            history_count: 0,
            freeze_count: 0,
            resume_count: 0,
        }
    }

    pub const fn can_go_back(&self) -> bool {
        self.nav.can_go_back()
    }

    /// Pure iOS Left-Edge Swipe-Back (`kiri -> kanan`): pops History -> Main, stays on Main!
    pub fn on_edge_swipe_back(&mut self) -> bool {
        self.nav.pop_on_edge_swipe_back()
    }

    /// Dispatches a button tap by `AuraWindow` widget ID.
    pub fn on_button(&mut self, id: u16) -> bool {
        match id {
            BTN_0..=BTN_9 => {
                self.div_by_zero = false;
                let digit = i64::from(id);
                if self.entering_new {
                    self.current = digit;
                    self.entering_new = false;
                } else if self.current.abs() < 100_000_000_000 {
                    let sign = if self.current < 0 { -1 } else { 1 };
                    self.current = self.current.saturating_mul(10).saturating_add(sign * digit);
                }
                true
            }
            BTN_ADD => self.set_op(CalcOp::Add),
            BTN_SUB => self.set_op(CalcOp::Sub),
            BTN_MUL => self.set_op(CalcOp::Mul),
            BTN_DIV => self.set_op(CalcOp::Div),
            BTN_MOD => self.set_op(CalcOp::Mod),
            BTN_EQ => self.evaluate(),
            BTN_AC => {
                self.current = 0;
                self.accumulator = None;
                self.pending_op = None;
                self.entering_new = true;
                self.div_by_zero = false;
                true
            }
            BTN_NEG => {
                self.current = self.current.saturating_neg();
                true
            }
            BTN_BKSP => {
                self.current /= 10;
                if self.current == 0 {
                    self.entering_new = true;
                }
                true
            }
            BTN_HISTORY => self.nav.push(PAGE_HISTORY),
            BTN_CLEAR_HISTORY => {
                self.history = [CalcHistoryEntry::empty(); 4];
                self.history_count = 0;
                true
            }
            _ => false,
        }
    }

    fn set_op(&mut self, op: CalcOp) -> bool {
        if self.pending_op.is_some() && !self.entering_new {
            let _ = self.evaluate();
        }
        self.accumulator = Some(self.current);
        self.pending_op = Some(op);
        self.entering_new = true;
        true
    }

    fn evaluate(&mut self) -> bool {
        let (Some(lhs), Some(op)) = (self.accumulator, self.pending_op) else {
            return false;
        };
        let rhs = self.current;
        let res = match op {
            CalcOp::Add => lhs.saturating_add(rhs),
            CalcOp::Sub => lhs.saturating_sub(rhs),
            CalcOp::Mul => lhs.saturating_mul(rhs),
            CalcOp::Div => {
                if rhs == 0 {
                    self.div_by_zero = true;
                    self.accumulator = None;
                    self.pending_op = None;
                    self.entering_new = true;
                    return true;
                }
                lhs / rhs
            }
            CalcOp::Mod => {
                if rhs == 0 {
                    self.div_by_zero = true;
                    self.accumulator = None;
                    self.pending_op = None;
                    self.entering_new = true;
                    return true;
                }
                lhs % rhs
            }
        };
        self.push_history(CalcHistoryEntry {
            valid: true,
            lhs,
            rhs,
            op,
            result: res,
        });
        self.current = res;
        self.accumulator = None;
        self.pending_op = None;
        self.entering_new = true;
        self.div_by_zero = false;
        true
    }

    fn push_history(&mut self, entry: CalcHistoryEntry) {
        let next_len = (self.history_count + 1).min(4);
        for i in (1..next_len).rev() {
            self.history[i] = self.history[i - 1];
        }
        self.history[0] = entry;
        self.history_count = next_len;
    }

    /// Renders `Calculator.app` purely via **Aura UI** (`AuraWindow` -> `AuraDisplayList`)!
    pub fn render(&self, dark_mode: bool) -> AuraWindow {
        let mut win = AuraWindow::new(dark_mode);
        win.begin_frame(dark_mode);
        let theme = win.theme();

        if self.nav.current() == PAGE_HISTORY {
            win.header("History", "Swipe left -> right to go back");
            if self.history_count == 0 {
                win.glass_card(20, 128, 320, 96, 22);
                win.label_centered(24, 312, 168, "No calculations yet", AuraFontSize::Medium, theme.text_subtle);
            } else {
                for i in 0..self.history_count.min(4) {
                    let e = self.history[i];
                    let cy = 122 + (i as u16) * 86;
                    win.glass_card(20, cy, 320, 74, 20);
                    let mut expr_buf = [0u8; 32];
                    let expr_s = format_expr(&mut expr_buf, e.lhs, e.op.symbol(), e.rhs);
                    let mut res_buf = [0u8; 24];
                    let res_s = format_i64(&mut res_buf, e.result);
                    win.label(36, cy + 14, expr_s, AuraFontSize::Small, theme.text_subtle);
                    win.label(36, cy + 36, res_s, AuraFontSize::Large, theme.accent_warm);
                }
            }
            win.button(
                BTN_CLEAR_HISTORY,
                28,
                516,
                304,
                50,
                25,
                "Clear History",
                theme.accent_warm,
                AuraColor::rgb(255, 255, 255),
            );
            return win;
        }

        // === PAGE_MAIN: Pure iOS Liquid Glass Calculator ===
        win.header("Calculator", "N7 Kit • Aura UI + N-Core");

        // Top-right sleek History pill (`x = 266..344, y = 44..74`)
        win.button(
            BTN_HISTORY,
            266,
            44,
            78,
            30,
            15,
            "History",
            theme.card,
            theme.accent,
        );

        // Frosted Liquid Glass Result Display Card (`x = 16..344, y = 108..224`)
        win.glass_card(16, 108, 328, 116, 24);
        if let (Some(acc), Some(op)) = (self.accumulator, self.pending_op) {
            let mut pbuf = [0u8; 32];
            let ps = format_pending(&mut pbuf, acc, op.symbol());
            win.label(32, 124, ps, AuraFontSize::Small, theme.text_subtle);
        } else {
            win.label(32, 124, "Calculator.app (ARM64 Native)", AuraFontSize::Small, theme.text_subtle);
        }

        let mut val_buf = [0u8; 24];
        let val_s = if self.div_by_zero {
            "Error (div 0)"
        } else {
            format_i64(&mut val_buf, self.current)
        };
        win.label(32, 162, val_s, AuraFontSize::Large, theme.text_primary);

        // 4x5 Crisp iOS Keypad (`y = 240..590 dp`)
        let digit_bg = theme.card;
        let digit_fg = theme.text_primary;
        let fn_bg = if dark_mode {
            AuraColor::rgb(46, 52, 70)
        } else {
            AuraColor::rgb(218, 224, 236)
        };
        let op_bg = theme.accent_warm; // Signature NitrogenOS Red-Orange!
        let white = AuraColor::rgb(255, 255, 255);

        let rows: [[(u16, &str, AuraColor, AuraColor); 4]; 4] = [
            [
                (BTN_AC, "AC", fn_bg, digit_fg),
                (BTN_NEG, "+/-", fn_bg, digit_fg),
                (BTN_MOD, "%", fn_bg, digit_fg),
                (BTN_DIV, "/", op_bg, white),
            ],
            [
                (BTN_7, "7", digit_bg, digit_fg),
                (BTN_8, "8", digit_bg, digit_fg),
                (BTN_9, "9", digit_bg, digit_fg),
                (BTN_MUL, "x", op_bg, white),
            ],
            [
                (BTN_4, "4", digit_bg, digit_fg),
                (BTN_5, "5", digit_bg, digit_fg),
                (BTN_6, "6", digit_bg, digit_fg),
                (BTN_SUB, "-", op_bg, white),
            ],
            [
                (BTN_1, "1", digit_bg, digit_fg),
                (BTN_2, "2", digit_bg, digit_fg),
                (BTN_3, "3", digit_bg, digit_fg),
                (BTN_ADD, "+", op_bg, white),
            ],
        ];

        for (r_idx, row) in rows.iter().enumerate() {
            let by = 240 + (r_idx as u16) * 70;
            for (c_idx, &(id, lbl, bg, fg)) in row.iter().enumerate() {
                let bx = 18 + (c_idx as u16) * 82;
                win.button(id, bx, by, 74, 60, 22, lbl, bg, fg);
            }
        }
        // Bottom row: wide `0` (`156x60`), `C` (`74x60`), `=` (`74x60`)
        let by4 = 520u16;
        win.button(BTN_0, 18, by4, 156, 60, 22, "0", digit_bg, digit_fg);
        win.button(BTN_BKSP, 182, by4, 74, 60, 22, "C", fn_bg, digit_fg);
        win.button(BTN_EQ, 264, by4, 74, 60, 22, "=", op_bg, white);

        win
    }

    /// Convenience helper: hit-tests `(x, y)` using current rendered `AuraWindow` and applies button tap!
    pub fn handle_tap(&mut self, dark_mode: bool, x: u16, y: u16) -> bool {
        let win = self.render(dark_mode);
        if let Some(widget_id) = win.hit_test(x, y) {
            self.on_button(widget_id)
        } else {
            false
        }
    }
}

impl AppLifecycle for CalculatorApp {
    fn on_freeze(&mut self) {
        self.freeze_count = self.freeze_count.saturating_add(1);
    }

    fn on_resume(&mut self) {
        self.resume_count = self.resume_count.saturating_add(1);
    }
}

fn format_i64<'a>(buf: &'a mut [u8; 24], mut n: i64) -> &'a str {
    if n == 0 {
        buf[0] = b'0';
        return core::str::from_utf8(&buf[..1]).unwrap_or("0");
    }
    let neg = n < 0;
    let mut mag: u64 = if neg { n.wrapping_neg() as u64 } else { n as u64 };
    let _ = &mut n;
    let mut tmp = [0u8; 24];
    let mut len = 0usize;
    while mag > 0 && len < 22 {
        tmp[len] = b'0' + (mag % 10) as u8;
        mag /= 10;
        len += 1;
    }
    let mut out = 0usize;
    if neg {
        buf[out] = b'-';
        out += 1;
    }
    for i in (0..len).rev() {
        buf[out] = tmp[i];
        out += 1;
    }
    core::str::from_utf8(&buf[..out]).unwrap_or("0")
}

fn format_pending<'a>(buf: &'a mut [u8; 32], acc: i64, op: &str) -> &'a str {
    let mut nb = [0u8; 24];
    let ns = format_i64(&mut nb, acc);
    let mut p = 0usize;
    for &b in ns.as_bytes() {
        if p < 28 {
            buf[p] = b;
            p += 1;
        }
    }
    if p < 30 {
        buf[p] = b' ';
        p += 1;
    }
    for &b in op.as_bytes() {
        if p < 32 {
            buf[p] = b;
            p += 1;
        }
    }
    core::str::from_utf8(&buf[..p]).unwrap_or("")
}

fn format_expr<'a>(buf: &'a mut [u8; 32], lhs: i64, op: &str, rhs: i64) -> &'a str {
    let mut b1 = [0u8; 24];
    let mut b2 = [0u8; 24];
    let s1 = format_i64(&mut b1, lhs);
    let s2 = format_i64(&mut b2, rhs);
    let mut p = 0usize;
    for chunk in [s1.as_bytes(), b" ", op.as_bytes(), b" ", s2.as_bytes(), b" ="] {
        for &b in chunk {
            if p < 32 {
                buf[p] = b;
                p += 1;
            }
        }
    }
    core::str::from_utf8(&buf[..p]).unwrap_or("")
}
