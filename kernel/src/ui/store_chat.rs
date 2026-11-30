//! Stage-88 & Stage-90: **Interactive Crystal Liquid Glass `Store.app` & `NitrogenChat.app` UI
//! (+ Live Home Screen Dynamic Island Quick Reply!)**!
//!
//! 1. **`Store.app` (`render_store_app_screen` + `hit_test_store_screen`)**: Visual Crystal Liquid Glass
//!    App Store browsing the official 5-app `NITROGEN_STORE_CATALOG` with live **Ed25519 Verified**
//!    badges, interactive `[ Get ] -> [ Open ]` install pipeline, & Dark/Light Mode!
//! 2. **`NitrogenChat.app` (`render_chat_app_screen` + `hit_test_chat_screen`)**: Discord/iMessage-style
//!    Crystal Liquid Glass messenger with clickable channel pills (`#general`, `#dev-kernel`, `#gaming`),
//!    RFC 6455 WebSocket + TLS 1.3 live badge, chat bubbles, & interactive `[ Send ]` button!
//! 3. **Live Home Screen Dynamic Island Quick Reply (`ACTIVE_CHAT_QUICK_REPLY`)**: Triggered by incoming
//!    WSS messages or `chat-ping`, renders directly in the Home Screen Dynamic Island with `[ Reply ]`
//!    hit-testing!

use crate::drivers::font_atlas::{
    draw_ui_text, draw_ui_text_centered, draw_ui_text_clipped_x, UiFontSize,
};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::pkg::store::{MAX_STORE_CATALOG, NITROGEN_STORE_CATALOG};
use crate::sync::SpinLock;

pub const MAX_CHAT_MESSAGES: usize = 12;

/// Interactive touch actions inside **`Store.app`**!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreUiAction {
    SelectApp(usize),
    InstallOrOpen(usize),
}

/// Interactive touch actions inside **`NitrogenChat.app`**!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatUiAction {
    SelectChannel(u8),
    SendQuickMessage,
}

/// Interactive touch actions on the Home Screen **Dynamic Island Quick Reply** banner!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickReplyIslandAction {
    ReplyNow,
    OpenChat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreAppUiState {
    pub selected_idx: usize,
    pub installed: [bool; MAX_STORE_CATALOG],
    pub dark_mode: bool,
    pub verified_installs: u32,
}

impl StoreAppUiState {
    pub const fn new() -> Self {
        Self {
            selected_idx: 0,
            installed: [false; MAX_STORE_CATALOG],
            dark_mode: true,
            verified_installs: 0,
        }
    }

    pub fn mark_installed(&mut self, idx: usize) {
        if idx < MAX_STORE_CATALOG {
            if !self.installed[idx] {
                self.verified_installs = self.verified_installs.saturating_add(1);
            }
            self.installed[idx] = true;
            self.selected_idx = idx;
        }
    }
}

/// Hit-tests logical `(x, y)` taps inside **`Store.app`** (default logical width `360 dp`).
pub fn hit_test_store_screen(x: u16, y: u16, lw: usize) -> Option<StoreUiAction> {
    let lx = x as usize;
    let ly = y as usize;
    if lx < 12 || lx > lw.saturating_sub(12) {
        return None;
    }
    let btn_x = lw.saturating_sub(86);
    for i in 0..MAX_STORE_CATALOG {
        let card_y = 110 + i * 84;
        if ly >= card_y && ly <= card_y + 74 {
            if lx >= btn_x && lx <= btn_x + 64 && ly >= card_y + 16 && ly <= card_y + 58 {
                return Some(StoreUiAction::InstallOrOpen(i));
            }
            return Some(StoreUiAction::SelectApp(i));
        }
    }
    None
}

/// Renders the Crystal Liquid Glass **`Store.app`** screen with Ed25519 Verified badges!
pub fn render_store_app_screen(canvas: &mut FramebufferCanvas<'_>, state: &StoreAppUiState) {
    let s = canvas.dpi_scale();
    let w = canvas.width();
    let h = canvas.height();
    let lw = w / s;
    let lh = h / s;
    if lw < 240 || lh < 480 {
        return;
    }

    let bg = if state.dark_mode {
        Color::rgb(10, 14, 24)
    } else {
        Color::rgb(238, 242, 248)
    };
    let card = if state.dark_mode {
        Color::rgb(24, 30, 46)
    } else {
        Color::rgb(255, 255, 255)
    };
    let sel_card = if state.dark_mode {
        Color::rgb(34, 46, 72)
    } else {
        Color::rgb(226, 236, 252)
    };
    let fg = if state.dark_mode {
        Color::TEXT_PRIMARY
    } else {
        Color::rgb(18, 24, 38)
    };
    let sub = if state.dark_mode {
        Color::rgb(148, 163, 184)
    } else {
        Color::rgb(96, 108, 128)
    };

    canvas.clear(bg);
    // Header glass bar
    canvas.fill_rounded_rect(12 * s, 44 * s, (lw - 24) * s, 54 * s, 20 * s, card);
    canvas.stroke_rounded_rect_glass(12 * s, 44 * s, (lw - 24) * s, 54 * s, 20 * s, 55, 110);
    draw_ui_text(
        canvas,
        26,
        54,
        "Nitrogen Store",
        UiFontSize::Medium,
        fg,
        255,
        false,
    );
    draw_ui_text(
        canvas,
        26,
        76,
        "Ed25519 Verified | Open Vulkan & GLES",
        UiFontSize::Small,
        Color::SAFE_EMERALD,
        240,
        false,
    );

    // 5 Catalog App Cards (`y = 110..560 dp`)
    for (i, item) in NITROGEN_STORE_CATALOG.iter().enumerate() {
        let y = 110 + i * 84;
        if y + 74 > lh.saturating_sub(24) {
            break;
        }
        let is_sel = i == state.selected_idx;
        let c_bg = if is_sel { sel_card } else { card };
        canvas.fill_rounded_rect(12 * s, y * s, (lw - 24) * s, 74 * s, 18 * s, c_bg);
        canvas.stroke_rounded_rect_glass(12 * s, y * s, (lw - 24) * s, 74 * s, 18 * s, 40, 95);

        // App icon pill
        let icon_col = match i % 5 {
            0 => Color::rgb(99, 102, 241),
            1 => Color::rgb(236, 91, 69),
            2 => Color::rgb(16, 185, 129),
            3 => Color::rgb(14, 165, 233),
            _ => Color::rgb(245, 158, 11),
        };
        canvas.fill_rounded_rect(22 * s, (y + 13) * s, 48 * s, 48 * s, 14 * s, icon_col);
        draw_ui_text_centered(
            canvas,
            22,
            48,
            y + 30,
            "N7",
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            255,
            false,
        );

        // App name + category + Ed25519 badge
        draw_ui_text_clipped_x(
            canvas,
            80,
            y + 14,
            80,
            lw.saturating_sub(96),
            item.app_name,
            UiFontSize::Small,
            fg,
            255,
            false,
        );
        draw_ui_text_clipped_x(
            canvas,
            80,
            y + 36,
            80,
            lw.saturating_sub(96),
            item.category,
            UiFontSize::Small,
            sub,
            235,
            false,
        );
        let badge_txt = if state.installed[i] {
            "Installed • Verified"
        } else {
            "Ed25519 Signed"
        };
        draw_ui_text(
            canvas,
            80,
            y + 54,
            badge_txt,
            UiFontSize::Small,
            Color::SAFE_EMERALD,
            230,
            false,
        );

        // Right CTA button: `[ Get ]` or `[ Open ]`
        let btn_x = lw.saturating_sub(86);
        let btn_col = if state.installed[i] {
            Color::SAFE_EMERALD
        } else {
            Color::NITROGEN_ACCENT
        };
        let btn_lbl = if state.installed[i] { "Open" } else { "Get" };
        canvas.fill_rounded_rect(btn_x * s, (y + 21) * s, 64 * s, 32 * s, 16 * s, btn_col);
        draw_ui_text_centered(
            canvas,
            btn_x,
            64,
            y + 30,
            btn_lbl,
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            255,
            false,
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatMessage {
    pub active: bool,
    pub from_me: bool,
    pub channel: u8,
    sender: [u8; 20],
    sender_len: usize,
    body: [u8; 80],
    body_len: usize,
}

impl ChatMessage {
    pub const fn empty() -> Self {
        Self {
            active: false,
            from_me: false,
            channel: 0,
            sender: [0u8; 20],
            sender_len: 0,
            body: [0u8; 80],
            body_len: 0,
        }
    }

    pub const fn const_new(
        channel: u8,
        sender_bytes: &[u8],
        body_bytes: &[u8],
        from_me: bool,
    ) -> Self {
        let mut sender = [0u8; 20];
        let mut sl = 0usize;
        while sl < sender_bytes.len() && sl < 20 {
            sender[sl] = sender_bytes[sl];
            sl += 1;
        }
        let mut body = [0u8; 80];
        let mut bl = 0usize;
        while bl < body_bytes.len() && bl < 80 {
            body[bl] = body_bytes[bl];
            bl += 1;
        }
        Self {
            active: true,
            from_me,
            channel,
            sender,
            sender_len: sl,
            body,
            body_len: bl,
        }
    }

    pub fn new(sender_s: &str, body_s: &str, from_me: bool) -> Self {
        Self::new_in_channel(0, sender_s, body_s, from_me)
    }

    pub fn new_in_channel(channel: u8, sender_s: &str, body_s: &str, from_me: bool) -> Self {
        let mut m = Self::empty();
        m.active = true;
        m.from_me = from_me;
        m.channel = channel;
        let sl = sender_s.len().min(20);
        m.sender[..sl].copy_from_slice(&sender_s.as_bytes()[..sl]);
        m.sender_len = sl;
        let bl = body_s.len().min(80);
        m.body[..bl].copy_from_slice(&body_s.as_bytes()[..bl]);
        m.body_len = bl;
        m
    }

    pub fn sender_str(&self) -> &str {
        core::str::from_utf8(&self.sender[..self.sender_len]).unwrap_or("User")
    }

    pub fn body_str(&self) -> &str {
        core::str::from_utf8(&self.body[..self.body_len]).unwrap_or("")
    }
}

/// Live state for **`NitrogenChat.app`** (Discord/iMessage Crystal Glass + WebSocket RFC 6455 + Dynamic Island Quick Reply!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatAppUiState {
    pub active_channel: u8, // 0 = #general, 1 = #dev-kernel, 2 = #gaming
    pub ws_connected: bool,
    pub messages: [ChatMessage; MAX_CHAT_MESSAGES],
    pub message_count: usize,
    pub quick_reply_open: bool,
    pub sent_counter: u32,
}

impl ChatAppUiState {
    pub const fn default_demo() -> Self {
        let mut messages = [ChatMessage::empty(); MAX_CHAT_MESSAGES];
        messages[0] = ChatMessage::const_new(
            0,
            b"RozukenZ",
            b"NitrogenOS Chat online via TLS 1.3 + RFC 6455 WS!",
            false,
        );
        messages[1] = ChatMessage::const_new(
            0,
            b"You",
            b"Mulus banget Crystal Glass + 120Hz!",
            true,
        );
        messages[2] = ChatMessage::const_new(
            1,
            b"KernelBot",
            b"EL2 SPTM + 32 MiB Kernel Window aktif & 0 warning!",
            false,
        );
        messages[3] = ChatMessage::const_new(
            2,
            b"VulkanDev",
            b"Mali-G610 120fps lobby siap gas!",
            false,
        );
        Self {
            active_channel: 0,
            ws_connected: true,
            messages,
            message_count: 4,
            quick_reply_open: false,
            sent_counter: 0,
        }
    }

    pub fn push_message(&mut self, sender: &str, body: &str, from_me: bool) {
        self.push_message_in_channel(self.active_channel, sender, body, from_me);
    }

    pub fn push_message_in_channel(
        &mut self,
        channel: u8,
        sender: &str,
        body: &str,
        from_me: bool,
    ) {
        let slot = self.message_count % MAX_CHAT_MESSAGES;
        self.messages[slot] = ChatMessage::new_in_channel(channel, sender, body, from_me);
        self.message_count = self.message_count.saturating_add(1);
    }

    pub fn send_quick_message(&mut self) {
        self.sent_counter = self.sent_counter.saturating_add(1);
        let reply = match (self.active_channel, self.sent_counter % 3) {
            (0, 1) => "Siap bro! WSS + TLS 1.3 aktif di NitrogenOS!",
            (0, 2) => "Mantap! AI Guard v2 aman, zero lag!",
            (0, _) => "Gas lanjut ke Stage berikutnya!",
            (1, 1) => "SPTM EL2 + 32 MiB RAM window terverifikasi!",
            (1, _) => "Build ARM64 release bersih, 0 errors!",
            (_, 1) => "120Hz Crystal Glass mulus parah buat gaming!",
            _ => "Ready squad! Ping rendah via VirtIO-Net!",
        };
        self.push_message("You", reply, true);
    }

    pub const fn channel_name(&self) -> &'static str {
        match self.active_channel {
            0 => "#general",
            1 => "#dev-kernel",
            _ => "#gaming",
        }
    }
}

/// Global live **Home Screen Dynamic Island Quick Reply** banner state!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatQuickReplyBanner {
    pub active: bool,
    pub channel: u8,
    sender: [u8; 20],
    sender_len: usize,
    preview: [u8; 64],
    preview_len: usize,
}

impl ChatQuickReplyBanner {
    pub const fn inactive() -> Self {
        Self {
            active: false,
            channel: 0,
            sender: [0u8; 20],
            sender_len: 0,
            preview: [0u8; 64],
            preview_len: 0,
        }
    }

    pub fn set(&mut self, channel: u8, sender_s: &str, preview_s: &str) {
        self.active = true;
        self.channel = channel;
        let sl = sender_s.len().min(20);
        self.sender[..sl].copy_from_slice(&sender_s.as_bytes()[..sl]);
        self.sender_len = sl;
        let pl = preview_s.len().min(64);
        self.preview[..pl].copy_from_slice(&preview_s.as_bytes()[..pl]);
        self.preview_len = pl;
    }

    pub fn clear(&mut self) {
        self.active = false;
    }

    pub fn sender_str(&self) -> &str {
        core::str::from_utf8(&self.sender[..self.sender_len]).unwrap_or("NitrogenChat")
    }

    pub fn preview_str(&self) -> &str {
        core::str::from_utf8(&self.preview[..self.preview_len]).unwrap_or("")
    }
}

/// Active Home Screen Dynamic Island Quick Reply banner (updated by `chat-ping` / live WebSocket RX!).
pub static ACTIVE_CHAT_QUICK_REPLY: SpinLock<ChatQuickReplyBanner> =
    SpinLock::new(ChatQuickReplyBanner::inactive());

pub fn show_chat_quick_reply(channel: u8, sender: &str, preview: &str) {
    ACTIVE_CHAT_QUICK_REPLY.lock().set(channel, sender, preview);
}

pub fn dismiss_chat_quick_reply() {
    ACTIVE_CHAT_QUICK_REPLY.lock().clear();
}

pub fn current_chat_quick_reply() -> ChatQuickReplyBanner {
    *ACTIVE_CHAT_QUICK_REPLY.lock()
}

/// Hit-tests logical `(x, y)` taps inside **`NitrogenChat.app`** (`lw=360, lh=640`).
pub fn hit_test_chat_screen(x: u16, y: u16, lw: usize, lh: usize) -> Option<ChatUiAction> {
    let lx = x as usize;
    let ly = y as usize;
    // Channel pill bar (`y = 98..128`)
    if (98..=128).contains(&ly) {
        if (12..=114).contains(&lx) {
            return Some(ChatUiAction::SelectChannel(0));
        }
        if (120..=236).contains(&lx) {
            return Some(ChatUiAction::SelectChannel(1));
        }
        if lx >= 242 && lx <= lw.saturating_sub(12) {
            return Some(ChatUiAction::SelectChannel(2));
        }
    }
    // Bottom composer Send button (`cy = lh - 66`)
    let cy = lh.saturating_sub(66);
    if ly >= cy && ly <= cy + 48 && lx >= lw.saturating_sub(82) {
        return Some(ChatUiAction::SendQuickMessage);
    }
    None
}

/// Hit-tests the Home Screen **Dynamic Island Quick Reply** banner (`x = 44..lw-44, y = 8..80`).
pub fn hit_test_quick_reply_island(x: u16, y: u16, lw: usize) -> Option<QuickReplyIslandAction> {
    let lx = x as usize;
    let ly = y as usize;
    let ix = 44usize;
    let iw = lw.saturating_sub(88);
    if lx < ix || lx > ix + iw || ly < 8 || ly > 80 {
        return None;
    }
    let reply_btn_x = ix + iw.saturating_sub(68);
    if lx >= reply_btn_x {
        Some(QuickReplyIslandAction::ReplyNow)
    } else {
        Some(QuickReplyIslandAction::OpenChat)
    }
}

/// Renders **`NitrogenChat.app`** with Crystal Liquid Glass channel pills, WS status, & chat bubbles!
pub fn render_chat_app_screen(canvas: &mut FramebufferCanvas<'_>, chat: &ChatAppUiState) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let lh = canvas.height() / s;
    if lw < 240 || lh < 480 {
        return;
    }

    canvas.clear(Color::rgb(12, 14, 24));
    // Header bar
    canvas.fill_rounded_rect(12 * s, 44 * s, (lw - 24) * s, 48 * s, 18 * s, Color::rgb(26, 30, 48));
    canvas.stroke_rounded_rect_glass(12 * s, 44 * s, (lw - 24) * s, 48 * s, 18 * s, 50, 100);
    draw_ui_text(
        canvas,
        24,
        58,
        chat.channel_name(),
        UiFontSize::Medium,
        Color::TEXT_PRIMARY,
        255,
        false,
    );

    let ws_col = if chat.ws_connected {
        Color::SAFE_EMERALD
    } else {
        Color::ALERT_CRITICAL_RED
    };
    let ws_lbl = if chat.ws_connected {
        "WS TLS1.3"
    } else {
        "Offline"
    };
    canvas.fill_rounded_rect(
        (lw - 102) * s,
        54 * s,
        78 * s,
        26 * s,
        13 * s,
        Color::rgb(16, 22, 34),
    );
    draw_ui_text_centered(
        canvas,
        lw - 102,
        78,
        61,
        ws_lbl,
        UiFontSize::Small,
        ws_col,
        255,
        false,
    );

    // Interactive Channel Pill Bar (`y = 98..126`)
    let pills: [(u8, usize, usize, &str); 3] = [
        (0, 12, 100, "#general"),
        (1, 118, 118, "#dev-kernel"),
        (2, 242, lw.saturating_sub(254).max(76), "#gaming"),
    ];
    for (ch, px, pw, label) in pills {
        let active = chat.active_channel == ch;
        let bg = if active {
            Color::rgb(68, 78, 196)
        } else {
            Color::rgb(24, 28, 44)
        };
        canvas.fill_rounded_rect(px * s, 98 * s, pw * s, 28 * s, 14 * s, bg);
        canvas.stroke_rounded_rect_glass(px * s, 98 * s, pw * s, 28 * s, 14 * s, 36, 80);
        draw_ui_text_centered(
            canvas,
            px,
            pw,
            106,
            label,
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            if active { 255 } else { 195 },
            false,
        );
    }

    // Channel-filtered Messages (`y = 138..`)
    let mut row = 0usize;
    let total = chat.message_count.min(MAX_CHAT_MESSAGES);
    for i in 0..total {
        let m = &chat.messages[i];
        if !m.active || m.channel != chat.active_channel {
            continue;
        }
        if row >= 5 {
            break;
        }
        let y = 138 + row * 74;
        let bx = if m.from_me { 52 } else { 14 };
        let bw = lw.saturating_sub(66);
        let bcol = if m.from_me {
            Color::rgb(42, 74, 152)
        } else {
            Color::rgb(28, 34, 52)
        };
        canvas.fill_rounded_rect(bx * s, y * s, bw * s, 62 * s, 18 * s, bcol);
        draw_ui_text(
            canvas,
            bx + 12,
            y + 10,
            m.sender_str(),
            UiFontSize::Small,
            Color::rgb(147, 197, 253),
            245,
            false,
        );
        draw_ui_text_clipped_x(
            canvas,
            (bx + 12) as i32,
            y + 32,
            bx + 12,
            bx + bw - 12,
            m.body_str(),
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            255,
            false,
        );
        row += 1;
    }

    // Bottom composer bar
    let cy = lh.saturating_sub(66);
    canvas.fill_rounded_rect(
        12 * s,
        cy * s,
        (lw - 24) * s,
        46 * s,
        23 * s,
        Color::rgb(26, 30, 48),
    );
    let hint = match chat.active_channel {
        0 => "Message #general...",
        1 => "Message #dev-kernel...",
        _ => "Message #gaming...",
    };
    draw_ui_text(
        canvas,
        28,
        cy + 16,
        hint,
        UiFontSize::Small,
        Color::rgb(148, 163, 184),
        220,
        false,
    );
    canvas.fill_rounded_rect(
        (lw - 70) * s,
        (cy + 7) * s,
        48 * s,
        32 * s,
        16 * s,
        Color::NITROGEN_ACCENT,
    );
    draw_ui_text_centered(
        canvas,
        lw - 70,
        48,
        cy + 16,
        "Send",
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        255,
        false,
    );
}

/// Renders the **Dynamic Island Quick Reply** banner directly on Home Screen for incoming `NitrogenChat` messages!
pub fn render_chat_quick_reply_island(
    canvas: &mut FramebufferCanvas<'_>,
    sender: &str,
    preview: &str,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    if lw < 320 {
        return;
    }
    let ix = 44usize;
    let iy = 8usize;
    let iw = lw.saturating_sub(88);
    let ih = 72usize;
    canvas.fill_rounded_rect(ix * s, iy * s, iw * s, ih * s, 24 * s, Color::rgb(6, 9, 16));
    canvas.stroke_rounded_rect_glass(ix * s, iy * s, iw * s, ih * s, 24 * s, 45, 95);
    canvas.fill_rounded_rect(
        (ix + 12) * s,
        (iy + 16) * s,
        36 * s,
        36 * s,
        18 * s,
        Color::rgb(99, 102, 241),
    );
    draw_ui_text_centered(
        canvas,
        ix + 12,
        36,
        iy + 27,
        "NC",
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        255,
        false,
    );
    draw_ui_text_clipped_x(
        canvas,
        (ix + 56) as i32,
        iy + 14,
        ix + 56,
        ix + iw - 74,
        sender,
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        255,
        false,
    );
    draw_ui_text_clipped_x(
        canvas,
        (ix + 56) as i32,
        iy + 38,
        ix + 56,
        ix + iw - 74,
        preview,
        UiFontSize::Small,
        Color::rgb(148, 163, 184),
        240,
        false,
    );
    // Quick Reply Pill Button
    let rx = ix + iw - 64;
    canvas.fill_rounded_rect(rx * s, (iy + 20) * s, 54 * s, 30 * s, 15 * s, Color::NITROGEN_ACCENT);
    draw_ui_text_centered(
        canvas,
        rx,
        54,
        iy + 29,
        "Reply",
        UiFontSize::Small,
        Color::TEXT_PRIMARY,
        255,
        false,
    );
}
