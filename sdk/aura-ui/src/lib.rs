//! **Aura UI** (`aura_ui`) — Official Liquid Glass UI & Widget Toolkit of **N7 Kit**!
//!
//! Equivalent to Apple's `UIKit / SwiftUI + Core Animation` for NitrogenOS `.app` bundles:
//! - Emits ultra-lightweight **`AuraDisplayList`** commands (`~3.6 KiB` per frame!) so every `.app`
//!   automatically gets FHD `1080x1920` Live-Refracting Liquid Glass, TrueType 8-bit AA fonts,
//!   and System Light/Dark Mode with minimal RAM!
//! - Also supports hybrid **`AuraSurfaceDesc`** slots for custom pixel-buffer canvas/video/game apps!
//! - Includes **`AuraNavStack`** enforcing pure iOS left-to-right `EdgeSwipeBack` (ZERO Back buttons!).

#![no_std]

pub mod v2;

pub use n7_abi as abi;
use n7_abi::{
    AuraCmd, AuraCmdKind, AuraColor, AuraDisplayList, AuraFontSize, AuraSurfaceDesc,
    N7DisplayTopology, N7LiveActivityPayload,
};

pub const MAX_HIT_REGIONS: usize = 32;
pub const MAX_NAV_DEPTH: usize = 8;

/// Built-in Light & Dark Mode Liquid Glass Theme Palette for every `Aura UI` `.app`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraTheme {
    pub dark_mode: bool,
    pub bg: AuraColor,
    pub card: AuraColor,
    pub glass_tint: AuraColor,
    pub text_primary: AuraColor,
    pub text_subtle: AuraColor,
    pub accent: AuraColor,
    pub accent_warm: AuraColor,
    pub safe_emerald: AuraColor,
    pub danger_red: AuraColor,
}

impl AuraTheme {
    pub const fn light() -> Self {
        Self {
            dark_mode: false,
            bg: AuraColor::rgb(242, 244, 249),
            card: AuraColor::rgb(255, 255, 255),
            glass_tint: AuraColor::rgba(255, 255, 255, 165),
            text_primary: AuraColor::rgb(18, 22, 34),
            text_subtle: AuraColor::rgb(104, 114, 134),
            accent: AuraColor::rgb(0, 122, 255),
            accent_warm: AuraColor::rgb(236, 91, 69),
            safe_emerald: AuraColor::rgb(16, 185, 129),
            danger_red: AuraColor::rgb(239, 68, 68),
        }
    }

    pub const fn dark() -> Self {
        Self {
            dark_mode: true,
            bg: AuraColor::rgb(10, 12, 20),
            card: AuraColor::rgb(26, 30, 42),
            glass_tint: AuraColor::rgba(32, 38, 54, 180),
            text_primary: AuraColor::rgb(244, 248, 255),
            text_subtle: AuraColor::rgb(152, 164, 188),
            accent: AuraColor::rgb(56, 189, 248),
            accent_warm: AuraColor::rgb(236, 91, 69),
            safe_emerald: AuraColor::rgb(16, 185, 129),
            danger_red: AuraColor::rgb(239, 68, 68),
        }
    }

    pub const fn for_mode(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }
}

/// Interactive button hitbox registered automatically by `AuraWindow::button(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraHitRegion {
    pub widget_id: u16,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl AuraHitRegion {
    pub const fn empty() -> Self {
        Self {
            widget_id: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        }
    }

    pub const fn contains(&self, px: u16, py: u16) -> bool {
        px >= self.x && px <= self.x.saturating_add(self.w) && py >= self.y && py <= self.y.saturating_add(self.h)
    }
}

/// Pure iOS-style page navigation stack (ZERO Back buttons — pops cleanly on `EdgeSwipeBack`, stays on root!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraNavStack {
    pages: [u16; MAX_NAV_DEPTH],
    depth: usize,
}

impl AuraNavStack {
    pub const fn new(root_page: u16) -> Self {
        let mut pages = [0u16; MAX_NAV_DEPTH];
        pages[0] = root_page;
        Self { pages, depth: 1 }
    }

    pub const fn current(&self) -> u16 {
        self.pages[self.depth - 1]
    }

    pub const fn can_go_back(&self) -> bool {
        self.depth > 1
    }

    pub fn push(&mut self, page_id: u16) -> bool {
        if self.depth >= MAX_NAV_DEPTH {
            return false;
        }
        self.pages[self.depth] = page_id;
        self.depth += 1;
        true
    }

    /// Pops one page on iOS Left-Edge Swipe-Back (`kiri -> kanan`). Returns `false` if already on root!
    pub fn pop_on_edge_swipe_back(&mut self) -> bool {
        if self.depth > 1 {
            self.depth -= 1;
            true
        } else {
            false
        }
    }
}

/// Main **Aura UI** Window & Widget Builder for NitrogenOS `.app` binaries (`360x640 dp` logical coordinates).
pub struct AuraWindow {
    display_list: AuraDisplayList,
    hits: [AuraHitRegion; MAX_HIT_REGIONS],
    hit_count: usize,
    theme: AuraTheme,
}

impl AuraWindow {
    pub const fn new(dark_mode: bool) -> Self {
        Self {
            display_list: AuraDisplayList::new(),
            hits: [AuraHitRegion::empty(); MAX_HIT_REGIONS],
            hit_count: 0,
            theme: AuraTheme::for_mode(dark_mode),
        }
    }

    pub const fn theme(&self) -> AuraTheme {
        self.theme
    }

    pub fn display_list(&self) -> &AuraDisplayList {
        &self.display_list
    }

    /// Starts a fresh UI frame, clearing the Display List & hitboxes and emitting the background fill.
    pub fn begin_frame(&mut self, dark_mode: bool) {
        self.theme = AuraTheme::for_mode(dark_mode);
        self.display_list.reset(dark_mode);
        self.hit_count = 0;
        let mut cmd = AuraCmd::empty();
        cmd.kind = AuraCmdKind::Clear;
        cmd.color = self.theme.bg;
        let _ = self.display_list.push(cmd);
    }

    /// Emits a clean iOS-style centered header (ZERO Back button!) + subtle accent underline.
    pub fn header(&mut self, title: &str, subtitle: &str) {
        self.label_centered(16, 328, 46, title, AuraFontSize::Large, self.theme.text_primary);
        self.rounded_rect(162, 76, 36, 3, 1, self.theme.accent);
        if !subtitle.is_empty() {
            self.label_centered(16, 328, 86, subtitle, AuraFontSize::Small, self.theme.text_subtle);
        }
    }

    /// Emits a filled rounded rectangle primitive.
    pub fn rounded_rect(
        &mut self,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        radius: u16,
        color: AuraColor,
    ) {
        let mut cmd = AuraCmd::empty();
        cmd.kind = AuraCmdKind::FillRoundedRect;
        cmd.x = x;
        cmd.y = y;
        cmd.w = w;
        cmd.h = h;
        cmd.radius = radius;
        cmd.color = color;
        let _ = self.display_list.push(cmd);
    }

    /// Emits a Live-Refracting Liquid Glass card rendered natively by NitrogenOS's FHD Compositor!
    pub fn glass_card(&mut self, x: u16, y: u16, w: u16, h: u16, radius: u16) {
        let mut cmd = AuraCmd::empty();
        cmd.kind = AuraCmdKind::GlassCard;
        cmd.x = x;
        cmd.y = y;
        cmd.w = w;
        cmd.h = h;
        cmd.radius = radius;
        cmd.color = self.theme.glass_tint;
        let _ = self.display_list.push(cmd);
    }

    /// Emits left-aligned TrueType AA text.
    pub fn label(
        &mut self,
        x: u16,
        y: u16,
        text: &str,
        size: AuraFontSize,
        color: AuraColor,
    ) {
        let mut cmd = AuraCmd::empty().with_text(text);
        cmd.kind = AuraCmdKind::Text;
        cmd.font_size = size;
        cmd.x = x;
        cmd.y = y;
        cmd.color = color;
        let _ = self.display_list.push(cmd);
    }

    /// Emits horizontally centered TrueType AA text inside `[x..x+w]`.
    pub fn label_centered(
        &mut self,
        x: u16,
        w: u16,
        y: u16,
        text: &str,
        size: AuraFontSize,
        color: AuraColor,
    ) {
        let mut cmd = AuraCmd::empty().with_text(text);
        cmd.kind = AuraCmdKind::TextCentered;
        cmd.font_size = size;
        cmd.x = x;
        cmd.y = y;
        cmd.w = w;
        cmd.color = color;
        let _ = self.display_list.push(cmd);
    }

    /// Emits an interactive rounded button AND automatically registers its touch hitbox for `hit_test(x, y)`!
    pub fn button(
        &mut self,
        widget_id: u16,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        radius: u16,
        label: &str,
        bg: AuraColor,
        fg: AuraColor,
    ) {
        if self.hit_count < MAX_HIT_REGIONS {
            self.hits[self.hit_count] = AuraHitRegion { widget_id, x, y, w, h };
            self.hit_count += 1;
        }
        let mut cmd = AuraCmd::empty().with_text(label);
        cmd.kind = AuraCmdKind::Button;
        cmd.font_size = AuraFontSize::Medium;
        cmd.x = x;
        cmd.y = y;
        cmd.w = w;
        cmd.h = h;
        cmd.radius = radius;
        cmd.color = bg;
        cmd.secondary = fg;
        let _ = self.display_list.push(cmd);
    }

    /// Emits a sleek progress bar (`ratio_x1000` in `0..=1000`).
    pub fn progress_bar(
        &mut self,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        ratio_x1000: u16,
        fill_color: AuraColor,
    ) {
        let mut cmd = AuraCmd::empty();
        cmd.kind = AuraCmdKind::ProgressBar;
        cmd.x = x;
        cmd.y = y;
        cmd.w = w;
        cmd.h = h;
        cmd.radius = h / 2;
        cmd.value = ratio_x1000.min(1000);
        cmd.color = fill_color;
        cmd.secondary = AuraColor::rgb(64, 68, 82);
        let _ = self.display_list.push(cmd);
    }

    /// Emits a Hybrid `AuraSurface` blit slot for custom pixel-buffer canvas/video/game `.app`s!
    pub fn surface_slot(&mut self, x: u16, y: u16, desc: &AuraSurfaceDesc) {
        let mut cmd = AuraCmd::empty();
        cmd.kind = AuraCmdKind::BlitSurface;
        cmd.x = x;
        cmd.y = y;
        cmd.w = desc.width;
        cmd.h = desc.height;
        cmd.value = (desc.surface_id & 0xFFFF) as u16;
        let _ = self.display_list.push(cmd);
    }

    /// Hit-tests `(x, y)` in logical `360x640 dp` against all registered buttons in the current frame!
    pub fn hit_test(&self, x: u16, y: u16) -> Option<u16> {
        for r in self.hits[..self.hit_count].iter().rev() {
            if r.contains(x, y) {
                return Some(r.widget_id);
            }
        }
        None
    }

    /// Submits the completed `AuraDisplayList` to NitrogenOS EL1 Compositor via `N-Core` `svc #0`!
    pub fn commit(&self) -> i64 {
        n_core::syscall::aura_commit_display_list(&self.display_list)
    }

    /// Stage-58: Opens a SwiftUI/Compose-style declarative **`AuraVStack`** auto-layout scope!
    pub fn vstack<F>(&mut self, rect: AuraRect, spacing: u16, build: F)
    where
        F: FnOnce(&mut AuraVStack<'_>),
    {
        let mut stack = AuraVStack::new(self, rect, spacing);
        build(&mut stack);
    }

    /// Stage-58: Opens a SwiftUI/Compose-style declarative **`AuraHStack`** equal-column row scope!
    pub fn hstack<F>(&mut self, rect: AuraRect, cols: u16, spacing: u16, build: F)
    where
        F: FnOnce(&mut AuraHStack<'_>),
    {
        let mut row = AuraHStack::new(self, rect, cols, spacing);
        build(&mut row);
    }
}

/// Logical rectangle (`dp`) used by **Aura UI** Stage-58 Auto-Layout (`VStack` / `HStack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl AuraRect {
    pub const fn new(x: u16, y: u16, w: u16, h: u16) -> Self {
        Self { x, y, w, h }
    }

    /// Returns a sub-rectangle shrunk by `insets` (zero-underflow saturating math).
    pub const fn inset(self, insets: AuraInsets) -> Self {
        let nx = self.x.saturating_add(insets.left);
        let ny = self.y.saturating_add(insets.top);
        let nw = self
            .w
            .saturating_sub(insets.left)
            .saturating_sub(insets.right);
        let nh = self
            .h
            .saturating_sub(insets.top)
            .saturating_sub(insets.bottom);
        Self {
            x: nx,
            y: ny,
            w: nw,
            h: nh,
        }
    }
}

/// Declarative padding insets (`all`, `symmetric`, or per-edge).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraInsets {
    pub left: u16,
    pub top: u16,
    pub right: u16,
    pub bottom: u16,
}

impl AuraInsets {
    pub const fn all(v: u16) -> Self {
        Self {
            left: v,
            top: v,
            right: v,
            bottom: v,
        }
    }

    pub const fn symmetric(horizontal: u16, vertical: u16) -> Self {
        Self {
            left: horizontal,
            top: vertical,
            right: horizontal,
            bottom: vertical,
        }
    }
}

/// Stage-58: Zero-overhead declarative vertical layout container (`SwiftUI VStack` equivalent!).
pub struct AuraVStack<'a> {
    win: &'a mut AuraWindow,
    bounds: AuraRect,
    cursor_y: u16,
    spacing: u16,
}

impl<'a> AuraVStack<'a> {
    pub fn new(win: &'a mut AuraWindow, bounds: AuraRect, spacing: u16) -> Self {
        Self {
            win,
            bounds,
            cursor_y: bounds.y,
            spacing,
        }
    }

    pub const fn cursor_y(&self) -> u16 {
        self.cursor_y
    }

    /// Reserves the next vertical slot of `height` dp and advances `cursor_y` automatically!
    pub fn next_slot(&mut self, height: u16) -> AuraRect {
        let slot = AuraRect::new(self.bounds.x, self.cursor_y, self.bounds.w, height);
        self.cursor_y = self
            .cursor_y
            .saturating_add(height)
            .saturating_add(self.spacing);
        slot
    }

    pub fn spacer(&mut self, px: u16) {
        self.cursor_y = self.cursor_y.saturating_add(px);
    }

    pub fn glass_card(&mut self, height: u16, radius: u16) -> AuraRect {
        let r = self.next_slot(height);
        self.win.glass_card(r.x, r.y, r.w, r.h, radius);
        r
    }

    pub fn label(&mut self, height: u16, text: &str, size: AuraFontSize, color: AuraColor) -> AuraRect {
        let r = self.next_slot(height);
        self.win.label(r.x, r.y, text, size, color);
        r
    }

    pub fn button(
        &mut self,
        widget_id: u16,
        height: u16,
        radius: u16,
        label: &str,
        bg: AuraColor,
        fg: AuraColor,
    ) -> AuraRect {
        let r = self.next_slot(height);
        self.win.button(widget_id, r.x, r.y, r.w, r.h, radius, label, bg, fg);
        r
    }

    /// Nests a declarative **`AuraHStack`** row cleanly inside this vertical stack!
    pub fn hstack<F>(&mut self, height: u16, cols: u16, col_spacing: u16, build: F)
    where
        F: FnOnce(&mut AuraHStack<'_>),
    {
        let row_rect = self.next_slot(height);
        let mut row = AuraHStack::new(self.win, row_rect, cols, col_spacing);
        build(&mut row);
    }
}

/// Stage-58: Zero-overhead declarative horizontal equal-column row (`SwiftUI HStack` equivalent!).
pub struct AuraHStack<'a> {
    win: &'a mut AuraWindow,
    bounds: AuraRect,
    cols: u16,
    col_idx: u16,
    spacing: u16,
    col_w: u16,
}

impl<'a> AuraHStack<'a> {
    pub fn new(win: &'a mut AuraWindow, bounds: AuraRect, cols: u16, spacing: u16) -> Self {
        let safe_cols = cols.max(1);
        let total_gaps = spacing.saturating_mul(safe_cols.saturating_sub(1));
        let col_w = bounds.w.saturating_sub(total_gaps) / safe_cols;
        Self {
            win,
            bounds,
            cols: safe_cols,
            col_idx: 0,
            spacing,
            col_w,
        }
    }

    /// Reserves the next horizontal column slot and advances `col_idx` automatically!
    pub fn next_col(&mut self) -> AuraRect {
        let idx = self.col_idx.min(self.cols.saturating_sub(1));
        let x = self
            .bounds
            .x
            .saturating_add(idx.saturating_mul(self.col_w.saturating_add(self.spacing)));
        self.col_idx = self.col_idx.saturating_add(1);
        AuraRect::new(x, self.bounds.y, self.col_w, self.bounds.h)
    }

    pub fn glass_card(&mut self, radius: u16) -> AuraRect {
        let r = self.next_col();
        self.win.glass_card(r.x, r.y, r.w, r.h, radius);
        r
    }

    pub fn button(
        &mut self,
        widget_id: u16,
        radius: u16,
        label: &str,
        bg: AuraColor,
        fg: AuraColor,
    ) -> AuraRect {
        let r = self.next_col();
        self.win.button(widget_id, r.x, r.y, r.w, r.h, radius, label, bg, fg);
        r
    }
}

/// Stage-65: Declarative Dynamic Island **Live Activity** builder for 3rd-party `.app`s!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraLiveActivity {
    payload: N7LiveActivityPayload,
}

impl AuraLiveActivity {
    pub fn new(activity_id: u32, title: &str, subtitle: &str) -> Self {
        Self {
            payload: N7LiveActivityPayload::new(
                activity_id,
                title,
                subtitle,
                0,
                1,
                AuraColor::rgb(56, 189, 248),
            ),
        }
    }

    pub const fn progress(mut self, pct: u8) -> Self {
        self.payload.progress_pct = if pct > 100 { 100 } else { pct };
        self
    }

    pub const fn priority(mut self, priority: u8) -> Self {
        self.payload.priority = priority;
        self
    }

    pub const fn accent(mut self, color: AuraColor) -> Self {
        self.payload.accent = color;
        self
    }

    pub const fn payload(&self) -> &N7LiveActivityPayload {
        &self.payload
    }
}

/// Stage-65: Automatic **Mobile Portrait ↔ Desktop HDMI Continuity** layout solver!
///
/// Automatically computes a single-column mobile layout (`360x640`) or a dual-pane desktop
/// sidebar + detail workspace (`960x540` @ HDMI `1920x1080`) with zero boilerplate!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuraAdaptiveLayout {
    pub is_desktop: bool,
    pub sidebar: Option<AuraRect>,
    pub content: AuraRect,
    pub columns: u16,
}

impl AuraAdaptiveLayout {
    pub const fn solve(topology: N7DisplayTopology) -> Self {
        if topology.is_desktop() {
            let side_w = 240u16;
            let gap = 16u16;
            let margin = 20u16;
            let usable_h = topology.logical_h.saturating_sub(84);
            let content_x = margin + side_w + gap;
            let content_w = topology.logical_w.saturating_sub(content_x + margin);
            Self {
                is_desktop: true,
                sidebar: Some(AuraRect::new(margin, 24, side_w, usable_h)),
                content: AuraRect::new(content_x, 24, content_w, usable_h),
                columns: 3,
            }
        } else {
            Self {
                is_desktop: false,
                sidebar: None,
                content: AuraRect::new(16, 108, topology.logical_w.saturating_sub(32), topology.logical_h.saturating_sub(148)),
                columns: 1,
            }
        }
    }
}
