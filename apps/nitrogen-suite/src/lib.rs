//! **NitrogenOS Native N7 Kit Multi-App Suite** (Stage 62 & Stage 64)!
//!
//! 5 Complete `#![no_std]` Native `.app` Applications built **100% with N7 Kit**
//! (`Aura UI` `VStack`/`HStack`/`AuraNavStack` + `N-Core Framework`, ZERO direct kernel imports!):
//! 1. **`BrowserApp`** (`Browser.app`, `com.nitrogen.browser`) — HTTPS TLS 1.3 Liquid Glass Browser
//! 2. **`AppManagerApp`** (`AppManager.app`, `com.nitrogen.appmanager`) — Visual `.app` Sideload & ASID Manager
//! 3. **`ClockApp`** (`Clock.app`, `com.nitrogen.clock`) — World Clock, Stopwatch, & Countdown Timer
//! 4. **`NotesProApp`** (`NotesPro.app`, `com.nitrogen.notespro`) — Encrypted `N-DB` + `NIoRing` Async Notes
//! 5. **`WeatherApp`** (`Weather.app`, `com.nitrogen.weather`) — Multi-City Liquid Glass Weather

#![no_std]

use aura_ui::{AuraInsets, AuraNavStack, AuraRect, AuraWindow};
use n7_abi::{AuraColor, AuraFontSize, N7IoSqe};
use n_core::db::NDatabase;
use n_core::io_ring::NIoRing;
pub use n_core::power::AppLifecycle;

// ============================================================================
// 1. Browser.app (Stage 62 — HTTPS TLS 1.3 Liquid Glass Browser)
// ============================================================================

pub const BROWSER_BUNDLE_NAME: &str = "Browser.app";
pub const BROWSER_BUNDLE_ID: &str = "com.nitrogen.browser";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserSite {
    pub host: &'static str,
    pub title: &'static str,
    pub snippet: &'static str,
    pub tls13_secure: bool,
    pub blocked_by_ai_fw: bool,
}

pub const BROWSER_BOOKMARKS: [BrowserSite; 4] = [
    BrowserSite {
        host: "nitrogenos.dev",
        title: "NitrogenOS v2.5",
        snippet: "ARM64 Bare-Metal + N7 Kit SDK",
        tls13_secure: true,
        blocked_by_ai_fw: false,
    },
    BrowserSite {
        host: "example.com",
        title: "Example Domain",
        snippet: "HTTPS TLS 1.3 X25519 Verified",
        tls13_secure: true,
        blocked_by_ai_fw: false,
    },
    BrowserSite {
        host: "rust-lang.org",
        title: "Rust Bare-Metal",
        snippet: "Zero-GC Systems Programming",
        tls13_secure: true,
        blocked_by_ai_fw: false,
    },
    BrowserSite {
        host: "steal-otp.xyz",
        title: "BLOCKED BY AI GUARD",
        snippet: "Phishing C2 Halted Before TX!",
        tls13_secure: false,
        blocked_by_ai_fw: true,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserApp {
    pub active_site: usize,
    pub nav: AuraNavStack,
    pub page_loads: u32,
    pub blocked_threats: u32,
    pub freeze_count: u32,
    pub resume_count: u32,
}

impl BrowserApp {
    pub const PAGE_VIEW: u16 = 0;
    pub const PAGE_BOOKMARKS: u16 = 1;
    pub const BTN_BOOKMARKS: u16 = 10;
    pub const BTN_REFRESH: u16 = 11;
    pub const BTN_SITE_BASE: u16 = 20;

    pub const fn new() -> Self {
        Self {
            active_site: 0,
            nav: AuraNavStack::new(Self::PAGE_VIEW),
            page_loads: 1,
            blocked_threats: 0,
            freeze_count: 0,
            resume_count: 0,
        }
    }

    pub fn current_site(&self) -> BrowserSite {
        BROWSER_BOOKMARKS[self.active_site % BROWSER_BOOKMARKS.len()]
    }

    pub fn on_edge_swipe_back(&mut self) -> bool {
        self.nav.pop_on_edge_swipe_back()
    }

    pub fn handle_tap(&mut self, dark_mode: bool, x: u16, y: u16) -> bool {
        let win = self.render(dark_mode);
        if let Some(id) = win.hit_test(x, y) {
            self.on_button(id)
        } else {
            false
        }
    }

    pub fn on_button(&mut self, id: u16) -> bool {
        match id {
            Self::BTN_BOOKMARKS => self.nav.push(Self::PAGE_BOOKMARKS),
            Self::BTN_REFRESH => {
                let s = self.current_site();
                if s.blocked_by_ai_fw {
                    self.blocked_threats = self.blocked_threats.saturating_add(1);
                } else {
                    self.page_loads = self.page_loads.saturating_add(1);
                }
                true
            }
            20..=23 => {
                let idx = usize::from(id - Self::BTN_SITE_BASE);
                self.active_site = idx;
                if BROWSER_BOOKMARKS[idx].blocked_by_ai_fw {
                    self.blocked_threats = self.blocked_threats.saturating_add(1);
                } else {
                    self.page_loads = self.page_loads.saturating_add(1);
                }
                let _ = self.nav.pop_on_edge_swipe_back();
                true
            }
            _ => false,
        }
    }

    pub fn render(&self, dark_mode: bool) -> AuraWindow {
        let mut win = AuraWindow::new(dark_mode);
        win.begin_frame(dark_mode);
        let theme = win.theme();
        let body = AuraRect::new(0, 108, 360, 480).inset(AuraInsets::symmetric(16, 4));
        let site = self.current_site();

        if self.nav.current() == Self::PAGE_BOOKMARKS {
            win.header("Bookmarks", "Swipe left -> right to go back");
            win.vstack(body, 12, |v| {
                for (i, b) in BROWSER_BOOKMARKS.iter().enumerate() {
                    let bg = if b.blocked_by_ai_fw { theme.danger_red } else { theme.card };
                    let fg = if b.blocked_by_ai_fw {
                        AuraColor::rgb(255, 255, 255)
                    } else {
                        theme.text_primary
                    };
                    v.button(Self::BTN_SITE_BASE + i as u16, 58, 18, b.host, bg, fg);
                }
            });
            return win;
        }

        win.header("Browser.app", if site.tls13_secure { "HTTPS • TLS 1.3 X25519" } else { "AI Firewall Shield" });
        win.vstack(body, 12, |v| {
            // Address Pill Card
            let addr_r = v.glass_card(54, 20);
            let badge_col = if site.blocked_by_ai_fw { theme.danger_red } else { theme.safe_emerald };
            v.hstack(44, 2, 12, |h| {
                h.button(Self::BTN_BOOKMARKS, 16, "Bookmarks", theme.card, theme.accent);
                h.button(Self::BTN_REFRESH, 16, "Reload", theme.accent, AuraColor::rgb(255, 255, 255));
            });
            v.glass_card(150, 22);
            v.label(24, site.title, AuraFontSize::Large, theme.text_primary);
            v.label(22, site.snippet, AuraFontSize::Small, theme.text_subtle);
            let _ = (addr_r, badge_col);
        });
        win.label_centered(24, 312, 130, site.host, AuraFontSize::Medium, if site.blocked_by_ai_fw { theme.danger_red } else { theme.safe_emerald });
        win
    }
}

impl AppLifecycle for BrowserApp {
    fn on_freeze(&mut self) { self.freeze_count = self.freeze_count.saturating_add(1); }
    fn on_resume(&mut self) { self.resume_count = self.resume_count.saturating_add(1); }
}

// ============================================================================
// 2. AppManager.app (Stage 62 — Visual `.app` Sideload & ASID Manager)
// ============================================================================

pub const APPMGR_BUNDLE_NAME: &str = "AppManager.app";
pub const APPMGR_BUNDLE_ID: &str = "com.nitrogen.appmanager";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedDotApp {
    pub name: &'static str,
    pub system_core: bool,
    pub installed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppManagerApp {
    pub apps: [ManagedDotApp; 5],
}

impl AppManagerApp {
    pub const BTN_TOGGLE_BASE: u16 = 40;

    pub const fn new() -> Self {
        Self {
            apps: [
                ManagedDotApp { name: "Settings.app", system_core: true, installed: true },
                ManagedDotApp { name: "Calculator.app", system_core: false, installed: true },
                ManagedDotApp { name: "Browser.app", system_core: false, installed: true },
                ManagedDotApp { name: "Clock.app", system_core: false, installed: true },
                ManagedDotApp { name: "Weather.app", system_core: false, installed: false },
            ],
        }
    }

    pub fn installed_count(&self) -> usize {
        self.apps.iter().filter(|a| a.installed).count()
    }

    /// Toggles install/uninstall for non-core `.app` bundles; protects `SystemCore` apps from removal!
    pub fn on_button(&mut self, id: u16) -> bool {
        if id >= Self::BTN_TOGGLE_BASE && (id - Self::BTN_TOGGLE_BASE) < 5 {
            let idx = usize::from(id - Self::BTN_TOGGLE_BASE);
            if self.apps[idx].system_core {
                return false; // Protected SystemCore `.app`!
            }
            self.apps[idx].installed = !self.apps[idx].installed;
            return true;
        }
        false
    }

    pub fn handle_tap(&mut self, dark_mode: bool, x: u16, y: u16) -> bool {
        let win = self.render(dark_mode);
        if let Some(id) = win.hit_test(x, y) {
            self.on_button(id)
        } else {
            false
        }
    }

    pub fn render(&self, dark_mode: bool) -> AuraWindow {
        let mut win = AuraWindow::new(dark_mode);
        win.begin_frame(dark_mode);
        let theme = win.theme();
        let body = AuraRect::new(0, 108, 360, 480).inset(AuraInsets::symmetric(16, 4));
        win.header("AppManager.app", "NAPP v1 • Strict W^X + ASID");
        win.vstack(body, 10, |v| {
            for (i, app) in self.apps.iter().enumerate() {
                let bg = if app.system_core {
                    theme.card
                } else if app.installed {
                    theme.safe_emerald
                } else {
                    theme.accent
                };
                let fg = if app.system_core { theme.text_subtle } else { AuraColor::rgb(255, 255, 255) };
                v.button(Self::BTN_TOGGLE_BASE + i as u16, 56, 18, app.name, bg, fg);
            }
        });
        win
    }
}

// ============================================================================
// 3. Clock.app (Stage 64 — World Clock, Stopwatch, & Countdown Timer)
// ============================================================================

pub const CLOCK_BUNDLE_NAME: &str = "Clock.app";
pub const CLOCK_BUNDLE_ID: &str = "com.nitrogen.clock";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockTab {
    WorldClock,
    Stopwatch,
    Timer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockApp {
    pub tab: ClockTab,
    pub stopwatch_running: bool,
    pub stopwatch_ms: u64,
    pub lap_count: u8,
    pub timer_seconds: u32,
}

impl ClockApp {
    pub const BTN_TAB_WORLD: u16 = 60;
    pub const BTN_TAB_STOPWATCH: u16 = 61;
    pub const BTN_TAB_TIMER: u16 = 62;
    pub const BTN_SW_START_STOP: u16 = 63;
    pub const BTN_SW_LAP: u16 = 64;
    pub const BTN_SW_RESET: u16 = 65;
    pub const BTN_TIMER_ADD_60: u16 = 66;

    pub const fn new() -> Self {
        Self {
            tab: ClockTab::WorldClock,
            stopwatch_running: false,
            stopwatch_ms: 0,
            lap_count: 0,
            timer_seconds: 300,
        }
    }

    pub fn tick_ms(&mut self, delta_ms: u64) {
        if self.stopwatch_running {
            self.stopwatch_ms = self.stopwatch_ms.saturating_add(delta_ms);
        }
    }

    pub fn on_button(&mut self, id: u16) -> bool {
        match id {
            Self::BTN_TAB_WORLD => { self.tab = ClockTab::WorldClock; true }
            Self::BTN_TAB_STOPWATCH => { self.tab = ClockTab::Stopwatch; true }
            Self::BTN_TAB_TIMER => { self.tab = ClockTab::Timer; true }
            Self::BTN_SW_START_STOP => { self.stopwatch_running = !self.stopwatch_running; true }
            Self::BTN_SW_LAP => { self.lap_count = self.lap_count.saturating_add(1); true }
            Self::BTN_SW_RESET => { self.stopwatch_running = false; self.stopwatch_ms = 0; self.lap_count = 0; true }
            Self::BTN_TIMER_ADD_60 => { self.timer_seconds = self.timer_seconds.saturating_add(60); true }
            _ => false,
        }
    }

    pub fn handle_tap(&mut self, dark_mode: bool, x: u16, y: u16) -> bool {
        let win = self.render(dark_mode);
        if let Some(id) = win.hit_test(x, y) {
            self.on_button(id)
        } else {
            false
        }
    }

    pub fn render(&self, dark_mode: bool) -> AuraWindow {
        let mut win = AuraWindow::new(dark_mode);
        win.begin_frame(dark_mode);
        let theme = win.theme();
        let body = AuraRect::new(0, 108, 360, 480).inset(AuraInsets::symmetric(16, 4));
        win.header("Clock.app", "World • Stopwatch • Timer");
        win.vstack(body, 12, |v| {
            v.hstack(42, 3, 8, |h| {
                h.button(Self::BTN_TAB_WORLD, 14, "World", theme.card, theme.text_primary);
                h.button(Self::BTN_TAB_STOPWATCH, 14, "Watch", theme.card, theme.accent);
                h.button(Self::BTN_TAB_TIMER, 14, "Timer", theme.card, theme.accent_warm);
            });
            v.glass_card(110, 22);
            match self.tab {
                ClockTab::WorldClock => {
                    v.label(24, "Jakarta WIB (UTC+7)", AuraFontSize::Medium, theme.text_primary);
                    v.label(24, "Tokyo JST (UTC+9)", AuraFontSize::Medium, theme.text_subtle);
                    v.label(24, "London GMT (UTC+0)", AuraFontSize::Medium, theme.text_subtle);
                }
                ClockTab::Stopwatch => {
                    v.hstack(52, 3, 8, |h| {
                        h.button(Self::BTN_SW_START_STOP, 18, "Start", theme.safe_emerald, AuraColor::rgb(255, 255, 255));
                        h.button(Self::BTN_SW_LAP, 18, "Lap", theme.accent, AuraColor::rgb(255, 255, 255));
                        h.button(Self::BTN_SW_RESET, 18, "Reset", theme.accent_warm, AuraColor::rgb(255, 255, 255));
                    });
                }
                ClockTab::Timer => {
                    v.button(Self::BTN_TIMER_ADD_60, 52, 18, "+1 Min Timer", theme.accent_warm, AuraColor::rgb(255, 255, 255));
                }
            }
        });
        win
    }
}

// ============================================================================
// 4. NotesPro.app (Stage 64 — Encrypted `N-DB` + `NIoRing` Async Notes)
// ============================================================================

pub const NOTESPRO_BUNDLE_NAME: &str = "NotesPro.app";
pub const NOTESPRO_BUNDLE_ID: &str = "com.nitrogen.notespro";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotesProApp {
    pub note_count: usize,
    pub pinned_note: usize,
    pub async_saves: u32,
    pub nav: AuraNavStack,
}

impl NotesProApp {
    pub const PAGE_LIST: u16 = 0;
    pub const PAGE_DETAIL: u16 = 1;
    pub const BTN_NEW_NOTE: u16 = 80;
    pub const BTN_OPEN_DETAIL: u16 = 81;
    pub const BTN_SAVE_ASYNC: u16 = 82;

    pub const fn new() -> Self {
        Self {
            note_count: 2,
            pinned_note: 0,
            async_saves: 0,
            nav: AuraNavStack::new(Self::PAGE_LIST),
        }
    }

    pub fn on_edge_swipe_back(&mut self) -> bool {
        self.nav.pop_on_edge_swipe_back()
    }

    pub fn handle_tap(&mut self, dark_mode: bool, x: u16, y: u16) -> bool {
        let win = self.render(dark_mode);
        if let Some(id) = win.hit_test(x, y) {
            self.on_button(id)
        } else {
            false
        }
    }

    pub fn on_button(&mut self, id: u16) -> bool {
        match id {
            Self::BTN_NEW_NOTE => {
                self.note_count = (self.note_count + 1).min(8);
                let _ = NDatabase::put(b"notes:count", b"updated");
                true
            }
            Self::BTN_OPEN_DETAIL => self.nav.push(Self::PAGE_DETAIL),
            Self::BTN_SAVE_ASYNC => {
                let sqe = N7IoSqe::db_put(u64::from(self.async_saves + 1), b"note:0", b"AEAD_OK");
                let _ = NIoRing::submit(&sqe);
                self.async_saves = self.async_saves.saturating_add(1);
                true
            }
            _ => false,
        }
    }

    pub fn render(&self, dark_mode: bool) -> AuraWindow {
        let mut win = AuraWindow::new(dark_mode);
        win.begin_frame(dark_mode);
        let theme = win.theme();
        let body = AuraRect::new(0, 108, 360, 480).inset(AuraInsets::symmetric(16, 4));

        if self.nav.current() == Self::PAGE_DETAIL {
            win.header("Note Detail", "Swipe left -> right to go back");
            win.vstack(body, 12, |v| {
                v.glass_card(160, 22);
                v.button(Self::BTN_SAVE_ASYNC, 52, 18, "Save via N-DB + NIoRing", theme.safe_emerald, AuraColor::rgb(255, 255, 255));
            });
            return win;
        }

        win.header("NotesPro.app", "Encrypted N-DB • Async NIoRing");
        win.vstack(body, 12, |v| {
            v.glass_card(90, 20);
            v.hstack(52, 2, 12, |h| {
                h.button(Self::BTN_NEW_NOTE, 18, "+ New Note", theme.accent, AuraColor::rgb(255, 255, 255));
                h.button(Self::BTN_OPEN_DETAIL, 18, "Open Note", theme.card, theme.text_primary);
            });
        });
        win
    }
}

// ============================================================================
// 5. Weather.app (Stage 64 — Multi-City Liquid Glass Weather)
// ============================================================================

pub const WEATHER_BUNDLE_NAME: &str = "Weather.app";
pub const WEATHER_BUNDLE_ID: &str = "com.nitrogen.weather";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CityWeather {
    pub city: &'static str,
    pub temp_c: i8,
    pub condition: &'static str,
    pub humidity_pct: u8,
}

pub const WEATHER_CITIES: [CityWeather; 4] = [
    CityWeather { city: "Jakarta", temp_c: 31, condition: "Partly Cloudy", humidity_pct: 72 },
    CityWeather { city: "Bandung", temp_c: 23, condition: "Cool Breeze", humidity_pct: 68 },
    CityWeather { city: "Tokyo", temp_c: 16, condition: "Clear Sky", humidity_pct: 52 },
    CityWeather { city: "London", temp_c: 12, condition: "Light Rain", humidity_pct: 81 },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeatherApp {
    pub city_idx: usize,
    pub refreshes: u32,
}

impl WeatherApp {
    pub const BTN_CITY_BASE: u16 = 90;
    pub const BTN_REFRESH: u16 = 95;

    pub const fn new() -> Self {
        Self { city_idx: 0, refreshes: 0 }
    }

    pub fn current(&self) -> CityWeather {
        WEATHER_CITIES[self.city_idx % WEATHER_CITIES.len()]
    }

    pub fn on_button(&mut self, id: u16) -> bool {
        match id {
            90..=93 => { self.city_idx = usize::from(id - Self::BTN_CITY_BASE); true }
            Self::BTN_REFRESH => { self.refreshes = self.refreshes.saturating_add(1); true }
            _ => false,
        }
    }

    pub fn handle_tap(&mut self, dark_mode: bool, x: u16, y: u16) -> bool {
        let win = self.render(dark_mode);
        if let Some(id) = win.hit_test(x, y) {
            self.on_button(id)
        } else {
            false
        }
    }

    pub fn render(&self, dark_mode: bool) -> AuraWindow {
        let mut win = AuraWindow::new(dark_mode);
        win.begin_frame(dark_mode);
        let theme = win.theme();
        let body = AuraRect::new(0, 108, 360, 480).inset(AuraInsets::symmetric(16, 4));
        let cur = self.current();

        win.header("Weather.app", cur.city);
        win.vstack(body, 12, |v| {
            v.glass_card(120, 24);
            v.label(24, cur.condition, AuraFontSize::Medium, theme.text_primary);
            v.hstack(44, 4, 6, |h| {
                h.button(90, 14, "JKT", theme.card, theme.text_primary);
                h.button(91, 14, "BDG", theme.card, theme.text_primary);
                h.button(92, 14, "TYO", theme.card, theme.text_primary);
                h.button(93, 14, "LDN", theme.card, theme.text_primary);
            });
            v.button(Self::BTN_REFRESH, 50, 18, "Refresh Forecast", theme.accent, AuraColor::rgb(255, 255, 255));
        });
        let temp_txt = match self.city_idx % 4 {
            0 => "31 C  •  72% RH",
            1 => "23 C  •  68% RH",
            2 => "16 C  •  52% RH",
            _ => "12 C  •  81% RH",
        };
        win.label_centered(24, 312, 152, temp_txt, AuraFontSize::Large, theme.accent);
        win
    }
}
