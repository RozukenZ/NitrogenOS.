//! Stage-31 Complete Flagship iOS × Android Liquid Glass Settings App (`ActiveApp::Settings`)!
//! Matches the exact user mockup (Top Icon Pill -> Search + Mic Pill -> Login Account Card ->
//! Airplane Mode Switch, Wi-Fi + SSID, Bluetooth, Cellular, Personal Hotspot, Battery + scrollable
//! Notifications, Sounds & Haptics, Display & Brightness, Wallpaper, Home Screen, General,
//! Privacy & Security, Face ID & Passcode, Apps & Background, & Developer/System)!

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_centered, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::assets;
use crate::ui::{AppSessionSnapshot, SystemQuickState};

/*
 Ini dia layar **Settings** lengkap ala HP flagship modern (gabungan kerapian iOS Liquid Glass +
 kelengkapan pengaturan Android & sistem NitrogenOS) yang mengikuti persis layout referensi user:
 1. **Baris Atas (`Icon` Pill)**: Status pill kaca melayang (notif bell, jam, privacy dot, sinyal,
    Wi-Fi, & aset `BatteryIcon` + `BatteryFillIcon` warna dinamis).
 2. **Search Bar Kaca (`y = 44..94 dp`)**:
    - 2 tombol lingkaran kaca di kiri: **Icon Search** (kaca pembesar) + **Icon Mic** (mikrofon).
    - Label `"Search"` (atau teks filter live ketika pencarian aktif via tap / `settings-search <kata>`!).
 3. **Kartu Akun Besar (`y = 100..210 dp`)**:
    - Lingkaran avatar besar **Photo profile Account** di kiri + `"Login Account"` (atau `"RozukenZ"`
      saat sudah login!) di kanan -> tap untuk membuka halaman akun Nitrogen ID & Cloud Sync.
 4. **16 Kategori Pengaturan Lengkap (3 Halaman Scrollable + Sub-Halaman Interaktif!)**:
    - **Halaman 1 (Persis 6 baris di mockup referensi!)**:
      1. `Airplane Mode` (tombol switch ON/OFF interaktif langsung sinkron ke AI Firewall kill-switch!)
      2. `Wi-Fi` (menampilkan `"Nama Wifi"` aktual seperti `"Nitrogen-5G"` / `"Off"`)
      3. `Bluetooth` (`On` / `Off` + daftar perangkat terpasang)
      4. `Cellular` (`5G` / `Off` + Data Roaming & 5G Auto)
      5. `Personal Hotspot` (`Off` / `Active` + SSID `Nitrogen-Hotspot`)
      6. `Battery` (`85%` + Battery Health, Low Power Eco Freeze, & simulasi daya)
    - **Halaman 2 (Pengalaman, Layar, Suara & General)**:
      7. `Notifications`
      8. `Sounds & Haptics` (Ringtone `Nitrogen_Zenith`, `Keyboard1Sounds`, `BootUpSounds`, Silent & Haptics)
      9. `Display & Brightness` (Brightness live, `FHD 1080x1920 @3x`, Liquid Glass Blur, Dark Appearance)
      10. `Wallpaper & Style` (`BubbleGalaxy 24-bit`, Clock `Segoe UI Light`)
      11. `Home Screen & Groups` (Swipeable All Apps + 4 Custom Groups + Quick Dock)
      12. `General` (About Phone, Software Update, Date & Time, Storage NFS v2, Language & Region)
    - **Halaman 3 (Privasi, Keamanan, Aplikasi & Sistem Inti)**:
      13. `Privacy & Security` (AI Security Guard, App Permissions, Quarantine Log, EL1 AEAD-128)
      14. `Face ID & Passcode` (Salted PIN Vault Sector #12, Lock Screen Immediately)
      15. `Apps & Background` (Freeze-on-Switch 0% CPU, BG Quotas, Free Sideload APK Installer)
      16. `Developer & System` (4-Core ARM64 SMP, 16-Worker Fabric v2, FHD VRAM `0x4200_0000`)

 NOTE: Seluruh state & filter pencarian 100% zero-heap (`#![no_std]`) memakai fixed array!
 FUTURE FIX: Hubungkan `Sounds & Haptics` langsung ke driver `VirtIO-Sound` di Stage-32 agar
             preview ringtone `Nitrogen_Zenith.mp3` & bunyi tombol berbunyi live di speaker!
                "Settings lengkap iOS x Android bergaya Liquid Glass FHD!"
                                                    - 23/11/2026: RozukenZ
 */

pub const SETTINGS_ITEM_COUNT: usize = 16;
/*
 KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const SETTINGS_ROWS_PER_PAGE: usize = 6;
 // pub const SETTINGS_TOTAL_PAGES: usize = 3; // 6 + 6 + 4 = 16 items
 // const SUBTLE_TEXT: Color = Color::rgb(176, 192, 220);
 // const HOME_PILL: Color = Color::rgb(226, 232, 240);
 // const ICON_CIRCLE_DARK: Color = Color::rgb(68, 76, 94);
 //
 // KENAPA DIGANTI DI STAGE-33:
 // 1. User meminta background layar Settings memakai warna **abu-abu bersih** (`SETTINGS_BG_GRAY`)
 //    seperti desain mockup (bukan blur gelap wallpaper) sehingga jauh lebih kontras, ringan
 //    (0 ms blur!), dan nyaman dibaca di FHD 1080x1920!
 // 2. Sistem pagination `< Prev` / `Next >` diganti menjadi **Smooth Vertical Scrolling** kontinu
 //    (`scroll_y: i32`) dengan clipping header/footer presisi + scrollbar iOS di sisi kanan!
 */
pub const SETTINGS_ROW_HEIGHT_DP: usize = 56;
pub const SETTINGS_ROW_PITCH_DP: usize = 62;
pub const SETTINGS_LIST_START_Y_DP: usize = 220;
pub const SETTINGS_VIEWPORT_TOP_DP: usize = 42;
pub const SETTINGS_VIEWPORT_BOTTOM_DP: usize = 622;

/// Stage-33 Neutral Gray Settings Palette (Light Mode — default!).
pub const SETTINGS_BG_GRAY: Color = Color::rgb(206, 211, 218);
pub const SETTINGS_CARD_GRAY: Color = Color::rgb(228, 233, 240);
pub const SETTINGS_CARD_BORDER: Color = Color::rgb(184, 191, 202);
pub const SETTINGS_STATUS_PILL_GRAY: Color = Color::rgb(190, 197, 208);
pub const SETTINGS_TEXT_DARK: Color = Color::rgb(22, 26, 36);
pub const SETTINGS_TEXT_SUBTLE: Color = Color::rgb(82, 92, 110);
pub const SETTINGS_ACCENT_BLUE: Color = Color::rgb(14, 116, 218);
const HOME_PILL_GRAY: Color = Color::rgb(88, 96, 110);
const ICON_CIRCLE_DARK: Color = Color::rgb(96, 102, 112);

/// Stage-46 System-Wide Dark Mode Palette for Settings!
pub const SETTINGS_BG_DARK: Color = Color::rgb(16, 18, 24);
pub const SETTINGS_CARD_DARK: Color = Color::rgb(30, 34, 44);
pub const SETTINGS_CARD_BORDER_DARK: Color = Color::rgb(52, 58, 74);
pub const SETTINGS_STATUS_PILL_DARK: Color = Color::rgb(26, 30, 40);
pub const SETTINGS_TEXT_LIGHT: Color = Color::rgb(242, 245, 252);
pub const SETTINGS_TEXT_SUBTLE_DARK: Color = Color::rgb(154, 164, 184);

#[derive(Clone, Copy)]
struct SettingsTheme {
    dark: bool,
    bg: Color,
    card: Color,
    border: Color,
    status_pill: Color,
    text: Color,
    subtle: Color,
    accent: Color,
    home_pill: Color,
    icon_circle: Color,
}

impl SettingsTheme {
    fn for_dark(dark: bool) -> Self {
        let global_pack = crate::ui::theme_engine::current_theme();
        let is_default_pack = global_pack.name_str() == "Nitrogen Default";
        let live_accent = if is_default_pack {
            if dark { Color::NITROGEN_ACCENT } else { SETTINGS_ACCENT_BLUE }
        } else {
            global_pack.accent_color()
        };
        if dark {
            Self {
                dark: true,
                bg: SETTINGS_BG_DARK,
                card: SETTINGS_CARD_DARK,
                border: SETTINGS_CARD_BORDER_DARK,
                status_pill: SETTINGS_STATUS_PILL_DARK,
                text: SETTINGS_TEXT_LIGHT,
                subtle: SETTINGS_TEXT_SUBTLE_DARK,
                accent: live_accent,
                home_pill: Color::rgb(214, 222, 236),
                icon_circle: Color::rgb(56, 62, 78),
            }
        } else {
            Self {
                dark: false,
                bg: SETTINGS_BG_GRAY,
                card: SETTINGS_CARD_GRAY,
                border: SETTINGS_CARD_BORDER,
                status_pill: SETTINGS_STATUS_PILL_GRAY,
                text: SETTINGS_TEXT_DARK,
                subtle: SETTINGS_TEXT_SUBTLE,
                accent: live_accent,
                home_pill: HOME_PILL_GRAY,
                icon_circle: ICON_CIRCLE_DARK,
            }
        }
    }
}

/// All 16 complete modern smartphone settings categories + Account sub-page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SettingsCategory {
    AirplaneMode = 0,
    Wifi = 1,
    Bluetooth = 2,
    Cellular = 3,
    PersonalHotspot = 4,
    Battery = 5,
    Notifications = 6,
    SoundsAndHaptics = 7,
    DisplayAndBrightness = 8,
    WallpaperAndStyle = 9,
    HomeScreenAndGroups = 10,
    General = 11,
    PrivacyAndSecurity = 12,
    FaceIdAndPasscode = 13,
    AppsAndBackground = 14,
    DeveloperAndSystem = 15,
}

impl SettingsCategory {
    pub const ALL: [Self; SETTINGS_ITEM_COUNT] = [
        Self::AirplaneMode,
        Self::Wifi,
        Self::Bluetooth,
        Self::Cellular,
        Self::PersonalHotspot,
        Self::Battery,
        Self::Notifications,
        Self::SoundsAndHaptics,
        Self::DisplayAndBrightness,
        Self::WallpaperAndStyle,
        Self::HomeScreenAndGroups,
        Self::General,
        Self::PrivacyAndSecurity,
        Self::FaceIdAndPasscode,
        Self::AppsAndBackground,
        Self::DeveloperAndSystem,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::AirplaneMode => "Airplane Mode",
            Self::Wifi => "Wi-Fi",
            Self::Bluetooth => "Bluetooth",
            Self::Cellular => "Cellular",
            Self::PersonalHotspot => "Personal Hotspot",
            Self::Battery => "Battery",
            Self::Notifications => "Notifications",
            Self::SoundsAndHaptics => "Sounds & Haptics",
            Self::DisplayAndBrightness => "Display & Brightness",
            Self::WallpaperAndStyle => "Wallpaper & Style",
            Self::HomeScreenAndGroups => "Home Screen",
            Self::General => "General",
            Self::PrivacyAndSecurity => "Privacy & Security",
            Self::FaceIdAndPasscode => "Face ID & Passcode",
            Self::AppsAndBackground => "Apps & Background",
            Self::DeveloperAndSystem => "Developer & System",
        }
    }

    pub const fn badge_color(self) -> Color {
        match self {
            Self::AirplaneMode => Color::rgb(249, 115, 22),       // iOS Orange
            Self::Wifi => Color::rgb(14, 165, 233),               // Sky Blue
            Self::Bluetooth => Color::rgb(37, 99, 235),           // Royal Blue
            Self::Cellular => Color::rgb(16, 185, 129),           // Emerald Green
            Self::PersonalHotspot => Color::rgb(34, 197, 94),     // Vibrant Green
            Self::Battery => Color::rgb(22, 163, 74),             // Battery Green
            Self::Notifications => Color::rgb(239, 68, 68),       // Notification Red
            Self::SoundsAndHaptics => Color::rgb(236, 72, 153),   // Rose Pink
            Self::DisplayAndBrightness => Color::rgb(59, 130, 246), // Display Blue
            Self::WallpaperAndStyle => Color::rgb(6, 182, 212),   // Cyan Teal
            Self::HomeScreenAndGroups => Color::rgb(99, 102, 241), // Indigo
            Self::General => Color::rgb(100, 116, 139),           // Titanium Slate
            Self::PrivacyAndSecurity => Color::rgb(16, 185, 129), // AI Guard Emerald
            Self::FaceIdAndPasscode => Color::rgb(139, 92, 246),  // Security Violet
            Self::AppsAndBackground => Color::rgb(245, 158, 11),  // Amber
            Self::DeveloperAndSystem => Color::rgb(71, 85, 105),  // Steel Dark
        }
    }
}

/// Active view inside `ActiveApp::Settings` (root list, Account login page, or any of the 16 sub-pages!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSubPage {
    Root,
    Account,
    Category(SettingsCategory),
}

/// Zero-heap persistent-in-session state for all 16 Settings categories, Search & Login Account!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsAppState {
    pub page: SettingsSubPage,
    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // /// Current root page (`0`, `1`, or `2` covering all 16 items!).
     // pub scroll_page: u8,
     // KENAPA DIGANTI DI STAGE-33:
     // Diganti menjadi offset vertikal kontinu `scroll_y: i32` (dalam satuan logical dp)
     // sehingga layar Settings bisa di-scroll mulus naik-turun mengikuti jari/kursor!
     */
    /// Stage-33 Continuous vertical scroll offset in logical `dp` (`0..=max_scroll_y()`).
    pub scroll_y: i32,
    /// Stage-34: `true` when the user tapped the Search bar and is actively typing (Touch QWERTY + Keyboard)!
    pub search_focused: bool,
    /// Voice search mic indicator active.
    pub mic_listening: bool,
    /// Optional ASCII search filter query (`settings-search <kata>` or tap Search).
    pub search_query: [u8; 16],
    pub search_len: usize,
    /// Login Account state (`false` -> `"Login Account"`, `true` -> `"RozukenZ"`).
    pub account_signed_in: bool,
    pub cloud_sync_on: bool,
    pub vault_backup_on: bool,
    /// Connectivity toggles beyond `SystemQuickState`.
    pub airplane_mode: bool,
    pub wifi_network_idx: u8, // 0="Nitrogen-5G", 1="Home-Fiber", 2="Cafe-Guest"
    pub bluetooth_on: bool,
    pub hotspot_on: bool,
    pub data_roaming_on: bool,
    /// Experience / Display / Sound / General toggles.
    pub notif_allow_on: bool,
    pub notif_lock_preview_on: bool,
    pub silent_mode_on: bool,
    pub haptics_on: bool,
    pub dark_mode_on: bool,
    pub liquid_glass_blur_on: bool,
    pub home_badges_on: bool,
    pub auto_lock_on: bool,
    pub developer_mode_on: bool,
}

impl SettingsAppState {
    pub const fn default_state() -> Self {
        Self {
            page: SettingsSubPage::Root,
            // KODE LAMA STAGE-31: scroll_page: 0,
            scroll_y: 0,
            search_focused: false,
            mic_listening: false,
            search_query: [0u8; 16],
            search_len: 0,
            account_signed_in: false,
            cloud_sync_on: true,
            vault_backup_on: true,
            airplane_mode: false,
            wifi_network_idx: 0,
            bluetooth_on: true,
            hotspot_on: false,
            data_roaming_on: false,
            notif_allow_on: true,
            notif_lock_preview_on: true,
            silent_mode_on: false,
            haptics_on: true,
            // KODE LAMA STAGE-31..45: dark_mode_on: true, (sekarang sinkron ke SystemQuickState::dark_mode default Light Mode!)
            dark_mode_on: false,
            liquid_glass_blur_on: true,
            home_badges_on: true,
            auto_lock_on: true,
            developer_mode_on: true,
        }
    }

    pub const fn wifi_ssid(&self) -> &'static str {
        match self.wifi_network_idx % 3 {
            0 => "Nitrogen-5G",
            1 => "Home-Fiber",
            _ => "Cafe-Guest",
        }
    }

    pub fn search_str(&self) -> &str {
        core::str::from_utf8(&self.search_query[..self.search_len.min(16)]).unwrap_or("")
    }

    pub fn set_search_query(&mut self, query: &str) {
        self.search_query = [0u8; 16];
        let trimmed = query.trim().as_bytes();
        let len = trimmed.len().min(16);
        self.search_query[..len].copy_from_slice(&trimmed[..len]);
        self.search_len = len;
        // KODE LAMA STAGE-31: self.scroll_page = 0;
        self.scroll_y = 0;
        self.page = SettingsSubPage::Root;
    }

    pub fn clear_search(&mut self) {
        self.search_query = [0u8; 16];
        self.search_len = 0;
        self.mic_listening = false;
        self.scroll_y = 0;
    }

    /// Stage-34: Appends one user-typed ASCII character directly into the Settings Search box!
    pub fn push_search_char(&mut self, byte: u8) {
        if (0x20..=0x7E).contains(&byte) && self.search_len < 16 {
            self.search_query[self.search_len] = byte;
            self.search_len += 1;
            self.scroll_y = 0;
            self.page = SettingsSubPage::Root;
        }
    }

    /// Stage-34: Deletes the last typed character from the Settings Search box (Backspace).
    pub fn pop_search_char(&mut self) {
        if self.search_len > 0 {
            self.search_len -= 1;
            self.search_query[self.search_len] = 0;
            self.scroll_y = 0;
        }
    }

    /// Collects matching categories (all 16 if search is empty, or case-insensitive substring match!).
    pub fn filtered_categories(&self) -> ([Option<SettingsCategory>; SETTINGS_ITEM_COUNT], usize) {
        let mut out = [None; SETTINGS_ITEM_COUNT];
        let mut count = 0usize;
        let q = self.search_str();
        for &cat in &SettingsCategory::ALL {
            if q.is_empty() || contains_ascii_icase(cat.title(), q) {
                out[count] = Some(cat);
                count += 1;
            }
        }
        (out, count)
    }

    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // /// Returns up to 6 categories visible on the current `scroll_page`.
     // pub fn visible_page_categories(&self) -> ([Option<SettingsCategory>; SETTINGS_ROWS_PER_PAGE], usize, usize) {
     //     let (all, total) = self.filtered_categories();
     //     let total_pages = total.div_ceil(SETTINGS_ROWS_PER_PAGE).max(1);
     //     let pg = (self.scroll_page as usize).min(total_pages - 1);
     //     let start = pg * SETTINGS_ROWS_PER_PAGE;
     //     let mut slice = [None; SETTINGS_ROWS_PER_PAGE];
     //     let mut n = 0usize;
     //     while n < SETTINGS_ROWS_PER_PAGE && start + n < total {
     //         slice[n] = all[start + n];
     //         n += 1;
     //     }
     //     (slice, pg, total_pages)
     // }
     // KENAPA DIGANTI DI STAGE-33:
     // Dengan smooth scrolling, seluruh 16 kategori berada dalam satu daftar vertikal kontinu
     // sehingga batas scroll dihitung langsung dari tinggi total konten dikurangi viewport (`622 dp`)!
     */

    /// Stage-33: Maximum continuous vertical scroll distance (`dp`) for the currently filtered list.
    pub fn max_scroll_y(&self) -> i32 {
        let (_, count) = self.filtered_categories();
        let total_content_h = SETTINGS_LIST_START_Y_DP + count * SETTINGS_ROW_PITCH_DP + 18;
        (total_content_h as i32 - SETTINGS_VIEWPORT_BOTTOM_DP as i32).max(0)
    }

    /// Stage-33: Clamps and sets the vertical scroll offset (`0..=max_scroll_y()`).
    pub fn set_scroll_y(&mut self, y: i32) {
        self.scroll_y = y.clamp(0, self.max_scroll_y());
    }

    /// Stage-33: Scrolls the Settings list smoothly by `dy` logical dp (positive = scroll down).
    pub fn scroll_by(&mut self, dy: i32) {
        let next = self.scroll_y.saturating_add(dy);
        self.set_scroll_y(next);
    }
}

fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=(hb.len() - nb.len()) {
        let mut ok = true;
        for j in 0..nb.len() {
            if hb[i + j].to_ascii_lowercase() != nb[j].to_ascii_lowercase() {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

/// Interactive touch actions emitted inside `ActiveApp::Settings` (360x640 logical dp hitboxes!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsAction {
    BackToRoot,
    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // ToggleSearchCycle,
     // KENAPA DIGANTI DI STAGE-34:
     // User meminta Search pada Settings agar bisa **diketik sendiri** oleh pengguna (bukan
     // di-klik lalu langsung muncul teks hardcode "Display"/"Security"!).
     // Kini mengetuk Search membuka mode ketik (`FocusSearch`) lengkap dengan Touch QWERTY
     // Keyboard di layar + input langsung dari keyboard fisik/serial!
     */
    FocusSearch,
    DismissKeyboard,
    TypeSearchChar(u8),
    BackspaceSearch,
    ClearSearch,
    ToggleMic,
    OpenAccount,
    ToggleAirplaneInline,
    OpenCategory(SettingsCategory),
    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // PrevPage,
     // NextPage,
     // KENAPA DIGANTI DI STAGE-33:
     // Settings kini memakai Smooth Vertical Scrolling kontinu (`ScrollBy(i32)` & live drag),
     // bukan lagi loncat-loncat halaman `< Prev` / `Next >`!
     */
    ScrollBy(i32),
    /// Interactive action on row `0..=4` inside the currently open Settings sub-page!
    SubPageRow(u8),
}

const KB_ROW1: &[u8] = b"qwertyuiop";
const KB_ROW2: &[u8] = b"asdfghjkl";
const KB_ROW3: &[u8] = b"zxcvbnm";

/// Hit-tests the Stage-34 on-screen iOS Touch QWERTY Keyboard (`y = 428..620 dp`).
fn hit_test_settings_keyboard(x: usize, y: usize) -> Option<SettingsAction> {
    if !(428..620).contains(&y) {
        return None;
    }
    // Row 1: q..p (`y = 438..476`, 10 keys, each 34 dp wide starting at x = 10)
    if (438..=476).contains(&y) && (10..350).contains(&x) {
        let idx = ((x - 10) / 34).min(KB_ROW1.len() - 1);
        return Some(SettingsAction::TypeSearchChar(KB_ROW1[idx]));
    }
    // Row 2: a..l (`y = 482..520`, 9 keys, each 34 dp wide starting at x = 27)
    if (482..=520).contains(&y) && (27..333).contains(&x) {
        let idx = ((x - 27) / 34).min(KB_ROW2.len() - 1);
        return Some(SettingsAction::TypeSearchChar(KB_ROW2[idx]));
    }
    // Row 3: z..m (`x = 27..265`) + Backspace (`x = 272..348`)
    if (526..=564).contains(&y) {
        if (27..265).contains(&x) {
            let idx = ((x - 27) / 34).min(KB_ROW3.len() - 1);
            return Some(SettingsAction::TypeSearchChar(KB_ROW3[idx]));
        }
        if (270..=350).contains(&x) {
            return Some(SettingsAction::BackspaceSearch);
        }
    }
    // Row 4: [ Clear ] (`10..96`), [ Space ] (`102..258`), [ Done ] (`264..350`)
    if (570..=610).contains(&y) {
        if (10..=96).contains(&x) {
            return Some(SettingsAction::ClearSearch);
        }
        if (102..=258).contains(&x) {
            return Some(SettingsAction::TypeSearchChar(b' '));
        }
        if (264..=350).contains(&x) {
            return Some(SettingsAction::DismissKeyboard);
        }
    }
    None
}

/// Hit-tests `ActiveApp::Settings` in logical `360x640` dp coordinates (works identically at FHD 3x!).
pub fn hit_test_settings(state: &SettingsAppState, x: u16, y: u16) -> Option<SettingsAction> {
    let x = usize::from(x);
    let y = usize::from(y);

    match state.page {
        SettingsSubPage::Root => {
            // Stage-34: When on-screen Touch QWERTY Keyboard is open, check keyboard keys first!
            if state.search_focused && y >= 428 && y < SETTINGS_VIEWPORT_BOTTOM_DP {
                return hit_test_settings_keyboard(x, y);
            }
            // Pinned top status pill (`0..=42`) & bottom Home indicator (`622..`) do not trigger list items
            if y <= SETTINGS_VIEWPORT_TOP_DP || y >= SETTINGS_VIEWPORT_BOTTOM_DP {
                return None;
            }
            // Stage-33 Continuous Scroll Coordinate Mapping: `content_y = screen_y + scroll_y`!
            let content_y = (y as i32) + state.scroll_y;

            // 1. Search Pill (`x: 12..348, content_y: 44..94`)
            if (44..=94).contains(&content_y) && (12..=348).contains(&x) {
                if (60..=104).contains(&x) {
                    return Some(SettingsAction::ToggleMic);
                }
                if (!state.search_str().is_empty() || state.search_focused) && x >= 306 {
                    return Some(SettingsAction::ClearSearch);
                }
                return Some(SettingsAction::FocusSearch);
            }
            // 2. Profile / Login Account Card (`x: 12..348, content_y: 100..210`)
            if (100..=210).contains(&content_y) && (12..=348).contains(&x) {
                return Some(SettingsAction::OpenAccount);
            }
            /*
             KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // // 3. Bottom Page Navigation Bar (`y: 590..616`)
             // if (590..=616).contains(&y) {
             //     if x < 175 { return Some(SettingsAction::PrevPage); }
             //     else if x > 185 { return Some(SettingsAction::NextPage); }
             //     return None;
             // }
             // // 4. 6 Visible Settings Rows (`y0 = 220`, pitch = `61 dp`, height = `55 dp`)
             // if (220..586).contains(&y) && (12..=348).contains(&x) {
             //     let row_idx = (y - 220) / 61;
             //     ...
             // }
             // KENAPA DIGANTI DI STAGE-33:
             // Seluruh 16 baris kini bisa diakses terus-menerus cukup dengan menggeser (`scroll_y`)
             // tanpa tombol Next Page / Prev Page!
             */
            // 3. All Continuous Scrollable Settings Rows (`content_y >= 220`, pitch `62 dp`, height `56 dp`)
            if content_y >= SETTINGS_LIST_START_Y_DP as i32 && (12..=348).contains(&x) {
                let rel = (content_y - SETTINGS_LIST_START_Y_DP as i32) as usize;
                let row_idx = rel / SETTINGS_ROW_PITCH_DP;
                let in_row_y = rel % SETTINGS_ROW_PITCH_DP;
                let (all, count) = state.filtered_categories();
                if row_idx < count && in_row_y <= SETTINGS_ROW_HEIGHT_DP {
                    if let Some(cat) = all[row_idx] {
                        // Tapping the right switch pill on Airplane Mode toggles it directly inline!
                        if cat == SettingsCategory::AirplaneMode && x >= 264 {
                            return Some(SettingsAction::ToggleAirplaneInline);
                        }
                        return Some(SettingsAction::OpenCategory(cat));
                    }
                }
            }
            None
        }
        SettingsSubPage::Account | SettingsSubPage::Category(_) => {
            // Top-left `< Settings` Back Pill (`x: 12..136, y: 46..84`)
            if (46..=84).contains(&y) && (12..=136).contains(&x) {
                return Some(SettingsAction::BackToRoot);
            }
            // 5 Interactive Sub-Page Gray Pill Rows (`y0 = 112`, pitch = `82 dp`, height = `72 dp`)
            if (112..524).contains(&y) && (14..=346).contains(&x) {
                let idx = (y - 112) / 82;
                let in_y = (y - 112) % 82;
                if idx < 5 && in_y <= 72 {
                    return Some(SettingsAction::SubPageRow(idx as u8));
                }
            }
            None
        }
    }
}

/// Renders the complete Stage-33 FHD 3x Neutral-Gray Smooth-Scroll Settings App!
#[allow(clippy::too_many_arguments)]
pub fn render_settings_screen(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
    snap: &AppSessionSnapshot,
    state: &SettingsAppState,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;

    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // // 1. O(1) Pre-Blurred Liquid Glass Wallpaper Backdrop + subtle dark frost veil so white glass pops!
     // if canvas.has_blur_backdrop() {
     //     canvas.copy_full_blur_backdrop();
     // } else {
     //     if !assets::draw_wallpaper_if_present(canvas) {
     //         canvas.clear(Color::rgb(12, 18, 34));
     //     }
     //     canvas.blur_rect_in_place(0, 0, w, h, 2);
     // }
     // canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(8, 13, 28), 86);
     //
     // KENAPA DIGANTI DI STAGE-33:
     // User meminta background Settings berwarna **abu-abu** (`SETTINGS_BG_GRAY = rgb(206, 211, 218)`)
     // persis desain mockup + 10x lebih cepat karena cukup satu `canvas.clear(...)` tanpa alpha scrim!
     */
    // 1. Adaptive Light (`SETTINGS_BG_GRAY`) / Dark (`SETTINGS_BG_DARK`) Backdrop!
    let theme = SettingsTheme::for_dark(quick.dark_mode || state.dark_mode_on);
    canvas.clear(theme.bg);

    if lw >= 240 && lh >= 580 {
        match state.page {
            SettingsSubPage::Root => render_settings_root(canvas, quick, snap, state, &theme),
            SettingsSubPage::Account => render_account_subpage(canvas, state, &theme),
            SettingsSubPage::Category(cat) => render_category_subpage(canvas, cat, quick, snap, state, &theme),
        }
    }

    // 2. Pinned Top Header Mask + `Icon` Status Pill (drawn AFTER scrolled content so rows glide
    //    smoothly underneath the top status pill without ever overlapping!)
    canvas.fill_rect(0, 0, w, SETTINGS_VIEWPORT_TOP_DP * s, theme.bg);
    draw_settings_status_pill(canvas, clock_str, guard_active, quick, snap.notif_count > 0, &theme);

    // 3. Pinned Bottom Footer Mask + Stage-34 On-Screen Touch QWERTY Keyboard (if Search focused!)
    if state.page == SettingsSubPage::Root && state.search_focused && lw >= 340 && lh >= 620 {
        draw_settings_touch_keyboard(canvas, &theme);
    }
    let bottom_mask_y = SETTINGS_VIEWPORT_BOTTOM_DP * s;
    if bottom_mask_y < h {
        canvas.fill_rect(0, bottom_mask_y, w, h - bottom_mask_y, theme.bg);
    }
    let bar_w = 132 * s;
    let bar_x = (w - bar_w) / 2;
    canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, theme.home_pill, 225);
}

/// Stage-34/46: Clean iOS-style on-screen Touch QWERTY Keyboard adaptive to Light & Dark Mode!
fn draw_settings_touch_keyboard(canvas: &mut FramebufferCanvas<'_>, theme: &SettingsTheme) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let kb_bg = if theme.dark { Color::rgb(24, 27, 36) } else { Color::rgb(186, 193, 204) };
    let kb_top = if theme.dark { Color::rgb(46, 52, 66) } else { Color::rgb(164, 172, 184) };
    let key_sh = if theme.dark { Color::rgb(10, 12, 18) } else { Color::rgb(142, 150, 164) };
    canvas.fill_rounded_rect(0, 428 * s, lw * s, 196 * s, 16 * s, kb_bg);
    canvas.fill_rect(0, 428 * s, lw * s, 2 * s, kb_top);

    let draw_key = |canvas: &mut FramebufferCanvas<'_>, x: usize, y: usize, kw: usize, kh: usize, bg: Color, fg: Color, lbl: &str| {
        canvas.fill_rounded_rect(x * s, (y + 1) * s, kw * s, kh * s, 7 * s, key_sh);
        canvas.fill_rounded_rect(x * s, y * s, kw * s, kh * s, 7 * s, bg);
        draw_ui_text_centered(canvas, x, kw, y + 11, lbl, UiFontSize::Small, fg, 255, false);
    };

    let key_bg = if theme.dark { Color::rgb(52, 57, 72) } else { Color::rgb(245, 247, 250) };
    let fn_bg = if theme.dark { Color::rgb(36, 40, 52) } else { Color::rgb(166, 174, 188) };
    let key_fg = theme.text;
    let mut ch_buf = [0u8; 1];

    // Row 1: Q..P
    for (i, &b) in KB_ROW1.iter().enumerate() {
        ch_buf[0] = b.to_ascii_uppercase();
        let lbl = core::str::from_utf8(&ch_buf).unwrap_or("A");
        draw_key(canvas, 10 + i * 34, 438, 30, 38, key_bg, key_fg, lbl);
    }
    // Row 2: A..L
    for (i, &b) in KB_ROW2.iter().enumerate() {
        ch_buf[0] = b.to_ascii_uppercase();
        let lbl = core::str::from_utf8(&ch_buf).unwrap_or("A");
        draw_key(canvas, 27 + i * 34, 482, 30, 38, key_bg, key_fg, lbl);
    }
    // Row 3: Z..M + Backspace `<-`
    for (i, &b) in KB_ROW3.iter().enumerate() {
        ch_buf[0] = b.to_ascii_uppercase();
        let lbl = core::str::from_utf8(&ch_buf).unwrap_or("Z");
        draw_key(canvas, 27 + i * 34, 526, 30, 38, key_bg, key_fg, lbl);
    }
    draw_key(canvas, 270, 526, 78, 38, fn_bg, key_fg, "Del");

    // Row 4: [ Clear ] [ Space ] [ Done ]
    draw_key(canvas, 10, 570, 86, 38, fn_bg, key_fg, "Clear");
    draw_key(canvas, 102, 570, 156, 38, key_bg, key_fg, "space");
    draw_key(canvas, 264, 570, 86, 38, theme.accent, Color::TEXT_PRIMARY, "Done");
}

/// Draws a clean elevated Settings card (Light Gray or Dark Slate) clipped cleanly when partially scrolled past top!
fn draw_gray_card_scrolled(
    canvas: &mut FramebufferCanvas<'_>,
    dp_x: usize,
    dp_y: i32,
    dp_w: usize,
    dp_h: usize,
    dp_r: usize,
    theme: &SettingsTheme,
) {
    let s = canvas.dpi_scale();
    let bot_dp = dp_y + dp_h as i32;
    if bot_dp <= 0 || dp_y >= SETTINGS_VIEWPORT_BOTTOM_DP as i32 + 12 {
        return;
    }
    if dp_y >= 0 {
        let uy = dp_y as usize;
        // Subtle 1dp outer rim + crisp pill body
        canvas.fill_rounded_rect(
            dp_x.saturating_sub(1) * s,
            uy.saturating_sub(1) * s,
            (dp_w + 2) * s,
            (dp_h + 2) * s,
            (dp_r + 1) * s,
            theme.border,
        );
        canvas.fill_rounded_rect(dp_x * s, uy * s, dp_w * s, dp_h * s, dp_r * s, theme.card);
    } else {
        // Partially scrolled past y = 0: draw visible bottom segment (top 0..42 will be masked!)
        let vis_h = bot_dp as usize;
        canvas.fill_rounded_rect(
            dp_x.saturating_sub(1) * s,
            0,
            (dp_w + 2) * s,
            (vis_h + 1) * s,
            (dp_r + 1).min(vis_h / 2) * s,
            theme.border,
        );
        canvas.fill_rounded_rect(
            dp_x * s,
            0,
            dp_w * s,
            vis_h * s,
            dp_r.min(vis_h / 2) * s,
            theme.card,
        );
    }
}

fn render_settings_root(
    canvas: &mut FramebufferCanvas<'_>,
    quick: &SystemQuickState,
    snap: &AppSessionSnapshot,
    state: &SettingsAppState,
    theme: &SettingsTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let card_w = lw.saturating_sub(24);
    let scroll = state.scroll_y;

    // 1. Search Pill (`content_y = 44..94 dp`) — exact mockup: [Icon Search] [Icon Mic]  Search
    let search_y = 44 - scroll;
    if search_y + 50 > SETTINGS_VIEWPORT_TOP_DP as i32 && search_y < SETTINGS_VIEWPORT_BOTTOM_DP as i32 {
        draw_gray_card_scrolled(canvas, 12, search_y, card_w, 50, 24, theme);
        if search_y >= 10 {
            let uy = search_y as usize;
            // Left Circular Icon Search (`x = 20 dp, y = uy + 6 dp, dia = 38 dp`)
            canvas.fill_rounded_rect(20 * s, (uy + 6) * s, 38 * s, 38 * s, 19 * s, theme.icon_circle);
            draw_search_magnifier_glyph(canvas, 39 * s, (uy + 25) * s, s);

            // Second Circular Icon Mic (`x = 64 dp, y = uy + 6 dp, dia = 38 dp`)
            let mic_bg = if state.mic_listening { theme.accent } else { theme.icon_circle };
            canvas.fill_rounded_rect(64 * s, (uy + 6) * s, 38 * s, 38 * s, 19 * s, mic_bg);
            draw_mic_glyph(canvas, 83 * s, (uy + 25) * s, s);

            // Search label or active user-typed query with blinking-style cursor `|`!
            let mut qbuf = [0u8; 24];
            let search_txt = if state.mic_listening {
                "Listening..."
            } else if state.search_focused {
                let mut n = 0usize;
                for &b in state.search_str().as_bytes() {
                    if n < 18 {
                        qbuf[n] = b;
                        n += 1;
                    }
                }
                if n < qbuf.len() {
                    qbuf[n] = b'|';
                    n += 1;
                }
                core::str::from_utf8(&qbuf[..n]).unwrap_or("|")
            } else if !state.search_str().is_empty() {
                state.search_str()
            } else {
                "Search"
            };
            let search_col = if !state.search_str().is_empty() || state.mic_listening || state.search_focused {
                theme.accent
            } else {
                theme.text
            };
            if state.search_focused {
                // Crisp blue focus outline on the Search Pill!
                canvas.stroke_rounded_rect_glass(12 * s, uy * s, card_w * s, 50 * s, 24 * s, 95, 190);
            }
            draw_ui_text_centered(
                canvas,
                110,
                lw - 154,
                uy + 16,
                search_txt,
                UiFontSize::Medium,
                search_col,
                255,
                false,
            );
            // Clear `x` chip inside Search bar when text is present or typing!
            if !state.search_str().is_empty() || state.search_focused {
                canvas.fill_rounded_rect((lw - 46) * s, (uy + 13) * s, 24 * s, 24 * s, 12 * s, Color::rgb(150, 158, 172));
                draw_ui_text_centered(canvas, lw - 46, 24, uy + 18, "x", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
            }
        }
    }

    // 2. Large Profile / Login Account Card (`content_y = 100..210 dp`, `h = 110 dp`)
    let acct_y = 100 - scroll;
    if acct_y + 110 > SETTINGS_VIEWPORT_TOP_DP as i32 && acct_y < SETTINGS_VIEWPORT_BOTTOM_DP as i32 {
        draw_gray_card_scrolled(canvas, 12, acct_y, card_w, 110, 26, theme);

        // Avatar circle (`y = acct_y + 11`, dia `88 dp`)
        let av_y = acct_y + 11;
        if av_y >= 0 {
            let uav = av_y as usize;
            let avatar_bg = if state.account_signed_in {
                Color::rgb(37, 99, 235)
            } else {
                theme.icon_circle
            };
            canvas.fill_rounded_rect(20 * s, uav * s, 88 * s, 88 * s, 44 * s, avatar_bg);
            draw_profile_avatar_glyph(canvas, 64 * s, (uav + 44) * s, s, state.account_signed_in);
        }

        let title_y = acct_y + if state.account_signed_in { 34 } else { 42 };
        let sub_y = acct_y + if state.account_signed_in { 62 } else { 70 };
        if state.account_signed_in {
            if title_y >= 16 {
                draw_ui_text(canvas, 122, title_y as usize, "RozukenZ", UiFontSize::Medium, theme.text, 255, false);
            }
            if sub_y >= 16 {
                draw_ui_text(
                    canvas,
                    122,
                    sub_y as usize,
                    "Nitrogen ID | Cloud Sync",
                    UiFontSize::Small,
                    theme.accent,
                    245,
                    false,
                );
            }
        } else {
            if title_y >= 16 {
                draw_ui_text(canvas, 122, title_y as usize, "Login Account", UiFontSize::Medium, theme.text, 255, false);
            }
            if sub_y >= 16 {
                draw_ui_text(
                    canvas,
                    122,
                    sub_y as usize,
                    "Nitrogen ID, Sync & Backup",
                    UiFontSize::Small,
                    theme.subtle,
                    235,
                    false,
                );
            }
        }
    }

    // 3. Stage-33 Continuous Scrollable List of ALL 16 Settings Categories (NO Next Page!)
    let (all_cats, total_cats) = state.filtered_categories();
    for (idx, maybe_cat) in all_cats.iter().take(total_cats).enumerate() {
        let Some(cat) = maybe_cat else {
            continue;
        };
        let ry_i32 = (SETTINGS_LIST_START_Y_DP + idx * SETTINGS_ROW_PITCH_DP) as i32 - scroll;
        if ry_i32 + (SETTINGS_ROW_HEIGHT_DP as i32) <= SETTINGS_VIEWPORT_TOP_DP as i32
            || ry_i32 >= SETTINGS_VIEWPORT_BOTTOM_DP as i32
        {
            continue;
        }
        draw_gray_card_scrolled(canvas, 12, ry_i32, card_w, SETTINGS_ROW_HEIGHT_DP, 22, theme);

        if ry_i32 >= 8 {
            let ry = ry_i32 as usize;
            // Left circular Icon Setting badge (`x = 20 dp, y = ry + 8 dp, dia = 40 dp`)
            let badge_col = cat.badge_color();
            canvas.fill_rounded_rect(20 * s, (ry + 8) * s, 40 * s, 40 * s, 20 * s, badge_col);
            draw_category_icon_glyph(canvas, *cat, 40 * s, (ry + 28) * s, s);

            // Category title (crisp dark charcoal on Light Mode, crisp white on Dark Mode!)
            draw_ui_text(
                canvas,
                72,
                ry + 20,
                cat.title(),
                UiFontSize::Medium,
                theme.text,
                255,
                false,
            );

            // Right control: inline iOS Switch for Airplane Mode, live SSID for Wi-Fi, or live status + `>`!
            if *cat == SettingsCategory::AirplaneMode {
                draw_ios_switch_pill(canvas, lw - 72, ry + 14, state.airplane_mode, Color::rgb(249, 115, 22));
            } else {
                let mut val_buf = [0u8; 20];
                let right_val = category_right_value(*cat, quick, snap, state, &mut val_buf);
                if !right_val.is_empty() {
                    let text_col = if *cat == SettingsCategory::Wifi && quick.wifi_on && !state.airplane_mode {
                        theme.accent
                    } else if *cat == SettingsCategory::Battery {
                        assets::battery_fill_color_for_pct(quick.battery_pct)
                    } else {
                        theme.subtle
                    };
                    draw_ui_text(canvas, lw - 118, ry + 22, right_val, UiFontSize::Small, text_col, 245, false);
                }
                draw_ui_text(canvas, lw - 28, ry + 21, ">", UiFontSize::Small, theme.subtle, 210, false);
            }
        }
    }

    // 4. Sleek Vertical iOS Scrollbar Indicator on Right Edge (shows exact live scroll position!)
    let max_scroll = state.max_scroll_y();
    if max_scroll > 0 {
        let track_top = 48usize;
        let track_h = 564usize;
        let thumb_h = 84usize;
        let travel = track_h.saturating_sub(thumb_h);
        let thumb_y = track_top + ((scroll.clamp(0, max_scroll) as usize) * travel) / (max_scroll as usize);
        canvas.fill_rounded_rect_alpha(
            (lw - 5) * s,
            thumb_y * s,
            3 * s,
            thumb_h * s,
            2 * s,
            theme.subtle,
            180,
        );
    }

    /*
     KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // // 4. Compact Bottom Page / Scroll Navigation Strip (`y = 590..616 dp`)
     // let mut pg_buf = [0u8; 24];
     // let pg_label = format_page_indicator(&mut pg_buf, pg + 1, total_pages);
     // if pg > 0 { draw_ui_text(canvas, 24, 596, "< Prev", ...); }
     // draw_ui_text_centered(canvas, 110, 140, 596, pg_label, ...);
     // if pg + 1 < total_pages { draw_ui_text(canvas, lw - 74, 596, "Next >", ...); }
     //
     // KENAPA DIGANTI DI STAGE-33:
     // User secara eksplisit meminta Settings memakai **scrolling mulus** bukan `< Prev` / `Next >`!
     */
}

fn render_account_subpage(canvas: &mut FramebufferCanvas<'_>, state: &SettingsAppState, theme: &SettingsTheme) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    draw_subpage_header(canvas, "Nitrogen Account", theme);

    draw_subpage_toggle_row(
        canvas,
        0,
        if state.account_signed_in { "Signed in as RozukenZ" } else { "Sign In to Nitrogen ID" },
        if state.account_signed_in { "Tap to sign out safely" } else { "Tap to sign in locally (Zero-Track)" },
        Some(state.account_signed_in),
        Color::NITROGEN_ACCENT,
        theme,
    );
    draw_subpage_toggle_row(
        canvas,
        1,
        "Encrypted Cloud Sync",
        "End-to-end ARX-128 key sync",
        Some(state.cloud_sync_on),
        Color::SAFE_EMERALD,
        theme,
    );
    draw_subpage_toggle_row(
        canvas,
        2,
        "Auto CoW Vault Backup",
        "Protects Photos & Documents",
        Some(state.vault_backup_on),
        Color::SAFE_EMERALD,
        theme,
    );
    draw_subpage_info_row(canvas, 3, "Device Security", "EL1 Salted PIN + AI Guard ON", theme.accent, theme);
    draw_subpage_info_row(canvas, 4, "Privacy Mode", "Zero Telemetry - Local First", theme.subtle, theme);
    let _ = lw;
}

fn render_category_subpage(
    canvas: &mut FramebufferCanvas<'_>,
    cat: SettingsCategory,
    quick: &SystemQuickState,
    snap: &AppSessionSnapshot,
    state: &SettingsAppState,
    theme: &SettingsTheme,
) {
    draw_subpage_header(canvas, cat.title(), theme);
    let mut b1 = [0u8; 32];
    let mut b2 = [0u8; 32];

    match cat {
        SettingsCategory::AirplaneMode => {
            draw_subpage_toggle_row(
                canvas,
                0,
                "Airplane Mode",
                "Disables Wi-Fi, 5G & AI Net Radio",
                Some(state.airplane_mode),
                Color::rgb(249, 115, 22),
                theme,
            );
            draw_subpage_toggle_row(canvas, 1, "Wi-Fi Radio", state.wifi_ssid(), Some(quick.wifi_on), theme.accent, theme);
            draw_subpage_toggle_row(canvas, 2, "Cellular 5G", "Mobile Data Modem", Some(quick.cellular_on), Color::SAFE_EMERALD, theme);
            draw_subpage_toggle_row(canvas, 3, "Bluetooth", "Short-range Wireless", Some(state.bluetooth_on), Color::rgb(37, 99, 235), theme);
        }
        SettingsCategory::Wifi => {
            draw_subpage_toggle_row(canvas, 0, "Wi-Fi", "VirtIO-Net / RK3588S Wi-Fi 6", Some(quick.wifi_on), theme.accent, theme);
            draw_subpage_info_row(
                canvas,
                1,
                "Connected Network (Tap Switch)",
                if quick.wifi_on { state.wifi_ssid() } else { "Disconnected" },
                Color::SAFE_EMERALD,
                theme,
            );
            draw_subpage_info_row(canvas, 2, "Security & Vault", "WPA3-SAE • EL1 128-bit AEAD", theme.accent, theme);
            draw_subpage_info_row(canvas, 3, "DNS & Firewall", "10.0.2.3 (AI Firewall Armed)", theme.subtle, theme);
            // Stage-69: Render a REAL Scannable ISO/IEC 18004 Wi-Fi Share QR Code card right inside Settings -> Wi-Fi!
            if quick.wifi_on {
                let s = canvas.dpi_scale();
                let lw = canvas.width() / s;
                let card_y = 398usize;
                canvas.fill_rounded_rect(16 * s, card_y * s, (lw - 32) * s, 186 * s, 22 * s, theme.card);
                draw_ui_text_centered(
                    canvas,
                    20,
                    lw - 40,
                    card_y + 12,
                    "Share Wi-Fi (Scannable QR)",
                    UiFontSize::Small,
                    theme.text,
                    255,
                    false,
                );
                let mut qbuf = [0u8; 80];
                let qr_str = {
                    let mut wm = crate::net::wifi::WIFI_MANAGER.lock();
                    let s_ref = wm.format_share_qr(&mut qbuf);
                    s_ref.len()
                };
                if let Ok(mat) = crate::vision::qr::QrCodeMatrix::encode(&qbuf[..qr_str.min(78)]) {
                    let mod_px = if mat.size <= 25 { 4 * s } else { 3 * s };
                    let total_px = (mat.size + 4) * mod_px;
                    let qx = canvas.width().saturating_sub(total_px) / 2;
                    let qy = (card_y + 38) * s;
                    mat.render_to_canvas(canvas, qx, qy, mod_px);
                }
            }
        }
        SettingsCategory::Bluetooth => {
            draw_subpage_toggle_row(canvas, 0, "Bluetooth", "Low-Energy Audio & Wearables", Some(state.bluetooth_on), Color::rgb(37, 99, 235), theme);
            draw_subpage_info_row(canvas, 1, "Nitrogen Buds Pro", if state.bluetooth_on { "Connected" } else { "Not Connected" }, Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 2, "Nitrogen Watch Ultra", if state.bluetooth_on { "Standby" } else { "Off" }, theme.subtle, theme);
        }
        SettingsCategory::Cellular => {
            draw_subpage_toggle_row(canvas, 0, "Cellular Data (5G)", "High-speed mobile network", Some(quick.cellular_on), Color::SAFE_EMERALD, theme);
            draw_subpage_toggle_row(canvas, 1, "Data Roaming", "Allow roaming outside home carrier", Some(state.data_roaming_on), theme.accent, theme);
            draw_subpage_info_row(canvas, 2, "Voice & Data", "5G Auto - VoLTE Enabled", theme.subtle, theme);
            draw_subpage_info_row(canvas, 3, "AI Firewall", "Blocks silent BG exfiltration", Color::SAFE_EMERALD, theme);
        }
        SettingsCategory::PersonalHotspot => {
            draw_subpage_toggle_row(canvas, 0, "Allow Others to Join", "Share 5G via Wi-Fi Hotspot", Some(state.hotspot_on), Color::rgb(34, 197, 94), theme);
            draw_subpage_info_row(canvas, 1, "Hotspot Name", "NitrogenOS-Hotspot", theme.text, theme);
            draw_subpage_info_row(canvas, 2, "Security", "WPA3 Personal - Local Key", Color::SAFE_EMERALD, theme);
        }
        SettingsCategory::Battery => {
            let bat_col = assets::battery_fill_color_for_pct(quick.battery_pct);
            let pct_txt = format_pct_str(&mut b1, "Battery Level: ", quick.battery_pct);
            draw_subpage_info_row(canvas, 0, pct_txt, "Tap to simulate 85% / 55% / 28% / 15%", bat_col, theme);
            draw_subpage_toggle_row(canvas, 1, "Low Power & Eco Freeze", "Aggressive 0% CPU background freeze", Some(quick.battery_saver), Color::rgb(245, 158, 11), theme);
            draw_subpage_info_row(canvas, 2, "Battery Health", "100% Max Capacity - Peak Perf", Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 3, "Idle Policy", "ARM64 WFI + Core 1..7 WFE (0% CPU)", theme.accent, theme);
        }
        SettingsCategory::Notifications => {
            draw_subpage_toggle_row(canvas, 0, "Allow Notifications", "Show alerts in top glass pill", Some(state.notif_allow_on), Color::rgb(239, 68, 68), theme);
            draw_subpage_toggle_row(canvas, 1, "Lock Screen Previews", "Show Notification row on Lock Screen", Some(state.notif_lock_preview_on), theme.accent, theme);
            draw_subpage_info_row(canvas, 2, "Open Notification Center", "Tap to view all kernel & app alerts", Color::SAFE_EMERALD, theme);
        }
        SettingsCategory::SoundsAndHaptics => {
            draw_subpage_toggle_row(canvas, 0, "Silent Mode", "Mute ringtones & alert chimes", Some(state.silent_mode_on), Color::rgb(236, 72, 153), theme);
            draw_subpage_toggle_row(canvas, 1, "System Haptics", "Tactile spring feedback on touch", Some(state.haptics_on), Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 2, "Ringtone Asset", "Nitrogen_Zenith.mp3 (Ready)", theme.accent, theme);
            draw_subpage_info_row(canvas, 3, "Keyboard & Boot Audio", "Keyboard1Sounds / BootUpSounds", theme.subtle, theme);
            let (custom_act, _) = crate::drivers::hw_buttons::HW_BUTTONS
                .lock()
                .custom_binding(n7_abi::N7ButtonGesture::ShortPress);
            draw_subpage_info_row(
                canvas,
                4,
                "Custom Action Button",
                custom_act.label(),
                theme.accent,
                theme,
            );
        }
        SettingsCategory::DisplayAndBrightness => {
            let br_txt = format_pct_str(&mut b1, "Brightness: ", quick.brightness_pct);
            draw_subpage_info_row(canvas, 0, br_txt, "Tap to cycle 100% / 75% / 50% / 25%", theme.accent, theme);
            let is_dark = quick.dark_mode || state.dark_mode_on;
            draw_subpage_toggle_row(
                canvas,
                1,
                "Dark Appearance",
                if is_dark { "System UI: Dark Mode Active" } else { "System UI: Light Mode Active" },
                Some(is_dark),
                Color::rgb(59, 130, 246),
                theme,
            );
            draw_subpage_toggle_row(canvas, 2, "Liquid Glass Blur Cache", "O(1) Pre-Blurred FHD VRAM", Some(state.liquid_glass_blur_on), Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 3, "Resolution & Fonts", "FHD 1080x1920 @3x - TrueType AA", theme.accent, theme);
        }
        SettingsCategory::WallpaperAndStyle => {
            /*
             KODE LAMA STAGE-31..62 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // draw_subpage_info_row(canvas, 0, "Active Wallpaper", "BubbleGalaxy.png (24-bit RGB888)", theme.accent, theme);
             // draw_subpage_info_row(canvas, 1, "Boot Emblem", "NitrogenOS.png (144x144 BGRA)", Color::SAFE_EMERALD, theme);
             // draw_subpage_info_row(canvas, 2, "Clock Typography", "Segoe UI Light 200px Anti-Aliased", theme.subtle, theme);
             // draw_subpage_info_row(canvas, 3, "Dynamic Battery Icon", "Blue / Green / Orange / Red Fill", ...);
             // KENAPA DIGANTI DI STAGE-63:
             // Menghubungkan langsung 4 preset `.ntheme` live on-the-fly (0 restart!) sehingga user
             // dapat mengetuk baris 0..3 di Settings -> Wallpaper & Style untuk mengganti warna aksen sistem!
             */
            let cur = crate::ui::theme_engine::current_theme();
            let active_name = cur.name_str();
            let _ = assets::battery_fill_color_for_pct(quick.battery_pct);
            draw_subpage_toggle_row(
                canvas,
                0,
                "Theme: Nitrogen Default",
                "Classic iOS Blue • BubbleGalaxy 24-bit",
                Some(active_name == "Nitrogen Default"),
                Color::rgb(0, 122, 255),
                theme,
            );
            draw_subpage_toggle_row(
                canvas,
                1,
                "Theme: Cyber Neon",
                "Sky Cyan & Rose • 135% Snappy Spring",
                Some(active_name == "Cyber Neon"),
                Color::rgb(56, 189, 248),
                theme,
            );
            draw_subpage_toggle_row(
                canvas,
                2,
                "Theme: Emerald Forest",
                "Emerald & Amber • Liquid Glass 155a",
                Some(active_name == "Emerald Forest"),
                Color::rgb(16, 185, 129),
                theme,
            );
            draw_subpage_toggle_row(
                canvas,
                3,
                "Theme: Midnight Gold",
                "Luxury Gold & Warm Orange • 120% Anim",
                Some(active_name == "Midnight Gold"),
                Color::rgb(234, 179, 8),
                theme,
            );
        }
        SettingsCategory::HomeScreenAndGroups => {
            draw_subpage_toggle_row(canvas, 0, "App Notification Badges", "Show blue dot on top bell icon", Some(state.home_badges_on), theme.accent, theme);
            draw_subpage_info_row(canvas, 1, "ALL APPs Container", "Swipe Left/Right: All Apps <-> Groups", Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 2, "Custom Group Names", "Use 'rename-group <1-4> <Name>'", theme.subtle, theme);
            draw_subpage_info_row(canvas, 3, "Quick Dock Apps", "Phone, Messages, Camera, Files", theme.subtle, theme);
        }
        SettingsCategory::General => {
            draw_subpage_info_row(canvas, 0, "About Phone (Orange Pi 5)", "RK3588S 8nm | 4xA76 + 4xA55", theme.accent, theme);
            draw_subpage_info_row(canvas, 1, "GPU & AI NPU", "Mali-G610 MP4 + 6 TOPS NPU", Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 2, "Date & Time", "Tuesday, 24 November 2026", theme.text, theme);
            let ram_txt = format_ram_summary(&mut b2, snap.ram_used_mib, snap.ram_total_mib);
            draw_subpage_info_row(canvas, 3, "Memory & Storage", ram_txt, theme.subtle, theme);
            draw_subpage_info_row(canvas, 4, "Board & Build", "62x100mm 46g | Stage 46", theme.subtle, theme);
        }
        SettingsCategory::PrivacyAndSecurity => {
            draw_subpage_info_row(canvas, 0, "AI Security Guard", "Active - Real-Time INT32 + Purge", Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 1, "App Permissions (Tap Open)", "Manage Camera, Notes & BG Quotas", theme.accent, theme);
            draw_subpage_info_row(canvas, 2, "Threat Quarantine Log (Tap)", "Inspect neutralized attacks", Color::ALERT_CRITICAL_RED, theme);
            draw_subpage_info_row(canvas, 3, "Storage Encryption", "NitrogenFS v2 - 128-bit AEAD", Color::SAFE_EMERALD, theme);
        }
        SettingsCategory::FaceIdAndPasscode => {
            draw_subpage_info_row(
                canvas,
                0,
                "Passcode Status",
                if snap.custom_pin_set { "Custom Salted PIN (Sector #12)" } else { "Default PIN Active (set-pin)" },
                Color::SAFE_EMERALD,
                theme,
            );
            draw_subpage_toggle_row(canvas, 1, "Auto-Lock on Sleep", "Freezes BG apps & scrubs vault key", Some(state.auto_lock_on), Color::rgb(139, 92, 246), theme);
            draw_subpage_info_row(canvas, 2, "Lock Screen Now (Tap)", "Immediately locks smartphone", theme.accent, theme);
        }
        SettingsCategory::AppsAndBackground => {
            draw_subpage_info_row(canvas, 0, "Freeze-on-Switch Policy", "0% CPU Idle - 0ms Instant Resume", Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 1, "Manage Permissions & BG (Tap)", "Toggle opt-in 2T/4F micro-quotas", theme.accent, theme);
            draw_subpage_info_row(canvas, 2, "Free Sideload APK Installer (Tap)", "Android-grade freedom + AI Guard", Color::rgb(34, 197, 94), theme);
        }
        SettingsCategory::DeveloperAndSystem => {
            draw_subpage_toggle_row(canvas, 0, "Developer Mode", "Orange Pi 5 RK3588S Tools", Some(state.developer_mode_on), theme.accent, theme);
            draw_subpage_info_row(canvas, 1, "CPU Cluster", "8/8 big.LITTLE (4xA76+4xA55)", Color::SAFE_EMERALD, theme);
            draw_subpage_info_row(canvas, 2, "GPU / NPU / Fabric", "Mali-G610 | 6 TOPS | 128W", theme.accent, theme);
            draw_subpage_info_row(canvas, 3, "Open Live Diagnostics (Tap)", "IRQ, 8GB RAM, VRAM 0x42000000", Color::rgb(139, 92, 246), theme);
        }
    }
}

fn draw_subpage_header(canvas: &mut FramebufferCanvas<'_>, title: &str, theme: &SettingsTheme) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    /*
     KODE LAMA STAGE-31..50 (TOMBOL `< Settings` — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
     // draw_gray_card_scrolled(canvas, 12, 46, 118, 38, 19, theme);
     // draw_ui_text_centered(canvas, 12, 118, 58, "< Settings", UiFontSize::Small, theme.accent, 255, false);
     // draw_ui_text_centered(canvas, 134, lw.saturating_sub(146), 56, title, UiFontSize::Medium, theme.text, 255, false);
     // KENAPA DIGANTI DI STAGE-51:
     // NitrogenOS bebas tombol Back! Navigasi kembali menggunakan gestur geser kiri -> kanan ala iOS,
     // sehingga judul sub-halaman kini tampil bersih penuh di tengah atas.
     */
    draw_ui_text_centered(canvas, 16, lw.saturating_sub(32), 54, title, UiFontSize::Large, theme.text, 255, false);
    // Subtle iOS flagship accent indicator beneath centered sub-page title (ZERO Back button!)
    canvas.fill_rounded_rect(((lw - 36) / 2) * s, 84 * s, 36 * s, 3 * s, s, theme.accent);
}

fn draw_subpage_toggle_row(
    canvas: &mut FramebufferCanvas<'_>,
    idx: usize,
    title: &str,
    subtitle: &str,
    toggle: Option<bool>,
    accent: Color,
    theme: &SettingsTheme,
) {
    let lw = canvas.width() / canvas.dpi_scale();
    let ry = 112 + idx * 82;
    draw_gray_card_scrolled(canvas, 14, ry as i32, lw - 28, 72, 20, theme);
    draw_ui_text(canvas, 28, ry + 14, title, UiFontSize::Medium, theme.text, 255, false);
    draw_ui_text(canvas, 28, ry + 42, subtitle, UiFontSize::Small, theme.subtle, 240, false);
    if let Some(on) = toggle {
        draw_ios_switch_pill(canvas, lw - 74, ry + 22, on, accent);
    }
}

fn draw_subpage_info_row(
    canvas: &mut FramebufferCanvas<'_>,
    idx: usize,
    title: &str,
    value: &str,
    val_col: Color,
    theme: &SettingsTheme,
) {
    let lw = canvas.width() / canvas.dpi_scale();
    let ry = 112 + idx * 82;
    draw_gray_card_scrolled(canvas, 14, ry as i32, lw - 28, 72, 20, theme);
    draw_ui_text(canvas, 28, ry + 14, title, UiFontSize::Medium, theme.text, 255, false);
    draw_ui_text(canvas, 28, ry + 42, value, UiFontSize::Small, val_col, 245, false);
}

/// Draws a sleek iOS-style rounded ON/OFF Switch Pill (`48x28 dp`) with sliding white circular thumb!
fn draw_ios_switch_pill(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    on: bool,
    on_color: Color,
) {
    let s = canvas.dpi_scale();
    let track_col = if on { on_color } else { Color::rgb(138, 146, 160) };
    canvas.fill_rounded_rect(x * s, y * s, 48 * s, 28 * s, 14 * s, track_col);
    let thumb_x = if on { x + 23 } else { x + 3 };
    canvas.fill_rounded_rect(thumb_x * s, (y + 3) * s, 22 * s, 22 * s, 11 * s, Color::rgb(252, 253, 255));
}

fn draw_settings_status_pill(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
    has_notifs: bool,
    theme: &SettingsTheme,
) {
    let w = canvas.width();
    let s = canvas.dpi_scale();
    let lw = w / s;
    canvas.fill_rounded_rect(10 * s, 6 * s, (lw - 20) * s, 32 * s, 16 * s, theme.status_pill);
    let ink = theme.text;
    canvas.fill_rounded_rect(27 * s, 15 * s, 6 * s, 8 * s, 3 * s, ink);
    canvas.fill_rounded_rect(25 * s, 21 * s, 10 * s, 3 * s, s, ink);
    if has_notifs {
        canvas.fill_rounded_rect(33 * s, 15 * s, 4 * s, 4 * s, 2 * s, theme.accent);
    }
    draw_ui_text(canvas, 42, 16, clock_str, UiFontSize::Small, ink, 255, false);

    // Center subtle privacy dot
    let dot = if guard_active { Color::SAFE_EMERALD } else { Color::ALERT_CRITICAL_RED };
    canvas.fill_rounded_rect((lw / 2 - 6) * s, 16 * s, 12 * s, 12 * s, 6 * s, Color::rgb(52, 60, 74));
    canvas.fill_rounded_rect((lw / 2 - 3) * s, 19 * s, 6 * s, 6 * s, 3 * s, dot);

    // Right: 4-bar signal + Wi-Fi + Stage-34 Battery Percentage (`85%`) + User's 84x72 Color-Coded Battery!
    let sig_x = lw - 122;
    let sig_col = if quick.cellular_on { ink } else { Color::rgb(138, 146, 160) };
    canvas.fill_rounded_rect(sig_x * s, 23 * s, 3 * s, 4 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 5) * s, 21 * s, 3 * s, 6 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 10) * s, 18 * s, 3 * s, 9 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 15) * s, 15 * s, 3 * s, 12 * s, s, sig_col);

    let wifi_x = lw - 98;
    let wifi_col = if quick.wifi_on { ink } else { Color::rgb(138, 146, 160) };
    canvas.fill_rounded_rect(wifi_x * s, 16 * s, 12 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 2) * s, 20 * s, 8 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 5) * s, 24 * s, 2 * s, 2 * s, s, wifi_col);

    let mut pct_buf = [0u8; 20];
    let pct_str = format_u8_pct(&mut pct_buf, quick.battery_pct);
    draw_ui_text(canvas, lw - 80, 16, pct_str, UiFontSize::Small, ink, 255, false);

    let bat_x = (lw - 46) * s;
    let bat_y = 10 * s;
    if !assets::draw_battery_asset_if_present(canvas, bat_x, bat_y, 28 * s, 24 * s, quick.battery_pct) {
        let fill_col = assets::battery_fill_color_for_pct(quick.battery_pct);
        canvas.fill_rounded_rect(bat_x, 16 * s, 22 * s, 11 * s, 3 * s, ink);
        canvas.fill_rounded_rect(bat_x + 2 * s, 18 * s, 14 * s, 7 * s, s, fill_col);
    }
}

fn draw_search_magnifier_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize) {
    let white = Color::TEXT_PRIMARY;
    canvas.fill_rounded_rect(cx - 7 * s, cy - 8 * s, 13 * s, 13 * s, 6 * s, white);
    canvas.fill_rounded_rect(cx - 5 * s, cy - 6 * s, 9 * s, 9 * s, 4 * s, ICON_CIRCLE_DARK);
    // Diagonal handle
    for i in 0..(6 * s) {
        canvas.fill_rect(cx + 3 * s + i, cy + 3 * s + i, 2 * s, 2 * s, white);
    }
}

fn draw_mic_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, s: usize) {
    let white = Color::TEXT_PRIMARY;
    canvas.fill_rounded_rect(cx - 4 * s, cy - 9 * s, 8 * s, 12 * s, 4 * s, white);
    canvas.fill_rounded_rect(cx - 6 * s, cy + 2 * s, 12 * s, 3 * s, s, white);
    canvas.fill_rect(cx - s, cy + 5 * s, 2 * s, 4 * s, white);
    canvas.fill_rect(cx - 4 * s, cy + 8 * s, 8 * s, 2 * s, white);
}

fn draw_profile_avatar_glyph(
    canvas: &mut FramebufferCanvas<'_>,
    cx: usize,
    cy: usize,
    s: usize,
    signed_in: bool,
) {
    let fg = if signed_in { Color::rgb(245, 250, 255) } else { Color::rgb(220, 230, 245) };
    // Crisp minimalist head + shoulders silhouette
    canvas.fill_rounded_rect(cx - 12 * s, cy - 22 * s, 24 * s, 24 * s, 12 * s, fg);
    canvas.fill_rounded_rect(cx - 24 * s, cy + 6 * s, 48 * s, 22 * s, 14 * s, fg);
}

fn draw_category_icon_glyph(
    canvas: &mut FramebufferCanvas<'_>,
    cat: SettingsCategory,
    cx: usize,
    cy: usize,
    s: usize,
) {
    let w = Color::TEXT_PRIMARY;
    match cat {
        SettingsCategory::AirplaneMode => {
            canvas.fill_rounded_rect(cx - 2 * s, cy - 9 * s, 4 * s, 18 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx - 10 * s, cy - 2 * s, 20 * s, 4 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx - 5 * s, cy + 6 * s, 10 * s, 3 * s, s, w);
        }
        SettingsCategory::Wifi => {
            canvas.fill_rounded_rect(cx - 9 * s, cy - 6 * s, 18 * s, 3 * s, s, w);
            canvas.fill_rounded_rect(cx - 6 * s, cy - 1 * s, 12 * s, 3 * s, s, w);
            canvas.fill_rounded_rect(cx - 2 * s, cy + 4 * s, 4 * s, 4 * s, 2 * s, w);
        }
        SettingsCategory::Bluetooth => {
            canvas.fill_rect(cx - s, cy - 9 * s, 2 * s, 18 * s, w);
            canvas.fill_rounded_rect(cx - 5 * s, cy - 5 * s, 11 * s, 3 * s, s, w);
            canvas.fill_rounded_rect(cx - 5 * s, cy + 2 * s, 11 * s, 3 * s, s, w);
        }
        SettingsCategory::Cellular => {
            canvas.fill_rect(cx - 8 * s, cy + 2 * s, 3 * s, 6 * s, w);
            canvas.fill_rect(cx - 3 * s, cy - 1 * s, 3 * s, 9 * s, w);
            canvas.fill_rect(cx + 2 * s, cy - 5 * s, 3 * s, 13 * s, w);
            canvas.fill_rect(cx + 7 * s, cy - 8 * s, 3 * s, 16 * s, w);
        }
        SettingsCategory::PersonalHotspot => {
            canvas.fill_rounded_rect(cx - 9 * s, cy - 4 * s, 10 * s, 8 * s, 4 * s, w);
            canvas.fill_rounded_rect(cx - s, cy - 4 * s, 10 * s, 8 * s, 4 * s, w);
            canvas.fill_rounded_rect(cx - 5 * s, cy - 2 * s, 10 * s, 4 * s, 2 * s, cat.badge_color());
        }
        SettingsCategory::Battery => {
            canvas.fill_rounded_rect(cx - 9 * s, cy - 5 * s, 16 * s, 10 * s, 2 * s, w);
            canvas.fill_rect(cx + 7 * s, cy - 2 * s, 2 * s, 4 * s, w);
            canvas.fill_rect(cx - 7 * s, cy - 3 * s, 10 * s, 6 * s, cat.badge_color());
        }
        SettingsCategory::Notifications => {
            canvas.fill_rounded_rect(cx - 5 * s, cy - 8 * s, 10 * s, 11 * s, 5 * s, w);
            canvas.fill_rounded_rect(cx - 8 * s, cy + 1 * s, 16 * s, 3 * s, s, w);
            canvas.fill_rounded_rect(cx - 2 * s, cy + 5 * s, 4 * s, 3 * s, s, w);
        }
        SettingsCategory::SoundsAndHaptics => {
            canvas.fill_rounded_rect(cx - 8 * s, cy - 4 * s, 6 * s, 8 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx - 3 * s, cy - 7 * s, 5 * s, 14 * s, 2 * s, w);
            canvas.fill_rect(cx + 5 * s, cy - 5 * s, 2 * s, 10 * s, w);
        }
        SettingsCategory::DisplayAndBrightness => {
            canvas.fill_rounded_rect(cx - 6 * s, cy - 6 * s, 12 * s, 12 * s, 6 * s, w);
            canvas.fill_rect(cx - s, cy - 10 * s, 2 * s, 3 * s, w);
            canvas.fill_rect(cx - s, cy + 7 * s, 2 * s, 3 * s, w);
            canvas.fill_rect(cx - 10 * s, cy - s, 3 * s, 2 * s, w);
            canvas.fill_rect(cx + 7 * s, cy - s, 3 * s, 2 * s, w);
        }
        SettingsCategory::WallpaperAndStyle => {
            canvas.fill_rounded_rect(cx - 8 * s, cy - 7 * s, 16 * s, 14 * s, 3 * s, w);
            canvas.fill_rounded_rect(cx - 5 * s, cy - 4 * s, 4 * s, 4 * s, 2 * s, cat.badge_color());
            canvas.fill_rect(cx - 6 * s, cy + 2 * s, 12 * s, 3 * s, cat.badge_color());
        }
        SettingsCategory::HomeScreenAndGroups => {
            canvas.fill_rounded_rect(cx - 7 * s, cy - 7 * s, 6 * s, 6 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx + s, cy - 7 * s, 6 * s, 6 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx - 7 * s, cy + s, 6 * s, 6 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx + s, cy + s, 6 * s, 6 * s, 2 * s, w);
        }
        SettingsCategory::General => {
            canvas.fill_rounded_rect(cx - 8 * s, cy - 8 * s, 16 * s, 16 * s, 8 * s, w);
            canvas.fill_rounded_rect(cx - 4 * s, cy - 4 * s, 8 * s, 8 * s, 4 * s, cat.badge_color());
        }
        SettingsCategory::PrivacyAndSecurity => {
            canvas.fill_rounded_rect(cx - 7 * s, cy - 8 * s, 14 * s, 12 * s, 4 * s, w);
            canvas.fill_rounded_rect(cx - 4 * s, cy + 1 * s, 8 * s, 7 * s, 4 * s, w);
            canvas.fill_rect(cx - s, cy - 4 * s, 2 * s, 7 * s, cat.badge_color());
        }
        SettingsCategory::FaceIdAndPasscode => {
            canvas.fill_rounded_rect(cx - 5 * s, cy - 9 * s, 10 * s, 8 * s, 4 * s, w);
            canvas.fill_rounded_rect(cx - 3 * s, cy - 7 * s, 6 * s, 5 * s, 2 * s, cat.badge_color());
            canvas.fill_rounded_rect(cx - 7 * s, cy - 2 * s, 14 * s, 10 * s, 3 * s, w);
        }
        SettingsCategory::AppsAndBackground => {
            canvas.fill_rounded_rect(cx - 8 * s, cy - 6 * s, 16 * s, 4 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx - 8 * s, cy - s, 16 * s, 4 * s, 2 * s, w);
            canvas.fill_rounded_rect(cx - 8 * s, cy + 4 * s, 16 * s, 4 * s, 2 * s, w);
        }
        SettingsCategory::DeveloperAndSystem => {
            canvas.fill_rounded_rect(cx - 7 * s, cy - 7 * s, 14 * s, 14 * s, 3 * s, w);
            canvas.fill_rounded_rect(cx - 4 * s, cy - 4 * s, 8 * s, 8 * s, 2 * s, cat.badge_color());
        }
    }
}

fn category_right_value<'a>(
    cat: SettingsCategory,
    quick: &SystemQuickState,
    snap: &AppSessionSnapshot,
    state: &SettingsAppState,
    buf: &'a mut [u8; 20],
) -> &'a str {
    match cat {
        SettingsCategory::AirplaneMode => "",
        SettingsCategory::Wifi => {
            if quick.wifi_on && !state.airplane_mode {
                state.wifi_ssid()
            } else {
                "Off"
            }
        }
        SettingsCategory::Bluetooth => if state.bluetooth_on { "On" } else { "Off" },
        SettingsCategory::Cellular => {
            if quick.cellular_on && !state.airplane_mode { "5G" } else { "Off" }
        }
        SettingsCategory::PersonalHotspot => if state.hotspot_on { "Active" } else { "Off" },
        SettingsCategory::Battery => format_u8_pct(buf, quick.battery_pct),
        SettingsCategory::Notifications => {
            if !state.notif_allow_on { "Muted" } else if snap.notif_count > 0 { "Alerts" } else { "On" }
        }
        SettingsCategory::SoundsAndHaptics => if state.silent_mode_on { "Silent" } else { "Ring" },
        SettingsCategory::DisplayAndBrightness => format_u8_pct(buf, quick.brightness_pct),
        SettingsCategory::WallpaperAndStyle => "Galaxy",
        SettingsCategory::HomeScreenAndGroups => "4 Grps",
        SettingsCategory::General => "v1.0",
        SettingsCategory::PrivacyAndSecurity => "Guard",
        SettingsCategory::FaceIdAndPasscode => if snap.custom_pin_set { "Custom" } else { "PIN" },
        SettingsCategory::AppsAndBackground => "0% Frz",
        SettingsCategory::DeveloperAndSystem => "16W",
    }
}

fn format_u8_pct<'a>(buf: &'a mut [u8; 20], pct: u8) -> &'a str {
    let mut n = 0usize;
    n = push_u32(buf, n, u32::from(pct));
    if n < buf.len() {
        buf[n] = b'%';
        n += 1;
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("85%")
}

fn format_pct_str<'a>(buf: &'a mut [u8; 32], prefix: &str, pct: u8) -> &'a str {
    let mut n = 0usize;
    for &b in prefix.as_bytes() {
        if n < buf.len() {
            buf[n] = b;
            n += 1;
        }
    }
    n = push_u32(buf, n, u32::from(pct));
    if n < buf.len() {
        buf[n] = b'%';
        n += 1;
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("100%")
}

fn format_ram_summary<'a>(buf: &'a mut [u8; 32], used: u32, total: u32) -> &'a str {
    let mut n = 0usize;
    n = push_u32(buf, n, used);
    for &b in b"/".iter() {
        if n < buf.len() {
            buf[n] = b;
            n += 1;
        }
    }
    n = push_u32(buf, n, total);
    for &b in b" MB RAM | 4MB NFS2".iter() {
        if n < buf.len() {
            buf[n] = b;
            n += 1;
        }
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("512 MB RAM")
}

/*
 KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // fn format_page_indicator<'a>(buf: &'a mut [u8; 24], cur: usize, total: usize) -> &'a str {
 //     let mut n = 0usize;
 //     for &b in b"Page ".iter() { if n < buf.len() { buf[n] = b; n += 1; } }
 //     n = push_u32(buf, n, cur as u32);
 //     for &b in b" / ".iter() { if n < buf.len() { buf[n] = b; n += 1; } }
 //     n = push_u32(buf, n, total as u32);
 //     core::str::from_utf8(&buf[..n]).unwrap_or("Page 1 / 3")
 // }
 // KENAPA DIGANTI DI STAGE-33:
 // Indikator "Page 1 / 3" tidak lagi dipakai karena Settings kini menggunakan continuous smooth scroll +
 // scrollbar vertikal di sisi kanan!
 */

fn push_u32(buf: &mut [u8], mut off: usize, mut val: u32) -> usize {
    if val == 0 {
        if off < buf.len() {
            buf[off] = b'0';
            off += 1;
        }
        return off;
    }
    let mut tmp = [0u8; 10];
    let mut tlen = 0usize;
    while val > 0 && tlen < tmp.len() {
        tmp[tlen] = b'0' + (val % 10) as u8;
        val /= 10;
        tlen += 1;
    }
    while tlen > 0 && off < buf.len() {
        tlen -= 1;
        buf[off] = tmp[tlen];
        off += 1;
    }
    off
}
