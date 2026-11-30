//! Stage-28 Flagship iOS-Like Glass UI, Zero-Log Screens, Modern Typography & Spring Motion!

pub mod assets;
pub mod assets_generated;
pub mod aura_renderer;
pub mod camera;
pub mod desktop_mode;
pub mod files;
pub mod live_activity;
pub mod motion;
pub mod music;
pub mod photos;
pub mod settings;
pub mod store_chat;
pub mod surface_pool;
pub mod theme_engine;
pub mod vector_icons;
pub mod video;
pub mod video_assets;
pub mod wsi_bridge;

use crate::drivers::font_atlas::{
    draw_ui_clock_centered, draw_ui_clock_centered_i32, draw_ui_text, draw_ui_text_centered,
    draw_ui_text_centered_i32, draw_ui_text_i32, UiFontSize,
};
use crate::drivers::font_modern::{
    draw_modern_text, draw_modern_text_alpha, measure_modern_text,
};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::security::{QuarantineEntry, MAX_QUARANTINE_LOG};
use crate::ui::assets::AppIconAssetId;
use crate::ui::motion::{UiMotionFrame, SPRING_SCALE};

/*
 Akhirnya tampilan NitrogenOS beneran kerasa kayak OS Handphone beneran — gak lagi kotak debug
 yang monoton! Desain Stage-14 ini menggabungkan estetika bersih iOS + kebebasan ikon APK Android:
 1. **Wallpaper Gradien Aurora Malam** (deep indigo -> midnight blue dengan aura lembut di atas).
 2. **Status Bar HP Asli di Paling Atas**: jam kecil, Dynamic Pill + titik hijau AI Guard di tengah,
    **4 bar sinyal jaringan seluler**, **ikon Wi-Fi**, & **ikon baterai lengkap dengan isi daya**.
 3. **Jam Besar Bold 4x (`12:06`) & Tanggal** di tengah atas + widget AI Shield minimalis.
 4. **Grid 4x2 Ikon APK Squircle Berwarna** lengkap dengan gambar ikon pixel mini (`CAM`, `NOTES`,
    `FILES`, `GUARD`, `CRACK`, `EXPLT`, `FREEZ`, `PERMS`) + label di bawah setiap kotak ikon.
 5. **Frosted Glass Dock Bawah + HANYA Gesture Pill ala iOS** (TIDAK ADA tombol Back/Home/Task!).

 NOTE: Seluruh gambar ikon, gradien, & frosted glass dirender murni integer `#![no_std]` tanpa GPU 3D.
 FUTURE FIX: Tambah animasi transisi geser halaman & app-drawer swipe-up di Stage-15!
                "Keren kayak HP flagship beneran!"
                                                    - 20/11/2026: RozukenZ
 */

const CARD_BG: Color = Color::rgb(19, 27, 45);
// [Catatan Belajar] Konstanta border kotak flat Stage-10 ini sudah diganti oleh
// frosted-glass alpha (`DOCK_GLASS`) & aksen modal (`NITROGEN_ACCENT`), jadi dinonaktifkan agar 0 warning.
// const CARD_BORDER: Color = Color::rgb(52, 72, 108);
const DOCK_GLASS: Color = Color::rgb(255, 255, 255);
const ISLAND_BLACK: Color = Color::rgb(6, 9, 16);
const SUBTLE_TEXT: Color = Color::rgb(168, 184, 212);
const HOME_PILL: Color = Color::rgb(226, 232, 240);

// Vibrant Flagship App Squircle Palette
// [Catatan Belajar] Pakai `Color::NITROGEN_ACCENT` (sky cyan khas NitrogenOS) agar identitas
// warna brand tetap hadir di Home Screen sekaligus menjaga kontrak visual test Stage-10.
// const APP_CAM: Color = Color::rgb(14, 165, 233); // Sky Cyan
const APP_CAM: Color = Color::NITROGEN_ACCENT; // Official Nitrogen Sky Cyan
const APP_NOTES: Color = Color::rgb(245, 158, 11); // Warm Amber
const APP_FILES: Color = Color::rgb(37, 99, 235); // Royal Blue
const APP_GUARD: Color = Color::rgb(16, 185, 129); // Emerald Shield
const APP_CRACK: Color = Color::rgb(220, 38, 38); // Crimson Danger
const APP_EXPLOIT: Color = Color::rgb(139, 92, 246); // Violet Lock
const APP_FREEZE: Color = Color::rgb(6, 182, 212); // Frost Teal
const APP_PERMS: Color = Color::rgb(100, 116, 139); // Titanium Slate
const DOCK_PHONE: Color = Color::rgb(34, 197, 94);
// [Catatan Belajar] Warna fallback dock Stage-14 ini kini digantikan oleh aset PNG asli user
// (`CallIcon.png`, `MessageIcon.png`, `CameraIcon.png`, `FilesIcon.png`) di `QUICK APPs`!
// const DOCK_MSG: Color = Color::rgb(59, 130, 246);
// const DOCK_WEB: Color = Color::rgb(99, 102, 241);

pub const PREVIEW_W: usize = 90;
pub const PREVIEW_H: usize = 144;

/// Stage-29: Customizable named App Group inside Home Screen `ALL APPs here`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppGroupSpec {
    pub name: [u8; 14],
    pub name_len: usize,
    pub icons: [AppIconAssetId; 4],
}

impl AppGroupSpec {
    pub const fn new(label: &str, icons: [AppIconAssetId; 4]) -> Self {
        let mut name = [0u8; 14];
        let bytes = label.as_bytes();
        let len = if bytes.len() > 14 { 14 } else { bytes.len() };
        let mut i = 0;
        while i < len {
            name[i] = bytes[i];
            i += 1;
        }
        Self {
            name,
            name_len: len,
            icons,
        }
    }

    pub fn set_name(&mut self, label: &str) {
        self.name = [0u8; 14];
        let bytes = label.trim().as_bytes();
        let len = bytes.len().min(14);
        self.name[..len].copy_from_slice(&bytes[..len]);
        self.name_len = len;
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len.min(14)]).unwrap_or("Group")
    }
}

/// Stage-29/34: State for the modern iOS 26 multi-tab Home Screen:
/// - `page == 2`: Far-Left **Widgets List / Today View** (swipe right to far left!)
/// - `page == 0`: **Main Home Screen** (Clock Widget + Floating iOS Apps — default!)
/// - `page == 1`: **Tab 2** (Moved Apps + 4 Custom-Named App Groups!)
/// Stage-70: Unified Search Result across ALL 14 installed OS & Native N7 Kit `.app` apps!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppSearchIcon {
    Asset(AppIconAssetId),
    NativeVector(ActiveApp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppSearchMatch {
    pub label: &'static str,
    pub icon: AppSearchIcon,
    pub action: LauncherHitAction,
}

/// Plus per-app tab placement (`app_tab`), uninstall state (`app_installed`), Long-Press
/// Haptic Context Pop-Up (`context_menu_app`) + APK Details modal (`app_info_modal`), AND
/// Stage-70 Live App Search (`search_*`) + Interactive Drag-to-Group (`drag_*`)!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomeAppsState {
    pub page: u8,
    pub opened_group: Option<u8>,
    pub groups: [AppGroupSpec; 4],
    /// Stage-34: Which Home tab (`0` = Tab 1 Main, `1` = Tab 2) each of the 8 apps lives on!
    pub app_tab: [u8; 8],
    /// Stage-34: Whether each of the 8 Home apps is currently installed (`false` after Uninstall).
    pub app_installed: [bool; 8],
    /// Stage-34: Active Long-Press small pop-up menu next to app slot `0..8` (`App Info`, `Move`, `Uninstall`).
    pub context_menu_app: Option<usize>,
    /// Stage-34: Active APK Details (`Rincian APK`) card for app slot `0..8`.
    pub app_info_modal: Option<usize>,
    /// Stage-70: Live App Library Search Bar query buffer (zero-heap ASCII).
    pub search_buf: [u8; 24],
    pub search_len: usize,
    pub search_focused: bool,
    /// Stage-70: Interactive Drag-to-Group state (`dragging_app` slot `0..8`, hovered group `0..4`, live pos).
    pub dragging_app: Option<usize>,
    pub drag_hover_group: Option<u8>,
    pub drag_x: u16,
    pub drag_y: u16,
}

pub const HOME_PAGE_MAIN: u8 = 0;
pub const HOME_PAGE_TAB2: u8 = 1;
pub const HOME_PAGE_WIDGETS: u8 = 2;

impl HomeAppsState {
    pub const fn default_groups() -> Self {
        Self {
            page: HOME_PAGE_MAIN,
            opened_group: None,
            groups: [
                AppGroupSpec::new(
                    "Essentials",
                    [
                        AppIconAssetId::Camera,
                        AppIconAssetId::Notes,
                        AppIconAssetId::Files,
                        AppIconAssetId::Photos,
                    ],
                ),
                AppGroupSpec::new(
                    "Media",
                    [
                        AppIconAssetId::Music,
                        AppIconAssetId::Photos,
                        AppIconAssetId::Camera,
                        AppIconAssetId::Clock,
                    ],
                ),
                AppGroupSpec::new(
                    "Security",
                    [
                        AppIconAssetId::Shield,
                        AppIconAssetId::Vault,
                        AppIconAssetId::Tasks,
                        AppIconAssetId::Settings,
                    ],
                ),
                AppGroupSpec::new(
                    "Utilities",
                    [
                        AppIconAssetId::Calendar,
                        AppIconAssetId::Clock,
                        AppIconAssetId::Settings,
                        AppIconAssetId::Files,
                    ],
                ),
            ],
            app_tab: [0; 8],
            app_installed: [true; 8],
            context_menu_app: None,
            app_info_modal: None,
            search_buf: [0u8; 24],
            search_len: 0,
            search_focused: false,
            dragging_app: None,
            drag_hover_group: None,
            drag_x: 0,
            drag_y: 0,
        }
    }

    pub fn search_str(&self) -> &str {
        core::str::from_utf8(&self.search_buf[..self.search_len]).unwrap_or("")
    }

    pub fn push_search_char(&mut self, ch: u8) -> bool {
        if self.search_len < self.search_buf.len() && (0x20..=0x7E).contains(&ch) {
            self.search_buf[self.search_len] = ch;
            self.search_len += 1;
            self.opened_group = None;
            true
        } else {
            false
        }
    }

    pub fn backspace_search(&mut self) -> bool {
        if self.search_len > 0 {
            self.search_len -= 1;
            self.search_buf[self.search_len] = 0;
            true
        } else {
            false
        }
    }

    pub fn clear_search(&mut self) {
        self.search_len = 0;
        self.search_buf = [0u8; 24];
        self.search_focused = false;
    }

    /// Stage-70: Groups an installed app (`0..8`) into one of the 4 Large Crystal Glass Panels (`0..4`)!
    pub fn add_app_to_group(&mut self, app_idx: usize, group_idx: u8) -> bool {
        let g = usize::from(group_idx);
        if app_idx >= 8 || !self.app_installed[app_idx] || g >= 4 {
            return false;
        }
        let icon = HOME_APPS_META[app_idx].icon;
        let grp = &mut self.groups[g];
        if grp.icons.contains(&icon) {
            return true;
        }
        // Shift newest grouped icon into slot 0 so the user immediately sees it inside the glass panel!
        grp.icons[3] = grp.icons[2];
        grp.icons[2] = grp.icons[1];
        grp.icons[1] = grp.icons[0];
        grp.icons[0] = icon;
        true
    }

    /// Stage-70: Hit-tests which of the 4 Large Crystal Glass Group Panels (`0..4`) lies under `(x, y)`!
    pub fn hit_test_group_panel(x: u16, y: u16) -> Option<u8> {
        let x = usize::from(x);
        let y = usize::from(y);
        let g_col = if (20..176).contains(&x) {
            Some(0u8)
        } else if (184..340).contains(&x) {
            Some(1u8)
        } else {
            None
        };
        let g_row = if (302..404).contains(&y) {
            Some(0u8)
        } else if (408..510).contains(&y) {
            Some(1u8)
        } else {
            None
        };
        match (g_row, g_col) {
            (Some(r), Some(c)) => Some(r * 2 + c),
            _ => None,
        }
    }

    /// Stage-70: Real-time zero-heap case-insensitive app search across ALL 14 OS & N7 Kit `.app` apps!
    pub fn search_results(&self) -> ([Option<AppSearchMatch>; 6], usize) {
        let mut out = [None; 6];
        let mut count = 0usize;
        let q = self.search_str().trim();

        let matches_query = |name: &str| -> bool {
            if q.is_empty() {
                return true;
            }
            let nb = name.as_bytes();
            let qb = q.as_bytes();
            if qb.len() > nb.len() {
                return false;
            }
            let mut i = 0usize;
            while i + qb.len() <= nb.len() {
                let mut ok = true;
                let mut j = 0usize;
                while j < qb.len() {
                    if nb[i + j].to_ascii_lowercase() != qb[j].to_ascii_lowercase() {
                        ok = false;
                        break;
                    }
                    j += 1;
                }
                if ok {
                    return true;
                }
                i += 1;
            }
            false
        };

        // 1. Search all 6 Native N7 Kit `.app` bundles first
        for tile in &N7_TAB2_NATIVE_APPS {
            if count >= 6 {
                break;
            }
            if matches_query(tile.label) {
                out[count] = Some(AppSearchMatch {
                    label: tile.label,
                    icon: AppSearchIcon::NativeVector(tile.app),
                    action: LauncherHitAction::OpenNativeDotApp(tile.app),
                });
                count += 1;
            }
        }
        // 2. Search all 8 installed OS Home apps
        for (idx, meta) in HOME_APPS_META.iter().enumerate() {
            if count >= 6 {
                break;
            }
            if self.app_installed[idx] && matches_query(meta.name) {
                out[count] = Some(AppSearchMatch {
                    label: meta.name,
                    icon: AppSearchIcon::Asset(meta.icon),
                    action: meta.action,
                });
                count += 1;
            }
        }
        (out, count)
    }

    /// Stage-34: Transitions smoothly across `[ Far-Left Widgets (2) ] <-> [ Main Home (0) ] <-> [ Tab 2 (1) ]`!
    /// `delta > 0` = swipe left (move right), `delta < 0` = swipe right (move left toward Widgets!).
    pub fn swipe_horizontal(&mut self, delta: isize) -> bool {
        self.opened_group = None;
        self.context_menu_app = None;
        self.app_info_modal = None;
        self.search_focused = false;
        self.dragging_app = None;
        self.drag_hover_group = None;
        let next = if delta > 0 {
            match self.page {
                HOME_PAGE_WIDGETS => HOME_PAGE_MAIN,
                HOME_PAGE_MAIN => HOME_PAGE_TAB2,
                _ => HOME_PAGE_TAB2,
            }
        } else {
            match self.page {
                HOME_PAGE_TAB2 => HOME_PAGE_MAIN,
                HOME_PAGE_MAIN => HOME_PAGE_WIDGETS,
                _ => HOME_PAGE_WIDGETS,
            }
        };
        let changed = next != self.page;
        self.page = next;
        changed
    }

    /// Stage-34: Moves app slot `idx` (`0..8`) to Home Tab `0` (Main) or `1` (Tab 2)!
    pub fn move_app_to_tab(&mut self, idx: usize, tab: u8) -> bool {
        if idx < 8 && self.app_installed[idx] {
            self.app_tab[idx] = tab.min(1);
            self.context_menu_app = None;
            true
        } else {
            false
        }
    }

    /// Stage-34: Uninstalls app slot `idx` (`0..8`); protects core `Settings` (slot 7) from accidental deletion!
    pub fn uninstall_app(&mut self, idx: usize) -> bool {
        self.context_menu_app = None;
        if idx < 8 && idx != 7 && self.app_installed[idx] {
            self.app_installed[idx] = false;
            true
        } else {
            false
        }
    }
}

/// Metadata for each of the 8 movable Home Screen apps (for rendering, Long-Press & App Info!).
#[derive(Clone, Copy)]
pub struct HomeAppMeta {
    pub icon: AppIconAssetId,
    pub name: &'static str,
    pub package_id: &'static str,
    pub origin: &'static str,
    pub ram_mb: u32,
    pub protected_core: bool,
    pub action: LauncherHitAction,
}

pub const HOME_APPS_META: [HomeAppMeta; 8] = [
    HomeAppMeta {
        icon: AppIconAssetId::Camera,
        name: "Camera",
        package_id: "com.indie.camera",
        origin: "Sideloaded EL0",
        ram_mb: 24,
        protected_core: false,
        action: LauncherHitAction::LaunchIndieCamEl0,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Notes,
        name: "Notes",
        package_id: "com.nitrogen.notes",
        origin: "Sideloaded EL0",
        ram_mb: 14,
        protected_core: false,
        action: LauncherHitAction::SaveAndReadPersistentNote,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Files,
        name: "Files",
        package_id: "com.nitrogen.files",
        origin: "System Core",
        ram_mb: 16,
        protected_core: false,
        action: LauncherHitAction::RunNitrogenFsCoWDemo,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Photos,
        name: "Photos",
        package_id: "com.nitrogen.photos",
        origin: "System Core",
        ram_mb: 18,
        protected_core: false,
        action: LauncherHitAction::RunDirectorySweepDemo,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Music,
        name: "Music",
        package_id: "com.indie.music",
        origin: "Sideloaded",
        ram_mb: 14,
        protected_core: false,
        action: LauncherHitAction::RunEl0RansomwareDefense,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Calendar,
        name: "Calendar",
        package_id: "com.nitrogen.calendar",
        origin: "System Core",
        ram_mb: 10,
        protected_core: false,
        action: LauncherHitAction::RunEl0ExploitDefense,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Clock,
        name: "Clock",
        package_id: "com.nitrogen.clock",
        origin: "System Core",
        ram_mb: 10,
        protected_core: false,
        action: LauncherHitAction::RunFreezeResumeDemo,
    },
    HomeAppMeta {
        icon: AppIconAssetId::Settings,
        name: "Settings",
        package_id: "com.nitrogen.settings",
        origin: "System Core",
        ram_mb: 12,
        protected_core: true,
        action: LauncherHitAction::TriggerPermissionDemo,
    },
];

/// Semantic UI action produced when tapping the 360x640 Flagship Smartphone Home Screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherHitAction {
    LaunchIndieCamEl0,
    SaveAndReadPersistentNote,
    RunNitrogenFsCoWDemo,
    RunDirectorySweepDemo,
    RunEl0RansomwareDefense,
    RunEl0ExploitDefense,
    RunFreezeResumeDemo,
    TriggerPermissionDemo,
    LockScreen,
    OpenControlCenter,
    OpenNotifications,
    /// Stage-29: Open one of the 4 custom-named App Groups on Tab 2.
    OpenAppGroup(u8),
    /// Stage-29: Close expanded App Group back to the 2x2 Groups view.
    CloseAppGroup,
    /// Stage-29: Cycle Home pages via the bottom page-dot pill.
    ToggleAppsPage,
    /// Stage-34: Long-Press Context Pop-Up -> open `App Info` (Rincian APK) for slot `0..8`.
    ContextAppInfo(usize),
    /// Stage-34: Long-Press Context Pop-Up -> move app slot `0..8` to the other Home tab!
    ContextMoveApp(usize),
    /// Stage-34: Long-Press Context Pop-Up -> uninstall app slot `0..8`!
    ContextUninstallApp(usize),
    /// Stage-34: Dismiss active Long-Press Context Pop-Up or APK Info modal cleanly.
    DismissHomeOverlay,
    /// Stage-38: Gambar 3 Live Music Dynamic Island controls right on the Home Screen!
    MusicIslandPlayPause,
    MusicIslandOpenApp,
    MusicIslandSkipNext,
    /// Stage-52: Expanded Full Music Dynamic Island controls (after double-tap)!
    MusicIslandExpandOpenApp,
    MusicIslandScrubRatioX1000(u32),
    MusicIslandCollapse,
    /// Stage-48: Background Video Player Dynamic Island PiP (draggable duration pill + tap-to-reveal `-5s / Play / +5s`)!
    VideoIsland(video::VideoIslandAction),
    /// Stage-66: Directly launches any installed Native N7 Kit `.app` (`Calculator`, `Browser`, `Clock`, `Weather`, `NotesPro`, `AppManager`)!
    OpenNativeDotApp(ActiveApp),
    /// Stage-70: App Library Crystal Search Bar & On-Screen Touch QWERTY Keyboard actions!
    FocusAppSearch,
    ClearAppSearch,
    TypeAppSearchChar(u8),
    BackspaceAppSearch,
    DismissAppSearch,
    ReturnHome,
}

/// Stage-66: All 6 Native N7 Kit `.app` tiles displayed directly on Home Screen Tab 2!
pub struct N7Tab2AppTile {
    pub app: ActiveApp,
    pub label: &'static str,
    pub badge: &'static str,
    pub accent: Color,
    pub x: usize,
    pub y: usize,
}

/*
 KODE LAMA STAGE-66..89 (6 Native Tab 2 Apps 3x2 — DIKOMEN BUAT BELAJAR!):
 // pub const N7_TAB2_NATIVE_APPS: [N7Tab2AppTile; 6] = [ ... ];
 STAGE-90 UPGRADE: Diperluas menjadi 8 Native Apps dalam grid 4x2 rapi di dalam Crystal Glass Panel #1 (`y=100..264`),
 tanpa pernah tumpang tindih dengan Panel #2 App Groups (`y=282..512`)!
 */
pub const N7_TAB2_NATIVE_APPS: [N7Tab2AppTile; 8] = [
    N7Tab2AppTile {
        app: ActiveApp::Calculator,
        label: "Calculator",
        badge: "CALC",
        accent: Color::rgb(236, 91, 69),
        x: 18,
        y: 100,
    },
    N7Tab2AppTile {
        app: ActiveApp::Browser,
        label: "Browser",
        badge: "WEB",
        accent: Color::rgb(14, 165, 233),
        x: 100,
        y: 100,
    },
    N7Tab2AppTile {
        app: ActiveApp::Clock,
        label: "Clock",
        badge: "TIME",
        accent: Color::rgb(245, 158, 11),
        x: 182,
        y: 100,
    },
    N7Tab2AppTile {
        app: ActiveApp::Store,
        label: "Store",
        badge: "N7-PKG",
        accent: Color::rgb(16, 185, 129),
        x: 264,
        y: 100,
    },
    N7Tab2AppTile {
        app: ActiveApp::Weather,
        label: "Weather",
        badge: "SUN",
        accent: Color::rgb(59, 130, 246),
        x: 18,
        y: 186,
    },
    N7Tab2AppTile {
        app: ActiveApp::NotesPro,
        label: "NotesPro",
        badge: "N-DB",
        accent: Color::rgb(16, 185, 129),
        x: 100,
        y: 186,
    },
    N7Tab2AppTile {
        app: ActiveApp::AppManager,
        label: "AppMgr",
        badge: ".APP",
        accent: Color::rgb(139, 92, 246),
        x: 182,
        y: 186,
    },
    N7Tab2AppTile {
        app: ActiveApp::Chat,
        label: "Chat",
        badge: "WSS",
        accent: Color::rgb(88, 86, 214),
        x: 264,
        y: 186,
    },
];

/// Computes exact logical `(x, y)` of a home app icon slot `idx` on an explicit `page`
/// (`HOME_PAGE_MAIN` or `HOME_PAGE_TAB2`), enabling Stage-37 side-by-side adjacent page rendering!
pub fn home_app_slot_rect_for_page(
    apps_state: &HomeAppsState,
    page: u8,
    idx: usize,
) -> Option<(usize, usize)> {
    if idx >= 8 || !apps_state.app_installed[idx] {
        return None;
    }
    let xs = [34usize, 112, 190, 268];
    if page == HOME_PAGE_MAIN && apps_state.app_tab[idx] == 0 {
        let col = idx % 4;
        let row = idx / 4;
        let y = if row == 0 { 304 } else { 406 };
        Some((xs[col], y))
    } else if page == HOME_PAGE_TAB2 && apps_state.app_tab[idx] == 1 {
        let mut pos = 0usize;
        for i in 0..idx {
            if apps_state.app_installed[i] && apps_state.app_tab[i] == 1 {
                pos += 1;
            }
        }
        let col = pos % 4;
        let row = pos / 4;
        // Stage-70: Starts at `y = 96` neatly inside Large Crystal Panel #1 right below the Search Bar (`y = 46..82`)!
        let y = if row == 0 { 96 } else { 184 };
        Some((xs[col], y))
    } else {
        None
    }
}

/// Computes exact logical `(x, y)` of a home app icon slot `idx` on its currently active tab!
pub fn home_app_slot_rect(apps_state: &HomeAppsState, idx: usize) -> Option<(usize, usize)> {
    home_app_slot_rect_for_page(apps_state, apps_state.page, idx)
}

/// Computes exact logical `(mx, my, mw, mh)` of the small Haptic Touch Pop-Up right beside app `idx`!
pub fn home_context_menu_rect(apps_state: &HomeAppsState, idx: usize) -> (usize, usize, usize, usize) {
    let mw = 166usize;
    let mh = 114usize;
    let (ix, iy) = home_app_slot_rect(apps_state, idx).unwrap_or((112, 304));
    // Place pop-up right next to the app icon (right side for left cols, left side for right cols!)
    let mx = if ix < 180 {
        (ix + 58).min(360 - mw - 10)
    } else {
        ix.saturating_sub(mw + 6).max(10)
    };
    let my = iy.clamp(52, 640 - mh - 86);
    (mx, my, mw, mh)
}

/// Maps a touchscreen tap `(x, y)` on our 360x640 Stage-34 iOS 26 Liquid Glass Home Screen!
pub fn hit_test_launcher(x: u16, y: u16, modal_open: bool) -> Option<LauncherHitAction> {
    hit_test_launcher_with_apps(x, y, modal_open, &HomeAppsState::default_groups())
}

/// Stage-50: Single active Home Screen Dynamic Island owner chosen strictly by most-recent app history!
/// Guarantees Video PiP & Music Dynamic Island NEVER collide visually, on touch, or on audio, and that
/// entering any non-media app automatically closes ALL Dynamic Islands!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicIslandOwner {
    None,
    Music,
    Video,
}

/// Resolves which SINGLE Dynamic Island (if any) should be active system-wide (Home + ALL apps)!
/// Stage-91 Upgrade:
/// - Background **Music** or **Video PiP** now persists across **ANY non-media app** (`Settings`,
///   `Notes`, `Files`, `Camera`, `Store`, `Chat`, `Calculator`, `Browser`, etc.)!
/// - Mutual Audio Exclusivity: whichever media is actively `playing` owns the Dynamic Island; if both
///   are paused with active sessions, the more recent one in `recent_apps` wins cleanly!
pub fn resolve_dynamic_island_owner(
    recent_apps: &[Option<ActiveApp>; 4],
    recent_count: usize,
    music: &crate::audio::MusicState,
    video: &video::VideoPlayerState,
) -> DynamicIslandOwner {
    /*
     KODE LAMA STAGE-50..90 (MEMATIKAN DYNAMIC ISLAND SAAT BUKA APP NON-MEDIA — DIKOMEN BUAT BELAJAR!):
     // if n > 0 {
     //     if let Some(newest) = recent_apps[0] {
     //         if newest != ActiveApp::Music && newest != ActiveApp::Photos {
     //             return DynamicIslandOwner::None;
     //         }
     //     }
     // }
     // KENAPA DIUBAH DI STAGE-91 (REQUEST USER):
     // Dynamic Island Video PiP & Music background HARUS tetap berjalan & tampil di aplikasi mana pun
     // (seperti iOS flagship nyata!), dan hanya berganti/berhenti saat user memutar media lain
     // (putar Video -> Music berhenti; putar Music -> Video berhenti!).
     */
    let music_ready = music.show_in_dynamic_island();
    let video_ready = video.show_in_dynamic_island();

    // 1. If ONLY one media source is actively playing, it exclusively owns the Dynamic Island!
    if video_ready && video.playing && !music.playing {
        return DynamicIslandOwner::Video;
    }
    if music_ready && music.playing && !video.playing {
        return DynamicIslandOwner::Music;
    }

    // 2. Otherwise consult MRU history (ignoring non-media apps in between so background media persists!).
    let n = recent_count.min(4);
    for i in 0..n {
        match recent_apps[i] {
            Some(ActiveApp::Music) if music_ready => return DynamicIslandOwner::Music,
            Some(ActiveApp::Photos) if video_ready => return DynamicIslandOwner::Video,
            _ => {}
        }
    }

    // 3. Direct fallback when recent_apps doesn't list the media app (e.g. after opening >4 other apps!)
    if video_ready {
        DynamicIslandOwner::Video
    } else if music_ready {
        DynamicIslandOwner::Music
    } else {
        DynamicIslandOwner::None
    }
}

/// Stage-48: Media-aware Home Screen hit-tester supporting BOTH Background Video Dynamic Island PiP
/// (draggable duration pill + tap-to-reveal `-5s / Play-Pause / +5s`) AND Music Dynamic Island!
pub fn hit_test_launcher_with_media(
    x: u16,
    y: u16,
    modal_open: bool,
    apps_state: &HomeAppsState,
    music: &crate::audio::MusicState,
    video: &video::VideoPlayerState,
) -> Option<LauncherHitAction> {
    let owner = if video.show_in_dynamic_island() {
        DynamicIslandOwner::Video
    } else if music.show_in_dynamic_island() {
        DynamicIslandOwner::Music
    } else {
        DynamicIslandOwner::None
    };
    hit_test_launcher_with_owner(x, y, modal_open, apps_state, music, video, owner)
}

/// Stage-50: Single-owner media-aware Home Screen hit-tester — ONLY routes touches to the active
/// `DynamicIslandOwner` chosen by most-recent history, eliminating Video vs Music touch collisions!
pub fn hit_test_launcher_with_owner(
    x: u16,
    y: u16,
    modal_open: bool,
    apps_state: &HomeAppsState,
    music: &crate::audio::MusicState,
    video: &video::VideoPlayerState,
    owner: DynamicIslandOwner,
) -> Option<LauncherHitAction> {
    if !modal_open
        && apps_state.app_info_modal.is_none()
        && apps_state.context_menu_app.is_none()
        && owner == DynamicIslandOwner::Video
        && video.show_in_dynamic_island()
    {
        if let Some(va) = video::hit_test_dynamic_island_video_pip(video, x, y) {
            return Some(LauncherHitAction::VideoIsland(va));
        }
    }
    if owner == DynamicIslandOwner::Music {
        hit_test_launcher_full(x, y, modal_open, apps_state, music)
    } else {
        let idle_music = crate::audio::MusicState::default_library();
        hit_test_launcher_full(x, y, modal_open, apps_state, &idle_music)
    }
}

/// Stage-38: Context-aware Home Screen hit-tester including the interactive Music Dynamic Island (Gambar 3)!
pub fn hit_test_launcher_full(
    x: u16,
    y: u16,
    modal_open: bool,
    apps_state: &HomeAppsState,
    music: &crate::audio::MusicState,
) -> Option<LauncherHitAction> {
    if !modal_open
        && apps_state.app_info_modal.is_none()
        && apps_state.context_menu_app.is_none()
        && music.show_in_dynamic_island()
    {
        let ux = usize::from(x);
        let uy = usize::from(y);
        // Stage-52: Double-Tap Expanded Full Music Dynamic Island hitboxes (matches user mockup!)
        if music.island_expanded {
            if (music::MUSIC_ISLAND_CARD_X..=music::MUSIC_ISLAND_CARD_X + music::MUSIC_ISLAND_CARD_W)
                .contains(&ux)
                && (music::MUSIC_ISLAND_CARD_Y
                    ..=music::MUSIC_ISLAND_CARD_Y + music::MUSIC_ISLAND_CARD_H)
                    .contains(&uy)
            {
                // 1. Bottom Draggable Duration Scrubber Pill (`y = 124..176`)
                if (124..=176).contains(&uy) && (64..=296).contains(&ux) {
                    return Some(LauncherHitAction::MusicIslandScrubRatioX1000(
                        music::music_island_scrub_ratio_for_x(x),
                    ));
                }
                // 2. Top-Left Album Art Thumbnail -> opens full-screen Music app!
                if (16..=114).contains(&uy) && (68..=164).contains(&ux) {
                    return Some(LauncherHitAction::MusicIslandExpandOpenApp);
                }
                // 3. Top-Right Animated Pill (`x = 170..294, y = 70..114`): Play/Pause + Visualizer | Skip Next
                if (70..=114).contains(&uy) && (170..=294).contains(&ux) {
                    if ux >= 262 {
                        return Some(LauncherHitAction::MusicIslandSkipNext);
                    }
                    return Some(LauncherHitAction::MusicIslandPlayPause);
                }
                // 4. Tapping header title/artist collapses back to compact pill!
                return Some(LauncherHitAction::MusicIslandCollapse);
            }
            // Tapping anywhere outside the expanded Music Dynamic Island collapses it cleanly!
            return Some(LauncherHitAction::MusicIslandCollapse);
        }
        // Compact Music Dynamic Island (`y <= 44`)
        if y <= 44 {
            if (66..104).contains(&ux) {
                return Some(LauncherHitAction::MusicIslandPlayPause);
            } else if (104..256).contains(&ux) {
                return Some(LauncherHitAction::MusicIslandOpenApp);
            } else if (256..294).contains(&ux) {
                return Some(LauncherHitAction::MusicIslandSkipNext);
            } else if ux < 66 {
                return Some(LauncherHitAction::OpenNotifications);
            } else {
                return Some(LauncherHitAction::OpenControlCenter);
            }
        }
    }
    hit_test_launcher_with_apps(x, y, modal_open, apps_state)
}

/// Context-aware Stage-34 Home Screen hit-tester supporting Far-Left Widgets, Movable Apps,
/// Custom App Groups, Long-Press Context Pop-Up & APK Info Modal!
pub fn hit_test_launcher_with_apps(
    x: u16,
    y: u16,
    modal_open: bool,
    apps_state: &HomeAppsState,
) -> Option<LauncherHitAction> {
    if modal_open || y >= 618 {
        return Some(LauncherHitAction::ReturnHome);
    }
    let x = usize::from(x);
    let y = usize::from(y);

    // 0a. Stage-34: If APK Details (`App Info`) modal is open, any tap closes it cleanly!
    if apps_state.app_info_modal.is_some() {
        return Some(LauncherHitAction::DismissHomeOverlay);
    }

    // 0b. Stage-34: If Long-Press small pop-up menu is open next to an app icon, hit-test its 3 items!
    if let Some(app_idx) = apps_state.context_menu_app {
        let (mx, my, mw, mh) = home_context_menu_rect(apps_state, app_idx);
        if (mx..mx + mw).contains(&x) && (my..my + mh).contains(&y) {
            let row = (y - my) / 38;
            return match row {
                0 => Some(LauncherHitAction::ContextAppInfo(app_idx)),
                1 => Some(LauncherHitAction::ContextMoveApp(app_idx)),
                _ => Some(LauncherHitAction::ContextUninstallApp(app_idx)),
            };
        }
        return Some(LauncherHitAction::DismissHomeOverlay);
    }

    // 1. Top Frameless iOS Status Bar (`y = 0..40`): Left -> Notifs, Center Dynamic Island -> Lock, Right -> Control Center
    if y <= 40 {
        if x < 120 {
            return Some(LauncherHitAction::OpenNotifications);
        } else if (120..240).contains(&x) {
            return Some(LauncherHitAction::LockScreen);
        } else {
            return Some(LauncherHitAction::OpenControlCenter);
        }
    }

    // 2. Bottom iOS 26 Page Dots / Search Pill (`y = 514..544`, centered) -> cycle pages!
    if (514..544).contains(&y) && (90..270).contains(&x) {
        return Some(LauncherHitAction::ToggleAppsPage);
    }

    // 3. Far-Left Widgets List (`page == 2`)
    if apps_state.page == HOME_PAGE_WIDGETS {
        // Tapping Clock/Battery/Security widget opens Settings or Control Center; dock still works below!
        if (348..454).contains(&y) && (14..346).contains(&x) {
            return Some(LauncherHitAction::TriggerPermissionDemo);
        }
        if (466..540).contains(&y) && (14..346).contains(&x) {
            return Some(LauncherHitAction::RunNitrogenFsCoWDemo);
        }
    } else if let Some(grp_idx) = apps_state.opened_group {
        // Expanded Custom App Group overlay
        if (278..514).contains(&y) && (12..348).contains(&x) {
            if y < 316 && x < 130 {
                return Some(LauncherHitAction::CloseAppGroup);
            }
            let col = if (26..96).contains(&x) {
                Some(0usize)
            } else if (104..174).contains(&x) {
                Some(1usize)
            } else if (184..254).contains(&x) {
                Some(2usize)
            } else if (262..332).contains(&x) {
                Some(3usize)
            } else {
                None
            };
            if let Some(c) = col {
                if (330..440).contains(&y) {
                    let g = &apps_state.groups[(grp_idx as usize).min(3)];
                    return Some(action_for_asset_icon(g.icons[c]));
                }
            }
            return None;
        }
    } else if apps_state.page == HOME_PAGE_TAB2 {
        // Stage-70: 1. Top Crystal Search Bar (`x = 16..344, y = 46..82 dp`)!
        if (46..=82).contains(&y) && (16..=344).contains(&x) {
            if (apps_state.search_len > 0 || apps_state.search_focused) && x >= 304 {
                return Some(LauncherHitAction::ClearAppSearch);
            }
            return Some(LauncherHitAction::FocusAppSearch);
        }

        // Stage-70: 2. Active Live App Search Overlay (Filtered 3x2 Results + Crystal Touch QWERTY!)
        if apps_state.search_focused || apps_state.search_len > 0 {
            if apps_state.search_focused && (406..=538).contains(&y) {
                return hit_test_home_search_keyboard(x, y);
            }
            if (92..=392).contains(&y) && (16..=344).contains(&x) {
                let (matches, cnt) = apps_state.search_results();
                for (i, item) in matches.iter().take(cnt).enumerate() {
                    if let Some(m) = item {
                        let col = i % 3;
                        let row = i / 3;
                        let tx = 24 + col * 108;
                        let ty = 104 + row * 94;
                        if (tx..tx + 96).contains(&x) && (ty..ty + 84).contains(&y) {
                            return Some(m.action);
                        }
                    }
                }
            }
            return Some(LauncherHitAction::DismissAppSearch);
        }

        // 3. Normal App Library / Large Crystal Glass Panel Dock:
        //    Moved apps (`y = 96..266`), Stage-66 Native N7 Kit `.app` grid (`y = 100..266`),
        //    then 2x2 Large Crystal Glass App Groups (`y = 302..510`)!
        if let Some(idx) = hit_test_home_icon_for_state(x as u16, y as u16, apps_state) {
            return Some(HOME_APPS_META[idx].action);
        }
        let has_moved = (0..8).any(|i| apps_state.app_installed[i] && apps_state.app_tab[i] == 1);
        if !has_moved {
            for tile in &N7_TAB2_NATIVE_APPS {
                if (tile.x..tile.x + 80).contains(&x) && (tile.y..tile.y + 78).contains(&y) {
                    return Some(LauncherHitAction::OpenNativeDotApp(tile.app));
                }
            }
        }
        if let Some(grp_id) = HomeAppsState::hit_test_group_panel(x as u16, y as u16) {
            return Some(LauncherHitAction::OpenAppGroup(grp_id));
        }
    } else {
        // Main Home Screen (`page == 0`): Floating iOS 26 App Icons directly on wallpaper!
        if let Some(idx) = hit_test_home_icon_for_state(x as u16, y as u16, apps_state) {
            return Some(HOME_APPS_META[idx].action);
        }
    }

    // 4. Bottom Floating iOS 26 Liquid Glass Dock (`y = 548..616`)
    if (548..618).contains(&y) {
        if (28..92).contains(&x) {
            return Some(LauncherHitAction::RunFreezeResumeDemo);
        } else if (108..172).contains(&x) {
            return Some(LauncherHitAction::SaveAndReadPersistentNote);
        } else if (188..252).contains(&x) {
            return Some(LauncherHitAction::LaunchIndieCamEl0);
        } else if (268..332).contains(&x) {
            return Some(LauncherHitAction::RunNitrogenFsCoWDemo);
        }
    }

    None
}

/// Stage-70: Hit-tests the compact Crystal Touch QWERTY Keyboard (`y = 406..538 dp`) on App Library Search!
fn hit_test_home_search_keyboard(x: usize, y: usize) -> Option<LauncherHitAction> {
    const R1: &[u8] = b"qwertyuiop";
    const R2: &[u8] = b"asdfghjkl";
    const R3: &[u8] = b"zxcvbnm";
    if (412..=440).contains(&y) && (10..350).contains(&x) {
        let idx = ((x - 10) / 34).min(R1.len() - 1);
        return Some(LauncherHitAction::TypeAppSearchChar(R1[idx]));
    }
    if (444..=472).contains(&y) && (27..333).contains(&x) {
        let idx = ((x - 27) / 34).min(R2.len() - 1);
        return Some(LauncherHitAction::TypeAppSearchChar(R2[idx]));
    }
    if (476..=504).contains(&y) {
        if (27..265).contains(&x) {
            let idx = ((x - 27) / 34).min(R3.len() - 1);
            return Some(LauncherHitAction::TypeAppSearchChar(R3[idx]));
        }
        if (270..=350).contains(&x) {
            return Some(LauncherHitAction::BackspaceAppSearch);
        }
    }
    if (508..=536).contains(&y) {
        if (14..=104).contains(&x) {
            return Some(LauncherHitAction::ClearAppSearch);
        }
        if (110..=250).contains(&x) {
            return Some(LauncherHitAction::TypeAppSearchChar(b' '));
        }
        if (256..=346).contains(&x) {
            return Some(LauncherHitAction::DismissAppSearch);
        }
    }
    None
}

const fn action_for_asset_icon(icon: AppIconAssetId) -> LauncherHitAction {
    match icon {
        // KODE LAMA STAGE-29..45: AppIconAssetId::Camera | AppIconAssetId::Photos => LauncherHitAction::LaunchIndieCamEl0,
        // KENAPA DIGANTI DI STAGE-46: Ikon `Photos` di App Groups kini langsung membuka native `ActiveApp::Photos`!
        AppIconAssetId::Camera => LauncherHitAction::LaunchIndieCamEl0,
        AppIconAssetId::Photos => LauncherHitAction::RunDirectorySweepDemo,
        AppIconAssetId::Notes | AppIconAssetId::Message => LauncherHitAction::SaveAndReadPersistentNote,
        AppIconAssetId::Files => LauncherHitAction::RunNitrogenFsCoWDemo,
        AppIconAssetId::Shield => LauncherHitAction::RunDirectorySweepDemo,
        AppIconAssetId::Guard | AppIconAssetId::Music => LauncherHitAction::RunEl0RansomwareDefense,
        AppIconAssetId::Vault | AppIconAssetId::Calendar => LauncherHitAction::RunEl0ExploitDefense,
        AppIconAssetId::Tasks | AppIconAssetId::Clock | AppIconAssetId::Call => {
            LauncherHitAction::RunFreezeResumeDemo
        }
        AppIconAssetId::Settings => LauncherHitAction::TriggerPermissionDemo,
    }
}

/// Hit-tests the interactive Stage-12/14 First-Use Permission Pop-Up (`[ ALLOW ]` vs `[ DENY ]`).
pub fn hit_test_permission_popup(x: u16, y: u16) -> Option<bool> {
    let x = usize::from(x);
    let y = usize::from(y);
    if !(312..362).contains(&y) {
        return None;
    }
    if (28..170).contains(&x) {
        Some(true)
    } else if (190..332).contains(&x) {
        Some(false)
    } else {
        None
    }
}

/// Draws a sleek rounded card with subtle border.
pub fn draw_card(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    border: Color,
    fill: Color,
) {
    canvas.fill_rounded_rect(x, y, w, h, 14, border);
    if w > 2 && h > 2 {
        canvas.fill_rounded_rect(x + 1, y + 1, w - 2, h - 2, 13, fill);
    }
}

/// Formats `(hour, minute)` derived from base time `12:06` + live `uptime_ms` into `"HH:MM"`.
pub fn format_clock_hhmm(uptime_ms: u64) -> [u8; 5] {
    let total_mins = (12 * 60 + 6 + (uptime_ms / 60_000)) % (24 * 60);
    let hh = (total_mins / 60) as u8;
    let mm = (total_mins % 60) as u8;
    [
        b'0' + (hh / 10),
        b'0' + (hh % 10),
        b':',
        b'0' + (mm / 10),
        b'0' + (mm % 10),
    ]
}

/// Renders the Stage-14 Flagship Smartphone Home Screen (360x640 Portrait, Gesture-Only!).
pub fn render_mobile_launcher(
    canvas: &mut FramebufferCanvas<'_>,
    battery_pct: u8,
    guard_active: bool,
    ram_mib: u64,
) {
    render_mobile_launcher_with_time(canvas, battery_pct, guard_active, ram_mib, 0);
}

/// Renders the Stage-14 Flagship Home Screen with live hardware clock from `uptime_ms`.
pub fn render_mobile_launcher_with_time(
    canvas: &mut FramebufferCanvas<'_>,
    battery_pct: u8,
    guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
) {
    let mut quick = SystemQuickState::default_nominal();
    quick.battery_pct = battery_pct;
    render_mobile_launcher_with_state(canvas, guard_active, ram_mib, uptime_ms, &quick);
}

/// Stage-29/34: Returns the Home Screen app slot index (`0..=7`) on the active tab for press-scale & Long-Press!
pub fn hit_test_home_icon_for_state(x: u16, y: u16, apps_state: &HomeAppsState) -> Option<usize> {
    if apps_state.opened_group.is_some() || apps_state.context_menu_app.is_some() || apps_state.app_info_modal.is_some() {
        return None;
    }
    let x = usize::from(x);
    let y = usize::from(y);
    for idx in 0..8usize {
        if let Some((ix, iy)) = home_app_slot_rect(apps_state, idx) {
            if x >= ix.saturating_sub(8) && x <= ix + 60 && y >= iy.saturating_sub(6) && y <= iy + 84 {
                return Some(idx);
            }
        }
    }
    None
}

/// Stage-29: Backwards-compatible Home Screen icon index (`0..=7`) on default Main Home tab.
pub fn hit_test_home_icon_index(x: u16, y: u16) -> Option<usize> {
    hit_test_home_icon_for_state(x, y, &HomeAppsState::default_groups())
}

/// Stage-28: Returns the 3x4 Glass Passcode Keypad index (`0..=9` digits, `10`=Clear, `11`=Delete)
/// for instant tactile press highlight on `TouchDown`.
pub fn hit_test_lock_keypad_index(x: u16, y: u16) -> Option<u8> {
    match hit_test_active_app(ActiveApp::LockScreen, x, y)? {
        InAppAction::PinDigit(d) => Some(d),
        InAppAction::PinClear => Some(10),
        InAppAction::PinBack => Some(11),
        _ => None,
    }
}

/// Stage-28/30 Power Up Screen: Pure OLED bloom + NitrogenOS Emblem scaled cleanly to FHD 3x (ZERO boot logs!).
pub fn render_powerup_screen(canvas: &mut FramebufferCanvas<'_>, motion: &UiMotionFrame) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    // Deep OLED black canvas
    canvas.clear(Color::rgb(3, 5, 11));

    let p = motion.powerup_bloom.clamp(0, SPRING_SCALE);
    if p <= 0 {
        return;
    }

    let cx = (w / 2) as isize;
    let cy = (h / 2 - 22 * s) as isize;
    // Ambient sapphire + cyan radial screen-wake bloom
    let glow_r = (90 + (p * 110) / SPRING_SCALE) * (s as i32);
    let glow_a = ((p * 82) / SPRING_SCALE).clamp(0, 255) as u8;
    canvas.draw_radial_glow(cx, cy, glow_r as isize, Color::rgb(37, 99, 235), glow_a);
    canvas.draw_radial_glow(
        cx,
        cy - (10 * s) as isize,
        ((glow_r * 65) / 100) as isize,
        Color::NITROGEN_ACCENT,
        glow_a / 2,
    );

    // Custom packed 144x144 NitrogenOS Emblem (smooth bilinear!) or procedural SDF Glass Emblem
    let emblem_r = ((34 + (p * 12) / SPRING_SCALE).clamp(24, 54) as usize) * s;
    let emblem_a = ((p * 255) / SPRING_SCALE).clamp(0, 255) as u8;
    if !assets::draw_boot_emblem_if_present(canvas, w / 2, h / 2 - 22 * s, emblem_r * 2, emblem_a) {
        canvas.draw_nitrogen_boot_emblem(
            w / 2,
            h / 2 - 22 * s,
            emblem_r,
            emblem_a,
            motion.emblem_sweep_x * (s as isize),
        );
    }

    // Clean TrueType AA wordmark fading in softly once emblem nears peak scale
    if p > 380 {
        let txt_a = (((p - 380) * 230) / 620).clamp(0, 230) as u8;
        let lw = w / s;
        let lh = h / s;
        draw_ui_text_centered(
            canvas,
            0,
            lw,
            lh / 2 + 44,
            "NitrogenOS",
            UiFontSize::Medium,
            Color::TEXT_PRIMARY,
            txt_a,
            false,
        );
    }
}

/// Stage-19/28 Flagship Home Screen renderer (backwards-compatible wrapper with settled motion).
pub fn render_mobile_launcher_with_state(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
) {
    render_mobile_launcher_with_motion(
        canvas,
        guard_active,
        ram_mib,
        uptime_ms,
        quick,
        &UiMotionFrame::settled_home(),
    );
}

/// Stage-29 Home Screen renderer matching Gambar 1 (`ICON` pill + Liquid Glass `CLOCK` + swipeable
/// `ALL APPs here` with custom-named Groups + `QUICK APPs` Glass Dock!).
pub fn render_mobile_launcher_with_motion(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
    motion: &UiMotionFrame,
) {
    render_mobile_launcher_full(
        canvas,
        guard_active,
        ram_mib,
        uptime_ms,
        quick,
        motion,
        &HomeAppsState::default_groups(),
        0,
    );
}

/// Full Stage-34 Modern iOS 26 Liquid Glass Home Screen renderer:
/// - Frameless iOS Status Bar (Time left, sleek Dynamic Island center, Signal + Wi-Fi + **Battery %** + Battery Icon right!)
/// - **Far-Left Widgets List (`page == 2`)**: Full iOS Today View widgets when swiping right to the far left!
/// - **Main Home (`page == 0`)**: Sleek Liquid Glass **Clock Widget** on top + **Floating iOS App Icons** directly on
///   wallpaper (NO clunky outer box!) + frosted Search/Page-Dots Pill + Floating Liquid Glass Dock!
/// - **Tab 2 (`page == 1`)**: Apps moved to Tab 2 + floating translucent iOS App Groups!
/// - **Long-Press Haptic Context Pop-Up** right next to any app icon (`App Info`, `Move to Tab`, `Uninstall`) + APK Details sheet!
#[allow(clippy::too_many_arguments)]
pub fn render_mobile_launcher_full(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
    motion: &UiMotionFrame,
    apps_state: &HomeAppsState,
    notif_count: usize,
) {
    render_mobile_launcher_with_music(
        canvas,
        guard_active,
        ram_mib,
        uptime_ms,
        quick,
        motion,
        apps_state,
        notif_count,
        None,
    );
}

/// Stage-40: Ultra-fast Dirty-Rect Top Bar Renderer (`y = 0..44 dp` ONLY = 6.8% of FHD screen!)
/// Redraws ONLY the Frameless Status Bar + Jet-Black Reactive Music Dynamic Island without
/// re-rendering the wallpaper, Clock Widget, icons, or Dock!
pub fn render_home_status_bar_only(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    uptime_ms: u64,
    quick: &SystemQuickState,
    notif_count: usize,
    music_state: Option<&crate::audio::MusicState>,
) {
    let clock_bytes = format_clock_hhmm(uptime_ms);
    let clock_str = core::str::from_utf8(&clock_bytes).unwrap_or("12:06");
    draw_ios_frameless_status_bar(canvas, clock_str, guard_active, quick, notif_count > 0, music_state);
}

/// Stage-42: True Dual-Layer Foreground-Only Home Page Renderer!
/// Draws ONLY the swipeable middle foreground objects (`Clock Widget`, `App Icons`, `App Folders`,
/// or `Widgets Cards`) onto a pre-seeded transparent canvas (`alpha byte == 0x00`) WITHOUT drawing
/// the wallpaper, Status Bar, Page Dots, or Dock — so Layer 0 Wallpaper stays 100% STATIC & UNCUT!
#[allow(clippy::too_many_arguments)]
pub fn render_home_page_foreground_only(
    canvas: &mut FramebufferCanvas<'_>,
    page: u8,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
    apps_state: &HomeAppsState,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let lh = canvas.height() / s;
    if lw < 240 || lh < 544 {
        return;
    }
    let clock_bytes = format_clock_hhmm(uptime_ms);
    let clock_str = core::str::from_utf8(&clock_bytes).unwrap_or("12:06");
    let settled = UiMotionFrame::settled_home();
    let mut pg_apps = *apps_state;
    pg_apps.page = page;
    pg_apps.opened_group = None;
    pg_apps.context_menu_app = None;
    pg_apps.app_info_modal = None;
    match page {
        HOME_PAGE_WIDGETS => draw_widgets_today_page(canvas, clock_str, quick, ram_mib, 0),
        HOME_PAGE_MAIN => draw_home_main_page(canvas, clock_str, quick, &settled, &pg_apps, 0),
        _ => draw_home_tab2_page(canvas, &settled, &pg_apps, 0),
    }
}

/// Stage-46: Returns adaptive Liquid Glass `(tint, alpha)` for Home Screen chrome, dock & widgets
/// in Light Mode (`false` = icy frosted white-silver) vs Dark Mode (`true` = smoked obsidian glass)!
#[inline]
const fn home_glass_tint(dark_mode: bool) -> (Color, u8) {
    if dark_mode {
        (Color::rgb(14, 20, 34), 124)
    } else {
        (Color::rgb(235, 244, 255), 40)
    }
}

/// Stage-42: Draws ONLY the static Home Screen chrome (Status Bar + Dynamic Island + Page Dots Pill +
/// Floating Liquid Glass Dock + Home Indicator) ON TOP OF the static Layer 0 Wallpaper!
#[allow(clippy::too_many_arguments)]
pub fn render_home_static_chrome_only(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    uptime_ms: u64,
    quick: &SystemQuickState,
    apps_state: &HomeAppsState,
    notif_count: usize,
    music_state: Option<&crate::audio::MusicState>,
) {
    render_home_static_chrome_with_video(
        canvas,
        guard_active,
        uptime_ms,
        quick,
        apps_state,
        notif_count,
        music_state,
        None,
    );
}

/// Stage-48: Draws static Home Screen chrome + optional Background Video Dynamic Island PiP overlay!
#[allow(clippy::too_many_arguments)]
pub fn render_home_static_chrome_with_video(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    uptime_ms: u64,
    quick: &SystemQuickState,
    apps_state: &HomeAppsState,
    notif_count: usize,
    music_state: Option<&crate::audio::MusicState>,
    video_state: Option<&video::VideoPlayerState>,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let (glass_tint, glass_alpha) = home_glass_tint(quick.dark_mode);
    let clock_bytes = format_clock_hhmm(uptime_ms);
    let clock_str = core::str::from_utf8(&clock_bytes).unwrap_or("12:06");

    let video_in_island = video_state.map(|v| v.show_in_dynamic_island()).unwrap_or(false);
    let music_expanded_island = music_state
        .map(|m| m.show_in_dynamic_island() && m.island_expanded)
        .unwrap_or(false);
    draw_ios_frameless_status_bar(
        canvas,
        clock_str,
        guard_active,
        quick,
        notif_count > 0,
        if video_in_island || music_expanded_island {
            None
        } else {
            music_state
        },
    );

    if lw >= 240 && lh >= 544 {
        draw_crystal_page_dots_pill(canvas, lw, apps_state.page, glass_tint, glass_alpha);
    }

    if lw >= 340 && lh >= 620 {
        let dock_y = 548usize.min(lh - 70);
        canvas.draw_glass_panel(
            14 * s,
            dock_y * s,
            (lw - 28) * s,
            64 * s,
            28 * s,
            glass_tint,
            glass_alpha,
            2,
        );
        let quick_icons = [
            AppIconAssetId::Call,
            AppIconAssetId::Message,
            AppIconAssetId::Camera,
            AppIconAssetId::Files,
        ];
        let qx = [36usize, 114, 192, 270];
        for (i, &icon_id) in quick_icons.iter().enumerate() {
            draw_quick_dock_icon(canvas, qx[i], dock_y + 8, icon_id);
        }
    }

    if let Some(v) = video_state {
        if v.show_in_dynamic_island() {
            video::render_dynamic_island_video_pip(canvas, v, quick);
        }
    } else if let Some(m) = music_state {
        if m.show_in_dynamic_island() && m.island_expanded {
            music::render_expanded_music_dynamic_island(canvas, m);
        } else {
            let qr = store_chat::current_chat_quick_reply();
            if qr.active {
                store_chat::render_chat_quick_reply_island(canvas, qr.sender_str(), qr.preview_str());
            }
        }
    } else {
        let qr = store_chat::current_chat_quick_reply();
        if qr.active {
            store_chat::render_chat_quick_reply_island(canvas, qr.sender_str(), qr.preview_str());
        }
    }

    if lw >= 160 && lh >= 24 {
        let bar_w = 132 * s;
        let bar_x = (w - bar_w) / 2;
        canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, HOME_PILL, 210);
    }
    apply_brightness_overlay(canvas, quick.brightness_pct);
}

/// Stage-44: Resolution-independent pre-freeze app preview surface (`540x960` HD VRAM on ARM64,
/// or `90x144` lightweight fallback on host unit tests!).
#[derive(Clone, Copy)]
pub struct PreviewSurface<'a> {
    pub pixels: &'a [u32],
    pub width: usize,
    pub height: usize,
}

impl<'a> PreviewSurface<'a> {
    pub const fn from_legacy(thumb: &'a [u32; PREVIEW_W * PREVIEW_H]) -> Self {
        Self {
            pixels: thumb,
            width: PREVIEW_W,
            height: PREVIEW_H,
        }
    }
}

/// Stage-42/44: Backwards-compatible wrapper forwarding legacy `90x144` thumbs to HD full-bleed renderer.
pub fn render_switcher_single_card_foreground_only(
    canvas: &mut FramebufferCanvas<'_>,
    snap: &AppSessionSnapshot,
    thumb: Option<&[u32; PREVIEW_W * PREVIEW_H]>,
) {
    render_switcher_single_card_foreground_only_hd(
        canvas,
        snap,
        thumb.map(PreviewSurface::from_legacy),
    );
}

/// Stage-44: Pure Foreground-Only Renderer for ONE PreviewScreen Switcher Card (`x = 34..326 dp`,
/// `y = 42..502 dp`, `r = 24 dp`) with **FULL-BLEED ROUNDED BILINEAR HD `540x960` APP SNAPSHOT**!
/// Fills 100% of the rounded bubble edge-to-edge with zero jagged pixels & crisp iOS specular glass rim!
pub fn render_switcher_single_card_foreground_only_hd(
    canvas: &mut FramebufferCanvas<'_>,
    snap: &AppSessionSnapshot,
    surface: Option<PreviewSurface<'_>>,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let card_top_dp = 42usize;

    if let Some(sel_app) = snap.selected_recent_app() {
        let hdr_x = 36usize;
        let hdr_y = card_top_dp - 28;
        let bg_tag = snap.selected_recent_bg_tag();
        let dot_col = if bg_tag.allows_bg_run() {
            Color::rgb(237, 110, 77)
        } else {
            Color::SAFE_EMERALD
        };
        canvas.fill_rounded_rect(hdr_x * s, (hdr_y + 6) * s, 6 * s, 6 * s, 3 * s, dot_col);
        let app_name = app_human_name(sel_app);
        draw_ui_text(canvas, hdr_x + 12, hdr_y, app_name, UiFontSize::Medium, Color::TEXT_PRIMARY, 250, true);

        let name_w_dp = if s >= 2 {
            crate::drivers::font_atlas::font_for_tier(UiFontSize::Medium).measure_width(app_name) / s
        } else {
            measure_modern_text(app_name)
        };
        let badge_x = (hdr_x + 18 + name_w_dp).min(lw.saturating_sub(148));
        let badge_bg = if bg_tag.allows_bg_run() {
            Color::rgb(236, 91, 69)
        } else {
            Color::rgb(22, 42, 38)
        };
        let badge_fg = if bg_tag.allows_bg_run() {
            Color::TEXT_PRIMARY
        } else {
            Color::SAFE_EMERALD
        };
        canvas.fill_rounded_rect_alpha(badge_x * s, (hdr_y + 2) * s, 72 * s, 16 * s, 8 * s, badge_bg, 200);
        draw_ui_text_centered(
            canvas,
            badge_x,
            72,
            hdr_y + 4,
            bg_tag.badge_label(),
            UiFontSize::Small,
            badge_fg,
            245,
            false,
        );

        let app_mb = app_ram_usage_mb(sel_app);
        let mut rbuf = [0u8; 32];
        let mut rlen = 0usize;
        rlen = push_u32_ascii(&mut rbuf, rlen, app_mb);
        rlen = push_str_ascii(&mut rbuf, rlen, " MB");
        let ram_str = core::str::from_utf8(&rbuf[..rlen]).unwrap_or("16 MB");
        let ram_w_dp = if s >= 2 {
            crate::drivers::font_atlas::font_for_tier(UiFontSize::Small).measure_width(ram_str) / s
        } else {
            measure_modern_text(ram_str)
        };
        let rx = (324usize.saturating_sub(ram_w_dp)).clamp(160, lw.saturating_sub(24));
        draw_ui_text(canvas, rx, hdr_y + 5, ram_str, UiFontSize::Small, Color::NITROGEN_ACCENT, 255, false);

        /*
         KODE LAMA STAGE-42/43 (INSET 11 DP + KOTAK SIKU + 90x144 NEAREST-NEIGHBOR — DIKOMEN BUAT BELAJAR!):
         // canvas.draw_glass_panel(34 * s, card_top_dp * s, 292 * s, 460 * s, 24 * s, ...);
         // blit_preview_scaled_clipped(canvas, inner_x, (card_top_dp + 12) * s, 270 * s, 432 * s, t);
         //
         // KENAPA DIGANTI DI STAGE-44:
         // 1. Thumbnail 90x144 yang diperbesar 9.7x nearest-neighbor terlihat sangat patah-patah/pecah!
         // 2. Inset 11 dp tanpa rounded corner membuat preview tidak memenuhi bubble rounded kartu!
         // Sekarang memakai snapshot HD `540x960` (2x2 box-averaged) + `blit_preview_rounded_bilinear`
         // yang mengisi 100% bubble `292x460 dp` (`r = 24 dp`) dengan sudut melengkung halus & rim kaca!
         */
        let card_x = 34 * s;
        let card_y = card_top_dp * s;
        let card_w = 292 * s;
        let card_h = 460 * s;
        let card_r = 24 * s;
        if let Some(surf) = surface {
            // Soft outer elevation drop shadow right below the rounded preview bubble
            canvas.fill_rounded_rect_alpha(
                card_x + 2 * s,
                card_y + 6 * s,
                card_w,
                card_h,
                card_r,
                Color::rgb(2, 5, 14),
                72,
            );
            // Full-bleed HD rounded bilinear app snapshot filling 100% of the bubble!
            blit_preview_rounded_bilinear(canvas, card_x as i32, card_y, card_w, card_h, card_r, surf);
            // Crisp iOS Liquid Glass outer hairline & luminous top specular rim
            canvas.stroke_rounded_rect_glass(card_x, card_y, card_w, card_h, card_r, 64, 145);
        } else {
            canvas.draw_glass_panel(card_x, card_y, card_w, card_h, card_r, Color::rgb(225, 236, 252), 40, 1);
            draw_clipped_glass_card(
                canvas,
                (card_x + 8 * s) as i32,
                card_y + 8 * s,
                card_w - 16 * s,
                card_h - 16 * s,
                18 * s,
                Color::rgb(14, 20, 36),
                210,
            );
            draw_ui_text_centered(canvas, 34, 292, card_top_dp + 184, app_name, UiFontSize::Medium, sel_app.accent(), 255, true);
            draw_ui_text_centered(canvas, 34, 292, card_top_dp + 222, "Tap to resume", UiFontSize::Small, Color::SAFE_EMERALD, 225, false);
        }
        let close_x_dp = 34usize + 252;
        if close_x_dp + 26 < lw && card_top_dp + 42 < lh {
            canvas.fill_rounded_rect(close_x_dp * s, (card_top_dp + 12) * s, 26 * s, 26 * s, 13 * s, Color::ALERT_CRITICAL_RED);
            draw_ui_text_centered(canvas, close_x_dp, 26, card_top_dp + 18, "x", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        }
    } else {
        canvas.draw_glass_panel(34 * s, card_top_dp * s, 292 * s, 460 * s, 24 * s, Color::rgb(228, 240, 255), 32, 1);
        draw_ui_text_centered(canvas, 34, 292, card_top_dp + 194, "No Recent Apps", UiFontSize::Medium, Color::TEXT_PRIMARY, 235, true);
        draw_ui_text_centered(canvas, 34, 292, card_top_dp + 230, "Open an app to preview it here", UiFontSize::Small, SUBTLE_TEXT, 205, false);
    }
}

/// Stage-42: Draws ONLY the static PreviewScreen footer (`RAMUSAGE/ALLRAM GB` + `Close All` glass pill + Home Bar)
/// on top of static `DARK_BLUR_CACHE`!
pub fn render_switcher_footer_only(
    canvas: &mut FramebufferCanvas<'_>,
    snap: &AppSessionSnapshot,
    motion: &UiMotionFrame,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let sw_scale = motion.switcher_scale_y.clamp(120, SPRING_SCALE);
    let exit_lift = motion.app_swipe_up_px.clamp(0, 260);
    let foot_shift = ((SPRING_SCALE - sw_scale) * 90) / SPRING_SCALE + (exit_lift / 3);
    let ram_y = (516 + foot_shift).clamp(480, (lh as i32) - 44) as usize;
    let btn_y = (556 + foot_shift).clamp(510, (lh as i32) - 18) as usize;
    let total = snap.ram_total_mib.max(1);
    let used = snap.ram_used_mib.min(total);
    let mut line_buf1 = [0u8; 32];
    let ram_gb_str = format_ram_gb_pair(&mut line_buf1, used, total);
    draw_ui_text_centered(canvas, 0, lw, ram_y, ram_gb_str, UiFontSize::Medium, Color::TEXT_PRIMARY, 245, true);
    if btn_y + 52 <= lh {
        canvas.draw_glass_panel(34 * s, btn_y * s, (lw - 68) * s, 52 * s, 26 * s, Color::rgb(232, 242, 255), 42, 1);
        draw_ui_text_centered(canvas, 34, lw - 68, btn_y + 18, "Close All", UiFontSize::Medium, Color::TEXT_PRIMARY, 250, false);
    }
    let pill_w = 132 * s;
    let pill_x = (w - pill_w) / 2;
    canvas.fill_rounded_rect_alpha(pill_x, h - 10 * s, pill_w, 4 * s, 2 * s, HOME_PILL, 210);
    apply_brightness_overlay(canvas, snap.quick.brightness_pct);
}

/// Stage-38 Home Screen renderer supporting the live Reactive Music Dynamic Island (Gambar 3)!
#[allow(clippy::too_many_arguments)]
pub fn render_mobile_launcher_with_music(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
    motion: &UiMotionFrame,
    apps_state: &HomeAppsState,
    notif_count: usize,
    music_state: Option<&crate::audio::MusicState>,
) {
    render_mobile_launcher_with_media(
        canvas,
        guard_active,
        ram_mib,
        uptime_ms,
        quick,
        motion,
        apps_state,
        notif_count,
        music_state,
        None,
    );
}

/// Stage-48 Media-Aware Home Screen renderer supporting BOTH Music Dynamic Island AND Background Video PiP!
#[allow(clippy::too_many_arguments)]
pub fn render_mobile_launcher_with_media(
    canvas: &mut FramebufferCanvas<'_>,
    guard_active: bool,
    ram_mib: u64,
    uptime_ms: u64,
    quick: &SystemQuickState,
    motion: &UiMotionFrame,
    apps_state: &HomeAppsState,
    notif_count: usize,
    music_state: Option<&crate::audio::MusicState>,
    video_state: Option<&video::VideoPlayerState>,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;

    let slide_x = motion.home_apps_offset_x.clamp(-(lw as i32), lw as i32);

    // 1. User's 24-bit `BubbleGalaxy.png` Wallpaper (SMP cached VRAM blit on FHD!)
    if apps_state.page == HOME_PAGE_WIDGETS && slide_x == 0 {
        // Subtle frosted backdrop on Far-Left Widgets View (just like iOS Today View!)
        if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_cache_if_ready()) {
            draw_aurora_wallpaper(canvas);
            canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(8, 14, 28), 68);
        }
    } else {
        draw_aurora_wallpaper(canvas);
        // Stage-37: Softly frosted split-veil ONLY over the Widgets page portion during side-by-side swipe!
        if apps_state.page == HOME_PAGE_WIDGETS && slide_x < 0 {
            let vis_w = ((lw as i32) + slide_x).clamp(0, lw as i32) as usize;
            if vis_w > 0 {
                canvas.fill_rounded_rect_alpha(0, 0, vis_w * s, h, 0, Color::rgb(8, 14, 28), 68);
            }
        } else if apps_state.page == HOME_PAGE_MAIN && slide_x > 0 {
            let vis_w = slide_x.clamp(0, lw as i32) as usize;
            if vis_w > 0 {
                canvas.fill_rounded_rect_alpha(0, 0, vis_w * s, h, 0, Color::rgb(8, 14, 28), 68);
            }
        }
    }

    let clock_bytes = format_clock_hhmm(uptime_ms);
    let clock_str = core::str::from_utf8(&clock_bytes).unwrap_or("12:06");

    /*
     KODE LAMA STAGE-29/30 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // draw_liquid_glass_status_pill(canvas, clock_str, guard_active, quick, true, notif_count > 0);
     // // Large Lower Liquid Glass `ALL APPs here` Container (`y = 278..544 dp`)
     // canvas.draw_glass_panel(12 * s, ay * s, aw * s, 266 * s, 26 * s, ...);
     //
     // KENAPA DIGANTI DI STAGE-34:
     // User memberi masukan bahwa HomeScreen kotak-kotak lama terasa terlalu jadul — ingin
     // tampil modern ala iOS 26 Liquid Glass: status bar frameless + Dynamic Island + persentase
     // baterai di sebelah ikon baterai, jam Liquid Glass dijadikan Widget di atas, ikon aplikasi
     // mengambang langsung di atas wallpaper tanpa kotak pembungkus besar, tab kiri paling pojok
     // menampilkan daftar Widgets, & long-press ikon memunculkan pop-up kecil di samping ikon!
     */
    // 2. Modern Frameless iOS 26 Status Bar + Stage-38 Live Reactive Music Dynamic Island (Gambar 3!)
    draw_ios_frameless_status_bar(canvas, clock_str, guard_active, quick, notif_count > 0, music_state);

    /*
     KODE LAMA STAGE-34..36 (SATU HALAMAN SAJA SAAT SWIPE — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
     // let slide_x = motion.home_apps_offset_x.clamp(-240, 240);
     // if apps_state.page == HOME_PAGE_WIDGETS {
     //     draw_widgets_today_page(canvas, clock_str, quick, ram_mib, slide_x);
     // } else if apps_state.page == HOME_PAGE_MAIN {
     //     ... // hanya render halaman aktif, sisi sebelahnya kosong sampai jari dilepas!
     // } else {
     //     ... // Tab 2 saja
     // }
     //
     // KENAPA DIGANTI DI STAGE-37 (TRUE SIDE-BY-SIDE CONTINUOUS CAROUSEL):
     // User merasa kurang bagus karena halaman lama harus benar-benar hilang dulu baru halaman sebelah
     // muncul. Sekarang halaman sebelahnya langsung dirender berdampingan secara live di `slide_x ± lw`
     // (`[ Widgets (2) ] <-> [ Main Home (0) ] <-> [ Tab 2 (1) ]`) sehingga saat menggeser layar,
     // halaman baru langsung ikut masuk bersamaan persis seperti iOS & Android flagship!
     */
    if lw >= 240 && lh >= 544 {
        let page_stride = lw as i32;
        match apps_state.page {
            HOME_PAGE_WIDGETS => {
                draw_widgets_today_page(canvas, clock_str, quick, ram_mib, slide_x);
                if slide_x < 0 {
                    draw_home_main_page(canvas, clock_str, quick, motion, apps_state, slide_x + page_stride);
                }
            }
            HOME_PAGE_MAIN => {
                draw_home_main_page(canvas, clock_str, quick, motion, apps_state, slide_x);
                if slide_x > 0 {
                    draw_widgets_today_page(canvas, clock_str, quick, ram_mib, slide_x - page_stride);
                } else if slide_x < 0 {
                    draw_home_tab2_page(canvas, motion, apps_state, slide_x + page_stride);
                }
            }
            _ => {
                draw_home_tab2_page(canvas, motion, apps_state, slide_x);
                if slide_x > 0 {
                    draw_home_main_page(canvas, clock_str, quick, motion, apps_state, slide_x - page_stride);
                }
            }
        }

        // 4. Stage-70 iOS Crystal Liquid Glass Page-Dots Pill (`[ Widgets | Main | Library ]`, `y = 518..538 dp`)
        let (glass_tint, glass_alpha) = home_glass_tint(quick.dark_mode);
        draw_crystal_page_dots_pill(canvas, lw, apps_state.page, glass_tint, glass_alpha);
    }

    // 5. Bottom Floating iOS 26 Liquid Glass Dock (`y = 548..614 dp`)
    if lw >= 340 && lh >= 620 {
        let (glass_tint, glass_alpha) = home_glass_tint(quick.dark_mode);
        let (off3, alpha3) = motion.home_layer_offset_and_alpha(3);
        if alpha3 > 12 {
            let dock_y = (548i32 + off3).min((lh - 70) as i32) as usize;
            canvas.draw_glass_panel(
                14 * s,
                dock_y * s,
                (lw - 28) * s,
                64 * s,
                28 * s,
                glass_tint,
                glass_alpha,
                2,
            );
            let quick_icons = [
                AppIconAssetId::Call,
                AppIconAssetId::Message,
                AppIconAssetId::Camera,
                AppIconAssetId::Files,
            ];
            let qx = [36usize, 114, 192, 270];
            for (i, &icon_id) in quick_icons.iter().enumerate() {
                draw_quick_dock_icon(canvas, qx[i], dock_y + 8, icon_id);
            }
        }
    }

    // 6. Subtle iOS Home Indicator Bar (`y = 626..631 dp`)
    if lw >= 160 && lh >= 24 {
        let bar_w = 132 * s;
        let bar_x = (w - bar_w) / 2;
        canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, HOME_PILL, 210);
    }

    // 7a. Stage-34 Long-Press Small Haptic Context Pop-Up right next to the held app icon!
    if let Some(app_idx) = apps_state.context_menu_app {
        draw_home_app_context_popup(canvas, apps_state, app_idx);
    }

    // 7b. Stage-34 APK Details (`Rincian APK`) Liquid Glass Sheet!
    if let Some(app_idx) = apps_state.app_info_modal {
        draw_home_app_info_modal(canvas, apps_state, app_idx);
    }

    // 7c. Stage-48/52 Floating Expanded Dynamic Island Overlay (Video PiP OR Expanded Full Music Card!)
    if let Some(v) = video_state {
        if v.show_in_dynamic_island() {
            video::render_dynamic_island_video_pip(canvas, v, quick);
        }
    } else if let Some(m) = music_state {
        if m.show_in_dynamic_island() && m.island_expanded {
            music::render_expanded_music_dynamic_island(canvas, m);
        } else {
            let qr = store_chat::current_chat_quick_reply();
            if qr.active {
                store_chat::render_chat_quick_reply_island(canvas, qr.sender_str(), qr.preview_str());
            }
        }
    } else {
        let qr = store_chat::current_chat_quick_reply();
        if qr.active {
            store_chat::render_chat_quick_reply_island(canvas, qr.sender_str(), qr.preview_str());
        }
    }

    // 7d. Stage-70 Floating Drag-to-Group Crystal Icon Ghost following user's finger/cursor!
    if let Some(drag_idx) = apps_state.dragging_app {
        if drag_idx < 8 {
            let meta = HOME_APPS_META[drag_idx];
            let gx = (i32::from(apps_state.drag_x) - 29).clamp(4, (lw as i32) - 62);
            let gy = (usize::from(apps_state.drag_y).saturating_sub(29)).clamp(44, lh.saturating_sub(80));
            draw_asset_app_tile_i32(canvas, gx, gy, meta.icon, meta.name, false);
        }
    }

    // 8. Live Screen Brightness Dimming Scrim
    apply_brightness_overlay(canvas, quick.brightness_pct);
}

/// Stage-37: Extracted Main Home Page (`page == 0`) with signed-x `offset_x` so it can glide
/// side-by-side right next to Widgets (`offset_x - lw`) or Tab 2 (`offset_x + lw`)!
fn draw_home_main_page(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    quick: &SystemQuickState,
    motion: &UiMotionFrame,
    apps_state: &HomeAppsState,
    offset_x: i32,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let slide_x = offset_x.clamp(-(lw as i32), lw as i32);

    let (off0, alpha0) = motion.home_layer_offset_and_alpha(0);
    if alpha0 > 12 {
        let cy = (48i32 + off0).max(42) as usize;
        let cw = lw.saturating_sub(32);
        let wx = 16i32 + slide_x;
        /*
         KODE LAMA STAGE-34 (BUG TEKS & BUBBLE HILANG SAAT SWIPE — DIKOMEN BUAT BELAJAR!):
         // if wx >= 0 && wx + (cw as i32) <= lw as i32 {
         //     draw_ui_text_centered(..., "Monday, 23 November", ...);
         //     draw_ui_clock_centered(..., clock_str, ...);
         //     canvas.fill_rounded_rect_alpha(..., 72 * s, 24 * s, ...); // bubble suhu!
         // }
         // KENAPA DIPERBAIKI DI STAGE-36:
         // Seluruh elemen memakai renderer signed-x (`draw_ui_*_i32` & `draw_clipped_glass_card`)
         // sehingga meluncur mulus piksel demi piksel tanpa pernah hilang!
         */
        if wx + (cw as i32) > 0 && wx < (lw as i32) {
            let (glass_tint, glass_alpha) = home_glass_tint(quick.dark_mode);
            let draw_wx = wx.max(0) as usize;
            let draw_w = ((wx + cw as i32).min(lw as i32) - draw_wx as i32).max(0) as usize;
            if draw_w >= 8 {
                canvas.draw_glass_panel(
                    draw_wx * s,
                    cy * s,
                    draw_w * s,
                    198 * s,
                    28.min(draw_w / 2) * s,
                    glass_tint,
                    glass_alpha,
                    2,
                );
            }
            draw_ui_text_centered_i32(
                canvas,
                wx,
                cw,
                cy + 18,
                "Monday, 23 November",
                UiFontSize::Small,
                Color::rgb(236, 244, 255),
                ((u16::from(alpha0) * 235) / 255) as u8,
                false,
            );
            draw_ui_clock_centered_i32(
                canvas,
                wx + (cw / 2) as i32,
                cy + 48,
                clock_str,
                70,
                Color::TEXT_PRIMARY,
                alpha0,
                true,
            );
            let mut tbuf = [0u8; 32];
            let temp_c = ((quick.thermal_celsius_x10 / 10).clamp(20, 60)) as u32;
            let temp_disp = format_temp_c(&mut tbuf, temp_c);
            let pill_x_i32 = wx + ((cw - 72) / 2) as i32;
            draw_clipped_glass_card(
                canvas,
                pill_x_i32 * (s as i32),
                (cy + 148) * s,
                72 * s,
                24 * s,
                12 * s,
                DOCK_GLASS,
                42,
            );
            draw_ui_text_centered_i32(
                canvas,
                pill_x_i32,
                72,
                cy + 153,
                temp_disp,
                UiFontSize::Small,
                Color::TEXT_PRIMARY,
                ((u16::from(alpha0) * 240) / 255) as u8,
                false,
            );
            draw_ui_text_centered_i32(
                canvas,
                wx,
                cw,
                cy + 204,
                "Clock",
                UiFontSize::Small,
                Color::TEXT_PRIMARY,
                225,
                true,
            );
        }
    }

    // Floating iOS 26 App Icons directly on wallpaper — signed-x clipped (NEVER pop/vanish!)
    let (off1, alpha1) = motion.home_layer_offset_and_alpha(1);
    if alpha1 > 12 {
        for idx in 0..8usize {
            if let Some((base_x, base_y)) = home_app_slot_rect_for_page(apps_state, HOME_PAGE_MAIN, idx) {
                let ix = base_x as i32 + slide_x;
                let iy = (base_y as i32 + off1).max(270) as usize;
                if ix + 56 > 0 && ix < lw as i32 {
                    let meta = HOME_APPS_META[idx];
                    draw_asset_app_tile_i32(
                        canvas,
                        ix,
                        iy,
                        meta.icon,
                        meta.name,
                        apps_state.page == HOME_PAGE_MAIN
                            && (motion.pressed_home_icon == Some(idx)
                                || apps_state.context_menu_app == Some(idx)),
                    );
                }
            }
        }
    }
}

/// Stage-70: Dedicated **App Library & Large Crystal Liquid Glass Panel Dock** (`page == HOME_PAGE_TAB2`):
/// 1. Top **Crystal Search Bar** (`y = 46..82 dp`) for instant live app search across all 14 OS & `.app` apps!
/// 2. **Large Crystal Glass Panel #1 (`y = 90..274 dp`)**: Moved workspace apps OR all 6 **Crystal-Wrapped
///    Geometric Vector N7 Native `.app` Icons** (ZERO boxy ASCII text badges!).
/// 3. **Large Crystal Glass Panel #2 (`y = 282..512 dp`)**: Dedicated **App Groups & Drag-to-Group Dock**
///    containing 4 interactive Crystal Glass Group Cards that glow cyan when an icon is dragged over them!
fn draw_home_tab2_page(
    canvas: &mut FramebufferCanvas<'_>,
    motion: &UiMotionFrame,
    apps_state: &HomeAppsState,
    offset_x: i32,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let slide_x = offset_x.clamp(-(lw as i32), lw as i32);

    // === 1. Top Crystal Liquid Glass App Search Bar (`x = 16..344, y = 46..82 dp`) ===
    let sb_x = 16i32 + slide_x;
    let sb_w = lw.saturating_sub(32);
    if sb_x + (sb_w as i32) > 0 && sb_x < lw as i32 {
        draw_clipped_glass_card(
            canvas,
            sb_x * (s as i32),
            46 * s,
            sb_w * s,
            36 * s,
            18 * s,
            Color::rgb(238, 246, 255),
            if apps_state.search_focused { 66 } else { 44 },
        );
        if sb_x >= 0 && sb_x + (sb_w as i32) <= lw as i32 {
            canvas.stroke_rounded_rect_glass(
                (sb_x as usize) * s,
                46 * s,
                sb_w * s,
                36 * s,
                18 * s,
                if apps_state.search_focused { 96 } else { 62 },
                if apps_state.search_focused { 180 } else { 142 },
            );
        }
        vector_icons::draw_search_magnifier_i32(canvas, sb_x + 20, 63, Color::TEXT_PRIMARY);
        if apps_state.search_len > 0 || apps_state.search_focused {
            let mut qbuf = [0u8; 28];
            let qs = apps_state.search_str().as_bytes();
            let qn = qs.len().min(24);
            qbuf[..qn].copy_from_slice(&qs[..qn]);
            let disp_len = if apps_state.search_focused && qn < 27 {
                qbuf[qn] = b'|';
                qn + 1
            } else {
                qn
            };
            let qdisp = core::str::from_utf8(&qbuf[..disp_len]).unwrap_or("|");
            draw_ui_text_i32(canvas, sb_x + 38, 57, qdisp, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
            if sb_x >= 0 && (sb_x as usize) + sb_w <= lw {
                vector_icons::draw_clear_pill_x(canvas, (sb_x as usize) + sb_w - 20, 64, Color::TEXT_PRIMARY);
            }
        } else {
            draw_ui_text_i32(
                canvas,
                sb_x + 38,
                57,
                "Search apps & .app library",
                UiFontSize::Small,
                Color::rgb(228, 238, 252),
                215,
                false,
            );
        }
    }

    // === 1b. Live Search Mode Overlay (Results Panel + Crystal Touch QWERTY Keyboard!) ===
    if slide_x == 0 && (apps_state.search_focused || apps_state.search_len > 0) {
        let panel_w = lw.saturating_sub(28);
        canvas.draw_glass_panel(14 * s, 90 * s, panel_w * s, 304 * s, 26 * s, Color::rgb(232, 242, 255), 48, 2);
        let (matches, cnt) = apps_state.search_results();
        if cnt == 0 {
            draw_ui_text_centered(
                canvas,
                16,
                lw - 32,
                220,
                "No matching apps found",
                UiFontSize::Small,
                Color::rgb(220, 232, 248),
                220,
                true,
            );
        } else {
            draw_ui_text(canvas, 28, 100, "Top Matches", UiFontSize::Small, Color::rgb(226, 238, 255), 225, true);
            for (i, item) in matches.iter().take(cnt).enumerate() {
                if let Some(m) = item {
                    let col = i % 3;
                    let row = i / 3;
                    let tx = 24 + col * 108;
                    let ty = 122 + row * 94;
                    match m.icon {
                        AppSearchIcon::NativeVector(app) => {
                            vector_icons::draw_n7_native_vector_icon_i32(canvas, (tx + 21) as i32, ty, app, false);
                            draw_ui_text_centered(canvas, tx, 96, ty + 60, m.label, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
                        }
                        AppSearchIcon::Asset(asset_id) => {
                            draw_asset_app_tile_i32(canvas, (tx + 22) as i32, ty, asset_id, m.label, false);
                        }
                    }
                }
            }
        }
        if apps_state.search_focused {
            draw_home_search_keyboard(canvas);
        }
        return;
    }

    // === 2. Large Crystal Liquid Glass Panel #1 (`y = 86..274 dp`): App Library / N7 Native Apps ===
    let p1_x = 14i32 + slide_x;
    let p1_w = lw.saturating_sub(28);
    if p1_x + (p1_w as i32) > 0 && p1_x < lw as i32 {
        draw_clipped_glass_card(
            canvas,
            p1_x * (s as i32),
            86 * s,
            p1_w * s,
            188 * s,
            26 * s,
            Color::rgb(232, 244, 255),
            34,
        );
        if p1_x >= 0 && p1_x + (p1_w as i32) <= lw as i32 {
            canvas.stroke_rounded_rect_glass((p1_x as usize) * s, 86 * s, p1_w * s, 188 * s, 26 * s, 58, 136);
        }
        draw_ui_text_i32(
            canvas,
            p1_x + 16,
            90,
            "App Library",
            UiFontSize::Small,
            Color::TEXT_PRIMARY,
            255,
            true,
        );
    }

    let mut moved_count = 0usize;
    for idx in 0..8usize {
        if let Some((base_x, base_y)) = home_app_slot_rect_for_page(apps_state, HOME_PAGE_TAB2, idx) {
            moved_count += 1;
            let ix = base_x as i32 + slide_x;
            if ix + 58 > 0 && ix < lw as i32 {
                let meta = HOME_APPS_META[idx];
                draw_asset_app_tile_i32(
                    canvas,
                    ix,
                    base_y,
                    meta.icon,
                    meta.name,
                    apps_state.page == HOME_PAGE_TAB2
                        && (motion.pressed_home_icon == Some(idx)
                            || apps_state.context_menu_app == Some(idx)),
                );
            }
        }
    }
    if moved_count == 0 {
        /*
         KODE LAMA STAGE-66..69 (BADGE KOTAK TEKS ASCII "CALC"/"WEB"/"SUN" — DIKOMEN BUAT BELAJAR!):
         // canvas.fill_rounded_rect(badge_x * s, (tile.y + 10) * s, 48 * s, 36 * s, 12 * s, tile.accent);
         // draw_ui_text_centered(canvas, badge_x, 48, tile.y + 21, tile.badge, ...);
         // KENAPA DIGANTI DI STAGE-70 (NITROGEN AURA 2.0 CRYSTAL LIQUID GLASS):
         // User meminta UI futuristik modern ala iOS (bukan retro/kotak-kotak!). Semua 6 aplikasi
         // native `.app` kini memakai ikon vektor geometris murni berbungkus halo Crystal Liquid Glass!
         */
        for tile in &N7_TAB2_NATIVE_APPS {
            let tx = tile.x as i32 + slide_x;
            if tx + 80 > 0 && tx < lw as i32 {
                vector_icons::draw_n7_native_vector_icon_i32(
                    canvas,
                    tx + 13,
                    tile.y + 2,
                    tile.app,
                    false,
                );
                draw_ui_text_centered_i32(
                    canvas,
                    tx,
                    80,
                    tile.y + 60,
                    tile.label,
                    UiFontSize::Small,
                    Color::TEXT_PRIMARY,
                    255,
                    true,
                );
            }
        }
    }

    // === 3. Large Crystal Liquid Glass Panel #2 (`y = 282..512 dp`): App Library & Drag-to-Group Dock ===
    if apps_state.page == HOME_PAGE_TAB2 && apps_state.opened_group.is_some() && slide_x == 0 {
        let grp_idx = apps_state.opened_group.unwrap_or(0);
        let grp = &apps_state.groups[(grp_idx as usize).min(3)];
        canvas.draw_glass_panel(14 * s, 282 * s, (lw - 28) * s, 230 * s, 26 * s, Color::rgb(232, 244, 255), 42, 2);
        canvas.fill_rounded_rect_alpha(24 * s, 294 * s, 86 * s, 24 * s, 12 * s, DOCK_GLASS, 48);
        draw_ui_text(canvas, 34, 300, "< Groups", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        draw_ui_text_centered(canvas, 110, 150, 300, grp.as_str(), UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
        let xs = [34usize, 112, 190, 268];
        for (i, &icon_id) in grp.icons.iter().enumerate() {
            let lbl = label_for_asset_icon(icon_id);
            draw_asset_app_tile(canvas, xs[i], 356, icon_id, lbl, false);
        }
    } else {
        if p1_x + (p1_w as i32) > 0 && p1_x < lw as i32 {
            draw_clipped_glass_card(
                canvas,
                p1_x * (s as i32),
                282 * s,
                p1_w * s,
                230 * s,
                26 * s,
                Color::rgb(228, 240, 255),
                32,
            );
            if p1_x >= 0 && p1_x + (p1_w as i32) <= lw as i32 {
                canvas.stroke_rounded_rect_glass((p1_x as usize) * s, 282 * s, p1_w * s, 230 * s, 26 * s, 56, 134);
            }
            let hdr = if apps_state.dragging_app.is_some() {
                "Drop on a Glass Panel to Group"
            } else {
                "App Groups  •  Drag Apps to Group"
            };
            draw_ui_text_centered_i32(
                canvas,
                p1_x,
                p1_w,
                288,
                hdr,
                UiFontSize::Small,
                if apps_state.dragging_app.is_some() {
                    Color::NITROGEN_ACCENT
                } else {
                    Color::rgb(228, 238, 255)
                },
                235,
                true,
            );
        }
        let gx = [22i32, 184];
        let gy = [308usize, 410];
        for idx in 0..4usize {
            let col = idx % 2;
            let row = idx / 2;
            let fx = gx[col] + slide_x;
            if fx + 152 > 0 && fx < lw as i32 {
                let hovered = apps_state.drag_hover_group == Some(idx as u8);
                draw_app_group_folder_card_i32(canvas, fx, gy[row], &apps_state.groups[idx], hovered);
            }
        }
    }
}

/// Stage-70: Sleek Crystal Liquid Glass Page-Dots Pill (`[ Widgets | Main | App Library ]`)!
fn draw_crystal_page_dots_pill(
    canvas: &mut FramebufferCanvas<'_>,
    lw: usize,
    active_page: u8,
    glass_tint: Color,
    glass_alpha: u8,
) {
    let s = canvas.dpi_scale();
    let pill_w = 88usize;
    let pill_x = (lw - pill_w) / 2;
    canvas.draw_glass_panel(pill_x * s, 518 * s, pill_w * s, 20 * s, 10 * s, glass_tint, glass_alpha, 1);
    let active_c = Color::TEXT_PRIMARY;
    let dim_c = Color::rgb(176, 192, 218);
    let pages = [HOME_PAGE_WIDGETS, HOME_PAGE_MAIN, HOME_PAGE_TAB2];
    let mut cx = pill_x + 17;
    for &pg in &pages {
        if active_page == pg {
            canvas.fill_rounded_rect(cx * s, 525 * s, 16 * s, 6 * s, 3 * s, active_c);
            cx += 23;
        } else {
            canvas.fill_rounded_rect(cx * s, 525 * s, 6 * s, 6 * s, 3 * s, dim_c);
            cx += 15;
        }
    }
}

/// Stage-70: Compact Crystal Liquid Glass Touch QWERTY Keyboard for App Library Search (`y = 406..538 dp`)!
fn draw_home_search_keyboard(canvas: &mut FramebufferCanvas<'_>) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    canvas.draw_glass_panel(8 * s, 404 * s, (lw - 16) * s, 136 * s, 20 * s, Color::rgb(20, 28, 46), 148, 1);
    let rows: [(&[u8], usize, usize); 3] = [
        (b"qwertyuiop", 10, 412),
        (b"asdfghjkl", 27, 444),
        (b"zxcvbnm", 27, 476),
    ];
    for (keys, x0, ry) in rows {
        for (i, &k) in keys.iter().enumerate() {
            let kx = x0 + i * 34;
            canvas.fill_rounded_rect_alpha(kx * s, ry * s, 30 * s, 26 * s, 7 * s, Color::rgb(240, 246, 255), 54);
            let ch_arr = [k.to_ascii_uppercase()];
            let ch_s = core::str::from_utf8(&ch_arr).unwrap_or("A");
            draw_ui_text_centered(canvas, kx, 30, ry + 6, ch_s, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        }
    }
    // Backspace key
    canvas.fill_rounded_rect_alpha(270 * s, 476 * s, 76 * s, 26 * s, 7 * s, Color::rgb(239, 68, 68), 115);
    draw_ui_text_centered(canvas, 270, 76, 482, "Del", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    // Bottom action row: Clear | Space | Done
    canvas.fill_rounded_rect_alpha(14 * s, 508 * s, 88 * s, 26 * s, 8 * s, Color::rgb(235, 244, 255), 42);
    draw_ui_text_centered(canvas, 14, 88, 514, "Clear", UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
    canvas.fill_rounded_rect_alpha(110 * s, 508 * s, 138 * s, 26 * s, 8 * s, Color::rgb(235, 244, 255), 42);
    draw_ui_text_centered(canvas, 110, 138, 514, "Space", UiFontSize::Small, Color::TEXT_PRIMARY, 235, false);
    canvas.fill_rounded_rect_alpha(256 * s, 508 * s, 88 * s, 26 * s, 8 * s, Color::NITROGEN_ACCENT, 185);
    draw_ui_text_centered(canvas, 256, 88, 514, "Done", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
}

/// Stage-34/36/37: Renders the Far-Left iOS Today / Widgets List (`page == HOME_PAGE_WIDGETS`)
/// with full-width signed-x horizontal clipping so Widgets slide right beside Main Home!
fn draw_widgets_today_page(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    quick: &SystemQuickState,
    ram_mib: u64,
    slide_x: i32,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let ox = 14i32 + slide_x.clamp(-(lw as i32), lw as i32);
    let full_w = lw.saturating_sub(28);
    if ox + (full_w as i32) <= 0 || ox >= lw as i32 {
        return;
    }

    let (glass_tint, glass_alpha) = home_glass_tint(quick.dark_mode);
    draw_ui_text_i32(canvas, ox + 4, 46, "Widgets", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, true);

    // 1. Large Liquid Glass Clock Widget (`y = 76..196 dp`)
    draw_clipped_glass_card(canvas, ox * (s as i32), 76 * s, full_w * s, 120 * s, 24 * s, glass_tint, glass_alpha);
    draw_ui_text_i32(canvas, ox + 16, 88, "Clock | Monday, 23 Nov", UiFontSize::Small, Color::rgb(220, 234, 252), 230, false);
    draw_ui_clock_centered_i32(canvas, ox + (full_w / 2) as i32, 114, clock_str, 52, Color::TEXT_PRIMARY, 255, true);

    // 2. Side-by-Side iOS Widgets (`y = 208..336 dp`): Left = Weather | Right = Calendar!
    let half_w = (full_w.saturating_sub(12)) / 2;
    draw_clipped_glass_card(canvas, ox * (s as i32), 208 * s, half_w * s, 128 * s, 24 * s, Color::rgb(96, 178, 255), 62);
    draw_ui_text_i32(canvas, ox + 14, 222, "Jakarta", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    let mut tbuf = [0u8; 32];
    let temp_c = ((quick.thermal_celsius_x10 / 10).clamp(20, 60)) as u32;
    let tstr = format_temp_c(&mut tbuf, temp_c);
    draw_ui_text_i32(canvas, ox + 14, 248, tstr, UiFontSize::Large, Color::TEXT_PRIMARY, 255, true);
    draw_ui_text_i32(canvas, ox + 14, 294, "Partly Cloudy", UiFontSize::Small, Color::rgb(232, 244, 255), 235, false);
    draw_ui_text_i32(canvas, ox + 14, 312, "H:33  L:26", UiFontSize::Small, Color::rgb(214, 230, 250), 215, false);

    let rx = ox + (half_w + 12) as i32;
    let cal_bg = if quick.dark_mode { Color::rgb(18, 22, 34) } else { Color::rgb(240, 244, 252) };
    let cal_fg = if quick.dark_mode { Color::TEXT_PRIMARY } else { Color::rgb(20, 24, 34) };
    let cal_sub = if quick.dark_mode { SUBTLE_TEXT } else { Color::rgb(82, 92, 110) };
    draw_clipped_glass_card(canvas, rx * (s as i32), 208 * s, half_w * s, 128 * s, 24 * s, cal_bg, 215);
    draw_ui_text_i32(canvas, rx + 14, 222, "NOVEMBER", UiFontSize::Small, Color::ALERT_CRITICAL_RED, 255, false);
    draw_ui_text_i32(canvas, rx + 14, 248, "24", UiFontSize::Large, cal_fg, 255, false);
    draw_ui_text_i32(canvas, rx + 14, 294, "Tuesday 2026", UiFontSize::Small, cal_fg, 235, false);
    draw_ui_text_i32(canvas, rx + 14, 312, "No events today", UiFontSize::Small, cal_sub, 210, false);

    // 3. Orange Pi 5 RK3588S Battery & Hardware Widget (`y = 348..454 dp`)
    draw_clipped_glass_card(canvas, ox * (s as i32), 348 * s, full_w * s, 106 * s, 24 * s, glass_tint, glass_alpha);
    let bat_col = assets::battery_fill_color_for_pct(quick.battery_pct);
    let mut bbuf = [0u8; 32];
    let mut bn = 0usize;
    bn = push_str_ascii(&mut bbuf, bn, "Battery ");
    bn = push_u32_ascii(&mut bbuf, bn, u32::from(quick.battery_pct));
    bn = push_str_ascii(&mut bbuf, bn, "%");
    let bstr = core::str::from_utf8(&bbuf[..bn]).unwrap_or("Battery 85%");
    draw_ui_text_i32(canvas, ox + 16, 362, bstr, UiFontSize::Medium, bat_col, 255, false);
    draw_ui_text_i32(canvas, ox + 16, 392, "Orange Pi 5 | RK3588S 8-Core", UiFontSize::Small, Color::TEXT_PRIMARY, 240, false);
    let mut rbuf = [0u8; 32];
    let rtxt = format_u32_label(&mut rbuf, "RAM Installed: ", ram_mib.max(512) as u32);
    draw_ui_text_i32(canvas, ox + 16, 412, rtxt, UiFontSize::Small, SUBTLE_TEXT, 220, false);
    // Live color-coded battery bar (clipped cleanly!)
    let bar_x = ox + 16;
    let bar_w_dp = full_w.saturating_sub(32);
    draw_clipped_glass_card(canvas, bar_x * (s as i32), 434 * s, bar_w_dp * s, 8 * s, 4 * s, ISLAND_BLACK, 130);
    let fill_w_dp = ((usize::from(quick.battery_pct.min(100)) * bar_w_dp) / 100).max(8);
    draw_clipped_glass_card(canvas, bar_x * (s as i32), 434 * s, fill_w_dp * s, 8 * s, 4 * s, bat_col, 255);

    // 4. AI Security Guard & Freeze Storage Widget (`y = 466..512 dp`)
    draw_clipped_glass_card(canvas, ox * (s as i32), 466 * s, full_w * s, 46 * s, 18 * s, glass_tint, glass_alpha);
    if ox + 16 >= 0 && ox + 26 <= lw as i32 {
        canvas.fill_rounded_rect(((ox + 16) as usize) * s, 483 * s, 10 * s, 10 * s, 5 * s, Color::SAFE_EMERALD);
    }
    draw_ui_text_i32(canvas, ox + 34, 481, "AI Guard Active | NitrogenFS v2", UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
}

/// Stage-34: Small sleek iOS Haptic Touch Context Pop-Up rendered RIGHT NEXT to the long-pressed app!
fn draw_home_app_context_popup(
    canvas: &mut FramebufferCanvas<'_>,
    apps_state: &HomeAppsState,
    app_idx: usize,
) {
    if app_idx >= 8 {
        return;
    }
    let s = canvas.dpi_scale();
    let (mx, my, mw, mh) = home_context_menu_rect(apps_state, app_idx);
    let meta = HOME_APPS_META[app_idx];
    let target_tab_lbl = if apps_state.app_tab[app_idx] == 0 {
        "Move to Tab 2"
    } else {
        "Move to Tab 1"
    };

    // Subtle soft shadow + frosted iOS Haptic Menu card (`166 x 114 dp`)
    canvas.fill_rounded_rect_alpha((mx + 2) * s, (my + 4) * s, mw * s, mh * s, 18 * s, ISLAND_BLACK, 120);
    canvas.fill_rounded_rect_alpha(mx * s, my * s, mw * s, mh * s, 18 * s, Color::rgb(242, 246, 252), 238);
    canvas.stroke_rounded_rect_glass(mx * s, my * s, mw * s, mh * s, 18 * s, 90, 180);

    // Row 0: App Info (Rincian APK)
    canvas.fill_rounded_rect((mx + 14) * s, (my + 13) * s, 12 * s, 12 * s, 6 * s, Color::rgb(14, 116, 218));
    draw_ui_text(canvas, mx + 34, my + 12, "App Info", UiFontSize::Small, Color::rgb(20, 24, 34), 255, false);

    // Divider 1
    canvas.fill_rect((mx + 12) * s, (my + 38) * s, (mw - 24) * s, s, Color::rgb(198, 206, 218));

    // Row 1: Move to Tab 1 / Tab 2
    canvas.fill_rounded_rect((mx + 14) * s, (my + 51) * s, 12 * s, 12 * s, 4 * s, Color::SAFE_EMERALD);
    draw_ui_text(canvas, mx + 34, my + 50, target_tab_lbl, UiFontSize::Small, Color::rgb(20, 24, 34), 255, false);

    // Divider 2
    canvas.fill_rect((mx + 12) * s, (my + 76) * s, (mw - 24) * s, s, Color::rgb(198, 206, 218));

    // Row 2: Uninstall (Hapus Instalasi) — Red danger label (or System Core protected!)
    let (uninst_col, uninst_lbl) = if meta.protected_core {
        (Color::rgb(126, 134, 148), "System Core")
    } else {
        (Color::ALERT_CRITICAL_RED, "Uninstall")
    };
    canvas.fill_rounded_rect((mx + 14) * s, (my + 89) * s, 12 * s, 12 * s, 4 * s, uninst_col);
    draw_ui_text(canvas, mx + 34, my + 88, uninst_lbl, UiFontSize::Small, uninst_col, 255, false);
}

/// Stage-34: Clean Liquid Glass APK Details (`Rincian APK`) card triggered from the Long-Press pop-up!
fn draw_home_app_info_modal(
    canvas: &mut FramebufferCanvas<'_>,
    apps_state: &HomeAppsState,
    app_idx: usize,
) {
    if app_idx >= 8 {
        return;
    }
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let meta = HOME_APPS_META[app_idx];

    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, ISLAND_BLACK, 130);
    let cy = 178usize;
    let cw = lw.saturating_sub(44);
    canvas.fill_rounded_rect_alpha(22 * s, cy * s, cw * s, 250 * s, 26 * s, Color::rgb(236, 242, 250), 244);
    canvas.stroke_rounded_rect_glass(22 * s, cy * s, cw * s, 250 * s, 26 * s, 90, 180);

    // Icon + Title
    let _ = assets::draw_app_icon_if_present(canvas, meta.icon, 38 * s, (cy + 18) * s, 44 * s);
    draw_ui_text(canvas, 94, cy + 22, meta.name, UiFontSize::Medium, Color::rgb(18, 22, 32), 255, false);
    draw_ui_text(canvas, 94, cy + 48, meta.package_id, UiFontSize::Small, Color::rgb(82, 92, 110), 240, false);

    // Details rows
    draw_ui_text(canvas, 38, cy + 84, "Origin:", UiFontSize::Small, Color::rgb(82, 92, 110), 235, false);
    draw_ui_text(canvas, 130, cy + 84, meta.origin, UiFontSize::Small, Color::rgb(18, 22, 32), 255, false);

    let mut rbuf = [0u8; 32];
    let mut n = push_u32_ascii(&mut rbuf, 0, meta.ram_mb);
    n = push_str_ascii(&mut rbuf, n, " MB (0% CPU Frozen)");
    let rstr = core::str::from_utf8(&rbuf[..n]).unwrap_or("16 MB");
    draw_ui_text(canvas, 38, cy + 112, "Memory:", UiFontSize::Small, Color::rgb(82, 92, 110), 235, false);
    draw_ui_text(canvas, 130, cy + 112, rstr, UiFontSize::Small, Color::rgb(14, 116, 218), 255, false);

    let tab_str = if apps_state.app_tab[app_idx] == 0 { "Home Tab 1" } else { "Home Tab 2" };
    draw_ui_text(canvas, 38, cy + 140, "Location:", UiFontSize::Small, Color::rgb(82, 92, 110), 235, false);
    draw_ui_text(canvas, 130, cy + 140, tab_str, UiFontSize::Small, Color::rgb(18, 22, 32), 255, false);

    draw_ui_text(canvas, 38, cy + 168, "AI Guard:", UiFontSize::Small, Color::rgb(82, 92, 110), 235, false);
    draw_ui_text(canvas, 130, cy + 168, "Verified Safe", UiFontSize::Small, Color::SAFE_EMERALD, 255, false);

    // Close pill button
    canvas.fill_rounded_rect(42 * s, (cy + 198) * s, (cw - 40) * s, 36 * s, 18 * s, Color::rgb(14, 116, 218));
    draw_ui_text_centered(canvas, 42, cw - 40, cy + 208, "Close", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
}

/// Renders an interactive First-Use Permission Pop-Up Modal with rounded `[ ALLOW ]` / `[ DENY ]` buttons.
pub fn render_permission_popup(
    canvas: &mut FramebufferCanvas<'_>,
    app_name: &str,
    resource_label: &str,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let card_w = lw.saturating_sub(32);
    if card_w < 160 || lh < 420 {
        return;
    }

    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, ISLAND_BLACK, 130);

    let modal_y = 200;
    draw_card(canvas, 16 * s, modal_y * s, card_w * s, 180 * s, Color::NITROGEN_ACCENT, CARD_BG);
    canvas.fill_rounded_rect(16 * s, modal_y * s, card_w * s, 6 * s, 3 * s, Color::NITROGEN_ACCENT);

    if s >= 2 {
        draw_ui_text(canvas, 28, modal_y + 18, "Permission Request", UiFontSize::Medium, Color::NITROGEN_ACCENT, 255, false);
        draw_ui_text(canvas, 28, modal_y + 48, app_name, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        draw_ui_text(canvas, 28, modal_y + 66, "Wants first access to:", UiFontSize::Small, SUBTLE_TEXT, 230, false);
        draw_ui_text(canvas, 28, modal_y + 84, resource_label, UiFontSize::Small, Color::SAFE_EMERALD, 255, false);
    } else {
        canvas.draw_text(28, modal_y + 20, "PERMISSION REQUEST", Color::NITROGEN_ACCENT);
        canvas.draw_text(28, modal_y + 44, app_name, Color::TEXT_PRIMARY);
        canvas.draw_text(28, modal_y + 62, "WANTS FIRST ACCESS TO:", SUBTLE_TEXT);
        canvas.draw_text(28, modal_y + 82, resource_label, Color::SAFE_EMERALD);
    }

    canvas.fill_rounded_rect(28 * s, 312 * s, 142 * s, 50 * s, 12 * s, Color::SAFE_EMERALD);
    if s >= 2 {
        draw_ui_text_centered(canvas, 28, 142, 330, "Allow", UiFontSize::Medium, Color::NITROGEN_BG, 255, false);
    } else {
        canvas.draw_text(74, 333, "ALLOW", Color::NITROGEN_BG);
    }

    canvas.fill_rounded_rect(190 * s, 312 * s, 142 * s, 50 * s, 12 * s, Color::ALERT_CRITICAL_RED);
    if s >= 2 {
        draw_ui_text_centered(canvas, 190, 142, 330, "Deny", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, false);
    } else {
        canvas.draw_text(242, 333, "DENY", Color::TEXT_PRIMARY);
    }
}

/// Renders a sleek notification toast card cleanly in the middle-lower open space (`y: 416..482 dp`).
pub fn render_status_toast(
    canvas: &mut FramebufferCanvas<'_>,
    accent: Color,
    line1: &str,
    line2: &str,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let card_w = lw.saturating_sub(36);
    if card_w >= 120 && lh >= 500 {
        let y = 416;
        draw_card(canvas, 18 * s, y * s, card_w * s, 64 * s, accent, CARD_BG);
        canvas.fill_rounded_rect(18 * s, (y + 6) * s, 5 * s, 52 * s, 2 * s, accent);
        if s >= 2 {
            draw_ui_text(canvas, 34, y + 12, line1, UiFontSize::Small, accent, 255, false);
            draw_ui_text(canvas, 34, y + 36, line2, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
        } else {
            canvas.draw_text(34, y + 14, line1, accent);
            canvas.draw_text(34, y + 36, line2, Color::TEXT_PRIMARY);
        }
    }
}

/// Renders a high-contrast Security Threat Neutralized modal card on the portrait smartphone screen.
pub fn render_threat_modal(
    canvas: &mut FramebufferCanvas<'_>,
    title: &str,
    subtitle: &str,
    restored_files: usize,
) {
    let w = canvas.width();
    let h = canvas.height();

    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, ISLAND_BLACK, 145);
    canvas.draw_security_purge_banner(restored_files);

    let card_w = w.saturating_sub(32);
    if card_w >= 120 && h >= 340 {
        let modal_y = h / 3;
        draw_card(
            canvas,
            16,
            modal_y,
            card_w,
            138,
            Color::ALERT_CRITICAL_RED,
            CARD_BG,
        );
        canvas.fill_rounded_rect(16, modal_y, card_w, 6, 3, Color::ALERT_CRITICAL_RED);
        canvas.draw_text(26, modal_y + 18, title, Color::ALERT_CRITICAL_RED);
        canvas.draw_text(26, modal_y + 40, subtitle, Color::TEXT_PRIMARY);
        canvas.draw_text(26, modal_y + 60, "EL0 CODE WIPED: 0X0", Color::NITROGEN_ACCENT);
        if restored_files > 0 {
            canvas.draw_text(26, modal_y + 80, "COW DATA RESTORED!", Color::SAFE_EMERALD);
        } else {
            canvas.draw_text(26, modal_y + 80, "KERNEL MEM SAFE!", Color::SAFE_EMERALD);
        }
        canvas.draw_text(26, modal_y + 108, "TAP SCREEN TO CLOSE", SUBTLE_TEXT);
    }
}

fn draw_aurora_wallpaper(canvas: &mut FramebufferCanvas<'_>) {
    // Stage-30 FHD: If 1080x1920 WALLPAPER_CACHE is ready in VRAM, blit via 4-Core SMP in ~1 ms!
    if canvas.dpi_scale() >= 2 && crate::drivers::ramfb::blit_cached_wallpaper_if_ready() {
        return;
    }
    // Otherwise decode user's 24-bit RGB888 `BubbleGalaxy.png` smoothly (host tests / first boot)!
    if assets::draw_wallpaper_if_present(canvas) {
        return;
    }
    let w = canvas.width();
    let h = canvas.height().max(1);
    for y in 0..h {
        let t = (y * 255) / h;
        let r = (7 + (t * 16) / 255) as u8;
        let g = (11 + (t * 20) / 255) as u8;
        let b = (26 + (t * 42) / 255) as u8;
        canvas.fill_rect(0, y, w, 1, Color::rgb(r, g, b));
    }
    if w >= 240 && h >= 400 {
        let s = canvas.dpi_scale() as isize;
        canvas.draw_radial_glow(70 * s, 120 * s, 190 * s, Color::rgb(37, 99, 235), 95);
        canvas.draw_radial_glow((w as isize) - 45 * s, 270 * s, 210 * s, Color::rgb(14, 165, 233), 78);
        canvas.draw_radial_glow(95 * s, (h as isize) - 110 * s, 220 * s, Color::rgb(139, 92, 246), 88);
        canvas.draw_radial_glow((w as isize) - 60 * s, (h as isize) - 70 * s, 160 * s, Color::rgb(236, 72, 153), 48);
    }
}

/// Stage-34/38: Modern Frameless iOS 26 Status Bar + Live Reactive Music Dynamic Island (Gambar 3!):
/// - Saat musik aktif di background (`music.show_in_dynamic_island()`), Dynamic Island membesar
///   menjadi pill kontrol musik interaktif: `[ (▶/❚❚) | 01:12 ▂▆█▄▇ | (>|) ]`!
/// - Saat idle (tidak ada musik), tampil Dynamic Island ringkas standar dengan titik AI Guard!
fn draw_ios_frameless_status_bar(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
    has_notifs: bool,
    music: Option<&crate::audio::MusicState>,
) {
    let w = canvas.width();
    let s = canvas.dpi_scale();
    let lw = w / s;
    if lw < 160 {
        return;
    }

    if let Some(m) = music {
        if m.show_in_dynamic_island() && lw >= 320 {
            // Left compact time (`x = 10`)
            draw_ui_text(canvas, 10, 15, clock_str, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);

            // === GAMBAR 3 (STAGE-39 FIX): PURE JET-BLACK REACTIVE MUSIC DYNAMIC ISLAND (`x = 68..292, y = 6..38`) ===
            /*
             KODE LAMA STAGE-38 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // canvas.fill_rounded_rect_alpha(ix * s, iy * s, iw * s, ih * s, 16 * s, Color::rgb(214, 222, 234), 228);
             // canvas.fill_rounded_rect(104 * s, 8 * s, 152 * s, 28 * s, 14 * s, Color::rgb(104, 108, 118));
             // KENAPA DIGANTI DI STAGE-39:
             // User meminta Dynamic Island berwarna **HITAM PEKAT** (asli seperti iPhone Dynamic Island!)
             // dengan aksen merah-keoranyean serasi logo MusicIcon.png!
             */
            let ix = 68usize;
            let iw = 224usize;
            let iy = 6usize;
            let ih = 32usize;
            // Pure Jet-Black OLED Dynamic Island Pill + razor-thin specular rim
            canvas.fill_rounded_rect(ix * s, iy * s, iw * s, ih * s, 16 * s, ISLAND_BLACK);
            canvas.stroke_rounded_rect_glass(ix * s, iy * s, iw * s, ih * s, 16 * s, 38, 86);

            // 1. Left Circle: Play / Pause Button (`x = 72..100, y = 8..36`)
            let play_col = if m.playing {
                music::MUSIC_ACCENT_RED_ORANGE
            } else {
                Color::rgb(28, 30, 38)
            };
            canvas.fill_rounded_rect(72 * s, 8 * s, 28 * s, 28 * s, 14 * s, play_col);
            music::draw_play_pause_glyph(canvas, 86, 22, m.playing, 5, Color::TEXT_PRIMARY);

            // 2. Center Pure-Dark Capsule: Live Duration (`MM:SS`) + 5 Glowing Red-Orange Beat Bars!
            canvas.fill_rounded_rect(104 * s, 8 * s, 152 * s, 28 * s, 14 * s, Color::rgb(18, 20, 26));
            let mut dbuf = [0u8; 8];
            let dur_s = crate::audio::format_mm_ss(&mut dbuf, m.elapsed_ms / 1000);
            draw_ui_text(canvas, 114, 16, dur_s, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

            // Stage-67: Ultra-Smooth Physical-Pixel Equalizer Bars in Compact Music Dynamic Island!
            /*
             KODE LAMA STAGE-39..66 (KUANTISASI KASAR PER 3 PIXEL — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
             // for (bi, &lvl) in m.spectrum_bars.iter().enumerate() {
             //     let bh = ((usize::from(lvl) * 18) / 100).clamp(4, 18);
             //     let bx = 172 + bi * 14;
             //     let by = 22usize.saturating_sub(bh / 2);
             //     canvas.fill_rounded_rect(bx * s, by * s, 8 * s, bh * s, 4 * s, bar_colors[bi]);
             // }
             // KENAPA DIGANTI DI STAGE-67:
             // Sebelumnya `bh` dibulatkan ke dp dulu baru dikali `s=3`, sehingga bar melompat 3 piksel
             // sekaligus & tampak kurang mulus! Sekarang tinggi & titik tengah dihitung langsung di
             // piksel fisik asli (`12..54 px` @ FHD 3x, bergerak 1 px per frame!) + bentuk kapsul ramping iOS!
             */
            let bar_colors = [
                Color::rgb(252, 148, 92),
                music::MUSIC_ACCENT_CORAL,
                music::MUSIC_ACCENT_RED_ORANGE,
                Color::rgb(225, 58, 74),
                Color::rgb(255, 166, 108),
            ];
            let max_h_px = 18 * s;
            let min_h_px = 4 * s;
            let cy_px = 22 * s;
            let bar_w_px = 6 * s;
            let bar_r_px = (bar_w_px / 2).max(2);
            for (bi, &lvl) in m.spectrum_bars.iter().enumerate() {
                let bh_px = ((usize::from(lvl) * max_h_px) / 100).clamp(min_h_px, max_h_px);
                let bx_px = (173 + bi * 14) * s;
                let by_px = cy_px.saturating_sub(bh_px / 2);
                canvas.fill_rounded_rect(bx_px, by_px, bar_w_px, bh_px, bar_r_px, bar_colors[bi]);
            }

            // 3. Right Circle: Skip Next Button (`x = 260..288, y = 8..36`)
            canvas.fill_rounded_rect(260 * s, 8 * s, 28 * s, 28 * s, 14 * s, Color::rgb(28, 30, 38));
            music::draw_skip_glyph(canvas, 274, 22, true, Color::TEXT_PRIMARY);

            // Compact right Battery % + Battery Icon (`x = 296..354`)
            let mut pbuf = [0u8; 32];
            let mut pn = push_u32_ascii(&mut pbuf, 0, u32::from(quick.battery_pct));
            pn = push_str_ascii(&mut pbuf, pn, "%");
            let pstr = core::str::from_utf8(&pbuf[..pn]).unwrap_or("85%");
            draw_ui_text(canvas, lw - 62, 15, pstr, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
            let bat_x = (lw - 32) * s;
            let bat_y = 9 * s;
            if !assets::draw_battery_asset_if_present(canvas, bat_x, bat_y, 26 * s, 22 * s, quick.battery_pct) {
                let fill_col = assets::battery_fill_color_for_pct(quick.battery_pct);
                canvas.fill_rounded_rect(bat_x, 15 * s, 20 * s, 10 * s, 3 * s, Color::TEXT_PRIMARY);
                let fill_w = (usize::from(quick.battery_pct.min(100)) * 16 * s) / 100;
                canvas.fill_rect(bat_x + 2 * s, 17 * s, fill_w.max(2 * s), 6 * s, fill_col);
            }
            return;
        }
    }

    // Left: Crisp iOS Time + tiny blue notification dot if unread alerts exist
    draw_ui_text(canvas, 20, 14, clock_str, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
    if has_notifs {
        canvas.fill_rounded_rect(64 * s, 16 * s, 5 * s, 5 * s, 2 * s, Color::NITROGEN_ACCENT);
    }

    // Stage-68: If any 3rd-party `.app` has an active Dynamic Island Live Activity (and Music isn't active),
    // render the live 3rd-party pill or expanded interactive card directly on the Home Screen!
    {
        let reg = live_activity::LIVE_ACTIVITIES.lock();
        if reg.current_island_winner().is_some() {
            if reg.is_expanded() {
                let _ = reg.render_expanded_live_activity_card(canvas);
            } else {
                let _ = reg.render_live_activity_pill(canvas);
            }
            return;
        }
    }

    // Center: Sleek Dynamic Island Pill (`w = 94 dp, h = 24 dp`) with AI Guard privacy dot & lens
    let pill_w = 94usize;
    let pill_x = (lw - pill_w) / 2;
    canvas.fill_rounded_rect(pill_x * s, 8 * s, pill_w * s, 24 * s, 12 * s, ISLAND_BLACK);
    canvas.fill_rounded_rect((pill_x + 9) * s, 14 * s, 12 * s, 12 * s, 6 * s, Color::NITROGEN_BG);
    let shield_dot = if guard_active {
        Color::SAFE_EMERALD
    } else {
        Color::ALERT_CRITICAL_RED
    };
    canvas.fill_rounded_rect((pill_x + 12) * s, 17 * s, 6 * s, 6 * s, 3 * s, shield_dot);
    canvas.fill_rounded_rect((pill_x + pill_w - 22) * s, 15 * s, 10 * s, 10 * s, 5 * s, Color::rgb(22, 32, 52));
    canvas.fill_rounded_rect((pill_x + pill_w - 19) * s, 18 * s, 4 * s, 4 * s, 2 * s, Color::rgb(64, 114, 196));

    // Right: Signal + Wi-Fi + Battery Percentage (`85%`) + Dynamic Color-Coded Battery Icon!
    let sig_x = lw - 116;
    let sig_col = if quick.cellular_on { Color::TEXT_PRIMARY } else { Color::rgb(110, 124, 150) };
    canvas.fill_rounded_rect(sig_x * s, 22 * s, 3 * s, 4 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 5) * s, 20 * s, 3 * s, 6 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 10) * s, 17 * s, 3 * s, 9 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 15) * s, 14 * s, 3 * s, 12 * s, s, sig_col);

    let wifi_x = lw - 92;
    let wifi_col = if quick.wifi_on { Color::TEXT_PRIMARY } else { Color::rgb(110, 124, 150) };
    canvas.fill_rounded_rect(wifi_x * s, 15 * s, 12 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 2) * s, 19 * s, 8 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 5) * s, 23 * s, 2 * s, 2 * s, s, wifi_col);

    // Battery Percentage right beside Battery Icon!
    let mut pbuf = [0u8; 32];
    let mut pn = push_u32_ascii(&mut pbuf, 0, u32::from(quick.battery_pct));
    pn = push_str_ascii(&mut pbuf, pn, "%");
    let pstr = core::str::from_utf8(&pbuf[..pn]).unwrap_or("85%");
    draw_ui_text(canvas, lw - 74, 15, pstr, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);

    let bat_x = (lw - 42) * s;
    let bat_y = 9 * s;
    if !assets::draw_battery_asset_if_present(canvas, bat_x, bat_y, 28 * s, 24 * s, quick.battery_pct) {
        let fill_col = assets::battery_fill_color_for_pct(quick.battery_pct);
        canvas.fill_rounded_rect(bat_x, 15 * s, 22 * s, 11 * s, 3 * s, Color::TEXT_PRIMARY);
        canvas.fill_rounded_rect(bat_x + s, 16 * s, 20 * s, 9 * s, 2 * s, Color::rgb(12, 18, 34));
        canvas.fill_rect(bat_x + 22 * s, 18 * s, 2 * s, 5 * s, Color::TEXT_PRIMARY);
        let fill_w = (usize::from(quick.battery_pct.min(100)) * 18 * s) / 100;
        canvas.fill_rect(bat_x + 2 * s, 17 * s, fill_w.max(2 * s), 7 * s, fill_col);
    }
}

/// Stage-29/30/34 FHD 3x Floating Liquid Glass Top Status Pill (`ICON` on LockScreen & ControlCenter!):
/// Displays compact notification bell + time (left), subtle privacy dot (center), and
/// 4-bar cellular + Wi-Fi + **Battery Percentage (`85%`)** + user's `84x72` color-coded Battery Icon (right)!
fn draw_liquid_glass_status_pill(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
    show_bell_and_time: bool,
    has_notifs: bool,
) {
    let w = canvas.width();
    let s = canvas.dpi_scale();
    let lw = w / s;
    if lw < 160 {
        return;
    }
    canvas.draw_glass_panel(10 * s, 6 * s, (lw - 20) * s, 32 * s, 16 * s, Color::rgb(230, 240, 255), 34, 1);

    if show_bell_and_time {
        draw_mini_bell_icon(canvas, 24, 15, has_notifs);
        draw_ui_text(canvas, 42, 16, clock_str, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    } else {
        let dot = if guard_active {
            Color::SAFE_EMERALD
        } else {
            Color::ALERT_CRITICAL_RED
        };
        canvas.fill_rounded_rect(24 * s, 19 * s, 6 * s, 6 * s, 3 * s, dot);
    }

    // Center subtle privacy indicator dot with dark camera-lens bezel (zero text logs!)
    let shield_dot = if guard_active {
        Color::SAFE_EMERALD
    } else {
        Color::ALERT_CRITICAL_RED
    };
    canvas.fill_rounded_rect((lw / 2 - 6) * s, 16 * s, 12 * s, 12 * s, 6 * s, Color::NITROGEN_BG);
    canvas.fill_rounded_rect((lw / 2 - 3) * s, 19 * s, 6 * s, 6 * s, 3 * s, shield_dot);

    // Right: 4-Bar Cellular Signal (`lw - 122..lw - 104 dp`)
    let sig_x = lw - 122;
    let sig_col = if quick.cellular_on {
        Color::TEXT_PRIMARY
    } else {
        Color::rgb(110, 124, 150)
    };
    canvas.fill_rounded_rect(sig_x * s, 23 * s, 3 * s, 4 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 5) * s, 21 * s, 3 * s, 6 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 10) * s, 18 * s, 3 * s, 9 * s, s, sig_col);
    canvas.fill_rounded_rect((sig_x + 15) * s, 15 * s, 3 * s, 12 * s, s, sig_col);

    // Right: Compact Wi-Fi Icon (`lw - 98..lw - 84 dp`)
    let wifi_x = lw - 98;
    let wifi_col = if quick.wifi_on {
        Color::TEXT_PRIMARY
    } else {
        Color::rgb(110, 124, 150)
    };
    canvas.fill_rounded_rect(wifi_x * s, 16 * s, 12 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 2) * s, 20 * s, 8 * s, 2 * s, s, wifi_col);
    canvas.fill_rounded_rect((wifi_x + 5) * s, 24 * s, 2 * s, 2 * s, s, wifi_col);

    // Right: Stage-34 Battery Percentage right next to Battery Icon!
    let mut pbuf = [0u8; 32];
    let mut pn = push_u32_ascii(&mut pbuf, 0, u32::from(quick.battery_pct));
    pn = push_str_ascii(&mut pbuf, pn, "%");
    let pstr = core::str::from_utf8(&pbuf[..pn]).unwrap_or("85%");
    draw_ui_text(canvas, lw - 80, 16, pstr, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

    // Right: User's Custom `84x72` `BatteryIcon.png` + Dynamically Recolored `BatteryFillIcon.png`!
    let bat_x = (lw - 46) * s;
    let bat_y = 10 * s;
    if !assets::draw_battery_asset_if_present(canvas, bat_x, bat_y, 28 * s, 24 * s, quick.battery_pct) {
        let fill_col = assets::battery_fill_color_for_pct(quick.battery_pct);
        canvas.fill_rounded_rect(bat_x, 16 * s, 22 * s, 11 * s, 3 * s, Color::TEXT_PRIMARY);
        canvas.fill_rounded_rect(bat_x + s, 17 * s, 20 * s, 9 * s, 2 * s, Color::rgb(12, 18, 34));
        canvas.fill_rect(bat_x + 22 * s, 19 * s, 2 * s, 5 * s, Color::TEXT_PRIMARY);
        let fill_w = (usize::from(quick.battery_pct.min(100)) * 18 * s) / 100;
        canvas.fill_rect(bat_x + 2 * s, 18 * s, fill_w.max(2 * s), 7 * s, fill_col);
    }
}

fn draw_mini_bell_icon(canvas: &mut FramebufferCanvas<'_>, x: usize, y: usize, has_dot: bool) {
    let s = canvas.dpi_scale();
    let white = Color::TEXT_PRIMARY;
    canvas.fill_rounded_rect((x + 3) * s, y * s, 6 * s, 8 * s, 3 * s, white);
    canvas.fill_rounded_rect((x + 1) * s, (y + 6) * s, 10 * s, 3 * s, s, white);
    canvas.fill_rounded_rect((x + 4) * s, (y + 10) * s, 4 * s, 2 * s, s, white);
    if has_dot {
        canvas.fill_rounded_rect((x + 9) * s, y * s, 4 * s, 4 * s, 2 * s, Color::NITROGEN_ACCENT);
    }
}

fn draw_flagship_status_bar_with_state(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
) {
    draw_liquid_glass_status_pill(canvas, clock_str, guard_active, quick, true, false);
}

#[allow(dead_code)]
fn _legacy_status_bar_unused(
    canvas: &mut FramebufferCanvas<'_>,
    clock_str: &str,
    guard_active: bool,
    quick: &SystemQuickState,
) {
    let w = canvas.width();
    if w < 160 {
        return;
    }

    // Left: Crisp proportional iOS status bar time
    draw_modern_text(canvas, 18, 9, clock_str, Color::TEXT_PRIMARY);

    // Center: Sleek Dynamic Island Pill with subtle minimalist privacy dot (NO noisy log text!)
    let pill_w = 92;
    let pill_x = (w - pill_w) / 2;
    canvas.fill_rounded_rect(pill_x, 5, pill_w, 19, 9, ISLAND_BLACK);
    let shield_dot = if guard_active {
        Color::SAFE_EMERALD
    } else {
        Color::ALERT_CRITICAL_RED
    };
    canvas.fill_rounded_rect(pill_x + 12, 11, 6, 6, 3, shield_dot);
    // Subtle sapphire-tinted front camera lens
    canvas.fill_rounded_rect(pill_x + pill_w - 20, 10, 8, 8, 4, Color::rgb(26, 36, 56));
    canvas.fill_rounded_rect(pill_x + pill_w - 18, 12, 4, 4, 2, Color::rgb(56, 98, 168));

    // Right: 4-Bar Cellular Network Signal (`x: w - 82 .. w - 64`)
    let sig_x = w - 82;
    let sig_col = if quick.cellular_on {
        Color::TEXT_PRIMARY
    } else {
        Color::rgb(68, 80, 106)
    };
    canvas.fill_rect(sig_x, 15, 3, 4, sig_col);
    canvas.fill_rect(sig_x + 5, 13, 3, 6, sig_col);
    canvas.fill_rect(sig_x + 10, 10, 3, 9, sig_col);
    canvas.fill_rect(sig_x + 15, 7, 3, 12, sig_col);

    // Right: Compact Wi-Fi Wave Icon (`x: w - 58 .. w - 44`)
    let wifi_x = w - 58;
    let wifi_col = if quick.wifi_on {
        Color::TEXT_PRIMARY
    } else {
        Color::rgb(68, 80, 106)
    };
    canvas.fill_rect(wifi_x, 8, 12, 2, wifi_col);
    canvas.fill_rect(wifi_x + 2, 12, 8, 2, wifi_col);
    canvas.fill_rect(wifi_x + 5, 16, 2, 2, wifi_col);

    // Right: Real Battery Outline + Terminal Nub + Green/Gold/Red Fill (`x: w - 38 .. w - 12`)
    let bat_x = w - 38;
    canvas.fill_rounded_rect(bat_x, 8, 22, 11, 3, Color::TEXT_PRIMARY);
    canvas.fill_rounded_rect(bat_x + 1, 9, 20, 9, 2, Color::rgb(12, 18, 34));
    canvas.fill_rect(bat_x + 22, 11, 2, 5, Color::TEXT_PRIMARY); // positive terminal nub
    let fill_w = (usize::from(quick.battery_pct.min(100)) * 18) / 100;
    let bat_col = if quick.battery_pct <= 20 {
        Color::ALERT_CRITICAL_RED
    } else if quick.battery_saver {
        APP_NOTES
    } else {
        Color::SAFE_EMERALD
    };
    canvas.fill_rect(bat_x + 2, 10, fill_w.max(2), 7, bat_col);
}

fn apply_brightness_overlay(canvas: &mut FramebufferCanvas<'_>, brightness_pct: u8) {
    if brightness_pct >= 100 {
        return;
    }
    let dim_alpha = ((100u16.saturating_sub(u16::from(brightness_pct.clamp(20, 100))) * 150) / 100) as u8;
    if dim_alpha > 0 {
        let w = canvas.width();
        let h = canvas.height();
        canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, ISLAND_BLACK, dim_alpha);
    }
}

#[derive(Clone, Copy)]
enum IconGlyph {
    Camera,
    Notes,
    Folder,
    Shield,
    Alert,
    Lock,
    Freeze,
    Key,
}

/// Stage-70: Floating **Crystal Liquid Glass Squircle-Wrapped** App Icon Tile!
/// Icons float above the wallpaper inside a sleek translucent crystal squircle wrapper (NOT boxy!).
fn draw_asset_app_tile_i32(
    canvas: &mut FramebufferCanvas<'_>,
    x: i32,
    y: usize,
    icon_id: AppIconAssetId,
    label: &str,
    pressed: bool,
) {
    let s = canvas.dpi_scale();
    /*
     KODE LAMA STAGE-36..69 (IKON POLOS DENGAN BAYANGAN KOTAK — DIKOMEN BUAT BELAJAR!):
     // draw_clipped_glass_card(canvas, ix + (s as i32), iy + 4 * s, sz, sz, rad, ISLAND_BLACK, 64);
     // assets::draw_app_icon_clipped(canvas, icon_id, ix, iy, sz)
     // KENAPA DIGANTI DI STAGE-70 (CRYSTAL LIQUID GLASS WRAPPER):
     // User ingin ikon tetap mengambang di atas wallpaper namun memiliki pembungkus kaca kristal
     // melengkung halus (tidak kotak-kotak!) dengan efek kilau iOS Liquid Glass!
     */
    let (hx, hy, hsz, hrad, isz) = if pressed {
        ((x - 1) * (s as i32), (y + 1) * s, 54 * s, 16 * s, 40 * s)
    } else {
        ((x - 3) * (s as i32), y.saturating_sub(2) * s, 58 * s, 17 * s, 44 * s)
    };
    canvas.draw_crystal_icon_halo(hx, hy, hsz, hrad, pressed);
    let pad = (hsz.saturating_sub(isz)) / 2;
    let ix = hx + (pad as i32);
    let iy = hy + pad;
    let irad = 11 * s;
    if !assets::draw_app_icon_clipped(canvas, icon_id, ix, iy, isz) {
        let (bg, glyph) = fallback_style_for_asset_icon(icon_id);
        draw_clipped_glass_card(canvas, ix, iy, isz, isz, irad, bg, 255);
        if s == 1 && ix >= 0 && (ix as usize) + isz <= canvas.width() {
            draw_icon_artwork(canvas, (ix as usize) + (isz.saturating_sub(32)) / 2, iy + (isz.saturating_sub(32)) / 2, glyph);
        }
    }
    if pressed {
        draw_clipped_glass_card(canvas, hx, hy, hsz, hsz, hrad, ISLAND_BLACK, 38);
    }
    if s >= 2 {
        draw_ui_text_centered_i32(canvas, x - 10, 72, y + 60, label, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
    } else if x >= 0 {
        let ux = x as usize;
        let label_w = measure_modern_text(label);
        let label_x = ux + (52usize.saturating_sub(label_w)) / 2;
        if label_x < canvas.width() {
            draw_modern_text_alpha(canvas, label_x + 1, y + 61, label, ISLAND_BLACK, 125);
            draw_modern_text(canvas, label_x, y + 60, label, Color::TEXT_PRIMARY);
        }
    }
}

fn draw_asset_app_tile(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    icon_id: AppIconAssetId,
    label: &str,
    pressed: bool,
) {
    draw_asset_app_tile_i32(canvas, x as i32, y, icon_id, label, pressed);
}

fn draw_quick_dock_icon(canvas: &mut FramebufferCanvas<'_>, x: usize, y: usize, icon_id: AppIconAssetId) {
    let s = canvas.dpi_scale();
    // Stage-70: Floating Crystal Squircle Wrapper inside the Floating Crystal Dock!
    let hx = (x.saturating_sub(2) as i32) * (s as i32);
    let hy = y.saturating_sub(2) * s;
    let hsz = 52 * s;
    canvas.draw_crystal_icon_halo(hx, hy, hsz, 15 * s, false);
    let ix = x * s + 4 * s;
    let iy = y * s + 4 * s;
    let sz = 40 * s;
    if !assets::draw_app_icon_if_present(canvas, icon_id, ix, iy, sz) {
        let (bg, glyph) = fallback_style_for_asset_icon(icon_id);
        canvas.fill_rounded_rect(ix, iy, sz, sz, 11 * s, bg);
        canvas.stroke_rounded_rect_glass(ix, iy, sz, sz, 11 * s, 44, 110);
        if s == 1 {
            draw_icon_artwork(canvas, ix + 4, iy + 4, glyph);
        }
    }
}

/// Stage-36/70: Signed-x clipped **Crystal Liquid Glass App Group Panel** with cyan Drag-to-Group hover glow!
fn draw_app_group_folder_card_i32(
    canvas: &mut FramebufferCanvas<'_>,
    x: i32,
    y: usize,
    grp: &AppGroupSpec,
    drag_hovered: bool,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    let (tint, alpha) = if drag_hovered {
        (Color::NITROGEN_ACCENT, 88)
    } else {
        (Color::rgb(238, 246, 255), 42)
    };
    draw_clipped_glass_card(canvas, x * (s as i32), y * s, 150 * s, 94 * s, 22 * s, tint, alpha);
    if x >= 0 && x + 150 <= lw as i32 {
        canvas.stroke_rounded_rect_glass(
            (x as usize) * s,
            y * s,
            150 * s,
            94 * s,
            22 * s,
            if drag_hovered { 128 } else { 58 },
            if drag_hovered { 210 } else { 138 },
        );
    }
    let mx = [(x + 14) * (s as i32), (x + 46) * (s as i32)];
    let my = [(y + 14) * s, (y + 46) * s];
    for (i, &icon_id) in grp.icons.iter().enumerate() {
        let px = mx[i % 2];
        let py = my[i / 2];
        draw_clipped_glass_card(canvas, px - (2 * s as i32), py - 2 * s, 30 * s, 30 * s, 9 * s, Color::rgb(240, 248, 255), 44);
        if !assets::draw_app_icon_clipped(canvas, icon_id, px, py, 26 * s) {
            let (bg, _) = fallback_style_for_asset_icon(icon_id);
            draw_clipped_glass_card(canvas, px, py, 26 * s, 26 * s, 8 * s, bg, 255);
        }
    }
    draw_ui_text_i32(canvas, x + 80, y + 32, grp.as_str(), UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
    draw_ui_text_i32(
        canvas,
        x + 80,
        y + 52,
        if drag_hovered { "Drop here!" } else { "4 apps" },
        UiFontSize::Small,
        if drag_hovered { Color::NITROGEN_ACCENT } else { Color::rgb(214, 228, 248) },
        220,
        false,
    );
}

#[allow(dead_code)]
fn draw_app_group_folder_card(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    grp: &AppGroupSpec,
) {
    draw_app_group_folder_card_i32(canvas, x as i32, y, grp, false);
}

const fn label_for_asset_icon(id: AppIconAssetId) -> &'static str {
    match id {
        AppIconAssetId::Camera => "Camera",
        AppIconAssetId::Notes => "Notes",
        AppIconAssetId::Files => "Files",
        AppIconAssetId::Shield => "Shield",
        AppIconAssetId::Guard => "Guard",
        AppIconAssetId::Vault => "Vault",
        AppIconAssetId::Tasks => "Tasks",
        AppIconAssetId::Settings => "Settings",
        AppIconAssetId::Call => "Phone",
        AppIconAssetId::Message => "Messages",
        AppIconAssetId::Photos => "Photos",
        AppIconAssetId::Music => "Music",
        AppIconAssetId::Calendar => "Calendar",
        AppIconAssetId::Clock => "Clock",
    }
}

const fn fallback_style_for_asset_icon(id: AppIconAssetId) -> (Color, IconGlyph) {
    match id {
        AppIconAssetId::Camera | AppIconAssetId::Photos => (APP_CAM, IconGlyph::Camera),
        AppIconAssetId::Notes | AppIconAssetId::Message => (APP_NOTES, IconGlyph::Notes),
        AppIconAssetId::Files => (APP_FILES, IconGlyph::Folder),
        AppIconAssetId::Shield => (APP_GUARD, IconGlyph::Shield),
        AppIconAssetId::Guard | AppIconAssetId::Music => (APP_CRACK, IconGlyph::Alert),
        AppIconAssetId::Vault | AppIconAssetId::Calendar => (APP_EXPLOIT, IconGlyph::Lock),
        AppIconAssetId::Tasks | AppIconAssetId::Clock | AppIconAssetId::Call => {
            (APP_FREEZE, IconGlyph::Freeze)
        }
        AppIconAssetId::Settings => (APP_PERMS, IconGlyph::Key),
    }
}

fn format_temp_c<'a>(buf: &'a mut [u8; 32], temp_c: u32) -> &'a str {
    let mut out = 0usize;
    out = push_u32_ascii(buf, out, temp_c);
    out = push_str_ascii(buf, out, " C");
    core::str::from_utf8(&buf[..out]).unwrap_or("31 C")
}

/// Formats `used_mib` & `total_mib` honestly and transparently:
/// - `< 1024 MiB` (typical ultra-light NitrogenOS `#![no_std]` usage!): `"156 MB / 8.00 GB"`
/// - `>= 1024 MiB`: `"1.25 / 8.00 GB"`
pub fn format_ram_gb_pair<'a>(buf: &'a mut [u8; 32], used_mib: u32, total_mib: u32) -> &'a str {
    let t_x100 = (total_mib * 100) / 1024;
    let mut out = 0usize;
    if used_mib < 1024 {
        out = push_u32_ascii(buf, out, used_mib);
        out = push_str_ascii(buf, out, " MB / ");
    } else {
        let u_x100 = (used_mib * 100) / 1024;
        out = push_u32_ascii(buf, out, u_x100 / 100);
        out = push_str_ascii(buf, out, ".");
        let uf = u_x100 % 100;
        if uf < 10 {
            out = push_str_ascii(buf, out, "0");
        }
        out = push_u32_ascii(buf, out, uf);
        out = push_str_ascii(buf, out, " / ");
    }
    out = push_u32_ascii(buf, out, t_x100 / 100);
    out = push_str_ascii(buf, out, ".");
    let tf = t_x100 % 100;
    if tf < 10 {
        out = push_str_ascii(buf, out, "0");
    }
    out = push_u32_ascii(buf, out, tf);
    out = push_str_ascii(buf, out, " GB");
    core::str::from_utf8(&buf[..out]).unwrap_or("64 MB / 8.00 GB")
}

/// Realistic per-app native `#![no_std]` FHD working set (code + EL0 stack + FHD buffers, ZERO JVM/ART bloat!).
pub const fn app_ram_usage_mb(app: ActiveApp) -> u32 {
    /*
     KODE LAMA STAGE-29..35 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // ActiveApp::Camera => 24, Notes => 14, Files => 16, Guard => 18, Settings => 12
     // KENAPA DIPERBARUI DI STAGE-36:
     // Di resolusi Full HD `1080x1920`, buffer permukaan & cache aset per aplikasi sedikit lebih besar
     // (tetap 5x-10x lebih hemat dari Android ART/JVM karena NitrogenOS murni `#![no_std]` Rust!).
     */
    match app {
        ActiveApp::Camera => 36,
        ActiveApp::Notes => 18,
        ActiveApp::Files => 22,
        ActiveApp::Guard => 26,
        ActiveApp::Settings => 16,
        ActiveApp::Music => 24,
        ActiveApp::Photos => 22,
        ActiveApp::Calculator => 12,
        ActiveApp::Browser => 18,
        ActiveApp::AppManager => 10,
        ActiveApp::Clock => 8,
        ActiveApp::NotesPro => 12,
        ActiveApp::Weather => 10,
        ActiveApp::Store => 16,
        ActiveApp::Chat => 18,
        _ => 12,
    }
}

const fn app_human_name(app: ActiveApp) -> &'static str {
    match app {
        ActiveApp::Camera => "Camera",
        ActiveApp::Notes => "Notes",
        ActiveApp::Files => "Files",
        ActiveApp::Guard => "Shield",
        ActiveApp::Perms | ActiveApp::Settings => "Settings",
        ActiveApp::Music => "Music",
        ActiveApp::Photos => "Photos",
        ActiveApp::Calculator => "Calculator",
        ActiveApp::Browser => "Browser",
        ActiveApp::AppManager => "AppMgr",
        ActiveApp::Clock => "Clock",
        ActiveApp::NotesPro => "NotesPro",
        ActiveApp::Weather => "Weather",
        ActiveApp::Store => "Store",
        ActiveApp::Chat => "Chat",
        _ => "App",
    }
}

#[allow(dead_code)]
fn draw_apk_icon_interactive(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    bg: Color,
    glyph: IconGlyph,
    label: &str,
    pressed: bool,
) {
    // Tactile iOS press-scale compression (`58x58` -> `54x54` centered when pressed!)
    let (ix, iy, sz, rad) = if pressed {
        (x + 2, y + 2, 54usize, 14usize)
    } else {
        (x, y, 58usize, 15usize)
    };
    // Soft ambient shadow + rounded glass-rimmed squircle tile (uses custom PNG icon if packed!)
    canvas.fill_rounded_rect_alpha(ix + 1, iy + 5, sz, sz, rad, ISLAND_BLACK, 85);
    if !assets::draw_app_icon_if_present(canvas, asset_id_for_glyph(glyph), ix, iy, sz) {
        canvas.fill_rounded_rect(ix, iy, sz, sz, rad, bg);
        canvas.fill_rounded_rect_alpha(ix + 3, iy + 2, sz - 6, 16, 8, DOCK_GLASS, 48);
        canvas.stroke_rounded_rect_glass(ix, iy, sz, sz, rad, 40, 95);
        draw_icon_artwork(canvas, ix + (sz - 32) / 2, iy + (sz - 32) / 2, glyph);
    }
    if pressed {
        canvas.fill_rounded_rect_alpha(ix, iy, sz, sz, rad, ISLAND_BLACK, 45);
    }

    // Clean centered proportional mixed-case label beneath the squircle icon
    let label_w = measure_modern_text(label);
    let label_x = x + (58usize.saturating_sub(label_w)) / 2;
    draw_modern_text_alpha(canvas, label_x + 1, y + 66, label, ISLAND_BLACK, 120);
    draw_modern_text(canvas, label_x, y + 65, label, Color::TEXT_PRIMARY);
}

#[allow(dead_code)]
fn draw_dock_icon(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    bg: Color,
    glyph: IconGlyph,
) {
    canvas.fill_rounded_rect_alpha(x + 1, y + 4, 54, 54, 14, ISLAND_BLACK, 72);
    if !assets::draw_app_icon_if_present(canvas, asset_id_for_glyph(glyph), x, y, 54) {
        canvas.fill_rounded_rect(x, y, 54, 54, 14, bg);
        canvas.fill_rounded_rect_alpha(x + 3, y + 2, 48, 14, 7, DOCK_GLASS, 48);
        canvas.stroke_rounded_rect_glass(x, y, 54, 54, 14, 38, 90);
        draw_icon_artwork(canvas, x + 11, y + 11, glyph);
    }
}

#[allow(dead_code)]
const fn asset_id_for_glyph(glyph: IconGlyph) -> AppIconAssetId {
    match glyph {
        IconGlyph::Camera => AppIconAssetId::Camera,
        IconGlyph::Notes => AppIconAssetId::Notes,
        IconGlyph::Folder => AppIconAssetId::Files,
        IconGlyph::Shield => AppIconAssetId::Shield,
        IconGlyph::Alert => AppIconAssetId::Guard,
        IconGlyph::Lock => AppIconAssetId::Vault,
        IconGlyph::Freeze => AppIconAssetId::Tasks,
        IconGlyph::Key => AppIconAssetId::Settings,
    }
}

/// Draws clean minimalist 32x32 pixel artwork centered inside each squircle APK icon!
fn draw_icon_artwork(canvas: &mut FramebufferCanvas<'_>, x: usize, y: usize, glyph: IconGlyph) {
    let white = Color::TEXT_PRIMARY;
    let dark = Color::NITROGEN_BG;
    match glyph {
        IconGlyph::Camera => {
            canvas.fill_rounded_rect(x + 10, y + 4, 12, 5, 2, white);
            canvas.fill_rounded_rect(x + 2, y + 8, 28, 20, 5, white);
            canvas.fill_rounded_rect(x + 10, y + 12, 12, 12, 6, dark);
            canvas.fill_rounded_rect(x + 13, y + 15, 6, 6, 3, APP_CAM);
        }
        IconGlyph::Notes => {
            canvas.fill_rounded_rect(x + 5, y + 2, 22, 28, 4, white);
            canvas.fill_rect(x + 9, y + 8, 14, 2, dark);
            canvas.fill_rect(x + 9, y + 14, 14, 2, dark);
            canvas.fill_rect(x + 9, y + 20, 10, 2, dark);
        }
        IconGlyph::Folder => {
            canvas.fill_rounded_rect(x + 2, y + 5, 13, 6, 2, white);
            canvas.fill_rounded_rect(x + 2, y + 9, 28, 19, 4, white);
            canvas.fill_rect(x + 6, y + 15, 20, 2, APP_FILES);
        }
        IconGlyph::Shield => {
            canvas.fill_rounded_rect(x + 5, y + 3, 22, 18, 5, white);
            canvas.fill_rounded_rect(x + 8, y + 16, 16, 10, 6, white);
            canvas.fill_rounded_rect(x + 12, y + 22, 8, 7, 4, white);
            canvas.fill_rect(x + 14, y + 9, 4, 10, APP_GUARD);
            canvas.fill_rect(x + 11, y + 12, 10, 4, APP_GUARD);
        }
        IconGlyph::Alert => {
            canvas.fill_rounded_rect(x + 4, y + 4, 24, 24, 6, white);
            canvas.fill_rect(x + 14, y + 8, 4, 10, APP_CRACK);
            canvas.fill_rect(x + 14, y + 21, 4, 4, APP_CRACK);
        }
        IconGlyph::Lock => {
            canvas.fill_rounded_rect(x + 9, y + 3, 14, 12, 5, white);
            canvas.fill_rounded_rect(x + 12, y + 6, 8, 8, 3, APP_EXPLOIT);
            canvas.fill_rounded_rect(x + 5, y + 12, 22, 17, 4, white);
            canvas.fill_rect(x + 14, y + 17, 4, 7, dark);
        }
        IconGlyph::Freeze => {
            // Crisp pause / freeze bars symbolizing 0% CPU Freeze-on-Switch!
            canvas.fill_rounded_rect(x + 6, y + 5, 8, 22, 3, white);
            canvas.fill_rounded_rect(x + 18, y + 5, 8, 22, 3, white);
        }
        IconGlyph::Key => {
            canvas.fill_rounded_rect(x + 4, y + 9, 13, 13, 6, white);
            canvas.fill_rounded_rect(x + 8, y + 13, 5, 5, 2, APP_PERMS);
            canvas.fill_rect(x + 16, y + 14, 13, 4, white);
            canvas.fill_rect(x + 22, y + 18, 3, 4, white);
            canvas.fill_rect(x + 26, y + 18, 3, 4, white);
        }
    }
}

/*
 Stage-15: Full-Screen Smartphone App Views + iOS Swipe-Up Gesture Recognizer!
 Sekarang saat user mengetuk ikon `CAMERA`, `NOTES`, `FILES`, atau `GUARD`, layar 360x640 gak
 cuma munculin toast kecil — tapi beneran masuk ke halaman aplikasi layar penuh lengkap dengan
 tombol aksi interaktif & state yang diawetkan saat **Freeze-on-Switch**!
 Geser ke atas (drag/swipe-up) dari Gesture Pill paling bawah (atau klik pill-nya) untuk
 membekukan aplikasi ke `FrozenPreserved` (0% CPU) dan kembali ke Home; buka lagi aplikasinya ->
 langsung lanjut dari state terakhir (`SHOTS`, `SAVES`, `RESUMES`) tanpa restart/reset!

 NOTE: Format angka memakai buffer stack 32-byte murni `#![no_std]` tanpa `alloc` / heap.
 FUTURE FIX: Tambah animasi transisi slide-up multi-frame saat VirtIO-GPU 60Hz aktif.
                "Geser naik, beku 0% CPU, buka lagi langsung lanjut!"
                                                    - 20/11/2026: RozukenZ
 */

/// Stage-15/16/17 full-screen interactive smartphone applications with preserved Freeze-on-Switch state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveApp {
    Camera,
    Notes,
    Files,
    Guard,
    /// Stage-17 iOS-style Recent Apps Preview Carousel + Opened APK Strip + Live RAM Bar!
    Switcher,
    /// Stage-16 Interactive Permissions & Opt-In Background Micro-Quota Control Center.
    Perms,
    /// Stage-17 Flagship Lock Screen (triggers Sleep Freeze policy & Swipe-Up to Unlock).
    LockScreen,
    /// Stage-19 iOS-Style Pull-Down Control Center (Wi-Fi, 5G, Eco Freeze, Thermal, Brightness, Battery).
    ControlCenter,
    /// Stage-19 Interactive Free Sideload APK Installer (Clean Indie vs Cracked Ransomware Demo).
    SideloadInstaller,
    /// Stage-21 iOS-Style Pull-Down Notification Center (Top-Left swipe down).
    NotificationCenter,
    /// Stage-21 Live Hardware & Kernel Diagnostics / About Phone view.
    AboutDiagnostics,
    /// Stage-31 Complete Flagship iOS x Android Liquid Glass Settings App (16 categories + sub-pages!).
    Settings,
    /// Stage-38 Native NitrogenOS Music App (MP3/MP4/FLAC/WAV/OGG + Spotify-Style Playlists + Dynamic Island!).
    Music,
    /// Stage-46 Modern iOS 26/27 Photos + AI Generative Extend Editor (Light & Dark Mode!).
    Photos,
    /// Stage-55 First Native `.app` Bundle (`Calculator.app`) built purely with N7 Kit (`Aura UI` + `N-Core`)!
    Calculator,
    /// Stage-66 Native N7 Kit Suite Apps directly wired into NitrogenOS UI!
    Browser,
    AppManager,
    Clock,
    NotesPro,
    Weather,
    /// Stage-90: Live Crystal Liquid Glass Nitrogen App Store (`Store.app`, Ed25519 Signed)!
    Store,
    /// Stage-90: Live Crystal Liquid Glass Discord/iMessage Messenger (`NitrogenChat.app`, TLS 1.3 + WSS)!
    Chat,
}

impl ActiveApp {
    pub const fn title(self) -> &'static str {
        match self {
            Self::Camera => "INDIE CAM",
            Self::Notes => "NOTES",
            Self::Files => "FILES (NFS)",
            Self::Guard => "AI GUARD",
            Self::Switcher => "RECENT APPS",
            Self::Perms => "PERMISSIONS",
            Self::LockScreen => "LOCKED",
            Self::ControlCenter => "CONTROL CENTER",
            Self::SideloadInstaller => "SIDELOAD APK",
            Self::NotificationCenter => "NOTIFICATIONS",
            Self::AboutDiagnostics => "ABOUT PHONE",
            Self::Settings => "SETTINGS",
            Self::Music => "MUSIC",
            Self::Photos => "PHOTOS",
            Self::Calculator => "CALCULATOR",
            Self::Browser => "BROWSER",
            Self::AppManager => "APP MANAGER",
            Self::Clock => "CLOCK",
            Self::NotesPro => "NOTES PRO",
            Self::Weather => "WEATHER",
            Self::Store => "NITROGEN STORE",
            Self::Chat => "NITROGEN CHAT",
        }
    }

    pub const fn accent(self) -> Color {
        match self {
            Self::Camera => APP_CAM,
            Self::Notes => APP_NOTES,
            Self::Files => APP_FILES,
            Self::Guard => APP_GUARD,
            Self::Switcher => APP_FREEZE,
            Self::Perms => APP_PERMS,
            Self::LockScreen => Color::NITROGEN_ACCENT,
            Self::ControlCenter => Color::NITROGEN_ACCENT,
            Self::SideloadInstaller => DOCK_PHONE,
            Self::NotificationCenter => APP_CAM,
            Self::AboutDiagnostics => APP_EXPLOIT,
            Self::Settings => Color::NITROGEN_ACCENT,
            Self::Music => Color::rgb(236, 72, 153),
            Self::Photos => photos::PHOTOS_EXTEND_GOLD,
            Self::Calculator => music::MUSIC_ACCENT_RED_ORANGE,
            Self::Browser => Color::rgb(14, 165, 233),
            Self::AppManager => Color::rgb(139, 92, 246),
            Self::Clock => Color::rgb(245, 158, 11),
            Self::NotesPro => Color::rgb(16, 185, 129),
            Self::Weather => Color::rgb(59, 130, 246),
            Self::Store => Color::rgb(16, 185, 129),
            Self::Chat => Color::rgb(88, 86, 214),
        }
    }

    pub const fn preview_slot(self) -> Option<usize> {
        /*
         KODE LAMA STAGE-31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
         // | Self::Settings => None,
         // KENAPA DIPERBAIKI DI STAGE-33 (BUG FIX USER):
         // Karena sebelumnya `Settings` mengembalikan `None`, `LiveAppManager::open_app` tidak
         // memasukkannya ke `recent_apps` sehingga Settings tidak muncul di PreviewScreen freeze!
         // Sekarang `Settings=4`, `Music=5`, `Photos=6`, `Calculator/N7 Kit Apps=7` semua masuk daftar freeze & HD screenshot!
         */
        match self {
            Self::Camera => Some(0),
            Self::Notes => Some(1),
            Self::Files => Some(2),
            Self::Guard => Some(3),
            Self::Settings => Some(4),
            Self::Music => Some(5),
            Self::Photos => Some(6),
            /*
             KODE LAMA STAGE-66..90 (SEMUA NATIVE APP BEREBUT SLOT 7 -> PREVIEW SALAH GAMBAR! — DIKOMEN BUAT BELAJAR!):
             // Self::Calculator | Self::Browser | ... | Self::Store | Self::Chat => Some(7),
             STAGE-91 FIX: `N7 Suite (Calculator..Weather)=7`, `Store=8`, `Chat=9` (`MAX_PREVIEW_SLOTS=10` + `APP_PREVIEW_OWNER`!)
             */
            Self::Calculator
            | Self::Browser
            | Self::AppManager
            | Self::Clock
            | Self::NotesPro
            | Self::Weather => Some(7),
            Self::Store => Some(8),
            Self::Chat => Some(9),
            Self::Switcher
            | Self::Perms
            | Self::LockScreen
            | Self::ControlCenter
            | Self::SideloadInstaller
            | Self::NotificationCenter
            | Self::AboutDiagnostics => None,
        }
    }

    /// Stage-35: Returns `true` for system shades/overlays (`ControlCenter`, `NotificationCenter`,
    /// `LockScreen`) that dismiss DIRECTLY back to Home without playing the standalone-app
    /// minimize/PreviewScreen-style card exit animation!
    pub const fn is_system_overlay(self) -> bool {
        matches!(
            self,
            Self::ControlCenter | Self::NotificationCenter | Self::LockScreen
        )
    }
}

/// Stage-47: Determines whether a tall upward swipe (`GestureEvent::SwipeUpToSwitcher`) must
/// ONLY dismiss the active system overlay back to Home instead of opening `ActiveApp::Switcher`!
/// Fixes the bug where swiping up inside Control Center or Notification Center accidentally
/// summoned the Recent Apps PreviewScreen!
pub const fn swipe_up_to_switcher_should_dismiss_only(active_app: Option<ActiveApp>) -> bool {
    match active_app {
        Some(app) => app.is_system_overlay(),
        None => false,
    }
}

pub const MAX_NOTIFICATIONS: usize = 5;

/// Compact zero-heap notification card entry for Stage-21 iOS-style Notification Center.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationItem {
    pub valid: bool,
    pub category: &'static str,
    pub message: &'static str,
    pub is_alert: bool,
}

impl NotificationItem {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            category: "",
            message: "",
            is_alert: false,
        }
    }
}

/// Live smartphone hardware quick-settings shared across Status Bar, Control Center & Sideload Installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemQuickState {
    pub wifi_on: bool,
    pub cellular_on: bool,
    pub battery_saver: bool,
    pub battery_pct: u8,
    pub thermal_celsius_x10: i16,
    pub brightness_pct: u8,
    /// Stage-46 System-Wide UI Appearance Mode (`false` = Light Mode default, `true` = Dark Mode!).
    pub dark_mode: bool,
    /// `0` = not installed, `1` = installed & running freely (Android-grade freedom!).
    pub indie_gallery_status: u8,
    /// `0` = not installed, `2` = installed freely then Force-Purged by AI Security Guard!
    pub cracked_vip_status: u8,
}

impl SystemQuickState {
    pub const fn default_nominal() -> Self {
        Self {
            wifi_on: true,
            cellular_on: true,
            battery_saver: false,
            battery_pct: 85,
            thermal_celsius_x10: 340,
            brightness_pct: 100,
            dark_mode: false,
            indie_gallery_status: 0,
            cracked_vip_status: 0,
        }
    }
}

/// Stage-20 iOS-style folder locations inside `ActiveApp::Files` (`On My Nitrogen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IosFolder {
    BrowseRoot = 0,
    Documents = 1,
    Photos = 2,
    Downloads = 3,
    AppContainers = 4,
}

impl IosFolder {
    pub const fn title(self) -> &'static str {
        match self {
            Self::BrowseRoot => "BROWSE",
            Self::Documents => "DOCUMENTS",
            Self::Photos => "PHOTOS & CAM",
            Self::Downloads => "DOWNLOADS",
            Self::AppContainers => "APP CONTAINERS",
        }
    }

    pub const fn ios_path(self) -> &'static str {
        match self {
            Self::BrowseRoot => "/ON MY NITROGEN",
            Self::Documents => "/ON MY NITROGEN/DOCUMENTS",
            Self::Photos => "/ON MY NITROGEN/DCIM",
            Self::Downloads => "/ON MY NITROGEN/DOWNLOADS",
            Self::AppContainers => "/ON MY NITROGEN/CONTAINERS",
        }
    }
}

/// Interactive action triggered inside an open full-screen smartphone app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InAppAction {
    PrimaryAction,
    SwipeHome,
    /// Tap the centered preview card inside `ActiveApp::Switcher` to Instant Resume without restart!
    ResumeSelectedRecent,
    /// Tap `[ X ]` on the centered preview card (or flick it up) to Force-Close & free its RAM!
    CloseSelectedRecent,
    /// Slide Recent Apps carousel left/previous or right/next.
    SwitcherPrev,
    SwitcherNext,
    /// Tap one of the previously opened APK icons in the bottom horizontal strip (`0..=3`).
    SelectRecentIndex(u8),
    /// Tap interactive toggle row `0..=3` inside `ActiveApp::Perms`.
    ToggleRow(u8),
    /// Stage-18 Lock Screen PIN keypad digit (`0..=9`).
    PinDigit(u8),
    /// Stage-18 Lock Screen PIN keypad Clear (`CLR`) button.
    PinClear,
    /// Stage-18 Lock Screen PIN keypad Back button (returns to Lock Cover).
    PinBack,
    /// Stage-19 Control Center quick tile toggles (`0=WiFi, 1=5G, 2=EcoFreeze, 3=Thermal, 4=Brightness, 5=Battery`).
    ControlToggle(u8),
    /// Stage-19 Launch Free Sideload APK Installer from Control Center.
    OpenSideloadInstaller,
    /// Stage-19 Lock smartphone directly from Control Center.
    LockFromControl,
    /// Stage-19 Install & run clean sideloaded indie APK (`PIXEL GALLERY.APK`).
    SideloadInstallClean,
    /// Stage-19 Install & launch cracked APK (`MOD PRO VIP.APK`) -> live AI Guard Force Purge!
    SideloadInstallMalicious,
    /// Stage-20 Tap one of the 4 iOS Folders inside `ActiveApp::Files` (`On My Nitrogen`).
    OpenIosFolder(IosFolder),
    /// Stage-20 Tap `< BROWSE` breadcrumb inside an iOS Folder to return to root folder list.
    FilesBackToBrowse,
    /// Stage-21 Open About Phone & Live Hardware Diagnostics from Notification Center.
    OpenAboutDiagnostics,
    /// Stage-29 Tap `Clear All` pill directly on the Lock Screen (Gambar 3)!
    LockClearNotifs,
    /// Stage-31 Interactive action inside the complete iOS x Android Liquid Glass Settings App!
    SettingsAction(settings::SettingsAction),
    /// Stage-38 Interactive action inside the Native NitrogenOS Music App!
    MusicAction(music::MusicAction),
    /// Stage-45 Interactive action inside the Modern iOS 27 Beta Camera App!
    CameraAction(camera::CameraAction),
    /// Stage-46 Interactive action inside the Modern iOS 26/27 Photos + AI Editor App!
    PhotosAction(photos::PhotosAction),
}

/// Snapshot of live per-app preserved state, MRU recent list & RAM telemetry rendered in Stage-17/18 UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppSessionSnapshot {
    pub camera_shots: u32,
    pub camera_resumes: u32,
    pub notes_saves: u32,
    pub notes_resumes: u32,
    pub files_rollbacks: u32,
    pub files_resumes: u32,
    pub guard_scans: u32,
    pub guard_resumes: u32,
    pub fast_path_count: u64,
    pub frozen_apps_count: u32,
    pub cam_perm_allowed: bool,
    pub notes_perm_allowed: bool,
    pub cam_bg_permitted: bool,
    pub notes_bg_permitted: bool,
    /// MRU list of previously opened apps shown in the iOS Recent Apps carousel & bottom APK strip.
    pub recent_apps: [Option<ActiveApp>; 4],
    /// Stage-41 explicit `BgKeepAliveTag` for each recent app (`FROZEN 0%` vs `LIVE AUDIO` / `LIVE SYNC`!).
    pub recent_bg_tags: [crate::sched::BgKeepAliveTag; 4],
    pub recent_count: usize,
    pub recent_selected: usize,
    /// Live smartphone RAM currently used (MiB) vs total available RAM from FDT (MiB).
    pub ram_used_mib: u32,
    pub ram_total_mib: u32,
    /// Real-time neutralized threat count shown inside `AI GUARD`.
    pub threats_halted: u32,
    /// Stage-18 live 4-slot Quarantine History rendered inside `AI GUARD`.
    pub quarantine_entries: [QuarantineEntry; MAX_QUARANTINE_LOG],
    /// Stage-18 Lock Screen PIN Keypad state.
    pub pin_keypad_open: bool,
    pub pin_entered_len: u8,
    pub pin_error_flash: bool,
    pub pin_failed_attempts: u8,
    pub custom_pin_set: bool,
    /// Stage-19 live Control Center & Sideload APK installer state.
    pub quick: SystemQuickState,
    /// Stage-20 active iOS Folder in `ActiveApp::Files` + live 11-Worker Fabric telemetry.
    pub files_folder: IosFolder,
    pub worker_total_jobs: u32,
    pub worker_ram_used_kib: u16,
    /// Stage-21 Notification Center ring buffer + live GICv2 IRQ telemetry for About Phone!
    pub notifications: [NotificationItem; MAX_NOTIFICATIONS],
    pub notif_count: usize,
    pub hw_irq_ticks: u64,
    /// Stage-31 Complete Flagship Settings App state (16 categories, Search, Account, & Sub-pages!).
    pub settings: settings::SettingsAppState,
    /// Stage-38 Native NitrogenOS Music Library, Playlists & Background Dynamic Island state!
    pub music: crate::audio::MusicState,
    /// Stage-45 Modern iOS 27 Beta OLED Camera & 12-Control Liquid Glass Drawer state!
    pub camera: camera::CameraAppState,
    /// Stage-46 Modern iOS 26/27 Photos + AI Generative Extend Editor state!
    pub photos: photos::PhotosAppState,
    /// Stage-50 Single Active Dynamic Island Owner chosen strictly by most-recent app history!
    pub dynamic_island_owner: DynamicIslandOwner,
    /// Stage-55 First Native `.app` (`Calculator.app`) state built purely with N7 Kit (`Aura UI` + `N-Core`)!
    pub calculator: calculator_app::CalculatorApp,
    /// Stage-66 Native N7 Kit Suite Apps (`Browser.app`, `AppManager.app`, `Clock.app`, `NotesPro.app`, `Weather.app`)!
    pub browser: nitrogen_suite::BrowserApp,
    pub app_manager: nitrogen_suite::AppManagerApp,
    pub clock: nitrogen_suite::ClockApp,
    pub notes_pro: nitrogen_suite::NotesProApp,
    pub weather: nitrogen_suite::WeatherApp,
    /// Stage-90: Live Crystal Liquid Glass `Store.app` & `NitrogenChat.app` states!
    pub store_ui: store_chat::StoreAppUiState,
    pub chat_ui: store_chat::ChatAppUiState,
}

impl AppSessionSnapshot {
    pub const fn new() -> Self {
        Self {
            camera_shots: 0,
            camera_resumes: 0,
            notes_saves: 0,
            notes_resumes: 0,
            files_rollbacks: 0,
            files_resumes: 0,
            guard_scans: 0,
            guard_resumes: 0,
            fast_path_count: 0,
            frozen_apps_count: 0,
            cam_perm_allowed: false,
            notes_perm_allowed: false,
            cam_bg_permitted: false,
            notes_bg_permitted: false,
            recent_apps: [None; 4],
            recent_bg_tags: [crate::sched::BgKeepAliveTag::None; 4],
            recent_count: 0,
            recent_selected: 0,
            ram_used_mib: 14,
            ram_total_mib: 512,
            threats_halted: 0,
            quarantine_entries: [QuarantineEntry::empty(); MAX_QUARANTINE_LOG],
            pin_keypad_open: false,
            pin_entered_len: 0,
            pin_error_flash: false,
            pin_failed_attempts: 0,
            custom_pin_set: false,
            quick: SystemQuickState::default_nominal(),
            files_folder: IosFolder::BrowseRoot,
            worker_total_jobs: 0,
            worker_ram_used_kib: 16,
            notifications: [NotificationItem::empty(); MAX_NOTIFICATIONS],
            notif_count: 0,
            hw_irq_ticks: 0,
            settings: settings::SettingsAppState::default_state(),
            music: crate::audio::MusicState::default_library(),
            camera: camera::CameraAppState::default_state(),
            photos: photos::PhotosAppState::default_state(),
            dynamic_island_owner: DynamicIslandOwner::None,
            calculator: calculator_app::CalculatorApp::new(),
            browser: nitrogen_suite::BrowserApp::new(),
            app_manager: nitrogen_suite::AppManagerApp::new(),
            clock: nitrogen_suite::ClockApp::new(),
            notes_pro: nitrogen_suite::NotesProApp::new(),
            weather: nitrogen_suite::WeatherApp::new(),
            store_ui: store_chat::StoreAppUiState::new(),
            chat_ui: store_chat::ChatAppUiState::default_demo(),
        }
    }

    pub fn selected_recent_app(&self) -> Option<ActiveApp> {
        if self.recent_count == 0 {
            return None;
        }
        let idx = self.recent_selected.min(self.recent_count - 1);
        self.recent_apps[idx]
    }

    /// Stage-41: Returns the explicit `BgKeepAliveTag` for the currently centered PreviewScreen app!
    pub fn selected_recent_bg_tag(&self) -> crate::sched::BgKeepAliveTag {
        if self.recent_count == 0 {
            return crate::sched::BgKeepAliveTag::None;
        }
        let idx = self.recent_selected.min(self.recent_count - 1);
        self.recent_bg_tags[idx]
    }

    /// Stage-33: Returns `(left_neighbor_app, right_neighbor_app)` from the REAL frozen recent list
    /// so PreviewScreen side cards show actual frozen apps instead of blank boxes!
    pub fn switcher_neighbor_apps(&self) -> (Option<ActiveApp>, Option<ActiveApp>) {
        let n = self.recent_count;
        if n <= 1 {
            return (None, None);
        }
        let sel = self.recent_selected.min(n - 1);
        if n == 2 {
            let other = self.recent_apps[1 - sel];
            if sel == 0 {
                (None, other)
            } else {
                (other, None)
            }
        } else {
            let prev = self.recent_apps[(sel + n - 1) % n];
            let next = self.recent_apps[(sel + 1) % n];
            (prev, next)
        }
    }
}

/// Stage-33: Carries the REAL pre-freeze thumbnails & app identities for left, center, & right
/// PreviewScreen cards (eliminates empty placeholder side boxes!).
#[derive(Clone, Copy)]
pub struct SwitcherPreviewTriplet<'a> {
    pub prev_app: Option<ActiveApp>,
    pub prev_thumb: Option<&'a [u32; PREVIEW_W * PREVIEW_H]>,
    pub curr_thumb: Option<&'a [u32; PREVIEW_W * PREVIEW_H]>,
    pub next_app: Option<ActiveApp>,
    pub next_thumb: Option<&'a [u32; PREVIEW_W * PREVIEW_H]>,
}

impl<'a> SwitcherPreviewTriplet<'a> {
    pub const fn single(curr_thumb: Option<&'a [u32; PREVIEW_W * PREVIEW_H]>) -> Self {
        Self {
            prev_app: None,
            prev_thumb: None,
            curr_thumb,
            next_app: None,
            next_thumb: None,
        }
    }
}

/// High-level smartphone touch/mouse gesture emitted on pointer release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GestureEvent {
    Tap { x: u16, y: u16 },
    SwipeUpHome,
    /// Tall iOS-style swipe up from the bottom pill into screen center -> opens Recent Apps directly!
    SwipeUpToSwitcher,
    /// Flicking a preview card upward inside Recent Apps -> Force-Close & free RAM!
    SwipeUpCard,
    /// Horizontal swipe left inside Recent Apps -> next opened app preview.
    SwipeLeft,
    /// Horizontal swipe right inside Recent Apps -> previous opened app preview.
    SwipeRight,
    /// Stage-19 iOS pull-down from top-right status bar -> opens Frosted Glass Control Center!
    SwipeDownControlCenter,
    /// Stage-21 iOS pull-down from top-left status bar -> opens Notification Center!
    SwipeDownNotifications,
    /// Stage-51 Pure iOS Left-Edge Swipe-Back (`kiri -> kanan`) -> navigates to previous page inside app!
    EdgeSwipeBack,
}

/// Lightweight iOS-style bottom gesture-bar swipe recognizer (`start_y >= 565`, drag up >= 32 px).
pub struct GestureRecognizer {
    active: bool,
    start_x: u16,
    start_y: u16,
    last_x: u16,
    last_y: u16,
}

impl GestureRecognizer {
    pub const fn new() -> Self {
        Self {
            active: false,
            start_x: 0,
            start_y: 0,
            last_x: 0,
            last_y: 0,
        }
    }

    pub const fn is_pressed(&self) -> bool {
        self.active
    }

    pub fn on_down(&mut self, x: u16, y: u16) {
        self.active = true;
        self.start_x = x;
        self.start_y = y;
        self.last_x = x;
        self.last_y = y;
    }

    pub fn on_move(&mut self, x: u16, y: u16) {
        if self.active {
            self.last_x = x;
            self.last_y = y;
        }
    }

    /// Stage-28: Returns live upward drag distance (`0..=260` px) while pointer is held down
    /// so Lock Screen follows the user's finger/cursor interactively!
    pub const fn live_drag_up_px(&self) -> i32 {
        if !self.active {
            return 0;
        }
        let dy = self.start_y.saturating_sub(self.last_y) as i32;
        if dy > 260 { 260 } else { dy }
    }

    /// Stage-29/37: Returns live signed horizontal drag delta (`-360..=360` px) so PreviewScreen
    /// & HomeScreen multi-page carousel slide continuously side-by-side with the user's finger!
    pub const fn live_drag_x(&self) -> i32 {
        if !self.active {
            return 0;
        }
        let dx = (self.last_x as i32) - (self.start_x as i32);
        if dx > 360 {
            360
        } else if dx < -360 {
            -360
        } else {
            dx
        }
    }

    /// Stage-37: Returns live downward pull distance (`0..=640` px) while pointer is held down
    /// so Control Center & Notification Center unfurl interactively 1:1 with the user's finger!
    pub const fn live_drag_down_px(&self) -> i32 {
        if !self.active {
            return 0;
        }
        let dy = self.last_y.saturating_sub(self.start_y) as i32;
        if dy > 640 { 640 } else { dy }
    }

    /// Stage-33: Returns live signed vertical scroll delta (`start_y - last_y`, positive when dragging UP
    /// to scroll down!) for smooth pixel-level scrolling inside Settings!
    pub const fn live_drag_scroll_y(&self) -> i32 {
        if !self.active {
            return 0;
        }
        (self.start_y as i32) - (self.last_y as i32)
    }

    pub const fn start_pos(&self) -> (u16, u16) {
        (self.start_x, self.start_y)
    }

    pub fn on_up(&mut self) -> Option<GestureEvent> {
        self.on_up_with_context(false)
    }

    /// Context-aware gesture release recognizer: enables `SwipeUpCard` flick-to-close inside Recent Apps!
    pub fn on_up_with_context(&mut self, in_switcher: bool) -> Option<GestureEvent> {
        self.on_up_for_screen(in_switcher, false)
    }

    /// Stage-51: Full screen-context release recognizer supporting pure iOS Left-Edge Swipe-Back (`EdgeSwipeBack`)!
    pub fn on_up_for_screen(
        &mut self,
        in_switcher: bool,
        allow_edge_back: bool,
    ) -> Option<GestureEvent> {
        if !self.active {
            return None;
        }
        self.active = false;
        let dx = self.last_x.abs_diff(self.start_x);
        let dy_up = self.start_y.saturating_sub(self.last_y);
        let dy_down = self.last_y.saturating_sub(self.start_y);
        let dy_abs = self.last_y.abs_diff(self.start_y);

        // 0. Stage-19/21: Pull down from top-right -> Control Center; top-left -> Notification Center!
        if self.start_y <= 64 && dy_down >= 32 && dy_down >= dx / 2 {
            if self.start_x >= 160 {
                return Some(GestureEvent::SwipeDownControlCenter);
            } else {
                return Some(GestureEvent::SwipeDownNotifications);
            }
        }

        /*
         KODE LAMA STAGE-15..90 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
         // if self.start_y >= 565 && dy_up >= 32 && dy_up >= dx / 2 {
         // KENAPA DIPERBAIKI DI STAGE-91:
         // Swipe-up cepat dari garis putih bawah kadang sedikit miring (`dx` agak besar), sehingga
         // gagal masuk `SwipeUpHome` dan memantul kembali ke app! Toleransi kini lebih responsif (`dy_up >= 28 && dy_up >= dx / 3`)!
         */
        // 1. Bottom iOS gesture bar swipe upward!
        if self.start_y >= 565 && dy_up >= 28 && dy_up >= dx / 3 {
            if dy_up >= 130 {
                return Some(GestureEvent::SwipeUpToSwitcher);
            }
            return Some(GestureEvent::SwipeUpHome);
        }

        // 1b. Stage-51: Pure iOS Left-Edge Swipe-Back (`start_x <= 72`, `y = 44..565`, swipe right `>= 44 dp`)!
        if allow_edge_back
            && self.start_x <= 72
            && (44..565).contains(&self.start_y)
            && self.last_x > self.start_x
            && dx >= 44
            && dx >= dy_abs.saturating_mul(2)
        {
            return Some(GestureEvent::EdgeSwipeBack);
        }

        // 2. Horizontal swipe Left / Right (carousel & bottom APK strip navigation!)
        if dx >= 36 && dx >= dy_abs.saturating_mul(2) {
            if self.last_x < self.start_x {
                return Some(GestureEvent::SwipeLeft);
            } else {
                return Some(GestureEvent::SwipeRight);
            }
        }

        // 3. Inside Recent Apps Switcher: flicking the preview card upward force-closes that app!
        if in_switcher && (80..430).contains(&self.start_y) && dy_up >= 48 && dy_up > dx {
            return Some(GestureEvent::SwipeUpCard);
        }

        Some(GestureEvent::Tap {
            x: self.start_x,
            y: self.start_y,
        })
    }
}

/// Stage-51: Returns `true` if `app` currently has a previous page/overlay in its navigation stack
/// that pure iOS Left-Edge Swipe-Back can return to (returns `false` on app root — stays in app like iOS!).
pub fn app_can_edge_swipe_back(app: ActiveApp, snap: &AppSessionSnapshot) -> bool {
    match app {
        ActiveApp::Settings => {
            snap.settings.page != settings::SettingsSubPage::Root || snap.settings.search_focused
        }
        ActiveApp::Photos => snap.photos.view != photos::PhotosView::Gallery,
        ActiveApp::Music => {
            snap.music.options_popup_open
                || snap.music.add_to_playlist_popup_open
                || snap.music.creating_playlist
                || snap.music.view == crate::audio::MusicViewMode::Library
        }
        ActiveApp::Files => snap.files_folder != IosFolder::BrowseRoot,
        ActiveApp::Camera => snap.camera.controls_drawer_open || snap.camera.gallery_preview_open,
        ActiveApp::Calculator => snap.calculator.can_go_back(),
        ActiveApp::AboutDiagnostics => true,
        _ => false,
    }
}

/// Stage-51: Pure iOS-style Left-Edge Swipe-Back state transition across ALL NitrogenOS apps!
/// - Returns `Some(target_app)` when navigating back one level in the current app's page stack.
/// - Returns `None` when already on the app's root screen (pure iOS: stays inside the app, never exits to Home!).
pub fn apply_ios_edge_swipe_back(
    app: ActiveApp,
    snap: &mut AppSessionSnapshot,
) -> Option<ActiveApp> {
    match app {
        ActiveApp::Settings => {
            if snap.settings.page != settings::SettingsSubPage::Root {
                snap.settings.page = settings::SettingsSubPage::Root;
                snap.settings.scroll_y = 0;
                Some(ActiveApp::Settings)
            } else if snap.settings.search_focused {
                snap.settings.search_focused = false;
                Some(ActiveApp::Settings)
            } else {
                None
            }
        }
        ActiveApp::Photos => match snap.photos.view {
            photos::PhotosView::ExtendResult | photos::PhotosView::ExtendPreview => {
                snap.photos.view = photos::PhotosView::Editor;
                Some(ActiveApp::Photos)
            }
            photos::PhotosView::Editor => {
                snap.photos.view = photos::PhotosView::Gallery;
                Some(ActiveApp::Photos)
            }
            photos::PhotosView::VideoPlayer => {
                snap.photos.apply_action(photos::PhotosAction::VideoAction(
                    video::VideoPlayerAction::CloseToGallery,
                ));
                Some(ActiveApp::Photos)
            }
            photos::PhotosView::Gallery => None,
        },
        ActiveApp::Music => {
            if snap.music.options_popup_open || snap.music.add_to_playlist_popup_open {
                snap.music.options_popup_open = false;
                snap.music.add_to_playlist_popup_open = false;
                Some(ActiveApp::Music)
            } else if snap.music.creating_playlist {
                snap.music.creating_playlist = false;
                Some(ActiveApp::Music)
            } else if snap.music.view == crate::audio::MusicViewMode::Library {
                if snap.music.opened_playlist.is_some() {
                    snap.music.opened_playlist = None;
                    snap.music.scroll_y = 0;
                } else {
                    snap.music.view = crate::audio::MusicViewMode::NowPlaying;
                    snap.music.scroll_y = 0;
                }
                Some(ActiveApp::Music)
            } else {
                None
            }
        }
        ActiveApp::Files => {
            if snap.files_folder != IosFolder::BrowseRoot {
                snap.files_folder = IosFolder::BrowseRoot;
                Some(ActiveApp::Files)
            } else {
                None
            }
        }
        ActiveApp::Camera => {
            if snap.camera.controls_drawer_open {
                snap.camera.controls_drawer_open = false;
                Some(ActiveApp::Camera)
            } else if snap.camera.gallery_preview_open {
                snap.camera.gallery_preview_open = false;
                Some(ActiveApp::Camera)
            } else {
                None
            }
        }
        ActiveApp::Calculator => {
            if snap.calculator.on_edge_swipe_back() {
                Some(ActiveApp::Calculator)
            } else {
                None
            }
        }
        ActiveApp::Browser => {
            if snap.browser.on_edge_swipe_back() {
                Some(ActiveApp::Browser)
            } else {
                None
            }
        }
        ActiveApp::NotesPro => {
            if snap.notes_pro.on_edge_swipe_back() {
                Some(ActiveApp::NotesPro)
            } else {
                None
            }
        }
        ActiveApp::AboutDiagnostics => Some(ActiveApp::NotificationCenter),
        _ => None,
    }
}

/// Stage-51: Renders a sleek translucent Liquid Glass Left-Edge Back Pill (`<`) emerging smoothly
/// from the left bezel while the user swipes left -> right to go back!
pub fn draw_ios_edge_back_pill(
    canvas: &mut FramebufferCanvas<'_>,
    drag_px: i32,
    touch_y: u16,
) {
    if drag_px < 8 {
        return;
    }
    let s = canvas.dpi_scale();
    let lh = canvas.height() / s;
    let clamped_dx = (drag_px.clamp(8, 72)) as usize;
    let committed = drag_px >= 44;
    let pill_w = 18 + (clamped_dx * 22) / 72; // smoothly grows 20..40 dp
    let pill_h = 56usize;
    let cy = usize::from(touch_y).clamp(96, lh.saturating_sub(96));
    let py = cy.saturating_sub(pill_h / 2);

    let bg = if committed {
        music::MUSIC_ACCENT_RED_ORANGE
    } else {
        Color::rgb(26, 30, 42)
    };
    let alpha = if committed { 235 } else { 205 };
    canvas.fill_rounded_rect_alpha(0, py * s, pill_w * s, pill_h * s, (pill_w / 2) * s, bg, alpha);
    canvas.stroke_rounded_rect_glass(0, py * s, pill_w * s, pill_h * s, (pill_w / 2) * s, 50, 120);
    // Crisp `<` chevron centered inside the emerging glass edge pill
    let cx = pill_w / 2 + 2;
    for d in 0..=5usize {
        canvas.fill_rect((cx - d) * s, (cy - d) * s, 2 * s, 2 * s, Color::TEXT_PRIMARY);
        canvas.fill_rect((cx - d) * s, (cy + d) * s, 2 * s, 2 * s, Color::TEXT_PRIMARY);
    }
}

/// Hit-tests interactive buttons & the bottom iOS gesture pill inside an active full-screen app.
pub fn hit_test_active_app(app: ActiveApp, x: u16, y: u16) -> Option<InAppAction> {
    let x = usize::from(x);
    let y = usize::from(y);
    if y >= 605 {
        return Some(InAppAction::SwipeHome);
    }
    match app {
        ActiveApp::Camera => {
            if (136..224).contains(&x) && (496..584).contains(&y) {
                Some(InAppAction::PrimaryAction)
            } else {
                None
            }
        }
        ActiveApp::Notes | ActiveApp::Guard => {
            if (32..328).contains(&x) && (508..572).contains(&y) {
                Some(InAppAction::PrimaryAction)
            } else {
                None
            }
        }
        ActiveApp::Files => {
            if (32..328).contains(&x) && (508..572).contains(&y) {
                return Some(InAppAction::PrimaryAction);
            }
            // Top-left iOS `< BROWSE` back pill (`x: 18..148, y: 84..112`)
            if (18..148).contains(&x) && (84..112).contains(&y) {
                return Some(InAppAction::FilesBackToBrowse);
            }
            if (18..342).contains(&x) {
                if (114..180).contains(&y) {
                    return Some(InAppAction::OpenIosFolder(IosFolder::Documents));
                } else if (188..254).contains(&y) {
                    return Some(InAppAction::OpenIosFolder(IosFolder::Photos));
                } else if (262..328).contains(&y) {
                    return Some(InAppAction::OpenIosFolder(IosFolder::Downloads));
                } else if (336..402).contains(&y) {
                    return Some(InAppAction::OpenIosFolder(IosFolder::AppContainers));
                }
            }
            None
        }
        ActiveApp::Switcher => {
            // Stage-29 Gambar 2 PreviewScreen hitboxes:
            // 1. Center Preview Card (`x: 34..326, y: 42..502`) + Left/Right peeking cards
            if (42..504).contains(&y) {
                if x < 34 {
                    return Some(InAppAction::SwitcherPrev);
                }
                if x >= 326 {
                    return Some(InAppAction::SwitcherNext);
                }
                if (274..320).contains(&x) && (48..102).contains(&y) {
                    return Some(InAppAction::CloseSelectedRecent);
                }
                return Some(InAppAction::ResumeSelectedRecent);
            }
            // 2. Bottom `CLOSE ALL` Liquid Glass Pill (`y: 536..610`) -> Close & freeze all apps!
            if (536..612).contains(&y) && (28..332).contains(&x) {
                return Some(InAppAction::PrimaryAction);
            }
            None
        }
        ActiveApp::Perms => {
            if (32..328).contains(&x) && (508..572).contains(&y) {
                return Some(InAppAction::PrimaryAction);
            }
            let rows = [96usize, 190, 284, 378];
            for (idx, ry) in rows.iter().enumerate() {
                if (*ry..*ry + 80).contains(&y) && (18..342).contains(&x) {
                    return Some(InAppAction::ToggleRow(idx as u8));
                }
            }
            None
        }
        ActiveApp::LockScreen => {
            // 3x4 Circular PIN Keypad (`cols: 58..126, 146..214, 234..302`; `rows: 216, 298, 380, 462`)
            let col = if (54..130).contains(&x) {
                Some(0usize)
            } else if (142..218).contains(&x) {
                Some(1usize)
            } else if (230..306).contains(&x) {
                Some(2usize)
            } else {
                None
            };
            let row = if (212..288).contains(&y) {
                Some(0usize)
            } else if (294..370).contains(&y) {
                Some(1usize)
            } else if (376..452).contains(&y) {
                Some(2usize)
            } else if (458..534).contains(&y) {
                Some(3usize)
            } else {
                None
            };
            if let (Some(r), Some(c)) = (row, col) {
                return match (r, c) {
                    (0, 0) => Some(InAppAction::PinDigit(1)),
                    (0, 1) => Some(InAppAction::PinDigit(2)),
                    (0, 2) => Some(InAppAction::PinDigit(3)),
                    (1, 0) => Some(InAppAction::PinDigit(4)),
                    (1, 1) => Some(InAppAction::PinDigit(5)),
                    (1, 2) => Some(InAppAction::PinDigit(6)),
                    (2, 0) => Some(InAppAction::PinDigit(7)),
                    (2, 1) => Some(InAppAction::PinDigit(8)),
                    (2, 2) => Some(InAppAction::PinDigit(9)),
                    (3, 0) => Some(InAppAction::PinClear),
                    (3, 1) => Some(InAppAction::PinDigit(0)),
                    (3, 2) => Some(InAppAction::PinBack),
                    _ => None,
                };
            }
            // Stage-29 Gambar 3 Lock Screen bottom-right `Clear All` pill (`x: 234..344, y: 522..568`)
            if (234..344).contains(&x) && (522..568).contains(&y) {
                return Some(InAppAction::LockClearNotifs);
            }
            if y >= 572 {
                Some(InAppAction::SwipeHome)
            } else {
                None
            }
        }
        ActiveApp::ControlCenter => {
            if (84..166).contains(&y) {
                if (18..174).contains(&x) {
                    return Some(InAppAction::ControlToggle(0)); // Wi-Fi
                } else if (186..342).contains(&x) {
                    return Some(InAppAction::ControlToggle(1)); // Cellular 5G
                }
            } else if (178..260).contains(&y) {
                if (18..174).contains(&x) {
                    return Some(InAppAction::ControlToggle(2)); // Battery Saver / Eco Freeze
                } else if (186..342).contains(&x) {
                    return Some(InAppAction::ControlToggle(3)); // Thermal 34C <-> 44.5C
                }
            } else if (274..332).contains(&y) && (18..342).contains(&x) {
                return Some(InAppAction::ControlToggle(4)); // Brightness 100/75/50/25%
            } else if (344..402).contains(&y) && (18..342).contains(&x) {
                return Some(InAppAction::ControlToggle(5)); // Battery Level 85% <-> 15%
            } else if (420..486).contains(&y) {
                if (18..174).contains(&x) {
                    return Some(InAppAction::OpenSideloadInstaller);
                } else if (186..342).contains(&x) {
                    return Some(InAppAction::LockFromControl);
                }
            } else if (496..556).contains(&y) && (18..342).contains(&x) {
                // Stage-46 System-Wide Light / Dark Mode Appearance Switch Pill!
                return Some(InAppAction::ControlToggle(6));
            }
            None
        }
        ActiveApp::SideloadInstaller => {
            if (32..328).contains(&x) && (508..572).contains(&y) {
                return Some(InAppAction::PrimaryAction);
            }
            if (106..268).contains(&y) && (18..342).contains(&x) {
                return Some(InAppAction::SideloadInstallClean);
            }
            if (284..446).contains(&y) && (18..342).contains(&x) {
                return Some(InAppAction::SideloadInstallMalicious);
            }
            None
        }
        ActiveApp::NotificationCenter => {
            // Stage-35 iOS 26 Beta 4 Notification Center hitboxes:
            // Top-right `[ x ]` glass pill clears all notifications; `[ About ]` / `[ Show less ]` opens Diagnostics!
            if (122..154).contains(&y) {
                if (306..348).contains(&x) {
                    return Some(InAppAction::PrimaryAction); // [ x ] Clear All
                } else if (216..302).contains(&x) {
                    return Some(InAppAction::OpenAboutDiagnostics); // [ About ]
                }
            }
            // Bottom frosted quick action buttons (`y = 508..592`): Left = Clear All, Right = About Phone!
            if (508..592).contains(&y) {
                if (18..174).contains(&x) {
                    return Some(InAppAction::PrimaryAction); // CLEAR ALL
                } else if (186..342).contains(&x) {
                    return Some(InAppAction::OpenAboutDiagnostics); // ABOUT PHONE
                }
            }
            None
        }
        ActiveApp::AboutDiagnostics => {
            if (32..328).contains(&x) && (508..572).contains(&y) {
                return Some(InAppAction::PrimaryAction); // REFRESH LIVE STATS
            }
            None
        }
        ActiveApp::Settings => {
            settings::hit_test_settings(&settings::SettingsAppState::default_state(), x as u16, y as u16)
                .map(InAppAction::SettingsAction)
        }
        ActiveApp::Music => {
            music::hit_test_music(&crate::audio::MusicState::default_library(), x as u16, y as u16)
                .map(InAppAction::MusicAction)
        }
        ActiveApp::Photos => {
            photos::hit_test_photos(&photos::PhotosAppState::default_state(), x as u16, y as u16)
                .map(InAppAction::PhotosAction)
        }
        ActiveApp::Calculator
        | ActiveApp::Browser
        | ActiveApp::AppManager
        | ActiveApp::Clock
        | ActiveApp::NotesPro
        | ActiveApp::Weather
        | ActiveApp::Store
        | ActiveApp::Chat => {
            // Stage-55/66/90: Native N7 Kit `.app` + Store/Chat route live touch directly in `shell::handle_screen_tap`.
            None
        }
    }
}

/// Renders a Stage-15/16/17 full-screen smartphone app (backwards-compatible wrapper without preview buffer).
pub fn render_active_app(
    canvas: &mut FramebufferCanvas<'_>,
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    uptime_ms: u64,
    snap: &AppSessionSnapshot,
) {
    render_active_app_with_preview(canvas, app, battery_pct, guard_active, uptime_ms, snap, None);
}

/// Renders a Stage-17 full-screen interactive smartphone app with optional live pre-freeze preview snapshot!
pub fn render_active_app_with_preview(
    canvas: &mut FramebufferCanvas<'_>,
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    uptime_ms: u64,
    snap: &AppSessionSnapshot,
    preview: Option<&[u32; PREVIEW_W * PREVIEW_H]>,
) {
    let default_motion = UiMotionFrame::settled_lock();
    render_active_app_with_motion(
        canvas,
        app,
        battery_pct,
        guard_active,
        uptime_ms,
        snap,
        preview,
        &default_motion,
    );
}

/// Stage-28 full-screen app renderer driven by live [`UiMotionFrame`] spring/drag physics!
#[allow(clippy::too_many_arguments)]
pub fn render_active_app_with_motion(
    canvas: &mut FramebufferCanvas<'_>,
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    uptime_ms: u64,
    snap: &AppSessionSnapshot,
    preview: Option<&[u32; PREVIEW_W * PREVIEW_H]>,
    motion: &UiMotionFrame,
) {
    let (prev_app, next_app) = snap.switcher_neighbor_apps();
    let triplet = SwitcherPreviewTriplet {
        prev_app,
        prev_thumb: None,
        curr_thumb: preview,
        next_app,
        next_thumb: None,
    };
    render_active_app_with_triplet(
        canvas,
        app,
        battery_pct,
        guard_active,
        uptime_ms,
        snap,
        &triplet,
        motion,
    );
}

/// Stage-33 full-screen app renderer supplying REAL frozen neighbor app previews to PreviewScreen!
#[allow(clippy::too_many_arguments)]
pub fn render_active_app_with_triplet(
    canvas: &mut FramebufferCanvas<'_>,
    app: ActiveApp,
    battery_pct: u8,
    guard_active: bool,
    uptime_ms: u64,
    snap: &AppSessionSnapshot,
    previews: &SwitcherPreviewTriplet<'_>,
    motion: &UiMotionFrame,
) {
    let preview = previews.curr_thumb;
    let w = canvas.width();
    let h = canvas.height();
    let accent = app.accent();

    // Clean deep dark OLED app surface
    canvas.clear(Color::rgb(9, 13, 24));
    let clock_bytes = format_clock_hhmm(uptime_ms);
    let clock_str = core::str::from_utf8(&clock_bytes).unwrap_or("12:06");
    let mut status_quick = snap.quick;
    if status_quick.battery_pct == 85 && battery_pct != 85 {
        status_quick.battery_pct = battery_pct;
    }
    draw_flagship_status_bar_with_state(canvas, clock_str, guard_active, &status_quick);

    if w < 240 || h < 600 {
        return;
    }

    // Top App Header Bar (no Android Back button — pure iOS gesture-first chrome!)
    canvas.fill_rounded_rect(14, 34, w - 28, 44, 14, CARD_BG);
    canvas.fill_rounded_rect(26, 48, 12, 12, 6, accent);
    canvas.draw_text(46, 51, app.title(), Color::TEXT_PRIMARY);
    canvas.draw_text(w - 118, 51, "LIVE FOCUS", accent);

    let mut line_buf1 = [0u8; 32];
    let mut line_buf2 = [0u8; 32];
    let mut line_buf3 = [0u8; 32];

    match app {
        ActiveApp::Camera => {
            /*
             KODE LAMA STAGE-15..44 (VIEWFINDER DEBUG KOTAK BIRU/HIJAU — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
             // draw_card(canvas, 18, 92, w - 36, 310, accent, Color::rgb(6, 10, 18));
             // canvas.draw_text(54, 140, "EL0 HARDWARE SANDBOX", SUBTLE_TEXT);
             // draw_card(canvas, 18, 414, w - 36, 70, Color::SAFE_EMERALD, CARD_BG);
             // canvas.fill_rounded_rect(144, 504, 72, 72, 36, Color::TEXT_PRIMARY);
             //
             // KENAPA DIGANTI DI STAGE-45:
             // User meminta tampilan Kamera modern persis gambar referensi iOS 27 Beta: kanvas hitam OLED
             // murni, top strip `-0.3 EV | HEIF 48 | Flash | Live | Night`, grid 3x3 viewfinder, zoom
             // `.5 / 1x / 2 / 3`, tombol shutter putih ikonik, tombol `::::` untuk drawer kaca 12 kontrol,
             // thumbnail galeri bulat, pill `[ VIDEO | PHOTO | PORTRAIT ]`, & tombol flip kamera!
             */
            camera::render_camera_app(canvas, &snap.camera, snap.camera_shots, status_quick.brightness_pct);
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            return;
        }
        ActiveApp::Notes => {
            draw_card(canvas, 18, 92, w - 36, 310, accent, CARD_BG);
            canvas.draw_text(34, 112, "PERSISTENT NOTE SHEET", accent);
            canvas.fill_rect(34, 130, w - 68, 2, Color::rgb(42, 56, 86));
            canvas.draw_text(34, 150, "NITROGENOS MOBILE 2026", Color::TEXT_PRIMARY);
            canvas.draw_text(34, 174, "VIRTIO-BLK SECTOR #1", SUBTLE_TEXT);
            canvas.draw_text(34, 206, "- EL1 KEYSTORE: ACTIVE", Color::SAFE_EMERALD);
            canvas.draw_text(34, 230, "- FREEZE STATE: SAVED", Color::NITROGEN_ACCENT);
            canvas.draw_text(34, 254, "- ZERO RESTART ON SWAP", SUBTLE_TEXT);

            draw_card(canvas, 18, 414, w - 36, 74, Color::SAFE_EMERALD, CARD_BG);
            let s1 = format_u32_label(&mut line_buf1, "DISK SAVES: ", snap.notes_saves);
            let s2 = format_u32_label(&mut line_buf2, "INSTANT RESUMES: ", snap.notes_resumes);
            canvas.draw_text(32, 428, s1, Color::TEXT_PRIMARY);
            canvas.draw_text(32, 454, s2, Color::SAFE_EMERALD);

            canvas.fill_rounded_rect(36, 514, w - 72, 52, 16, accent);
            canvas.draw_text(86, 535, "SAVE NOTE TO DISK", Color::NITROGEN_BG);
        }
        ActiveApp::Files => {
            /*
             KODE LAMA STAGE-20..52 (TAMPILAN KOTAK BITMAP 8x8 — DIKOMEN BUAT BELAJAR, JANGAN DIHAPUS!):
             // if snap.files_folder == IosFolder::BrowseRoot {
             //     canvas.draw_text(22, 92, "ON MY NITROGEN", Color::TEXT_PRIMARY);
             //     draw_ios_folder_row(canvas, 114, APP_FILES, "DOCUMENTS", "2 ITEMS | COW VAULT");
             //     ...
             // }
             // KENAPA DIGANTI DI STAGE-53:
             // User mengusulkan struktur folder Android (`/storage/emulated/0/`: DCIM, Download,
             // Documents, Music, Movies, Pictures, Android/data) dengan tampilan & keamanan iOS Files
             // Full-HD (Light & Dark Mode) + partisi sistem tersembunyi (`KernelSealedHidden`)!
             */
            files::render_files_app(canvas, snap, clock_str, guard_active);
            return;
        }
        ActiveApp::Guard => {
            draw_card(canvas, 18, 92, w - 36, 310, accent, CARD_BG);
            canvas.draw_text(34, 108, "AI SECURITY GUARD", accent);
            canvas.fill_rect(34, 124, w - 68, 2, Color::rgb(42, 56, 86));
            canvas.draw_text(34, 136, "ENGINE: INT32 | EL1 ARX", Color::SAFE_EMERALD);
            let s_fp = format_u32_label(
                &mut line_buf3,
                "OWN-DATA FAST: ",
                snap.fast_path_count.min(u32::MAX as u64) as u32,
            );
            canvas.draw_text(34, 158, s_fp, Color::TEXT_PRIMARY);
            let s_th = format_u32_label(&mut line_buf2, "THREATS WIPED: ", snap.threats_halted);
            canvas.draw_text(34, 180, s_th, Color::ALERT_CRITICAL_RED);

            // Stage-18 Live Quarantine History List (Last 4 Neutralized Attacks!)
            canvas.fill_rect(34, 202, w - 68, 2, Color::rgb(42, 56, 86));
            canvas.draw_text(34, 212, "QUARANTINE LOG (LAST 4):", Color::NITROGEN_ACCENT);
            let mut shown = 0usize;
            for (idx, q) in snap.quarantine_entries.iter().enumerate() {
                if q.valid {
                    let qy = 234 + idx * 38;
                    let pid_str = format_u32_label(&mut line_buf1, "PID ", q.pid);
                    canvas.fill_rounded_rect_alpha(30, qy - 4, w - 60, 32, 8, ISLAND_BLACK, 130);
                    canvas.draw_text(38, qy + 2, pid_str, SUBTLE_TEXT);
                    canvas.draw_text(118, qy + 2, q.tag, Color::ALERT_CRITICAL_RED);
                    if q.restored_files > 0 {
                        canvas.draw_text(38, qy + 16, "COW ROLLBACK: OK", Color::SAFE_EMERALD);
                    } else {
                        canvas.draw_text(38, qy + 16, "ZERO-WIPED CLEAN", Color::NITROGEN_ACCENT);
                    }
                    shown += 1;
                }
            }
            if shown == 0 {
                canvas.draw_text(34, 256, "NO THREATS YET - CLEAN!", Color::SAFE_EMERALD);
                canvas.draw_text(34, 280, "TAP CRACK/EXPLT TO TEST", SUBTLE_TEXT);
            }

            draw_card(canvas, 18, 414, w - 36, 74, Color::NITROGEN_ACCENT, CARD_BG);
            let s1 = format_u32_label(&mut line_buf1, "SWEEP TESTS: ", snap.guard_scans);
            let s2 = format_u32_label(&mut line_buf2, "INSTANT RESUMES: ", snap.guard_resumes);
            canvas.draw_text(32, 428, s1, Color::TEXT_PRIMARY);
            canvas.draw_text(32, 454, s2, Color::SAFE_EMERALD);

            canvas.fill_rounded_rect(36, 514, w - 72, 52, 16, accent);
            canvas.draw_text(82, 535, "RUN SWEEP GUARD", Color::NITROGEN_BG);
        }
        ActiveApp::Switcher => {
            /*
             Stage-29/30/33 FHD 3x PreviewScreen (EXACT Gambar 2 Liquid Glass Design!):
             - Opsi A: 8-Core SMP Pre-Darkened Blur Cache (`blit_dark_blur_cache_if_ready()` ~1 ms!).
             - Atas kiri: `NAME APP`, atas kanan: `APP RAM USAGE` (TrueType 8-bit AA!).
             - Kiri & Kanan: MENAMPILKAN APLIKASI BEKU ASLI (`previews.prev_app` & `previews.next_app`
               beserta screenshot pra-bekunya!), BUKAN lagi kotak kosong!
             - Tengah: Kartu Preview App besar (`292x460 dp`) bergerak halus via `slide_x`!
             - Bawah: `RAMUSAGE/ALLRAM GB` + tombol pill kaca `Close All`!
             */
            let s = canvas.dpi_scale();
            let lw = w / s;
            let lh = h / s;
            /*
             KODE LAMA STAGE-30 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // if canvas.has_blur_backdrop() { canvas.copy_full_blur_backdrop(); }
             // canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(6, 10, 22), 92);
             // KENAPA DIGANTI DI STAGE-33 (OPSI A):
             // `blit_dark_blur_cache_if_ready()` langsung menyalin backdrop blur+gelap dari VRAM
             // lewat 8-Core SMP dalam 1 pass (~1 ms) tanpa perlu pass scrim 2,07 juta piksel lagi!
             */
            if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_cache_if_ready()) {
                if canvas.has_blur_backdrop() {
                    canvas.copy_full_blur_backdrop();
                } else {
                    draw_aurora_wallpaper(canvas);
                    canvas.blur_rect_in_place(0, 0, w, h, 2);
                }
                canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(6, 10, 22), 92);
            }

            let slide_x = motion.switcher_offset_x.clamp(-310, 310);
            // Stage-34 Smooth Spring Entrance & Swipe-Up Exit for PreviewScreen (`switcher_scale_y` & `app_swipe_up_px`)!
            let sw_scale = motion.switcher_scale_y.clamp(120, SPRING_SCALE);
            let exit_lift = motion.app_swipe_up_px.clamp(0, 260);
            let y_anim_shift = (((SPRING_SCALE - sw_scale) * 260) / SPRING_SCALE) - (exit_lift * 65) / 100;
            let card_top_dp = (42i32 + y_anim_shift).clamp(0, (lh as i32) - 80) as usize;
            let neigh_top_dp = (48i32 + y_anim_shift).clamp(0, (lh as i32) - 80) as usize;

            if let Some(sel_app) = snap.selected_recent_app() {
                // Header directly above center card: Left = NAME APP + LIVE BG/FROZEN Tag | Right = APP RAM USAGE
                if card_top_dp >= 26 {
                    let hdr_x = (36i32 + slide_x).clamp(8, (lw as i32) - 100) as usize;
                    let hdr_y = card_top_dp - 28;
                    let bg_tag = snap.selected_recent_bg_tag();
                    let dot_col = if bg_tag.allows_bg_run() {
                        Color::rgb(237, 110, 77)
                    } else {
                        Color::SAFE_EMERALD
                    };
                    canvas.fill_rounded_rect(hdr_x * s, (hdr_y + 6) * s, 6 * s, 6 * s, 3 * s, dot_col);
                    let app_name = app_human_name(sel_app);
                    draw_ui_text(
                        canvas,
                        hdr_x + 12,
                        hdr_y,
                        app_name,
                        UiFontSize::Medium,
                        Color::TEXT_PRIMARY,
                        250,
                        true,
                    );
                    // Stage-41: Crisp LIVE AUDIO / LIVE SYNC vs FROZEN 0% tag badge beside app name!
                    let name_w_dp = if s >= 2 {
                        crate::drivers::font_atlas::font_for_tier(UiFontSize::Medium).measure_width(app_name) / s
                    } else {
                        measure_modern_text(app_name)
                    };
                    let badge_x = (hdr_x + 18 + name_w_dp).min(lw.saturating_sub(148));
                    let badge_bg = if bg_tag.allows_bg_run() {
                        Color::rgb(236, 91, 69)
                    } else {
                        Color::rgb(22, 42, 38)
                    };
                    let badge_fg = if bg_tag.allows_bg_run() {
                        Color::TEXT_PRIMARY
                    } else {
                        Color::SAFE_EMERALD
                    };
                    canvas.fill_rounded_rect_alpha(badge_x * s, (hdr_y + 2) * s, 72 * s, 16 * s, 8 * s, badge_bg, 200);
                    draw_ui_text_centered(
                        canvas,
                        badge_x,
                        72,
                        hdr_y + 4,
                        bg_tag.badge_label(),
                        UiFontSize::Small,
                        badge_fg,
                        245,
                        false,
                    );
                    let app_mb = app_ram_usage_mb(sel_app);
                    let mut rbuf = [0u8; 32];
                    let mut rlen = 0usize;
                    rlen = push_u32_ascii(&mut rbuf, rlen, app_mb);
                    rlen = push_str_ascii(&mut rbuf, rlen, " MB");
                    let ram_str = core::str::from_utf8(&rbuf[..rlen]).unwrap_or("16 MB");
                    let ram_w_dp = if s >= 2 {
                        crate::drivers::font_atlas::font_for_tier(UiFontSize::Small).measure_width(ram_str) / s
                    } else {
                        measure_modern_text(ram_str)
                    };
                    let rx = (324i32 + slide_x - ram_w_dp as i32).clamp(160, (lw as i32) - 24) as usize;
                    draw_ui_text(canvas, rx, hdr_y + 5, ram_str, UiFontSize::Small, Color::NITROGEN_ACCENT, 255, false);
                }

                /*
                 KODE LAMA STAGE-29/30 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
                 // let left_x = (-274i32 + slide_x) * (s as i32);
                 // draw_clipped_glass_card(canvas, left_x, 48 * s, 292 * s, 448 * s, 24 * s, ...); // kotak kosong!
                 // let right_x = (342i32 + slide_x) * (s as i32);
                 // draw_clipped_glass_card(canvas, right_x, 48 * s, 292 * s, 448 * s, 24 * s, ...); // kotak kosong!
                 //
                 // KENAPA DIGANTI DI STAGE-33:
                 // User meminta kotak kiri & kanan tidak kosong melainkan langsung menampilkan
                 // aplikasi nyata yang sedang di-freeze (`prev_app` & `next_app` lengkap dengan previewnya)!
                 */
                // Left Peeking Neighbor Card — REAL frozen app + live pre-freeze preview!
                if let Some(prev_app) = previews.prev_app {
                    let left_dp_x = -274i32 + slide_x;
                    draw_neighbor_frozen_card(canvas, left_dp_x, neigh_top_dp, 292, 448, prev_app, previews.prev_thumb);
                }
                // Right Peeking Neighbor Card — REAL frozen app + live pre-freeze preview!
                if let Some(next_app) = previews.next_app {
                    let right_dp_x = 342i32 + slide_x;
                    draw_neighbor_frozen_card(canvas, right_dp_x, neigh_top_dp, 292, 448, next_app, previews.next_thumb);
                }

                // Center Large Pre-Freeze Preview Card (`292x460 dp`) with smooth vertical entrance/exit!
                let center_x = (34i32 + slide_x) * (s as i32);
                draw_clipped_glass_card(canvas, center_x, card_top_dp * s, 292 * s, 460 * s, 24 * s, Color::rgb(225, 236, 252), 40);

                // Live Pre-Freeze App Screen Preview blitted smoothly with bilinear interpolation!
                let inner_x = center_x + (11 * s) as i32;
                if let Some(thumb) = preview {
                    blit_preview_scaled_clipped(canvas, inner_x, (card_top_dp + 12) * s, 270 * s, 432 * s, thumb);
                } else {
                    draw_clipped_glass_card(canvas, inner_x, (card_top_dp + 12) * s, 270 * s, 432 * s, 18 * s, Color::rgb(14, 20, 36), 210);
                    let cx_dp = 34i32 + slide_x;
                    if cx_dp >= 0 && cx_dp + 292 <= lw as i32 && card_top_dp + 240 < lh {
                        draw_ui_text_centered(
                            canvas,
                            cx_dp as usize,
                            292,
                            card_top_dp + 184,
                            app_human_name(sel_app),
                            UiFontSize::Medium,
                            sel_app.accent(),
                            255,
                            true,
                        );
                        draw_ui_text_centered(
                            canvas,
                            cx_dp as usize,
                            292,
                            card_top_dp + 222,
                            "Tap to resume",
                            UiFontSize::Small,
                            Color::SAFE_EMERALD,
                            225,
                            false,
                        );
                    }
                }

                // Subtle top-right close chip inside center card
                let close_x_dp = 34i32 + slide_x + 252;
                if close_x_dp >= 0 && close_x_dp + 26 < lw as i32 && card_top_dp + 42 < lh {
                    canvas.fill_rounded_rect((close_x_dp as usize) * s, (card_top_dp + 14) * s, 26 * s, 26 * s, 13 * s, Color::ALERT_CRITICAL_RED);
                    draw_ui_text_centered(canvas, close_x_dp as usize, 26, card_top_dp + 20, "x", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
                }
            } else {
                canvas.draw_glass_panel(34 * s, card_top_dp * s, 292 * s, 460 * s, 24 * s, Color::rgb(228, 240, 255), 32, 1);
                if card_top_dp + 240 < lh {
                    draw_ui_text_centered(
                        canvas,
                        34,
                        292,
                        card_top_dp + 194,
                        "No Recent Apps",
                        UiFontSize::Medium,
                        Color::TEXT_PRIMARY,
                        235,
                        true,
                    );
                    draw_ui_text_centered(
                        canvas,
                        34,
                        292,
                        card_top_dp + 230,
                        "Open an app to preview it here",
                        UiFontSize::Small,
                        SUBTLE_TEXT,
                        205,
                        false,
                    );
                }
            }

            // Below Center Card: Centered `RAMUSAGE/ALLRAM GB` + `Close All` gliding smoothly with transition!
            let foot_shift = ((SPRING_SCALE - sw_scale) * 90) / SPRING_SCALE + (exit_lift / 3);
            let ram_y = (516 + foot_shift).clamp(480, (lh as i32) - 44) as usize;
            let btn_y = (556 + foot_shift).clamp(510, (lh as i32) - 18) as usize;
            let total = snap.ram_total_mib.max(1);
            let used = snap.ram_used_mib.min(total);
            let ram_gb_str = format_ram_gb_pair(&mut line_buf1, used, total);
            draw_ui_text_centered(
                canvas,
                0,
                lw,
                ram_y,
                ram_gb_str,
                UiFontSize::Medium,
                Color::TEXT_PRIMARY,
                245,
                true,
            );

            // Bottom Frosted Liquid Glass Pill Button: `Close All`
            if btn_y + 52 <= lh {
                canvas.draw_glass_panel(34 * s, btn_y * s, (lw - 68) * s, 52 * s, 26 * s, Color::rgb(232, 242, 255), 42, 1);
                draw_ui_text_centered(canvas, 34, lw - 68, btn_y + 18, "Close All", UiFontSize::Medium, Color::TEXT_PRIMARY, 250, false);
            }

            // Subtle translucent Home Indicator Bar
            let pill_w = 132 * s;
            let pill_x = (w - pill_w) / 2;
            canvas.fill_rounded_rect_alpha(pill_x, h - 10 * s, pill_w, 4 * s, 2 * s, HOME_PILL, 210);
            let _ = lh;
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::LockScreen => {
            let s = canvas.dpi_scale();
            let lw = w / s;
            let lh = h / s;
            if !snap.pin_keypad_open {
                /*
                 Stage-29/30 FHD 3x LockScreen (EXACT Gambar 3 Liquid Glass Design — ZERO System Logs!):
                 - Top Glass Pill: compact status icons + User's 84x72 Color-Coded Battery.
                 - Center Hero Stack: `Monday` -> 200px `Segoe UI Light` Clock -> `23 NOVEMBER 2026` -> `31 C`.
                 - Bottom Row: Left `Notification` + Right Glass Pill `Clear All`!
                 */
                let drag = motion.lock_drag_up_px.clamp(0, 220);
                if drag > 16 && canvas.has_blur_backdrop() {
                    canvas.copy_full_blur_backdrop();
                    let blur_veil = ((drag * 120) / 220).clamp(0, 120) as u8;
                    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(6, 10, 22), blur_veil);
                } else {
                    draw_aurora_wallpaper(canvas);
                    if drag > 16 {
                        let blur_veil = ((drag * 120) / 220).clamp(0, 120) as u8;
                        canvas.blur_rect_in_place(0, 0, w, h, 1);
                        canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(6, 10, 22), blur_veil);
                    }
                }

                // 1. Top Floating Liquid Glass Status Pill (`Icon(battery, wifi or connection)`)
                draw_liquid_glass_status_pill(canvas, clock_str, guard_active, &status_quick, false, false);

                let lift = (drag * 45) / 100;
                let content_alpha = (255 - ((drag * 140) / 220)).clamp(90, 255) as u8;

                // 2. Centered Day of Week (`Monday`)
                let day_y = (102i32 - lift).max(46) as usize;
                draw_ui_text_centered(
                    canvas,
                    0,
                    lw,
                    day_y,
                    "Monday",
                    UiFontSize::Medium,
                    Color::TEXT_PRIMARY,
                    content_alpha,
                    true,
                );

                // 3. HUGE 200px TrueType `Segoe UI Light` Anti-Aliased Clock (`12:06`) — exact Gambar 3!
                let clock_y = (138i32 - lift).max(66) as usize;
                draw_ui_clock_centered(
                    canvas,
                    lw / 2,
                    clock_y,
                    clock_str,
                    82,
                    Color::TEXT_PRIMARY,
                    content_alpha,
                    true,
                );

                // 4. Full Date (`23 NOVEMBER 2026`)
                let date_y = (242i32 - lift).max(150) as usize;
                draw_ui_text_centered(
                    canvas,
                    0,
                    lw,
                    date_y,
                    "23 NOVEMBER 2026",
                    UiFontSize::Medium,
                    Color::rgb(236, 244, 255),
                    ((u16::from(content_alpha) * 235) / 255) as u8,
                    true,
                );

                // 5. Large Temperature (`31 C`)
                let temp_y = (288i32 - lift).max(186) as usize;
                let temp_c = if status_quick.thermal_celsius_x10 >= 430 { 44 } else { 31 };
                let temp_txt = format_temp_c(&mut line_buf1, temp_c);
                draw_ui_text_centered(
                    canvas,
                    0,
                    lw,
                    temp_y,
                    temp_txt,
                    UiFontSize::Large,
                    Color::TEXT_PRIMARY,
                    content_alpha,
                    true,
                );

                // 6. Optional Latest Notification Glass Toast above bottom bar
                if snap.notif_count > 0 && snap.notifications[0].valid {
                    let ny = (456i32 - lift / 2).clamp(350, 480) as usize;
                    canvas.draw_glass_panel(18 * s, ny * s, (lw - 36) * s, 54 * s, 18 * s, Color::rgb(230, 240, 255), 36, 1);
                    draw_ui_text(canvas, 34, ny + 10, snap.notifications[0].category, UiFontSize::Small, Color::NITROGEN_ACCENT, 255, false);
                    draw_ui_text(canvas, 34, ny + 28, snap.notifications[0].message, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
                }

                // 7. Bottom Row: Left `Notification` + Right Glass Pill `Clear All` (exact Gambar 3!)
                let foot_y = (530i32 - lift / 3).min((lh - 90) as i32) as usize;
                draw_ui_text(
                    canvas,
                    20,
                    foot_y + 8,
                    "Notification",
                    UiFontSize::Medium,
                    Color::TEXT_PRIMARY,
                    content_alpha,
                    true,
                );
                canvas.draw_glass_panel((lw - 118) * s, foot_y * s, 100 * s, 38 * s, 19 * s, Color::rgb(232, 242, 255), 44, 1);
                draw_ui_text_centered(
                    canvas,
                    lw - 118,
                    100,
                    foot_y + 12,
                    "Clear All",
                    UiFontSize::Small,
                    Color::TEXT_PRIMARY,
                    245,
                    false,
                );

                // Subtle swipe prompt + Home Indicator Bar
                draw_ui_text_centered(
                    canvas,
                    0,
                    lw,
                    596,
                    "Swipe up to unlock",
                    UiFontSize::Small,
                    Color::rgb(226, 236, 250),
                    175,
                    false,
                );
            } else {
                // Stage-28/30/33 FHD Opsi A Pre-Darkened Glass Cache (~1 ms 8-Core SMP copy!)
                if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_cache_if_ready()) {
                    if canvas.has_blur_backdrop() {
                        canvas.copy_full_blur_backdrop();
                    } else {
                        draw_aurora_wallpaper(canvas);
                        canvas.blur_rect_in_place(0, 0, w, h, 2);
                    }
                    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(7, 11, 24), 118);
                }
                draw_liquid_glass_status_pill(canvas, clock_str, guard_active, &status_quick, false, false);

                draw_minimal_lock_glyph(canvas, w / 2, 56 * s, 235);
                if snap.pin_error_flash {
                    draw_ui_text_centered(
                        canvas,
                        0,
                        lw,
                        88,
                        "Try Again",
                        UiFontSize::Medium,
                        Color::ALERT_CRITICAL_RED,
                        245,
                        false,
                    );
                } else {
                    draw_ui_text_centered(
                        canvas,
                        0,
                        lw,
                        88,
                        "Enter Passcode",
                        UiFontSize::Medium,
                        Color::TEXT_PRIMARY,
                        240,
                        false,
                    );
                }

                // 4 Crisp iOS Passcode Rings with live horizontal spring shake (`motion.pin_shake_x`)!
                let shake = motion.pin_shake_x.clamp(-24, 24);
                for i in 0..4u8 {
                    let dx = ((118i32 + i32::from(i) * 38 + shake).clamp(16, (lw - 32) as i32) as usize) * s;
                    let filled = i < snap.pin_entered_len;
                    if snap.pin_error_flash {
                        canvas.fill_rounded_rect(dx, 134 * s, 14 * s, 14 * s, 7 * s, Color::ALERT_CRITICAL_RED);
                    } else if filled {
                        canvas.fill_rounded_rect(dx, 134 * s, 14 * s, 14 * s, 7 * s, Color::NITROGEN_ACCENT);
                    } else {
                        canvas.fill_rounded_rect_alpha(dx, 134 * s, 14 * s, 14 * s, 7 * s, DOCK_GLASS, 185);
                        canvas.fill_rounded_rect(dx + 2 * s, 136 * s, 10 * s, 10 * s, 5 * s, Color::rgb(16, 24, 44));
                    }
                }

                // 3x4 Circular Liquid Glass Keypad (`68dp` -> `204x204 px` on FHD!)
                let labels: [[(&str, u8); 3]; 4] = [
                    [("1", 1), ("2", 2), ("3", 3)],
                    [("4", 4), ("5", 5), ("6", 6)],
                    [("7", 7), ("8", 8), ("9", 9)],
                    [("Clear", 10), ("0", 0), ("Delete", 11)],
                ];
                let cols = [58usize, 146, 234];
                let rows = [216usize, 298, 380, 462];
                for (r, &ry) in rows.iter().enumerate() {
                    for (c, &cx) in cols.iter().enumerate() {
                        let (lbl, key_id) = labels[r][c];
                        let is_pressed = motion.pressed_keypad_idx == Some(key_id);
                        if lbl.len() == 1 {
                            let (bx, by, dia) = if is_pressed {
                                ((cx + 2) * s, (ry + 2) * s, 64 * s)
                            } else {
                                (cx * s, ry * s, 68 * s)
                            };
                            canvas.draw_glass_circle(
                                bx,
                                by,
                                dia,
                                Color::rgb(232, 242, 255),
                                38,
                                is_pressed,
                            );
                            draw_ui_clock_centered(
                                canvas,
                                cx + 34,
                                ry + 20,
                                lbl,
                                24,
                                Color::TEXT_PRIMARY,
                                255,
                                false,
                            );
                        } else {
                            let alpha = if is_pressed { 255 } else { 205 };
                            draw_ui_text_centered(
                                canvas,
                                cx,
                                68,
                                ry + 26,
                                lbl,
                                UiFontSize::Small,
                                Color::TEXT_PRIMARY,
                                alpha,
                                false,
                            );
                        }
                    }
                }
            }
            let pill_w = 132 * s;
            let pill_x = (w - pill_w) / 2;
            canvas.fill_rounded_rect_alpha(pill_x, h - 13 * s, pill_w, 5 * s, 2 * s, HOME_PILL, 225);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::ControlCenter => {
            /*
             Stage-37 Interactive Live Pull-Down Curtain for Control Center:
             - Saat user menarik turun dari pojok kanan atas (`motion.shade_pull_y < lh`), tirai
               Liquid Glass buram-gelap meluncur turun mengikuti posisi jari 1:1 di atas wallpaper Home,
               lengkap dengan garis kaca bawah & ubin Wi-Fi/5G/Low Power/Brightness yang ikut turun mulus!
             - Saat `shade_pull_y >= lh` (terbuka penuh), seluruh layout dirender 100% identik seperti biasa!
             */
            let s = canvas.dpi_scale();
            let lw = w / s;
            let lh = h / s;
            let pull_y = motion.shade_pull_y.clamp(0, lh as i32) as usize;
            let is_partial = pull_y < lh;
            let y_shift: i32 = if is_partial {
                -(((lh.saturating_sub(pull_y)) as i32) / 8)
            } else {
                0
            };

            if !is_partial {
                if !status_quick.dark_mode {
                    // Stage-46 Light Mode Control Center frosted veil!
                    if canvas.has_blur_backdrop() {
                        canvas.copy_full_blur_backdrop();
                    } else {
                        draw_aurora_wallpaper(canvas);
                        canvas.blur_rect_in_place(0, 0, w, h, 2);
                    }
                    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(234, 240, 250), 150);
                } else if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_cache_if_ready()) {
                    if canvas.has_blur_backdrop() {
                        canvas.copy_full_blur_backdrop();
                    } else {
                        draw_aurora_wallpaper(canvas);
                        canvas.blur_rect_in_place(0, 0, w, h, 2);
                    }
                    canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(6, 10, 22), 96);
                }
            } else {
                draw_aurora_wallpaper(canvas);
                if pull_y > 0 {
                    if status_quick.dark_mode {
                        if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_curtain_rows(pull_y * s)) {
                            canvas.fill_rounded_rect_alpha(0, 0, w, pull_y * s, 0, Color::rgb(6, 10, 22), 132);
                        }
                    } else {
                        canvas.fill_rounded_rect_alpha(0, 0, w, pull_y * s, 0, Color::rgb(234, 240, 250), 185);
                    }
                    // Luminous frosted glass bottom rim + tactile pull-handle pill
                    canvas.fill_rounded_rect_alpha(
                        0,
                        pull_y.saturating_sub(2) * s,
                        w,
                        2 * s,
                        0,
                        Color::rgb(220, 236, 255),
                        115,
                    );
                    if pull_y >= 18 {
                        let hw = 72 * s;
                        canvas.fill_rounded_rect_alpha(
                            (w - hw) / 2,
                            (pull_y - 10) * s,
                            hw,
                            4 * s,
                            2 * s,
                            HOME_PILL,
                            215,
                        );
                    }
                }
            }

            let cc_ink = if status_quick.dark_mode { Color::TEXT_PRIMARY } else { Color::rgb(20, 24, 34) };
            let cc_sub = if status_quick.dark_mode { SUBTLE_TEXT } else { Color::rgb(74, 84, 104) };
            let cc_card_tint = if status_quick.dark_mode { Color::rgb(230, 240, 255) } else { Color::rgb(252, 253, 255) };
            let cc_card_alpha = if status_quick.dark_mode { 30 } else { 188 };

            if !is_partial || pull_y >= 46 {
                draw_liquid_glass_status_pill(canvas, clock_str, guard_active, &status_quick, true, false);
            }
            if let Some(ty) = shade_row_y(46, 24, y_shift, pull_y, is_partial) {
                draw_ui_text(canvas, 22, ty, "Control Center", UiFontSize::Medium, cc_ink, 255, false);
            }

            if let Some(ry) = shade_row_y(84, 80, y_shift, pull_y, is_partial) {
                draw_cc_tile(
                    canvas,
                    18,
                    ry,
                    "Wi-Fi",
                    if status_quick.wifi_on { "Connected" } else { "Off" },
                    status_quick.wifi_on,
                    Color::NITROGEN_ACCENT,
                    status_quick.dark_mode,
                );
                draw_cc_tile(
                    canvas,
                    186,
                    ry,
                    "Cellular",
                    if status_quick.cellular_on { "5G Active" } else { "Airplane" },
                    status_quick.cellular_on,
                    Color::SAFE_EMERALD,
                    status_quick.dark_mode,
                );
            }
            if let Some(ry) = shade_row_y(178, 80, y_shift, pull_y, is_partial) {
                draw_cc_tile(
                    canvas,
                    18,
                    ry,
                    "Low Power",
                    if status_quick.battery_saver { "On" } else { "Off" },
                    status_quick.battery_saver,
                    APP_NOTES,
                    status_quick.dark_mode,
                );
                let is_hot = status_quick.thermal_celsius_x10 >= 430;
                draw_cc_tile(
                    canvas,
                    186,
                    ry,
                    "Thermal",
                    if is_hot { "Warm" } else { "Cool" },
                    is_hot,
                    Color::ALERT_CRITICAL_RED,
                    status_quick.dark_mode,
                );
            }

            let bar_w = (lw - 64) * s;
            if let Some(ry) = shade_row_y(274, 58, y_shift, pull_y, is_partial) {
                canvas.draw_glass_panel(18 * s, ry * s, (lw - 36) * s, 58 * s, 18 * s, cc_card_tint, cc_card_alpha, 1);
                let br_lbl = format_u32_label(
                    &mut line_buf1,
                    "Brightness ",
                    u32::from(status_quick.brightness_pct),
                );
                draw_ui_text(canvas, 32, ry + 9, br_lbl, UiFontSize::Small, cc_ink, 255, false);
                canvas.fill_rounded_rect_alpha(32 * s, (ry + 32) * s, bar_w, 12 * s, 6 * s, Color::rgb(12, 18, 34), 90);
                let br_fill = ((usize::from(status_quick.brightness_pct) * bar_w) / 100).clamp(10 * s, bar_w);
                canvas.fill_rounded_rect(32 * s, (ry + 32) * s, br_fill, 12 * s, 6 * s, if status_quick.dark_mode { Color::TEXT_PRIMARY } else { Color::rgb(14, 116, 218) });
            }

            if let Some(ry) = shade_row_y(344, 58, y_shift, pull_y, is_partial) {
                let bat_accent = assets::battery_fill_color_for_pct(status_quick.battery_pct);
                canvas.draw_glass_panel(18 * s, ry * s, (lw - 36) * s, 58 * s, 18 * s, cc_card_tint, cc_card_alpha, 1);
                let bat_lbl = format_u32_label(
                    &mut line_buf2,
                    "Battery ",
                    u32::from(status_quick.battery_pct),
                );
                draw_ui_text(canvas, 32, ry + 9, bat_lbl, UiFontSize::Small, bat_accent, 255, false);
                canvas.fill_rounded_rect_alpha(32 * s, (ry + 32) * s, bar_w, 12 * s, 6 * s, Color::rgb(12, 18, 34), 90);
                let bat_fill = ((usize::from(status_quick.battery_pct) * bar_w) / 100).clamp(10 * s, bar_w);
                canvas.fill_rounded_rect(32 * s, (ry + 32) * s, bat_fill, 12 * s, 6 * s, bat_accent);
            }

            if let Some(ry) = shade_row_y(420, 62, y_shift, pull_y, is_partial) {
                canvas.draw_glass_panel(18 * s, ry * s, 156 * s, 62 * s, 18 * s, DOCK_PHONE, 175, 1);
                draw_ui_text_centered(canvas, 18, 156, ry + 24, "Installer", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

                canvas.draw_glass_panel(186 * s, ry * s, 156 * s, 62 * s, 18 * s, APP_EXPLOIT, 185, 1);
                draw_ui_text_centered(canvas, 186, 156, ry + 24, "Lock Screen", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
            }

            // Stage-46 System-Wide Light / Dark Appearance Quick Toggle Pill (`y = 496..552 dp`, `ControlToggle(6)`)!
            if let Some(ry) = shade_row_y(496, 54, y_shift, pull_y, is_partial) {
                let (pill_tint, pill_a, pill_fg, title_txt, badge_txt) = if status_quick.dark_mode {
                    (Color::rgb(42, 52, 86), 215, Color::TEXT_PRIMARY, "Appearance: Dark Mode", "DARK")
                } else {
                    (Color::rgb(255, 252, 240), 225, Color::rgb(22, 24, 34), "Appearance: Light Mode", "LIGHT")
                };
                canvas.draw_glass_panel(18 * s, ry * s, (lw - 36) * s, 54 * s, 18 * s, pill_tint, pill_a, 1);
                // Sun / Moon emblem circle on left
                let orb_col = if status_quick.dark_mode { Color::rgb(129, 140, 248) } else { photos::PHOTOS_EXTEND_GOLD };
                canvas.fill_rounded_rect(32 * s, (ry + 14) * s, 26 * s, 26 * s, 13 * s, orb_col);
                if status_quick.dark_mode {
                    // Crescent cutout for Moon icon
                    canvas.fill_rounded_rect(41 * s, (ry + 16) * s, 14 * s, 14 * s, 7 * s, pill_tint);
                }
                draw_ui_text(canvas, 68, ry + 19, title_txt, UiFontSize::Small, pill_fg, 255, false);
                canvas.fill_rounded_rect((lw - 84) * s, (ry + 15) * s, 54 * s, 24 * s, 12 * s, orb_col);
                draw_ui_text_centered(
                    canvas,
                    lw - 84,
                    54,
                    ry + 21,
                    badge_txt,
                    UiFontSize::Small,
                    if status_quick.dark_mode { Color::TEXT_PRIMARY } else { Color::rgb(20, 18, 12) },
                    255,
                    false,
                );
            }

            if !is_partial {
                draw_ui_text_centered(canvas, 0, lw, 594, "Swipe up to close", UiFontSize::Small, cc_sub, 195, false);
                let pill_w = 132 * s;
                let pill_x = (w - pill_w) / 2;
                canvas.fill_rounded_rect_alpha(pill_x, h - 13 * s, pill_w, 5 * s, 2 * s, if status_quick.dark_mode { HOME_PILL } else { Color::rgb(52, 60, 76) }, 225);
            }
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::SideloadInstaller => {
            // Stage-19 Free Sideload APK Installer: proves Android-grade freedom + AI Guard Force Purge!
            draw_card(canvas, 18, 102, w - 36, 164, DOCK_PHONE, CARD_BG);
            canvas.draw_text(32, 118, "PIXEL GALLERY.APK", Color::TEXT_PRIMARY);
            canvas.draw_text(32, 140, "ORIGIN: SIDELOADED (INDIE)", SUBTLE_TEXT);
            canvas.draw_text(32, 162, "STORE LOCK-IN: NONE (FREE)", Color::NITROGEN_ACCENT);
            if status_quick.indie_gallery_status == 1 {
                canvas.fill_rounded_rect(32, 198, w - 64, 48, 12, Color::SAFE_EMERALD);
                canvas.draw_text(64, 218, "RUNNING - ALLOWED!", Color::NITROGEN_BG);
            } else {
                canvas.fill_rounded_rect(32, 198, w - 64, 48, 12, APP_CAM);
                canvas.draw_text(68, 218, "INSTALL & RUN FREE", Color::NITROGEN_BG);
            }

            draw_card(canvas, 18, 282, w - 36, 164, Color::ALERT_CRITICAL_RED, CARD_BG);
            canvas.draw_text(32, 298, "MOD PRO VIP.APK (CRACK)", Color::TEXT_PRIMARY);
            canvas.draw_text(32, 320, "ORIGIN: UNKNOWN UNSIGNED", SUBTLE_TEXT);
            canvas.draw_text(32, 342, "PAYLOAD: HIDDEN RANSOMWARE", APP_NOTES);
            if status_quick.cracked_vip_status == 2 {
                canvas.fill_rounded_rect(32, 378, w - 64, 48, 12, Color::ALERT_CRITICAL_RED);
                canvas.draw_text(44, 398, "PURGED! DATA 100% SAFE", Color::TEXT_PRIMARY);
            } else {
                canvas.fill_rounded_rect(32, 378, w - 64, 48, 12, APP_NOTES);
                canvas.draw_text(52, 398, "INSTALL & TEST GUARD", Color::NITROGEN_BG);
            }

            canvas.fill_rounded_rect(36, 514, w - 72, 52, 16, APP_PERMS);
            canvas.draw_text(74, 535, "RESET SIDELOAD DEMO", Color::TEXT_PRIMARY);
        }
        ActiveApp::NotificationCenter => {
            /*
             Stage-35 iOS 26 Beta 4 Liquid Glass Notification Center (persis desain referensi user!):
             KODE LAMA STAGE-21 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
             // draw_aurora_wallpaper(canvas);
             // draw_flagship_status_bar_with_state(canvas, clock_str, guard_active, &status_quick);
             // canvas.draw_text(20, 42, "NOTIFICATIONS", Color::TEXT_PRIMARY);
             // if snap.notif_count == 0 { draw_card(..., "ALL CAUGHT UP!", "ZERO UNREAD KERNEL ALERTS"); }
             // canvas.fill_rounded_rect(18, 514, 156, 52, 14, Color::ALERT_CRITICAL_RED);
             //
             // KENAPA DIGANTI DI STAGE-35:
             // Tampilan lama masih memakai kotak debug `draw_card` + font 8x8 kasar. Kini diganti
             // gaya **iOS 26 Beta 4 Liquid Glass** dengan:
             // 1. Backdrop `DARK_BLUR_CACHE` (~1 ms 8-Core SMP!) agar teks putih super terbaca di atas wallpaper.
             // 2. Status bar frameless + Dynamic Island + persentase baterai live.
             // 3. Kartu Priority Banner atas + Header grup `"Notifications"` + pill kaca `[ About ]` & `[ x ]`.
             // 4. Tumpukan kartu notifikasi kaca gelap-transparan (`r=22 dp`, ikon rounded kiri, judul + jam kanan,
             //    pesan putih kontras, & avatar chip kanan) + bar bawah Weather `31 C` + Battery Ring `85%`!
             */
            let s = canvas.dpi_scale();
            let lw = w / s;
            let lh = h / s;
            let pull_y = motion.shade_pull_y.clamp(0, lh as i32) as usize;
            let is_partial = pull_y < lh;
            let y_shift: i32 = if is_partial {
                -(((lh.saturating_sub(pull_y)) as i32) / 8)
            } else {
                0
            };

            // 1. O(1) SMP Pre-Darkened Frosted Wallpaper Backdrop (or interactive descending curtain!)
            if is_partial {
                draw_aurora_wallpaper(canvas);
                if pull_y > 0 {
                    if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_curtain_rows(pull_y * s)) {
                        canvas.fill_rounded_rect_alpha(0, 0, w, pull_y * s, 0, Color::rgb(8, 16, 26), 136);
                    }
                    canvas.fill_rounded_rect_alpha(
                        0,
                        pull_y.saturating_sub(2) * s,
                        w,
                        2 * s,
                        0,
                        Color::rgb(220, 236, 255),
                        115,
                    );
                    if pull_y >= 18 {
                        let hw = 72 * s;
                        canvas.fill_rounded_rect_alpha(
                            (w - hw) / 2,
                            (pull_y - 10) * s,
                            hw,
                            4 * s,
                            2 * s,
                            HOME_PILL,
                            215,
                        );
                    }
                }
            } else if !(s >= 2 && crate::drivers::ramfb::blit_dark_blur_cache_if_ready()) {
                if canvas.has_blur_backdrop() {
                    canvas.copy_full_blur_backdrop();
                } else {
                    draw_aurora_wallpaper(canvas);
                }
                canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(8, 16, 26), 108);
            }

            // 2. Modern Frameless iOS 26 Status Bar (Time | Dynamic Island | Signal + Wi-Fi + Battery %)
            if !is_partial || pull_y >= 44 {
                draw_ios_frameless_status_bar(canvas, clock_str, guard_active, &status_quick, snap.notif_count > 0, None);
            }

            // 3. Top Priority Liquid Glass Summary Card (`y = 46..114 dp`, exact top iOS 26 card!)
            if let Some(py) = shade_row_y(46, 68, y_shift, pull_y, is_partial) {
                canvas.draw_glass_panel(
                    14 * s,
                    py * s,
                    (lw - 28) * s,
                    68 * s,
                    22 * s,
                    Color::rgb(24, 34, 48),
                    130,
                    1,
                );
                let prio_col = if guard_active { Color::SAFE_EMERALD } else { Color::ALERT_CRITICAL_RED };
                canvas.fill_rounded_rect(26 * s, (py + 14) * s, 38 * s, 38 * s, 10 * s, prio_col);
                draw_ui_text_centered(canvas, 26, 38, py + 26, "N", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, false);
                draw_ui_text(canvas, 74, py + 12, "NitrogenOS Guard", UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
                draw_ui_text(canvas, lw - 52, py + 12, "now", UiFontSize::Small, SUBTLE_TEXT, 220, false);
                draw_ui_text(
                    canvas,
                    74,
                    py + 32,
                    "Real-time protection active on RK3588S.",
                    UiFontSize::Small,
                    Color::rgb(226, 236, 248),
                    235,
                    false,
                );
            }

            // 4. iOS 26 Section Header Row (`y = 124..150 dp`): Left "Notifications" | Right [ About ] [ x ]
            if let Some(hy) = shade_row_y(124, 26, y_shift, pull_y, is_partial) {
                draw_ui_text(canvas, 20, hy + 6, "Notifications", UiFontSize::Medium, Color::TEXT_PRIMARY, 255, true);
                canvas.draw_glass_panel(220 * s, hy * s, 80 * s, 26 * s, 13 * s, Color::rgb(32, 42, 58), 145, 1);
                draw_ui_text_centered(canvas, 220, 80, hy + 7, "About", UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
                canvas.draw_glass_panel(308 * s, hy * s, 36 * s, 26 * s, 13 * s, Color::rgb(32, 42, 58), 145, 1);
                draw_ui_text_centered(canvas, 308, 36, hy + 6, "x", UiFontSize::Small, Color::TEXT_PRIMARY, 245, false);
            }

            // 5. Stacked Dark-Frosted iOS 26 Beta 4 Notification Glass Cards (`y = 160..484 dp`)
            let timestamps = ["now", "2m", "5m", "12m"];
            if snap.notif_count == 0 {
                // Clean iOS 26 Beta 4 style default system cards + subtle status when no unread alerts!
                let default_cards: [(&str, &str, Color, &str); 3] = [
                    ("Messages", "Welcome to NitrogenOS Liquid Glass UI", Color::NITROGEN_ACCENT, "now"),
                    ("Battery & Power", "Orange Pi 5 RK3588S running cool at 0% idle", Color::SAFE_EMERALD, "4m"),
                    ("Security Shield", "Zero threats detected - CoW Vault sealed", Color::rgb(139, 92, 246), "12m"),
                ];
                for (i, &(title, body, col, ts)) in default_cards.iter().enumerate() {
                    let Some(ny) = shade_row_y(160 + i * 82, 74, y_shift, pull_y, is_partial) else {
                        continue;
                    };
                    canvas.draw_glass_panel(
                        14 * s,
                        ny * s,
                        (lw - 28) * s,
                        74 * s,
                        22 * s,
                        Color::rgb(22, 30, 44),
                        136,
                        1,
                    );
                    canvas.fill_rounded_rect(26 * s, (ny + 18) * s, 36 * s, 36 * s, 10 * s, col);
                    draw_ui_text_centered(canvas, 26, 36, ny + 29, "i", UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
                    draw_ui_text(canvas, 72, ny + 14, title, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
                    draw_ui_text(canvas, lw - 54, ny + 14, ts, UiFontSize::Small, SUBTLE_TEXT, 220, false);
                    draw_ui_text(canvas, 72, ny + 38, body, UiFontSize::Small, Color::rgb(224, 234, 248), 235, false);
                }
            } else {
                for i in 0..snap.notif_count.min(4) {
                    let item = snap.notifications[i];
                    if !item.valid {
                        continue;
                    }
                    let Some(ny) = shade_row_y(160 + i * 82, 74, y_shift, pull_y, is_partial) else {
                        continue;
                    };
                    let badge_col = if item.is_alert {
                        Color::ALERT_CRITICAL_RED
                    } else {
                        Color::NITROGEN_ACCENT
                    };
                    canvas.draw_glass_panel(
                        14 * s,
                        ny * s,
                        (lw - 28) * s,
                        74 * s,
                        22 * s,
                        Color::rgb(22, 30, 44),
                        142,
                        1,
                    );
                    // Left rounded app icon badge
                    canvas.fill_rounded_rect(26 * s, (ny + 18) * s, 36 * s, 36 * s, 10 * s, badge_col);
                    draw_ui_text_centered(
                        canvas,
                        26,
                        36,
                        ny + 29,
                        if item.is_alert { "!" } else { "N" },
                        UiFontSize::Small,
                        Color::TEXT_PRIMARY,
                        255,
                        false,
                    );
                    draw_ui_text(canvas, 72, ny + 14, item.category, UiFontSize::Small, Color::TEXT_PRIMARY, 255, true);
                    draw_ui_text(canvas, lw - 54, ny + 14, timestamps[i % 4], UiFontSize::Small, SUBTLE_TEXT, 220, false);
                    draw_ui_text(canvas, 72, ny + 38, item.message, UiFontSize::Small, Color::rgb(228, 238, 250), 240, false);
                    // Right small circular avatar chip like iOS 26 Threads cards
                    canvas.fill_rounded_rect((lw - 46) * s, (ny + 36) * s, 20 * s, 20 * s, 10 * s, badge_col);
                }
            }

            // 6. Bottom iOS 26 Lock/Notif Quick Strip (`y = 492..612 dp`):
            if let Some(wy) = shade_row_y(480, 38, y_shift, pull_y, is_partial) {
                let temp_c = ((status_quick.thermal_celsius_x10 / 10).clamp(20, 60)) as u32;
                let temp_s = format_temp_c(&mut line_buf1, temp_c);
                draw_ui_text(canvas, 24, wy + 12, temp_s, UiFontSize::Small, Color::TEXT_PRIMARY, 245, true);
                draw_ui_text(canvas, 68, wy + 12, "Partly Cloudy", UiFontSize::Small, SUBTLE_TEXT, 225, false);

                let bat_col = assets::battery_fill_color_for_pct(status_quick.battery_pct);
                let mut bbuf = [0u8; 32];
                let mut bn = push_u32_ascii(&mut bbuf, 0, u32::from(status_quick.battery_pct));
                bn = push_str_ascii(&mut bbuf, bn, "%");
                let bstr = core::str::from_utf8(&bbuf[..bn]).unwrap_or("85%");
                canvas.draw_glass_circle((lw - 64) * s, wy * s, 38 * s, bat_col, 62, false);
                draw_ui_text_centered(canvas, lw - 64, 38, wy + 13, bstr, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
            }

            // Frosted Liquid Glass Bottom Action Pills (`y = 526..574 dp`)
            if let Some(by) = shade_row_y(526, 46, y_shift, pull_y, is_partial) {
                canvas.draw_glass_panel(18 * s, by * s, 156 * s, 46 * s, 23 * s, Color::rgb(30, 40, 56), 145, 1);
                draw_ui_text_centered(canvas, 18, 156, by + 16, "Clear All", UiFontSize::Small, Color::TEXT_PRIMARY, 250, false);

                canvas.draw_glass_panel(186 * s, by * s, 156 * s, 46 * s, 23 * s, Color::rgb(30, 40, 56), 145, 1);
                draw_ui_text_centered(canvas, 186, 156, by + 16, "About Phone", UiFontSize::Small, Color::TEXT_PRIMARY, 250, false);
            }

            if !is_partial {
                draw_ui_text_centered(canvas, 0, lw, 590, "Swipe up to close", UiFontSize::Small, SUBTLE_TEXT, 185, false);
                let pill_w = 132 * s;
                let pill_x = (w - pill_w) / 2;
                canvas.fill_rounded_rect_alpha(pill_x, h - 13 * s, pill_w, 5 * s, 2 * s, HOME_PILL, 225);
            }
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::AboutDiagnostics => {
            // Stage-21 Live Hardware & Kernel Diagnostics (`v1.0-RC1`)
            draw_card(canvas, 18, 92, w - 36, 396, APP_EXPLOIT, CARD_BG);
            canvas.draw_text(32, 108, "NITROGENOS V1.0-RC1", Color::NITROGEN_ACCENT);
            canvas.fill_rect(32, 126, w - 64, 2, Color::rgb(42, 56, 86));

            canvas.draw_text(32, 142, "SOC: ARM64 CORTEX-A57", Color::TEXT_PRIMARY);
            canvas.draw_text(32, 166, "MMU: L1->L2 DUAL EL0 ISO", Color::SAFE_EMERALD);

            let s_irq = format_u32_label(
                &mut line_buf1,
                "GICV2 100HZ IRQS: ",
                snap.hw_irq_ticks.min(u32::MAX as u64) as u32,
            );
            canvas.draw_text(32, 194, s_irq, Color::TEXT_PRIMARY);

            let s_up = format_u32_label(
                &mut line_buf2,
                "UPTIME (SEC): ",
                (uptime_ms / 1000).min(u32::MAX as u64) as u32,
            );
            canvas.draw_text(32, 218, s_up, SUBTLE_TEXT);

            let s_ram = format_pair_u32(
                &mut line_buf3,
                snap.ram_used_mib,
                "/",
                snap.ram_total_mib,
                " MB RAM",
            );
            canvas.draw_text(32, 246, s_ram, Color::SAFE_EMERALD);

            canvas.fill_rect(32, 272, w - 64, 2, Color::rgb(42, 56, 86));
            canvas.draw_text(32, 286, "WORKERS: 1A+4S+2GFX+3IO+2G+4H", Color::NITROGEN_ACCENT);
            let s_wk = format_pair_u32(
                &mut line_buf1,
                u32::from(snap.worker_ram_used_kib),
                "/44KB | JOBS:",
                snap.worker_total_jobs,
                "",
            );
            canvas.draw_text(32, 310, s_wk, Color::SAFE_EMERALD);

            canvas.draw_text(32, 340, "STORAGE: NFS EL1-ARX", Color::TEXT_PRIMARY);
            canvas.draw_text(32, 364, "PIN VAULT: SALTED SEC#12", Color::SAFE_EMERALD);
            let s_th = format_u32_label(&mut line_buf2, "THREATS WIPED: ", snap.threats_halted);
            canvas.draw_text(32, 392, s_th, Color::ALERT_CRITICAL_RED);
            canvas.draw_text(32, 424, "STAGE 0..21 VERIFIED OK", Color::NITROGEN_ACCENT);
            canvas.draw_text(32, 452, "BY ROZUKENZ - PURE RUST", SUBTLE_TEXT);

            canvas.fill_rounded_rect(36, 514, w - 72, 52, 16, APP_EXPLOIT);
            canvas.draw_text(68, 535, "REFRESH DIAGNOSTICS", Color::TEXT_PRIMARY);
        }
        ActiveApp::Perms => {
            // Stage-16 Interactive Permissions & Opt-In Background Quota Control Center!
            draw_perm_toggle_row(
                canvas,
                96,
                "INDIE CAM",
                "CAMERA & MIC (DISK V2)",
                snap.cam_perm_allowed,
                "ALLOW",
                "BLOCK",
            );
            draw_perm_toggle_row(
                canvas,
                190,
                "NOTES APP",
                "DOCS & FILES (DISK V2)",
                snap.notes_perm_allowed,
                "ALLOW",
                "BLOCK",
            );
            draw_perm_toggle_row(
                canvas,
                284,
                "CAM BG QUOTA",
                "OPT-IN BG (2T / 4F RAM)",
                snap.cam_bg_permitted,
                "BG ON",
                "0% FRZ",
            );
            draw_perm_toggle_row(
                canvas,
                378,
                "NOTES BG QUOTA",
                "OPT-IN BG (2T / 4F RAM)",
                snap.notes_bg_permitted,
                "BG ON",
                "0% FRZ",
            );

            canvas.fill_rounded_rect(36, 514, w - 72, 52, 16, Color::ALERT_CRITICAL_RED);
            canvas.draw_text(74, 535, "RESET ALL PERMS", Color::TEXT_PRIMARY);
        }
        ActiveApp::Settings => {
            settings::render_settings_screen(
                canvas,
                clock_str,
                guard_active,
                &status_quick,
                snap,
                &snap.settings,
            );
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::Music => {
            music::render_music_screen(canvas, clock_str, guard_active, &status_quick, &snap.music);
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::Photos => {
            photos::render_photos_app(canvas, &snap.photos, snap.camera_shots, &status_quick);
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::Store => {
            let s = canvas.dpi_scale();
            let mut st = snap.store_ui;
            st.dark_mode = status_quick.dark_mode;
            store_chat::render_store_app_screen(canvas, &st);
            draw_flagship_status_bar_with_state(canvas, clock_str, guard_active, &status_quick);
            let bar_w = 132 * s;
            let bar_x = (w - bar_w) / 2;
            let pill_c = if status_quick.dark_mode { HOME_PILL } else { Color::rgb(30, 34, 46) };
            canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, pill_c, 210);
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::Chat => {
            let s = canvas.dpi_scale();
            store_chat::render_chat_app_screen(canvas, &snap.chat_ui);
            draw_flagship_status_bar_with_state(canvas, clock_str, guard_active, &status_quick);
            let bar_w = 132 * s;
            let bar_x = (w - bar_w) / 2;
            canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, HOME_PILL, 210);
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
        ActiveApp::Calculator
        | ActiveApp::Browser
        | ActiveApp::AppManager
        | ActiveApp::Clock
        | ActiveApp::NotesPro
        | ActiveApp::Weather => {
            // Stage-55/66: All 6 Native N7 Kit `.app` bundles rendered 100% through `Aura UI` DisplayList!
            let s = canvas.dpi_scale();
            let win = match app {
                ActiveApp::Calculator => snap.calculator.render(status_quick.dark_mode),
                ActiveApp::Browser => snap.browser.render(status_quick.dark_mode),
                ActiveApp::AppManager => snap.app_manager.render(status_quick.dark_mode),
                ActiveApp::Clock => snap.clock.render(status_quick.dark_mode),
                ActiveApp::NotesPro => snap.notes_pro.render(status_quick.dark_mode),
                _ => snap.weather.render(status_quick.dark_mode),
            };
            let _ = aura_renderer::render_aura_display_list(canvas, win.display_list());
            draw_flagship_status_bar_with_state(canvas, clock_str, guard_active, &status_quick);
            let bar_w = 132 * s;
            let bar_x = (w - bar_w) / 2;
            let pill_c = if status_quick.dark_mode { HOME_PILL } else { Color::rgb(30, 34, 46) };
            canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, pill_c, 210);
            render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
            apply_brightness_overlay(canvas, status_quick.brightness_pct);
            return;
        }
    }

    // Gesture-only footer hint + iOS Swipe Pill (ZERO Android 3-button navbar!)
    canvas.draw_text(68, 594, "SWIPE UP PILL TO FREEZE", SUBTLE_TEXT);
    let bar_w = 128;
    let bar_x = (w - bar_w) / 2;
    canvas.fill_rounded_rect_alpha(bar_x, h - 14, bar_w, 5, 2, HOME_PILL, 225);
    render_global_dynamic_island_overlay(canvas, app, snap, &status_quick);
    apply_brightness_overlay(canvas, status_quick.brightness_pct);
}

/// Stage-91: **Global System-Wide Dynamic Island Overlay** rendered on top of EVERY open app!
/// 1. Incoming **NitrogenChat Quick Reply Notification** (`ACTIVE_CHAT_QUICK_REPLY`) takes top toast priority!
/// 2. Background **Video Dynamic Island PiP** persists across ALL apps (except fullscreen `Photos(VideoPlayer)`)!
/// 3. Background **Music Dynamic Island** (compact pill OR expanded card) persists across ALL apps (except `Music`)!
pub fn render_global_dynamic_island_overlay(
    canvas: &mut FramebufferCanvas<'_>,
    active_app: ActiveApp,
    snap: &AppSessionSnapshot,
    quick: &SystemQuickState,
) {
    if active_app.is_system_overlay() || active_app == ActiveApp::Switcher {
        return;
    }
    let qr = store_chat::current_chat_quick_reply();
    if qr.active {
        store_chat::render_chat_quick_reply_island(canvas, qr.sender_str(), qr.preview_str());
        return;
    }
    let in_fullscreen_video = active_app == ActiveApp::Photos
        && snap.photos.view == photos::PhotosView::VideoPlayer;
    if snap.dynamic_island_owner == DynamicIslandOwner::Video
        && snap.photos.video.show_in_dynamic_island()
        && !in_fullscreen_video
    {
        video::render_dynamic_island_video_pip(canvas, &snap.photos.video, quick);
        return;
    }
    if snap.dynamic_island_owner == DynamicIslandOwner::Music
        && snap.music.show_in_dynamic_island()
        && active_app != ActiveApp::Music
    {
        if snap.music.island_expanded {
            music::render_expanded_music_dynamic_island(canvas, &snap.music);
        } else {
            draw_compact_music_dynamic_island_pill(canvas, &snap.music);
        }
    }
}

/// Stage-91: Draws the jet-black Compact Music Dynamic Island Pill (`x = 68..292, y = 6..38`)
/// cleanly on top of ANY open app's status bar notch!
pub fn draw_compact_music_dynamic_island_pill(
    canvas: &mut FramebufferCanvas<'_>,
    m: &crate::audio::MusicState,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    if lw < 320 || !m.show_in_dynamic_island() {
        return;
    }
    let ix = 68usize;
    let iw = 224usize;
    let iy = 6usize;
    let ih = 32usize;
    canvas.fill_rounded_rect(ix * s, iy * s, iw * s, ih * s, 16 * s, ISLAND_BLACK);
    canvas.stroke_rounded_rect_glass(ix * s, iy * s, iw * s, ih * s, 16 * s, 38, 86);
    let play_col = if m.playing {
        music::MUSIC_ACCENT_RED_ORANGE
    } else {
        Color::rgb(28, 30, 38)
    };
    canvas.fill_rounded_rect(72 * s, 8 * s, 28 * s, 28 * s, 14 * s, play_col);
    music::draw_play_pause_glyph(canvas, 86, 22, m.playing, 5, Color::TEXT_PRIMARY);
    canvas.fill_rounded_rect(104 * s, 8 * s, 152 * s, 28 * s, 14 * s, Color::rgb(18, 20, 26));
    let mut dbuf = [0u8; 8];
    let dur_s = crate::audio::format_mm_ss(&mut dbuf, m.elapsed_ms / 1000);
    draw_ui_text(canvas, 114, 16, dur_s, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);
    let bar_colors = [
        Color::rgb(252, 148, 92),
        music::MUSIC_ACCENT_CORAL,
        music::MUSIC_ACCENT_RED_ORANGE,
        Color::rgb(225, 58, 74),
        Color::rgb(255, 166, 108),
    ];
    let max_h_px = 18 * s;
    let min_h_px = 4 * s;
    let mid_y_px = 22 * s;
    let bar_w_px = (5 * s).max(4);
    for (bi, &lvl) in m.spectrum_bars.iter().enumerate() {
        let bh_px = ((usize::from(lvl) * max_h_px) / 100).clamp(min_h_px, max_h_px);
        let bx_px = (174 + bi * 14) * s;
        let by_px = mid_y_px.saturating_sub(bh_px / 2);
        canvas.fill_rounded_rect(bx_px, by_px, bar_w_px, bh_px, bar_w_px / 2, bar_colors[bi]);
    }
    canvas.fill_rounded_rect(260 * s, 8 * s, 28 * s, 28 * s, 14 * s, Color::rgb(28, 30, 38));
    music::draw_skip_glyph(canvas, 274, 22, true, Color::TEXT_PRIMARY);
}

#[allow(dead_code)]
fn draw_ios_folder_row(
    canvas: &mut FramebufferCanvas<'_>,
    y: usize,
    accent: Color,
    title: &str,
    subtitle: &str,
) {
    let w = canvas.width();
    draw_card(canvas, 18, y, w - 36, 66, accent, CARD_BG);
    // Miniature iOS rounded blue/themed folder glyph on left
    canvas.fill_rounded_rect(30, y + 14, 18, 8, 3, accent);
    canvas.fill_rounded_rect(30, y + 19, 36, 28, 6, accent);
    canvas.fill_rounded_rect_alpha(34, y + 23, 28, 6, 2, DOCK_GLASS, 60);

    canvas.draw_text(78, y + 16, title, Color::TEXT_PRIMARY);
    canvas.draw_text(78, y + 38, subtitle, SUBTLE_TEXT);
    canvas.draw_text(w - 36, y + 28, ">", Color::NITROGEN_ACCENT);
}

#[allow(dead_code)]
fn draw_ios_file_row(
    canvas: &mut FramebufferCanvas<'_>,
    y: usize,
    accent: Color,
    ext: &str,
    name: &str,
    meta: &str,
    meta_col: Color,
) {
    let w = canvas.width();
    draw_card(canvas, 18, y, w - 36, 84, accent, CARD_BG);
    canvas.fill_rounded_rect(30, y + 16, 44, 52, 10, accent);
    canvas.draw_text(38, y + 38, ext, Color::NITROGEN_BG);
    canvas.draw_text(86, y + 20, name, Color::TEXT_PRIMARY);
    canvas.draw_text(86, y + 48, meta, meta_col);
}

/// Stage-37: Computes the live shifted Y-coordinate of a Control Center / Notification Center row
/// during interactive pull-down (`is_partial == true`), cleanly clipping rows outside `[4 .. pull_y - 12]`.
fn shade_row_y(base_y: usize, h: usize, y_shift: i32, pull_y: usize, is_partial: bool) -> Option<usize> {
    if !is_partial {
        return Some(base_y);
    }
    let ry = base_y as i32 + y_shift;
    if ry >= 4 && (ry as usize) + h <= pull_y.saturating_sub(12) {
        Some(ry as usize)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_cc_tile(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    title: &str,
    status: &str,
    active: bool,
    accent: Color,
    dark_mode: bool,
) {
    let s = canvas.dpi_scale();
    let (tint, tint_alpha) = if active {
        (accent, 185)
    } else if dark_mode {
        (Color::rgb(230, 240, 255), 28)
    } else {
        (Color::rgb(252, 253, 255), 188)
    };
    canvas.draw_glass_panel(x * s, y * s, 156 * s, 80 * s, 18 * s, tint, tint_alpha, 1);
    let title_col = if active || dark_mode { Color::TEXT_PRIMARY } else { Color::rgb(20, 24, 34) };
    let sub_col = if active {
        Color::rgb(240, 248, 255)
    } else if dark_mode {
        SUBTLE_TEXT
    } else {
        Color::rgb(78, 88, 108)
    };
    draw_ui_text(canvas, x + 16, y + 18, title, UiFontSize::Small, title_col, 255, false);
    draw_ui_text(canvas, x + 16, y + 44, status, UiFontSize::Small, sub_col, 235, false);
}

fn draw_minimal_lock_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize, alpha: u8) {
    let s = canvas.dpi_scale();
    let white = Color::TEXT_PRIMARY;
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(5 * s), cy.saturating_sub(11 * s), 10 * s, 10 * s, 5 * s, white, alpha);
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(3 * s), cy.saturating_sub(9 * s), 6 * s, 8 * s, 3 * s, Color::rgb(12, 20, 42), alpha);
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(7 * s), cy.saturating_sub(3 * s), 14 * s, 11 * s, 3 * s, white, alpha);
}

#[allow(dead_code)]
fn draw_minimal_flashlight_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize) {
    let white = Color::TEXT_PRIMARY;
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(5), cy.saturating_sub(9), 10, 5, 2, white, 225);
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(3), cy.saturating_sub(4), 6, 13, 2, white, 225);
    canvas.fill_rounded_rect(cx.saturating_sub(1), cy.saturating_sub(1), 2, 3, 1, Color::NITROGEN_BG);
}

#[allow(dead_code)]
fn draw_minimal_camera_glyph(canvas: &mut FramebufferCanvas<'_>, cx: usize, cy: usize) {
    let white = Color::TEXT_PRIMARY;
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(4), cy.saturating_sub(8), 8, 3, 1, white, 225);
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(9), cy.saturating_sub(5), 18, 13, 3, white, 225);
    canvas.fill_rounded_rect(cx.saturating_sub(4), cy.saturating_sub(2), 8, 8, 4, Color::NITROGEN_BG);
    canvas.fill_rounded_rect_alpha(cx.saturating_sub(2), cy, 4, 4, 2, white, 200);
}

/// Stage-34/44: Renders one silky-smooth FHD Swipe-Up App Exit / Minimize / Resume frame!
pub fn render_app_exit_transition_frame(
    canvas: &mut FramebufferCanvas<'_>,
    app: ActiveApp,
    thumb: Option<&[u32; PREVIEW_W * PREVIEW_H]>,
    swipe_up_px: i32,
) {
    render_app_exit_transition_frame_hd(
        canvas,
        app,
        thumb.map(PreviewSurface::from_legacy),
        swipe_up_px,
    );
}

/// Stage-44: HD Full-Bleed Rounded Bilinear Swipe-Up App Exit / Resume transition frame!
pub fn render_app_exit_transition_frame_hd(
    canvas: &mut FramebufferCanvas<'_>,
    app: ActiveApp,
    surface: Option<PreviewSurface<'_>>,
    swipe_up_px: i32,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;

    /*
     KODE LAMA STAGE-44..90 (PENYEBAB FREEZE/LAG SAAT MINIMIZE DI FHD 1080x1920 — DIKOMEN BUAT BELAJAR!):
     // let veil_a = (((260 - p) * 110) / 260).clamp(0, 110) as u8;
     // if veil_a > 4 { canvas.fill_rounded_rect_alpha(0, 0, w, h, 0, Color::rgb(6, 10, 22), veil_a); }
     // blit_preview_rounded_bilinear(canvas, (card_x_dp * s) as i32, card_y_dp * s, card_w_dp * s, card_h_dp * s, rad_dp * s, surf);
     // KENAPA DIGANTI DI STAGE-91:
     // Menggabungkan 2.07 juta alpha-blend penuh + 4-tap bilinear (~8 juta bacaan piksel/frame) di setiap
     // langkah swipe-up membuat minimize terasa nge-freeze di QEMU! Kini memakai `blit_preview_rounded_fast`
     // (1-tap DDA tanpa full-screen veil -> ~6x lebih kencang & 0 freeze)!
     */
    // 1. O(1) cached Home wallpaper backdrop (ZERO 2M-pixel full-screen alpha veil stall!)
    draw_aurora_wallpaper(canvas);
    let p = swipe_up_px.clamp(0, 260);

    // 2. Smoothly scaled & lifted rounded app card (`100% -> 48%` scale, `0 -> 28 dp` corner radius!)
    let card_w_dp = (lw as i32 - (p * 176) / 260).clamp(150, lw as i32) as usize;
    let card_h_dp = (lh as i32 - (p * 330) / 260).clamp(260, lh as i32) as usize;
    let card_x_dp = (lw.saturating_sub(card_w_dp)) / 2;
    let card_y_dp = ((p * 86) / 260).clamp(0, (lh.saturating_sub(card_h_dp)) as i32) as usize;
    let rad_dp = ((p * 28) / 260).clamp(4, 28) as usize;

    if let Some(surf) = surface {
        blit_preview_rounded_fast(
            canvas,
            (card_x_dp * s) as i32,
            card_y_dp * s,
            card_w_dp * s,
            card_h_dp * s,
            rad_dp * s,
            surf,
        );
        canvas.stroke_rounded_rect_glass(
            card_x_dp * s,
            card_y_dp * s,
            card_w_dp * s,
            card_h_dp * s,
            rad_dp * s,
            58,
            132,
        );
    } else {
        canvas.fill_rounded_rect(
            card_x_dp * s,
            card_y_dp * s,
            card_w_dp * s,
            card_h_dp * s,
            rad_dp * s,
            if app == ActiveApp::Settings {
                settings::SETTINGS_BG_GRAY
            } else if app == ActiveApp::Photos {
                photos::PHOTOS_LIGHT_BG
            } else {
                CARD_BG
            },
        );
        draw_ui_text_centered(
            canvas,
            card_x_dp,
            card_w_dp,
            card_y_dp + card_h_dp / 2 - 12,
            app_human_name(app),
            UiFontSize::Medium,
            app.accent(),
            255,
            true,
        );
    }
}

/// Stage-33: Renders a REAL frozen neighbor app peeking on the left or right of PreviewScreen
/// (with its live pre-freeze screenshot OR accent card + title — NEVER an empty blank box!).
#[allow(clippy::too_many_arguments)]
fn draw_neighbor_frozen_card(
    canvas: &mut FramebufferCanvas<'_>,
    dp_x: i32,
    dp_y: usize,
    dp_w: usize,
    dp_h: usize,
    app: ActiveApp,
    thumb: Option<&[u32; PREVIEW_W * PREVIEW_H]>,
) {
    let s = canvas.dpi_scale();
    let px = dp_x * (s as i32);
    let lw = canvas.width() as i32;
    if px + (dp_w * s) as i32 <= 0 || px >= lw {
        return;
    }
    // Outer translucent glass card frame
    draw_clipped_glass_card(canvas, px, dp_y * s, dp_w * s, dp_h * s, 24 * s, Color::rgb(218, 230, 248), 46);
    // Inner real pre-freeze screenshot OR rich accent app preview surface!
    let inner_x = px + (10 * s) as i32;
    let inner_w = (dp_w.saturating_sub(20)) * s;
    let inner_h = (dp_h.saturating_sub(24)) * s;
    if let Some(t) = thumb {
        blit_preview_scaled_clipped(canvas, inner_x, (dp_y + 12) * s, inner_w, inner_h, t);
    } else {
        draw_clipped_glass_card(canvas, inner_x, (dp_y + 12) * s, inner_w, inner_h, 18 * s, Color::rgb(16, 24, 42), 215);
        // Subtle app accent top header strip so you immediately recognize WHICH frozen app is peeking!
        draw_clipped_glass_card(canvas, inner_x, (dp_y + 12) * s, inner_w, 42 * s, 14 * s, app.accent(), 220);
    }
    // If enough of the neighbor card is dragged into view, show its live app name cleanly!
    let lw_dp = (canvas.width() / s) as i32;
    if dp_x + 40 >= 0 && dp_x + 180 <= lw_dp {
        draw_ui_text(
            canvas,
            (dp_x + 24).max(4) as usize,
            dp_y + 24,
            app_human_name(app),
            UiFontSize::Medium,
            Color::TEXT_PRIMARY,
            240,
            true,
        );
    }
}

/// Stage-29: Draws a signed-x clipped translucent glass card so PreviewScreen neighbor cards
/// smoothly peek and glide across the left/right edges without wrapping or teleporting!
#[allow(clippy::too_many_arguments)]
fn draw_clipped_glass_card(
    canvas: &mut FramebufferCanvas<'_>,
    x: i32,
    y: usize,
    w: usize,
    h: usize,
    radius: usize,
    tint: Color,
    alpha: u8,
) {
    let cw = canvas.width() as i32;
    let x0 = x.max(0);
    let x1 = (x + w as i32).min(cw);
    if x1 <= x0 + 2 {
        return;
    }
    let vis_w = (x1 - x0) as usize;
    canvas.fill_rounded_rect_alpha(x0 as usize, y, vis_w, h, radius.min(vis_w / 2), tint, alpha);
    canvas.stroke_rounded_rect_glass(x0 as usize, y, vis_w, h, radius.min(vis_w / 2), 40, 88);
}

/// Stage-91: Ultra-Fast 1-Tap Rounded DDA App Preview Blitter (~6x faster than 4-tap bilinear!)
/// Eliminates minimize/swipe-up freeze on FHD `1080x1920` QEMU while preserving crisp rounded corners!
pub fn blit_preview_rounded_fast(
    canvas: &mut FramebufferCanvas<'_>,
    dst_x: i32,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    radius: usize,
    surface: PreviewSurface<'_>,
) {
    let sw = surface.width;
    let sh = surface.height;
    if dst_w == 0 || dst_h == 0 || sw == 0 || sh == 0 || surface.pixels.len() < sw * sh {
        return;
    }
    let cw = canvas.width() as i32;
    let ch = canvas.height();
    let x_start = dst_x.max(0);
    let x_end = (dst_x + dst_w as i32).min(cw);
    if x_start >= x_end || dst_y >= ch {
        return;
    }
    let r = radius.min(dst_w / 2).min(dst_h / 2);
    let r_sq = (r * r) as isize;
    let mid_start = r;
    let mid_end = dst_h.saturating_sub(r);
    let dx_skip = (x_start - dst_x) as usize;
    let vis_w = (x_end - x_start) as usize;
    let ux_start = x_start as usize;

    let step_x = ((sw as u32) << 16) / (dst_w.max(1) as u32);
    let step_y = ((sh as u32) << 16) / (dst_h.max(1) as u32);
    let fx_init = (dx_skip as u32).wrapping_mul(step_x);
    let max_sx = sw - 1;
    let max_sy = sh - 1;
    let mut fy: u32 = 0;

    for dy in 0..dst_h {
        let py = dst_y + dy;
        let Some(row) = canvas.row_mut(py) else {
            break;
        };
        let sy = ((fy >> 16) as usize).min(max_sy);
        fy = fy.wrapping_add(step_y);
        let src_row = &surface.pixels[sy * sw..(sy + 1) * sw];
        let dst_slice = &mut row[ux_start..ux_start + vis_w];
        let in_mid = dy >= mid_start && dy < mid_end;

        if in_mid {
            let mut fx = fx_init;
            for dst_px in dst_slice.iter_mut() {
                let sx = ((fx >> 16) as usize).min(max_sx);
                fx = fx.wrapping_add(step_x);
                *dst_px = src_row[sx];
            }
        } else {
            let cy = if dy < mid_start {
                (mid_start - dy) as isize
            } else {
                (dy - mid_end + 1) as isize
            };
            let cy_sq = cy * cy;
            let mut fx = fx_init;
            for (i, dst_px) in dst_slice.iter_mut().enumerate() {
                let dx_local = dx_skip + i;
                let sx = ((fx >> 16) as usize).min(max_sx);
                fx = fx.wrapping_add(step_x);
                if dx_local < r {
                    let cx = (r - dx_local) as isize;
                    if cx * cx + cy_sq > r_sq {
                        continue;
                    }
                } else if dx_local + r >= dst_w {
                    let cx = (dx_local + r + 1 - dst_w) as isize;
                    if cx * cx + cy_sq > r_sq {
                        continue;
                    }
                }
                *dst_px = src_row[sx];
            }
        }
    }
}

/// Stage-44: Full-Bleed Rounded Bilinear App Preview Blitter (Zero-Division 16.16 Fixed-Point DDA!)
/// Scales any `PreviewSurface` (`540x960` HD VRAM on ARM64 or `90x144` on host) to fill 100% of a
/// rounded bubble `(dst_x, dst_y, dst_w, dst_h, radius)` edge-to-edge with silky-smooth 2x2 bilinear
/// interpolation (ZERO blocky/jagged edges!) and crisp rounded corner masking!
pub fn blit_preview_rounded_bilinear(
    canvas: &mut FramebufferCanvas<'_>,
    dst_x: i32,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    radius: usize,
    surface: PreviewSurface<'_>,
) {
    let sw = surface.width;
    let sh = surface.height;
    if dst_w == 0 || dst_h == 0 || sw < 2 || sh < 2 || surface.pixels.len() < sw * sh {
        return;
    }
    let cw = canvas.width() as i32;
    let ch = canvas.height();
    let x_start = dst_x.max(0);
    let x_end = (dst_x + dst_w as i32).min(cw);
    if x_start >= x_end || dst_y >= ch {
        return;
    }
    let r = radius.min(dst_w / 2).min(dst_h / 2);
    let r_sq = (r * r) as isize;
    let mid_start = r;
    let mid_end = dst_h.saturating_sub(r);

    let dx_skip = (x_start - dst_x) as usize;
    let vis_w = (x_end - x_start) as usize;
    let ux_start = x_start as usize;

    let step_x = (((sw - 1) as u32) << 16) / (dst_w.saturating_sub(1).max(1) as u32);
    let step_y = (((sh - 1) as u32) << 16) / (dst_h.saturating_sub(1).max(1) as u32);
    let fx_init = (dx_skip as u32).wrapping_mul(step_x);

    let max_sx = sw - 1;
    let max_sy = sh - 1;
    let mut fy: u32 = 0;

    for dy in 0..dst_h {
        let py = dst_y + dy;
        let Some(row) = canvas.row_mut(py) else {
            break;
        };
        let sy0 = ((fy >> 16) as usize).min(max_sy);
        let sy1 = (sy0 + 1).min(max_sy);
        let wy = (fy >> 8) & 0xFF;
        let inv_wy = 256 - wy;
        fy = fy.wrapping_add(step_y);

        let src_r0 = &surface.pixels[sy0 * sw..(sy0 + 1) * sw];
        let src_r1 = &surface.pixels[sy1 * sw..(sy1 + 1) * sw];
        let dst_slice = &mut row[ux_start..ux_start + vis_w];

        let in_mid = dy >= mid_start && dy < mid_end;
        let cy_sq = if in_mid {
            0isize
        } else {
            let cy = if dy < r {
                (r - 1 - dy) as isize
            } else {
                (dy - (dst_h - r)) as isize
            };
            cy * cy
        };

        let mut fx = fx_init;
        for (i, out_px) in dst_slice.iter_mut().enumerate() {
            if !in_mid {
                let dx = dx_skip + i;
                if dx < r {
                    let cx = (r - 1 - dx) as isize;
                    if cx * cx + cy_sq >= r_sq {
                        fx = fx.wrapping_add(step_x);
                        continue;
                    }
                } else if dx >= dst_w - r {
                    let cx = (dx - (dst_w - r)) as isize;
                    if cx * cx + cy_sq >= r_sq {
                        fx = fx.wrapping_add(step_x);
                        continue;
                    }
                }
            }
            let sx0 = ((fx >> 16) as usize).min(max_sx);
            let sx1 = (sx0 + 1).min(max_sx);
            let wx = (fx >> 8) & 0xFF;
            let inv_wx = 256 - wx;
            fx = fx.wrapping_add(step_x);

            let p00 = src_r0[sx0];
            let p10 = src_r0[sx1];
            let p01 = src_r1[sx0];
            let p11 = src_r1[sx1];

            let w00 = inv_wx * inv_wy;
            let w10 = wx * inv_wy;
            let w01 = inv_wx * wy;
            let w11 = wx * wy;

            let r_ch = (((p00 >> 16) & 0xFF) * w00
                + ((p10 >> 16) & 0xFF) * w10
                + ((p01 >> 16) & 0xFF) * w01
                + ((p11 >> 16) & 0xFF) * w11)
                >> 16;
            let g_ch = (((p00 >> 8) & 0xFF) * w00
                + ((p10 >> 8) & 0xFF) * w10
                + ((p01 >> 8) & 0xFF) * w01
                + ((p11 >> 8) & 0xFF) * w11)
                >> 16;
            let b_ch = ((p00 & 0xFF) * w00
                + (p10 & 0xFF) * w10
                + (p01 & 0xFF) * w01
                + (p11 & 0xFF) * w11)
                >> 16;
            *out_px = 0xFF00_0000 | (r_ch << 16) | (g_ch << 8) | b_ch;
        }
    }
}

/// Stage-29/30/35: Ultra-Fast Zero-Division 16.16 Fixed-Point DDA Pre-Freeze App Preview Blitter!
/// Eliminates ~1.2 million per-pixel integer divisions + bounds checks on FHD `1080x1920`!
fn blit_preview_scaled_clipped(
    canvas: &mut FramebufferCanvas<'_>,
    dst_x: i32,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    thumb: &[u32; PREVIEW_W * PREVIEW_H],
) {
    /*
     KODE LAMA STAGE-29/30 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // for dy in 0..dst_h {
     //     for dx in 0..dst_w {
     //         let fx_fp = (dx * max_sx * 256) / dst_w.max(1); // <-- UDIV 1,2 JUTA KALI/FRAME!
     //         ... 16x perkalian bilinear + canvas.put_pixel(...) bounds check tiap piksel!
     //     }
     // }
     // KENAPA DIGANTI DI STAGE-35 (DDA 16.16 ZERO-DIVISION + DIRECT SCANLINE):
     // Di PreviewScreen & Animasi Swipe-Up FHD `1080x1920`, kartu tengah berukuran `810x1296`
     // (~1,05 juta piksel!). Pembagian integer per piksel di QEMU software emulation menyebabkan
     // lag parah (patah-patah). Dengan DDA 16.16 (`fx += step_x`, 0 pembagian!) + direct `row_mut(py)`,
     // kecepatan blit PreviewScreen & Animasi Swipe-Up naik 8x-12x lipat!
     */
    if dst_w == 0 || dst_h == 0 {
        return;
    }
    let cw = canvas.width() as i32;
    let ch = canvas.height();
    let x_start = dst_x.max(0);
    let x_end = (dst_x + dst_w as i32).min(cw);
    if x_start >= x_end || dst_y >= ch {
        return;
    }
    let dx_skip = (x_start - dst_x) as u32;
    let vis_w = (x_end - x_start) as usize;
    let ux_start = x_start as usize;

    let step_x = ((PREVIEW_W as u32) << 16) / (dst_w as u32);
    let step_y = ((PREVIEW_H as u32) << 16) / (dst_h as u32);
    let fx_init = dx_skip.wrapping_mul(step_x);

    let mut fy: u32 = 0;
    for dy in 0..dst_h {
        let py = dst_y + dy;
        let Some(row) = canvas.row_mut(py) else {
            break;
        };
        let sy = (fy >> 16).min((PREVIEW_H - 1) as u32) as usize;
        let src_row = &thumb[sy * PREVIEW_W..(sy + 1) * PREVIEW_W];
        fy = fy.wrapping_add(step_y);

        let dst_slice = &mut row[ux_start..ux_start + vis_w];
        let mut fx = fx_init;
        for out_px in dst_slice.iter_mut() {
            let sx = (fx >> 16).min((PREVIEW_W - 1) as u32) as usize;
            *out_px = src_row[sx];
            fx = fx.wrapping_add(step_x);
        }
    }
}

#[allow(dead_code)]
/// Blits a captured `90x144` pre-freeze app thumbnail onto the canvas at crisp 2x scale (`180x288`).
fn blit_preview_2x(
    canvas: &mut FramebufferCanvas<'_>,
    dst_x: usize,
    dst_y: usize,
    thumb: &[u32; PREVIEW_W * PREVIEW_H],
) {
    for ty in 0..PREVIEW_H {
        for tx in 0..PREVIEW_W {
            let raw = thumb[ty * PREVIEW_W + tx];
            let c = Color::rgb(((raw >> 16) & 0xFF) as u8, ((raw >> 8) & 0xFF) as u8, (raw & 0xFF) as u8);
            let px = dst_x + tx * 2;
            let py = dst_y + ty * 2;
            canvas.put_pixel(px, py, c);
            canvas.put_pixel(px + 1, py, c);
            canvas.put_pixel(px, py + 1, c);
            canvas.put_pixel(px + 1, py + 1, c);
        }
    }
}

#[allow(dead_code)]
const fn glyph_for_app(app: ActiveApp) -> IconGlyph {
    match app {
        ActiveApp::Camera => IconGlyph::Camera,
        ActiveApp::Notes => IconGlyph::Notes,
        ActiveApp::Files => IconGlyph::Folder,
        ActiveApp::Guard => IconGlyph::Shield,
        ActiveApp::Switcher => IconGlyph::Freeze,
        ActiveApp::Perms => IconGlyph::Key,
        ActiveApp::LockScreen => IconGlyph::Lock,
        ActiveApp::ControlCenter => IconGlyph::Shield,
        ActiveApp::SideloadInstaller => IconGlyph::Folder,
        ActiveApp::NotificationCenter => IconGlyph::Alert,
        ActiveApp::AboutDiagnostics => IconGlyph::Key,
        ActiveApp::Settings => IconGlyph::Key,
        ActiveApp::Music => IconGlyph::Notes,
        ActiveApp::Photos => IconGlyph::Camera,
        ActiveApp::Calculator
        | ActiveApp::Browser
        | ActiveApp::AppManager
        | ActiveApp::Clock
        | ActiveApp::NotesPro
        | ActiveApp::Weather
        | ActiveApp::Store
        | ActiveApp::Chat => IconGlyph::Notes,
    }
}

/// Pure `#![no_std]` stack formatter producing `"<a_val><sep><b_val><suffix>"`.
fn format_pair_u32<'a>(
    buf: &'a mut [u8; 32],
    a: u32,
    sep: &str,
    b: u32,
    suffix: &str,
) -> &'a str {
    let mut out = 0usize;
    out = push_u32_ascii(buf, out, a);
    out = push_str_ascii(buf, out, sep);
    out = push_u32_ascii(buf, out, b);
    out = push_str_ascii(buf, out, suffix);
    core::str::from_utf8(&buf[..out]).unwrap_or("")
}

fn push_str_ascii(buf: &mut [u8; 32], mut out: usize, s: &str) -> usize {
    for &b in s.as_bytes() {
        if out >= buf.len() {
            break;
        }
        buf[out] = b;
        out += 1;
    }
    out
}

fn push_u32_ascii(buf: &mut [u8; 32], mut out: usize, mut val: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut dlen = 0usize;
    if val == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while val > 0 && dlen < digits.len() {
            digits[dlen] = b'0' + (val % 10) as u8;
            val /= 10;
            dlen += 1;
        }
    }
    while dlen > 0 && out < buf.len() {
        dlen -= 1;
        buf[out] = digits[dlen];
        out += 1;
    }
    out
}

fn draw_perm_toggle_row(
    canvas: &mut FramebufferCanvas<'_>,
    y: usize,
    title: &str,
    subtitle: &str,
    enabled: bool,
    on_label: &str,
    off_label: &str,
) {
    let w = canvas.width();
    let border = if enabled { Color::SAFE_EMERALD } else { APP_PERMS };
    draw_card(canvas, 18, y, w - 36, 80, border, CARD_BG);
    canvas.draw_text(32, y + 16, title, Color::TEXT_PRIMARY);
    canvas.draw_text(32, y + 42, subtitle, SUBTLE_TEXT);

    let pill_col = if enabled {
        Color::SAFE_EMERALD
    } else {
        Color::rgb(71, 85, 105)
    };
    canvas.fill_rounded_rect(w - 110, y + 20, 80, 38, 12, pill_col);
    let txt_col = if enabled {
        Color::NITROGEN_BG
    } else {
        Color::TEXT_PRIMARY
    };
    canvas.draw_text(
        w - 98,
        y + 34,
        if enabled { on_label } else { off_label },
        txt_col,
    );
}

/// Pure `#![no_std]` stack formatter appending decimal `value` after ASCII `prefix`.
// [Catatan Belajar] Sebelumnya `prefix: &str` kena `E0621` karena `unwrap_or(prefix)` bisa
// mengembalikan `prefix` sebagai `&'a str`, sehingga compiler wajib tahu lifetime `prefix` >= `'a`!
// fn format_u32_label<'a>(buf: &'a mut [u8; 32], prefix: &str, mut value: u32) -> &'a str {
fn format_u32_label<'a>(buf: &'a mut [u8; 32], prefix: &'a str, mut value: u32) -> &'a str {
    let pb = prefix.as_bytes();
    let plen = pb.len().min(20);
    buf[..plen].copy_from_slice(&pb[..plen]);
    let mut digits = [0u8; 10];
    let mut dlen = 0usize;
    if value == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while value > 0 && dlen < digits.len() {
            digits[dlen] = b'0' + (value % 10) as u8;
            value /= 10;
            dlen += 1;
        }
    }
    let mut out = plen;
    while dlen > 0 && out < buf.len() {
        dlen -= 1;
        buf[out] = digits[dlen];
        out += 1;
    }
    core::str::from_utf8(&buf[..out]).unwrap_or(prefix)
}

/// Stage-74: Renders the **Crystal Liquid Glass Open Graphics Capability Contract Consent Pop-Up**
/// whenever a sideloaded/indie `.app` requests high-risk GPU capabilities (`Compute`, `Cross-DMA`,
/// or `> 256 MiB VRAM`) so the user can explicitly inspect & tap `[ Sign & Allow ]` or `[ Deny ]`!
pub fn render_gfx_contract_consent_popup(
    canvas: &mut FramebufferCanvas<'_>,
    app_name: &str,
    contract: &n7_abi::N7GfxContract,
) {
    // Dim backdrop so the frosted Liquid Glass card pops cleanly above the active screen
    canvas.fill_rect_alpha_fast(0, 0, canvas.width(), canvas.height(), Color::rgb(6, 10, 20), 148);

    // Centered Crystal Liquid Glass Card (312 x 236 dp at x=24, y=196)
    let cx = 24usize;
    let cy = 196usize;
    let cw = 312usize;
    let ch = 236usize;
    canvas.draw_glass_panel(cx, cy, cw, ch, 26, Color::rgb(28, 36, 56), 218, 2);

    // Header badge & title
    draw_modern_text(
        canvas,
        cx + 22,
        cy + 18,
        "GPU CONTRACT SIGNING",
        Color::NITROGEN_ACCENT,
    );
    draw_modern_text(canvas, cx + 22, cy + 40, app_name, Color::rgb(248, 250, 252));

    // Requested VRAM & Capabilities summary
    let mut vbuf = [0u8; 32];
    let vram_line = format_u32_label(&mut vbuf, "VRAM Cap (MiB): ", u32::from(contract.max_vram_mib));
    draw_modern_text(canvas, cx + 22, cy + 72, vram_line, Color::rgb(203, 213, 225));

    let risk_line = if contract.allow_cross_dma != 0 {
        "HIGH RISK: Compute + Cross-DMA"
    } else if contract.allow_compute != 0 {
        "ELEVATED: GPU Compute Shaders"
    } else if contract.max_vram_mib > 256 {
        "ELEVATED: Extended VRAM (>256 MiB)"
    } else {
        "STANDARD: Sandboxed Vulkan/GLES"
    };
    let risk_col = if contract.is_high_risk() {
        Color::rgb(251, 191, 36)
    } else {
        Color::SAFE_EMERALD
    };
    draw_modern_text(canvas, cx + 22, cy + 96, risk_line, risk_col);

    draw_modern_text(
        canvas,
        cx + 22,
        cy + 122,
        "EL1 Kernel Security enforces limits 24/7.",
        SUBTLE_TEXT,
    );
    draw_modern_text(
        canvas,
        cx + 22,
        cy + 140,
        "Any exploit revokes certificate instantly.",
        SUBTLE_TEXT,
    );

    // Bottom Action Pills: [ Deny ] (left) & [ Sign & Allow ] (right)
    canvas.fill_rounded_rect(cx + 18, cy + 174, 130, 44, 16, Color::rgb(220, 38, 38));
    draw_modern_text(canvas, cx + 62, cy + 188, "Deny", Color::rgb(255, 255, 255));

    canvas.fill_rounded_rect(cx + 164, cy + 174, 130, 44, 16, Color::SAFE_EMERALD);
    draw_modern_text(canvas, cx + 180, cy + 188, "Sign & Allow", Color::rgb(10, 16, 26));
}

/// Stage-74: Touch hit-test for the Graphics Contract Consent Pop-Up (`Some(true)` = Allow,
/// `Some(false)` = Deny, `None` = outside buttons).
pub fn hit_test_gfx_contract_popup(x: u16, y: u16) -> Option<bool> {
    let x = usize::from(x);
    let y = usize::from(y);
    if !(370..=414).contains(&y) {
        return None;
    }
    if (42..=172).contains(&x) {
        Some(false)
    } else if (188..=318).contains(&x) {
        Some(true)
    } else {
        None
    }
}
