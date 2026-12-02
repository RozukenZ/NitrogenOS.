//! Stage-53 Modern Full-HD iOS Files UI Displaying Familiar Android User Storage (`/storage/emulated/0/`)!
//!
//! Design & Security:
//! - Clean iOS Files aesthetic (Full-HD `@3x` DPI crisp typography, Light & Dark Mode adaptive,
//!   pure iOS left-to-right Edge Swipe-Back with ZERO Back buttons!).
//! - Familiar Android user folder structure (`Documents`, `DCIM & Media`, `Download (.app)`,
//!   `Android/data`) right under `/storage/emulated/0/`.
//! - Hardware-Sealed System Vault (`/system`, `/kernel`, `/keystore`, `/ai_guard`) is **100% hidden**
//!   and NEVER exposed or browsable from the user Files UI!

use crate::drivers::font_atlas::{draw_ui_text, draw_ui_text_centered, UiFontSize};
use crate::drivers::framebuffer::{Color, FramebufferCanvas};
use crate::ui::{AppSessionSnapshot, IosFolder, APP_CAM, APP_EXPLOIT, APP_FILES, APP_GUARD, APP_NOTES, HOME_PILL};

struct FilesTheme {
    bg: Color,
    card: Color,
    pill: Color,
    text: Color,
    subtle: Color,
    accent: Color,
}

impl FilesTheme {
    const fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                bg: Color::rgb(12, 14, 22),
                card: Color::rgb(26, 30, 42),
                pill: Color::rgb(36, 42, 58),
                text: Color::TEXT_PRIMARY,
                subtle: Color::rgb(152, 164, 188),
                accent: Color::NITROGEN_ACCENT,
            }
        } else {
            Self {
                bg: Color::rgb(242, 244, 249),
                card: Color::rgb(255, 255, 255),
                pill: Color::rgb(228, 233, 242),
                text: Color::rgb(18, 22, 34),
                subtle: Color::rgb(104, 114, 134),
                accent: Color::rgb(0, 122, 255),
            }
        }
    }
}

/// Renders the Stage-53 Modern iOS Files App (`ActiveApp::Files`) with Android `/storage/emulated/0/`
/// user folders & Light/Dark Mode support (System Vault remains 100% hidden & EL1-sealed!).
pub fn render_files_app(
    canvas: &mut FramebufferCanvas<'_>,
    snap: &AppSessionSnapshot,
    clock_str: &str,
    guard_active: bool,
) {
    let w = canvas.width();
    let h = canvas.height();
    let s = canvas.dpi_scale();
    let lw = w / s;
    let lh = h / s;
    let theme = FilesTheme::for_mode(snap.quick.dark_mode);

    canvas.clear(theme.bg);
    if lw < 240 || lh < 580 {
        return;
    }

    // 1. Frameless iOS Top Status Strip + Compact Dynamic Island Pill
    draw_ui_text(canvas, 18, 14, clock_str, UiFontSize::Small, theme.text, 245, false);
    let iw = 96usize;
    canvas.fill_rounded_rect(((lw - iw) / 2) * s, 10 * s, iw * s, 22 * s, 11 * s, Color::rgb(6, 9, 16));
    let dot_c = if guard_active { Color::SAFE_EMERALD } else { Color::ALERT_CRITICAL_RED };
    canvas.fill_rounded_rect((((lw - iw) / 2) + 12) * s, 18 * s, 6 * s, 6 * s, 3 * s, dot_c);
    draw_ui_text(canvas, lw - 62, 14, "Files", UiFontSize::Small, theme.accent, 255, false);

    if snap.files_folder == IosFolder::BrowseRoot {
        // 2. iOS Large Browse Header + Android Root Path + Hidden System Vault Badge
        draw_ui_text(canvas, 20, 48, "Browse", UiFontSize::Large, theme.text, 255, false);
        draw_ui_text(canvas, 20, 78, "/storage/emulated/0/", UiFontSize::Small, theme.subtle, 235, false);

        // Emerald status pill confirming OS System Data is Sealed & Hidden in EL1
        canvas.fill_rounded_rect((lw - 134) * s, 52 * s, 118 * s, 26 * s, 13 * s, theme.pill);
        canvas.fill_rounded_rect((lw - 124) * s, 62 * s, 6 * s, 6 * s, 3 * s, Color::SAFE_EMERALD);
        draw_ui_text(canvas, lw - 112, 59, "EL1 Sealed", UiFontSize::Small, Color::SAFE_EMERALD, 255, false);

        // 3. Familiar Android Folders in Crisp iOS Grouped Cards (`y = 114, 188, 262, 336` — preserves Stage-20 hitboxes!)
        draw_folder_card(
            canvas,
            114,
            APP_FILES,
            "Documents",
            "Kontrak_User_2026.txt • Notes (CoW)",
            &theme,
        );
        draw_folder_card(
            canvas,
            188,
            APP_CAM,
            "DCIM & Media",
            "DCIM • Pictures • Music • Movies",
            &theme,
        );
        draw_folder_card(
            canvas,
            262,
            APP_GUARD,
            "Download (.app)",
            "6 Native .app Bundles • Tap to Open",
            &theme,
        );
        draw_folder_card(
            canvas,
            336,
            APP_EXPLOIT,
            "Android/data",
            "Scoped Per-App Containers (EL0)",
            &theme,
        );

        // 4. Hybrid Storage Security Summary Card (`y = 416..492 dp`)
        canvas.fill_rounded_rect(16 * s, 416 * s, (lw - 32) * s, 76 * s, 20 * s, theme.card);
        draw_ui_text(canvas, 30, 428, "NitrogenFS Hybrid Storage", UiFontSize::Medium, theme.text, 255, false);
        draw_ui_text(
            canvas,
            30,
            452,
            "System Data (/system, /keystore): HIDDEN",
            UiFontSize::Small,
            Color::SAFE_EMERALD,
            245,
            false,
        );
        draw_ui_text(
            canvas,
            30,
            470,
            "User Area: AEAD-128 + CoW Snapshot Guard",
            UiFontSize::Small,
            theme.subtle,
            235,
            false,
        );
    } else {
        // 2b. Inside Selected Android Folder (ZERO Back Button — pure iOS left->right Edge Swipe-Back!)
        let (folder_title, android_path) = match snap.files_folder {
            IosFolder::Documents => ("Documents", "/storage/emulated/0/Documents"),
            IosFolder::Photos => ("DCIM & Media", "/storage/emulated/0/DCIM"),
            IosFolder::Downloads => ("Download", "/storage/emulated/0/Download"),
            IosFolder::AppContainers => ("Android/data", "/storage/emulated/0/Android/data"),
            IosFolder::BrowseRoot => ("Browse", "/storage/emulated/0/"),
        };
        draw_ui_text_centered(canvas, 16, lw - 32, 48, folder_title, UiFontSize::Large, theme.text, 255, false);
        canvas.fill_rounded_rect(((lw - 36) / 2) * s, 78 * s, 36 * s, 3 * s, s, theme.accent);
        draw_ui_text_centered(canvas, 16, lw - 32, 88, android_path, UiFontSize::Small, theme.subtle, 235, false);

        match snap.files_folder {
            IosFolder::Documents => {
                draw_file_card(canvas, 120, APP_FILES, "TXT", "Kontrak_User_2026.txt", "EL1-ARX Encrypted • CoW Protected", &theme);
                draw_file_card(canvas, 206, APP_NOTES, "TXT", "Notes_Backup.txt", "VirtIO-Blk Persistent Storage", &theme);
            }
            IosFolder::Photos => {
                draw_file_card(canvas, 120, APP_CAM, "HEIF", "DCIM/Camera/IMG_2026.heif", "48 MP • iOS 27 Camera Vault", &theme);
                draw_file_card(canvas, 206, Color::rgb(244, 63, 94), "MP4", "Movies/Douyin_2026.mp4", "19.99 MB • Real NVID Media RAM", &theme);
                draw_file_card(canvas, 292, Color::rgb(237, 110, 77), "MP3", "Music/Nitrogen_Zenith.mp3", "320 kbps • Native Audio Asset", &theme);
            }
            IosFolder::Downloads => {
                /*
                 LEGACY STAGE-53..65 CODE (ONLY 2 CARDS — KEPT FOR LORE & TRAUMA PREVENTION, DO NOT DELETE!):
                 // draw_file_card(canvas, 120, APP_GUARD, "APP", "Calculator.app", "NAPP v1 • ELF64 W^X Verified", &theme);
                 // draw_file_card(canvas, 206, APP_FILES, "APP", "Camera.app", "com.nitrogen.camera • Installed", &theme);
                 // WHY WE UPGRADED IT IN STAGE-66:
                 // Two lonely cards felt like an empty fridge at 2 AM — now all 6 native N7 Kit apps rock a 2x3 tap-ready grid!
                 */
                draw_compact_app_card(canvas, 16, 118, Color::rgb(236, 91, 69), "CALC", "Calculator.app", &theme);
                draw_compact_app_card(canvas, 186, 118, Color::rgb(14, 165, 233), "WEB", "Browser.app", &theme);
                draw_compact_app_card(canvas, 16, 206, Color::rgb(139, 92, 246), ".APP", "AppManager.app", &theme);
                draw_compact_app_card(canvas, 186, 206, Color::rgb(245, 158, 11), "TIME", "Clock.app", &theme);
                draw_compact_app_card(canvas, 16, 294, Color::rgb(16, 185, 129), "N-DB", "NotesPro.app", &theme);
                draw_compact_app_card(canvas, 186, 294, Color::rgb(59, 130, 246), "SUN", "Weather.app", &theme);
            }
            IosFolder::AppContainers => {
                draw_file_card(canvas, 120, APP_EXPLOIT, "PKG", "com.nitrogen.notes/", "Scoped EL0 • Cross-App Blocked", &theme);
                draw_file_card(canvas, 206, APP_CAM, "PKG", "com.nitrogen.camera/", "Scoped EL0 • Own-Data Fast Path", &theme);
            }
            IosFolder::BrowseRoot => {}
        }

        // Gesture Hint Pill (`y = 416..480 dp`)
        canvas.fill_rounded_rect(16 * s, 416 * s, (lw - 32) * s, 64 * s, 18 * s, theme.card);
        draw_ui_text_centered(
            canvas,
            24,
            lw - 48,
            430,
            "Swipe left -> right to go back",
            UiFontSize::Small,
            theme.accent,
            245,
            false,
        );
        draw_ui_text_centered(
            canvas,
            24,
            lw - 48,
            452,
            "System partition hidden & locked in EL1",
            UiFontSize::Small,
            theme.subtle,
            230,
            false,
        );
    }

    // 5. Primary Action Button (`y = 514..566 dp`, matches Stage-20 `InAppAction::PrimaryAction`!)
    canvas.fill_rounded_rect(28 * s, 514 * s, (lw - 56) * s, 50 * s, 25 * s, theme.accent);
    draw_ui_text_centered(
        canvas,
        28,
        lw - 56,
        531,
        "Run CoW Vault Protection",
        UiFontSize::Medium,
        Color::TEXT_PRIMARY,
        255,
        false,
    );

    // 6. Bottom iOS Home Indicator Bar
    let bar_w = 132 * s;
    let bar_x = (w - bar_w) / 2;
    let pill_c = if snap.quick.dark_mode { HOME_PILL } else { Color::rgb(30, 34, 46) };
    canvas.fill_rounded_rect_alpha(bar_x, h - 10 * s, bar_w, 4 * s, 2 * s, pill_c, 210);
}

fn draw_folder_card(
    canvas: &mut FramebufferCanvas<'_>,
    y: usize,
    accent: Color,
    title: &str,
    subtitle: &str,
    theme: &FilesTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    canvas.fill_rounded_rect(16 * s, y * s, (lw - 32) * s, 64 * s, 18 * s, theme.card);
    // Clean iOS Folder Icon Squircle
    canvas.fill_rounded_rect(28 * s, (y + 12) * s, 40 * s, 40 * s, 12 * s, accent);
    canvas.fill_rounded_rect(34 * s, (y + 20) * s, 14 * s, 5 * s, 2 * s, Color::TEXT_PRIMARY);
    canvas.fill_rounded_rect(34 * s, (y + 24) * s, 28 * s, 18 * s, 4 * s, Color::TEXT_PRIMARY);

    draw_ui_text(canvas, 80, y + 14, title, UiFontSize::Medium, theme.text, 255, false);
    draw_ui_text(canvas, 80, y + 38, subtitle, UiFontSize::Small, theme.subtle, 235, false);
    draw_ui_text(canvas, lw - 34, y + 24, ">", UiFontSize::Medium, theme.subtle, 200, false);
}

fn draw_file_card(
    canvas: &mut FramebufferCanvas<'_>,
    y: usize,
    badge_color: Color,
    badge: &str,
    name: &str,
    detail: &str,
    theme: &FilesTheme,
) {
    let s = canvas.dpi_scale();
    let lw = canvas.width() / s;
    canvas.fill_rounded_rect(16 * s, y * s, (lw - 32) * s, 72 * s, 18 * s, theme.card);
    canvas.fill_rounded_rect(28 * s, (y + 16) * s, 46 * s, 40 * s, 12 * s, badge_color);
    draw_ui_text_centered(canvas, 28, 46, y + 30, badge, UiFontSize::Small, Color::TEXT_PRIMARY, 255, false);

    draw_ui_text(canvas, 86, y + 16, name, UiFontSize::Medium, theme.text, 255, false);
    draw_ui_text(canvas, 86, y + 42, detail, UiFontSize::Small, theme.subtle, 235, false);
}

/// Stage-66: Compact 2-column `.app` bundle launcher card inside `Files -> Download (.app)`.
fn draw_compact_app_card(
    canvas: &mut FramebufferCanvas<'_>,
    x: usize,
    y: usize,
    badge_color: Color,
    badge: &str,
    name: &str,
    theme: &FilesTheme,
) {
    let s = canvas.dpi_scale();
    canvas.fill_rounded_rect(x * s, y * s, 158 * s, 80 * s, 18 * s, theme.card);
    canvas.fill_rounded_rect((x + 12) * s, (y + 12) * s, 44 * s, 32 * s, 10 * s, badge_color);
    draw_ui_text_centered(
        canvas,
        x + 12,
        44,
        y + 22,
        badge,
        UiFontSize::Small,
        Color::rgb(255, 255, 255),
        255,
        false,
    );
    draw_ui_text(canvas, x + 64, y + 20, "N7 Kit", UiFontSize::Small, theme.subtle, 220, false);
    draw_ui_text(canvas, x + 12, y + 54, name, UiFontSize::Small, theme.text, 255, false);
}
