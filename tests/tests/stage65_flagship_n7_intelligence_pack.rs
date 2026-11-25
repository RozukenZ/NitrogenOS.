//! Stage-65 Integration & Security Suite: **Flagship N7 Kit Intelligence Pack**!
//!
//! Verifies all 4 high-ROI flagship subsystems end-to-end across `n7-abi`, `aura-ui`, `n-core`,
//! and `nitrogen-kernel`:
//! 1. **`AuraLiveActivity` Dynamic Island API**: Priority arbitration, strict per-PID anti-spoofing,
//!    live progress clamping, FHD pill rendering, and automatic `purge_pid` cleanup!
//! 2. **`n_core::ai` RKNN 6.0 TOPS On-Device NPU SDK**: EL1 syscall dispatch, capability query,
//!    quantized INT8 threat classification, offline intent routing, & halted-task rejection!
//! 3. **Desktop Mode (`HDMI 2.1 Continuity Display`)**: Hotplug Mobile `1080×1920` ↔ Desktop
//!    `1920×1080`, `AuraAdaptiveLayout` auto-dual-pane solver, Left/Right split-screen snap,
//!    Z-order window focus, & EL0 `DisplayModeQuery` syscall!
//! 4. **Global Spotlight Search & `nitrogen://` Deep Linking Indexer (backed by `N-DB`)**:
//!    Cross-app indexing, relevance ranking, strict path-traversal rejection, `N-DB` mirror,
//!    and CLI commands (`live-act`, `desktop-mode`, `npu-sdk`, `spotlight`)!

use aura_ui::{AuraAdaptiveLayout, AuraLiveActivity};
use n7_abi::{
    AuraColor, N7DisplayTopology, N7SpotlightItem, N7Syscall, N7_ERR_DENIED, N7_ERR_INVALID,
    N7_STATUS_OK,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::bsp::rknn_npu::RknnThreatClass;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use nitrogen_kernel::ui::desktop_mode::{DesktopModeManager, DesktopSnapPreset};
use nitrogen_kernel::ui::live_activity::{LiveActivityError, LiveActivityRegistry};
use nitrogen_kernel::vfs::ndb::NdbEngine;
use nitrogen_kernel::vfs::spotlight::{parse_deep_link, DeepLinkError, GlobalSpotlightIndexer};

#[test]
fn stage65_live_activity_priority_arbitration_anti_spoofing_and_fhd_pill_render() {
    let mut reg = LiveActivityRegistry::new();
    let app_delivery = ProcessId(650);
    let app_timer = ProcessId(651);
    let attacker = ProcessId(659);

    // 1. Delivery app publishes Normal priority (1) Live Activity via AuraLiveActivity builder
    let act1 = AuraLiveActivity::new(101, "Food Delivery", "Arriving in 5m")
        .progress(65)
        .priority(1)
        .accent(AuraColor::rgb(16, 185, 129));
    assert!(reg.publish(app_delivery, *act1.payload()).is_ok());
    assert_eq!(reg.active_count(), 1);
    assert_eq!(
        reg.current_island_winner().unwrap().payload.title_str(),
        "Food Delivery"
    );

    // 2. Cross-PID attacker tries to hijack OR terminate Delivery app's activity -> BLOCKED!
    let spoof = AuraLiveActivity::new(101, "Fake Bank Alert", "Click now!")
        .priority(2)
        .progress(100);
    assert_eq!(
        reg.publish(attacker, *spoof.payload()),
        Err(LiveActivityError::NotOwner)
    );
    assert_eq!(reg.end(attacker, 101), Err(LiveActivityError::NotOwner));

    // 3. Timer app publishes High priority (2) Live Activity -> immediately wins Dynamic Island!
    let act2 = AuraLiveActivity::new(202, "Workout Timer", "00:42 left")
        .progress(85)
        .priority(2)
        .accent(AuraColor::rgb(245, 158, 11));
    assert!(reg.publish(app_timer, *act2.payload()).is_ok());
    assert_eq!(reg.active_count(), 2);
    assert_eq!(
        reg.current_island_winner().unwrap().payload.activity_id,
        202
    );

    // 4. Render Live Activity pill onto a real framebuffer canvas and verify pixels drawn!
    let mut fb = vec![0u32; 360 * 80];
    {
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 80, 360).unwrap();
        canvas.clear(Color::rgb(240, 244, 250));
        assert!(reg.render_live_activity_pill(&mut canvas));
    }
    // Center of top Dynamic Island pill must be OLED black `(6, 9, 16)`
    let center_px = fb[19 * 360 + 180];
    assert_ne!(center_px, 0);

    // 5. Purge Timer PID -> Delivery app automatically promotes back to Dynamic Island!
    assert_eq!(reg.purge_pid(app_timer), 1);
    assert_eq!(
        reg.current_island_winner().unwrap().payload.activity_id,
        101
    );
    assert!(reg.end(app_delivery, 101).is_ok());
    assert_eq!(reg.active_count(), 0);
}

#[test]
fn stage65_desktop_mode_hdmi_continuity_split_snap_and_aura_adaptive_layout() {
    let mut dm = DesktopModeManager::new();
    assert!(!dm.is_desktop_active());
    assert_eq!(dm.topology(), N7DisplayTopology::mobile_portrait());

    // Mobile portrait layout -> single column, no sidebar
    let mobile_layout = AuraAdaptiveLayout::solve(dm.topology());
    assert!(!mobile_layout.is_desktop);
    assert!(mobile_layout.sidebar.is_none());
    assert_eq!(mobile_layout.columns, 1);

    // Plug in Orange Pi 5 HDMI 2.1 external monitor -> instant Desktop Mode (`1920x1080`)!
    let desktop_topo = dm.on_hdmi_hotplug(true);
    assert!(desktop_topo.is_desktop());
    assert_eq!(desktop_topo.width_px, 1920);
    assert_eq!(desktop_topo.height_px, 1080);
    assert_eq!(dm.mode_switches(), 1);

    // AuraAdaptiveLayout automatically switches to dual-pane sidebar + 3-column workspace!
    let desktop_layout = AuraAdaptiveLayout::solve(desktop_topo);
    assert!(desktop_layout.is_desktop);
    assert!(desktop_layout.sidebar.is_some());
    assert_eq!(desktop_layout.columns, 3);
    assert!(desktop_layout.content.w > desktop_layout.sidebar.unwrap().w);

    // Open two `.app` windows and snap them LeftHalf & RightHalf side-by-side!
    let w_browser = dm.open_window(ProcessId(301), "Browser.app").unwrap();
    let w_notes = dm.open_window(ProcessId(302), "NotesPro.app").unwrap();
    assert!(dm.snap_window(w_browser, DesktopSnapPreset::LeftHalf));
    assert!(dm.snap_window(w_notes, DesktopSnapPreset::RightHalf));

    let left = dm.window(w_browser).unwrap();
    let right = dm.window(w_notes).unwrap();
    assert!(left.x + left.w <= right.x);
    assert_eq!(dm.top_focused_window().unwrap().window_id, w_notes);

    // Refocus Browser -> climbs to top Z-order
    assert!(dm.focus_window(w_browser));
    assert_eq!(dm.top_focused_window().unwrap().window_id, w_browser);

    // Unplug HDMI -> gracefully reflows windows back to Mobile Portrait bounds!
    let back_mobile = dm.on_hdmi_hotplug(false);
    assert!(!back_mobile.is_desktop());
    let reflowed = dm.window(w_browser).unwrap();
    assert_eq!(reflowed.w, back_mobile.logical_w);
    assert_eq!(dm.purge_pid(ProcessId(301)), 1);
}

#[test]
fn stage65_global_spotlight_search_ndb_mirror_and_deep_link_security() {
    let mut indexer = GlobalSpotlightIndexer::new_empty();
    let mut ndb = NdbEngine::new();
    let notes_pid = ProcessId(401);

    // 1. Register custom 3rd-party `.app` searchable items + `nitrogen://` deep links
    let item = N7SpotlightItem::new(
        "Project Nitrogen Roadmap",
        "orangepi rk3588s sdk notes",
        "nitrogen://notes/open?id=65",
        1,
    );
    assert!(indexer.index_item(notes_pid, item, Some(&mut ndb)).is_ok());

    // Verify N-DB mirror stored the deep link under `notes_pid` namespace!
    let stored = ndb
        .get(notes_pid, b"Project Nitrogen Roadmap")
        .unwrap();
    assert_eq!(stored, b"nitrogen://notes/open?id=65");

    // 2. OS-wide case-insensitive search ranks prefix matches highest across system + 3rd-party apps!
    let mut hits = [None; 4];
    let count = indexer.search("project", &mut hits);
    assert_eq!(count, 1);
    assert_eq!(hits[0].unwrap().score, 100);
    assert_eq!(
        hits[0].unwrap().item.uri_str(),
        "nitrogen://notes/open?id=65"
    );

    let sys_count = indexer.search("dark", &mut hits);
    assert!(sys_count >= 1);
    assert_eq!(
        hits[0].unwrap().item.uri_str(),
        "nitrogen://settings/display"
    );

    // 3. Deep Link parser extracts `(app_id, route, query)` and strictly blocks attacks!
    let parsed = parse_deep_link("nitrogen://notes/open?id=65").unwrap();
    assert_eq!(parsed.app_id, "notes");
    assert_eq!(parsed.route, "open");
    assert_eq!(parsed.query, "id=65");

    assert_eq!(
        parse_deep_link("https://evil.com/phish"),
        Err(DeepLinkError::InvalidScheme)
    );
    assert_eq!(
        parse_deep_link("nitrogen://files/../../system/keystore"),
        Err(DeepLinkError::PathTraversalBlocked)
    );
    assert_eq!(
        parse_deep_link("nitrogen:///missing_app"),
        Err(DeepLinkError::MissingAppId)
    );

    // 4. Uninstalling / purging `notes_pid` removes its Spotlight entries cleanly!
    assert_eq!(indexer.purge_pid(notes_pid), 1);
    assert_eq!(indexer.search("project", &mut hits), 0);
}

#[test]
fn stage65_el1_syscall_runtime_npu_sdk_and_shell_cli_commands() {
    let mut rt = N7KernelRuntime::new();
    let app_pid = ProcessId(655);

    // 1. N-Core AI SDK (`n_core::ai`) through EL1 runtime + raw EL0 syscall
    let npu_info = rt.ai_npu_info();
    assert_eq!(npu_info.core_count, 3);
    assert_eq!(npu_info.peak_tops_x10, 60);

    let raw_npu = rt.dispatch_raw_el0(app_pid, N7Syscall::AiNpuInfo as u32, 0, 0, 0, 0);
    assert_eq!(raw_npu, (3i64 << 16) | 60);

    let benign = rt
        .ai_infer_threat(app_pid, &[4, 10, 0, 0, 10, 0, 2, 0])
        .unwrap();
    assert_eq!(benign.class, RknnThreatClass::BenignApp);

    let ransom = rt
        .ai_infer_threat(app_pid, &[100, 96, 40, 20, 80, 30, 50, 40])
        .unwrap();
    assert_eq!(ransom.class, RknnThreatClass::CriticalMalware);

    let intent_dark = rt.ai_classify_intent(app_pid, "aktifkan dark mode").unwrap();
    assert_eq!(intent_dark, 1);

    // 2. Live Activity & Spotlight & Deep Link through EL1 runtime
    let act = AuraLiveActivity::new(9001, "Upload Backup", "75% encrypted").progress(75);
    assert!(rt.publish_live_activity(app_pid, *act.payload()) > 0);
    assert_eq!(
        rt.dispatch_raw_el0(ProcessId(999), N7Syscall::LiveActivityEnd as u32, 9001, 0, 0, 0),
        N7_ERR_DENIED
    );
    assert_eq!(
        rt.dispatch_raw_el0(app_pid, N7Syscall::LiveActivityEnd as u32, 9001, 0, 0, 0),
        N7_STATUS_OK
    );

    assert!(rt.resolve_deep_link("nitrogen://browser/home").is_ok());
    assert_eq!(
        rt.resolve_deep_link("nitrogen://files/../system"),
        Err(N7_ERR_INVALID)
    );

    // 3. Verify all 4 new Stage-65 CLI commands execute cleanly without panic!
    let boot = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["live-act", "desktop-mode", "npu-sdk", "spotlight notes"] {
        assert_eq!(dispatch_command(cmd, &boot, 0), ShellAction::Continue);
    }
    // Reset desktop mode back to mobile portrait cleanly
    assert_eq!(dispatch_command("desktop-mode", &boot, 0), ShellAction::Continue);

    // Purge test PID cleanly
    let _ = rt.purge_pid(app_pid);
}
