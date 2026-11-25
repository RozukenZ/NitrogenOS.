//! Stage-64 Verification: **Multi-App `N7 Kit` Ecosystem** (`Clock.app`, `NotesPro.app`, `Weather.app`)
//! + Real LLVM AOT-Compiled **`assets/apps/NitrogenSuite.app`** (`NAPP v1` + strict W^X ELF64)
//! + Multi-App `scripts/n7-pack.ps1 -All` Verification & CLI `suite-demo`!

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::loader::app_dynamic::{load_dot_app_into_asid, unload_dot_app_from_asid};
use nitrogen_kernel::mm::asid_space::AsidAddressSpaceTable;
use nitrogen_kernel::pkg::app_bundle::{AppBundleManifest, AppEcosystemRegistry};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::aura_renderer::render_aura_display_list;
use nitrogen_suite::{ClockApp, ClockTab, NotesProApp, WeatherApp};

/// Real LLVM AOT-compiled `assets/apps/NitrogenSuite.app` packed by `scripts/n7-pack.ps1 -All`!
const REAL_NITROGEN_SUITE_APP: &[u8] = include_bytes!("../../assets/apps/NitrogenSuite.app");

#[test]
fn stage64_clock_notespro_and_weather_apps_work_and_render_via_aura_ui() {
    // 1. Clock.app: World Clock -> Stopwatch (Start/Tick/Lap/Reset) -> Timer (+1m)
    let mut clock = ClockApp::new();
    assert_eq!(clock.tab, ClockTab::WorldClock);
    assert!(clock.on_button(ClockApp::BTN_TAB_STOPWATCH));
    assert!(clock.on_button(ClockApp::BTN_SW_START_STOP));
    clock.tick_ms(1250);
    assert_eq!(clock.stopwatch_ms, 1250);
    assert!(clock.on_button(ClockApp::BTN_SW_LAP));
    assert_eq!(clock.lap_count, 1);
    assert!(clock.on_button(ClockApp::BTN_SW_RESET));
    assert_eq!((clock.stopwatch_ms, clock.lap_count), (0, 0));
    assert!(clock.on_button(ClockApp::BTN_TAB_TIMER));
    assert!(clock.on_button(ClockApp::BTN_TIMER_ADD_60));
    assert_eq!(clock.timer_seconds, 360);

    // 2. NotesPro.app: N-DB create + NIoRing async save + Pure iOS EdgeSwipeBack!
    let mut notes = NotesProApp::new();
    assert!(notes.on_button(NotesProApp::BTN_NEW_NOTE));
    assert_eq!(notes.note_count, 3);
    assert!(notes.on_button(NotesProApp::BTN_OPEN_DETAIL));
    assert_eq!(notes.nav.current(), NotesProApp::PAGE_DETAIL);
    assert!(notes.on_button(NotesProApp::BTN_SAVE_ASYNC));
    assert_eq!(notes.async_saves, 1);
    assert!(notes.on_edge_swipe_back());
    assert_eq!(notes.nav.current(), NotesProApp::PAGE_LIST);

    // 3. Weather.app: City switching (`Jakarta -> Tokyo -> London`) + Forecast refresh!
    let mut weather = WeatherApp::new();
    assert_eq!(weather.current().city, "Jakarta");
    assert!(weather.on_button(WeatherApp::BTN_CITY_BASE + 2));
    assert_eq!(weather.current().city, "Tokyo");
    assert_eq!(weather.current().temp_c, 16);
    assert!(weather.on_button(WeatherApp::BTN_REFRESH));
    assert_eq!(weather.refreshes, 1);

    // All 3 apps render cleanly via Kernel EL1 `aura_renderer` (`VStack`/`HStack`)!
    let mut fb = vec![0u32; 360 * 640];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
    assert!(render_aura_display_list(&mut canvas, clock.render(true).display_list()) >= 4);
    assert!(render_aura_display_list(&mut canvas, notes.render(true).display_list()) >= 4);
    assert!(render_aura_display_list(&mut canvas, weather.render(false).display_list()) >= 6);
}

#[test]
fn stage64_real_llvm_aot_nitrogen_suite_bundle_verifies_installs_and_loads_into_asid() {
    let (manifest, elf) = AppBundleManifest::parse_and_verify(REAL_NITROGEN_SUITE_APP)
        .expect("Real LLVM AOT NitrogenSuite.app MUST pass NAPP v1 + strict W^X verification!");
    assert_eq!(manifest.app_name(), "NitrogenSuite.app");
    assert_eq!(manifest.bundle_id(), "com.nitrogen.suite");
    assert_eq!(manifest.entry_point, 0x0040_0000);
    assert_eq!(&elf[0..4], b"\x7fELF");

    // Install into `AppEcosystemRegistry` & dynamically map into isolated Per-PID ASID!
    let mut reg = AppEcosystemRegistry::with_builtin_apps();
    let rec = reg
        .install_app_bundle(REAL_NITROGEN_SUITE_APP, BinaryOrigin::Sideloaded)
        .unwrap();
    assert_eq!(rec.manifest.app_name(), "NitrogenSuite.app");

    let mut asid_tbl = AsidAddressSpaceTable::new();
    let pid = ProcessId(640);
    let loaded = load_dot_app_into_asid(&mut asid_tbl, pid, 2, REAL_NITROGEN_SUITE_APP).unwrap();
    assert_eq!(loaded.entry_va, 0x0040_0000);
    assert!(loaded.code_pages_mapped >= 1);
    assert!(unload_dot_app_from_asid(&mut asid_tbl, pid) >= 2);

    // Multi-app bundler script supports `-All` + CLI `suite-demo` works!
    let pack_script = include_str!("../../scripts/n7-pack.ps1");
    assert!(pack_script.contains("NitrogenSuite.app"));
    assert!(pack_script.contains("Calculator.app"));

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("suite-demo", &boot, 1), ShellAction::Continue);
}
