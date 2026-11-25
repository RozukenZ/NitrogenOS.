//! Stage-41 Integration Tests:
//! 1. Explicit `BgKeepAliveTag` system (`SystemCompositor`, `AudioPlayback`, `AiSecurityGuard`,
//!    `BackgroundSync`, vs `None` -> strict `FROZEN 0%`!) & selective sleep-freeze exemption.
//! 2. Dedicated 24 MiB 3-Slot PreviewScreen Switcher VRAM Cache (`0x4620_0000..0x47A0_0000`) &
//!    O(1) `blit_vertical_shift_rows()` entrance/exit row blitter!
//! 3. PreviewScreen UI renders `LIVE AUDIO` / `FROZEN 0%` tag badges cleanly at FHD `1080x1920`.

use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::drivers::ramfb::{
    blit_vertical_shift_rows, FHD_PAGE_CACHE_BASE, FHD_PAGE_CACHE_SIZE_BYTES,
    FHD_SURFACE_STRIDE_BYTES, FHD_SWITCHER_CACHE_BASE, FHD_SWITCHER_CACHE_CUR_ADDR,
    FHD_SWITCHER_CACHE_NEXT_ADDR, FHD_SWITCHER_CACHE_PREV_ADDR, FHD_SWITCHER_CACHE_SIZE_BYTES,
};
use nitrogen_kernel::drivers::mobile::PowerThermalState;
use nitrogen_kernel::sched::{BgKeepAliveTag, TaskScheduler, TaskState};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::{
    render_active_app_with_triplet, ActiveApp, AppSessionSnapshot, SwitcherPreviewTriplet,
};

#[test]
fn explicit_bg_keep_alive_tags_keep_only_tagged_apps_alive_while_freezing_untagged_apps() {
    let mut sched = TaskScheduler::new();
    let home = ProcessId(100);
    let music = ProcessId(106);
    let camera = ProcessId(101);
    let notes = ProcessId(102);

    assert!(sched.spawn_task(home, BinaryOrigin::SystemCore, false));
    assert!(sched.spawn_task(music, BinaryOrigin::SystemCore, false));
    assert!(sched.spawn_task(camera, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(notes, BinaryOrigin::Sideloaded, false));

    // Tag ONLY Home (SystemCompositor) and active Music (AudioPlayback); Camera & Notes stay None!
    assert!(sched.set_bg_keep_alive_tag(home, BgKeepAliveTag::SystemCompositor));
    assert!(sched.set_bg_keep_alive_tag(music, BgKeepAliveTag::AudioPlayback));
    assert_eq!(sched.bg_keep_alive_tag(camera), BgKeepAliveTag::None);
    assert_eq!(BgKeepAliveTag::AudioPlayback.badge_label(), "LIVE AUDIO");
    assert_eq!(BgKeepAliveTag::None.badge_label(), "FROZEN 0%");

    // Focus Camera -> Music stays Ready (LIVE AUDIO), Notes freezes at 0% CPU!
    let rep = sched.focus_foreground_task(camera).unwrap();
    assert_eq!(sched.get_task(music).unwrap().state, TaskState::Ready);
    assert_eq!(sched.get_task(notes).unwrap().state, TaskState::FrozenPreserved);
    assert_eq!(rep.permitted_bg_apps_active, 2); // home + music

    // Screen turns off at normal battery (80%): Music (AudioPlayback) & Home (SystemCompositor) stay exempt!
    let sleep_normal = PowerThermalState {
        screen_on: false,
        battery_pct: 80,
        charging: false,
        thermal_celsius_x10: 340,
    };
    let frozen_sleep = sched.apply_mobile_power_policy(&sleep_normal);
    assert_eq!(frozen_sleep, 0);
    assert_eq!(sched.get_task(music).unwrap().state, TaskState::Ready);

    // Pause Music -> revoke tag to None -> immediately freezes to FrozenPreserved (0% CPU)!
    assert!(sched.set_bg_keep_alive_tag(music, BgKeepAliveTag::None));
    assert_eq!(sched.get_task(music).unwrap().state, TaskState::FrozenPreserved);
}

#[test]
fn switcher_24mib_vram_cache_layout_and_o1_vertical_shift_blitter_are_exact() {
    // 24 MiB 3-slot Switcher VRAM Cache sits cleanly after 24 MiB Home Page Cache (2 MiB aligned!)
    assert_eq!(
        FHD_SWITCHER_CACHE_BASE,
        FHD_PAGE_CACHE_BASE + FHD_PAGE_CACHE_SIZE_BYTES
    );
    assert_eq!(FHD_SWITCHER_CACHE_BASE % (2 * 1024 * 1024), 0);
    assert_eq!(FHD_SWITCHER_CACHE_SIZE_BYTES, 24 * 1024 * 1024);
    assert_eq!(
        FHD_SWITCHER_CACHE_PREV_ADDR - FHD_SWITCHER_CACHE_CUR_ADDR,
        FHD_SURFACE_STRIDE_BYTES
    );
    assert_eq!(
        FHD_SWITCHER_CACHE_NEXT_ADDR - FHD_SWITCHER_CACHE_PREV_ADDR,
        FHD_SURFACE_STRIDE_BYTES
    );

    let w = 16usize;
    let h = 10usize;
    let bg = vec![0x1122_3344u32; w * h];
    let fg = vec![0xAABB_CCDDu32; w * h];
    let mut dst = vec![0u32; w * h];

    // Entrance slide down (`shift_y = +3`): top 3 rows from bg, lower 7 rows from fg!
    blit_vertical_shift_rows(&mut dst, &bg, &fg, w, h, 3);
    assert!(dst[0..3 * w].iter().all(|&p| p == 0x1122_3344));
    assert!(dst[3 * w..10 * w].iter().all(|&p| p == 0xAABB_CCDD));

    // Exit lift up (`shift_y = -4`): top 6 rows from fg, bottom 4 rows from bg!
    blit_vertical_shift_rows(&mut dst, &bg, &fg, w, h, -4);
    assert!(dst[0..6 * w].iter().all(|&p| p == 0xAABB_CCDD));
    assert!(dst[6 * w..10 * w].iter().all(|&p| p == 0x1122_3344));
}

#[test]
fn preview_screen_renders_live_bg_and_frozen_tag_badges_cleanly() {
    let mut fb = vec![0u32; 360 * 640];
    let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
    let mut snap = AppSessionSnapshot::new();
    snap.recent_apps[0] = Some(ActiveApp::Music);
    snap.recent_bg_tags[0] = BgKeepAliveTag::AudioPlayback;
    snap.recent_apps[1] = Some(ActiveApp::Settings);
    snap.recent_bg_tags[1] = BgKeepAliveTag::None;
    snap.recent_count = 2;
    snap.recent_selected = 0;

    assert_eq!(snap.selected_recent_bg_tag(), BgKeepAliveTag::AudioPlayback);
    let trip = SwitcherPreviewTriplet {
        prev_app: None,
        prev_thumb: None,
        curr_thumb: None,
        next_app: Some(ActiveApp::Settings),
        next_thumb: None,
    };
    render_active_app_with_triplet(
        &mut canvas,
        ActiveApp::Switcher,
        85,
        true,
        12_000,
        &snap,
        &trip,
        &UiMotionFrame::settled_lock(),
    );
    // Verify non-blank pixels rendered in the Switcher header badge region (`y = 14..32`)
    let header_non_zero = fb[14 * 360..34 * 360].iter().filter(|&&p| p != 0).count();
    assert!(header_non_zero > 200);
}
