//! Stage-37 Verification:
//! 1. Fixes `8.02 / 8.04 GB` RAM accounting bug via `mm::allocated_frame_count()` & non-double-counted 8 GB total.
//! 2. Verifies true side-by-side multi-page Home Screen swipe (`Widgets <-> Main <-> Tab 2` rendered simultaneously!).
//! 3. Verifies interactive 1:1 live pull-down curtain for `ControlCenter` & `NotificationCenter` (`shade_pull_y`).

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::mm::{self, MemoryKind, MemoryRegion, PhysAddr};
use nitrogen_kernel::ui::motion::UiMotionFrame;
use nitrogen_kernel::ui::{
    format_ram_gb_pair, render_active_app_with_motion, render_mobile_launcher_full, ActiveApp,
    AppSessionSnapshot, GestureRecognizer, HomeAppsState, SystemQuickState, HOME_PAGE_MAIN,
};

const FHD_W: usize = 1080;
const FHD_H: usize = 1920;

#[test]
fn stage37_ram_accounting_never_reports_8_02_of_8_04_gb() {
    // Simulate Orange Pi 5 8 GB LPDDR4X DTB map (`8192 MiB` Usable + `48 MiB` overlapping Reserved VRAM/Kernel)
    let mut boot = BootInfo::minimal(BootArch::AArch64);
    boot.memory_regions[0] = MemoryRegion {
        base: PhysAddr::new(0x4000_0000),
        length: 8192u64 * 1024 * 1024,
        kind: MemoryKind::Usable,
    };
    boot.region_count = 1;
    assert!(boot.push_region(MemoryRegion {
        base: PhysAddr::new(0x4200_0000),
        length: 48u64 * 1024 * 1024,
        kind: MemoryKind::Reserved,
    }));
    let summary = mm::init(&boot);

    // Total physical RAM must be exact 8192 MiB (`8.00 GB`), NOT 8240 MiB (`8.04 GB`)!
    let total_mib = (summary.total_usable_bytes / (1024 * 1024)) as u32;
    assert_eq!(total_mib, 8192);

    // Directly after boot, allocated frames in BitmapFrameAllocator MUST be 0 (NOT `usable_frames - free_frame_count` = 8160 MiB!)
    assert_eq!(mm::allocated_frame_count(), 0);

    // Allocate 256 frames (1 MiB) and confirm exact tracking
    for _ in 0..256 {
        assert!(mm::allocate_frame().is_some());
    }
    assert_eq!(mm::allocated_frame_count(), 256);

    let reserved_mib = (summary.total_reserved_bytes / (1024 * 1024)) as u32;
    let alloc_mib = ((mm::allocated_frame_count() as u64 * 4) / 1024) as u32;
    let used_mib = reserved_mib.clamp(54, 128).saturating_add(alloc_mib);
    assert_eq!(used_mib, 55);

    let mut buf = [0u8; 32];
    let label = format_ram_gb_pair(&mut buf, used_mib, total_mib);
    assert_eq!(label, "55 MB / 8.00 GB");
}

#[test]
fn stage37_home_swipe_renders_adjacent_pages_side_by_side() {
    let quick = SystemQuickState::default_nominal();
    let apps = HomeAppsState {
        page: HOME_PAGE_MAIN,
        ..HomeAppsState::default_groups()
    };

    // Baseline settled Main Home (offset = 0)
    let mut fb_settled = vec![0u32; FHD_W * FHD_H];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_settled, FHD_W, FHD_H, FHD_W).unwrap();
        render_mobile_launcher_full(
            &mut c,
            true,
            8192,
            0,
            &quick,
            &UiMotionFrame::settled_home(),
            &apps,
            0,
        );
    }

    // Dragging RIGHT (`offset = +180` dp): Main Home occupies right half (`x = 540..1080`),
    // AND incoming Widgets page MUST simultaneously render on left half (`x = 0..540`)!
    let mut fb_drag_right = vec![0u32; FHD_W * FHD_H];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_drag_right, FHD_W, FHD_H, FHD_W).unwrap();
        let mf = UiMotionFrame {
            home_apps_offset_x: 180,
            ..UiMotionFrame::settled_home()
        };
        render_mobile_launcher_full(&mut c, true, 8192, 0, &quick, &mf, &apps, 0);
    }

    // Left half (`x: 20..500, y: 650..980` = incoming Weather/Calendar Widgets area) must have bright widget pixels!
    let mut left_bright = 0usize;
    let mut right_bright = 0usize;
    for y in (650..980).step_by(6) {
        for x in (20..500).step_by(6) {
            let p = fb_drag_right[y * FHD_W + x];
            let r = (p >> 16) & 0xFF;
            let g = (p >> 8) & 0xFF;
            let b = p & 0xFF;
            if r > 180 && g > 180 && b > 180 {
                left_bright += 1;
            }
        }
        for x in (580..1050).step_by(6) {
            let p = fb_drag_right[y * FHD_W + x];
            let r = (p >> 16) & 0xFF;
            let g = (p >> 8) & 0xFF;
            let b = p & 0xFF;
            if r > 180 && g > 180 && b > 180 {
                right_bright += 1;
            }
        }
    }
    assert!(
        left_bright > 10,
        "Incoming Widgets page must visibly render on the left half during live right drag (got {} bright pixels)",
        left_bright
    );
    assert!(
        right_bright > 10,
        "Outgoing Main Home page must simultaneously remain visible on the right half (got {} bright pixels)",
        right_bright
    );

    // Dragging LEFT (`offset = -180` dp): Main Home glides off left half,
    // AND incoming Tab 2 (`Tab 2 - App Workspace` + custom groups) renders simultaneously on right half!
    let mut fb_drag_left = vec![0u32; FHD_W * FHD_H];
    {
        let mut c = FramebufferCanvas::from_slice(&mut fb_drag_left, FHD_W, FHD_H, FHD_W).unwrap();
        let mf = UiMotionFrame {
            home_apps_offset_x: -180,
            ..UiMotionFrame::settled_home()
        };
        render_mobile_launcher_full(&mut c, true, 8192, 0, &quick, &mf, &apps, 0);
    }
    let white = Color::TEXT_PRIMARY.to_bgra_u32();
    let mut tab2_right_text = 0usize;
    for y in (240..420).step_by(2) {
        for x in (560..1060).step_by(2) {
            if fb_drag_left[y * FHD_W + x] == white {
                tab2_right_text += 1;
            }
        }
    }
    assert!(
        tab2_right_text > 15,
        "Incoming Tab 2 workspace card must render simultaneously on right half when dragging left (got {} white pixels)",
        tab2_right_text
    );
    assert_ne!(fb_settled[300 * FHD_W + 540], fb_drag_left[300 * FHD_W + 540]);
}

#[test]
fn stage37_interactive_live_pull_down_curtain_for_control_and_notif_centers() {
    // 1. Verify live downward drag distance helper on GestureRecognizer
    let mut g = GestureRecognizer::new();
    assert_eq!(g.live_drag_down_px(), 0);
    g.on_down(300, 12);
    g.on_move(298, 232);
    assert_eq!(g.live_drag_down_px(), 220);
    g.on_move(296, 492);
    assert_eq!(g.live_drag_down_px(), 480);

    // 2. Verify progressive FHD curtain rendering at pull_y = 220, 420, 640 for BOTH shades!
    let snap = AppSessionSnapshot::new();
    for shade in [ActiveApp::ControlCenter, ActiveApp::NotificationCenter] {
        let mut fb_220 = vec![0u32; FHD_W * FHD_H];
        let mut fb_420 = vec![0u32; FHD_W * FHD_H];
        let mut fb_640 = vec![0u32; FHD_W * FHD_H];

        for (pull_y, buf) in [(220, &mut fb_220), (420, &mut fb_420), (640, &mut fb_640)] {
            let mut c = FramebufferCanvas::from_slice(buf, FHD_W, FHD_H, FHD_W).unwrap();
            let mf = UiMotionFrame {
                shade_pull_y: pull_y,
                ..UiMotionFrame::settled_lock()
            };
            render_active_app_with_motion(&mut c, shade, 85, true, 0, &snap, None, &mf);
        }

        // Between y = 260..390 dp (rows 780..1170 px):
        // fb_220 still shows uncovered Home wallpaper, whereas fb_420 is covered by the darkened glass curtain!
        let mut mid_band_diff_220_vs_420 = 0usize;
        for y in (800..1150).step_by(10) {
            for x in (100..980).step_by(20) {
                if fb_220[y * FHD_W + x] != fb_420[y * FHD_W + x] {
                    mid_band_diff_220_vs_420 += 1;
                }
            }
        }
        assert!(
            mid_band_diff_220_vs_420 > 500,
            "{:?}: curtain at pull_y=420 must visibly cover mid-screen compared to pull_y=220 (diff={})",
            shade,
            mid_band_diff_220_vs_420
        );

        // Between y = 460..580 dp (rows 1380..1740 px):
        // fb_420 still shows Home wallpaper below curtain, whereas fb_640 is fully open!
        let mut low_band_diff_420_vs_640 = 0usize;
        for y in (1400..1720).step_by(10) {
            for x in (100..980).step_by(20) {
                if fb_420[y * FHD_W + x] != fb_640[y * FHD_W + x] {
                    low_band_diff_420_vs_640 += 1;
                }
            }
        }
        assert!(
            low_band_diff_420_vs_640 > 500,
            "{:?}: full open pull_y=640 must visibly cover lower screen compared to pull_y=420 (diff={})",
            shade,
            low_band_diff_420_vs_640
        );
    }
}
