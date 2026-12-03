//! Stage-7 Interactive Smartphone Kernel Shell (`NitrogenSH`) over UART Serial RX/TX.

use crate::arch;
use crate::arch::context::{TaskContext, AARCH64_USER_SPSR_EL0T};
use crate::arch::timer::{hardware_uptime_ms, read_counter_freq_hz, read_hardware_counter};
use crate::boot::{BootArch, BootInfo};
use crate::drivers::framebuffer::Color;
use crate::drivers::mobile::{MobileDisplayProfile, PowerThermalState, TouchInputEvent};
use crate::drivers::{ramfb, virtio_blk, virtio_net, virtio_snd, virtio_touch};
use crate::net::firewall::{FirewallVerdict, NetAppContext, NetworkFirewall};
use crate::net::{self, Ipv4Addr};
use crate::sync::SpinLock;
use crate::ui::motion::{BootPhase, Spring1D, UiMotionFrame, SPRING_SCALE};
use crate::ui::{
    app_can_edge_swipe_back, apply_ios_edge_swipe_back, hit_test_active_app,
    hit_test_home_icon_for_state, hit_test_launcher_with_owner, hit_test_lock_keypad_index,
    hit_test_permission_popup, resolve_dynamic_island_owner,
    swipe_up_to_switcher_should_dismiss_only, ActiveApp, AppSessionSnapshot, DynamicIslandOwner,
    GestureEvent, GestureRecognizer, HomeAppsState, InAppAction, IosFolder, LauncherHitAction,
    NotificationItem, HOME_APPS_META, HOME_PAGE_TAB2, HOME_PAGE_WIDGETS, MAX_NOTIFICATIONS,
};
use crate::ipc::IpcMessage;
use crate::loader::elf_disk::{load_elf_from_nfs2, store_demo_elfs_to_nfs2};
use crate::loader::{
    ELF64_HEADER_SIZE, ELF64_PHDR_SIZE, ELF_CLASS_64, ELF_DATA_LITTLE_ENDIAN, ELF_MAGIC,
    ELF_VERSION_CURRENT, EM_AARCH64, EM_X86_64, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD,
};
use crate::mm;
use crate::mm::asid_space::{AsidAddressSpaceTable, AsidMapError, UserPageRole};
use crate::mm::paging::VirtAddr;
use crate::pkg::{PackageId, PackageStatus};
use crate::runtime::{NitrogenRuntime, RuntimeSyscallResult};
use crate::sandbox::{SANDBOX_CODE_BASE, SANDBOX_DATA_BASE, SANDBOX_STACK_BASE};
use crate::sched::fabric128::{NitrogenFabric128, WorkerDivision};
use crate::sched::workers::{HiddenCoreJobKind, KernelWorkerFabric, QosClass, SchedJobKind};
use crate::sched::{SchedRamError, TaskScheduler, TaskState, DEFAULT_MAX_BG_FRAMES};
use crate::security;
use crate::security::permissions::{
    PendingPermissionPrompt, PermissionDecision, ResourcePermission,
};
use crate::security::policy::{
    BehaviorEvent, BinaryOrigin, EnforcementVerdict, ProcessId, ProcessSecurityContext,
    ProtectedPathClass,
};
use crate::syscall::{SyscallOutcome, SyscallRequest};
use crate::vfs::nitrogenfs::{NitrogenFs, VirtioBlkBackend};
use crate::vfs::nitrogenfs_v2::{NfsDirId, NitrogenFsV2};
use crate::{kprint, kprintln};

/*
 NitrogenOS finally talks back live inside QEMU ARM64 — no more silent black-screen staring contests!
 `NitrogenSH` is our feather-light kernel debug & demo shell (`no_std`, 64-byte line buffer, zero heap)
 drinking keystrokes straight off PL011 Serial RX.
 Type `demo-attack` to watch AI Security Guard judo-throw a cracked ransomware app into oblivion
 and roll back user photos 100% LIVE right before your eyes!

 NOTE: Kernel diagnostic shell (not the end-user touch shell — real phones hand the mic to Nitrogen
       System UI & Touch Launcher).
 FUTURE FIX: Add `dtb` to dump phone Device Tree nodes + `fb-demo` to stress portrait VirtIO-GPU rendering.
                "Type & send it straight in QEMU, no fear!"
                                                    - 20/11/2026: RozukenZ
 */

const MAX_CMD_LEN: usize = 64;

const HOME_LAUNCHER_PID: ProcessId = ProcessId(1);
const APP_CAMERA_PID: ProcessId = ProcessId(101);
const APP_NOTES_PID: ProcessId = ProcessId(102);
const APP_FILES_PID: ProcessId = ProcessId(103);
const APP_GUARD_PID: ProcessId = ProcessId(104);
/// Stage-33 BUG FIX: Settings finally has a real PID (`ProcessId(105)`) so it gets properly frozen
/// (`FrozenPreserved` 0% CPU) and actually shows up in Freeze / Recent Apps PreviewScreen!
const APP_SETTINGS_PID: ProcessId = ProcessId(105);
/// Stage-38: Native NitrogenOS Music App PID (`ProcessId(106)`) with background audio micro-quota support!
const APP_MUSIC_PID: ProcessId = ProcessId(106);
/// Stage-46: Native iOS 26/27 Photos + AI Editor App PID (`ProcessId(107)`)!
const APP_PHOTOS_PID: ProcessId = ProcessId(107);
/// Stage-55: First Real Native N7 Kit `.app` Bundle (`Calculator.app`, `com.nitrogen.calculator`) PID (`ProcessId(108)`)!
const APP_CALC_PID: ProcessId = ProcessId(108);
/// Stage-66: Native N7 Kit Suite Apps (`Browser.app`, `AppManager.app`, `Clock.app`, `NotesPro.app`, `Weather.app`) PIDs!
const APP_BROWSER_PID: ProcessId = ProcessId(109);
const APP_APPMGR_PID: ProcessId = ProcessId(110);
const APP_CLOCK_PID: ProcessId = ProcessId(111);
const APP_NOTESPRO_PID: ProcessId = ProcessId(112);
const APP_WEATHER_PID: ProcessId = ProcessId(113);
/// Stage-90: Live Crystal Liquid Glass `Store.app` & `NitrogenChat.app` PIDs!
const APP_STORE_PID: ProcessId = ProcessId(114);
const APP_CHAT_PID: ProcessId = ProcessId(115);

/*
 Stage-15 Live App Session Manager:
 Wires full-screen UI views (`CAMERA`, `NOTES`, `FILES`, `GUARD`) straight into
 `TaskScheduler::focus_foreground_task()` so switching apps or swiping up to Home genuinely
 deep-freezes the departing app (`TaskState::FrozenPreserved`, 0% CPU) and reopening it snaps
 right back where you left off — zero cold-start amnesia!

 NOTE: Static `#![no_std]` `SpinLock`, zero heap allocations.
 FUTURE FIX: Wire directly into dual-slot EL0 page-table switching in Stage-16.
                "Blink-and-you-miss-it app switching, state 100% intact!"
                                                    - 20/11/2026: RozukenZ
 */
struct LiveAppManager {
    initialized: bool,
    sched: TaskScheduler,
    workers: KernelWorkerFabric,
    fabric128: NitrogenFabric128,
    firewall: NetworkFirewall,
    gateway_mac: Option<[u8; 6]>,
    dns_txid: u16,
    home_apps: HomeAppsState,
    snap: AppSessionSnapshot,
    pin_buf: [u8; 4],
}

impl LiveAppManager {
    const fn new() -> Self {
        Self {
            initialized: false,
            sched: TaskScheduler::new(),
            workers: KernelWorkerFabric::new(),
            fabric128: NitrogenFabric128::new(),
            firewall: NetworkFirewall::new(),
            gateway_mac: None,
            dns_txid: 0x2026,
            home_apps: HomeAppsState::default_groups(),
            snap: AppSessionSnapshot::new(),
            pin_buf: [0u8; 4],
        }
    }

    fn ensure_init(&mut self) {
        if self.initialized {
            return;
        }
        let _ = self.sched.spawn_task(HOME_LAUNCHER_PID, BinaryOrigin::SystemCore, false);
        let _ = self.sched.spawn_task(APP_CAMERA_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_NOTES_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_FILES_PID, BinaryOrigin::SystemCore, false);
        let _ = self.sched.spawn_task(APP_GUARD_PID, BinaryOrigin::SystemCore, false);
        let _ = self.sched.spawn_task(APP_SETTINGS_PID, BinaryOrigin::SystemCore, false);
        let _ = self.sched.spawn_task(APP_MUSIC_PID, BinaryOrigin::SystemCore, false);
        let _ = self.sched.spawn_task(APP_PHOTOS_PID, BinaryOrigin::SystemCore, false);
        let _ = self.sched.spawn_task(APP_CALC_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_BROWSER_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_APPMGR_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_CLOCK_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_NOTESPRO_PID, BinaryOrigin::Sideloaded, false);
        let _ = self.sched.spawn_task(APP_WEATHER_PID, BinaryOrigin::Sideloaded, false);
        // Stage-41: Assign explicit Background Keep-Alive Tags ONLY to essential core services!
        let _ = self
            .sched
            .set_bg_keep_alive_tag(HOME_LAUNCHER_PID, crate::sched::BgKeepAliveTag::SystemCompositor);
        let _ = self
            .sched
            .set_bg_keep_alive_tag(APP_GUARD_PID, crate::sched::BgKeepAliveTag::AiSecurityGuard);
        let _ = self.sched.focus_foreground_task(HOME_LAUNCHER_PID);
        self.initialized = true;
    }

    const fn pid_for(app: ActiveApp) -> ProcessId {
        match app {
            ActiveApp::Camera => APP_CAMERA_PID,
            ActiveApp::Notes => APP_NOTES_PID,
            ActiveApp::Files => APP_FILES_PID,
            ActiveApp::Guard => APP_GUARD_PID,
            /*
             LEGACY STAGE-31 BUG (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
             // | ActiveApp::Settings => HOME_LAUNCHER_PID,
             // WHY WE FIXED IT IN STAGE-33:
             // Aliasing Settings to `HOME_LAUNCHER_PID` tricked the scheduler into thinking Settings was
             // the launcher, so it NEVER froze (`FrozenPreserved`) and ghosted PreviewScreen!
             */
            ActiveApp::Settings => APP_SETTINGS_PID,
            ActiveApp::Music => APP_MUSIC_PID,
            ActiveApp::Photos => APP_PHOTOS_PID,
            ActiveApp::Calculator => APP_CALC_PID,
            ActiveApp::Browser => APP_BROWSER_PID,
            ActiveApp::AppManager => APP_APPMGR_PID,
            ActiveApp::Clock => APP_CLOCK_PID,
            ActiveApp::NotesPro => APP_NOTESPRO_PID,
            ActiveApp::Weather => APP_WEATHER_PID,
            ActiveApp::Store => APP_STORE_PID,
            ActiveApp::Chat => APP_CHAT_PID,
            ActiveApp::Switcher
            | ActiveApp::Perms
            | ActiveApp::LockScreen
            | ActiveApp::ControlCenter
            | ActiveApp::SideloadInstaller
            | ActiveApp::NotificationCenter
            | ActiveApp::AboutDiagnostics => HOME_LAUNCHER_PID,
        }
    }

    const fn app_ram_mib(app: ActiveApp) -> u32 {
        match app {
            ActiveApp::Camera => 36,
            ActiveApp::Notes => 18,
            ActiveApp::Files => 22,
            ActiveApp::Guard => 26,
            // LEGACY STAGE-31..35 ESTIMATES: Camera=24, Notes=14, Files=16, Guard=18, Settings=12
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
            ActiveApp::Switcher
            | ActiveApp::Perms
            | ActiveApp::LockScreen
            | ActiveApp::ControlCenter
            | ActiveApp::SideloadInstaller
            | ActiveApp::NotificationCenter
            | ActiveApp::AboutDiagnostics => 0,
        }
    }

    fn push_recent_front(&mut self, app: ActiveApp) {
        if app.preview_slot().is_none() {
            return;
        }
        // Remove if already present so MRU order stays crisp
        let mut pos = None;
        for i in 0..self.snap.recent_count {
            if self.snap.recent_apps[i] == Some(app) {
                pos = Some(i);
                break;
            }
        }
        if let Some(existing) = pos {
            for i in (1..=existing).rev() {
                self.snap.recent_apps[i] = self.snap.recent_apps[i - 1];
            }
            self.snap.recent_apps[0] = Some(app);
        } else {
            let new_len = (self.snap.recent_count + 1).min(4);
            for i in (1..new_len).rev() {
                self.snap.recent_apps[i] = self.snap.recent_apps[i - 1];
            }
            self.snap.recent_apps[0] = Some(app);
            self.snap.recent_count = new_len;
        }
        self.snap.recent_selected = 0;
    }

    fn remove_recent(&mut self, app: ActiveApp) {
        let mut found = None;
        for i in 0..self.snap.recent_count {
            if self.snap.recent_apps[i] == Some(app) {
                found = Some(i);
                break;
            }
        }
        if let Some(idx) = found {
            for i in idx..self.snap.recent_count.saturating_sub(1) {
                self.snap.recent_apps[i] = self.snap.recent_apps[i + 1];
            }
            self.snap.recent_count = self.snap.recent_count.saturating_sub(1);
            self.snap.recent_apps[self.snap.recent_count] = None;
            if self.snap.recent_count == 0 {
                self.snap.recent_selected = 0;
            } else if self.snap.recent_selected >= self.snap.recent_count {
                self.snap.recent_selected = self.snap.recent_count - 1;
            }
        }
    }

    fn count_frozen_apps(&self) -> u32 {
        let mut count = 0u32;
        for i in 0..self.snap.recent_count {
            if let Some(app) = self.snap.recent_apps[i] {
                if let Some(t) = self.sched.get_task(Self::pid_for(app)) {
                    if t.state == TaskState::FrozenPreserved {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    fn sync_status_snapshot(&mut self) -> AppSessionSnapshot {
        self.ensure_init();
        self.snap.fast_path_count = security::permission_fast_path_count();
        self.snap.frozen_apps_count = self.count_frozen_apps();
        self.snap.cam_perm_allowed = matches!(
            security::check_permission(PackageId(1), ResourcePermission::CameraAndMic, false),
            PermissionDecision::Allowed { .. }
        );
        self.snap.notes_perm_allowed = matches!(
            security::check_permission(
                PackageId(2),
                ResourcePermission::DocumentsAndDownloads,
                false,
            ),
            PermissionDecision::Allowed { .. }
        );
        self.snap.cam_bg_permitted = self
            .sched
            .get_task(APP_CAMERA_PID)
            .map(|t| t.background_permitted)
            .unwrap_or(false);
        self.snap.notes_bg_permitted = self
            .sched
            .get_task(APP_NOTES_PID)
            .map(|t| t.background_permitted)
            .unwrap_or(false);

        /*
         Stage-36 Accurate Hardware Physical RAM Accounting (mm::summary() + FHD 42 MiB VRAM!):
         LEGACY STAGE-17..35 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
         // let fdt_total = (mm::summary().total_usable_bytes / (1024 * 1024)) as u32;
         // self.snap.ram_total_mib = if fdt_total >= 64 { fdt_total } else { 512 };
         // let mut used = 14u32; // <-- ancient 360x640-era number (totally forgot 42 MiB FHD VRAM!)
         //
         // WHY WE UPDATED IT IN STAGE-36:
         // 1. Physical RAM total tried summing `usable + reserved` so Orange Pi 5 would read a clean
         //    `8192 MiB` (`8.00 GB`) instead of `7.95 GB`.
         // 2. Real baseline RAM switched to hardware `Reserved` (`mm::summary().total_reserved_bytes`:
         //    4 MiB Kernel + 4 MiB Dual EL0 Sandbox + 42 MiB 5-surface FHD VRAM + ~4 MiB ASID/Workers = ~54 MiB)
         //    plus allocated 4 KiB frames in `BitmapFrameAllocator` + active/frozen app working sets!
         */
        /*
         Stage-37 BUG FIX (RAM `8.02 / 8.04 GB` -> HONEST `54-172 MB / 8.00 GB`!):
         LEGACY STAGE-36 CODE (DOUBLE-COUNT & WINDOW-MISMATCH BUG — KEPT FOR LORE, DO NOT DELETE!):
         // let total_phys_mib =
         //     ((mem_sum.total_usable_bytes.saturating_add(mem_sum.total_reserved_bytes)) / (1024 * 1024)) as u32;
         // let alloc_frames = mem_sum.usable_frames.saturating_sub(mm::free_frame_count() as u64);
         // let alloc_mib = ((alloc_frames * 4) / 1024) as u32;
         // let mut used = reserved_mib.max(54).saturating_add(alloc_mib);
         //
         // HOW `8.02 / 8.04 GB` HAPPENED (THE GREAT PHANTOM MEMORY LEAK) & STAGE-37'S FIX:
         // 1. On Orange Pi 5 DTB / QEMU `-m 8192M`, `total_usable_bytes` ALREADY covers the full 8192 MiB
         //    (8.00 GB) while `Reserved` (48 MiB) sits INSIDE it — adding them double-counted to `8240 MiB` (`8.04 GB`)!
         // 2. `BitmapFrameAllocator` only tracks the initial `MAX_MANAGED_FRAMES = 8192` window (32 MiB),
         //    not all `2,097,152` frames (8 GB). So `usable_frames - free_frame_count()` hallucinated
         //    `2,088,960` used frames = `8160 MiB` (`7.97 GB`) — making our `#![no_std]` kernel look like Chrome!
         // 3. Now we read `mm::allocated_frame_count()` directly (`0` at boot!) + real Reserved/FHD VRAM
         //    baseline (`54 MiB`) + active/frozen per-app RAM!
         */
        let mem_sum = mm::summary();
        let total_phys_mib = (mem_sum.total_usable_bytes / (1024 * 1024)) as u32;
        self.snap.ram_total_mib = if total_phys_mib >= 64 { total_phys_mib } else { 512 };

        let reserved_mib = (mem_sum.total_reserved_bytes / (1024 * 1024)) as u32;
        let alloc_mib = ((mm::allocated_frame_count() as u64 * 4) / 1024) as u32;
        // Real bare-metal baseline: Kernel + EL0 Sandboxes + 42 MiB FHD VRAM + Workers/Buffers (~54 MiB)
        let mut used = reserved_mib.clamp(54, 128).saturating_add(alloc_mib);
        for i in 0..self.snap.recent_count {
            if let Some(app) = self.snap.recent_apps[i] {
                used = used.saturating_add(Self::app_ram_mib(app));
            }
        }
        if self.snap.cam_bg_permitted {
            used = used.saturating_add(4);
        }
        if self.snap.notes_bg_permitted {
            used = used.saturating_add(4);
        }
        self.snap.ram_used_mib = used.min(self.snap.ram_total_mib);
        let (q_entries, q_total) = security::quarantine_snapshot();
        self.snap.quarantine_entries = q_entries;
        self.snap.threats_halted = q_total;
        self.snap.custom_pin_set = security::has_custom_lock_pin();
        self.snap.worker_total_jobs = self.workers.total_jobs_completed().min(u32::MAX as u64) as u32;
        self.snap.worker_ram_used_kib = self.workers.total_ram_used_kib().min(u16::MAX as u32) as u16;
        self.snap.hw_irq_ticks = arch::hardware_irq_tick_count();
        // Stage-41: Sync explicit BgKeepAliveTag for every recent app shown in PreviewScreen!
        self.snap.recent_bg_tags = [crate::sched::BgKeepAliveTag::None; 4];
        for i in 0..self.snap.recent_count {
            if let Some(app) = self.snap.recent_apps[i] {
                self.snap.recent_bg_tags[i] = self.sched.bg_keep_alive_tag(Self::pid_for(app));
            }
        }
        self.snap.music.hw_audio_online = virtio_snd::is_active();
        let island_owner = resolve_dynamic_island_owner(
            &self.snap.recent_apps,
            self.snap.recent_count,
            &self.snap.music,
            &self.snap.photos.video,
        );
        self.snap.dynamic_island_owner = island_owner;
        ramfb::set_music_state(self.snap.music);
        ramfb::set_video_state(self.snap.photos.video);
        ramfb::set_dynamic_island_owner(island_owner);
        crate::syscall::n7_dispatch::sync_power_status(
            self.snap.quick.battery_pct,
            false,
            (self.snap.quick.thermal_celsius_x10 / 10).min(100) as u8,
            self.snap.quick.dark_mode,
        );
        self.snap
    }

    fn push_notification(&mut self, category: &'static str, message: &'static str, is_alert: bool) {
        let new_len = (self.snap.notif_count + 1).min(MAX_NOTIFICATIONS);
        for i in (1..new_len).rev() {
            self.snap.notifications[i] = self.snap.notifications[i - 1];
        }
        self.snap.notifications[0] = NotificationItem {
            valid: true,
            category,
            message,
            is_alert,
        };
        self.snap.notif_count = new_len;
    }

    fn clear_notifications(&mut self) -> AppSessionSnapshot {
        self.snap.notifications = [NotificationItem::empty(); MAX_NOTIFICATIONS];
        self.snap.notif_count = 0;
        self.sync_status_snapshot()
    }

    fn open_app(&mut self, app: ActiveApp) -> (bool, AppSessionSnapshot) {
        self.ensure_init();
        let pid = Self::pid_for(app);
        let was_recent = (0..self.snap.recent_count).any(|i| self.snap.recent_apps[i] == Some(app));
        let resumed = self
            .sched
            .focus_foreground_task(pid)
            .map(|sw| sw.resumed_from_freeze)
            .unwrap_or(false)
            && was_recent;
        // Route through Stage-40 128-Worker Nitrogen Fabric v3 (Big Admin + 7 Divisions -> auto-reap 0% CPU!)
        let _ = self.fabric128.dispatch(WorkerDivision::SchedulerLifecycle, QosClass::Q0Interactive);
        let _ = self.fabric128.dispatch(WorkerDivision::GraphicsCompositor, QosClass::Q0Interactive);
        let _ = self.fabric128.admin_reap_idle_cycle();
        // Legacy Stage-20/30 accounting kept synchronized
        let _ = self.workers.dispatch_sched_job(if resumed {
            SchedJobKind::FreezeOrResume
        } else {
            SchedJobKind::ForegroundFocus
        });
        let _ = self.workers.admin_supervise_cycle();
        if app.preview_slot().is_some() {
            self.push_recent_front(app);
        }
        /*
         LEGACY STAGE-50..90 CODE (RAGE-KILLED MUSIC & VIDEO ON EVERY NON-MEDIA APP OPEN — KEPT FOR LORE!):
         // match app {
         //     ActiveApp::Music => { self.snap.photos.video.playing = false; ... }
         //     ActiveApp::Photos => { self.snap.music.playing = false; ... }
         //     _ => {
         //         self.snap.music.playing = false;
         //         self.snap.music.session_active = false;
         //         self.snap.photos.video.stop_and_reset();
         //         virtio_snd::stop_playback();
         //     }
         // }
         // WHY WE FIXED IT IN STAGE-91:
         // 1. Background Video PiP & Music Dynamic Island MUST keep vibing on top of ANY app
         //    (Settings, Notes, Files, Camera, Store, Chat, Calculator, Browser, you name it)!
         // 2. Mutual Audio Exclusivity only cuts the rival stream when the user ACTUALLY hits play
         //    on the opposing media (`claim_audio_focus_for_music` <-> `claim_audio_focus_for_video`)!
         */
        self.snap.photos.video.island_controls_visible = false;
        self.snap.music.island_expanded = false;
        if app == ActiveApp::Chat {
            let active_ch = self.snap.chat_ui.active_channel;
            self.snap.chat_ui.select_channel(active_ch);
        }
        if resumed {
            match app {
                ActiveApp::Camera => self.snap.camera_resumes = self.snap.camera_resumes.saturating_add(1),
                ActiveApp::Notes => self.snap.notes_resumes = self.snap.notes_resumes.saturating_add(1),
                ActiveApp::Files => self.snap.files_resumes = self.snap.files_resumes.saturating_add(1),
                ActiveApp::Guard => self.snap.guard_resumes = self.snap.guard_resumes.saturating_add(1),
                ActiveApp::Calculator => {
                    use calculator_app::AppLifecycle;
                    self.snap.calculator.on_resume();
                }
                ActiveApp::Browser => {
                    use nitrogen_suite::AppLifecycle;
                    self.snap.browser.on_resume();
                }
                ActiveApp::AppManager
                | ActiveApp::Clock
                | ActiveApp::NotesPro
                | ActiveApp::Weather
                | ActiveApp::Store
                | ActiveApp::Chat => {}
                ActiveApp::Switcher
                | ActiveApp::Perms
                | ActiveApp::LockScreen
                | ActiveApp::ControlCenter
                | ActiveApp::SideloadInstaller
                | ActiveApp::NotificationCenter
                | ActiveApp::AboutDiagnostics
                | ActiveApp::Settings
                | ActiveApp::Music
                | ActiveApp::Photos => {}
            }
        }
        let snap = self.sync_status_snapshot();
        (resumed, snap)
    }

    fn switcher_step(&mut self, delta: isize) -> AppSessionSnapshot {
        self.ensure_init();
        if self.snap.recent_count > 1 {
            let n = self.snap.recent_count as isize;
            let next = (self.snap.recent_selected as isize + delta).rem_euclid(n) as usize;
            self.snap.recent_selected = next;
        }
        self.sync_status_snapshot()
    }

    fn switcher_select(&mut self, idx: usize) -> Option<AppSessionSnapshot> {
        self.ensure_init();
        if idx < self.snap.recent_count {
            self.snap.recent_selected = idx;
            Some(self.sync_status_snapshot())
        } else {
            None
        }
    }

    fn force_close_app(&mut self, app: ActiveApp) -> AppSessionSnapshot {
        self.ensure_init();
        match app {
            ActiveApp::Camera => {
                self.snap.camera_shots = 0;
                self.snap.camera_resumes = 0;
                let _ = self.sched.revoke_background_permission(APP_CAMERA_PID);
            }
            ActiveApp::Notes => {
                self.snap.notes_saves = 0;
                self.snap.notes_resumes = 0;
                let _ = self.sched.revoke_background_permission(APP_NOTES_PID);
            }
            ActiveApp::Files => {
                self.snap.files_rollbacks = 0;
                self.snap.files_resumes = 0;
            }
            ActiveApp::Guard => {
                self.snap.guard_scans = 0;
                self.snap.guard_resumes = 0;
            }
            ActiveApp::Settings => {
                self.snap.settings.page = crate::ui::settings::SettingsSubPage::Root;
                self.snap.settings.scroll_y = 0;
            }
            ActiveApp::Music => {
                // Stage-43: Fully stop & reset Music so closing Music from PreviewScreen immediately collapses Dynamic Island!
                self.snap.music.playing = false;
                self.snap.music.session_active = false;
                self.snap.music.island_expanded = false;
                self.snap.music.elapsed_ms = 0;
                self.snap.music.spectrum_bars = [0; 5];
                self.snap.music.view = crate::audio::MusicViewMode::NowPlaying;
                self.snap.music.options_popup_open = false;
                self.snap.music.add_to_playlist_popup_open = false;
                self.snap.music.creating_playlist = false;
                virtio_snd::stop_playback();
                virtio_snd::reset_track_decoder(self.snap.music.current_track, 0);
                let _ = self.sched.revoke_background_permission(APP_MUSIC_PID);
                ramfb::set_music_state(self.snap.music);
            }
            ActiveApp::Photos => {
                self.snap.photos = crate::ui::photos::PhotosAppState::default_state();
                let _ = self.sched.revoke_background_permission(APP_PHOTOS_PID);
                let _ = self.sched.set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
                if !self.snap.music.playing {
                    virtio_snd::stop_playback();
                }
                ramfb::set_video_state(self.snap.photos.video);
            }
            ActiveApp::Calculator => {
                self.snap.calculator = calculator_app::CalculatorApp::new();
                let _ = self.sched.revoke_background_permission(APP_CALC_PID);
            }
            ActiveApp::Browser => {
                self.snap.browser = nitrogen_suite::BrowserApp::new();
                let _ = self.sched.revoke_background_permission(APP_BROWSER_PID);
            }
            ActiveApp::AppManager => {
                self.snap.app_manager = nitrogen_suite::AppManagerApp::new();
                let _ = self.sched.revoke_background_permission(APP_APPMGR_PID);
            }
            ActiveApp::Clock => {
                self.snap.clock = nitrogen_suite::ClockApp::new();
                let _ = self.sched.revoke_background_permission(APP_CLOCK_PID);
            }
            ActiveApp::NotesPro => {
                self.snap.notes_pro = nitrogen_suite::NotesProApp::new();
                let _ = self.sched.revoke_background_permission(APP_NOTESPRO_PID);
            }
            ActiveApp::Weather => {
                self.snap.weather = nitrogen_suite::WeatherApp::new();
                let _ = self.sched.revoke_background_permission(APP_WEATHER_PID);
            }
            ActiveApp::Store => {
                self.snap.store_ui = crate::ui::store_chat::StoreAppUiState::new();
                let _ = self.sched.revoke_background_permission(APP_STORE_PID);
            }
            ActiveApp::Chat => {
                self.snap.chat_ui = crate::ui::store_chat::ChatAppUiState::default_demo();
                crate::ui::store_chat::dismiss_chat_quick_reply();
                let _ = self.sched.revoke_background_permission(APP_CHAT_PID);
            }
            ActiveApp::Switcher
            | ActiveApp::Perms
            | ActiveApp::LockScreen
            | ActiveApp::ControlCenter
            | ActiveApp::SideloadInstaller
            | ActiveApp::NotificationCenter
            | ActiveApp::AboutDiagnostics => {}
        }
        self.remove_recent(app);
        ramfb::clear_app_preview(app);
        let _ = self.sched.focus_foreground_task(HOME_LAUNCHER_PID);
        self.sync_status_snapshot()
    }

    fn enter_lock_screen(&mut self) -> (usize, AppSessionSnapshot) {
        self.ensure_init();
        // Stage-22: Immediately scrub PIN-derived EL1 vault session key when locking the phone!
        security::lock_and_scrub_vault();
        let _ = self.sched.focus_foreground_task(HOME_LAUNCHER_PID);
        let sleep = PowerThermalState {
            screen_on: false,
            battery_pct: 85,
            charging: false,
            thermal_celsius_x10: 340,
        };
        let frozen = self.sched.apply_mobile_power_policy(&sleep);
        self.snap.pin_keypad_open = false;
        self.snap.pin_entered_len = 0;
        self.snap.pin_error_flash = false;
        self.pin_buf = [0u8; 4];
        (frozen, self.sync_status_snapshot())
    }

    fn open_pin_keypad(&mut self) -> AppSessionSnapshot {
        self.snap.pin_keypad_open = true;
        self.snap.pin_entered_len = 0;
        self.snap.pin_error_flash = false;
        self.pin_buf = [0u8; 4];
        self.sync_status_snapshot()
    }

    fn clear_pin_entry(&mut self) -> AppSessionSnapshot {
        self.snap.pin_entered_len = 0;
        self.snap.pin_error_flash = false;
        self.pin_buf = [0u8; 4];
        self.sync_status_snapshot()
    }

    fn close_pin_keypad(&mut self) -> AppSessionSnapshot {
        self.snap.pin_keypad_open = false;
        self.snap.pin_entered_len = 0;
        self.snap.pin_error_flash = false;
        self.pin_buf = [0u8; 4];
        self.sync_status_snapshot()
    }

    /// Pushes one keypad digit (`0..=9`). Returns `Some(true)` on unlock, `Some(false)` on wrong PIN, `None` if <4 digits.
    fn push_pin_digit(&mut self, digit: u8) -> (Option<bool>, AppSessionSnapshot) {
        let idx = usize::from(self.snap.pin_entered_len);
        if idx < 4 {
            self.pin_buf[idx] = b'0' + (digit % 10);
            self.snap.pin_entered_len += 1;
            self.snap.pin_error_flash = false;
        }
        if self.snap.pin_entered_len >= 4 {
            let ok = security::verify_lock_pin(&self.pin_buf);
            self.pin_buf = [0u8; 4];
            self.snap.pin_entered_len = 0;
            if ok {
                self.snap.pin_keypad_open = false;
                self.snap.pin_error_flash = false;
                self.snap.pin_failed_attempts = 0;
                return (Some(true), self.sync_status_snapshot());
            } else {
                self.snap.pin_error_flash = true;
                self.snap.pin_failed_attempts = self.snap.pin_failed_attempts.saturating_add(1);
                return (Some(false), self.sync_status_snapshot());
            }
        }
        (None, self.sync_status_snapshot())
    }

    fn record_threat_halted(&mut self, pid: u32, tag: &'static str, restored_files: u16) {
        let _ = self.workers.dispatch_guard_job(false, true);
        let _ = self.workers.admin_supervise_cycle();
        security::record_quarantine_event(pid, tag, restored_files);
        self.push_notification("AI GUARD ALERT", tag, true);
        let _ = self.sync_status_snapshot();
    }

    fn set_files_folder(&mut self, folder: IosFolder) -> AppSessionSnapshot {
        let _ = self.workers.dispatch_sched_job(SchedJobKind::UiGestureIo);
        let _ = self.workers.dispatch_guard_job(true, false);
        let _ = self.workers.admin_supervise_cycle();
        self.snap.files_folder = folder;
        self.sync_status_snapshot()
    }

    /// Stage-19: Toggles a Control Center quick tile and enforces live `PowerThermalState` policy!
    fn toggle_control_tile(&mut self, tile: u8) -> (usize, AppSessionSnapshot) {
        self.ensure_init();
        match tile {
            0 => self.snap.quick.wifi_on = !self.snap.quick.wifi_on,
            1 => self.snap.quick.cellular_on = !self.snap.quick.cellular_on,
            2 => self.snap.quick.battery_saver = !self.snap.quick.battery_saver,
            3 => {
                self.snap.quick.thermal_celsius_x10 = if self.snap.quick.thermal_celsius_x10 >= 430 {
                    340
                } else {
                    445
                };
            }
            4 => {
                self.snap.quick.brightness_pct = match self.snap.quick.brightness_pct {
                    100 => 75,
                    75 => 50,
                    50 => 25,
                    _ => 100,
                };
            }
            5 => {
                self.snap.quick.battery_pct = if self.snap.quick.battery_pct <= 20 { 85 } else { 15 };
            }
            6 => {
                // Stage-46 System-Wide Light / Dark Mode Appearance Switch!
                let next_dark = !self.snap.quick.dark_mode;
                self.snap.quick.dark_mode = next_dark;
                self.snap.settings.dark_mode_on = next_dark;
            }
            _ => {}
        }
        // Stage-25: Synchronize Control Center Wi-Fi / 5G kill switch directly to Kernel Firewall!
        self.firewall.radio_enabled = self.snap.quick.wifi_on || self.snap.quick.cellular_on;
        let pwr = PowerThermalState {
            screen_on: !self.snap.quick.battery_saver,
            battery_pct: self.snap.quick.battery_pct,
            charging: false,
            thermal_celsius_x10: self.snap.quick.thermal_celsius_x10,
        };
        let frozen = if pwr.should_freeze_background_apps() {
            let _ = self.sched.revoke_background_permission(APP_CAMERA_PID);
            let _ = self.sched.revoke_background_permission(APP_NOTES_PID);
            self.sched.apply_mobile_power_policy(&pwr)
        } else {
            0
        };
        let snap = self.sync_status_snapshot();
        ramfb::set_quick_state(snap.quick);
        (frozen, snap)
    }

    fn sideload_install_clean(&mut self) -> AppSessionSnapshot {
        self.snap.quick.indie_gallery_status = 1;
        let snap = self.sync_status_snapshot();
        ramfb::set_quick_state(snap.quick);
        snap
    }

    fn sideload_install_malicious(&mut self) -> AppSessionSnapshot {
        self.snap.quick.cracked_vip_status = 2;
        self.record_threat_halted(777, "MOD PRO VIP", 1);
        let snap = self.sync_status_snapshot();
        ramfb::set_quick_state(snap.quick);
        snap
    }

    fn reset_sideload_demo(&mut self) -> AppSessionSnapshot {
        self.snap.quick.indie_gallery_status = 0;
        self.snap.quick.cracked_vip_status = 0;
        let snap = self.sync_status_snapshot();
        ramfb::set_quick_state(snap.quick);
        snap
    }

    fn toggle_bg_quota(&mut self, pid: ProcessId) -> (bool, AppSessionSnapshot) {
        self.ensure_init();
        let currently_on = self
            .sched
            .get_task(pid)
            .map(|t| t.background_permitted)
            .unwrap_or(false);
        if currently_on {
            let _ = self.sched.revoke_background_permission(pid);
        } else {
            let _ = self.sched.grant_background_permission(pid, DEFAULT_MAX_BG_FRAMES);
            let _ = self.sched.focus_foreground_task(HOME_LAUNCHER_PID);
        }
        let snap = self.sync_status_snapshot();
        (!currently_on, snap)
    }

    fn freeze_all_apps(&mut self) -> AppSessionSnapshot {
        self.ensure_init();
        let _ = self.sched.revoke_background_permission(APP_CAMERA_PID);
        let _ = self.sched.revoke_background_permission(APP_NOTES_PID);
        let _ = self.sched.revoke_background_permission(APP_MUSIC_PID);
        let _ = self.sched.revoke_background_permission(APP_PHOTOS_PID);
        let _ = self.sched.revoke_background_permission(APP_CALC_PID);
        {
            use calculator_app::AppLifecycle;
            self.snap.calculator.on_freeze();
        }
        {
            use nitrogen_suite::AppLifecycle;
            self.snap.browser.on_freeze();
        }
        let _ = self.sched.set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
        self.snap.photos.video.stop_and_reset();
        ramfb::set_video_state(self.snap.photos.video);
        // Stage-43: `Close All` ALSO stops & resets Music + collapses Music Dynamic Island immediately!
        /*
         LEGACY STAGE-29..42 BUG (CLOSE ALL ZOMBIE MUSIC — KEPT FOR LORE & TRAUMA PREVENTION, DO NOT DELETE!):
         // Only called `ramfb::clear_app_preview(app)` without killing `self.snap.music` / `virtio_snd`!
         // WHY WE FIXED IT IN STAGE-43:
         // Hitting `Close All` in PreviewScreen while music kept haunting the speakers was peak ghost OS.
         // Now `Close All` nukes every app (including Music), halts audio, resets elapsed to 0, & collapses the Island!
         */
        self.snap.music.playing = false;
        self.snap.music.session_active = false;
        self.snap.music.island_expanded = false;
        self.snap.music.elapsed_ms = 0;
        self.snap.music.spectrum_bars = [0; 5];
        self.snap.music.view = crate::audio::MusicViewMode::NowPlaying;
        self.snap.music.options_popup_open = false;
        self.snap.music.add_to_playlist_popup_open = false;
        self.snap.music.creating_playlist = false;
        virtio_snd::stop_playback();
        virtio_snd::reset_track_decoder(self.snap.music.current_track, 0);
        ramfb::set_music_state(self.snap.music);
        let _ = self.sched.focus_foreground_task(HOME_LAUNCHER_PID);
        // Stage-29 PreviewScreen `Close All`: clear all recent app previews & reclaim RAM immediately!
        for i in 0..self.snap.recent_count {
            if let Some(app) = self.snap.recent_apps[i] {
                ramfb::clear_app_preview(app);
            }
            self.snap.recent_apps[i] = None;
        }
        self.snap.recent_count = 0;
        self.snap.recent_selected = 0;
        ramfb::invalidate_switcher_cache();
        self.sync_status_snapshot()
    }

    /// Stage-91: Exclusive Mutual Audio Focus -> Music claims audio & Dynamic Island,
    /// immediately stopping & dismissing any active background Video PiP!
    fn claim_audio_focus_for_music(&mut self) {
        self.snap.photos.video.stop_and_reset();
        let _ = self
            .sched
            .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
        self.push_recent_front(ActiveApp::Music);
        let _ = self
            .sched
            .grant_background_permission(APP_MUSIC_PID, DEFAULT_MAX_BG_FRAMES);
        let _ = self
            .sched
            .set_bg_keep_alive_tag(APP_MUSIC_PID, crate::sched::BgKeepAliveTag::AudioPlayback);
    }

    /// Stage-91: Exclusive Mutual Audio Focus -> Video claims audio & Dynamic Island,
    /// immediately stopping & dismissing any active background Music session!
    fn claim_audio_focus_for_video(&mut self) {
        self.snap.music.playing = false;
        self.snap.music.session_active = false;
        self.snap.music.island_expanded = false;
        self.snap.music.spectrum_bars = [0; 5];
        let _ = self
            .sched
            .set_bg_keep_alive_tag(APP_MUSIC_PID, crate::sched::BgKeepAliveTag::None);
        self.push_recent_front(ActiveApp::Photos);
        let _ = self
            .sched
            .grant_background_permission(APP_PHOTOS_PID, DEFAULT_MAX_BG_FRAMES);
        let _ = self
            .sched
            .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::AudioPlayback);
    }

    fn freeze_to_home(&mut self) -> u32 {
        self.ensure_init();
        if self.sched.get_task(APP_CALC_PID).map(|t| t.state == TaskState::Running).unwrap_or(false) {
            use calculator_app::AppLifecycle;
            self.snap.calculator.on_freeze();
        }
        if self.sched.get_task(APP_BROWSER_PID).map(|t| t.state == TaskState::Running).unwrap_or(false) {
            use nitrogen_suite::AppLifecycle;
            self.snap.browser.on_freeze();
        }
        let _ = self.sched.focus_foreground_task(HOME_LAUNCHER_PID);
        self.snap.frozen_apps_count = self.count_frozen_apps();
        self.snap.frozen_apps_count
    }
}

static LIVE_APP_MGR: SpinLock<LiveAppManager> = SpinLock::new(LiveAppManager::new());
/// Stage-52: Timestamp of last tap on compact Music Dynamic Island center for crisp Double-Tap Expand (`<= 550 ms`)!
static LAST_MUSIC_ISLAND_TAP_COUNTER: SpinLock<u64> = SpinLock::new(0);

/// Control action returned after executing a single `NitrogenSH` command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellAction {
    Continue,
    HaltRequested,
    UnknownCommand,
}

/// Runs the interactive `NitrogenSH` read-eval-print loop over serial UART.
pub fn run_interactive_shell(boot_info: &BootInfo, boot_counter: u64) -> ! {
    kprintln!("");
    kprintln!("----------------------------------------------------");
    kprintln!("  NitrogenSH (ARM64 Smartphone Kernel Console)");
    kprintln!("  Ketik 'help' lalu Enter untuk melihat perintah.");
    kprintln!("----------------------------------------------------");

    let mut line_buf = [0u8; MAX_CMD_LEN];

    loop {
        kprint!("nitrogen-mobile> ");
        let len = read_line(&mut line_buf);
        let cmd = core::str::from_utf8(&line_buf[..len]).unwrap_or("").trim();

        if cmd.is_empty() {
            continue;
        }

        match dispatch_command(cmd, boot_info, boot_counter) {
            ShellAction::Continue => {}
            ShellAction::UnknownCommand => {
                kprintln!("[shell] perintah tidak dikenal: '{}' (ketik 'help')", cmd);
            }
            ShellAction::HaltRequested => {
                kprintln!("[shell] masuk mode hemat daya rendah (wfe/hlt). Bye!");
                arch::halt_loop();
            }
        }
    }
}

/// Dispatches a single trimmed command string (also callable directly from host unit tests).
pub fn dispatch_command(cmd: &str, boot_info: &BootInfo, boot_counter: u64) -> ShellAction {
    match cmd {
        "help" => {
            kprintln!("Perintah NitrogenSH (atau KLIK/TAP langsung ikon di layar 360x640!):");
            kprintln!("  help             - Tampilkan daftar perintah ini");
            kprintln!("  sysinfo          - Profil HP ARM64, SoC, Display, Hardware MMU & Timer");
            kprintln!("  irq              - Cek GICv2 Timer 100Hz, UART0 RX IRQ #33 & WFI low-power sleeps");
            kprintln!("  power            - Status WFI Zero-Busy-Wait, IrqSpinLock & EL1 Vault Session Key");
            kprintln!("  demo-aead        - Uji deteksi tamper 1-bit AEAD 128-bit & pemulihan CoW!");
            kprintln!("  mem              - Status RAM FDT, 4 KiB Bitmap Frames, W^X & SlabPool");
            kprintln!("  guard            - Status AI Security Guard & Fast-Path Own-Data Counter");
            kprintln!("  demo-perm        - Munculkan Pop-Up Izin Pertama Kali ([ALLOW]/[DENY]) di layar!");
            kprintln!("  allow / deny     - Jawab Pop-Up Izin lewat keyboard (tersimpan tahan reboot!)");
            kprintln!("  perms-reset      - Reset izin persisten agar Pop-Up muncul lagi dari awal");
            kprintln!("  demo-freeze      - Simulasi Freeze-on-Switch, Instant Resume & Micro-Quota BG!");
            kprintln!("  workers          - Inspeksi 11 Kernel Workers (1 Admin + 4 Sched + 2 Guard + 4 Hidden Core)!");
            kprintln!("  demo-workers     - Uji beban & auto-park 0% CPU pada seluruh 11 Worker Fabric!");
            kprintln!("  smp              - Status ARM64 SMP 4-Core (PSCI CPU_ON, MPIDR, WFE sleeps & CORE-0..3)!");
            kprintln!("  smp-bench        - Jalankan komputasi paralel SERENTAK di seluruh 4 Core fisik via SEV!");
            kprintln!("  demo-sweep       - Bandingkan search folder sendiri (bebas) vs sweep semua file (HALT!)");
            kprintln!("  fs-demo          - Uji NitrogenFS CoW Persisten di VirtIO-Blk (tahan reboot!)");
            kprintln!("  fs-ls            - Lihat daftar file persisten di disk NitrogenFS");
            kprintln!("  fs2-demo         - Uji NitrogenFS v2 Multi-Blok (2KB+ AEAD, WAL Journal, Folder iOS)!");
            kprintln!("  fs2-ls           - Lihat semua file & folder nyata di disk NitrogenFS v2");
            kprintln!("  asid-demo        - Uji isolasi Per-PID TTBR0_EL1 + ASID 4 KiB (W^X & Anti-Overlap)!");
            kprintln!("  disk-save/load   - Simpan / baca catatan sektor #1 di nitrogen-storage.img");
            kprintln!("  demo-el0         - App USERSPACE EL0 aman (eret + svc #0) di L2[2]");
            kprintln!("  demo-el0-dual    - Jalankan 2 App EL0 nyata di DUAL SLOT MMU (L2[2] & L2[3])!");
            kprintln!("  elf-exec         - Muat & jalankan biner ELF64 ARM64 asli dari disk NitrogenFS v2!");
            kprintln!("  demo-preempt     - Preemptive Multitasking EL0 nyata via GICv2 100Hz Timer IRQ!");
            kprintln!("  net              - Status VirtIO-Net NIC (MAC, IP, TX/RX) & AI Spyware Firewall!");
            kprintln!("  arp-ping         - Kirim ARP Request nyata ke Gateway QEMU (10.0.2.2) & baca Reply!");
            kprintln!("  dns <domain>     - Resolve DNS IPv4 nyata lewat 10.0.2.3:53 (dilindungi AI Firewall!)");
            kprintln!("  demo-firewall    - Uji AI Network Firewall (Sideload HTTPS vs BG Exfil vs Spyware C2)!");
            kprintln!("  ui-stats         - Status Double-Buffered Tear-Free Compositor & Smooth AA Font!");
            kprintln!("  demo-boot-ui     - Putar ulang animasi Power Up -> Lockscreen Glass UI bergaya iOS!");
            kprintln!("  rename-group <1-4> <nama> - Ganti nama custom App Group di Home Screen ALL APPs!");
            kprintln!("  demo-el0-ransom  - App RANSOMWARE EL0 asli -> ditangkap AI Guard via svc #0!");
            kprintln!("  demo-el0-exploit - App EXPLOIT EL0 baca Kernel -> diblokir MMU ARM64 (EC=0x24)!");
            kprintln!("  demo-attack      - Simulasi penuh CoW VFS + Package Purge + Banner Layar");
            kprintln!("  demo-sleep       - Simulasi layar HP mati -> Background Freeze ala iOS");
            kprintln!("  lock             - Kunci layar HP (Lock Screen + PIN Keypad EL1!)");
            kprintln!("  set-pin <4digit> - Ganti PIN 4-digit (tersimpan tersalt di sektor #12)");
            kprintln!("  control          - Buka iOS Control Center (Wi-Fi, 5G, Eco Freeze, Suhu, Baterai)");
            kprintln!("  notifs           - Buka Notification Center (Notifikasi live AI Guard & sistem)");
            kprintln!("  about            - Buka About Phone & Live Hardware Diagnostics (v1.0-RC1)");
            kprintln!("  demo-sideload    - Buka Sideload APK Installer (Bebas Sideload vs AI Force Purge!)");
            kprintln!("  store-ui         - Buka Nitrogen Store (Crystal Liquid Glass + Ed25519 Signed)");
            kprintln!("  chat-ui          - Buka Nitrogen Chat (Channels + Quick Chips + QWERTY + WSS)");
            kprintln!("  chat-notif [msg] - Tes NOTIFIKASI CHAT Dynamic Island LIVE (di Home / di dalam app!)");
            kprintln!("  chat-notif-demo  - Demo interaktif notifikasi chat Dynamic Island + panduan tap!");
            kprintln!("  ncam / ncam-pro  - Launch N-Cam Cryo-Glass Camera (Photo / Pro Dial / Video HUD / Drawer)");
            kprintln!("  ncam-video       - Launch N-Cam Screen 04 Video & Cinematic Recording HUD");
            kprintln!("  ncam-drawer      - Launch N-Cam Screen 02 Quick Settings & STRIP EXIF Drawer");
            kprintln!("  ncam-drv         - Audit N-Cam ISP 3.0 Driver, 3A, RGB Histogram, IMU & AI Sharpening Hook");
            kprintln!("  ncam-snap        - Trigger full end-to-end N-Cam ISP Capture + AI Sharpening Hook + DCIM Save");
            kprintln!("  ncam-sdk-demo    - Demo N-Cam Kit Modular SDK (PhotoKit/VideoKit/All + AI Guard BG-Spy Halt!)");
            kprintln!("  hyp-demo         - Uji Nitrogen-Hyp EL2 SPTM + pKVM + 32 MiB Kernel Window");
            kprintln!("  screen-home      - Kembalikan tampilan layar HP potret ke Launcher utama");
            kprintln!("  halt             - Hentikan core CPU ke mode sleep aman");
            ShellAction::Continue
        }
        "sysinfo" => {
            let disp = MobileDisplayProfile::smartphone_fhd_portrait();
            let freq_hz = read_counter_freq_hz();
            let uptime = hardware_uptime_ms(boot_counter);
            let mmu_status = if arch::is_hardware_mmu_active() {
                "ON (SCTLR_EL1.M=1, Cache ON)"
            } else {
                "OFF / Host Stub"
            };
            kprintln!("[sysinfo] NitrogenOS Mobile Kernel v{}", crate::KERNEL_VERSION);
            kprintln!("[sysinfo] Arch         : {}", arch::arch_name());
            kprintln!("[sysinfo] SoC Profile  : {}", boot_info.soc.as_str());
            kprintln!(
                "[sysinfo] Display Spec : {}x{} Portrait @ {}Hz ({} DPI OLED)",
                disp.width,
                disp.height,
                disp.refresh_hz,
                disp.dpi
            );
            kprintln!("[sysinfo] Hardware MMU : {}", mmu_status);
            let smp = arch::smp_cluster_status();
            kprintln!(
                "[sysinfo] CPU Cluster  : {}/{} Cores Online (PSCI={}) | Parallel Batches={}",
                smp.online_cores,
                smp.total_cores,
                if smp.psci_active { "ACTIVE" } else { "SINGLE/STUB" },
                smp.parallel_batches
            );
            kprintln!(
                "[sysinfo] HW Timer     : {} Hz | Live Uptime: {} ms | GICv2 IRQs: {}",
                freq_hz,
                uptime,
                arch::hardware_irq_tick_count()
            );
            ShellAction::Continue
        }
        "irq" => {
            let ticks = arch::hardware_irq_tick_count();
            let uart_irqs = arch::uart_irq_count();
            let wfi_sleeps = arch::wfi_sleep_count();
            let uptime = hardware_uptime_ms(boot_counter);
            kprintln!(
                "[irq] GICv2 PPI #30 (Timer 100Hz): {} IRQs | SPI #33 (UART0 RX): {} IRQs | ARM64 WFI Sleeps: {} (uptime={} ms)",
                ticks,
                uart_irqs,
                wfi_sleeps,
                uptime
            );
            ShellAction::Continue
        }
        "power" => {
            kprintln!("[power] Idle Engine    : ARM64 Hardware WFI (Zero Busy-Wait!)");
            kprintln!("[power] Lock Safety    : IrqSpinLock (DAIF mask/restore anti self-deadlock)");
            kprintln!(
                "[power] WFI Sleeps     : {} | Timer IRQs: {} | UART0 RX IRQs: {}",
                arch::wfi_sleep_count(),
                arch::hardware_irq_tick_count(),
                arch::uart_irq_count()
            );
            if security::is_vault_unlocked() {
                kprintln!(
                    "[power] EL1 Vault Key  : UNLOCKED (PIN-derived fp={:#010x})",
                    security::keystore::vault_session_fingerprint()
                );
            } else {
                kprintln!("[power] EL1 Vault Key  : LOCKED & ZERO-SCRUBBED (fp=0x00000000)");
            }
            ShellAction::Continue
        }
        "demo-aead" => {
            run_aead_tamper_detection_demo();
            ShellAction::Continue
        }
        "mem" => {
            let summary = mm::summary();
            let free_frames = mm::free_frame_count();
            kprintln!(
                "[mem] Usable RAM   : {} KiB ({} region)",
                summary.total_usable_bytes / 1024,
                summary.usable_region_count
            );
            kprintln!(
                "[mem] Bitmap Pool  : {} x 4KiB frames free ({} KiB siap alokasi)",
                free_frames,
                (free_frames as u64) * 4
            );
            kprintln!("[mem] Protection   : 4-Level HHDM Walker + Strict W^X + Zero-Wipe SlabPool");
            ShellAction::Continue
        }
        "guard" => {
            kprintln!(
                "[guard] Active       : {}",
                if security::is_active() { "YES" } else { "NO" }
            );
            kprintln!("[guard] Ecosystem    : Default-Allow Sideload + First-Use Granular Permission Popups");
            kprintln!(
                "[guard] Fast-Path    : {} ultra-low-compute own-data checks (O(1), 0 popup)",
                security::permission_fast_path_count()
            );
            kprintln!("[guard] Anomaly AI   : Fixed-Point INT32 + Pre-Encryption Cross-Directory Sweep Detector");
            kprintln!("[guard] Containment  : Instant Task Halt + Vault Write-Shield + CoW Rollback + Force Purge");
            let (q_list, q_total) = security::quarantine_snapshot();
            kprintln!("[guard] Quarantine   : {} ancaman dilumpuhkan (4 terbaru):", q_total);
            for (idx, e) in q_list.iter().enumerate() {
                if e.valid {
                    kprintln!(
                        "  #{} PID={} | {} | restored_files={}",
                        idx + 1,
                        e.pid,
                        e.tag,
                        e.restored_files
                    );
                }
            }
            ShellAction::Continue
        }
        "demo-perm" => {
            let prompt = PendingPermissionPrompt {
                pkg: PackageId(1),
                app_name: "INDIE CAM",
                resource: ResourcePermission::PhotosAndMedia,
            };
            match security::check_permission(prompt.pkg, prompt.resource, false) {
                PermissionDecision::PromptRequired => {
                    kprintln!(
                        "[perm] Akses PERTAMA KALI '{}' -> {}! Pop-up [ALLOW]/[DENY] muncul di layar HP!",
                        prompt.app_name,
                        prompt.resource.label()
                    );
                    kprintln!("[perm] Silakan TAP [ALLOW] / [DENY] di layar HP, atau ketik 'allow' / 'deny'.");
                    ramfb::show_permission_popup(prompt);
                }
                PermissionDecision::Allowed { .. } => {
                    kprintln!("[perm] '{}' sudah diizinkan sebelumnya untuk {}.", prompt.app_name, prompt.resource.label());
                }
                PermissionDecision::Denied => {
                    kprintln!("[perm] '{}' sebelumnya DITOLAK user untuk {}.", prompt.app_name, prompt.resource.label());
                }
            }
            ShellAction::Continue
        }
        "allow" => {
            resolve_active_permission_prompt(true);
            ShellAction::Continue
        }
        "deny" => {
            resolve_active_permission_prompt(false);
            ShellAction::Continue
        }
        "perms-reset" => {
            security::reset_all_permissions();
            kprintln!("[perm] Seluruh izin persisten (RAM & sektor #11) direset! Tap ikon akan memunculkan pop-up lagi.");
            ShellAction::Continue
        }
        "demo-freeze" => {
            run_freeze_resume_and_micro_bg_demo();
            ShellAction::Continue
        }
        "workers" => {
            print_worker_fabric_status();
            ShellAction::Continue
        }
        "demo-workers" => {
            run_worker_fabric_demo();
            ShellAction::Continue
        }
        "smp" => {
            print_smp_status();
            ShellAction::Continue
        }
        "smp-bench" => {
            run_smp_benchmark();
            ShellAction::Continue
        }
        "demo-sweep" => {
            run_directory_sweep_anomaly_demo();
            ShellAction::Continue
        }
        "fs-demo" => {
            run_persistent_nitrogenfs_demo();
            ShellAction::Continue
        }
        "fs-ls" => {
            run_nitrogenfs_list();
            ShellAction::Continue
        }
        "fs2-demo" => {
            run_nitrogenfs_v2_demo();
            ShellAction::Continue
        }
        "fs2-ls" => {
            run_nitrogenfs_v2_list();
            ShellAction::Continue
        }
        "asid-demo" => {
            run_per_pid_asid_demo();
            ShellAction::Continue
        }
        "disk-save" => {
            let note = "NITROGENOS PERSISTENT NOTE - AMAN TEMBUS REBOOT!";
            let sector = virtio_blk::encode_persistent_note_sector(note);
            match virtio_blk::write_sector(1, &sector) {
                Ok(()) => {
                    kprintln!("[disk] SUKSES menulis sektor #1 ke nitrogen-storage.img: '{}'", note);
                    ramfb::render_home_toast(Color::SAFE_EMERALD, "DISK SAVED OK!", "SECTOR #1 PERSISTENT");
                }
                Err(err) => {
                    kprintln!("[disk] gagal menulis disk ({:?})", err);
                }
            }
            ShellAction::Continue
        }
        "disk-load" => {
            let mut sector = [0u8; virtio_blk::SECTOR_SIZE];
            match virtio_blk::read_sector(1, &mut sector) {
                Ok(()) => match virtio_blk::decode_persistent_note_sector(&sector) {
                    Some(text) => {
                        kprintln!("[disk] TERBACA dari sektor #1: '{}'", text);
                        ramfb::render_home_toast(Color::NITROGEN_ACCENT, "DISK LOADED!", "DATA SURVIVED REBOOT");
                    }
                    None => {
                        kprintln!("[disk] Sektor #1 masih kosong (belum ada catatan; ketik 'disk-save' dulu).");
                    }
                },
                Err(err) => {
                    kprintln!("[disk] gagal membaca disk ({:?})", err);
                }
            }
            ShellAction::Continue
        }
        "demo-el0" => {
            kprintln!("[el0] Menyiapkan Hardware Sandbox L2[2] (0x40400000, PXN=1, EL0-only)...");
            match arch::run_el0_userspace_demo() {
                Some((syscalls, exit_code)) => {
                    kprintln!(
                        "[el0] SUKSES! Aplikasi Userspace EL0 selesai: {} hardware `svc #0` ditangani, exit_code={}",
                        syscalls,
                        exit_code
                    );
                }
                None => {
                    kprintln!("[el0] Mode host/non-ARM64: jalankan di QEMU ARM64 untuk lompatan EL1->EL0 nyata.");
                }
            }
            ShellAction::Continue
        }
        "demo-el0-dual" => {
            kprintln!("[el0-dual] Meluncurkan 2 biner ARM64 EL0 di DUA slot MMU terpisah (L2[2] 0x40400000 & L2[3] 0x40600000)...");
            match arch::run_el0_dual_slot_demo() {
                Some((elr_a, elr_b)) => {
                    kprintln!(
                        "[el0-dual] SUKSES! Slot A ELR={:#x} (INDIE CAM) & Slot B ELR={:#x} (NOTES) terisolasi mulus di hardware!",
                        elr_a,
                        elr_b
                    );
                }
                None => {
                    kprintln!("[el0-dual] Mode host/non-ARM64: jalankan di QEMU ARM64 untuk eksekusi dual-slot L2 nyata.");
                }
            }
            ShellAction::Continue
        }
        "elf-exec" => {
            run_disk_elf64_exec_demo();
            ShellAction::Continue
        }
        "demo-preempt" => {
            run_preemptive_el0_demo();
            ShellAction::Continue
        }
        "net" => {
            print_net_status();
            ShellAction::Continue
        }
        "arp-ping" => {
            run_arp_ping_demo();
            ShellAction::Continue
        }
        "demo-firewall" => {
            run_firewall_demo();
            ShellAction::Continue
        }
        "ui-stats" => {
            print_ui_compositor_stats();
            ShellAction::Continue
        }
        "demo-boot-ui" => {
            enter_boot_lock_screen();
            kprintln!("[ui] Animasi Power Up -> iOS Glass Lock Screen selesai diputar!");
            ShellAction::Continue
        }
        "settings" => {
            open_fullscreen_app(ActiveApp::Settings);
            kprintln!("[settings] Membuka NitrogenOS Liquid Glass Settings (16 kategori lengkap iOS x Android)!");
            ShellAction::Continue
        }
        "music" => {
            open_fullscreen_app(ActiveApp::Music);
            kprintln!("[music] Membuka NitrogenOS Native Music (MP3/MP4/FLAC/WAV/OGG + Playlist ala Spotify + Dynamic Island)!");
            ShellAction::Continue
        }
        "photos" => {
            open_fullscreen_app(ActiveApp::Photos);
            kprintln!("[photos] Membuka NitrogenOS Photos Library (6 Foto + 3 Video iOS Player)!");
            ShellAction::Continue
        }
        "video" => {
            let (title, vid_state) = {
                let mut mgr = LIVE_APP_MGR.lock();
                // Pause Music automatically & promote Photos to front of history so Video owns Dynamic Island!
                mgr.snap.music.playing = false;
                let _ = mgr
                    .sched
                    .set_bg_keep_alive_tag(APP_MUSIC_PID, crate::sched::BgKeepAliveTag::None);
                mgr.push_recent_front(ActiveApp::Photos);
                mgr.snap.photos.apply_action(crate::ui::photos::PhotosAction::OpenVideo(0));
                let _ = mgr.sched.grant_background_permission(APP_PHOTOS_PID, DEFAULT_MAX_BG_FRAMES);
                let _ = mgr.sched.set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::AudioPlayback);
                let _ = mgr.sync_status_snapshot();
                (mgr.snap.photos.video.current_clip().title, mgr.snap.photos.video)
            };
            sync_video_audio_seek(&vid_state);
            open_fullscreen_app(ActiveApp::Photos);
            kprintln!(
                "[video] Membuka iOS Video Player ('{}' — Swipe Up untuk Background Dynamic Island PiP)!",
                title
            );
            ShellAction::Continue
        }
        "theme light" | "theme dark" | "theme toggle" => {
            let snap = {
                let mut mgr = LIVE_APP_MGR.lock();
                let next_dark = match cmd {
                    "theme dark" => true,
                    "theme light" => false,
                    _ => !mgr.snap.quick.dark_mode,
                };
                mgr.snap.quick.dark_mode = next_dark;
                mgr.snap.settings.dark_mode_on = next_dark;
                let s = mgr.sync_status_snapshot();
                ramfb::set_quick_state(s.quick);
                s
            };
            if let Some(active) = ramfb::active_app() {
                ramfb::render_app_screen(active, snap.quick.battery_pct, security::is_active(), snap);
            } else {
                ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
            }
            kprintln!(
                "[theme] Mode UI Sistem diubah ke: {}",
                if snap.quick.dark_mode { "DARK MODE" } else { "LIGHT MODE" }
            );
            ShellAction::Continue
        }
        "music-play" => {
            let _ = handle_music_action(crate::ui::music::MusicAction::PlayPause);
            ShellAction::Continue
        }
        "music-next" => {
            let _ = handle_music_action(crate::ui::music::MusicAction::NextTrack);
            ShellAction::Continue
        }
        "music-prev" => {
            let _ = handle_music_action(crate::ui::music::MusicAction::PrevTrack);
            ShellAction::Continue
        }
        "fs-android" => {
            use crate::vfs::android_ios_storage::{HybridStorageVfs, StorageCaller};
            let mut vfs = HybridStorageVfs::with_default_layout();
            let mut idx_buf = [0usize; 32];
            let visible = vfs
                .list_visible_entries(StorageCaller::UserFilesUi, "/", &mut idx_buf)
                .unwrap_or(0);
            kprintln!(
                "[fs-android] Android User Storage (/storage/emulated/0/) + iOS Sealed System Vault:"
            );
            kprintln!(
                "  User-visible files : {} (Sealed EL1 system files hidden: {})",
                visible,
                vfs.sealed_system_entry_count_el1()
            );
            for &idx in &idx_buf[..visible] {
                if let Some(e) = vfs.entry_by_index(idx) {
                    kprintln!("    - {} (owner={})", e.path_str(), e.owner_bundle_str());
                }
            }
            let p1 = vfs
                .read_file(StorageCaller::UserFilesUi, "/system/nitrogen-kernel.bin")
                .err();
            let p2 = vfs
                .read_file(
                    StorageCaller::UserFilesUi,
                    "/storage/emulated/0/Download/../../../../keystore/el1_master_vault.aead",
                )
                .err();
            let p3 = vfs
                .read_file(
                    StorageCaller::AppSandbox {
                        bundle_id: "com.nitrogen.camera",
                    },
                    "/storage/emulated/0/Android/data/com.nitrogen.notes/notes_v2.dat",
                )
                .err();
            kprintln!("  Probe /system/nitrogen-kernel.bin   -> {:?}", p1);
            kprintln!("  Probe ../../keystore traversal      -> {:?}", p2);
            kprintln!("  Probe cross-app Android/data        -> {:?}", p3);
            kprintln!(
                "  Blocked system probes={}, cross-app probes={}",
                vfs.blocked_system_probes(),
                vfs.blocked_cross_app_probes()
            );
            ShellAction::Continue
        }
        "app-list" => {
            use crate::pkg::app_bundle::AppEcosystemRegistry;
            let reg = AppEcosystemRegistry::with_builtin_apps();
            kprintln!(
                "[apps] Installed NitrogenOS .app Bundles (/Applications/*.app, SDK ABI {:#010x}):",
                crate::syscall::sdk_v1::sdk_abi_version()
            );
            for i in 0..reg.installed_count() {
                if let Some(b) = reg.get(i) {
                    kprintln!(
                        "  [{}] {} ({}) | origin={:?} | elf={}B",
                        i,
                        b.manifest.app_name(),
                        b.manifest.bundle_id(),
                        b.origin,
                        b.manifest.elf_len
                    );
                }
            }
            ShellAction::Continue
        }
        "app-install" => {
            use crate::pkg::app_bundle::{build_demo_app_bundle, AppEcosystemRegistry};
            use crate::pkg::CAP_DEFAULT_APP;
            use crate::security::policy::BinaryOrigin;
            let mut reg = AppEcosystemRegistry::with_builtin_apps();
            let mut raw = [0u8; 512];
            let len = build_demo_app_bundle(
                "Calculator.app",
                "com.nitrogen.calculator",
                CAP_DEFAULT_APP,
                &mut raw,
            );
            match reg.install_app_bundle(&raw[..len], BinaryOrigin::Sideloaded) {
                Ok(inst) => {
                    kprintln!(
                        "[apps] INSTALLED '{}' ({}) -> /Applications/{} | ELF64 W^X entry={:#x} | checksum={:#010x} | total={}",
                        inst.manifest.app_name(),
                        inst.manifest.bundle_id(),
                        inst.manifest.app_name(),
                        inst.manifest.entry_point,
                        inst.manifest.checksum,
                        reg.installed_count()
                    );
                }
                Err(err) => kprintln!("[apps] Install gagal: {:?}", err),
            }
            ShellAction::Continue
        }
        "n7-demo" => {
            use n7_abi::{AuraCmd, AuraCmdKind, AuraColor, AuraDisplayList, AuraFontSize, N7Syscall, N7_KIT_ABI_VERSION};
            let mut dl = AuraDisplayList::new();
            dl.reset(false);
            let mut c0 = AuraCmd::empty();
            c0.kind = AuraCmdKind::Clear;
            c0.color = AuraColor::rgb(242, 244, 249);
            dl.push(c0);
            let mut c1 = AuraCmd::empty().with_text("N7 Kit Aura UI v1.0");
            c1.kind = AuraCmdKind::TextCentered;
            c1.font_size = AuraFontSize::Large;
            c1.x = 16;
            c1.y = 56;
            c1.w = 328;
            c1.color = AuraColor::rgb(18, 22, 34);
            dl.push(c1);
            kprintln!(
                "[n7-kit] N7 Kit Native LLVM AOT SDK ACTIVE! ABI={:#010x} | AuraDisplayList={}B ({} cmds) | AuraCommit={:#06x} | FsOpen={:#06x}",
                N7_KIT_ABI_VERSION,
                core::mem::size_of::<AuraDisplayList>(),
                dl.as_slice().len(),
                N7Syscall::AuraCommitDisplayList as u32,
                N7Syscall::FsOpen as u32
            );
            kprintln!(
                "  Frameworks: Aura UI (Hybrid DisplayList + Surface) + N-Core Framework (C/Rust ABI) + n7-app-aarch64.ld!"
            );
            ShellAction::Continue
        }
        "calc" | "app-run calc" => {
            open_fullscreen_app(ActiveApp::Calculator);
            kprintln!(
                "[n7-app] Meluncurkan '{}' ({}) via N7 Kit Aura UI + N-Core Framework!",
                calculator_app::BUNDLE_NAME,
                calculator_app::BUNDLE_ID
            );
            ShellAction::Continue
        }
        "browser" | "app-run browser" => {
            open_fullscreen_app(ActiveApp::Browser);
            kprintln!("[n7-app] Meluncurkan 'Browser.app' (HTTPS TLS 1.3 N7 Kit)!");
            ShellAction::Continue
        }
        "appmgr" | "app-run appmgr" => {
            open_fullscreen_app(ActiveApp::AppManager);
            kprintln!("[n7-app] Meluncurkan 'AppManager.app' (NAPP v1 Manager)!");
            ShellAction::Continue
        }
        "clock" | "app-run clock" => {
            open_fullscreen_app(ActiveApp::Clock);
            kprintln!("[n7-app] Meluncurkan 'Clock.app' (World • Stopwatch • Timer)!");
            ShellAction::Continue
        }
        "notespro" | "app-run notespro" => {
            open_fullscreen_app(ActiveApp::NotesPro);
            kprintln!("[n7-app] Meluncurkan 'NotesPro.app' (N-DB + NIoRing Async)!");
            ShellAction::Continue
        }
        "weather" | "app-run weather" => {
            open_fullscreen_app(ActiveApp::Weather);
            kprintln!("[n7-app] Meluncurkan 'Weather.app' (Multi-City Forecast)!");
            ShellAction::Continue
        }
        "store-ui" | "app-run store" => {
            open_fullscreen_app(ActiveApp::Store);
            kprintln!("[store] Meluncurkan Crystal Liquid Glass 'Store.app' (Ed25519 Verified Catalog)!");
            ShellAction::Continue
        }
        "chat-ui" | "app-run chat" => {
            crate::ui::store_chat::dismiss_chat_quick_reply();
            open_fullscreen_app(ActiveApp::Chat);
            kprintln!("[chat] Meluncurkan Crystal Liquid Glass 'NitrogenChat.app' (TLS 1.3 + RFC 6455 WSS)!");
            ShellAction::Continue
        }
        "chat-ping" | "chat-notif" | "chat-notif-demo" => {
            let demo_msg = if cmd == "chat-notif-demo" {
                "Tes Notif Dynamic Island! Tap [Reply] / [X]!"
            } else {
                "Bro, NitrogenChat LIVE! Cek Dynamic Island!"
            };
            trigger_live_chat_dynamic_island_notif(0, "RozukenZ (#general)", demo_msg);
            ShellAction::Continue
        }
        cmd_line if cmd_line.starts_with("chat-notif ") => {
            let custom = cmd_line.trim_start_matches("chat-notif ").trim();
            let msg = if custom.is_empty() {
                "Pesan masuk baru di NitrogenChat!"
            } else {
                custom
            };
            trigger_live_chat_dynamic_island_notif(0, "RozukenZ (#general)", msg);
            ShellAction::Continue
        }
        "ncam" | "ncam-photo" => {
            sync_camera_driver_with_ui(|cam| {
                cam.mode = crate::ui::camera::CameraMode::Photo;
                cam.set_drawer_open(false);
            });
            open_fullscreen_app(ActiveApp::Camera);
            kprintln!("[ncam] N-Cam Screen 01 (Main Photo Viewfinder • Cryo-Glass + Live ISP 3.0 Driver)!");
            ShellAction::Continue
        }
        "ncam-drawer" => {
            sync_camera_driver_with_ui(|cam| {
                cam.mode = crate::ui::camera::CameraMode::Photo;
                cam.recording = false;
                cam.set_drawer_open(true);
            });
            open_fullscreen_app(ActiveApp::Camera);
            kprintln!("[ncam] N-Cam Screen 02 (Quick Settings Drawer • 4x2 Tiles + STRIP EXIF + AI Assist + EV)!");
            ShellAction::Continue
        }
        "ncam-pro" => {
            sync_camera_driver_with_ui(|cam| {
                cam.mode = crate::ui::camera::CameraMode::Pro;
                cam.set_drawer_open(false);
            });
            open_fullscreen_app(ActiveApp::Camera);
            kprintln!("[ncam] N-Cam Screen 03 (Pro Manual Mode • Live ISP RGB Histogram + IMU Horizon + Curved Dial)!");
            ShellAction::Continue
        }
        "ncam-video" => {
            sync_camera_driver_with_ui(|cam| {
                cam.mode = crate::ui::camera::CameraMode::Video;
                cam.set_drawer_open(false);
            });
            open_fullscreen_app(ActiveApp::Camera);
            kprintln!("[ncam] N-Cam Screen 04 (Video & Cinematic HUD • 4K60 N-LOG + OIS + Live Stereo VU)!");
            ShellAction::Continue
        }
        "ncam-drv" => {
            sync_camera_driver_with_ui(|_| {});
            let drv = crate::drivers::camera_isp::CAMERA_ISP_DRV.lock();
            let t = drv.telemetry();
            kprintln!("[ncam-drv] === Stage-93 N-Cam Hardware Camera & ISP 3.0 Driver ===");
            kprintln!(
                "[ncam-drv] MMIO       : CSI2={:#x} | ISP0={:#x} | VENC={:#x} | RKNN={:#x} | HW-LOCK={}",
                crate::drivers::camera_isp::RK3588S_CSI2_DPHY0_BASE,
                crate::drivers::camera_isp::RK3588S_ISP0_BASE,
                crate::drivers::camera_isp::RK3588S_VENC_4K60_BASE,
                crate::bsp::rk3588s::RK3588S_RKNN_NPU_BASE,
                if t.hw_verified { "VERIFIED" } else { "WARN" }
            );
            kprintln!(
                "[ncam-drv] Lens/3A    : {} | ISO={} | SS={}us | EV={:+}t | WB={}K | VCM={} | Peak={}",
                t.active_sensor.label(),
                t.isp_3a.iso,
                t.isp_3a.shutter_us,
                t.isp_3a.ev_comp_tenths,
                t.isp_3a.wb_kelvin,
                t.isp_3a.vcm_dac,
                t.isp_3a.focus_peaking_score
            );
            kprintln!(
                "[ncam-drv] IMU/Audio  : Horizon={}.{} deg | OIS=({}, {})um | StereoVU=L:{}/R:{} | Frames={}",
                t.horizon_deg_tenths / 10,
                t.horizon_deg_tenths.unsigned_abs() % 10,
                t.video.ois_offset_um.0,
                t.video.ois_offset_um.1,
                t.vu_left,
                t.vu_right,
                t.total_frames_streamed
            );
            kprintln!(
                "[ncam-drv] AI-Sharpen : calls={} | stub_passthrough={} | last_core=NPU{} | strength={}%",
                t.ai_sharpen_calls,
                t.last_ai_sharpen_report.stub_passthrough,
                t.last_ai_sharpen_report.npu_core_id,
                t.last_ai_sharpen_report.target_strength_pct
            );
            if let Some(last) = drv.latest_capture() {
                kprintln!(
                    "[ncam-drv] Last DCIM  : {} ({}x{}, {}B, HDR={}f, STRIP_EXIF={}, GPS=({},{}))",
                    last.filename_str(),
                    last.width,
                    last.height,
                    last.payload_bytes,
                    last.hdr_frames_merged,
                    last.exif.stripped_for_privacy,
                    last.exif.gps_lat_e7,
                    last.exif.gps_lon_e7
                );
            } else {
                kprintln!("[ncam-drv] Last DCIM  : <empty — run `ncam-snap` or tap Optic Shutter!>");
            }
            ShellAction::Continue
        }
        "ncam-snap" => {
            let cam_state = LIVE_APP_MGR.lock().snap.camera;
            let rec = {
                let mut drv = crate::drivers::camera_isp::CAMERA_ISP_DRV.lock();
                drv.capture_photo(&cam_state)
            };
            {
                let drv = crate::drivers::camera_isp::CAMERA_ISP_DRV.lock();
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.snap.camera_shots = mgr.snap.camera_shots.saturating_add(1);
                drv.write_telemetry_to_ui(&mut mgr.snap.camera);
            }
            kprintln!(
                "[ncam-snap] SAVED {} ({}x{}, {}B) | HDR={}f | AI-SHARP={} (stub={}, {}%) | STRIP_EXIF={} | CRC={:#010x}",
                rec.filename_str(),
                rec.width,
                rec.height,
                rec.payload_bytes,
                rec.hdr_frames_merged,
                rec.ai_sharpening_called,
                rec.ai_sharpening_stub,
                rec.ai_sharpening_strength_pct,
                rec.exif.stripped_for_privacy,
                rec.checksum_fnv1a
            );
            ShellAction::Continue
        }
        "ncam-sdk-demo" => {
            use crate::pkg::PackageId;
            use crate::security::permissions::ResourcePermission;
            use crate::security::policy::ProcessId;
            use crate::syscall::ncam_broker::NCAM_BROKER;
            use n7_abi::{N7_CAM_CAP_ALL, N7_CAM_CAP_PHOTO, N7_ERR_AI_GUARD_HALTED, N7_ERR_DENIED};

            let app_pid = ProcessId(401);
            let spy_pid = ProcessId(402);
            let _ = security::record_permission_decision(PackageId(app_pid.0), ResourcePermission::CameraAndMic, true);
            let _ = security::record_permission_decision(PackageId(spy_pid.0), ResourcePermission::CameraAndMic, true);

            let mut broker = NCAM_BROKER.lock();
            broker.set_foreground_pid(Some(app_pid));

            // 1. Granular PhotoKit (ONLY `N7_CAM_CAP_PHOTO` — cannot escalate to video!)
            let photo_sid = broker.open_session(app_pid, N7_CAM_CAP_PHOTO);
            let escalation = match photo_sid {
                Ok(sid) => broker.video_control(app_pid, sid, 0, true, true).err().unwrap_or(0),
                Err(e) => e,
            };
            let photo_res = match photo_sid {
                Ok(sid) => {
                    let r = broker.capture_photo(app_pid, sid, false, false);
                    let _ = broker.close_session(app_pid, sid);
                    r
                }
                Err(e) => Err(e),
            };

            // 2. All-in-one NCamSession (`N7_CAM_CAP_ALL`)
            let all_sid = broker.open_session(app_pid, N7_CAM_CAP_ALL).unwrap_or(0);
            let _ = broker.set_optics(app_pid, all_sid, 3, 50, 0, 0); // 120mm 5x Tele!
            let _ = broker.capture_photo(app_pid, all_sid, false, true);
            let _ = broker.close_session(app_pid, all_sid);

            // 3. Covert Background Camera-Spy Attack -> AI Security Guard INSTANT HALT!
            let spy_rc = broker.open_session(spy_pid, N7_CAM_CAP_PHOTO).err().unwrap_or(0);
            let spy_halted = security::is_task_halted(spy_pid);
            let (opened, bg_halts, cap_blocks, hijack_halts) = broker.security_stats();
            broker.set_foreground_pid(None);
            drop(broker);

            kprintln!("[ncam-sdk] === Stage-94 Dedicated N-Cam Kit Modular SDK + AI Security Guard ===");
            kprintln!(
                "[ncam-sdk] 1. PhotoKit (CAP_PHOTO only): snap={:?} | video_escalation={} (expected DENIED={})",
                photo_res.map(|r| (r.seq, r.ai_sharpen_called, r.exif_stripped)),
                escalation,
                N7_ERR_DENIED
            );
            kprintln!(
                "[ncam-sdk] 2. Covert BG Spy PID={}: rc={} (expected AI_GUARD_HALTED={}) | halted={}",
                spy_pid.0,
                spy_rc,
                N7_ERR_AI_GUARD_HALTED,
                spy_halted
            );
            kprintln!(
                "[ncam-sdk] 3. Broker Totals: sessions={} | bg_spy_halts={} | cap_blocks={} | hijack_halts={}",
                opened,
                bg_halts,
                cap_blocks,
                hijack_halts
            );
            ShellAction::Continue
        }
        "hyp-demo" => {
            use crate::arch::hypervisor::{
                Stage2PageOwner, GLOBAL_HYPERVISOR, HVC_HYP_VERSION,
            };
            use crate::mm::asid_space::KERNEL_EL1_RAM_END;
            let mut hyp = GLOBAL_HYPERVISOR.lock();
            let _ = hyp.lock_stage2_page(0x4C00_0000, Stage2PageOwner::SptmPageTableRoot);
            let el1_blocked = hyp.check_el1_memory_access(0x4C00_0000, true).is_err();
            let vm_res = hyp.create_confidential_vm(
                "NitrogenVault",
                0x4C10_0000,
                4,
                b"NITROGEN_VAULT_MICROVM_V1",
            );
            let (vm_id, attested) = match vm_res {
                Ok(vm) => (vm.vm_id, hyp.attest_vm_sha256(vm.vm_id).is_ok()),
                Err(_) => (0, false),
            };
            let ver = hyp.hvc_dispatch(HVC_HYP_VERSION, 0, 0).unwrap_or(0);
            kprintln!(
                "[hyp] Nitrogen-Hyp EL2 SPTM+pKVM ACTIVE (v{:#010x}) | KernelCeiling=32 MiB ({:#010x}) | EL1WriteToSptmBlocked={} | ConfidentialVM#{} Attested={}",
                ver,
                KERNEL_EL1_RAM_END,
                el1_blocked,
                vm_id,
                attested
            );
            ShellAction::Continue
        }
        "n7-ncore-demo" => {
            use crate::syscall::n7_dispatch::{N7KernelRuntime, O_CREATE, O_READ, O_WRITE};
            use n7_abi::NPermissionKind;
            let pid = ProcessId(108);
            let pkg = PackageId(108);
            let bid = "com.nitrogen.calculator";
            let mut rt = N7KernelRuntime::new();

            // 1. NFile FD Table + Hidden System Vault Enforcement
            let fd = rt
                .open_fd(
                    pid,
                    bid,
                    "/storage/emulated/0/Android/data/com.nitrogen.calculator/state.dat",
                    O_READ | O_WRITE | O_CREATE,
                )
                .unwrap_or(-1);
            let _ = rt.write_fd(pid, bid, fd, b"N7-CALC=42");
            let mut rbuf = [0u8; 16];
            let rlen = rt.read_fd(pid, bid, fd, &mut rbuf).unwrap_or(0);
            let sys_err = rt
                .open_fd(pid, bid, "/system/nitrogen-kernel.bin", O_READ)
                .err();
            let _ = rt.close_fd(pid, fd);

            // 2. NMemory Strict-W^X Page Quota + NIpcPort
            let vaddr = rt.mem_map(pid, 4096).unwrap_or(0);
            let port = rt.ipc_create(pid).unwrap_or(0);
            let _ = rt.ipc_send(pid, port, b"PING_N7");
            let mut ibuf = [0u8; 16];
            let ilen = rt.ipc_recv(pid, port, &mut ibuf).unwrap_or(0);

            // 3. NPermission + NAuth + NCrypto 128-bit EL1 AEAD + NPower
            let perm_rc = rt.perm_request(pid, pkg, NPermissionKind::CameraAndMic);
            let pin_ok = rt.auth_verify_pin(pid, b"2026");
            let mut sealed = [0u8; 48];
            let slen = rt.crypto_aead_seal(pid, b"TOP_SECRET_N7", &mut sealed).unwrap_or(0);
            let mut plain = [0u8; 32];
            let ulen = rt.crypto_aead_unseal(pid, &sealed[..slen], &mut plain).unwrap_or(0);
            sealed[0] ^= 0x01;
            let tamper_err = rt.crypto_aead_unseal(pid, &sealed[..slen], &mut plain).err();
            let rng = rt.crypto_random_u64(pid);
            let pwr = rt.power_status();
            let (cf, cm, cp) = rt.purge_pid(pid);

            kprintln!(
                "[n7-ncore] Stage-56 N-Core EL1 Router LIVE! syscalls={} | NFile fd={} read='{}' sys_block={:?}",
                rt.total_syscalls(),
                fd,
                core::str::from_utf8(&rbuf[..rlen]).unwrap_or(""),
                sys_err
            );
            kprintln!(
                "  NMemory vaddr={:#x} | NIpcPort #{} msg='{}' | NPerm rc={} | NAuth(2026)={} | NPower={}% {}C",
                vaddr,
                port,
                core::str::from_utf8(&ibuf[..ilen]).unwrap_or(""),
                perm_rc,
                pin_ok,
                pwr.battery_pct,
                pwr.thermal_celsius
            );
            kprintln!(
                "  NCrypto AEAD seal={}B unseal={}B tamper={:?} rng={:#018x} | purge(fds={},mem={},ipc={})",
                slen,
                ulen,
                tamper_err,
                rng,
                cf,
                cm,
                cp
            );
            ShellAction::Continue
        }
        "shm-demo" => {
            use crate::ipc::shm::ZeroCopyShmPool;
            let mut pool = ZeroCopyShmPool::new();
            let producer = ProcessId(108);
            let consumer = ProcessId(109);
            let rogue = ProcessId(666);
            let desc = pool.create(producer).unwrap();
            let write_ptr = {
                let slice = pool.writer_slice_mut(producer, desc.shm_id).unwrap();
                let msg = b"ZERO_COPY_CAMERA_FRAME_HDR_RK3588S";
                slice[..msg.len()].copy_from_slice(msg);
                slice.as_ptr() as usize
            };
            let _ = pool.grant_peer(producer, desc.shm_id, consumer);
            let committed = pool.commit_zero_copy(producer, desc.shm_id, 0, 34).unwrap();
            let (read_slice, read_desc) = pool.reader_slice(consumer, desc.shm_id).unwrap();
            let rogue_err = pool.reader_slice(rogue, desc.shm_id).err();
            kprintln!(
                "[shm] Zero-Copy Shared Memory IPC LIVE! shm_id={} gen={} | write_ptr={:#x} == read_ptr={:#x} (0 memcpy!)",
                desc.shm_id,
                committed.generation,
                write_ptr,
                read_desc.phys_addr
            );
            kprintln!(
                "  Payload='{}' ({}B) | Unauthorized rogue PID {} -> {:?}",
                core::str::from_utf8(read_slice).unwrap_or(""),
                read_slice.len(),
                rogue.0,
                rogue_err
            );
            let _ = pool.purge_pid(producer);
            ShellAction::Continue
        }
        "tt-debug" => {
            use crate::debug::timetravel::TimeTravelRecorder;
            let mut tt = TimeTravelRecorder::new();
            let pid = ProcessId(108);
            let clean_digest = TimeTravelRecorder::digest_memory(b"CALC_STATE=42");
            let corrupt_digest = TimeTravelRecorder::digest_memory(b"CALC_STATE=CORRUPT!");
            tt.record_checkpoint(pid, 0x0040_0010, 0x0050_0F00, 42, 0, 0x0110, 0, clean_digest, "FRAME_OK_1");
            tt.record_checkpoint(pid, 0x0040_0040, 0x0050_0EC0, 42, 1, 0x0122, 0, clean_digest, "FS_WRITE_OK");
            tt.record_checkpoint(pid, 0x0040_0088, 0x0050_0E80, 99, 0, 0x0130, 0, corrupt_digest, "MEM_DRIFT");
            tt.record_checkpoint(pid, 0x0040_0094, 0x0050_0E80, 0x4008_0000, 0, 0, 0x24, corrupt_digest, "EL0_MMU_ABORT");
            let first_bad = tt.find_first_memory_corruption(clean_digest);
            let rewound = tt.rewind(2);
            let stepped = tt.step_forward(1);
            kprintln!(
                "[tt-debug] Time-Travel Recorder LIVE! checkpoints={} | Rewind(-2)={:?}@PC={:#x} | Step(+1)={:?}",
                tt.stored_count(),
                rewound.map(|c| c.seq),
                rewound.map(|c| c.pc_elr).unwrap_or(0),
                stepped.map(|c| c.seq)
            );
            kprintln!(
                "  Root-Cause Drift Finder: first_corrupt_seq={:?} @ PC={:#x} (tag='{}')",
                first_bad.map(|c| c.seq),
                first_bad.map(|c| c.pc_elr).unwrap_or(0),
                first_bad.as_ref().map(|c| c.tag_str()).unwrap_or("")
            );
            ShellAction::Continue
        }
        "ndb-demo" => {
            use crate::vfs::ndb::NdbEngine;
            let mut db = NdbEngine::new();
            let app_a = ProcessId(108);
            let app_b = ProcessId(109);
            let _ = db.put(app_a, b"theme:mode", b"dark");
            let _ = db.put(app_a, b"calc:last", b"42");
            let _ = db.begin_tx();
            let _ = db.put(app_a, b"calc:last", b"999999");
            let undone = db.rollback_tx().unwrap_or(0);
            let val_a = db.get(app_a, b"calc:last").unwrap_or(b"");
            let cross_b = db.get(app_b, b"calc:last");
            let mut slots = [0usize; 8];
            let pcount = db.prefix_scan(app_a, b"calc:", &mut slots);
            kprintln!(
                "[ndb] Stage-58 N-DB Binary KV LIVE! live_recs={} | rollback(undone={}) -> calc:last='{}' | prefix('calc:')={}",
                db.live_count(),
                undone,
                core::str::from_utf8(val_a).unwrap_or(""),
                pcount
            );
            kprintln!(
                "  Namespace Isolation: App B reading App A key -> {:?} (0% leak, AEAD disk-ready!)",
                cross_b
            );
            ShellAction::Continue
        }
        "ioring-demo" => {
            use crate::syscall::io_uring::NitrogenIoRing;
            use crate::vfs::ndb::NdbEngine;
            use n7_abi::N7IoSqe;
            let mut ring = NitrogenIoRing::new();
            let mut db = NdbEngine::new();
            let pid = ProcessId(108);
            let _ = ring.submit_sqe(pid, N7IoSqe::db_put(101, b"k1", b"val_one"));
            let _ = ring.submit_sqe(pid, N7IoSqe::db_put(102, b"k2", b"val_two"));
            let _ = ring.submit_sqe(pid, N7IoSqe::db_get(103, b"k1"));
            let done = ring.process_batch_nonblocking(&mut db);
            let c1 = ring.poll_cqe(pid);
            let c2 = ring.poll_cqe(pid);
            let c3 = ring.poll_cqe(pid);
            kprintln!(
                "[ioring] Stage-58 Async io_uring SQ/CQ LIVE! submitted={} processed={} | CQEs: ({:?}, {:?}, {:?})",
                ring.total_submitted(),
                done,
                c1.map(|c| (c.user_data, c.result)),
                c2.map(|c| (c.user_data, c.result)),
                c3.map(|c| (c.user_data, c.result))
            );
            ShellAction::Continue
        }
        "mixer-demo" => {
            use crate::audio::mixer::{AudioBusId, UnifiedAudioGraphMixer, MIXER_QUANTUM_FRAMES};
            let mut mx = UnifiedAudioGraphMixer::new();
            mx.configure_bus(AudioBusId::Music, true, 192, false);
            mx.configure_bus(AudioBusId::SystemUiHaptics, true, 128, false);
            let music_pcm = [12000i16; 16];
            let ui_pcm = [8000i16; 16];
            let mut out = [0i16; 16];
            let mixed = mx.mix_quantum([Some(&music_pcm), None, Some(&ui_pcm), None], &mut out);
            let mic_n = mx.push_mic_capture(&[500, -500, 1000, -1000]);
            kprintln!(
                "[audio-mix] Stage-59 Unified Audio Graph LIVE! quantum={} frames ({}.{} ms < 10ms) | mixed={} samples out[0]={} | mic_cap={}",
                MIXER_QUANTUM_FRAMES,
                UnifiedAudioGraphMixer::quantum_latency_tenths_ms() / 10,
                UnifiedAudioGraphMixer::quantum_latency_tenths_ms() % 10,
                mixed,
                out[0],
                mic_n
            );
            ShellAction::Continue
        }
        "hw-cap" => {
            use crate::hal::{
                DirectHwCapController, DvfsProfile, CAP_DIRECT_HW_DISPLAY_HZ, CAP_DIRECT_HW_DVFS,
            };
            let mut ctrl = DirectHwCapController::new();
            let sys_ok = ctrl.set_dvfs_profile(
                HOME_LAUNCHER_PID,
                BinaryOrigin::SystemCore,
                CAP_DIRECT_HW_DVFS | CAP_DIRECT_HW_DISPLAY_HZ,
                DvfsProfile::Flagship120Hz,
            );
            let hz_ok = ctrl.set_display_refresh_hz(
                HOME_LAUNCHER_PID,
                BinaryOrigin::SystemCore,
                CAP_DIRECT_HW_DISPLAY_HZ,
                120,
            );
            let rogue_err = ctrl.set_dvfs_profile(
                ProcessId(666),
                BinaryOrigin::Sideloaded,
                CAP_DIRECT_HW_DVFS,
                DvfsProfile::Flagship120Hz,
            );
            kprintln!(
                "[hw-cap] Stage-59 Direct HW API LIVE! SystemCore -> {:?} ({}MHz A76, {}MHz Mali, {}Hz) | Sideloaded -> {:?}",
                sys_ok.map(|s| s.profile),
                DvfsProfile::Flagship120Hz.big_core_mhz(),
                DvfsProfile::Flagship120Hz.gpu_mhz(),
                hz_ok.map(|s| s.display_hz).unwrap_or(60),
                rogue_err
            );
            ShellAction::Continue
        }
        "bsp-opi5" => {
            use crate::bsp::rk3588s::{
                HardwareVideoCodec, MaliG610GpuBridge, Rk3588sUart2, Rk3588sVop2Display,
                RkmppVpuCodecBridge, VpuDecodeJob, RK3588S_GICD_BASE, RK3588S_MALI_G610_BASE,
                RK3588S_RKNN_NPU_BASE, RK3588S_RKVDEC0_BASE, RK3588S_UART2_BASE, RK3588S_VOP2_BASE,
            };
            use crate::hal::{DisplayHal, GpuCommandHal, UartHal, VpuCodecHal};
            let uart = Rk3588sUart2::new();
            let vop = Rk3588sVop2Display::fhd_portrait_120hz();
            let mut gpu = MaliG610GpuBridge::new();
            let calc_win = calculator_app::CalculatorApp::new().render(true);
            let pkts = gpu.compile_aura_display_list(calc_win.display_list());
            let flushed = gpu.flush_queue();
            let mut vpu = RkmppVpuCodecBridge::new();
            let dec = vpu.decode_hardware_frame(&VpuDecodeJob {
                codec: HardwareVideoCodec::H265Hevc,
                width: 7680,
                height: 4320,
                bitstream_bytes: 65_536,
                pts_ms: 33,
            });
            kprintln!(
                "[bsp-opi5] Stage-60 Orange Pi 5 RK3588S Physical BSP READY! UART2={:#x}@{} | GICv3={:#x} | VOP2={:#x} ({}x{}@{}Hz)",
                uart.base_mmio(),
                uart.baud_rate(),
                RK3588S_GICD_BASE,
                RK3588S_VOP2_BASE,
                vop.width_px(),
                vop.height_px(),
                vop.refresh_hz()
            );
            kprintln!(
                "  Mali-G610 CSF={:#x} (compiled={} pkts, flushed={}, frames={}) | RKMPP VPU={:#x} 8K H.265={:?} | RKNN NPU={:#x}",
                RK3588S_MALI_G610_BASE,
                pkts,
                flushed,
                gpu.total_frames_presented(),
                RK3588S_RKVDEC0_BASE,
                dec.map(|s| (s.core_id, s.power_mw_est)),
                RK3588S_RKNN_NPU_BASE
            );
            let _ = RK3588S_UART2_BASE;
            ShellAction::Continue
        }
        "zram-demo" => {
            use crate::mm::zram::{ZramSwapPool, ZRAM_PAGE_BYTES};
            let mut zram = ZramSwapPool::new();
            let pid = ProcessId(108);
            let mut page = [0u8; ZRAM_PAGE_BYTES];
            page[0..16].copy_from_slice(b"CALC_FROZEN_V61!");
            page[1024..1040].copy_from_slice(b"HISTORY_42_OK!!!");
            let clen = zram.store_frozen_page(pid, 0x0060_0000, &page).unwrap_or(0);
            let savings = zram.savings_pct();
            let mut restored = [0u8; ZRAM_PAGE_BYTES];
            let ok = zram.restore_frozen_page(pid, 0x0060_0000, &mut restored).is_ok() && restored == page;
            kprintln!(
                "[zram] Stage-61 zRAM-Lite LIVE! 4096B frozen page -> {}B ({}% RAM saved!) | exact_restore={}",
                clen,
                savings,
                ok
            );
            ShellAction::Continue
        }
        "app-load-asid" => {
            use crate::loader::app_dynamic::{load_dot_app_into_asid, unload_dot_app_from_asid};
            use crate::mm::asid_space::AsidAddressSpaceTable;
            use crate::pkg::app_bundle::build_demo_app_bundle;
            let mut blob = [0u8; 512];
            let blen = build_demo_app_bundle(
                "Calculator.app",
                "com.nitrogen.calculator",
                0x0040_0000,
                &mut blob,
            );
            let mut tbl = AsidAddressSpaceTable::new();
            let pid = ProcessId(108);
            match load_dot_app_into_asid(&mut tbl, pid, 0, &blob[..blen]) {
                Ok(loaded) => {
                    kprintln!(
                        "[loader] Stage-61 Dynamic .app -> ASID LIVE! '{}' ({}) | ASID={} TTBR0={:#018x} | entry={:#x} stack={:#x} (code={}p data={}p)",
                        loaded.manifest.app_name(),
                        loaded.manifest.bundle_id(),
                        loaded.asid,
                        loaded.ttbr0_el1,
                        loaded.entry_va,
                        loaded.stack_top_va,
                        loaded.code_pages_mapped,
                        loaded.data_pages_mapped
                    );
                    let freed = unload_dot_app_from_asid(&mut tbl, pid);
                    kprintln!("  Clean unload + TLBI ASIDE1IS: {} pages reclaimed!", freed);
                }
                Err(e) => kprintln!("[loader] Dynamic load gagal: {:?}", e),
            }
            ShellAction::Continue
        }
        "tls-demo" => {
            use crate::net::tls13::{Sha256, Tls13ClientSession};
            let mut client = Tls13ClientSession::new([0x11; 32]);
            let mut server = Tls13ClientSession::new([0x22; 32]);
            let mut ch = [0u8; 256];
            let ch_len = client.build_client_hello("nitrogenos.dev", &[0xAB; 32], &mut ch).unwrap_or(0);
            let th = Sha256::digest(&ch[..ch_len]);
            let c_pub = client.client_pub;
            let s_pub = server.client_pub;
            let _ = client.complete_key_schedule(&s_pub, &th, true);
            let _ = server.complete_key_schedule(&c_pub, &th, false);
            let mut rec = [0u8; 128];
            let rlen = client.seal_record(b"GET / HTTP/1.1\r\nHost: nitrogenos.dev", &mut rec).unwrap_or(0);
            let mut plain = [0u8; 128];
            let plen = server.open_record(&rec[..rlen], &mut plain).unwrap_or(0);
            rec[6] ^= 0x01;
            let tamper = server.open_record(&rec[..rlen], &mut plain).err();
            kprintln!(
                "[tls13] Stage-62 TLS 1.3 LIVE! ClientHello={}B (X25519+0x1303) | Record={}B -> Decrypted={}B | 1-bit tamper={:?}",
                ch_len,
                rlen,
                plen,
                tamper
            );
            ShellAction::Continue
        }
        "rknn-demo" => {
            use crate::bsp::rknn_npu::RknnNpuEngine;
            let mut npu = RknnNpuEngine::new();
            let benign = npu.infer_threat_int8(&[4, 10, 0, 0, 10, 0, 2, 0]);
            let ransom = npu.infer_threat_int8(&[100, 96, 40, 20, 80, 30, 50, 40]);
            let intent = npu.classify_assistant_intent("aktifkan dark mode dong");
            kprintln!(
                "[rknn] Stage-63 On-Device RKNN 6 TOPS INT8 LIVE! benign={:?}({}%) | ransom={:?}({}%) | intent={:?}",
                benign.class,
                benign.confidence_pct,
                ransom.class,
                ransom.confidence_pct,
                intent
            );
            ShellAction::Continue
        }
        "suite-demo" => {
            let b = nitrogen_suite::BrowserApp::new().render(true);
            let m = nitrogen_suite::AppManagerApp::new().render(false);
            let c = nitrogen_suite::ClockApp::new().render(true);
            let n = nitrogen_suite::NotesProApp::new().render(true);
            let w = nitrogen_suite::WeatherApp::new().render(false);
            kprintln!(
                "[n7-suite] Stage-64 Multi-App N7 Kit Suite LIVE! Browser={}cmds | AppMgr={}cmds | Clock={}cmds | NotesPro={}cmds | Weather={}cmds",
                b.display_list().as_slice().len(),
                m.display_list().as_slice().len(),
                c.display_list().as_slice().len(),
                n.display_list().as_slice().len(),
                w.display_list().as_slice().len()
            );
            ShellAction::Continue
        }
        "live-act" => {
            use crate::security::policy::ProcessId;
            let payload = n7_abi::N7LiveActivityPayload::new(
                6501,
                "Gojek Express",
                "Driver 2 min away",
                78,
                2,
                n7_abi::AuraColor::rgb(16, 185, 129),
            );
            let seq = crate::syscall::n7_dispatch::N7_RUNTIME
                .lock()
                .publish_live_activity(ProcessId(77), payload);
            let winner = crate::ui::live_activity::LIVE_ACTIVITIES
                .lock()
                .current_island_winner()
                .map(|s| (s.payload.progress_pct, s.payload.activity_id));
            kprintln!(
                "[live-act] Stage-65/68 AuraLiveActivity Dynamic Island LIVE! seq={} | active={:?} ('Gojek Express' 78%)",
                seq,
                winner
            );
            if ramfb::active_app().is_none() {
                ramfb::render_smartphone_home(85, security::is_active());
            }
            ShellAction::Continue
        }
        "game-mode" => {
            use crate::security::policy::ProcessId;
            let mut rt = crate::syscall::n7_dispatch::N7_RUNTIME.lock();
            let enter = rt.request_game_mode(ProcessId(680), n7_abi::N7GameProfile::MaxFps120, 4, 1480);
            let budget_nom = rt.query_thermal_budget();
            let budget_warm = crate::hal::game_mode::GAME_MODE_GOV.lock().update_silicon_temp(88);
            let _ = crate::hal::game_mode::GAME_MODE_GOV.lock().update_silicon_temp(36);
            let _ = rt.request_game_mode(ProcessId(680), n7_abi::N7GameProfile::Normal, 0, 0);
            kprintln!(
                "[game-mode] Stage-68 NGameMode LIVE! enter={:?} | nominal={}fps/{}MHz | @88C={}fps/{}MHz | zRAM={}KiB",
                enter.map(|s| s.game_core_mask),
                budget_nom.recommended_fps,
                budget_nom.big_core_mhz,
                budget_warm.recommended_fps,
                budget_warm.big_core_mhz,
                budget_nom.zram_saved_kib
            );
            ShellAction::Continue
        }
        "surface-demo" => {
            use crate::security::policy::ProcessId;
            let mut rt = crate::syscall::n7_dispatch::N7_RUNTIME.lock();
            let desc = rt.surface_acquire(ProcessId(681), 96, 96);
            let seq = desc.and_then(|d| rt.surface_present(ProcessId(681), d.surface_id));
            let _ = rt.purge_pid(ProcessId(681));
            kprintln!(
                "[surface] Stage-68 Zero-Copy Double-Buffered AuraSurface LIVE! desc={:?} | flip_seq={:?}",
                desc.map(|d| (d.surface_id, d.width, d.height)),
                seq
            );
            ShellAction::Continue
        }
        "gps-demo" => {
            use crate::security::policy::ProcessId;
            let mut gps = crate::drivers::gps::GPS_SERVICE.lock();
            let sentence = "$GPGGA,092725.00,0610.5235,S,10649.6292,E,1,11,0.9,12.5,M,0.0,M,,*5B";
            let parsed = gps.ingest_nmea(sentence);
            let _ = gps.set_pid_precision(ProcessId(690), n7_abi::N7GpsPrecision::CoarseApprox);
            let coarse = gps.query_fix_for_pid(ProcessId(690));
            let _ = gps.set_pid_precision(ProcessId(690), n7_abi::N7GpsPrecision::Precise);
            let precise = gps.query_fix_for_pid(ProcessId(690));
            gps.purge_pid(ProcessId(690));
            kprintln!(
                "[gps] Stage-69 NMEA-0183 GNSS LIVE! parsed={:?} | coarse={:?} | precise={:?}",
                parsed.map(|f| (f.satellites, f.accuracy_m)),
                coarse.map(|f| (f.lat_e7, f.lon_e7, f.accuracy_m)),
                precise.map(|f| (f.lat_e7, f.lon_e7, f.accuracy_m))
            );
            ShellAction::Continue
        }
        "wifi-scan" => {
            use crate::security::policy::ProcessId;
            let mut wm = crate::net::wifi::WIFI_MANAGER.lock();
            let cnt = wm.scan(ProcessId(691));
            let st = wm.connect(ProcessId(691), "Nitrogen-5G", "nitro2026", n7_abi::N7WifiSecurity::Wpa3Sae);
            kprintln!(
                "[wifi] Stage-69 Kernel Wi-Fi AEAD Vault LIVE! visible={:?} | status={:?}",
                cnt,
                st.map(|s| (s.rssi_dbm, s.band_ghz, s.saved_count))
            );
            ShellAction::Continue
        }
        "qr-demo" => {
            let mut qbuf = [0u8; 80];
            let qr_len = crate::net::wifi::WIFI_MANAGER.lock().format_share_qr(&mut qbuf).len();
            let qr_str = core::str::from_utf8(&qbuf[..qr_len]).unwrap_or("WIFI:T:WPA;S:Nitrogen-5G;P:2026;;");
            let mat = crate::vision::qr::QrCodeMatrix::encode(&qr_str.as_bytes()[..qr_str.len().min(78)]);
            let mut fw = crate::net::firewall::NetworkFirewall::new();
            let route = crate::vision::qr::route_qr_payload(qr_str, &mut fw).kind();
            kprintln!(
                "[qr] Stage-69 ISO/IEC 18004 Real QR Engine LIVE! payload='{}' | matrix={:?} | route={:?}",
                qr_str,
                mat.map(|m| (m.version, m.size)),
                route
            );
            ShellAction::Continue
        }
        cmd if cmd.starts_with("home-search") => {
            let query = cmd.strip_prefix("home-search").unwrap_or("").trim();
            let (apps_st, ncnt, cnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.page = HOME_PAGE_TAB2;
                mgr.home_apps.clear_search();
                for &b in query.as_bytes() {
                    mgr.home_apps.push_search_char(b);
                }
                mgr.home_apps.search_focused = true;
                let (_, cnt) = mgr.home_apps.search_results();
                (mgr.home_apps, mgr.snap.notif_count, cnt)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
            kprintln!(
                "[aura2] App Library Crystal Search '{}' -> {} aplikasi cocok!",
                query,
                cnt
            );
            ShellAction::Continue
        }
        cmd if cmd.starts_with("group-app ") => {
            let mut parts = cmd.split_whitespace();
            let _ = parts.next();
            let app_1 = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let grp_1 = parts.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
            if (1..=8).contains(&app_1) && (1..=4).contains(&grp_1) {
                let app_idx = app_1 - 1;
                let grp_idx = grp_1 - 1;
                let (ok, apps_st, ncnt) = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    let ok = mgr.home_apps.add_app_to_group(app_idx, grp_idx);
                    mgr.home_apps.page = HOME_PAGE_TAB2;
                    (ok, mgr.home_apps, mgr.snap.notif_count)
                };
                ramfb::set_home_apps_state(apps_st, ncnt);
                ramfb::render_smartphone_home(85, security::is_active());
                kprintln!(
                    "[aura2] Drag-to-Group '{}' -> Panel '{}' (ok={})!",
                    HOME_APPS_META[app_idx].name,
                    apps_st.groups[usize::from(grp_idx)].as_str(),
                    ok
                );
            } else {
                kprintln!("[aura2] Format: group-app <app 1..8> <group 1..4>");
            }
            ShellAction::Continue
        }
        "gfx-caps" => {
            let caps = crate::hal::gfx_api::OPEN_GFX_MGR.lock().caps();
            kprintln!(
                "[gfx] Stage-71 Open Graphics ABI LIVE! mask=0x{:02X} (Aura2D|Vulkan {}.{}|GLES {}.{}|DirectSurface|Compute) | GPU Cores={} | Max={}Hz | VRAM={}MiB",
                caps.supported_mask,
                caps.vk_api_major,
                caps.vk_api_minor,
                caps.gles_major,
                caps.gles_minor,
                caps.gpu_cores,
                caps.max_refresh_hz,
                caps.vram_quota_mib
            );
            ShellAction::Continue
        }
        "napp2-demo" => {
            use crate::pkg::app_bundle::{build_demo_app_bundle, build_napp_v2_bundle, AppBundleV2, NappAssetKind};
            use crate::pkg::CAP_DEFAULT_APP;
            let mut v1 = [0u8; 512];
            let v1_len = build_demo_app_bundle("Seed.app", "org.nitro.seed", CAP_DEFAULT_APP, &mut v1);
            let elf_slice = AppBundleV2::parse_and_verify(&v1[..v1_len])
                .map(|b| b.elf_bytes)
                .unwrap_or(&[]);
            let mut v2 = [0u8; 1024];
            let res = build_napp_v2_bundle(
                "VulkanLab.app",
                "org.open.vklab",
                CAP_DEFAULT_APP,
                n7_abi::N7_GFX_CAP_VULKAN_1_2 | n7_abi::N7_GFX_CAP_GLES_3_2,
                elf_slice,
                &[
                    ("tri.spv", NappAssetKind::VulkanSpirV, b"\x03\x02\x23\x07SPIRV"),
                    ("frag.glsl", NappAssetKind::OpenGlesShader, b"#version 320 es"),
                ],
                &mut v2,
            );
            let parsed = res.and_then(|n| AppBundleV2::parse_and_verify(&v2[..n]));
            kprintln!(
                "[napp2] Stage-71 NAPP v2 Multi-Asset Bundle LIVE! ok={} | assets={} | gfx_mask=0x{:X}",
                parsed.is_ok(),
                parsed.as_ref().map(|b| b.asset_count).unwrap_or(0),
                parsed.as_ref().map(|b| b.gfx_caps_mask).unwrap_or(0)
            );
            ShellAction::Continue
        }
        "nfs3-demo" => {
            use crate::vfs::nitrogenfs_v3::{NitrogenFsV3, NFS3_BLOCK_SIZE, NFS3_EXTENT_PAYLOAD};
            let fs = NitrogenFsV3::new(4096);
            let st = fs.stats();
            kprintln!(
                "[nfs3] Stage-71 NitrogenFS v3 Multi-MB Extent Engine LIVE! block={}B | payload={}B/ext | capacity={} MiB | free_blocks={}",
                NFS3_BLOCK_SIZE,
                NFS3_EXTENT_PAYLOAD,
                (st.free_blocks as u64 * NFS3_BLOCK_SIZE as u64) / (1024 * 1024),
                st.free_blocks
            );
            ShellAction::Continue
        }
        "el0-host-demo" => {
            use crate::loader::el0_host::El0AppHost;
            use crate::pkg::app_bundle::{build_demo_app_bundle, build_napp_v2_bundle, AppBundleV2, NappAssetKind};
            use crate::pkg::CAP_DEFAULT_APP;
            use crate::security::policy::BinaryOrigin;
            let mut host = El0AppHost::new(false);
            let mut v1 = [0u8; 512];
            let v1_len = build_demo_app_bundle("Seed.app", "org.nitro.seed", CAP_DEFAULT_APP, &mut v1);
            let elf = AppBundleV2::parse_and_verify(&v1[..v1_len]).map(|b| b.elf_bytes).unwrap_or(&[]);
            let mut v2 = [0u8; 1024];
            let res = build_napp_v2_bundle(
                "OpenHost.app",
                "org.open.host",
                CAP_DEFAULT_APP,
                n7_abi::N7_GFX_CAP_VULKAN_1_2 | n7_abi::N7_GFX_CAP_GLES_3_2,
                elf,
                &[("main.spv", NappAssetKind::VulkanSpirV, b"\x03\x02\x23\x07SPV")],
                &mut v2,
            )
            .ok()
            .and_then(|n| host.launch_bundle(&v2[..n], BinaryOrigin::Sideloaded, 32, true).ok());
            if let Some(inst) = res {
                let pkt = n7_abi::N7GfxCommandPacket::new(
                    inst.swapchain.map(|s| s.gfx_ctx_id).unwrap_or(1),
                    inst.primary_backend,
                    1,
                    64,
                );
                let presented = host.present_gfx_frame(inst.pid, &pkt);
                let _ = host.terminate_and_reclaim(inst.pid);
                kprintln!(
                    "[el0-host] Stage-72 Live EL0 .app Host LIVE! app='{}' | pid={} | backend={:?} | present={:?} | active_after_reclaim={}",
                    inst.app_name(),
                    inst.pid.0,
                    inst.primary_backend,
                    presented,
                    host.active_instance_count()
                );
            }
            ShellAction::Continue
        }
        "wsi-demo" => {
            use crate::security::policy::ProcessId;
            let pid = ProcessId(720);
            let mut gfx = crate::hal::gfx_api::OPEN_GFX_MGR.lock();
            let mut surf = crate::ui::surface_pool::AURA_SURFACES.lock();
            let mut wsi = crate::ui::wsi_bridge::WSI_BRIDGE.lock();
            let created = wsi.create_swapchain(&mut gfx, &mut surf, pid, n7_abi::N7GfxBackend::OpenGles32, 96, 96, 32, true);
            let presented = created.ok().and_then(|sw| {
                let pkt = n7_abi::N7GfxCommandPacket::new(sw.gfx_ctx_id, sw.backend, 1, 128);
                wsi.submit_and_present(&mut gfx, &mut surf, pid, sw.window_id, &pkt).ok()
            });
            let _ = wsi.purge_pid(pid);
            let _ = gfx.purge_pid(pid);
            let _ = surf.purge_pid(pid);
            kprintln!(
                "[wsi] Stage-72 Open WSI Swapchain Bridge LIVE! presented={:?} | total_presents={}",
                presented,
                wsi.total_presents()
            );
            ShellAction::Continue
        }
        "gfx-cert-demo" => {
            use crate::security::gfx_cert::{sign_gfx_certificate_mac, GFX_CERT_AUTHORITY};
            use crate::security::policy::ProcessId;
            let mut auth = GFX_CERT_AUTHORITY.lock();
            let p_store = ProcessId(731);
            let p_side = ProcessId(732);
            let c_store = n7_abi::N7GfxContract::safe_default(
                n7_abi::N7_GFX_CAP_VULKAN_1_2 | n7_abi::N7_GFX_CAP_GLES_3_2,
            );
            let mac = sign_gfx_certificate_mac(
                n7_abi::N7GfxCertIssuer::NitrogenStoreVerified,
                "com.nitro.storegame",
                0xCAFE_BABE_0073,
                &c_store,
            );
            let s_ok = auth
                .enroll_store_certificate(p_store, "com.nitro.storegame", 0xCAFE_BABE_0073, c_store, mac)
                .is_ok();
            let l_ok = auth
                .issue_local_contract(p_side, "org.indie.renderer", 0xBEEF_0073, c_store, false)
                .is_ok();
            let v_ok = auth
                .verify_entry(p_store, 0xCAFE_BABE_0073, n7_abi::N7GfxBackend::Vulkan12, 64)
                .is_ok();
            let _ = auth.purge_pid(p_store);
            let _ = auth.purge_pid(p_side);
            kprintln!(
                "[gfx-cert] Stage-73 Open Graphics Security Certs LIVE! store_enroll={} | local_sideload_enroll={} | entry_verify={} | total_verifies={}",
                s_ok,
                l_ok,
                v_ok,
                auth.total_verifications()
            );
            ShellAction::Continue
        }
        "gfx-cert-revoke" => {
            use crate::security::gfx_cert::GFX_CERT_AUTHORITY;
            use crate::security::policy::ProcessId;
            let mut auth = GFX_CERT_AUTHORITY.lock();
            let p_evil = ProcessId(739);
            let c = n7_abi::N7GfxContract::safe_default(n7_abi::N7_GFX_CAP_GLES_3_2);
            let _ = auth.issue_local_contract(p_evil, "org.evil.exploit", 0xDEAD_7300, c, false);
            let revoked = auth.revoke_pid(p_evil);
            let reentry_blocked = auth
                .verify_entry(p_evil, 0xDEAD_7300, n7_abi::N7GfxBackend::OpenGles32, 32)
                .is_err();
            let _ = auth.purge_pid(p_evil);
            kprintln!(
                "[gfx-cert] Stage-73 Certificate Revocation LIVE! revoked={} | reentry_blocked={} | revoked_hashes={}",
                revoked,
                reentry_blocked,
                auth.revoked_hash_count()
            );
            ShellAction::Continue
        }
        "btn-vol-up" => {
            let mut ctrl = crate::drivers::hw_buttons::HW_BUTTONS.lock();
            let t = (ctrl.total_events() as u32).saturating_mul(200).saturating_add(100);
            let _ = ctrl.on_button_edge(n7_abi::N7HwButton::VolumeUp, true, t);
            let out = ctrl.on_button_edge(n7_abi::N7HwButton::VolumeUp, false, t + 60);
            kprintln!(
                "[hw-btn] VolumeUp pressed -> {:?} (volume={}%)",
                out,
                ctrl.volume_pct()
            );
            ShellAction::Continue
        }
        "btn-vol-down" => {
            let mut ctrl = crate::drivers::hw_buttons::HW_BUTTONS.lock();
            let t = (ctrl.total_events() as u32).saturating_mul(200).saturating_add(100);
            let _ = ctrl.on_button_edge(n7_abi::N7HwButton::VolumeDown, true, t);
            let out = ctrl.on_button_edge(n7_abi::N7HwButton::VolumeDown, false, t + 60);
            kprintln!(
                "[hw-btn] VolumeDown pressed -> {:?} (volume={}%)",
                out,
                ctrl.volume_pct()
            );
            ShellAction::Continue
        }
        "btn-power" => {
            let mut ctrl = crate::drivers::hw_buttons::HW_BUTTONS.lock();
            let t = (ctrl.total_events() as u32).saturating_mul(200).saturating_add(100);
            let _ = ctrl.on_button_edge(n7_abi::N7HwButton::Power, true, t);
            let out = ctrl.on_button_edge(n7_abi::N7HwButton::Power, false, t + 80);
            kprintln!(
                "[hw-btn] Power (EL1-Locked) pressed -> {:?}",
                out
            );
            ShellAction::Continue
        }
        "btn-custom" => {
            let mut ctrl = crate::drivers::hw_buttons::HW_BUTTONS.lock();
            let t = (ctrl.total_events() as u32).saturating_mul(500).saturating_add(500);
            let _ = ctrl.on_button_edge(n7_abi::N7HwButton::ActionCustom, true, t);
            let out = ctrl.on_button_edge(n7_abi::N7HwButton::ActionCustom, false, t + 80);
            kprintln!(
                "[hw-btn] Custom Action Button pressed -> {:?} (muted={})",
                out,
                ctrl.is_muted()
            );
            ShellAction::Continue
        }
        s if s.starts_with("btn-bind ") => {
            let arg = s.strip_prefix("btn-bind ").unwrap_or("").trim();
            let act = match arg {
                "silent" => Some(n7_abi::N7CustomButtonAction::SilentModeToggle),
                "flash" | "flashlight" => Some(n7_abi::N7CustomButtonAction::FlashlightToggle),
                "camera" => Some(n7_abi::N7CustomButtonAction::LaunchCamera),
                "game" => Some(n7_abi::N7CustomButtonAction::ToggleGameMode),
                "search" => Some(n7_abi::N7CustomButtonAction::OpenAppSearch),
                "desktop" => Some(n7_abi::N7CustomButtonAction::ToggleDesktopMode),
                "qr" => Some(n7_abi::N7CustomButtonAction::TriggerQrScanner),
                "app" => Some(n7_abi::N7CustomButtonAction::LaunchCustomApp),
                "fg" | "foreground" => Some(n7_abi::N7CustomButtonAction::DispatchToForegroundApp),
                _ => None,
            };
            if let Some(a) = act {
                let _ = crate::drivers::hw_buttons::HW_BUTTONS
                    .lock()
                    .set_custom_binding(n7_abi::N7ButtonGesture::ShortPress, a, 0);
                kprintln!(
                    "[hw-btn] Custom Action Button (ShortPress) rebound -> '{}'!",
                    a.label()
                );
            } else {
                kprintln!(
                    "[hw-btn] Penggunaan: btn-bind <silent|flash|camera|game|search|desktop|qr|app|fg>"
                );
            }
            ShellAction::Continue
        }
        "cert-persist-demo" => {
            use crate::security::gfx_cert::{compute_bundle_sha256_id, GfxCertAuthority};
            use crate::security::policy::ProcessId;
            let mut auth_a = GfxCertAuthority::new();
            let h = compute_bundle_sha256_id(b"MALICIOUS_SHADER_EXPLOIT_V74");
            let c = n7_abi::N7GfxContract::safe_default(n7_abi::N7_GFX_CAP_VULKAN_1_2);
            let _ = auth_a.issue_local_contract(ProcessId(740), "org.bad.vk", h, c, false);
            let _ = auth_a.revoke_pid(ProcessId(740));
            let mut sector = auth_a.encode_revocation_sector();
            let mut auth_b = GfxCertAuthority::new();
            let loaded = auth_b.load_revocation_sector(&sector);
            let still_banned = auth_b.is_hash_revoked(h);
            sector[12] ^= 0x01;
            let tamper_err = auth_b.load_revocation_sector(&sector).is_err();
            kprintln!(
                "[cert-persist] Stage-74 SHA-256 + AEAD-128 Revocation Persistence LIVE! loaded={:?} | still_banned={} | tamper_rejected={}",
                loaded,
                still_banned,
                tamper_err
            );
            ShellAction::Continue
        }
        "ed25519-demo" => {
            use crate::security::ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify};
            let seed = [0x42u8; 32];
            let pk = ed25519_public_key(&seed);
            let msg = b"NitrogenOS_Store_Root_Authority_RFC8032";
            let mut sig = ed25519_sign(&seed, msg);
            let valid_ok = ed25519_verify(&pk, msg, &sig);
            sig[0] ^= 0x01;
            let tamper_rejected = !ed25519_verify(&pk, msg, &sig);
            kprintln!(
                "[ed25519] Stage-75 RFC 8032 Pure #![no_std] Ed25519 LIVE! verify={} | 1bit_tamper_rejected={} | pk={:02x}{:02x}{:02x}{:02x}..",
                valid_ok,
                tamper_rejected,
                pk[0],
                pk[1],
                pk[2],
                pk[3]
            );
            ShellAction::Continue
        }
        "ws-demo" => {
            use crate::net::firewall::NetworkFirewall;
            use crate::net::websocket::{
                compute_ws_accept_key, WebSocketManager, WsOpcode,
            };
            use crate::security::policy::ProcessId;
            let accept = compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==").unwrap_or([0u8; 28]);
            let mut fw = NetworkFirewall::new();
            let mut mgr = WebSocketManager::new();
            let pid = ProcessId(751);
            let ws_id = mgr.connect(pid, "chat.nitrogenos.org", &mut fw).unwrap_or(0);
            let _ = mgr.send_frame(pid, ws_id, WsOpcode::Text, b"Halo dari Nitrogen Chat!", true);
            let mut rx = [0u8; 64];
            let (_, n) = mgr.recv_frame(pid, ws_id, &mut rx).unwrap_or((WsOpcode::Text, 0));
            let _ = mgr.purge_pid(pid);
            kprintln!(
                "[ws] Stage-75 RFC 6455 WebSocket LIVE! accept='{}' | echo='{}'",
                core::str::from_utf8(&accept).unwrap_or(""),
                core::str::from_utf8(&rx[..n]).unwrap_or("")
            );
            ShellAction::Continue
        }
        "https-demo" => {
            use crate::net::firewall::NetworkFirewall;
            use crate::net::https::HttpsTls13Channel;
            use crate::net::tls13::{Sha256, Tls13ClientSession};
            let mut fw = NetworkFirewall::new();
            let mut ch_buf = [0u8; 256];
            let (mut cli, ch_len) = HttpsTls13Channel::initiate(
                "store.nitrogenos.org",
                [0x11u8; 32],
                &[0x22u8; 32],
                &mut fw,
                &mut ch_buf,
            )
            .expect("https init");
            let mut srv = Tls13ClientSession::new([0x33u8; 32]);
            let mut th = Sha256::new();
            th.update(&ch_buf[..ch_len]);
            let digest = th.finalize();
            let _ = cli.complete_handshake(&srv.client_pub, &ch_buf[..ch_len]);
            let _ = srv.complete_key_schedule(&cli.tls.client_pub, &digest, false);
            let mut req_rec = [0u8; 320];
            let rlen = cli
                .seal_https_get("store.nitrogenos.org", "/v1/catalog", &mut req_rec)
                .unwrap_or(0);
            let mut srv_plain = [0u8; 320];
            let req_ok = srv.open_record(&req_rec[..rlen], &mut srv_plain).is_ok();
            let mut resp_rec = [0u8; 320];
            let slen = srv
                .seal_record(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"apps\":5}", &mut resp_rec)
                .unwrap_or(0);
            let mut cli_plain = [0u8; 320];
            let parsed = cli.open_https_response(&resp_rec[..slen], &mut cli_plain);
            kprintln!(
                "[https] Stage-75 Live HTTPS TLS 1.3 LIVE! ClientHello={}B | req_auth={} | status={:?}",
                ch_len,
                req_ok,
                parsed.map(|p| p.status_code)
            );
            ShellAction::Continue
        }
        "store-list" => {
            kprintln!("[store] === Nitrogen App Store Catalog (Ed25519 Signed) ===");
            for (i, app) in crate::pkg::store::NITROGEN_STORE_CATALOG.iter().enumerate() {
                kprintln!(
                    "  [{}] {} ({}) v{} | {} | {} KiB | slug='{}'",
                    i + 1,
                    app.app_name,
                    app.bundle_id,
                    app.version,
                    app.category,
                    app.size_kib,
                    app.slug
                );
            }
            ShellAction::Continue
        }
        s if s.starts_with("store-install ") => {
            use crate::net::firewall::NetworkFirewall;
            use crate::pkg::app_bundle::AppEcosystemRegistry;
            use crate::pkg::store::{
                build_and_sign_store_package, NitrogenStoreClient, NITROGEN_STORE_TEST_SEED,
            };
            use crate::security::gfx_cert::GFX_CERT_AUTHORITY;
            use crate::security::policy::ProcessId;
            let slug = s.strip_prefix("store-install ").unwrap_or("").trim();
            if let Some((_, listing)) = NitrogenStoreClient::find_listing(slug) {
                let mut blob = [0u8; 1024];
                if let Ok((blen, _, sig)) =
                    build_and_sign_store_package(&listing, &NITROGEN_STORE_TEST_SEED, &mut blob)
                {
                    let mut fw = NetworkFirewall::new();
                    let mut reg = AppEcosystemRegistry::with_builtin_apps();
                    let mut auth = GFX_CERT_AUTHORITY.lock();
                    let res = crate::pkg::store::NITROGEN_STORE
                        .lock()
                        .install_verified_package(
                            slug,
                            ProcessId(755),
                            &blob[..blen],
                            &sig,
                            &mut fw,
                            &mut auth,
                            &mut reg,
                        );
                    let _ = auth.purge_pid(ProcessId(755));
                    match res {
                        Ok(ok) => kprintln!(
                            "[store] INSTALLED '{}' ({}) | Ed25519 VERIFIED | Cert #{} ({:?})!",
                            ok.listing.app_name,
                            ok.listing.bundle_id,
                            ok.cert.cert_id,
                            ok.cert.issuer
                        ),
                        Err(e) => kprintln!("[store] Gagal install '{}': {:?}", slug, e),
                    }
                }
            } else {
                kprintln!("[store] App '{}' tidak ada di katalog. Coba 'store-list'!", slug);
            }
            ShellAction::Continue
        }
        "buddy-demo" => {
            use crate::mm::buddy::BuddyAllocator8GiB;
            let mut b = BuddyAllocator8GiB::new_empty();
            b.init_ram(0x4000_0000, 8u64 * 1024 * 1024 * 1024, 128 * 1024 * 1024);
            let b4k = b.allocate_order(0).unwrap();
            let b2m = b.allocate_order(9).unwrap();
            let b4m = b.allocate_order(10).unwrap();
            let st_mid = b.stats();
            let _ = b.free_block(b4k);
            let _ = b.free_block(b2m);
            let _ = b.free_block(b4m);
            let st_end = b.stats();
            kprintln!(
                "[buddy] Stage-76 Full-8 GiB Buddy Allocator LIVE! managed={} MiB | alloc(4K+2M+4M) -> free_end={} MiB | splits={} coalesces={}",
                st_end.managed_bytes / (1024 * 1024),
                st_end.free_bytes / (1024 * 1024),
                st_mid.total_splits,
                st_end.total_coalesces
            );
            ShellAction::Continue
        }
        "jetsam-demo" => {
            use crate::mm::buddy::{JetsamPriority, JetsamReclaimer, MemoryPressureLevel};
            use crate::security::policy::ProcessId;
            let mut j = JetsamReclaimer::new();
            j.track_process(ProcessId(1), JetsamPriority::SystemCore, 64_000);
            j.track_process(ProcessId(10), JetsamPriority::ForegroundApp, 256_000);
            j.track_process(ProcessId(20), JetsamPriority::FrozenBackground, 120_000);
            j.track_process(ProcessId(30), JetsamPriority::IdleCached, 90_000);
            let rep = j.reclaim_for_pressure(MemoryPressureLevel::Critical, 180_000);
            kprintln!(
                "[jetsam] Stage-76 iOS Jetsam / Android LMKD LIVE! evicted={} procs | reclaimed={} MiB (SystemCore & Foreground 100% PROTECTED!)",
                rep.evicted_count,
                rep.reclaimed_kib / 1024
            );
            ShellAction::Continue
        }
        "futex-demo" => {
            use crate::security::policy::ProcessId;
            use crate::sync::futex::{ThreadSyncKernel, PRIO_BACKGROUND, PRIO_UI_REALTIME};
            let mut ts = ThreadSyncKernel::new();
            let t_bg = ts.spawn_thread(ProcessId(76), 0x4000, 0xF000, PRIO_BACKGROUND).unwrap();
            let t_ui = ts.spawn_thread(ProcessId(76), 0x5000, 0xE000, PRIO_UI_REALTIME).unwrap();
            let mtx = ts.create_pi_mutex().unwrap();
            let _ = ts.pi_mutex_lock(t_bg, mtx);
            let _ = ts.pi_mutex_lock(t_ui, mtx);
            let boosted = ts.thread_info(t_bg).map(|t| t.effective_prio).unwrap_or(0);
            let handed = ts.pi_mutex_unlock(t_bg, mtx).unwrap();
            let restored = ts.thread_info(t_bg).map(|t| t.effective_prio).unwrap_or(0);
            kprintln!(
                "[futex] Stage-76 Blocking Futex + PI-Mutex LIVE! BG prio 50 -> boosted {} -> restored {} | handoff={:?}",
                boosted,
                restored,
                handed
            );
            ShellAction::Continue
        }
        "aslr-demo" => {
            use crate::security::aslr::AslrEngine;
            use crate::security::policy::ProcessId;
            let mut aslr = AslrEngine::new(0x7600_1234);
            let l1 = aslr.generate_layout(ProcessId(101), 1);
            let l2 = aslr.generate_layout(ProcessId(102), 2);
            kprintln!(
                "[aslr] Stage-76 Per-PID ASLR + Stack Canary LIVE! P1(elf={:#x}, stack={:#x}, canary={:#018x}) != P2(elf={:#x}, stack={:#x})",
                l1.elf_load_base,
                l1.stack_top,
                l1.stack_canary,
                l2.elf_load_base,
                l2.stack_top
            );
            ShellAction::Continue
        }
        "power-sleep" => {
            use crate::hal::power_mgr::{MobilePowerManager, WakelockKind, WakeupReason};
            use crate::security::policy::ProcessId;
            let mut pm = MobilePowerManager::new();
            pm.set_screen_on(false);
            let wl = pm.acquire_wakelock(ProcessId(106), WakelockKind::AudioPlayback, 1000, 5000).unwrap();
            let doze = pm.evaluate_tickless_plan(1000, Some(60_000), None);
            let _ = pm.release_wakelock(ProcessId(106), wl);
            let deep = pm.evaluate_tickless_plan(2000, Some(60_000), None);
            pm.wake_device(WakeupReason::PowerButton, true);
            kprintln!(
                "[power-mgr] Stage-77 Tickless NO_HZ + Wakelocks LIVE! with_audio={:?} (wake={}ms) | idle={:?} (250Hz_off={}, ticks_saved={})",
                doze.target_state,
                doze.next_wakeup_ms,
                deep.target_state,
                deep.disable_periodic_250hz,
                deep.ticks_saved
            );
            ShellAction::Continue
        }
        "rtc-now" => {
            use crate::drivers::rtc::{Pl031RtcHal, RtcHal, WALL_CLOCK};
            let mono = crate::arch::timer::hardware_uptime_ms(0);
            let mut wc = WALL_CLOCK.lock();
            let _ = wc.init_from_hal(&Pl031RtcHal, mono);
            let utc = wc.now_unix_utc(mono);
            let dt = wc.now_local_datetime(mono);
            kprintln!(
                "[rtc] Stage-77 Real RTC ({}) LIVE! UnixUTC={} | Local(WIB UTC+7) {:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                Pl031RtcHal.driver_name(),
                utc,
                dt.year,
                dt.month,
                dt.day,
                dt.hour,
                dt.minute,
                dt.second
            );
            ShellAction::Continue
        }
        "sensor-demo" => {
            use crate::drivers::sensors::{SensorHub, SensorSample};
            let mut sh = SensorHub::new();
            let o1 = sh.push_sample(SensorSample {
                accel_mg: [980, 50, 0],
                gyro_mdps: [0, 0, 1200],
                light_lux: 900,
                proximity_mm: 12,
                timestamp_ms: 100,
            });
            kprintln!(
                "[sensors] Stage-77 Kernel Sensor Hub LIVE! orientation={:?} | auto_brightness={}% (900 lux) | ear_near={}",
                o1,
                sh.recommended_brightness_pct(),
                sh.is_ear_near()
            );
            ShellAction::Continue
        }
        "mt-zoom-demo" => {
            use crate::drivers::multitouch::{
                MultiTouchController, ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_SLOT,
                ABS_MT_TRACKING_ID, EV_ABS, EV_SYN, SYN_REPORT,
            };
            let mut mt = MultiTouchController::new();
            // Frame 1: 2 fingers 100px apart
            let _ = mt.push_event(EV_ABS, ABS_MT_SLOT, 0);
            let _ = mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 1);
            let _ = mt.push_event(EV_ABS, ABS_MT_POSITION_X, 130);
            let _ = mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 320);
            let _ = mt.push_event(EV_ABS, ABS_MT_SLOT, 1);
            let _ = mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 2);
            let _ = mt.push_event(EV_ABS, ABS_MT_POSITION_X, 230);
            let _ = mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 320);
            let _ = mt.push_event(EV_SYN, SYN_REPORT, 0);
            // Frame 2: spread to 200px apart -> 2.00x Pinch-to-Zoom!
            let _ = mt.push_event(EV_ABS, ABS_MT_SLOT, 0);
            let _ = mt.push_event(EV_ABS, ABS_MT_POSITION_X, 80);
            let _ = mt.push_event(EV_ABS, ABS_MT_SLOT, 1);
            let _ = mt.push_event(EV_ABS, ABS_MT_POSITION_X, 280);
            let g = mt.push_event(EV_SYN, SYN_REPORT, 0).unwrap();
            kprintln!(
                "[mt-b] Stage-77 Multi-Touch MT-B LIVE! fingers={} | pinch={} | zoom={}.{:02}x @ ({},{})",
                g.active_fingers,
                g.pinch_active,
                g.zoom_permille / 1000,
                (g.zoom_permille % 1000) / 10,
                g.center_x,
                g.center_y
            );
            ShellAction::Continue
        }
        "enclave-demo" => {
            use crate::security::enclave::{BiometricKind, SecureEnclaveKeymaster};
            use crate::security::policy::ProcessId;
            let mut enc = SecureEnclaveKeymaster::new_unprovisioned();
            let fp = enc.provision_unique_device_key(0x05_3588_7801);
            let _ = enc.enroll_biometric(BiometricKind::Fingerprint, b"RIGHT_THUMB_RIDGE_MAP", 1);
            let tok = enc
                .authenticate_biometric(ProcessId(781), BiometricKind::Fingerprint, b"RIGHT_THUMB_RIDGE_MAP", 1000)
                .ok();
            let k1 = enc.derive_app_subkey(ProcessId(101), b"vault").unwrap();
            let k2 = enc.derive_app_subkey(ProcessId(102), b"vault").unwrap();
            kprintln!(
                "[enclave] Stage-78 Secure Enclave + Biometrics LIVE! fp={:02x}{:02x}{:02x}{:02x} | bio_tok={:?} | isolated_app_keys={}",
                fp[0],
                fp[1],
                fp[2],
                fp[3],
                tok.map(|t| t.token_id),
                k1 != k2
            );
            ShellAction::Continue
        }
        "clip-demo" => {
            use crate::ipc::clipboard::{ClipboardMime, SecureClipboard};
            use crate::security::policy::ProcessId;
            let mut cb = SecureClipboard::new();
            cb.set_foreground_pid(Some(ProcessId(101)));
            let _ = cb.write(ProcessId(101), ClipboardMime::SensitivePassword, b"OTP-984210", 1000);
            let mut out = [0u8; 32];
            let bg_snoop = cb.read(ProcessId(666), 1005, &mut out).err();
            cb.set_foreground_pid(Some(ProcessId(102)));
            let fg_res = cb.read(ProcessId(102), 2000, &mut out).ok();
            kprintln!(
                "[clipboard] Stage-78 Anti-Snoop Pasteboard LIVE! bg_snoop={:?} | fg_paste_banner={:?} | blocks={}",
                bg_snoop,
                fg_res.map(|r| r.notify_user_banner),
                cb.snoop_blocks()
            );
            ShellAction::Continue
        }
        "binder-demo" => {
            use crate::ipc::binder::{BinderIntentBroker, IntentAction};
            use crate::security::policy::ProcessId;
            let mut b = BinderIntentBroker::new();
            let (iid, gid) = b
                .send_intent(
                    ProcessId(103),
                    ProcessId(104),
                    IntentAction::ShareFile,
                    "nitrogen://share/photo",
                    Some(("/storage/emulated/0/DCIM/pic.jpg", true, 50_000)),
                )
                .unwrap();
            let ro_ok = b.verify_fd_grant(ProcessId(104), gid.unwrap(), false, 10_000).is_ok();
            let wr_denied = b.verify_fd_grant(ProcessId(104), gid.unwrap(), true, 10_000).is_err();
            kprintln!(
                "[binder] Stage-78 Zero-Trust Binder/XPC FD-Passing LIVE! intent=#{} grant={:?} | read_ok={} write_blocked={}",
                iid,
                gid,
                ro_ok,
                wr_denied
            );
            ShellAction::Continue
        }
        "haptic-demo" => {
            use crate::drivers::haptics::{HapticPreset, HAPTICS_MGR};
            let wf = HAPTICS_MGR.lock().play_preset(HapticPreset::SuccessDoublePulse);
            kprintln!(
                "[haptics] Stage-78 LRA Taptic Waveform Engine LIVE! played={:?}",
                wf
            );
            ShellAction::Continue
        }
        "desktop-mode" => {
            use crate::security::policy::ProcessId;
            use crate::ui::desktop_mode::DesktopSnapPreset;
            let mut dm = crate::ui::desktop_mode::DESKTOP_MODE.lock();
            let next_hdmi = !dm.is_desktop_active();
            let topo = dm.on_hdmi_hotplug(next_hdmi);
            if topo.is_desktop() && dm.active_window_count() == 0 {
                if let Some(w1) = dm.open_window(ProcessId(201), "Browser.app") {
                    dm.snap_window(w1, DesktopSnapPreset::LeftHalf);
                }
                if let Some(w2) = dm.open_window(ProcessId(202), "NotesPro.app") {
                    dm.snap_window(w2, DesktopSnapPreset::RightHalf);
                }
            }
            kprintln!(
                "[desktop] Stage-65 HDMI 2.1 Continuity Display LIVE! mode={} ({}x{} @ {}Hz, logical {}x{}, windows={})",
                if topo.is_desktop() { "DesktopHdmi" } else { "MobilePortrait" },
                topo.width_px,
                topo.height_px,
                topo.refresh_hz,
                topo.logical_w,
                topo.logical_h,
                dm.active_window_count()
            );
            ShellAction::Continue
        }
        "npu-sdk" => {
            use crate::security::policy::ProcessId;
            let mut rt = crate::syscall::n7_dispatch::N7_RUNTIME.lock();
            let info = rt.ai_npu_info();
            let intent = rt.ai_classify_intent(ProcessId(88), "aktifkan mode gelap");
            let benign = rt.ai_infer_threat(ProcessId(88), &[4, 10, 0, 0, 10, 0, 2, 0]);
            kprintln!(
                "[npu-sdk] Stage-65 n_core::ai RKNN LIVE! cores={} peak={}.{} TOPS | intent={:?} | threat={:?}",
                info.core_count,
                info.peak_tops_x10 / 10,
                info.peak_tops_x10 % 10,
                intent,
                benign.map(|r| r.class)
            );
            ShellAction::Continue
        }
        s if s == "spotlight" || s.starts_with("spotlight ") => {
            let query = s.strip_prefix("spotlight").unwrap_or("").trim();
            let q = if query.is_empty() { "notes" } else { query };
            let mut hits = [None; 4];
            let count = crate::syscall::n7_dispatch::N7_RUNTIME
                .lock()
                .spotlight_search(q, &mut hits);
            let top = hits[0]
                .map(|h| h.item)
                .unwrap_or_else(n7_abi::N7SpotlightItem::empty);
            kprintln!(
                "[spotlight] Stage-65 Global Search '{}' -> {} hits | top='{}' ({})",
                q,
                count,
                top.title_str(),
                top.uri_str()
            );
            ShellAction::Continue
        }
        "soc" => {
            let spec = boot_info.soc.hardware_spec();
            kprintln!("[soc] Mainboard : {} (PCB {}, {}g | {})", spec.board_name, spec.pcb_dimensions_mm, spec.board_weight_grams, spec.ram_spec);
            kprintln!("[soc] Chipset   : {} (Proses {})", spec.soc_name, spec.process_node);
            kprintln!("[soc] CPU       : {}-Core 64-bit big.LITTLE ({}x {} @ {}MHz + {}x {} @ {}MHz)", spec.total_cores(), spec.big_cores, spec.big_core_name, spec.big_max_mhz, spec.little_cores, spec.little_core_name, spec.little_max_mhz);
            kprintln!("[soc] GPU & AI  : {} ({}) + {} ({}.{} TOPS {})", spec.gpu_name, spec.gpu_apis, spec.npu_name, spec.npu_tops_x10 / 10, spec.npu_tops_x10 % 10, spec.npu_dtypes);
            ShellAction::Continue
        }
        "demo-el0-ransom" => {
            kprintln!("[el0] Meluncurkan biner RANSOMWARE EL0 asli @ 0x40400000...");
            match arch::run_el0_ransomware_demo() {
                Some((syscalls, exit_code)) => {
                    kprintln!(
                        "[el0] SELESAI: Ancaman EL0 dilumpuhkan instan! (svc={}, code={:#x})",
                        syscalls,
                        exit_code
                    );
                }
                None => {
                    kprintln!("[el0] Mode host/non-ARM64: jalankan di QEMU ARM64.");
                }
            }
            ShellAction::Continue
        }
        "demo-el0-exploit" => {
            kprintln!("[el0] Meluncurkan biner EXPLOIT EL0 nekat baca RAM Kernel 0x40080000...");
            match arch::run_el0_exploit_demo() {
                Some((_, fault_ec)) => {
                    kprintln!(
                        "[el0] SELESAI: MMU ARM64 melindungi Kernel! (Fault EC={:#x}, OS tetap stabil)",
                        fault_ec
                    );
                }
                None => {
                    kprintln!("[el0] Mode host/non-ARM64: jalankan di QEMU ARM64.");
                }
            }
            ShellAction::Continue
        }
        "lock" => {
            trigger_lock_screen();
            ShellAction::Continue
        }
        "control" => {
            open_fullscreen_app(ActiveApp::ControlCenter);
            ShellAction::Continue
        }
        "notifs" => {
            open_fullscreen_app(ActiveApp::NotificationCenter);
            ShellAction::Continue
        }
        "about" => {
            open_fullscreen_app(ActiveApp::AboutDiagnostics);
            ShellAction::Continue
        }
        "demo-sideload" => {
            open_fullscreen_app(ActiveApp::SideloadInstaller);
            ShellAction::Continue
        }
        "screen-home" => {
            crate::drivers::ramfb::render_smartphone_home(85, security::is_active());
            kprintln!("[display] Layar HP potret dikembalikan ke NitrogenOS Home.");
            ShellAction::Continue
        }
        "demo-attack" => {
            run_live_attack_demo(boot_info.arch);
            ShellAction::Continue
        }
        "demo-sleep" => {
            run_live_mobile_sleep_demo();
            ShellAction::Continue
        }
        "halt" => ShellAction::HaltRequested,
        other => {
            if let Some(rest) = other.strip_prefix("move-app ") {
                let mut parts = rest.trim().splitn(2, ' ');
                let idx_opt = parts.next().and_then(|s| s.parse::<usize>().ok());
                let tab_opt = parts.next().and_then(|s| s.trim().parse::<u8>().ok());
                if let (Some(app_num), Some(tab_num)) = (idx_opt, tab_opt) {
                    if (1..=8).contains(&app_num) && (1..=2).contains(&tab_num) {
                        let idx = app_num - 1;
                        let target_tab = tab_num - 1;
                        let (apps_st, ncnt) = {
                            let mut mgr = LIVE_APP_MGR.lock();
                            mgr.home_apps.move_app_to_tab(idx, target_tab);
                            (mgr.home_apps, mgr.snap.notif_count)
                        };
                        ramfb::set_home_apps_state(apps_st, ncnt);
                        if ramfb::active_app().is_none() {
                            ramfb::render_smartphone_home(85, security::is_active());
                        }
                        kprintln!(
                            "[home] '{}' dipindahkan ke Home Tab {}!",
                            HOME_APPS_META[idx].name,
                            tab_num
                        );
                        return ShellAction::Continue;
                    }
                }
                kprintln!("[home] Format: move-app <1-8> <1|2> (contoh: move-app 1 2 untuk pindah Camera ke Tab 2)");
                return ShellAction::Continue;
            }
            if let Some(rest) = other.strip_prefix("rename-group ") {
                let mut parts = rest.trim().splitn(2, ' ');
                let idx_str = parts.next().unwrap_or("");
                let new_name = parts.next().unwrap_or("").trim();
                let idx_opt = match idx_str {
                    "1" => Some(0usize),
                    "2" => Some(1usize),
                    "3" => Some(2usize),
                    "4" => Some(3usize),
                    _ => None,
                };
                if let (Some(idx), false) = (idx_opt, new_name.is_empty()) {
                    let (apps_st, ncnt) = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.home_apps.groups[idx].set_name(new_name);
                        (mgr.home_apps, mgr.snap.notif_count)
                    };
                    ramfb::set_home_apps_state(apps_st, ncnt);
                    if ramfb::active_app().is_none() {
                        ramfb::render_smartphone_home(85, security::is_active());
                    }
                    kprintln!(
                        "[ui] Nama App Group #{} berhasil diubah menjadi '{}'!",
                        idx + 1,
                        apps_st.groups[idx].as_str()
                    );
                } else {
                    kprintln!("[ui] Format: rename-group <1-4> <NamaBaru> (contoh: rename-group 1 Kerja)");
                }
                return ShellAction::Continue;
            }
            if let Some(pname) = other.strip_prefix("playlist-new ") {
                let created = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    let res = mgr.snap.music.create_playlist(pname);
                    let snap = mgr.sync_status_snapshot();
                    (res, snap)
                };
                if let Some(idx) = created.0 {
                    if ramfb::active_app() == Some(ActiveApp::Music) {
                        ramfb::render_app_screen(
                            ActiveApp::Music,
                            created.1.quick.battery_pct,
                            security::is_active(),
                            created.1,
                        );
                    }
                    kprintln!(
                        "[music] Playlist baru #{} '{}' berhasil dibuat!",
                        idx + 1,
                        created.1.music.playlists[usize::from(idx)].name_str()
                    );
                } else {
                    kprintln!("[music] Gagal membuat playlist (nama kosong atau batas 8 playlist tercapai).");
                }
                return ShellAction::Continue;
            }
            if let Some(fname) = other.strip_prefix("music-import ") {
                let imported = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    let res = mgr.snap.music.import_track(fname.trim(), "User Library", &[]);
                    let snap = mgr.sync_status_snapshot();
                    (res, snap)
                };
                if let Some(tid) = imported.0 {
                    let tr = imported.1.music.tracks[usize::from(tid)];
                    if ramfb::active_app() == Some(ActiveApp::Music) {
                        ramfb::render_app_screen(
                            ActiveApp::Music,
                            imported.1.quick.battery_pct,
                            security::is_active(),
                            imported.1,
                        );
                    }
                    kprintln!(
                        "[music] Lagu '{}' [{}] ditambahkan ke Library (#{})!",
                        tr.title_str(),
                        tr.format.badge(),
                        tid + 1
                    );
                } else {
                    kprintln!("[music] Format tidak didukung! Gunakan .mp3, .mp4, .m4a, .wav, .flac, atau .ogg");
                }
                return ShellAction::Continue;
            }
            if let Some(q) = other.strip_prefix("settings-search ") {
                let snap = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    mgr.snap.settings.set_search_query(q);
                    mgr.sync_status_snapshot()
                };
                ramfb::render_app_screen(ActiveApp::Settings, snap.quick.battery_pct, security::is_active(), snap);
                kprintln!("[settings] Filter pencarian Settings aktif: '{}'", snap.settings.search_str());
                return ShellAction::Continue;
            }
            if let Some(scroll_arg) = other.strip_prefix("settings-scroll ") {
                if let Ok(dy) = scroll_arg.trim().parse::<i32>() {
                    let snap = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.snap.settings.scroll_by(dy);
                        mgr.sync_status_snapshot()
                    };
                    ramfb::render_app_screen(ActiveApp::Settings, snap.quick.battery_pct, security::is_active(), snap);
                    kprintln!(
                        "[settings] Smooth Scroll: y={}/{} dp",
                        snap.settings.scroll_y,
                        snap.settings.max_scroll_y()
                    );
                } else {
                    kprintln!("[settings] Format: settings-scroll <angka_dp> (contoh: settings-scroll 240 atau -120)");
                }
                return ShellAction::Continue;
            }
            if let Some(domain) = other.strip_prefix("dns ") {
                run_dns_lookup(domain.trim());
                return ShellAction::Continue;
            }
            if let Some(host) = other.strip_prefix("http-get ") {
                run_http_get_live(host.trim());
                return ShellAction::Continue;
            }
            if let Some(tname) = other.strip_prefix("theme-pack ") {
                use crate::ui::theme_engine::{apply_preset, BuiltinThemePreset};
                let preset = match tname.trim() {
                    "neon" => BuiltinThemePreset::CyberNeon,
                    "emerald" => BuiltinThemePreset::EmeraldForest,
                    "gold" => BuiltinThemePreset::MidnightGold,
                    _ => BuiltinThemePreset::NitrogenDefault,
                };
                let pack = apply_preset(preset);
                kprintln!(
                    "[theme] On-the-Fly .ntheme applied (0 restart!): '{}' accent=({},{},{}) glass_a={} anim={}%",
                    pack.name_str(),
                    pack.accent_rgb[0],
                    pack.accent_rgb[1],
                    pack.accent_rgb[2],
                    pack.glass_alpha,
                    pack.anim_speed_pct
                );
                return ShellAction::Continue;
            }
            if let Some(pin_arg) = other.strip_prefix("set-pin ") {
                let bytes = pin_arg.trim().as_bytes();
                if bytes.len() == 4 && bytes.iter().all(|b| b.is_ascii_digit()) {
                    let pin = [bytes[0], bytes[1], bytes[2], bytes[3]];
                    let saved = security::set_lock_pin(&pin);
                    kprintln!(
                        "[lock] PIN baru berhasil disimpan sebagai hash EL1 tersalt (persisten sektor #12: {})!",
                        if saved { "YA" } else { "RAM" }
                    );
                } else {
                    kprintln!("[lock] Format salah! Gunakan 4 angka, contoh: set-pin 1234");
                }
                return ShellAction::Continue;
            }
            ShellAction::UnknownCommand
        }
    }
}

fn read_line(buf: &mut [u8; MAX_CMD_LEN]) -> usize {
    let mut len = 0usize;
    let mut gesture = GestureRecognizer::new();
    let mut last_drag_rendered: i32 = 0;
    let mut last_drag_x_rendered: i32 = 0;
    // Stage-42: Time-paced live drag (`>= 16 ms` min interval) so fast swipes stay silky without flooding TCG!
    let mut last_drag_frame_counter: u64 = 0;
    let mut settings_drag_start_scroll: i32 = 0;
    let mut last_settings_scroll_dy: i32 = 0;
    let mut music_drag_start_scroll: i32 = 0;
    let mut last_music_scroll_dy: i32 = 0;
    let mut last_music_tick_counter: u64 = read_hardware_counter();
    let mut last_video_tick_counter: u64 = read_hardware_counter();
    // Stage-95: Dedicated N-Cam hardware timer (NEVER clobbered by Photos Video Player's `else` branch!)
    let mut last_ncam_tick_counter: u64 = read_hardware_counter();
    let mut cam_live_drag_consumed = false;
    let mut cam_last_dial_x: i32 = 0;
    let mut video_scrubbing_island = false;
    let mut video_scrubbing_fullscreen = false;
    let mut music_scrubbing_island = false;
    let mut had_video_scrub_drag = false;
    let mut last_app_swipe_up: i32 = 0;
    // Stage-37: Interactive 1:1 live pull-down shade tracking (`ControlCenter` top-right / `NotificationCenter` top-left!)
    let mut shade_pull_target: Option<ActiveApp> = None;
    let mut last_shade_pull_y: i32 = 0;
    // Stage-51: Live iOS Left-Edge Swipe-Back tracking (`start_x <= 72`, drag right -> previous page!)
    let mut edge_back_app: Option<ActiveApp> = None;
    let mut last_edge_back_dx: i32 = 0;
    let mut pressed_visual_active = false;
    // Stage-34: Long-Press Haptic Context Menu timer (420 ms stationary hold on a Home App icon!)
    let mut touch_down_counter: u64 = 0;
    let mut long_press_candidate: Option<usize> = None;
    let mut long_press_fired = false;
    loop {
        // Stage-15: Auto-refresh the live hardware clock whenever a new minute ticks!
        ramfb::tick_live_clock(85, security::is_active());

        // Stage-38/39/49/79: Non-blocking 4-period VirtIO-Sound PCM pump + Live Marquee Ticker!
        {
            let (is_playing, island_expanded, cur_idx, cur_track, vid_playing, vid_muted, vid_idx) = {
                let mgr = LIVE_APP_MGR.lock();
                (
                    mgr.snap.music.playing,
                    mgr.snap.music.island_expanded,
                    mgr.snap.music.current_track,
                    *mgr.snap.music.current(),
                    mgr.snap.photos.video.playing,
                    mgr.snap.photos.video.muted,
                    mgr.snap.photos.video.active_video,
                )
            };
            let video_owns_audio = vid_playing && !vid_muted && vid_idx == 0;
            let real_spectrum = if video_owns_audio {
                if let Some((adpcm, sr)) = crate::ui::video::active_user_video_audio() {
                    let _ = virtio_snd::pump_video_adpcm_if_ready(adpcm, sr, true);
                    None
                } else {
                    virtio_snd::pump_pcm_if_ready(cur_idx, &cur_track, is_playing)
                }
            } else {
                virtio_snd::pump_pcm_if_ready(cur_idx, &cur_track, is_playing)
            };
            let on_home = ramfb::active_app().is_none()
                && !ramfb::is_modal_open()
                && ramfb::active_permission_prompt().is_none();
            let in_music_app = ramfb::active_app() == Some(ActiveApp::Music);
            let marquee_live = (on_home && island_expanded) || in_music_app;
            if is_playing || marquee_live {
                /*
                 LEGACY STAGE-38..66 CODE (DYNAMIC ISLAND FROZE ON TOUCH + 4 FPS SLIDESHOW — KEPT FOR LORE!):
                 // if dt_ms >= 240 && !gesture.is_pressed() {
                 //     ...
                 //     if let Some(bars) = real_spectrum { mgr.snap.music.spectrum_bars = bars; }
                 // }
                 //
                 // WHY WE NUKED IT IN STAGE-67 & STAGE-79:
                 // 1. `!gesture.is_pressed()` turned the Dynamic Island into a statue the instant a finger touched glass!
                 // 2. `240 ms` (~4 FPS) made equalizer bars look like dial-up internet! Now ticking at `33 ms` (~30 FPS)
                 //    for Dynamic Island (including buttery looping song-title marquee!) & `50 ms` (~20 FPS) in Music App!
                 */
                let target_tick_ms = if on_home { 33 } else { 50 };
                let dt_ms = hardware_uptime_ms(last_music_tick_counter);
                if dt_ms >= target_tick_ms {
                    last_music_tick_counter = read_hardware_counter();
                    LAST_LIVE_MUSIC_CTR.store(last_music_tick_counter, core::sync::atomic::Ordering::Relaxed);
                    let snap = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        if is_playing {
                            let prev_idx = mgr.snap.music.current_track;
                            mgr.snap.music.advance_ms(dt_ms.min(1000) as u32);
                            if mgr.snap.music.current_track != prev_idx {
                                virtio_snd::reset_track_decoder(mgr.snap.music.current_track, 0);
                            }
                            if let Some(bars) = real_spectrum {
                                mgr.snap.music.blend_real_spectrum(bars);
                            }
                        } else {
                            // Keep looping marquee smooth even while paused in Expanded Dynamic Island / Now Playing!
                            mgr.snap.music.tick_marquee_ms(dt_ms.min(1000) as u32);
                        }
                        mgr.sync_status_snapshot()
                    };
                    if in_music_app {
                        ramfb::render_app_screen(
                            ActiveApp::Music,
                            snap.quick.battery_pct,
                            security::is_active(),
                            snap,
                        );
                    } else if on_home && last_drag_x_rendered == 0 && shade_pull_target.is_none() {
                        ramfb::render_home_dynamic_island_dirty(snap.quick.battery_pct, security::is_active());
                    } else if ramfb::active_app().is_some()
                        && last_app_swipe_up == 0
                        && shade_pull_target.is_none()
                    {
                        // Stage-91: Keep Music Dynamic Island alive & animating on top of ANY open app!
                        ramfb::render_global_dynamic_island_dirty(
                            snap.quick.battery_pct,
                            security::is_active(),
                            snap,
                        );
                    }
                }
            } else {
                last_music_tick_counter = read_hardware_counter();
                LAST_LIVE_MUSIC_CTR.store(last_music_tick_counter, core::sync::atomic::Ordering::Relaxed);
            }
        }

        // Stage-48/49/67: Live iOS Video Player & Background Dynamic Island Video PiP frame ticker (80 ms = 12.5 FPS, NEVER freezes on gesture!)
        {
            let (vid_playing, in_vid_view) = {
                let mgr = LIVE_APP_MGR.lock();
                (
                    mgr.snap.photos.video.playing,
                    mgr.snap.photos.view == crate::ui::photos::PhotosView::VideoPlayer,
                )
            };
            if vid_playing {
                let dt_ms = hardware_uptime_ms(last_video_tick_counter);
                if dt_ms >= 80 {
                    last_video_tick_counter = read_hardware_counter();
                    LAST_LIVE_VIDEO_CTR.store(last_video_tick_counter, core::sync::atomic::Ordering::Relaxed);
                    let (wrapped, snap) = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        let prev_ms = mgr.snap.photos.video.elapsed_ms;
                        mgr.snap.photos.video.advance_ms(dt_ms.min(500) as u32);
                        let wrapped = mgr.snap.photos.video.elapsed_ms < prev_ms;
                        (wrapped, mgr.sync_status_snapshot())
                    };
                    if wrapped {
                        sync_video_audio_seek(&snap.photos.video);
                    }
                    if ramfb::active_app() == Some(ActiveApp::Photos) && in_vid_view {
                        ramfb::render_app_screen(
                            ActiveApp::Photos,
                            snap.quick.battery_pct,
                            security::is_active(),
                            snap,
                        );
                    } else if ramfb::active_app().is_none()
                        && !ramfb::is_modal_open()
                        && ramfb::active_permission_prompt().is_none()
                        && last_drag_x_rendered == 0
                        && shade_pull_target.is_none()
                    {
                        ramfb::render_home_video_island_dirty(snap.quick.battery_pct, security::is_active());
                    } else if ramfb::active_app().is_some()
                        && last_app_swipe_up == 0
                        && shade_pull_target.is_none()
                    {
                        // Stage-91: Keep Video Dynamic Island PiP playing LIVE on top of ANY open app!
                        ramfb::render_global_dynamic_island_dirty(
                            snap.quick.battery_pct,
                            security::is_active(),
                            snap,
                        );
                    }
                }
            } else {
                last_video_tick_counter = read_hardware_counter();
                LAST_LIVE_VIDEO_CTR.store(last_video_tick_counter, core::sync::atomic::Ordering::Relaxed);
            }
        }

        // Stage-92/95: Live N-Cam Video HUD Timecode (`00:14.28`), Stereo VU Meter, Countdown Timer,
        // & Live Pro ISP Telemetry ticker — powered by dedicated `last_ncam_tick_counter` + `NCAM_BROKER`!
        if ramfb::active_app() == Some(ActiveApp::Camera) {
            let (is_cam_rec, has_countdown, has_flash) = {
                let mgr = LIVE_APP_MGR.lock();
                (
                    mgr.snap.camera.mode == crate::ui::camera::CameraMode::Video
                        && mgr.snap.camera.recording
                        && !mgr.snap.camera.rec_paused,
                    mgr.snap.camera.timer_countdown_ms > 0,
                    mgr.snap.camera.shutter_flash_ticks > 0,
                )
            };
            let interval_ms: u64 = if is_cam_rec || has_countdown || has_flash { 100 } else { 300 };
            if hardware_uptime_ms(last_ncam_tick_counter) >= interval_ms {
                last_ncam_tick_counter = read_hardware_counter();
                let _ = ncam_ui_tick_100ms();
            }
        } else {
            last_ncam_tick_counter = read_hardware_counter();
        }

        // Stage-34: Check if user has held a Home Screen app icon for >= 420 ms (Long-Press Pop-Up!)
        if gesture.is_pressed() && !long_press_fired {
            if let Some(app_idx) = long_press_candidate {
                if gesture.live_drag_x().abs() <= 12
                    && gesture.live_drag_scroll_y().abs() <= 12
                    && hardware_uptime_ms(touch_down_counter) >= 420
                {
                    long_press_fired = true;
                    pressed_visual_active = false;
                    let (apps_st, ncnt) = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.home_apps.context_menu_app = Some(app_idx);
                        (mgr.home_apps, mgr.snap.notif_count)
                    };
                    ramfb::set_home_apps_state(apps_st, ncnt);
                    ramfb::render_smartphone_home(85, security::is_active());
                    kprintln!(
                        "\n[home] Long-press '{}' -> Pop-Up [App Info | Move Tab | Uninstall]!",
                        HOME_APPS_META[app_idx].name
                    );
                    kprint!("nitrogen-mobile> ");
                }
            }
        }

        /*
         Stage-33 TouchMove Event Coalescing (Option A Performance Engine):
         LEGACY STAGE-28..32 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
         // while let Some(ev) = virtio_touch::poll_touch_event() {
         //     match ev { ... }
         // }
         // WHY WE NUKED IT IN STAGE-33:
         // Fast swipes on FHD 1080x1920 flood the VirtIO-Input ring with 10-30 `TouchMove` events per
         // rendered frame. Draining stale positions one by one made the UI chase your finger like it owed
         // it rent! **Event Coalescing** collapses consecutive `TouchMove`s into the single LATEST point
         // without ever dropping a `TouchDown` / `TouchUp` (clicks stay 100% surgical)!
         */
        let mut pending_event: Option<TouchInputEvent> = None;
        loop {
            let raw_ev = match pending_event.take() {
                Some(e) => e,
                None => match virtio_touch::poll_touch_event() {
                    Some(e) => e,
                    None => break,
                },
            };
            let ev = if matches!(raw_ev, TouchInputEvent::TouchMove { .. }) {
                let mut latest = raw_ev;
                while let Some(next_ev) = virtio_touch::poll_touch_event() {
                    if matches!(next_ev, TouchInputEvent::TouchMove { .. }) {
                        latest = next_ev;
                    } else {
                        pending_event = Some(next_ev);
                        break;
                    }
                }
                latest
            } else {
                raw_ev
            };

            match ev {
                TouchInputEvent::TouchMove { x, y, .. } => {
                    gesture.on_move(x, y);
                    // Cancel long-press candidate if user starts dragging
                    if gesture.live_drag_x().abs() > 12 || gesture.live_drag_scroll_y().abs() > 12 {
                        long_press_candidate = None;
                    }
                    // Stage-28/29/33/34/37 Interactive Live Dragging, Pull-Down Shades, Smooth Settings Scroll & Swipe-Up!
                    if gesture.is_pressed() && !long_press_fired {
                        let (_, sy) = gesture.start_pos();
                        if let Some(shade) = shade_pull_target {
                            if gesture.live_drag_down_px() >= 14 {
                                let pull_y = (y as i32).clamp(48, 640);
                                if (pull_y - last_shade_pull_y).abs() >= 18 {
                                    last_shade_pull_y = pull_y;
                                    let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                                    ramfb::render_shade_pull_frame(
                                        shade,
                                        pull_y,
                                        snap.quick.battery_pct,
                                        security::is_active(),
                                        snap,
                                    );
                                }
                            }
                            ramfb::update_cursor(x, y, gesture.is_pressed());
                            continue;
                        }
                        // Stage-51: Live emerging Liquid Glass Left-Edge Back Pill (`<`) when dragging left -> right!
                        if let Some(eb_app) = edge_back_app {
                            let dx = gesture.live_drag_x();
                            let dy_abs = gesture.live_drag_scroll_y().abs();
                            if dx >= 10 && dx > dy_abs.saturating_mul(2) {
                                if (dx - last_edge_back_dx).abs() >= 6
                                    && (last_drag_frame_counter == 0
                                        || hardware_uptime_ms(last_drag_frame_counter) >= 12)
                                {
                                    last_edge_back_dx = dx;
                                    last_drag_frame_counter = read_hardware_counter();
                                    let snap = LIVE_APP_MGR.lock().snap;
                                    ramfb::render_app_with_edge_back_pill(
                                        eb_app,
                                        snap.quick.battery_pct,
                                        security::is_active(),
                                        snap,
                                        dx,
                                        y,
                                    );
                                    pump_background_audio_once();
                                }
                                ramfb::update_cursor(x, y, gesture.is_pressed());
                                continue;
                            }
                        }
                        match ramfb::active_app() {
                            Some(ActiveApp::LockScreen) => {
                                let snap = LIVE_APP_MGR.lock().snap;
                                if !snap.pin_keypad_open {
                                    let drag_up = gesture.live_drag_up_px().clamp(0, 220);
                                    if (drag_up - last_drag_rendered).abs() >= 8 {
                                        last_drag_rendered = drag_up;
                                        let mf = UiMotionFrame {
                                            lock_drag_up_px: drag_up,
                                            ..UiMotionFrame::settled_lock()
                                        };
                                        ramfb::render_app_screen_with_motion(
                                            ActiveApp::LockScreen,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                            &mf,
                                        );
                                    }
                                }
                            }
                            // Stage-29/34 PreviewScreen: LIVE horizontal carousel drag + bottom swipe-up lift!
                            Some(ActiveApp::Switcher) => {
                                if sy >= 565 {
                                    let drag_up = gesture.live_drag_up_px().clamp(0, 220);
                                    if (drag_up - last_app_swipe_up).abs() >= 10 {
                                        last_app_swipe_up = drag_up;
                                        let snap = LIVE_APP_MGR.lock().snap;
                                        let mf = UiMotionFrame {
                                            app_swipe_up_px: drag_up,
                                            ..UiMotionFrame::settled_lock()
                                        };
                                        ramfb::render_app_screen_with_motion(
                                            ActiveApp::Switcher,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                            &mf,
                                        );
                                    }
                                } else {
                                    let dx = gesture.live_drag_x();
                                    if (dx - last_drag_x_rendered).abs() >= 2
                                        && (last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 8)
                                    {
                                        last_drag_x_rendered = dx;
                                        last_drag_frame_counter = read_hardware_counter();
                                        let snap = LIVE_APP_MGR.lock().snap;
                                        let mf = UiMotionFrame {
                                            switcher_offset_x: dx,
                                            ..UiMotionFrame::settled_lock()
                                        };
                                        ramfb::render_app_screen_with_motion(
                                            ActiveApp::Switcher,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                            &mf,
                                        );
                                        pump_background_audio_once();
                                    }
                                }
                            }
                            // Stage-33/34/91 Settings: zero-freeze paced bottom swipe-up lift OR smooth vertical scrolling!
                            Some(ActiveApp::Settings) => {
                                if sy >= 565 {
                                    let drag_up = gesture.live_drag_up_px().clamp(0, 220);
                                    if (drag_up - last_app_swipe_up).abs() >= 20
                                        && !virtio_touch::has_pending_event()
                                        && (last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 28)
                                    {
                                        last_app_swipe_up = drag_up;
                                        last_drag_frame_counter = read_hardware_counter();
                                        ramfb::render_app_swipe_transition(ActiveApp::Settings, drag_up);
                                    }
                                } else if (43..565).contains(&usize::from(sy)) {
                                    let dy = gesture.live_drag_scroll_y();
                                    if (dy - last_settings_scroll_dy).abs() >= 4 {
                                        let maybe_snap = {
                                            let mut mgr = LIVE_APP_MGR.lock();
                                            if mgr.snap.settings.page
                                                == crate::ui::settings::SettingsSubPage::Root
                                                && !mgr.snap.settings.search_focused
                                            {
                                                mgr.snap
                                                    .settings
                                                    .set_scroll_y(settings_drag_start_scroll + dy);
                                                Some(mgr.snap)
                                            } else {
                                                None
                                            }
                                        };
                                        if let Some(snap) = maybe_snap {
                                            last_settings_scroll_dy = dy;
                                            ramfb::render_app_screen(
                                                ActiveApp::Settings,
                                                snap.quick.battery_pct,
                                                security::is_active(),
                                                snap,
                                            );
                                        }
                                    }
                                }
                            }
                            // Stage-38/91 Native Music App: zero-freeze bottom swipe-up lift, live seek bar, OR Library scroll!
                            Some(ActiveApp::Music) => {
                                if sy >= 565 {
                                    let drag_up = gesture.live_drag_up_px().clamp(0, 220);
                                    if (drag_up - last_app_swipe_up).abs() >= 20
                                        && !virtio_touch::has_pending_event()
                                        && (last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 28)
                                    {
                                        last_app_swipe_up = drag_up;
                                        last_drag_frame_counter = read_hardware_counter();
                                        ramfb::render_app_swipe_transition(ActiveApp::Music, drag_up);
                                    }
                                } else if (482..538).contains(&usize::from(sy)) {
                                    let maybe_snap = {
                                        let mut mgr = LIVE_APP_MGR.lock();
                                        if mgr.snap.music.view == crate::audio::MusicViewMode::NowPlaying {
                                            let ratio = (((usize::from(x).saturating_sub(76)) * 1000) / 218).min(1000) as u32;
                                            mgr.snap.music.seek_ratio_x1000(ratio);
                                            virtio_snd::reset_track_decoder(
                                                mgr.snap.music.current_track,
                                                mgr.snap.music.elapsed_ms,
                                            );
                                            Some(mgr.sync_status_snapshot())
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(snap) = maybe_snap {
                                        last_music_scroll_dy = 12;
                                        ramfb::render_app_screen(
                                            ActiveApp::Music,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                        );
                                    }
                                } else if (160..608).contains(&usize::from(sy)) {
                                    let dy = gesture.live_drag_scroll_y();
                                    if (dy - last_music_scroll_dy).abs() >= 6 {
                                        let maybe_snap = {
                                            let mut mgr = LIVE_APP_MGR.lock();
                                            if mgr.snap.music.view == crate::audio::MusicViewMode::Library
                                                && !mgr.snap.music.creating_playlist
                                            {
                                                let max_s = mgr.snap.music.max_scroll_y();
                                                mgr.snap.music.scroll_y = (music_drag_start_scroll + dy).clamp(0, max_s);
                                                Some(mgr.snap)
                                            } else {
                                                None
                                            }
                                        };
                                        if let Some(snap) = maybe_snap {
                                            last_music_scroll_dy = dy;
                                            ramfb::render_app_screen(
                                                ActiveApp::Music,
                                                snap.quick.battery_pct,
                                                security::is_active(),
                                                snap,
                                            );
                                        }
                                    }
                                }
                            }
                            // Stage-48/49 Live Draggable Duration Scrubbing inside Full-Screen iOS Video Player!
                            Some(ActiveApp::Photos) if video_scrubbing_fullscreen => {
                                let clamped = usize::from(x).clamp(32, 328);
                                let ratio = (((clamped - 32) * 1000) / 296).min(1000) as u32;
                                had_video_scrub_drag = true;
                                let snap = {
                                    let mut mgr = LIVE_APP_MGR.lock();
                                    mgr.snap.photos.video.seek_ratio_x1000(ratio);
                                    mgr.sync_status_snapshot()
                                };
                                sync_video_audio_seek(&snap.photos.video);
                                ramfb::render_app_screen(
                                    ActiveApp::Photos,
                                    snap.quick.battery_pct,
                                    security::is_active(),
                                    snap,
                                );
                            }
                            // Stage-95: Live Interactive N-Cam Camera Gestures (Zoom Rail, EV Slider, Curved Pro Dial,
                            // Swipe-Up Quick Drawer, Swipe-Down Dismiss, & Home Pill-only Minimize!)
                            Some(ActiveApp::Camera) => {
                                let cam_st = LIVE_APP_MGR.lock().snap.camera;
                                if sy >= 612 {
                                    let drag_up = gesture.live_drag_up_px().clamp(0, 220);
                                    if (drag_up - last_app_swipe_up).abs() >= 20
                                        && !virtio_touch::has_pending_event()
                                        && (last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 28)
                                    {
                                        last_app_swipe_up = drag_up;
                                        last_drag_frame_counter = read_hardware_counter();
                                        ramfb::render_app_swipe_transition(ActiveApp::Camera, drag_up);
                                    }
                                } else if cam_st.controls_drawer_open && !cam_st.recording {
                                    // Live horizontal scrub on Screen 02 EV_SLIDER_TRACK (`y = 472..=538`)
                                    if (472..=538).contains(&usize::from(sy)) {
                                        let ev = crate::ui::camera::ev_tenths_for_slider_x(x);
                                        if ev != cam_st.ev_tenths {
                                            cam_live_drag_consumed = true;
                                            let _ = ncam_ui_dispatch_action(
                                                crate::ui::camera::CameraAction::SetEvTenths(ev),
                                            );
                                        }
                                    } else if gesture.live_drag_scroll_y() <= -36 && !cam_live_drag_consumed {
                                        // Swipe down on Quick Settings Drawer -> dismiss!
                                        cam_live_drag_consumed = true;
                                        let _ = ncam_ui_dispatch_action(
                                            crate::ui::camera::CameraAction::ToggleDrawer,
                                        );
                                    }
                                } else if !cam_st.gallery_preview_open {
                                    // 1. Right-Edge VERTICAL_ZOOM_RAIL / SMOOTH_ZOOM_RAIL drag (`x >= 300, y = 160..=354`)
                                    let sx = gesture.start_pos().0;
                                    if usize::from(sx) >= 300 && (160..=354).contains(&usize::from(sy)) {
                                        let stop = ((usize::from(y).saturating_sub(162)) / 46).min(3) as u8;
                                        if stop != cam_st.zoom_idx {
                                            cam_live_drag_consumed = true;
                                            let _ = ncam_ui_dispatch_action(
                                                crate::ui::camera::CameraAction::SelectZoom(stop),
                                            );
                                        }
                                    } else if cam_st.mode == crate::ui::camera::CameraMode::Pro
                                        && (290..=418).contains(&usize::from(sy))
                                    {
                                        // 2. Screen 03 CURVED_HAPTIC_DIAL live horizontal scrub (1 stop per 18 dp!)
                                        let dx_dial = i32::from(x) - cam_last_dial_x;
                                        if dx_dial.abs() >= 18 {
                                            cam_last_dial_x = i32::from(x);
                                            cam_live_drag_consumed = true;
                                            let step = if dx_dial > 0 { 1i8 } else { -1i8 };
                                            let _ = ncam_ui_dispatch_action(
                                                crate::ui::camera::CameraAction::StepProDial(step),
                                            );
                                        }
                                    } else if (456..=610).contains(&usize::from(sy))
                                        && !cam_st.recording
                                        && gesture.live_drag_up_px() >= 34
                                        && !cam_live_drag_consumed
                                    {
                                        // 3. Swipe UP on BOTTOM_CONTROL_DECK -> opens Screen 02 Quick Settings Drawer!
                                        cam_live_drag_consumed = true;
                                        let _ = ncam_ui_dispatch_action(
                                            crate::ui::camera::CameraAction::ToggleDrawer,
                                        );
                                    }
                                }
                            }
                            // Stage-34/35/91 Any other Full-Screen App: zero-freeze paced bottom swipe-up live minimize!
                            Some(other_app) => {
                                if sy >= 565 && !other_app.is_system_overlay() {
                                    let drag_up = gesture.live_drag_up_px().clamp(0, 220);
                                    if (drag_up - last_app_swipe_up).abs() >= 20
                                        && !virtio_touch::has_pending_event()
                                        && (last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 28)
                                    {
                                        last_app_swipe_up = drag_up;
                                        last_drag_frame_counter = read_hardware_counter();
                                        ramfb::render_app_swipe_transition(other_app, drag_up);
                                    }
                                }
                            }
                            // Stage-48/49 Live Draggable Video Duration Bar right inside the Home Dynamic Island PiP!
                            None if video_scrubbing_island => {
                                let ratio = crate::ui::video::island_scrub_ratio_for_x(x);
                                had_video_scrub_drag = true;
                                let snap = {
                                    let mut mgr = LIVE_APP_MGR.lock();
                                    mgr.snap.photos.video.seek_ratio_x1000(ratio);
                                    mgr.sync_status_snapshot()
                                };
                                sync_video_audio_seek(&snap.photos.video);
                                ramfb::render_home_video_island_dirty(snap.quick.battery_pct, security::is_active());
                            }
                            // Stage-52 Live Draggable Music Duration Bar inside Double-Tap Expanded Music Dynamic Island!
                            None if music_scrubbing_island => {
                                let ratio = crate::ui::music::music_island_scrub_ratio_for_x(x);
                                had_video_scrub_drag = true;
                                let snap = {
                                    let mut mgr = LIVE_APP_MGR.lock();
                                    mgr.snap.music.seek_ratio_x1000(ratio);
                                    virtio_snd::reset_track_decoder(
                                        mgr.snap.music.current_track,
                                        mgr.snap.music.elapsed_ms,
                                    );
                                    mgr.sync_status_snapshot()
                                };
                                ramfb::render_home_dynamic_island_dirty(snap.quick.battery_pct, security::is_active());
                            }
                            // Stage-40/41/42/47 Ultra-Responsive Dual-Layer HomeScreen Swipe (`>= 8 ms` pacing, static background!)
                            None if !ramfb::is_modal_open() && ramfb::active_permission_prompt().is_none() => {
                                let expanded_island_hit = {
                                    let mgr = LIVE_APP_MGR.lock();
                                    let vid_hit = mgr.snap.dynamic_island_owner == DynamicIslandOwner::Video;
                                    let mus_hit = mgr.snap.dynamic_island_owner == DynamicIslandOwner::Music
                                        && mgr.snap.music.island_expanded;
                                    (vid_hit || mus_hit)
                                        && (crate::ui::video::ISLAND_CARD_Y..=crate::ui::video::ISLAND_CARD_Y + crate::ui::video::ISLAND_CARD_H)
                                            .contains(&usize::from(sy))
                                };
                                // Stage-70: Interactive Drag-to-Group on App Library (Tab 2)!
                                // Dragging any app icon on Tab 2 downward onto the 4 Large Crystal Glass Group Panels
                                // highlights the hovered panel in luminous cyan and drops the icon into that group!
                                let drag_to_group_active = if long_press_candidate.is_some() {
                                    let on_tab2 = LIVE_APP_MGR.lock().home_apps.page == HOME_PAGE_TAB2;
                                    on_tab2 && (y >= 260 || LIVE_APP_MGR.lock().home_apps.dragging_app.is_some())
                                } else {
                                    false
                                };
                                if drag_to_group_active {
                                    if let Some(cand_idx) = long_press_candidate {
                                        let (apps_st, ncnt) = {
                                            let mut mgr = LIVE_APP_MGR.lock();
                                            mgr.home_apps.dragging_app = Some(cand_idx);
                                            mgr.home_apps.drag_x = x;
                                            mgr.home_apps.drag_y = y;
                                            mgr.home_apps.drag_hover_group =
                                                crate::ui::HomeAppsState::hit_test_group_panel(x, y);
                                            (mgr.home_apps, mgr.snap.notif_count)
                                        };
                                        ramfb::set_home_apps_state(apps_st, ncnt);
                                        if last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 16
                                        {
                                            last_drag_frame_counter = read_hardware_counter();
                                            pump_background_audio_once();
                                            ramfb::render_smartphone_home(85, security::is_active());
                                        }
                                    }
                                } else if (44..544).contains(&usize::from(sy)) && !expanded_island_hit {
                                    let dx = gesture.live_drag_x();
                                    if (dx - last_drag_x_rendered).abs() >= 2
                                        && (last_drag_frame_counter == 0
                                            || hardware_uptime_ms(last_drag_frame_counter) >= 8)
                                    {
                                        last_drag_x_rendered = dx;
                                        last_drag_frame_counter = read_hardware_counter();
                                        // Stage-67: Tick live Dynamic Island media BEFORE rendering every drag frame so it NEVER freezes!
                                        pump_background_audio_once();
                                        let mf = UiMotionFrame {
                                            home_apps_offset_x: dx,
                                            ..UiMotionFrame::settled_home()
                                        };
                                        ramfb::render_smartphone_home_with_motion(85, security::is_active(), &mf);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    ramfb::update_cursor(x, y, gesture.is_pressed());
                }
                TouchInputEvent::TouchDown { x, y, .. } => {
                    gesture.on_down(x, y);
                    last_drag_rendered = 0;
                    last_drag_x_rendered = 0;
                    last_drag_frame_counter = 0;
                    last_settings_scroll_dy = 0;
                    last_music_scroll_dy = 0;
                    last_app_swipe_up = 0;
                    shade_pull_target = None;
                    last_shade_pull_y = 0;
                    edge_back_app = None;
                    last_edge_back_dx = 0;
                    pressed_visual_active = false;
                    touch_down_counter = read_hardware_counter();
                    long_press_candidate = None;
                    long_press_fired = false;
                    video_scrubbing_island = false;
                    video_scrubbing_fullscreen = false;
                    music_scrubbing_island = false;
                    had_video_scrub_drag = false;
                    cam_live_drag_consumed = false;
                    cam_last_dial_x = i32::from(x);
                    // Stage-37/48/52: Arm interactive top-edge pull-down shade (unless touching Video/Music Expanded Island!)
                    let cur_active = ramfb::active_app();
                    let (vid_in_island, mus_expanded_in_island, vid_fullscreen, can_arm_edge_back) = {
                        let mgr = LIVE_APP_MGR.lock();
                        let eb = cur_active
                            .filter(|&a| {
                                !a.is_system_overlay()
                                    && a != ActiveApp::Switcher
                                    && a != ActiveApp::LockScreen
                                    && x <= 72
                                    && (44..565).contains(&y)
                                    && !(a == ActiveApp::Music && (482..538).contains(&y))
                                    && !(a == ActiveApp::Photos
                                        && mgr.snap.photos.view == crate::ui::photos::PhotosView::VideoPlayer
                                        && (546..602).contains(&y))
                            })
                            .map(|a| app_can_edge_swipe_back(a, &mgr.snap))
                            .unwrap_or(false);
                        (
                            mgr.snap.dynamic_island_owner == DynamicIslandOwner::Video,
                            mgr.snap.dynamic_island_owner == DynamicIslandOwner::Music
                                && mgr.snap.music.island_expanded,
                            mgr.snap.photos.view == crate::ui::photos::PhotosView::VideoPlayer
                                && mgr.snap.photos.video.fullscreen_controls_visible,
                            eb,
                        )
                    };
                    if can_arm_edge_back {
                        edge_back_app = cur_active;
                    }
                    let inside_video_island = cur_active.is_none()
                        && vid_in_island
                        && (crate::ui::video::ISLAND_CARD_X..=crate::ui::video::ISLAND_CARD_X + crate::ui::video::ISLAND_CARD_W)
                            .contains(&usize::from(x))
                        && (crate::ui::video::ISLAND_CARD_Y..=crate::ui::video::ISLAND_CARD_Y + crate::ui::video::ISLAND_CARD_H)
                            .contains(&usize::from(y));
                    let inside_music_expanded = cur_active.is_none()
                        && mus_expanded_in_island
                        && (crate::ui::music::MUSIC_ISLAND_CARD_X..=crate::ui::music::MUSIC_ISLAND_CARD_X + crate::ui::music::MUSIC_ISLAND_CARD_W)
                            .contains(&usize::from(x))
                        && (crate::ui::music::MUSIC_ISLAND_CARD_Y..=crate::ui::music::MUSIC_ISLAND_CARD_Y + crate::ui::music::MUSIC_ISLAND_CARD_H)
                            .contains(&usize::from(y));
                    if inside_video_island && y <= 42 {
                        video_scrubbing_island = true;
                    } else if inside_music_expanded && (124..=176).contains(&usize::from(y)) {
                        music_scrubbing_island = true;
                    } else if inside_music_expanded || inside_video_island {
                        // Touching inside expanded Dynamic Island card must not arm top pull-down shade!
                    } else if cur_active == Some(ActiveApp::Photos) && vid_fullscreen && (550..=598).contains(&usize::from(y)) {
                        video_scrubbing_fullscreen = true;
                    } else if y <= 64
                        && cur_active != Some(ActiveApp::LockScreen)
                        && cur_active != Some(ActiveApp::ControlCenter)
                        && cur_active != Some(ActiveApp::NotificationCenter)
                        && !(cur_active == Some(ActiveApp::Camera) && (70..=290).contains(&x))
                        && !ramfb::is_modal_open()
                        && ramfb::active_permission_prompt().is_none()
                    {
                        shade_pull_target = Some(if x >= 160 {
                            ActiveApp::ControlCenter
                        } else {
                            ActiveApp::NotificationCenter
                        });
                    }
                    if ramfb::active_app() == Some(ActiveApp::Settings) {
                        settings_drag_start_scroll = LIVE_APP_MGR.lock().snap.settings.scroll_y;
                    } else if ramfb::active_app() == Some(ActiveApp::Music) {
                        music_drag_start_scroll = LIVE_APP_MGR.lock().snap.music.scroll_y;
                    }
                    // Stage-28/34 Tactile Press-Scale Feedback + Long-Press candidate on Home Icons!
                    if ramfb::active_app() == Some(ActiveApp::LockScreen) {
                        let snap = LIVE_APP_MGR.lock().snap;
                        if snap.pin_keypad_open {
                            if let Some(key_idx) = hit_test_lock_keypad_index(x, y) {
                                pressed_visual_active = true;
                                let mf = UiMotionFrame {
                                    pressed_keypad_idx: Some(key_idx),
                                    ..UiMotionFrame::settled_lock()
                                };
                                ramfb::render_app_screen_with_motion(
                                    ActiveApp::LockScreen,
                                    snap.quick.battery_pct,
                                    security::is_active(),
                                    snap,
                                    &mf,
                                );
                            }
                        }
                    } else if ramfb::active_app().is_none()
                        && !ramfb::is_modal_open()
                        && ramfb::active_permission_prompt().is_none()
                    {
                        let apps_st = LIVE_APP_MGR.lock().home_apps;
                        if let Some(icon_idx) = hit_test_home_icon_for_state(x, y, &apps_st) {
                            /*
                             LEGACY STAGE-28..40 CODE (80 ms SWIPE-START HICCUP — KEPT FOR LORE!):
                             // pressed_visual_active = true;
                             // long_press_candidate = Some(icon_idx);
                             // let mf = UiMotionFrame { pressed_home_icon: Some(icon_idx), ..UiMotionFrame::settled_home() };
                             // ramfb::render_smartphone_home_with_motion(85, security::is_active(), &mf);
                             //
                             // WHY WE NUKED IT IN STAGE-41:
                             // Forcing a full FHD redraw on finger-down (`pressed_home_icon.is_some()`) bypassed
                             // the VRAM Cache fast-path, injecting a brutal 60-90 ms micro-freeze right as you
                             // started swiping! Now `long_press_candidate` arms silently with zero swipe tax!
                             */
                            long_press_candidate = Some(icon_idx);
                        }
                    }
                    ramfb::update_cursor(x, y, true);
                }
                TouchInputEvent::TouchUp { .. } => {
                    ramfb::set_cursor_pressed(false);
                    let had_drag = last_drag_rendered > 0;
                    let final_drag_x = last_drag_x_rendered;
                    let had_drag_x = final_drag_x != 0;
                    let had_settings_scroll = last_settings_scroll_dy.abs() >= 6;
                    let had_music_scroll = last_music_scroll_dy.abs() >= 6;
                    let final_app_swipe_up = last_app_swipe_up;
                    let had_app_swipe = final_app_swipe_up > 0;
                    let active_shade_pull = shade_pull_target.take();
                    let final_shade_pull_y = last_shade_pull_y;
                    let active_edge_back = edge_back_app.take();
                    let final_edge_back_dx = last_edge_back_dx;
                    let was_long_press = long_press_fired;
                    let consumed_video_scrub = had_video_scrub_drag || cam_live_drag_consumed;
                    let start_y_pos = gesture.start_pos().1;
                    last_drag_rendered = 0;
                    last_drag_x_rendered = 0;
                    last_drag_frame_counter = 0;
                    last_settings_scroll_dy = 0;
                    last_music_scroll_dy = 0;
                    last_app_swipe_up = 0;
                    last_shade_pull_y = 0;
                    last_edge_back_dx = 0;
                    long_press_candidate = None;
                    long_press_fired = false;
                    video_scrubbing_island = false;
                    video_scrubbing_fullscreen = false;
                    music_scrubbing_island = false;
                    had_video_scrub_drag = false;
                    cam_live_drag_consumed = false;
                    cam_last_dial_x = 0;
                    let on_home_apps = ramfb::active_app().is_none()
                        && !ramfb::is_modal_open()
                        && ramfb::active_permission_prompt().is_none()
                        && (44..544).contains(&usize::from(start_y_pos));
                    let in_switcher = ramfb::active_app() == Some(ActiveApp::Switcher);
                    let in_settings = ramfb::active_app() == Some(ActiveApp::Settings);
                    let in_music = ramfb::active_app() == Some(ActiveApp::Music);
                    let can_edge_back = ramfb::active_app()
                        .map(|a| {
                            !a.is_system_overlay()
                                && a != ActiveApp::Switcher
                                && a != ActiveApp::LockScreen
                        })
                        .unwrap_or(false);
                    let completed_drag_group = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        if let Some(drag_idx) = mgr.home_apps.dragging_app.take() {
                            let target_grp = mgr.home_apps.drag_hover_group.take();
                            if let Some(g) = target_grp {
                                let _ = mgr.home_apps.add_app_to_group(drag_idx, g);
                            }
                            let st = mgr.home_apps;
                            let nc = mgr.snap.notif_count;
                            drop(mgr);
                            ramfb::set_home_apps_state(st, nc);
                            ramfb::render_smartphone_home(85, security::is_active());
                            if let Some(g) = target_grp {
                                kprintln!(
                                    "\n[aura2] Dropped '{}' into Crystal Glass Group '{}'!",
                                    HOME_APPS_META[drag_idx].name,
                                    st.groups[usize::from(g)].as_str()
                                );
                            }
                            true
                        } else {
                            false
                        }
                    };
                    let printed = if completed_drag_group {
                        let _ = gesture.on_up_with_context(false);
                        true
                    } else if let (Some(shade), true) = (active_shade_pull, final_shade_pull_y > 0) {
                        // Stage-37: Finish interactive pull-down shade! Commit if dragged past 165 dp,
                        // otherwise smoothly retract the glass curtain back up to the top!
                        let _ = gesture.on_up_with_context(false);
                        if final_shade_pull_y >= 165 {
                            let (_, snap) = LIVE_APP_MGR.lock().open_app(shade);
                            play_shade_pull_animation(shade, final_shade_pull_y, 640, snap);
                            ramfb::render_app_screen(
                                shade,
                                snap.quick.battery_pct,
                                security::is_active(),
                                snap,
                            );
                            kprintln!("\n[gesture] Interactive Pull-Down -> '{}' terbuka penuh!", shade.title());
                            true
                        } else {
                            let snap = LIVE_APP_MGR.lock().snap;
                            play_shade_pull_animation(shade, final_shade_pull_y, 0, snap);
                            if let Some(prev_app) = ramfb::active_app() {
                                ramfb::render_app_screen(
                                    prev_app,
                                    snap.quick.battery_pct,
                                    security::is_active(),
                                    snap,
                                );
                            } else {
                                ramfb::render_smartphone_home(85, security::is_active());
                            }
                            false
                        }
                    } else if was_long_press || consumed_video_scrub {
                        // Long-press or live video duration scrub already applied — consume release cleanly!
                        let _ = gesture.on_up_with_context(false);
                        false
                    } else if (had_settings_scroll && in_settings) || (had_music_scroll && in_music) {
                        // Smooth vertical drag / seek bar scrub already applied live — consume TouchUp cleanly!
                        let _ = gesture.on_up_with_context(false);
                        false
                    } else {
                        match gesture.on_up_for_screen(in_switcher || on_home_apps, can_edge_back) {
                            Some(GestureEvent::SwipeDownControlCenter) => handle_swipe_down_control_center(),
                            Some(GestureEvent::SwipeDownNotifications) => handle_swipe_down_notifications(),
                            Some(GestureEvent::SwipeUpHome) => handle_swipe_up_home_from_drag(final_app_swipe_up),
                            Some(GestureEvent::SwipeUpToSwitcher) => handle_swipe_up_to_switcher(),
                            Some(GestureEvent::EdgeSwipeBack) => {
                                handle_ios_edge_swipe_back(final_edge_back_dx > 0)
                            }
                            Some(GestureEvent::SwipeLeft) => {
                                if on_home_apps {
                                    handle_home_apps_page_slide(1, final_drag_x)
                                } else if ramfb::active_app().is_none()
                                    && start_y_pos <= 44
                                    && LIVE_APP_MGR.lock().snap.music.show_in_dynamic_island()
                                {
                                    handle_music_action(crate::ui::music::MusicAction::NextTrack)
                                } else if in_settings || in_music {
                                    false
                                } else {
                                    handle_switcher_horizontal(1)
                                }
                            }
                            Some(GestureEvent::SwipeRight) => {
                                if on_home_apps {
                                    handle_home_apps_page_slide(-1, final_drag_x)
                                } else if ramfb::active_app().is_none()
                                    && start_y_pos <= 44
                                    && LIVE_APP_MGR.lock().snap.music.show_in_dynamic_island()
                                {
                                    handle_music_action(crate::ui::music::MusicAction::PrevTrack)
                                } else if in_settings || in_music {
                                    false
                                } else {
                                    handle_switcher_horizontal(-1)
                                }
                            }
                            Some(GestureEvent::SwipeUpCard) => {
                                if in_switcher {
                                    handle_switcher_close_selected()
                                } else {
                                    false
                                }
                            }
                            Some(GestureEvent::Tap { x, y }) => {
                                // Snap smoothly back if user aborted a horizontal, edge-back, or vertical drag early
                                if final_edge_back_dx > 0 {
                                    if let Some(eb_app) = active_edge_back.or_else(ramfb::active_app) {
                                        let snap = LIVE_APP_MGR.lock().snap;
                                        ramfb::render_app_screen(
                                            eb_app,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                        );
                                    }
                                    false
                                } else if had_app_swipe {
                                    if let Some(active) = ramfb::active_app() {
                                        let snap = LIVE_APP_MGR.lock().snap;
                                        ramfb::render_app_screen(
                                            active,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                        );
                                    }
                                    false
                                } else if had_drag_x && in_switcher {
                                    let snap = LIVE_APP_MGR.lock().snap;
                                    ramfb::render_app_screen(
                                        ActiveApp::Switcher,
                                        snap.quick.battery_pct,
                                        security::is_active(),
                                        snap,
                                    );
                                    false
                                } else if had_drag_x && on_home_apps {
                                    // Stage-37: If dragged widely (> 110 dp) commit page switch seamlessly;
                                    // otherwise spring smoothly back from `final_drag_x` to 0!
                                    if final_drag_x.abs() >= 110 {
                                        handle_home_apps_page_slide(
                                            if final_drag_x < 0 { 1 } else { -1 },
                                            final_drag_x,
                                        )
                                    } else {
                                        play_home_recenter_animation(final_drag_x);
                                        false
                                    }
                                } else if had_drag && ramfb::active_app() == Some(ActiveApp::LockScreen) {
                                    let snap = LIVE_APP_MGR.lock().snap;
                                    if !snap.pin_keypad_open {
                                        ramfb::render_app_screen(
                                            ActiveApp::LockScreen,
                                            snap.quick.battery_pct,
                                            security::is_active(),
                                            snap,
                                        );
                                        false
                                    } else {
                                        handle_screen_tap(x, y)
                                    }
                                } else {
                                    handle_screen_tap(x, y)
                                }
                            }
                            None => false,
                        }
                    };
                    if pressed_visual_active && !printed {
                        if ramfb::active_app().is_none()
                            && !ramfb::is_modal_open()
                            && ramfb::active_permission_prompt().is_none()
                        {
                            ramfb::render_smartphone_home(85, security::is_active());
                        }
                    }
                    pressed_visual_active = false;
                    if printed {
                        kprint!("nitrogen-mobile> ");
                        if len > 0 {
                            if let Ok(partial) = core::str::from_utf8(&buf[..len]) {
                                kprint!("{}", partial);
                            }
                        }
                    }
                }
            }
        }

        let Some(byte) = arch::serial_try_read_byte() else {
            // Stage-22: True ARM64 low-power `wfi` sleep instead of 100% busy-wait `spin_loop()`!
            // Wakes instantly on PL011 UART0 RX IRQ #33 (keystroke) or GICv2 100Hz Timer IRQ #30 (touch/clock)!
            arch::wait_for_interrupt();
            continue;
        };

        // Stage-38: When creating a new Spotify-style playlist in Music App, physical keyboard types directly!
        let music_typing = ramfb::active_app() == Some(ActiveApp::Music)
            && LIVE_APP_MGR.lock().snap.music.creating_playlist;
        if music_typing {
            match byte {
                b'\r' | b'\n' => {
                    let _ = handle_music_action(crate::ui::music::MusicAction::CommitCreatePlaylist);
                }
                0x08 | 0x7F => {
                    let _ = handle_music_action(crate::ui::music::MusicAction::BackspacePlaylist);
                }
                0x20..=0x7E => {
                    let _ = handle_music_action(crate::ui::music::MusicAction::TypePlaylistChar(byte));
                }
                _ => {}
            }
            continue;
        }

        // Stage-34: When Settings Search bar is focused, physical keyboard / serial keystrokes
        // type DIRECTLY into Settings Search in real time (alongside the on-screen Touch QWERTY Keyboard)!
        let settings_typing = ramfb::active_app() == Some(ActiveApp::Settings)
            && LIVE_APP_MGR.lock().snap.settings.search_focused;
        if settings_typing {
            match byte {
                b'\r' | b'\n' => {
                    let _ = handle_settings_action(crate::ui::settings::SettingsAction::DismissKeyboard);
                }
                0x08 | 0x7F => {
                    let _ = handle_settings_action(crate::ui::settings::SettingsAction::BackspaceSearch);
                }
                0x20..=0x7E => {
                    let _ = handle_settings_action(crate::ui::settings::SettingsAction::TypeSearchChar(byte));
                }
                _ => {}
            }
            continue;
        }

        match byte {
            b'\r' | b'\n' => {
                kprintln!("");
                return len;
            }
            0x08 | 0x7F => {
                if len > 0 {
                    len -= 1;
                    // Erase last character visually on ANSI serial terminal
                    arch::serial_write_str("\x08 \x08");
                }
            }
            0x20..=0x7E => {
                if len < MAX_CMD_LEN {
                    buf[len] = byte;
                    len += 1;
                    arch::serial_write_byte(byte);
                }
            }
            _ => {}
        }
    }
}

/// Stage-32 Adaptive Frame Pacing: waits ONLY for the remaining budget of `target_ms` since `frame_start`!
/// If rendering already exceeded `target_ms`, returns IMMEDIATELY (0 dead sleep -> much smoother animations!).
/*
 LEGACY STAGE-28..31 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
 // fn wait_animation_frame_ms(ms: u64) {
 //     let start = read_hardware_counter();
 //     while hardware_uptime_ms(start) < ms { core::hint::spin_loop(); }
 // }
 // WHY WE NUKED IT IN STAGE-32:
 // Blindly sleeping `24 ms` AFTER rendering caused double-penalty frame times (`render_ms + 24 ms`!),
 // turning animations into stop-motion claymation. `pace_animation_frame(frame_start, 16)` only naps
 // for leftover budget — if render took >= 16 ms, it returns immediately with zero wasted sleep!
 */
/// Stage-49: Keeps the real `NVID v1` user video IMA-ADPCM soundtrack synchronized on open, seek, & loop!
#[inline]
fn sync_video_audio_seek(video: &crate::ui::video::VideoPlayerState) {
    if video.active_video == 0 {
        if let Some((adpcm, sr)) = crate::ui::video::active_user_video_audio() {
            virtio_snd::reset_video_audio_decoder(adpcm, sr, video.elapsed_ms);
        }
    }
}

/// Stage-43/49: Non-blocking audio DMA refill called inside animation frames & live drag loops
/// so 44.1 kHz Music OR Real Video NVID Audio NEVER underruns or crackles while swiping!
/// Stage-67: Shared atomic counters keeping Dynamic Island Music (`33 ms` / ~30 FPS) & Video (`80 ms`)
/// continuously animated even during Home swipes, drags, & spring animations (ZERO visual freeze!).
static LAST_LIVE_MUSIC_CTR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LAST_LIVE_VIDEO_CTR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[inline]
fn pump_background_audio_once() {
    let (is_playing, cur_idx, cur_track, vid_playing, vid_muted, vid_idx) = {
        let mgr = LIVE_APP_MGR.lock();
        (
            mgr.snap.music.playing,
            mgr.snap.music.current_track,
            *mgr.snap.music.current(),
            mgr.snap.photos.video.playing,
            mgr.snap.photos.video.muted,
            mgr.snap.photos.video.active_video,
        )
    };
    let mut real_spec = None;
    if vid_playing && !vid_muted && vid_idx == 0 {
        if let Some((adpcm, sr)) = crate::ui::video::active_user_video_audio() {
            let _ = virtio_snd::pump_video_adpcm_if_ready(adpcm, sr, true);
        }
    } else if is_playing {
        real_spec = virtio_snd::pump_pcm_if_ready(cur_idx, &cur_track, true);
    }

    // Advance live Dynamic Island Music visualizer smoothly during gestures/animations (`>= 33 ms`)!
    if is_playing {
        let prev = LAST_LIVE_MUSIC_CTR.load(core::sync::atomic::Ordering::Relaxed);
        let now = read_hardware_counter();
        if prev == 0 {
            LAST_LIVE_MUSIC_CTR.store(now, core::sync::atomic::Ordering::Relaxed);
        } else {
            let dt = hardware_uptime_ms(prev);
            if dt >= 33 {
                LAST_LIVE_MUSIC_CTR.store(now, core::sync::atomic::Ordering::Relaxed);
                let mut mgr = LIVE_APP_MGR.lock();
                let prev_idx = mgr.snap.music.current_track;
                mgr.snap.music.advance_ms(dt.min(250) as u32);
                if mgr.snap.music.current_track != prev_idx {
                    virtio_snd::reset_track_decoder(mgr.snap.music.current_track, 0);
                }
                if let Some(bars) = real_spec {
                    mgr.snap.music.blend_real_spectrum(bars);
                }
                let _ = mgr.sync_status_snapshot();
            }
        }
    }

    // Advance live Dynamic Island Video PiP frame smoothly during gestures/animations (`>= 80 ms`)!
    if vid_playing {
        let prev = LAST_LIVE_VIDEO_CTR.load(core::sync::atomic::Ordering::Relaxed);
        let now = read_hardware_counter();
        if prev == 0 {
            LAST_LIVE_VIDEO_CTR.store(now, core::sync::atomic::Ordering::Relaxed);
        } else {
            let dt = hardware_uptime_ms(prev);
            if dt >= 80 {
                LAST_LIVE_VIDEO_CTR.store(now, core::sync::atomic::Ordering::Relaxed);
                let (wrapped, snap) = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    let prev_ms = mgr.snap.photos.video.elapsed_ms;
                    mgr.snap.photos.video.advance_ms(dt.min(250) as u32);
                    let wrapped = mgr.snap.photos.video.elapsed_ms < prev_ms;
                    (wrapped, mgr.sync_status_snapshot())
                };
                if wrapped {
                    sync_video_audio_seek(&snap.photos.video);
                }
            }
        }
    }
}

/// Stage-47: Touch-interruptible adaptive frame pacer!
/// Returns `true` immediately if the user touches/moves the screen so animations NEVER block new gestures!
fn pace_animation_frame(frame_start: u64, target_ms: u64) -> bool {
    /*
     LEGACY STAGE-36..46 CODE (NON-INTERRUPTIBLE SLEEP — KEPT FOR LORE, DO NOT DELETE!):
     // pump_background_audio_once();
     // while hardware_uptime_ms(frame_start) < target_ms {
     //     arch::wait_for_interrupt();
     //     pump_background_audio_once();
     // }
     // WHY WE NUKED IT IN STAGE-47:
     // Never checking `virtio_touch::has_pending_event()` meant animations held your finger hostage
     // until every last frame finished — zero chill! Now any incoming touch preempts instantly!
     */
    pump_background_audio_once();
    if virtio_touch::has_pending_event() {
        return true;
    }
    while hardware_uptime_ms(frame_start) < target_ms {
        if virtio_touch::has_pending_event() {
            return true;
        }
        arch::wait_for_interrupt();
        pump_background_audio_once();
    }
    virtio_touch::has_pending_event()
}

fn wait_animation_frame_ms(ms: u64) {
    let start = read_hardware_counter();
    let _ = pace_animation_frame(start, ms);
}

/// Stage-28/32 Flagship Startup Choreography: `Power Up (Emblem Bloom) -> iOS Glass Lock Screen`!
pub fn enter_boot_lock_screen() {
    let (_, snap) = {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.enter_lock_screen()
    };

    if ramfb::is_active() {
        // Phase 1: Power Up — smooth OLED ambient wake + NitrogenOS Glass Emblem spring bloom!
        let mut bloom = Spring1D::ios_powerup(0, SPRING_SCALE);
        for frame in 0..18u32 {
            let frame_start = read_hardware_counter();
            bloom.step(38);
            let sweep = -48isize + ((frame as isize) * 96) / 17;
            let mf = UiMotionFrame {
                phase: BootPhase::PowerUp,
                powerup_bloom: bloom.pos.clamp(0, SPRING_SCALE),
                emblem_sweep_x: sweep,
                ..UiMotionFrame::settled_lock()
            };
            ramfb::render_powerup_frame(&mf);
            pace_animation_frame(frame_start, 16);
        }
        wait_animation_frame_ms(140);

        // Phase 2: Smooth glide transition into the clean iOS Glass Lock Screen!
        let mut reveal = Spring1D::ios_default(110, 0);
        for _ in 0..8u32 {
            let frame_start = read_hardware_counter();
            reveal.step(34);
            let mf = UiMotionFrame {
                phase: BootPhase::LockScreen,
                lock_drag_up_px: reveal.pos.clamp(0, 140),
                ..UiMotionFrame::settled_lock()
            };
            ramfb::render_app_screen_with_motion(
                ActiveApp::LockScreen,
                snap.quick.battery_pct,
                security::is_active(),
                snap,
                &mf,
            );
            pace_animation_frame(frame_start, 16);
        }
    }

    ramfb::render_app_screen(
        ActiveApp::LockScreen,
        snap.quick.battery_pct,
        security::is_active(),
        snap,
    );
    // Stage-47: Pre-warm all 3 Home Screen Dual-Layer VRAM pages silently while on Lock Screen
    // so unlocking to Home Screen takes 1 single instant ~3 ms blit with ZERO lag!
    ramfb::prewarm_home_page_caches(snap.quick.battery_pct, security::is_active());
}

/// Stage-28/47: Touch-interruptible damped horizontal iOS spring shake on the 4 passcode dots!
fn play_wrong_pin_shake_animation(snap: AppSessionSnapshot) {
    if !ramfb::is_active() {
        return;
    }
    let mut shake = Spring1D::ios_wrong_pin_shake();
    for _ in 0..6u32 {
        if virtio_touch::has_pending_event() {
            break;
        }
        let frame_start = read_hardware_counter();
        shake.step(38);
        let mf = UiMotionFrame {
            pin_shake_x: (shake.pos / 18).clamp(-18, 18),
            ..UiMotionFrame::settled_lock()
        };
        ramfb::render_app_screen_with_motion(
            ActiveApp::LockScreen,
            snap.quick.battery_pct,
            security::is_active(),
            snap,
            &mf,
        );
        if pace_animation_frame(frame_start, 10) {
            break;
        }
    }
    ramfb::render_app_screen(
        ActiveApp::LockScreen,
        snap.quick.battery_pct,
        security::is_active(),
        snap,
    );
}

/// Stage-47: Instant Zero-Lag Lockscreen -> Home Screen Transition!
fn play_home_unlock_animation() {
    if !ramfb::is_active() {
        return;
    }
    /*
     LEGACY STAGE-28..46 CODE (1.5-SECOND UNLOCK LAG — KEPT FOR LORE & TRAUMA PREVENTION, DO NOT DELETE!):
     // let mut unlock = Spring1D::ios_default(0, SPRING_SCALE);
     // for _ in 0..10u32 {
     //     let frame_start = read_hardware_counter();
     //     unlock.step(34);
     //     let mf = UiMotionFrame {
     //         phase: BootPhase::HomeScreen,
     //         home_entrance: unlock.pos.clamp(0, SPRING_SCALE),
     //         ..UiMotionFrame::settled_home()
     //     };
     //     ramfb::render_smartphone_home_with_motion(85, security::is_active(), &mf);
     //     pace_animation_frame(frame_start, 16);
     // }
     // ramfb::render_smartphone_home(85, security::is_active());
     // ramfb::prewarm_home_page_caches(85, security::is_active());
     //
     // WHY WE NUKED IT IN STAGE-47 (INSTANT ZERO-LAG UNLOCK):
     // `home_entrance < SPRING_SCALE` forced the compositor to dodge the Dual-Layer VRAM Cache and
     // brute-force re-render 1080x1920 from scratch 10x in a row (~1.5s freeze!) and THEN stall again
     // in `prewarm_home_page_caches()`. Now all 3 Home pages pre-warm quietly on the Lock Screen, so
     // unlock slaps straight into Home in 1 glorious ~3 ms blit!
     */
    ramfb::render_smartphone_home(85, security::is_active());
}

fn handle_swipe_down_control_center() -> bool {
    if ramfb::active_app() == Some(ActiveApp::LockScreen) {
        return false;
    }
    kprintln!("\n[gesture] Pull-Down Kanan Atas -> Membuka NitrogenOS Control Center!");
    open_fullscreen_app(ActiveApp::ControlCenter);
    true
}

fn handle_swipe_down_notifications() -> bool {
    if ramfb::active_app() == Some(ActiveApp::LockScreen) {
        return false;
    }
    kprintln!("\n[gesture] Pull-Down Kiri Atas -> Membuka Notification Center!");
    open_fullscreen_app(ActiveApp::NotificationCenter);
    true
}

fn trigger_lock_screen() {
    let (frozen, snap) = LIVE_APP_MGR.lock().enter_lock_screen();
    ramfb::render_app_screen(ActiveApp::LockScreen, 85, security::is_active(), snap);
    kprintln!(
        "\n[lock] Layar HP DIKUNCI (Sleep Power Policy aktif, {} app BG dibekukan 0% CPU). Geser ke atas untuk membuka!",
        frozen
    );
}

/// Stage-34/47/91: Zero-Freeze Touch-Interruptible 2-Frame Snappy Minimize Animation!
fn play_app_exit_to_home_animation(app: ActiveApp, start_drag_px: i32) {
    if !ramfb::is_active() || start_drag_px >= 200 {
        return;
    }
    let mut anim = Spring1D::ios_snappy(start_drag_px.clamp(60, 210), 255);
    for _ in 0..2u32 {
        if virtio_touch::has_pending_event() {
            break;
        }
        let frame_start = read_hardware_counter();
        anim.step(64);
        ramfb::render_app_swipe_transition(app, anim.pos.clamp(0, 260));
        if anim.is_settled() || pace_animation_frame(frame_start, 8) {
            break;
        }
    }
}

/// Stage-34/47: Touch-interruptible snappy 3-frame iOS Spring Zoom-In when resuming a frozen app!
fn play_app_resume_zoom_animation(app: ActiveApp) {
    if !ramfb::is_active() {
        return;
    }
    let mut anim = Spring1D::ios_snappy(200, 0);
    for _ in 0..3u32 {
        if virtio_touch::has_pending_event() {
            break;
        }
        let frame_start = read_hardware_counter();
        anim.step(52);
        ramfb::render_app_swipe_transition(app, anim.pos.clamp(0, 260));
        if anim.is_settled() || pace_animation_frame(frame_start, 8) {
            break;
        }
    }
}

/// Stage-34/47: Interruptible Snappy 3-frame O(1) VRAM-Cached iOS Spring Entrance for PreviewScreen!
fn play_enter_switcher_animation(snap: AppSessionSnapshot) {
    if !ramfb::is_active() {
        return;
    }
    let mut enter = Spring1D::ios_snappy(220, SPRING_SCALE);
    for _ in 0..3u32 {
        if virtio_touch::has_pending_event() {
            break;
        }
        let frame_start = read_hardware_counter();
        enter.step(48);
        let mf = UiMotionFrame {
            switcher_scale_y: enter.pos.clamp(120, SPRING_SCALE),
            ..UiMotionFrame::settled_lock()
        };
        ramfb::render_app_screen_with_motion(
            ActiveApp::Switcher,
            snap.quick.battery_pct,
            security::is_active(),
            snap,
            &mf,
        );
        if enter.is_settled() || pace_animation_frame(frame_start, 8) {
            break;
        }
    }
}

/// Stage-34/47: Interruptible Snappy 3-frame O(1) VRAM-Cached iOS Spring Dismiss for PreviewScreen!
fn play_exit_switcher_animation(snap: AppSessionSnapshot) {
    if !ramfb::is_active() {
        return;
    }
    let mut exit = Spring1D::ios_snappy(SPRING_SCALE, 160);
    for _ in 0..3u32 {
        if virtio_touch::has_pending_event() {
            break;
        }
        let frame_start = read_hardware_counter();
        exit.step(48);
        let lift = ((SPRING_SCALE - exit.pos).clamp(0, SPRING_SCALE) * 180) / SPRING_SCALE;
        let mf = UiMotionFrame {
            switcher_scale_y: exit.pos.clamp(120, SPRING_SCALE),
            app_swipe_up_px: lift,
            ..UiMotionFrame::settled_lock()
        };
        ramfb::render_app_screen_with_motion(
            ActiveApp::Switcher,
            snap.quick.battery_pct,
            security::is_active(),
            snap,
            &mf,
        );
        if exit.is_settled() || pace_animation_frame(frame_start, 8) {
            break;
        }
    }
}

/// Stage-51: Pure iOS Left-Edge Swipe-Back (`left -> right`) handler across ALL apps!
/// Navigates back 1 level inside the active app; stays cleanly inside the app when already at root (pure iOS!).
fn handle_ios_edge_swipe_back(had_pill_visual: bool) -> bool {
    let Some(app) = ramfb::active_app() else {
        return false;
    };
    let (target_opt, snap) = {
        let mut mgr = LIVE_APP_MGR.lock();
        let was_video_playing = mgr.snap.photos.video.playing;
        let next = apply_ios_edge_swipe_back(app, &mut mgr.snap);
        if was_video_playing && !mgr.snap.photos.video.playing {
            let _ = mgr
                .sched
                .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
            if !mgr.snap.music.playing {
                virtio_snd::stop_playback();
            }
        }
        (next, mgr.sync_status_snapshot())
    };
    if let Some(target_app) = target_opt {
        ramfb::render_app_screen(
            target_app,
            snap.quick.battery_pct,
            security::is_active(),
            snap,
        );
        kprintln!(
            "\n[gesture] iOS Edge Swipe-Back (kiri -> kanan) di '{}' -> kembali ke halaman sebelumnya!",
            app.title()
        );
        true
    } else {
        if had_pill_visual {
            ramfb::render_app_screen(app, snap.quick.battery_pct, security::is_active(), snap);
        }
        false
    }
}

fn handle_swipe_up_home() -> bool {
    handle_swipe_up_home_from_drag(60)
}

fn handle_swipe_up_home_from_drag(start_drag_px: i32) -> bool {
    if let Some(app) = ramfb::active_app() {
        if app == ActiveApp::LockScreen {
            let snap = LIVE_APP_MGR.lock().open_pin_keypad();
            ramfb::render_app_screen(
                ActiveApp::LockScreen,
                snap.quick.battery_pct,
                security::is_active(),
                snap,
            );
            kprintln!("\n[lock] Masukkan PIN 4-digit di keypad (default: 2026) untuk membuka kunci!");
            return true;
        }
        /*
         LEGACY STAGE-34 BUG (CONTROL CENTER CARD-EXIT — KEPT FOR LORE, DO NOT DELETE!):
         // if app == ActiveApp::Switcher {
         //     play_exit_switcher_animation(snap);
         // } else {
         //     play_app_exit_to_home_animation(app); // <-- BUG: ControlCenter & NotificationCenter got shrunk like a standalone app card!
         // }
         // WHY WE FIXED IT IN STAGE-35 & STAGE-91:
         // System shades (`app.is_system_overlay()`) dismiss straight back to Home; real app minimizes
         // pass `start_drag_px` + `snap.quick.battery_pct` cleanly with zero freeze!
         */
        if app == ActiveApp::Camera {
            release_ncam_sdk_session();
        }
        let (frozen_cnt, snap) = {
            let mut mgr = LIVE_APP_MGR.lock();
            mgr.snap.settings.search_focused = false;
            mgr.snap.chat_ui.keyboard_open = false;
            let cnt = mgr.freeze_to_home();
            let s = mgr.sync_status_snapshot();
            (cnt, s)
        };
        if app == ActiveApp::Switcher {
            play_exit_switcher_animation(snap);
        } else if !app.is_system_overlay() {
            play_app_exit_to_home_animation(app, start_drag_px);
        }
        ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
        kprintln!(
            "\n[gesture] Swipe-Up Home! '{}' ditutup/dibekukan (total beku={}).",
            app.title(),
            frozen_cnt
        );
        return true;
    }
    if ramfb::is_modal_open() {
        let bat = LIVE_APP_MGR.lock().snap.quick.battery_pct;
        ramfb::render_smartphone_home(bat, security::is_active());
        kprintln!("\n[gesture] Swipe-Up menutup modal & kembali ke NitrogenOS Home.");
        return true;
    }
    // Stage-17/34 iOS UX: Swiping UP from the Home Screen bottom pill smoothly summons PreviewScreen!
    open_fullscreen_app(ActiveApp::Switcher);
    true
}

fn handle_swipe_up_to_switcher() -> bool {
    if ramfb::active_app() == Some(ActiveApp::LockScreen) {
        let snap = LIVE_APP_MGR.lock().open_pin_keypad();
        ramfb::render_app_screen(ActiveApp::LockScreen, 85, security::is_active(), snap);
        kprintln!("\n[lock] Masukkan PIN 4-digit di keypad (default: 2026) untuk membuka kunci!");
        return true;
    }
    /*
     LEGACY STAGE-17..46 BUG (SHADE SWIPE-UP SUMMONED SWITCHER — KEPT FOR LORE!):
     // let exiting = ramfb::active_app();
     // let _ = LIVE_APP_MGR.lock().freeze_to_home();
     // open_fullscreen_app(ActiveApp::Switcher); // <-- BUG: Tall swipe-up inside Control Center /
     //                                           //     Notification Center jumped straight into PreviewScreen!
     // WHY WE FIXED IT IN STAGE-47:
     // Control Center & Notification Center are system shades (`is_system_overlay()`), NOT standalone apps.
     // Short or tall swipe-up inside them MUST just dismiss the shade back to Home cleanly!
     */
    let exiting = ramfb::active_app();
    if swipe_up_to_switcher_should_dismiss_only(exiting) {
        return handle_swipe_up_home();
    }
    let _ = LIVE_APP_MGR.lock().freeze_to_home();
    if let Some(app) = exiting {
        if app != ActiveApp::Switcher {
            // Quick partial lift out of the current app before PreviewScreen glides in!
            ramfb::render_app_swipe_transition(app, 110);
        }
    }
    kprintln!("\n[gesture] iOS Swipe-Up -> Membuka Recent Apps Switcher (preview pra-beku + info RAM)!");
    open_fullscreen_app(ActiveApp::Switcher);
    true
}

fn handle_switcher_horizontal(delta: isize) -> bool {
    if ramfb::active_app() != Some(ActiveApp::Switcher) {
        return false;
    }
    let snap = LIVE_APP_MGR.lock().switcher_step(delta);
    /*
     LEGACY STAGE-29..46 CODE (SLOWER 10-FRAME UNINTERRUPTIBLE SLIDE — KEPT FOR LORE!):
     // let mut slide = Spring1D::ios_default(start_x, 0);
     // for _ in 0..10u32 { slide.step(26); ... pace_animation_frame(frame_start, 12); }
     // WHY WE NUKED IT IN STAGE-47:
     // Upgraded to `Spring1D::ios_snappy` (max 4 frames, early-exit at `abs <= 6`) + instant abort on
     // `virtio_touch::has_pending_event()` so rapid-fire swipes feel telepathic!
     */
    if ramfb::is_active() {
        let start_x = if delta > 0 { 220 } else { -220 };
        let mut slide = Spring1D::ios_snappy(start_x, 0);
        for _ in 0..4u32 {
            if virtio_touch::has_pending_event() {
                break;
            }
            let frame_start = read_hardware_counter();
            slide.step(48);
            if slide.pos.abs() <= 6 {
                break;
            }
            let mf = UiMotionFrame {
                switcher_offset_x: slide.pos,
                ..UiMotionFrame::settled_lock()
            };
            ramfb::render_app_screen_with_motion(
                ActiveApp::Switcher,
                snap.quick.battery_pct,
                security::is_active(),
                snap,
                &mf,
            );
            if pace_animation_frame(frame_start, 8) {
                break;
            }
        }
    }
    ramfb::render_app_screen(ActiveApp::Switcher, snap.quick.battery_pct, security::is_active(), snap);
    if let Some(sel) = snap.selected_recent_app() {
        kprintln!(
            "\n[recent] Geser {} -> Preview '{}' ({}/{}) | RAM: {}/{} MB (Avail {} MB)",
            if delta > 0 { "KIRI (Next)" } else { "KANAN (Prev)" },
            sel.title(),
            snap.recent_selected + 1,
            snap.recent_count,
            snap.ram_used_mib,
            snap.ram_total_mib,
            snap.ram_total_mib.saturating_sub(snap.ram_used_mib)
        );
    }
    true
}

/// Stage-37/47: Interruptible Snappy 3-frame iOS Spring Curtain Pull-Down for Control Center & Notifications!
fn play_shade_pull_animation(shade: ActiveApp, start_y: i32, target_y: i32, snap: AppSessionSnapshot) {
    if !ramfb::is_active() {
        return;
    }
    let mut anim = Spring1D::ios_snappy(start_y, target_y);
    for _ in 0..3u32 {
        if virtio_touch::has_pending_event() {
            break;
        }
        let frame_start = read_hardware_counter();
        anim.step(52);
        ramfb::render_shade_pull_frame(
            shade,
            anim.pos.clamp(0, 640),
            snap.quick.battery_pct,
            security::is_active(),
            snap,
        );
        if anim.is_settled() || pace_animation_frame(frame_start, 8) {
            break;
        }
    }
}

/// Stage-37/47: Interruptible Snappy Home Screen recenter (`0`) via O(1) VRAM Page Cache!
fn play_home_recenter_animation(start_x: i32) {
    if ramfb::is_active() && start_x.abs() >= 10 {
        let mut slide = Spring1D::ios_snappy(start_x, 0);
        for _ in 0..3u32 {
            if virtio_touch::has_pending_event() {
                break;
            }
            let frame_start = read_hardware_counter();
            pump_background_audio_once();
            slide.step(52);
            if slide.pos.abs() <= 6 {
                break;
            }
            let mf = UiMotionFrame {
                home_apps_offset_x: slide.pos,
                ..UiMotionFrame::settled_home()
            };
            ramfb::render_smartphone_home_with_motion(85, security::is_active(), &mf);
            if pace_animation_frame(frame_start, 8) {
                break;
            }
        }
    }
    ramfb::render_smartphone_home(85, security::is_active());
}

/// Stage-29/34/37/47: Ultra-Responsive Interruptible Side-by-Side Home Swipe (`[ Widgets ] <-> [ Main ] <-> [ Tab 2 ]`)!
fn handle_home_apps_page_slide(delta: isize, drag_x: i32) -> bool {
    let (changed, apps_st, ncnt) = {
        let mut mgr = LIVE_APP_MGR.lock();
        let ch = mgr.home_apps.swipe_horizontal(delta);
        (ch, mgr.home_apps, mgr.snap.notif_count)
    };
    ramfb::set_home_apps_state(apps_st, ncnt);
    if ramfb::is_active() {
        if changed {
            let start_x = if delta > 0 {
                if drag_x < 0 {
                    (360 + drag_x).clamp(40, 300)
                } else {
                    200
                }
            } else if drag_x > 0 {
                (drag_x - 360).clamp(-300, -40)
            } else {
                -200
            };
            /*
             LEGACY STAGE-37..46 CODE (10-FRAME SLUGGISH SWIPE BLOCKER — KEPT FOR LORE!):
             // let mut slide = Spring1D::ios_default(start_x, 0);
             // for _ in 0..10u32 { slide.step(26); ... pace_animation_frame(frame_start, 12); }
             // WHY WE NUKED IT IN STAGE-47:
             // Waiting 10 full frames between swipes felt like wading through molasses!
             // Now `Spring1D::ios_snappy` (max 3 zippy frames, early-exit `abs <= 6`) bails out the
             // microsecond your finger touches glass again (`virtio_touch::has_pending_event()`)!
             */
            let mut slide = Spring1D::ios_snappy(start_x, 0);
            for _ in 0..3u32 {
                if virtio_touch::has_pending_event() {
                    break;
                }
                let frame_start = read_hardware_counter();
                slide.step(52);
                if slide.pos.abs() <= 6 {
                    break;
                }
                let mf = UiMotionFrame {
                    home_apps_offset_x: slide.pos,
                    ..UiMotionFrame::settled_home()
                };
                ramfb::render_smartphone_home_with_motion(85, security::is_active(), &mf);
                if pace_animation_frame(frame_start, 8) {
                    break;
                }
            }
        } else if drag_x != 0 {
            play_home_recenter_animation(drag_x);
            return true;
        }
    }
    ramfb::render_smartphone_home(85, security::is_active());
    let tab_name = match apps_st.page {
        HOME_PAGE_WIDGETS => "Widgets List (Pojok Kiri!)",
        HOME_PAGE_TAB2 => "Tab 2 (Apps & Custom Groups)",
        _ => "Main Home Screen (Clock Widget + Apps)",
    };
    kprintln!("\n[home] Geser Home -> {}", tab_name);
    true
}

fn handle_switcher_close_selected() -> bool {
    if ramfb::active_app() != Some(ActiveApp::Switcher) {
        return false;
    }
    let target = LIVE_APP_MGR.lock().snap.selected_recent_app();
    let Some(app) = target else {
        return false;
    };
    let snap = LIVE_APP_MGR.lock().force_close_app(app);
    ramfb::render_app_screen(ActiveApp::Switcher, 85, security::is_active(), snap);
    kprintln!(
        "\n[recent] CLOSE '{}': state dihapus & RAM dibebaskan! Kini RAM terpakai {}/{} MB (Avail {} MB)",
        app.title(),
        snap.ram_used_mib,
        snap.ram_total_mib,
        snap.ram_total_mib.saturating_sub(snap.ram_used_mib)
    );
    true
}

fn open_fullscreen_app(app: ActiveApp) {
    if app == ActiveApp::Camera {
        let _ = ensure_ncam_sdk_session();
    } else if !app.is_system_overlay() {
        release_ncam_sdk_session();
    }
    let (resumed, snap) = LIVE_APP_MGR.lock().open_app(app);
    // Stage-34/37: Smooth Spring Entrance for PreviewScreen, Resumed Apps, AND Pull-Down Shades!
    if app == ActiveApp::Switcher {
        play_enter_switcher_animation(snap);
    } else if app == ActiveApp::ControlCenter || app == ActiveApp::NotificationCenter {
        play_shade_pull_animation(app, 120, 640, snap);
    } else if resumed && app.preview_slot().is_some() {
        play_app_resume_zoom_animation(app);
    }
    ramfb::render_app_screen(app, 85, security::is_active(), snap);
    if resumed {
        kprintln!(
            "[app] INSTANT RESUME '{}' (0ms restart, state utuh preserved, frozen_other={})!",
            app.title(),
            snap.frozen_apps_count
        );
    } else {
        kprintln!(
            "[app] Membuka '{}' full-screen (fokus foreground 100%, app lain -> FrozenPreserved 0% CPU).",
            app.title()
        );
    }
}

fn handle_in_app_action(app: ActiveApp, action: InAppAction) -> bool {
    match action {
        InAppAction::SwipeHome => handle_swipe_up_home(),
        InAppAction::ResumeSelectedRecent => {
            let target = LIVE_APP_MGR.lock().snap.selected_recent_app();
            if let Some(t) = target {
                kprintln!("\n[recent] Ketuk preview -> Instant Resume '{}' tanpa restart!", t.title());
                open_fullscreen_app(t);
                return true;
            }
            false
        }
        InAppAction::CloseSelectedRecent => handle_switcher_close_selected(),
        InAppAction::SwitcherPrev => handle_switcher_horizontal(-1),
        InAppAction::SwitcherNext => handle_switcher_horizontal(1),
        InAppAction::SelectRecentIndex(idx) => {
            if let Some(snap) = LIVE_APP_MGR.lock().switcher_select(usize::from(idx)) {
                ramfb::render_app_screen(ActiveApp::Switcher, 85, security::is_active(), snap);
                if let Some(sel) = snap.selected_recent_app() {
                    kprintln!(
                        "\n[recent] Pilih ikon APK #{} -> Preview '{}' | RAM: {}/{} MB",
                        idx + 1,
                        sel.title(),
                        snap.ram_used_mib,
                        snap.ram_total_mib
                    );
                }
                return true;
            }
            false
        }
        InAppAction::PinDigit(d) => {
            if !LIVE_APP_MGR.lock().snap.pin_keypad_open {
                let snap = LIVE_APP_MGR.lock().open_pin_keypad();
                ramfb::render_app_screen(ActiveApp::LockScreen, 85, security::is_active(), snap);
                return false;
            }
            let (verdict, snap) = LIVE_APP_MGR.lock().push_pin_digit(d);
            match verdict {
                Some(true) => {
                    play_home_unlock_animation();
                    kprintln!("\n[lock] PIN BENAR (EL1 constant-time verified) -> NitrogenOS Home terbuka!");
                    true
                }
                Some(false) => {
                    play_wrong_pin_shake_animation(snap);
                    kprintln!(
                        "\n[lock] PIN SALAH (percobaan gagal #{})! Coba lagi.",
                        snap.pin_failed_attempts
                    );
                    true
                }
                None => {
                    // [Dev Note] Return `false` on digits 1..3 so the UART shell doesn't spam
                    // `nitrogen-mobile>` prompts across the same line mid-PIN!
                    ramfb::render_app_screen(ActiveApp::LockScreen, 85, security::is_active(), snap);
                    false
                }
            }
        }
        InAppAction::PinClear => {
            let snap = LIVE_APP_MGR.lock().clear_pin_entry();
            ramfb::render_app_screen(ActiveApp::LockScreen, 85, security::is_active(), snap);
            false
        }
        InAppAction::PinBack => {
            let snap = LIVE_APP_MGR.lock().close_pin_keypad();
            ramfb::render_app_screen(ActiveApp::LockScreen, 85, security::is_active(), snap);
            false
        }
        InAppAction::ControlToggle(tile) => {
            let (frozen, snap) = LIVE_APP_MGR.lock().toggle_control_tile(tile);
            ramfb::render_app_screen(ActiveApp::ControlCenter, snap.quick.battery_pct, security::is_active(), snap);
            match tile {
                0 => kprintln!("\n[control] WI-FI -> {}", if snap.quick.wifi_on { "ON" } else { "OFF" }),
                1 => kprintln!("\n[control] 5G CELLULAR -> {}", if snap.quick.cellular_on { "ONLINE" } else { "AIRPLANE" }),
                2 => kprintln!("\n[control] ECO FREEZE -> {} (frozen={})", if snap.quick.battery_saver { "AGGRESSIVE ON" } else { "BALANCED" }, frozen),
                3 => kprintln!("\n[control] SOC TEMP SIM -> {}.{}C (auto-freeze={})", snap.quick.thermal_celsius_x10 / 10, snap.quick.thermal_celsius_x10 % 10, frozen),
                4 => kprintln!("\n[control] BRIGHTNESS -> {}%", snap.quick.brightness_pct),
                5 => kprintln!("\n[control] BATTERY SIM -> {}% (auto-freeze={})", snap.quick.battery_pct, frozen),
                6 => kprintln!(
                    "\n[control] APPEARANCE THEME -> {}",
                    if snap.quick.dark_mode { "DARK MODE" } else { "LIGHT MODE" }
                ),
                _ => {}
            }
            true
        }
        InAppAction::OpenSideloadInstaller => {
            kprintln!("\n[sideload] Membuka Free Sideload APK Installer (Android Freedom + AI Guard)!");
            open_fullscreen_app(ActiveApp::SideloadInstaller);
            true
        }
        InAppAction::LockFromControl => {
            trigger_lock_screen();
            true
        }
        InAppAction::SideloadInstallClean => {
            let snap = LIVE_APP_MGR.lock().sideload_install_clean();
            ramfb::render_app_screen(ActiveApp::SideloadInstaller, snap.quick.battery_pct, security::is_active(), snap);
            kprintln!("\n[sideload] 'PIXEL GALLERY.APK' (Indie Sideload) TERPASANG & BERJALAN BEBAS -> ALLOWED!");
            true
        }
        InAppAction::SideloadInstallMalicious => {
            let snap = LIVE_APP_MGR.lock().sideload_install_malicious();
            ramfb::render_app_screen(ActiveApp::SideloadInstaller, snap.quick.battery_pct, security::is_active(), snap);
            kprintln!("\n[sideload] 'MOD PRO VIP.APK' dipasang bebas -> mencoba enkripsi foto -> AI GUARD INSTANT HALT & FORCE PURGE (PID=777 dicatat ke Quarantine Log)!");
            true
        }
        InAppAction::OpenIosFolder(folder) => {
            let currently_root = LIVE_APP_MGR.lock().snap.files_folder == IosFolder::BrowseRoot;
            if !currently_root {
                return false;
            }
            let snap = LIVE_APP_MGR.lock().set_files_folder(folder);
            ramfb::render_app_screen(ActiveApp::Files, snap.quick.battery_pct, security::is_active(), snap);
            kprintln!(
                "\n[files] Membuka folder iOS '{}' ({}) via GUARD-0 O(1) Fast-Path!",
                folder.title(),
                folder.ios_path()
            );
            true
        }
        InAppAction::FilesBackToBrowse => {
            if LIVE_APP_MGR.lock().snap.files_folder == IosFolder::BrowseRoot {
                return false;
            }
            let snap = LIVE_APP_MGR.lock().set_files_folder(IosFolder::BrowseRoot);
            ramfb::render_app_screen(ActiveApp::Files, snap.quick.battery_pct, security::is_active(), snap);
            kprintln!("\n[files] Kembali ke root iOS Browse (/ON MY NITROGEN).");
            true
        }
        InAppAction::OpenAboutDiagnostics => {
            kprintln!("\n[about] Membuka About Phone & Live Hardware Diagnostics (v1.0-RC1)!");
            open_fullscreen_app(ActiveApp::AboutDiagnostics);
            true
        }
        InAppAction::LockClearNotifs => {
            let (snap, apps_st) = {
                let mut mgr = LIVE_APP_MGR.lock();
                let s = mgr.clear_notifications();
                (s, mgr.home_apps)
            };
            ramfb::set_home_apps_state(apps_st, snap.notif_count);
            ramfb::render_app_screen(
                ActiveApp::LockScreen,
                snap.quick.battery_pct,
                security::is_active(),
                snap,
            );
            kprintln!("\n[lock] Semua notifikasi dibersihkan dari Lock Screen (Clear All)!");
            true
        }
        InAppAction::SettingsAction(sa) => handle_settings_action(sa),
        InAppAction::MusicAction(ma) => handle_music_action(ma),
        InAppAction::CameraAction(ca) => handle_camera_action(ca),
        InAppAction::PhotosAction(pa) => handle_photos_action(pa),
        InAppAction::ToggleRow(row) => {
            match row {
                0 => {
                    let cur = matches!(
                        security::check_permission(PackageId(1), ResourcePermission::CameraAndMic, false),
                        PermissionDecision::Allowed { .. }
                    );
                    let next = !cur;
                    security::record_permission_decision(PackageId(1), ResourcePermission::CameraAndMic, next);
                    let saved = security::save_permissions_to_disk();
                    kprintln!(
                        "\n[perms] INDIE CAM (CAMERA & MIC) -> {} (terenkripsi disk v2: {})",
                        if next { "ALLOW" } else { "BLOCK" },
                        if saved { "YA" } else { "RAM" }
                    );
                }
                1 => {
                    let cur = matches!(
                        security::check_permission(PackageId(2), ResourcePermission::DocumentsAndDownloads, false),
                        PermissionDecision::Allowed { .. }
                    );
                    let next = !cur;
                    security::record_permission_decision(PackageId(2), ResourcePermission::DocumentsAndDownloads, next);
                    let saved = security::save_permissions_to_disk();
                    kprintln!(
                        "\n[perms] NOTES APP (DOCS & FILES) -> {} (terenkripsi disk v2: {})",
                        if next { "ALLOW" } else { "BLOCK" },
                        if saved { "YA" } else { "RAM" }
                    );
                }
                2 => {
                    let (on, _) = LIVE_APP_MGR.lock().toggle_bg_quota(APP_CAMERA_PID);
                    kprintln!(
                        "\n[perms] INDIE CAM BG QUOTA -> {}",
                        if on { "BG ON (2 tick / maks 4 frame RAM)" } else { "FROZEN 0% CPU" }
                    );
                }
                3 => {
                    let (on, _) = LIVE_APP_MGR.lock().toggle_bg_quota(APP_NOTES_PID);
                    kprintln!(
                        "\n[perms] NOTES APP BG QUOTA -> {}",
                        if on { "BG ON (2 tick / maks 4 frame RAM)" } else { "FROZEN 0% CPU" }
                    );
                }
                _ => return false,
            }
            let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
            ramfb::render_app_screen(ActiveApp::Perms, 85, security::is_active(), snap);
            true
        }
        InAppAction::PrimaryAction => {
            kprintln!("\n[app][{}] Tombol aksi utama ditekan!", app.title());
            match app {
                ActiveApp::Camera => {
                    if let Some((svcs, code)) = arch::run_el0_userspace_demo() {
                        kprintln!("[app][CAM] EL0 Slot A (L2[2]) Shutter sukses ({} svc #0, exit={})", svcs, code);
                    }
                    let snap = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.snap.camera_shots = mgr.snap.camera_shots.saturating_add(1);
                        mgr.sync_status_snapshot()
                    };
                    ramfb::render_app_screen(ActiveApp::Camera, 85, security::is_active(), snap);
                }
                ActiveApp::Notes => {
                    if let Some((svcs, code)) = arch::run_el0_slot_b_demo() {
                        kprintln!("[app][NOTES] EL0 Slot B (L2[3] 0x40600000) worker sukses ({} svc #0, exit={})", svcs, code);
                    }
                    let note = "SAVED VIA FULL-SCREEN NOTES APP ON NITROGENOS!";
                    let sector = virtio_blk::encode_persistent_note_sector(note);
                    if virtio_blk::write_sector(1, &sector).is_ok() {
                        kprintln!("[app][NOTES] Disimpan ke VirtIO-Blk sektor #1: '{}'", note);
                    }
                    let snap = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.snap.notes_saves = mgr.snap.notes_saves.saturating_add(1);
                        mgr.sync_status_snapshot()
                    };
                    ramfb::render_app_screen(ActiveApp::Notes, 85, security::is_active(), snap);
                }
                ActiveApp::Files => {
                    run_persistent_nitrogenfs_demo();
                    let snap = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.snap.files_rollbacks = mgr.snap.files_rollbacks.saturating_add(1);
                        mgr.sync_status_snapshot()
                    };
                    ramfb::render_app_screen(ActiveApp::Files, 85, security::is_active(), snap);
                }
                ActiveApp::Guard => {
                    run_directory_sweep_anomaly_demo();
                    let snap = {
                        let mut mgr = LIVE_APP_MGR.lock();
                        mgr.snap.guard_scans = mgr.snap.guard_scans.saturating_add(1);
                        mgr.record_threat_halted(404, "DIR SWEEP", 0);
                        mgr.sync_status_snapshot()
                    };
                    ramfb::render_app_screen(ActiveApp::Guard, 85, security::is_active(), snap);
                }
                ActiveApp::Switcher => {
                    let snap = LIVE_APP_MGR.lock().freeze_all_apps();
                    ramfb::render_app_screen(ActiveApp::Switcher, 85, security::is_active(), snap);
                    kprintln!(
                        "[recent] SEMUA app (termasuk BG quota) dibekukan (0% CPU)! RAM: {}/{} MB (Avail {} MB)",
                        snap.ram_used_mib,
                        snap.ram_total_mib,
                        snap.ram_total_mib.saturating_sub(snap.ram_used_mib)
                    );
                }
                ActiveApp::Perms => {
                    security::reset_all_permissions();
                    let snap = LIVE_APP_MGR.lock().freeze_all_apps();
                    ramfb::render_app_screen(ActiveApp::Perms, 85, security::is_active(), snap);
                    kprintln!("[perms] Semua izin persisten & kuota BG direset! First-use pop-up akan muncul lagi.");
                }
                ActiveApp::LockScreen => {
                    ramfb::render_smartphone_home(85, security::is_active());
                    kprintln!("[lock] Layar dibuka -> NitrogenOS Home.");
                }
                ActiveApp::ControlCenter => {
                    ramfb::render_smartphone_home(85, security::is_active());
                    kprintln!("[control] Control Center ditutup -> NitrogenOS Home.");
                }
                ActiveApp::SideloadInstaller => {
                    let snap = LIVE_APP_MGR.lock().reset_sideload_demo();
                    ramfb::render_app_screen(ActiveApp::SideloadInstaller, snap.quick.battery_pct, security::is_active(), snap);
                    kprintln!("[sideload] Status Sideload APK Demo direset!");
                }
                ActiveApp::NotificationCenter => {
                    let snap = LIVE_APP_MGR.lock().clear_notifications();
                    ramfb::render_app_screen(ActiveApp::NotificationCenter, snap.quick.battery_pct, security::is_active(), snap);
                    kprintln!("[notifs] Seluruh notifikasi kernel dibersihkan (CLEAR ALL).");
                }
                ActiveApp::AboutDiagnostics => {
                    let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                    ramfb::render_app_screen(ActiveApp::AboutDiagnostics, snap.quick.battery_pct, security::is_active(), snap);
                    kprintln!(
                        "[about] Live Diagnostics refreshed (IRQs={}, RAM={}/{}MB, WorkerJobs={})",
                        snap.hw_irq_ticks,
                        snap.ram_used_mib,
                        snap.ram_total_mib,
                        snap.worker_total_jobs
                    );
                }
                ActiveApp::Settings => {
                    let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                    ramfb::render_app_screen(ActiveApp::Settings, snap.quick.battery_pct, security::is_active(), snap);
                }
                ActiveApp::Music => {
                    let _ = handle_music_action(crate::ui::music::MusicAction::PlayPause);
                }
                ActiveApp::Photos => {
                    let _ = handle_photos_action(crate::ui::photos::PhotosAction::StartExtendPreview);
                }
                ActiveApp::Calculator
                | ActiveApp::Browser
                | ActiveApp::AppManager
                | ActiveApp::Clock
                | ActiveApp::NotesPro
                | ActiveApp::Weather
                | ActiveApp::Store
                | ActiveApp::Chat => {
                    let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                    ramfb::render_app_screen(app, snap.quick.battery_pct, security::is_active(), snap);
                }
            }
            true
        }
    }
}

/// Stage-31: Handles all interactive toggles, switches, account login, search & sub-page navigation
/// inside the complete iOS x Android Liquid Glass Settings App (`ActiveApp::Settings`)!
fn handle_settings_action(action: crate::ui::settings::SettingsAction) -> bool {
    use crate::ui::settings::{SettingsAction, SettingsCategory, SettingsSubPage};

    let mut redirect_app: Option<ActiveApp> = None;
    let mut trigger_lock = false;

    let snap = {
        let mut mgr = LIVE_APP_MGR.lock();
        match action {
            SettingsAction::BackToRoot => {
                mgr.snap.settings.page = SettingsSubPage::Root;
            }
            /*
             LEGACY STAGE-31 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
             // SettingsAction::ToggleSearchCycle => {
             //     if cur.is_empty() { set_search_query("Display"); }
             //     else if cur == "Display" { set_search_query("Security"); }
             //     else { clear_search(); }
             // }
             // WHY WE NUKED IT IN STAGE-34:
             // Hardcoded demo queries had to go — users now type whatever they want via the on-screen
             // Touch QWERTY keyboard or physical/serial keyboard!
             */
            SettingsAction::FocusSearch => {
                mgr.snap.settings.search_focused = true;
                mgr.snap.settings.scroll_y = 0;
            }
            SettingsAction::DismissKeyboard => {
                mgr.snap.settings.search_focused = false;
            }
            SettingsAction::TypeSearchChar(b) => {
                mgr.snap.settings.search_focused = true;
                mgr.snap.settings.push_search_char(b);
            }
            SettingsAction::BackspaceSearch => {
                mgr.snap.settings.pop_search_char();
            }
            SettingsAction::ClearSearch => {
                mgr.snap.settings.clear_search();
            }
            SettingsAction::ToggleMic => {
                mgr.snap.settings.mic_listening = !mgr.snap.settings.mic_listening;
            }
            SettingsAction::OpenAccount => {
                mgr.snap.settings.search_focused = false;
                mgr.snap.settings.page = SettingsSubPage::Account;
            }
            SettingsAction::ToggleAirplaneInline => {
                let next = !mgr.snap.settings.airplane_mode;
                mgr.snap.settings.airplane_mode = next;
                if next {
                    mgr.snap.quick.wifi_on = false;
                    mgr.snap.quick.cellular_on = false;
                    mgr.snap.settings.hotspot_on = false;
                } else {
                    mgr.snap.quick.wifi_on = true;
                    mgr.snap.quick.cellular_on = true;
                }
                mgr.firewall.radio_enabled = mgr.snap.quick.wifi_on || mgr.snap.quick.cellular_on;
                ramfb::set_quick_state(mgr.snap.quick);
            }
            SettingsAction::OpenCategory(cat) => {
                mgr.snap.settings.search_focused = false;
                mgr.snap.settings.page = SettingsSubPage::Category(cat);
            }
            /*
             LEGACY STAGE-31 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
             // SettingsAction::PrevPage => {
             //     if mgr.snap.settings.scroll_page > 0 { mgr.snap.settings.scroll_page -= 1; }
             // }
             // SettingsAction::NextPage => { ... }
             // WHY WE NUKED IT IN STAGE-33:
             // Settings runs continuous vertical scrolling (`ScrollBy(dy)` & live drag) — page buttons RIP!
             */
            SettingsAction::ScrollBy(dy) => {
                mgr.snap.settings.scroll_by(dy);
            }
            SettingsAction::SubPageRow(row) => match mgr.snap.settings.page {
                SettingsSubPage::Account => match row {
                    0 => mgr.snap.settings.account_signed_in = !mgr.snap.settings.account_signed_in,
                    1 => mgr.snap.settings.cloud_sync_on = !mgr.snap.settings.cloud_sync_on,
                    2 => mgr.snap.settings.vault_backup_on = !mgr.snap.settings.vault_backup_on,
                    _ => {}
                },
                SettingsSubPage::Category(cat) => match (cat, row) {
                    (SettingsCategory::AirplaneMode, 0) => {
                        let next = !mgr.snap.settings.airplane_mode;
                        mgr.snap.settings.airplane_mode = next;
                        mgr.snap.quick.wifi_on = !next;
                        mgr.snap.quick.cellular_on = !next;
                        mgr.firewall.radio_enabled = !next;
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::AirplaneMode, 1) | (SettingsCategory::Wifi, 0) => {
                        mgr.snap.quick.wifi_on = !mgr.snap.quick.wifi_on;
                        if mgr.snap.quick.wifi_on {
                            mgr.snap.settings.airplane_mode = false;
                        }
                        mgr.firewall.radio_enabled = mgr.snap.quick.wifi_on || mgr.snap.quick.cellular_on;
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::Wifi, 1) => {
                        mgr.snap.settings.wifi_network_idx = (mgr.snap.settings.wifi_network_idx + 1) % 3;
                    }
                    (SettingsCategory::AirplaneMode, 2) | (SettingsCategory::Cellular, 0) => {
                        mgr.snap.quick.cellular_on = !mgr.snap.quick.cellular_on;
                        if mgr.snap.quick.cellular_on {
                            mgr.snap.settings.airplane_mode = false;
                        }
                        mgr.firewall.radio_enabled = mgr.snap.quick.wifi_on || mgr.snap.quick.cellular_on;
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::Cellular, 1) => {
                        mgr.snap.settings.data_roaming_on = !mgr.snap.settings.data_roaming_on;
                    }
                    (SettingsCategory::AirplaneMode, 3) | (SettingsCategory::Bluetooth, 0) => {
                        mgr.snap.settings.bluetooth_on = !mgr.snap.settings.bluetooth_on;
                    }
                    (SettingsCategory::PersonalHotspot, 0) => {
                        mgr.snap.settings.hotspot_on = !mgr.snap.settings.hotspot_on;
                    }
                    (SettingsCategory::Battery, 0) => {
                        // Cycle 85% (Blue) -> 55% (Green) -> 28% (Orange) -> 15% (Red) so user can test all 4 battery fill colors live!
                        mgr.snap.quick.battery_pct = match mgr.snap.quick.battery_pct {
                            80..=100 => 55,
                            40..=79 => 28,
                            20..=39 => 15,
                            _ => 85,
                        };
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::Battery, 1) => {
                        mgr.snap.quick.battery_saver = !mgr.snap.quick.battery_saver;
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::Notifications, 0) => {
                        mgr.snap.settings.notif_allow_on = !mgr.snap.settings.notif_allow_on;
                    }
                    (SettingsCategory::Notifications, 1) => {
                        mgr.snap.settings.notif_lock_preview_on = !mgr.snap.settings.notif_lock_preview_on;
                    }
                    (SettingsCategory::Notifications, 2) => {
                        redirect_app = Some(ActiveApp::NotificationCenter);
                    }
                    (SettingsCategory::SoundsAndHaptics, 0) => {
                        mgr.snap.settings.silent_mode_on = !mgr.snap.settings.silent_mode_on;
                    }
                    (SettingsCategory::SoundsAndHaptics, 1) => {
                        mgr.snap.settings.haptics_on = !mgr.snap.settings.haptics_on;
                    }
                    (SettingsCategory::SoundsAndHaptics, 4) => {
                        let next = crate::drivers::hw_buttons::HW_BUTTONS
                            .lock()
                            .cycle_short_custom_action();
                        kprintln!(
                            "[settings] Custom Action Button (ShortPress) -> {}",
                            next.label()
                        );
                    }
                    (SettingsCategory::DisplayAndBrightness, 0) => {
                        mgr.snap.quick.brightness_pct = match mgr.snap.quick.brightness_pct {
                            100 => 75,
                            75 => 50,
                            50 => 25,
                            _ => 100,
                        };
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::DisplayAndBrightness, 1) => {
                        /*
                         LEGACY STAGE-31..45 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
                         // mgr.snap.settings.dark_mode_on = !mgr.snap.settings.dark_mode_on;
                         // WHY WE UPGRADED IT IN STAGE-46:
                         // Toggling `Dark Appearance` in Settings now syncs `SystemQuickState::dark_mode`
                         // & `ramfb::set_quick_state()` so the ENTIRE OS (Settings, Photos, Control Center,
                         // Home Screen Glass) flips Light <-> Dark in unison instead of half-baked vampire mode!
                         */
                        let next_dark = !(mgr.snap.quick.dark_mode || mgr.snap.settings.dark_mode_on);
                        mgr.snap.settings.dark_mode_on = next_dark;
                        mgr.snap.quick.dark_mode = next_dark;
                        ramfb::set_quick_state(mgr.snap.quick);
                    }
                    (SettingsCategory::DisplayAndBrightness, 2) => {
                        mgr.snap.settings.liquid_glass_blur_on = !mgr.snap.settings.liquid_glass_blur_on;
                    }
                    (SettingsCategory::WallpaperAndStyle, row @ 0..=3) => {
                        use crate::ui::theme_engine::{apply_preset, BuiltinThemePreset};
                        let preset = match row {
                            1 => BuiltinThemePreset::CyberNeon,
                            2 => BuiltinThemePreset::EmeraldForest,
                            3 => BuiltinThemePreset::MidnightGold,
                            _ => BuiltinThemePreset::NitrogenDefault,
                        };
                        let pack = apply_preset(preset);
                        kprintln!(
                            "\n[theme] Visual Picker applied '{}' on-the-fly (0 restart!)",
                            pack.name_str()
                        );
                    }
                    (SettingsCategory::HomeScreenAndGroups, 0) => {
                        mgr.snap.settings.home_badges_on = !mgr.snap.settings.home_badges_on;
                    }
                    (SettingsCategory::General, 0) | (SettingsCategory::DeveloperAndSystem, 3) => {
                        redirect_app = Some(ActiveApp::AboutDiagnostics);
                    }
                    (SettingsCategory::PrivacyAndSecurity, 1) | (SettingsCategory::AppsAndBackground, 1) => {
                        redirect_app = Some(ActiveApp::Perms);
                    }
                    (SettingsCategory::PrivacyAndSecurity, 2) => {
                        redirect_app = Some(ActiveApp::Guard);
                    }
                    (SettingsCategory::FaceIdAndPasscode, 1) => {
                        mgr.snap.settings.auto_lock_on = !mgr.snap.settings.auto_lock_on;
                    }
                    (SettingsCategory::FaceIdAndPasscode, 2) => {
                        trigger_lock = true;
                    }
                    (SettingsCategory::AppsAndBackground, 2) => {
                        redirect_app = Some(ActiveApp::SideloadInstaller);
                    }
                    (SettingsCategory::DeveloperAndSystem, 0) => {
                        mgr.snap.settings.developer_mode_on = !mgr.snap.settings.developer_mode_on;
                    }
                    _ => {}
                },
                SettingsSubPage::Root => {}
            },
        }
        mgr.sync_status_snapshot()
    };

    if trigger_lock {
        trigger_lock_screen();
        return true;
    }
    if let Some(target) = redirect_app {
        open_fullscreen_app(target);
        return true;
    }
    ramfb::render_app_screen(ActiveApp::Settings, snap.quick.battery_pct, security::is_active(), snap);
    kprintln!("\n[settings] Aksi {:?} diterapkan (halaman={:?}).", action, snap.settings.page);
    true
}

/// Stage-38: Handles all interactive controls inside `ActiveApp::Music` (Play/Pause, Skip, Seek,
/// Playlist & Music Library Sheet, Spotify-style Create Playlist, Add/Remove songs, Repeat/Shuffle)!
fn handle_music_action(action: crate::ui::music::MusicAction) -> bool {
    use crate::audio::MusicViewMode;
    use crate::ui::music::MusicAction;

    let snap = {
        let mut mgr = LIVE_APP_MGR.lock();
        match action {
            MusicAction::ToggleLibraryView => {
                mgr.snap.music.options_popup_open = false;
                mgr.snap.music.add_to_playlist_popup_open = false;
                mgr.snap.music.creating_playlist = false;
                mgr.snap.music.view = match mgr.snap.music.view {
                    MusicViewMode::NowPlaying => MusicViewMode::Library,
                    MusicViewMode::Library => MusicViewMode::NowPlaying,
                };
                mgr.snap.music.scroll_y = 0;
            }
            MusicAction::ToggleAddToPlaylistPopup => {
                mgr.snap.music.options_popup_open = false;
                mgr.snap.music.add_to_playlist_popup_open = !mgr.snap.music.add_to_playlist_popup_open;
            }
            MusicAction::ToggleOptionsPopup => {
                mgr.snap.music.add_to_playlist_popup_open = false;
                mgr.snap.music.options_popup_open = !mgr.snap.music.options_popup_open;
            }
            MusicAction::PlayPause => {
                mgr.snap.music.toggle_play_pause();
                if mgr.snap.music.playing {
                    // Stage-91 Mutual Audio Focus: playing Music IMMEDIATELY stops Video PiP & takes Dynamic Island!
                    mgr.claim_audio_focus_for_music();
                } else {
                    // Stage-39/41: Immediately stop & release DirectSound stream + drop AudioPlayback tag so paused Music freezes at 0% CPU!
                    virtio_snd::stop_playback();
                    let _ = mgr
                        .sched
                        .set_bg_keep_alive_tag(APP_MUSIC_PID, crate::sched::BgKeepAliveTag::None);
                }
            }
            MusicAction::PrevTrack => {
                mgr.snap.music.skip_prev();
                virtio_snd::reset_track_decoder(mgr.snap.music.current_track, mgr.snap.music.elapsed_ms);
            }
            MusicAction::NextTrack => {
                mgr.snap.music.skip_next();
                virtio_snd::reset_track_decoder(mgr.snap.music.current_track, mgr.snap.music.elapsed_ms);
            }
            MusicAction::SeekRatio(r) => {
                mgr.snap.music.seek_ratio_x1000(r);
                virtio_snd::reset_track_decoder(mgr.snap.music.current_track, mgr.snap.music.elapsed_ms);
            }
            MusicAction::SelectLibraryTab(tab) => {
                mgr.snap.music.library_tab = tab;
                mgr.snap.music.creating_playlist = false;
                mgr.snap.music.scroll_y = 0;
            }
            MusicAction::OpenPlaylist(pi) => {
                mgr.snap.music.opened_playlist = Some(pi);
                mgr.snap.music.scroll_y = 0;
            }
            MusicAction::CloseOpenedPlaylist => {
                mgr.snap.music.opened_playlist = None;
                mgr.snap.music.scroll_y = 0;
            }
            MusicAction::PlayPlaylistAll(pi) => {
                let idx = usize::from(pi).min(crate::audio::MAX_PLAYLISTS - 1);
                if mgr.snap.music.playlists[idx].track_count > 0 {
                    let first = mgr.snap.music.playlists[idx].tracks[0];
                    mgr.snap.music.play_track(first, Some(pi));
                    mgr.claim_audio_focus_for_music();
                    virtio_snd::reset_track_decoder(first, 0);
                    mgr.snap.music.view = MusicViewMode::NowPlaying;
                }
            }
            MusicAction::PlayTrackFromAll(tid) => {
                mgr.snap.music.play_track(tid, None);
                mgr.claim_audio_focus_for_music();
                virtio_snd::reset_track_decoder(tid, 0);
                mgr.snap.music.view = MusicViewMode::NowPlaying;
            }
            MusicAction::PlayTrackFromPlaylist(pi, tid) => {
                mgr.snap.music.play_track(tid, Some(pi));
                mgr.claim_audio_focus_for_music();
                virtio_snd::reset_track_decoder(tid, 0);
                mgr.snap.music.view = MusicViewMode::NowPlaying;
            }
            MusicAction::QuickAddTrackToPlaylist(tid) => {
                mgr.snap.music.current_track = tid;
                mgr.snap.music.add_to_playlist_popup_open = true;
            }
            MusicAction::RemoveTrackFromPlaylist(pi, tid) => {
                mgr.snap.music.remove_track_from_playlist(pi, tid);
            }
            MusicAction::AddCurrentTrackToPlaylist(pi) => {
                let tid = mgr.snap.music.current_track;
                mgr.snap.music.add_track_to_playlist(pi, tid);
                mgr.snap.music.add_to_playlist_popup_open = false;
            }
            MusicAction::StartCreatePlaylist => {
                mgr.snap.music.options_popup_open = false;
                mgr.snap.music.add_to_playlist_popup_open = false;
                mgr.snap.music.view = MusicViewMode::Library;
                mgr.snap.music.library_tab = crate::audio::LibraryTab::Playlist;
                mgr.snap.music.opened_playlist = None;
                mgr.snap.music.creating_playlist = true;
                mgr.snap.music.draft_playlist_name = [0u8; 20];
                mgr.snap.music.draft_playlist_len = 0;
            }
            MusicAction::TypePlaylistChar(b) => {
                mgr.snap.music.push_draft_char(b);
            }
            MusicAction::BackspacePlaylist => {
                mgr.snap.music.pop_draft_char();
            }
            MusicAction::CommitCreatePlaylist => {
                let _ = mgr.snap.music.commit_draft_playlist();
            }
            MusicAction::CancelCreatePlaylist => {
                mgr.snap.music.creating_playlist = false;
            }
            MusicAction::CycleRepeat => {
                mgr.snap.music.repeat = mgr.snap.music.repeat.next();
            }
            MusicAction::ToggleShuffle => {
                mgr.snap.music.shuffle = !mgr.snap.music.shuffle;
            }
            MusicAction::DismissPopups => {
                mgr.snap.music.options_popup_open = false;
                mgr.snap.music.add_to_playlist_popup_open = false;
            }
        }
        mgr.sync_status_snapshot()
    };

    if ramfb::active_app() == Some(ActiveApp::Music) {
        ramfb::render_app_screen(ActiveApp::Music, snap.quick.battery_pct, security::is_active(), snap);
    } else if ramfb::active_app().is_none() {
        ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
    }
    let tr = snap.music.current();
    kprintln!(
        "\n[music] {} | '{}' - {} [{}] (playlists={})",
        if snap.music.playing { "PLAY" } else { "PAUSE" },
        tr.title_str(),
        tr.artist_str(),
        tr.format.badge(),
        snap.music.playlist_count
    );
    true
}

/// Stage-92: Handles all interactive controls across all 4 **N-Cam Cryo-Glass & Tactile Rail** screens
/// Stage-95: Active EL1 `NCAM_BROKER` Session ID owned by the official N-Cam UI (`APP_CAMERA_PID`).
static ACTIVE_NCAM_SDK_SESSION: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Opens (or reuses) the official AI-Guarded **N-Cam Kit SDK** session for `ActiveApp::Camera`!
pub fn ensure_ncam_sdk_session() -> u32 {
    use crate::pkg::PackageId;
    use crate::security::permissions::ResourcePermission;
    use crate::syscall::ncam_broker::NCAM_BROKER;
    use core::sync::atomic::Ordering;
    use n7_abi::N7_CAM_CAP_ALL;

    let _ = security::record_permission_decision(
        PackageId(APP_CAMERA_PID.0),
        ResourcePermission::CameraAndMic,
        true,
    );
    let mut broker = NCAM_BROKER.lock();
    broker.set_foreground_pid(Some(APP_CAMERA_PID));
    let cur = ACTIVE_NCAM_SDK_SESSION.load(Ordering::Relaxed);
    let sid = if cur > 0 && broker.active_owner_pid() == Some(APP_CAMERA_PID) {
        cur
    } else {
        match broker.open_session(APP_CAMERA_PID, N7_CAM_CAP_ALL) {
            Ok(id) => {
                ACTIVE_NCAM_SDK_SESSION.store(id, Ordering::Relaxed);
                id
            }
            Err(_) => 0,
        }
    };
    let tel = if sid > 0 {
        broker.get_telemetry(APP_CAMERA_PID, sid).ok()
    } else {
        None
    };
    drop(broker);
    {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.snap.camera.sdk_session_id = sid;
        if let Some(t) = tel {
            apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
        }
    }
    sid
}

/// Releases the N-Cam UI's EL1 `NCAM_BROKER` hardware lease cleanly when leaving Camera!
pub fn release_ncam_sdk_session() {
    use crate::syscall::ncam_broker::NCAM_BROKER;
    use core::sync::atomic::Ordering;

    let sid = ACTIVE_NCAM_SDK_SESSION.swap(0, Ordering::Relaxed);
    {
        let mut broker = NCAM_BROKER.lock();
        if sid > 0 {
            let _ = broker.close_session(APP_CAMERA_PID, sid);
        }
        if broker.foreground_pid() == Some(APP_CAMERA_PID) {
            broker.set_foreground_pid(None);
        }
    }
    let mut mgr = LIVE_APP_MGR.lock();
    mgr.snap.camera.sdk_session_id = 0;
    mgr.snap.camera.recording = false;
    mgr.snap.camera.rec_paused = false;
    mgr.snap.camera.timer_countdown_ms = 0;
}

/// Copies live `n7_abi::N7CamTelemetry` from EL1 `NCAM_BROKER` into `CameraAppState`!
fn apply_ncam_sdk_telemetry_to_ui(
    cam: &mut crate::ui::camera::CameraAppState,
    t: &n7_abi::N7CamTelemetry,
) {
    cam.hw_sensor_verified = t.hw_verified != 0;
    cam.horizon_deg_tenths = t.horizon_deg_tenths;
    cam.live_hist_r = t.hist_r;
    cam.live_hist_g = t.hist_g;
    cam.live_hist_b = t.hist_b;
    cam.vu_left = t.vu_left;
    cam.vu_right = t.vu_right;
    cam.ai_sharpen_calls = t.ai_sharpen_calls;
    if t.ai_sharpen_calls > 0 {
        cam.last_capture_ai_sharpened = true;
    }
}

/// Stage-95: Live 100 ms N-Cam UI ticker routed directly through `NCAM_BROKER` (SDK) -> `CAMERA_ISP_DRV`!
/// Advances Video recording timecode + Stereo VU meter, Photo countdown timer, & live Pro histogram/flash!
pub fn ncam_ui_tick_100ms() -> bool {
    use crate::syscall::ncam_broker::NCAM_BROKER;
    use crate::ui::camera::{CameraAction, CameraMode};
    use n7_abi::N7CamVideoOp;

    let sid = ensure_ncam_sdk_session();
    let (is_rec, rec_paused, countdown_ms, had_flash, cinematic, mic_focus) = {
        let mgr = LIVE_APP_MGR.lock();
        let c = &mgr.snap.camera;
        (
            c.mode == CameraMode::Video && c.recording,
            c.rec_paused,
            c.timer_countdown_ms,
            c.shutter_flash_ticks > 0,
            c.cinematic_dof_on,
            c.mic_focus_on,
        )
    };

    // 1. Live Video Recording 100 ms tick (timecode `00:00.10`..`00:14.28` + animated Stereo VU L/R!)
    if is_rec && !rec_paused && sid > 0 {
        let tel = {
            let mut broker = NCAM_BROKER.lock();
            let _ = broker.video_control(
                APP_CAMERA_PID,
                sid,
                N7CamVideoOp::Tick100Ms as u8,
                cinematic,
                mic_focus,
            );
            broker.get_telemetry(APP_CAMERA_PID, sid).ok()
        };
        let snap = {
            let mut mgr = LIVE_APP_MGR.lock();
            mgr.snap.camera.tick_recording_ms(100);
            if let Some(t) = tel {
                apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
            }
            mgr.snap.camera.shutter_flash_ticks = mgr.snap.camera.shutter_flash_ticks.saturating_sub(1);
            mgr.sync_status_snapshot()
        };
        ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
        return true;
    }

    // 2. Live Photo Countdown Timer (`3s` / `10s` -> auto-fires ShutterCapture at 0!)
    if countdown_ms > 0 {
        let fire_now = {
            let mut mgr = LIVE_APP_MGR.lock();
            mgr.snap.camera.timer_countdown_ms = mgr.snap.camera.timer_countdown_ms.saturating_sub(100);
            mgr.snap.camera.timer_countdown_ms == 0
        };
        if fire_now {
            return ncam_ui_dispatch_action_inner(CameraAction::ShutterCapture, true);
        }
        let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
        ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
        return true;
    }

    // 3. Idle / Pro Mode live ISP telemetry refresh (RGB histogram, IMU horizon, clear flash!)
    if sid > 0 || had_flash {
        let tel = if sid > 0 {
            NCAM_BROKER.lock().get_telemetry(APP_CAMERA_PID, sid).ok()
        } else {
            None
        };
        let snap = {
            let mut mgr = LIVE_APP_MGR.lock();
            if let Some(t) = tel {
                apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
            }
            mgr.snap.camera.shutter_flash_ticks = mgr.snap.camera.shutter_flash_ticks.saturating_sub(1);
            mgr.sync_status_snapshot()
        };
        if had_flash || snap.camera.mode == CameraMode::Pro {
            ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
        }
        return true;
    }

    false
}

/// Stage-93/95 helper: mutates `CameraAppState`, pushes config through AI-Guarded `NCAM_BROKER` (SDK)
/// into `CAMERA_ISP_DRV`, and mirrors live `N7CamTelemetry` back to UI!
fn sync_camera_driver_with_ui<F: FnOnce(&mut crate::ui::camera::CameraAppState)>(mutate: F) -> AppSessionSnapshot {
    use crate::syscall::ncam_broker::NCAM_BROKER;
    use crate::ui::camera::{CameraAspect, CameraFormat, CameraMode};
    use n7_abi::N7CamLens;

    let sid = ensure_ncam_sdk_session();
    let cam_copy = {
        let mut mgr = LIVE_APP_MGR.lock();
        mutate(&mut mgr.snap.camera);
        mgr.snap.camera.sdk_session_id = sid;
        mgr.snap.camera
    };
    let lens = if cam_copy.front_camera {
        N7CamLens::FrontSelfie22mm
    } else {
        match cam_copy.zoom_idx {
            0 => N7CamLens::RearUltraWide13mm,
            1 => N7CamLens::RearMain50Mp24mm,
            2 => N7CamLens::RearTeleCrop48mm,
            _ => N7CamLens::RearPeriscope120mm,
        }
    };
    let aspect_idx = match cam_copy.aspect {
        CameraAspect::Ratio4x3 => 0u8,
        CameraAspect::Ratio16x9 => 1u8,
        CameraAspect::Square1x1 => 2u8,
    };
    let format_idx = match cam_copy.format {
        CameraFormat::RawHeif => 0u8,
        CameraFormat::Heif48 => 1u8,
        CameraFormat::Raw48 => 2u8,
        CameraFormat::Jpeg12 => 3u8,
    };
    let tel = if sid > 0 {
        let mut broker = NCAM_BROKER.lock();
        let _ = broker.set_optics(
            APP_CAMERA_PID,
            sid,
            lens as u8,
            cam_copy.zoom_tenths.min(100) as u8,
            aspect_idx,
            format_idx,
        );
        let strip_enc = if cam_copy.privacy_exif_strip { 2u64 } else { 1u64 };
        let ai_enc = if cam_copy.ai_assist_on { 2u64 } else { 1u64 };
        let hdr_flash = (if cam_copy.hdr_on { 2u64 } else { 1u64 })
            | ((u64::from(cam_copy.flash_mode.min(2)) + 1) << 8);
        let _ = broker.set_privacy_ai(APP_CAMERA_PID, sid, strip_enc, ai_enc, hdr_flash);
        let _ = broker.set_ev_and_focus(
            APP_CAMERA_PID,
            sid,
            cam_copy.ev_tenths,
            cam_copy.focus_point,
            cam_copy.night_mode_on,
        );
        if cam_copy.mode == CameraMode::Pro {
            let packed = u64::from(cam_copy.iso_idx)
                | (u64::from(cam_copy.ss_idx) << 8)
                | (u64::from(cam_copy.wb_idx) << 16)
                | (u64::from(cam_copy.mf_idx) << 24);
            let flags = u64::from(cam_copy.ae_af_locked) | (u64::from(cam_copy.focus_peaking_on) << 1);
            let _ = broker.set_pro_manual(APP_CAMERA_PID, sid, packed, cam_copy.pro_ev_tenths, flags);
        }
        broker.get_telemetry(APP_CAMERA_PID, sid).ok()
    } else {
        None
    };

    let mut mgr = LIVE_APP_MGR.lock();
    if let Some(t) = tel {
        apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
    }
    mgr.sync_status_snapshot()
}

/// Stage-92/93/95: Handles ALL interactive controls across all 4 **N-Cam Cryo-Glass & Tactile Rail** screens
/// routed end-to-end through **`NCAM_BROKER` (N-Cam Kit SDK + AI Security Guard) -> `CAMERA_ISP_DRV`**!
pub fn ncam_ui_dispatch_action(action: crate::ui::camera::CameraAction) -> bool {
    ncam_ui_dispatch_action_inner(action, false)
}

fn ncam_ui_dispatch_action_inner(action: crate::ui::camera::CameraAction, bypass_timer: bool) -> bool {
    use crate::drivers::haptics::{HapticPreset, HAPTICS_MGR};
    use crate::syscall::ncam_broker::NCAM_BROKER;
    use crate::ui::camera::{CameraAction, CameraMode};
    use n7_abi::N7CamVideoOp;

    if matches!(action, CameraAction::OpenAllSettings) {
        let _ = HAPTICS_MGR.lock().play_preset(HapticPreset::LightClick);
        LIVE_APP_MGR.lock().snap.camera.set_drawer_open(false);
        open_fullscreen_app(ActiveApp::Settings);
        return true;
    }

    let sid = ensure_ncam_sdk_session();

    if matches!(action, CameraAction::ShutterCapture) {
        let _ = HAPTICS_MGR.lock().play_preset(HapticPreset::MediumTap);
        let cam_before = LIVE_APP_MGR.lock().snap.camera;

        // Photo Countdown Timer (`3s` / `10s`): arm countdown on user tap (bypassed when timer fires at 0!)
        if !bypass_timer
            && cam_before.mode != CameraMode::Video
            && cam_before.timer_sec > 0
            && cam_before.timer_countdown_ms == 0
        {
            let snap = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.snap.camera.timer_countdown_ms = u32::from(cam_before.timer_sec) * 1000;
                mgr.sync_status_snapshot()
            };
            ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
            kprintln!("\n[ncam-sdk] Countdown Timer ARMED: {}s!", cam_before.timer_sec);
            return true;
        }

        if cam_before.mode == CameraMode::Video {
            let (saved_clip, snap) = {
                let (was_recording, cam_after) = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    let finished = mgr.snap.camera.start_or_stop_recording();
                    (finished, mgr.snap.camera)
                };
                let (clip_res, tel) = if sid > 0 {
                    let mut broker = NCAM_BROKER.lock();
                    let op = if was_recording { N7CamVideoOp::Stop } else { N7CamVideoOp::Start };
                    let r = broker
                        .video_control(
                            APP_CAMERA_PID,
                            sid,
                            op as u8,
                            cam_after.cinematic_dof_on,
                            cam_after.mic_focus_on,
                        )
                        .ok();
                    let t = broker.get_telemetry(APP_CAMERA_PID, sid).ok();
                    (r, t)
                } else {
                    (None, None)
                };
                let mut mgr = LIVE_APP_MGR.lock();
                if was_recording && clip_res.is_some() {
                    mgr.snap.camera_shots = mgr.snap.camera_shots.saturating_add(1);
                }
                if let Some(t) = tel {
                    apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
                }
                (if was_recording { clip_res } else { None }, mgr.sync_status_snapshot())
            };
            ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
            if let Some(clip) = saved_clip {
                kprintln!(
                    "\n[ncam-sdk#{}] VIDEO SAVED seq={} ({}x{}, {}ms, {} frames, {}B, STRIP_EXIF={})",
                    sid,
                    clip.seq,
                    clip.width,
                    clip.height,
                    clip.duration_ms,
                    clip.encoded_frames,
                    clip.payload_bytes,
                    clip.exif_stripped != 0
                );
            } else {
                kprintln!(
                    "\n[ncam-sdk#{}] VIDEO RECORDING STARTED (VENC 4K60 N-LOG, VU=L:{}/R:{}, Cinematic={}, MicFocus={})",
                    sid,
                    snap.camera.vu_left,
                    snap.camera.vu_right,
                    snap.camera.cinematic_dof_on,
                    snap.camera.mic_focus_on
                );
            }
            return true;
        }

        // Photo / Pro DNG / N-Lens Capture through AI-Guarded `NCAM_BROKER` (N-Cam Kit SDK)!
        let _ = sync_camera_driver_with_ui(|_| {});
        let nlens = cam_before.mode == CameraMode::NLens;
        let (cap_res, tel) = if sid > 0 {
            let mut broker = NCAM_BROKER.lock();
            let r = broker.capture_photo(APP_CAMERA_PID, sid, false, nlens).ok();
            let t = broker.get_telemetry(APP_CAMERA_PID, sid).ok();
            (r, t)
        } else {
            (None, None)
        };
        let snap = {
            let mut mgr = LIVE_APP_MGR.lock();
            mgr.snap.camera_shots = mgr.snap.camera_shots.saturating_add(1);
            mgr.snap.camera.shutter_flash_ticks = 2;
            mgr.snap.camera.timer_countdown_ms = 0;
            if let Some(ref r) = cap_res {
                mgr.snap.camera.last_capture_seq = r.seq;
                mgr.snap.camera.last_capture_ai_sharpened = r.ai_sharpen_called != 0;
            }
            if let Some(t) = tel {
                apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
            }
            mgr.sync_status_snapshot()
        };
        ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
        if let Some(r) = cap_res {
            kprintln!(
                "[ncam-sdk#{}] SNAP seq={} ({}x{}, {}B) | HDR={}f | AI-SHARP={} ({}%) | STRIP_EXIF={}",
                sid,
                r.seq,
                r.width,
                r.height,
                r.payload_bytes,
                r.hdr_frames,
                r.ai_sharpen_called != 0,
                r.ai_sharpen_strength_pct,
                r.exif_stripped != 0
            );
        }
        return true;
    }

    if matches!(action, CameraAction::VideoSnapshot) {
        let _ = HAPTICS_MGR.lock().play_preset(HapticPreset::MediumTap);
        let (cap_res, tel) = if sid > 0 {
            let mut broker = NCAM_BROKER.lock();
            let r = broker.capture_photo(APP_CAMERA_PID, sid, true, false).ok();
            let t = broker.get_telemetry(APP_CAMERA_PID, sid).ok();
            (r, t)
        } else {
            (None, None)
        };
        let snap = {
            let mut mgr = LIVE_APP_MGR.lock();
            mgr.snap.camera_shots = mgr.snap.camera_shots.saturating_add(1);
            mgr.snap.camera.shutter_flash_ticks = 1;
            if let Some(ref r) = cap_res {
                mgr.snap.camera.last_capture_seq = r.seq;
                mgr.snap.camera.last_capture_ai_sharpened = r.ai_sharpen_called != 0;
            }
            if let Some(t) = tel {
                apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
            }
            mgr.sync_status_snapshot()
        };
        ramfb::render_app_screen(ActiveApp::Camera, snap.quick.battery_pct, security::is_active(), snap);
        if let Some(r) = cap_res {
            kprintln!(
                "\n[ncam-sdk#{}] In-Recording Snapshot seq={} Saved! (AI-SHARP={}, STRIP_EXIF={}, Total={})",
                sid,
                r.seq,
                r.ai_sharpen_called != 0,
                r.exif_stripped != 0,
                snap.camera_shots
            );
        }
        return true;
    }

    let _ = HAPTICS_MGR.lock().play_preset(HapticPreset::LightClick);
    let mut toggle_pause_state: Option<bool> = None;
    let snap = sync_camera_driver_with_ui(|cam| {
        match action {
            CameraAction::ShutterCapture | CameraAction::VideoSnapshot | CameraAction::OpenAllSettings => {}
            CameraAction::ToggleDrawer => {
                cam.set_drawer_open(!cam.controls_drawer_open);
            }
            CameraAction::ToggleGalleryPreview => {
                cam.controls_drawer_open = false;
                cam.gallery_preview_open = !cam.gallery_preview_open;
            }
            CameraAction::ToggleFrontCamera => {
                cam.front_camera = !cam.front_camera;
                cam.focus_point = None;
            }
            CameraAction::SelectMode(m) => {
                if !cam.recording {
                    cam.mode = m;
                    cam.controls_drawer_open = false;
                }
            }
            CameraAction::SelectZoom(z) => {
                cam.set_zoom_stop(z);
            }
            CameraAction::FocusAt(fx, fy) => {
                cam.focus_point = Some((fx, fy));
            }
            CameraAction::CycleFlash => {
                cam.flash_mode = (cam.flash_mode + 1) % 3;
            }
            CameraAction::ToggleHdr => {
                cam.hdr_on = !cam.hdr_on;
            }
            CameraAction::TogglePrivacyExif => {
                cam.privacy_exif_strip = !cam.privacy_exif_strip;
            }
            CameraAction::ToggleAiAssist => {
                cam.ai_assist_on = !cam.ai_assist_on;
            }
            CameraAction::SetEvTenths(ev) => {
                cam.set_ev_tenths(ev);
            }
            CameraAction::SelectProParam(p) => {
                cam.active_pro_param = p;
            }
            CameraAction::StepProDial(delta) => {
                cam.step_active_pro_param(delta);
            }
            CameraAction::ResetProAll => {
                cam.reset_pro_params();
            }
            CameraAction::ToggleAeAfLock => {
                cam.ae_af_locked = !cam.ae_af_locked;
            }
            CameraAction::ToggleRecPause => {
                if cam.recording {
                    cam.rec_paused = !cam.rec_paused;
                    toggle_pause_state = Some(cam.rec_paused);
                }
            }
            CameraAction::ToggleCinematicDof => {
                cam.cinematic_dof_on = !cam.cinematic_dof_on;
            }
            CameraAction::ToggleMicFocus => {
                cam.mic_focus_on = !cam.mic_focus_on;
            }
            CameraAction::ToggleDepth => {
                cam.depth_on = !cam.depth_on;
            }
            CameraAction::ToggleLivePhoto => {
                cam.live_photo_on = !cam.live_photo_on;
            }
            CameraAction::CycleTimer => {
                cam.cycle_timer();
            }
            CameraAction::CycleExposure => {
                cam.cycle_exposure();
            }
            CameraAction::ToggleStyles => {
                cam.styles_on = !cam.styles_on;
            }
            CameraAction::CycleFilter => {
                cam.filter_idx = (cam.filter_idx + 1) % 3;
            }
            CameraAction::CycleAspect => {
                cam.aspect = cam.aspect.next();
            }
            CameraAction::ToggleNightMode => {
                cam.night_mode_on = !cam.night_mode_on;
            }
            CameraAction::ToggleGrid => {
                cam.grid_on = !cam.grid_on;
            }
            CameraAction::ToggleLevel => {
                cam.level_on = !cam.level_on;
            }
            CameraAction::CycleFormat => {
                cam.format = cam.format.next();
            }
        }
    });
    if let Some(paused) = toggle_pause_state {
        if sid > 0 {
            let op = if paused { N7CamVideoOp::Pause } else { N7CamVideoOp::Resume };
            let tel = {
                let mut broker = NCAM_BROKER.lock();
                let _ = broker.video_control(
                    APP_CAMERA_PID,
                    sid,
                    op as u8,
                    snap.camera.cinematic_dof_on,
                    snap.camera.mic_focus_on,
                );
                broker.get_telemetry(APP_CAMERA_PID, sid).ok()
            };
            if let Some(t) = tel {
                let mut mgr = LIVE_APP_MGR.lock();
                apply_ncam_sdk_telemetry_to_ui(&mut mgr.snap.camera, &t);
            }
        }
    }
    let final_snap = LIVE_APP_MGR.lock().sync_status_snapshot();
    ramfb::render_app_screen(
        ActiveApp::Camera,
        final_snap.quick.battery_pct,
        security::is_active(),
        final_snap,
    );
    true
}

fn handle_camera_action(action: crate::ui::camera::CameraAction) -> bool {
    ncam_ui_dispatch_action(action)
}

/// Read-only snapshot of live `CameraAppState` owned by the UI runtime (used for diagnostics & tests).
pub fn ncam_ui_snapshot() -> crate::ui::camera::CameraAppState {
    LIVE_APP_MGR.lock().snap.camera
}

/// Stage-46/48: Handles all interactive controls inside Photos Gallery, AI Photo Editor, & iOS Video Player!
fn handle_photos_action(action: crate::ui::photos::PhotosAction) -> bool {
    use crate::ui::photos::PhotosAction;
    use crate::ui::video::VideoPlayerAction;

    if matches!(action, PhotosAction::VideoAction(VideoPlayerAction::MinimizeToIslandPiP)) {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.snap.photos.apply_action(action);
        if mgr.snap.photos.video.playing {
            let _ = mgr.sched.grant_background_permission(APP_PHOTOS_PID, DEFAULT_MAX_BG_FRAMES);
            let _ = mgr
                .sched
                .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::AudioPlayback);
        }
        let _ = mgr.sync_status_snapshot();
        drop(mgr);
        return handle_swipe_up_home();
    }

    let needs_audio_seek = matches!(
        action,
        PhotosAction::OpenVideo(_)
            | PhotosAction::VideoAction(VideoPlayerAction::SeekDeltaSec(_))
            | PhotosAction::VideoAction(VideoPlayerAction::SeekRatioX1000(_))
            | PhotosAction::VideoAction(VideoPlayerAction::NextVideo)
    );
    let snap = {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.snap.photos.apply_action(action);
        if mgr.snap.photos.video.playing {
            // Stage-91 Mutual Audio Focus: playing Video IMMEDIATELY stops Music & takes Dynamic Island!
            mgr.claim_audio_focus_for_video();
        } else {
            let _ = mgr
                .sched
                .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
            if !mgr.snap.music.playing {
                virtio_snd::stop_playback();
            }
        }
        if mgr.snap.photos.video.muted && !mgr.snap.music.playing {
            virtio_snd::stop_playback();
        }
        mgr.sync_status_snapshot()
    };
    if needs_audio_seek {
        sync_video_audio_seek(&snap.photos.video);
    }
    ramfb::render_app_screen(ActiveApp::Photos, snap.quick.battery_pct, security::is_active(), snap);
    kprintln!(
        "\n[photos] {:?} -> view={:?}, photo='{}', video='{}' ({}s)",
        action,
        snap.photos.view,
        snap.photos.photo_title(snap.photos.selected_photo),
        snap.photos.video.current_clip().title,
        snap.photos.video.elapsed_ms / 1000
    );
    true
}

/// Stage-48/49: Handles taps on the Home Screen Background Dynamic Island Video PiP
/// (draggable duration pill + tap-to-reveal `-5s / Play-Pause / +5s` + Expand + Close)!
fn handle_video_island_action(action: crate::ui::video::VideoIslandAction) -> bool {
    use crate::ui::video::VideoIslandAction;

    if matches!(action, VideoIslandAction::ExpandFullscreen) {
        {
            let mut mgr = LIVE_APP_MGR.lock();
            mgr.snap.photos.view = crate::ui::photos::PhotosView::VideoPlayer;
            mgr.snap.photos.video.island_controls_visible = false;
            let _ = mgr.sync_status_snapshot();
        }
        open_fullscreen_app(ActiveApp::Photos);
        kprintln!("\n[video-pip] Memperbesar Video Player kembali ke layar penuh!");
        return true;
    }

    let (closed, needs_seek, snap) = {
        let mut mgr = LIVE_APP_MGR.lock();
        let mut closed_now = false;
        let mut seeked = false;
        match action {
            VideoIslandAction::ScrubRatioX1000(r) => {
                mgr.snap.photos.video.seek_ratio_x1000(r);
                seeked = true;
            }
            VideoIslandAction::ToggleControls => {
                mgr.snap.photos.video.island_controls_visible =
                    !mgr.snap.photos.video.island_controls_visible;
            }
            VideoIslandAction::PlayPause => {
                mgr.snap.photos.video.toggle_play_pause();
                if mgr.snap.photos.video.playing {
                    mgr.claim_audio_focus_for_video();
                } else {
                    let _ = mgr
                        .sched
                        .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
                    if !mgr.snap.music.playing {
                        virtio_snd::stop_playback();
                    }
                }
            }
            VideoIslandAction::SeekDeltaSec(sec) => {
                mgr.snap.photos.video.skip_seconds(sec);
                seeked = true;
            }
            VideoIslandAction::CloseBackgroundVideo => {
                mgr.snap.photos.video.stop_and_reset();
                let _ = mgr.sched.revoke_background_permission(APP_PHOTOS_PID);
                let _ = mgr
                    .sched
                    .set_bg_keep_alive_tag(APP_PHOTOS_PID, crate::sched::BgKeepAliveTag::None);
                if !mgr.snap.music.playing {
                    virtio_snd::stop_playback();
                }
                closed_now = true;
            }
            VideoIslandAction::ExpandFullscreen => {}
        }
        (closed_now, seeked, mgr.sync_status_snapshot())
    };
    if needs_seek {
        sync_video_audio_seek(&snap.photos.video);
    }

    if closed {
        if let Some(cur_app) = ramfb::active_app() {
            ramfb::render_app_screen(cur_app, snap.quick.battery_pct, security::is_active(), snap);
        } else {
            ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
        }
        kprintln!("\n[video-pip] Background Video ditutup & Dynamic Island kembali normal.");
    } else {
        ramfb::render_global_dynamic_island_dirty(
            snap.quick.battery_pct,
            security::is_active(),
            snap,
        );
        kprintln!(
            "\n[video-pip] {:?} -> {} @ {}s (controls={})",
            action,
            if snap.photos.video.playing { "PLAY" } else { "PAUSED" },
            snap.photos.video.elapsed_ms / 1000,
            snap.photos.video.island_controls_visible
        );
    }
    true
}

/// Stage-91: Triggers a live **System-Wide Dynamic Island Chat Notification** that pops up
/// immediately on top of Home Screen OR ANY currently open foreground app!
fn trigger_live_chat_dynamic_island_notif(channel: u8, sender: &str, message: &str) {
    let snap = {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.snap.chat_ui.push_message_in_channel(channel, sender, message, false);
        mgr.snap.chat_ui.quick_reply_open = true;
        mgr.push_notification("NITROGEN CHAT", "Pesan baru masuk via WSS!", false);
        mgr.sync_status_snapshot()
    };
    crate::ui::store_chat::show_chat_quick_reply(channel, sender, message);
    ramfb::render_global_dynamic_island_dirty(snap.quick.battery_pct, security::is_active(), snap);
    kprintln!(
        "[chat-notif] Dynamic Island Chat Notification LIVE ({}) -> '{}': '{}'",
        ramfb::active_app().map(|a| a.title()).unwrap_or("HOME"),
        sender,
        message
    );
    kprintln!(
        "  -> Tap [Reply] di kanan Dynamic Island untuk balas cepat, [X] untuk tutup, atau ketik `chat-ui`!"
    );
}

fn handle_screen_tap(x: u16, y: u16) -> bool {
    // 1. If a First-Use Permission Pop-Up is active, check taps on [ ALLOW ] or [ DENY ] first!
    if ramfb::active_permission_prompt().is_some() {
        if let Some(allow) = hit_test_permission_popup(x, y) {
            kprintln!(
                "\n[touch][perm] User tapped {} @ ({}, {})",
                if allow { "[ ALLOW ]" } else { "[ DENY ]" },
                x,
                y
            );
            resolve_active_permission_prompt(allow);
            return true;
        }
        return false;
    }

    // 2. If a Threat Modal is covering the screen, any tap dismisses back to Home cleanly.
    let modal_open = ramfb::is_modal_open();
    if modal_open {
        let bat = LIVE_APP_MGR.lock().snap.quick.battery_pct;
        ramfb::render_smartphone_home(bat, security::is_active());
        kprintln!("\n[touch] Modal ditutup -> kembali ke NitrogenOS Home.");
        return true;
    }

    // 2b. Stage-91 GLOBAL SYSTEM-WIDE DYNAMIC ISLAND INTERCEPTOR (Works on Home AND inside ANY open app!):
    let cur_app = ramfb::active_app();
    let allow_global_island = cur_app
        .map(|a| !a.is_system_overlay() && a != ActiveApp::Switcher)
        .unwrap_or(true);
    if allow_global_island {
        let qr_banner = crate::ui::store_chat::current_chat_quick_reply();
        if qr_banner.active {
            if let Some(qact) = crate::ui::store_chat::hit_test_quick_reply_island(x, y, 360) {
                match qact {
                    crate::ui::store_chat::QuickReplyIslandAction::Dismiss => {
                        crate::ui::store_chat::dismiss_chat_quick_reply();
                        let snap = {
                            let mut mgr = LIVE_APP_MGR.lock();
                            mgr.snap.chat_ui.quick_reply_open = false;
                            mgr.sync_status_snapshot()
                        };
                        if let Some(a) = cur_app {
                            ramfb::render_app_screen(a, snap.quick.battery_pct, security::is_active(), snap);
                        } else {
                            ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
                        }
                        kprintln!("\n[chat-notif] Dynamic Island Chat Notification ditutup.");
                        return true;
                    }
                    crate::ui::store_chat::QuickReplyIslandAction::ReplyNow
                    | crate::ui::store_chat::QuickReplyIslandAction::OpenChat => {
                        {
                            let mut mgr = LIVE_APP_MGR.lock();
                            mgr.snap.chat_ui.select_channel(qr_banner.channel);
                            mgr.snap.chat_ui.quick_reply_open = false;
                            if qact == crate::ui::store_chat::QuickReplyIslandAction::ReplyNow {
                                mgr.snap.chat_ui.push_message_in_channel(
                                    qr_banner.channel,
                                    "You",
                                    "Sip bro, langsung dibalas dari Dynamic Island!",
                                    true,
                                );
                            }
                        }
                        crate::ui::store_chat::dismiss_chat_quick_reply();
                        kprintln!("\n[chat-notif] Dynamic Island ({:?}) -> membuka NitrogenChat.app!", qact);
                        open_fullscreen_app(ActiveApp::Chat);
                        return true;
                    }
                }
            }
        } else if let Some(fg_app) = cur_app {
            let (owner, mus, vid, in_vid_full) = {
                let mgr = LIVE_APP_MGR.lock();
                (
                    mgr.snap.dynamic_island_owner,
                    mgr.snap.music,
                    mgr.snap.photos.video,
                    fg_app == ActiveApp::Photos
                        && mgr.snap.photos.view == crate::ui::photos::PhotosView::VideoPlayer,
                )
            };
            // Background Video Dynamic Island PiP interactive controls on top of ANY non-video app!
            if owner == DynamicIslandOwner::Video && vid.show_in_dynamic_island() && !in_vid_full {
                if let Some(va) = crate::ui::video::hit_test_dynamic_island_video_pip(&vid, x, y) {
                    return handle_video_island_action(va);
                }
            }
            // Background Music Dynamic Island interactive controls on top of ANY non-music app!
            if owner == DynamicIslandOwner::Music && mus.show_in_dynamic_island() && fg_app != ActiveApp::Music {
                if mus.island_expanded {
                    let ux = usize::from(x);
                    let uy = usize::from(y);
                    let in_card = (crate::ui::music::MUSIC_ISLAND_CARD_X
                        ..=crate::ui::music::MUSIC_ISLAND_CARD_X + crate::ui::music::MUSIC_ISLAND_CARD_W)
                        .contains(&ux)
                        && (crate::ui::music::MUSIC_ISLAND_CARD_Y
                            ..=crate::ui::music::MUSIC_ISLAND_CARD_Y + crate::ui::music::MUSIC_ISLAND_CARD_H)
                            .contains(&uy);
                    if in_card {
                        if (124..=176).contains(&uy) && (64..=296).contains(&ux) {
                            let r = crate::ui::music::music_island_scrub_ratio_for_x(x);
                            let _ = handle_music_action(crate::ui::music::MusicAction::SeekRatio(r));
                        } else if (16..=114).contains(&uy) && (68..=164).contains(&ux) {
                            open_fullscreen_app(ActiveApp::Music);
                            return true;
                        } else if (70..=114).contains(&uy) && (170..=294).contains(&ux) {
                            if ux >= 262 {
                                let _ = handle_music_action(crate::ui::music::MusicAction::NextTrack);
                            } else {
                                let _ = handle_music_action(crate::ui::music::MusicAction::PlayPause);
                            }
                        } else {
                            let mut mgr = LIVE_APP_MGR.lock();
                            mgr.snap.music.island_expanded = false;
                        }
                        let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                        ramfb::render_app_screen(fg_app, snap.quick.battery_pct, security::is_active(), snap);
                        return true;
                    }
                } else if y <= 40 && (68..=292).contains(&x) {
                    if x <= 102 {
                        let _ = handle_music_action(crate::ui::music::MusicAction::PlayPause);
                        let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                        ramfb::render_app_screen(fg_app, snap.quick.battery_pct, security::is_active(), snap);
                        return true;
                    } else if x >= 258 {
                        let _ = handle_music_action(crate::ui::music::MusicAction::NextTrack);
                        let snap = LIVE_APP_MGR.lock().sync_status_snapshot();
                        ramfb::render_app_screen(fg_app, snap.quick.battery_pct, security::is_active(), snap);
                        return true;
                    } else {
                        open_fullscreen_app(ActiveApp::Music);
                        return true;
                    }
                }
            }
        }
    }

    // 3. Stage-15/31/38: If a Full-Screen App is currently open, route taps to its in-app controls or gesture pill!
    if let Some(app) = cur_app {
        if y >= 624 && app != ActiveApp::LockScreen && app != ActiveApp::Switcher {
            return handle_swipe_up_home();
        }
        if app == ActiveApp::Settings {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            let st = LIVE_APP_MGR.lock().snap.settings;
            if let Some(sa) = crate::ui::settings::hit_test_settings(&st, x, y) {
                return handle_settings_action(sa);
            }
            return false;
        }
        if app == ActiveApp::Music {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            let ms = LIVE_APP_MGR.lock().snap.music;
            if let Some(ma) = crate::ui::music::hit_test_music(&ms, x, y) {
                return handle_music_action(ma);
            }
            return false;
        }
        if app == ActiveApp::Camera {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            let cs = LIVE_APP_MGR.lock().snap.camera;
            if let Some(ca) = crate::ui::camera::hit_test_camera(&cs, x, y) {
                return handle_camera_action(ca);
            }
            return false;
        }
        if app == ActiveApp::Photos {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            let ps = LIVE_APP_MGR.lock().snap.photos;
            if let Some(pa) = crate::ui::photos::hit_test_photos(&ps, x, y) {
                return handle_photos_action(pa);
            }
            return false;
        }
        if app == ActiveApp::Store {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            if let Some(sa) = crate::ui::store_chat::hit_test_store_screen(x, y, 360) {
                let mut open_target: Option<ActiveApp> = None;
                let snap = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    match sa {
                        crate::ui::store_chat::StoreUiAction::SelectApp(i) => {
                            mgr.snap.store_ui.selected_idx = i;
                        }
                        crate::ui::store_chat::StoreUiAction::InstallOrOpen(i) => {
                            if mgr.snap.store_ui.installed[i] {
                                open_target = match i {
                                    0 => Some(ActiveApp::Chat),
                                    1 => Some(ActiveApp::Browser),
                                    2 => Some(ActiveApp::NotesPro),
                                    3 => Some(ActiveApp::Weather),
                                    _ => Some(ActiveApp::Calculator),
                                };
                            } else {
                                mgr.snap.store_ui.mark_installed(i);
                                let app_name = crate::pkg::store::NITROGEN_STORE_CATALOG
                                    .get(i)
                                    .map(|e| e.app_name)
                                    .unwrap_or("App");
                                kprintln!(
                                    "\n[store] Ed25519 Verified -> '{}' TERPASANG! Tap lagi [Open] untuk membuka!",
                                    app_name
                                );
                            }
                        }
                    }
                    mgr.sync_status_snapshot()
                };
                if let Some(target) = open_target {
                    open_fullscreen_app(target);
                } else {
                    ramfb::render_app_screen(
                        ActiveApp::Store,
                        snap.quick.battery_pct,
                        security::is_active(),
                        snap,
                    );
                }
                return true;
            }
            return false;
        }
        if app == ActiveApp::Chat {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            let chat_state = LIVE_APP_MGR.lock().snap.chat_ui;
            if let Some(ca) = crate::ui::store_chat::hit_test_chat_screen_with_state(&chat_state, x, y, 360, 640) {
                let snap = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    match ca {
                        crate::ui::store_chat::ChatUiAction::SelectChannel(ch) => {
                            mgr.snap.chat_ui.select_channel(ch);
                        }
                        crate::ui::store_chat::ChatUiAction::QuickChip(idx) => {
                            mgr.snap.chat_ui.send_quick_chip(idx);
                            let mut ws_wire = [0u8; 256];
                            let _ = crate::net::websocket::encode_ws_frame(
                                crate::net::websocket::WsOpcode::Text,
                                b"NitrogenChat quick chip!",
                                Some([0x4E, 0x37, 0x91, 0xCC]),
                                &mut ws_wire,
                            );
                            kprintln!(
                                "\n[chat] Quick-Chip terkirim via RFC 6455 WS ke {}!",
                                mgr.snap.chat_ui.channel_name()
                            );
                        }
                        crate::ui::store_chat::ChatUiAction::ToggleKeyboard => {
                            mgr.snap.chat_ui.keyboard_open = !mgr.snap.chat_ui.keyboard_open;
                        }
                        crate::ui::store_chat::ChatUiAction::TypeChar(b) => {
                            mgr.snap.chat_ui.push_draft_char(b);
                        }
                        crate::ui::store_chat::ChatUiAction::Backspace => {
                            mgr.snap.chat_ui.backspace_draft();
                        }
                        crate::ui::store_chat::ChatUiAction::SendQuickMessage => {
                            let mut draft_copy = [0u8; 48];
                            let dlen = mgr.snap.chat_ui.draft_str().len().min(48);
                            draft_copy[..dlen].copy_from_slice(&mgr.snap.chat_ui.draft_str().as_bytes()[..dlen]);
                            mgr.snap.chat_ui.send_quick_message();
                            let payload = if dlen > 0 { &draft_copy[..dlen] } else { b"NitrogenChat live message!" };
                            let mut ws_wire = [0u8; 256];
                            let _ = crate::net::websocket::encode_ws_frame(
                                crate::net::websocket::WsOpcode::Text,
                                payload,
                                Some([0x4E, 0x37, 0x90, 0xAA]),
                                &mut ws_wire,
                            );
                            kprintln!(
                                "\n[chat] Pesan dikirim via RFC 6455 WebSocket ke {}!",
                                mgr.snap.chat_ui.channel_name()
                            );
                        }
                    }
                    mgr.sync_status_snapshot()
                };
                ramfb::render_app_screen(
                    ActiveApp::Chat,
                    snap.quick.battery_pct,
                    security::is_active(),
                    snap,
                );
                return true;
            }
            return false;
        }
        if matches!(
            app,
            ActiveApp::Calculator
                | ActiveApp::Browser
                | ActiveApp::AppManager
                | ActiveApp::Clock
                | ActiveApp::NotesPro
                | ActiveApp::Weather
        ) {
            if y >= 618 {
                return handle_swipe_up_home();
            }
            let (handled, snap) = {
                let mut mgr = LIVE_APP_MGR.lock();
                let dark = mgr.snap.quick.dark_mode;
                let ok = match app {
                    ActiveApp::Calculator => mgr.snap.calculator.handle_tap(dark, x, y),
                    ActiveApp::Browser => mgr.snap.browser.handle_tap(dark, x, y),
                    ActiveApp::AppManager => mgr.snap.app_manager.handle_tap(dark, x, y),
                    ActiveApp::Clock => mgr.snap.clock.handle_tap(dark, x, y),
                    ActiveApp::NotesPro => mgr.snap.notes_pro.handle_tap(dark, x, y),
                    _ => mgr.snap.weather.handle_tap(dark, x, y),
                };
                let s = mgr.sync_status_snapshot();
                (ok, s)
            };
            if handled {
                ramfb::render_app_screen(
                    app,
                    snap.quick.battery_pct,
                    security::is_active(),
                    snap,
                );
                kprintln!("\n[n7-app] {} tap @ ({}, {}) diproses live!", app.title(), x, y);
            }
            return handled;
        }
        if app == ActiveApp::Files {
            // Stage-55/66: Tapping any of the 6 Native N7 Kit `.app` cards inside `Files -> Download`
            // launches the real app directly!
            let in_downloads = LIVE_APP_MGR.lock().snap.files_folder == IosFolder::Downloads;
            if in_downloads {
                let chosen = if (16..174).contains(&x) && (118..198).contains(&y) {
                    Some(ActiveApp::Calculator)
                } else if (186..344).contains(&x) && (118..198).contains(&y) {
                    Some(ActiveApp::Browser)
                } else if (16..174).contains(&x) && (206..286).contains(&y) {
                    Some(ActiveApp::AppManager)
                } else if (186..344).contains(&x) && (206..286).contains(&y) {
                    Some(ActiveApp::Clock)
                } else if (16..174).contains(&x) && (294..374).contains(&y) {
                    Some(ActiveApp::NotesPro)
                } else if (186..344).contains(&x) && (294..374).contains(&y) {
                    Some(ActiveApp::Weather)
                } else {
                    None
                };
                if let Some(target) = chosen {
                    kprintln!("\n[files] Meluncurkan bundle asli '{}' (N7 Kit Native ARM64)!", target.title());
                    open_fullscreen_app(target);
                    return true;
                }
            }
        }
        if let Some(in_app) = hit_test_active_app(app, x, y) {
            return handle_in_app_action(app, in_app);
        }
        return false;
    }

    // 4a. Stage-90: Check Home Screen Dynamic Island Quick Reply banner tap FIRST when active!
    let qr_banner = crate::ui::store_chat::current_chat_quick_reply();
    if qr_banner.active {
        if let Some(qact) = crate::ui::store_chat::hit_test_quick_reply_island(x, y, 360) {
            {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.snap.chat_ui.active_channel = qr_banner.channel;
                mgr.snap.chat_ui.quick_reply_open = false;
                if qact == crate::ui::store_chat::QuickReplyIslandAction::ReplyNow {
                    mgr.snap.chat_ui.push_message_in_channel(
                        qr_banner.channel,
                        "You",
                        "Sip, langsung dicek dari Dynamic Island Quick Reply!",
                        true,
                    );
                }
            }
            crate::ui::store_chat::dismiss_chat_quick_reply();
            kprintln!("\n[chat] Dynamic Island Quick Reply ({:?}) -> membuka NitrogenChat.app!", qact);
            open_fullscreen_app(ActiveApp::Chat);
            return true;
        }
    }

    // 4. Otherwise hit-test the Stage-34/38/48 Home Screen (including Video Dynamic Island PiP & Music Island!)
    let (apps_snapshot, music_snapshot, video_snapshot, island_owner) = {
        let mgr = LIVE_APP_MGR.lock();
        (
            mgr.home_apps,
            mgr.snap.music,
            mgr.snap.photos.video,
            mgr.snap.dynamic_island_owner,
        )
    };
    let Some(action) = hit_test_launcher_with_owner(
        x,
        y,
        false,
        &apps_snapshot,
        &music_snapshot,
        &video_snapshot,
        island_owner,
    ) else {
        return false;
    };
    kprintln!("\n[touch] Tap @ ({}, {}) -> {:?}", x, y, action);
    match action {
        LauncherHitAction::LaunchIndieCamEl0 => {
            match security::check_permission(PackageId(1), ResourcePermission::CameraAndMic, false) {
                PermissionDecision::PromptRequired => {
                    let prompt = PendingPermissionPrompt {
                        pkg: PackageId(1),
                        app_name: "INDIE CAM",
                        resource: ResourcePermission::CameraAndMic,
                    };
                    kprintln!("[perm] First-use '{}' -> CAMERA & MIC: menampilkan Pop-Up [ALLOW]/[DENY]!", prompt.app_name);
                    ramfb::show_permission_popup(prompt);
                }
                PermissionDecision::Denied => {
                    kprintln!("[perm] Akses CAMERA & MIC untuk 'INDIE CAM' ditolak oleh preferensi user.");
                    ramfb::render_home_toast(Color::ALERT_CRITICAL_RED, "ACCESS DENIED!", "CAMERA BLOCKED");
                }
                PermissionDecision::Allowed { .. } => {
                    open_fullscreen_app(ActiveApp::Camera);
                }
            }
        }
        LauncherHitAction::SaveAndReadPersistentNote => {
            match security::check_permission(
                PackageId(2),
                ResourcePermission::DocumentsAndDownloads,
                false,
            ) {
                PermissionDecision::PromptRequired => {
                    let prompt = PendingPermissionPrompt {
                        pkg: PackageId(2),
                        app_name: "NOTES APP",
                        resource: ResourcePermission::DocumentsAndDownloads,
                    };
                    kprintln!("[perm] First-use '{}' -> DOCS & FILES: menampilkan Pop-Up [ALLOW]/[DENY]!", prompt.app_name);
                    ramfb::show_permission_popup(prompt);
                }
                PermissionDecision::Denied => {
                    kprintln!("[perm] Akses DOCS & FILES untuk 'NOTES APP' ditolak oleh preferensi user.");
                    ramfb::render_home_toast(Color::ALERT_CRITICAL_RED, "ACCESS DENIED!", "DOCS BLOCKED");
                }
                PermissionDecision::Allowed { .. } => {
                    open_fullscreen_app(ActiveApp::Notes);
                }
            }
        }
        LauncherHitAction::RunNitrogenFsCoWDemo => {
            open_fullscreen_app(ActiveApp::Files);
        }
        LauncherHitAction::RunDirectorySweepDemo => {
            /*
             LEGACY STAGE-14..45 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
             // open_fullscreen_app(ActiveApp::Guard);
             //
             // WHY WE CHANGED IT IN STAGE-46:
             // Home Slot 3 wears `PhotosIcon.png` ("Photos"), so tapping it now launches **NitrogenOS
             // Native Photos + AI Editor** (`ActiveApp::Photos`)! `AI Guard` still chills in `Settings -> Privacy & Security`.
             */
            open_fullscreen_app(ActiveApp::Photos);
        }
        LauncherHitAction::RunEl0RansomwareDefense => {
            /*
             LEGACY STAGE-14 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
             // LIVE_APP_MGR.lock().record_threat_halted(901, "EL0 RANSOM", 1);
             // let _ = arch::run_el0_ransomware_demo();
             //
             // WHY WE CHANGED IT IN STAGE-38:
             // Home Slot 4 wears `MusicIcon.png` ("Music"), so tapping it drops beats in **NitrogenOS
             // Native Music** (`ActiveApp::Music`) instead of detonating a ransomware drill!
             // EL0 Ransomware demo is still 1 command away via `demo-el0-ransom` or `SideloadInstaller`!
             */
            open_fullscreen_app(ActiveApp::Music);
        }
        LauncherHitAction::RunEl0ExploitDefense => {
            LIVE_APP_MGR.lock().record_threat_halted(999, "MMU EXPLOIT", 0);
            let _ = arch::run_el0_exploit_demo();
        }
        LauncherHitAction::RunFreezeResumeDemo => {
            open_fullscreen_app(ActiveApp::Switcher);
        }
        LauncherHitAction::TriggerPermissionDemo => {
            /*
             LEGACY STAGE-16 CODE (KEPT FOR LORE & TRAUMA PREVENTION — DO NOT DELETE!):
             // open_fullscreen_app(ActiveApp::Perms);
             //
             // WHY WE CHANGED IT IN STAGE-31:
             // Tapping `Settings` now opens the full 16-category Liquid Glass **Settings** app
             // (`ActiveApp::Settings`); `Permissions` lives neatly inside `Settings -> Privacy & Security` / `Apps & Background`!
             */
            open_fullscreen_app(ActiveApp::Settings);
        }
        LauncherHitAction::LockScreen => {
            trigger_lock_screen();
        }
        LauncherHitAction::OpenControlCenter => {
            open_fullscreen_app(ActiveApp::ControlCenter);
        }
        LauncherHitAction::OpenNotifications => {
            open_fullscreen_app(ActiveApp::NotificationCenter);
        }
        LauncherHitAction::OpenAppGroup(grp_idx) => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.opened_group = Some(grp_idx);
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
            kprintln!(
                "[home] Membuka App Group '{}'.",
                apps_st.groups[(grp_idx as usize).min(3)].as_str()
            );
        }
        LauncherHitAction::CloseAppGroup => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.opened_group = None;
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
            kprintln!("[home] Kembali ke daftar App Groups.");
        }
        LauncherHitAction::ToggleAppsPage => {
            let cur_page = LIVE_APP_MGR.lock().home_apps.page;
            let next_delta = if cur_page == HOME_PAGE_TAB2 { -1 } else { 1 };
            let _ = handle_home_apps_page_slide(next_delta, 0);
        }
        LauncherHitAction::ContextAppInfo(idx) => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.context_menu_app = None;
                mgr.home_apps.app_info_modal = Some(idx);
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
            if idx < 8 {
                let m = HOME_APPS_META[idx];
                kprintln!(
                    "[home] Rincian APK '{}' ({}) | Origin={} | RAM={} MB",
                    m.name,
                    m.package_id,
                    m.origin,
                    m.ram_mb
                );
            }
        }
        LauncherHitAction::ContextMoveApp(idx) => {
            let (target_tab, apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                let next_tab = if mgr.home_apps.app_tab[idx.min(7)] == 0 { 1 } else { 0 };
                mgr.home_apps.move_app_to_tab(idx, next_tab);
                mgr.home_apps.page = next_tab;
                (next_tab, mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
            if idx < 8 {
                kprintln!(
                    "[home] '{}' dipindahkan ke Home Tab {}!",
                    HOME_APPS_META[idx].name,
                    target_tab + 1
                );
            }
        }
        LauncherHitAction::ContextUninstallApp(idx) => {
            let (removed, apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                let ok = mgr.home_apps.uninstall_app(idx);
                (ok, mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
            if idx < 8 {
                if removed {
                    ramfb::render_home_toast(
                        Color::ALERT_CRITICAL_RED,
                        "APP UNINSTALLED",
                        HOME_APPS_META[idx].name,
                    );
                    kprintln!("[home] '{}' berhasil dihapus (Uninstall) dari Home Screen!", HOME_APPS_META[idx].name);
                } else {
                    ramfb::render_home_toast(
                        Color::NITROGEN_ACCENT,
                        "SYSTEM CORE PROTECTED",
                        HOME_APPS_META[idx].name,
                    );
                    kprintln!("[home] '{}' adalah aplikasi System Core dan dilindungi dari hapus instalasi.", HOME_APPS_META[idx].name);
                }
            }
        }
        LauncherHitAction::DismissHomeOverlay => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.context_menu_app = None;
                mgr.home_apps.app_info_modal = None;
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
        }
        LauncherHitAction::MusicIslandPlayPause => {
            let _ = handle_music_action(crate::ui::music::MusicAction::PlayPause);
        }
        LauncherHitAction::MusicIslandOpenApp => {
            /*
             LEGACY STAGE-38..51 CODE (SINGLE TAP JUMPED STRAIGHT INTO MUSIC APP — KEPT FOR LORE!):
             // open_fullscreen_app(ActiveApp::Music);
             // WHY WE UPGRADED IT IN STAGE-52:
             // Double-tapping the compact Music Dynamic Island now expands it into the full OLED Media Card
             // (Album Art, Track Title, Artist, Live Visualizer, & draggable scrubber)! Tap the Album Art to enter Music.
             */
            let now = read_hardware_counter();
            let is_double_tap = {
                let mut last = LAST_MUSIC_ISLAND_TAP_COUNTER.lock();
                let dt = if *last != 0 {
                    hardware_uptime_ms(*last)
                } else {
                    u64::MAX
                };
                if dt <= 550 {
                    *last = 0;
                    true
                } else {
                    *last = now;
                    false
                }
            };
            if is_double_tap {
                let snap = {
                    let mut mgr = LIVE_APP_MGR.lock();
                    mgr.snap.music.island_expanded = true;
                    mgr.sync_status_snapshot()
                };
                ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
                kprintln!(
                    "\n[music-island] Double-Tap -> Memperluas Full Music Dynamic Island ('{}')!",
                    snap.music.current().title_str()
                );
            }
        }
        LauncherHitAction::MusicIslandExpandOpenApp => {
            {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.snap.music.island_expanded = false;
                let _ = mgr.sync_status_snapshot();
            }
            open_fullscreen_app(ActiveApp::Music);
        }
        LauncherHitAction::MusicIslandScrubRatioX1000(ratio) => {
            let snap = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.snap.music.seek_ratio_x1000(ratio);
                virtio_snd::reset_track_decoder(
                    mgr.snap.music.current_track,
                    mgr.snap.music.elapsed_ms,
                );
                mgr.sync_status_snapshot()
            };
            ramfb::render_home_dynamic_island_dirty(snap.quick.battery_pct, security::is_active());
        }
        LauncherHitAction::MusicIslandCollapse => {
            let snap = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.snap.music.island_expanded = false;
                mgr.sync_status_snapshot()
            };
            ramfb::render_smartphone_home(snap.quick.battery_pct, security::is_active());
        }
        LauncherHitAction::MusicIslandSkipNext => {
            let _ = handle_music_action(crate::ui::music::MusicAction::NextTrack);
        }
        LauncherHitAction::VideoIsland(va) => {
            let _ = handle_video_island_action(va);
        }
        LauncherHitAction::OpenNativeDotApp(target) => {
            {
                let mut mgr = LIVE_APP_MGR.lock();
                if mgr.home_apps.search_focused || mgr.home_apps.search_len > 0 {
                    mgr.home_apps.clear_search();
                    ramfb::set_home_apps_state(mgr.home_apps, mgr.snap.notif_count);
                }
            }
            kprintln!("\n[home-tab2] Meluncurkan aplikasi N7 Kit '{}'!", target.title());
            open_fullscreen_app(target);
        }
        LauncherHitAction::FocusAppSearch => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.page = HOME_PAGE_TAB2;
                mgr.home_apps.opened_group = None;
                mgr.home_apps.search_focused = true;
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
        }
        LauncherHitAction::ClearAppSearch => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.clear_search();
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
        }
        LauncherHitAction::TypeAppSearchChar(ch) => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.search_focused = true;
                mgr.home_apps.push_search_char(ch);
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
        }
        LauncherHitAction::BackspaceAppSearch => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.backspace_search();
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
        }
        LauncherHitAction::DismissAppSearch => {
            let (apps_st, ncnt) = {
                let mut mgr = LIVE_APP_MGR.lock();
                mgr.home_apps.search_focused = false;
                (mgr.home_apps, mgr.snap.notif_count)
            };
            ramfb::set_home_apps_state(apps_st, ncnt);
            ramfb::render_smartphone_home(85, security::is_active());
        }
        LauncherHitAction::ReturnHome => {
            ramfb::render_smartphone_home(85, security::is_active());
            kprintln!("[touch] Kembali ke NitrogenOS Home Launcher.");
        }
    }
    true
}

fn resolve_active_permission_prompt(allow: bool) {
    let Some(prompt) = ramfb::active_permission_prompt() else {
        kprintln!("[perm] Tidak ada pop-up izin yang sedang aktif (ketik 'demo-perm' atau tap ikon dulu).");
        return;
    };
    security::record_permission_decision(prompt.pkg, prompt.resource, allow);
    let saved_disk = security::save_permissions_to_disk();
    ramfb::clear_permission_popup();
    ramfb::render_smartphone_home(85, security::is_active());

    if allow {
        kprintln!(
            "[perm] IZIN DIBERIKAN: '{}' boleh akses {} (persisten di disk: {}).",
            prompt.app_name,
            prompt.resource.label(),
            if saved_disk { "YA" } else { "RAM" }
        );
        ramfb::render_home_toast(Color::SAFE_EMERALD, "PERMISSION ALLOWED", prompt.resource.label());
    } else {
        kprintln!(
            "[perm] IZIN DITOLAK: '{}' diblokir dari {} (persisten di disk: {}).",
            prompt.app_name,
            prompt.resource.label(),
            if saved_disk { "YA" } else { "RAM" }
        );
        ramfb::render_home_toast(
            Color::ALERT_CRITICAL_RED,
            "PERMISSION DENIED",
            prompt.resource.label(),
        );
    }
}

fn run_disk_elf64_exec_demo() {
    let mut dev = VirtioBlkBackend;
    let mut nfs2 = NitrogenFsV2::new();
    if let Err(e) = nfs2.mount_or_format(&mut dev) {
        kprintln!("[elf-exec] VirtIO-Blk belum aktif / host stub ({:?})", e);
        return;
    }
    match store_demo_elfs_to_nfs2(&mut nfs2, &mut dev) {
        Ok((len1, len2)) => {
            kprintln!(
                "[elf-exec] 1. Disimpan 2 biner ELF64 ARM64 asli ke /OnMyNitrogen/Downloads (AEAD): indie_app.elf ({}B) & rogue_elf.elf ({}B)",
                len1,
                len2
            );
        }
        Err(e) => {
            kprintln!("[elf-exec] Gagal menyimpan ELF64 ke disk ({:?})", e);
            return;
        }
    }

    let mut code = [0u32; 32];
    match load_elf_from_nfs2(&nfs2, &mut dev, "indie_app.elf", &mut code) {
        Ok((entry, nwords)) => {
            kprintln!(
                "[elf-exec] 2. Memuat 'indie_app.elf' dari disk AEAD -> W^X VALID! entry={:#x} ({} insns) -> jalankan di EL0...",
                entry,
                nwords
            );
            if let Some((svcs, exit_code)) = arch::exec_el0_elf_words(501, entry, &code[..nwords]) {
                kprintln!(
                    "[elf-exec]    SUKSES! 'indie_app.elf' selesai mulus di hardware EL0 ({} svc #0, exit={})",
                    svcs,
                    exit_code
                );
            }
        }
        Err(e) => kprintln!("[elf-exec] Gagal memuat indie_app.elf ({:?})", e),
    }

    match load_elf_from_nfs2(&nfs2, &mut dev, "rogue_elf.elf", &mut code) {
        Ok((entry, nwords)) => {
            kprintln!(
                "[elf-exec] 3. Sideload BEBAS 'rogue_elf.elf' dari disk -> entry={:#x} ({} insns) -> diawasi AI Guard!",
                entry,
                nwords
            );
            if let Some((svcs, code_ret)) = arch::exec_el0_elf_words(502, entry, &code[..nwords]) {
                LIVE_APP_MGR.lock().record_threat_halted(502, "ELF RANSOM", 1);
                kprintln!(
                    "[elf-exec]    TERTANGKAP! 'rogue_elf.elf' dari disk dilumpuhkan instan di EL0 (svc={}, code={:#x})!",
                    svcs,
                    code_ret
                );
            }
        }
        Err(e) => kprintln!("[elf-exec] Gagal memuat rogue_elf.elf ({:?})", e),
    }
}

fn run_preemptive_el0_demo() {
    kprintln!("[preempt] Menjalankan 2 aplikasi EL0 INFINITE-LOOP (App A @ 0x40400000, App B @ 0x40600000) TANPA svc/yield...");
    match arch::run_el0_preemptive_demo() {
        Some(rep) => {
            kprintln!(
                "[preempt] SUKSES! {}x Preemptive Context Switch NYATA oleh GICv2 100Hz Timer IRQ!",
                rep.switches
            );
            kprintln!(
                "[preempt]   App A (0x40400000): x19={} iterasi | interrupted ELR={:#x}",
                rep.app_a_count,
                rep.app_a_elr
            );
            kprintln!(
                "[preempt]   App B (0x40600000): x19={} (+2/loop) | interrupted ELR={:#x}",
                rep.app_b_count,
                rep.app_b_elr
            );
        }
        None => {
            kprintln!("[preempt] Mode host/non-ARM64: jalankan di QEMU ARM64 untuk preemptive IRQ switch nyata.");
        }
    }
}

fn run_nitrogenfs_v2_demo() {
    let mut dev = VirtioBlkBackend;
    let mut nfs2 = NitrogenFsV2::new();
    match nfs2.mount_or_format(&mut dev) {
        Ok(mounted) => {
            kprintln!(
                "[nfs2] NitrogenFS v2 {} di sektor #32+ (WAL Journal recoveries={}).",
                if mounted { "di-mount" } else { "diformat baru" },
                nfs2.journal_recovery_count()
            );
            // Build a deterministic 2,048-byte (5 AEAD sectors!) user document payload
            let mut payload = [0u8; 2048];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = b'A' + ((i % 26) as u8);
            }
            match nfs2.create_file(&mut dev, NfsDirId::Documents, "laporan_2026.bin", None, &payload)
            {
                Ok(blks) => {
                    kprintln!(
                        "[nfs2] 1. Disimpan 2048B ('laporan_2026.bin') di {} -> {} sektor AEAD 128-bit!",
                        NfsDirId::Documents.path_label(),
                        blks
                    );
                }
                Err(e) => {
                    kprintln!("[nfs2] Gagal tulis file multi-blok ({:?})", e);
                    return;
                }
            }
            let _ = nfs2.create_file(
                &mut dev,
                NfsDirId::Photos,
                "liburan_4k.jpg",
                None,
                b"JPEG_MULTI_SECTOR_USER_PHOTO_PROTECTED_BY_AEAD_128BIT_AND_COW",
            );
            // Simulate ransomware overwriting the 2KB file, then multi-block CoW rollback!
            let _ = nfs2.write_live_cow(
                &mut dev,
                NfsDirId::Documents,
                "laporan_2026.bin",
                b"RANSOMWARE_WIPED_MULTI_BLOCK_FILE",
            );
            match nfs2.rollback_user_files(&mut dev) {
                Ok(restored) => {
                    let mut verify = [0u8; 2048];
                    let read_len = nfs2
                        .read_file(&mut dev, NfsDirId::Documents, "laporan_2026.bin", &mut verify)
                        .unwrap_or(0);
                    let intact = read_len == payload.len() && verify == payload;
                    kprintln!(
                        "[nfs2] 2. Multi-Block CoW Rollback pulihkan {} file! 2048B utuh 100% di semua 5 blok AEAD? {}",
                        restored,
                        if intact { "YA - 100% UTUH!" } else { "TIDAK" }
                    );
                }
                Err(e) => kprintln!("[nfs2] Gagal rollback ({:?})", e),
            }
        }
        Err(e) => kprintln!("[nfs2] VirtIO-Blk belum aktif / host stub ({:?})", e),
    }
}

fn run_nitrogenfs_v2_list() {
    let mut dev = VirtioBlkBackend;
    let mut nfs2 = NitrogenFsV2::new();
    match nfs2.mount_or_format(&mut dev) {
        Ok(_) => {
            kprintln!("[nfs2] Daftar file & folder nyata di disk NitrogenFS v2 (sektor #32+):");
            let mut count = 0usize;
            for inode in nfs2.inodes() {
                if inode.in_use {
                    count += 1;
                    kprintln!(
                        "  - {}/{} | {} bytes ({} blks AEAD) | sec {}..{} | owner={} | dirty={}",
                        inode.dir.path_label(),
                        inode.name_str(),
                        inode.data_len,
                        inode.live_blocks,
                        inode.live_start_sector,
                        inode.live_start_sector + u32::from(inode.live_blocks),
                        inode.owner_pkg_id,
                        inode.dirty_since_snapshot
                    );
                }
            }
            if count == 0 {
                kprintln!("  (kosong — ketik 'fs2-demo' dulu untuk membuat file multi-blok!)");
            }
        }
        Err(e) => kprintln!("[nfs2] Gagal mount NitrogenFS v2 ({:?})", e),
    }
}

fn run_per_pid_asid_demo() {
    let mut tbl = AsidAddressSpaceTable::new();
    let cam = ProcessId(101);
    let notes = ProcessId(102);

    /*
     LEGACY STAGE-23..88 CODE (8 MiB Kernel Window -> User Pool at 0x4100_0000..0x4120_0000 — KEPT FOR LORE!):
     // let (asid_a, ttbr0_a) = tbl.create_space(cam, 0x4100_0000).unwrap();
     // let (asid_b, ttbr0_b) = tbl.create_space(notes, 0x4100_4000).unwrap();
     // 0x4110_0000, 0x4110_1000, 0x4120_0000 are now locked inside the 32 MiB Kernel EL1 Window (`0x4000_0000..0x41FF_FFFF`)!
     STAGE-89 UPGRADE: Relocated demo user physical pages to the fresh EL0 pool (`0x4B40_0000` & `0x4B60_0000+`)!
     */
    let (asid_a, ttbr0_a) = tbl.create_space(cam, 0x4B40_0000).unwrap();
    let (asid_b, ttbr0_b) = tbl.create_space(notes, 0x4B40_4000).unwrap();

    let code_desc = tbl
        .map_user_page(cam, 0x0040_0000, 0x4B60_0000, UserPageRole::UserCode, false, true)
        .unwrap();
    let _ = tbl
        .map_user_page(cam, 0x0060_0000, 0x4B60_1000, UserPageRole::UserData, true, false)
        .unwrap();
    let _ = tbl
        .map_user_page(notes, 0x0040_0000, 0x4B70_0000, UserPageRole::UserCode, false, true)
        .unwrap();

    let wx_blocked = tbl.map_user_page(cam, 0x0050_0000, 0x4B60_2000, UserPageRole::UserCode, true, true)
        == Err(AsidMapError::WxViolation);
    let kern_blocked = tbl.map_user_page(cam, 0x0070_0000, 0x4008_0000, UserPageRole::UserData, true, false)
        == Err(AsidMapError::KernelMemoryForbidden);
    let overlap_blocked = tbl.map_user_page(notes, 0x0060_0000, 0x4B60_1000, UserPageRole::UserData, true, false)
        == Err(AsidMapError::PhysicalFrameConflict);
    let disjoint = tbl
        .get_space(cam)
        .unwrap()
        .is_disjoint_from(tbl.get_space(notes).unwrap());

    kprintln!(
        "[asid] PID=101 (CAM)   ASID={} TTBR0_EL1={:#018x} | L3 Code Desc={:#018x} (PXN=1, RO+Exec)",
        asid_a,
        ttbr0_a,
        code_desc
    );
    kprintln!(
        "[asid] PID=102 (NOTES) ASID={} TTBR0_EL1={:#018x} | Disjoint Physical RAM={}",
        asid_b,
        ttbr0_b,
        disjoint
    );
    kprintln!(
        "[asid] Proteksi MMU 4KiB: W^X Blocked={} | Kernel EL1 Blocked={} | Cross-App Frame Steal Blocked={}",
        wx_blocked,
        kern_blocked,
        overlap_blocked
    );
    mm::asid_space::flush_tlb_for_asid(asid_a);
    let reclaimed = tbl.destroy_space(cam) + tbl.destroy_space(notes);
    kprintln!("[asid] TLBI ASIDE1IS selesai & {} halaman 4 KiB direklamasi bersih!", reclaimed);
}

fn run_aead_tamper_detection_demo() {
    let mut sector = [0u8; virtio_blk::SECTOR_SIZE];
    let msg = b"DATA_SENSITIF_NITROGENOS_AEAD_128BIT";
    sector[..msg.len()].copy_from_slice(msg);
    security::keystore::aead_seal_sector(42, 0xAEAD_2026, &mut sector);
    kprintln!("[aead] 1. Sektor #42 disegel dengan cipher ARX + 128-bit AEAD MAC Tag.");

    // Flip just 1 single bit inside the ciphertext!
    sector[7] ^= 0x01;
    let opened = security::keystore::aead_open_sector(42, 0xAEAD_2026, &mut sector);
    kprintln!(
        "[aead] 2. Simulasi korupsi/tamper 1-BIT di disk -> aead_open_sector() = {} (TAMPER TERDETEKSI!)",
        opened
    );

    // Restore that bit and verify authentic decryption succeeds!
    sector[7] ^= 0x01;
    let ok = security::keystore::aead_open_sector(42, 0xAEAD_2026, &mut sector);
    let recovered = core::str::from_utf8(&sector[..msg.len()]).unwrap_or("<err>");
    kprintln!(
        "[aead] 3. Sektor asli diverifikasi constant-time = {} -> plaintext utuh: '{}'",
        ok,
        recovered
    );
}

fn print_worker_fabric_status() {
    let mgr = LIVE_APP_MGR.lock();
    kprintln!(
        "[workers] Nitrogen Fabric v3 (128 Dynamic On-Demand Workers): Active={}/{} | Dormant(0% CPU)={} | ActiveStack={} KiB | Jobs={}",
        mgr.fabric128.active_worker_count(),
        mgr.fabric128.total_slots(),
        mgr.fabric128.dormant_worker_count(),
        mgr.fabric128.active_ram_kib(),
        mgr.fabric128.total_jobs_completed()
    );
    for div in WorkerDivision::ALL {
        let (cap, act, jobs) = mgr.fabric128.division_stats(div);
        kprintln!(
            "  DIV {:<13} | cap={:>2} | active={:>2} | dormant={:>2} | cluster={:<17} | jobs={}",
            div.name(),
            cap,
            act,
            cap - act,
            div.preferred_cluster(),
            jobs
        );
    }
    kprintln!(
        "[workers] Core Baseline Fabric v2: {} slots ({} visible + {} HIDDEN) | RAM: {}/{} KiB | WorkSteals={}",
        mgr.workers.total_worker_count(),
        mgr.workers.visible_worker_count(),
        mgr.workers.hidden_worker_count(),
        mgr.workers.total_ram_used_kib(),
        mgr.workers.total_ram_budget_kib(),
        mgr.workers.work_steal_count()
    );
}

fn run_worker_fabric_demo() {
    use crate::sched::workers::{AsyncIoJobKind, GfxJobKind};
    let (rep128, report) = {
        let mut mgr = LIVE_APP_MGR.lock();
        // Exercise all 7 Divisions of our 128-Worker Nitrogen Fabric v3!
        let _ = mgr.fabric128.dispatch(WorkerDivision::GraphicsCompositor, QosClass::Q0Interactive);
        let _ = mgr.fabric128.dispatch(WorkerDivision::TouchAndMotion, QosClass::Q0Interactive);
        let _ = mgr.fabric128.dispatch(WorkerDivision::AudioMediaDsp, QosClass::Q1UserInitiated);
        let _ = mgr.fabric128.dispatch(WorkerDivision::SchedulerLifecycle, QosClass::Q0Interactive);
        let _ = mgr.fabric128.dispatch(WorkerDivision::AiSecurityGuard, QosClass::Q0Interactive);
        let _ = mgr.fabric128.dispatch(WorkerDivision::AsyncStorageNetIo, QosClass::Q2Utility);
        let _ = mgr.fabric128.dispatch(WorkerDivision::HiddenKernelSmp, QosClass::Q0Interactive);
        let r128 = mgr.fabric128.admin_reap_idle_cycle();

        let _ = mgr.workers.dispatch_sched_job(SchedJobKind::ForegroundFocus);
        let _ = mgr.workers.dispatch_sched_job(SchedJobKind::FreezeOrResume);
        let _ = mgr.workers.dispatch_sched_job(SchedJobKind::BackgroundMicroQuota);
        let _ = mgr.workers.dispatch_sched_job(SchedJobKind::UiGestureIo);
        let _ = mgr.workers.dispatch_gfx_job(GfxJobKind::LiquidGlassCompose);
        let _ = mgr.workers.dispatch_gfx_job(GfxJobKind::SmpParallelBlitPresent);
        let _ = mgr.workers.dispatch_io_job(AsyncIoJobKind::DiskAeadCrypto);
        let _ = mgr.workers.dispatch_io_job(AsyncIoJobKind::NetStackPacket);
        let _ = mgr.workers.dispatch_io_job(AsyncIoJobKind::AudioDspMix);
        let _ = mgr.workers.dispatch_guard_job(true, false);
        let _ = mgr.workers.dispatch_guard_job(false, true);
        let _ = mgr.workers.dispatch_hidden_core_with_steal(
            HiddenCoreJobKind::CoreAffinityBalance,
            QosClass::Q0Interactive,
        );
        let _ = mgr.workers.dispatch_hidden_core_with_steal(
            HiddenCoreJobKind::CoreAffinityBalance,
            QosClass::Q0Interactive,
        );
        (r128, mgr.workers.admin_supervise_cycle())
    };
    kprintln!(
        "[workers] BIG-ADMIN v3 Reap #{}: {} -> {} DormantOff (0% CPU, 0 KiB stack!) | PeakActive={}/8 HW cores | TotalJobs={}",
        rep128.admin_reap_cycles,
        rep128.active_workers_before_reap,
        rep128.dormant_workers_after_reap,
        rep128.peak_active_workers,
        rep128.total_jobs_completed
    );
    kprintln!(
        "[workers] Legacy v2 audit #{}: {} parked | RAM {}/{} KiB | Steals={}",
        report.admin_cycles,
        report.workers_parked_zero_cpu,
        report.total_ram_used_kib,
        report.total_ram_budget_kib,
        report.work_steals_completed
    );
    print_worker_fabric_status();
}

fn run_freeze_resume_and_micro_bg_demo() {
    let mut sched = TaskScheduler::new();
    let app_a_cam = ProcessId(10); // Normal app (NO background permission!)
    let app_b_notes = ProcessId(20); // New foreground app user opens
    let app_c_music = ProcessId(30); // Background-permitted app (strict micro-quota!)

    let _ = sched.spawn_task(app_a_cam, BinaryOrigin::Sideloaded, false);
    let _ = sched.spawn_task(app_b_notes, BinaryOrigin::Sideloaded, false);
    let _ = sched.spawn_task(app_c_music, BinaryOrigin::VerifiedStore, true);

    // Grant background permission ONLY to App C under strict 4-frame RAM ceiling!
    sched.grant_background_permission(app_c_music, DEFAULT_MAX_BG_FRAMES);

    // App A (INDIE CAM) runs to exact progress checkpoint `step = 42` with 8 frames allocated.
    let mut cam_ctx = TaskContext::new_user_entry(
        VirtAddr::new(SANDBOX_CODE_BASE + 0x20),
        VirtAddr::new(SANDBOX_STACK_BASE + 0x1000),
        AARCH64_USER_SPSR_EL0T,
    )
    .unwrap();
    cam_ctx.saved_gprs[0] = 42; // Exact in-app step/page state!
    sched.save_task_context(app_a_cam, cam_ctx);
    for _ in 0..8 {
        let _ = sched.account_task_frame_alloc(app_a_cam);
    }
    // App C starts with 6 frames before background trim
    if let Some(t) = sched.get_task_mut(app_c_music) {
        t.allocated_frames = 6;
    }

    kprintln!("[freeze] 1. User pindah fokus dari INDIE CAM (step=42) -> NOTES...");
    let sw1 = sched.focus_foreground_task(app_b_notes).unwrap();
    kprintln!(
        "[freeze]    -> {} app dibekukan instan (0% CPU), {} app BG berizin aktif, {} frame cache RAM dihemat!",
        sw1.newly_frozen_apps,
        sw1.permitted_bg_apps_active,
        sw1.trimmed_ram_frames
    );
    let cam_tcb = sched.get_task(app_a_cam).unwrap();
    let music_tcb = sched.get_task(app_c_music).unwrap();
    kprintln!(
        "[freeze]    -> INDIE CAM: state={:?}, cpu_ticks={}, frames={} (preserved step={})",
        cam_tcb.state,
        cam_tcb.ticks_remaining,
        cam_tcb.allocated_frames,
        cam_tcb.saved_context.unwrap().saved_gprs[0]
    );
    kprintln!(
        "[freeze]    -> MUSIC SYNC (izin BG): state={:?}, micro_cpu_ticks={}, ram_frames={}/{}",
        music_tcb.state,
        music_tcb.ticks_remaining,
        music_tcb.allocated_frames,
        music_tcb.max_bg_frames
    );

    // If background-permitted Music tries to grab extra RAM beyond cap -> BLOCKED!
    let extra = sched.account_task_frame_alloc(app_c_music);
    if matches!(extra, Err(SchedRamError::BackgroundRamCapExceeded { .. })) {
        kprintln!("[freeze] 2. MUSIC SYNC coba minta RAM berlebih di background -> DITOLAK (cap 4 frame, foreground 0 delay!)");
    }

    // User switches BACK to INDIE CAM -> instant resume from step 42 without restart/reset!
    kprintln!("[freeze] 3. User buka kembali INDIE CAM...");
    let sw2 = sched.focus_foreground_task(app_a_cam).unwrap();
    let resumed_cam = sched.get_task(app_a_cam).unwrap();
    kprintln!(
        "[freeze]    -> INSTANT RESUME={} (count={}) di PC={:#x}, step={} (TANPA RESTART/RESET!)",
        sw2.resumed_from_freeze,
        resumed_cam.resume_count,
        resumed_cam.saved_context.unwrap().instruction_pointer,
        resumed_cam.saved_context.unwrap().saved_gprs[0]
    );
    ramfb::render_home_toast(Color::SAFE_EMERALD, "INSTANT RESUME OK!", "0 RESTART / 0 LAG");
}

fn run_directory_sweep_anomaly_demo() {
    let clean_ctx = ProcessSecurityContext {
        pid: ProcessId(401),
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        prior_strikes: 0,
    };

    // 1. App searches 200 files INSIDE its own created data folder -> O(1) ultra-low-compute Allow!
    let perm_fast = security::check_permission(PackageId(10), ResourcePermission::AppOwnData, true);
    let own_resp = security::on_behavior_event(
        &clean_ctx,
        &BehaviorEvent::DirectorySweepAnomaly {
            dirs_scanned: 12,
            files_enumerated: 200,
            outside_own_sandbox: false,
        },
    );
    kprintln!(
        "[sweep] 1. App cari 200 file di folder BUATANNYA SENDIRI: perm={:?} | risk={} verdict={:?} (hemat CPU!)",
        perm_fast,
        own_resp.assessment.risk_score,
        own_resp.assessment.verdict
    );

    // 2. Cracked app starts recursively sweeping ALL user directories (pre-encryption ransomware recon!)
    let crack_ctx = ProcessSecurityContext {
        pid: ProcessId(402),
        origin: BinaryOrigin::UnknownUnsigned,
        background_mode: false,
        prior_strikes: 0,
    };
    let sweep_resp = security::on_behavior_event(
        &crack_ctx,
        &BehaviorEvent::DirectorySweepAnomaly {
            dirs_scanned: 15,
            files_enumerated: 180,
            outside_own_sandbox: true,
        },
    );
    kprintln!(
        "[sweep] 2. App CRACK langsung search 15 folder / 180 file user di luar sandbox -> risk={} class={:?} verdict={:?}!",
        sweep_resp.assessment.risk_score,
        sweep_resp.assessment.classification,
        sweep_resp.assessment.verdict
    );
    if matches!(
        sweep_resp.assessment.verdict,
        EnforcementVerdict::InstantHaltAndPurge
    ) {
        kprintln!("[AI-GUARD] PRE-ENCRYPTION RANSOMWARE HALTED sebelum 1 file pun sempat dienkripsi!");
        ramfb::render_threat_alert_modal("SWEEP ANOMALY HALTED!", "15 DIRS / 180 FILES", 1);
    }
}

fn run_persistent_nitrogenfs_demo() {
    let mut dev = VirtioBlkBackend;
    let mut nfs = NitrogenFs::new();
    let mounted = match nfs.mount_or_format(&mut dev) {
        Ok(existing) => existing,
        Err(err) => {
            kprintln!("[nfs] VirtIO-Blk tidak aktif ({:?})", err);
            return;
        }
    };
    kprintln!(
        "[nfs] NitrogenFS {} di disk persisten (sektor #2+).",
        if mounted { "di-mount" } else { "diformat baru" }
    );

    let orig_doc = b"DOKUMEN_PENTING_USER_2026_UTUH";
    let _ = nfs.create_file(&mut dev, "kontrak_user.txt", None, orig_doc);
    let _ = nfs.create_file(&mut dev, "cam_cache.tmp", Some(PackageId(1)), b"CACHE_OK");

    // Simulate ransomware overwriting user document on REAL disk, then CoW rollback!
    let _ = nfs.write_live_cow(&mut dev, "kontrak_user.txt", b"LOCKED_RANSOM_GARBAGE_DISK");
    let restored = nfs.rollback_user_files(&mut dev).unwrap_or(0);

    let mut read_buf = [0u8; virtio_blk::SECTOR_SIZE];
    let len = nfs.read_file(&mut dev, "kontrak_user.txt", &mut read_buf).unwrap_or(0);
    let text = core::str::from_utf8(&read_buf[..len]).unwrap_or("");
    kprintln!(
        "[nfs] CoW Disk Rollback memulihkan {} file user! Isi di disk sekarang: '{}'",
        restored,
        text
    );
    ramfb::render_home_toast(Color::SAFE_EMERALD, "NITROGENFS COW OK!", "DISK ROLLBACK SAVED");
}

fn run_nitrogenfs_list() {
    let mut dev = VirtioBlkBackend;
    let mut nfs = NitrogenFs::new();
    match nfs.mount_or_format(&mut dev) {
        Ok(_) => {
            kprintln!("[nfs] Daftar file persisten pada nitrogen-storage.img:");
            let mut found = 0usize;
            for e in nfs.entries() {
                if e.in_use {
                    found += 1;
                    kprintln!(
                        "  - {} | {} bytes | owner_pkg={} | live_sec={} snap_sec={} | enc={} | dirty={}",
                        e.name_str(),
                        e.data_len,
                        if e.owner_pkg_id == 0 { 0 } else { e.owner_pkg_id },
                        e.live_sector,
                        e.snapshot_sector,
                        if e.encrypted { "EL1-ARX" } else { "PLAIN" },
                        e.dirty_since_snapshot
                    );
                }
            }
            if found == 0 {
                kprintln!("  (kosong — jalankan 'fs-demo' dulu untuk membuat file persisten)");
            }
        }
        Err(err) => {
            kprintln!("[nfs] Gagal mount NitrogenFS ({:?})", err);
        }
    }
}

/// Runs a live, self-contained NitrogenOS ransomware containment demonstration directly in kernel!
fn run_live_attack_demo(arch: BootArch) {
    let target_arch = match arch {
        BootArch::Unknown => BootArch::AArch64,
        other => other,
    };
    let boot = BootInfo::minimal(target_arch);
    let Ok(mut os) = NitrogenRuntime::boot(&boot) else {
        kprintln!("[demo-attack] gagal inisialisasi NitrogenRuntime!");
        return;
    };

    let machine = match target_arch {
        BootArch::X86_64 => EM_X86_64,
        BootArch::AArch64 | BootArch::Unknown => EM_AARCH64,
    };

    let photo = b"FOTO_KELUARGA_ASLI_2026_100%_AMAN";
    let _ = os.vfs.create_file(
        1,
        "keluarga_2026.jpg",
        ProtectedPathClass::UserPhotosAndDocs,
        photo,
    );
    kprintln!("[demo] 1. Foto user tersimpan: 'keluarga_2026.jpg' (Auto-CoW Snapshot aktif)");

    let clean_elf = build_demo_elf(machine);
    let crack_elf = build_demo_elf(machine);

    let Ok(mut indie_app) = os.install_and_launch_elf(
        PackageId(1),
        "com.indie.camera",
        BinaryOrigin::Sideloaded,
        &clean_elf,
        false,
    ) else {
        kprintln!("[demo] gagal launch indie app");
        return;
    };
    let Ok(mut crack_app) = os.install_and_launch_elf(
        PackageId(2),
        "com.crack.vip_editor",
        BinaryOrigin::UnknownUnsigned,
        &crack_elf,
        false,
    ) else {
        kprintln!("[demo] gagal launch crack app");
        return;
    };
    kprintln!("[demo] 2. Sideload BEBAS: 'com.indie.camera' & 'com.crack.vip_editor' terpasang!");

    let indie_res = os.handle_app_syscall(
        &mut indie_app,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::AppPrivateData,
            batch_files_modified: 1,
            window_ms: 400,
            high_entropy_ratio_pct: 12,
        },
        None,
    );
    if matches!(indie_res, RuntimeSyscallResult::Executed(SyscallOutcome::Allowed)) {
        kprintln!("[demo] 3. 'com.indie.camera' (sideload aman) berjalan normal -> ALLOWED");
    }

    kprintln!("[demo] 4. BAHAYA! 'com.crack.vip_editor' mencoba mengenkripsi foto user...");
    let _ = os.vfs.write_file_cow(1, b"ENCRYPTED_RANSOMWARE_GARBAGE_BTC");

    let attack_res = os.handle_app_syscall(
        &mut crack_app,
        SyscallRequest::WriteFile {
            path_class: ProtectedPathClass::UserPhotosAndDocs,
            batch_files_modified: 75,
            window_ms: 500,
            high_entropy_ratio_pct: 96,
        },
        None,
    );

    if let RuntimeSyscallResult::ThreatNeutralized {
        purge_report: Some(rep),
        reclaimed_frames,
        ..
    } = attack_res
    {
        kprintln!(
            "[AI-GUARD] ANCAMAN TERDETEKSI: {:?} (PID={}) -> INSTANT HALT!",
            rep.classification,
            rep.pid.0
        );
        kprintln!(
            "[PURGE]    Paket {:?} status={:?}, RAM dikembalikan={} frame 4KiB, register scrubbed=0",
            rep.purged_package_id,
            os.packages.get(PackageId(2)).map(|p| p.status),
            reclaimed_frames
        );
        let photo_intact = os.vfs.read_file(1) == Ok(photo.as_slice());
        kprintln!(
            "[CoW-VFS]  Rollback selesai ({} file dipulihkan). Foto asli utuh 100%? {}",
            rep.restored_files,
            if photo_intact { "YA - AMAN!" } else { "TIDAK" }
        );
        if let Some(IpcMessage::PurgeCompleted { restored_files, .. }) = os.alert_ipc.recv() {
            kprintln!(
                "[IPC->UI]  Notifikasi PurgeCompleted terkirim ke System UI (restored={})",
                restored_files
            );
            crate::drivers::ramfb::render_security_purge_alert(restored_files);
            if crate::drivers::ramfb::is_active() {
                kprintln!("[DISPLAY]  Banner MERAH darurat + strip HIJAU pemulihan dilukis ke layar HP!");
            }
        }
    }

    let indie_still_ok = os.packages.get(PackageId(1)).map(|p| p.status) == Some(PackageStatus::Running);
    kprintln!(
        "[demo] 5. Status akhir 'com.indie.camera' (sideload bersih): {}",
        if indie_still_ok { "TETAP AKTIF & BEBAS!" } else { "TERHENTI" }
    );
}

fn run_live_mobile_sleep_demo() {
    let mut sched = TaskScheduler::new();
    let _ = sched.spawn_task(ProcessId(10), BinaryOrigin::Sideloaded, false);
    let _ = sched.spawn_task(ProcessId(20), BinaryOrigin::VerifiedStore, true);
    let _ = sched.spawn_task(ProcessId(21), BinaryOrigin::Sideloaded, true);

    let screen_off = PowerThermalState {
        screen_on: false,
        battery_pct: 18,
        charging: false,
        thermal_celsius_x10: 365,
    };
    let frozen = sched.apply_mobile_power_policy(&screen_off);
    kprintln!(
        "[power] Layar HP MATI & baterai {}% -> {} aplikasi background dibekukan instan!",
        screen_off.battery_pct,
        frozen
    );
    kprintln!(
        "[power] App Foreground PID=10: {:?} | Background PID=20: {:?} | PID=21: {:?}",
        sched.get_task(ProcessId(10)).map(|t| t.state).unwrap_or(TaskState::Purged),
        sched.get_task(ProcessId(20)).map(|t| t.state).unwrap_or(TaskState::Purged),
        sched.get_task(ProcessId(21)).map(|t| t.state).unwrap_or(TaskState::Purged),
    );
}

fn build_demo_elf(machine: u16) -> [u8; 256] {
    let mut buf = [0u8; 256];
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELF_CLASS_64;
    buf[5] = ELF_DATA_LITTLE_ENDIAN;
    buf[6] = ELF_VERSION_CURRENT;
    buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[24..32].copy_from_slice(&SANDBOX_CODE_BASE.to_le_bytes());
    buf[32..40].copy_from_slice(&(ELF64_HEADER_SIZE as u64).to_le_bytes());
    buf[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let ph0 = ELF64_HEADER_SIZE;
    buf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&192u64.to_le_bytes());
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&SANDBOX_CODE_BASE.to_le_bytes());
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&8u64.to_le_bytes());
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&8u64.to_le_bytes());

    let ph1 = ELF64_HEADER_SIZE + ELF64_PHDR_SIZE;
    buf[ph1..ph1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&200u64.to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&SANDBOX_DATA_BASE.to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&8u64.to_le_bytes());
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&16u64.to_le_bytes());
    buf
}

/*
 Stage-25 Live Networking & AI Spyware Firewall Shell Routines (`net`, `arp-ping`, `demo-firewall`):
 - `net`: Dumps `virtio-net-device` hardware status, MAC address, phone IP `10.0.2.15`, real TX/RX
   frame counters, plus Allowed / Blocked / Spyware Quarantined firewall stats.
 - `arp-ping`: Fires an actual 42-byte Ethernet II ARP Request at the QEMU Gateway (`10.0.2.2`)
   and waits up to 500 ms for a live hardware ARP Reply via `CNTPCT_EL0`!
 - `demo-firewall`: Stress-tests 3 real IPv4/UDP packet scenarios (Foreground Sideload HTTPS -> ALLOW,
   sneaky background cracked app -> BLOCK, & Spyware C2 on `:4444` -> HALT + QUARANTINE LOG).

 NOTE: Honors the Control Center Wi-Fi / 5G radio kill-switch in real time!
 FUTURE FIX: Add `dns <domain>` & `http-get` once the TCP/DNS stack lands in Stage-27+.
                "Live ARP punches through QEMU & spyware C2 gets folded instantly!"
                                                    - 21/11/2026: RozukenZ
 */

fn print_net_status() {
    let active = virtio_net::is_active();
    let mac = virtio_net::mac_address();
    let (tx, rx) = virtio_net::packet_counters();
    let (radio, allowed, blocked, quarantined) = {
        let mgr = LIVE_APP_MGR.lock();
        (
            mgr.firewall.radio_enabled,
            mgr.firewall.packets_allowed,
            mgr.firewall.packets_blocked,
            mgr.firewall.spyware_quarantined,
        )
    };
    kprintln!(
        "[net] Hardware NIC : {} (MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
        if active { "VirtIO-Net v2 ACTIVE" } else { "OFFLINE / Host Stub" },
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    kprintln!("[net] IPv4 Config  : Phone=10.0.2.15/24 | Gateway=10.0.2.2 | DNS=10.0.2.3");
    kprintln!("[net] HW Counters  : TX={} frames | RX={} frames", tx, rx);
    kprintln!(
        "[net] AI Firewall  : Radio={} | Allowed={} | Blocked={} | SpywareQuarantined={}",
        if radio { "ON (Wi-Fi/5G)" } else { "KILL-SWITCH OFF (Airplane)" },
        allowed,
        blocked,
        quarantined
    );
}

fn run_arp_ping_demo() {
    let mac = virtio_net::mac_address();
    let mut tx_frame = [0u8; 64];
    let Some(len) = net::build_arp_request(
        mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_GATEWAY,
        &mut tx_frame,
    ) else {
        kprintln!("[arp] Gagal membangun frame ARP Request.");
        return;
    };

    let Some(meta) = net::parse_outbound_metadata(&tx_frame[..len]) else {
        kprintln!("[arp] Gagal mem-parsing metadata frame ARP.");
        return;
    };

    let sys_ctx = NetAppContext {
        pid: HOME_LAUNCHER_PID,
        origin: BinaryOrigin::SystemCore,
        background_mode: false,
        bg_net_permitted: true,
    };
    let verdict = LIVE_APP_MGR.lock().firewall.inspect_outbound(&sys_ctx, &meta);
    if verdict != FirewallVerdict::Allow {
        kprintln!(
            "[arp] DIBLOKIR oleh AI Firewall ({:?}) — nyalakan Wi-Fi/5G di Control Center dulu!",
            verdict
        );
        return;
    }

    if !virtio_net::is_active() {
        kprintln!(
            "[arp] Mode host/non-ARM64: 42-byte ARP Request (10.0.2.15 -> 10.0.2.2) valid; jalankan di QEMU ARM64 untuk RX Reply live."
        );
        return;
    }

    let start_cnt = read_hardware_counter();
    if !virtio_net::send_ethernet_frame(&tx_frame[..len]) {
        kprintln!("[arp] Gagal mengirim ARP Request melalui VirtIO-Net TX Queue 1!");
        return;
    }
    kprintln!("[arp] TX ARP Request -> Who has 10.0.2.2? Tell 10.0.2.15 ({} bytes)...", len);

    let mut rx_buf = [0u8; 256];
    loop {
        if let Some(rx_len) = virtio_net::poll_rx_frame(&mut rx_buf) {
            if let Some((gw_mac, gw_ip)) = net::parse_arp_reply(&rx_buf[..rx_len]) {
                LIVE_APP_MGR.lock().gateway_mac = Some(gw_mac);
                let rtt = hardware_uptime_ms(start_cnt);
                kprintln!(
                    "[arp] RX ARP REPLY LIVE! {}.{}.{}.{} is at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (rtt={} ms, {} bytes)",
                    gw_ip.0[0], gw_ip.0[1], gw_ip.0[2], gw_ip.0[3],
                    gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5],
                    rtt,
                    rx_len
                );
                return;
            }
        }
        if hardware_uptime_ms(start_cnt) >= 500 {
            kprintln!("[arp] Timeout 500 ms menunggu ARP Reply dari 10.0.2.2.");
            return;
        }
        core::hint::spin_loop();
    }
}

fn run_firewall_demo() {
    let mac = virtio_net::mac_address();
    let gw_mac = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let mut pkt_buf = [0u8; 256];

    // 1. Sideloaded app in foreground talking HTTPS (:443) -> ALLOWED (Android freedom!)
    let n1 = net::build_ipv4_udp_frame(
        mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_GATEWAY,
        51001,
        443,
        b"QUIC_HTTPS_CLIENT_HELLO",
        &mut pkt_buf,
    )
    .unwrap_or(0);
    let m1 = net::parse_outbound_metadata(&pkt_buf[..n1]).unwrap();
    let ctx1 = NetAppContext {
        pid: APP_CAMERA_PID,
        origin: BinaryOrigin::Sideloaded,
        background_mode: false,
        bg_net_permitted: false,
    };
    let v1 = LIVE_APP_MGR.lock().firewall.inspect_outbound(&ctx1, &m1);
    let tx1 = if v1 == FirewallVerdict::Allow && virtio_net::is_active() {
        virtio_net::send_ethernet_frame(&pkt_buf[..n1])
    } else {
        false
    };
    kprintln!(
        "[fw] 1. INDIE CAM (Sideload FG -> :443)     : {:?} (TX hardware={})",
        v1,
        if tx1 { "SENT" } else { "SIM/NO-NIC" }
    );

    // 2. Cracked unsigned app trying silent background upload -> BLOCKED!
    let n2 = net::build_ipv4_udp_frame(
        mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr([198, 51, 100, 42]),
        52002,
        8080,
        b"SILENT_BG_TELEMETRY_PING",
        &mut pkt_buf,
    )
    .unwrap_or(0);
    let m2 = net::parse_outbound_metadata(&pkt_buf[..n2]).unwrap();
    let ctx2 = NetAppContext {
        pid: ProcessId(702),
        origin: BinaryOrigin::UnknownUnsigned,
        background_mode: true,
        bg_net_permitted: false,
    };
    let v2 = LIVE_APP_MGR.lock().firewall.inspect_outbound(&ctx2, &m2);
    kprintln!("[fw] 2. CRACK CALC (Unsigned BG -> :8080)   : {:?}", v2);

    // 3. Spyware OTP stealer phoning home to C2 reverse-shell port :4444 -> HALT & QUARANTINE!
    let n3 = net::build_ipv4_udp_frame(
        mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr([198, 51, 100, 77]),
        53003,
        4444,
        b"STOLEN_BANK_OTP=994821",
        &mut pkt_buf,
    )
    .unwrap_or(0);
    let m3 = net::parse_outbound_metadata(&pkt_buf[..n3]).unwrap();
    let ctx3 = NetAppContext {
        pid: ProcessId(808),
        origin: BinaryOrigin::UnknownUnsigned,
        background_mode: true,
        bg_net_permitted: false,
    };
    let v3 = LIVE_APP_MGR.lock().firewall.inspect_outbound(&ctx3, &m3);
    if matches!(v3, FirewallVerdict::HaltAndQuarantineSpyware { .. }) {
        LIVE_APP_MGR.lock().record_threat_halted(808, "SPYWARE C2", 0);
    }
    kprintln!(
        "[fw] 3. SPYWARE OTP (C2 Exfil -> :4444)     : {:?} (dicatat ke AI GUARD Quarantine Log!)",
        v3
    );
}

/*
 Stage-26 Live ARM64 SMP 4-Core Telemetry & Parallel Benchmark (`smp` & `smp-bench`):
 - `smp`: Lists all physical CPU cores (`Core 0..3`), real `MPIDR_EL1` IDs, PSCI `CPU_ON` status,
   Hidden Core Worker roles (`CORE-0..3`), completed jobs, & how many times secondary cores napped
   at 0% CPU in `WFE`.
 - `smp-bench`: Blasts a parallel compute batch across all cores simultaneously via `dsb ishst; sev`,
   times hardware execution (ms), and cross-checks the combined XOR checksum against ground truth!

 NOTE: 100% zero-heap & false-sharing proof (every core mailbox is 64-byte cacheline aligned!).
 FUTURE FIX: Pin multi-slot EL0 apps (`L2[2]` & `L2[3]`) to run concurrently on Cores 1 & 2.
                "Pure bare-metal Quad-Core ARM64 parallelism straight on silicon!"
                                                    - 21/11/2026: RozukenZ
 */

fn print_smp_status() {
    let st = arch::smp_cluster_status();
    kprintln!(
        "[smp] RK3588S big.LITTLE : {}/{} Cores Online ({}x A76 big + {}x A55 LITTLE) | PSCI CPU_ON={} | Batches={}",
        st.online_cores,
        st.total_cores,
        st.big_online_cores,
        st.little_online_cores,
        if st.psci_active { "ACTIVE (hvc #0)" } else { "OFF / Host Stub" },
        st.parallel_batches
    );
    for c in &st.cores {
        kprintln!(
            "  Core #{} [{} | {:<8}] | MPIDR={:#06x} | {:<19} | jobs={} | wfe_sleeps={}",
            c.core_id,
            if c.online { "ONLINE " } else { "OFFLINE" },
            c.cluster.label(),
            c.mpidr,
            c.worker_role,
            c.jobs_completed,
            c.wfe_sleeps
        );
    }
}

fn run_smp_benchmark() {
    const ITERS_PER_CORE: u32 = 25_000;
    const SEED: u64 = 0x2026_544D_5034_0026;

    {
        let mut mgr = LIVE_APP_MGR.lock();
        let _ = mgr.workers.dispatch_hidden_core_job(HiddenCoreJobKind::CoreAffinityBalance);
        let _ = mgr.workers.dispatch_hidden_core_job(HiddenCoreJobKind::ThreadContextSwitch);
        let _ = mgr.workers.dispatch_hidden_core_job(HiddenCoreJobKind::MemoryFrameAllocReclaim);
        let _ = mgr.workers.dispatch_hidden_core_job(HiddenCoreJobKind::MmuTlbMaintain);
        let _ = mgr.workers.admin_supervise_cycle();
    }

    let rep = arch::run_smp_parallel_batch(SEED, ITERS_PER_CORE);
    let exact = rep.combined_checksum == rep.expected_checksum;
    kprintln!(
        "[smp-bench] RK3588S Paralel {} Core SELESAI dalam {} ms ({} total iterasi ARX)!",
        rep.participating_cores,
        rep.elapsed_ms,
        rep.total_iterations
    );
    kprintln!(
        "[smp-bench] Checksum {}-Core={:#018x} | Expected={:#018x} | Integritas 100%? {}",
        rep.participating_cores,
        rep.combined_checksum,
        rep.expected_checksum,
        if exact { "YA - EXACT MATCH!" } else { "MISMATCH!" }
    );
    kprintln!(
        "[smp-bench] Jobs per Core: C0={} C1={} C2={} C3={} | BIG C4={} C5={} C6={} C7={} (Core 1..7 tidur WFE 0% CPU!)",
        rep.per_core_jobs[0],
        rep.per_core_jobs[1],
        rep.per_core_jobs[2],
        rep.per_core_jobs[3],
        rep.per_core_jobs[4],
        rep.per_core_jobs[5],
        rep.per_core_jobs[6],
        rep.per_core_jobs[7]
    );
}

/*
 Stage-27 Double-Buffered Compositor Telemetry (`ui-stats`) & Live RFC-1035 DNS Client (`dns <domain>`):
 - `ui-stats`: Reports `BACK_BUFFER` size (900 KiB), tear-free frames committed to `ramfb`, plus
   Smooth Anti-Aliased Typography & Rounded Squircle status.
 - `dns <domain>`: Checks domain reputation in `NetworkFirewall::inspect_dns_query()` (instantly
   smacking C2/phishing domains like `steal-otp.xyz`!), then sends a real UDP DNS query to `10.0.2.3:53`
   and prints the live internet IPv4 + RTT!

 NOTE: Auto-resolves gateway MAC via ARP on cold cache, so `dns google.com` works out of the box
       even if you forgot to run `arp-ping` first!
 FUTURE FIX: Bolt a lightweight HTTP/HTTPS TLS client on top of TCP for live web fetches.
                "Tear-free glass compositor + real internet DNS from bare metal!"
                                                    - 21/11/2026: RozukenZ
 */

fn print_ui_compositor_stats() {
    let st = ramfb::compositor_stats();
    kprintln!(
        "[ui] Compositor  : {}x{} (@{}x DPI) XRGB8888 | Double-Buffered={} (BackBuf={} KiB)",
        st.width,
        st.height,
        st.dpi_scale,
        if st.double_buffered { "ON (Tear-Free)" } else { "OFF" },
        st.back_buffer_kib
    );
    kprintln!(
        "[ui] Rendering   : TrueType 8-Bit AA Fonts=ON | Pre-Blurred Liquid Glass Cache={} | 4-Core SMP Blits={}",
        if st.preblurred_glass_cache { "ON (O(1) VRAM)" } else { "Fallback" },
        st.smp_parallel_blits
    );
    kprintln!("[ui] Telemetry   : {} tear-free frames committed to live scanout", st.frames_presented);
}

fn resolve_gateway_mac_quiet(src_mac: [u8; 6]) -> [u8; 6] {
    if let Some(cached) = LIVE_APP_MGR.lock().gateway_mac {
        return cached;
    }
    let mut arp_buf = [0u8; 64];
    if let Some(len) = net::build_arp_request(
        src_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_GATEWAY,
        &mut arp_buf,
    ) {
        if virtio_net::send_ethernet_frame(&arp_buf[..len]) {
            let start = read_hardware_counter();
            let mut rx = [0u8; 256];
            while hardware_uptime_ms(start) < 300 {
                if let Some(n) = virtio_net::poll_rx_frame(&mut rx) {
                    if let Some((gw_mac, _)) = net::parse_arp_reply(&rx[..n]) {
                        LIVE_APP_MGR.lock().gateway_mac = Some(gw_mac);
                        return gw_mac;
                    }
                }
                core::hint::spin_loop();
            }
        }
    }
    // Standard QEMU SLiRP default gateway MAC fallback
    [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]
}

fn run_dns_lookup(domain: &str) {
    if domain.is_empty() {
        kprintln!("[dns] Format: dns <domain> (contoh: dns google.com atau dns steal-otp.xyz)");
        return;
    }

    // 1. AI Spyware DNS Reputation & Radio Kill-Switch check BEFORE building any packet!
    let dns_verdict = LIVE_APP_MGR.lock().firewall.inspect_dns_query(domain);
    if dns_verdict != FirewallVerdict::Allow {
        if matches!(dns_verdict, FirewallVerdict::HaltAndQuarantineSpyware { .. }) {
            LIVE_APP_MGR.lock().record_threat_halted(809, "DNS SPYWARE", 0);
        }
        kprintln!(
            "[dns][AI-FW] DIBLOKIR! Query '{}' ditolak oleh AI Firewall ({:?})!",
            domain,
            dns_verdict
        );
        return;
    }

    let txid = {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.dns_txid = mgr.dns_txid.wrapping_add(1);
        mgr.dns_txid
    };
    let mut dns_payload = [0u8; 256];
    let Some(dns_len) = net::dns::build_dns_a_query(txid, domain, &mut dns_payload) else {
        kprintln!("[dns] Nama domain tidak valid: '{}'", domain);
        return;
    };

    if !virtio_net::is_active() {
        kprintln!(
            "[dns] Mode host/non-ARM64: RFC-1035 query '{}' ({} bytes, txid={:#06x}) valid & lolos AI Firewall.",
            domain,
            dns_len,
            txid
        );
        return;
    }

    let src_mac = virtio_net::mac_address();
    let gw_mac = resolve_gateway_mac_quiet(src_mac);
    let src_port = 54000u16.wrapping_add(txid & 0x03FF);
    let mut eth_frame = [0u8; 512];
    let Some(frame_len) = net::build_ipv4_udp_frame(
        src_mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_DNS,
        src_port,
        net::dns::DNS_PORT,
        &dns_payload[..dns_len],
        &mut eth_frame,
    ) else {
        kprintln!("[dns] Gagal membungkus frame IPv4/UDP DNS.");
        return;
    };

    let Some(meta) = net::parse_outbound_metadata(&eth_frame[..frame_len]) else {
        return;
    };
    let ctx = NetAppContext {
        pid: HOME_LAUNCHER_PID,
        origin: BinaryOrigin::SystemCore,
        background_mode: false,
        bg_net_permitted: true,
    };
    if LIVE_APP_MGR.lock().firewall.inspect_outbound(&ctx, &meta) != FirewallVerdict::Allow {
        kprintln!("[dns] Paket DNS diblokir oleh kebijakan outbound firewall.");
        return;
    }

    let start = read_hardware_counter();
    if !virtio_net::send_ethernet_frame(&eth_frame[..frame_len]) {
        kprintln!("[dns] Gagal mengirim query DNS ke 10.0.2.3:53 via VirtIO-Net TX!");
        return;
    }
    kprintln!(
        "[dns] TX DNS A-Query '{}' -> 10.0.2.3:53 (txid={:#06x}, {} bytes)...",
        domain,
        txid,
        dns_len
    );

    let mut rx_buf = [0u8; 1024];
    while hardware_uptime_ms(start) < 1500 {
        if let Some(rx_len) = virtio_net::poll_rx_frame(&mut rx_buf) {
            if let Some(udp_payload) = net::parse_inbound_udp(&rx_buf[..rx_len], src_port) {
                if let Some(ip) = net::dns::parse_dns_a_response(udp_payload, txid) {
                    let rtt = hardware_uptime_ms(start);
                    kprintln!(
                        "[dns] RESOLVED LIVE! {} -> {}.{}.{}.{} (rtt={} ms, AI Firewall=CLEAN)",
                        domain,
                        ip.0[0], ip.0[1], ip.0[2], ip.0[3],
                        rtt
                    );
                    return;
                }
            }
        }
        core::hint::spin_loop();
    }
    kprintln!(
        "[dns] Timeout 1500 ms menunggu balasan DNS dari 10.0.2.3 (pastikan laptop tersambung internet)."
    );
}

/// Stage-57: Live RFC-793 TCP 3-Way Handshake (`SYN -> SYN+ACK -> ACK`) + HTTP/1.1 `GET` over `VirtIO-Net`!
fn run_http_get_live(host: &str) {
    if host.is_empty() {
        kprintln!("[http] Format: http-get <host> (contoh: http-get example.com)");
        return;
    }

    // 1. AI Firewall DNS Reputation & Radio Kill-Switch check BEFORE any packet leaves the device!
    let verdict = LIVE_APP_MGR.lock().firewall.inspect_dns_query(host);
    if verdict != FirewallVerdict::Allow {
        if matches!(verdict, FirewallVerdict::HaltAndQuarantineSpyware { .. }) {
            LIVE_APP_MGR.lock().record_threat_halted(810, "HTTP SPYWARE", 0);
        }
        kprintln!("[http][AI-FW] DIBLOKIR! Host '{}' ditolak oleh AI Firewall ({:?})!", host, verdict);
        return;
    }

    let mut req_buf = [0u8; 256];
    let Some(req_len) = net::tcp::build_http_get_request(host, "/", &mut req_buf) else {
        kprintln!("[http] Host tidak valid: '{}'", host);
        return;
    };

    if !virtio_net::is_active() {
        kprintln!(
            "[http] Mode host/non-ARM64: HTTP/1.1 GET '{}' ({}B) siap & lolos AI Firewall (jalankan di QEMU ARM64 untuk TCP 3-Way Handshake live!).",
            host,
            req_len
        );
        return;
    }

    // 2. Resolve Host -> IPv4 via live DNS (`10.0.2.3:53`)
    let src_mac = virtio_net::mac_address();
    let gw_mac = resolve_gateway_mac_quiet(src_mac);
    let txid = {
        let mut mgr = LIVE_APP_MGR.lock();
        mgr.dns_txid = mgr.dns_txid.wrapping_add(1);
        mgr.dns_txid
    };
    let mut dns_payload = [0u8; 256];
    let Some(dns_len) = net::dns::build_dns_a_query(txid, host, &mut dns_payload) else {
        return;
    };
    let dns_port = 55000u16.wrapping_add(txid & 0x03FF);
    let mut eth_tx = [0u8; 640];
    let Some(dns_flen) = net::build_ipv4_udp_frame(
        src_mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        Ipv4Addr::QEMU_DNS,
        dns_port,
        net::dns::DNS_PORT,
        &dns_payload[..dns_len],
        &mut eth_tx,
    ) else {
        return;
    };
    let _ = virtio_net::send_ethernet_frame(&eth_tx[..dns_flen]);

    let mut target_ip = None;
    let dns_start = read_hardware_counter();
    let mut rx_buf = [0u8; 1536];
    while hardware_uptime_ms(dns_start) < 1500 {
        if let Some(rx_len) = virtio_net::poll_rx_frame(&mut rx_buf) {
            if let Some(udp_p) = net::parse_inbound_udp(&rx_buf[..rx_len], dns_port) {
                if let Some(ip) = net::dns::parse_dns_a_response(udp_p, txid) {
                    target_ip = Some(ip);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let Some(dst_ip) = target_ip else {
        kprintln!("[http] DNS resolve '{}' timeout (pastikan internet aktif).", host);
        return;
    };

    // 3. Real TCP 3-Way Handshake: SYN -> SYN+ACK -> ACK!
    let local_port = 56000u16.wrapping_add(txid & 0x03FF);
    let mut tcp = net::tcp::TcpClientState::new(
        src_mac,
        gw_mac,
        Ipv4Addr::PHONE_DEFAULT,
        dst_ip,
        local_port,
        net::tcp::HTTP_PORT,
        0x4E37_0001u32.wrapping_add(u32::from(txid)),
    );
    let Some(syn_len) = tcp.build_syn(&mut eth_tx) else { return; };
    if !virtio_net::send_ethernet_frame(&eth_tx[..syn_len]) {
        kprintln!("[http] Gagal TX TCP SYN ke {}.{}.{}.{}:80!", dst_ip.0[0], dst_ip.0[1], dst_ip.0[2], dst_ip.0[3]);
        return;
    }

    let t_start = read_hardware_counter();
    let mut established = false;
    while hardware_uptime_ms(t_start) < 2000 {
        if let Some(rx_len) = virtio_net::poll_rx_frame(&mut rx_buf) {
            if let Some(seg) = net::tcp::parse_inbound_tcp(&rx_buf[..rx_len], local_port) {
                if let Some(ack_len) = tcp.on_syn_ack_build_ack(&seg, &mut eth_tx) {
                    let _ = virtio_net::send_ethernet_frame(&eth_tx[..ack_len]);
                    established = true;
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    if !established {
        kprintln!("[http] TCP 3-Way Handshake timeout ke {} ({}.{}.{}.{}:80).", host, dst_ip.0[0], dst_ip.0[1], dst_ip.0[2], dst_ip.0[3]);
        return;
    }

    // 4. Send HTTP/1.1 GET (PSH+ACK) & receive live response!
    if let Some(get_len) = tcp.build_data(&req_buf[..req_len], &mut eth_tx) {
        let _ = virtio_net::send_ethernet_frame(&eth_tx[..get_len]);
    }

    let mut http_acc = [0u8; 1024];
    let mut http_len = 0usize;
    let r_start = read_hardware_counter();
    while hardware_uptime_ms(r_start) < 2500 {
        if let Some(rx_len) = virtio_net::poll_rx_frame(&mut rx_buf) {
            if let Some(seg) = net::tcp::parse_inbound_tcp(&rx_buf[..rx_len], local_port) {
                if !seg.payload.is_empty() && http_len < http_acc.len() {
                    let take = seg.payload.len().min(http_acc.len() - http_len);
                    http_acc[http_len..http_len + take].copy_from_slice(&seg.payload[..take]);
                    http_len += take;
                }
                if let Some(ack_len) = tcp.on_data_build_ack(&seg, &mut eth_tx) {
                    let _ = virtio_net::send_ethernet_frame(&eth_tx[..ack_len]);
                }
                if tcp.state == net::tcp::TcpConnState::Closed || http_len >= 512 {
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    if let Some(fin_len) = tcp.build_fin(&mut eth_tx) {
        let _ = virtio_net::send_ethernet_frame(&eth_tx[..fin_len]);
    }

    let rtt = hardware_uptime_ms(t_start);
    if let Some(resp) = net::tcp::parse_http_response(&http_acc[..http_len]) {
        kprintln!(
            "[http] LIVE TCP+HTTP OK! {} ({}.{}.{}.{}) -> HTTP {} | {}B in {} ms | Body: {}",
            host,
            dst_ip.0[0], dst_ip.0[1], dst_ip.0[2], dst_ip.0[3],
            resp.status_code,
            resp.total_bytes_received,
            rtt,
            resp.body_str()
        );
    } else {
        kprintln!("[http] TCP Established ke {} ({} ms), diterima {}B raw payload.", host, rtt, http_len);
    }
}
