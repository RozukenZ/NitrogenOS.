//! Stage-4 integration tests covering Linear Framebuffer rendering, Hardware Timer preemption,
//! and EL0/Ring-3 Userspace Sandbox isolation + automatic RAM frame reclamation.

/*
 Oke, test suite Stage-4 ini ngebuktiin tiga komponen penentu rasa OS beneran di NitrogenOS:
 1. Framebuffer beneran nggambar splash boot minimalis + banner merah darurat + strip hijau
    pemulihan saat foto user diselamatkan CoW rollback (dan gak pernah crash keluar batas layar).
 2. Hardware Timer (`SystemClock`) langsung menendang proses malware di tengah quantum begitu
    AI Security Guard membekukannya, sekaligus mencekik proses background boros baterai.
 3. Userspace Sandbox (`AppSandbox`) menolak celah pointer leak ke memori kernel, melarang
    penulisan ke Guard Page, dan menyedot balik 100% frame RAM fisik pas malware di-purge!

 NOTE: Semua bisa dites cepat di host tanpa nunggu layar QEMU nyala.
 FUTURE FIX: Tambah test verifikasi register context-switch saat Stage-5 dimulai.
                "Sikattt!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::{read_hardware_counter, SystemClock, TickDecision, TimerConfig};
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::mm::frame_allocator::BitmapFrameAllocator;
use nitrogen_kernel::mm::paging::VirtAddr;
use nitrogen_kernel::mm::{MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::sandbox::{
    AppSandbox, SandboxError, SandboxState, KERNEL_HIGHER_HALF_START, SANDBOX_DATA_BASE,
    SANDBOX_STACK_GUARD,
};
use nitrogen_kernel::sched::{TaskScheduler, TaskState, DEFAULT_BACKGROUND_BUDGET};
use nitrogen_kernel::security::policy::{BinaryOrigin, ProcessId};

#[test]
fn framebuffer_draws_boot_splash_and_security_purge_banner_safely() {
    const W: usize = 64;
    const H: usize = 40;
    let mut backbuffer = [0u32; W * H];

    let mut canvas =
        FramebufferCanvas::from_slice(&mut backbuffer, W, H, W).expect("valid canvas");

    // 1. Draw boot splash: top accent bar cyan, lower viewport dark Nitrogen background.
    canvas.draw_boot_splash();
    assert_eq!(canvas.get_pixel(0, 0), Some(Color::NITROGEN_ACCENT.to_bgra_u32()));
    assert_eq!(
        canvas.get_pixel(10, H - 1),
        Some(Color::NITROGEN_BG.to_bgra_u32())
    );

    // 2. Draw security alert banner with 2 restored user files: red alert + emerald strip below.
    canvas.draw_security_purge_banner(2);
    assert_eq!(
        canvas.get_pixel(5, 0),
        Some(Color::ALERT_CRITICAL_RED.to_bgra_u32())
    );
    let alert_h = (H / 10).max(4);
    assert_eq!(
        canvas.get_pixel(5, alert_h),
        Some(Color::SAFE_EMERALD.to_bgra_u32())
    );

    // 3. Out-of-bounds draw/read never panics.
    canvas.put_pixel(W + 50, H + 50, Color::TEXT_PRIMARY);
    assert_eq!(canvas.get_pixel(W, H), None);
}

#[test]
fn hardware_timer_preempts_halted_malware_immediately_and_throttles_background_app() {
    let mut sched = TaskScheduler::new();
    let fg_clean = ProcessId(11);
    let bg_greedy = ProcessId(22);
    let malware_pid = ProcessId(666);

    assert!(sched.spawn_task(fg_clean, BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(bg_greedy, BinaryOrigin::VerifiedStore, true));
    assert!(sched.spawn_task(malware_pid, BinaryOrigin::UnknownUnsigned, false));

    let mut clock = SystemClock::new(TimerConfig::default_mobile());

    // 1. Malware gets halted mid-quantum -> VERY NEXT hardware tick preempts it immediately!
    let decision = clock.on_hardware_tick(&mut sched, Some(malware_pid), |pid| pid == malware_pid);
    assert_eq!(
        decision,
        TickDecision::PreemptAndSwitch {
            next_pid: Some(fg_clean)
        }
    );
    assert_eq!(
        sched.get_task(malware_pid).unwrap().state,
        TaskState::HaltedBySecurity
    );

    // 2. Background greedy task burns its tight iOS-style budget -> throttled & preempted!
    let mut last_decision = TickDecision::KeepRunning;
    for _ in 0..DEFAULT_BACKGROUND_BUDGET {
        last_decision = clock.on_hardware_tick(&mut sched, Some(bg_greedy), |pid| {
            pid == malware_pid
        });
    }
    assert_eq!(
        sched.get_task(bg_greedy).unwrap().state,
        TaskState::BackgroundThrottled
    );
    assert_eq!(
        last_decision,
        TickDecision::PreemptAndSwitch {
            next_pid: Some(fg_clean)
        }
    );

    // 3. Monotonic uptime & hardware counter advance properly.
    assert!(clock.uptime_ms() >= 50);
    assert!(read_hardware_counter() >= 1);
}

#[test]
fn userspace_sandbox_blocks_kernel_pointer_leaks_and_reclaims_all_frames_on_purge() {
    let mut allocator = BitmapFrameAllocator::new();
    let regions = [MemoryRegion {
        base: PhysAddr::new(0x0040_0000),
        length: 16 * PAGE_SIZE,
        kind: MemoryKind::Usable,
    }];
    allocator.init_from_regions(&regions);
    let initial_free = allocator.free_frames();

    let mut sandbox = AppSandbox::new_user_sandbox(ProcessId(505), PackageId(55));

    // Map isolated code (R+X), data (R+W+NX), and stack (R+W+NX).
    let code_va = sandbox.map_code_page(0, &mut allocator).expect("code page");
    let data_va = sandbox.map_data_page(0, &mut allocator).expect("data page");
    let stack_va = sandbox
        .map_stack_page(0, &mut allocator)
        .expect("stack page");

    assert_eq!(sandbox.mapped_page_count(), 3);
    assert_eq!(allocator.free_frames(), initial_free - 3);
    assert!(sandbox.translate(code_va).is_some());
    assert!(sandbox.translate(data_va).is_some());
    assert!(sandbox.translate(stack_va).is_some());

    // Stack Guard Page stays permanently unmapped.
    assert!(sandbox.translate(VirtAddr::new(SANDBOX_STACK_GUARD)).is_none());

    // Valid userspace buffer passes validation.
    assert_eq!(
        sandbox.validate_user_buffer(VirtAddr::new(SANDBOX_DATA_BASE), 128),
        Ok(())
    );

    // Attempt to trick kernel into reading/writing privileged higher-half memory MUST fail!
    assert_eq!(
        sandbox.validate_user_buffer(VirtAddr::new(KERNEL_HIGHER_HALF_START), 64),
        Err(SandboxError::KernelAddressLeakAttempt)
    );

    // Integer wraparound exploit MUST fail!
    assert_eq!(
        sandbox.validate_user_buffer(VirtAddr::new(0x0000_7FFF_FFFF_F000), u64::MAX),
        Err(SandboxError::AddressOverflow)
    );

    // Simulate Force Purge: freeze then destroy sandbox -> 100% of physical RAM frames reclaimed!
    sandbox.freeze();
    assert_eq!(sandbox.state, SandboxState::Frozen);
    assert_eq!(
        sandbox.validate_user_buffer(VirtAddr::new(SANDBOX_DATA_BASE), 16),
        Err(SandboxError::SandboxNotActive)
    );

    let reclaimed = sandbox.destroy_and_reclaim_frames(&mut allocator);
    assert_eq!(reclaimed, 3);
    assert_eq!(sandbox.state, SandboxState::Destroyed);
    assert_eq!(allocator.free_frames(), initial_free);
}
