//! Stage-85 (Fase B.3) Verification & Stress Benchmark:
//! - Per-CPU (`TPIDR_EL1`) 8-Core RK3588S big.LITTLE Energy-Aware Preemptive Scheduler (`EasSmpScheduler`)
//! - Big Cores (`4..7` Cortex-A76) for UI/Audio/Game, LITTLE Cores (`0..3` Cortex-A55) for Background/IO,
//!   Thermal Derating (`>= 85 C`), 250 Hz Preemptive Time-Slicing, & SMP Work-Stealing!
//! - `BlockingIoMux` (`epoll`-class 0% CPU wait) + `AnrWatchdog` (`5000 ms`) + `CrashMinidump`
//! - Battery/Thermal-Aware `BgTaskScheduler` (`BGTaskScheduler`/`WorkManager`-class)!

use nitrogen_kernel::loader::dyn_linker::MAX_BACKTRACE_FRAMES;
use nitrogen_kernel::sched::eas_smp::{
    AnrWatchdog, BgJobConstraints, BgTaskScheduler, BlockingIoMux, CpuCluster, EasSmpScheduler,
    EasTaskClass, ANR_THRESHOLD_MS, BIG_CORE_START, IOMUX_EV_IPC, IOMUX_EV_READ, LITTLE_CORE_END,
};
use nitrogen_kernel::security::policy::ProcessId;
use std::time::Instant;

#[test]
fn stage85_8core_big_little_eas_preemption_work_steal_and_thermal_derate() {
    let mut sched = EasSmpScheduler::new();
    assert_eq!(sched.cpus[0].cluster, CpuCluster::LittleA55);
    assert_eq!(sched.cpus[4].cluster, CpuCluster::BigA76);

    // 1. Energy-Aware Placement: UI/Game -> BIG Cortex-A76 (`4..7`), Background -> LITTLE Cortex-A55 (`0..3`)!
    let (ui_tid, ui_core) = sched.spawn_task(ProcessId(101), EasTaskClass::UiInteractive).unwrap();
    let (bg_tid, bg_core) = sched.spawn_task(ProcessId(202), EasTaskClass::BackgroundSync).unwrap();
    assert!(usize::from(ui_core) >= BIG_CORE_START, "UI task must land on BIG A76 core!");
    assert!(usize::from(bg_core) < LITTLE_CORE_END, "Background task must land on LITTLE A55 core!");

    // 2. Thermal Derating (`>= 85 C`): High-perf task safely routes to LITTLE cores to prevent overheating!
    sched.soc_temp_c = 88;
    let (_hot_tid, hot_core) = sched.spawn_task(ProcessId(103), EasTaskClass::GameHighPerf).unwrap();
    assert!(usize::from(hot_core) < LITTLE_CORE_END, "Overheated SoC must derate away from BIG cores!");
    sched.soc_temp_c = 42;

    // 3. Preemptive 250 Hz Time-Slicing on Core 4 (`UiInteractive` 12 ms slice -> preempted after 3×4ms ticks!)
    // Fill all 4 Big cores first, then queue a second UI task onto Core 4
    let _ = sched.spawn_task(ProcessId(104), EasTaskClass::UiInteractive).unwrap();
    let _ = sched.spawn_task(ProcessId(105), EasTaskClass::UiInteractive).unwrap();
    let _ = sched.spawn_task(ProcessId(106), EasTaskClass::UiInteractive).unwrap();
    let (ui2_tid, ui2_core) = sched.spawn_task(ProcessId(107), EasTaskClass::UiInteractive).unwrap();
    assert_eq!(ui2_core, ui_core);

    assert_eq!(sched.on_core_timer_tick(usize::from(ui_core), 4), None);
    assert_eq!(sched.on_core_timer_tick(usize::from(ui_core), 4), None);
    let switched = sched.on_core_timer_tick(usize::from(ui_core), 4);
    assert_eq!(switched, Some(ui2_tid), "Preemptive tick must rotate Core 4 to waiting UI task!");
    assert_eq!(sched.total_preemptions, 1);

    // 4. SMP Work-Stealing: Idle Core 3 steals queued task from Core 4!
    let _ = sched.spawn_task(ProcessId(108), EasTaskClass::UiInteractive).unwrap();
    assert!(sched.cpus[3].current_tid.is_none());
    let stolen = sched.on_core_timer_tick(3, 4);
    assert!(stolen.is_some(), "Idle core MUST steal queued task from busy core!");
    assert_eq!(sched.total_work_steals, 1);
    assert!(sched.task_by_tid(ui_tid).is_some() && sched.task_by_tid(bg_tid).is_some());
}

#[test]
fn stage85_blocking_iomux_anr_minidump_and_battery_bg_scheduler() {
    // 1. BlockingIoMux (`epoll`-class): 0 ready -> sleep 0% CPU; signal -> instant wake!
    let mut mux = BlockingIoMux::new();
    assert!(mux.register(10, 1001, IOMUX_EV_READ));
    assert!(mux.register(10, 1002, IOMUX_EV_IPC));
    let mut ready = [(0u32, 0u16); 4];
    assert_eq!(mux.poll_ready(10, &mut ready), 0);
    assert_eq!(mux.signal_ready(1002, IOMUX_EV_IPC), Some(10));
    let n = mux.poll_ready(10, &mut ready);
    assert_eq!(n, 1);
    assert_eq!(ready[0], (1002, IOMUX_EV_IPC));

    // 2. ANR Watchdog (`5000 ms`) & Structured Crash Minidump
    let mut wd = AnrWatchdog::new();
    wd.heartbeat(ProcessId(501), 10_000);
    assert_eq!(wd.check_anr(14_999), None);
    assert_eq!(wd.check_anr(10_000 + ANR_THRESHOLD_MS), Some(ProcessId(501)));
    assert!(wd.last_dump.valid && wd.last_dump.is_anr);

    let mut bt = [0u64; MAX_BACKTRACE_FRAMES];
    bt[0] = 0x0040_1200;
    bt[1] = 0x0040_0840;
    wd.record_crash(ProcessId(502), 3, 0x9200_0007, 0x0, 0x0040_1200, 0x7000_0000, &bt, 2);
    assert!(!wd.last_dump.is_anr && wd.last_dump.backtrace_len == 2);

    // 3. Battery & Thermal-Aware BgTaskScheduler
    let mut bg = BgTaskScheduler::new();
    let _jid = bg
        .schedule(
            ProcessId(601),
            BgJobConstraints {
                requires_charging: true,
                requires_wifi: true,
                max_temp_c: 44,
                earliest_run_ms: 60_000,
            },
        )
        .unwrap();
    // Low power mode / not charging / too hot -> deferred (0% battery waste!)
    assert!(bg.poll_eligible(70_000, true, true, 40, true).is_none());
    assert!(bg.poll_eligible(70_000, false, true, 40, false).is_none());
    assert!(bg.poll_eligible(70_000, true, true, 48, false).is_none());
    // All constraints satisfied -> dispatched cleanly!
    let job = bg.poll_eligible(70_000, true, true, 40, false).expect("Eligible job must run");
    assert_eq!(job.owner_pid, ProcessId(601));
}

#[test]
fn stage85_stress_benchmark_8core_preemptive_ticks_and_iomux() {
    let mut sched = EasSmpScheduler::new();
    for p in 1..=16u32 {
        let cls = if p <= 8 {
            EasTaskClass::UiInteractive
        } else {
            EasTaskClass::BackgroundSync
        };
        sched.spawn_task(ProcessId(p), cls).unwrap();
    }

    let t0 = Instant::now();
    let mut switches = 0u64;
    for step in 0..40_000usize {
        let core = std::hint::black_box(step % 8);
        if sched.on_core_timer_tick(core, 4).is_some() {
            switches += 1;
        }
    }
    let tick_us = t0.elapsed().as_micros();
    assert!(switches > 5_000);

    let mut mux = BlockingIoMux::new();
    mux.register(1, 77, IOMUX_EV_READ);
    let mut out = [(0u32, 0u16); 2];
    let t1 = Instant::now();
    let mut woken = 0usize;
    for _ in 0..50_000 {
        let _ = mux.signal_ready(std::hint::black_box(77), IOMUX_EV_READ);
        woken += mux.poll_ready(1, &mut out);
    }
    let mux_us = t1.elapsed().as_micros();
    assert_eq!(woken, 50_000);

    println!(
        "[STAGE-85 STRESS] 40,000x 8-Core EAS Preemptive Ticks ({} switches): {} us ({:.2} ns/tick) | 50,000x BlockingIoMux Signal+Poll: {} us ({:.2} ns/op)",
        switches,
        tick_us,
        (tick_us as f64 * 1000.0) / 40_000.0,
        mux_us,
        (mux_us as f64 * 1000.0) / 50_000.0
    );
}
