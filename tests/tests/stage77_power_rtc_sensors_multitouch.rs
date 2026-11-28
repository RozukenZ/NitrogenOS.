use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::multitouch::{
    MultiTouchController, ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_SLOT, ABS_MT_TRACKING_ID,
    EV_ABS, EV_SYN, SYN_REPORT,
};
use nitrogen_kernel::drivers::rtc::{
    unix_secs_to_datetime, Hym8563RtcHal, Pl031RtcHal, RtcHal, WallClockService,
};
use nitrogen_kernel::drivers::sensors::{
    compute_auto_brightness_pct, ScreenOrientation, SensorHub, SensorSample,
};
use nitrogen_kernel::hal::power_mgr::{
    MobilePowerManager, PowerState, WakelockKind, WakeupReason, MAX_WAKELOCK_LEASE_MS,
};
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use n7_abi::{N7Syscall, N7_STATUS_OK};
use std::time::Instant;

#[test]
fn stage77_tickless_nohz_wakelocks_and_deep_sleep() {
    let mut pm = MobilePowerManager::new();
    let app_music = ProcessId(770);

    // 1. Screen ON -> ActiveScreenOn, 250 Hz periodic ticks active!
    let p_active = pm.evaluate_tickless_plan(1000, Some(60_000), None);
    assert_eq!(p_active.target_state, PowerState::ActiveScreenOn);
    assert!(!p_active.disable_periodic_250hz);
    assert_eq!(p_active.next_wakeup_ms, 4);

    // 2. Screen OFF + Audio Wakelock -> IdleLightDoze, periodic 250 Hz disabled, wakes at capped lease!
    pm.set_screen_on(false);
    // Requesting absurd 999s lease is strictly capped to 60,000 ms (anti-battery-drain)!
    let wl = pm
        .acquire_wakelock(app_music, WakelockKind::AudioPlayback, 1000, 999_000)
        .expect("wl");
    let p_doze = pm.evaluate_tickless_plan(1000, Some(300_000), None);
    assert_eq!(p_doze.target_state, PowerState::IdleLightDoze);
    assert!(p_doze.disable_periodic_250hz);
    assert_eq!(p_doze.next_wakeup_ms, MAX_WAKELOCK_LEASE_MS);
    assert!(p_doze.ticks_saved >= 14_999);

    // 3. Lease auto-expires at 1000 + 60_000 -> immediately enters DeepSleepSuspendToRam!
    let p_deep = pm.evaluate_tickless_plan(61_000, Some(120_000), None);
    assert_eq!(p_deep.target_state, PowerState::DeepSleepSuspendToRam);
    assert_eq!(pm.active_wakelock_count(), 0);
    assert_eq!(p_deep.next_wakeup_ms, 120_000);
    assert!(p_deep.ticks_saved >= 29_999);

    // 4. Power button IRQ wakes device back to ActiveScreenOn!
    pm.wake_device(WakeupReason::PowerButton, true);
    assert_eq!(pm.state(), PowerState::ActiveScreenOn);
    assert_eq!(pm.last_wakeup(), WakeupReason::PowerButton);
    assert_eq!(wl, 1);
}

#[test]
fn stage77_real_rtc_leap_year_calendar_ntp_x509_and_alarms() {
    assert_eq!(Pl031RtcHal.driver_name(), "ARM-PL031-RTC");
    assert_eq!(Hym8563RtcHal.driver_name(), "RK3588S-HYM8563-I2C");

    // 1. Leap-year exact civil date verification (2024-02-29 23:59:59 UTC -> 2024-03-01 06:59:59 WIB!)
    let leap_utc: u64 = 1_709_251_199; // 2024-02-29 23:59:59 UTC (Thursday = 4)
    let dt_utc = unix_secs_to_datetime(leap_utc, 0);
    assert_eq!((dt_utc.year, dt_utc.month, dt_utc.day, dt_utc.hour, dt_utc.minute, dt_utc.second), (2024, 2, 29, 23, 59, 59));
    assert_eq!(dt_utc.weekday, 4);

    let dt_wib = unix_secs_to_datetime(leap_utc, 420); // UTC+7
    assert_eq!((dt_wib.year, dt_wib.month, dt_wib.day, dt_wib.hour), (2024, 3, 1, 6));

    // 2. NTP sync + X.509 validity window check + Kernel Hardware Alarm firing!
    let mut wc = WallClockService::new();
    wc.sync_ntp_utc(1_795_600_000, 10_000);
    assert!(wc.is_ntp_synced());
    assert_eq!(wc.now_unix_utc(15_000), 1_795_600_005);
    assert!(wc.is_cert_time_valid(15_000, 1_700_000_000, 1_900_000_000));
    assert!(!wc.is_cert_time_valid(15_000, 1_700_000_000, 1_750_000_000)); // Expired cert rejected!

    let pid = ProcessId(771);
    let aid = wc.schedule_alarm(pid, 1_795_600_030, 0xCAFE).expect("alarm");
    assert_eq!(wc.next_alarm_delay_ms(15_000), Some(25_000));

    let mut fired = [None; 8];
    assert_eq!(wc.poll_fired_alarms(39_000, &mut fired), 0); // 1s early
    assert_eq!(wc.poll_fired_alarms(40_000, &mut fired), 1); // Exact 30s mark!
    assert_eq!(fired[0].unwrap().alarm_id, aid);
    assert_eq!(fired[0].unwrap().tag, 0xCAFE);
}

#[test]
fn stage77_sensor_hub_hysteresis_autobrightness_and_multitouch_mt_b() {
    // 1. Sensor Hub Auto-Rotate with Hysteresis + Auto-Brightness + Ear Proximity!
    let mut sh = SensorHub::new();
    assert_eq!(sh.orientation(), ScreenOrientation::Portrait0);
    assert_eq!(compute_auto_brightness_pct(0), 12);
    assert_eq!(compute_auto_brightness_pct(300), 68);
    assert_eq!(compute_auto_brightness_pct(2000), 100);

    // 45-degree ambiguous tilt (700, 700) MUST NOT flicker orientation!
    assert_eq!(
        sh.push_sample(SensorSample {
            accel_mg: [700, 700, 0],
            gyro_mdps: [0, 0, 0],
            light_lux: 50,
            proximity_mm: 80,
            timestamp_ms: 10,
        }),
        ScreenOrientation::Portrait0
    );
    // Clear Landscape90 tilt + Ear near (< 30 mm)
    assert_eq!(
        sh.push_sample(SensorSample {
            accel_mg: [980, 40, 0],
            gyro_mdps: [0, 0, 500],
            light_lux: 1500,
            proximity_mm: 10,
            timestamp_ms: 20,
        }),
        ScreenOrientation::Landscape90
    );
    assert!(sh.is_ear_near());
    assert_eq!(sh.recommended_brightness_pct(), 100);

    // Rotation lock prevents auto-rotate!
    sh.set_rotation_locked(true);
    assert_eq!(
        sh.push_sample(SensorSample::default_upright()),
        ScreenOrientation::Landscape90
    );

    // 2. Multi-Touch MT-B: 5 Simultaneous Fingers + Exact 2.00x Pinch-to-Zoom + Pan!
    let mut mt = MultiTouchController::new();
    // Place 2 fingers at (100, 300) and (200, 300) -> distance 100px, center (150, 300)
    mt.push_event(EV_ABS, ABS_MT_SLOT, 0);
    mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 10);
    mt.push_event(EV_ABS, ABS_MT_POSITION_X, 100);
    mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 300);
    mt.push_event(EV_ABS, ABS_MT_SLOT, 1);
    mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 11);
    mt.push_event(EV_ABS, ABS_MT_POSITION_X, 200);
    mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 300);
    let g1 = mt.push_event(EV_SYN, SYN_REPORT, 0).expect("syn1");
    assert_eq!(g1.active_fingers, 2);
    assert!(g1.pinch_active);
    assert_eq!(g1.zoom_permille, 1000);

    // Spread to (60, 310) and (260, 310) -> distance 200px (2.00x zoom!), center (160, 310) -> pan (+10, +10)
    mt.push_event(EV_ABS, ABS_MT_SLOT, 0);
    mt.push_event(EV_ABS, ABS_MT_POSITION_X, 60);
    mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 310);
    mt.push_event(EV_ABS, ABS_MT_SLOT, 1);
    mt.push_event(EV_ABS, ABS_MT_POSITION_X, 260);
    mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 310);
    let g2 = mt.push_event(EV_SYN, SYN_REPORT, 0).expect("syn2");
    assert_eq!(g2.zoom_permille, 2000);
    assert_eq!((g2.pan_dx, g2.pan_dy), (10, 10));

    // Add 3 more fingers -> 5 simultaneous fingers!
    for slot in 2..5i32 {
        mt.push_event(EV_ABS, ABS_MT_SLOT, slot);
        mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 20 + slot);
        mt.push_event(EV_ABS, ABS_MT_POSITION_X, 50 + slot * 40);
        mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 500);
    }
    let g3 = mt.push_event(EV_SYN, SYN_REPORT, 0).expect("syn3");
    assert_eq!(g3.active_fingers, 5);

    // Lift finger 1 -> pinch cleanly resets!
    for slot in 1..5i32 {
        mt.push_event(EV_ABS, ABS_MT_SLOT, slot);
        mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, -1);
    }
    let g4 = mt.push_event(EV_SYN, SYN_REPORT, 0).expect("syn4");
    assert_eq!(g4.active_fingers, 1);
    assert!(!g4.pinch_active);
}

#[test]
fn stage77_el1_syscalls_and_shell_cli_commands() {
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(779);

    let wl = rt.dispatch_raw_el0(pid, N7Syscall::WakelockAcquire as u32, 1, 5000, 0, 0);
    assert!(wl > 0);
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::WakelockRelease as u32, wl as u64, 0, 0, 0),
        N7_STATUS_OK
    );

    let utc = rt.dispatch_raw_el0(pid, N7Syscall::RtcGetUnixUtc as u32, 0, 0, 0, 0);
    assert!(utc > 1_700_000_000);

    let sens = rt.dispatch_raw_el0(pid, N7Syscall::SensorRead as u32, 0, 0, 0, 0);
    assert!((sens & 0xFF) >= 12);

    let mt = rt.dispatch_raw_el0(pid, N7Syscall::MultiTouchPoll as u32, 0, 0, 0, 0);
    assert_eq!(mt & 0xFFFF, 1000);

    let _ = rt.purge_pid(pid);

    let info = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["power-sleep", "rtc-now", "sensor-demo", "mt-zoom-demo"] {
        assert_eq!(dispatch_command(cmd, &info, 0), ShellAction::Continue);
    }
}

#[test]
fn stage77_stress_benchmark_power_rtc_sensors_and_multitouch() {
    // 1. 20,000x Tickless Power Plan + Wakelock Acquire/Release Cycles!
    let mut pm = MobilePowerManager::new();
    pm.set_screen_on(false);
    let pid = ProcessId(777);
    let t_pm = Instant::now();
    for i in 0..20_000u64 {
        let wl = pm.acquire_wakelock(pid, WakelockKind::NetworkTransfer, i * 10, 5000).unwrap();
        let _ = pm.evaluate_tickless_plan(i * 10, Some(60_000), None);
        pm.release_wakelock(pid, wl).unwrap();
        let _ = pm.evaluate_tickless_plan(i * 10 + 1, Some(60_000), None);
    }
    let pm_us = t_pm.elapsed().as_micros().max(1);
    let pm_ns = (pm_us * 1000) as f64 / 20_000.0;

    // 2. 50,000x Civil UTC+Timezone Calendar Conversions!
    let t_rtc = Instant::now();
    let mut sum_days = 0u64;
    for i in 0..50_000u64 {
        let dt = unix_secs_to_datetime(1_700_000_000 + i * 3600, 420);
        sum_days += u64::from(dt.day);
    }
    let rtc_us = t_rtc.elapsed().as_micros().max(1);
    let rtc_ns = (rtc_us * 1000) as f64 / 50_000.0;
    assert!(sum_days > 0);

    // 3. 50,000x Kernel Sensor Hub IMU + Auto-Rotate + Auto-Brightness Samples!
    let mut sh = SensorHub::new();
    let t_sh = Instant::now();
    let mut orient_acc = 0u64;
    for i in 0..50_000u32 {
        let flip = (i & 1) == 0;
        let o = sh.push_sample(std::hint::black_box(SensorSample {
            accel_mg: if flip { [0, 1000, 0] } else { [980, 0, 0] },
            gyro_mdps: [0, 0, 100],
            light_lux: i % 1500,
            proximity_mm: 60,
            timestamp_ms: i,
        }));
        orient_acc += u64::from(o as u8) + u64::from(sh.recommended_brightness_pct());
    }
    let sh_us = t_sh.elapsed().as_micros().max(1);
    let sh_ns = (sh_us * 1000) as f64 / 50_000.0;
    assert!(orient_acc > 0);

    // 4. 20,000x 2-Finger Multi-Touch MT-B Pinch-to-Zoom Frame Updates!
    let mut mt = MultiTouchController::new();
    mt.push_event(EV_ABS, ABS_MT_SLOT, 0);
    mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 1);
    mt.push_event(EV_ABS, ABS_MT_POSITION_X, 100);
    mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 300);
    mt.push_event(EV_ABS, ABS_MT_SLOT, 1);
    mt.push_event(EV_ABS, ABS_MT_TRACKING_ID, 2);
    mt.push_event(EV_ABS, ABS_MT_POSITION_X, 200);
    mt.push_event(EV_ABS, ABS_MT_POSITION_Y, 300);
    mt.push_event(EV_SYN, SYN_REPORT, 0);
    let t_mt = Instant::now();
    let mut zoom_sum = 0u64;
    for i in 0..20_000i32 {
        mt.push_event(EV_ABS, ABS_MT_SLOT, 1);
        mt.push_event(EV_ABS, ABS_MT_POSITION_X, 150 + (i % 150));
        let g = mt.push_event(EV_SYN, SYN_REPORT, 0).unwrap();
        zoom_sum += u64::from(g.zoom_permille);
    }
    let mt_us = t_mt.elapsed().as_micros().max(1);
    let mt_ns = (mt_us * 1000) as f64 / 20_000.0;
    assert!(zoom_sum > 0);

    println!("\n=== STAGE 77 MOBILE POWER, RTC, SENSOR HUB & MULTI-TOUCH STRESS REPORT ===");
    println!(
        " 20,000x Tickless NO_HZ + Wakelock Acquire/Release : {} us ({:.2} ns/cycle)",
        pm_us, pm_ns
    );
    println!(
        " 50,000x Real Civil UTC+Timezone Calendar Convert  : {} us ({:.2} ns/conv)",
        rtc_us, rtc_ns
    );
    println!(
        " 50,000x Kernel Sensor Hub IMU+Rotate+Lux Samples  : {} us ({:.2} ns/sample)",
        sh_us, sh_ns
    );
    println!(
        " 20,000x Multi-Touch MT-B Pinch-to-Zoom Frames     : {} us ({:.2} ns/frame)",
        mt_us, mt_ns
    );
    println!("==========================================================================\n");
}
