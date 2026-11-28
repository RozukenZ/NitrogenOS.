use nitrogen_kernel::arch::context::{
    switch_full_context, FullHardwareContext, AARCH64_USER_SPSR_EL0T,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::mm::buddy::{
    BuddyAllocator8GiB, BuddyError, JetsamPriority, JetsamReclaimer, MemoryPressureLevel,
    BUDDY_SUPERBLOCK_BYTES,
};
use nitrogen_kernel::mm::paging::VirtAddr;
use nitrogen_kernel::security::aslr::AslrEngine;
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::sync::futex::{
    FutexError, ThreadId, ThreadState, ThreadSyncKernel, PRIO_BACKGROUND, PRIO_FOREGROUND,
    PRIO_NORMAL, PRIO_UI_REALTIME,
};
use nitrogen_kernel::syscall::n7_dispatch::N7KernelRuntime;
use n7_abi::{N7Syscall, N7_ERR_WOULD_BLOCK, N7_STATUS_OK};
use std::time::Instant;

#[test]
fn stage76_full_8gib_buddy_allocator_split_coalesce_and_jetsam_oom() {
    let mut buddy = BuddyAllocator8GiB::new_empty();
    let eight_gib: u64 = 8 * 1024 * 1024 * 1024;
    let reserved: u64 = 128 * 1024 * 1024; // 128 MiB kernel + VRAM
    buddy.init_ram(0x4000_0000, eight_gib, reserved);

    let init = buddy.stats();
    assert_eq!(init.managed_bytes, eight_gib);
    assert_eq!(init.free_bytes, eight_gib - reserved);
    assert_eq!(buddy.pressure_level(), MemoryPressureLevel::Normal);

    // 1. Allocate Order 0 (4 KiB), Order 4 (64 KiB), Order 9 (2 MiB), Order 10 (4 MiB)
    let b0 = buddy.allocate_order(0).expect("4K");
    let b0_buddy = buddy.allocate_order(0).expect("4K buddy");
    let b4 = buddy.allocate_bytes(50_000).expect("64K rounded");
    let b9 = buddy.allocate_order(9).expect("2M");
    let b10 = buddy.allocate_order(10).expect("4M superblock");

    assert_eq!(b0.size_bytes(), 4096);
    assert_eq!(b0_buddy.phys_addr, b0.phys_addr + 4096);
    assert_eq!(b4.size_bytes(), 65_536);
    assert_eq!(b9.size_bytes(), 2 * 1024 * 1024);
    assert_eq!(b10.size_bytes(), BUDDY_SUPERBLOCK_BYTES);

    // Freeing all blocks coalesces them cleanly all the way back to the 8 GiB superblock bitmap!
    buddy.free_block(b0).expect("free b0");
    assert_eq!(buddy.free_block(b0), Err(BuddyError::DoubleFree));
    buddy.free_block(b0_buddy).expect("free b0_buddy");
    buddy.free_block(b4).expect("free b4");
    buddy.free_block(b9).expect("free b9");
    buddy.free_block(b10).expect("free b10");

    let final_st = buddy.stats();
    assert_eq!(final_st.free_bytes, init.free_bytes);
    assert!(final_st.total_splits >= 10);
    assert!(final_st.total_coalesces >= 10);

    // 2. iOS Jetsam / Android LMKD OOM Reclaimer strictly protects SystemCore & ForegroundApp!
    let mut jetsam = JetsamReclaimer::new();
    jetsam.track_process(ProcessId(1), JetsamPriority::SystemCore, 128_000);
    jetsam.track_process(ProcessId(10), JetsamPriority::ForegroundApp, 400_000);
    jetsam.track_process(ProcessId(20), JetsamPriority::KeepAliveService, 60_000);
    jetsam.track_process(ProcessId(30), JetsamPriority::FrozenBackground, 150_000);
    jetsam.track_process(ProcessId(40), JetsamPriority::IdleCached, 80_000);
    jetsam.track_process(ProcessId(41), JetsamPriority::IdleCached, 110_000);

    // Under Critical pressure needing 250 MiB: evicts IdleCached largest first (41: 110M, then 40: 80M),
    // then FrozenBackground (30: 150M) = 340 MiB reclaimed; NEVER touches KeepAlive, Foreground, or SystemCore!
    let rep = jetsam.reclaim_for_pressure(MemoryPressureLevel::Critical, 250_000);
    assert_eq!(rep.evicted_count, 3);
    assert_eq!(rep.evicted_pids[0], Some(ProcessId(41)));
    assert_eq!(rep.evicted_pids[1], Some(ProcessId(40)));
    assert_eq!(rep.evicted_pids[2], Some(ProcessId(30)));
    assert_eq!(rep.reclaimed_kib, 340_000);

    // Even under Emergency pressure requesting 1 GiB: evicts KeepAlive (20) ONLY; SystemCore & Foreground survive!
    let rep2 = jetsam.reclaim_for_pressure(MemoryPressureLevel::Emergency, 1_000_000);
    assert_eq!(rep2.evicted_count, 1);
    assert_eq!(rep2.evicted_pids[0], Some(ProcessId(20)));
}

#[test]
fn stage76_blocking_futex_sleep_multi_threads_and_priority_inheritance() {
    let mut ts = ThreadSyncKernel::new();
    let pid = ProcessId(760);

    // 1. Multiple threads inside ONE process!
    let t_bg = ts.spawn_thread(pid, 0x401000, 0xF00000, PRIO_BACKGROUND).unwrap();
    let t_norm = ts.spawn_thread(pid, 0x402000, 0xF10000, PRIO_NORMAL).unwrap();
    let t_ui = ts.spawn_thread(pid, 0x403000, 0xF20000, PRIO_UI_REALTIME).unwrap();
    assert_eq!(ts.thread_count_for_pid(pid), 3);
    assert_eq!(ts.pick_next_ready_thread(), Some(t_ui));

    // 2. Real blocking SleepMs (0% CPU until deadline!)
    assert_eq!(ts.sleep_until(t_ui, 1000, 50), Ok(1050));
    assert_eq!(ts.thread_info(t_ui).unwrap().state, ThreadState::SleepingUntil { wake_ms: 1050 });
    assert_eq!(ts.pick_next_ready_thread(), Some(t_norm));
    assert_eq!(ts.wake_expired_sleepers(1049), 0);
    assert_eq!(ts.wake_expired_sleepers(1050), 1);
    assert_eq!(ts.pick_next_ready_thread(), Some(t_ui));

    // 3. Atomic Futex Wait (prevents lost wakeup!) & FIFO Futex Wake!
    assert_eq!(ts.futex_wait(t_norm, 0xDEAD_0001, 2, 1), Err(FutexError::WouldBlock));
    assert_eq!(ts.futex_wait(t_norm, 0xDEAD_0001, 1, 1), Ok(()));
    assert_eq!(ts.futex_wait(t_bg, 0xDEAD_0001, 1, 1), Ok(()));
    assert_eq!(ts.futex_wake(0xDEAD_0001, 1), 1);
    assert_eq!(ts.thread_info(t_norm).unwrap().state, ThreadState::Ready);
    assert_eq!(ts.thread_info(t_bg).unwrap().state, ThreadState::BlockedOnFutex { key: 0xDEAD_0001 });
    assert_eq!(ts.futex_wake(0xDEAD_0001, 4), 1);
    assert_eq!(ts.thread_info(t_bg).unwrap().state, ThreadState::Ready);

    // 4. Priority Inheritance Mutex: eliminates Priority Inversion!
    let mtx = ts.create_pi_mutex().unwrap();
    assert_eq!(ts.pi_mutex_lock(t_bg, mtx), Ok(true));
    assert_eq!(ts.pi_mutex_lock(t_bg, mtx), Err(FutexError::DeadlockSelfLock));

    // UI thread (prio=250) blocks on mutex held by BG thread (prio=50) -> BG immediately boosted to 250!
    assert_eq!(ts.pi_mutex_lock(t_ui, mtx), Ok(false));
    assert_eq!(ts.thread_info(t_bg).unwrap().effective_prio, PRIO_UI_REALTIME);
    assert_eq!(ts.pick_next_ready_thread(), Some(t_bg)); // BG beats t_norm (120) so it finishes lock ASAP!

    // Also block t_norm (120) on same mutex; unlock MUST hand off to highest-priority waiter (t_ui, 250)!
    assert_eq!(ts.pi_mutex_lock(t_norm, mtx), Ok(false));
    assert_eq!(ts.pi_mutex_unlock(t_bg, mtx), Ok(Some(t_ui)));
    assert_eq!(ts.thread_info(t_bg).unwrap().effective_prio, PRIO_BACKGROUND); // Base prio restored!
    assert_eq!(ts.thread_info(t_ui).unwrap().state, ThreadState::Ready);

    // Zero-leak PID purge releases all threads & mutexes!
    assert_eq!(ts.purge_pid(pid), 3);
    assert_eq!(ts.thread_count_for_pid(pid), 0);
}

#[test]
fn stage76_aslr_stack_canary_and_full_neon_asid_hardware_context() {
    let mut aslr = AslrEngine::new(0x2026_7600);
    let l1 = aslr.generate_layout(ProcessId(101), 11);
    let l2 = aslr.generate_layout(ProcessId(102), 22);
    let l3 = aslr.generate_layout(ProcessId(103), 33);

    // All layouts are properly aligned, strictly non-identical, & null-byte terminator canaries!
    for l in [l1, l2, l3] {
        assert_eq!(l.elf_load_base & 0xFFF, 0);
        assert_eq!(l.mmap_base & 0xFFF, 0);
        assert_eq!(l.stack_top & 0xF, 0);
        assert_eq!(l.stack_canary & 0xFF, 0);
        assert_ne!(l.stack_canary, 0);
        assert!(AslrEngine::verify_canary(l.stack_canary, l.stack_canary));
        assert!(!AslrEngine::verify_canary(l.stack_canary, l.stack_canary ^ 0x100));
    }
    assert_ne!(l1.elf_load_base, l2.elf_load_base);
    assert_ne!(l1.stack_top, l2.stack_top);
    assert_ne!(l1.stack_canary, l2.stack_canary);

    // FullHardwareContext (688B, 16B-aligned: GPR + 32x128-bit NEON + TTBR0/ASID + TLS + Canary)
    let mut ctx_a = FullHardwareContext::new_user(
        VirtAddr::new(l1.elf_load_base),
        VirtAddr::new(l1.stack_top),
        AARCH64_USER_SPSR_EL0T,
        0x0001_0000_4100_0000,
        l1.stack_top - 64,
        l1.stack_canary,
    )
    .expect("ctx_a");
    let ctx_b = FullHardwareContext::new_user(
        VirtAddr::new(l2.elf_load_base),
        VirtAddr::new(l2.stack_top),
        AARCH64_USER_SPSR_EL0T,
        0x0002_0000_4101_0000,
        l2.stack_top - 64,
        l2.stack_canary,
    )
    .expect("ctx_b");
    ctx_a.neon_v[8] = [0x1122_3344_5566_7788, 0x99AA_BBCC_DDEE_FF00];
    unsafe {
        switch_full_context(&mut ctx_a, &ctx_b);
    }
    ctx_a.scrub_all();
    assert_eq!(ctx_a.neon_v[8], [0, 0]);
    assert_eq!(ctx_a.ttbr0_el1, 0);
    assert_eq!(ctx_a.stack_canary, 0);
}

#[test]
fn stage76_el1_syscalls_and_shell_cli_commands() {
    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(768);

    // Spawn 2 real threads via EL1 ThreadSpawn syscall!
    let t1 = rt.dispatch_raw_el0(pid, N7Syscall::ThreadSpawn as u32, 0x401000, 0xF00000, u64::from(PRIO_FOREGROUND), 0);
    let t2 = rt.dispatch_raw_el0(pid, N7Syscall::ThreadSpawn as u32, 0x402000, 0xF10000, u64::from(PRIO_NORMAL), 0);
    assert!(t1 > 0 && t2 > 0 && t1 != t2);

    // FutexWait mismatch returns WOULD_BLOCK, exact match parks thread at 0% CPU!
    let mismatch_packed = (2u64 << 16) | 1u64;
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::FutexWait as u32, t1 as u64, 0x7600, mismatch_packed, 0),
        N7_ERR_WOULD_BLOCK
    );
    let match_packed = (1u64 << 16) | 1u64;
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::FutexWait as u32, t1 as u64, 0x7600, match_packed, 0),
        N7_STATUS_OK
    );
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::FutexWake as u32, 0x7600, 1, 0, 0),
        1
    );

    // Real SleepMs + MemoryPressureQuery syscalls
    assert_eq!(
        rt.dispatch_raw_el0(pid, N7Syscall::SleepMs as u32, t2 as u64, 25, 0, 0),
        N7_STATUS_OK
    );
    assert!(rt.dispatch_raw_el0(pid, N7Syscall::MemoryPressureQuery as u32, 0, 0, 0, 0) >= 0);

    let _ = rt.purge_pid(pid);

    // Verify all 4 new Stage-76 CLI commands
    let info = BootInfo::minimal(BootArch::AArch64);
    for cmd in ["buddy-demo", "jetsam-demo", "futex-demo", "aslr-demo"] {
        assert_eq!(dispatch_command(cmd, &info, 0), ShellAction::Continue);
    }
}

#[test]
fn stage76_stress_benchmark_8gib_buddy_futex_pi_and_aslr() {
    // 1. 20,000x Full-8 GiB Buddy Alloc + Split + Free + Coalesce Cycles!
    let mut buddy = BuddyAllocator8GiB::new_empty();
    buddy.init_ram(0x4000_0000, 8u64 * 1024 * 1024 * 1024, 128 * 1024 * 1024);
    let init_free = buddy.stats().free_bytes;
    let t_buddy = Instant::now();
    for i in 0..20_000u32 {
        let ord = (i % 11) as u8; // Order 0 (4 KiB) .. Order 10 (4 MiB)
        let blk = buddy.allocate_order(ord).unwrap();
        buddy.free_block(blk).unwrap();
    }
    let buddy_us = t_buddy.elapsed().as_micros().max(1);
    let buddy_ns = (buddy_us * 1000) as f64 / 20_000.0;
    assert_eq!(buddy.stats().free_bytes, init_free); // ZERO memory leak!

    // 2. 20,000x Blocking Futex Wait + Wake Cycles!
    let mut ts = ThreadSyncKernel::new();
    let t1 = ts.spawn_thread(ProcessId(900), 0x4000, 0xF000, PRIO_NORMAL).unwrap();
    let t_futex = Instant::now();
    for i in 0..20_000u64 {
        let key = 0x1000 + (i & 7);
        ts.futex_wait(t1, key, 1, 1).unwrap();
        assert_eq!(ts.futex_wake(key, 1), 1);
    }
    let futex_us = t_futex.elapsed().as_micros().max(1);
    let futex_ns = (futex_us * 1000) as f64 / 20_000.0;

    // 3. 10,000x Priority Inheritance Mutex Contention + Boost + Restore Cycles!
    let t_bg = ts.spawn_thread(ProcessId(901), 0x5000, 0xE000, PRIO_BACKGROUND).unwrap();
    let t_ui = ts.spawn_thread(ProcessId(901), 0x6000, 0xD000, PRIO_UI_REALTIME).unwrap();
    let mtx = ts.create_pi_mutex().unwrap();
    let t_pi = Instant::now();
    for _ in 0..10_000 {
        assert_eq!(ts.pi_mutex_lock(t_bg, mtx), Ok(true));
        assert_eq!(ts.pi_mutex_lock(t_ui, mtx), Ok(false));
        assert_eq!(ts.pi_mutex_unlock(t_bg, mtx), Ok(Some(t_ui)));
        assert_eq!(ts.pi_mutex_unlock(t_ui, mtx), Ok(None));
    }
    let pi_us = t_pi.elapsed().as_micros().max(1);
    let pi_ns = (pi_us * 1000) as f64 / 10_000.0;
    assert_eq!(ts.total_pi_boosts(), 10_000);

    // 4. 50,000x Per-PID ASLR Layout + Stack Canary Generations!
    let mut aslr = AslrEngine::new(0x7654_3210);
    let t_aslr = Instant::now();
    let mut xor_acc = 0u64;
    for i in 0..50_000u32 {
        let l = aslr.generate_layout(ProcessId(i), u64::from(i));
        xor_acc ^= l.elf_load_base ^ l.stack_canary;
    }
    let aslr_us = t_aslr.elapsed().as_micros().max(1);
    let aslr_ns = (aslr_us * 1000) as f64 / 50_000.0;
    assert_ne!(xor_acc, 0);
    let _ = ThreadId(0);

    println!("\n=== STAGE 76 CORE OS KERNEL ENGINE STRESS REPORT ===");
    println!(
        " 20,000x Full-8 GiB Buddy Alloc+Split+Coalesce (4K..4M) : {} us ({:.2} ns/cycle, 0 leaks)",
        buddy_us, buddy_ns
    );
    println!(
        " 20,000x Blocking Futex Wait + FIFO Wake (0% CPU)       : {} us ({:.2} ns/cycle)",
        futex_us, futex_ns
    );
    println!(
        " 10,000x Priority Inheritance Mutex Boost+Handoff       : {} us ({:.2} ns/cycle)",
        pi_us, pi_ns
    );
    println!(
        " 50,000x Per-PID ASLR Layout + Stack Canary Gen         : {} us ({:.2} ns/layout)",
        aslr_us, aslr_ns
    );
    println!("====================================================\n");
}
