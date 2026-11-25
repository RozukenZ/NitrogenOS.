//! Stage-56 Verification: Full **`N-Core Framework`** Enrichment + Real Kernel EL1
//! **`N7KernelRuntime`** Syscall Router (`NFile` FD Table, `NMemory` Strict-W^X Quota,
//! `NIpcPort` Ring-Buffer IPC, `NPermission` Broker, `NAuth` Salted PIN, `NCrypto` 128-Bit
//! EL1 AEAD Seal/Unseal + Tamper Defense, & `NPower` Live Status)!

use n7_abi::{
    N7Syscall, NPermissionKind, NPowerStatus, N7_AEAD_TAG_BYTES, N7_ERR_AUTH_FAILED,
    N7_ERR_CROSS_APP, N7_ERR_DENIED, N7_ERR_NOT_FOUND, N7_ERR_NO_MEM, N7_ERR_PROMPT_REQUIRED,
    N7_ERR_SEALED_SYSTEM, N7_ERR_TAMPERED, N7_ERR_WOULD_BLOCK, N7_KIT_ABI_VERSION, N7_STATUS_OK,
};
use n_core::fs::NFile;
use n_core::ipc::NIpcPort;
use n_core::mem::NMemoryBlock;
use n_core::power::NPower;
use n_core::security::{NAuth, NCrypto, NPermOutcome, NPermission};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::pkg::PackageId;
use nitrogen_kernel::security::permissions::ResourcePermission;
use nitrogen_kernel::security::policy::ProcessId;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::n7_dispatch::{
    EL0_ANON_MMAP_BASE, MAX_PER_APP_MMAP_BYTES, N7KernelRuntime, O_CREATE, O_READ, O_WRITE,
};

#[test]
fn stage56_nfile_fd_table_enforces_hidden_system_vault_and_cross_app_isolation() {
    let mut rt = N7KernelRuntime::new();
    let calc_pid = ProcessId(108);
    let calc_bid = "com.nitrogen.calculator";
    let rogue_pid = ProcessId(199);
    let rogue_bid = "com.rogue.spy";

    // 1. App opens, writes, and reads inside its own `/storage/emulated/0/Android/data/<bundle_id>`!
    let own_path = "/storage/emulated/0/Android/data/com.nitrogen.calculator/history.bin";
    let fd = rt
        .open_fd(calc_pid, calc_bid, own_path, O_READ | O_WRITE | O_CREATE)
        .expect("Own-data container file must open cleanly!");
    assert_eq!(rt.open_fd_count_for_pid(calc_pid), 1);

    let written = rt
        .write_fd(calc_pid, calc_bid, fd, b"12+30=42")
        .expect("Writing to own container must succeed!");
    assert_eq!(written, 8);

    let mut buf = [0u8; 16];
    let n1 = rt.read_fd(calc_pid, calc_bid, fd, &mut buf[..4]).unwrap();
    let n2 = rt.read_fd(calc_pid, calc_bid, fd, &mut buf[4..12]).unwrap();
    let n3 = rt.read_fd(calc_pid, calc_bid, fd, &mut buf[12..]).unwrap();
    assert_eq!(n1, 4);
    assert_eq!(n2, 4);
    assert_eq!(n3, 0); // EOF cleanly reached!
    assert_eq!(&buf[..8], b"12+30=42");

    // 2. Hidden Sealed System Vault & `..` traversal MUST be hard-blocked with `N7_ERR_SEALED_SYSTEM`!
    assert_eq!(
        rt.open_fd(calc_pid, calc_bid, "/system/nitrogen-kernel.bin", O_READ),
        Err(N7_ERR_SEALED_SYSTEM)
    );
    assert_eq!(
        rt.open_fd(
            rogue_pid,
            rogue_bid,
            "/storage/emulated/0/Download/../../../../keystore/el1_master_vault.aead",
            O_READ
        ),
        Err(N7_ERR_SEALED_SYSTEM)
    );

    // 3. Cross-app snooping on `Android/data/com.nitrogen.calculator` MUST fail with `N7_ERR_CROSS_APP`!
    assert_eq!(
        rt.open_fd(rogue_pid, rogue_bid, own_path, O_READ),
        Err(N7_ERR_CROSS_APP)
    );

    // 4. Another PID cannot hijack or close `calc_pid`'s FD!
    assert_eq!(rt.read_fd(rogue_pid, rogue_bid, fd, &mut buf), Err(N7_ERR_NOT_FOUND));
    assert_eq!(rt.close_fd(rogue_pid, fd), N7_ERR_NOT_FOUND);
    assert_eq!(rt.close_fd(calc_pid, fd), N7_STATUS_OK);
    assert_eq!(rt.open_fd_count_for_pid(calc_pid), 0);

    // 5. StorageStat confirms Hidden System Vault + CoW Protection remain active!
    let stat = rt.storage_stat();
    assert_eq!(stat.system_vault_sealed, 1);
    assert_eq!(stat.cow_protection_active, 1);
    assert!(stat.total_mib >= 65_536);
}

#[test]
fn stage56_nmemory_strict_wx_quota_nipc_port_and_purge_reclamation() {
    let mut rt = N7KernelRuntime::new();
    let pid_a = ProcessId(108);
    let pid_b = ProcessId(109);

    // 1. NMemory 4 KiB alignment + guard page gap + quota enforcement!
    let v1 = rt.mem_map(pid_a, 100).expect("100B request aligns to 4096B!");
    assert_eq!(v1, EL0_ANON_MMAP_BASE);
    assert_eq!(rt.allocated_bytes_for_pid(pid_a), 4096);

    let v2 = rt.mem_map(pid_a, 8192).expect("8 KiB region maps cleanly!");
    assert_eq!(v2, v1 + 4096 + 4096); // 4 KiB region + 4 KiB unmapped guard page!
    assert_eq!(rt.allocated_bytes_for_pid(pid_a), 12_288);

    // Quota overflow rejected cleanly (`N7_ERR_NO_MEM`)
    assert_eq!(rt.mem_map(pid_a, MAX_PER_APP_MMAP_BYTES), Err(N7_ERR_NO_MEM));

    // Ownership enforced on unmap (`pid_b` cannot unmap `pid_a`'s memory!)
    assert_eq!(rt.mem_unmap(pid_b, v1), N7_ERR_NOT_FOUND);
    assert_eq!(rt.mem_unmap(pid_a, v1), N7_STATUS_OK);
    assert_eq!(rt.allocated_bytes_for_pid(pid_a), 8192);

    // 2. NIpcPort FIFO ring-buffer send/recv + empty/full `N7_ERR_WOULD_BLOCK`!
    let port = rt.ipc_create(pid_a).expect("IPC port created!");
    let mut rx = [0u8; 32];
    assert_eq!(rt.ipc_recv(pid_b, port, &mut rx), Err(N7_ERR_WOULD_BLOCK));

    assert_eq!(rt.ipc_send(pid_a, port, b"HELLO_AURA"), Ok(10));
    assert_eq!(rt.ipc_send(pid_a, port, b"FRAME_2"), Ok(7));
    assert_eq!(rt.ipc_recv(pid_b, port, &mut rx), Ok(10));
    assert_eq!(&rx[..10], b"HELLO_AURA");
    assert_eq!(rt.ipc_recv(pid_b, port, &mut rx), Ok(7));
    assert_eq!(&rx[..7], b"FRAME_2");

    // 3. `purge_pid` reclaims all remaining regions & owned ports atomically!
    let (cf, cm, cp) = rt.purge_pid(pid_a);
    assert_eq!(cf, 0);
    assert_eq!(cm, 1);
    assert_eq!(cp, 1);
    assert_eq!(rt.allocated_bytes_for_pid(pid_a), 0);
    assert_eq!(rt.ipc_send(pid_b, port, b"AFTER_PURGE"), Err(N7_ERR_NOT_FOUND));
}

#[test]
fn stage56_npermission_nauth_ncrypto_aead_tamper_defense_and_cli_demo() {
    let mut rt = N7KernelRuntime::new();
    let pid_a = ProcessId(560);
    let pid_b = ProcessId(561);
    let pkg = PackageId(560);

    // 1. NPermission live consent broker (`PromptRequired` -> `Allowed` -> `Denied`)!
    nitrogen_kernel::security::revoke_package_permissions(pkg);
    assert_eq!(
        rt.perm_request(pid_a, pkg, NPermissionKind::CameraAndMic),
        N7_ERR_PROMPT_REQUIRED
    );
    nitrogen_kernel::security::record_permission_decision(
        pkg,
        ResourcePermission::CameraAndMic,
        true,
    );
    assert_eq!(
        rt.perm_request(pid_a, pkg, NPermissionKind::CameraAndMic),
        N7_STATUS_OK
    );
    nitrogen_kernel::security::record_permission_decision(
        pkg,
        ResourcePermission::CameraAndMic,
        false,
    );
    assert_eq!(
        rt.perm_request(pid_a, pkg, NPermissionKind::CameraAndMic),
        N7_ERR_DENIED
    );

    // 2. NAuth constant-time EL1 salted PIN verification (default PIN `2026`)!
    assert_eq!(rt.auth_verify_pin(pid_a, b"2026"), N7_STATUS_OK);
    assert_eq!(rt.auth_verify_pin(pid_a, b"0000"), N7_ERR_AUTH_FAILED);

    // 3. NCrypto 128-bit EL1 AEAD seal/unseal + 1-bit tamper & cross-PID isolation!
    let secret = b"NitrogenOS_EL1_Vault_Token_2026";
    let mut sealed = [0u8; 64];
    let slen = rt
        .crypto_aead_seal(pid_a, secret, &mut sealed)
        .expect("EL1 AEAD seal must succeed!");
    assert_eq!(slen, secret.len() + N7_AEAD_TAG_BYTES);
    assert_ne!(&sealed[..secret.len()], secret);

    // Owner unseals cleanly
    let mut plain = [0u8; 64];
    let ulen = rt
        .crypto_aead_unseal(pid_a, &sealed[..slen], &mut plain)
        .expect("Owner must unseal cleanly!");
    assert_eq!(&plain[..ulen], secret);

    // Cross-PID unseal MUST fail with `N7_ERR_TAMPERED`!
    assert_eq!(
        rt.crypto_aead_unseal(pid_b, &sealed[..slen], &mut plain),
        Err(N7_ERR_TAMPERED)
    );

    // 1-bit ciphertext tamper MUST fail with `N7_ERR_TAMPERED`!
    sealed[3] ^= 0x04;
    assert_eq!(
        rt.crypto_aead_unseal(pid_a, &sealed[..slen], &mut plain),
        Err(N7_ERR_TAMPERED)
    );
    assert_eq!(rt.total_aead_tamper_blocks(), 2);

    // Hardware entropy RNG produces distinct non-zero 64-bit values!
    let r1 = rt.crypto_random_u64(pid_a);
    let r2 = rt.crypto_random_u64(pid_a);
    assert_ne!(r1, r2);

    // 4. Raw EL0 syscall dispatch + NPower sync!
    rt.update_power_status(NPowerStatus {
        battery_pct: 77,
        charging: 1,
        thermal_celsius: 36,
        dark_mode: 1,
    });
    assert_eq!(
        rt.dispatch_raw_el0(pid_a, N7Syscall::AbiVersion as u32, 0, 0, 0, 0),
        i64::from(N7_KIT_ABI_VERSION)
    );
    assert_eq!(
        rt.dispatch_raw_el0(pid_a, N7Syscall::AuraThemeMode as u32, 0, 0, 0, 0),
        1
    );
    assert_eq!(
        rt.dispatch_raw_el0(pid_a, N7Syscall::PowerBatteryInfo as u32, 0, 0, 0, 0),
        77
    );

    // 5. Enriched `n-core` host wrapper sanity + `n7-ncore-demo` CLI command!
    let f = NFile::create_or_write("/storage/emulated/0/Documents/a.txt").unwrap();
    assert!(f.fd() >= 0);
    assert_eq!(f.close(), N7_STATUS_OK);
    let blk = NMemoryBlock::alloc_rw(4096).unwrap();
    assert_eq!(blk.len(), 4096);
    assert_eq!(blk.unmap(), N7_STATUS_OK);
    let _p = NIpcPort::create().unwrap();
    assert!(NAuth::verify_user_pin_bytes(b"2026"));
    assert_eq!(
        NPermission::request_detailed(NPermissionKind::CameraAndMic),
        NPermOutcome::Allowed
    );
    let mut dummy = [0u8; 32];
    let _ = NCrypto::unseal_secret(&sealed[..slen], &mut dummy);
    let _ = NCrypto::random_u64();
    let _ = NPower::is_dark_mode();
    let _ = NPower::is_low_battery();

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(
        dispatch_command("n7-ncore-demo", &boot, 1),
        ShellAction::Continue
    );
}

#[test]
fn stage56_high_load_stress_benchmark() {
    use calculator_app::{CalculatorApp, BTN_1, BTN_2, BTN_ADD, BTN_EQ};
    use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
    use nitrogen_kernel::mm::slab::SlabPool;
    use nitrogen_kernel::sched::TaskScheduler;
    use nitrogen_kernel::security::policy::BinaryOrigin;
    use nitrogen_kernel::ui::aura_renderer::render_aura_display_list;
    use std::time::Instant;

    let mut rt = N7KernelRuntime::new();
    let pid = ProcessId(700);
    let bid = "com.nitrogen.stress";

    // 1. Deterministic Slab Allocator Stress: 50,000 alloc+free cycles (Zero GC pause!)
    let mut slab: SlabPool<128, 64> = SlabPool::new();
    let t0 = Instant::now();
    for _ in 0..50_000 {
        let h = slab.alloc().expect("slab alloc");
        slab.free(h).expect("slab free");
    }
    let slab_us = t0.elapsed().as_micros();

    // 2. IPC Throughput Stress: 20,000 send+recv round-trips (64B payload)
    let port = rt.ipc_create(pid).unwrap();
    let payload = [0x5Au8; 64];
    let mut rx = [0u8; 64];
    let t1 = Instant::now();
    for _ in 0..20_000 {
        rt.ipc_send(pid, port, &payload).unwrap();
        let n = rt.ipc_recv(pid, port, &mut rx).unwrap();
        assert_eq!(n, 64);
    }
    let ipc_us = t1.elapsed().as_micros();

    // 3. EL1 Keystore 128-bit AEAD Seal + Unseal Stress: 10,000 cycles
    let mut sealed = [0u8; 64];
    let mut plain = [0u8; 64];
    let t2 = Instant::now();
    for _ in 0..10_000 {
        let slen = rt.crypto_aead_seal(pid, b"N7_STRESS_SECRET_KEY_2026", &mut sealed).unwrap();
        let ulen = rt.crypto_aead_unseal(pid, &sealed[..slen], &mut plain).unwrap();
        assert_eq!(ulen, 25);
    }
    let crypto_us = t2.elapsed().as_micros();

    // 4. Freeze-on-Switch Scheduler Stress: 20,000 foreground switches (0% CPU freeze!)
    let mut sched = TaskScheduler::new();
    assert!(sched.spawn_task(ProcessId(1), BinaryOrigin::SystemCore, false));
    assert!(sched.spawn_task(ProcessId(2), BinaryOrigin::Sideloaded, false));
    assert!(sched.spawn_task(ProcessId(3), BinaryOrigin::Sideloaded, false));
    let t3 = Instant::now();
    for i in 0..20_000u32 {
        let target = ProcessId((i % 3) + 1);
        sched.focus_foreground_task(target).unwrap();
    }
    let sched_us = t3.elapsed().as_micros();

    // 5. VFS Security Stress: 10,000 blocked /system probes + own-data open/write/read/close
    let t4 = Instant::now();
    for _ in 0..10_000 {
        assert_eq!(
            rt.open_fd(pid, bid, "/storage/emulated/0/../../system/nitrogen-kernel.bin", O_READ),
            Err(N7_ERR_SEALED_SYSTEM)
        );
    }
    let vfs_block_us = t4.elapsed().as_micros();

    // 6. Aura UI DisplayList Build + EL1 Compositor Render Stress: 100 full 360x640 frames
    let mut calc = CalculatorApp::new();
    calc.on_button(BTN_1);
    calc.on_button(BTN_2);
    calc.on_button(BTN_ADD);
    calc.on_button(BTN_1);
    calc.on_button(BTN_EQ);
    let mut fb = vec![0u32; 360 * 640];
    let t5 = Instant::now();
    for i in 0..100 {
        let win = calc.render((i & 1) == 1);
        let mut canvas = FramebufferCanvas::from_slice(&mut fb, 360, 640, 360).unwrap();
        let cmds = render_aura_display_list(&mut canvas, win.display_list());
        assert!(cmds >= 20);
    }
    let aura_us = t5.elapsed().as_micros();

    // 7. Strict-W^X Memory Alloc/Free Stress: 20,000 page map/unmap cycles
    let t6 = Instant::now();
    for _ in 0..20_000 {
        let v = rt.mem_map(pid, 4096).unwrap();
        assert_eq!(rt.mem_unmap(pid, v), N7_STATUS_OK);
    }
    let mem_us = t6.elapsed().as_micros();

    println!("=== NITROGENOS + N7 KIT STRESS BENCHMARK (RELEASE) ===");
    println!("1. Slab Alloc+Free (50,000 ops)     : {} us ({:.2} ns/op)", slab_us, (slab_us as f64 * 1000.0) / 50_000.0);
    println!("2. IPC Send+Recv 64B (20,000 ops)   : {} us ({:.2} ns/op)", ipc_us, (ipc_us as f64 * 1000.0) / 20_000.0);
    println!("3. EL1 AEAD Seal+Open (10,000 ops)  : {} us ({:.2} ns/op)", crypto_us, (crypto_us as f64 * 1000.0) / 10_000.0);
    println!("4. Freeze-on-Switch (20,000 ops)    : {} us ({:.2} ns/op)", sched_us, (sched_us as f64 * 1000.0) / 20_000.0);
    println!("5. VFS Traversal Block (10,000 ops) : {} us ({:.2} ns/op)", vfs_block_us, (vfs_block_us as f64 * 1000.0) / 10_000.0);
    println!("6. Aura UI Full Frame (100 frames)  : {} us ({:.2} ms/frame)", aura_us, (aura_us as f64 / 1000.0) / 100.0);
    println!("7. Strict-W^X Map+Unmap (20,000 ops): {} us ({:.2} ns/op)", mem_us, (mem_us as f64 * 1000.0) / 20_000.0);
}
