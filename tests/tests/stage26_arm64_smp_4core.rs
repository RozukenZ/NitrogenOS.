use nitrogen_kernel::arch;
use nitrogen_kernel::arch::smp::{
    compute_core_shard_work, expected_combined_checksum, CoreStateSnapshot, CORE_WORKER_ROLES,
    MAX_SMP_CORES,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::sched::workers::{
    KernelWorkerFabric, HIDDEN_CORE_WORKER_COUNT, TOTAL_VISIBLE_WORKERS,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

/*
 Suite Uji Integrasi Stage-26 (ARM64 SMP 4-Core PSCI + Parallel Hidden Core Workers):
 Memastikan:
 1. Keempat role Hidden Core Workers (`CORE-0..3`) dari Stage-20 terpetakan tepat 1-ke-1 ke
    4 core fisik CPU (`MAX_SMP_CORES == 4`).
 2. Workload deterministik `compute_core_shard_work()` menghasilkan output unik per core &
    checksum gabungan XOR 4-core cocok 100% dengan `expected_combined_checksum()`.
 3. `arch::smp_cluster_status()`, `arch::run_smp_parallel_batch()`, serta perintah shell
    `smp` & `smp-bench` berjalan bersih tanpa panic.

 NOTE: Uji penyalaan 4 core fisik via `PSCI CPU_ON` (`hvc #0`) & `WFE`/`SEV` dijalankan live di QEMU `-smp 4`.
 FUTURE FIX: Tambah uji GICv2 SGI cross-core preemption di tahap multicore lanjut.
                "4-Core SMP siap tempur & 100% terverifikasi!"
                                                    - 21/11/2026: RozukenZ
 */

#[test]
fn smp_4_cores_bind_1_to_1_with_stage20_hidden_core_workers() {
    /*
     KODE LAMA STAGE-26 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // assert_eq!(MAX_SMP_CORES, HIDDEN_CORE_WORKER_COUNT); // 4 == 4 di Stage-26
     // assert_eq!(MAX_SMP_CORES, 4);
     // KENAPA DIGANTI DI STAGE-32 (ORANGE PI 5 ROCKCHIP RK3588S):
     // SoC permanen RK3588S memiliki 8 core big.LITTLE (4x Cortex-A55 LITTLE + 4x Cortex-A76 big)!
     // 4 core pertama (0..4) tetap terikat 1-ke-1 ke 4 Hidden Core Workers (`CORE-0..3`), dan
     // 4 core berikutnya (4..8) terikat ke big cluster (`BIG-0..3`)!
     */
    assert_eq!(MAX_SMP_CORES, 8);
    assert_eq!(HIDDEN_CORE_WORKER_COUNT, 4);

    let fabric = KernelWorkerFabric::new();
    let all = fabric.all_slots();
    for core_id in 0..HIDDEN_CORE_WORKER_COUNT {
        let worker = all[TOTAL_VISIBLE_WORKERS + core_id];
        assert!(worker.hidden_from_userspace);
        assert_eq!(worker.role, CORE_WORKER_ROLES[core_id]);

        let snap = CoreStateSnapshot::offline(core_id as u8);
        assert_eq!(snap.core_id, core_id as u8);
        assert_eq!(snap.worker_role, CORE_WORKER_ROLES[core_id]);
        assert!(!snap.online);
    }
}

#[test]
fn parallel_4_core_shard_checksum_is_distinct_and_deterministic() {
    let seed = 0x2026_544D_5034_0026;
    let iters = 2_000;

    let r0 = compute_core_shard_work(0, seed, iters);
    let r1 = compute_core_shard_work(1, seed, iters);
    let r2 = compute_core_shard_work(2, seed, iters);
    let r3 = compute_core_shard_work(3, seed, iters);

    // Every core must compute a distinct non-zero shard output
    assert_ne!(r0, 0);
    assert_ne!(r0, r1);
    assert_ne!(r1, r2);
    assert_ne!(r2, r3);

    // Combined XOR across all 4 shards must exactly match the reference combiner
    let combined = r0 ^ r1 ^ r2 ^ r3;
    assert_eq!(combined, expected_combined_checksum(4, seed, iters));
    assert_eq!(r0, expected_combined_checksum(1, seed, iters));
}

#[test]
fn smp_arch_hooks_and_shell_commands_dispatch_cleanly() {
    let st = arch::smp_cluster_status();
    /*
     KODE LAMA STAGE-26: // assert_eq!(st.total_cores, 4);
     Stage-32 RK3588S Octa-Core big.LITTLE: `st.total_cores == 8`!
     */
    assert_eq!(st.total_cores, 8);
    assert!(st.online_cores >= 1);
    assert!(st.cores[0].online);

    let rep = arch::run_smp_parallel_batch(0xCAFE_BABE_2026, 500);
    assert!(rep.participating_cores >= 1);
    assert_eq!(rep.combined_checksum, rep.expected_checksum);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("smp", &boot, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("smp-bench", &boot, 0), ShellAction::Continue);
}
