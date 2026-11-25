//! Host-target stub backend used when running `cargo test` outside bare-metal targets.

pub const ARCH_NAME: &str = "host-test-stub";

pub fn early_init() {}

pub fn disable_interrupts() {}

pub fn save_and_disable_irq() -> u64 {
    0
}

pub fn restore_irq(_saved: u64) {}

pub fn wait_for_interrupt() {
    core::hint::spin_loop();
}

pub fn halt_loop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

pub fn serial_write_byte(_byte: u8) {}

pub fn serial_try_read_byte() -> Option<u8> {
    None
}

pub fn enable_hardware_mmu_and_timer() -> bool {
    false
}

pub fn is_hardware_mmu_active() -> bool {
    false
}

pub fn hardware_irq_tick_count() -> u64 {
    0
}

pub fn uart_irq_count() -> u64 {
    0
}

pub fn wfi_sleep_count() -> u64 {
    0
}

pub fn run_el0_userspace_demo() -> Option<(u64, u64)> {
    None
}

pub fn run_el0_ransomware_demo() -> Option<(u64, u64)> {
    None
}

pub fn run_el0_exploit_demo() -> Option<(u64, u64)> {
    None
}

pub fn run_el0_dual_slot_demo() -> Option<(u64, u64)> {
    None
}

pub fn run_el0_slot_b_demo() -> Option<(u64, u64)> {
    None
}

pub fn exec_el0_elf_words(_pid: u64, _entry_va: u64, _words: &[u32]) -> Option<(u64, u64)> {
    None
}

pub fn run_el0_preemptive_demo() -> Option<crate::arch::PreemptDemoReport> {
    None
}

pub fn boot_smp_cores() -> usize {
    1
}

pub fn smp_cluster_status() -> crate::arch::smp::SmpClusterStatus {
    use crate::arch::smp::{CoreStateSnapshot, SmpClusterStatus, CORE_WORKER_ROLES, MAX_SMP_CORES};
    let mut cores = [
        CoreStateSnapshot::offline(0),
        CoreStateSnapshot::offline(1),
        CoreStateSnapshot::offline(2),
        CoreStateSnapshot::offline(3),
        CoreStateSnapshot::offline(4),
        CoreStateSnapshot::offline(5),
        CoreStateSnapshot::offline(6),
        CoreStateSnapshot::offline(7),
    ];
    cores[0].online = true;
    cores[0].worker_role = CORE_WORKER_ROLES[0];
    SmpClusterStatus {
        total_cores: MAX_SMP_CORES,
        online_cores: 1,
        big_online_cores: 0,
        little_online_cores: 1,
        psci_active: false,
        parallel_batches: 0,
        cores,
    }
}

pub fn run_smp_parallel_batch(
    seed: u64,
    iterations_per_core: u32,
) -> crate::arch::smp::SmpParallelBatchReport {
    let r0 = crate::arch::smp::compute_core_shard_work(0, seed, iterations_per_core);
    let mut per_core = [0u64; crate::arch::smp::MAX_SMP_CORES];
    per_core[0] = 1;
    crate::arch::smp::SmpParallelBatchReport {
        participating_cores: 1,
        total_iterations: iterations_per_core as u64,
        combined_checksum: r0,
        expected_checksum: r0,
        elapsed_ms: 0,
        per_core_jobs: per_core,
    }
}

pub unsafe fn smp_parallel_copy_u32(dst: *mut u32, src: *const u32, total_pixels: usize) -> usize {
    core::ptr::copy_nonoverlapping(src, dst, total_pixels);
    1
}
