//! Stage-26 / Stage-32 Cross-Architecture Octa-Core big.LITTLE SMP Types (Rockchip RK3588S Orange Pi 5)!

/*
 Stage-32 promotes NitrogenOS SMP from Quad-Core to **8-Core 64-bit big.LITTLE**, locked to our
 permanent silicon target: **Orange Pi 5 — Rockchip RK3588S (8nm LP)**!
 - **LITTLE Cluster (`Core #0..#3` — 4x ARM Cortex-A55 @ 1.8 GHz, Sip-Power Efficiency)**:
   * Core 0 (BSP): `CORE-0 SMP-DISPATCH` (Big Boss + GICv2/UART0 IRQs + Scheduler)
   * Core 1 (AP1): `CORE-1 THREAD-CTX`   (naps at 0% CPU in `WFE`, instant wake via `SEV`)
   * Core 2 (AP2): `CORE-2 MEM-ALLOC`    (frame allocation/reclaim + slab pool)
   * Core 3 (AP3): `CORE-3 MMU-TLB`      (W^X bouncer & TLB/I-Cache janitor)
 - **big Cluster (`Core #4..#7` — 4x ARM Cortex-A76 @ 2.4 GHz, Flagship Horsepower!)**:
   * Core 4 (AP4): `BIG-0 FHD-GFX`       (Liquid Glass FHD compositor & parallel blit)
   * Core 5 (AP5): `BIG-1 EL0-PERF`      (high-speed foreground EL0 app execution)
   * Core 6 (AP6): `BIG-2 NPU-AI-6TOPS`  (INT4/INT8/INT16 AI Security Guard + RKNN)
   * Core 7 (AP7): `BIG-3 ASYNC-IO`      (AEAD disk crypto + VirtIO-Net + Audio DSP)

 LEGACY STAGE-26 CODE (KEPT FOR LORE — DO NOT DELETE!):
 // pub const MAX_SMP_CORES: usize = 4;
 // pub const CORE_WORKER_ROLES: [&str; 4] = [
 //     "CORE-0 SMP-DISPATCH", "CORE-1 THREAD-CTX", "CORE-2 MEM-ALLOC", "CORE-3 MMU-TLB",
 // ];
 // WHY REPLACED IN STAGE-32:
 // Rockchip RK3588S packs 8 real big.LITTLE cores (4x Cortex-A55 + 4x Cortex-A76), so all 8
 // physical cores on QEMU `-smp 8` & real Orange Pi 5 silicon boot in parallel via PSCI `CPU_ON`!

 NOTE: Every workload stays pure integer `#![no_std]` with zero FPU crutches.
 FUTURE FIX: Add RK3588S DVFS OPP table driver (`CRU` clock divider 408MHz..2400MHz) on bare metal.
                "Octa-Core big.LITTLE RK3588S (4xA76 + 4xA55) firing on all 8 cylinders!"
                                                    - 23/11/2026: RozukenZ
 */

pub const MAX_SMP_CORES: usize = 8;

/// Static big.LITTLE cluster tier for each of the 8 Rockchip RK3588S physical cores!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CpuClusterTier {
    /// Efficiency cluster: ARM Cortex-A55 @ 1.8 GHz (`Cores 0..3`).
    LittleA55 = 0,
    /// Performance cluster: ARM Cortex-A76 @ 2.4 GHz (`Cores 4..7`).
    BigA76 = 1,
}

impl CpuClusterTier {
    pub const fn for_core(core_id: usize) -> Self {
        if core_id >= 4 {
            Self::BigA76
        } else {
            Self::LittleA55
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::LittleA55 => "A55-1.8G",
            Self::BigA76 => "A76-2.4G",
        }
    }
}

/// Static role labels binding all 8 physical RK3588S cores (`4x LITTLE A55` + `4x big A76`)!
pub const CORE_WORKER_ROLES: [&str; MAX_SMP_CORES] = [
    "CORE-0 SMP-DISPATCH",
    "CORE-1 THREAD-CTX",
    "CORE-2 MEM-ALLOC",
    "CORE-3 MMU-TLB",
    "BIG-0 FHD-GFX",
    "BIG-1 EL0-PERF",
    "BIG-2 NPU-AI-6TOPS",
    "BIG-3 ASYNC-IO",
];

/// Live telemetry snapshot for one physical CPU core in the 8-core RK3588S SMP cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreStateSnapshot {
    pub core_id: u8,
    pub mpidr: u64,
    pub online: bool,
    pub cluster: CpuClusterTier,
    pub worker_role: &'static str,
    pub jobs_completed: u64,
    pub wfe_sleeps: u64,
    pub last_result: u64,
}

impl CoreStateSnapshot {
    pub const fn offline(core_id: u8) -> Self {
        let idx = if (core_id as usize) < MAX_SMP_CORES {
            core_id as usize
        } else {
            0
        };
        Self {
            core_id,
            mpidr: 0,
            online: false,
            cluster: CpuClusterTier::for_core(idx),
            worker_role: CORE_WORKER_ROLES[idx],
            jobs_completed: 0,
            wfe_sleeps: 0,
            last_result: 0,
        }
    }
}

/// Cluster-wide status snapshot across all 8 physical RK3588S CPU cores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmpClusterStatus {
    pub total_cores: usize,
    pub online_cores: usize,
    pub big_online_cores: usize,
    pub little_online_cores: usize,
    pub psci_active: bool,
    pub parallel_batches: u64,
    pub cores: [CoreStateSnapshot; MAX_SMP_CORES],
}

/// Result summary returned after fanning out one parallel batch across all online cores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmpParallelBatchReport {
    pub participating_cores: usize,
    pub total_iterations: u64,
    pub combined_checksum: u64,
    pub expected_checksum: u64,
    pub elapsed_ms: u64,
    pub per_core_jobs: [u64; MAX_SMP_CORES],
}

/// Deterministic integer-only ARX workload executed in parallel by each physical CPU core shard.
#[inline]
pub fn compute_core_shard_work(core_id: u8, seed: u64, iterations: u32) -> u64 {
    let mut acc = seed
        .wrapping_add((core_id as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ 0xD1B5_4A32_D192_ED03;
    let mut i = 0u32;
    while i < iterations {
        acc = acc.rotate_left(13).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        acc ^= (i as u64).wrapping_mul(0x94D0_49BB_1331_11EB) ^ ((core_id as u64) << 32);
        acc = acc.wrapping_add(0x517C_C1B7_2722_0A95);
        i += 1;
    }
    acc ^ (acc >> 29)
}

/// Computes the exact expected combined XOR checksum across `core_count` active cores.
pub fn expected_combined_checksum(core_count: usize, seed: u64, iterations: u32) -> u64 {
    let clamped = core_count.min(MAX_SMP_CORES);
    let mut combined = 0u64;
    let mut c = 0usize;
    while c < clamped {
        combined ^= compute_core_shard_work(c as u8, seed, iterations);
        c += 1;
    }
    combined
}
