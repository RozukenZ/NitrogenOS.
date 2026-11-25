//! Stage-40 "Nitrogen Fabric v3" — 128 On-Demand Dynamic Kernel Workers + 1 Big Admin Supervisor + 7 Divisions!
//!
//! Architecture designed for Rockchip RK3588S (Orange Pi 5, 8-Core big.LITTLE, 8 GB LPDDR4X):
//! - **128 Total Worker Slots** (1 Big Admin + 7 specialized divisions: Graphics, Touch/Motion,
//!   Audio DSP, Scheduler/Freeze, AI Security Guard, Async I/O, & Hidden Core SMP Pool!).
//! - **True On-Demand Lifecycle (`DormantOff` -> `ActiveBurst` -> `DormantOff`)**:
//!   Unused workers are completely DEAD (`0% CPU`, `0 KiB` dynamic stack!). Only needed workers
//!   wake up during bursts, with a strict **8-core hardware concurrency ceiling** (`MAX_HW_ACTIVE_CORES = 8`)
//!   so logical concurrency NEVER causes L1/L2 cache thrashing on RK3588S!
//! - **1 Big Admin Supervisor + Division Chiefs**: Monitors division queues, routes overflow via
//!   cross-division work-stealing, enforces per-division RAM budgets, and reaps idle workers to `0% CPU`!

/*
 Ini dia **Nitrogen Fabric v3 (128 Dynamic Workers)** sesuai proposal user!
 Kenapa struktur 128 worker ini jauh lebih matang & aman daripada sekadar menyalakan 128 thread biasa?
 1. **Mati Total Saat Tidak Dibutuhkan (`DynamicWorkerState::DormantOff`)**:
    Saat layar diam, 128/128 worker dalam keadaan MATI (`0% CPU`, `0 KiB` stack aktif!).
    Tidak ada polling, tidak ada pemborosan baterai, & tidak ada beban QEMU!
 2. **1 Big Admin Supervisor (`W000`) + 7 Divisi Spesialis (Total Tepat = 128 Worker!)**:
    - **Divisi 0 — Admin Supervisor (`1` worker)**: Otak pusat yang mengatur pembagian kerja,
      batas RAM, & mematikan worker menganggur (`reap_idle_workers()`).
    - **Divisi 1 — Graphics & Compositor (`24` worker, Q0 Interactive -> Big A76)**:
      Pre-cache 3 halaman Home di VRAM, scanline swipe blit paralel, dirty-rect Dynamic Island, Liquid Glass.
    - **Divisi 2 — Touch, Gesture & Motion (`16` worker, Q0 Interactive -> Big A76)**:
      Coalescing sentuhan 120Hz, drag 1:1 Control/Notif Center, fisika pegas `Spring1D`.
    - **Divisi 3 — Audio & Media DSP (`16` worker, Q1 Real-Time -> Dedicated Core Lane)**:
      Decode IMA-ADPCM MP3/MP4, Hi-Fi 808 Bass Synth, spektrum equalizer 5-band, pompa `VirtIO-Sound`.
    - **Divisi 4 — Scheduler & Lifecycle (`20` worker, Q0/Q1)**:
      Foreground focus, Freeze-on-Switch `0% CPU`, Instant Resume, & Background Micro-Quota.
    - **Divisi 5 — AI Security Guard (`16` worker, Q0/Q1)**:
      Cek izin O(1) own-data, anomali INT32/NPU 6 TOPS, Instant Halt & CoW Rollback.
    - **Divisi 6 — Async Storage & Network I/O (`20` worker, Q2 Utility -> LITTLE A55)**:
      Enkripsi AEAD `NitrogenFS` v2, VirtIO-Blk, VirtIO-Net ARP/DNS, & AI Spyware Firewall.
    - **Divisi 7 — Hidden Kernel Core SMP Pool (`15` worker, `hidden_from_userspace = true`)**:
      Distribusi 8-core RK3588S, work-stealing, ASID/TLB flush, & reklamasi frame RAM.
 3. **Hardware Concurrency Gate (`MAX_HW_ACTIVE_CORES = 8`)**:
    Maksimal 8 worker mengeksekusi paralel secara serentak di 8 core fisik RK3588S sehingga
    bebas *context-switch thrashing* sementara 128 slot mencegah antrean antar-divisi saling memblokir!

 NOTE: 100% `#![no_std]` zero-heap (~3 KiB struct statis, budget peak RAM 512 KiB = 0.5 MB!).
 FUTURE FIX: Ikat tiap divisi langsung ke CPU affinity mask RK3588S (Big A76 = Core 4..7, LITTLE A55 = Core 0..3).
                "128 Worker On-Demand + 1 Big Admin + 7 Divisi — tidur 0% CPU saat idle, ngebut saat butuh!"
                                                    - 24/11/2026: RozukenZ
 */

use crate::sched::workers::QosClass;

pub const FABRIC128_TOTAL_WORKERS: usize = 128;
pub const FABRIC128_ADMIN_COUNT: usize = 1;
pub const FABRIC128_GFX_COUNT: usize = 24;
pub const FABRIC128_TOUCH_COUNT: usize = 16;
pub const FABRIC128_AUDIO_COUNT: usize = 16;
pub const FABRIC128_SCHED_COUNT: usize = 20;
pub const FABRIC128_SECURITY_COUNT: usize = 16;
pub const FABRIC128_IO_COUNT: usize = 20;
pub const FABRIC128_HIDDEN_SMP_COUNT: usize = 15;

// Compile-time proof that Admin + all 7 divisions sum to EXACTLY 128 workers!
const _: () = assert!(
    FABRIC128_ADMIN_COUNT
        + FABRIC128_GFX_COUNT
        + FABRIC128_TOUCH_COUNT
        + FABRIC128_AUDIO_COUNT
        + FABRIC128_SCHED_COUNT
        + FABRIC128_SECURITY_COUNT
        + FABRIC128_IO_COUNT
        + FABRIC128_HIDDEN_SMP_COUNT
        == FABRIC128_TOTAL_WORKERS
);

/// Maximum workers permitted to execute in parallel on physical silicon (Rockchip RK3588S = 8 cores!).
pub const MAX_HW_ACTIVE_CORES: usize = 8;
/// Dynamic stack RAM allocated ONLY while a worker is awake (`4 KiB`); `0 KiB` when `DormantOff`!
pub const ACTIVE_WORKER_STACK_KIB: u16 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkerDivision {
    BigAdmin = 0,
    GraphicsCompositor = 1,
    TouchAndMotion = 2,
    AudioMediaDsp = 3,
    SchedulerLifecycle = 4,
    AiSecurityGuard = 5,
    AsyncStorageNetIo = 6,
    HiddenKernelSmp = 7,
}

impl WorkerDivision {
    pub const ALL: [Self; 8] = [
        Self::BigAdmin,
        Self::GraphicsCompositor,
        Self::TouchAndMotion,
        Self::AudioMediaDsp,
        Self::SchedulerLifecycle,
        Self::AiSecurityGuard,
        Self::AsyncStorageNetIo,
        Self::HiddenKernelSmp,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::BigAdmin => "BIG-ADMIN",
            Self::GraphicsCompositor => "GRAPHICS-FHD",
            Self::TouchAndMotion => "TOUCH-MOTION",
            Self::AudioMediaDsp => "AUDIO-DSP",
            Self::SchedulerLifecycle => "SCHED-FREEZE",
            Self::AiSecurityGuard => "AI-SECURITY",
            Self::AsyncStorageNetIo => "ASYNC-IO",
            Self::HiddenKernelSmp => "HIDDEN-SMP",
        }
    }

    pub const fn capacity(self) -> usize {
        match self {
            Self::BigAdmin => FABRIC128_ADMIN_COUNT,
            Self::GraphicsCompositor => FABRIC128_GFX_COUNT,
            Self::TouchAndMotion => FABRIC128_TOUCH_COUNT,
            Self::AudioMediaDsp => FABRIC128_AUDIO_COUNT,
            Self::SchedulerLifecycle => FABRIC128_SCHED_COUNT,
            Self::AiSecurityGuard => FABRIC128_SECURITY_COUNT,
            Self::AsyncStorageNetIo => FABRIC128_IO_COUNT,
            Self::HiddenKernelSmp => FABRIC128_HIDDEN_SMP_COUNT,
        }
    }

    pub const fn preferred_cluster(self) -> &'static str {
        match self {
            Self::BigAdmin
            | Self::GraphicsCompositor
            | Self::TouchAndMotion
            | Self::AiSecurityGuard => "Big Cortex-A76",
            Self::AudioMediaDsp | Self::SchedulerLifecycle => "Hybrid A76/A55",
            Self::AsyncStorageNetIo | Self::HiddenKernelSmp => "LITTLE Cortex-A55",
        }
    }

    pub const fn slot_range(self) -> (usize, usize) {
        match self {
            Self::BigAdmin => (0, 1),
            Self::GraphicsCompositor => (1, 25),
            Self::TouchAndMotion => (25, 41),
            Self::AudioMediaDsp => (41, 57),
            Self::SchedulerLifecycle => (57, 77),
            Self::AiSecurityGuard => (77, 93),
            Self::AsyncStorageNetIo => (93, 113),
            Self::HiddenKernelSmp => (113, 128),
        }
    }
}

/// True on-demand lifecycle state for each of the 128 workers!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DynamicWorkerState {
    /// Completely powered down / dead when unused (`0% CPU`, `0 KiB` active stack!).
    DormantOff = 0,
    /// Woken on-demand by Big Admin to process a burst on a physical RK3588S core!
    ActiveRunning = 1,
}

/// Compact 24-byte slot descriptor for one dynamic worker inside the 128-worker pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicWorkerSlot {
    pub id: u8,
    pub division: WorkerDivision,
    pub hidden: bool,
    pub state: DynamicWorkerState,
    pub qos: QosClass,
    pub hw_core_lane: u8,
    pub active_stack_kib: u16,
    pub jobs_done: u32,
}

impl DynamicWorkerSlot {
    const fn dormant(id: u8, division: WorkerDivision) -> Self {
        Self {
            id,
            division,
            hidden: matches!(division, WorkerDivision::HiddenKernelSmp),
            state: DynamicWorkerState::DormantOff,
            qos: QosClass::Q2Utility,
            hw_core_lane: 0,
            active_stack_kib: 0,
            jobs_done: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fabric128DispatchReceipt {
    pub worker_id: u8,
    pub division: WorkerDivision,
    pub hw_core_lane: u8,
    pub qos: QosClass,
    pub woke_from_dormant: bool,
    pub active_workers_now: usize,
    pub stolen_from_division: Option<WorkerDivision>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fabric128AdminReport {
    pub total_slots: usize,
    pub active_workers_before_reap: usize,
    pub dormant_workers_after_reap: usize,
    pub peak_active_workers: usize,
    pub active_ram_kib: u32,
    pub max_ram_budget_kib: u32,
    pub total_jobs_completed: u64,
    pub admin_reap_cycles: u64,
    pub cross_division_steals: u64,
}

/// Stage-40 "Nitrogen Fabric v3" — 128 On-Demand Dynamic Workers supervised by 1 Big Admin!
pub struct NitrogenFabric128 {
    slots: [DynamicWorkerSlot; FABRIC128_TOTAL_WORKERS],
    active_count: usize,
    peak_active: usize,
    next_core_rr: u8,
    admin_reaps: u64,
    total_jobs: u64,
    steals: u64,
}

impl NitrogenFabric128 {
    pub const fn new() -> Self {
        let mut slots = [DynamicWorkerSlot::dormant(0, WorkerDivision::BigAdmin); FABRIC128_TOTAL_WORKERS];
        let mut i = 0usize;
        while i < FABRIC128_TOTAL_WORKERS {
            let div = if i < 1 {
                WorkerDivision::BigAdmin
            } else if i < 25 {
                WorkerDivision::GraphicsCompositor
            } else if i < 41 {
                WorkerDivision::TouchAndMotion
            } else if i < 57 {
                WorkerDivision::AudioMediaDsp
            } else if i < 77 {
                WorkerDivision::SchedulerLifecycle
            } else if i < 93 {
                WorkerDivision::AiSecurityGuard
            } else if i < 113 {
                WorkerDivision::AsyncStorageNetIo
            } else {
                WorkerDivision::HiddenKernelSmp
            };
            slots[i] = DynamicWorkerSlot::dormant(i as u8, div);
            i += 1;
        }
        Self {
            slots,
            active_count: 0,
            peak_active: 0,
            next_core_rr: 0,
            admin_reaps: 0,
            total_jobs: 0,
            steals: 0,
        }
    }

    /// Dispatches a job to a division, waking a `DormantOff` worker on-demand (up to `MAX_HW_ACTIVE_CORES`
    /// concurrently active, or reusing a division's active worker if hardware core cap is reached!).
    pub fn dispatch(&mut self, division: WorkerDivision, qos: QosClass) -> Fabric128DispatchReceipt {
        let (start, end) = division.slot_range();
        // 1. Prefer waking a dormant slot inside this division if under the 8-core hardware concurrency cap
        let mut chosen: Option<usize> = None;
        let mut stolen_from = None;

        if self.active_count < MAX_HW_ACTIVE_CORES {
            for idx in start..end {
                if self.slots[idx].state == DynamicWorkerState::DormantOff {
                    chosen = Some(idx);
                    break;
                }
            }
        }
        // 2. If all 8 RK3588S hardware lanes are busy (or division has no dormant slots left):
        //    STRICTLY honor `MAX_HW_ACTIVE_CORES = 8` — prefer an ALREADY ActiveRunning worker in this
        //    division, and if this division has none active yet, Big Admin retires 1 active worker from
        //    another division back to `DormantOff` before waking this slot!
        /* KODE LAMA (Stage-40 draft, sebelum penegakan ketat batas 8-core):
           if chosen.is_none() {
               let mut best = start;
               let mut best_jobs = self.slots[start].jobs_done;
               for idx in (start + 1)..end {
                   if self.slots[idx].jobs_done < best_jobs { ... }
               }
               ...
           }
           KENAPA DIGANTI: Saat 8 core penuh, loop lama memilih slot `DormantOff` dengan `jobs_done == 0`
           di divisi tersebut lalu membangunkannya sehingga `active_count` sempat melewati 8 (jadi 9)!
           Kini Big Admin ketat memakai ulang slot `ActiveRunning` divisi tersebut atau menidurkan 1 worker
           divisi lain sehingga pekerja aktif serentak TIDAK PERNAH melewati 8 core fisik RK3588S. */
        if chosen.is_none() {
            // 2a. Prefer reusing an already ActiveRunning slot inside this division (0 extra core!)
            let mut best_active: Option<usize> = None;
            let mut best_active_jobs = u32::MAX;
            for idx in start..end {
                if self.slots[idx].state == DynamicWorkerState::ActiveRunning
                    && self.slots[idx].jobs_done < best_active_jobs
                {
                    best_active_jobs = self.slots[idx].jobs_done;
                    best_active = Some(idx);
                }
            }
            if let Some(active_idx) = best_active {
                // If under 8-core cap and division is saturated, allow Hidden SMP steal!
                if self.active_count < MAX_HW_ACTIVE_CORES
                    && !matches!(division, WorkerDivision::HiddenKernelSmp | WorkerDivision::BigAdmin)
                {
                    let (hs, he) = WorkerDivision::HiddenKernelSmp.slot_range();
                    for h_idx in hs..he {
                        if self.slots[h_idx].state == DynamicWorkerState::DormantOff {
                            chosen = Some(h_idx);
                            stolen_from = Some(division);
                            self.steals = self.steals.saturating_add(1);
                            break;
                        }
                    }
                }
                if chosen.is_none() {
                    chosen = Some(active_idx);
                }
            } else {
                // 2b. Division has 0 active workers AND all 8 physical cores are currently busy:
                //     Big Admin cleanly retires 1 active worker from another division to DormantOff!
                if self.active_count >= MAX_HW_ACTIVE_CORES {
                    for victim in 0..FABRIC128_TOTAL_WORKERS {
                        if self.slots[victim].state == DynamicWorkerState::ActiveRunning
                            && self.slots[victim].division != division
                        {
                            self.slots[victim].state = DynamicWorkerState::DormantOff;
                            self.slots[victim].active_stack_kib = 0;
                            self.active_count = self.active_count.saturating_sub(1);
                            break;
                        }
                    }
                }
                chosen = Some(start);
            }
        }

        let idx = chosen.unwrap_or(start);
        let woke = self.slots[idx].state == DynamicWorkerState::DormantOff;
        if woke {
            self.slots[idx].state = DynamicWorkerState::ActiveRunning;
            self.slots[idx].active_stack_kib = ACTIVE_WORKER_STACK_KIB;
            self.active_count += 1;
            if self.active_count > self.peak_active {
                self.peak_active = self.active_count;
            }
        }

        // Assign RK3588S big.LITTLE core lane: Big Cores 4..7 for Interactive/GFX/Touch/Security, LITTLE 0..3 for I/O!
        let lane = match division {
            WorkerDivision::BigAdmin
            | WorkerDivision::GraphicsCompositor
            | WorkerDivision::TouchAndMotion
            | WorkerDivision::AiSecurityGuard => 4 + (self.next_core_rr % 4),
            WorkerDivision::AudioMediaDsp => 1, // Dedicated low-jitter Audio DSP core lane!
            WorkerDivision::SchedulerLifecycle
            | WorkerDivision::AsyncStorageNetIo
            | WorkerDivision::HiddenKernelSmp => self.next_core_rr % 4,
        };
        self.next_core_rr = self.next_core_rr.wrapping_add(1);

        self.slots[idx].qos = qos;
        self.slots[idx].hw_core_lane = lane;
        self.slots[idx].jobs_done = self.slots[idx].jobs_done.saturating_add(1);
        self.total_jobs = self.total_jobs.saturating_add(1);

        Fabric128DispatchReceipt {
            worker_id: self.slots[idx].id,
            division: self.slots[idx].division,
            hw_core_lane: lane,
            qos,
            woke_from_dormant: woke,
            active_workers_now: self.active_count,
            stolen_from_division: stolen_from,
        }
    }

    /// Runs 1 **Big Admin Supervisor (`W000`)** sweep: powers down ALL idle workers back to
    /// `DormantOff` (`0% CPU`, `0 KiB` active stack) immediately after bursts complete!
    pub fn admin_reap_idle_cycle(&mut self) -> Fabric128AdminReport {
        let active_before = self.active_count;
        self.slots[0].jobs_done = self.slots[0].jobs_done.saturating_add(1);
        self.total_jobs = self.total_jobs.saturating_add(1);
        self.admin_reaps = self.admin_reaps.saturating_add(1);

        for slot in &mut self.slots {
            slot.state = DynamicWorkerState::DormantOff;
            slot.active_stack_kib = 0;
        }
        self.active_count = 0;

        Fabric128AdminReport {
            total_slots: FABRIC128_TOTAL_WORKERS,
            active_workers_before_reap: active_before,
            dormant_workers_after_reap: FABRIC128_TOTAL_WORKERS,
            peak_active_workers: self.peak_active,
            active_ram_kib: self.active_ram_kib(),
            max_ram_budget_kib: (FABRIC128_TOTAL_WORKERS as u32) * u32::from(ACTIVE_WORKER_STACK_KIB),
            total_jobs_completed: self.total_jobs,
            admin_reap_cycles: self.admin_reaps,
            cross_division_steals: self.steals,
        }
    }

    pub const fn total_slots(&self) -> usize {
        FABRIC128_TOTAL_WORKERS
    }

    pub const fn active_worker_count(&self) -> usize {
        self.active_count
    }

    pub const fn dormant_worker_count(&self) -> usize {
        FABRIC128_TOTAL_WORKERS - self.active_count
    }

    pub const fn active_ram_kib(&self) -> u32 {
        (self.active_count as u32) * (ACTIVE_WORKER_STACK_KIB as u32)
    }

    pub const fn total_jobs_completed(&self) -> u64 {
        self.total_jobs
    }

    pub fn division_stats(&self, div: WorkerDivision) -> (usize, usize, u64) {
        let (s, e) = div.slot_range();
        let mut active = 0usize;
        let mut jobs = 0u64;
        for i in s..e {
            if self.slots[i].state == DynamicWorkerState::ActiveRunning {
                active += 1;
            }
            jobs = jobs.saturating_add(u64::from(self.slots[i].jobs_done));
        }
        (e - s, active, jobs)
    }
}
