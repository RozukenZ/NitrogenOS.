//! Stage-20 / Stage-30 Hierarchical Ultra-Light Kernel Worker Fabric ("Nitrogen Fabric v2"):
//! 1 Big Admin Supervisor + 4 Scheduling + 2 Graphics + 3 Async I/O + 2 Guard + 4 Hidden Core = 16 Workers!

/*
 Ini dia upgrade besar jantung multitasking NitrogenOS di Stage-30 (**Nitrogen Fabric v2**)!
 Sebelumnya di Stage-20 kita punya 11 worker (`1A + 4S + 2G + 4H`, 44 KiB), namun di HP modern
 berlayar Full HD `1080x1920`, operasi berat seperti enkripsi disk AEAD, paket jaringan VirtIO-Net,
 dan komposisi kaca buram Liquid Glass tidak boleh pernah antre di jalur yang sama dengan input
 sentuh! Karena itu kita naikkan secara terukur ke **16 Fixed-Pool Worker** (0 heap, `#![no_std]`,
 total anggaran RAM maksimal cuma **64 KiB**, dan **16 KiB / 0% CPU** saat idle!):

 - **1 Admin Besar (`W00 BIG-ADMIN SUPERVISOR`)**:
   Mengawasi beban, batas RAM 4 KiB/worker, & memarkirkan seluruh worker menganggur ke `ParkedZeroCpu`.
 - **4 Worker Scheduling (`W01..W04 SCHED-0..3`)**:
   * `SCHED-0 FG-FOCUS`     : Jalur prioritas tertinggi Q0 untuk aplikasi foreground (0 delay!).
   * `SCHED-1 FREEZE-RES`   : Freeze-on-Switch (`FrozenPreserved`) & Instant Resume 0ms.
   * `SCHED-2 BG-QUOTA`     : Menjaga kuota mikro aplikasi background berizin (`Q3Background`).
   * `SCHED-3 TOUCH-MOTION` : Mengoalesensi sentuh 120Hz & fisika pegas `Spring1D`.
 - **2 Worker Graphics (`W05..W06 GFX-0..1` — BARU Stage-30!)**:
   * `GFX-0 COMPOSITOR`     : Komposisi lapisan Liquid Glass FHD `1080x1920` + TrueType AA.
   * `GFX-1 BLIT-PRESENT`   : Commit 4-Core SMP parallel `BACK_BUFFER -> FRONT_FB` anti-tearing.
 - **3 Worker Async I/O (`W07..W09 IO-0..2` — BARU Stage-30!)**:
   * `IO-0 DISK-AEAD`       : Enkripsi/dekripsi sektor VirtIO-Blk `NitrogenFS` v2 (0 stutter UI!).
   * `IO-1 NET-STACK`       : Paket ARP/UDP/DNS VirtIO-Net + AI Spyware Firewall.
   * `IO-2 AUDIO-DSP`       : Jalur mixing audio/haptic ringan (siap VirtIO-Sound).
 - **2 Worker Security Guard (`W10..W11 GUARD-0..1`)**:
   * `GUARD-0 FAST-PERM`    : Jalur cepat O(1) akses file milik app sendiri (1 unit komputasi!).
   * `GUARD-1 AI-CONTAIN`   : Mesin anomali INT32 + Instant Halt, CoW Rollback & Force Purge.
 - **4 Worker Tersembunyi (`W12..W15 CORE-0..3`, `hidden_from_userspace = true`)**:
   Terikat ke 4 core fisik ARM64 SMP (`PSCI CPU_ON`) + mendukung **Core Work-Stealing** otomatis
   saat salah satu core sibuk!
   * `CORE-0 SMP-DISPATCH`  : Distribusi paralel & work-stealing cluster ARM64.
   * `CORE-1 THREAD-CTX`    : Pertukaran konteks thread (`TaskContext` 128B zero-padding).
   * `CORE-2 MEM-ALLOC`     : Alokasi/reklamasi frame 4 KiB bitmap & zero-wipe slab pool.
   * `CORE-3 MMU-TLB`       : Penjaga W^X, slot EL0 L2[2]/L2[3], & pembersihan TLB/I-Cache.

 KODE LAMA STAGE-20 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const TOTAL_VISIBLE_WORKERS: usize = ADMIN_WORKER_COUNT + SCHED_WORKER_COUNT + GUARD_WORKER_COUNT; // 7
 // pub const TOTAL_KERNEL_WORKERS: usize = TOTAL_VISIBLE_WORKERS + HIDDEN_CORE_WORKER_COUNT; // 11 (44 KiB max)
 // KENAPA DIGANTI DI STAGE-30:
 // 11 worker belum memisahkan jalur Graphics FHD (`GFX-0..1`) dan jalur Async I/O (`IO-0..2`),
 // serta belum memiliki 4-Tier QoS & Core Work-Stealing sehingga I/O disk/jaringan bisa menunda UI.

 NOTE: Seluruh 16 worker tetap 100% event-driven (langsung tidur `ParkedZeroCpu` begitu selesai).
 FUTURE FIX: Skalakan `CORE-0..3` menjadi `CORE-0..7` secara dinamis saat FDT melaporkan SoC Octa-Core 8-core!
                "16 Worker Nitrogen Fabric v2 — 4-Tier QoS, Work-Stealing, & 0% CPU idle!"
                                                    - 23/11/2026: RozukenZ
 */

pub const ADMIN_WORKER_COUNT: usize = 1;
pub const SCHED_WORKER_COUNT: usize = 4;
pub const GFX_WORKER_COUNT: usize = 2;
pub const IO_WORKER_COUNT: usize = 3;
pub const GUARD_WORKER_COUNT: usize = 2;
pub const HIDDEN_CORE_WORKER_COUNT: usize = 4;

pub const TOTAL_VISIBLE_WORKERS: usize =
    ADMIN_WORKER_COUNT + SCHED_WORKER_COUNT + GFX_WORKER_COUNT + IO_WORKER_COUNT + GUARD_WORKER_COUNT;
pub const TOTAL_KERNEL_WORKERS: usize = TOTAL_VISIBLE_WORKERS + HIDDEN_CORE_WORKER_COUNT;

/// Strict ultra-minimal RAM ceiling per worker (`4 KiB` stack/metadata -> `64 KiB` total for all 16!).
pub const MAX_RAM_PER_WORKER_KIB: u16 = 4;
/// Idle parked memory footprint per worker (`1 KiB` resident state -> `16 KiB` total idle!).
pub const IDLE_RAM_PER_WORKER_KIB: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkerPool {
    AdminSupervisor = 0,
    SchedPool = 1,
    GraphicsPool = 2,
    AsyncIoPool = 3,
    GuardPool = 4,
    HiddenCorePool = 5,
}

/// Stage-30 Apple/Flagship-style 4-Tier Quality-of-Service priority lane (`Q0` highest -> `Q3` lowest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum QosClass {
    /// Touch, spring motion, FHD compositor & VSync blit (0ms deadline!).
    Q0Interactive = 0,
    /// App launch, camera capture, permission check, folder browse.
    Q1UserInitiated = 1,
    /// Async disk AEAD encryption, DNS/ARP networking, audio/haptics.
    Q2Utility = 2,
    /// Permitted background micro-quota (strictly capped & auto-frozen).
    Q3Background = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkerState {
    /// Zero CPU consumption when no work is pending (iOS-grade idle efficiency).
    ParkedZeroCpu = 0,
    /// Executing a bounded micro-burst job within strict compute & RAM caps.
    ActiveMicroBurst = 1,
}

/// Work categories routed to the 4 Scheduling Workers (`SCHED-0..3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SchedJobKind {
    ForegroundFocus = 0,
    FreezeOrResume = 1,
    BackgroundMicroQuota = 2,
    UiGestureIo = 3,
}

/// Stage-30 work categories routed to the 2 dedicated FHD Graphics Workers (`GFX-0..1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GfxJobKind {
    LiquidGlassCompose = 0,
    SmpParallelBlitPresent = 1,
}

/// Stage-30 work categories routed to the 3 dedicated Async I/O Workers (`IO-0..2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AsyncIoJobKind {
    DiskAeadCrypto = 0,
    NetStackPacket = 1,
    AudioDspMix = 2,
}

/// Work categories routed to the 4 Hidden Kernel Core Workers (`CORE-0..3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HiddenCoreJobKind {
    CoreAffinityBalance = 0,
    ThreadContextSwitch = 1,
    MemoryFrameAllocReclaim = 2,
    MmuTlbMaintain = 3,
}

/// Compact fixed-size metadata descriptor for one kernel worker slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerSlot {
    pub id: u8,
    pub pool: WorkerPool,
    pub role: &'static str,
    pub hidden_from_userspace: bool,
    pub state: WorkerState,
    pub qos: QosClass,
    pub pending_load: u8,
    pub ram_budget_kib: u16,
    pub ram_used_kib: u16,
    pub compute_units_used: u64,
    pub jobs_completed: u64,
}

impl WorkerSlot {
    const fn new(
        id: u8,
        pool: WorkerPool,
        role: &'static str,
        hidden: bool,
        default_qos: QosClass,
    ) -> Self {
        Self {
            id,
            pool,
            role,
            hidden_from_userspace: hidden,
            state: WorkerState::ParkedZeroCpu,
            qos: default_qos,
            pending_load: 0,
            ram_budget_kib: MAX_RAM_PER_WORKER_KIB,
            ram_used_kib: IDLE_RAM_PER_WORKER_KIB,
            compute_units_used: 0,
            jobs_completed: 0,
        }
    }

    fn execute_micro_burst(&mut self, compute_cost: u64, peak_ram_kib: u16, qos: QosClass) {
        self.state = WorkerState::ActiveMicroBurst;
        self.qos = qos;
        self.pending_load = self.pending_load.saturating_add(1);
        self.ram_used_kib = peak_ram_kib.min(self.ram_budget_kib);
        self.compute_units_used = self.compute_units_used.saturating_add(compute_cost);
        self.jobs_completed = self.jobs_completed.saturating_add(1);
    }

    fn park_idle(&mut self) {
        self.state = WorkerState::ParkedZeroCpu;
        self.pending_load = 0;
        self.ram_used_kib = IDLE_RAM_PER_WORKER_KIB;
    }
}

/// Receipt returned after dispatching a bounded micro-job to any worker pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerDispatchReceipt {
    pub worker_id: u8,
    pub worker_role: &'static str,
    pub qos: QosClass,
    pub hidden_worker_chained: Option<u8>,
    pub work_stolen_from: Option<u8>,
    pub compute_units: u64,
    pub ram_used_kib: u16,
}

/// Summary returned after the 1 Big Admin Supervisor audits & parks all 16 workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminSupervisionReport {
    pub admin_cycles: u64,
    pub visible_workers: usize,
    pub hidden_core_workers: usize,
    pub workers_parked_zero_cpu: usize,
    pub total_ram_used_kib: u32,
    pub total_ram_budget_kib: u32,
    pub total_jobs_completed: u64,
    pub work_steals_completed: u64,
}

/// Zero-heap hierarchical 16-worker kernel fabric ("Nitrogen Fabric v2":
/// `1 Admin + 4 Sched + 2 Graphics + 3 Async I/O + 2 Guard + 4 Hidden Core`!).
pub struct KernelWorkerFabric {
    admin: WorkerSlot,
    sched_workers: [WorkerSlot; SCHED_WORKER_COUNT],
    gfx_workers: [WorkerSlot; GFX_WORKER_COUNT],
    io_workers: [WorkerSlot; IO_WORKER_COUNT],
    guard_workers: [WorkerSlot; GUARD_WORKER_COUNT],
    hidden_core_workers: [WorkerSlot; HIDDEN_CORE_WORKER_COUNT],
    work_steals: u64,
}

impl KernelWorkerFabric {
    pub const fn new() -> Self {
        Self {
            admin: WorkerSlot::new(
                0,
                WorkerPool::AdminSupervisor,
                "BIG-ADMIN SUPERVISOR",
                false,
                QosClass::Q0Interactive,
            ),
            sched_workers: [
                WorkerSlot::new(1, WorkerPool::SchedPool, "SCHED-0 FG-FOCUS", false, QosClass::Q0Interactive),
                WorkerSlot::new(2, WorkerPool::SchedPool, "SCHED-1 FREEZE-RES", false, QosClass::Q1UserInitiated),
                WorkerSlot::new(3, WorkerPool::SchedPool, "SCHED-2 BG-QUOTA", false, QosClass::Q3Background),
                WorkerSlot::new(4, WorkerPool::SchedPool, "SCHED-3 TOUCH-MOTION", false, QosClass::Q0Interactive),
            ],
            gfx_workers: [
                WorkerSlot::new(5, WorkerPool::GraphicsPool, "GFX-0 COMPOSITOR", false, QosClass::Q0Interactive),
                WorkerSlot::new(6, WorkerPool::GraphicsPool, "GFX-1 BLIT-PRESENT", false, QosClass::Q0Interactive),
            ],
            io_workers: [
                WorkerSlot::new(7, WorkerPool::AsyncIoPool, "IO-0 DISK-AEAD", false, QosClass::Q2Utility),
                WorkerSlot::new(8, WorkerPool::AsyncIoPool, "IO-1 NET-STACK", false, QosClass::Q2Utility),
                WorkerSlot::new(9, WorkerPool::AsyncIoPool, "IO-2 AUDIO-DSP", false, QosClass::Q1UserInitiated),
            ],
            guard_workers: [
                WorkerSlot::new(10, WorkerPool::GuardPool, "GUARD-0 FAST-PERM", false, QosClass::Q1UserInitiated),
                WorkerSlot::new(11, WorkerPool::GuardPool, "GUARD-1 AI-CONTAIN", false, QosClass::Q0Interactive),
            ],
            hidden_core_workers: [
                WorkerSlot::new(12, WorkerPool::HiddenCorePool, "CORE-0 SMP-DISPATCH", true, QosClass::Q0Interactive),
                WorkerSlot::new(13, WorkerPool::HiddenCorePool, "CORE-1 THREAD-CTX", true, QosClass::Q0Interactive),
                WorkerSlot::new(14, WorkerPool::HiddenCorePool, "CORE-2 MEM-ALLOC", true, QosClass::Q1UserInitiated),
                WorkerSlot::new(15, WorkerPool::HiddenCorePool, "CORE-3 MMU-TLB", true, QosClass::Q0Interactive),
            ],
            work_steals: 0,
        }
    }

    /// Dispatches a scheduling micro-job to `SCHED-0..3` with QoS awareness & chains a hidden core worker!
    pub fn dispatch_sched_job(&mut self, kind: SchedJobKind) -> WorkerDispatchReceipt {
        let idx = kind as usize;
        let (compute, peak_ram, qos, chained_hidden) = match kind {
            SchedJobKind::ForegroundFocus => (1, 2, QosClass::Q0Interactive, HiddenCoreJobKind::CoreAffinityBalance),
            SchedJobKind::FreezeOrResume => (2, 2, QosClass::Q1UserInitiated, HiddenCoreJobKind::ThreadContextSwitch),
            SchedJobKind::BackgroundMicroQuota => (1, 1, QosClass::Q3Background, HiddenCoreJobKind::MemoryFrameAllocReclaim),
            SchedJobKind::UiGestureIo => (1, 2, QosClass::Q0Interactive, HiddenCoreJobKind::CoreAffinityBalance),
        };
        self.sched_workers[idx].execute_micro_burst(compute, peak_ram, qos);
        let h_idx = chained_hidden as usize;
        self.hidden_core_workers[h_idx].execute_micro_burst(1, 2, qos);

        WorkerDispatchReceipt {
            worker_id: self.sched_workers[idx].id,
            worker_role: self.sched_workers[idx].role,
            qos,
            hidden_worker_chained: Some(self.hidden_core_workers[h_idx].id),
            work_stolen_from: None,
            compute_units: compute + 1,
            ram_used_kib: self.sched_workers[idx].ram_used_kib,
        }
    }

    /// Stage-30: Dispatches an FHD `1080x1920` Liquid Glass or 4-Core SMP blit job to `GFX-0..1` (`Q0Interactive`)!
    pub fn dispatch_gfx_job(&mut self, kind: GfxJobKind) -> WorkerDispatchReceipt {
        let idx = kind as usize;
        let (compute, peak_ram, chained_hidden) = match kind {
            GfxJobKind::LiquidGlassCompose => (2, 3, HiddenCoreJobKind::CoreAffinityBalance),
            GfxJobKind::SmpParallelBlitPresent => (1, 2, HiddenCoreJobKind::CoreAffinityBalance),
        };
        self.gfx_workers[idx].execute_micro_burst(compute, peak_ram, QosClass::Q0Interactive);
        let h_idx = chained_hidden as usize;
        self.hidden_core_workers[h_idx].execute_micro_burst(1, 2, QosClass::Q0Interactive);

        WorkerDispatchReceipt {
            worker_id: self.gfx_workers[idx].id,
            worker_role: self.gfx_workers[idx].role,
            qos: QosClass::Q0Interactive,
            hidden_worker_chained: Some(self.hidden_core_workers[h_idx].id),
            work_stolen_from: None,
            compute_units: compute + 1,
            ram_used_kib: self.gfx_workers[idx].ram_used_kib,
        }
    }

    /// Stage-30: Dispatches non-blocking Async I/O (Disk AEAD, VirtIO-Net, Audio DSP) to `IO-0..2`
    /// so heavy storage/network operations NEVER block `Q0Interactive` touch or FHD rendering!
    pub fn dispatch_io_job(&mut self, kind: AsyncIoJobKind) -> WorkerDispatchReceipt {
        let idx = kind as usize;
        let (compute, peak_ram, qos) = match kind {
            AsyncIoJobKind::DiskAeadCrypto => (2, 3, QosClass::Q2Utility),
            AsyncIoJobKind::NetStackPacket => (1, 2, QosClass::Q2Utility),
            AsyncIoJobKind::AudioDspMix => (1, 2, QosClass::Q1UserInitiated),
        };
        self.io_workers[idx].execute_micro_burst(compute, peak_ram, qos);

        WorkerDispatchReceipt {
            worker_id: self.io_workers[idx].id,
            worker_role: self.io_workers[idx].role,
            qos,
            hidden_worker_chained: None,
            work_stolen_from: None,
            compute_units: compute,
            ram_used_kib: self.io_workers[idx].ram_used_kib,
        }
    }

    /// Dispatches a security check to one of the 2 Guard Workers (`GUARD-0` O(1) vs `GUARD-1` AI containment).
    pub fn dispatch_guard_job(
        &mut self,
        own_data_fast_path: bool,
        suspicious: bool,
    ) -> WorkerDispatchReceipt {
        if own_data_fast_path && !suspicious {
            self.guard_workers[0].execute_micro_burst(1, 1, QosClass::Q1UserInitiated);
            return WorkerDispatchReceipt {
                worker_id: self.guard_workers[0].id,
                worker_role: self.guard_workers[0].role,
                qos: QosClass::Q1UserInitiated,
                hidden_worker_chained: None,
                work_stolen_from: None,
                compute_units: 1,
                ram_used_kib: 1,
            };
        }

        if suspicious {
            self.guard_workers[1].execute_micro_burst(3, 3, QosClass::Q0Interactive);
            self.hidden_core_workers[HiddenCoreJobKind::MemoryFrameAllocReclaim as usize]
                .execute_micro_burst(1, 2, QosClass::Q0Interactive);
            self.hidden_core_workers[HiddenCoreJobKind::MmuTlbMaintain as usize]
                .execute_micro_burst(1, 2, QosClass::Q0Interactive);
            WorkerDispatchReceipt {
                worker_id: self.guard_workers[1].id,
                worker_role: self.guard_workers[1].role,
                qos: QosClass::Q0Interactive,
                hidden_worker_chained: Some(
                    self.hidden_core_workers[HiddenCoreJobKind::MmuTlbMaintain as usize].id,
                ),
                work_stolen_from: None,
                compute_units: 5,
                ram_used_kib: self.guard_workers[1].ram_used_kib,
            }
        } else {
            self.guard_workers[0].execute_micro_burst(1, 2, QosClass::Q1UserInitiated);
            WorkerDispatchReceipt {
                worker_id: self.guard_workers[0].id,
                worker_role: self.guard_workers[0].role,
                qos: QosClass::Q1UserInitiated,
                hidden_worker_chained: None,
                work_stolen_from: None,
                compute_units: 1,
                ram_used_kib: self.guard_workers[0].ram_used_kib,
            }
        }
    }

    /// Directly dispatches an internal EL1 job to one of the 4 Hidden Core/Thread/Memory/MMU workers.
    pub fn dispatch_hidden_core_job(&mut self, kind: HiddenCoreJobKind) -> WorkerDispatchReceipt {
        let idx = kind as usize;
        self.hidden_core_workers[idx].execute_micro_burst(1, 2, QosClass::Q0Interactive);
        WorkerDispatchReceipt {
            worker_id: self.hidden_core_workers[idx].id,
            worker_role: self.hidden_core_workers[idx].role,
            qos: QosClass::Q0Interactive,
            hidden_worker_chained: Some(self.hidden_core_workers[idx].id),
            work_stolen_from: None,
            compute_units: 1,
            ram_used_kib: self.hidden_core_workers[idx].ram_used_kib,
        }
    }

    /// Stage-30 Core Work-Stealing: if the preferred hidden core worker is already loaded (`pending_load > 0`),
    /// automatically steals the task onto the least-loaded hidden core worker so zero jobs stall!
    pub fn dispatch_hidden_core_with_steal(
        &mut self,
        preferred: HiddenCoreJobKind,
        qos: QosClass,
    ) -> WorkerDispatchReceipt {
        let pref_idx = preferred as usize;
        let pref_load = self.hidden_core_workers[pref_idx].pending_load;
        let mut target_idx = pref_idx;
        let mut stolen_from = None;

        if pref_load > 0 {
            let mut best_load = pref_load;
            for i in 0..HIDDEN_CORE_WORKER_COUNT {
                if self.hidden_core_workers[i].pending_load < best_load {
                    best_load = self.hidden_core_workers[i].pending_load;
                    target_idx = i;
                }
            }
            if target_idx != pref_idx {
                stolen_from = Some(self.hidden_core_workers[pref_idx].id);
                self.work_steals = self.work_steals.saturating_add(1);
            }
        }

        self.hidden_core_workers[target_idx].execute_micro_burst(1, 2, qos);
        WorkerDispatchReceipt {
            worker_id: self.hidden_core_workers[target_idx].id,
            worker_role: self.hidden_core_workers[target_idx].role,
            qos,
            hidden_worker_chained: Some(self.hidden_core_workers[target_idx].id),
            work_stolen_from: stolen_from,
            compute_units: 1,
            ram_used_kib: self.hidden_core_workers[target_idx].ram_used_kib,
        }
    }

    pub const fn work_steal_count(&self) -> u64 {
        self.work_steals
    }

    /// Runs 1 supervision sweep by the **1 Big Admin Supervisor**: audits RAM caps & parks all 16 workers to 0% CPU!
    pub fn admin_supervise_cycle(&mut self) -> AdminSupervisionReport {
        self.admin.execute_micro_burst(1, 2, QosClass::Q0Interactive);
        let mut parked = 0usize;

        for w in &mut self.sched_workers {
            w.park_idle();
            parked += 1;
        }
        for w in &mut self.gfx_workers {
            w.park_idle();
            parked += 1;
        }
        for w in &mut self.io_workers {
            w.park_idle();
            parked += 1;
        }
        for w in &mut self.guard_workers {
            w.park_idle();
            parked += 1;
        }
        for w in &mut self.hidden_core_workers {
            w.park_idle();
            parked += 1;
        }
        // Admin itself also parks cleanly once sweep finishes -> 0% idle CPU!
        self.admin.park_idle();
        parked += 1;

        AdminSupervisionReport {
            admin_cycles: self.admin.jobs_completed,
            visible_workers: TOTAL_VISIBLE_WORKERS,
            hidden_core_workers: HIDDEN_CORE_WORKER_COUNT,
            workers_parked_zero_cpu: parked,
            total_ram_used_kib: self.total_ram_used_kib(),
            total_ram_budget_kib: self.total_ram_budget_kib(),
            total_jobs_completed: self.total_jobs_completed(),
            work_steals_completed: self.work_steals,
        }
    }

    pub const fn visible_worker_count(&self) -> usize {
        TOTAL_VISIBLE_WORKERS
    }

    pub const fn hidden_worker_count(&self) -> usize {
        HIDDEN_CORE_WORKER_COUNT
    }

    pub const fn total_worker_count(&self) -> usize {
        TOTAL_KERNEL_WORKERS
    }

    pub const fn total_ram_budget_kib(&self) -> u32 {
        (TOTAL_KERNEL_WORKERS as u32) * (MAX_RAM_PER_WORKER_KIB as u32)
    }

    pub fn total_ram_used_kib(&self) -> u32 {
        let mut sum = u32::from(self.admin.ram_used_kib);
        for w in &self.sched_workers {
            sum += u32::from(w.ram_used_kib);
        }
        for w in &self.gfx_workers {
            sum += u32::from(w.ram_used_kib);
        }
        for w in &self.io_workers {
            sum += u32::from(w.ram_used_kib);
        }
        for w in &self.guard_workers {
            sum += u32::from(w.ram_used_kib);
        }
        for w in &self.hidden_core_workers {
            sum += u32::from(w.ram_used_kib);
        }
        sum
    }

    pub fn total_jobs_completed(&self) -> u64 {
        let mut sum = self.admin.jobs_completed;
        for w in &self.sched_workers {
            sum = sum.saturating_add(w.jobs_completed);
        }
        for w in &self.gfx_workers {
            sum = sum.saturating_add(w.jobs_completed);
        }
        for w in &self.io_workers {
            sum = sum.saturating_add(w.jobs_completed);
        }
        for w in &self.guard_workers {
            sum = sum.saturating_add(w.jobs_completed);
        }
        for w in &self.hidden_core_workers {
            sum = sum.saturating_add(w.jobs_completed);
        }
        sum
    }

    /// Returns ONLY the 12 user-visible workers (1 Admin + 4 Sched + 2 GFX + 3 Async I/O + 2 Guard);
    /// hides the 4 EL1 Hidden Core workers!
    pub const fn userspace_visible_slots(&self) -> [WorkerSlot; TOTAL_VISIBLE_WORKERS] {
        [
            self.admin,
            self.sched_workers[0],
            self.sched_workers[1],
            self.sched_workers[2],
            self.sched_workers[3],
            self.gfx_workers[0],
            self.gfx_workers[1],
            self.io_workers[0],
            self.io_workers[1],
            self.io_workers[2],
            self.guard_workers[0],
            self.guard_workers[1],
        ]
    }

    /// Returns all 16 workers (including the 4 Hidden Core workers) for EL1 kernel diagnostics only!
    pub const fn all_slots(&self) -> [WorkerSlot; TOTAL_KERNEL_WORKERS] {
        [
            self.admin,
            self.sched_workers[0],
            self.sched_workers[1],
            self.sched_workers[2],
            self.sched_workers[3],
            self.gfx_workers[0],
            self.gfx_workers[1],
            self.io_workers[0],
            self.io_workers[1],
            self.io_workers[2],
            self.guard_workers[0],
            self.guard_workers[1],
            self.hidden_core_workers[0],
            self.hidden_core_workers[1],
            self.hidden_core_workers[2],
            self.hidden_core_workers[3],
        ]
    }
}
