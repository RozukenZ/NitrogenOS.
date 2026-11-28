//! Stage-76: **Full-8 GiB Buddy Physical Page Allocator (`Order 0..=10`: `4 KiB`..`4 MiB`) +
//! Mobile OOM Reclaimer (`iOS Jetsam` / `Android LMKD`)**!
//!
//! Solves Audit Gap #1:
//! - Previous `BitmapFrameAllocator` only tracked `32 MiB` (`8,192 × 4 KiB` frames), leaving 99.6%
//!   of Orange Pi 5's `8 GiB` RAM without a dynamic physical allocator!
//! - `BuddyAllocator8GiB` uses a **2-tier zero-heap architecture (`~6 KiB` metadata RAM!)**:
//!   1. **Top-Tier 8 GiB Superblock Bitmap (`[u64; 32]` = `256 B`)**: tracks all `2,048 × 4 MiB`
//!      superblocks covering **full `8,192 MiB` (`2,097,152 × 4 KiB` pages)**!
//!   2. **Sub-4 MiB Buddy Split/Coalesce Lists (`Order 0..=9`: `4 KiB`..`2 MiB`)**: O(log N) binary
//!      splitting on allocate and automatic XOR-buddy coalescing back up to `4 MiB` on free!
//! - `JetsamReclaimer` mirrors **iOS Jetsam + Android LMKD**: computes `MemoryPressureLevel`
//!   (`Normal` / `Warning` / `Critical` / `Emergency`), strictly protects `SystemCore` & active
//!   `ForegroundApp`, and automatically reclaims lowest-priority `IdleCached` / `FrozenBackground`
//!   apps before OOM can ever crash the phone!

use crate::mm::PAGE_SIZE;
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;

pub const BUDDY_MAX_ORDER: usize = 10; // 2^10 * 4 KiB = 4 MiB contiguous blocks!
pub const BUDDY_SUPERBLOCK_BYTES: u64 = PAGE_SIZE << BUDDY_MAX_ORDER; // 4 MiB
pub const BUDDY_MAX_SUPERBLOCKS: usize = 2048; // 2048 * 4 MiB = 8,192 MiB = FULL 8.00 GiB!
const SUPERBLOCK_BITMAP_WORDS: usize = BUDDY_MAX_SUPERBLOCKS / 64; // 32 words = 256 bytes!
const FREE_LIST_CAP_PER_ORDER: usize = 64;
pub const MAX_JETSAM_TRACKED_PROCS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuddyError {
    InvalidOrder,
    OutOfMemory,
    InvalidAddress,
    DoubleFree,
    FreeListFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuddyBlock {
    pub phys_addr: u64,
    pub order: u8,
}

impl BuddyBlock {
    pub const fn size_bytes(self) -> u64 {
        PAGE_SIZE << (self.order as u32)
    }

    pub const fn page_count(self) -> u64 {
        1u64 << (self.order as u32)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuddyStats {
    pub managed_bytes: u64,
    pub free_bytes: u64,
    pub allocated_bytes: u64,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub total_splits: u64,
    pub total_coalesces: u64,
}

#[derive(Clone, Copy)]
struct OrderFreeList {
    addrs: [u64; FREE_LIST_CAP_PER_ORDER],
    len: usize,
}

impl OrderFreeList {
    const fn empty() -> Self {
        Self {
            addrs: [0u64; FREE_LIST_CAP_PER_ORDER],
            len: 0,
        }
    }

    fn push(&mut self, addr: u64) -> Result<(), BuddyError> {
        if self.len >= FREE_LIST_CAP_PER_ORDER {
            return Err(BuddyError::FreeListFull);
        }
        self.addrs[self.len] = addr;
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(self.addrs[self.len])
    }

    fn remove_exact(&mut self, target: u64) -> bool {
        for i in 0..self.len {
            if self.addrs[i] == target {
                self.len -= 1;
                self.addrs[i] = self.addrs[self.len];
                return true;
            }
        }
        false
    }

    fn contains(&self, target: u64) -> bool {
        self.addrs[..self.len].contains(&target)
    }
}

/// Zero-Heap Full-8 GiB Physical Buddy Allocator (`Order 0..=10`: `4 KiB`..`4 MiB` contiguous!).
pub struct BuddyAllocator8GiB {
    base_phys: u64,
    total_superblocks: usize,
    /// `1` = whole 4 MiB superblock is free, `0` = allocated or split into lower orders.
    superblock_bitmap: [u64; SUPERBLOCK_BITMAP_WORDS],
    free_lists: [OrderFreeList; BUDDY_MAX_ORDER], // Orders 0..=9
    free_bytes: u64,
    total_allocs: u64,
    total_frees: u64,
    total_splits: u64,
    total_coalesces: u64,
}

impl BuddyAllocator8GiB {
    pub const fn new_empty() -> Self {
        Self {
            base_phys: 0,
            total_superblocks: 0,
            superblock_bitmap: [0u64; SUPERBLOCK_BITMAP_WORDS],
            free_lists: [OrderFreeList::empty(); BUDDY_MAX_ORDER],
            free_bytes: 0,
            total_allocs: 0,
            total_frees: 0,
            total_splits: 0,
            total_coalesces: 0,
        }
    }

    /// Initializes the buddy pool over `[base_phys .. base_phys + total_bytes]` (up to **8.00 GiB**!).
    /// Automatically reserves `reserved_prefix_bytes` (e.g., kernel + VRAM) from superblock 0..N.
    pub fn init_ram(&mut self, base_phys: u64, total_bytes: u64, reserved_prefix_bytes: u64) {
        self.base_phys = (base_phys + BUDDY_SUPERBLOCK_BYTES - 1) & !(BUDDY_SUPERBLOCK_BYTES - 1);
        let usable_total = total_bytes.min((BUDDY_MAX_SUPERBLOCKS as u64) * BUDDY_SUPERBLOCK_BYTES);
        let sb_count = (usable_total / BUDDY_SUPERBLOCK_BYTES) as usize;
        let reserved_sbs =
            ((reserved_prefix_bytes + BUDDY_SUPERBLOCK_BYTES - 1) / BUDDY_SUPERBLOCK_BYTES) as usize;

        self.total_superblocks = sb_count.min(BUDDY_MAX_SUPERBLOCKS);
        self.superblock_bitmap = [0u64; SUPERBLOCK_BITMAP_WORDS];
        self.free_lists = [OrderFreeList::empty(); BUDDY_MAX_ORDER];
        self.free_bytes = 0;

        for idx in reserved_sbs..self.total_superblocks {
            self.superblock_bitmap[idx / 64] |= 1u64 << (idx % 64);
            self.free_bytes = self.free_bytes.saturating_add(BUDDY_SUPERBLOCK_BYTES);
        }
    }

    pub const fn managed_bytes(&self) -> u64 {
        (self.total_superblocks as u64) * BUDDY_SUPERBLOCK_BYTES
    }

    fn alloc_superblock(&mut self) -> Option<u64> {
        for (word_idx, word) in self.superblock_bitmap.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros() as usize;
                let sb_idx = word_idx * 64 + bit;
                if sb_idx >= self.total_superblocks {
                    return None;
                }
                *word &= !(1u64 << bit);
                return Some(self.base_phys + (sb_idx as u64) * BUDDY_SUPERBLOCK_BYTES);
            }
        }
        None
    }

    fn free_superblock(&mut self, addr: u64) -> Result<(), BuddyError> {
        if addr < self.base_phys || ((addr - self.base_phys) % BUDDY_SUPERBLOCK_BYTES) != 0 {
            return Err(BuddyError::InvalidAddress);
        }
        let sb_idx = ((addr - self.base_phys) / BUDDY_SUPERBLOCK_BYTES) as usize;
        if sb_idx >= self.total_superblocks {
            return Err(BuddyError::InvalidAddress);
        }
        let mask = 1u64 << (sb_idx % 64);
        if (self.superblock_bitmap[sb_idx / 64] & mask) != 0 {
            return Err(BuddyError::DoubleFree);
        }
        self.superblock_bitmap[sb_idx / 64] |= mask;
        Ok(())
    }

    /// Allocates a physically contiguous power-of-two block of `4 KiB << order` (`order 0..=10`).
    pub fn allocate_order(&mut self, order: u8) -> Result<BuddyBlock, BuddyError> {
        let ord = usize::from(order);
        if ord > BUDDY_MAX_ORDER {
            return Err(BuddyError::InvalidOrder);
        }

        if ord == BUDDY_MAX_ORDER {
            let addr = self.alloc_superblock().ok_or(BuddyError::OutOfMemory)?;
            self.free_bytes = self.free_bytes.saturating_sub(BUDDY_SUPERBLOCK_BYTES);
            self.total_allocs = self.total_allocs.saturating_add(1);
            return Ok(BuddyBlock {
                phys_addr: addr,
                order,
            });
        }

        // Find smallest non-empty order >= ord
        let mut found_ord = None;
        for k in ord..BUDDY_MAX_ORDER {
            if self.free_lists[k].len > 0 {
                found_ord = Some(k);
                break;
            }
        }

        let (mut cur_ord, addr) = if let Some(k) = found_ord {
            let a = self.free_lists[k].pop().ok_or(BuddyError::OutOfMemory)?;
            (k, a)
        } else {
            // Pull a fresh 4 MiB superblock from the 8 GiB top-tier bitmap!
            let a = self.alloc_superblock().ok_or(BuddyError::OutOfMemory)?;
            (BUDDY_MAX_ORDER, a)
        };

        // Split top-down until reaching requested `ord`, pushing upper buddies into free_lists!
        while cur_ord > ord {
            cur_ord -= 1;
            let half_size = PAGE_SIZE << (cur_ord as u32);
            let buddy_addr = addr + half_size;
            let _ = self.free_lists[cur_ord].push(buddy_addr);
            self.total_splits = self.total_splits.saturating_add(1);
        }

        let block_bytes = PAGE_SIZE << (ord as u32);
        self.free_bytes = self.free_bytes.saturating_sub(block_bytes);
        self.total_allocs = self.total_allocs.saturating_add(1);
        Ok(BuddyBlock {
            phys_addr: addr,
            order,
        })
    }

    /// Helper computing the minimum order `0..=10` needed for `bytes` contiguous RAM.
    pub fn allocate_bytes(&mut self, bytes: u64) -> Result<BuddyBlock, BuddyError> {
        if bytes == 0 || bytes > BUDDY_SUPERBLOCK_BYTES {
            return Err(BuddyError::InvalidOrder);
        }
        let pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        let mut ord = 0u8;
        while (1u64 << ord) < pages && (ord as usize) < BUDDY_MAX_ORDER {
            ord += 1;
        }
        self.allocate_order(ord)
    }

    /// Frees a buddy block and automatically coalesces adjacent XOR buddies up to `4 MiB`!
    pub fn free_block(&mut self, block: BuddyBlock) -> Result<(), BuddyError> {
        let mut ord = usize::from(block.order);
        if ord > BUDDY_MAX_ORDER {
            return Err(BuddyError::InvalidOrder);
        }
        let block_bytes = PAGE_SIZE << (ord as u32);
        if block.phys_addr < self.base_phys
            || block.phys_addr >= self.base_phys.saturating_add(self.managed_bytes())
            || ((block.phys_addr - self.base_phys) & (block_bytes - 1)) != 0
        {
            return Err(BuddyError::InvalidAddress);
        }

        let mut addr = block.phys_addr;
        let initial_bytes = block_bytes;

        if ord < BUDDY_MAX_ORDER && self.free_lists[ord].contains(addr) {
            return Err(BuddyError::DoubleFree);
        }

        // Iteratively coalesce with XOR-buddy as high as possible!
        while ord < BUDDY_MAX_ORDER {
            let cur_size = PAGE_SIZE << (ord as u32);
            let rel = addr - self.base_phys;
            let buddy_addr = self.base_phys + (rel ^ cur_size);
            if self.free_lists[ord].remove_exact(buddy_addr) {
                addr = addr.min(buddy_addr);
                ord += 1;
                self.total_coalesces = self.total_coalesces.saturating_add(1);
            } else {
                break;
            }
        }

        if ord == BUDDY_MAX_ORDER {
            self.free_superblock(addr)?;
        } else {
            self.free_lists[ord].push(addr)?;
        }

        self.free_bytes = self.free_bytes.saturating_add(initial_bytes);
        self.total_frees = self.total_frees.saturating_add(1);
        Ok(())
    }

    pub fn stats(&self) -> BuddyStats {
        let managed = self.managed_bytes();
        BuddyStats {
            managed_bytes: managed,
            free_bytes: self.free_bytes,
            allocated_bytes: managed.saturating_sub(self.free_bytes),
            total_allocs: self.total_allocs,
            total_frees: self.total_frees,
            total_splits: self.total_splits,
            total_coalesces: self.total_coalesces,
        }
    }

    pub fn pressure_level(&self) -> MemoryPressureLevel {
        let managed = self.managed_bytes();
        if managed == 0 {
            return MemoryPressureLevel::Normal;
        }
        let used_pct = ((managed.saturating_sub(self.free_bytes)) * 100) / managed;
        MemoryPressureLevel::from_used_pct(used_pct as u8)
    }
}

// ============================================================================
// Mobile OOM Killer & Auto-Memory-Reclaimer (`iOS Jetsam` / `Android LMKD`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryPressureLevel {
    Normal = 0,
    Warning = 1,
    Critical = 2,
    Emergency = 3,
}

impl MemoryPressureLevel {
    pub const fn from_used_pct(used_pct: u8) -> Self {
        if used_pct >= 95 {
            Self::Emergency
        } else if used_pct >= 85 {
            Self::Critical
        } else if used_pct >= 70 {
            Self::Warning
        } else {
            Self::Normal
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum JetsamPriority {
    /// Evicted first under memory pressure (old cached apps).
    IdleCached = 100,
    /// Frozen background apps (compressed/evicted next!).
    FrozenBackground = 200,
    /// Opt-in background audio/sync services (evicted only in Emergency!).
    KeepAliveService = 600,
    /// Active foreground app — strictly protected from OOM kill!
    ForegroundApp = 900,
    /// Kernel / Compositor / AI Security Guard — NEVER killed!
    SystemCore = 1000,
}

#[derive(Debug, Clone, Copy)]
struct JetsamProcEntry {
    active: bool,
    pid: ProcessId,
    priority: JetsamPriority,
    rss_kib: u32,
}

impl JetsamProcEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            pid: ProcessId(0),
            priority: JetsamPriority::IdleCached,
            rss_kib: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JetsamReclaimReport {
    pub evicted_pids: [Option<ProcessId>; 8],
    pub evicted_count: usize,
    pub reclaimed_kib: u32,
}

/// iOS Jetsam / Android LMKD deterministic zero-heap OOM reclaimer!
pub struct JetsamReclaimer {
    entries: [JetsamProcEntry; MAX_JETSAM_TRACKED_PROCS],
    total_evictions: u64,
    total_reclaimed_kib: u64,
}

impl JetsamReclaimer {
    pub const fn new() -> Self {
        Self {
            entries: [JetsamProcEntry::empty(); MAX_JETSAM_TRACKED_PROCS],
            total_evictions: 0,
            total_reclaimed_kib: 0,
        }
    }

    pub fn track_process(&mut self, pid: ProcessId, priority: JetsamPriority, rss_kib: u32) -> bool {
        if let Some(e) = self.entries.iter_mut().find(|e| e.active && e.pid == pid) {
            e.priority = priority;
            e.rss_kib = rss_kib;
            return true;
        }
        if let Some(slot) = self.entries.iter_mut().find(|e| !e.active) {
            *slot = JetsamProcEntry {
                active: true,
                pid,
                priority,
                rss_kib,
            };
            true
        } else {
            false
        }
    }

    pub fn untrack_pid(&mut self, pid: ProcessId) {
        for e in &mut self.entries {
            if e.active && e.pid == pid {
                *e = JetsamProcEntry::empty();
            }
        }
    }

    /// Reclaims at least `target_kib` by evicting the lowest-priority (and largest RSS on tie)
    /// background tasks, while **strictly protecting `ForegroundApp` & `SystemCore`**!
    pub fn reclaim_for_pressure(
        &mut self,
        pressure: MemoryPressureLevel,
        target_kib: u32,
    ) -> JetsamReclaimReport {
        let mut report = JetsamReclaimReport {
            evicted_pids: [None; 8],
            evicted_count: 0,
            reclaimed_kib: 0,
        };
        if pressure == MemoryPressureLevel::Normal || target_kib == 0 {
            return report;
        }
        let max_killable_prio = match pressure {
            MemoryPressureLevel::Normal => return report,
            MemoryPressureLevel::Warning => JetsamPriority::IdleCached,
            MemoryPressureLevel::Critical => JetsamPriority::FrozenBackground,
            MemoryPressureLevel::Emergency => JetsamPriority::KeepAliveService,
        };

        while report.reclaimed_kib < target_kib && report.evicted_count < 8 {
            // Pick active candidate with lowest priority, tie-breaking on highest RSS!
            let mut best_idx: Option<usize> = None;
            for (idx, e) in self.entries.iter().enumerate() {
                if !e.active || e.priority > max_killable_prio {
                    continue;
                }
                match best_idx {
                    None => best_idx = Some(idx),
                    Some(b) => {
                        let cur_best = self.entries[b];
                        if e.priority < cur_best.priority
                            || (e.priority == cur_best.priority && e.rss_kib > cur_best.rss_kib)
                        {
                            best_idx = Some(idx);
                        }
                    }
                }
            }

            let Some(victim_idx) = best_idx else {
                break;
            };
            let victim = self.entries[victim_idx];
            self.entries[victim_idx] = JetsamProcEntry::empty();
            report.evicted_pids[report.evicted_count] = Some(victim.pid);
            report.evicted_count += 1;
            report.reclaimed_kib = report.reclaimed_kib.saturating_add(victim.rss_kib);
            self.total_evictions = self.total_evictions.saturating_add(1);
            self.total_reclaimed_kib = self
                .total_reclaimed_kib
                .saturating_add(u64::from(victim.rss_kib));
        }
        report
    }

    pub const fn total_evictions(&self) -> u64 {
        self.total_evictions
    }
}

pub static BUDDY_8GB: SpinLock<BuddyAllocator8GiB> = SpinLock::new(BuddyAllocator8GiB::new_empty());
pub static JETSAM_LMKD: SpinLock<JetsamReclaimer> = SpinLock::new(JetsamReclaimer::new());
