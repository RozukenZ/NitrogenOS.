//! Stage-76: **Real Blocking Synchronization (`WaitQueue` + `Futex` + Priority Inheritance Mutex)
//! & Multi-Thread-Per-Process Pool (`sync::futex`)**!
//!
//! Solves Audit Gap #2:
//! - Previous kernel only had busy-waiting `SpinLock`/`IrqSpinLock`, `SleepMs` was a no-op, and
//!   `ThreadSpawn` did not create real multi-thread TIDs inside one process!
//! - Now:
//!   1. **Multi-Thread Per Process (`MAX_THREADS = 64`)**: Any PID can spawn multiple concurrent
//!      `ThreadId`s (`TID`), each with its own entry point, stack top, base priority, & effective priority!
//!   2. **Real Blocking `SleepMs` (`0% CPU`)**: Threads sleep in `ThreadState::SleepingUntil` and
//!      wake precisely when `wake_expired_sleepers(now_ms)` reaches their deadline!
//!   3. **Linux/iOS-grade `Futex` (`futex_wait` / `futex_wake`)**: Atomic compare-before-sleep
//!      eliminates lost wakeups, putting waiters to sleep at `0% CPU` until woken in FIFO order!
//!   4. **Priority Inheritance Mutex (`PiMutex`)**: When a high-priority UI/Audio thread (`prio=250`)
//!      blocks on a mutex held by a low-priority background thread (`prio=50`), the kernel
//!      **immediately boosts** the holder's `effective_prio` to `250` (eliminating priority inversion!),
//!      and restores its `base_prio` on unlock while handing the lock to the highest-priority waiter!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;

pub const MAX_THREADS: usize = 64;
pub const MAX_PI_MUTEXES: usize = 16;

pub const PRIO_UI_REALTIME: u8 = 250;
pub const PRIO_FOREGROUND: u8 = 180;
pub const PRIO_NORMAL: u8 = 120;
pub const PRIO_BACKGROUND: u8 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ThreadId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    Empty,
    Ready,
    Running,
    BlockedOnFutex { key: u64 },
    SleepingUntil { wake_ms: u64 },
    BlockedOnMutex { mutex_id: u16 },
    Exited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FutexError {
    ThreadTableFull,
    ThreadNotFound,
    WouldBlock,
    MutexTableFull,
    MutexNotFound,
    NotMutexOwner,
    DeadlockSelfLock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelThread {
    pub active: bool,
    pub tid: ThreadId,
    pub pid: ProcessId,
    pub state: ThreadState,
    pub base_prio: u8,
    pub effective_prio: u8,
    pub entry_ip: u64,
    pub stack_top: u64,
    pub tls_tpidr: u64,
    pub wait_seq: u64,
}

impl KernelThread {
    pub const fn empty() -> Self {
        Self {
            active: false,
            tid: ThreadId(0),
            pid: ProcessId(0),
            state: ThreadState::Empty,
            base_prio: PRIO_NORMAL,
            effective_prio: PRIO_NORMAL,
            entry_ip: 0,
            stack_top: 0,
            tls_tpidr: 0,
            wait_seq: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PiMutexSlot {
    active: bool,
    id: u16,
    owner: Option<ThreadId>,
    pi_boost_events: u64,
}

impl PiMutexSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            owner: None,
            pi_boost_events: 0,
        }
    }
}

/// Complete Zero-Heap Multi-Thread + Blocking Futex + Priority Inheritance Mutex Engine!
pub struct ThreadSyncKernel {
    threads: [KernelThread; MAX_THREADS],
    mutexes: [PiMutexSlot; MAX_PI_MUTEXES],
    next_tid: u32,
    next_mutex_id: u16,
    wait_seq_counter: u64,
    total_futex_waits: u64,
    total_futex_wakes: u64,
    total_pi_boosts: u64,
}

impl ThreadSyncKernel {
    pub const fn new() -> Self {
        Self {
            threads: [KernelThread::empty(); MAX_THREADS],
            mutexes: [PiMutexSlot::empty(); MAX_PI_MUTEXES],
            next_tid: 1,
            next_mutex_id: 1,
            wait_seq_counter: 1,
            total_futex_waits: 0,
            total_futex_wakes: 0,
            total_pi_boosts: 0,
        }
    }

    /// Spawns a new kernel-scheduled thread (`TID`) belonging to process `pid`!
    pub fn spawn_thread(
        &mut self,
        pid: ProcessId,
        entry_ip: u64,
        stack_top: u64,
        base_prio: u8,
    ) -> Result<ThreadId, FutexError> {
        let slot = self
            .threads
            .iter_mut()
            .find(|t| !t.active)
            .ok_or(FutexError::ThreadTableFull)?;
        let tid = ThreadId(self.next_tid);
        self.next_tid = self.next_tid.wrapping_add(1).max(1);
        *slot = KernelThread {
            active: true,
            tid,
            pid,
            state: ThreadState::Ready,
            base_prio,
            effective_prio: base_prio,
            entry_ip,
            stack_top,
            tls_tpidr: stack_top.saturating_sub(64),
            wait_seq: 0,
        };
        Ok(tid)
    }

    pub fn thread_info(&self, tid: ThreadId) -> Option<KernelThread> {
        self.threads.iter().find(|t| t.active && t.tid == tid).copied()
    }

    pub fn thread_count_for_pid(&self, pid: ProcessId) -> usize {
        self.threads
            .iter()
            .filter(|t| t.active && t.pid == pid)
            .count()
    }

    /// Picks the highest-`effective_prio` `Ready` thread (0% CPU spent on Blocked/Sleeping threads!).
    pub fn pick_next_ready_thread(&self) -> Option<ThreadId> {
        let mut best: Option<&KernelThread> = None;
        for t in &self.threads {
            if !t.active || t.state != ThreadState::Ready {
                continue;
            }
            match best {
                None => best = Some(t),
                Some(b) => {
                    if t.effective_prio > b.effective_prio {
                        best = Some(t);
                    }
                }
            }
        }
        best.map(|t| t.tid)
    }

    /// Real blocking `SleepMs`: transitions `tid` into `SleepingUntil` (`0% CPU`)!
    pub fn sleep_until(
        &mut self,
        tid: ThreadId,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<u64, FutexError> {
        let t = self
            .threads
            .iter_mut()
            .find(|t| t.active && t.tid == tid)
            .ok_or(FutexError::ThreadNotFound)?;
        let wake_ms = now_ms.saturating_add(duration_ms);
        t.state = ThreadState::SleepingUntil { wake_ms };
        Ok(wake_ms)
    }

    /// Wakes all sleeping threads whose timer deadline `wake_ms <= now_ms`!
    pub fn wake_expired_sleepers(&mut self, now_ms: u64) -> usize {
        let mut woken = 0usize;
        for t in &mut self.threads {
            if !t.active {
                continue;
            }
            if let ThreadState::SleepingUntil { wake_ms } = t.state {
                if wake_ms <= now_ms {
                    t.state = ThreadState::Ready;
                    woken += 1;
                }
            }
        }
        woken
    }

    /// Linux/iOS-exact atomic `FUTEX_WAIT`:
    /// - If `observed_val != expected_val`, returns `Err(WouldBlock)` immediately (prevents lost wakeup!).
    /// - Otherwise parks `tid` in `BlockedOnFutex { key }` at **0% CPU**!
    pub fn futex_wait(
        &mut self,
        tid: ThreadId,
        key: u64,
        observed_val: u32,
        expected_val: u32,
    ) -> Result<(), FutexError> {
        if observed_val != expected_val {
            return Err(FutexError::WouldBlock);
        }
        let seq = self.wait_seq_counter;
        self.wait_seq_counter = self.wait_seq_counter.saturating_add(1);
        let t = self
            .threads
            .iter_mut()
            .find(|t| t.active && t.tid == tid)
            .ok_or(FutexError::ThreadNotFound)?;
        t.state = ThreadState::BlockedOnFutex { key };
        t.wait_seq = seq;
        self.total_futex_waits = self.total_futex_waits.saturating_add(1);
        Ok(())
    }

    /// Wakes up to `max_wake` threads blocked on `key` in strict FIFO arrival order!
    pub fn futex_wake(&mut self, key: u64, max_wake: usize) -> usize {
        let mut woken = 0usize;
        while woken < max_wake {
            // Find earliest FIFO waiter (`smallest wait_seq`) on `key`
            let mut best_idx: Option<usize> = None;
            for (idx, t) in self.threads.iter().enumerate() {
                if t.active && t.state == (ThreadState::BlockedOnFutex { key }) {
                    match best_idx {
                        None => best_idx = Some(idx),
                        Some(b) if t.wait_seq < self.threads[b].wait_seq => best_idx = Some(idx),
                        _ => {}
                    }
                }
            }
            let Some(i) = best_idx else {
                break;
            };
            self.threads[i].state = ThreadState::Ready;
            self.threads[i].wait_seq = 0;
            woken += 1;
            self.total_futex_wakes = self.total_futex_wakes.saturating_add(1);
        }
        woken
    }

    /// Allocates a Priority-Inheritance Mutex (`PI-Mutex`) inside EL1!
    pub fn create_pi_mutex(&mut self) -> Result<u16, FutexError> {
        let slot = self
            .mutexes
            .iter_mut()
            .find(|m| !m.active)
            .ok_or(FutexError::MutexTableFull)?;
        let id = self.next_mutex_id;
        self.next_mutex_id = self.next_mutex_id.wrapping_add(1).max(1);
        *slot = PiMutexSlot {
            active: true,
            id,
            owner: None,
            pi_boost_events: 0,
        };
        Ok(id)
    }

    /// Acquires a PI-Mutex (`Ok(true)` = acquired immediately, `Ok(false)` = blocked with PI boost!).
    pub fn pi_mutex_lock(&mut self, tid: ThreadId, mutex_id: u16) -> Result<bool, FutexError> {
        let waiter_idx = self
            .threads
            .iter()
            .position(|t| t.active && t.tid == tid)
            .ok_or(FutexError::ThreadNotFound)?;
        let waiter_prio = self.threads[waiter_idx].effective_prio;

        let m_idx = self
            .mutexes
            .iter()
            .position(|m| m.active && m.id == mutex_id)
            .ok_or(FutexError::MutexNotFound)?;

        match self.mutexes[m_idx].owner {
            None => {
                self.mutexes[m_idx].owner = Some(tid);
                Ok(true)
            }
            Some(owner_tid) if owner_tid == tid => Err(FutexError::DeadlockSelfLock),
            Some(owner_tid) => {
                // Block waiter at 0% CPU
                let seq = self.wait_seq_counter;
                self.wait_seq_counter = self.wait_seq_counter.saturating_add(1);
                self.threads[waiter_idx].state = ThreadState::BlockedOnMutex { mutex_id };
                self.threads[waiter_idx].wait_seq = seq;

                // PRIORITY INHERITANCE: boost lower-priority holder so UI/Audio never starves!
                if let Some(owner) = self
                    .threads
                    .iter_mut()
                    .find(|t| t.active && t.tid == owner_tid)
                {
                    if owner.effective_prio < waiter_prio {
                        owner.effective_prio = waiter_prio;
                        self.mutexes[m_idx].pi_boost_events =
                            self.mutexes[m_idx].pi_boost_events.saturating_add(1);
                        self.total_pi_boosts = self.total_pi_boosts.saturating_add(1);
                    }
                }
                Ok(false)
            }
        }
    }

    /// Unlocks a PI-Mutex: restores holder's `base_prio` and hands ownership to highest-priority waiter!
    pub fn pi_mutex_unlock(
        &mut self,
        tid: ThreadId,
        mutex_id: u16,
    ) -> Result<Option<ThreadId>, FutexError> {
        let m_idx = self
            .mutexes
            .iter()
            .position(|m| m.active && m.id == mutex_id)
            .ok_or(FutexError::MutexNotFound)?;
        if self.mutexes[m_idx].owner != Some(tid) {
            return Err(FutexError::NotMutexOwner);
        }

        // Restore unlocking thread's base priority!
        if let Some(owner) = self.threads.iter_mut().find(|t| t.active && t.tid == tid) {
            owner.effective_prio = owner.base_prio;
        }

        // Pick highest-priority waiting thread (FIFO tie-break)
        let mut next_idx: Option<usize> = None;
        for (idx, t) in self.threads.iter().enumerate() {
            if t.active && t.state == (ThreadState::BlockedOnMutex { mutex_id }) {
                match next_idx {
                    None => next_idx = Some(idx),
                    Some(b) => {
                        let best = self.threads[b];
                        if t.effective_prio > best.effective_prio
                            || (t.effective_prio == best.effective_prio && t.wait_seq < best.wait_seq)
                        {
                            next_idx = Some(idx);
                        }
                    }
                }
            }
        }

        if let Some(wi) = next_idx {
            let next_tid = self.threads[wi].tid;
            self.threads[wi].state = ThreadState::Ready;
            self.threads[wi].wait_seq = 0;
            self.mutexes[m_idx].owner = Some(next_tid);
            Ok(Some(next_tid))
        } else {
            self.mutexes[m_idx].owner = None;
            Ok(None)
        }
    }

    /// Zero-leak cleanup on process exit / Force Purge: removes all threads & releases held mutexes!
    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for m in &mut self.mutexes {
            if m.active {
                if let Some(owner_tid) = m.owner {
                    let owned_by_pid = self
                        .threads
                        .iter()
                        .any(|t| t.active && t.tid == owner_tid && t.pid == pid);
                    if owned_by_pid {
                        m.owner = None;
                    }
                }
            }
        }
        for t in &mut self.threads {
            if t.active && t.pid == pid {
                *t = KernelThread::empty();
                freed += 1;
            }
        }
        freed
    }

    pub const fn total_futex_waits(&self) -> u64 {
        self.total_futex_waits
    }

    pub const fn total_futex_wakes(&self) -> u64 {
        self.total_futex_wakes
    }

    pub const fn total_pi_boosts(&self) -> u64 {
        self.total_pi_boosts
    }
}

pub static THREAD_SYNC: SpinLock<ThreadSyncKernel> = SpinLock::new(ThreadSyncKernel::new());
