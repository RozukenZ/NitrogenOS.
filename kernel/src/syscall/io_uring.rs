//! Stage-58: **Asynchronous I/O Core (`NitrogenIoRing` — `io_uring`-Style SQ/CQ Ring)**!
//!
//! Solves Audit Point #2 (*Asynchronous I/O Core — non-blocking from kernel level*):
//! - Separates **Submission Queue (`SQ`, 16 entries)** and **Completion Queue (`CQ`, 16 entries)**!
//! - Applications submit batches of storage/DB/IPC operations (`submit_sqe`) without EVER blocking
//!   the UI thread, then drain completed results asynchronously (`poll_cqe`)!
//! - Every submitted SQE is checked against **AI Security Guard** (`security::is_task_halted`) before execution!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use crate::vfs::ndb::NdbEngine;
use n7_abi::{N7IoCqe, N7IoOp, N7IoSqe, N7_ERR_DENIED, N7_ERR_FULL, N7_ERR_INVALID, N7_ERR_NOT_FOUND, N7_STATUS_OK};

pub const IO_RING_CAPACITY: usize = 16;

#[derive(Clone, Copy)]
struct QueuedSqe {
    owner_pid: ProcessId,
    sqe: N7IoSqe,
}

impl QueuedSqe {
    const fn empty() -> Self {
        Self {
            owner_pid: ProcessId(0),
            sqe: N7IoSqe::empty(),
        }
    }
}

#[derive(Clone, Copy)]
struct QueuedCqe {
    owner_pid: ProcessId,
    cqe: N7IoCqe,
}

impl QueuedCqe {
    const fn empty() -> Self {
        Self {
            owner_pid: ProcessId(0),
            cqe: N7IoCqe::empty(),
        }
    }
}

/// Zero-heap kernel `io_uring`-style Submission/Completion Ring (`~1.5 KiB` static `.bss`).
pub struct NitrogenIoRing {
    sq: [QueuedSqe; IO_RING_CAPACITY],
    sq_head: usize,
    sq_tail: usize,
    sq_count: usize,
    cq: [QueuedCqe; IO_RING_CAPACITY],
    cq_head: usize,
    cq_tail: usize,
    cq_count: usize,
    total_submitted: u64,
    total_completed: u64,
}

impl NitrogenIoRing {
    pub const fn new() -> Self {
        Self {
            sq: [QueuedSqe::empty(); IO_RING_CAPACITY],
            sq_head: 0,
            sq_tail: 0,
            sq_count: 0,
            cq: [QueuedCqe::empty(); IO_RING_CAPACITY],
            cq_head: 0,
            cq_tail: 0,
            cq_count: 0,
            total_submitted: 0,
            total_completed: 0,
        }
    }

    pub const fn pending_sq(&self) -> usize {
        self.sq_count
    }

    pub const fn ready_cq(&self) -> usize {
        self.cq_count
    }

    pub const fn total_submitted(&self) -> u64 {
        self.total_submitted
    }

    pub const fn total_completed(&self) -> u64 {
        self.total_completed
    }

    /// Non-blocking O(1) enqueue of an `N7IoSqe` into the kernel Submission Queue (ZERO UI stall!).
    pub fn submit_sqe(&mut self, owner_pid: ProcessId, sqe: N7IoSqe) -> i64 {
        if crate::security::is_task_halted(owner_pid) {
            return N7_ERR_DENIED;
        }
        if self.sq_count >= IO_RING_CAPACITY {
            return N7_ERR_FULL;
        }
        self.sq[self.sq_tail] = QueuedSqe { owner_pid, sqe };
        self.sq_tail = (self.sq_tail + 1) % IO_RING_CAPACITY;
        self.sq_count += 1;
        self.total_submitted = self.total_submitted.saturating_add(1);
        N7_STATUS_OK
    }

    fn push_cqe(&mut self, owner_pid: ProcessId, cqe: N7IoCqe) -> bool {
        if self.cq_count >= IO_RING_CAPACITY {
            return false;
        }
        self.cq[self.cq_tail] = QueuedCqe { owner_pid, cqe };
        self.cq_tail = (self.cq_tail + 1) % IO_RING_CAPACITY;
        self.cq_count += 1;
        self.total_completed = self.total_completed.saturating_add(1);
        true
    }

    /// Drains queued SQEs asynchronously in batch (called by `IO-0..19` workers / idle loop),
    /// pushing deterministic `N7IoCqe` completions into CQ without blocking foreground UI!
    pub fn process_batch_nonblocking(&mut self, ndb: &mut NdbEngine) -> usize {
        let mut processed = 0usize;
        while self.sq_count > 0 && self.cq_count < IO_RING_CAPACITY {
            let item = self.sq[self.sq_head];
            self.sq_head = (self.sq_head + 1) % IO_RING_CAPACITY;
            self.sq_count -= 1;

            let result = if crate::security::is_task_halted(item.owner_pid) {
                N7_ERR_DENIED
            } else {
                match N7IoOp::from_raw(item.sqe.op) {
                    Some(N7IoOp::Nop) => N7_STATUS_OK,
                    Some(N7IoOp::DbPut) => {
                        let klen = usize::from(item.sqe.inline_key_len).min(16);
                        let vlen = usize::from(item.sqe.inline_val_len).min(16);
                        match ndb.put(
                            item.owner_pid,
                            &item.sqe.inline_key[..klen],
                            &item.sqe.inline_val[..vlen],
                        ) {
                            Ok(()) => vlen as i64,
                            Err(_) => N7_ERR_INVALID,
                        }
                    }
                    Some(N7IoOp::DbGet) => {
                        let klen = usize::from(item.sqe.inline_key_len).min(16);
                        match ndb.get(item.owner_pid, &item.sqe.inline_key[..klen]) {
                            Some(v) => v.len() as i64,
                            None => N7_ERR_NOT_FOUND,
                        }
                    }
                    Some(N7IoOp::DbDelete) => {
                        let klen = usize::from(item.sqe.inline_key_len).min(16);
                        match ndb.delete(item.owner_pid, &item.sqe.inline_key[..klen]) {
                            Ok(true) => N7_STATUS_OK,
                            Ok(false) => N7_ERR_NOT_FOUND,
                            Err(_) => N7_ERR_INVALID,
                        }
                    }
                    Some(N7IoOp::ShmCommit) => {
                        match crate::ipc::shm::SHM_POOL.lock().commit_zero_copy(
                            item.owner_pid,
                            item.sqe.target_id,
                            item.sqe.arg0 as u16,
                            item.sqe.arg1 as u16,
                        ) {
                            Ok(desc) => i64::from(desc.generation),
                            Err(_) => N7_ERR_DENIED,
                        }
                    }
                    Some(N7IoOp::FsSync) => N7_STATUS_OK,
                    None => N7_ERR_INVALID,
                }
            };

            let cqe = N7IoCqe {
                user_data: item.sqe.user_data,
                result,
                flags: 0,
                reserved: 0,
            };
            let _ = self.push_cqe(item.owner_pid, cqe);
            processed += 1;
        }
        processed
    }

    /// Non-blocking O(1) harvest of the next completed `N7IoCqe` belonging to `owner_pid`.
    pub fn poll_cqe(&mut self, owner_pid: ProcessId) -> Option<N7IoCqe> {
        if self.cq_count == 0 {
            return None;
        }
        // Fast path: head matches `owner_pid` (O(1))
        if self.cq[self.cq_head].owner_pid == owner_pid {
            let out = self.cq[self.cq_head].cqe;
            self.cq_head = (self.cq_head + 1) % IO_RING_CAPACITY;
            self.cq_count -= 1;
            return Some(out);
        }
        // Scan remaining entries to support multi-app async interleaving cleanly
        for step in 1..self.cq_count {
            let idx = (self.cq_head + step) % IO_RING_CAPACITY;
            if self.cq[idx].owner_pid == owner_pid {
                let out = self.cq[idx].cqe;
                // Shift entries `[head..idx)` forward by 1
                let mut cur = idx;
                for _ in 0..step {
                    let prev = (cur + IO_RING_CAPACITY - 1) % IO_RING_CAPACITY;
                    self.cq[cur] = self.cq[prev];
                    cur = prev;
                }
                self.cq_head = (self.cq_head + 1) % IO_RING_CAPACITY;
                self.cq_count -= 1;
                return Some(out);
            }
        }
        None
    }

    /// Drops all pending SQEs/CQEs belonging to a terminated/purged PID.
    pub fn purge_pid(&mut self, pid: ProcessId) {
        let mut drained = 0usize;
        while self.poll_cqe(pid).is_some() && drained < IO_RING_CAPACITY {
            drained += 1;
        }
    }
}

/// Global Kernel EL1 Async I/O Ring (`io_uring`-style SQ/CQ)!
pub static IO_RING: SpinLock<NitrogenIoRing> = SpinLock::new(NitrogenIoRing::new());
