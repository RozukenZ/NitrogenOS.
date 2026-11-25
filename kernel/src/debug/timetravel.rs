//! Stage-57: **Time-Travel Execution & Crash Snapshot Recorder** (`TimeTravelRecorder`)!
//!
//! Solves Audit Point #19 (*Time-Travel Debugger*):
//! Records deterministic circular checkpoints of EL0 `.app` execution (register frame `pc_elr`, `sp`,
//! `x0..x3`, `syscall_nr`, memory state FNV-1a digest, & hardware `fault_esr`), allowing developers to
//! **rewind backward** (`rewind(steps)`) and **step forward** (`step_forward()`) through exact state
//! transitions leading up to a crash, MMU Data Abort, or AI Security Guard halt!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;

pub const MAX_TIMETRAVEL_CHECKPOINTS: usize = 16;

/// Single deterministic execution snapshot captured on syscall, state milestone, or EL0 crash!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionCheckpoint {
    pub valid: bool,
    pub seq: u64,
    pub pid: ProcessId,
    pub pc_elr: u64,
    pub sp: u64,
    pub x0: u64,
    pub x1: u64,
    pub syscall_nr: u32,
    pub fault_esr: u32,
    pub mem_digest: u64,
    pub tag: [u8; 16],
    pub tag_len: u8,
}

impl ExecutionCheckpoint {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            seq: 0,
            pid: ProcessId(0),
            pc_elr: 0,
            sp: 0,
            x0: 0,
            x1: 0,
            syscall_nr: 0,
            fault_esr: 0,
            mem_digest: 0,
            tag: [0u8; 16],
            tag_len: 0,
        }
    }

    pub fn tag_str(&self) -> &str {
        let n = usize::from(self.tag_len).min(16);
        core::str::from_utf8(&self.tag[..n]).unwrap_or("")
    }

    pub const fn is_fault(&self) -> bool {
        self.fault_esr != 0
    }
}

/// Zero-heap circular Time-Travel execution recorder (`~1.2 KiB` static `.bss`).
pub struct TimeTravelRecorder {
    ring: [ExecutionCheckpoint; MAX_TIMETRAVEL_CHECKPOINTS],
    write_pos: usize,
    stored: usize,
    next_seq: u64,
    /// Cursor offset backward from latest checkpoint (`0` = latest, `stored - 1` = oldest).
    rewind_offset: usize,
}

impl TimeTravelRecorder {
    pub const fn new() -> Self {
        Self {
            ring: [ExecutionCheckpoint::empty(); MAX_TIMETRAVEL_CHECKPOINTS],
            write_pos: 0,
            stored: 0,
            next_seq: 1,
            rewind_offset: 0,
        }
    }

    /// Computes a fast deterministic 64-bit FNV-1a digest of an EL0 stack/state buffer for drift detection!
    pub fn digest_memory(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_checkpoint(
        &mut self,
        pid: ProcessId,
        pc_elr: u64,
        sp: u64,
        x0: u64,
        x1: u64,
        syscall_nr: u32,
        fault_esr: u32,
        mem_digest: u64,
        label: &str,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let mut tag = [0u8; 16];
        let n = label.len().min(16);
        tag[..n].copy_from_slice(&label.as_bytes()[..n]);

        self.ring[self.write_pos] = ExecutionCheckpoint {
            valid: true,
            seq,
            pid,
            pc_elr,
            sp,
            x0,
            x1,
            syscall_nr,
            fault_esr,
            mem_digest,
            tag,
            tag_len: n as u8,
        };
        self.write_pos = (self.write_pos + 1) % MAX_TIMETRAVEL_CHECKPOINTS;
        if self.stored < MAX_TIMETRAVEL_CHECKPOINTS {
            self.stored += 1;
        }
        self.rewind_offset = 0;
        seq
    }

    pub const fn stored_count(&self) -> usize {
        self.stored
    }

    pub const fn rewind_offset(&self) -> usize {
        self.rewind_offset
    }

    /// Moves the debugger cursor backward by `steps` checkpoints (clamped to oldest retained frame!).
    pub fn rewind(&mut self, steps: usize) -> Option<ExecutionCheckpoint> {
        if self.stored == 0 {
            return None;
        }
        let max_off = self.stored - 1;
        self.rewind_offset = self.rewind_offset.saturating_add(steps).min(max_off);
        self.current()
    }

    /// Moves the debugger cursor forward by `steps` checkpoints toward the crash/latest frame.
    pub fn step_forward(&mut self, steps: usize) -> Option<ExecutionCheckpoint> {
        if self.stored == 0 {
            return None;
        }
        self.rewind_offset = self.rewind_offset.saturating_sub(steps);
        self.current()
    }

    /// Jumps back to the most recent checkpoint (`rewind_offset = 0`).
    pub fn jump_to_latest(&mut self) -> Option<ExecutionCheckpoint> {
        self.rewind_offset = 0;
        self.current()
    }

    /// Returns the checkpoint currently selected by the Time-Travel cursor.
    pub fn current(&self) -> Option<ExecutionCheckpoint> {
        if self.stored == 0 {
            return None;
        }
        let latest_idx = (self.write_pos + MAX_TIMETRAVEL_CHECKPOINTS - 1) % MAX_TIMETRAVEL_CHECKPOINTS;
        let idx = (latest_idx + MAX_TIMETRAVEL_CHECKPOINTS - (self.rewind_offset % MAX_TIMETRAVEL_CHECKPOINTS))
            % MAX_TIMETRAVEL_CHECKPOINTS;
        let cp = self.ring[idx];
        if cp.valid { Some(cp) } else { None }
    }

    /// Locates the first checkpoint where `mem_digest` diverged from `expected_digest` (root-cause finder!).
    pub fn find_first_memory_corruption(&self, expected_digest: u64) -> Option<ExecutionCheckpoint> {
        if self.stored == 0 {
            return None;
        }
        let oldest_idx = (self.write_pos + MAX_TIMETRAVEL_CHECKPOINTS - self.stored)
            % MAX_TIMETRAVEL_CHECKPOINTS;
        for step in 0..self.stored {
            let idx = (oldest_idx + step) % MAX_TIMETRAVEL_CHECKPOINTS;
            let cp = self.ring[idx];
            if cp.valid && cp.mem_digest != expected_digest {
                return Some(cp);
            }
        }
        None
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

/// Global Kernel EL1 Time-Travel Execution Recorder wired into EL0 traps & `N-Core` debug syscalls!
pub static TIMETRAVEL_DEBUG: SpinLock<TimeTravelRecorder> = SpinLock::new(TimeTravelRecorder::new());
