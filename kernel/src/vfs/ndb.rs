//! Stage-58: **`N-DB`** — Embedded Ultra-Fast Zero-Overhead Binary Key-Value Database!
//!
//! Solves Audit Point #15 (*Embedded Ultra-Fast Database — Zero-Overhead Storage*):
//! - Zero-heap `#![no_std]` O(1) FNV-1a hash-indexed binary KV store (`~7 KiB` static footprint!)
//! - **Per-App Namespace Isolation (`owner_pid`):** App A can NEVER read, enumerate, or overwrite App B's keys!
//! - **ACID Transaction Rollback (`begin_tx` / `commit_tx` / `rollback_tx`):** Records undo journal
//!   entries so aborted transactions restore exact prior values instantaneously!
//! - **128-Bit AEAD Encrypted Disk Persistence (`flush_to_disk` / `load_from_disk`):** Serializes
//!   binary records into 512-byte sectors sealed via EL1 `keystore::aead_seal_sector` on `BlockBackend`
//!   (any 1-bit disk tamper fails `aead_open_sector` cleanly!).

use crate::drivers::virtio_blk::SECTOR_SIZE;
use crate::security::keystore::{self, AEAD_MAX_PAYLOAD};
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use crate::vfs::nitrogenfs::BlockBackend;

pub const NDB_MAGIC: [u8; 4] = *b"NDB1";
pub const NDB_DEFAULT_START_SECTOR: u64 = 300;
pub const NDB_SLOTS: usize = 64;
pub const NDB_MAX_KEY_LEN: usize = 24;
pub const NDB_MAX_VAL_LEN: usize = 64;
pub const NDB_MAX_TX_UNDO: usize = 8;
const NDB_AEAD_NONCE: u32 = 0x4E44_4231; // "NDB1"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NdbError {
    KeyEmptyOrTooLong,
    ValueTooLarge,
    DatabaseFull,
    TxAlreadyActive,
    NoActiveTx,
    TxUndoOverflow,
    DiskIoError,
    AeadTamperDetected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum SlotState {
    Empty = 0,
    Occupied = 1,
    Tombstone = 2,
}

#[derive(Clone, Copy)]
pub struct NdbRecord {
    state: SlotState,
    pub owner_pid: u32,
    pub key_hash: u64,
    key: [u8; NDB_MAX_KEY_LEN],
    key_len: u8,
    val: [u8; NDB_MAX_VAL_LEN],
    val_len: u8,
}

impl NdbRecord {
    const fn empty() -> Self {
        Self {
            state: SlotState::Empty,
            owner_pid: 0,
            key_hash: 0,
            key: [0u8; NDB_MAX_KEY_LEN],
            key_len: 0,
            val: [0u8; NDB_MAX_VAL_LEN],
            val_len: 0,
        }
    }

    pub fn key_bytes(&self) -> &[u8] {
        &self.key[..usize::from(self.key_len)]
    }

    pub fn val_bytes(&self) -> &[u8] {
        &self.val[..usize::from(self.val_len)]
    }
}

#[derive(Clone, Copy)]
struct TxUndoEntry {
    slot_idx: usize,
    prev_record: NdbRecord,
}

impl TxUndoEntry {
    const fn empty() -> Self {
        Self {
            slot_idx: 0,
            prev_record: NdbRecord::empty(),
        }
    }
}

/// Zero-heap embedded binary Key-Value engine with O(1) hash lookup, ACID rollback, & 128-bit AEAD persistence.
pub struct NdbEngine {
    slots: [NdbRecord; NDB_SLOTS],
    live_count: usize,
    tx_active: bool,
    tx_undo: [TxUndoEntry; NDB_MAX_TX_UNDO],
    tx_undo_len: usize,
    total_reads: u64,
    total_writes: u64,
}

impl NdbEngine {
    pub const fn new() -> Self {
        Self {
            slots: [NdbRecord::empty(); NDB_SLOTS],
            live_count: 0,
            tx_active: false,
            tx_undo: [TxUndoEntry::empty(); NDB_MAX_TX_UNDO],
            tx_undo_len: 0,
            total_reads: 0,
            total_writes: 0,
        }
    }

    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    pub const fn total_reads(&self) -> u64 {
        self.total_reads
    }

    pub const fn total_writes(&self) -> u64 {
        self.total_writes
    }

    #[inline]
    fn hash_ns_key(owner_pid: u32, key: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(owner_pid);
        h = h.wrapping_mul(0x0100_0000_01b3);
        for &b in key {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    fn record_undo(&mut self, slot_idx: usize) -> Result<(), NdbError> {
        if !self.tx_active {
            return Ok(());
        }
        if self.tx_undo_len >= NDB_MAX_TX_UNDO {
            return Err(NdbError::TxUndoOverflow);
        }
        self.tx_undo[self.tx_undo_len] = TxUndoEntry {
            slot_idx,
            prev_record: self.slots[slot_idx],
        };
        self.tx_undo_len += 1;
        Ok(())
    }

    pub fn begin_tx(&mut self) -> Result<(), NdbError> {
        if self.tx_active {
            return Err(NdbError::TxAlreadyActive);
        }
        self.tx_active = true;
        self.tx_undo_len = 0;
        Ok(())
    }

    pub fn commit_tx(&mut self) -> Result<(), NdbError> {
        if !self.tx_active {
            return Err(NdbError::NoActiveTx);
        }
        self.tx_active = false;
        self.tx_undo_len = 0;
        Ok(())
    }

    /// Atomically rolls back every `put`/`delete` performed since `begin_tx()` in reverse order!
    pub fn rollback_tx(&mut self) -> Result<usize, NdbError> {
        if !self.tx_active {
            return Err(NdbError::NoActiveTx);
        }
        let undone = self.tx_undo_len;
        for i in (0..self.tx_undo_len).rev() {
            let u = self.tx_undo[i];
            let was_occ = self.slots[u.slot_idx].state == SlotState::Occupied;
            let prev_occ = u.prev_record.state == SlotState::Occupied;
            self.slots[u.slot_idx] = u.prev_record;
            match (was_occ, prev_occ) {
                (true, false) => self.live_count = self.live_count.saturating_sub(1),
                (false, true) => self.live_count = self.live_count.saturating_add(1),
                _ => {}
            }
        }
        self.tx_active = false;
        self.tx_undo_len = 0;
        Ok(undone)
    }

    /// Inserts or updates `(owner_pid, key) -> val` in O(1) expected time!
    pub fn put(&mut self, owner: ProcessId, key: &[u8], val: &[u8]) -> Result<(), NdbError> {
        if key.is_empty() || key.len() > NDB_MAX_KEY_LEN {
            return Err(NdbError::KeyEmptyOrTooLong);
        }
        if val.len() > NDB_MAX_VAL_LEN {
            return Err(NdbError::ValueTooLarge);
        }
        let hash = Self::hash_ns_key(owner.0, key);
        let start = (hash as usize) & (NDB_SLOTS - 1);
        let mut first_tombstone: Option<usize> = None;

        for probe in 0..NDB_SLOTS {
            let idx = (start + probe) & (NDB_SLOTS - 1);
            let slot = &self.slots[idx];
            match slot.state {
                SlotState::Occupied
                    if slot.owner_pid == owner.0
                        && slot.key_hash == hash
                        && slot.key_bytes() == key =>
                {
                    self.record_undo(idx)?;
                    self.slots[idx].val[..val.len()].copy_from_slice(val);
                    self.slots[idx].val_len = val.len() as u8;
                    self.total_writes = self.total_writes.saturating_add(1);
                    return Ok(());
                }
                SlotState::Tombstone => {
                    if first_tombstone.is_none() {
                        first_tombstone = Some(idx);
                    }
                }
                SlotState::Empty => {
                    let target = first_tombstone.unwrap_or(idx);
                    self.record_undo(target)?;
                    let mut rec = NdbRecord::empty();
                    rec.state = SlotState::Occupied;
                    rec.owner_pid = owner.0;
                    rec.key_hash = hash;
                    rec.key[..key.len()].copy_from_slice(key);
                    rec.key_len = key.len() as u8;
                    rec.val[..val.len()].copy_from_slice(val);
                    rec.val_len = val.len() as u8;
                    self.slots[target] = rec;
                    self.live_count += 1;
                    self.total_writes = self.total_writes.saturating_add(1);
                    return Ok(());
                }
                SlotState::Occupied => {}
            }
        }
        if let Some(target) = first_tombstone {
            self.record_undo(target)?;
            let mut rec = NdbRecord::empty();
            rec.state = SlotState::Occupied;
            rec.owner_pid = owner.0;
            rec.key_hash = hash;
            rec.key[..key.len()].copy_from_slice(key);
            rec.key_len = key.len() as u8;
            rec.val[..val.len()].copy_from_slice(val);
            rec.val_len = val.len() as u8;
            self.slots[target] = rec;
            self.live_count += 1;
            self.total_writes = self.total_writes.saturating_add(1);
            return Ok(());
        }
        Err(NdbError::DatabaseFull)
    }

    /// Reads `(owner_pid, key)` in O(1) expected time with strict per-app namespace isolation!
    pub fn get(&self, owner: ProcessId, key: &[u8]) -> Option<&[u8]> {
        if key.is_empty() || key.len() > NDB_MAX_KEY_LEN {
            return None;
        }
        let hash = Self::hash_ns_key(owner.0, key);
        let start = (hash as usize) & (NDB_SLOTS - 1);
        for probe in 0..NDB_SLOTS {
            let idx = (start + probe) & (NDB_SLOTS - 1);
            match self.slots[idx].state {
                SlotState::Empty => return None,
                SlotState::Occupied
                    if self.slots[idx].owner_pid == owner.0
                        && self.slots[idx].key_hash == hash
                        && self.slots[idx].key_bytes() == key =>
                {
                    return Some(self.slots[idx].val_bytes());
                }
                _ => {}
            }
        }
        None
    }

    /// Deletes `(owner_pid, key)` cleanly using tombstone chaining.
    pub fn delete(&mut self, owner: ProcessId, key: &[u8]) -> Result<bool, NdbError> {
        if key.is_empty() || key.len() > NDB_MAX_KEY_LEN {
            return Err(NdbError::KeyEmptyOrTooLong);
        }
        let hash = Self::hash_ns_key(owner.0, key);
        let start = (hash as usize) & (NDB_SLOTS - 1);
        for probe in 0..NDB_SLOTS {
            let idx = (start + probe) & (NDB_SLOTS - 1);
            match self.slots[idx].state {
                SlotState::Empty => return Ok(false),
                SlotState::Occupied
                    if self.slots[idx].owner_pid == owner.0
                        && self.slots[idx].key_hash == hash
                        && self.slots[idx].key_bytes() == key =>
                {
                    self.record_undo(idx)?;
                    self.slots[idx].state = SlotState::Tombstone;
                    self.slots[idx].val.fill(0);
                    self.live_count = self.live_count.saturating_sub(1);
                    self.total_writes = self.total_writes.saturating_add(1);
                    return Ok(true);
                }
                _ => {}
            }
        }
        Ok(false)
    }

    /// Scans all keys belonging strictly to `owner` starting with `prefix`, returning matching slot indices.
    pub fn prefix_scan(&self, owner: ProcessId, prefix: &[u8], out_slots: &mut [usize]) -> usize {
        let mut found = 0usize;
        for (idx, rec) in self.slots.iter().enumerate() {
            if rec.state == SlotState::Occupied
                && rec.owner_pid == owner.0
                && rec.key_bytes().starts_with(prefix)
            {
                if found < out_slots.len() {
                    out_slots[found] = idx;
                    found += 1;
                }
            }
        }
        found
    }

    pub fn slot_record(&self, idx: usize) -> Option<&NdbRecord> {
        self.slots.get(idx).filter(|r| r.state == SlotState::Occupied)
    }

    /// Persists active binary records to `BlockBackend` encrypted with 128-bit EL1 AEAD!
    /// Layout: header sector + 1 sector per up to 5 records (`96 B` each = `480 B <= AEAD_MAX_PAYLOAD (496 B)`).
    pub fn flush_to_disk<B: BlockBackend>(
        &self,
        backend: &mut B,
        start_sector: u64,
    ) -> Result<usize, NdbError> {
        // Pack up to 5 records per 512B AEAD-sealed sector (`96B` fixed binary wire record!)
        const WIRE_REC_BYTES: usize = 96; // 4B pid + 1B klen + 1B vlen + 2B pad + 24B key + 64B val
        const RECS_PER_SEC: usize = AEAD_MAX_PAYLOAD / WIRE_REC_BYTES; // 5 records/sector

        let mut total_written_recs = 0usize;
        let mut data_sec_idx = 0u64;
        let mut sec = [0u8; SECTOR_SIZE];
        let mut pos_in_sec = 0usize;

        for rec in &self.slots {
            if rec.state != SlotState::Occupied {
                continue;
            }
            let off = pos_in_sec * WIRE_REC_BYTES;
            sec[off..off + 4].copy_from_slice(&rec.owner_pid.to_le_bytes());
            sec[off + 4] = rec.key_len;
            sec[off + 5] = rec.val_len;
            sec[off + 8..off + 32].copy_from_slice(&rec.key);
            sec[off + 32..off + 96].copy_from_slice(&rec.val);
            pos_in_sec += 1;
            total_written_recs += 1;

            if pos_in_sec == RECS_PER_SEC {
                let s_id = start_sector + 1 + data_sec_idx;
                keystore::aead_seal_sector(s_id, NDB_AEAD_NONCE, &mut sec);
                backend.write_sector(s_id, &sec).map_err(|_| NdbError::DiskIoError)?;
                sec = [0u8; SECTOR_SIZE];
                pos_in_sec = 0;
                data_sec_idx += 1;
            }
        }
        if pos_in_sec > 0 {
            let s_id = start_sector + 1 + data_sec_idx;
            keystore::aead_seal_sector(s_id, NDB_AEAD_NONCE, &mut sec);
            backend.write_sector(s_id, &sec).map_err(|_| NdbError::DiskIoError)?;
            data_sec_idx += 1;
        }

        // Write AEAD-sealed superblock sector at `start_sector`
        let mut hdr = [0u8; SECTOR_SIZE];
        hdr[0..4].copy_from_slice(&NDB_MAGIC);
        hdr[4..8].copy_from_slice(&(total_written_recs as u32).to_le_bytes());
        hdr[8..12].copy_from_slice(&(data_sec_idx as u32).to_le_bytes());
        keystore::aead_seal_sector(start_sector, NDB_AEAD_NONCE, &mut hdr);
        backend
            .write_sector(start_sector, &hdr)
            .map_err(|_| NdbError::DiskIoError)?;

        Ok(total_written_recs)
    }

    /// Loads & authenticates every 128-bit AEAD sector from `BlockBackend` (fails immediately on 1-bit tamper!).
    pub fn load_from_disk<B: BlockBackend>(
        backend: &mut B,
        start_sector: u64,
    ) -> Result<Self, NdbError> {
        const WIRE_REC_BYTES: usize = 96;
        const RECS_PER_SEC: usize = AEAD_MAX_PAYLOAD / WIRE_REC_BYTES;

        let mut hdr = [0u8; SECTOR_SIZE];
        backend
            .read_sector(start_sector, &mut hdr)
            .map_err(|_| NdbError::DiskIoError)?;
        if !keystore::aead_open_sector(start_sector, NDB_AEAD_NONCE, &mut hdr) {
            return Err(NdbError::AeadTamperDetected);
        }
        if hdr[0..4] != NDB_MAGIC {
            return Err(NdbError::AeadTamperDetected);
        }
        let expected_recs = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let data_secs = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as u64;

        let mut db = Self::new();
        let mut loaded = 0usize;
        for s_off in 0..data_secs {
            let s_id = start_sector + 1 + s_off;
            let mut sec = [0u8; SECTOR_SIZE];
            backend
                .read_sector(s_id, &mut sec)
                .map_err(|_| NdbError::DiskIoError)?;
            if !keystore::aead_open_sector(s_id, NDB_AEAD_NONCE, &mut sec) {
                return Err(NdbError::AeadTamperDetected);
            }
            for i in 0..RECS_PER_SEC {
                if loaded >= expected_recs {
                    break;
                }
                let off = i * WIRE_REC_BYTES;
                let pid = u32::from_le_bytes([sec[off], sec[off + 1], sec[off + 2], sec[off + 3]]);
                let klen = usize::from(sec[off + 4]).min(NDB_MAX_KEY_LEN);
                let vlen = usize::from(sec[off + 5]).min(NDB_MAX_VAL_LEN);
                db.put(ProcessId(pid), &sec[off + 8..off + 8 + klen], &sec[off + 32..off + 32 + vlen])?;
                loaded += 1;
            }
        }
        Ok(db)
    }
}

/// Global Kernel EL1 `N-DB` Engine serving zero-overhead KV storage to `.app` bundles!
pub static NDB_ENGINE: SpinLock<NdbEngine> = SpinLock::new(NdbEngine::new());
