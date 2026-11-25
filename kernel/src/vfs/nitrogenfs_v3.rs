//! Stage-71: **`NitrogenFS v3` — Multi-MB Extent-Based Persistent Filesystem (4 KiB Extents +
//! Per-Extent 128-Bit AEAD Integrity + Atomic CoW Anti-Ransomware Rollback)**!
//!
//! Solves the small-file limit of `NitrogenFS v2`:
//! - Uses a zero-cost `BlockStoreV3` trait (`4 KiB` physical blocks = 8 × 512B disk sectors) so
//!   kernel `.bss` stays tiny (`~4.5 KiB` metadata!) while storing **multi-megabyte `.app` bundles,
//!   Vulkan/GLES shaders, textures, photos, & HD videos** (up to `16 MiB` per partition out of the box!).
//! - Every `4 KiB` extent is encrypted & authenticated with EL1 128-bit AEAD (`[u8; 16]` MAC tag) —
//!   even a 1-bit disk corruption or offline tamper is caught immediately (`CorruptExtentAead`)!
//! - Overwriting an existing file uses **true Copy-on-Write (CoW)**: new extents are allocated in
//!   free blocks first and the previous generation stays intact for instant 1-call `cow_rollback()`!

use crate::security::keystore::{compute_aead_tag, ct_eq_16, xor_keystream_in_place, AEAD_TAG_LEN};
use crate::security::policy::ProcessId;

pub const NFS3_BLOCK_SIZE: usize = 4096;
/// Usable payload per 4 KiB encrypted extent (`4096 - 16 byte AEAD MAC tag = 4080 bytes`).
pub const NFS3_EXTENT_PAYLOAD: usize = NFS3_BLOCK_SIZE - AEAD_TAG_LEN;
/// Default 4096 × 4 KiB blocks = **16 MiB** addressable per `NitrogenFS v3` volume (512B bitmap!).
pub const NFS3_MAX_BLOCKS: usize = 4096;
pub const NFS3_MAX_INODES: usize = 32;
pub const NFS3_MAX_PATH_LEN: usize = 48;
/// Default per-app storage quota (`8 MiB` — prevents rogue apps from filling disk!).
pub const NFS3_DEFAULT_APP_QUOTA_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nfs3Error {
    InvalidPath,
    NotFound,
    InodeTableFull,
    OutOfDiskSpace,
    QuotaExceeded,
    PermissionDenied,
    IoError,
    CorruptExtentAead,
    NoCoWSnapshot,
    BufferTooSmall,
}

/// Zero-cost 4 KiB block-device abstraction (VirtIO-Blk / NVMe / SD-Card / RAM test store).
pub trait BlockStoreV3 {
    fn total_blocks(&self) -> u32;
    fn read_block(&self, block_idx: u32, out: &mut [u8; NFS3_BLOCK_SIZE]) -> Result<(), Nfs3Error>;
    fn write_block(&mut self, block_idx: u32, data: &[u8; NFS3_BLOCK_SIZE]) -> Result<(), Nfs3Error>;
}

/// Contiguous encrypted extent run descriptor (`start_block .. start_block + block_count`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentRun {
    pub start_block: u32,
    pub block_count: u16,
    pub byte_len: u32,
    pub generation: u32,
}

impl ExtentRun {
    pub const fn empty() -> Self {
        Self {
            start_block: 0,
            block_count: 0,
            byte_len: 0,
            generation: 0,
        }
    }

    pub const fn is_valid(&self) -> bool {
        self.block_count > 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Nfs3Inode {
    pub valid: bool,
    pub owner_pid: u32,
    path: [u8; NFS3_MAX_PATH_LEN],
    path_len: usize,
    pub active: ExtentRun,
    /// Previous generation preserved untouched via Copy-on-Write for instant anti-ransomware rollback!
    pub cow_prev: ExtentRun,
}

impl Nfs3Inode {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            owner_pid: 0,
            path: [0u8; NFS3_MAX_PATH_LEN],
            path_len: 0,
            active: ExtentRun::empty(),
            cow_prev: ExtentRun::empty(),
        }
    }

    pub fn path_str(&self) -> &str {
        core::str::from_utf8(&self.path[..self.path_len]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nfs3Stats {
    pub file_count: usize,
    pub used_blocks: u32,
    pub free_blocks: u32,
    pub total_bytes_stored: u64,
    pub cow_rollbacks: u64,
    pub aead_tamper_blocks: u64,
}

/// Multi-MB Extent-Based `NitrogenFS v3` Manager (~4.5 KiB RAM metadata, 0 heap!).
pub struct NitrogenFsV3 {
    inodes: [Nfs3Inode; NFS3_MAX_INODES],
    /// 4096-bit block allocation bitmap (`1` = allocated, `0` = free) = 512 bytes!
    alloc_bitmap: [u64; NFS3_MAX_BLOCKS / 64],
    total_blocks: u32,
    next_generation: u32,
    cow_rollbacks: u64,
    aead_tamper_blocks: u64,
    per_app_quota_bytes: u64,
}

impl NitrogenFsV3 {
    pub const fn new(total_blocks: u32) -> Self {
        let cap = if (total_blocks as usize) > NFS3_MAX_BLOCKS {
            NFS3_MAX_BLOCKS as u32
        } else {
            total_blocks
        };
        Self {
            inodes: [Nfs3Inode::empty(); NFS3_MAX_INODES],
            alloc_bitmap: [0u64; NFS3_MAX_BLOCKS / 64],
            total_blocks: cap,
            next_generation: 1,
            cow_rollbacks: 0,
            aead_tamper_blocks: 0,
            per_app_quota_bytes: NFS3_DEFAULT_APP_QUOTA_BYTES,
        }
    }

    pub fn set_per_app_quota(&mut self, bytes: u64) {
        self.per_app_quota_bytes = bytes;
    }

    fn is_block_used(&self, b: u32) -> bool {
        let idx = b as usize;
        if idx >= NFS3_MAX_BLOCKS {
            return true;
        }
        (self.alloc_bitmap[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    fn set_block_used(&mut self, b: u32, used: bool) {
        let idx = b as usize;
        if idx >= NFS3_MAX_BLOCKS {
            return;
        }
        if used {
            self.alloc_bitmap[idx >> 6] |= 1u64 << (idx & 63);
        } else {
            self.alloc_bitmap[idx >> 6] &= !(1u64 << (idx & 63));
        }
    }

    fn alloc_contiguous(&mut self, count: u16) -> Result<u32, Nfs3Error> {
        let need = u32::from(count);
        if need == 0 || need > self.total_blocks {
            return Err(Nfs3Error::OutOfDiskSpace);
        }
        let mut run_start = 0u32;
        let mut run_len = 0u32;
        for b in 0..self.total_blocks {
            if !self.is_block_used(b) {
                if run_len == 0 {
                    run_start = b;
                }
                run_len += 1;
                if run_len == need {
                    for k in run_start..(run_start + need) {
                        self.set_block_used(k, true);
                    }
                    return Ok(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        Err(Nfs3Error::OutOfDiskSpace)
    }

    fn free_run(&mut self, run: ExtentRun) {
        if !run.is_valid() {
            return;
        }
        for k in 0..u32::from(run.block_count) {
            self.set_block_used(run.start_block + k, false);
        }
    }

    fn find_inode(&self, path: &str) -> Option<usize> {
        self.inodes
            .iter()
            .position(|ino| ino.valid && ino.path_str() == path)
    }

    fn pid_used_bytes(&self, pid: ProcessId) -> u64 {
        let mut sum = 0u64;
        for ino in &self.inodes {
            if ino.valid && ino.owner_pid == pid.0 {
                sum = sum.saturating_add(u64::from(ino.active.byte_len));
            }
        }
        sum
    }

    /// Writes a multi-MB file using **Copy-on-Write (CoW)** + **per-extent 128-bit AEAD sealing**!
    /// Existing files keep their prior generation intact in `cow_prev` for instant anti-ransomware rollback!
    pub fn write_file_cow<S: BlockStoreV3>(
        &mut self,
        store: &mut S,
        pid: ProcessId,
        path: &str,
        data: &[u8],
    ) -> Result<ExtentRun, Nfs3Error> {
        if path.is_empty() || path.len() > NFS3_MAX_PATH_LEN || path.contains("..") {
            return Err(Nfs3Error::InvalidPath);
        }
        let existing_idx = self.find_inode(path);
        if let Some(idx) = existing_idx {
            // Enforce per-app ownership isolation (PID 0 = system root may manage all)
            if pid.0 != 0 && self.inodes[idx].owner_pid != pid.0 {
                return Err(Nfs3Error::PermissionDenied);
            }
        }
        let existing_bytes = existing_idx
            .map(|i| u64::from(self.inodes[i].active.byte_len))
            .unwrap_or(0);
        let projected = self
            .pid_used_bytes(pid)
            .saturating_sub(existing_bytes)
            .saturating_add(data.len() as u64);
        if pid.0 != 0 && projected > self.per_app_quota_bytes {
            return Err(Nfs3Error::QuotaExceeded);
        }

        let blocks_needed = if data.is_empty() {
            1u16
        } else {
            ((data.len() + NFS3_EXTENT_PAYLOAD - 1) / NFS3_EXTENT_PAYLOAD) as u16
        };
        let start_block = self.alloc_contiguous(blocks_needed)?;
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);

        // Seal & write every 4 KiB extent with unique `(generation, block_idx)` nonce & 128-bit MAC tag!
        let mut blk = [0u8; NFS3_BLOCK_SIZE];
        let mut remaining = data;
        for k in 0..u32::from(blocks_needed) {
            let take = remaining.len().min(NFS3_EXTENT_PAYLOAD);
            blk.fill(0);
            if take > 0 {
                blk[..take].copy_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
            }
            let sector_id = (u64::from(generation) << 32) | u64::from(start_block + k);
            let nonce = pid.0 ^ ((take as u32) << 16) ^ 0x4E46_5333;
            xor_keystream_in_place(sector_id, nonce, &mut blk[..NFS3_EXTENT_PAYLOAD]);
            let tag = compute_aead_tag(sector_id, nonce, &blk[..NFS3_EXTENT_PAYLOAD]);
            blk[NFS3_EXTENT_PAYLOAD..NFS3_BLOCK_SIZE].copy_from_slice(&tag);
            if store.write_block(start_block + k, &blk).is_err() {
                self.free_run(ExtentRun {
                    start_block,
                    block_count: blocks_needed,
                    byte_len: data.len() as u32,
                    generation,
                });
                return Err(Nfs3Error::IoError);
            }
        }

        let new_run = ExtentRun {
            start_block,
            block_count: blocks_needed,
            byte_len: data.len() as u32,
            generation,
        };

        if let Some(idx) = existing_idx {
            // Free any *older* than previous CoW generation, then preserve `active` as `cow_prev`!
            let old_cow = self.inodes[idx].cow_prev;
            self.free_run(old_cow);
            self.inodes[idx].cow_prev = self.inodes[idx].active;
            self.inodes[idx].active = new_run;
        } else {
            let slot = self
                .inodes
                .iter()
                .position(|ino| !ino.valid)
                .ok_or_else(|| {
                    self.free_run(new_run);
                    Nfs3Error::InodeTableFull
                })?;
            let mut pbuf = [0u8; NFS3_MAX_PATH_LEN];
            pbuf[..path.len()].copy_from_slice(path.as_bytes());
            self.inodes[slot] = Nfs3Inode {
                valid: true,
                owner_pid: pid.0,
                path: pbuf,
                path_len: path.len(),
                active: new_run,
                cow_prev: ExtentRun::empty(),
            };
        }

        Ok(new_run)
    }

    /// Reads & cryptographically authenticates all 4 KiB extents of `path` (catches 1-bit disk tamper!).
    pub fn read_file<S: BlockStoreV3>(
        &mut self,
        store: &S,
        pid: ProcessId,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, Nfs3Error> {
        let idx = self.find_inode(path).ok_or(Nfs3Error::NotFound)?;
        let ino = self.inodes[idx];
        if pid.0 != 0 && ino.owner_pid != pid.0 {
            return Err(Nfs3Error::PermissionDenied);
        }
        let total_len = ino.active.byte_len as usize;
        if out.len() < total_len {
            return Err(Nfs3Error::BufferTooSmall);
        }

        let mut blk = [0u8; NFS3_BLOCK_SIZE];
        let mut written = 0usize;
        for k in 0..u32::from(ino.active.block_count) {
            store.read_block(ino.active.start_block + k, &mut blk)?;
            let take = (total_len - written).min(NFS3_EXTENT_PAYLOAD);
            let sector_id = (u64::from(ino.active.generation) << 32)
                | u64::from(ino.active.start_block + k);
            let nonce = ino.owner_pid ^ ((take as u32) << 16) ^ 0x4E46_5333;
            let mut stored_tag = [0u8; AEAD_TAG_LEN];
            stored_tag.copy_from_slice(&blk[NFS3_EXTENT_PAYLOAD..NFS3_BLOCK_SIZE]);
            let expected_tag = compute_aead_tag(sector_id, nonce, &blk[..NFS3_EXTENT_PAYLOAD]);
            if !ct_eq_16(&stored_tag, &expected_tag) {
                self.aead_tamper_blocks = self.aead_tamper_blocks.saturating_add(1);
                return Err(Nfs3Error::CorruptExtentAead);
            }
            xor_keystream_in_place(sector_id, nonce, &mut blk[..NFS3_EXTENT_PAYLOAD]);
            if take > 0 {
                out[written..written + take].copy_from_slice(&blk[..take]);
                written += take;
            }
        }
        Ok(written)
    }

    /// Atomically rolls back a corrupted or ransomware-overwritten file to its untouched CoW snapshot!
    pub fn cow_rollback(&mut self, path: &str) -> Result<ExtentRun, Nfs3Error> {
        let idx = self.find_inode(path).ok_or(Nfs3Error::NotFound)?;
        let prev = self.inodes[idx].cow_prev;
        if !prev.is_valid() {
            return Err(Nfs3Error::NoCoWSnapshot);
        }
        let bad_active = self.inodes[idx].active;
        self.inodes[idx].active = prev;
        self.inodes[idx].cow_prev = ExtentRun::empty();
        self.free_run(bad_active);
        self.cow_rollbacks = self.cow_rollbacks.saturating_add(1);
        Ok(prev)
    }

    pub fn stats(&self) -> Nfs3Stats {
        let mut used = 0u32;
        for b in 0..self.total_blocks {
            if self.is_block_used(b) {
                used += 1;
            }
        }
        let mut files = 0usize;
        let mut bytes = 0u64;
        for ino in &self.inodes {
            if ino.valid {
                files += 1;
                bytes = bytes.saturating_add(u64::from(ino.active.byte_len));
            }
        }
        Nfs3Stats {
            file_count: files,
            used_blocks: used,
            free_blocks: self.total_blocks.saturating_sub(used),
            total_bytes_stored: bytes,
            cow_rollbacks: self.cow_rollbacks,
            aead_tamper_blocks: self.aead_tamper_blocks,
        }
    }
}
