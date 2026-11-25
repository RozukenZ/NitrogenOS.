//! Stage-23 Multi-Block Extent-Based `NitrogenFS` v2:
//! 16 Inodes, Multi-Sector Extents (up to 3,968 bytes/file), Real On-Disk iOS Directories,
//! 128-bit AEAD Integrity per Block, Write-Ahead Journal Crash Recovery, & CoW Multi-Block Rollback!

use crate::drivers::virtio_blk::{BlkError, SECTOR_SIZE};
use crate::pkg::PackageId;
use crate::security::keystore::{self, AEAD_MAX_PAYLOAD};
use crate::vfs::nitrogenfs::BlockBackend;

/*
 Akhirnya `NitrogenFS` naik kelas besar-besaran dari prototipe mini (4 file x 512B) ke **v2**!
 Layout disk persisten `NitrogenFS` v2 di `target\nitrogen-storage.img` (dimulai dari sektor #32
 agar 100% aman berdampingan tanpa menimpa sektor #1..#12 milik v1, izin, & PIN vault):
 - Sektor #32 (`NFS2_SUPER_SECTOR`)   : Superblock `"NFS2"`, jumlah file aktif, & versi layout.
 - Sektor #33 (`NFS2_JOURNAL_SECTOR`) : Write-Ahead Journal (`"NJRN"`) mendeteksi penulisan
                                        multi-blok yang terputus listrik -> auto-recovery saat mount!
 - Sektor #34..#35 (`NFS2_INODE_BASE`): 16 Inode x 64 byte (nama, `NfsDirId` folder iOS nyata di disk,
                                        `owner_pkg_id`, `live_start_sec`, `snap_start_sec`,
                                        `block_count`, `data_len`, `snap_len`, & flag `dirty`).
 - Sektor #36..#291 (`NFS2_DATA_BASE`): Extent multi-blok (tiap file punya hingga 8 blok live +
                                        8 blok CoW snapshot = 3.968 byte payload bersih tersegel
                                        AEAD 128-bit di SETIAP bloknya!).

 NOTE: Murni `#![no_std]` tanpa heap; 100% bisa jalan di `VirtIO-Blk` QEMU maupun RAM disk test!
 FUTURE FIX: Perluas indirect extent pointers agar mendukung file foto/video/APK puluhan MB.
                "Filesystem multi-blok ber-jurnal + AEAD di tiap sektor!"
                                                    - 21/11/2026: RozukenZ
 */

pub const NFS2_MAGIC: [u8; 4] = *b"NFS2";
pub const NFS2_JOURNAL_MAGIC: [u8; 4] = *b"NJRN";
pub const NFS2_SUPER_SECTOR: u64 = 32;
pub const NFS2_JOURNAL_SECTOR: u64 = 33;
pub const NFS2_INODE_BASE_SECTOR: u64 = 34;
pub const NFS2_DATA_BASE_SECTOR: u64 = 36;

pub const NFS2_MAX_FILES: usize = 16;
pub const NFS2_MAX_BLOCKS_PER_FILE: usize = 8;
pub const NFS2_MAX_FILE_BYTES: usize = NFS2_MAX_BLOCKS_PER_FILE * AEAD_MAX_PAYLOAD; // 3,968 bytes!
pub const NFS2_NAME_LEN: usize = 24;
const INODE_BYTES: usize = 64;
const INODES_PER_SECTOR: usize = SECTOR_SIZE / INODE_BYTES; // 8 inodes/sector -> 2 sectors = 16 inodes!
const NFS2_AEAD_NONCE: u32 = 0x4E46_5333; // "NFS3"

/// Real on-disk directory identifier matching NitrogenOS's iOS-style folder hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NfsDirId {
    Documents = 1,
    Photos = 2,
    Downloads = 3,
    AppContainers = 4,
}

impl NfsDirId {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::Photos,
            3 => Self::Downloads,
            4 => Self::AppContainers,
            _ => Self::Documents,
        }
    }

    pub const fn path_label(self) -> &'static str {
        match self {
            Self::Documents => "/OnMyNitrogen/Documents",
            Self::Photos => "/OnMyNitrogen/DCIM",
            Self::Downloads => "/OnMyNitrogen/Downloads",
            Self::AppContainers => "/OnMyNitrogen/Containers",
        }
    }
}

/// On-disk metadata inode for one multi-block AEAD CoW file in `NitrogenFS` v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nfs2Inode {
    pub in_use: bool,
    pub dir: NfsDirId,
    pub name: [u8; NFS2_NAME_LEN],
    pub name_len: u8,
    /// `0` = User/System owned (protected by CoW rollback); `>0` = App own-data container.
    pub owner_pkg_id: u32,
    pub live_start_sector: u32,
    pub snap_start_sector: u32,
    pub live_blocks: u8,
    pub snap_blocks: u8,
    pub data_len: u32,
    pub snap_len: u32,
    pub dirty_since_snapshot: bool,
}

impl Nfs2Inode {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            dir: NfsDirId::Documents,
            name: [0u8; NFS2_NAME_LEN],
            name_len: 0,
            owner_pkg_id: 0,
            live_start_sector: 0,
            snap_start_sector: 0,
            live_blocks: 0,
            snap_blocks: 0,
            data_len: 0,
            snap_len: 0,
            dirty_since_snapshot: false,
        }
    }

    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(NFS2_NAME_LEN);
        core::str::from_utf8(&self.name[..len]).unwrap_or("<bad-utf8>")
    }
}

/// Persistent multi-block extent-based CoW filesystem (`NitrogenFS` v2).
pub struct NitrogenFsV2 {
    inodes: [Nfs2Inode; NFS2_MAX_FILES],
    journal_recoveries: u32,
}

impl NitrogenFsV2 {
    pub const fn new() -> Self {
        Self {
            inodes: [Nfs2Inode::empty(); NFS2_MAX_FILES],
            journal_recoveries: 0,
        }
    }

    pub const fn journal_recovery_count(&self) -> u32 {
        self.journal_recoveries
    }

    /// Mounts `NitrogenFS` v2 from sector #32+ (running WAL journal crash recovery if needed!)
    /// or formats a fresh v2 superblock + inode table if not yet initialized.
    pub fn mount_or_format<B: BlockBackend>(&mut self, dev: &mut B) -> Result<bool, BlkError> {
        let mut super_sec = [0u8; SECTOR_SIZE];
        dev.read_sector(NFS2_SUPER_SECTOR, &mut super_sec)?;
        if super_sec[0..4] == NFS2_MAGIC {
            self.load_inodes(dev)?;
            // Check Write-Ahead Journal for any uncommitted crash-interrupted multi-block write!
            let mut jsec = [0u8; SECTOR_SIZE];
            dev.read_sector(NFS2_JOURNAL_SECTOR, &mut jsec)?;
            if jsec[0..4] == NFS2_JOURNAL_MAGIC && jsec[4] == 1 {
                let slot = usize::from(jsec[5]);
                if slot < NFS2_MAX_FILES && self.inodes[slot].in_use {
                    self.inodes[slot].dirty_since_snapshot = true;
                    let _ = self.rollback_user_files(dev)?;
                    self.journal_recoveries = self.journal_recoveries.saturating_add(1);
                }
                self.write_journal(dev, false, 0)?;
            }
            return Ok(true);
        }

        self.inodes = [Nfs2Inode::empty(); NFS2_MAX_FILES];
        self.flush_metadata(dev)?;
        self.write_journal(dev, false, 0)?;
        Ok(false)
    }

    /// Creates or replaces a multi-block AEAD-authenticated file inside `dir` with live & CoW snapshot extents!
    pub fn create_file<B: BlockBackend>(
        &mut self,
        dev: &mut B,
        dir: NfsDirId,
        name: &str,
        owner_pkg: Option<PackageId>,
        data: &[u8],
    ) -> Result<usize, BlkError> {
        let len = data.len().min(NFS2_MAX_FILE_BYTES);
        let blocks = blocks_needed(len);
        let slot_idx = self
            .find_index(dir, name)
            .or_else(|| self.inodes.iter().position(|i| !i.in_use))
            .ok_or(BlkError::SectorOutOfRange)?;

        let live_start = (NFS2_DATA_BASE_SECTOR as u32)
            + (slot_idx as u32) * ((NFS2_MAX_BLOCKS_PER_FILE as u32) * 2);
        let snap_start = live_start + (NFS2_MAX_BLOCKS_PER_FILE as u32);

        self.write_journal(dev, true, slot_idx as u8)?;

        // Write every block of both live & CoW snapshot extents with per-sector 128-bit AEAD!
        for b in 0..blocks {
            let off = b * AEAD_MAX_PAYLOAD;
            let end = (off + AEAD_MAX_PAYLOAD).min(len);
            let mut live_buf = [0u8; SECTOR_SIZE];
            if off < end {
                live_buf[..end - off].copy_from_slice(&data[off..end]);
            }
            let mut snap_buf = live_buf;

            let lsec = u64::from(live_start + b as u32);
            let ssec = u64::from(snap_start + b as u32);
            keystore::aead_seal_sector(lsec, NFS2_AEAD_NONCE, &mut live_buf);
            keystore::aead_seal_sector(ssec, NFS2_AEAD_NONCE, &mut snap_buf);
            dev.write_sector(lsec, &live_buf)?;
            dev.write_sector(ssec, &snap_buf)?;
        }

        let mut name_buf = [0u8; NFS2_NAME_LEN];
        let nlen = name.len().min(NFS2_NAME_LEN);
        name_buf[..nlen].copy_from_slice(&name.as_bytes()[..nlen]);

        self.inodes[slot_idx] = Nfs2Inode {
            in_use: true,
            dir,
            name: name_buf,
            name_len: nlen as u8,
            owner_pkg_id: owner_pkg.map(|p| p.0).unwrap_or(0),
            live_start_sector: live_start,
            snap_start_sector: snap_start,
            live_blocks: blocks as u8,
            snap_blocks: blocks as u8,
            data_len: len as u32,
            snap_len: len as u32,
            dirty_since_snapshot: false,
        };
        self.flush_metadata(dev)?;
        self.write_journal(dev, false, slot_idx as u8)?;
        Ok(blocks)
    }

    /// Mutates a file's multi-block live extent (AEAD-sealed) while leaving its CoW snapshot intact!
    pub fn write_live_cow<B: BlockBackend>(
        &mut self,
        dev: &mut B,
        dir: NfsDirId,
        name: &str,
        data: &[u8],
    ) -> Result<usize, BlkError> {
        let idx = self.find_index(dir, name).ok_or(BlkError::SectorOutOfRange)?;
        let len = data.len().min(NFS2_MAX_FILE_BYTES);
        let blocks = blocks_needed(len);
        let live_start = self.inodes[idx].live_start_sector;

        self.write_journal(dev, true, idx as u8)?;
        for b in 0..blocks {
            let off = b * AEAD_MAX_PAYLOAD;
            let end = (off + AEAD_MAX_PAYLOAD).min(len);
            let mut sec_buf = [0u8; SECTOR_SIZE];
            if off < end {
                sec_buf[..end - off].copy_from_slice(&data[off..end]);
            }
            let lsec = u64::from(live_start + b as u32);
            keystore::aead_seal_sector(lsec, NFS2_AEAD_NONCE, &mut sec_buf);
            dev.write_sector(lsec, &sec_buf)?;
        }

        self.inodes[idx].live_blocks = blocks as u8;
        self.inodes[idx].data_len = len as u32;
        self.inodes[idx].dirty_since_snapshot = true;
        self.flush_metadata(dev)?;
        self.write_journal(dev, false, idx as u8)?;
        Ok(blocks)
    }

    /// Reads all blocks of a multi-sector file into `out`, verifying 128-bit AEAD on EVERY block!
    pub fn read_file<B: BlockBackend>(
        &self,
        dev: &mut B,
        dir: NfsDirId,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, BlkError> {
        let idx = self.find_index(dir, name).ok_or(BlkError::SectorOutOfRange)?;
        let inode = self.inodes[idx];
        let total_len = (inode.data_len as usize).min(out.len());
        let blocks = usize::from(inode.live_blocks).min(NFS2_MAX_BLOCKS_PER_FILE);

        let mut sec_buf = [0u8; SECTOR_SIZE];
        let mut copied = 0usize;
        for b in 0..blocks {
            let lsec = u64::from(inode.live_start_sector + b as u32);
            dev.read_sector(lsec, &mut sec_buf)?;
            if !keystore::aead_open_sector(lsec, NFS2_AEAD_NONCE, &mut sec_buf) {
                return Err(BlkError::IntegrityTamperDetected);
            }
            let remain = total_len.saturating_sub(copied);
            let take = remain.min(AEAD_MAX_PAYLOAD);
            if take > 0 {
                out[copied..copied + take].copy_from_slice(&sec_buf[..take]);
                copied += take;
            }
        }
        Ok(copied)
    }

    /// Restores every dirty OR AEAD-tampered user file (`owner_pkg_id == 0`) across ALL blocks from its snapshot!
    pub fn rollback_user_files<B: BlockBackend>(&mut self, dev: &mut B) -> Result<usize, BlkError> {
        let mut restored = 0usize;
        let mut sec_buf = [0u8; SECTOR_SIZE];

        for inode in &mut self.inodes {
            if !inode.in_use || inode.owner_pkg_id != 0 {
                continue;
            }
            let mut needs_rollback = inode.dirty_since_snapshot;
            if !needs_rollback {
                let lblocks = usize::from(inode.live_blocks).min(NFS2_MAX_BLOCKS_PER_FILE);
                for b in 0..lblocks {
                    let lsec = u64::from(inode.live_start_sector + b as u32);
                    dev.read_sector(lsec, &mut sec_buf)?;
                    if !keystore::aead_open_sector(lsec, NFS2_AEAD_NONCE, &mut sec_buf) {
                        needs_rollback = true;
                        break;
                    }
                }
            }
            if !needs_rollback {
                continue;
            }

            let sblocks = usize::from(inode.snap_blocks).min(NFS2_MAX_BLOCKS_PER_FILE);
            for b in 0..sblocks {
                let ssec = u64::from(inode.snap_start_sector + b as u32);
                let lsec = u64::from(inode.live_start_sector + b as u32);
                dev.read_sector(ssec, &mut sec_buf)?;
                if !keystore::aead_open_sector(ssec, NFS2_AEAD_NONCE, &mut sec_buf) {
                    return Err(BlkError::IntegrityTamperDetected);
                }
                keystore::aead_seal_sector(lsec, NFS2_AEAD_NONCE, &mut sec_buf);
                dev.write_sector(lsec, &sec_buf)?;
            }
            inode.live_blocks = inode.snap_blocks;
            inode.data_len = inode.snap_len;
            inode.dirty_since_snapshot = false;
            restored += 1;
        }

        if restored > 0 {
            self.flush_metadata(dev)?;
        }
        Ok(restored)
    }

    pub fn inodes(&self) -> &[Nfs2Inode; NFS2_MAX_FILES] {
        &self.inodes
    }

    pub fn count_in_dir(&self, dir: NfsDirId) -> usize {
        self.inodes.iter().filter(|i| i.in_use && i.dir == dir).count()
    }

    pub fn find_inode(&self, dir: NfsDirId, name: &str) -> Option<Nfs2Inode> {
        self.find_index(dir, name).map(|idx| self.inodes[idx])
    }

    fn find_index(&self, dir: NfsDirId, name: &str) -> Option<usize> {
        self.inodes
            .iter()
            .position(|i| i.in_use && i.dir == dir && i.name_str() == name)
    }

    fn write_journal<B: BlockBackend>(
        &self,
        dev: &mut B,
        in_progress: bool,
        slot_idx: u8,
    ) -> Result<(), BlkError> {
        let mut sec = [0u8; SECTOR_SIZE];
        sec[0..4].copy_from_slice(&NFS2_JOURNAL_MAGIC);
        sec[4] = if in_progress { 1 } else { 0 };
        sec[5] = slot_idx;
        dev.write_sector(NFS2_JOURNAL_SECTOR, &sec)
    }

    fn flush_metadata<B: BlockBackend>(&self, dev: &mut B) -> Result<(), BlkError> {
        let mut super_sec = [0u8; SECTOR_SIZE];
        super_sec[0..4].copy_from_slice(&NFS2_MAGIC);
        let active = self.inodes.iter().filter(|i| i.in_use).count() as u16;
        super_sec[4..6].copy_from_slice(&active.to_le_bytes());
        dev.write_sector(NFS2_SUPER_SECTOR, &super_sec)?;

        for page in 0..2usize {
            let mut sec = [0u8; SECTOR_SIZE];
            for slot in 0..INODES_PER_SECTOR {
                let idx = page * INODES_PER_SECTOR + slot;
                let e = &self.inodes[idx];
                let off = slot * INODE_BYTES;
                sec[off] = if e.in_use { 1 } else { 0 };
                sec[off + 1] = e.dir as u8;
                sec[off + 2] = e.name_len;
                sec[off + 3] = if e.dirty_since_snapshot { 1 } else { 0 };
                sec[off + 4] = e.live_blocks;
                sec[off + 5] = e.snap_blocks;
                sec[off + 8..off + 12].copy_from_slice(&e.owner_pkg_id.to_le_bytes());
                sec[off + 12..off + 16].copy_from_slice(&e.live_start_sector.to_le_bytes());
                sec[off + 16..off + 20].copy_from_slice(&e.snap_start_sector.to_le_bytes());
                sec[off + 20..off + 24].copy_from_slice(&e.data_len.to_le_bytes());
                sec[off + 24..off + 28].copy_from_slice(&e.snap_len.to_le_bytes());
                sec[off + 28..off + 28 + NFS2_NAME_LEN].copy_from_slice(&e.name);
            }
            dev.write_sector(NFS2_INODE_BASE_SECTOR + page as u64, &sec)?;
        }
        Ok(())
    }

    fn load_inodes<B: BlockBackend>(&mut self, dev: &mut B) -> Result<(), BlkError> {
        for page in 0..2usize {
            let mut sec = [0u8; SECTOR_SIZE];
            dev.read_sector(NFS2_INODE_BASE_SECTOR + page as u64, &mut sec)?;
            for slot in 0..INODES_PER_SECTOR {
                let idx = page * INODES_PER_SECTOR + slot;
                let off = slot * INODE_BYTES;
                let mut name = [0u8; NFS2_NAME_LEN];
                name.copy_from_slice(&sec[off + 28..off + 28 + NFS2_NAME_LEN]);
                self.inodes[idx] = Nfs2Inode {
                    in_use: sec[off] != 0,
                    dir: NfsDirId::from_u8(sec[off + 1]),
                    name,
                    name_len: sec[off + 2],
                    dirty_since_snapshot: sec[off + 3] != 0,
                    live_blocks: sec[off + 4],
                    snap_blocks: sec[off + 5],
                    owner_pkg_id: u32::from_le_bytes([
                        sec[off + 8],
                        sec[off + 9],
                        sec[off + 10],
                        sec[off + 11],
                    ]),
                    live_start_sector: u32::from_le_bytes([
                        sec[off + 12],
                        sec[off + 13],
                        sec[off + 14],
                        sec[off + 15],
                    ]),
                    snap_start_sector: u32::from_le_bytes([
                        sec[off + 16],
                        sec[off + 17],
                        sec[off + 18],
                        sec[off + 19],
                    ]),
                    data_len: u32::from_le_bytes([
                        sec[off + 20],
                        sec[off + 21],
                        sec[off + 22],
                        sec[off + 23],
                    ]),
                    snap_len: u32::from_le_bytes([
                        sec[off + 24],
                        sec[off + 25],
                        sec[off + 26],
                        sec[off + 27],
                    ]),
                };
            }
        }
        Ok(())
    }
}

const fn blocks_needed(len: usize) -> usize {
    if len == 0 {
        1
    } else {
        let b = len.div_ceil(AEAD_MAX_PAYLOAD);
        if b > NFS2_MAX_BLOCKS_PER_FILE {
            NFS2_MAX_BLOCKS_PER_FILE
        } else {
            b
        }
    }
}
