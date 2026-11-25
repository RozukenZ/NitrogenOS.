//! Stage-12 Persistent Copy-on-Write Filesystem (`NitrogenFS`) backed directly by `VirtIO-Blk`.

use crate::drivers::virtio_blk::{self, BlkError, SECTOR_SIZE};
use crate::pkg::PackageId;
use crate::security::keystore;

const NFS_KEYSTORE_NONCE: u32 = 0x4E46_5332; // "NFS2"
pub const NFS_FLAG_EL1_ENCRYPTED: u8 = 0x01;
/// Stage-22: Sector carries a 128-bit AEAD authentication tag (`bytes 496..512`) for tamper detection!
pub const NFS_FLAG_AEAD_AUTH: u8 = 0x02;

/*
 Akhirnya VFS CoW anti-ransomware NitrogenOS tidak cuma hidup di RAM saja, tapi langsung
 nempel di disk persisten (`target\nitrogen-storage.img` lewat `VirtIO-Blk`)!
 Layout disk `NitrogenFS` v1 (super ringan & deterministik):
 - Sektor 2 (`NFS_SUPER_SECTOR`): Superblock + indeks 4 file (`magic = "NFS1"`), masing-masing
   menyimpan nama, `owner_pkg_id` (0 = file milik User/Sistem, >0 = file buatan aplikasi!),
   nomor sektor data live, nomor sektor snapshot CoW bersih, panjang byte, dan flag `dirty`.
 - Sektor 3..10: Pasangan `(live_sector, snapshot_sector)` untuk tiap file!
 Begitu ada ransomware yang merusak file milik user di disk nyata, `rollback_user_files()`
 langsung menyalin ulang sektor snapshot bersih ke sektor live — datanya awet tembus reboot!

 NOTE: Menggunakan trait `BlockBackend` supaya kode yang sama persis bisa jalan di `VirtIO-Blk`
       nyata di QEMU ARM64 maupun di mock disk in-memory pada host unit test.
 FUTURE FIX: Perluas jadi B-Tree multi-sektor + enkripsi per-file berbasis Keystore hardware.
                "Filesystem CoW tembus reboot!"
                                                    - 20/11/2026: RozukenZ
 */

pub const NFS_MAGIC: [u8; 4] = *b"NFS1";
pub const NFS_SUPER_SECTOR: u64 = 2;
pub const NFS_MAX_FILES: usize = 4;
pub const NFS_NAME_LEN: usize = 24;
const ENTRY_BYTES: usize = 48;

/// Abstract 512-byte sector backend (implemented by real `VirtIO-Blk` and host test RAM disk).
pub trait BlockBackend {
    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlkError>;
    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), BlkError>;
}

/// Real QEMU ARM64 `VirtIO-Blk` backend adapter.
pub struct VirtioBlkBackend;

impl BlockBackend for VirtioBlkBackend {
    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), BlkError> {
        virtio_blk::read_sector(sector, out)
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), BlkError> {
        virtio_blk::write_sector(sector, data)
    }
}

/// On-disk metadata entry for one persistent CoW file in `NitrogenFS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfsEntry {
    pub in_use: bool,
    pub name: [u8; NFS_NAME_LEN],
    pub name_len: u8,
    /// `0` = User/System owned (protected by Permission Prompt + CoW Rollback);
    /// `>0` = Created by that `PackageId` (fast-path own-data access!).
    pub owner_pkg_id: u32,
    pub live_sector: u32,
    pub snapshot_sector: u32,
    pub data_len: u16,
    pub snapshot_len: u16,
    pub dirty_since_snapshot: bool,
    /// Stage-15: `true` when both live & snapshot sectors are transparently encrypted via EL1 Keystore.
    pub encrypted: bool,
    /// Stage-22: `true` when sectors carry a 128-bit AEAD MAC tag (`bytes 496..512`) rejecting disk tampering!
    pub aead_authenticated: bool,
}

impl NfsEntry {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            name: [0u8; NFS_NAME_LEN],
            name_len: 0,
            owner_pkg_id: 0,
            live_sector: 0,
            snapshot_sector: 0,
            data_len: 0,
            snapshot_len: 0,
            dirty_since_snapshot: false,
            encrypted: false,
            aead_authenticated: false,
        }
    }

    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(NFS_NAME_LEN);
        core::str::from_utf8(&self.name[..len]).unwrap_or("<bad-utf8>")
    }

    /// Returns `true` if `caller` is the creator/owner of this file (eligible for minimal-compute fast path).
    pub const fn is_owned_by(&self, caller: PackageId) -> bool {
        self.owner_pkg_id != 0 && self.owner_pkg_id == caller.0
    }
}

/// Persistent Copy-on-Write filesystem driver (`NitrogenFS` v1).
pub struct NitrogenFs {
    entries: [NfsEntry; NFS_MAX_FILES],
}

impl NitrogenFs {
    pub const fn new() -> Self {
        Self {
            entries: [NfsEntry::empty(); NFS_MAX_FILES],
        }
    }

    /// Mounts existing `NitrogenFS` from sector #2 or formats a fresh superblock if blank.
    pub fn mount_or_format<B: BlockBackend>(&mut self, dev: &mut B) -> Result<bool, BlkError> {
        let mut super_sec = [0u8; SECTOR_SIZE];
        dev.read_sector(NFS_SUPER_SECTOR, &mut super_sec)?;
        if super_sec[0..4] == NFS_MAGIC {
            self.decode_superblock(&super_sec);
            return Ok(true); // Mounted existing persistent filesystem!
        }

        self.entries = [NfsEntry::empty(); NFS_MAX_FILES];
        self.flush_superblock(dev)?;
        Ok(false) // Newly formatted
    }

    /// Creates or overwrites a clean baseline file on disk with both live & CoW snapshot sectors.
    pub fn create_file<B: BlockBackend>(
        &mut self,
        dev: &mut B,
        name: &str,
        owner_pkg: Option<PackageId>,
        data: &[u8],
    ) -> Result<(), BlkError> {
        let data_len = data.len().min(keystore::AEAD_MAX_PAYLOAD);
        let slot_idx = self
            .find_index(name)
            .or_else(|| self.entries.iter().position(|e| !e.in_use))
            .ok_or(BlkError::SectorOutOfRange)?;

        let live_sec = (NFS_SUPER_SECTOR as u32) + 1 + (slot_idx as u32) * 2;
        let snap_sec = live_sec + 1;

        let mut live_buf = [0u8; SECTOR_SIZE];
        live_buf[..data_len].copy_from_slice(&data[..data_len]);
        let mut snap_buf = live_buf;

        // Stage-22: Enkripsi + segel tag otentikasi AEAD 128-bit pada sektor live & snapshot!
        // [Catatan Belajar] Sebelumnya `xor_keystream_in_place` hanya mengenkripsi tanpa MAC tag,
        // jadi kalau ada 1 bit korup/diubah di disk, `read_file` tak bisa mendeteksinya!
        // keystore::xor_keystream_in_place(u64::from(live_sec), NFS_KEYSTORE_NONCE, &mut live_buf);
        keystore::aead_seal_sector(u64::from(live_sec), NFS_KEYSTORE_NONCE, &mut live_buf);
        keystore::aead_seal_sector(u64::from(snap_sec), NFS_KEYSTORE_NONCE, &mut snap_buf);
        dev.write_sector(u64::from(live_sec), &live_buf)?;
        dev.write_sector(u64::from(snap_sec), &snap_buf)?;

        let mut name_buf = [0u8; NFS_NAME_LEN];
        let nlen = name.len().min(NFS_NAME_LEN);
        name_buf[..nlen].copy_from_slice(&name.as_bytes()[..nlen]);

        self.entries[slot_idx] = NfsEntry {
            in_use: true,
            name: name_buf,
            name_len: nlen as u8,
            owner_pkg_id: owner_pkg.map(|p| p.0).unwrap_or(0),
            live_sector: live_sec,
            snapshot_sector: snap_sec,
            data_len: data_len as u16,
            snapshot_len: data_len as u16,
            dirty_since_snapshot: false,
            encrypted: true,
            aead_authenticated: true,
        };
        self.flush_superblock(dev)
    }

    /// Mutates a file's live disk sector (AEAD-sealed in EL1) while leaving its CoW snapshot untouched!
    pub fn write_live_cow<B: BlockBackend>(
        &mut self,
        dev: &mut B,
        name: &str,
        data: &[u8],
    ) -> Result<(), BlkError> {
        let idx = self.find_index(name).ok_or(BlkError::SectorOutOfRange)?;
        let data_len = data.len().min(keystore::AEAD_MAX_PAYLOAD);
        let mut sec_buf = [0u8; SECTOR_SIZE];
        sec_buf[..data_len].copy_from_slice(&data[..data_len]);

        let live_sec = self.entries[idx].live_sector;
        keystore::aead_seal_sector(u64::from(live_sec), NFS_KEYSTORE_NONCE, &mut sec_buf);
        dev.write_sector(u64::from(live_sec), &sec_buf)?;
        self.entries[idx].data_len = data_len as u16;
        self.entries[idx].dirty_since_snapshot = true;
        self.entries[idx].encrypted = true;
        self.entries[idx].aead_authenticated = true;
        self.flush_superblock(dev)
    }

    /// Reads a file's live bytes from persistent disk, verifying its 128-bit AEAD tag before decryption!
    pub fn read_file<B: BlockBackend>(
        &self,
        dev: &mut B,
        name: &str,
        out: &mut [u8; SECTOR_SIZE],
    ) -> Result<usize, BlkError> {
        let idx = self.find_index(name).ok_or(BlkError::SectorOutOfRange)?;
        let entry = self.entries[idx];
        dev.read_sector(u64::from(entry.live_sector), out)?;
        if entry.aead_authenticated {
            if !keystore::aead_open_sector(u64::from(entry.live_sector), NFS_KEYSTORE_NONCE, out) {
                return Err(BlkError::IntegrityTamperDetected);
            }
        } else if entry.encrypted {
            keystore::xor_keystream_in_place(u64::from(entry.live_sector), NFS_KEYSTORE_NONCE, out);
        }
        Ok(usize::from(entry.data_len))
    }

    /// Restores every corrupted or tampered user-owned (`owner_pkg_id == 0`) file from its CoW snapshot!
    pub fn rollback_user_files<B: BlockBackend>(&mut self, dev: &mut B) -> Result<usize, BlkError> {
        let mut restored = 0usize;
        let mut buf = [0u8; SECTOR_SIZE];

        for entry in &mut self.entries {
            if entry.in_use && entry.owner_pkg_id == 0 {
                // Roll back if marked dirty OR if live sector fails Stage-22 AEAD tamper verification!
                let mut needs_rollback = entry.dirty_since_snapshot;
                if !needs_rollback && entry.aead_authenticated {
                    dev.read_sector(u64::from(entry.live_sector), &mut buf)?;
                    if !keystore::aead_open_sector(
                        u64::from(entry.live_sector),
                        NFS_KEYSTORE_NONCE,
                        &mut buf,
                    ) {
                        needs_rollback = true;
                    }
                }
                if !needs_rollback {
                    continue;
                }

                dev.read_sector(u64::from(entry.snapshot_sector), &mut buf)?;
                if entry.aead_authenticated {
                    if !keystore::aead_open_sector(
                        u64::from(entry.snapshot_sector),
                        NFS_KEYSTORE_NONCE,
                        &mut buf,
                    ) {
                        return Err(BlkError::IntegrityTamperDetected);
                    }
                    keystore::aead_seal_sector(
                        u64::from(entry.live_sector),
                        NFS_KEYSTORE_NONCE,
                        &mut buf,
                    );
                } else if entry.encrypted {
                    keystore::xor_keystream_in_place(
                        u64::from(entry.snapshot_sector),
                        NFS_KEYSTORE_NONCE,
                        &mut buf,
                    );
                    keystore::xor_keystream_in_place(
                        u64::from(entry.live_sector),
                        NFS_KEYSTORE_NONCE,
                        &mut buf,
                    );
                }
                dev.write_sector(u64::from(entry.live_sector), &buf)?;
                entry.data_len = entry.snapshot_len;
                entry.dirty_since_snapshot = false;
                restored += 1;
            }
        }
        if restored > 0 {
            self.flush_superblock(dev)?;
        }
        Ok(restored)
    }

    pub fn entries(&self) -> &[NfsEntry; NFS_MAX_FILES] {
        &self.entries
    }

    pub fn find_entry(&self, name: &str) -> Option<NfsEntry> {
        self.find_index(name).map(|i| self.entries[i])
    }

    fn find_index(&self, name: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.in_use && e.name_str() == name)
    }

    fn flush_superblock<B: BlockBackend>(&self, dev: &mut B) -> Result<(), BlkError> {
        let mut sec = [0u8; SECTOR_SIZE];
        sec[0..4].copy_from_slice(&NFS_MAGIC);
        for (idx, e) in self.entries.iter().enumerate() {
            let off = 16 + idx * ENTRY_BYTES;
            sec[off] = if e.in_use { 1 } else { 0 };
            sec[off + 1] = e.name_len;
            sec[off + 2] = if e.dirty_since_snapshot { 1 } else { 0 };
            let mut flags = 0u8;
            if e.encrypted {
                flags |= NFS_FLAG_EL1_ENCRYPTED;
            }
            if e.aead_authenticated {
                flags |= NFS_FLAG_AEAD_AUTH;
            }
            sec[off + 3] = flags;
            sec[off + 4..off + 8].copy_from_slice(&e.owner_pkg_id.to_le_bytes());
            sec[off + 8..off + 12].copy_from_slice(&e.live_sector.to_le_bytes());
            sec[off + 12..off + 16].copy_from_slice(&e.snapshot_sector.to_le_bytes());
            sec[off + 16..off + 18].copy_from_slice(&e.data_len.to_le_bytes());
            sec[off + 18..off + 20].copy_from_slice(&e.snapshot_len.to_le_bytes());
            sec[off + 20..off + 20 + NFS_NAME_LEN].copy_from_slice(&e.name);
        }
        dev.write_sector(NFS_SUPER_SECTOR, &sec)
    }

    fn decode_superblock(&mut self, sec: &[u8; SECTOR_SIZE]) {
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            let off = 16 + idx * ENTRY_BYTES;
            let in_use = sec[off] != 0;
            let name_len = sec[off + 1];
            let dirty = sec[off + 2] != 0;
            let encrypted = (sec[off + 3] & NFS_FLAG_EL1_ENCRYPTED) != 0;
            let aead_authenticated = (sec[off + 3] & NFS_FLAG_AEAD_AUTH) != 0;
            let owner_pkg_id =
                u32::from_le_bytes([sec[off + 4], sec[off + 5], sec[off + 6], sec[off + 7]]);
            let live_sector =
                u32::from_le_bytes([sec[off + 8], sec[off + 9], sec[off + 10], sec[off + 11]]);
            let snapshot_sector =
                u32::from_le_bytes([sec[off + 12], sec[off + 13], sec[off + 14], sec[off + 15]]);
            let data_len = u16::from_le_bytes([sec[off + 16], sec[off + 17]]);
            let snapshot_len = u16::from_le_bytes([sec[off + 18], sec[off + 19]]);
            let mut name = [0u8; NFS_NAME_LEN];
            name.copy_from_slice(&sec[off + 20..off + 20 + NFS_NAME_LEN]);

            *slot = NfsEntry {
                in_use,
                name,
                name_len,
                owner_pkg_id,
                live_sector,
                snapshot_sector,
                data_len,
                snapshot_len,
                dirty_since_snapshot: dirty,
                encrypted,
                aead_authenticated,
            };
        }
    }
}
