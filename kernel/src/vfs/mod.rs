//! Stage-2 in-memory CoW VFS and Stage-12 persistent `VirtIO-Blk` `NitrogenFS`.

pub mod android_ios_storage;
pub mod ndb;
pub mod nitrogenfs;
pub mod nitrogenfs_v2;
pub mod nitrogenfs_v3;
pub mod spotlight;

use crate::security::policy::ProtectedPathClass;

/*
 Jadi Gini ini dibawah ini adalah VFS (Virtual File System) mini untuk NitrogenOS yang punya
 fitur sakti: Copy-on-Write (CoW) Snapshot otomatis untuk data penting pengguna (Foto, Dokumen,
 Keystore). Jadi kalau ada aplikasi crack/ransomware yang sempat nge-overwrite file sebelum
 atau tepat saat tertangkap AI Security Guard, file aslinya bisa langsung di-rollback 100% utuh!

 NOTE: Ini masih in-memory fixed array (maks 32 file, 256 byte/file) karena driver disk NVMe/UFS
       dan filesystem blok nyata belum dibuat di Stage-2 ini.
 FUTURE FIX: Pindahkan backend storage ke driver block UFS/VirtIO-Blk dengan CoW B-Tree/extent
             asli supaya bisa melindungi gigabyte foto & dokumen user.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

pub const MAX_VFS_FILES: usize = 32;
pub const MAX_FILE_NAME_LEN: usize = 32;
pub const MAX_FILE_CONTENT_LEN: usize = 256;

/// Errors emitted by the Stage-2 VFS layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsError {
    StorageFull,
    DuplicateFileId(u32),
    FileNotFound(u32),
    NameTooLong,
    PayloadTooLarge,
}

/// Fixed-capacity in-memory file node with an embedded CoW anti-ransomware snapshot buffer.
#[derive(Debug, Clone, Copy)]
pub struct VfsFile {
    pub id: u32,
    name: [u8; MAX_FILE_NAME_LEN],
    name_len: usize,
    pub domain: ProtectedPathClass,
    content: [u8; MAX_FILE_CONTENT_LEN],
    content_len: usize,
    has_snapshot: bool,
    snapshot: [u8; MAX_FILE_CONTENT_LEN],
    snapshot_len: usize,
    dirty_since_snapshot: bool,
}

impl VfsFile {
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("<invalid-utf8>")
    }

    pub fn data(&self) -> &[u8] {
        &self.content[..self.content_len]
    }

    pub const fn is_dirty(&self) -> bool {
        self.dirty_since_snapshot
    }

    pub const fn has_snapshot(&self) -> bool {
        self.has_snapshot
    }
}

/// Minimalist VFS manager supporting automatic CoW snapshots and instant domain rollback.
pub struct NitrogenVfs {
    files: [Option<VfsFile>; MAX_VFS_FILES],
    file_count: usize,
}

impl NitrogenVfs {
    pub const fn new() -> Self {
        Self {
            files: [None; MAX_VFS_FILES],
            file_count: 0,
        }
    }

    /// Creates a file and automatically captures an initial pristine snapshot for protected domains.
    pub fn create_file(
        &mut self,
        id: u32,
        name: &str,
        domain: ProtectedPathClass,
        initial_data: &[u8],
    ) -> Result<(), VfsError> {
        if self.find_file(id).is_some() {
            return Err(VfsError::DuplicateFileId(id));
        }
        if name.len() > MAX_FILE_NAME_LEN {
            return Err(VfsError::NameTooLong);
        }
        if initial_data.len() > MAX_FILE_CONTENT_LEN {
            return Err(VfsError::PayloadTooLarge);
        }

        let slot = self
            .files
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(VfsError::StorageFull)?;

        let mut name_buf = [0u8; MAX_FILE_NAME_LEN];
        name_buf[..name.len()].copy_from_slice(name.as_bytes());

        let mut content_buf = [0u8; MAX_FILE_CONTENT_LEN];
        content_buf[..initial_data.len()].copy_from_slice(initial_data);

        let auto_snapshot = matches!(
            domain,
            ProtectedPathClass::UserPhotosAndDocs | ProtectedPathClass::Keystore
        );

        let mut snapshot_buf = [0u8; MAX_FILE_CONTENT_LEN];
        if auto_snapshot {
            snapshot_buf[..initial_data.len()].copy_from_slice(initial_data);
        }

        *slot = Some(VfsFile {
            id,
            name: name_buf,
            name_len: name.len(),
            domain,
            content: content_buf,
            content_len: initial_data.len(),
            has_snapshot: auto_snapshot,
            snapshot: snapshot_buf,
            snapshot_len: if auto_snapshot { initial_data.len() } else { 0 },
            dirty_since_snapshot: false,
        });
        self.file_count += 1;
        Ok(())
    }

    pub fn find_file(&self, id: u32) -> Option<&VfsFile> {
        self.files
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|file| file.id == id)
    }

    fn find_file_mut(&mut self, id: u32) -> Option<&mut VfsFile> {
        self.files
            .iter_mut()
            .filter_map(|slot| slot.as_mut())
            .find(|file| file.id == id)
    }

    /// Reads the live bytes of a file.
    pub fn read_file(&self, id: u32) -> Result<&[u8], VfsError> {
        self.find_file(id)
            .map(VfsFile::data)
            .ok_or(VfsError::FileNotFound(id))
    }

    /// Writes new bytes to a file, preserving its pre-mutation Copy-on-Write snapshot first.
    pub fn write_file_cow(&mut self, id: u32, new_data: &[u8]) -> Result<(), VfsError> {
        if new_data.len() > MAX_FILE_CONTENT_LEN {
            return Err(VfsError::PayloadTooLarge);
        }
        let file = self.find_file_mut(id).ok_or(VfsError::FileNotFound(id))?;

        /*
         CONTOH KODE LAMA / TANPA COW SNAPSHOT (DIKOMEN BUAT BELAJAR):
         // file.content[..new_data.len()].copy_from_slice(new_data);
         // file.content_len = new_data.len();
         //
         // KENAPA INI GAGAL MELINDUNGI USER DARI RANSOMWARE:
         // Kalau langsung timpa `file.content` tanpa menyimpan salinan `snapshot` dulu,
         // begitu ransomware terlanjur mengenkripsi 1-2 file pertama sebelum ambang deteksi
         // tercapai, data asli user langsung hilang permanen! Dengan CoW di bawah ini,
         // salinan bersih disimpan dulu sebelum byte pertama diubah.
         */
        if !file.has_snapshot {
            file.snapshot[..file.content_len].copy_from_slice(&file.content[..file.content_len]);
            file.snapshot_len = file.content_len;
            file.has_snapshot = true;
        }

        file.content[..new_data.len()].copy_from_slice(new_data);
        file.content_len = new_data.len();
        file.dirty_since_snapshot = true;
        Ok(())
    }

    /// Promotes a verified benign write into the new clean snapshot baseline.
    pub fn commit_snapshot(&mut self, id: u32) -> Result<(), VfsError> {
        let file = self.find_file_mut(id).ok_or(VfsError::FileNotFound(id))?;
        file.snapshot[..file.content_len].copy_from_slice(&file.content[..file.content_len]);
        file.snapshot_len = file.content_len;
        file.has_snapshot = true;
        file.dirty_since_snapshot = false;
        Ok(())
    }

    /// Restores every modified file in protected user domains (`UserPhotosAndDocs`, `Keystore`)
    /// back to its clean Copy-on-Write snapshot after an AI Security Guard ransomware halt.
    pub fn rollback_protected_domains(&mut self) -> usize {
        let mut restored = 0usize;
        for file in self.files.iter_mut().flatten() {
            let is_protected = matches!(
                file.domain,
                ProtectedPathClass::UserPhotosAndDocs | ProtectedPathClass::Keystore
            );
            if is_protected && file.has_snapshot && file.dirty_since_snapshot {
                file.content[..file.snapshot_len]
                    .copy_from_slice(&file.snapshot[..file.snapshot_len]);
                file.content_len = file.snapshot_len;
                file.dirty_since_snapshot = false;
                restored += 1;
            }
        }
        restored
    }

    pub const fn file_count(&self) -> usize {
        self.file_count
    }
}
