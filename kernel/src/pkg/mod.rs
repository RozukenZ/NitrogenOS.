//! Stage-3 Open-Ecosystem Package Registry, Stage-53 `.app` Bundles, & Real Force-Purge Executor.

pub mod app_bundle;
pub mod store;

use crate::security::policy::{BinaryOrigin, ProcessId};

/*
 Jadi Gini ini dibawah ini adalah Package Registry untuk NitrogenOS yang ngewujudin dua misi
 utama kita sekaligus:
 1. BEBAS SEPERTI ANDROID: User bebas install aplikasi `Sideloaded` maupun `UnknownUnsigned`
    tanpa ditolak ekosistem atau dipaksa lewat 1 toko resmi saja.
 2. FORCE PURGE REAL-TIME: Begitu AI Security Guard menangkap aplikasi tersebut melakukan
    ransomware/trojan/spyware, `force_purge_by_pid()` langsung mencabut semua kapabilitas,
    menghapus jejak biner (footprint = 0), dan memutus PID-nya permanen!

 NOTE: Ini masih registry in-memory (maks 32 paket) untuk menguji lifecycle install -> bind PID
       -> force purge tanpa filesystem APK/ELF parser fisik dulu.
 FUTURE FIX: Integrasikan dengan parser paket `.npk` (Nitrogen Package) & unlink biner nyata
             di partisi `/apps` saat driver storage UFS/VirtIO-Blk sudah siap.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

pub const MAX_PACKAGES: usize = 32;
pub const MAX_PKG_NAME_LEN: usize = 32;

/// Capability bitflags granted to installed applications.
pub const CAP_STORAGE_READ: u32 = 1 << 0;
pub const CAP_STORAGE_WRITE: u32 = 1 << 1;
pub const CAP_NETWORK: u32 = 1 << 2;
pub const CAP_BACKGROUND: u32 = 1 << 3;
pub const CAP_DEFAULT_APP: u32 = CAP_STORAGE_READ | CAP_STORAGE_WRITE | CAP_NETWORK;

/// Strongly-typed installed application package identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct PackageId(pub u32);

/// Lifecycle status of an installed package in NitrogenOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PackageStatus {
    Installed = 0,
    Running = 1,
    Quarantined = 2,
    ForcePurged = 3,
}

/// Errors emitted by [`PackageRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageError {
    RegistryFull,
    DuplicatePackageId(PackageId),
    PackageNotFound(PackageId),
    NameTooLong,
    CannotBindPurgedPackage(PackageId),
}

/// Metadata record for a single installed application or module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppPackage {
    pub id: PackageId,
    name: [u8; MAX_PKG_NAME_LEN],
    name_len: usize,
    pub origin: BinaryOrigin,
    pub status: PackageStatus,
    pub bound_pid: Option<ProcessId>,
    pub capabilities_mask: u32,
    pub binary_bytes_footprint: usize,
}

impl AppPackage {
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("<invalid-utf8>")
    }
}

/// Summary returned when a malicious package is forcibly erased by the AI Security Guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgedPackageInfo {
    pub package_id: PackageId,
    pub wiped_bytes: usize,
    pub revoked_capabilities_mask: u32,
}

/// Fixed-capacity open package registry supporting unrestricted sideloading and instant purge.
pub struct PackageRegistry {
    packages: [Option<AppPackage>; MAX_PACKAGES],
    count: usize,
}

impl PackageRegistry {
    pub const fn new() -> Self {
        Self {
            packages: [None; MAX_PACKAGES],
            count: 0,
        }
    }

    /// Installs any package (`VerifiedStore`, `Sideloaded`, or `UnknownUnsigned`) without gatekeeping.
    pub fn install_package(
        &mut self,
        id: PackageId,
        name: &str,
        origin: BinaryOrigin,
        binary_bytes_footprint: usize,
        capabilities_mask: u32,
    ) -> Result<(), PackageError> {
        if self.get(id).is_some() {
            return Err(PackageError::DuplicatePackageId(id));
        }
        if name.len() > MAX_PKG_NAME_LEN {
            return Err(PackageError::NameTooLong);
        }

        let slot = self
            .packages
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(PackageError::RegistryFull)?;

        /*
         CONTOH KEBIJAKAN TERTUTUP ALA ECOSYSTEM LOCK-IN (DIKOMEN BUAT BELAJAR):
         // if matches!(origin, BinaryOrigin::Sideloaded | BinaryOrigin::UnknownUnsigned) {
         //     return Err(PackageError::UnauthorizedStoreOrigin);
         // }
         //
         // KENAPA TIDAK DIPAKAI DI NITROGENOS:
         // Misi NitrogenOS adalah bebas seperti Android (user boleh install sideload/APK apapun),
         // sementara proteksinya dilakukan lewat AI Security Guard berbasis perilaku saat runtime,
         // bukan memblokir kebebasan user di pintu instalasi!
         */
        let mut name_buf = [0u8; MAX_PKG_NAME_LEN];
        name_buf[..name.len()].copy_from_slice(name.as_bytes());

        *slot = Some(AppPackage {
            id,
            name: name_buf,
            name_len: name.len(),
            origin,
            status: PackageStatus::Installed,
            bound_pid: None,
            capabilities_mask,
            binary_bytes_footprint,
        });
        self.count += 1;
        Ok(())
    }

    /// Binds a newly launched process ID (`pid`) to an installed, non-purged package.
    pub fn bind_process(&mut self, id: PackageId, pid: ProcessId) -> Result<(), PackageError> {
        let pkg = self.get_mut(id).ok_or(PackageError::PackageNotFound(id))?;
        if matches!(
            pkg.status,
            PackageStatus::ForcePurged | PackageStatus::Quarantined
        ) {
            return Err(PackageError::CannotBindPurgedPackage(id));
        }
        pkg.bound_pid = Some(pid);
        pkg.status = PackageStatus::Running;
        Ok(())
    }

    /// Forcibly wipes a malicious package linked to `pid`, revoking all capabilities
    /// while refusing to self-destruct `BinaryOrigin::SystemCore` packages.
    pub fn force_purge_by_pid(&mut self, pid: ProcessId) -> Option<PurgedPackageInfo> {
        for pkg in self.packages.iter_mut().flatten() {
            if pkg.bound_pid == Some(pid) {
                if pkg.origin == BinaryOrigin::SystemCore {
                    // Self-protection: core OS kernel components are never blindly wiped.
                    pkg.bound_pid = None;
                    pkg.status = PackageStatus::Quarantined;
                    return None;
                }
                let wiped_bytes = pkg.binary_bytes_footprint;
                let revoked_capabilities_mask = pkg.capabilities_mask;

                pkg.status = PackageStatus::ForcePurged;
                pkg.bound_pid = None;
                pkg.capabilities_mask = 0;
                pkg.binary_bytes_footprint = 0;

                return Some(PurgedPackageInfo {
                    package_id: pkg.id,
                    wiped_bytes,
                    revoked_capabilities_mask,
                });
            }
        }
        None
    }

    pub fn get(&self, id: PackageId) -> Option<&AppPackage> {
        self.packages
            .iter()
            .filter_map(|slot| slot.as_ref())
            .find(|pkg| pkg.id == id)
    }

    fn get_mut(&mut self, id: PackageId) -> Option<&mut AppPackage> {
        self.packages
            .iter_mut()
            .filter_map(|slot| slot.as_mut())
            .find(|pkg| pkg.id == id)
    }

    pub const fn total_packages(&self) -> usize {
        self.count
    }
}
