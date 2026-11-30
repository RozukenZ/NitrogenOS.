//! Stage-23 Per-PID ARM64 4 KiB `TTBR0_EL1` + ASID Address Space Isolation Manager!

use crate::mm::PAGE_SIZE;
use crate::security::policy::ProcessId;

/*
 Ini dia jawaban langsung untuk celah arsitektur #1 dari audit Stage-21:
 Sebelumnya kita hanya punya 2 slot EL0 statis (L2[2] & L2[3] 2 MiB) — belum ada isolasi alamat
 virtual 4 KiB per proses (`TTBR0_EL1` + ASID)!
 Sekarang `AsidAddressSpaceTable` mengelola hingga **16 ruang alamat EL0 independen**:
 - Tiap proses mendapat **ASID unik (`1..=16`)** yang langsung dikodekan ke bit `[63:48]`
   register hardware ARM64 **`TTBR0_EL1`** (sehingga pergantian konteks antar aplikasi tidak perlu
   membilas seluruh TLB — super cepat & hemat baterai!).
 - Tiap halaman 4 KiB membangun deskriptor L3 ARMv8 asli dengan penegakan **Strict W^X**:
   * `UserCode`: Read-Only + EL0-Executable (`AP=0b11`, `PXN=1`, `UXN=0`) — mustahil disuntik shellcode!
   * `UserData` / `UserStack`: Read-Write + Non-Executable (`AP=0b01`, `PXN=1`, `UXN=1`)!
 - Menolak otomatis setiap pemetaan yang mencoba menunjuk RAM Kernel EL1 (`0x4000_0000..0x403F_FFFF`)
   maupun tumpang tindih frame fisik dengan proses lain (`verify_disjoint_from`)!

 NOTE: Zero-heap `#![no_std]` fixed table; siap diikat langsung ke `msr ttbr0_el1` saat preemptive EL0!
 FUTURE FIX: Alokasikan L1/L2/L3 4 KiB page table nyata per PID dari `BitmapFrameAllocator` di Stage-24.
                "Tiap aplikasi terisolasi penuh lewat TTBR0 + ASID!"
                                                    - 21/11/2026: RozukenZ
 */

/*
 CATATAN AUDIT STAGE-83 (BATAS LAMA 16 HALAMAN = 64 KiB/APP — JANGAN DIPAKAI UNTUK APP BESAR!):
 `MAX_PAGES_PER_SPACE = 16` dipertahankan hanya untuk kompatibilitas backward unit test Stage-23..72.
 Seluruh aplikasi produksi multi-MB/multi-GiB WAJIB memakai `crate::mm::vmm::ProcessVmmSpace`
 (Stage-83: 4-Level HW Page Tables + Buddy 8 GiB + Demand Paging + mmap + CoW + zRAM Swap)!
 */
pub const MAX_PROCESS_SPACES: usize = 16;
pub const MAX_PAGES_PER_SPACE: usize = 16;

/*
 KODE LAMA STAGE-23..60 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const KERNEL_EL1_RAM_END: u64 = 0x4040_0000;
 // KENAPA DIPERLUAS DI STAGE-61:
 // Seluruh jendela 8 MiB Kernel EL1 (`0x4000_0000..0x407F_FFFF`) kini dilindungi dari mapping EL0!
 */
/*
 KODE LAMA STAGE-61..88 (JENDELA KERNEL 8 MiB — DIKOMEN BUAT CATATAN!):
 // pub const KERNEL_EL1_RAM_END: u64 = 0x4080_0000;
 // KENAPA DIPERLUAS DI STAGE-89:
 // Seluruh jendela **32 MiB Kernel EL1 (`0x4000_0000..0x41FF_FFFF`)** kini dilindungi dari mapping EL0!
 */
/// Protected EL1-only kernel RAM window (`0x4000_0000..0x41FF_FFFF`, 32 MiB) forbidden to EL0 mappings!
pub const KERNEL_EL1_RAM_START: u64 = 0x4000_0000;
pub const KERNEL_EL1_RAM_END: u64 = 0x4200_0000;

// ARMv8-A Stage-1 L3 4 KiB Page Descriptor bits
pub const L3_PAGE_VALID: u64 = 0b11;
pub const L3_ATTR_NORMAL: u64 = 1 << 2;
pub const L3_AP_EL0_RW: u64 = 0b01 << 6;
pub const L3_AP_EL0_RO: u64 = 0b11 << 6;
pub const L3_SH_INNER_SHAREABLE: u64 = 0b11 << 8;
pub const L3_ACCESS_FLAG: u64 = 1 << 10;
pub const L3_PXN: u64 = 1 << 53;
pub const L3_UXN: u64 = 1 << 54;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPageRole {
    /// Read-Only + EL0-Executable (`PXN=1`, `UXN=0`).
    UserCode,
    /// Read-Write + Non-Executable (`PXN=1`, `UXN=1`).
    UserData,
    /// Read-Write + Non-Executable stack page (`PXN=1`, `UXN=1`).
    UserStack,
    /// Read-Only + Non-Executable shared asset (`PXN=1`, `UXN=1`).
    UserReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsidMapError {
    TableFull,
    UnknownProcess,
    UnalignedAddress,
    /// Strict W^X violation: a page may NEVER be both writable and executable!
    WxViolation,
    /// Attempted to map EL1-only Kernel physical RAM into an EL0 user page table!
    KernelMemoryForbidden,
    /// Physical frame already owned exclusively by another process!
    PhysicalFrameConflict,
    DuplicateVirtualPage,
}

/// One mapped 4 KiB ARM64 L3 page entry inside a process's private `TTBR0_EL1` space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserPageMapping {
    pub va: u64,
    pub pa: u64,
    pub role: UserPageRole,
    pub arm64_l3_desc: u64,
}

impl UserPageMapping {
    /// Builds an exact ARMv8-A Stage-1 L3 4 KiB page table descriptor enforcing `PXN=1` & W^X!
    pub const fn build_arm64_l3_descriptor(pa: u64, role: UserPageRole) -> u64 {
        let base = (pa & 0x0000_FFFF_FFFF_F000)
            | L3_ACCESS_FLAG
            | L3_SH_INNER_SHAREABLE
            | L3_ATTR_NORMAL
            | L3_PXN
            | L3_PAGE_VALID;
        match role {
            UserPageRole::UserCode => base | L3_AP_EL0_RO,
            UserPageRole::UserData | UserPageRole::UserStack => base | L3_AP_EL0_RW | L3_UXN,
            UserPageRole::UserReadOnly => base | L3_AP_EL0_RO | L3_UXN,
        }
    }
}

/// Isolated per-process ARM64 `TTBR0_EL1` + ASID address space descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessAddressSpace {
    pub pid: ProcessId,
    pub asid: u16,
    pub root_table_phys: u64,
    pub mappings: [Option<UserPageMapping>; MAX_PAGES_PER_SPACE],
    pub mapped_count: usize,
}

impl ProcessAddressSpace {
    /// Encodes the exact 64-bit ARM64 `TTBR0_EL1` register value: `(ASID << 48) | BADDR`.
    pub const fn encode_ttbr0_el1(&self) -> u64 {
        ((self.asid as u64) << 48) | (self.root_table_phys & 0x0000_FFFF_FFFF_F000)
    }

    /// Translates a user virtual address (`4 KiB` page) to its mapped physical address + L3 descriptor.
    pub fn translate(&self, va: u64) -> Option<(u64, u64)> {
        let page_va = va & !(PAGE_SIZE - 1);
        let offset = va & (PAGE_SIZE - 1);
        for m in self.mappings.iter().flatten() {
            if m.va == page_va {
                return Some((m.pa + offset, m.arm64_l3_desc));
            }
        }
        None
    }

    /// Returns `true` iff this process shares ZERO private physical frames with `other`!
    pub fn is_disjoint_from(&self, other: &Self) -> bool {
        for a in self.mappings.iter().flatten() {
            for b in other.mappings.iter().flatten() {
                if a.pa == b.pa {
                    return false;
                }
            }
        }
        true
    }
}

/// Kernel table managing up to 16 hardware-isolated `TTBR0_EL1` + ASID process address spaces!
pub struct AsidAddressSpaceTable {
    spaces: [Option<ProcessAddressSpace>; MAX_PROCESS_SPACES],
    next_asid: u16,
}

impl AsidAddressSpaceTable {
    pub const fn new() -> Self {
        Self {
            spaces: [None; MAX_PROCESS_SPACES],
            next_asid: 1,
        }
    }

    /// Allocates a brand-new `TTBR0_EL1` + unique ASID address space for `pid`.
    pub fn create_space(
        &mut self,
        pid: ProcessId,
        root_table_phys: u64,
    ) -> Result<(u16, u64), AsidMapError> {
        if root_table_phys % PAGE_SIZE != 0 {
            return Err(AsidMapError::UnalignedAddress);
        }
        for slot in &mut self.spaces {
            if slot.is_none() {
                let asid = self.next_asid;
                self.next_asid = if self.next_asid >= 255 { 1 } else { self.next_asid + 1 };
                let space = ProcessAddressSpace {
                    pid,
                    asid,
                    root_table_phys,
                    mappings: [None; MAX_PAGES_PER_SPACE],
                    mapped_count: 0,
                };
                let ttbr0 = space.encode_ttbr0_el1();
                *slot = Some(space);
                return Ok((asid, ttbr0));
            }
        }
        Err(AsidMapError::TableFull)
    }

    /// Maps one 4 KiB page into `pid`'s private page table while enforcing W^X, Kernel RAM shield,
    /// and strict inter-process physical frame isolation!
    pub fn map_user_page(
        &mut self,
        pid: ProcessId,
        va: u64,
        pa: u64,
        role: UserPageRole,
        writable: bool,
        executable: bool,
    ) -> Result<u64, AsidMapError> {
        if va % PAGE_SIZE != 0 || pa % PAGE_SIZE != 0 {
            return Err(AsidMapError::UnalignedAddress);
        }
        if writable && executable {
            return Err(AsidMapError::WxViolation);
        }
        if (KERNEL_EL1_RAM_START..KERNEL_EL1_RAM_END).contains(&pa) {
            return Err(AsidMapError::KernelMemoryForbidden);
        }

        // Reject physical frame collisions against any other active process!
        for sp in self.spaces.iter().flatten() {
            if sp.pid != pid {
                for m in sp.mappings.iter().flatten() {
                    if m.pa == pa {
                        return Err(AsidMapError::PhysicalFrameConflict);
                    }
                }
            }
        }

        let space = self
            .spaces
            .iter_mut()
            .flatten()
            .find(|s| s.pid == pid)
            .ok_or(AsidMapError::UnknownProcess)?;

        if space.mappings.iter().flatten().any(|m| m.va == va) {
            return Err(AsidMapError::DuplicateVirtualPage);
        }
        for slot in &mut space.mappings {
            if slot.is_none() {
                let desc = UserPageMapping::build_arm64_l3_descriptor(pa, role);
                *slot = Some(UserPageMapping {
                    va,
                    pa,
                    role,
                    arm64_l3_desc: desc,
                });
                space.mapped_count += 1;
                return Ok(desc);
            }
        }
        Err(AsidMapError::TableFull)
    }

    pub fn get_space(&self, pid: ProcessId) -> Option<&ProcessAddressSpace> {
        self.spaces.iter().flatten().find(|s| s.pid == pid)
    }

    /// Destroys a process's address space (on Force Purge or exit) and returns reclaimed page count.
    pub fn destroy_space(&mut self, pid: ProcessId) -> usize {
        for slot in &mut self.spaces {
            if matches!(slot, Some(s) if s.pid == pid) {
                let pages = slot.as_ref().map(|s| s.mapped_count).unwrap_or(0);
                *slot = None;
                return pages;
            }
        }
        0
    }

    pub fn active_space_count(&self) -> usize {
        self.spaces.iter().filter(|s| s.is_some()).count()
    }
}

/// Issues hardware ARM64 ASID-scoped TLB invalidation (`tlbi aside1is`) when reclaiming an ASID.
pub fn flush_tlb_for_asid(asid: u16) {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let val = (asid as u64) << 48;
        // SAFETY: Valid EL1 TLB maintenance for a single ASID followed by DSB+ISB barriers.
        unsafe {
            core::arch::asm!(
                "dsb ishst",
                "tlbi aside1is, {v}",
                "dsb ish",
                "isb",
                v = in(reg) val,
                options(nostack),
            );
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = asid;
    }
}
