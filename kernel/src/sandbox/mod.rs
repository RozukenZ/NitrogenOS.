//! Stage-4 Userspace Sandbox (`EL0` / `Ring-3`) isolation & automatic frame reclamation.

use crate::mm::frame_allocator::BitmapFrameAllocator;
use crate::mm::paging::{MapError, PageFlags, Stage2LeafMapper, VirtAddr};
use crate::mm::{PhysAddr, PAGE_SIZE};
use crate::pkg::PackageId;
use crate::security::policy::ProcessId;

/*
 Singkatnya, di bawah ini adalah benteng isolasi ruang alamat (Userspace Sandbox EL0/Ring-3)
 buat tiap aplikasi yang jalan di NitrogenOS — termasuk aplikasi sideload bebas dari luar store!
 Setiap aplikasi dipaksa hidup di zona virtual sendiri dengan aturan super ketat:
 1. Halaman Code cuma boleh Read+Execute (gak bisa diubah jadi RWX!).
 2. Halaman Data/Stack cuma boleh Read+Write+NoExecute + ada Guard Page di bawah stack.
 3. Pointer userspace yang mencoba ngintip alamat kernel (`>= 0xFFFF_8000_0000_0000`) langsung ditolak.
 4. Begitu aplikasi jahat kena Force Purge, `destroy_and_reclaim_frames()` langsung nyedot balik
    semua frame RAM 4 KiB-nya ke `BitmapFrameAllocator` biar nol memory leak!

 NOTE: Memakai jendela virtual Stage-2 2 MiB (`0x0040_0000..0x0060_0000`) supaya setiap slot
       `p1_index` (Code, Data, Guard Page, Stack) tidak pernah bertabrakan saat diuji di host.
 FUTURE FIX: Pasang root page table CR3 (x86_64) / TTBR0_EL1 (AArch64) per-proses + ASID/PCID
             supaya perpindahan konteks antar aplikasi makin ngebut tanpa flush TLB penuh.
                "Anti jebol club"
                                                    - 20/11/2026: RozukenZ
 */

/// Start of the privileged kernel higher-half virtual address range (forbidden to userspace).
pub const KERNEL_HIGHER_HALF_START: u64 = 0xFFFF_8000_0000_0000;

/// Stage-4 per-sandbox virtual layout inside a clean 2 MiB L1 window (distinct `p1_index` ranges).
pub const SANDBOX_CODE_BASE: u64 = 0x0000_0000_0040_0000; // p1_index 0..63
pub const SANDBOX_DATA_BASE: u64 = 0x0000_0000_0044_0000; // p1_index 64..254
pub const SANDBOX_STACK_GUARD: u64 = 0x0000_0000_004F_F000; // p1_index 255 (always unmapped!)
pub const SANDBOX_STACK_BASE: u64 = 0x0000_0000_0050_0000; // p1_index 256..511

/// Maximum tracked pages per sandbox in Stage-4 fixed-capacity mode.
pub const MAX_SANDBOX_PAGES: usize = 32;

/// CPU privilege ring assigned to an execution context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PrivilegeLevel {
    KernelEl1Ring0 = 0,
    UserEl0Ring3 = 3,
}

/// Lifecycle state of an application sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SandboxState {
    Active = 0,
    Frozen = 1,
    Destroyed = 2,
}

/// Errors emitted when configuring or validating a userspace sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxError {
    SandboxNotActive,
    PageTableCapacityReached,
    GuardPageViolation,
    KernelAddressLeakAttempt,
    AddressOverflow,
    MapFailed(MapError),
}

/// Isolated userspace address space for a single application process.
pub struct AppSandbox {
    pub pid: ProcessId,
    pub package_id: PackageId,
    pub privilege: PrivilegeLevel,
    pub state: SandboxState,
    mapper: Stage2LeafMapper,
    tracked_pages: [Option<VirtAddr>; MAX_SANDBOX_PAGES],
    tracked_count: usize,
}

impl AppSandbox {
    pub const fn new_user_sandbox(pid: ProcessId, package_id: PackageId) -> Self {
        Self {
            pid,
            package_id,
            privilege: PrivilegeLevel::UserEl0Ring3,
            state: SandboxState::Active,
            mapper: Stage2LeafMapper::new(),
            tracked_pages: [None; MAX_SANDBOX_PAGES],
            tracked_count: 0,
        }
    }

    /// Maps an executable, read-only (`R+X`, never `W`) user code page.
    pub fn map_code_page(
        &mut self,
        page_offset_index: u64,
        allocator: &mut BitmapFrameAllocator,
    ) -> Result<VirtAddr, SandboxError> {
        let virt = VirtAddr::new(SANDBOX_CODE_BASE + page_offset_index * PAGE_SIZE);
        let flags = PageFlags::code_rx().union(PageFlags::USER_ACCESSIBLE);
        self.map_checked(virt, flags, allocator)?;
        Ok(virt)
    }

    /// Maps a writable, non-executable (`R+W+NX`) user heap/data page.
    pub fn map_data_page(
        &mut self,
        page_offset_index: u64,
        allocator: &mut BitmapFrameAllocator,
    ) -> Result<VirtAddr, SandboxError> {
        let virt = VirtAddr::new(SANDBOX_DATA_BASE + page_offset_index * PAGE_SIZE);
        let flags = PageFlags::data_rw().union(PageFlags::USER_ACCESSIBLE);
        self.map_checked(virt, flags, allocator)?;
        Ok(virt)
    }

    /// Maps a writable, non-executable (`R+W+NX`) user stack page above `SANDBOX_STACK_GUARD`.
    pub fn map_stack_page(
        &mut self,
        page_offset_index: u64,
        allocator: &mut BitmapFrameAllocator,
    ) -> Result<VirtAddr, SandboxError> {
        let virt = VirtAddr::new(SANDBOX_STACK_BASE + page_offset_index * PAGE_SIZE);
        let flags = PageFlags::data_rw().union(PageFlags::USER_ACCESSIBLE);
        self.map_checked(virt, flags, allocator)?;
        Ok(virt)
    }

    /// Validates that a user-supplied buffer `(ptr, len)` stays strictly inside userspace
    /// and never wraps or reaches into privileged kernel memory (`copy_from_user` guard).
    pub fn validate_user_buffer(&self, ptr: VirtAddr, len: u64) -> Result<(), SandboxError> {
        if self.state != SandboxState::Active {
            return Err(SandboxError::SandboxNotActive);
        }
        if !ptr.is_canonical() || ptr.as_u64() == 0 {
            return Err(SandboxError::KernelAddressLeakAttempt);
        }

        /*
         CONTOH VALIDASI POINTER YANG BOLONG (DIKOMEN BUAT BELAJAR):
         // if ptr.as_u64() < KERNEL_HIGHER_HALF_START { return Ok(()); }
         //
         // KENAPA INI RENTAN EXPLOIT PRIVILEGE ESCALATION:
         // Kalau cuma cek alamat awal tanpa `checked_add(len)`, penyerang bisa kirim
         // `ptr = 0x0000_7FFF_FFFF_F000` dengan `len = 0xFFFF_8000_0000_2000` sehingga terjadi
         // integer wraparound atau meluber masuk ke memori kernel! Wajib pakai `checked_add`
         // dan cek batas ujung `end <= KERNEL_HIGHER_HALF_START`.
         */
        let Some(end) = ptr.as_u64().checked_add(len) else {
            return Err(SandboxError::AddressOverflow);
        };
        if ptr.as_u64() >= KERNEL_HIGHER_HALF_START || end > KERNEL_HIGHER_HALF_START {
            return Err(SandboxError::KernelAddressLeakAttempt);
        }
        Ok(())
    }

    /// Translates a mapped virtual address inside this sandbox.
    pub fn translate(&self, virt: VirtAddr) -> Option<PhysAddr> {
        self.mapper.translate(virt)
    }

    /// Freezes the sandbox immediately when AI Security Guard halts its task.
    pub fn freeze(&mut self) {
        if self.state == SandboxState::Active {
            self.state = SandboxState::Frozen;
        }
    }

    /// Unmaps every allocated page and returns all 4 KiB physical frames back to `allocator`.
    ///
    /// Called during Force Purge so deleted malware leaves zero leaked RAM behind.
    pub fn destroy_and_reclaim_frames(
        &mut self,
        allocator: &mut BitmapFrameAllocator,
    ) -> usize {
        let mut reclaimed = 0usize;
        for slot in &mut self.tracked_pages {
            if let Some(virt) = slot.take() {
                if let Ok(frame) = self.mapper.unmap_page(virt) {
                    if allocator.deallocate_frame(frame).is_ok() {
                        reclaimed += 1;
                    }
                }
            }
        }
        self.tracked_count = 0;
        self.state = SandboxState::Destroyed;
        reclaimed
    }

    pub const fn mapped_page_count(&self) -> usize {
        self.tracked_count
    }

    fn map_checked(
        &mut self,
        virt: VirtAddr,
        flags: PageFlags,
        allocator: &mut BitmapFrameAllocator,
    ) -> Result<(), SandboxError> {
        if self.state != SandboxState::Active {
            return Err(SandboxError::SandboxNotActive);
        }
        if virt.as_u64() == SANDBOX_STACK_GUARD {
            return Err(SandboxError::GuardPageViolation);
        }
        if virt.as_u64() >= KERNEL_HIGHER_HALF_START {
            return Err(SandboxError::KernelAddressLeakAttempt);
        }
        if self.tracked_count >= MAX_SANDBOX_PAGES {
            return Err(SandboxError::PageTableCapacityReached);
        }

        self.mapper
            .map_new_frame(virt, flags, allocator)
            .map_err(SandboxError::MapFailed)?;

        for slot in &mut self.tracked_pages {
            if slot.is_none() {
                *slot = Some(virt);
                self.tracked_count += 1;
                break;
            }
        }
        Ok(())
    }
}
