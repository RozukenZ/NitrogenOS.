//! Early physical memory representation, zero-allocation memory map summary,
//! Stage-1 bitmap 4 KiB physical frame allocator, and Stage-2 virtual paging (W^X).

/*
 Jadi Gini ini dibawah ini adalah pintu masuk modul Memory Management (`mm`) NitrogenOS.
 Di Stage-2 kita nambahin `paging` di sebelah `frame_allocator` supaya alamat virtual bisa
 dipetakan ke frame fisik sambil langsung menegakkan proteksi W^X (anti shellcode).

 NOTE: Global `Stage2LeafMapper` belum diaktifkan ke CR3/TTBR1_EL1 karena bootloader UEFI/Limine
       belum dipasang di emulator lokal.
 FUTURE FIX: Bikin `mm::init_virtual_memory()` yang load page table higher-half langsung ke hardware.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

pub mod asid_space;
pub mod buddy;
pub mod frame_allocator;
pub mod paging;
pub mod slab;
pub mod vmm;
pub mod walker;
pub mod zram;

use crate::boot::BootInfo;
use crate::sync::SpinLock;

use self::frame_allocator::{BitmapFrameAllocator, FrameAllocError, PhysFrame};

/// Standard base page size (4 KiB) shared across x86_64 and AArch64 4K granule.
pub const PAGE_SIZE: u64 = 4096;

/// Strongly-typed physical memory address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct PhysAddr(u64);

impl PhysAddr {
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn is_page_aligned(self) -> bool {
        (self.0 & (PAGE_SIZE - 1)) == 0
    }

    pub const fn align_down(self) -> Self {
        Self(self.0 & !(PAGE_SIZE - 1))
    }

    pub const fn align_up(self) -> Self {
        let mask = PAGE_SIZE - 1;
        Self(self.0.saturating_add(mask) & !mask)
    }
}

/// Classification of a physical memory range reported by firmware/bootloader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryKind {
    Usable = 0,
    Reserved = 1,
    KernelImage = 2,
    BootloaderReclaimable = 3,
    Mmio = 4,
}

/// Contiguous physical memory descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct MemoryRegion {
    pub base: PhysAddr,
    pub length: u64,
    pub kind: MemoryKind,
}

impl MemoryRegion {
    pub const fn empty() -> Self {
        Self {
            base: PhysAddr::new(0),
            length: 0,
            kind: MemoryKind::Reserved,
        }
    }

    pub const fn end_addr(&self) -> u64 {
        self.base.as_u64().saturating_add(self.length)
    }

    /// Number of complete 4 KiB frames inside this region.
    pub const fn page_count(&self) -> u64 {
        self.length / PAGE_SIZE
    }
}

/// Aggregated physical memory statistics computed during early boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlyMemorySummary {
    pub total_usable_bytes: u64,
    pub total_reserved_bytes: u64,
    pub usable_region_count: usize,
    pub usable_frames: u64,
}

impl EarlyMemorySummary {
    pub const fn empty() -> Self {
        Self {
            total_usable_bytes: 0,
            total_reserved_bytes: 0,
            usable_region_count: 0,
            usable_frames: 0,
        }
    }

    /// Builds a deterministic summary directly from boot-provided regions.
    pub fn from_regions(regions: &[MemoryRegion]) -> Self {
        let mut summary = Self::empty();
        for region in regions {
            if region.length == 0 {
                continue;
            }
            match region.kind {
                MemoryKind::Usable => {
                    summary.total_usable_bytes =
                        summary.total_usable_bytes.saturating_add(region.length);
                    summary.usable_region_count += 1;
                    summary.usable_frames = summary
                        .usable_frames
                        .saturating_add(region.page_count());
                }
                MemoryKind::Reserved
                | MemoryKind::KernelImage
                | MemoryKind::BootloaderReclaimable
                | MemoryKind::Mmio => {
                    summary.total_reserved_bytes =
                        summary.total_reserved_bytes.saturating_add(region.length);
                }
            }
        }
        summary
    }
}

static EARLY_MM_SUMMARY: SpinLock<EarlyMemorySummary> =
    SpinLock::new(EarlyMemorySummary::empty());

static FRAME_ALLOCATOR: SpinLock<BitmapFrameAllocator> =
    SpinLock::new(BitmapFrameAllocator::new());

/// Initializes early memory bookkeeping and the Stage-1 physical frame allocator.
pub fn init(boot_info: &BootInfo) -> EarlyMemorySummary {
    let regions = boot_info.regions();
    let summary = EarlyMemorySummary::from_regions(regions);
    *EARLY_MM_SUMMARY.lock() = summary;
    FRAME_ALLOCATOR.lock().init_from_regions(regions);
    summary
}

/// Returns the most recently recorded early memory summary.
pub fn summary() -> EarlyMemorySummary {
    *EARLY_MM_SUMMARY.lock()
}

/// Allocates a single 4 KiB physical frame from the global Stage-1 bitmap allocator.
pub fn allocate_frame() -> Option<PhysFrame> {
    FRAME_ALLOCATOR.lock().allocate_frame()
}

/// Returns a previously allocated 4 KiB physical frame back to the global pool.
pub fn deallocate_frame(frame: PhysFrame) -> Result<(), FrameAllocError> {
    FRAME_ALLOCATOR.lock().deallocate_frame(frame)
}

/// Returns the current number of free 4 KiB frames in the Stage-1 bitmap pool.
pub fn free_frame_count() -> usize {
    FRAME_ALLOCATOR.lock().free_frames()
}

/// Stage-37: Returns the ACTUAL number of allocated 4 KiB frames inside the managed bitmap pool
/// (`total_managed_frames - free_frames`, starting at `0`, never counting unmanaged high RAM!).
pub fn allocated_frame_count() -> usize {
    FRAME_ALLOCATOR.lock().allocated_frames()
}
