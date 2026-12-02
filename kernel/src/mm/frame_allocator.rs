//! Zero-allocation bitmap physical 4 KiB frame allocator for Stage-1 early boot.
//!
//! Uses a compact static bitmap (1 bit per 4 KiB frame, 1 KiB total for up to 32 MiB
//! of early managed RAM) and automatically anchors `base_frame` to the lowest usable
//! physical region so both `x86_64` (1 MiB) and `aarch64` (QEMU `virt` 1 GiB+) work identically.

use crate::mm::{MemoryKind, MemoryRegion, PhysAddr, PAGE_SIZE};

/// Number of 4 KiB frames tracked by the early Stage-1 bitmap allocator (32 MiB window).
pub const MAX_MANAGED_FRAMES: usize = 8192;
const BITMAP_WORDS: usize = MAX_MANAGED_FRAMES / 64;

/// Strongly-typed 4 KiB physical memory frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysFrame {
    number: u64,
}

impl PhysFrame {
    pub const fn from_number(number: u64) -> Self {
        Self { number }
    }

    pub const fn containing_address(addr: PhysAddr) -> Self {
        Self {
            number: addr.as_u64() / PAGE_SIZE,
        }
    }

    pub const fn number(self) -> u64 {
        self.number
    }

    pub const fn start_address(self) -> PhysAddr {
        PhysAddr::new(self.number.saturating_mul(PAGE_SIZE))
    }
}

/// Errors returned when freeing or validating physical frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameAllocError {
    OutOfBounds,
    AlreadyFree,
    ReservedNullFrame,
}

/// Deterministic bitmap physical frame allocator (`1` = free, `0` = allocated/reserved).
pub struct BitmapFrameAllocator {
    base_frame: u64,
    bitmap: [u64; BITMAP_WORDS],
    total_managed_frames: usize,
    free_frames: usize,
}

impl BitmapFrameAllocator {
    /// Creates an empty allocator with all frames safely marked reserved (`0`).
    pub const fn new() -> Self {
        Self {
            base_frame: 0,
            bitmap: [0u64; BITMAP_WORDS],
            total_managed_frames: 0,
            free_frames: 0,
        }
    }

    /// Populates available physical frames from bootloader memory regions.
    ///
    /// Non-usable regions (`KernelImage`, `Reserved`, `Mmio`, `BootloaderReclaimable`)
    /// always override overlapping usable ranges, and physical frame `0` is never handed out.
    pub fn init_from_regions(&mut self, regions: &[MemoryRegion]) {
        /*
         LEGACY CODE (KEPT FOR LORE):
         // self.bitmap = [0u64; BITMAP_WORDS];
         //
         // WHY AN EXPLICIT LOOP IS SAFER ON EARLY BARE-METAL:
         // Assigning a 1 KiB array by value can tempt LLVM into staging a temp stack copy or calling
         // an unaligned `memset` before the MMU is even awake; `for word in &mut self.bitmap` writes
         // clean 8-byte aligned zeroes straight to RAM with zero stack drama!
         */
        for word in &mut self.bitmap {
            *word = 0;
        }
        self.total_managed_frames = 0;
        self.free_frames = 0;

        let mut lowest_usable: Option<u64> = None;
        for region in regions {
            if region.kind == MemoryKind::Usable && region.length >= PAGE_SIZE {
                let first_frame = region.base.align_up().as_u64() / PAGE_SIZE;
                lowest_usable = match lowest_usable {
                    Some(current) if current <= first_frame => Some(current),
                    _ => Some(first_frame),
                };
            }
        }

        let Some(base) = lowest_usable else {
            self.base_frame = 0;
            return;
        };
        self.base_frame = base;

        // Pass 1: Mark usable aligned frames as free.
        for region in regions {
            if region.kind != MemoryKind::Usable || region.length < PAGE_SIZE {
                continue;
            }
            let start_addr = region.base.align_up().as_u64();
            let end_addr = PhysAddr::new(region.end_addr()).align_down().as_u64();
            if end_addr <= start_addr {
                continue;
            }
            let start_frame = start_addr / PAGE_SIZE;
            let end_frame = end_addr / PAGE_SIZE;
            self.mark_range(start_frame, end_frame, true);
        }

        // Pass 2: Carve out any non-usable or overlapping reserved regions.
        for region in regions {
            if region.kind == MemoryKind::Usable || region.length == 0 {
                continue;
            }
            let start_frame = region.base.align_down().as_u64() / PAGE_SIZE;
            let end_frame = PhysAddr::new(region.end_addr()).align_up().as_u64() / PAGE_SIZE;
            self.mark_range(start_frame, end_frame, false);
        }

        // Pass 3: Never allow physical frame 0 (null guard) to be allocated.
        if self.base_frame == 0 {
            self.clear_index(0);
        }

        let mut count = 0usize;
        for &word in &self.bitmap {
            count += word.count_ones() as usize;
        }
        self.total_managed_frames = count;
        self.free_frames = count;
    }

    /// Allocates one 4 KiB physical frame using hardware bit-scan (`trailing_zeros`).
    pub fn allocate_frame(&mut self) -> Option<PhysFrame> {
        for (word_idx, word) in self.bitmap.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros() as usize;
                *word &= !(1u64 << bit);
                self.free_frames = self.free_frames.saturating_sub(1);
                let frame_offset = (word_idx * 64 + bit) as u64;
                return Some(PhysFrame::from_number(self.base_frame + frame_offset));
            }
        }
        None
    }

    /// Returns a previously allocated physical frame back to the free pool.
    pub fn deallocate_frame(&mut self, frame: PhysFrame) -> Result<(), FrameAllocError> {
        if frame.number() == 0 {
            return Err(FrameAllocError::ReservedNullFrame);
        }
        let Some(rel) = frame.number().checked_sub(self.base_frame) else {
            return Err(FrameAllocError::OutOfBounds);
        };
        let idx = rel as usize;
        if idx >= MAX_MANAGED_FRAMES {
            return Err(FrameAllocError::OutOfBounds);
        }
        let word_idx = idx / 64;
        let bit_mask = 1u64 << (idx % 64);
        if (self.bitmap[word_idx] & bit_mask) != 0 {
            return Err(FrameAllocError::AlreadyFree);
        }
        self.bitmap[word_idx] |= bit_mask;
        self.free_frames += 1;
        Ok(())
    }

    pub const fn base_frame(&self) -> u64 {
        self.base_frame
    }

    pub const fn total_managed_frames(&self) -> usize {
        self.total_managed_frames
    }

    pub const fn free_frames(&self) -> usize {
        self.free_frames
    }

    pub const fn allocated_frames(&self) -> usize {
        self.total_managed_frames.saturating_sub(self.free_frames)
    }

    fn mark_range(&mut self, start_frame: u64, end_frame: u64, free: bool) {
        let window_end = self.base_frame.saturating_add(MAX_MANAGED_FRAMES as u64);
        let clamped_start = start_frame.max(self.base_frame);
        let clamped_end = end_frame.min(window_end);
        if clamped_end <= clamped_start {
            return;
        }
        for frame in clamped_start..clamped_end {
            let idx = (frame - self.base_frame) as usize;
            if free {
                self.set_index(idx);
            } else {
                self.clear_index(idx);
            }
        }
    }

    #[inline]
    fn set_index(&mut self, idx: usize) {
        self.bitmap[idx / 64] |= 1u64 << (idx % 64);
    }

    #[inline]
    fn clear_index(&mut self, idx: usize) {
        self.bitmap[idx / 64] &= !(1u64 << (idx % 64));
    }
}
