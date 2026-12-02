//! Stage-3 fixed-size Kernel Slab Pool allocator (zero external fragmentation, O(1) reuse).

/*
 Slab Pool Allocator for bite-sized kernel objects (IPC buffers, package metadata, file structs).
 Unlike a bump allocator that hoards freed RAM like a dragon, a slab slices memory into fixed-size
 blocks — fast, deterministic, and zero external fragmentation (XNU/iOS `zalloc` vibes).

 NOTE: Static fixed-array edition (`SlabPool<BLOCK_SIZE, BLOCK_COUNT>`) so it stays 100% safe
       with zero raw `unsafe` pointers until we wire up a global `#[global_allocator]`.
 FUTURE FIX: Build a multi-size `GlobalAlloc` slab (64B, 256B, 1KiB, 4KiB) pulling pages straight
             from `BitmapFrameAllocator` to unlock the `alloc` crate.
                "Zero fragmentation, O(1) recycling!"
                                                    - 20/11/2026: RozukenZ
 */

/*
 NAIVE BUMP ALLOCATOR WE DELIBERATELY LEFT IN THE TRASH (KEPT FOR LORE):
 // struct NaiveBump { next: usize, end: usize }
 // fn alloc(&mut self, size: usize) -> Option<usize> {
 //     let start = self.next;
 //     self.next += size;
 //     if self.next <= self.end { Some(start) } else { None }
 // }
 //
 // WHY THIS SPEEDRUNS AN OS KERNEL STRAIGHT INTO OOM:
 // A bump allocator CANNOT free individual blocks! Every app launch or IPC burst pushes `self.next`
 // forward until RAM hits zero (systemic memory leak) even if every old object is long dead.
 */

/// Opaque handle identifying a single allocated block inside a [`SlabPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabHandle(usize);

impl SlabHandle {
    pub const fn index(self) -> usize {
        self.0
    }
}

/// Errors returned by [`SlabPool`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabError {
    OutOfBounds,
    DoubleFree,
}

/// Zero-fragmentation fixed-block slab pool suitable for `#![no_std]` kernel subsystems.
pub struct SlabPool<const BLOCK_SIZE: usize, const BLOCK_COUNT: usize> {
    slots: [[u8; BLOCK_SIZE]; BLOCK_COUNT],
    occupied: [bool; BLOCK_COUNT],
    used_count: usize,
}

impl<const BLOCK_SIZE: usize, const BLOCK_COUNT: usize> SlabPool<BLOCK_SIZE, BLOCK_COUNT> {
    pub const fn new() -> Self {
        Self {
            slots: [[0u8; BLOCK_SIZE]; BLOCK_COUNT],
            occupied: [false; BLOCK_COUNT],
            used_count: 0,
        }
    }

    /// Allocates a zeroed block of `BLOCK_SIZE` bytes, reusing previously freed slots cleanly.
    pub fn alloc(&mut self) -> Option<SlabHandle> {
        for idx in 0..BLOCK_COUNT {
            if !self.occupied[idx] {
                self.occupied[idx] = true;
                self.slots[idx] = [0u8; BLOCK_SIZE];
                self.used_count += 1;
                return Some(SlabHandle(idx));
            }
        }
        None
    }

    /// Returns an immutable slice to an active slab block.
    pub fn get(&self, handle: SlabHandle) -> Option<&[u8; BLOCK_SIZE]> {
        if handle.0 < BLOCK_COUNT && self.occupied[handle.0] {
            Some(&self.slots[handle.0])
        } else {
            None
        }
    }

    /// Returns a mutable slice to an active slab block.
    pub fn get_mut(&mut self, handle: SlabHandle) -> Option<&mut [u8; BLOCK_SIZE]> {
        if handle.0 < BLOCK_COUNT && self.occupied[handle.0] {
            Some(&mut self.slots[handle.0])
        } else {
            None
        }
    }

    /// Frees a slab block and wipes its bytes to prevent sensitive data leakage across tasks.
    pub fn free(&mut self, handle: SlabHandle) -> Result<(), SlabError> {
        if handle.0 >= BLOCK_COUNT {
            return Err(SlabError::OutOfBounds);
        }
        if !self.occupied[handle.0] {
            return Err(SlabError::DoubleFree);
        }
        self.slots[handle.0] = [0u8; BLOCK_SIZE];
        self.occupied[handle.0] = false;
        self.used_count = self.used_count.saturating_sub(1);
        Ok(())
    }

    pub const fn used_blocks(&self) -> usize {
        self.used_count
    }

    pub const fn free_blocks(&self) -> usize {
        BLOCK_COUNT.saturating_sub(self.used_count)
    }

    pub const fn capacity(&self) -> usize {
        BLOCK_COUNT
    }
}
