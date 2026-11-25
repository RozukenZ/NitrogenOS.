//! Stage-3 fixed-size Kernel Slab Pool allocator (zero external fragmentation, O(1) reuse).

/*
 Jadi Gini ini dibawah ini adalah Slab Pool Allocator buat objek-objek kecil di kernel
 (seperti buffer IPC, metadata paket, atau struktur file). Alih-alih pakai bump allocator
 yang gak bisa dipakai ulang memorinya, slab membagi memori jadi blok ukuran tetap sehingga
 cepat, deterministik, dan bebas fragmentasi eksternal (ala zalloc di XNU/iOS).

 NOTE: Ini masih versi fixed-array statis (`SlabPool<BLOCK_SIZE, BLOCK_COUNT>`) agar 100% aman
       tanpa pointer raw `unsafe` selama belum memasang global `#[global_allocator]`.
 FUTURE FIX: Bangun `GlobalAlloc` berbasis multi-size slab (64B, 256B, 1KiB, 4KiB) yang mengambil
             halaman langsung dari `BitmapFrameAllocator` untuk mendukung crate `alloc`.
                "Cihuuuuy"
                                                    - 20/11/2026: RozukenZ
 */

/*
 CONTOH BUMP ALLOCATOR NAIF YANG SENGAJA TIDAK DIPAKAI (DIKOMEN BUAT BELAJAR):
 // struct NaiveBump { next: usize, end: usize }
 // fn alloc(&mut self, size: usize) -> Option<usize> {
 //     let start = self.next;
 //     self.next += size;
 //     if self.next <= self.end { Some(start) } else { None }
 // }
 //
 // KENAPA INI BERMASALAH / MEMICU OOM DI OS KERNEL:
 // Bump allocator TIDAK BISA membebaskan blok individual yang sudah di-free! Setiap kali
 // ada aplikasi buka-tutup atau pesan IPC masuk-keluar, `self.next` terus maju sampai RAM
 // habis permanen (memory leak sistemik) meskipun objek lamanya sudah tidak dipakai.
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
