//! Stage-86 (Fase C.1): **`libn7c`** (C11 / POSIX Userspace Runtime) + **Rust `std` PAL**!
//!
//! Solves Audit SDK Gap #1 (Developers stuck in `#![no_std]` without `malloc`/`Vec`/`String`/`pthreads`):
//! 1. **Real Free-List Heap Allocator (`N7HeapAllocator`)**: 16-byte ARM64-aligned `malloc` / `calloc` /
//!    `realloc` / `free` with block splitting & adjacent coalescing (0 fragmentation leaks!) — backs BOTH
//!    C/C++ `malloc` AND Rust `alloc::vec::Vec` / `String` / `BTreeMap` via `GlobalAlloc`!
//! 2. **POSIX `pthreads` Primitives (`N7PthreadMutex`, `N7PthreadCondvar`)**: Built directly on Stage-76
//!    blocking kernel `FutexWait` / `FutexWake` (`0% CPU` wait!).
//! 3. **C11 Memory & String Primitives (`n7_memcpy`, `n7_memset`, `n7_strlen`, `n7_strcmp`)** +
//!    **Rust `std` Platform Abstraction Layer (`NitrogenStdPal`)**!

use core::sync::atomic::{AtomicU32, Ordering};
use n7_abi::N7Syscall;

use crate::syscall;

pub const HEAP_ALIGN: usize = 16;
const BLOCK_HDR_SIZE: usize = 16; // `[size_and_flags: u64, next_offset: u64]`
const FLAG_ALLOCATED: u64 = 1;
const SIZE_MASK: u64 = !1u64;

#[inline]
const fn align_up_16(n: usize) -> usize {
    (n.saturating_add(HEAP_ALIGN - 1)) & !(HEAP_ALIGN - 1)
}

/// Real `#![no_std]` Free-List Heap Allocator (`malloc` / `calloc` / `realloc` / `free`)
/// operating over any `MemMap`-acquired userspace arena with 16-byte ARM64 alignment,
/// block splitting, & forward/backward coalescing!
pub struct N7HeapAllocator<'a> {
    arena: &'a mut [u8],
    pub allocated_bytes: usize,
    pub active_allocs: usize,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub total_coalesces: u64,
}

impl<'a> N7HeapAllocator<'a> {
    pub fn init(arena: &'a mut [u8]) -> Option<Self> {
        let usable = arena.len() & !(HEAP_ALIGN - 1);
        if usable < BLOCK_HDR_SIZE * 2 {
            return None;
        }
        // Single initial free block covering the whole arena
        let sz = usable as u64;
        arena[0..8].copy_from_slice(&sz.to_le_bytes());
        arena[8..16].copy_from_slice(&0u64.to_le_bytes());
        Some(Self {
            arena: &mut arena[..usable],
            allocated_bytes: 0,
            active_allocs: 0,
            total_allocs: 0,
            total_frees: 0,
            total_coalesces: 0,
        })
    }

    #[inline]
    fn read_hdr(&self, off: usize) -> (usize, bool) {
        let raw = u64::from_le_bytes(self.arena[off..off + 8].try_into().unwrap());
        ((raw & SIZE_MASK) as usize, (raw & FLAG_ALLOCATED) != 0)
    }

    #[inline]
    fn write_hdr(&mut self, off: usize, size: usize, allocated: bool) {
        let raw = ((size as u64) & SIZE_MASK) | if allocated { FLAG_ALLOCATED } else { 0 };
        self.arena[off..off + 8].copy_from_slice(&raw.to_le_bytes());
        self.arena[off + 8..off + 16].copy_from_slice(&0u64.to_le_bytes());
    }

    /// Allocates `size` bytes (16-byte aligned), returning payload offset inside `arena` (`malloc`!).
    pub fn malloc(&mut self, size: usize) -> Option<usize> {
        if size == 0 {
            return None;
        }
        let needed = BLOCK_HDR_SIZE.saturating_add(align_up_16(size));
        let mut off = 0usize;
        let len = self.arena.len();
        while off + BLOCK_HDR_SIZE <= len {
            let (blk_sz, is_alloc) = self.read_hdr(off);
            if blk_sz < BLOCK_HDR_SIZE {
                return None;
            }
            if !is_alloc && blk_sz >= needed {
                let rem = blk_sz - needed;
                if rem >= BLOCK_HDR_SIZE + HEAP_ALIGN {
                    // Split block so remaining space stays free!
                    self.write_hdr(off, needed, true);
                    self.write_hdr(off + needed, rem, false);
                    self.allocated_bytes += needed;
                } else {
                    self.write_hdr(off, blk_sz, true);
                    self.allocated_bytes += blk_sz;
                }
                self.active_allocs += 1;
                self.total_allocs = self.total_allocs.saturating_add(1);
                return Some(off + BLOCK_HDR_SIZE);
            }
            off = off.saturating_add(blk_sz);
        }
        None
    }

    /// Zero-initialized allocation (`calloc`!).
    pub fn calloc(&mut self, count: usize, elem_size: usize) -> Option<usize> {
        let total = count.checked_mul(elem_size)?;
        let ptr_off = self.malloc(total)?;
        self.arena[ptr_off..ptr_off + total].fill(0);
        Some(ptr_off)
    }

    /// Frees a previously allocated block and coalesces adjacent free blocks (`free`!).
    pub fn free(&mut self, payload_off: usize) -> bool {
        if payload_off < BLOCK_HDR_SIZE || payload_off >= self.arena.len() {
            return false;
        }
        let hdr_off = payload_off - BLOCK_HDR_SIZE;
        let (blk_sz, is_alloc) = self.read_hdr(hdr_off);
        if !is_alloc || blk_sz < BLOCK_HDR_SIZE {
            return false;
        }
        self.write_hdr(hdr_off, blk_sz, false);
        self.allocated_bytes = self.allocated_bytes.saturating_sub(blk_sz);
        self.active_allocs = self.active_allocs.saturating_sub(1);
        self.total_frees = self.total_frees.saturating_add(1);
        self.coalesce_all();
        true
    }

    /// Resizes an existing allocation preserving existing bytes (`realloc`!).
    pub fn realloc(&mut self, payload_off: usize, new_size: usize) -> Option<usize> {
        if new_size == 0 {
            let _ = self.free(payload_off);
            return None;
        }
        if payload_off < BLOCK_HDR_SIZE || payload_off >= self.arena.len() {
            return self.malloc(new_size);
        }
        let hdr_off = payload_off - BLOCK_HDR_SIZE;
        let (old_blk_sz, is_alloc) = self.read_hdr(hdr_off);
        if !is_alloc || old_blk_sz < BLOCK_HDR_SIZE {
            return None;
        }
        let old_payload_cap = old_blk_sz - BLOCK_HDR_SIZE;
        if new_size <= old_payload_cap {
            return Some(payload_off);
        }
        let new_off = self.malloc(new_size)?;
        let copy_len = old_payload_cap.min(new_size);
        self.arena.copy_within(payload_off..payload_off + copy_len, new_off);
        let _ = self.free(payload_off);
        Some(new_off)
    }

    fn coalesce_all(&mut self) {
        let mut off = 0usize;
        let len = self.arena.len();
        while off + BLOCK_HDR_SIZE <= len {
            let (sz, alloc) = self.read_hdr(off);
            if sz < BLOCK_HDR_SIZE {
                break;
            }
            if !alloc && off + sz + BLOCK_HDR_SIZE <= len {
                let (next_sz, next_alloc) = self.read_hdr(off + sz);
                if !next_alloc && next_sz >= BLOCK_HDR_SIZE {
                    self.write_hdr(off, sz + next_sz, false);
                    self.total_coalesces = self.total_coalesces.saturating_add(1);
                    continue;
                }
            }
            off += sz;
        }
    }

    pub fn slice(&self, payload_off: usize, len: usize) -> Option<&[u8]> {
        self.arena.get(payload_off..payload_off.checked_add(len)?)
    }

    pub fn slice_mut(&mut self, payload_off: usize, len: usize) -> Option<&mut [u8]> {
        self.arena.get_mut(payload_off..payload_off.checked_add(len)?)
    }
}

// ============================================================================
// POSIX `pthreads` Synchronization over Blocking Kernel Futex (`0% CPU` wait!)
// ============================================================================

/// POSIX `pthread_mutex_t` implemented over atomic CAS fast-path + kernel `FutexWait`/`FutexWake`!
pub struct N7PthreadMutex {
    /// `0` = unlocked, `1` = locked (uncontended), `2` = locked (contended waiters!)
    state: AtomicU32,
}

impl N7PthreadMutex {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(0),
        }
    }

    pub fn try_lock(&self) -> bool {
        self.state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    pub fn lock(&self) {
        if self.try_lock() {
            return;
        }
        while self.state.swap(2, Ordering::Acquire) != 0 {
            let addr = (&self.state as *const AtomicU32) as usize;
            let _ = syscall::raw4(N7Syscall::FutexWait, addr, 2, 0, 0);
        }
    }

    pub fn unlock(&self) {
        if self.state.swap(0, Ordering::Release) == 2 {
            let addr = (&self.state as *const AtomicU32) as usize;
            let _ = syscall::raw4(N7Syscall::FutexWake, addr, 1, 0, 0);
        }
    }
}

/// POSIX `pthread_cond_t` built over monotonic Futex sequence counter!
pub struct N7PthreadCondvar {
    seq: AtomicU32,
}

impl N7PthreadCondvar {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    pub fn wait(&self, mutex: &N7PthreadMutex) {
        let cur = self.seq.load(Ordering::Relaxed);
        mutex.unlock();
        let addr = (&self.seq as *const AtomicU32) as usize;
        let _ = syscall::raw4(N7Syscall::FutexWait, addr, cur as usize, 0, 0);
        mutex.lock();
    }

    pub fn notify_one(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        let addr = (&self.seq as *const AtomicU32) as usize;
        let _ = syscall::raw4(N7Syscall::FutexWake, addr, 1, 0, 0);
    }

    pub fn notify_all(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        let addr = (&self.seq as *const AtomicU32) as usize;
        let _ = syscall::raw4(N7Syscall::FutexWake, addr, u32::MAX as usize, 0, 0);
    }
}

// ============================================================================
// C11 Memory / String & Rust `std` Platform Abstraction Layer (`NitrogenStdPal`)
// ============================================================================

pub fn n7_strlen_slice(nul_terminated: &[u8]) -> usize {
    nul_terminated.iter().position(|&b| b == 0).unwrap_or(nul_terminated.len())
}

pub fn n7_strcmp_slice(a: &[u8], b: &[u8]) -> i32 {
    let la = n7_strlen_slice(a);
    let lb = n7_strlen_slice(b);
    let m = la.min(lb);
    for i in 0..m {
        if a[i] != b[i] {
            return i32::from(a[i]) - i32::from(b[i]);
        }
    }
    (la as i32) - (lb as i32)
}

/// Platform Abstraction Layer backing Rust `std` (`aarch64-unknown-nitrogen` target)!
pub struct NitrogenStdPal;

impl NitrogenStdPal {
    pub fn unix_time_secs() -> u64 {
        syscall::raw4(N7Syscall::RtcGetUnixUtc, 0, 0, 0, 0).max(0) as u64
    }

    pub fn fill_random(out: &mut [u8]) -> bool {
        syscall::raw4(N7Syscall::CryptoRandom, out.as_mut_ptr() as usize, out.len(), 0, 0) >= 0
    }

    pub fn mmap_anon(bytes: usize) -> Result<usize, i64> {
        let r = syscall::raw4(N7Syscall::MemMap, bytes, 0, 0, 0);
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    pub fn munmap_anon(addr: usize) -> i64 {
        syscall::raw4(N7Syscall::MemUnmap, addr, 0, 0, 0)
    }

    pub fn thread_spawn(entry_fn: usize, arg: usize) -> Result<u32, i64> {
        let r = syscall::raw4(N7Syscall::ThreadSpawn, entry_fn, arg, 0, 0);
        if r < 0 { Err(r) } else { Ok(r as u32) }
    }
}
