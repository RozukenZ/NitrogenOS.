//! Stage-68: **Zero-Copy Double-Buffered `AuraSurface` Direct Pixel Pool** (Game & Engine Swapchain)!
//!
//! Designed specifically for high-FPS 2D/3D engines (e.g. **Cogent Engine**) and custom video/canvas apps:
//! - Bypasses the 64-command UI `AuraDisplayList` by granting an app a direct **double-buffered**
//!   BGRA8888 pixel swapchain (`front_idx` read by compositor, `back_idx` written by game!).
//! - **`present()` performs an O(1) atomic front/back index swap (`0 memcpy`!)** eliminating tearing!
//! - Strict **per-PID ownership** + automatic `purge_pid()` zero-scrub on crash or exit!
//! - Includes fast integer 2× upscaling blit (`blit_front_to_canvas`) onto NitrogenOS's `FramebufferCanvas`!

use crate::drivers::framebuffer::FramebufferCanvas;
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::AuraSurfaceDesc;

pub const MAX_AURA_SURFACES: usize = 2;
/// Compact zero-heap backing resolution (`96×96` BGRA8888 per plane = `36 KiB` -> 2 planes × 2 slots = `144 KiB` `.bss`).
pub const SURFACE_BACKING_W: usize = 96;
pub const SURFACE_BACKING_H: usize = 96;
pub const SURFACE_PIXELS: usize = SURFACE_BACKING_W * SURFACE_BACKING_H;
/// Orange Pi 5 dedicated VRAM DMA base for hardware Mali-G610 full-resolution surfaces (`720×1280`+!).
pub const OPI5_SURFACE_DMA_BASE: u64 = 0x4B00_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceError {
    PoolFull,
    NotFound,
    NotOwner,
    TaskHalted,
    InvalidDimensions,
}

pub struct AuraSurfaceSlot {
    pub active: bool,
    pub surface_id: u32,
    pub owner_pid: ProcessId,
    pub width: u16,
    pub height: u16,
    pub front_idx: usize,
    pub frame_seq: u64,
    pub dma_phys_base: u64,
    buffers: [[u32; SURFACE_PIXELS]; 2],
}

impl AuraSurfaceSlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            surface_id: 0,
            owner_pid: ProcessId(0),
            width: 0,
            height: 0,
            front_idx: 0,
            frame_seq: 0,
            dma_phys_base: 0,
            buffers: [[0u32; SURFACE_PIXELS]; 2],
        }
    }

    pub const fn back_idx(&self) -> usize {
        1 - self.front_idx
    }

    pub fn descriptor(&self) -> AuraSurfaceDesc {
        AuraSurfaceDesc {
            surface_id: self.surface_id,
            width: self.width,
            height: self.height,
            stride_px: self.width,
            format_bgra8888: 1,
            flags: self.front_idx as u8,
            pixel_vaddr: self.dma_phys_base,
        }
    }

    pub fn back_buffer_mut(&mut self) -> &mut [u32; SURFACE_PIXELS] {
        let b = self.back_idx();
        &mut self.buffers[b]
    }

    pub fn front_buffer(&self) -> &[u32; SURFACE_PIXELS] {
        &self.buffers[self.front_idx]
    }
}

/// Zero-heap kernel swapchain pool managing direct double-buffered `AuraSurface`s!
pub struct AuraSurfacePool {
    slots: [AuraSurfaceSlot; MAX_AURA_SURFACES],
    next_id: u32,
    total_presents: u64,
}

impl AuraSurfacePool {
    pub const fn new() -> Self {
        Self {
            slots: [AuraSurfaceSlot::empty(), AuraSurfaceSlot::empty()],
            next_id: 1,
            total_presents: 0,
        }
    }

    pub const fn total_presents(&self) -> u64 {
        self.total_presents
    }

    /// Acquires a new double-buffered `AuraSurface` owned exclusively by `pid`!
    pub fn acquire(
        &mut self,
        pid: ProcessId,
        width: u16,
        height: u16,
    ) -> Result<AuraSurfaceDesc, SurfaceError> {
        if crate::security::is_task_halted(pid) {
            return Err(SurfaceError::TaskHalted);
        }
        if width == 0 || height == 0 || width > 1920 || height > 1920 {
            return Err(SurfaceError::InvalidDimensions);
        }
        let idx = self
            .slots
            .iter()
            .position(|s| !s.active)
            .ok_or(SurfaceError::PoolFull)?;
        let sid = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let slot = &mut self.slots[idx];
        slot.active = true;
        slot.surface_id = sid;
        slot.owner_pid = pid;
        slot.width = width;
        slot.height = height;
        slot.front_idx = 0;
        slot.frame_seq = 0;
        slot.dma_phys_base = OPI5_SURFACE_DMA_BASE + (idx as u64) * 0x0080_0000;
        Ok(slot.descriptor())
    }

    /// Gives the owning PID direct mutable access to its BACK buffer (compositor safely reads FRONT!).
    pub fn back_buffer_mut(
        &mut self,
        pid: ProcessId,
        surface_id: u32,
    ) -> Result<&mut [u32; SURFACE_PIXELS], SurfaceError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.surface_id == surface_id)
            .ok_or(SurfaceError::NotFound)?;
        if slot.owner_pid != pid {
            return Err(SurfaceError::NotOwner);
        }
        Ok(slot.back_buffer_mut())
    }

    /// Atomically swaps front <-> back buffers (`0 memcpy` flip!) and returns the new frame sequence!
    pub fn present(&mut self, pid: ProcessId, surface_id: u32) -> Result<u64, SurfaceError> {
        if crate::security::is_task_halted(pid) {
            return Err(SurfaceError::TaskHalted);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.surface_id == surface_id)
            .ok_or(SurfaceError::NotFound)?;
        if slot.owner_pid != pid {
            return Err(SurfaceError::NotOwner);
        }
        slot.front_idx = 1 - slot.front_idx;
        slot.frame_seq = slot.frame_seq.saturating_add(1);
        self.total_presents = self.total_presents.saturating_add(1);
        Ok(slot.frame_seq)
    }

    /// Fast integer nearest/2× upscale blit of a surface's FRONT buffer onto a `FramebufferCanvas`!
    pub fn blit_front_to_canvas(
        &self,
        surface_id: u32,
        canvas: &mut FramebufferCanvas<'_>,
        dst_x: usize,
        dst_y: usize,
        scale: usize,
    ) -> bool {
        let Some(slot) = self.slots.iter().find(|s| s.active && s.surface_id == surface_id) else {
            return false;
        };
        let sc = scale.max(1);
        let front = slot.front_buffer();
        let copy_w = usize::from(slot.width).min(SURFACE_BACKING_W);
        let copy_h = usize::from(slot.height).min(SURFACE_BACKING_H);
        let cw = canvas.width();
        let ch = canvas.height();
        for sy in 0..copy_h {
            let src_row = sy * SURFACE_BACKING_W;
            for rep_y in 0..sc {
                let py = dst_y + sy * sc + rep_y;
                if py >= ch {
                    break;
                }
                let Some(row) = canvas.row_mut(py) else {
                    continue;
                };
                for sx in 0..copy_w {
                    let px_val = front[src_row + sx];
                    let base_x = dst_x + sx * sc;
                    if base_x >= cw {
                        break;
                    }
                    for rep_x in 0..sc {
                        let px = base_x + rep_x;
                        if px < cw {
                            row[px] = px_val;
                        }
                    }
                }
            }
        }
        true
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    /// Zero-scrubs & releases every surface owned by `pid` on app exit or crash!
    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.owner_pid == pid {
                slot.buffers[0].fill(0);
                slot.buffers[1].fill(0);
                slot.active = false;
                slot.surface_id = 0;
                slot.owner_pid = ProcessId(0);
                slot.frame_seq = 0;
                freed += 1;
            }
        }
        freed
    }
}

pub static AURA_SURFACES: SpinLock<AuraSurfacePool> = SpinLock::new(AuraSurfacePool::new());
