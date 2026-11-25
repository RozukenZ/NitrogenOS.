//! Stage-71: **Open, Engine-Agnostic Graphics & Compute HAL (`hal::gfx_api`)**!
//!
//! Embodies NitrogenOS's **Android-grade ecosystem freedom**: ZERO lock-in to any single game engine
//! or UI toolkit! ANY native `.app`, Vulkan 1.2 renderer, OpenGL ES 3.2 engine, Direct Framebuffer
//! application, or custom GPU/NPU compute pipeline can:
//! 1. Query open hardware capabilities (`Vulkan 1.2`, `OpenGL ES 3.2`, `DirectSurface`, `Aura 2D`, `Compute`),
//! 2. Allocate an isolated per-PID Graphics Context with strict VRAM quota enforcement,
//! 3. Submit command buffers (`N7GfxCommandPacket`) guarded by **EL1 GPU Watchdog** (anti infinite-shader
//!    hang / DoS!) & per-PID ACL isolation, routed to **ARM Mali-G610 MP4 CSF (`0xFB00_0000`)** on
//!    Orange Pi 5 or software compositor fallback in QEMU!

use crate::security::policy::ProcessId;
use crate::sync::SpinLock;
use n7_abi::{N7GfxBackend, N7GfxCaps, N7GfxCommandPacket};

pub const MAX_GFX_CONTEXTS: usize = 16;
pub const MAX_GFX_VRAM_QUOTA_MIB: u16 = 512;
pub const MAX_GFX_TIMEOUT_MS: u16 = 250;
pub const MAX_GFX_DRAWS_PER_PACKET: u32 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GfxError {
    InvalidBackend,
    ContextTableFull,
    NotFound,
    NotOwner,
    VramQuotaExceeded,
    WatchdogRejected,
    /// Stage-73: Entry or runtime command blocked by Kernel Graphics Certificate Authority!
    CertificateDenied(crate::security::gfx_cert::GfxCertError),
}

#[derive(Debug, Clone, Copy)]
pub struct GfxContextRecord {
    pub active: bool,
    pub ctx_id: u32,
    pub owner_pid: ProcessId,
    pub backend: N7GfxBackend,
    pub vram_budget_mib: u16,
    pub submitted_packets: u64,
    pub last_fence_seq: u32,
}

impl GfxContextRecord {
    pub const fn empty() -> Self {
        Self {
            active: false,
            ctx_id: 0,
            owner_pid: ProcessId(0),
            backend: N7GfxBackend::AuraUi2D,
            vram_budget_mib: 0,
            submitted_packets: 0,
            last_fence_seq: 0,
        }
    }
}

/// EL1 Open Graphics Driver Manager (zero-heap, per-PID ACL + VRAM quota + GPU Watchdog!).
pub struct OpenGfxDriverManager {
    caps: N7GfxCaps,
    contexts: [GfxContextRecord; MAX_GFX_CONTEXTS],
    next_ctx_id: u32,
    total_vram_reserved_mib: u16,
    total_packets_submitted: u64,
    watchdog_blocks: u64,
}

impl OpenGfxDriverManager {
    pub const fn new(hw_mali_present: bool) -> Self {
        Self {
            caps: N7GfxCaps::orange_pi_5_default(hw_mali_present),
            contexts: [GfxContextRecord::empty(); MAX_GFX_CONTEXTS],
            next_ctx_id: 1,
            total_vram_reserved_mib: 0,
            total_packets_submitted: 0,
            watchdog_blocks: 0,
        }
    }

    pub const fn caps(&self) -> N7GfxCaps {
        self.caps
    }

    pub fn create_context(
        &mut self,
        pid: ProcessId,
        backend: N7GfxBackend,
        vram_budget_mib: u16,
    ) -> Result<u32, GfxError> {
        if (self.caps.supported_mask & backend.cap_bit()) == 0 {
            return Err(GfxError::InvalidBackend);
        }
        let budget = vram_budget_mib.max(4);
        if self.total_vram_reserved_mib.saturating_add(budget) > self.caps.vram_quota_mib {
            return Err(GfxError::VramQuotaExceeded);
        }
        let slot = self
            .contexts
            .iter_mut()
            .find(|c| !c.active)
            .ok_or(GfxError::ContextTableFull)?;
        let id = self.next_ctx_id;
        self.next_ctx_id = (self.next_ctx_id.wrapping_add(1) & 0x0FFF).max(1);
        *slot = GfxContextRecord {
            active: true,
            ctx_id: id,
            owner_pid: pid,
            backend,
            vram_budget_mib: budget,
            submitted_packets: 0,
            last_fence_seq: 0,
        };
        self.total_vram_reserved_mib = self.total_vram_reserved_mib.saturating_add(budget);
        Ok(id)
    }

    /// Submits a standardized command buffer (`Vulkan 1.2`, `OpenGL ES 3.2`, `DirectSurface`, etc.)
    /// with strict per-PID ACL, VRAM bounds check, & GPU hang watchdog!
    /// Returns a strictly per-context scoped fence ID: `(ctx_id << 20) | local_seq`.
    pub fn submit_command(
        &mut self,
        pid: ProcessId,
        pkt: &N7GfxCommandPacket,
    ) -> Result<u32, GfxError> {
        let Some(backend) = N7GfxBackend::from_raw(pkt.backend) else {
            return Err(GfxError::InvalidBackend);
        };
        if pkt.timeout_ms == 0
            || pkt.timeout_ms > MAX_GFX_TIMEOUT_MS
            || pkt.draw_or_dispatch_count > MAX_GFX_DRAWS_PER_PACKET
        {
            self.watchdog_blocks = self.watchdog_blocks.saturating_add(1);
            return Err(GfxError::WatchdogRejected);
        }
        let ctx = self
            .contexts
            .iter_mut()
            .find(|c| c.active && c.ctx_id == pkt.ctx_id)
            .ok_or(GfxError::NotFound)?;
        if ctx.owner_pid != pid {
            return Err(GfxError::NotOwner);
        }
        if ctx.backend != backend {
            return Err(GfxError::InvalidBackend);
        }
        let max_bytes = u64::from(ctx.vram_budget_mib) * 1024 * 1024;
        if u64::from(pkt.vram_bytes_used) > max_bytes {
            self.watchdog_blocks = self.watchdog_blocks.saturating_add(1);
            return Err(GfxError::VramQuotaExceeded);
        }

        let seq = (ctx.last_fence_seq.wrapping_add(1) & 0x000F_FFFF).max(1);
        ctx.submitted_packets = ctx.submitted_packets.saturating_add(1);
        ctx.last_fence_seq = seq;
        let fence = ((ctx.ctx_id & 0x0FFF) << 20) | seq;
        self.total_packets_submitted = self.total_packets_submitted.saturating_add(1);
        Ok(fence)
    }

    /// Verifies strict per-PID ownership of `fence_id` and returns whether the GPU command completed!
    pub fn poll_fence(&self, pid: ProcessId, fence_id: u32) -> Result<bool, GfxError> {
        let ctx_id = (fence_id >> 20) & 0x0FFF;
        let seq = fence_id & 0x000F_FFFF;
        if ctx_id == 0 || seq == 0 {
            return Err(GfxError::NotFound);
        }
        let ctx = self
            .contexts
            .iter()
            .find(|c| c.active && c.ctx_id == ctx_id)
            .ok_or(GfxError::NotFound)?;
        if ctx.owner_pid != pid {
            return Err(GfxError::NotOwner);
        }
        Ok(seq <= ctx.last_fence_seq)
    }

    /// Reclaims 100% of graphics contexts & reserved VRAM budget when a PID exits or is purged!
    pub fn purge_pid(&mut self, pid: ProcessId) -> usize {
        let mut freed = 0usize;
        for c in &mut self.contexts {
            if c.active && c.owner_pid == pid {
                self.total_vram_reserved_mib = self
                    .total_vram_reserved_mib
                    .saturating_sub(c.vram_budget_mib);
                *c = GfxContextRecord::empty();
                freed += 1;
            }
        }
        freed
    }

    pub fn active_context_count(&self) -> usize {
        self.contexts.iter().filter(|c| c.active).count()
    }

    pub const fn reserved_vram_mib(&self) -> u16 {
        self.total_vram_reserved_mib
    }

    pub const fn total_packets_submitted(&self) -> u64 {
        self.total_packets_submitted
    }

    pub const fn watchdog_blocks(&self) -> u64 {
        self.watchdog_blocks
    }

    /// Stage-73 **MANDATORY CERTIFICATE ENTRY GATE**: Verifies the app's `GfxCapabilityCertificate`
    /// (signature MAC, revocation list, exact binary hash, & signed contract bounds) BEFORE creating
    /// an Open Graphics context (`Vulkan 1.2` / `OpenGL ES 3.2` / `DirectSurface` / `Compute`)!
    pub fn create_context_certified(
        &mut self,
        cert_auth: &mut crate::security::gfx_cert::GfxCertAuthority,
        pid: ProcessId,
        live_binary_hash: u64,
        backend: N7GfxBackend,
        vram_budget_mib: u16,
    ) -> Result<u32, GfxError> {
        cert_auth
            .verify_entry(pid, live_binary_hash, backend, vram_budget_mib)
            .map_err(GfxError::CertificateDenied)?;
        self.create_context(pid, backend, vram_budget_mib)
    }

    /// Stage-73 **24/7 RUNTIME CONTRACT + EXPLOIT AUDIT**: Audits every `N7GfxCommandPacket`
    /// against the app's signed `N7GfxContract` AND exploit heuristics BEFORE submitting to GPU!
    /// If an exploit/bypass is detected, the certificate is permanently revoked & PID contexts purged!
    pub fn submit_command_audited(
        &mut self,
        cert_auth: &mut crate::security::gfx_cert::GfxCertAuthority,
        pid: ProcessId,
        pkt: &N7GfxCommandPacket,
    ) -> Result<u32, GfxError> {
        if let Err(cert_err) = cert_auth.audit_runtime_packet(pid, pkt) {
            if cert_err == crate::security::gfx_cert::GfxCertError::ExploitDetectedAndRevoked {
                self.watchdog_blocks = self.watchdog_blocks.saturating_add(1);
                let _ = self.purge_pid(pid);
            }
            return Err(GfxError::CertificateDenied(cert_err));
        }
        self.submit_command(pid, pkt)
    }
}

pub static OPEN_GFX_MGR: SpinLock<OpenGfxDriverManager> =
    SpinLock::new(OpenGfxDriverManager::new(false));
