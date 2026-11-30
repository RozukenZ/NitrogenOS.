//! **N-Core Framework** (`n_core`) — Official System & Kernel Library of **N7 Kit**!
//!
//! Equivalent to Apple's `Foundation + CoreOS (libSystem)` for NitrogenOS `.app` bundles:
//! - Compiles directly via LLVM AOT to **Native ARM64 (`aarch64`)** (zero VM, zero GC!)
//! - Invokes NitrogenOS EL1 kernel via `svc #0` (`x8 = N7Syscall`, `x0..x3 = args`) on ARM64
//! - Exposes clean Rust modules AND `extern "C"` C-ABI symbols matching `sdk/n7-toolchain/include/n7kit.h`!

#![no_std]

pub mod libn7c;
pub mod simulator;

pub use n7_abi as abi;
use n7_abi::{
    AuraDisplayList, AuraInputEvent, AuraSurfaceDesc, N7ButtonEvent, N7ButtonGesture,
    N7CustomButtonAction, N7DisplayTopology, N7GameProfile, N7GfxBackend, N7GfxCaps,
    N7GfxCertIssuer, N7GfxCertStatus, N7GfxCommandPacket, N7GfxContract, N7GpsFix, N7GpsPrecision,
    N7IoCqe, N7IoSqe, N7LiveActivityActionEvent, N7LiveActivityPayload, N7NpuInfo, N7SpotlightItem,
    N7Syscall, N7ThermalBudget, N7WifiStatus, NPermissionKind, NPowerStatus, NStorageStats,
    N7_ERR_INVALID, N7_ERR_PROMPT_REQUIRED, N7_STATUS_OK,
};

/// Raw EL0 -> EL1 system call bridge (`svc #0` on ARM64 bare-metal, deterministic stub on host tests).
pub mod syscall {
    use super::*;

    #[inline]
    pub fn raw4(nr: N7Syscall, a0: usize, a1: usize, a2: usize, a3: usize) -> i64 {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let ret: i64;
            unsafe {
                core::arch::asm!(
                    "svc #0",
                    in("x8") nr as u32 as usize,
                    inout("x0") a0 => ret,
                    in("x1") a1,
                    in("x2") a2,
                    in("x3") a3,
                    options(nostack)
                );
            }
            ret
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        {
            let _ = (a0, a1, a2, a3);
            match nr {
                N7Syscall::AbiVersion => i64::from(n7_abi::N7_KIT_ABI_VERSION),
                N7Syscall::AuraCommitDisplayList
                | N7Syscall::ProcessYield
                | N7Syscall::SleepMs
                | N7Syscall::FsClose
                | N7Syscall::AudioWritePcm => N7_STATUS_OK,
                N7Syscall::UptimeMs => 1000,
                _ => N7_STATUS_OK,
            }
        }
    }

    pub fn abi_version() -> u32 {
        raw4(N7Syscall::AbiVersion, 0, 0, 0, 0) as u32
    }

    pub fn aura_commit_display_list(dl: &AuraDisplayList) -> i64 {
        raw4(
            N7Syscall::AuraCommitDisplayList,
            (dl as *const AuraDisplayList) as usize,
            core::mem::size_of::<AuraDisplayList>(),
            0,
            0,
        )
    }

    pub fn aura_poll_event(out: &mut AuraInputEvent) -> i64 {
        raw4(
            N7Syscall::AuraPollEvent,
            (out as *mut AuraInputEvent) as usize,
            0,
            0,
            0,
        )
    }
}

/// Pillar 2: **N-Core FS** — File I/O (`NFile`) & Storage Manager (`NStorage`)!
pub mod fs {
    use super::*;

    pub const O_READ: u32 = 1 << 0;
    pub const O_WRITE: u32 = 1 << 1;
    pub const O_CREATE: u32 = 1 << 2;

    /// Lightweight file descriptor handle inside an `.app` sandbox (scoped to `/storage/emulated/0/`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NFile {
        fd: i32,
    }

    impl NFile {
        pub fn open(path: &str, flags: u32) -> Result<Self, i64> {
            let ret = syscall::raw4(
                N7Syscall::FsOpen,
                path.as_ptr() as usize,
                path.len(),
                flags as usize,
                0,
            );
            if ret < 0 {
                Err(ret)
            } else {
                Ok(Self { fd: ret as i32 })
            }
        }

        pub fn open_readonly(path: &str) -> Result<Self, i64> {
            Self::open(path, O_READ)
        }

        pub fn create_or_write(path: &str) -> Result<Self, i64> {
            Self::open(path, O_READ | O_WRITE | O_CREATE)
        }

        pub const fn fd(&self) -> i32 {
            self.fd
        }

        pub fn read(&self, buf: &mut [u8]) -> Result<usize, i64> {
            let ret = syscall::raw4(
                N7Syscall::FsRead,
                self.fd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
                0,
            );
            if ret < 0 { Err(ret) } else { Ok(ret as usize) }
        }

        pub fn write(&self, data: &[u8]) -> Result<usize, i64> {
            let ret = syscall::raw4(
                N7Syscall::FsWrite,
                self.fd as usize,
                data.as_ptr() as usize,
                data.len(),
                0,
            );
            if ret < 0 { Err(ret) } else { Ok(ret as usize) }
        }

        pub fn close(self) -> i64 {
            syscall::raw4(N7Syscall::FsClose, self.fd as usize, 0, 0, 0)
        }
    }

    pub struct NStorage;

    impl NStorage {
        pub fn stat() -> NStorageStats {
            let mut st = NStorageStats {
                total_mib: 65_536,
                free_mib: 54_200,
                system_vault_sealed: 1,
                cow_protection_active: 1,
                reserved: [0; 2],
            };
            let _ = syscall::raw4(
                N7Syscall::StorageStat,
                (&mut st as *mut NStorageStats) as usize,
                0,
                0,
                0,
            );
            st
        }

        pub fn remove(path: &str) -> i64 {
            syscall::raw4(N7Syscall::FsRemove, path.as_ptr() as usize, path.len(), 0, 0)
        }
    }
}

/// Pillar 3: **N-Core Core** — Memory, Process/Thread, IPC & Power Management!
pub mod mem {
    use super::*;

    /// Requests anonymous RW pages from NitrogenOS EL1 (`strict W^X`: executable bit never combined with write).
    pub fn mmap_rw(bytes: usize) -> Result<usize, i64> {
        if bytes == 0 {
            return Err(N7_ERR_INVALID);
        }
        let ret = syscall::raw4(N7Syscall::MemMap, bytes, 0, 0, 0);
        if ret < 0 { Err(ret) } else { Ok(ret as usize) }
    }

    pub fn munmap(addr: usize, bytes: usize) -> i64 {
        syscall::raw4(N7Syscall::MemUnmap, addr, bytes, 0, 0)
    }

    /// Checked handle to an EL1-granted anonymous strict-W^X (`RW` non-exec) memory region!
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NMemoryBlock {
        vaddr: usize,
        bytes: usize,
    }

    impl NMemoryBlock {
        pub fn alloc_rw(bytes: usize) -> Result<Self, i64> {
            let vaddr = mmap_rw(bytes)?;
            Ok(Self { vaddr, bytes })
        }

        pub const fn vaddr(&self) -> usize {
            self.vaddr
        }

        pub const fn len(&self) -> usize {
            self.bytes
        }

        pub const fn is_empty(&self) -> bool {
            self.bytes == 0
        }

        pub fn unmap(self) -> i64 {
            munmap(self.vaddr, self.bytes)
        }
    }

    /// Zero-dependency fixed-buffer bump allocator usable inside tiny `#![no_std]` `.app` binaries!
    pub struct NScratchArena<const N: usize> {
        buf: [u8; N],
        cursor: usize,
    }

    impl<const N: usize> NScratchArena<N> {
        pub const fn new() -> Self {
            Self {
                buf: [0u8; N],
                cursor: 0,
            }
        }

        pub fn alloc_slice(&mut self, len: usize) -> Option<&mut [u8]> {
            let aligned = (self.cursor + 7) & !7;
            if aligned.checked_add(len)? > N {
                return None;
            }
            self.cursor = aligned + len;
            Some(&mut self.buf[aligned..aligned + len])
        }

        pub fn reset(&mut self) {
            self.cursor = 0;
        }

        pub const fn used_bytes(&self) -> usize {
            self.cursor
        }
    }
}

pub mod process {
    use super::*;

    pub fn yield_now() {
        let _ = syscall::raw4(N7Syscall::ProcessYield, 0, 0, 0, 0);
    }

    pub fn sleep_ms(ms: u32) {
        let _ = syscall::raw4(N7Syscall::SleepMs, ms as usize, 0, 0, 0);
    }

    pub fn uptime_ms() -> u64 {
        syscall::raw4(N7Syscall::UptimeMs, 0, 0, 0, 0).max(0) as u64
    }

    pub fn exit(code: i32) {
        let _ = syscall::raw4(N7Syscall::AppExit, code as usize, 0, 0, 0);
    }
}

pub mod ipc {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NIpcPort(pub u32);

    impl NIpcPort {
        pub fn create() -> Result<Self, i64> {
            let ret = syscall::raw4(N7Syscall::IpcCreate, 0, 0, 0, 0);
            if ret < 0 { Err(ret) } else { Ok(Self(ret as u32)) }
        }

        pub fn send(&self, payload: &[u8]) -> i64 {
            syscall::raw4(
                N7Syscall::IpcSend,
                self.0 as usize,
                payload.as_ptr() as usize,
                payload.len(),
                0,
            )
        }

        pub fn recv(&self, out: &mut [u8]) -> i64 {
            syscall::raw4(
                N7Syscall::IpcRecv,
                self.0 as usize,
                out.as_mut_ptr() as usize,
                out.len(),
                0,
            )
        }
    }

    /// Stage-57: Zero-Copy Shared Memory IPC Channel handle (transfers pointer metadata, `0 memcpy`!).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NShmChannel {
        pub shm_id: u32,
    }

    impl NShmChannel {
        pub fn create() -> Result<Self, i64> {
            let ret = syscall::raw4(N7Syscall::ShmCreate, 0, 0, 0, 0);
            if ret < 0 { Err(ret) } else { Ok(Self { shm_id: ret as u32 }) }
        }

        pub fn attach(shm_id: u32) -> Result<usize, i64> {
            let ret = syscall::raw4(N7Syscall::ShmAttach, shm_id as usize, 0, 0, 0);
            if ret < 0 { Err(ret) } else { Ok(ret as usize) }
        }

        pub fn commit_zero_copy(&self, offset: u16, len: u16) -> i64 {
            syscall::raw4(
                N7Syscall::ShmCommitZeroCopy,
                self.shm_id as usize,
                usize::from(offset),
                usize::from(len),
                0,
            )
        }
    }
}

pub mod power {
    use super::*;

    /// Lifecycle hooks implemented by `.app`s to cooperate with NitrogenOS Freeze-on-Switch (`0% CPU`!).
    pub trait AppLifecycle {
        fn on_freeze(&mut self) {}
        fn on_resume(&mut self) {}
    }

    pub struct NPower;

    impl NPower {
        pub fn status() -> NPowerStatus {
            let mut st = NPowerStatus {
                battery_pct: 85,
                charging: 0,
                thermal_celsius: 34,
                dark_mode: 0,
            };
            let _ = syscall::raw4(
                N7Syscall::PowerBatteryInfo,
                (&mut st as *mut NPowerStatus) as usize,
                0,
                0,
                0,
            );
            st
        }

        pub fn is_dark_mode() -> bool {
            Self::status().dark_mode != 0
        }

        pub fn is_low_battery() -> bool {
            Self::status().battery_pct <= 20
        }
    }
}

/// Pillar 4: **N-Core I/O & Connectivity** — Network Sockets & Audio/Camera Peripherals!
pub mod net {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NSocket(pub i32);

    impl NSocket {
        pub fn open_udp() -> Result<Self, i64> {
            let ret = syscall::raw4(N7Syscall::NetSocketOpen, 1, 0, 0, 0);
            if ret < 0 { Err(ret) } else { Ok(Self(ret as i32)) }
        }

        /// Stage-57: Opens a TCP stream socket (`proto = 2`) backed by RFC-793 TCP + AI Firewall!
        pub fn open_tcp() -> Result<Self, i64> {
            let ret = syscall::raw4(N7Syscall::NetSocketOpen, 2, 0, 0, 0);
            if ret < 0 { Err(ret) } else { Ok(Self(ret as i32)) }
        }

        pub fn send(&self, data: &[u8]) -> i64 {
            syscall::raw4(
                N7Syscall::NetSend,
                self.0 as usize,
                data.as_ptr() as usize,
                data.len(),
                0,
            )
        }
    }
}

pub mod peripheral {
    use super::*;

    pub struct NAudioStream;

    impl NAudioStream {
        pub fn write_pcm_stereo_i16(samples: &[i16]) -> i64 {
            syscall::raw4(
                N7Syscall::AudioWritePcm,
                samples.as_ptr() as usize,
                samples.len() * 2,
                0,
                0,
            )
        }

        /// Stage-59: Submits a `<10ms` stereo quantum to a named bus (`0..3`) in the Unified Audio Graph Mixer!
        pub fn write_mixed_bus(bus_id: u8, samples: &[i16]) -> i64 {
            syscall::raw4(
                N7Syscall::AudioMixWrite,
                usize::from(bus_id),
                samples.as_ptr() as usize,
                samples.len() * 2,
                0,
            )
        }
    }

    /// Stage-60: Hardware Media Codec API (`RKMPP` 4K/8K H.264/H.265/AV1 VPU bridge!).
    pub struct NVpuCodec;
    impl NVpuCodec {
        pub fn decode_frame(codec_id: u8, width: u16, height: u16, bitstream_bytes: usize) -> i64 {
            syscall::raw4(
                N7Syscall::VpuDecodeFrame,
                usize::from(codec_id),
                (usize::from(width) << 16) | usize::from(height),
                bitstream_bytes,
                0,
            )
        }
    }

    /// Stage-59: Global `.ntheme` Pack & Capability-Gated Direct Hardware API wrappers!
    pub struct NDirectHw;
    impl NDirectHw {
        pub fn set_dvfs_and_refresh(profile_id: u8, display_hz: u16) -> i64 {
            syscall::raw4(
                N7Syscall::DirectHwConfig,
                usize::from(profile_id),
                usize::from(display_hz),
                0,
                0,
            )
        }

        pub fn apply_theme_pack(blob: &[u8]) -> i64 {
            syscall::raw4(N7Syscall::ThemeApply, blob.as_ptr() as usize, blob.len(), 0, 0)
        }
    }
}

/// Pillar 5: **N-Core Security** — User Auth, Permission Requests & Cryptography!
pub mod security {
    use super::*;

    pub struct NAuth;
    impl NAuth {
        pub fn verify_user_pin() -> bool {
            syscall::raw4(N7Syscall::AuthVerifyUser, 0, 0, 0, 0) == N7_STATUS_OK
        }

        /// Verifies a 4-digit PIN directly inside EL1's constant-time salted PIN vault (salt never leaves EL1!).
        pub fn verify_user_pin_bytes(pin: &[u8; 4]) -> bool {
            syscall::raw4(N7Syscall::AuthVerifyUser, pin.as_ptr() as usize, 4, 0, 0) == N7_STATUS_OK
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NPermOutcome {
        Allowed,
        PromptRequired,
        Denied,
    }

    pub struct NPermission;
    impl NPermission {
        pub fn request(kind: NPermissionKind) -> bool {
            syscall::raw4(N7Syscall::PermRequest, kind as u32 as usize, 0, 0, 0) == N7_STATUS_OK
        }

        pub fn request_detailed(kind: NPermissionKind) -> NPermOutcome {
            match syscall::raw4(N7Syscall::PermRequest, kind as u32 as usize, 0, 0, 0) {
                N7_STATUS_OK => NPermOutcome::Allowed,
                N7_ERR_PROMPT_REQUIRED => NPermOutcome::PromptRequired,
                _ => NPermOutcome::Denied,
            }
        }
    }

    pub struct NCrypto;
    impl NCrypto {
        /// Fast deterministic 64-bit FNV-1a integrity hash usable in `#![no_std]` `.app`s.
        pub fn fnv1a_64(data: &[u8]) -> u64 {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for &b in data {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h
        }

        pub fn seal_secret(plain: &[u8], out: &mut [u8]) -> i64 {
            syscall::raw4(
                N7Syscall::CryptoAeadSeal,
                plain.as_ptr() as usize,
                plain.len(),
                out.as_mut_ptr() as usize,
                out.len(),
            )
        }

        /// Constant-time 128-bit EL1 AEAD authentication & decryption (returns `N7_ERR_TAMPERED` on 1-bit flip!).
        pub fn unseal_secret(sealed: &[u8], out_plain: &mut [u8]) -> i64 {
            syscall::raw4(
                N7Syscall::CryptoAeadUnseal,
                sealed.as_ptr() as usize,
                sealed.len(),
                out_plain.as_mut_ptr() as usize,
                out_plain.len(),
            )
        }

        /// Requests 64 bits of hardware-mixed entropy from EL1 (`CNTPCT_EL0` + ARX diffusion).
        pub fn random_u64() -> u64 {
            syscall::raw4(N7Syscall::CryptoRandom, 0, 0, 0, 0) as u64
        }
    }
}

/// Stage-58: **N-Core Async I/O (`NIoRing`)** — Non-blocking `io_uring`-style SQ/CQ bridge!
pub mod io_ring {
    use super::*;

    pub struct NIoRing;
    impl NIoRing {
        pub fn submit(sqe: &N7IoSqe) -> i64 {
            syscall::raw4(
                N7Syscall::IoRingSubmit,
                (sqe as *const N7IoSqe) as usize,
                core::mem::size_of::<N7IoSqe>(),
                0,
                0,
            )
        }

        pub fn poll(out: &mut N7IoCqe) -> i64 {
            syscall::raw4(
                N7Syscall::IoRingPoll,
                (out as *mut N7IoCqe) as usize,
                core::mem::size_of::<N7IoCqe>(),
                0,
                0,
            )
        }
    }
}

/// Stage-58: **N-Core Embedded Database (`NDatabase` / `N-DB`)** — Ultra-fast per-app binary KV store!
pub mod db {
    use super::*;

    pub struct NDatabase;
    impl NDatabase {
        pub fn put(key: &[u8], val: &[u8]) -> i64 {
            syscall::raw4(
                N7Syscall::DbPut,
                key.as_ptr() as usize,
                key.len(),
                val.as_ptr() as usize,
                val.len(),
            )
        }

        pub fn get(key: &[u8], out: &mut [u8]) -> i64 {
            syscall::raw4(
                N7Syscall::DbGet,
                key.as_ptr() as usize,
                key.len(),
                out.as_mut_ptr() as usize,
                out.len(),
            )
        }

        pub fn delete(key: &[u8]) -> i64 {
            syscall::raw4(N7Syscall::DbDelete, key.as_ptr() as usize, key.len(), 0, 0)
        }
    }
}

/// Stage-57: **N-Core Debug** — Deterministic Time-Travel Checkpoint Recorder!
pub mod debug {
    use super::*;

    pub struct NTimeTravel;
    impl NTimeTravel {
        /// Records a deterministic checkpoint `(tag_id, mem_digest)` in EL1 for post-crash rewind!
        pub fn snapshot(tag_id: u32, mem_digest: u64) -> i64 {
            syscall::raw4(
                N7Syscall::DebugSnapshot,
                tag_id as usize,
                mem_digest as usize,
                0,
                0,
            )
        }
    }
}

/// Stage-65: **N-Core Intelligence (`n_core::ai`)** — On-Device RK3588S `RKNN 6.0 TOPS` INT8 NPU SDK!
pub mod ai {
    use super::*;

    pub struct NNpu;
    impl NNpu {
        /// Runs quantized INT8 (`i8 × i8 -> i32`) inference on the 3-core RKNN NPU (zero cloud!).
        pub fn infer_threat_int8(features_q7: &[i8; 8]) -> i64 {
            syscall::raw4(
                N7Syscall::AiInferThreat,
                features_q7.as_ptr() as usize,
                features_q7.len(),
                0,
                0,
            )
        }

        /// Classifies an offline user command into a deterministic OS intent ID (zero cloud!).
        pub fn classify_intent(prompt: &str) -> i64 {
            syscall::raw4(
                N7Syscall::AiClassifyIntent,
                prompt.as_ptr() as usize,
                prompt.len(),
                0,
                0,
            )
        }

        /// Queries RK3588S NPU hardware capabilities (`3 cores, 6.0 TOPS, inference count`).
        pub fn info() -> N7NpuInfo {
            let mut info = N7NpuInfo::rk3588s_default();
            let _ = syscall::raw4(
                N7Syscall::AiNpuInfo,
                (&mut info as *mut N7NpuInfo) as usize,
                core::mem::size_of::<N7NpuInfo>(),
                0,
                0,
            );
            info
        }
    }
}

/// Stage-65: **N-Core Display Continuity (`n_core::display`)** — Mobile Portrait ↔ HDMI Desktop Mode!
pub mod display {
    use super::*;

    pub struct NDisplay;
    impl NDisplay {
        pub fn topology() -> N7DisplayTopology {
            let mut topo = N7DisplayTopology::mobile_portrait();
            let ret = syscall::raw4(
                N7Syscall::DisplayModeQuery,
                (&mut topo as *mut N7DisplayTopology) as usize,
                core::mem::size_of::<N7DisplayTopology>(),
                0,
                0,
            );
            if ret == 1 {
                topo = N7DisplayTopology::desktop_hdmi();
            }
            topo
        }

        pub fn is_desktop_mode() -> bool {
            Self::topology().is_desktop()
        }
    }
}

/// Stage-65: **N-Core Live Activities (`n_core::live_activity`)** — 3rd-Party Dynamic Island API!
pub mod live_activity {
    use super::*;

    pub struct NLiveActivity;
    impl NLiveActivity {
        pub fn publish(payload: &N7LiveActivityPayload) -> i64 {
            syscall::raw4(
                N7Syscall::LiveActivityUpdate,
                (payload as *const N7LiveActivityPayload) as usize,
                core::mem::size_of::<N7LiveActivityPayload>(),
                0,
                0,
            )
        }

        pub fn end(activity_id: u32) -> i64 {
            syscall::raw4(N7Syscall::LiveActivityEnd, activity_id as usize, 0, 0, 0)
        }

        /// Stage-68: Polls the next interactive action button tapped by user on this app's Dynamic Island!
        pub fn poll_action() -> Option<N7LiveActivityActionEvent> {
            let mut ev = N7LiveActivityActionEvent::empty();
            let ret = syscall::raw4(
                N7Syscall::LiveActivityActionPoll,
                (&mut ev as *mut N7LiveActivityActionEvent) as usize,
                core::mem::size_of::<N7LiveActivityActionEvent>(),
                0,
                0,
            );
            if ret > 0 {
                ev.activity_id = (ret >> 8) as u32;
                ev.action_id = (ret & 0xFF) as u8;
                Some(ev)
            } else {
                None
            }
        }
    }
}

/// Stage-68: **N-Core Game Mode & Performance Boost (`n_core::perf`)**!
///
/// Safe kernel-arbitrated boost API for games & open graphics renderers:
/// pins 4× Cortex-A76 Big Cores @ 2.4 GHz, freezes background apps via `zRAM-Lite`,
/// enables 120Hz VSync, & reports real-time thermal headroom!
pub mod perf {
    use super::*;

    pub struct NGameMode;
    impl NGameMode {
        pub fn enter(profile: N7GameProfile) -> i64 {
            syscall::raw4(N7Syscall::GameModeRequest, profile as u8 as usize, 0, 0, 0)
        }

        pub fn exit() -> i64 {
            Self::enter(N7GameProfile::Normal)
        }

        pub fn thermal_budget() -> N7ThermalBudget {
            let mut b = N7ThermalBudget::nominal_default();
            let packed = syscall::raw4(
                N7Syscall::ThermalBudgetQuery,
                (&mut b as *mut N7ThermalBudget) as usize,
                core::mem::size_of::<N7ThermalBudget>(),
                0,
                0,
            );
            if packed > 0 {
                b.temp_celsius = (packed & 0xFF) as u8;
                b.recommended_fps = ((packed >> 8) & 0xFF) as u16;
                b.state = ((packed >> 16) & 0xFF) as u8;
            }
            b
        }
    }
}

/// Stage-68: **N-Core Direct Pixel Surface (`n_core::surface`)** — Zero-Copy Double-Buffered Swapchain!
pub mod surface {
    use super::*;

    pub struct NSurface;
    impl NSurface {
        pub fn acquire(width: u16, height: u16) -> Result<AuraSurfaceDesc, i64> {
            let ret = syscall::raw4(
                N7Syscall::SurfaceAcquire,
                usize::from(width),
                usize::from(height),
                0,
                0,
            );
            if ret < 0 {
                Err(ret)
            } else {
                Ok(AuraSurfaceDesc {
                    surface_id: ret as u32,
                    width,
                    height,
                    stride_px: width,
                    format_bgra8888: 1,
                    flags: 0,
                    pixel_vaddr: 0,
                })
            }
        }

        /// Atomically swaps front/back buffers (`0 memcpy` flip!) and returns frame sequence number!
        pub fn present(surface_id: u32) -> i64 {
            syscall::raw4(N7Syscall::SurfacePresent, surface_id as usize, 0, 0, 0)
        }
    }
}

/// Stage-69: **N-Core Location / GNSS (`n_core::location`)** — Privacy-First NMEA-0183 GPS SDK!
pub mod location {
    use super::*;

    pub struct NLocation;
    impl NLocation {
        pub fn set_precision(precision: N7GpsPrecision) -> i64 {
            syscall::raw4(N7Syscall::GpsSetPrecision, precision as u8 as usize, 0, 0, 0)
        }

        pub fn last_fix() -> N7GpsFix {
            let mut fix = N7GpsFix::empty();
            let _ = syscall::raw4(
                N7Syscall::GpsGetFix,
                (&mut fix as *mut N7GpsFix) as usize,
                core::mem::size_of::<N7GpsFix>(),
                0,
                0,
            );
            fix
        }
    }
}

/// Stage-69: **N-Core Wi-Fi Connectivity (`n_core::wifi`)** — SSID Scanner & EL1 AEAD Vault!
pub mod wifi {
    use super::*;

    pub struct NWifi;
    impl NWifi {
        pub fn scan() -> i64 {
            syscall::raw4(N7Syscall::WifiScan, 0, 0, 0, 0)
        }

        pub fn connect(ssid: &str, passphrase: &str) -> i64 {
            syscall::raw4(
                N7Syscall::WifiConnect,
                ssid.as_ptr() as usize,
                ssid.len(),
                passphrase.as_ptr() as usize,
                passphrase.len(),
            )
        }

        pub fn status() -> N7WifiStatus {
            let mut st = N7WifiStatus::disconnected();
            let _ = syscall::raw4(
                N7Syscall::WifiStatus,
                (&mut st as *mut N7WifiStatus) as usize,
                core::mem::size_of::<N7WifiStatus>(),
                0,
                0,
            );
            st
        }
    }
}

/// Stage-69: **N-Core QR Engine (`n_core::qr`)** — ISO/IEC 18004 Real Scannable QR & Smart Router!
pub mod qr {
    use super::*;

    pub struct NQr;
    impl NQr {
        /// Encodes `payload` into a real ISO/IEC 18004 QR matrix (returns module width `21` or `25`!).
        pub fn encode_matrix_width(payload: &str) -> i64 {
            syscall::raw4(
                N7Syscall::QrEncode,
                payload.as_ptr() as usize,
                payload.len(),
                0,
                0,
            )
        }

        /// Parses & security-routes a scanned QR payload (`WIFI:`, `nitrogen://`, `https://`, `geo:`).
        pub fn route_payload(payload: &str) -> i64 {
            syscall::raw4(
                N7Syscall::QrRoutePayload,
                payload.as_ptr() as usize,
                payload.len(),
                0,
                0,
            )
        }
    }
}

/// Stage-65: **N-Core Global Spotlight & Deep Links (`n_core::search`)** — OS-Wide `N-DB` Indexer!
pub mod search {
    use super::*;

    pub struct NSpotlight;
    impl NSpotlight {
        pub fn index_item(item: &N7SpotlightItem) -> i64 {
            syscall::raw4(
                N7Syscall::SpotlightIndex,
                (item as *const N7SpotlightItem) as usize,
                core::mem::size_of::<N7SpotlightItem>(),
                0,
                0,
            )
        }

        pub fn search_count(query: &str) -> i64 {
            syscall::raw4(
                N7Syscall::SpotlightSearch,
                query.as_ptr() as usize,
                query.len(),
                0,
                0,
            )
        }

        pub fn resolve_deep_link(uri: &str) -> i64 {
            syscall::raw4(
                N7Syscall::DeepLinkResolve,
                uri.as_ptr() as usize,
                uri.len(),
                0,
                0,
            )
        }
    }
}

// === C-ABI Exports for Clang C/C++ `.app` Developers (`sdk/n7-toolchain/include/n7kit.h`) ===

#[no_mangle]
pub extern "C" fn n7_abi_version() -> u32 {
    syscall::abi_version()
}

#[no_mangle]
pub extern "C" fn n7_yield() {
    process::yield_now();
}

#[no_mangle]
pub extern "C" fn n7_uptime_ms() -> u64 {
    process::uptime_ms()
}

#[no_mangle]
pub extern "C" fn n7_mem_map(bytes: usize) -> i64 {
    syscall::raw4(N7Syscall::MemMap, bytes, 0, 0, 0)
}

#[no_mangle]
pub extern "C" fn n7_mem_unmap(addr: usize, bytes: usize) -> i64 {
    mem::munmap(addr, bytes)
}

#[no_mangle]
pub extern "C" fn n7_ipc_create() -> i64 {
    syscall::raw4(N7Syscall::IpcCreate, 0, 0, 0, 0)
}

#[no_mangle]
pub extern "C" fn n7_crypto_random_u64() -> u64 {
    security::NCrypto::random_u64()
}

#[no_mangle]
pub extern "C" fn n7_display_is_desktop() -> u8 {
    u8::from(display::NDisplay::is_desktop_mode())
}

#[no_mangle]
pub extern "C" fn n7_live_activity_end(activity_id: u32) -> i64 {
    live_activity::NLiveActivity::end(activity_id)
}

#[no_mangle]
pub extern "C" fn n7_game_mode_enter(profile: u8) -> i64 {
    match N7GameProfile::from_raw(profile) {
        Some(p) => perf::NGameMode::enter(p),
        None => N7_ERR_INVALID,
    }
}

#[no_mangle]
pub extern "C" fn n7_game_mode_exit() -> i64 {
    perf::NGameMode::exit()
}

#[no_mangle]
pub extern "C" fn n7_thermal_temp_c() -> u8 {
    perf::NGameMode::thermal_budget().temp_celsius
}

#[no_mangle]
pub extern "C" fn n7_surface_acquire(width: u16, height: u16) -> i64 {
    match surface::NSurface::acquire(width, height) {
        Ok(desc) => i64::from(desc.surface_id),
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn n7_surface_present(surface_id: u32) -> i64 {
    surface::NSurface::present(surface_id)
}

#[no_mangle]
pub extern "C" fn n7_wifi_scan() -> i64 {
    wifi::NWifi::scan()
}

#[no_mangle]
pub extern "C" fn n7_gps_satellites() -> u8 {
    location::NLocation::last_fix().satellites
}

/// Stage-71: **N-Core Open Graphics & Compute API (`n_core::gfx`)** — Android-Grade Freedom!
///
/// Engine-agnostic interface allowing ANY app, Vulkan 1.2 renderer, OpenGL ES 3.2 engine,
/// Direct Framebuffer app, or custom C/C++/Rust GPU compute pipeline to query capabilities,
/// allocate a per-PID graphics context, submit command buffers, and synchronize on fences!
pub mod gfx {
    use super::*;

    pub struct NGfx;
    impl NGfx {
        pub fn query_caps() -> N7GfxCaps {
            let mut caps = N7GfxCaps::orange_pi_5_default(false);
            let mask = syscall::raw4(
                N7Syscall::GfxQueryCaps,
                (&mut caps as *mut N7GfxCaps) as usize,
                core::mem::size_of::<N7GfxCaps>(),
                0,
                0,
            );
            if mask > 0 {
                caps.supported_mask = mask as u32;
            }
            caps
        }

        pub fn create_context(backend: N7GfxBackend, vram_budget_mib: u16) -> i64 {
            syscall::raw4(
                N7Syscall::GfxCreateContext,
                backend as u8 as usize,
                usize::from(vram_budget_mib),
                0,
                0,
            )
        }

        pub fn submit(pkt: &N7GfxCommandPacket) -> i64 {
            syscall::raw4(
                N7Syscall::GfxSubmitCmd,
                (pkt as *const N7GfxCommandPacket) as usize,
                core::mem::size_of::<N7GfxCommandPacket>(),
                pkt.ctx_id as usize,
                pkt.draw_or_dispatch_count as usize,
            )
        }

        pub fn wait_fence(fence_id: u32) -> i64 {
            syscall::raw4(N7Syscall::GfxWaitFence, fence_id as usize, 0, 0, 0)
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_gfx_supported_mask() -> u32 {
    gfx::NGfx::query_caps().supported_mask
}

#[no_mangle]
pub extern "C" fn n7_gfx_create_context(backend: u8, vram_budget_mib: u16) -> i64 {
    match N7GfxBackend::from_raw(backend) {
        Some(b) => gfx::NGfx::create_context(b, vram_budget_mib),
        None => N7_ERR_INVALID,
    }
}

#[no_mangle]
pub extern "C" fn n7_gfx_wait_fence(fence_id: u32) -> i64 {
    gfx::NGfx::wait_fence(fence_id)
}

/// Stage-73: **N-Core Open Graphics Security Contract & Certificate API (`n_core::gfx_cert`)**!
pub mod gfx_cert {
    use super::*;

    pub struct NGfxCert;
    impl NGfxCert {
        pub fn enroll_local(contract: &N7GfxContract, user_consented: bool) -> i64 {
            syscall::raw4(
                N7Syscall::GfxCertEnroll,
                contract.allowed_backends_mask as usize,
                usize::from(contract.max_vram_mib),
                usize::from(N7GfxCertIssuer::LocalDeviceSigned as u8),
                usize::from(u8::from(user_consented)),
            )
        }

        pub fn verify_entry(binary_hash: u64) -> i64 {
            syscall::raw4(N7Syscall::GfxCertVerify, binary_hash as usize, 0, 0, 0)
        }

        pub fn status() -> N7GfxCertStatus {
            let mut st = N7GfxCertStatus {
                valid: 0,
                issuer: 0,
                revoked: 0,
                strike_count: 0,
                allowed_backends_mask: 0,
                max_vram_mib: 0,
                cert_id: 0,
            };
            let packed = syscall::raw4(N7Syscall::GfxCertStatus, 0, 0, 0, 0);
            if packed > 0 {
                st.valid = (packed & 1) as u8;
                st.issuer = ((packed >> 1) & 0x3) as u8;
                st.revoked = ((packed >> 3) & 1) as u8;
                st.strike_count = ((packed >> 4) & 0xF) as u8;
                st.cert_id = ((packed >> 8) & 0xFFFF) as u16;
            }
            st
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_gfx_cert_status() -> i64 {
    syscall::raw4(N7Syscall::GfxCertStatus, 0, 0, 0, 0)
}

/// Stage-74: **N-Core Physical Hardware Buttons API (`n_core::buttons`)**!
///
/// Lets foreground apps subscribe to `VolumeUp`, `VolumeDown`, & the user's **Fully Custom Action Button**
/// (e.g. Camera shutter, game trigger, push-to-talk), while keeping the `Power` button strictly EL1-locked!
pub mod buttons {
    use super::*;

    pub struct NButtons;
    impl NButtons {
        pub fn subscribe(button_mask: u32) -> i64 {
            syscall::raw4(N7Syscall::BtnSubscribe, button_mask as usize, 0, 0, 0)
        }

        pub fn poll_event() -> Option<N7ButtonEvent> {
            let packed = syscall::raw4(N7Syscall::BtnPollEvent, 0, 0, 0, 0);
            if packed <= 0 {
                return None;
            }
            Some(N7ButtonEvent {
                button: (packed & 0xFF) as u8,
                gesture: ((packed >> 8) & 0xFF) as u8,
                volume_pct: ((packed >> 16) & 0xFF) as u8,
                custom_action: ((packed >> 24) & 0xFF) as u8,
                custom_app_slot: ((packed >> 32) & 0xFF) as u8,
                reserved: [0; 3],
                timestamp_ms: 0,
            })
        }

        pub fn set_custom_action(
            gesture: N7ButtonGesture,
            action: N7CustomButtonAction,
            custom_app_slot: u8,
        ) -> i64 {
            syscall::raw4(
                N7Syscall::BtnSetCustomAction,
                gesture as u8 as usize,
                action as u8 as usize,
                usize::from(custom_app_slot),
                0,
            )
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_btn_subscribe(mask: u32) -> i64 {
    buttons::NButtons::subscribe(mask)
}

#[no_mangle]
pub extern "C" fn n7_btn_poll_raw() -> i64 {
    syscall::raw4(N7Syscall::BtnPollEvent, 0, 0, 0, 0)
}

/// Stage-75: **N-Core Real-Time WebSocket Client (`n_core::ws`)** — RFC 6455 for Nitrogen Chat & Live Apps!
pub mod ws {
    use super::*;

    pub struct NWebSocket;
    impl NWebSocket {
        pub fn connect(host: &str) -> i64 {
            syscall::raw4(N7Syscall::WsConnect, host.as_ptr() as usize, host.len(), 0, 0)
        }

        pub fn send_text(ws_id: u32, text: &[u8]) -> i64 {
            syscall::raw4(
                N7Syscall::WsSend,
                ws_id as usize,
                text.as_ptr() as usize,
                text.len(),
                1,
            )
        }

        pub fn recv(ws_id: u32, out: &mut [u8]) -> i64 {
            syscall::raw4(
                N7Syscall::WsRecv,
                ws_id as usize,
                out.as_mut_ptr() as usize,
                out.len(),
                0,
            )
        }
    }
}

/// Stage-75: **N-Core Nitrogen App Store Client (`n_core::store`)** — Ed25519 Verified Store Installs!
pub mod store {
    use super::*;

    pub struct NStore;
    impl NStore {
        /// Triggers an Ed25519-verified Nitrogen Store install for catalog index `0..5`!
        pub fn install_catalog_slot(catalog_idx: u8) -> i64 {
            syscall::raw4(N7Syscall::StoreInstall, usize::from(catalog_idx), 0, 0, 0)
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_ws_connect_default() -> i64 {
    syscall::raw4(N7Syscall::WsConnect, 0, 0, 0, 0)
}

#[no_mangle]
pub extern "C" fn n7_store_install_slot(catalog_idx: u8) -> i64 {
    store::NStore::install_catalog_slot(catalog_idx)
}

/// Stage-76: **N-Core Real Blocking Threads, Futex & Memory Pressure (`n_core::sync`)**!
pub mod sync {
    use super::*;

    pub struct NFutex;
    impl NFutex {
        pub fn wait(tid: u32, key: usize, observed_val: u32, expected_val: u32) -> i64 {
            let packed_vals = (usize::from(observed_val as u16) << 16) | usize::from(expected_val as u16);
            syscall::raw4(N7Syscall::FutexWait, tid as usize, key, packed_vals, 0)
        }

        pub fn wake(key: usize, max_wake: usize) -> i64 {
            syscall::raw4(N7Syscall::FutexWake, key, max_wake, 0, 0)
        }
    }

    pub struct NThread;
    impl NThread {
        pub fn spawn(entry_ip: usize, stack_top: usize, priority: u8) -> i64 {
            syscall::raw4(
                N7Syscall::ThreadSpawn,
                entry_ip,
                stack_top,
                usize::from(priority),
                0,
            )
        }

        pub fn memory_pressure_level() -> u8 {
            syscall::raw4(N7Syscall::MemoryPressureQuery, 0, 0, 0, 0).clamp(0, 3) as u8
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_futex_wake(key: usize, max_wake: usize) -> i64 {
    sync::NFutex::wake(key, max_wake)
}

#[no_mangle]
pub extern "C" fn n7_memory_pressure_level() -> u8 {
    sync::NThread::memory_pressure_level()
}

/// Stage-77: **N-Core Mobile Power, Real RTC UTC, Sensor Hub & Multi-Touch (`n_core::mobile_hw`)**!
pub mod mobile_hw {
    use super::*;

    pub struct NWakelock;
    impl NWakelock {
        pub fn acquire(kind: u8, lease_ms: u64) -> i64 {
            syscall::raw4(
                N7Syscall::WakelockAcquire,
                usize::from(kind),
                lease_ms as usize,
                0,
                0,
            )
        }

        pub fn release(wl_id: u32) -> i64 {
            syscall::raw4(N7Syscall::WakelockRelease, wl_id as usize, 0, 0, 0)
        }
    }

    pub struct NRtc;
    impl NRtc {
        pub fn unix_utc_secs() -> u64 {
            syscall::raw4(N7Syscall::RtcGetUnixUtc, 0, 0, 0, 0).max(0) as u64
        }
    }

    pub struct NSensors;
    impl NSensors {
        /// Returns packed `(orientation << 16) | (ear_near << 8) | auto_brightness_pct`.
        pub fn read_packed() -> i64 {
            syscall::raw4(N7Syscall::SensorRead, 0, 0, 0, 0)
        }
    }

    pub struct NMultiTouch;
    impl NMultiTouch {
        /// Returns packed `(active_fingers << 16) | zoom_permille`.
        pub fn poll_packed() -> i64 {
            syscall::raw4(N7Syscall::MultiTouchPoll, 0, 0, 0, 0)
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_rtc_unix_utc() -> u64 {
    mobile_hw::NRtc::unix_utc_secs()
}

#[no_mangle]
pub extern "C" fn n7_sensor_read_packed() -> i64 {
    mobile_hw::NSensors::read_packed()
}

#[no_mangle]
pub extern "C" fn n7_multitouch_poll_packed() -> i64 {
    mobile_hw::NMultiTouch::poll_packed()
}

/// Stage-78: **N-Core Secure Enclave Biometrics, Anti-Snoop Clipboard, Binder/XPC & Haptics (`n_core::trust`)**!
pub mod trust {
    use super::*;

    pub struct NBiometrics;
    impl NBiometrics {
        /// Authenticates via `Fingerprint (0)` or `FaceID (1)`, returning a short-lived `token_id > 0`!
        pub fn authenticate(kind: u8) -> i64 {
            syscall::raw4(N7Syscall::BioAuthenticate, usize::from(kind), 0, 0, 0)
        }
    }

    pub struct NClipboard;
    impl NClipboard {
        pub fn write(mime: u8, data: &[u8]) -> i64 {
            syscall::raw4(
                N7Syscall::ClipboardWrite,
                usize::from(mime),
                data.as_ptr() as usize,
                data.len(),
                0,
            )
        }

        pub fn read(out: &mut [u8]) -> i64 {
            syscall::raw4(N7Syscall::ClipboardRead, out.as_mut_ptr() as usize, out.len(), 0, 0)
        }
    }

    pub struct NBinder;
    impl NBinder {
        /// Sends a Zero-Trust Intent (`action: 0..=3`) to `target_pid` with optional scoped FD share!
        pub fn send_intent(target_pid: u32, action: u8, share_read_only: bool) -> i64 {
            syscall::raw4(
                N7Syscall::BinderSendIntent,
                target_pid as usize,
                usize::from(action),
                usize::from(share_read_only),
                0,
            )
        }
    }

    pub struct NHaptics;
    impl NHaptics {
        pub fn play_preset(preset: u8) -> i64 {
            syscall::raw4(N7Syscall::HapticPlay, usize::from(preset), 0, 0, 0)
        }
    }
}

#[no_mangle]
pub extern "C" fn n7_bio_authenticate(kind: u8) -> i64 {
    trust::NBiometrics::authenticate(kind)
}

#[no_mangle]
pub extern "C" fn n7_haptic_play(preset: u8) -> i64 {
    trust::NHaptics::play_preset(preset)
}
