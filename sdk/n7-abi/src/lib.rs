//! `n7-abi` — Shared `#![no_std]` `#[repr(C)]` Binary Interface for **N7 Kit** (`Aura UI` + `N-Core Framework`).
//!
//! Used by BOTH `nitrogen-kernel` (EL1) and userspace `.app` binaries (EL0) compiled via LLVM AOT
//! (Rust or Clang C/C++), guaranteeing 100% binary layout & syscall number consistency!

#![no_std]

/// N7 Kit ABI version `1.0` (`major << 16 | minor`).
pub const N7_KIT_ABI_VERSION: u32 = 0x0001_0000;

/// Maximum commands per single-frame `AuraDisplayList` (ultra-lightweight ~4 KiB per frame!).
pub const MAX_AURA_CMDS: usize = 64;

/// Maximum UTF-8 bytes per inline `AuraCmd` text payload.
pub const MAX_AURA_TEXT_LEN: usize = 32;

/// Standard `N7 Kit` C-ABI status codes returned in ARM64 `x0`.
pub const N7_STATUS_OK: i64 = 0;
pub const N7_ERR_INVALID: i64 = -1;
pub const N7_ERR_DENIED: i64 = -2;
pub const N7_ERR_SEALED_SYSTEM: i64 = -3;
pub const N7_ERR_CROSS_APP: i64 = -4;
pub const N7_ERR_NO_MEM: i64 = -5;
pub const N7_ERR_NOT_FOUND: i64 = -6;
pub const N7_ERR_WOULD_BLOCK: i64 = -7;
/// Stage-56: First-use sensitive permission requires interactive `[ALLOW]/[DENY]` prompt.
pub const N7_ERR_PROMPT_REQUIRED: i64 = -8;
/// Stage-56: User authentication (PIN/biometric) failed in EL1 constant-time verifier.
pub const N7_ERR_AUTH_FAILED: i64 = -9;
/// Stage-56: 128-bit EL1 AEAD MAC authentication tag mismatch (tampered or wrong owner PID!).
pub const N7_ERR_TAMPERED: i64 = -10;
/// Stage-56: Per-process FD table, IPC port table, or memory region table is full.
pub const N7_ERR_FULL: i64 = -11;

/// Stage-56: Size of the EL1 Keystore 128-bit AEAD authentication tag appended to sealed secrets.
pub const N7_AEAD_TAG_BYTES: usize = 16;
/// Stage-56: Maximum payload size per zero-heap kernel IPC message (`NIpcPort`).
pub const N7_IPC_MAX_MSG_BYTES: usize = 128;

/// Complete 6-Pillar **N7 Kit** Syscall Table (`x8` register on ARM64 `svc #0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum N7Syscall {
    // --- Core / Lifecycle ---
    AbiVersion = 0x0100,
    AppExit = 0x0101,
    ProcessYield = 0x0102,
    SleepMs = 0x0103,
    UptimeMs = 0x0104,

    // --- Pillar 1: Aura UI (Graphics, Windowing & Input) ---
    AuraCommitDisplayList = 0x0110,
    AuraMapSurface = 0x0111,
    AuraPollEvent = 0x0112,
    AuraThemeMode = 0x0113,
    /// Stage-59: Applies a verified binary `.ntheme` pack on-the-fly (zero restart!).
    ThemeApply = 0x0114,
    /// Stage-65: Publishes or updates a Dynamic Island Live Activity (`N7LiveActivityPayload`)!
    LiveActivityUpdate = 0x0115,
    /// Stage-65: Ends an app-owned Dynamic Island Live Activity (`activity_id`).
    LiveActivityEnd = 0x0116,
    /// Stage-65: Queries live display topology (Mobile `1080x1920` vs Desktop HDMI `1920x1080`)!
    DisplayModeQuery = 0x0117,

    // --- Pillar 2: N-Core FS (File System & Storage) ---
    FsOpen = 0x0120,
    FsRead = 0x0121,
    FsWrite = 0x0122,
    FsClose = 0x0123,
    FsReadDir = 0x0124,
    FsRemove = 0x0125,
    StorageStat = 0x0126,
    /// Stage-58: Submits an async `io_uring`-style SQE batch without blocking UI!
    IoRingSubmit = 0x0127,
    /// Stage-58: Non-blocking poll for completed CQEs from `NitrogenIoRing`.
    IoRingPoll = 0x0128,
    /// Stage-58: Embedded `N-DB` binary KV put (`owner_pid`-scoped).
    DbPut = 0x0129,
    /// Stage-58: Embedded `N-DB` binary KV get (`owner_pid`-scoped).
    DbGet = 0x012A,
    /// Stage-58: Embedded `N-DB` binary KV delete (`owner_pid`-scoped).
    DbDelete = 0x012B,

    // --- Pillar 3: N-Core Core (Memory, Process/Thread, IPC, Power) ---
    MemMap = 0x0130,
    MemUnmap = 0x0131,
    ThreadSpawn = 0x0132,
    IpcSend = 0x0133,
    IpcRecv = 0x0134,
    PowerBatteryInfo = 0x0135,
    /// Stage-56: Allocates a new kernel-mediated zero-heap IPC port (`NIpcPort`).
    IpcCreate = 0x0136,
    /// Stage-57: Allocates a 4 KiB Zero-Copy Shared Memory IPC page (`ZeroCopyShmPool`).
    ShmCreate = 0x0137,
    /// Stage-57: Attaches an ACL-authorized peer to an existing Shared Memory page (0 memcpy!).
    ShmAttach = 0x0138,
    /// Stage-57: Commits `(offset, len)` on a Shared Memory page for instant peer visibility.
    ShmCommitZeroCopy = 0x0139,

    // --- Pillar 4: N-Core I/O & Connectivity (Network & Peripherals) ---
    NetSocketOpen = 0x0140,
    NetSend = 0x0141,
    NetRecv = 0x0142,
    AudioWritePcm = 0x0143,
    CameraCapture = 0x0144,
    /// Stage-59: Submits a `<10ms` (`5.8ms`) stereo quantum to the Unified Audio Graph Mixer.
    AudioMixWrite = 0x0145,
    /// Stage-60: Submits a 4K/8K bitstream frame to RK3588S RKMPP Hardware Video Decoder (VPU).
    VpuDecodeFrame = 0x0146,

    // --- Pillar 5: N-Core Security (Auth, Permissions & Crypto) ---
    AuthVerifyUser = 0x0150,
    PermRequest = 0x0151,
    CryptoAeadSeal = 0x0152,
    CryptoAeadUnseal = 0x0153,
    CryptoRandom = 0x0154,
    /// Stage-57: Records a deterministic Time-Travel Debugger checkpoint in EL1!
    DebugSnapshot = 0x0155,
    /// Stage-59: Capability-gated Direct Hardware Access API (DVFS / 120Hz Display refresh).
    DirectHwConfig = 0x0156,

    // --- Pillar 6: N-Core Intelligence (On-Device RKNN NPU & Global Spotlight / Deep Links) ---
    /// Stage-65: Runs quantized INT8 threat classification on RK3588S `RKNN 6.0 TOPS` NPU!
    AiInferThreat = 0x0160,
    /// Stage-65: Classifies an offline user prompt into a deterministic OS intent (zero cloud!).
    AiClassifyIntent = 0x0161,
    /// Stage-65: Queries on-device RKNN NPU capabilities (3 cores, 6.0 TOPS, inference count).
    AiNpuInfo = 0x0162,
    /// Stage-65: Registers an app-owned searchable item + `nitrogen://` deep link in Spotlight (`N-DB`).
    SpotlightIndex = 0x0163,
    /// Stage-65: Executes an OS-wide Spotlight search across all indexed apps.
    SpotlightSearch = 0x0164,
    /// Stage-65: Parses & validates a `nitrogen://<app>/<route>` deep link safely in EL1.
    DeepLinkResolve = 0x0165,
}

impl N7Syscall {
    pub const fn from_raw(nr: u32) -> Option<Self> {
        match nr {
            0x0100 => Some(Self::AbiVersion),
            0x0101 => Some(Self::AppExit),
            0x0102 => Some(Self::ProcessYield),
            0x0103 => Some(Self::SleepMs),
            0x0104 => Some(Self::UptimeMs),
            0x0110 => Some(Self::AuraCommitDisplayList),
            0x0111 => Some(Self::AuraMapSurface),
            0x0112 => Some(Self::AuraPollEvent),
            0x0113 => Some(Self::AuraThemeMode),
            0x0114 => Some(Self::ThemeApply),
            0x0115 => Some(Self::LiveActivityUpdate),
            0x0116 => Some(Self::LiveActivityEnd),
            0x0117 => Some(Self::DisplayModeQuery),
            0x0120 => Some(Self::FsOpen),
            0x0121 => Some(Self::FsRead),
            0x0122 => Some(Self::FsWrite),
            0x0123 => Some(Self::FsClose),
            0x0124 => Some(Self::FsReadDir),
            0x0125 => Some(Self::FsRemove),
            0x0126 => Some(Self::StorageStat),
            0x0127 => Some(Self::IoRingSubmit),
            0x0128 => Some(Self::IoRingPoll),
            0x0129 => Some(Self::DbPut),
            0x012A => Some(Self::DbGet),
            0x012B => Some(Self::DbDelete),
            0x0130 => Some(Self::MemMap),
            0x0131 => Some(Self::MemUnmap),
            0x0132 => Some(Self::ThreadSpawn),
            0x0133 => Some(Self::IpcSend),
            0x0134 => Some(Self::IpcRecv),
            0x0135 => Some(Self::PowerBatteryInfo),
            0x0136 => Some(Self::IpcCreate),
            0x0137 => Some(Self::ShmCreate),
            0x0138 => Some(Self::ShmAttach),
            0x0139 => Some(Self::ShmCommitZeroCopy),
            0x0140 => Some(Self::NetSocketOpen),
            0x0141 => Some(Self::NetSend),
            0x0142 => Some(Self::NetRecv),
            0x0143 => Some(Self::AudioWritePcm),
            0x0144 => Some(Self::CameraCapture),
            0x0145 => Some(Self::AudioMixWrite),
            0x0146 => Some(Self::VpuDecodeFrame),
            0x0150 => Some(Self::AuthVerifyUser),
            0x0151 => Some(Self::PermRequest),
            0x0152 => Some(Self::CryptoAeadSeal),
            0x0153 => Some(Self::CryptoAeadUnseal),
            0x0154 => Some(Self::CryptoRandom),
            0x0155 => Some(Self::DebugSnapshot),
            0x0156 => Some(Self::DirectHwConfig),
            0x0160 => Some(Self::AiInferThreat),
            0x0161 => Some(Self::AiClassifyIntent),
            0x0162 => Some(Self::AiNpuInfo),
            0x0163 => Some(Self::SpotlightIndex),
            0x0164 => Some(Self::SpotlightSearch),
            0x0165 => Some(Self::DeepLinkResolve),
            _ => None,
        }
    }
}

/// RGBA color passed across the `n7-abi` boundary (`#[repr(C)]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct AuraColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl AuraColor {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }
}

/// Logical font sizes matching NitrogenOS TrueType 8-bit AA Font Atlas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuraFontSize {
    Small = 0,
    Medium = 1,
    Large = 2,
    Clock = 3,
}

/// Draw primitive opcode inside an `AuraDisplayList` (iOS Core Animation-style retained commands!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuraCmdKind {
    Clear = 0,
    FillRoundedRect = 1,
    GlassCard = 2,
    Text = 3,
    TextCentered = 4,
    Button = 5,
    ProgressBar = 6,
    BlitSurface = 7,
}

/// Single compact `#[repr(C)]` command submitted by `Aura UI` (EL0) to the EL1 Liquid Glass Compositor!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct AuraCmd {
    pub kind: AuraCmdKind,
    pub font_size: AuraFontSize,
    pub text_len: u8,
    pub flags: u8,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub radius: u16,
    pub value: u16,
    pub color: AuraColor,
    pub secondary: AuraColor,
    pub text: [u8; MAX_AURA_TEXT_LEN],
}

impl AuraCmd {
    pub const fn empty() -> Self {
        Self {
            kind: AuraCmdKind::Clear,
            font_size: AuraFontSize::Medium,
            text_len: 0,
            flags: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            radius: 0,
            value: 0,
            color: AuraColor::rgb(0, 0, 0),
            secondary: AuraColor::rgb(255, 255, 255),
            text: [0u8; MAX_AURA_TEXT_LEN],
        }
    }

    pub fn with_text(mut self, s: &str) -> Self {
        let n = s.len().min(MAX_AURA_TEXT_LEN);
        self.text[..n].copy_from_slice(&s.as_bytes()[..n]);
        self.text_len = n as u8;
        self
    }

    pub fn text_str(&self) -> &str {
        let n = usize::from(self.text_len).min(MAX_AURA_TEXT_LEN);
        core::str::from_utf8(&self.text[..n]).unwrap_or("")
    }
}

/// Zero-heap single-frame Display List (`~3.6 KiB` total!) sent from `Aura UI` -> EL1 Compositor!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct AuraDisplayList {
    pub abi_version: u32,
    pub count: u32,
    pub dark_mode: u8,
    pub reserved: [u8; 3],
    pub cmds: [AuraCmd; MAX_AURA_CMDS],
}

impl AuraDisplayList {
    pub const fn new() -> Self {
        Self {
            abi_version: N7_KIT_ABI_VERSION,
            count: 0,
            dark_mode: 0,
            reserved: [0; 3],
            cmds: [AuraCmd::empty(); MAX_AURA_CMDS],
        }
    }

    pub fn reset(&mut self, dark_mode: bool) {
        self.abi_version = N7_KIT_ABI_VERSION;
        self.count = 0;
        self.dark_mode = u8::from(dark_mode);
    }

    pub fn push(&mut self, cmd: AuraCmd) -> bool {
        let idx = self.count as usize;
        if idx >= MAX_AURA_CMDS {
            return false;
        }
        self.cmds[idx] = cmd;
        self.count += 1;
        true
    }

    pub fn as_slice(&self) -> &[AuraCmd] {
        let n = (self.count as usize).min(MAX_AURA_CMDS);
        &self.cmds[..n]
    }
}

/// Optional Hybrid `AuraSurface` descriptor for direct pixel-buffer apps (canvas, video, 2D/3D games).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct AuraSurfaceDesc {
    pub surface_id: u32,
    pub width: u16,
    pub height: u16,
    pub stride_px: u16,
    pub format_bgra8888: u8,
    pub flags: u8,
    pub pixel_vaddr: u64,
}

/// Input & lifecycle events delivered from NitrogenOS EL1 to an `.app` via `AuraPollEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuraEventKind {
    None = 0,
    TouchDown = 1,
    TouchMove = 2,
    TouchUp = 3,
    Tap = 4,
    EdgeSwipeBack = 5,
    KeyChar = 6,
    LifecycleFreeze = 7,
    LifecycleResume = 8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct AuraInputEvent {
    pub kind: AuraEventKind,
    pub key_ascii: u8,
    pub x: u16,
    pub y: u16,
    pub timestamp_ms: u32,
}

impl AuraInputEvent {
    pub const fn none() -> Self {
        Self {
            kind: AuraEventKind::None,
            key_ascii: 0,
            x: 0,
            y: 0,
            timestamp_ms: 0,
        }
    }
}

/// Power, battery, thermal, and appearance snapshot returned by `N-Core` `PowerBatteryInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct NPowerStatus {
    pub battery_pct: u8,
    pub charging: u8,
    pub thermal_celsius: u8,
    pub dark_mode: u8,
}

/// Storage capacity & security snapshot returned by `N-Core` `StorageStat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct NStorageStats {
    pub total_mib: u32,
    pub free_mib: u32,
    pub system_vault_sealed: u8,
    pub cow_protection_active: u8,
    pub reserved: [u8; 2],
}

/// Standard permission identifiers requested via `N-Core` `PermRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NPermissionKind {
    CameraAndMic = 1,
    PhotosAndMedia = 2,
    DocumentsAndDownloads = 3,
    NetworkBackground = 4,
    LocationGps = 5,
}

impl NPermissionKind {
    pub const fn from_raw(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::CameraAndMic),
            2 => Some(Self::PhotosAndMedia),
            3 => Some(Self::DocumentsAndDownloads),
            4 => Some(Self::NetworkBackground),
            5 => Some(Self::LocationGps),
            _ => None,
        }
    }
}

/// Stage-58: Opcode inside a non-blocking `NitrogenIoRing` Submission Queue Entry (`N7IoSqe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7IoOp {
    Nop = 0,
    DbPut = 1,
    DbGet = 2,
    DbDelete = 3,
    ShmCommit = 4,
    FsSync = 5,
}

impl N7IoOp {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Nop),
            1 => Some(Self::DbPut),
            2 => Some(Self::DbGet),
            3 => Some(Self::DbDelete),
            4 => Some(Self::ShmCommit),
            5 => Some(Self::FsSync),
            _ => None,
        }
    }
}

/// Stage-58: `io_uring`-style Submission Queue Entry (`#[repr(C)]`, zero heap!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7IoSqe {
    pub user_data: u64,
    pub op: u8,
    pub inline_key_len: u8,
    pub inline_val_len: u8,
    pub flags: u8,
    pub target_id: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub inline_key: [u8; 16],
    pub inline_val: [u8; 16],
}

impl N7IoSqe {
    pub const fn empty() -> Self {
        Self {
            user_data: 0,
            op: 0,
            inline_key_len: 0,
            inline_val_len: 0,
            flags: 0,
            target_id: 0,
            arg0: 0,
            arg1: 0,
            inline_key: [0u8; 16],
            inline_val: [0u8; 16],
        }
    }

    pub fn db_put(user_data: u64, key: &[u8], val: &[u8]) -> Self {
        let mut s = Self::empty();
        s.user_data = user_data;
        s.op = N7IoOp::DbPut as u8;
        let kl = key.len().min(16);
        let vl = val.len().min(16);
        s.inline_key[..kl].copy_from_slice(&key[..kl]);
        s.inline_val[..vl].copy_from_slice(&val[..vl]);
        s.inline_key_len = kl as u8;
        s.inline_val_len = vl as u8;
        s
    }

    pub fn db_get(user_data: u64, key: &[u8]) -> Self {
        let mut s = Self::empty();
        s.user_data = user_data;
        s.op = N7IoOp::DbGet as u8;
        let kl = key.len().min(16);
        s.inline_key[..kl].copy_from_slice(&key[..kl]);
        s.inline_key_len = kl as u8;
        s
    }

    pub const fn shm_commit(user_data: u64, shm_id: u32, offset: u16, len: u16) -> Self {
        let mut s = Self::empty();
        s.user_data = user_data;
        s.op = N7IoOp::ShmCommit as u8;
        s.target_id = shm_id;
        s.arg0 = offset as u32;
        s.arg1 = len as u32;
        s
    }
}

/// Stage-58: `io_uring`-style Completion Queue Entry (`#[repr(C)]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7IoCqe {
    pub user_data: u64,
    pub result: i64,
    pub flags: u32,
    pub reserved: u32,
}

impl N7IoCqe {
    pub const fn empty() -> Self {
        Self {
            user_data: 0,
            result: 0,
            flags: 0,
            reserved: 0,
        }
    }
}

/// Stage-65: Dynamic Island Live Activity payload submitted by 3rd-party `.app`s via `AuraLiveActivity`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7LiveActivityPayload {
    pub activity_id: u32,
    pub progress_pct: u8,
    pub priority: u8,
    pub title_len: u8,
    pub subtitle_len: u8,
    pub accent: AuraColor,
    pub title: [u8; 24],
    pub subtitle: [u8; 32],
}

impl N7LiveActivityPayload {
    pub const fn empty() -> Self {
        Self {
            activity_id: 0,
            progress_pct: 0,
            priority: 1,
            title_len: 0,
            subtitle_len: 0,
            accent: AuraColor::rgb(56, 189, 248),
            title: [0u8; 24],
            subtitle: [0u8; 32],
        }
    }

    pub fn new(
        activity_id: u32,
        title: &str,
        subtitle: &str,
        progress_pct: u8,
        priority: u8,
        accent: AuraColor,
    ) -> Self {
        let mut p = Self::empty();
        p.activity_id = activity_id;
        p.progress_pct = progress_pct.min(100);
        p.priority = priority;
        p.accent = accent;
        let tl = title.len().min(24);
        let sl = subtitle.len().min(32);
        p.title[..tl].copy_from_slice(&title.as_bytes()[..tl]);
        p.subtitle[..sl].copy_from_slice(&subtitle.as_bytes()[..sl]);
        p.title_len = tl as u8;
        p.subtitle_len = sl as u8;
        p
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..usize::from(self.title_len).min(24)]).unwrap_or("")
    }

    pub fn subtitle_str(&self) -> &str {
        core::str::from_utf8(&self.subtitle[..usize::from(self.subtitle_len).min(32)]).unwrap_or("")
    }
}

/// Stage-65: Display topology mode (`0 = Mobile Portrait 1080x1920`, `1 = Desktop HDMI 1920x1080`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7DisplayMode {
    MobilePortrait = 0,
    DesktopHdmi = 1,
}

/// Stage-65: Live Display Continuity topology queried via `DisplayModeQuery` (`0x0117`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7DisplayTopology {
    pub mode: u8,
    pub hdmi_connected: u8,
    pub refresh_hz: u16,
    pub width_px: u16,
    pub height_px: u16,
    pub logical_w: u16,
    pub logical_h: u16,
}

impl N7DisplayTopology {
    pub const fn mobile_portrait() -> Self {
        Self {
            mode: N7DisplayMode::MobilePortrait as u8,
            hdmi_connected: 0,
            refresh_hz: 120,
            width_px: 1080,
            height_px: 1920,
            logical_w: 360,
            logical_h: 640,
        }
    }

    pub const fn desktop_hdmi() -> Self {
        Self {
            mode: N7DisplayMode::DesktopHdmi as u8,
            hdmi_connected: 1,
            refresh_hz: 60,
            width_px: 1920,
            height_px: 1080,
            logical_w: 960,
            logical_h: 540,
        }
    }

    pub const fn is_desktop(&self) -> bool {
        self.mode == N7DisplayMode::DesktopHdmi as u8
    }
}

/// Stage-65: On-Device RK3588S `RKNN 6.0 TOPS` NPU hardware descriptor returned via `AiNpuInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7NpuInfo {
    pub core_count: u8,
    pub reserved: u8,
    pub peak_tops_x10: u16,
    pub total_inferences: u64,
}

impl N7NpuInfo {
    pub const fn rk3588s_default() -> Self {
        Self {
            core_count: 3,
            reserved: 0,
            peak_tops_x10: 60,
            total_inferences: 0,
        }
    }
}

/// Stage-65: Searchable Global Spotlight + `nitrogen://` Deep Link record registered by `.app`s!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7SpotlightItem {
    pub title_len: u8,
    pub keywords_len: u8,
    pub uri_len: u8,
    pub category: u8,
    pub title: [u8; 24],
    pub keywords: [u8; 32],
    pub deep_link_uri: [u8; 48],
}

impl N7SpotlightItem {
    pub const fn empty() -> Self {
        Self {
            title_len: 0,
            keywords_len: 0,
            uri_len: 0,
            category: 0,
            title: [0u8; 24],
            keywords: [0u8; 32],
            deep_link_uri: [0u8; 48],
        }
    }

    pub fn new(title: &str, keywords: &str, deep_link_uri: &str, category: u8) -> Self {
        let mut item = Self::empty();
        let tl = title.len().min(24);
        let kl = keywords.len().min(32);
        let ul = deep_link_uri.len().min(48);
        item.title[..tl].copy_from_slice(&title.as_bytes()[..tl]);
        item.keywords[..kl].copy_from_slice(&keywords.as_bytes()[..kl]);
        item.deep_link_uri[..ul].copy_from_slice(&deep_link_uri.as_bytes()[..ul]);
        item.title_len = tl as u8;
        item.keywords_len = kl as u8;
        item.uri_len = ul as u8;
        item.category = category;
        item
    }

    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..usize::from(self.title_len).min(24)]).unwrap_or("")
    }

    pub fn keywords_str(&self) -> &str {
        core::str::from_utf8(&self.keywords[..usize::from(self.keywords_len).min(32)]).unwrap_or("")
    }

    pub fn uri_str(&self) -> &str {
        core::str::from_utf8(&self.deep_link_uri[..usize::from(self.uri_len).min(48)]).unwrap_or("")
    }
}
