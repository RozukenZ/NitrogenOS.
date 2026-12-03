//! `n7-abi` — Shared `#![no_std]` `#[repr(C)]` Binary Interface for **N7 Kit** (`Aura UI` + `N-Core Framework`).
//!
//! Used by BOTH `nitrogen-kernel` (EL1) and userspace `.app` binaries (EL0) compiled via LLVM AOT
//! (Rust or Clang C/C++), guaranteeing 100% binary layout & syscall number consistency!

#![no_std]

/// N7 Kit ABI version `1.0` (`major << 16 | minor`).
pub const N7_KIT_ABI_VERSION: u32 = 0x0001_0000;

/*
 STAGE-87 AUDIT NOTE (LEGACY 64-CMD / 32-BYTE TEXT CAP — DO NOT USE FOR REAL APPS!):
 `MAX_AURA_CMDS = 64` & `MAX_AURA_TEXT_LEN = 32` survive strictly for Aura UI v1 (Stage-55..86)
 backward compat. Every modern app (Chat, Browser, Store, Feeds) MUST use
 **`aura_ui::v2::AuraShmDisplayStream`** — dynamic Shared-Memory stream with ZERO 64-cmd / 32B chokeholds!
 */
/// Maximum commands per single-frame `AuraDisplayList` (Aura UI v1 compact fixed buffer).
pub const MAX_AURA_CMDS: usize = 64;

/// Maximum UTF-8 bytes per inline `AuraCmd` text payload (Aura UI v1).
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
/// Stage-94: Exclusive hardware resource (e.g. MIPI-CSI2 Camera) is currently leased by another foreground PID.
pub const N7_ERR_BUSY: i64 = -12;
/// Stage-94: Caller was halted/quarantined by Kernel EL1 AI Security Guard (e.g. covert background camera spy!).
pub const N7_ERR_AI_GUARD_HALTED: i64 = -13;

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
    /// Stage-68: Acquires a double-buffered Zero-Copy `AuraSurface` pixel slot (for games / engines!).
    SurfaceAcquire = 0x0118,
    /// Stage-68: Atomically swaps front/back buffers on an owned `AuraSurface` (`0 memcpy`!).
    SurfacePresent = 0x0119,
    /// Stage-68: Polls interactive button action callbacks tapped by user on a 3rd-party Dynamic Island!
    LiveActivityActionPoll = 0x011A,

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
    /// Stage-68: Kernel-arbitrated Game Mode Performance Boost request (Big-Core A76 pin + zRAM freeze + 120Hz!).
    GameModeRequest = 0x0157,
    /// Stage-68: Queries live thermal headroom & recommended FPS budget for adaptive game rendering!
    ThermalBudgetQuery = 0x0158,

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
    /// Stage-69: Queries latest GNSS/GPS fix (permission-gated + Precise/Coarse privacy fuzzing!).
    GpsGetFix = 0x0166,
    /// Stage-69: Sets requested GPS precision (`0 = Approximate ~550m`, `1 = Precise`).
    GpsSetPrecision = 0x0167,
    /// Stage-69: Triggers a kernel `WifiManager` SSID scan and returns visible AP count.
    WifiScan = 0x0168,
    /// Stage-69: Connects to a Wi-Fi SSID (sealing credentials in EL1 128-bit AEAD vault!).
    WifiConnect = 0x0169,
    /// Stage-69: Queries live `WifiManager` link state, RSSI dBm, band, & connected SSID.
    WifiStatus = 0x016A,
    /// Stage-69: Encodes a payload into a real ISO/IEC 18004 QR matrix (returns module width `21`..`33`).
    QrEncode = 0x016B,
    /// Stage-69: Routes a scanned QR string safely (`WIFI:`, `nitrogen://`, `https://` + AI Firewall, `geo:`).
    QrRoutePayload = 0x016C,
    /// Stage-71: Queries open, engine-agnostic Graphics & Compute capabilities (`Vulkan 1.2`, `GLES 3.2`, `DirectSurface`, etc.)!
    GfxQueryCaps = 0x016D,
    /// Stage-71: Creates a per-PID graphics context for any open backend (`Vulkan12`, `OpenGles32`, `DirectFramebuffer`, `AuraUi2D`, `CustomCompute`)!
    GfxCreateContext = 0x016E,
    /// Stage-71: Submits a standardized command buffer / draw / compute packet with EL1 GPU timeout watchdog & VRAM quota!
    GfxSubmitCmd = 0x016F,
    /// Stage-71: Polls or waits for a GPU/compositor completion fence sequence ID!
    GfxWaitFence = 0x0170,
    /// Stage-73: Enrolls/signs a Graphics Capability Contract & Certificate (Store-Verified OR Local Device-Signed)!
    GfxCertEnroll = 0x0171,
    /// Stage-73: Verifies an app's Graphics Certificate + Binary Hash + Revocation status at entry!
    GfxCertVerify = 0x0172,
    /// Stage-73: Queries live certificate trust tier, strike count, & revocation state!
    GfxCertStatus = 0x0173,
    /// Stage-74: Subscribes foreground app to hardware Volume/Custom buttons (Power button is EL1-locked!).
    BtnSubscribe = 0x0174,
    /// Stage-74: Polls next hardware button event for the active foreground PID (anti-background snooping!).
    BtnPollEvent = 0x0175,
    /// Stage-74: Binds user's Fully Custom Action Button gesture (`Short`/`Double`/`Long`) to any action!
    BtnSetCustomAction = 0x0176,
    /// Stage-75: Opens an RFC 6455 WebSocket channel gated by the AI Network Firewall!
    WsConnect = 0x0177,
    /// Stage-75: Sends a client-masked RFC 6455 WebSocket frame!
    WsSend = 0x0178,
    /// Stage-75: Polls the next received RFC 6455 WebSocket payload!
    WsRecv = 0x0179,
    /// Stage-75: Installs an Ed25519-verified Nitrogen Store catalog app with auto-enrolled Store Cert!
    StoreInstall = 0x017A,
    /// Stage-76: Blocking atomic Futex wait (`0% CPU` until woken by `FutexWake`!).
    FutexWait = 0x017B,
    /// Stage-76: Wakes up to `a1` threads blocked on futex address key `a0` in FIFO order!
    FutexWake = 0x017C,
    /// Stage-76: Queries live 8 GiB Buddy Allocator & Jetsam/LMKD memory pressure (`0..=3`)!
    MemoryPressureQuery = 0x017D,
    /// Stage-77: Acquires a bounded-lease Wakelock / Power Assertion (capped at 60s anti-drain!).
    WakelockAcquire = 0x017E,
    /// Stage-77: Releases a previously acquired Wakelock ID!
    WakelockRelease = 0x017F,
    /// Stage-77: Reads live Unix Epoch UTC seconds from Hardware RTC (`PL031` / `HYM8563`)!
    RtcGetUnixUtc = 0x0180,
    /// Stage-77: Reads live Kernel Sensor Hub orientation, auto-brightness %, & proximity!
    SensorRead = 0x0181,
    /// Stage-77: Polls active Multi-Touch MT-B finger count & live Pinch-to-Zoom permille scale!
    MultiTouchPoll = 0x0182,
    /// Stage-78: Authenticates user via EL1 Biometric Auth Broker (`Fingerprint`/`FaceID`, 5-try lockout!).
    BioAuthenticate = 0x0183,
    /// Stage-78: Writes to the foreground-only Anti-Snoop Secure Clipboard (`Pasteboard`)!
    ClipboardWrite = 0x0184,
    /// Stage-78: Reads from Secure Clipboard (blocks background snooping & signals paste banner!).
    ClipboardRead = 0x0185,
    /// Stage-78: Sends a Zero-Trust Inter-App Intent + Scoped FD Capability (`Binder`/`XPC`)!
    BinderSendIntent = 0x0186,
    /// Stage-78: Plays a flagship LRA Haptic Waveform preset (`LightClick`..`CustomButtonDetent`)!
    HapticPlay = 0x0187,

    // --- Pillar 7: Dedicated N-Cam Kit Modular Camera SDK (AI-Guarded & Least-Privilege!) ---
    /// Stage-94: Opens a scoped, least-privilege N-Cam hardware session (`a0 = N7_CAM_CAP_*` mask).
    CamOpenSession = 0x0188,
    /// Stage-94: Releases an owned N-Cam session handle (`a0 = session_id`) and frees hardware lease.
    CamCloseSession = 0x0189,
    /// Stage-94: Switches optical lens (`13/24/48/120mm/Front`), zoom tenths, & aspect/format (`CAP_OPTICS`).
    CamSetOptics = 0x018A,
    /// Stage-94: Applies Pro Manual 3A (`ISO/SS/WB/MF`, EV, AE/AF lock, Focus Peaking — `CAP_PRO_3A`).
    CamSetProManual = 0x018B,
    /// Stage-94: Configures `STRIP EXIF` privacy, callable AI Sharpening Hook, HDR, & Flash!
    CamSetPrivacyAi = 0x018C,
    /// Stage-94: Executes photo / Pro DNG / in-recording snapshot capture through `CAMERA_ISP_DRV`!
    CamCapturePhoto = 0x018D,
    /// Stage-94: Controls 4K60 N-LOG + OIS video session (`Start`/`Pause`/`Resume`/`Stop`/`Tick` — `CAP_VIDEO`).
    CamVideoControl = 0x018E,
    /// Stage-94: Queries live ISP 3A, 16-bin RGB histogram, IMU horizon, Stereo VU, & AI Sharpening telemetry!
    CamGetTelemetry = 0x018F,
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
            0x0118 => Some(Self::SurfaceAcquire),
            0x0119 => Some(Self::SurfacePresent),
            0x011A => Some(Self::LiveActivityActionPoll),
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
            0x0157 => Some(Self::GameModeRequest),
            0x0158 => Some(Self::ThermalBudgetQuery),
            0x0160 => Some(Self::AiInferThreat),
            0x0161 => Some(Self::AiClassifyIntent),
            0x0162 => Some(Self::AiNpuInfo),
            0x0163 => Some(Self::SpotlightIndex),
            0x0164 => Some(Self::SpotlightSearch),
            0x0165 => Some(Self::DeepLinkResolve),
            0x0166 => Some(Self::GpsGetFix),
            0x0167 => Some(Self::GpsSetPrecision),
            0x0168 => Some(Self::WifiScan),
            0x0169 => Some(Self::WifiConnect),
            0x016A => Some(Self::WifiStatus),
            0x016B => Some(Self::QrEncode),
            0x016C => Some(Self::QrRoutePayload),
            0x016D => Some(Self::GfxQueryCaps),
            0x016E => Some(Self::GfxCreateContext),
            0x016F => Some(Self::GfxSubmitCmd),
            0x0170 => Some(Self::GfxWaitFence),
            0x0171 => Some(Self::GfxCertEnroll),
            0x0172 => Some(Self::GfxCertVerify),
            0x0173 => Some(Self::GfxCertStatus),
            0x0174 => Some(Self::BtnSubscribe),
            0x0175 => Some(Self::BtnPollEvent),
            0x0176 => Some(Self::BtnSetCustomAction),
            0x0177 => Some(Self::WsConnect),
            0x0178 => Some(Self::WsSend),
            0x0179 => Some(Self::WsRecv),
            0x017A => Some(Self::StoreInstall),
            0x017B => Some(Self::FutexWait),
            0x017C => Some(Self::FutexWake),
            0x017D => Some(Self::MemoryPressureQuery),
            0x017E => Some(Self::WakelockAcquire),
            0x017F => Some(Self::WakelockRelease),
            0x0180 => Some(Self::RtcGetUnixUtc),
            0x0181 => Some(Self::SensorRead),
            0x0182 => Some(Self::MultiTouchPoll),
            0x0183 => Some(Self::BioAuthenticate),
            0x0184 => Some(Self::ClipboardWrite),
            0x0185 => Some(Self::ClipboardRead),
            0x0186 => Some(Self::BinderSendIntent),
            0x0187 => Some(Self::HapticPlay),
            0x0188 => Some(Self::CamOpenSession),
            0x0189 => Some(Self::CamCloseSession),
            0x018A => Some(Self::CamSetOptics),
            0x018B => Some(Self::CamSetProManual),
            0x018C => Some(Self::CamSetPrivacyAi),
            0x018D => Some(Self::CamCapturePhoto),
            0x018E => Some(Self::CamVideoControl),
            0x018F => Some(Self::CamGetTelemetry),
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
    /// Stage-68: User tapped an interactive action button on this app's Dynamic Island Live Activity!
    LiveActivityAction = 9,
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

/// Stage-68: Kernel-arbitrated **Game Mode** performance profiles requested via `NGameMode`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7GameProfile {
    /// Standard mobile power-saving mode (exits Game Mode).
    Normal = 0,
    /// Steady 60 FPS with Cortex-A76 boost & moderate background throttling.
    Balanced60 = 1,
    /// Smooth 90 FPS with Cortex-A76 pinning & aggressive background freeze.
    Performance90 = 2,
    /// Flagship 120 FPS: Exclusive 4x Cortex-A76 @ 2.4 GHz + Mali-G610 1000 MHz + zRAM-Lite bg freeze!
    MaxFps120 = 3,
}

impl N7GameProfile {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Normal),
            1 => Some(Self::Balanced60),
            2 => Some(Self::Performance90),
            3 => Some(Self::MaxFps120),
            _ => None,
        }
    }

    pub const fn target_fps(self) -> u16 {
        match self {
            Self::Normal | Self::Balanced60 => 60,
            Self::Performance90 => 90,
            Self::MaxFps120 => 120,
        }
    }
}

/// Stage-68: Live thermal state reported to games/engines so they can scale quality smoothly before throttling!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7ThermalState {
    Nominal = 0,
    Warm = 1,
    Throttling = 2,
    Critical = 3,
}

/// Stage-68: Live thermal & performance headroom snapshot returned by `ThermalBudgetQuery` (`0x0158`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7ThermalBudget {
    pub state: u8,
    pub temp_celsius: u8,
    pub recommended_fps: u16,
    pub big_core_mhz: u16,
    pub gpu_mhz: u16,
    pub bg_frozen_count: u16,
    pub zram_saved_kib: u16,
}

impl N7ThermalBudget {
    pub const fn nominal_default() -> Self {
        Self {
            state: N7ThermalState::Nominal as u8,
            temp_celsius: 36,
            recommended_fps: 120,
            big_core_mhz: 2400,
            gpu_mhz: 1000,
            bg_frozen_count: 0,
            zram_saved_kib: 0,
        }
    }
}

/// Stage-68: Interactive button click callback from a 3rd-party Dynamic Island Live Activity!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7LiveActivityActionEvent {
    pub activity_id: u32,
    pub action_id: u8,
    pub reserved: [u8; 3],
}

impl N7LiveActivityActionEvent {
    pub const fn empty() -> Self {
        Self {
            activity_id: 0,
            action_id: 0,
            reserved: [0; 3],
        }
    }
}

/// Stage-69: iOS-style Location Privacy precision mode!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7GpsPrecision {
    /// Approximate neighborhood-level coordinates (~550m grid fuzzing for privacy!).
    CoarseApprox = 0,
    /// Full NMEA-0183 fixed-point precision (`1e-7` deg ≈ 1.1 cm!).
    Precise = 1,
}

/// Stage-69: Fixed-point zero-FPU GNSS/GPS coordinate fix (`#[repr(C)]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7GpsFix {
    pub valid: u8,
    pub precision: u8,
    pub satellites: u8,
    pub fix_quality: u8,
    /// Latitude in `1e-7` degrees (e.g. `-62_088_000` = `-6.2088°` South, Jakarta).
    pub lat_e7: i32,
    /// Longitude in `1e-7` degrees (e.g. `1_068_456_000` = `+106.8456°` East, Jakarta).
    pub lon_e7: i32,
    /// Altitude above mean sea level in centimeters.
    pub alt_cm: i32,
    /// Ground speed in centimeters/second.
    pub speed_cms: u32,
    /// Horizontal accuracy radius in meters (`~3m` precise, `~550m` coarse).
    pub accuracy_m: u16,
    pub reserved: u16,
}

impl N7GpsFix {
    pub const fn empty() -> Self {
        Self {
            valid: 0,
            precision: N7GpsPrecision::CoarseApprox as u8,
            satellites: 0,
            fix_quality: 0,
            lat_e7: 0,
            lon_e7: 0,
            alt_cm: 0,
            speed_cms: 0,
            accuracy_m: 0,
            reserved: 0,
        }
    }
}

/// Stage-69: Wi-Fi security cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7WifiSecurity {
    Open = 0,
    Wpa2Psk = 1,
    Wpa3Sae = 2,
}

/// Stage-69: Kernel `WifiManager` link state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7WifiState {
    Disabled = 0,
    Disconnected = 1,
    Scanning = 2,
    Authenticating = 3,
    Connected = 4,
}

/// Stage-69: Live Wi-Fi link telemetry returned via `WifiStatus` (`0x016A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7WifiStatus {
    pub state: u8,
    pub security: u8,
    pub band_ghz: u8,
    pub channel: u8,
    pub rssi_dbm: i8,
    pub ssid_len: u8,
    pub saved_count: u8,
    pub reserved: u8,
    pub ssid: [u8; 24],
}

impl N7WifiStatus {
    pub const fn disconnected() -> Self {
        Self {
            state: N7WifiState::Disconnected as u8,
            security: N7WifiSecurity::Wpa3Sae as u8,
            band_ghz: 5,
            channel: 36,
            rssi_dbm: -100,
            ssid_len: 0,
            saved_count: 0,
            reserved: 0,
            ssid: [0u8; 24],
        }
    }

    pub fn ssid_str(&self) -> &str {
        core::str::from_utf8(&self.ssid[..usize::from(self.ssid_len).min(24)]).unwrap_or("")
    }
}

/// Stage-69: Semantic routing classification returned by `QrRoutePayload` (`0x016C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7QrRouteKind {
    PlainText = 0,
    WifiConnect = 1,
    NitrogenDeepLink = 2,
    HttpsUrl = 3,
    GeoCoordinate = 4,
    BlockedThreat = 5,
}

// === Stage-71: Open, Engine-Agnostic Graphics & Compute ABI (Android-Grade Freedom!) ===

pub const N7_GFX_CAP_AURA_2D: u32 = 1 << 0;
pub const N7_GFX_CAP_VULKAN_1_2: u32 = 1 << 1;
pub const N7_GFX_CAP_GLES_3_2: u32 = 1 << 2;
pub const N7_GFX_CAP_DIRECT_SURFACE: u32 = 1 << 3;
pub const N7_GFX_CAP_COMPUTE_NPU: u32 = 1 << 4;

/// Open graphics backend selectable freely by ANY app, game, or renderer (ZERO engine lock-in!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7GfxBackend {
    AuraUi2D = 0,
    Vulkan12 = 1,
    OpenGles32 = 2,
    DirectFramebuffer = 3,
    CustomCompute = 4,
}

impl N7GfxBackend {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::AuraUi2D),
            1 => Some(Self::Vulkan12),
            2 => Some(Self::OpenGles32),
            3 => Some(Self::DirectFramebuffer),
            4 => Some(Self::CustomCompute),
            _ => None,
        }
    }

    pub const fn cap_bit(self) -> u32 {
        match self {
            Self::AuraUi2D => N7_GFX_CAP_AURA_2D,
            Self::Vulkan12 => N7_GFX_CAP_VULKAN_1_2,
            Self::OpenGles32 => N7_GFX_CAP_GLES_3_2,
            Self::DirectFramebuffer => N7_GFX_CAP_DIRECT_SURFACE,
            Self::CustomCompute => N7_GFX_CAP_COMPUTE_NPU,
        }
    }
}

/// Hardware & driver capabilities returned by `GfxQueryCaps` (`0x016D`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7GfxCaps {
    pub supported_mask: u32,
    pub gpu_cores: u16,
    pub max_refresh_hz: u16,
    pub vram_quota_mib: u16,
    pub vk_api_major: u8,
    pub vk_api_minor: u8,
    pub gles_major: u8,
    pub gles_minor: u8,
    pub hw_accelerated: u8,
    pub reserved: u8,
}

impl N7GfxCaps {
    pub const fn orange_pi_5_default(hw_accelerated: bool) -> Self {
        Self {
            supported_mask: N7_GFX_CAP_AURA_2D
                | N7_GFX_CAP_VULKAN_1_2
                | N7_GFX_CAP_GLES_3_2
                | N7_GFX_CAP_DIRECT_SURFACE
                | N7_GFX_CAP_COMPUTE_NPU,
            gpu_cores: 4, // ARM Mali-G610 MP4
            max_refresh_hz: 120,
            vram_quota_mib: 512,
            vk_api_major: 1,
            vk_api_minor: 2,
            gles_major: 3,
            gles_minor: 2,
            hw_accelerated: if hw_accelerated { 1 } else { 0 },
            reserved: 0,
        }
    }
}

/// Engine-agnostic graphics command packet submitted via `GfxSubmitCmd` (`0x016F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7GfxCommandPacket {
    pub ctx_id: u32,
    pub backend: u8,
    pub opcode: u8,
    pub flags: u16,
    pub pipeline_id: u32,
    pub draw_or_dispatch_count: u32,
    pub vram_bytes_used: u32,
    pub timeout_ms: u16,
    pub surface_id: u16,
    pub payload_hash: u64,
}

impl N7GfxCommandPacket {
    pub const fn new(ctx_id: u32, backend: N7GfxBackend, pipeline_id: u32, draws: u32) -> Self {
        Self {
            ctx_id,
            backend: backend as u8,
            opcode: 1,
            flags: 0,
            pipeline_id,
            draw_or_dispatch_count: draws,
            vram_bytes_used: 4096,
            timeout_ms: 16,
            surface_id: 0,
            payload_hash: 0,
        }
    }
}

// === Stage-73: Kernel-Verified Open Graphics Capability Contract & Certificate ABI ===

/// Origin / trust issuer of an app's Open Graphics Certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7GfxCertIssuer {
    /// Pre-signed by official Nitrogen Store key — zero-friction instant verification!
    NitrogenStoreVerified = 1,
    /// Locally signed & sealed by EL1 Hardware Keystore on first entry (Android sideload freedom!).
    LocalDeviceSigned = 2,
}

impl N7GfxCertIssuer {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::NitrogenStoreVerified),
            2 => Some(Self::LocalDeviceSigned),
            _ => None,
        }
    }
}

/// Declarative Graphics Capability Contract signed into an app's EL1 certificate!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7GfxContract {
    /// Bitmask of permitted open backends (`N7_GFX_CAP_*`).
    pub allowed_backends_mask: u32,
    /// Hard VRAM ceiling in MiB that this app may never exceed.
    pub max_vram_mib: u16,
    /// Hard per-submission shader timeout ceiling in milliseconds.
    pub max_timeout_ms: u16,
    /// Hard draw/dispatch call ceiling per command packet.
    pub max_draws_per_packet: u32,
    /// `1` if arbitrary GPU/NPU compute shaders are allowed (high-risk capability!).
    pub allow_compute: u8,
    /// `1` if cross-process DMA-BUF sharing is permitted (high-risk capability!).
    pub allow_cross_dma: u8,
    pub reserved: u16,
}

impl N7GfxContract {
    pub const fn safe_default(allowed_backends_mask: u32) -> Self {
        Self {
            allowed_backends_mask,
            max_vram_mib: 128,
            max_timeout_ms: 60,
            max_draws_per_packet: 4096,
            allow_compute: 0,
            allow_cross_dma: 0,
            reserved: 0,
        }
    }

    pub const fn is_high_risk(&self) -> bool {
        self.allow_compute != 0
            || self.allow_cross_dma != 0
            || self.max_vram_mib > 256
            || (self.allowed_backends_mask & N7_GFX_CAP_COMPUTE_NPU) != 0
    }
}

/// Live certificate telemetry returned by `GfxCertStatus` (`0x0173`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7GfxCertStatus {
    pub valid: u8,
    pub issuer: u8,
    pub revoked: u8,
    pub strike_count: u8,
    pub allowed_backends_mask: u32,
    pub max_vram_mib: u16,
    pub cert_id: u16,
}

// === Stage-74: Physical Smartphone Hardware Buttons ABI (2× Volume, 1× Power, 1× Fully Custom!) ===

pub const N7_BTN_MASK_VOL_UP: u32 = 1 << 0;
pub const N7_BTN_MASK_VOL_DOWN: u32 = 1 << 1;
pub const N7_BTN_MASK_POWER: u32 = 1 << 2;
pub const N7_BTN_MASK_CUSTOM: u32 = 1 << 3;

/// The 4 physical side buttons on a NitrogenOS / Orange Pi 5 smartphone chassis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7HwButton {
    VolumeUp = 0,
    VolumeDown = 1,
    Power = 2,
    ActionCustom = 3,
}

impl N7HwButton {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::VolumeUp),
            1 => Some(Self::VolumeDown),
            2 => Some(Self::Power),
            3 => Some(Self::ActionCustom),
            _ => None,
        }
    }

    pub const fn mask(self) -> u32 {
        1u32 << (self as u8)
    }
}

/// Hardware press gesture detected by the debounced EL1 button state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7ButtonGesture {
    ShortPress = 0,
    DoublePress = 1,
    LongPress = 2,
    /// `Power + VolumeDown` hardware chord -> Instant Screenshot / Crash Snapshot!
    ChordPowerVolDown = 3,
    /// `VolumeUp + VolumeDown` hardware chord -> Accessibility / Emergency shortcut!
    ChordVolUpVolDown = 4,
}

impl N7ButtonGesture {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ShortPress),
            1 => Some(Self::DoublePress),
            2 => Some(Self::LongPress),
            3 => Some(Self::ChordPowerVolDown),
            4 => Some(Self::ChordVolUpVolDown),
            _ => None,
        }
    }
}

/// User-configurable binding for the **Fully Custom Hardware Action Button**!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7CustomButtonAction {
    SilentModeToggle = 0,
    FlashlightToggle = 1,
    LaunchCamera = 2,
    ToggleGameMode = 3,
    OpenAppSearch = 4,
    ToggleDesktopMode = 5,
    TriggerQrScanner = 6,
    /// Launches any user-selected installed `.app` slot (`custom_app_slot`)!
    LaunchCustomApp = 7,
    /// Forwards the Custom Button press directly to the active foreground `.app` via `NButtons`!
    DispatchToForegroundApp = 8,
}

impl N7CustomButtonAction {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SilentModeToggle),
            1 => Some(Self::FlashlightToggle),
            2 => Some(Self::LaunchCamera),
            3 => Some(Self::ToggleGameMode),
            4 => Some(Self::OpenAppSearch),
            5 => Some(Self::ToggleDesktopMode),
            6 => Some(Self::TriggerQrScanner),
            7 => Some(Self::LaunchCustomApp),
            8 => Some(Self::DispatchToForegroundApp),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::SilentModeToggle => "Silent Mode",
            Self::FlashlightToggle => "Flashlight",
            Self::LaunchCamera => "Quick Camera",
            Self::ToggleGameMode => "Game Mode 120Hz",
            Self::OpenAppSearch => "App Search",
            Self::ToggleDesktopMode => "Desktop Mode",
            Self::TriggerQrScanner => "QR Scanner",
            Self::LaunchCustomApp => "Launch Custom App",
            Self::DispatchToForegroundApp => "Foreground App",
        }
    }
}

/// Standardized hardware button event delivered to foreground `.app`s via `BtnPollEvent` (`0x0175`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7ButtonEvent {
    pub button: u8,
    pub gesture: u8,
    pub volume_pct: u8,
    pub custom_action: u8,
    pub custom_app_slot: u8,
    pub reserved: [u8; 3],
    pub timestamp_ms: u32,
}

// === Stage-94: Dedicated N-Cam Kit (`sdk/ncam-kit`) Modular Capability & Hardware ABI ===

/// Least-privilege capability flags for `CamOpenSession` (`0x0188`)!
/// Developers request ONLY the exact camera feature(s) their app needs (or `N7_CAM_CAP_ALL`).
pub const N7_CAM_CAP_PHOTO: u32 = 1 << 0;
pub const N7_CAM_CAP_VIDEO: u32 = 1 << 1;
pub const N7_CAM_CAP_OPTICS: u32 = 1 << 2;
pub const N7_CAM_CAP_PRO_3A: u32 = 1 << 3;
pub const N7_CAM_CAP_AI_SHARPEN: u32 = 1 << 4;
/// Required ONLY if an app explicitly needs raw GPS EXIF (otherwise EL1 forces `STRIP EXIF = ON`!).
pub const N7_CAM_CAP_PRIVACY_EXIF: u32 = 1 << 5;
pub const N7_CAM_CAP_ALL: u32 = N7_CAM_CAP_PHOTO
    | N7_CAM_CAP_VIDEO
    | N7_CAM_CAP_OPTICS
    | N7_CAM_CAP_PRO_3A
    | N7_CAM_CAP_AI_SHARPEN
    | N7_CAM_CAP_PRIVACY_EXIF;

/// Physical optical lens module selectable via `CamSetOptics` (`0x018A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7CamLens {
    RearUltraWide13mm = 0,
    RearMain50Mp24mm = 1,
    RearTeleCrop48mm = 2,
    RearPeriscope120mm = 3,
    FrontSelfie22mm = 4,
}

impl N7CamLens {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::RearUltraWide13mm),
            1 => Some(Self::RearMain50Mp24mm),
            2 => Some(Self::RearTeleCrop48mm),
            3 => Some(Self::RearPeriscope120mm),
            4 => Some(Self::FrontSelfie22mm),
            _ => None,
        }
    }
}

/// Video session control opcodes passed to `CamVideoControl` (`0x018E`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum N7CamVideoOp {
    Start = 0,
    Pause = 1,
    Resume = 2,
    Stop = 3,
    Tick100Ms = 4,
}

impl N7CamVideoOp {
    pub const fn from_raw(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Start),
            1 => Some(Self::Pause),
            2 => Some(Self::Resume),
            3 => Some(Self::Stop),
            4 => Some(Self::Tick100Ms),
            _ => None,
        }
    }
}

/// Compact `#[repr(C)]` capture metadata returned to userspace `.app`s via `N-Cam Kit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7CamCaptureResult {
    pub seq: u32,
    pub width: u16,
    pub height: u16,
    pub lens: u8,
    pub hdr_frames: u8,
    pub ai_sharpen_called: u8,
    pub ai_sharpen_strength_pct: u8,
    pub exif_stripped: u8,
    pub flash_fired: u8,
    pub is_video: u8,
    pub reserved: u8,
    pub payload_bytes: u32,
    pub checksum_fnv1a: u32,
    pub encoded_frames: u32,
    pub duration_ms: u32,
}

impl N7CamCaptureResult {
    pub const fn zeroed() -> Self {
        Self {
            seq: 0,
            width: 0,
            height: 0,
            lens: 0,
            hdr_frames: 0,
            ai_sharpen_called: 0,
            ai_sharpen_strength_pct: 0,
            exif_stripped: 1,
            flash_fired: 0,
            is_video: 0,
            reserved: 0,
            payload_bytes: 0,
            checksum_fnv1a: 0,
            encoded_frames: 0,
            duration_ms: 0,
        }
    }
}

/// Live `#[repr(C)]` hardware camera & ISP 3.0 telemetry exported to authorized EL0 apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct N7CamTelemetry {
    pub hw_verified: u8,
    pub active_lens: u8,
    pub recording_active: u8,
    pub recording_paused: u8,
    pub iso: u16,
    pub wb_kelvin: u16,
    pub vcm_dac: u16,
    pub focus_peaking_score: u16,
    pub shutter_us: u32,
    pub horizon_deg_tenths: i16,
    pub ev_tenths: i8,
    pub vu_left: u8,
    pub vu_right: u8,
    pub ai_sharpen_stub: u8,
    pub ai_sharpen_strength_pct: u8,
    pub reserved: u8,
    pub ai_sharpen_calls: u32,
    pub total_frames_streamed: u32,
    pub hist_r: [u8; 16],
    pub hist_g: [u8; 16],
    pub hist_b: [u8; 16],
}

impl N7CamTelemetry {
    pub const fn zeroed() -> Self {
        Self {
            hw_verified: 0,
            active_lens: 1,
            recording_active: 0,
            recording_paused: 0,
            iso: 400,
            wb_kelvin: 5200,
            vcm_dac: 512,
            focus_peaking_score: 0,
            shutter_us: 4000,
            horizon_deg_tenths: 0,
            ev_tenths: 0,
            vu_left: 0,
            vu_right: 0,
            ai_sharpen_stub: 1,
            ai_sharpen_strength_pct: 0,
            reserved: 0,
            ai_sharpen_calls: 0,
            total_frames_streamed: 0,
            hist_r: [0u8; 16],
            hist_g: [0u8; 16],
            hist_b: [0u8; 16],
        }
    }
}
