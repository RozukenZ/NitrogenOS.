//! Smartphone-first hardware descriptors: SoC profile, portrait display, touch input, and power/thermal state.

/*
 Nah, modul ini yang bikin identitas NitrogenOS kerasa 100% OS Handphone — bukan OS komputer PC!
 Di HP, interaksi utamanya adalah layar sentuh potret (Touchscreen), manajemen daya baterai &
 suhu SoC (Power/Thermal), serta layar hidup/mati (Screen On/Off) yang langsung memengaruhi
 agresivitas background throttling ala iOS.

 NOTE: Masih berupa abstraksi & state model kernel-side sebelum driver I2C Touchscreen (Goodix/
       Synaptics/VirtIO-Input) dan PMIC baterai fisik ditulis per-SoC.
 FUTURE FIX: Sambungkan `TouchInputEvent` ke driver VirtIO-Input & `PowerThermalState` ke sensor
             thermal/PMIC melalui node Device Tree HP.
                "Mode HP aktif!"
                                                    - 20/11/2026: RozukenZ
 */

/// Target mobile System-on-Chip (SoC) family for ARM64 NitrogenOS builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MobileSocProfile {
    Arm64MobileVirt = 0,
    QualcommSnapdragon = 1,
    MediaTekDimensity = 2,
    GoogleTensor = 3,
    GenericArm64Phone = 4,
    /// Stage-32 Fixed Target Hardware: Orange Pi 5 (Rockchip RK3588S, 8GB LPDDR4/4X, 4xA76+4xA55, Mali-G610 MP4, 6 TOPS NPU)!
    RockchipRk3588sOrangePi5 = 5,
}

impl MobileSocProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm64MobileVirt => "ARM64 Mobile Virtual SoC (QEMU virt)",
            Self::QualcommSnapdragon => "Qualcomm Snapdragon ARM64",
            Self::MediaTekDimensity => "MediaTek Dimensity ARM64",
            Self::GoogleTensor => "Google Tensor ARM64",
            Self::GenericArm64Phone => "Generic ARM64 Smartphone SoC",
            Self::RockchipRk3588sOrangePi5 => {
                "Rockchip RK3588S (Orange Pi 5 | 4xA76 2.4GHz + 4xA55 1.8GHz | Mali-G610 MP4 | 6 TOPS NPU)"
            }
        }
    }

    pub const fn hardware_spec(self) -> SocHardwareSpec {
        match self {
            Self::RockchipRk3588sOrangePi5 => SocHardwareSpec::orange_pi_5_rk3588s(),
            _ => SocHardwareSpec::generic_virt_arm64(),
        }
    }
}

/// Detailed hardware specification for target ARM64 SoC / Mainboard (zero-heap `#![no_std]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocHardwareSpec {
    pub board_name: &'static str,
    pub soc_name: &'static str,
    pub process_node: &'static str,
    pub pcb_dimensions_mm: &'static str,
    pub board_weight_grams: u16,
    pub ram_spec: &'static str,
    pub ram_mib: u32,
    pub big_cores: u8,
    pub big_core_name: &'static str,
    pub big_max_mhz: u16,
    pub little_cores: u8,
    pub little_core_name: &'static str,
    pub little_max_mhz: u16,
    pub gpu_name: &'static str,
    pub gpu_apis: &'static str,
    pub npu_name: &'static str,
    pub npu_tops_x10: u16,
    pub npu_dtypes: &'static str,
}

impl SocHardwareSpec {
    /// Exact Stage-32 Fixed Target Hardware: **Orange Pi 5 — Rockchip RK3588S**!
    pub const fn orange_pi_5_rk3588s() -> Self {
        Self {
            board_name: "Orange Pi 5",
            soc_name: "Rockchip RK3588S",
            process_node: "8nm LP",
            pcb_dimensions_mm: "62 x 100 mm",
            board_weight_grams: 46,
            ram_spec: "8GB LPDDR4/4X",
            ram_mib: 8192,
            big_cores: 4,
            big_core_name: "Cortex-A76",
            big_max_mhz: 2400,
            little_cores: 4,
            little_core_name: "Cortex-A55",
            little_max_mhz: 1800,
            gpu_name: "ARM Mali-G610 MP4",
            gpu_apis: "Vulkan 1.2, OpenGL ES 3.2",
            npu_name: "Rockchip RKNN NPU",
            npu_tops_x10: 60, // 6.0 TOPS!
            npu_dtypes: "INT4 / INT8 / INT16",
        }
    }

    pub const fn generic_virt_arm64() -> Self {
        Self {
            board_name: "QEMU Virt Smartphone",
            soc_name: "ARM64 Virt",
            process_node: "Virtual",
            pcb_dimensions_mm: "N/A",
            board_weight_grams: 0,
            ram_spec: "512MB RAM",
            ram_mib: 512,
            big_cores: 0,
            big_core_name: "Cortex-A57",
            big_max_mhz: 1500,
            little_cores: 4,
            little_core_name: "Cortex-A57",
            little_max_mhz: 1500,
            gpu_name: "Software ramfb",
            gpu_apis: "2D Linear FB",
            npu_name: "CPU INT32 Emulated",
            npu_tops_x10: 0,
            npu_dtypes: "INT32",
        }
    }

    pub const fn total_cores(&self) -> u8 {
        self.big_cores + self.little_cores
    }
}

/// Smartphone display geometry and refresh-rate characteristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobileDisplayProfile {
    pub width: u32,
    pub height: u32,
    pub dpi: u16,
    pub refresh_hz: u16,
    pub oled_dark_power_save: bool,
}

impl MobileDisplayProfile {
    /// Standard modern FHD+ portrait smartphone panel (1080x2400 @ 120Hz OLED).
    pub const fn smartphone_fhd_portrait() -> Self {
        Self {
            width: 1080,
            height: 2400,
            dpi: 420,
            refresh_hz: 120,
            oled_dark_power_save: true,
        }
    }

    /// Compact portrait profile suited for lightweight mobile emulator testing (360x800 @ 60Hz).
    pub const fn emulator_portrait() -> Self {
        Self {
            width: 360,
            height: 800,
            dpi: 320,
            refresh_hz: 60,
            oled_dark_power_save: true,
        }
    }

    pub const fn is_portrait(&self) -> bool {
        self.height >= self.width
    }
}

/// Multi-touch smartphone input event normalized at the kernel driver boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchInputEvent {
    TouchDown { pointer_id: u8, x: u16, y: u16 },
    TouchMove { pointer_id: u8, x: u16, y: u16 },
    TouchUp { pointer_id: u8 },
}

/// Smartphone power, battery, screen, and thermal status driving iOS-grade efficiency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerThermalState {
    pub battery_pct: u8,
    pub charging: bool,
    pub screen_on: bool,
    /// SoC skin/die temperature in tenths of a degree Celsius (e.g. `365` = 36.5°C, no FPU!).
    pub thermal_celsius_x10: i16,
}

impl PowerThermalState {
    pub const fn nominal_active() -> Self {
        Self {
            battery_pct: 85,
            charging: false,
            screen_on: true,
            thermal_celsius_x10: 340,
        }
    }

    /// Returns `true` when NitrogenOS should enforce aggressive iOS-style background freeze
    /// (screen off, battery <= 20% unplugged, or SoC temperature >= 43.0°C).
    pub const fn should_freeze_background_apps(&self) -> bool {
        !self.screen_on
            || (!self.charging && self.battery_pct <= 20)
            || self.thermal_celsius_x10 >= 430
    }
}
