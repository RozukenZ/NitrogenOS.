//! Stage-60 Verification: **Orange Pi 5 (`Rockchip RK3588S`, 8GB LPDDR4/4X)** Physical BSP!
//! - Exact RK3588S MMIO addresses (`UART2 0xFEB5_0000`, `GICv3`, `VOP2 120Hz`, `Mali-G610`, `RKVDEC0/1`, `RKNN NPU`)
//! - Zero-Cost `UartHal` & `DisplayHal` implementations
//! - **`MaliG610GpuBridge`** compiling real `Calculator.app` `AuraDisplayList` -> Valhall CSF packets + `PresentSwapchain120Hz`!
//! - **`RkmppVpuCodecBridge`** dual-core 4K/8K H.265/AV1 hardware video decoding + resolution guard + CLI `bsp-opi5`!

use calculator_app::CalculatorApp;
use n7_abi::{N7Syscall, N7_STATUS_OK};
use n_core::peripheral::NVpuCodec;
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::bsp::rk3588s::{
    is_orangepi5_rk3588s_compatible, HardwareVideoCodec, MaliG610GpuBridge, Rk3588sUart2,
    Rk3588sVop2Display, RkmppVpuCodecBridge, VpuDecodeJob, RK3588S_GICD_BASE,
    RK3588S_MALI_G610_BASE, RK3588S_RKNN_NPU_BASE, RK3588S_RKVDEC0_BASE, RK3588S_UART2_BASE,
    RK3588S_VOP2_BASE,
};
use nitrogen_kernel::hal::{DisplayHal, GpuCommandHal, UartHal, VpuCodecHal, VpuError};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

#[test]
fn stage60_orangepi5_rk3588s_mmio_hal_and_dtb_detection() {
    assert!(is_orangepi5_rk3588s_compatible("xunlong,orangepi-5\0rockchip,rk3588s"));
    assert!(!is_orangepi5_rk3588s_compatible("linux,dummy-virt"));

    let mut uart = Rk3588sUart2::new();
    assert_eq!(uart.base_mmio(), RK3588S_UART2_BASE);
    assert_eq!(uart.baud_rate(), 1_500_000);
    uart.write_byte(b'N');
    assert_eq!(uart.tx_bytes(), 1);

    let mut vop = Rk3588sVop2Display::fhd_portrait_120hz();
    assert_eq!((vop.width_px(), vop.height_px(), vop.refresh_hz()), (1080, 1920, 120));
    assert!(vop.set_refresh_hz(90));
    assert_eq!(vop.refresh_hz(), 90);
    assert!(!vop.set_refresh_hz(144));

    assert_eq!(RK3588S_GICD_BASE, 0xFE60_0000);
    assert_eq!(RK3588S_VOP2_BASE, 0xFDD9_0000);
    assert_eq!(RK3588S_MALI_G610_BASE, 0xFB00_0000);
    assert_eq!(RK3588S_RKVDEC0_BASE, 0xFDC3_8000);
    assert_eq!(RK3588S_RKNN_NPU_BASE, 0xFDAB_0000);
}

#[test]
fn stage60_mali_g610_csf_gpu_bridge_compiles_real_calculator_app_aura_display_list() {
    let mut gpu = MaliG610GpuBridge::new();
    assert_eq!(gpu.mmio_base(), RK3588S_MALI_G610_BASE);

    let calc = CalculatorApp::new();
    let win = calc.render(true);
    let dl = win.display_list();
    let expected_cmds = dl.as_slice().len();
    assert!(expected_cmds >= 20);

    let emitted = gpu.compile_aura_display_list(dl);
    // Every AuraCmd + 1 PresentSwapchain120Hz packet!
    assert_eq!(emitted, expected_cmds + 1);
    assert_eq!(gpu.pending_packets(), emitted);

    let flushed = gpu.flush_queue();
    assert_eq!(flushed, emitted);
    assert_eq!(gpu.pending_packets(), 0);
    assert_eq!(gpu.total_frames_presented(), 1);
    assert_eq!(gpu.total_flushed_packets(), emitted as u64);
}

#[test]
fn stage60_rkmpp_8k_vpu_dual_core_hardware_decoder_sdk_and_cli() {
    let mut vpu = RkmppVpuCodecBridge::new();
    assert_eq!(vpu.max_supported_resolution(), (7680, 4320));

    // Decode 8K H.265 frame on RKVDEC Core 0, then 4K AV1 frame on RKVDEC Core 1 (dual-core round-robin!)
    let s0 = vpu
        .decode_hardware_frame(&VpuDecodeJob {
            codec: HardwareVideoCodec::H265Hevc,
            width: 7680,
            height: 4320,
            bitstream_bytes: 98_304,
            pts_ms: 16,
        })
        .expect("8K H.265 decode succeeds!");
    let s1 = vpu
        .decode_hardware_frame(&VpuDecodeJob {
            codec: HardwareVideoCodec::Av1,
            width: 3840,
            height: 2160,
            bitstream_bytes: 40_960,
            pts_ms: 33,
        })
        .expect("4K AV1 decode succeeds!");

    assert_eq!(s0.core_id, 0);
    assert_eq!(s1.core_id, 1);
    assert_ne!(s0.dma_phys_addr, s1.dma_phys_addr);
    assert!(s0.power_mw_est < 500);
    assert_eq!(vpu.decoded_frames(), 2);

    // Rejects >8K resolution & empty bitstream cleanly!
    assert_eq!(
        vpu.decode_hardware_frame(&VpuDecodeJob {
            codec: HardwareVideoCodec::H265Hevc,
            width: 9000,
            height: 5000,
            bitstream_bytes: 1024,
            pts_ms: 50,
        }),
        Err(VpuError::ResolutionExceedsHardware)
    );
    assert_eq!(
        vpu.decode_hardware_frame(&VpuDecodeJob {
            codec: HardwareVideoCodec::H264Avc,
            width: 1920,
            height: 1080,
            bitstream_bytes: 0,
            pts_ms: 66,
        }),
        Err(VpuError::InvalidBitstream)
    );

    // Verify Stage-60 syscall, N-Core wrapper, & CLI `bsp-opi5`!
    assert_eq!(N7Syscall::from_raw(0x0146), Some(N7Syscall::VpuDecodeFrame));
    assert_eq!(NVpuCodec::decode_frame(2, 3840, 2160, 32_768), N7_STATUS_OK);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("bsp-opi5", &boot, 1), ShellAction::Continue);
}
