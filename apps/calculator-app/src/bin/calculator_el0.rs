//! Standalone Native ARM64 EL0 Binary Entrypoint for **`Calculator.app`**!
//!
//! Compiled directly via LLVM (`rustc --target aarch64-unknown-none --release`) and linked with
//! `sdk/n7-toolchain/n7-app-aarch64.ld` (strict W^X @ `0x0040_0000`), then wrapped by
//! `scripts/n7-pack.ps1` into `assets/apps/Calculator.app` (`NAPP v1` bundle)!

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
#[link_section = ".text._n7_start"]
#[no_mangle]
pub extern "C" fn _n7_start() -> ! {
    let _abi = n_core::syscall::abi_version();
    let mut app = calculator_app::CalculatorApp::new();
    let _ = app.on_button(calculator_app::BTN_2);
    let _ = app.on_button(calculator_app::BTN_0);
    let _ = app.on_button(calculator_app::BTN_ADD);
    let _ = app.on_button(calculator_app::BTN_6);
    let _ = app.on_button(calculator_app::BTN_EQ);
    let win = app.render(false);
    let _ = win.commit();
    n_core::process::exit(0);
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_os = "none")]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    _n7_start()
}

#[cfg(target_os = "none")]
#[panic_handler]
fn n7_app_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    n_core::process::exit(-1);
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    // Host build stub — real ARM64 EL0 binary is built with `--target aarch64-unknown-none`!
}
