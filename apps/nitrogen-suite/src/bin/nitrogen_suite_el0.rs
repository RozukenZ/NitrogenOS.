//! Standalone Native ARM64 EL0 Binary Entrypoint for **`NitrogenSuite.app`**!
//! Compiled directly via LLVM AOT (`--target aarch64-unknown-none --release` + `n7-app-aarch64.ld`).

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
#[link_section = ".text._n7_start"]
#[no_mangle]
pub extern "C" fn _n7_start() -> ! {
    let mut browser = nitrogen_suite::BrowserApp::new();
    let _ = browser.on_button(nitrogen_suite::BrowserApp::BTN_REFRESH);
    let win = browser.render(true);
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
fn suite_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    n_core::process::exit(-1);
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(target_os = "none"))]
fn main() {}
