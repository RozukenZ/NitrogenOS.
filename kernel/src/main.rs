//! Bare-metal entry point and panic handler for the `nitrogen-kernel` binary.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use nitrogen_kernel::arch;
#[cfg(target_arch = "aarch64")]
use nitrogen_kernel::boot::dtb::QEMU_VIRT_DTB_ADDR;
use nitrogen_kernel::boot::BootInfo;
#[cfg(target_arch = "aarch64")]
use nitrogen_kernel::drivers;
#[cfg(target_arch = "aarch64")]
use nitrogen_kernel::drivers::mobile::MobileSocProfile;

/*
 Nah, pas mau boot beneran di QEMU AArch64 (`-machine virt`), ada 3 jebakan klasik bare-metal:
 1. Register stack `SP` awalnya 0 -> fungsi Rust langsung crash sebelum UART nyala.
 2. `CPACR_EL1.FPEN` awalnya 0b00 -> kalau ada instruksi FP/SIMD dari `core`, CPU langsung trap!
 3. `VBAR_EL1` awalnya 0x0 -> kalau terjadi exception apapun, CPU loncat ke alamat 0x0 dan
    DIAM SERIBU BAHASA tanpa pesan error sama sekali!

 Jadi di `_start` AArch64 bawah ini, kita langsung:
 - Mask DAIF & parkir secondary cores,
 - Pasang stack 64 KiB (`SP = __stack_top`),
 - Buka akses `CPACR_EL1.FPEN` (`0x0030_0000`),
 - Pasang tabel vektor nyata `__el1_vector_table` ke `VBAR_EL1` biar tiap exception langsung
   mencetak `ESR_EL1`, `ELR_EL1`, dan `FAR_EL1` ke serial PL011,
 - Nol-kan `.bss`, lalu masuk `nitrogen_rust_entry()`!

 NOTE: Tabel vektor saat ini mengarahkan semua 16 slot EL1 ke pelapor diagnostik darurat.
 FUTURE FIX: Pisahkan slot IRQ (offset `0x280`) agar langsung memanggil `SystemClock::on_hardware_tick()`.
                "Anti hang senyap di QEMU!"
                                                    - 20/11/2026: RozukenZ
 */

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".section .text.boot",
    // Official 64-byte ARM64 Smartphone / Linux `Image` boot header (`"ARM\x64"` at offset 0x38).
    // Allows the exact same kernel to boot BOTH as an ELF in QEMU AND as a raw `boot.img` kernel
    // on real Android/ARM64 smartphone bootloaders (`fastboot` / ABL / U-Boot)!
    ".global __arm64_image_header",
    "__arm64_image_header:",
    "    b _start",             // 0x00: code0 — branch straight to _start
    "    nop",                  // 0x04: code1
    "    .quad 0x00080000",     // 0x08: text_offset (512 KiB)
    // KODE LAMA STAGE-7..60: ".quad 0x00400000", // 4 MiB image_size (sisa 53 KiB di Stage-60!)
    // KENAPA DINAIKKAN DI STAGE-61: Relokasi Kernel Ceiling ke 0x4080_0000 (+4 MiB ruang tumbuh!)
    "    .quad 0x00800000",     // 0x10: image_size (8 MiB — full EL1 kernel ceiling before 0x4080_0000!)
    "    .quad 0x0000000A",     // 0x18: flags (little-endian, 4K page granule, relocatable)
    "    .quad 0",              // 0x20: res2
    "    .quad 0",              // 0x28: res3
    "    .quad 0",              // 0x30: res4
    "    .word 0x644D5241",     // 0x38: magic = \"ARM\\x64\"
    "    .word 0",              // 0x3C: res5
    ".global _start",
    "_start:",
    // Preserve ARM64 smartphone bootloader DTB pointer passed in `x0` into callee-saved `x19`!
    /*
     CATATAN BELAJAR ARM64 SMARTPHONE BOOT:
     // Di versi sebelumnya, baris pertama langsung `mrs x0, mpidr_el1` yang MENIMPA register `x0`!
     // Padahal standar boot HP ARM64 (Android ABL / U-Boot / QEMU virt) menaruh alamat fisik
     // Device Tree Blob (.dtb) di `x0`. Jadi sekarang `x0` wajib diselamatkan ke `x19` dulu!
     */
    "    mov x19, x0",
    "    msr daifset, #0xf",
    "    mrs x0, mpidr_el1",
    // Stage-32 RK3588S 8-Core big.LITTLE fix: mask full 8-bit Aff0 (`#0xff`), NOT `#3`!
    /*
     KODE LAMA STAGE-0..31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // "    and x0, x0, #3",
     // KENAPA HARUS DIGANTI DI STAGE-32 (8-CORE RK3588S):
     // Pada 8-core (`-smp 8`), Core #4 memiliki MPIDR Aff0 = 4. Jika di-mask `#3`, `4 & 3 = 0`,
     // sehingga Core #4 akan ikut masuk `_start` berbarengan dengan Core #0 (race stack!).
     // Dengan `#0xff`, HANYA Core #0 yang boot utama dan Core #1..#7 parkir aman di `wfe`!
     */
    "    and x0, x0, #0xff",
    "    cbnz x0, 2f",
    "    adrp x0, __stack_top",
    "    add x0, x0, :lo12:__stack_top",
    "    mov sp, x0",
    // Unlock FP/SIMD at EL1/EL0 (CPACR_EL1.FPEN = 0b11 at bits [21:20])
    "    movz x0, #0x30, lsl #16",
    "    msr cpacr_el1, x0",
    "    isb",
    // Install real 2 KiB-aligned EL1 Exception Vector Table into VBAR_EL1
    "    adrp x0, __el1_vector_table",
    "    add x0, x0, :lo12:__el1_vector_table",
    "    msr vbar_el1, x0",
    "    isb",
    // Zero .bss before entering Rust
    "    adrp x0, __bss_start",
    "    add x0, x0, :lo12:__bss_start",
    "    adrp x1, __bss_end",
    "    add x1, x1, :lo12:__bss_end",
    "1:",
    "    cmp x0, x1",
    "    b.hs 3f",
    "    str xzr, [x0], #8",
    "    b 1b",
    "3:",
    // Pass saved DTB pointer back in `x0` to `nitrogen_rust_entry(dtb_ptr: usize)`
    "    mov x0, x19",
    "    bl nitrogen_rust_entry",
    "2:",
    "    wfe",
    "    b 2b",
    // 2048-byte aligned EL1 Exception Vector Table (16 entries x 128 bytes)
    ".section .text",
    ".balign 2048",
    ".global __el1_vector_table",
    "__el1_vector_table:",
    // Current EL with SP0 (entries 0..3)
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_irq_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    // Current EL with SPx (entries 4..7): Entry 5 (0x280) routes real GICv2 IRQs!
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_irq_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    // Lower EL using AArch64 (entries 8..11):
    // Entry 8 (0x400) = EL0 `svc #0` syscalls/faults; Entry 9 (0x480) = Preemptive EL0 Hardware IRQ!
    ".balign 128", "b __el0_sync_trampoline",
    ".balign 128", "b __el0_irq_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    // Lower EL using AArch32 (entries 12..15)
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_irq_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    ".balign 128", "b __el1_exception_trampoline",
    // Hardware EL0 -> EL1 synchronous trap trampoline (`svc #0` syscalls & sandbox faults)
    "__el0_sync_trampoline:",
    "    sub sp, sp, #176",
    "    stp x0,  x1,  [sp, #0]",
    "    stp x2,  x3,  [sp, #16]",
    "    stp x4,  x5,  [sp, #32]",
    "    stp x6,  x7,  [sp, #48]",
    "    stp x8,  x9,  [sp, #64]",
    "    stp x10, x11, [sp, #80]",
    "    stp x12, x13, [sp, #96]",
    "    stp x14, x15, [sp, #112]",
    "    stp x16, x17, [sp, #128]",
    "    stp x18, x29, [sp, #144]",
    "    str x30,      [sp, #160]",
    "    mov x5, x1",
    "    mov x4, x0",
    "    mov x3, x8",
    "    mrs x0, esr_el1",
    "    mrs x1, elr_el1",
    "    mrs x2, far_el1",
    "    bl nitrogen_el0_sync_handler",
    "    str x0, [sp, #0]",
    "    ldr x30,      [sp, #160]",
    "    ldp x18, x29, [sp, #144]",
    "    ldp x16, x17, [sp, #128]",
    "    ldp x14, x15, [sp, #112]",
    "    ldp x12, x13, [sp, #96]",
    "    ldp x10, x11, [sp, #80]",
    "    ldp x8,  x9,  [sp, #64]",
    "    ldp x6,  x7,  [sp, #48]",
    "    ldp x4,  x5,  [sp, #32]",
    "    ldp x2,  x3,  [sp, #16]",
    "    ldp x0,  x1,  [sp, #0]",
    "    add sp, sp, #176",
    "    eret",
    // Stage-24 Preemptive EL0 -> EL1 Hardware IRQ Trampoline:
    // Saves full 272-byte `El0TrapFrame` (`x0..x30`, `sp_el0`, `elr_el1`, `spsr_el1`) so the GICv2
    // 100Hz Timer IRQ can swap between two live EL0 processes seamlessly before `eret`!
    "__el0_irq_trampoline:",
    "    sub sp, sp, #272",
    "    stp x0,  x1,  [sp, #0]",
    "    stp x2,  x3,  [sp, #16]",
    "    stp x4,  x5,  [sp, #32]",
    "    stp x6,  x7,  [sp, #48]",
    "    stp x8,  x9,  [sp, #64]",
    "    stp x10, x11, [sp, #80]",
    "    stp x12, x13, [sp, #96]",
    "    stp x14, x15, [sp, #112]",
    "    stp x16, x17, [sp, #128]",
    "    stp x18, x19, [sp, #144]",
    "    stp x20, x21, [sp, #160]",
    "    stp x22, x23, [sp, #176]",
    "    stp x24, x25, [sp, #192]",
    "    stp x26, x27, [sp, #208]",
    "    stp x28, x29, [sp, #224]",
    "    str x30,      [sp, #240]",
    "    mrs x9, sp_el0",
    "    str x9,       [sp, #248]",
    "    mrs x9, elr_el1",
    "    str x9,       [sp, #256]",
    "    mrs x9, spsr_el1",
    "    str x9,       [sp, #264]",
    "    mov x0, sp",
    "    bl nitrogen_el0_irq_handler",
    "    ldr x9,       [sp, #264]",
    "    msr spsr_el1, x9",
    "    ldr x9,       [sp, #256]",
    "    msr elr_el1,  x9",
    "    ldr x9,       [sp, #248]",
    "    msr sp_el0,   x9",
    "    ldr x30,      [sp, #240]",
    "    ldp x28, x29, [sp, #224]",
    "    ldp x26, x27, [sp, #208]",
    "    ldp x24, x25, [sp, #192]",
    "    ldp x22, x23, [sp, #176]",
    "    ldp x20, x21, [sp, #160]",
    "    ldp x18, x19, [sp, #144]",
    "    ldp x16, x17, [sp, #128]",
    "    ldp x14, x15, [sp, #112]",
    "    ldp x12, x13, [sp, #96]",
    "    ldp x10, x11, [sp, #80]",
    "    ldp x8,  x9,  [sp, #64]",
    "    ldp x6,  x7,  [sp, #48]",
    "    ldp x4,  x5,  [sp, #32]",
    "    ldp x2,  x3,  [sp, #16]",
    "    ldp x0,  x1,  [sp, #0]",
    "    add sp, sp, #272",
    "    eret",
    // Hardware IRQ trampoline: saves caller-saved GPRs + FP/LR (176B 16B-aligned), runs GICv2 handler, returns via `eret`
    "__el1_irq_trampoline:",
    "    sub sp, sp, #176",
    "    stp x0,  x1,  [sp, #0]",
    "    stp x2,  x3,  [sp, #16]",
    "    stp x4,  x5,  [sp, #32]",
    "    stp x6,  x7,  [sp, #48]",
    "    stp x8,  x9,  [sp, #64]",
    "    stp x10, x11, [sp, #80]",
    "    stp x12, x13, [sp, #96]",
    "    stp x14, x15, [sp, #112]",
    "    stp x16, x17, [sp, #128]",
    "    stp x18, x29, [sp, #144]",
    "    str x30,      [sp, #160]",
    "    bl nitrogen_el1_irq_handler",
    "    ldr x30,      [sp, #160]",
    "    ldp x18, x29, [sp, #144]",
    "    ldp x16, x17, [sp, #128]",
    "    ldp x14, x15, [sp, #112]",
    "    ldp x12, x13, [sp, #96]",
    "    ldp x10, x11, [sp, #80]",
    "    ldp x8,  x9,  [sp, #64]",
    "    ldp x6,  x7,  [sp, #48]",
    "    ldp x4,  x5,  [sp, #32]",
    "    ldp x2,  x3,  [sp, #16]",
    "    ldp x0,  x1,  [sp, #0]",
    "    add sp, sp, #176",
    "    eret",
    "__el1_exception_trampoline:",
    "    mrs x0, esr_el1",
    "    mrs x1, elr_el1",
    "    mrs x2, far_el1",
    "    bl nitrogen_el1_exception_report",
    "4:",
    "    wfe",
    "    b 4b",
    // Stage-26 Secondary Core Entry Trampoline (invoked by PSCI `CPU_ON_64` with `x0 = core_id 1..3`)!
    // Configures dedicated 16 KiB stack, FP/SIMD, `VBAR_EL1`, and enables the EXACT shared L1->L2 MMU
    // + Inner-Shareable Caches BEFORE touching any Rust atomics so SMP coherency is 100% airtight!
    ".global __secondary_core_entry",
    "__secondary_core_entry:",
    "    msr daifset, #0xf",
    "    mov x19, x0",
    "    movz x1, #0x30, lsl #16",
    "    msr cpacr_el1, x1",
    "    isb",
    "    adrp x1, __el1_vector_table",
    "    add x1, x1, :lo12:__el1_vector_table",
    "    msr vbar_el1, x1",
    "    isb",
    "    adrp x1, __nitrogen_secondary_stacks",
    "    add x1, x1, :lo12:__nitrogen_secondary_stacks",
    "    lsl x2, x19, #14",
    "    add sp, x1, x2",
    "    movz x1, #0xFF00",
    "    msr mair_el1, x1",
    "    movz x1, #0x3519",
    "    movk x1, #0x0080, lsl #16",
    "    movk x1, #0x0002, lsl #32",
    "    msr tcr_el1, x1",
    "    adrp x1, __nitrogen_early_l1_table",
    "    add x1, x1, :lo12:__nitrogen_early_l1_table",
    "    msr ttbr0_el1, x1",
    "    tlbi vmalle1",
    "    dsb nsh",
    "    isb",
    "    mrs x1, sctlr_el1",
    "    orr x1, x1, #(1 << 0)",
    "    orr x1, x1, #(1 << 2)",
    "    orr x1, x1, #(1 << 12)",
    "    msr sctlr_el1, x1",
    "    isb",
    "    mov x0, x19",
    "    bl nitrogen_secondary_core_entry",
    "5:",
    "    wfe",
    "    b 5b",
);

/// Stage-26 Rust entry point for ARM64 secondary cores (Cores 1, 2, 3) after MMU & stack bring-up.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn nitrogen_secondary_core_entry(core_id: usize) -> ! {
    nitrogen_kernel::arch::aarch64::smp::secondary_core_main(core_id)
}

/// Hardware IRQ handler invoked from `__el1_irq_trampoline` on ARM64 (GICv2 PPI #30 & SPI #33).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn nitrogen_el1_irq_handler() {
    let _ = nitrogen_kernel::arch::aarch64::gic::handle_irq();
}

/// Stage-24 Preemptive EL0 Hardware IRQ handler invoked from `__el0_irq_trampoline` (Entry 9 `VBAR_EL1`).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn nitrogen_el0_irq_handler(
    frame: *mut nitrogen_kernel::arch::aarch64::el0::El0TrapFrame,
) {
    let irq_id = nitrogen_kernel::arch::aarch64::gic::handle_irq();
    if irq_id == nitrogen_kernel::arch::aarch64::gic::TIMER_IRQ_ID {
        nitrogen_kernel::arch::aarch64::el0::on_preemptive_timer_irq(frame);
    }
}

/// Diagnostic EL1 trap reporter invoked when an unexpected AArch64 hardware exception fires.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn nitrogen_el1_exception_report(esr: u64, elr: u64, far: u64) -> ! {
    drivers::panic_write_str("\n[EL1 HARDWARE EXCEPTION] NitrogenOS caught an ARM64 CPU trap!\n");
    drivers::panic_print_args(format_args!(
        "  ESR_EL1 = {:#018x}\n  ELR_EL1 = {:#018x}\n  FAR_EL1 = {:#018x}\n",
        esr, elr, far
    ));
    arch::halt_loop()
}

/// Rust entry point jumped to after early bare-metal stack, `VBAR_EL1`, & `.bss` setup on AArch64.
///
/// Receives `dtb_ptr` from the ARM64 smartphone bootloader (`x0`). When booted directly as an ELF
/// under QEMU `virt`, `x0` may be `0`, so we automatically probe [`QEMU_VIRT_DTB_ADDR`] (`0x4000_0000`).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn nitrogen_rust_entry(dtb_ptr: usize) -> ! {
    let resolved_dtb = if dtb_ptr != 0 {
        dtb_ptr
    } else {
        QEMU_VIRT_DTB_ADDR
    };
    /*
     KODE LAMA STAGE-6..31 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
     // let boot_info = BootInfo::mobile_arm64(resolved_dtb, MobileSocProfile::Arm64MobileVirt);
     // KENAPA DIGANTI DI STAGE-32:
     // Target hardware permanen NitrogenOS sekarang adalah **Orange Pi 5 — Rockchip RK3588S**
     // (8GB LPDDR4/4X, 4x Cortex-A76 2.4GHz + 4x Cortex-A55 1.8GHz, Mali-G610 MP4, NPU 6 TOPS)!
     */
    let boot_info = BootInfo::mobile_arm64(resolved_dtb, MobileSocProfile::RockchipRk3588sOrangePi5);
    nitrogen_kernel::nitrogen_kernel_main(&boot_info)
}

/*
 KODE LAMA STAGE-0 UNTUK AARCH64 (DIKOMEN BUAT BELAJAR):
 // #[no_mangle]
 // #[link_section = ".text.boot"]
 // pub extern "C" fn _start() -> ! {
 //     arch::disable_interrupts();
 //     let boot_info = BootInfo::minimal(arch::compile_time_arch());
 //     nitrogen_kernel::nitrogen_kernel_main(&boot_info)
 // }
 //
 // KENAPA INI BISA DIAM SERIBU BAHASA SAAT DI-BOOT DI QEMU AARCH64:
 // Fungsi Rust non-naked langsung memakai stack (`sub sp, sp, #...`) di instruksi pertamanya
 // untuk menyimpan `BootInfo`. Karena QEMU AArch64 `virt` masuk ke ELF dengan `SP = 0`,
 // akses stack pertama langsung memicu synchronous exception sebelum UART sempat inisialisasi!
 */

/// Stage-0 bare-metal entry point for non-AArch64 targets (e.g. `x86_64-unknown-none`).
#[cfg(not(target_arch = "aarch64"))]
#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start() -> ! {
    arch::disable_interrupts();

    let boot_info = BootInfo::minimal(arch::compile_time_arch());
    nitrogen_kernel::nitrogen_kernel_main(&boot_info)
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    nitrogen_kernel::panic_handler_impl(info)
}
