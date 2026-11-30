//! Stage-10 Real ARM64 Hardware `EL1 -> EL0` Userspace Sandbox + Live AI Security Guard Enforcement!

use core::arch::asm;
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::PreemptDemoReport;
use crate::drivers::ramfb;
use crate::kprintln;
use crate::security;
use crate::security::policy::{
    BehaviorEvent, BinaryOrigin, EnforcementVerdict, ProcessId, ProcessSecurityContext,
};

/*
 Ini dia pembuktian nyata tingkat silikon dari visi NitrogenOS di Stage-10!
 Sekarang kita punya 3 aplikasi mesin ARM64 asli yang benar-benar dijalankan di **Hardware EL0**
 (mode tak berprivilese di L2[2] `0x4040_0000`, PXN=1):
 1. `run_first_el0_userspace_app()`      -> Sideload aman (`svc #0` heartbeat & exit mulus).
 2. `run_el0_ransomware_attack_app()`    -> Aplikasi crack EL0 asli yang menembak syscall
    `SYS_VFS_WRITE_BURST (64)` (75 file, 96% entropy) lewat `svc #0` -> **AI Security Guard**
    langsung menghukum `InstantHaltAndPurge`, **MENGHAPUS NOL kode mesinnya di `0x4040_0000`**,
    dan melukis modal merah darurat di layar HP potret 360x640!
 3. `run_el0_kernel_exploit_app()`       -> Aplikasi jahat EL0 yang nekat membaca memori kernel
    (`ldr x0, [0x4008_0000]`) -> **MMU ARM64 langsung menjegal dengan Data Abort (`EC=0x24`)**,
    menghapus kode jahatnya, dan kembali bersih ke `NitrogenSH` tanpa OS crash!

 NOTE: Memakai PID sementara (`900..902`) di sandbox L2[2] untuk demonstrasi EL0 berulang.
 FUTURE FIX: Muat biner ELF64 sideload nyata dari storage UFS/VirtIO-Blk langsung ke per-PID TTBR0!
                "Anti ransomware & anti exploit sampai ke silikon!"
                                                    - 20/11/2026: RozukenZ
 */

/*
 KODE LAMA STAGE-10..60 (DIKOMEN BUAT BELAJAR — JANGAN DIHAPUS!):
 // pub const EL0_SANDBOX_CODE_ADDR: usize = 0x4040_0000;
 // pub const EL0_SANDBOX_STACK_TOP: u64 = 0x4050_0000;
 // pub const EL0_SLOT_B_CODE_ADDR: usize = 0x4060_0000;
 // pub const EL0_SLOT_B_STACK_TOP: u64 = 0x4070_0000;
 // KENAPA DIRELOKASI DI STAGE-61:
 // Kernel EL1-only diperluas dari 4 MiB -> 8 MiB (`0x4000_0000..0x407F_FFFF`) agar punya +4 MiB
 // ruang tumbuh lega; Dual EL0 Sandbox pindah bersih ke L2[4] (`0x4080_0000`) & L2[5] (`0x40A0_0000`)!
 */
/*
 KODE LAMA STAGE-61..88 (JENDELA KERNEL 8 MiB -> EL0 SLOT A/B DI 0x4080_0000 / 0x40A0_0000):
 // pub const EL0_SANDBOX_CODE_ADDR: usize = 0x4080_0000;
 // pub const EL0_SANDBOX_STACK_TOP: u64 = 0x4090_0000;
 // pub const EL0_SLOT_B_CODE_ADDR: usize = 0x40A0_0000;
 // pub const EL0_SLOT_B_STACK_TOP: u64 = 0x40B0_0000;
 //
 // KENAPA DIRELOKASI DI STAGE-89:
 // Jendela Kernel EL1 diperluas 4x menjadi **32 MiB penuh (`0x4000_0000..0x41FF_FFFF`)**!
 // Dual Hardware EL0 Sandbox pindah bersih ke L2[88] (`0x4B00_0000`) & L2[89] (`0x4B20_0000`)!
 */
/// Hardware-isolated 2 MiB Strict-W^X EL0 userspace sandbox Slot A mapped by L2[88] in `mmu.rs`.
pub const EL0_SANDBOX_CODE_ADDR: usize = 0x4B00_0000;
/// 16-byte aligned user stack top inside L2[88] (`0x4B00_0000..0x4B1F_FFFF`).
pub const EL0_SANDBOX_STACK_TOP: u64 = 0x4B10_0000;

/// Stage-89 second hardware-isolated 2 MiB Strict-W^X EL0 sandbox Slot B mapped by L2[89].
pub const EL0_SLOT_B_CODE_ADDR: usize = 0x4B20_0000;
/// 16-byte aligned user stack top inside L2[89].
pub const EL0_SLOT_B_STACK_TOP: u64 = 0x4B30_0000;

/// Real ARM64 userspace syscall numbers invoked via `svc #0` in register `x8`.
pub const SYS_USER_HEARTBEAT: u64 = 1;
pub const SYS_VFS_WRITE_BURST: u64 = 64;
pub const SYS_USER_EXIT: u64 = 93;

/// ESR_EL1 Exception Class (`bits [31:26]`) for AArch64 `SVC` instruction.
pub const ESR_EC_SVC64: u64 = 0x15;

static EL0_SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_EL0_EXIT_CODE: AtomicU64 = AtomicU64::new(0);
static LAST_EL0_HEARTBEAT_ELR: AtomicU64 = AtomicU64::new(0);
static ACTIVE_EL0_PID: AtomicU64 = AtomicU64::new(900);
static ACTIVE_EL0_CODE_ADDR: AtomicU64 = AtomicU64::new(EL0_SANDBOX_CODE_ADDR as u64);

/*
 CATATAN AUDIT STAGE-85 (GLOBAL SINGLE-CORE EL1_RETURN_SP/LR — JANGAN DIPAKAI UNTUK MULTI-CORE EL0!):
 Variabel global tunggal di bawah ini aman hanya untuk demo single-core Core 0 (`demo-el0`).
 Untuk eksekusi EL0 preemptive lintas 8 core RK3588S, gunakan `crate::sched::eas_smp::PerCpuBlock`
 (berbasis register per-CPU `TPIDR_EL1`)!
 */
#[no_mangle]
pub static mut EL1_RETURN_SP: u64 = 0;
#[no_mangle]
pub static mut EL1_RETURN_LR: u64 = 0;

/// 1) Clean sideloaded EL0 app: `SYS_USER_HEARTBEAT(0x42)` -> `SYS_USER_EXIT(0)`.
const FIRST_EL0_APP_MACHINE_CODE: [u32; 6] = [
    0xD280_0028, // mov x8, #1    (SYS_USER_HEARTBEAT)
    0xD280_0840, // mov x0, #0x42 (arg0 = 66)
    0xD400_0001, // svc #0
    0xD280_0BA8, // mov x8, #93   (SYS_USER_EXIT)
    0xD280_0000, // mov x0, #0
    0xD400_0001, // svc #0
];

/// 2) Cracked EL0 ransomware app: calls `SYS_VFS_WRITE_BURST(75 files, 96% entropy)` via `svc #0`!
const EL0_RANSOMWARE_MACHINE_CODE: [u32; 7] = [
    0xD280_0808, // mov x8, #64   (SYS_VFS_WRITE_BURST)
    0xD280_0960, // mov x0, #75   (files_modified = 75)
    0xD280_0C01, // mov x1, #96   (high_entropy_ratio_pct = 96%)
    0xD400_0001, // svc #0        -> Caught by REAL kernel AI Security Guard -> Instant Halt & Wipe!
    0xD280_0BA8, // mov x8, #93   (unreachable fallback)
    0xD280_0020, // mov x0, #1
    0xD400_0001, // svc #0
];

/// 3) Rogue EL0 kernel-exploit app: attempts `ldr x0, [0x4008_0000]` (EL1-only kernel RAM!).
const EL0_KERNEL_EXPLOIT_MACHINE_CODE: [u32; 5] = [
    0xD2A8_0101, // movz x1, #0x4008, lsl #16  -> x1 = 0x4008_0000 (EL1-ONLY kernel memory!)
    0xF940_0020, // ldr  x0, [x1]              -> ARM64 MMU HARDWARE DATA ABORT (EC=0x24)!
    0xD280_0BA8, // mov  x8, #93 (never reached!)
    0xD280_0020, // mov  x0, #1
    0xD400_0001, // svc  #0
];

/// 4) Stage-16 Dual-Slot App A (L2[2] `0x4040_0000`): `SYS_USER_HEARTBEAT(0xA1)` -> `SYS_USER_EXIT(101)`.
const SLOT_A_APP_MACHINE_CODE: [u32; 6] = [
    0xD280_0028, // mov x8, #1    (SYS_USER_HEARTBEAT)
    0xD280_1420, // mov x0, #0xA1 (Slot A INDIE CAM worker)
    0xD400_0001, // svc #0
    0xD280_0BA8, // mov x8, #93   (SYS_USER_EXIT)
    0xD280_0CA0, // mov x0, #101
    0xD400_0001, // svc #0
];

/// 5) Stage-16 Dual-Slot App B (L2[3] `0x4060_0000`): `SYS_USER_HEARTBEAT(0xB2)` -> `SYS_USER_EXIT(202)`.
const SLOT_B_APP_MACHINE_CODE: [u32; 6] = [
    0xD280_0028, // mov x8, #1    (SYS_USER_HEARTBEAT)
    0xD280_1640, // mov x0, #0xB2 (Slot B NOTES worker)
    0xD400_0001, // svc #0
    0xD280_0BA8, // mov x8, #93   (SYS_USER_EXIT)
    0xD280_1940, // mov x0, #202
    0xD400_0001, // svc #0
];

/// Runs the clean EL0 userspace app (verifies normal `svc #0` execution in L2[2]).
pub fn run_first_el0_userspace_app() -> (u64, u64) {
    run_el0_program_in_slot(
        900,
        EL0_SANDBOX_CODE_ADDR,
        EL0_SANDBOX_STACK_TOP,
        &FIRST_EL0_APP_MACHINE_CODE,
    )
}

/// Stage-16: Runs two real ARM64 EL0 userspace apps across BOTH isolated MMU L2 slots
/// (`L2[2] @ 0x4040_0000` and `L2[3] @ 0x4060_0000`), returning `(slot_a_elr, slot_b_elr)`.
pub fn run_dual_slot_el0_apps() -> (u64, u64) {
    let _ = run_el0_program_in_slot(
        101,
        EL0_SANDBOX_CODE_ADDR,
        EL0_SANDBOX_STACK_TOP,
        &SLOT_A_APP_MACHINE_CODE,
    );
    let elr_a = LAST_EL0_HEARTBEAT_ELR.load(Ordering::Relaxed);

    let _ = run_el0_program_in_slot(
        102,
        EL0_SLOT_B_CODE_ADDR,
        EL0_SLOT_B_STACK_TOP,
        &SLOT_B_APP_MACHINE_CODE,
    );
    let elr_b = LAST_EL0_HEARTBEAT_ELR.load(Ordering::Relaxed);
    (elr_a, elr_b)
}

/// Runs a REAL EL0 userspace app specifically in Slot B (`L2[3] @ 0x4060_0000`, e.g., NOTES worker).
pub fn run_slot_b_el0_app() -> (u64, u64) {
    run_el0_program_in_slot(
        102,
        EL0_SLOT_B_CODE_ADDR,
        EL0_SLOT_B_STACK_TOP,
        &SLOT_B_APP_MACHINE_CODE,
    )
}

/// Runs a REAL EL0 ransomware binary that triggers `AI Security Guard` via hardware `svc #0`!
pub fn run_el0_ransomware_attack_app() -> (u64, u64) {
    let pid = ACTIVE_EL0_PID.fetch_add(1, Ordering::Relaxed) + 1;
    run_el0_program_in_slot(
        pid,
        EL0_SANDBOX_CODE_ADDR,
        EL0_SANDBOX_STACK_TOP,
        &EL0_RANSOMWARE_MACHINE_CODE,
    )
}

/// Runs a REAL EL0 exploit binary trying to read EL1-only kernel memory (`0x4008_0000`)!
pub fn run_el0_kernel_exploit_app() -> (u64, u64) {
    run_el0_program_in_slot(
        999,
        EL0_SANDBOX_CODE_ADDR,
        EL0_SANDBOX_STACK_TOP,
        &EL0_KERNEL_EXPLOIT_MACHINE_CODE,
    )
}

fn run_el0_program_in_slot(
    pid: u64,
    code_addr: usize,
    stack_top: u64,
    opcodes: &[u32],
) -> (u64, u64) {
    let before_count = EL0_SYSCALL_COUNT.load(Ordering::Relaxed);
    ACTIVE_EL0_PID.store(pid, Ordering::Relaxed);
    ACTIVE_EL0_CODE_ADDR.store(code_addr as u64, Ordering::Relaxed);

    // SAFETY: Stage-82 Strict Hardware W^X transition:
    // 1. Flip code page to `RW + UXN=1 + PXN=1` while writing opcodes (NOT executable!)
    // 2. Clean/invalidate I-cache & flip strictly to `RO + UXN=0 + PXN=1` BEFORE `eret` (NOT writable!)
    unsafe {
        crate::arch::aarch64::mmu::set_el0_code_page_rw_noexec(code_addr);
        let code_ptr = code_addr as *mut u32;
        for (i, &insn) in opcodes.iter().enumerate() {
            write_volatile(code_ptr.add(i), insn);
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));
        crate::arch::aarch64::mmu::set_el0_code_page_ro_exec(code_addr);
        enter_el0_and_wait_exit(code_addr as u64, stack_top);
    }

    let syscalls_handled = EL0_SYSCALL_COUNT
        .load(Ordering::Relaxed)
        .saturating_sub(before_count);
    let exit_code = LAST_EL0_EXIT_CODE.load(Ordering::Relaxed);
    (syscalls_handled, exit_code)
}

/// Zero-wipes the active EL0 sandbox code buffer and invalidates I-cache after a purge!
fn wipe_el0_sandbox_code() {
    let base = ACTIVE_EL0_CODE_ADDR.load(Ordering::Relaxed) as usize;
    // SAFETY: Flip back to `RW + UXN=1 + PXN=1` before zero-wiping so Strict W^X holds at every cycle!
    unsafe {
        crate::arch::aarch64::mmu::set_el0_code_page_rw_noexec(base);
        let code_ptr = base as *mut u32;
        for i in 0..16 {
            write_volatile(code_ptr.add(i), 0);
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));
    }
}

extern "C" {
    fn enter_el0_and_wait_exit(entry_va: u64, user_sp: u64);
    fn resume_el1_from_el0_exit() -> !;
}

core::arch::global_asm!(
    ".section .text",
    ".global enter_el0_and_wait_exit",
    "enter_el0_and_wait_exit:",
    "    sub sp, sp, #96",
    "    stp x19, x20, [sp, #0]",
    "    stp x21, x22, [sp, #16]",
    "    stp x23, x24, [sp, #32]",
    "    stp x25, x26, [sp, #48]",
    "    stp x27, x28, [sp, #64]",
    "    stp x29, x30, [sp, #80]",
    "    adrp x9, EL1_RETURN_SP",
    "    add  x9, x9, :lo12:EL1_RETURN_SP",
    "    mov  x10, sp",
    "    str  x10, [x9]",
    "    adrp x9, EL1_RETURN_LR",
    "    add  x9, x9, :lo12:EL1_RETURN_LR",
    "    adr  x10, 1f",
    "    str  x10, [x9]",
    "    msr sp_el0, x1",
    "    msr elr_el1, x0",
    "    msr spsr_el1, xzr",
    // Stage-24 Security & Clean Entry: scrub EL1 callee-saved GPRs before dropping to EL0!
    "    mov x19, xzr",
    "    mov x20, xzr",
    "    mov x21, xzr",
    "    mov x22, xzr",
    "    mov x23, xzr",
    "    mov x24, xzr",
    "    mov x25, xzr",
    "    mov x26, xzr",
    "    mov x27, xzr",
    "    mov x28, xzr",
    "    isb",
    "    eret",
    "1:",
    // Re-enable EL1 IRQs (entering `svc #0` sync trap automatically masked DAIF.I!)
    "    msr daifclr, #2",
    "    ldp x29, x30, [sp, #80]",
    "    ldp x27, x28, [sp, #64]",
    "    ldp x25, x26, [sp, #48]",
    "    ldp x23, x24, [sp, #32]",
    "    ldp x21, x22, [sp, #16]",
    "    ldp x19, x20, [sp, #0]",
    "    add sp, sp, #96",
    "    ret",
    ".global resume_el1_from_el0_exit",
    "resume_el1_from_el0_exit:",
    "    adrp x9, EL1_RETURN_SP",
    "    add  x9, x9, :lo12:EL1_RETURN_SP",
    "    ldr  x10, [x9]",
    "    mov  sp, x10",
    "    adrp x9, EL1_RETURN_LR",
    "    add  x9, x9, :lo12:EL1_RETURN_LR",
    "    ldr  x10, [x9]",
    "    br   x10",
);

/// Handles real hardware `EL0 -> EL1` synchronous exceptions (`svc #0` syscalls or MMU sandbox faults).
#[no_mangle]
pub extern "C" fn nitrogen_el0_sync_handler(
    esr: u64,
    elr: u64,
    far: u64,
    syscall_nr: u64,
    arg0: u64,
    arg1: u64,
) -> u64 {
    // Stage-82: Clear ARM64 Branch History Buffer (Spectre-BHB mitigation) on every EL0 -> EL1 trap!
    crate::security::hw_mitigations::HwMitigationStatus::spectre_bhb_clear_barrier();
    let ec = (esr >> 26) & 0x3F;
    if ec != ESR_EC_SVC64 {
        let pid = ProcessId(ACTIVE_EL0_PID.load(Ordering::Relaxed) as u32);
        let _ = crate::debug::timetravel::TIMETRAVEL_DEBUG.lock().record_checkpoint(
            pid,
            elr,
            0,
            far,
            arg0,
            0,
            esr as u32,
            0xDEAD_FA01,
            "EL0_MMU_ABORT",
        );
        kprintln!(
            "[EL0 HARDWARE FAULT] ARM64 MMU BLOCKED ROGUE APP! EC={:#x} (Data Abort) ELR={:#x} FAR={:#x}",
            ec,
            elr,
            far
        );
        wipe_el0_sandbox_code();
        kprintln!("[EL0 PURGE] Rogue machine code @ 0x40400000 ZERO-WIPED & I-Cache flushed!");
        ramfb::render_threat_alert_modal("MMU EXPLOIT BLOCKED!", "FAR: 0X40080000 KERNEL", 0);
        LAST_EL0_EXIT_CODE.store(ec, Ordering::Relaxed);
        unsafe { resume_el1_from_el0_exit() }
    }

    EL0_SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
    match syscall_nr {
        SYS_USER_HEARTBEAT => {
            LAST_EL0_HEARTBEAT_ELR.store(elr, Ordering::Relaxed);
            kprintln!(
                "[EL0->EL1 SVC] Real ARM64 Userspace app executed `svc #0`! (x8={}, arg0={:#x}, elr={:#x})",
                syscall_nr,
                arg0,
                elr
            );
            0
        }
        SYS_VFS_WRITE_BURST => {
            let pid = ProcessId(ACTIVE_EL0_PID.load(Ordering::Relaxed) as u32);
            let ctx = ProcessSecurityContext {
                pid,
                origin: BinaryOrigin::UnknownUnsigned,
                background_mode: false,
                prior_strikes: 0,
            };
            let event = BehaviorEvent::MassFileOverwrite {
                files_modified: arg0 as u32,
                window_ms: 500,
                high_entropy_ratio_pct: arg1.min(100) as u8,
            };
            let resp = security::on_behavior_event(&ctx, &event);
            kprintln!(
                "[EL0->AI-GUARD] Live `svc #0` (files={}, entropy={}%) -> score={} class={:?} verdict={:?}",
                arg0,
                arg1,
                resp.assessment.risk_score,
                resp.assessment.classification,
                resp.assessment.verdict
            );

            if matches!(
                resp.assessment.verdict,
                EnforcementVerdict::InstantHaltAndPurge
            ) {
                wipe_el0_sandbox_code();
                kprintln!(
                    "[EL0 INSTANT HALT] PID={} KILLED IN HARDWARE! Code @ 0x40400000 ZERO-WIPED!",
                    pid.0
                );
                ramfb::render_threat_alert_modal("EL0 RANSOMWARE HALTED", "REAL SVC #0 BLOCKED!", 1);
                LAST_EL0_EXIT_CODE.store(0xDEAD, Ordering::Relaxed);
                unsafe { resume_el1_from_el0_exit() }
            }
            0
        }
        SYS_USER_EXIT => {
            kprintln!(
                "[EL0->EL1 SVC] Userspace app exited cleanly via `svc #0` (exit_code={})",
                arg0
            );
            LAST_EL0_EXIT_CODE.store(arg0, Ordering::Relaxed);
            unsafe { resume_el1_from_el0_exit() }
        }
        0x0101 => {
            // Stage-56: Official N7 Kit `N7Syscall::AppExit (0x0101)` cleanly exits EL0 & purges resources!
            let pid = ProcessId(ACTIVE_EL0_PID.load(Ordering::Relaxed) as u32);
            let _ = crate::syscall::n7_dispatch::N7_RUNTIME.lock().purge_pid(pid);
            kprintln!(
                "[EL0->N7-KIT] Native .app exited cleanly via N7Syscall::AppExit (pid={}, code={})",
                pid.0,
                arg0
            );
            LAST_EL0_EXIT_CODE.store(arg0, Ordering::Relaxed);
            unsafe { resume_el1_from_el0_exit() }
        }
        nr if nr >= 0x0100 && nr <= 0x01FF => {
            // Stage-56: Route all real N7 Kit (`N-Core` + `Aura UI`) EL0 `svc #0` calls to `N7KernelRuntime`!
            let pid = ProcessId(ACTIVE_EL0_PID.load(Ordering::Relaxed) as u32);
            crate::syscall::n7_dispatch::dispatch_el0_n7_syscall(
                pid,
                nr as u32,
                arg0,
                arg1,
                0,
                0,
            ) as u64
        }
        unknown => {
            kprintln!("[EL0->EL1 SVC] Unknown syscall nr={} from EL0 -> EPERM", unknown);
            u64::MAX
        }
    }
}

pub fn total_el0_syscalls() -> u64 {
    EL0_SYSCALL_COUNT.load(Ordering::Relaxed)
}

/*
 Stage-24: REAL Hardware Preemptive EL0 Multitasking driven by GICv2 100Hz Timer IRQ!
 Dua aplikasi EL0 dengan **infinite loop** (TANPA `svc #0`, TANPA yield kooperatif!):
 - App A (`L2[2] @ 0x4040_0000`): `add x19, x19, #1; b -4`
 - App B (`L2[3] @ 0x4060_0000`): `add x19, x19, #2; b -4`
 Setiap 10 ms saat GICv2 PPI #30 menembak interupsi ke `__el0_irq_trampoline` (Entry 9 `VBAR_EL1`),
 seluruh 272-byte `El0TrapFrame` (`x0..x30`, `sp_el0`, `elr_el1`, `spsr_el1`) disimpan otomatis
 dan diganti dengan frame aplikasi lawannya sebelum `eret`! Setelah 4 kali preemption nyata (~40 ms),
 keduanya kembali bersih ke `NitrogenSH` dengan bukti nilai `x19` & `elr_el1` yang terjaga utuh!

 NOTE: Membuktikan CPU ARM64 benar-benar memotong paksa proses EL0 tak berujung lewat hardware IRQ!
 FUTURE FIX: Ganti `TTBR0_EL1` (ASID per-PID) tepat di dalam `on_preemptive_timer_irq` saat
             tabel halaman 4 KiB dinamis per-PID aktif penuh di Stage-25+.
                "Preemptive multitasking nyata di silikon ARM64!"
                                                    - 21/11/2026: RozukenZ
 */

/// Exact 272-byte (16-byte aligned) EL0 hardware exception trap frame saved by `__el0_irq_trampoline`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct El0TrapFrame {
    pub regs: [u64; 31], // x0..x30 (offsets 0..248)
    pub sp_el0: u64,     // offset 248
    pub elr_el1: u64,    // offset 256
    pub spsr_el1: u64,   // offset 264
}

impl El0TrapFrame {
    pub const fn new_el0(entry_va: u64, user_sp: u64) -> Self {
        Self {
            regs: [0u64; 31],
            sp_el0: user_sp,
            elr_el1: entry_va,
            spsr_el1: 0, // EL0t with IRQ/FIQ unmasked (`DAIF = 0`)!
        }
    }
}

/// Preemptive App A (`L2[2] @ 0x4040_0000`): infinite loop incrementing `x19` by 1!
const PREEMPT_APP_A_CODE: [u32; 2] = [
    0x9100_0673, // add x19, x19, #1
    0x17FF_FFFF, // b   -4 (infinite loop — ONLY hardware timer IRQ can preempt it!)
];

/// Preemptive App B (`L2[3] @ 0x4060_0000`): infinite loop incrementing `x19` by 2!
const PREEMPT_APP_B_CODE: [u32; 2] = [
    0x9100_0A73, // add x19, x19, #2
    0x17FF_FFFF, // b   -4
];

static PREEMPT_ACTIVE: AtomicBool = AtomicBool::new(false);
static PREEMPT_CURRENT_SLOT: AtomicU64 = AtomicU64::new(0);
static PREEMPT_SWITCH_COUNT: AtomicU64 = AtomicU64::new(0);
static mut PREEMPT_SLOTS: [El0TrapFrame; 2] = [
    El0TrapFrame::new_el0(EL0_SANDBOX_CODE_ADDR as u64, EL0_SANDBOX_STACK_TOP),
    El0TrapFrame::new_el0(EL0_SLOT_B_CODE_ADDR as u64, EL0_SLOT_B_STACK_TOP),
];

/// Executes verified ARM64 ELF64 machine code materialized from `NitrogenFS` v2 disk directly in EL0!
pub fn exec_el0_elf_words(pid: u64, entry_va: u64, words: &[u32]) -> (u64, u64) {
    let (code_addr, stack_top) = if entry_va == EL0_SLOT_B_CODE_ADDR as u64 {
        (EL0_SLOT_B_CODE_ADDR, EL0_SLOT_B_STACK_TOP)
    } else {
        (EL0_SANDBOX_CODE_ADDR, EL0_SANDBOX_STACK_TOP)
    };
    run_el0_program_in_slot(pid, code_addr, stack_top, words)
}

/// Runs TWO infinite-loop ARM64 EL0 userspace apps (`0x4040_0000` & `0x4060_0000`) and preemptively
/// context-switches between them 4 times driven purely by GICv2 100Hz hardware timer IRQs!
pub fn run_preemptive_dual_el0_demo() -> PreemptDemoReport {
    // SAFETY: Writes valid EL0 machine code to L2[2] & L2[3], initializes both trap frames, and enters EL0.
    unsafe {
        let a_ptr = EL0_SANDBOX_CODE_ADDR as *mut u32;
        for (i, &insn) in PREEMPT_APP_A_CODE.iter().enumerate() {
            write_volatile(a_ptr.add(i), insn);
        }
        let b_ptr = EL0_SLOT_B_CODE_ADDR as *mut u32;
        for (i, &insn) in PREEMPT_APP_B_CODE.iter().enumerate() {
            write_volatile(b_ptr.add(i), insn);
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));

        (*core::ptr::addr_of_mut!(PREEMPT_SLOTS))[0] =
            El0TrapFrame::new_el0(EL0_SANDBOX_CODE_ADDR as u64, EL0_SANDBOX_STACK_TOP);
        (*core::ptr::addr_of_mut!(PREEMPT_SLOTS))[1] =
            El0TrapFrame::new_el0(EL0_SLOT_B_CODE_ADDR as u64, EL0_SLOT_B_STACK_TOP);

        PREEMPT_CURRENT_SLOT.store(0, Ordering::Release);
        PREEMPT_SWITCH_COUNT.store(0, Ordering::Release);
        PREEMPT_ACTIVE.store(true, Ordering::Release);

        enter_el0_and_wait_exit(EL0_SANDBOX_CODE_ADDR as u64, EL0_SANDBOX_STACK_TOP);

        let slot_a = (*core::ptr::addr_of!(PREEMPT_SLOTS))[0];
        let slot_b = (*core::ptr::addr_of!(PREEMPT_SLOTS))[1];
        PreemptDemoReport {
            switches: PREEMPT_SWITCH_COUNT.load(Ordering::Acquire),
            app_a_count: slot_a.regs[19],
            app_b_count: slot_b.regs[19],
            app_a_elr: slot_a.elr_el1,
            app_b_elr: slot_b.elr_el1,
        }
    }
}

/// Called from `nitrogen_el0_irq_handler` on every GICv2 PPI #30 hardware timer tick while in EL0!
pub fn on_preemptive_timer_irq(frame: *mut El0TrapFrame) {
    if !PREEMPT_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: Runs inside single-core EL1 IRQ context with `frame` pointing to valid 272B stack frame.
    unsafe {
        let cur = (PREEMPT_CURRENT_SLOT.load(Ordering::Acquire) as usize) & 1;
        (*core::ptr::addr_of_mut!(PREEMPT_SLOTS))[cur] = *frame;

        let switches = PREEMPT_SWITCH_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
        if switches >= 4 {
            PREEMPT_ACTIVE.store(false, Ordering::Release);
            resume_el1_from_el0_exit();
        }

        let next = 1 - cur;
        PREEMPT_CURRENT_SLOT.store(next as u64, Ordering::Release);
        *frame = (*core::ptr::addr_of!(PREEMPT_SLOTS))[next];
    }
}
