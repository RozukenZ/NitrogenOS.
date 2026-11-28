//! Stage-76: **Per-Process Address Space Layout Randomization (`ASLR`) & Stack Canaries (`security::aslr`)**!
//!
//! Solves Audit Gap #3 (part B):
//! - Previously, every EL0 app loaded at the exact same deterministic virtual base (`0x0040_0000`),
//!   mmap base (`0x0080_0000`), and stack top — making ROP/buffer-overflow addresses 100% predictable!
//! - `AslrEngine` mixes hardware timer jitter (`mix_hardware_entropy`) + SplitMix64 diffusion to
//!   assign **unique, page-aligned (`4 KiB`) / stack-aligned (`16 B`) randomized regions** plus a
//!   **64-bit null-terminated Stack Canary** to every launched process!

use crate::security::keystore::mix_hardware_entropy;
use crate::security::policy::ProcessId;
use crate::sync::SpinLock;

/// Randomized EL0 virtual address layout assigned to ONE process instance!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessAslrLayout {
    pub pid: ProcessId,
    /// `4 KiB`-aligned PIE/ELF load base (`0x0040_0000 .. 0x0078_0000`, 896 possible slots!).
    pub elf_load_base: u64,
    /// `4 KiB`-aligned anonymous mmap region base (`0x0100_0000 .. 0x0800_0000`, 28,672 slots!).
    pub mmap_base: u64,
    /// `16 B`-aligned user stack top (`0x0F00_0000 .. 0x0FFE_0000`, 1,040,384 slots!).
    pub stack_top: u64,
    /// Unpredictable 64-bit Stack Canary with forced `0x00` lowest byte (blocks C-string leaks!).
    pub stack_canary: u64,
}

pub struct AslrEngine {
    state: u64,
    layouts_generated: u64,
}

impl AslrEngine {
    pub const fn new(initial_seed: u64) -> Self {
        Self {
            state: initial_seed ^ 0x4E37_4153_4C52_7601,
            layouts_generated: 0,
        }
    }

    fn next_u64(&mut self, pid: ProcessId, salt: u64) -> u64 {
        let hw = u64::from(mix_hardware_entropy(pid.0 ^ (self.layouts_generated as u32)));
        self.state = self
            .state
            .wrapping_add(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(hw)
            ^ salt.rotate_left(17);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generates a hardened, non-overlapping randomized EL0 memory layout + stack canary for `pid`!
    pub fn generate_layout(&mut self, pid: ProcessId, extra_entropy: u64) -> ProcessAslrLayout {
        let r_elf = self.next_u64(pid, extra_entropy ^ 0x1111);
        let r_mmap = self.next_u64(pid, extra_entropy ^ 0x2222);
        let r_stack = self.next_u64(pid, extra_entropy ^ 0x3333);
        let r_canary = self.next_u64(pid, extra_entropy ^ 0x4444);

        let elf_load_base = 0x0040_0000 + ((r_elf % 896) << 12);
        let mmap_base = 0x0100_0000 + ((r_mmap % 28_672) << 12);
        let stack_top = 0x0F00_0000 + ((r_stack % 1_040_384) << 4);
        // Force lowest byte = 0x00 (terminator canary stops strcpy/memcpy string overflows!)
        // and guarantee non-zero upper bytes.
        let stack_canary = (r_canary & !0xFFu64) | 0x0100;

        self.layouts_generated = self.layouts_generated.saturating_add(1);
        ProcessAslrLayout {
            pid,
            elf_load_base,
            mmap_base,
            stack_top,
            stack_canary,
        }
    }

    /// Constant-time Stack Canary verification (returns `false` on stack smashing!).
    pub fn verify_canary(expected: u64, observed: u64) -> bool {
        (expected ^ observed) == 0
    }

    pub const fn layouts_generated(&self) -> u64 {
        self.layouts_generated
    }
}

pub static ASLR_ENGINE: SpinLock<AslrEngine> = SpinLock::new(AslrEngine::new(0x51A0_7600_2026_9911));
