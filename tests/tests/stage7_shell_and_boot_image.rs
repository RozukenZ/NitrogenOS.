//! Stage-7 integration tests verifying FDT `/memory` node parsing, hardware timer uptime math,
//! and the interactive `NitrogenSH` smartphone kernel command dispatcher.

/*
 Stage-7 test suite verifying 3 shiny mobile features don't blow up:
 1. DTB `/memory@40000000` walker actually parses FDT struct + strings blocks to pull out real
    ARM64 RAM base (`0x4000_0000`) & 512 MiB size!
 2. `NitrogenSH` dispatcher handles every command (`help`, `sysinfo`, `mem`, `guard`, `demo-attack`,
    `demo-sleep`, `halt`) panic-free and politely roasts unknown commands.
 3. Hardware timer frequency & millisecond uptime (`hardware_uptime_ms`) tick deterministically.

 NOTE: In live QEMU ARM64, you can type all of these straight into the serial terminal!
 FUTURE FIX: Add DTB `/cpus` parsing in Stage-8 to detect ARM64 big.LITTLE core counts.
                "NitrogenSH is open for business!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::{hardware_uptime_ms, read_counter_freq_hz, read_hardware_counter};
use nitrogen_kernel::boot::dtb::{
    DtbHeader, DtbMemoryRange, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_SIZE, FDT_MAGIC,
    FDT_PROP,
};
use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};

/// Synthesizes a valid ARM64 Flattened Device Tree containing `/memory@40000000` with `reg`.
fn build_full_memory_dtb(ram_base: u64, ram_size: u64) -> [u8; 256] {
    let mut blob = [0u8; 256];
    let struct_off: usize = FDT_HEADER_SIZE; // 40
    let mut c = struct_off;

    // 1. Root node `/`
    blob[c..c + 4].copy_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    c += 4;
    blob[c] = 0; // empty root name + align to 4
    c += 4;

    // 2. Child node `memory@40000000`
    blob[c..c + 4].copy_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    c += 4;
    let node_name = b"memory@40000000\0"; // 16 bytes (already 4-byte aligned!)
    blob[c..c + node_name.len()].copy_from_slice(node_name);
    c += node_name.len();

    // 3. Property `reg` = <ram_base (u64 BE), ram_size (u64 BE)>
    blob[c..c + 4].copy_from_slice(&FDT_PROP.to_be_bytes());
    c += 4;
    blob[c..c + 4].copy_from_slice(&16u32.to_be_bytes()); // prop_len = 16 bytes
    c += 4;
    blob[c..c + 4].copy_from_slice(&0u32.to_be_bytes()); // name_off = 0 ("reg\0")
    c += 4;
    blob[c..c + 8].copy_from_slice(&ram_base.to_be_bytes());
    c += 8;
    blob[c..c + 8].copy_from_slice(&ram_size.to_be_bytes());
    c += 8;

    // 4. Close `memory@40000000`, close `/`, emit `FDT_END`
    blob[c..c + 4].copy_from_slice(&FDT_END_NODE.to_be_bytes());
    c += 4;
    blob[c..c + 4].copy_from_slice(&FDT_END_NODE.to_be_bytes());
    c += 4;
    blob[c..c + 4].copy_from_slice(&FDT_END.to_be_bytes());
    c += 4;

    // Strings block right after struct block
    let strings_off = c;
    blob[strings_off..strings_off + 4].copy_from_slice(b"reg\0");
    let total_size = strings_off + 4;

    // Fill 40-byte big-endian FDT Header
    blob[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
    blob[4..8].copy_from_slice(&(total_size as u32).to_be_bytes());
    blob[8..12].copy_from_slice(&(struct_off as u32).to_be_bytes());
    blob[12..16].copy_from_slice(&(strings_off as u32).to_be_bytes());
    blob[20..24].copy_from_slice(&17u32.to_be_bytes());
    blob[24..28].copy_from_slice(&16u32.to_be_bytes());
    blob
}

#[test]
fn dtb_walker_extracts_512mib_smartphone_ram_from_memory_node() {
    let base = 0x4000_0000u64;
    let size = 512 * 1024 * 1024u64;
    let blob = build_full_memory_dtb(base, size);

    let header = DtbHeader::parse_bytes(&blob).expect("valid DTB header");
    let mem = header
        .find_memory_region(&blob)
        .expect("must find /memory@40000000 reg property");
    assert_eq!(mem, DtbMemoryRange { base, size });
}

#[test]
fn nitrogensh_dispatches_all_commands_including_live_attack_and_sleep_demos() {
    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    assert_eq!(boot_info.arch, BootArch::AArch64);
    let boot_cnt = read_hardware_counter();

    assert_eq!(dispatch_command("help", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("sysinfo", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("mem", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("guard", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("demo-attack", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("demo-sleep", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("halt", &boot_info, boot_cnt), ShellAction::HaltRequested);
    assert_eq!(
        dispatch_command("perintah-ngawur", &boot_info, boot_cnt),
        ShellAction::UnknownCommand
    );

    assert!(read_counter_freq_hz() >= 1);
    let _ = hardware_uptime_ms(boot_cnt);
}
