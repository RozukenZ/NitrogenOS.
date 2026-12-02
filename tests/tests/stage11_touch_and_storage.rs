//! Stage-11 integration tests verifying VirtIO-Input Touchscreen decoding, Portrait Launcher
//! hit-testing, and VirtIO-Blk persistent 512-byte sector encoding/decoding.

/*
 Stage-11 test suite stress-testing 3 backbones of NitrogenOS touch & storage:
 1. `TouchDecoder`: turns raw VirtIO `0..=32767` coords + `BTN_LEFT` + `EV_SYN` into crisp
    `TouchInputEvent::TouchDown` hits on our `360x640` portrait canvas.
 2. `hit_test_launcher()`: guarantees taps on all 4 icons (`CAM`, `NTS`, `GRD`, `SHL`) and the
    panic-red modal dismiss hit bullseye 100% of the time.
 3. `virtio_blk` persistent sector codec (`"NBLK"`): proves user notes survive the round-trip to
    a 512-byte disk sector without losing a single byte.

 NOTE: In live QEMU ARM64, just CLICK the icons directly in the 360x640 phone window!
 FUTURE FIX: Layer a real multi-block filesystem (NitrogenFS) over VirtIO-Blk in Stage-12.
                "Tap it, save it, never lose it!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::mobile::{MobileSocProfile, TouchInputEvent};
use nitrogen_kernel::drivers::virtio_blk::{
    decode_persistent_note_sector, encode_persistent_note_sector, SECTOR_SIZE,
};
use nitrogen_kernel::drivers::virtio_touch::{
    TouchDecoder, VirtioInputEvent, ABS_X, ABS_Y, BTN_LEFT, EV_ABS, EV_KEY, EV_SYN,
};
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{hit_test_launcher, LauncherHitAction};

#[test]
fn virtio_touch_decoder_scales_abs_coords_and_hits_all_four_launcher_icons() {
    let mut dec = TouchDecoder::new();

    // Tap center of Col-0 Row-1 icon `[CAMERA]` (~x=53/360 = 4824, ~y=220/640 = 11264)
    assert_eq!(dec.feed(VirtioInputEvent { ev_type: EV_ABS, code: ABS_X, value: 4824 }), None);
    assert_eq!(dec.feed(VirtioInputEvent { ev_type: EV_ABS, code: ABS_Y, value: 11264 }), None);
    assert_eq!(dec.feed(VirtioInputEvent { ev_type: EV_KEY, code: BTN_LEFT, value: 1 }), None);
    let ev = dec.feed(VirtioInputEvent { ev_type: EV_SYN, code: 0, value: 0 });
    assert_eq!(ev, Some(TouchInputEvent::TouchDown { pointer_id: 0, x: 52, y: 220 }));

    // Verify hit-testing across Stage-29 Liquid Glass `ALL APPs here` 4x2 grid + gesture pill + modal dismiss
    // (LEGACY STAGE-14 coords `y=220/320` evicted to `y=330/430` inside the `ALL APPs here` Mockup 1 card!)
    assert_eq!(hit_test_launcher(52, 330, false), Some(LauncherHitAction::LaunchIndieCamEl0));
    assert_eq!(hit_test_launcher(137, 330, false), Some(LauncherHitAction::SaveAndReadPersistentNote));
    assert_eq!(hit_test_launcher(52, 430, false), Some(LauncherHitAction::RunEl0RansomwareDefense));
    assert_eq!(hit_test_launcher(137, 430, false), Some(LauncherHitAction::RunEl0ExploitDefense));
    assert_eq!(hit_test_launcher(180, 624, false), Some(LauncherHitAction::ReturnHome));
    assert_eq!(hit_test_launcher(10, 10, true), Some(LauncherHitAction::ReturnHome));
}

#[test]
fn virtio_blk_persistent_note_codec_round_trips_and_rejects_blank_sectors() {
    let msg = "NITROGENOS STAGE-11 PERSISTENT DISK OK";
    let sector = encode_persistent_note_sector(msg);
    assert_eq!(decode_persistent_note_sector(&sector), Some(msg));

    let empty = [0u8; SECTOR_SIZE];
    assert_eq!(decode_persistent_note_sector(&empty), None);

    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("disk-save", &boot_info, boot_cnt), ShellAction::Continue);
    assert_eq!(dispatch_command("disk-load", &boot_info, boot_cnt), ShellAction::Continue);
}
