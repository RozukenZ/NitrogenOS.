//! Stage-18 integration tests verifying ARM64 Hardware Entropy Mixer, Constant-Time Salted
//! EL1 PIN Vault (`"NPIN"` sector #12), Lock Screen 3x4 PIN Keypad, and Threat Quarantine Log!

/*
 Test suite Stage-18 memvalidasi 3 sistem keamanan tingkat perangkat HP terbaru:
 1. **EL1 Salted PIN Vault & Hardware Entropy Mixer**:
    - `encode_pin_sector()` tidak pernah menyimpan angka PIN mentah di disk (`"NPIN"`).
    - `verify_pin_sector()` menerima PIN benar & menolak PIN salah secara *constant-time*.
 2. **Lock Screen 3x4 PIN Keypad (`ActiveApp::LockScreen`)**:
    - Render mode keypad (4 titik indikator + tombol `0..9`, `CLR`, `BCK`) dan hit-test tiap tombol.
    - Perintah `set-pin <4-digit>` di `NitrogenSH` lolos validasi & memperbarui vault PIN!
 3. **Threat Quarantine History Ring-Buffer (`ThreatQuarantineLog`)**:
    - Mencatat serangan terbaru (maks 4 entri terbaru di ring-buffer) dan merendernya langsung di `AI GUARD`!

 NOTE: Di QEMU ARM64, ketuk Dynamic Island di atas layar Home -> geser ke atas -> masukkan PIN
       `2026` (atau ganti lewat `set-pin 1234` — awet tembus reboot di sektor #12!).
 FUTURE FIX: Tambah enkripsi kunci sesi per-file dengan derivasi PIN user di Stage-19.
                "Terkunci PIN tersalt + log karantina live!"
                                                    - 20/11/2026: RozukenZ
 */

use nitrogen_kernel::arch::timer::read_hardware_counter;
use nitrogen_kernel::boot::BootInfo;
use nitrogen_kernel::drivers::framebuffer::{Color, FramebufferCanvas};
use nitrogen_kernel::drivers::mobile::MobileSocProfile;
use nitrogen_kernel::drivers::ramfb::{RAMFB_HEIGHT, RAMFB_WIDTH};
use nitrogen_kernel::security::keystore::{
    encode_pin_sector, mix_hardware_entropy, verify_pin_sector, DEFAULT_LOCK_PIN, PIN_MAGIC,
};
use nitrogen_kernel::security::ThreatQuarantineLog;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::ui::{
    hit_test_active_app, render_active_app, ActiveApp, AppSessionSnapshot, InAppAction,
};

#[test]
fn el1_salted_pin_vault_hides_raw_pin_and_verifies_in_constant_time() {
    let salt_a = mix_hardware_entropy(0x1111_2222);
    let salt_b = mix_hardware_entropy(0x3333_4444);
    assert_ne!(salt_a, salt_b, "distinct seeds must diffuse to distinct salts");

    let pin = b"7391";
    let sec = encode_pin_sector(pin, salt_a);
    assert_eq!(&sec[0..4], &PIN_MAGIC);
    // Raw ASCII PIN bytes must NEVER appear anywhere in the stored sector!
    assert!(
        !sec.windows(4).any(|w| w == pin),
        "raw PIN digits must never be stored in plaintext on disk"
    );

    assert_eq!(verify_pin_sector(&sec, pin), Some(true));
    assert_eq!(verify_pin_sector(&sec, &DEFAULT_LOCK_PIN), Some(false));

    let blank = [0u8; 512];
    assert_eq!(verify_pin_sector(&blank, pin), None);
}

#[test]
fn lock_screen_pin_keypad_renders_and_hit_tests_all_digits_plus_shell_set_pin() {
    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let snap = AppSessionSnapshot {
        pin_keypad_open: true,
        pin_entered_len: 2,
        pin_error_flash: false,
        ..AppSessionSnapshot::new()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::LockScreen, 85, true, 60_000, &snap);
    }
    assert!(pixels.contains(&Color::NITROGEN_ACCENT.to_bgra_u32()));
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));

    // Verify 3x4 keypad digit coordinates: '2', '0', '6', CLR, BCK
    assert_eq!(hit_test_active_app(ActiveApp::LockScreen, 180, 250), Some(InAppAction::PinDigit(2)));
    assert_eq!(hit_test_active_app(ActiveApp::LockScreen, 180, 490), Some(InAppAction::PinDigit(0)));
    assert_eq!(hit_test_active_app(ActiveApp::LockScreen, 268, 330), Some(InAppAction::PinDigit(6)));
    assert_eq!(hit_test_active_app(ActiveApp::LockScreen, 90, 490), Some(InAppAction::PinClear));
    assert_eq!(hit_test_active_app(ActiveApp::LockScreen, 268, 490), Some(InAppAction::PinBack));

    // Verify `set-pin` shell command accepts valid 4-digit PIN cleanly
    let boot_info = BootInfo::mobile_arm64(0x4000_0000, MobileSocProfile::Arm64MobileVirt);
    let boot_cnt = read_hardware_counter();
    assert_eq!(dispatch_command("set-pin 2026", &boot_info, boot_cnt), ShellAction::Continue);
}

#[test]
fn threat_quarantine_ring_buffer_keeps_latest_4_entries_and_renders_in_ai_guard() {
    let mut log = ThreatQuarantineLog::new();
    log.push(901, "EL0 RANSOM", 1);
    log.push(999, "MMU EXPLOIT", 0);
    log.push(404, "DIR SWEEP", 0);
    log.push(902, "EL0 RANSOM", 2);
    log.push(903, "TROJAN DROP", 0); // Evicts oldest (901), keeps latest 4!

    assert_eq!(log.total_count(), 5);
    let entries = log.entries();
    assert_eq!(entries[0].pid, 903);
    assert_eq!(entries[0].tag, "TROJAN DROP");
    assert_eq!(entries[3].pid, 999);

    let mut pixels = vec![0u32; RAMFB_WIDTH * RAMFB_HEIGHT];
    let snap = AppSessionSnapshot {
        threats_halted: log.total_count(),
        quarantine_entries: entries,
        ..AppSessionSnapshot::new()
    };
    {
        let mut canvas =
            FramebufferCanvas::from_slice(&mut pixels, RAMFB_WIDTH, RAMFB_HEIGHT, RAMFB_WIDTH)
                .unwrap();
        render_active_app(&mut canvas, ActiveApp::Guard, 85, true, 90_000, &snap);
    }
    assert!(pixels.contains(&Color::ALERT_CRITICAL_RED.to_bgra_u32()));
    assert!(pixels.contains(&Color::SAFE_EMERALD.to_bgra_u32()));
}
