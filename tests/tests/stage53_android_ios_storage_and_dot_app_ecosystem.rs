//! Stage-53 Integration Tests: NitrogenOS Own Ecosystem!
//! 1. Hybrid Android-Layout User Storage (`/storage/emulated/0/{DCIM,Download,Documents,Music,Movies,Pictures,Android/data}`)
//!    with Kernel-Enforced Hidden Sealed System Vault (`/system`, `/keystore`, `/ai_guard`, `/vendor`)
//!    that is 100% INVISIBLE & INACCESSIBLE from userspace (including `..` path-traversal attacks!).
//! 2. Official iOS-style `.app` Bundle Format (`NAPP v1` + strict-W^X ARM64 ELF64 binary) &
//!    `AppEcosystemRegistry` + `NitrogenSDK` (`libnitrogen` Syscall ABI v1).
//! 3. Modern Light & Dark Mode Full-HD iOS Files UI + CLI (`fs-android`, `app-list`, `app-install`).

use nitrogen_kernel::boot::{BootArch, BootInfo};
use nitrogen_kernel::drivers::framebuffer::FramebufferCanvas;
use nitrogen_kernel::pkg::app_bundle::{
    build_demo_app_bundle, AppBundleError, AppBundleManifest, AppEcosystemRegistry,
    NITROGEN_SDK_ABI_V1,
};
use nitrogen_kernel::pkg::CAP_DEFAULT_APP;
use nitrogen_kernel::security::policy::BinaryOrigin;
use nitrogen_kernel::shell::{dispatch_command, ShellAction};
use nitrogen_kernel::syscall::sdk_v1::{
    sdk_abi_version, sdk_fs_read, sdk_fs_readdir, sdk_fs_write, NitrogenSdkCall,
};
use nitrogen_kernel::ui::{render_active_app, ActiveApp, AppSessionSnapshot, IosFolder};
use nitrogen_kernel::vfs::android_ios_storage::{
    normalize_path, AndroidUserDir, HybridStorageVfs, StorageAccessError, StorageCaller,
    StorageNamespace,
};

#[test]
fn hidden_sealed_system_vault_is_completely_invisible_and_blocks_traversal_and_cross_app() {
    let mut vfs = HybridStorageVfs::with_default_layout();
    assert!(vfs.sealed_system_entry_count_el1() >= 5);
    assert!(vfs.user_visible_entry_count() >= 8);
    assert_eq!(AndroidUserDir::ALL.len(), 7);

    // 1. Canonical path normalizer resolves `..` traversal attempts accurately
    let mut nb = [0u8; 96];
    assert_eq!(
        normalize_path("/storage/emulated/0/Download/../../../../system/nitrogen-kernel.bin", &mut nb),
        Some("/system/nitrogen-kernel.bin")
    );

    // 2. Listing `"/"` as User or as an `.app` MUST NEVER leak ANY `KernelSealedHidden` system entry!
    let mut idx = [0usize; 32];
    let user_cnt = vfs
        .list_visible_entries(StorageCaller::UserFilesUi, "/", &mut idx)
        .expect("User root listing");
    assert_eq!(user_cnt, vfs.user_visible_entry_count());
    for &i in &idx[..user_cnt] {
        let e = vfs.entry_by_index(i).unwrap();
        assert_ne!(
            e.namespace,
            StorageNamespace::KernelSealedHidden,
            "Sealed system file '{}' MUST NEVER be visible to users!",
            e.path_str()
        );
    }

    // 3. Direct & traversal probes into `/system`, `/keystore`, `/ai_guard`, `/vendor` -> SealedSystemHidden!
    assert_eq!(
        vfs.read_file(StorageCaller::UserFilesUi, "/system/nitrogen-kernel.bin"),
        Err(StorageAccessError::SealedSystemHidden)
    );
    assert_eq!(
        vfs.read_file(
            StorageCaller::UserFilesUi,
            "/storage/emulated/0/Download/../../../../keystore/el1_master_vault.aead"
        ),
        Err(StorageAccessError::SealedSystemHidden)
    );
    assert_eq!(
        vfs.list_visible_entries(StorageCaller::UserFilesUi, "/system", &mut idx),
        Err(StorageAccessError::SealedSystemHidden)
    );
    assert_eq!(
        vfs.write_user_file(StorageCaller::UserFilesUi, "/ai_guard/threat_weights.int8", b"HACK"),
        Err(StorageAccessError::SealedSystemHidden)
    );
    assert_eq!(vfs.blocked_system_probes(), 4);

    // 4. Kernel EL1 CAN still read its own sealed system vault internally!
    assert_eq!(
        vfs.read_file(StorageCaller::KernelEl1, "/keystore/el1_master_vault.aead")
            .unwrap(),
        b"AEAD128_HARDWARE_ROOT_KEY"
    );

    // 5. Scoped `/storage/emulated/0/Android/data/<bundle_id>` per-app isolation via NitrogenSDK v1!
    assert_eq!(
        sdk_fs_read(
            &mut vfs,
            "com.nitrogen.notes",
            "/storage/emulated/0/Android/data/com.nitrogen.notes/notes_v2.dat"
        )
        .unwrap(),
        b"SCOPED_NOTES_APP_DATA"
    );
    assert_eq!(
        sdk_fs_read(
            &mut vfs,
            "com.nitrogen.camera",
            "/storage/emulated/0/Android/data/com.nitrogen.notes/notes_v2.dat"
        ),
        Err(StorageAccessError::CrossAppDataDenied)
    );
    assert!(sdk_fs_write(
        &mut vfs,
        "com.nitrogen.calculator",
        "/storage/emulated/0/Android/data/com.nitrogen.calculator/history.txt",
        b"2+2=4"
    )
    .is_ok());
    assert_eq!(
        sdk_fs_read(
            &mut vfs,
            "com.nitrogen.calculator",
            "/storage/emulated/0/Android/data/com.nitrogen.calculator/history.txt"
        )
        .unwrap(),
        b"2+2=4"
    );
    // App listing `/storage/emulated/0/Android/data` sees ONLY its own folder!
    let app_cnt = sdk_fs_readdir(
        &mut vfs,
        "com.nitrogen.calculator",
        "/storage/emulated/0/Android/data",
        &mut idx,
    )
    .unwrap();
    assert_eq!(app_cnt, 1);
    assert!(vfs
        .entry_by_index(idx[0])
        .unwrap()
        .path_str()
        .contains("com.nitrogen.calculator"));
}

#[test]
fn dot_app_bundle_format_installer_and_nitrogen_sdk_v1_work_cleanly() {
    assert_eq!(sdk_abi_version(), NITROGEN_SDK_ABI_V1);
    assert_eq!(NitrogenSdkCall::from_raw(0x0100), Some(NitrogenSdkCall::AbiVersion));
    assert_eq!(NitrogenSdkCall::from_raw(0x0120), Some(NitrogenSdkCall::FsUserRead));

    let mut reg = AppEcosystemRegistry::with_builtin_apps();
    assert_eq!(reg.installed_count(), 6);
    assert!(reg.find_by_bundle_id("com.nitrogen.camera").is_some());
    assert_eq!(
        reg.find_by_bundle_id("com.nitrogen.music")
            .unwrap()
            .manifest
            .app_name(),
        "Music.app"
    );

    // Build & install a real `.app` bundle (`Calculator.app` with valid strict-W^X ARM64 ELF64!)
    let mut raw = [0u8; 512];
    let len = build_demo_app_bundle(
        "Calculator.app",
        "com.nitrogen.calculator",
        CAP_DEFAULT_APP,
        &mut raw,
    );
    let installed = reg
        .install_app_bundle(&raw[..len], BinaryOrigin::Sideloaded)
        .expect("Valid .app bundle must install cleanly");
    assert_eq!(installed.manifest.app_name(), "Calculator.app");
    assert_eq!(installed.manifest.bundle_id(), "com.nitrogen.calculator");
    assert_eq!(installed.manifest.entry_point, 0x0040_0000);
    assert_eq!(reg.installed_count(), 7);

    // Tampered checksum MUST be rejected!
    let mut tampered = raw;
    tampered[len - 1] ^= 0xFF;
    assert_eq!(
        AppBundleManifest::parse_and_verify(&tampered[..len]),
        Err(AppBundleError::ChecksumMismatch)
    );

    // Non-`.app` filename MUST be rejected!
    let mut bad_name = [0u8; 512];
    let bad_len = build_demo_app_bundle("BadPkg.napk", "com.bad.pkg", CAP_DEFAULT_APP, &mut bad_name);
    assert_eq!(
        AppBundleManifest::parse_and_verify(&bad_name[..bad_len]),
        Err(AppBundleError::MissingDotAppSuffix)
    );
}

#[test]
fn modern_ios_files_ui_and_stage53_shell_commands_render_and_dispatch_cleanly() {
    let mut snap = AppSessionSnapshot::new();
    let mut light_buf = vec![0u32; 360 * 640];
    let mut dark_buf = vec![0u32; 360 * 640];

    snap.quick.dark_mode = false;
    {
        let mut c = FramebufferCanvas::from_slice(&mut light_buf, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Files, 85, true, 0, &snap);
    }
    snap.quick.dark_mode = true;
    snap.files_folder = IosFolder::Downloads;
    {
        let mut c = FramebufferCanvas::from_slice(&mut dark_buf, 360, 640, 360).unwrap();
        render_active_app(&mut c, ActiveApp::Files, 85, true, 0, &snap);
    }
    assert_ne!(light_buf, dark_buf);

    let boot = BootInfo::minimal(BootArch::AArch64);
    assert_eq!(dispatch_command("fs-android", &boot, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("app-list", &boot, 0), ShellAction::Continue);
    assert_eq!(dispatch_command("app-install", &boot, 0), ShellAction::Continue);
}
