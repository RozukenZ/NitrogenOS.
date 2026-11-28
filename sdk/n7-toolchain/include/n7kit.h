/* ============================================================================
 * N7 Kit Official C99/C11 Header (`n7kit.h`) — NitrogenOS Native ARM64 SDK
 * Philosophy: Direct LLVM Clang AOT -> Native ARM64 ELF64 -> `.app` Bundle
 * Frameworks: Aura UI (Liquid Glass UI) + N-Core Framework (System & Kernel)
 * ============================================================================ */

#ifndef N7KIT_H
#define N7KIT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define N7_KIT_ABI_VERSION  0x00010000u
#define N7_MAX_AURA_CMDS    64u
#define N7_MAX_AURA_TEXT    32u

/* Standard N7 Kit status codes */
#define N7_STATUS_OK          0
#define N7_ERR_INVALID       -1
#define N7_ERR_DENIED        -2
#define N7_ERR_SEALED_SYSTEM -3
#define N7_ERR_CROSS_APP     -4
#define N7_ERR_NO_MEM        -5
#define N7_ERR_NOT_FOUND     -6
#define N7_ERR_WOULD_BLOCK   -7
#define N7_ERR_PROMPT_REQ    -8
#define N7_ERR_AUTH_FAILED   -9
#define N7_ERR_TAMPERED     -10
#define N7_ERR_FULL         -11
#define N7_AEAD_TAG_BYTES    16u
#define N7_IPC_MAX_MSG      128u

/* Complete 6-Pillar N7 Kit Syscall Numbers (ARM64 x8 + svc #0) */
enum N7Syscall {
    N7_SYS_ABI_VERSION           = 0x0100,
    N7_SYS_APP_EXIT              = 0x0101,
    N7_SYS_PROCESS_YIELD         = 0x0102,
    N7_SYS_SLEEP_MS              = 0x0103,
    N7_SYS_UPTIME_MS             = 0x0104,

    /* Aura UI */
    N7_SYS_AURA_COMMIT_LIST      = 0x0110,
    N7_SYS_AURA_MAP_SURFACE      = 0x0111,
    N7_SYS_AURA_POLL_EVENT       = 0x0112,
    N7_SYS_AURA_THEME_MODE       = 0x0113,
    N7_SYS_THEME_APPLY           = 0x0114,
    N7_SYS_LIVE_ACTIVITY_UPDATE  = 0x0115,
    N7_SYS_LIVE_ACTIVITY_END     = 0x0116,
    N7_SYS_DISPLAY_MODE_QUERY    = 0x0117,
    N7_SYS_SURFACE_ACQUIRE       = 0x0118,
    N7_SYS_SURFACE_PRESENT       = 0x0119,
    N7_SYS_LIVE_ACT_ACTION_POLL  = 0x011A,

    /* N-Core File System & Storage */
    N7_SYS_FS_OPEN               = 0x0120,
    N7_SYS_FS_READ               = 0x0121,
    N7_SYS_FS_WRITE              = 0x0122,
    N7_SYS_FS_CLOSE              = 0x0123,
    N7_SYS_FS_READDIR            = 0x0124,
    N7_SYS_FS_REMOVE             = 0x0125,
    N7_SYS_STORAGE_STAT          = 0x0126,
    N7_SYS_IO_RING_SUBMIT        = 0x0127,
    N7_SYS_IO_RING_POLL          = 0x0128,
    N7_SYS_DB_PUT                = 0x0129,
    N7_SYS_DB_GET                = 0x012A,
    N7_SYS_DB_DELETE             = 0x012B,

    /* N-Core Memory, Process/Thread, IPC & Power */
    N7_SYS_MEM_MAP               = 0x0130,
    N7_SYS_MEM_UNMAP             = 0x0131,
    N7_SYS_THREAD_SPAWN          = 0x0132,
    N7_SYS_IPC_SEND              = 0x0133,
    N7_SYS_IPC_RECV              = 0x0134,
    N7_SYS_POWER_BATTERY_INFO    = 0x0135,
    N7_SYS_IPC_CREATE            = 0x0136,
    N7_SYS_SHM_CREATE            = 0x0137,
    N7_SYS_SHM_ATTACH            = 0x0138,
    N7_SYS_SHM_COMMIT_ZERO_COPY  = 0x0139,

    /* N-Core Network & Peripherals */
    N7_SYS_NET_SOCKET_OPEN       = 0x0140,
    N7_SYS_NET_SEND              = 0x0141,
    N7_SYS_NET_RECV              = 0x0142,
    N7_SYS_AUDIO_WRITE_PCM       = 0x0143,
    N7_SYS_CAMERA_CAPTURE        = 0x0144,
    N7_SYS_AUDIO_MIX_WRITE       = 0x0145,
    N7_SYS_VPU_DECODE_FRAME      = 0x0146,

    /* N-Core Security & Cryptography */
    N7_SYS_AUTH_VERIFY_USER      = 0x0150,
    N7_SYS_PERM_REQUEST          = 0x0151,
    N7_SYS_CRYPTO_AEAD_SEAL      = 0x0152,
    N7_SYS_CRYPTO_AEAD_UNSEAL    = 0x0153,
    N7_SYS_CRYPTO_RANDOM         = 0x0154,
    N7_SYS_DEBUG_SNAPSHOT        = 0x0155,
    N7_SYS_DIRECT_HW_CONFIG      = 0x0156,
    N7_SYS_GAME_MODE_REQUEST     = 0x0157,
    N7_SYS_THERMAL_BUDGET_QUERY  = 0x0158,

    /* N-Core Intelligence (On-Device RKNN NPU + Global Spotlight / Deep Links) */
    N7_SYS_AI_INFER_THREAT       = 0x0160,
    N7_SYS_AI_CLASSIFY_INTENT    = 0x0161,
    N7_SYS_AI_NPU_INFO           = 0x0162,
    N7_SYS_SPOTLIGHT_INDEX       = 0x0163,
    N7_SYS_SPOTLIGHT_SEARCH      = 0x0164,
    N7_SYS_DEEP_LINK_RESOLVE     = 0x0165,
    /* N-Core Hardware & Connectivity (GPS, Wi-Fi, ISO-18004 QR) */
    N7_SYS_GPS_GET_FIX           = 0x0166,
    N7_SYS_GPS_SET_PRECISION     = 0x0167,
    N7_SYS_WIFI_SCAN             = 0x0168,
    N7_SYS_WIFI_CONNECT          = 0x0169,
    N7_SYS_WIFI_STATUS           = 0x016A,
    N7_SYS_QR_ENCODE             = 0x016B,
    N7_SYS_QR_ROUTE_PAYLOAD      = 0x016C,
    /* Open Engine-Agnostic Graphics & Compute (Vulkan 1.2 / OpenGL ES 3.2 / DirectSurface) */
    N7_SYS_GFX_QUERY_CAPS        = 0x016D,
    N7_SYS_GFX_CREATE_CONTEXT    = 0x016E,
    N7_SYS_GFX_SUBMIT_CMD        = 0x016F,
    N7_SYS_GFX_WAIT_FENCE        = 0x0170,
    /* Open Graphics Security Contracts & Certificates (Stage-73) */
    N7_SYS_GFX_CERT_ENROLL       = 0x0171,
    N7_SYS_GFX_CERT_VERIFY       = 0x0172,
    N7_SYS_GFX_CERT_STATUS       = 0x0173,
    /* Physical Hardware Buttons API (2x Volume, 1x Power, 1x Fully Custom!) */
    N7_SYS_BTN_SUBSCRIBE         = 0x0174,
    N7_SYS_BTN_POLL_EVENT        = 0x0175,
    N7_SYS_BTN_SET_CUSTOM_ACTION = 0x0176,
    /* Live WebSocket (RFC 6455) & Ed25519 Nitrogen App Store (Stage-75) */
    N7_SYS_WS_CONNECT            = 0x0177,
    N7_SYS_WS_SEND               = 0x0178,
    N7_SYS_WS_RECV               = 0x0179,
    N7_SYS_STORE_INSTALL         = 0x017A,
    /* Core Kernel Blocking Futex, Threads & 8 GiB Memory Pressure (Stage-76) */
    N7_SYS_FUTEX_WAIT            = 0x017B,
    N7_SYS_FUTEX_WAKE            = 0x017C,
    N7_SYS_MEM_PRESSURE_QUERY    = 0x017D,
    /* Mobile Power Wakelocks, Real RTC UTC, Sensor Hub & Multi-Touch MT-B (Stage-77) */
    N7_SYS_WAKELOCK_ACQUIRE      = 0x017E,
    N7_SYS_WAKELOCK_RELEASE      = 0x017F,
    N7_SYS_RTC_GET_UNIX_UTC      = 0x0180,
    N7_SYS_SENSOR_READ           = 0x0181,
    N7_SYS_MULTITOUCH_POLL       = 0x0182,
    /* Secure Enclave Biometrics, Anti-Snoop Clipboard, Binder/XPC & Haptics (Stage-78) */
    N7_SYS_BIO_AUTHENTICATE      = 0x0183,
    N7_SYS_CLIPBOARD_WRITE       = 0x0184,
    N7_SYS_CLIPBOARD_READ        = 0x0185,
    N7_SYS_BINDER_SEND_INTENT    = 0x0186,
    N7_SYS_HAPTIC_PLAY           = 0x0187
};

#define N7_BTN_MASK_VOL_UP   (1u << 0)
#define N7_BTN_MASK_VOL_DOWN (1u << 1)
#define N7_BTN_MASK_POWER    (1u << 2)
#define N7_BTN_MASK_CUSTOM   (1u << 3)

#define N7_GFX_CAP_AURA_2D         (1u << 0)
#define N7_GFX_CAP_VULKAN_1_2      (1u << 1)
#define N7_GFX_CAP_GLES_3_2        (1u << 2)
#define N7_GFX_CAP_DIRECT_SURFACE  (1u << 3)
#define N7_GFX_CAP_COMPUTE_NPU     (1u << 4)

enum N7GfxBackend {
    N7_GFX_AURA_2D          = 0,
    N7_GFX_VULKAN_1_2       = 1,
    N7_GFX_OPENGLES_3_2     = 2,
    N7_GFX_DIRECT_SURFACE   = 3,
    N7_GFX_CUSTOM_COMPUTE   = 4
};

typedef struct AuraColor {
    uint8_t r;
    uint8_t g;
    uint8_t b;
    uint8_t a;
} AuraColor;

typedef struct AuraCmd {
    uint8_t   kind;
    uint8_t   font_size;
    uint8_t   text_len;
    uint8_t   flags;
    uint16_t  x;
    uint16_t  y;
    uint16_t  w;
    uint16_t  h;
    uint16_t  radius;
    uint16_t  value;
    AuraColor color;
    AuraColor secondary;
    uint8_t   text[N7_MAX_AURA_TEXT];
} AuraCmd;

typedef struct AuraDisplayList {
    uint32_t abi_version;
    uint32_t count;
    uint8_t  dark_mode;
    uint8_t  reserved[3];
    AuraCmd  cmds[N7_MAX_AURA_CMDS];
} AuraDisplayList;

typedef struct AuraSurfaceDesc {
    uint32_t surface_id;
    uint16_t width;
    uint16_t height;
    uint16_t stride_px;
    uint8_t  format_bgra8888;
    uint8_t  flags;
    uint64_t pixel_vaddr;
} AuraSurfaceDesc;

typedef struct AuraInputEvent {
    uint8_t  kind;
    uint8_t  key_ascii;
    uint16_t x;
    uint16_t y;
    uint32_t timestamp_ms;
} AuraInputEvent;

typedef struct NPowerStatus {
    uint8_t battery_pct;
    uint8_t charging;
    uint8_t thermal_celsius;
    uint8_t dark_mode;
} NPowerStatus;

#if defined(__aarch64__)
static inline int64_t n7_syscall4(
    uint32_t nr, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3
) {
    register uintptr_t x8 __asm__("x8") = nr;
    register uintptr_t x0 __asm__("x0") = a0;
    register uintptr_t x1 __asm__("x1") = a1;
    register uintptr_t x2 __asm__("x2") = a2;
    register uintptr_t x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory");
    return (int64_t)x0;
}
#endif

/* C-ABI symbols exported by N-Core (`libn_core.a`) */
uint32_t n7_abi_version(void);
void     n7_yield(void);
uint64_t n7_uptime_ms(void);
int64_t  n7_mem_map(size_t bytes);
int64_t  n7_mem_unmap(uintptr_t addr, size_t bytes);
int64_t  n7_ipc_create(void);
uint64_t n7_crypto_random_u64(void);
uint8_t  n7_display_is_desktop(void);
int64_t  n7_live_activity_end(uint32_t activity_id);
int64_t  n7_game_mode_enter(uint8_t profile);
int64_t  n7_game_mode_exit(void);
uint8_t  n7_thermal_temp_c(void);
int64_t  n7_surface_acquire(uint16_t width, uint16_t height);
int64_t  n7_surface_present(uint32_t surface_id);
int64_t  n7_wifi_scan(void);
uint8_t  n7_gps_satellites(void);
uint32_t n7_gfx_supported_mask(void);
int64_t  n7_gfx_create_context(uint8_t backend, uint16_t vram_budget_mib);
int64_t  n7_gfx_wait_fence(uint32_t fence_id);
int64_t  n7_gfx_cert_status(void);
int64_t  n7_btn_subscribe(uint32_t mask);
int64_t  n7_btn_poll_raw(void);
int64_t  n7_ws_connect_default(void);
int64_t  n7_store_install_slot(uint8_t catalog_idx);
int64_t  n7_futex_wake(uintptr_t key, size_t max_wake);
uint8_t  n7_memory_pressure_level(void);
uint64_t n7_rtc_unix_utc(void);
int64_t  n7_sensor_read_packed(void);
int64_t  n7_multitouch_poll_packed(void);
int64_t  n7_bio_authenticate(uint8_t kind);
int64_t  n7_haptic_play(uint8_t preset);

#ifdef __cplusplus
}
#endif

#endif /* N7KIT_H */
