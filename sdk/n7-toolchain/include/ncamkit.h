/*
 * ncamkit.h — Dedicated Standalone C99/C11 Header for NitrogenOS N-Cam Kit (Stage-94)
 *
 * Modular, least-privilege Camera SDK separated from Aura UI / N-Core so native C/C++/Zig
 * apps and engines can request ONLY the single camera feature they need (or all of them),
 * strictly enforced by Kernel EL1 AI Security Guard (`svc #0` `0x0188..=0x018F`).
 */

#ifndef NITROGEN_NCAMKIT_H
#define NITROGEN_NCAMKIT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === N-Cam Kit Syscall Numbers (ARM64 x8) === */
#define N7_SYS_CAM_OPEN_SESSION   0x0188u
#define N7_SYS_CAM_CLOSE_SESSION  0x0189u
#define N7_SYS_CAM_SET_OPTICS     0x018Au
#define N7_SYS_CAM_SET_PRO_MANUAL 0x018Bu
#define N7_SYS_CAM_SET_PRIVACY_AI 0x018Cu
#define N7_SYS_CAM_CAPTURE_PHOTO  0x018Du
#define N7_SYS_CAM_VIDEO_CONTROL  0x018Eu
#define N7_SYS_CAM_GET_TELEMETRY  0x018Fu

/* === Status / AI Guard Error Codes === */
#define NCAM_OK                   0
#define NCAM_ERR_INVALID         -1
#define NCAM_ERR_DENIED          -2
#define NCAM_ERR_PROMPT_REQUIRED -8
#define NCAM_ERR_BUSY            -12
#define NCAM_ERR_AI_GUARD_HALTED -13

/* === Granular Least-Privilege Capability Bitmask === */
#define NCAM_CAP_PHOTO           (1u << 0)
#define NCAM_CAP_VIDEO           (1u << 1)
#define NCAM_CAP_OPTICS          (1u << 2)
#define NCAM_CAP_PRO_3A          (1u << 3)
#define NCAM_CAP_AI_SHARPEN      (1u << 4)
#define NCAM_CAP_PRIVACY_EXIF    (1u << 5)
#define NCAM_CAP_ALL             0x3Fu

/* === Optical Lens IDs === */
#define NCAM_LENS_ULTRAWIDE_13MM 0u
#define NCAM_LENS_MAIN_24MM      1u
#define NCAM_LENS_TELE_48MM      2u
#define NCAM_LENS_PERISCOPE_120  3u
#define NCAM_LENS_FRONT_22MM     4u

/* === Video Control Opcodes === */
#define NCAM_VIDEO_START         0u
#define NCAM_VIDEO_PAUSE         1u
#define NCAM_VIDEO_RESUME        2u
#define NCAM_VIDEO_STOP          3u
#define NCAM_VIDEO_TICK_100MS    4u

typedef struct {
    uint32_t seq;
    uint16_t width;
    uint16_t height;
    uint8_t  lens;
    uint8_t  hdr_frames;
    uint8_t  ai_sharpen_called;
    uint8_t  ai_sharpen_strength_pct;
    uint8_t  exif_stripped;
    uint8_t  flash_fired;
    uint8_t  is_video;
    uint8_t  reserved;
    uint32_t payload_bytes;
    uint32_t checksum_fnv1a;
    uint32_t encoded_frames;
    uint32_t duration_ms;
} ncam_capture_result_t;

typedef struct {
    uint8_t  hw_verified;
    uint8_t  active_lens;
    uint8_t  recording_active;
    uint8_t  recording_paused;
    uint16_t iso;
    uint16_t wb_kelvin;
    uint16_t vcm_dac;
    uint16_t focus_peaking_score;
    uint32_t shutter_us;
    int16_t  horizon_deg_tenths;
    int8_t   ev_tenths;
    uint8_t  vu_left;
    uint8_t  vu_right;
    uint8_t  ai_sharpen_stub;
    uint8_t  ai_sharpen_strength_pct;
    uint8_t  reserved;
    uint32_t ai_sharpen_calls;
    uint32_t total_frames_streamed;
    uint8_t  hist_r[16];
    uint8_t  hist_g[16];
    uint8_t  hist_b[16];
} ncam_telemetry_t;

int64_t ncam_open_session(uint32_t cap_mask);
int64_t ncam_close_session(uint32_t session_id);
int64_t ncam_set_optics(uint32_t session_id, uint8_t lens, uint8_t zoom_tenths, uint8_t aspect_idx, uint8_t format_idx);
int64_t ncam_set_ai_sharpen(uint32_t session_id, uint8_t enabled);
int64_t ncam_photo_snap(uint32_t session_id, ncam_capture_result_t *out_res);
int64_t ncam_video_control(uint32_t session_id, uint8_t op, uint8_t cinematic_dof, uint8_t mic_focus, ncam_capture_result_t *out_res);
int64_t ncam_get_telemetry(uint32_t session_id, ncam_telemetry_t *out_tel);

#ifdef __cplusplus
}
#endif

#endif /* NITROGEN_NCAMKIT_H */
