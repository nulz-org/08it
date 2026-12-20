#ifndef CP08_PROTO_H
#define CP08_PROTO_H

#include <stdint.h>

/* USB identification (Linux USB Gadget <-> X2J92044 usbClassDrvInstall) */
#define CP08_USB_VID             0x1209U
#define CP08_USB_PID             0x0817U
#define CP08_USB_IFACE_CLASS     0xFFU
#define CP08_USB_IFACE_SUBCLASS  0xCAU
#define CP08_USB_IFACE_PROTOCOL  0x01U

/* Display & transfer bounds */
#define CP08_SCREEN_W            800U
#define CP08_SCREEN_H            480U
#define CP08_FRAME_BYTES         (CP08_SCREEN_W * CP08_SCREEN_H * 2U)
#define CP08_BAND_H              40U
#define CP08_BAND_COUNT          (CP08_SCREEN_H / CP08_BAND_H)
#define CP08_MAX_PACKET_BYTES    65024U /* 0xFE00 = 127 * 512 B (512-B & 32-B aligned) */
#define CP08_HDR_BYTES           16U
#define CP08_VIDEO_SUBHDR_BYTES  8U
#define CP08_AUDIO_SUBHDR_BYTES  4U
#define CP08_MAX_PCM_BYTES       32768U
#define CP08_DEFAULT_PCM_CHUNK   4096U

/* Magic & flags */
#define CP08_MAGIC               0x38305043U /* "CP08" LE */
#define CP08_FLAG_EOF            0x0001U

/* Downlink packet types (EP1 IN: Radxa -> 08IT) */
#define CP08_PKT_VIDEO_RECT      0x0001U
#define CP08_PKT_AUDIO_PCM       0x0002U
#define CP08_PKT_CTRL            0x0003U

/* Uplink packet types (EP2 OUT: 08IT -> Radxa) */
#define CP08_PKT_TOUCH           0x0101U
#define CP08_PKT_KEY             0x0102U
#define CP08_PKT_ENCODER         0x0103U
#define CP08_PKT_STATUS          0x0104U

/* IOM_Dsp PCM format codes (verified on live X2J92044) */
#define CP08_AUDIO_FMT_STOPPED   0U
#define CP08_AUDIO_FMT_PCM32     7U
#define CP08_AUDIO_FMT_PCM44     8U
#define CP08_AUDIO_FMT_PCM48     9U

/* CP08_PKT_CTRL commands */
#define CP08_CTRL_SHOW           1U
#define CP08_CTRL_HIDE           2U
#define CP08_CTRL_AUDIO_STOP     3U
#define CP08_CTRL_PING           4U

/* Native 08IT switch / encoder codes (live bench verified) */
#define CP08_KEY_ENTER           0x01020000U
#define CP08_KEY_BACK            0x01020001U
#define CP08_KEY_DPAD_0          0x01020200U
#define CP08_KEY_DPAD_1          0x01020202U
#define CP08_KEY_DPAD_2          0x01020204U
#define CP08_KEY_DPAD_3          0x01020206U
#define CP08_ENC_MENU            0x01040000U
#define CP08_ENC_VOLUME          0x01040001U

/* Touch / key state codes */
#define CP08_STATE_PUSH          0U
#define CP08_STATE_REPEAT        1U
#define CP08_STATE_RELEASE       2U

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t type;
    uint16_t flags;
    uint32_t seq;
    uint32_t payload_len;
} cp08_hdr_t;

typedef struct __attribute__((packed)) {
    uint16_t x;
    uint16_t y;
    uint16_t w;
    uint16_t h;
} cp08_video_rect_t;

typedef struct __attribute__((packed)) {
    uint16_t format;
    uint16_t reserved;
} cp08_audio_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t cmd;
    uint32_t arg;
} cp08_ctrl_t;

typedef struct __attribute__((packed)) {
    uint32_t state;
    uint16_t x;
    uint16_t y;
    uint32_t ts;
} cp08_touch_t;

typedef struct __attribute__((packed)) {
    uint32_t code;
    uint32_t state;
    uint32_t ts;
} cp08_key_t;

typedef struct __attribute__((packed)) {
    uint32_t code;
    int32_t direct;
    uint32_t pulse;
} cp08_encoder_t;

typedef struct __attribute__((packed)) {
    uint32_t visible;
    uint32_t impose_active;
    uint32_t audio_format;
    uint32_t rx_frames;
} cp08_status_t;

_Static_assert(sizeof(cp08_hdr_t) == 16, "cp08_hdr_t must be 16 bytes");
_Static_assert(sizeof(cp08_video_rect_t) == 8, "cp08_video_rect_t must be 8 bytes");
_Static_assert(sizeof(cp08_audio_hdr_t) == 4, "cp08_audio_hdr_t must be 4 bytes");
_Static_assert(sizeof(cp08_ctrl_t) == 8, "cp08_ctrl_t must be 8 bytes");
_Static_assert(sizeof(cp08_touch_t) == 12, "cp08_touch_t must be 12 bytes");
_Static_assert(sizeof(cp08_key_t) == 12, "cp08_key_t must be 12 bytes");
_Static_assert(sizeof(cp08_encoder_t) == 12, "cp08_encoder_t must be 12 bytes");
_Static_assert(sizeof(cp08_status_t) == 16, "cp08_status_t must be 16 bytes");

#endif /* CP08_PROTO_H */
