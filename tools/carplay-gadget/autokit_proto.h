#ifndef AUTOKIT_PROTO_H
#define AUTOKIT_PROTO_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/*
 * Carlinkit CPC200-CCPA (AutoKit) USB Bulk protocol definitions.
 * All multi-byte fields are little-endian.
 */
#define AUTOKIT_USB_VID             0x1314U
#define AUTOKIT_USB_PID_CCPA        0x1520U
#define AUTOKIT_USB_PID_ALT         0x1521U

#define AUTOKIT_MAGIC               0x55AA55AAU
#define AUTOKIT_HDR_BYTES           16U
#define AUTOKIT_VIDEO_SUBHDR_BYTES  20U
#define AUTOKIT_AUDIO_SUBHDR_BYTES  12U

/* AutoKit message types */
#define AUTOKIT_MSG_OPEN            0x01U
#define AUTOKIT_MSG_PLUGGED         0x02U
#define AUTOKIT_MSG_PHASE           0x03U
#define AUTOKIT_MSG_UNPLUGGED       0x04U
#define AUTOKIT_MSG_TOUCH           0x05U
#define AUTOKIT_MSG_VIDEO_DATA      0x06U
#define AUTOKIT_MSG_AUDIO_DATA      0x07U
#define AUTOKIT_MSG_COMMAND         0x08U
#define AUTOKIT_MSG_LOGO_TYPE       0x09U
#define AUTOKIT_MSG_DISCONNECT      0x0FU
#define AUTOKIT_MSG_CLOSE_DONGLE    0x15U
#define AUTOKIT_MSG_BLUETOOTH_ADDR  0x0AU
#define AUTOKIT_MSG_BLUETOOTH_PIN   0x0CU
#define AUTOKIT_MSG_WIFI_NAME       0x0DU
#define AUTOKIT_MSG_SEND_FILE       0x99U
#define AUTOKIT_MSG_HEARTBEAT       0xAAU
#define AUTOKIT_MSG_SOFTWARE_VER    0xCCU

/* AutoKit Touch actions (coordinates scaled to 0..10000) */
#define AUTOKIT_TOUCH_DOWN          14U
#define AUTOKIT_TOUCH_MOVE          15U
#define AUTOKIT_TOUCH_UP            16U

/* AutoKit Audio decodeType values */
#define AUTOKIT_AUDIO_44K_STEREO_1  1U
#define AUTOKIT_AUDIO_44K_STEREO_2  2U
#define AUTOKIT_AUDIO_8K_MONO       3U
#define AUTOKIT_AUDIO_48K_STEREO    4U
#define AUTOKIT_AUDIO_16K_MONO      5U
#define AUTOKIT_AUDIO_24K_MONO      6U
#define AUTOKIT_AUDIO_16K_STEREO    7U

/* AutoKit Command IDs (payload = uint32_t command) */
#define AUTOKIT_CMD_MIC_CAR         7U
#define AUTOKIT_CMD_MIC_BOX         8U
#define AUTOKIT_CMD_REQ_KEYFRAME    12U
#define AUTOKIT_CMD_NIGHT_OFF       16U
#define AUTOKIT_CMD_NIGHT_ON        17U
#define AUTOKIT_CMD_LEFT            100U
#define AUTOKIT_CMD_RIGHT           101U
#define AUTOKIT_CMD_SELECT_DOWN     104U
#define AUTOKIT_CMD_SELECT_UP       105U
#define AUTOKIT_CMD_BACK            106U
#define AUTOKIT_CMD_HOME            200U
#define AUTOKIT_CMD_PLAY            201U
#define AUTOKIT_CMD_PAUSE           202U
#define AUTOKIT_CMD_NEXT            204U
#define AUTOKIT_CMD_PREV            205U
#define AUTOKIT_CMD_WIFI_ENABLE     1000U
#define AUTOKIT_CMD_AUTO_CONNECT    1001U
#define AUTOKIT_CMD_WIFI_CONNECT    1002U
#define AUTOKIT_CMD_WIFI_5G         1012U

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t length;
    uint32_t type;
    uint32_t type_check;
} autokit_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t format;          /* 5 = H.264 Annex-B */
    uint32_t packet_max;      /* 49152 */
    uint32_t ibox_version;    /* 2 */
    uint32_t phone_work_mode; /* 2 */
} autokit_open_t;

typedef struct __attribute__((packed)) {
    uint32_t action; /* 14=DOWN, 15=MOVE, 16=UP */
    uint32_t x;      /* 0..10000 */
    uint32_t y;      /* 0..10000 */
    uint32_t flags;  /* 0 */
} autokit_touch_t;

typedef struct __attribute__((packed)) {
    uint32_t width;
    uint32_t height;
    uint32_t flags;
    uint32_t length;
    uint32_t unknown;
} autokit_video_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t decode_type;
    float volume;
    uint32_t audio_type; /* 1 = media, 2 = nav/siri */
} autokit_audio_hdr_t;

_Static_assert(sizeof(autokit_hdr_t) == 16, "autokit_hdr_t must be 16 bytes");
_Static_assert(sizeof(autokit_open_t) == 28, "autokit_open_t must be 28 bytes");
_Static_assert(sizeof(autokit_touch_t) == 16, "autokit_touch_t must be 16 bytes");
_Static_assert(sizeof(autokit_video_hdr_t) == 20, "autokit_video_hdr_t must be 20 bytes");
_Static_assert(sizeof(autokit_audio_hdr_t) == 12, "autokit_audio_hdr_t must be 12 bytes");

static inline void autokit_init_hdr(autokit_hdr_t *hdr, uint32_t type, uint32_t payload_len) {
    hdr->magic = AUTOKIT_MAGIC;
    hdr->length = payload_len;
    hdr->type = type;
    hdr->type_check = type ^ 0xFFFFFFFFU;
}

static inline bool autokit_validate_hdr(const autokit_hdr_t *hdr, uint32_t max_payload) {
    if (!hdr) return false;
    if (hdr->magic != AUTOKIT_MAGIC) return false;
    if ((hdr->type ^ hdr->type_check) != 0xFFFFFFFFU) return false;
    if (hdr->length > max_payload) return false;
    return true;
}

static inline uint32_t autokit_scale_coord(uint16_t px, uint16_t max_dim) {
    if (max_dim <= 1U) return 0U;
    if (px >= max_dim) px = (uint16_t)(max_dim - 1U);
    return ((uint32_t)px * 10000U) / (uint32_t)(max_dim - 1U);
}

static inline uint32_t autokit_audio_sample_rate(uint32_t decode_type) {
    switch (decode_type) {
        case AUTOKIT_AUDIO_44K_STEREO_1:
        case AUTOKIT_AUDIO_44K_STEREO_2:
            return 44100U;
        case AUTOKIT_AUDIO_8K_MONO:
            return 8000U;
        case AUTOKIT_AUDIO_48K_STEREO:
            return 48000U;
        case AUTOKIT_AUDIO_16K_MONO:
        case AUTOKIT_AUDIO_16K_STEREO:
            return 16000U;
        case AUTOKIT_AUDIO_24K_MONO:
            return 24000U;
        default:
            return 0U;
    }
}

static inline uint32_t autokit_audio_channels(uint32_t decode_type) {
    switch (decode_type) {
        case AUTOKIT_AUDIO_44K_STEREO_1:
        case AUTOKIT_AUDIO_44K_STEREO_2:
        case AUTOKIT_AUDIO_48K_STEREO:
        case AUTOKIT_AUDIO_16K_STEREO:
            return 2U;
        case AUTOKIT_AUDIO_8K_MONO:
        case AUTOKIT_AUDIO_16K_MONO:
        case AUTOKIT_AUDIO_24K_MONO:
            return 1U;
        default:
            return 0U;
    }
}

#endif /* AUTOKIT_PROTO_H */
