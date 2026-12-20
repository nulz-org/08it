/*
 * CP08 v1 Test Streamer for Radxa ZERO 3E (Linux FunctionFS USB 2.0 HS Gadget)
 * and offline loopback verification (--loopback).
 *
 * Streams:
 *   - Animated 800x480 RGB565 test pattern (12 bands x 40 rows, 64,024 B/band)
 *     at configurable FPS (default 30 fps) with live touch crosshair overlay.
 *   - Pure digital PCM48 16-bit stereo sine wave (440 Hz L / 554.37 Hz R) in
 *     4,096 B chunks (4,116 B packets).
 * Receives:
 *   - Touch (PUSH/REPEAT/RELEASE), physical keys (BACK/ENTER/D-pad), rotary
 *     menu dial (DIRECT/PULSE), and SH-4 status packets on EP2 OUT.
 */

#define _POSIX_C_SOURCE 200809L

#include "cp08_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <dirent.h>
#include <linux/usb/ch9.h>
#include <linux/usb/functionfs.h>
#include <poll.h>
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static volatile sig_atomic_t g_stop = 0;

static atomic_int g_touch_active = 0;
static atomic_int g_touch_x = -1;
static atomic_int g_touch_y = -1;
static atomic_int g_host_visible = 1;
static atomic_uint g_rx_touch_cnt = 0;
static atomic_uint g_rx_key_cnt = 0;
static atomic_uint g_rx_enc_cnt = 0;
static atomic_uint g_rx_status_cnt = 0;

#ifdef __linux__
static atomic_int g_usb_enabled = 0;
static atomic_int g_need_show = 0;
static atomic_int g_rx_exited = 0;
#endif

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

#ifdef __linux__
static void on_wake_signal(int sig) {
    (void)sig;
}
#endif

typedef struct {
    bool enabled;
    bool big_endian;
    double phase_l;
    double phase_r;
    double freq_l;
    double freq_r;
    uint64_t next_audio_ns;
    uint64_t audio_period_ns;
} cp08_audio_state_t;

static uint16_t rgb565(uint8_t r, uint8_t g, uint8_t b) {
    return (uint16_t)(((r & 0xF8U) << 8) | ((g & 0xFCU) << 3) | (b >> 3));
}

#ifdef __linux__
static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static int write_all_file(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, p + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int send_raw_packet(int fd, bool is_ffs, const void *buf, size_t len) {
    if (!is_ffs) {
        return write_all_file(fd, buf, len);
    }
    /*
     * On Linux FunctionFS each write(ep1) submits one USB Bulk transfer.
     * Never split a single CP08 packet across two writes (would break short-packet
     * framing on the 08IT SH-4 host). Linux VFS short-circuits write(..., 0) before
     * FunctionFS, so callers must keep (len % 512) != 0 for packets below
     * CP08_MAX_PACKET_BYTES.
     */
    if (len == 0U || (len < CP08_MAX_PACKET_BYTES && (len % 512U) == 0U)) {
        fprintf(stderr, "error: refusing unframed HS Bulk packet length %zu\n", len);
        return -1;
    }
    for (;;) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            return -1;
        }
        return ((size_t)n == len) ? 0 : -1;
    }
}

static void render_test_frame(uint16_t *fb, uint32_t frame_idx) {
    const uint16_t col_grid = rgb565(48, 56, 72);
    const uint16_t col_bar = rgb565(0, 220, 255);
    const uint16_t col_tl = rgb565(255, 40, 40);   /* Red: top-left */
    const uint16_t col_tr = rgb565(40, 255, 40);   /* Green: top-right */
    const uint16_t col_bl = rgb565(40, 100, 255);  /* Blue: bottom-left */
    const uint16_t col_br = rgb565(255, 220, 40);  /* Yellow: bottom-right */
    const uint32_t bar_x = (frame_idx * 12U) % CP08_SCREEN_W;

    for (uint32_t y = 0; y < CP08_SCREEN_H; ++y) {
        uint16_t *row = fb + y * CP08_SCREEN_W;
        uint8_t bg_b = (uint8_t)(24U + (y * 64U) / CP08_SCREEN_H);
        bool hgrid = (y % 80U) == 0U;
        for (uint32_t x = 0; x < CP08_SCREEN_W; ++x) {
            uint16_t c;
            if (x < 40U && y < 40U) {
                c = col_tl;
            } else if (x >= CP08_SCREEN_W - 40U && y < 40U) {
                c = col_tr;
            } else if (x < 40U && y >= CP08_SCREEN_H - 40U) {
                c = col_bl;
            } else if (x >= CP08_SCREEN_W - 40U && y >= CP08_SCREEN_H - 40U) {
                c = col_br;
            } else if (x >= bar_x && x < bar_x + 24U) {
                c = col_bar;
            } else if (hgrid || (x % 80U) == 0U) {
                c = col_grid;
            } else {
                uint8_t bg_r = (uint8_t)(12U + (x * 40U) / CP08_SCREEN_W);
                c = rgb565(bg_r, 20U, bg_b);
            }
            row[x] = c;
        }
    }

    int tx = atomic_load(&g_touch_x);
    int ty = atomic_load(&g_touch_y);
    if (tx >= 0 && tx < (int)CP08_SCREEN_W && ty >= 0 && ty < (int)CP08_SCREEN_H) {
        uint16_t cross = atomic_load(&g_touch_active) ? rgb565(0, 255, 80) : rgb565(255, 80, 80);
        for (int dx = -24; dx <= 24; ++dx) {
            int px = tx + dx;
            if (px >= 0 && px < (int)CP08_SCREEN_W) {
                fb[(uint32_t)ty * CP08_SCREEN_W + (uint32_t)px] = cross;
                if (ty > 0) fb[(uint32_t)(ty - 1) * CP08_SCREEN_W + (uint32_t)px] = cross;
            }
        }
        for (int dy = -24; dy <= 24; ++dy) {
            int py = ty + dy;
            if (py >= 0 && py < (int)CP08_SCREEN_H) {
                fb[(uint32_t)py * CP08_SCREEN_W + (uint32_t)tx] = cross;
                if (tx > 0) fb[(uint32_t)py * CP08_SCREEN_W + (uint32_t)(tx - 1)] = cross;
            }
        }
    }
}

static int send_ctrl_pkt(int fd, bool is_ffs, uint32_t *seq, uint32_t cmd, uint32_t arg) {
    struct __attribute__((packed)) {
        cp08_hdr_t hdr;
        cp08_ctrl_t ctrl;
    } pkt;
    pkt.hdr.magic = CP08_MAGIC;
    pkt.hdr.type = CP08_PKT_CTRL;
    pkt.hdr.flags = 0;
    pkt.hdr.seq = (*seq)++;
    pkt.hdr.payload_len = sizeof(cp08_ctrl_t);
    pkt.ctrl.cmd = cmd;
    pkt.ctrl.arg = arg;
    return send_raw_packet(fd, is_ffs, &pkt, sizeof(pkt));
}

static int send_audio_sine_chunk(
    int fd,
    bool is_ffs,
    uint32_t *seq,
    double *phase_l,
    double *phase_r,
    double freq_l,
    double freq_r,
    bool big_endian
) {
    _Alignas(4) static uint8_t pkt_buf[CP08_HDR_BYTES + CP08_AUDIO_SUBHDR_BYTES + CP08_DEFAULT_PCM_CHUNK];
    const uint32_t sample_rate = 48000U;
    const uint32_t frames = CP08_DEFAULT_PCM_CHUNK / 4U;
    const double step_l = 2.0 * M_PI * freq_l / (double)sample_rate;
    const double step_r = 2.0 * M_PI * freq_r / (double)sample_rate;

    cp08_hdr_t hdr;
    cp08_audio_hdr_t ahdr;
    hdr.magic = CP08_MAGIC;
    hdr.type = CP08_PKT_AUDIO_PCM;
    hdr.flags = 0;
    hdr.seq = (*seq)++;
    hdr.payload_len = CP08_AUDIO_SUBHDR_BYTES + CP08_DEFAULT_PCM_CHUNK;

    ahdr.format = CP08_AUDIO_FMT_PCM48;
    ahdr.reserved = 0;

    memcpy(pkt_buf, &hdr, sizeof(hdr));
    memcpy(pkt_buf + CP08_HDR_BYTES, &ahdr, sizeof(ahdr));

    uint8_t *pcm_dst = pkt_buf + CP08_HDR_BYTES + CP08_AUDIO_SUBHDR_BYTES;
    for (uint32_t i = 0; i < frames; ++i) {
        uint16_t s_l = (uint16_t)(int16_t)(sin(*phase_l) * 12000.0);
        uint16_t s_r = (uint16_t)(int16_t)(sin(*phase_r) * 12000.0);
        if (big_endian) {
            s_l = (uint16_t)((s_l >> 8) | (s_l << 8));
            s_r = (uint16_t)((s_r >> 8) | (s_r << 8));
        }
        memcpy(pcm_dst + i * 4U, &s_l, sizeof(s_l));
        memcpy(pcm_dst + i * 4U + 2U, &s_r, sizeof(s_r));
        *phase_l += step_l;
        *phase_r += step_r;
        if (*phase_l >= 2.0 * M_PI) *phase_l -= 2.0 * M_PI;
        if (*phase_r >= 2.0 * M_PI) *phase_r -= 2.0 * M_PI;
    }

    return send_raw_packet(
        fd, is_ffs, pkt_buf, CP08_HDR_BYTES + CP08_AUDIO_SUBHDR_BYTES + CP08_DEFAULT_PCM_CHUNK
    );
}

#ifdef __linux__
static int maybe_send_audio(int fd, uint32_t *seq, cp08_audio_state_t *aud) {
    if (!aud || !aud->enabled) {
        return 0;
    }
    uint64_t now = monotonic_ns();
    if (now < aud->next_audio_ns) {
        return 0;
    }
    if (send_audio_sine_chunk(
            fd, true, seq, &aud->phase_l, &aud->phase_r, aud->freq_l, aud->freq_r, aud->big_endian
        ) != 0) {
        return -1;
    }
    aud->next_audio_ns += aud->audio_period_ns;
    if (aud->next_audio_ns + aud->audio_period_ns < now) {
        aud->next_audio_ns = now + aud->audio_period_ns;
    }
    return 0;
}
#endif

static int send_video_frame(
    int fd,
    bool is_ffs,
    uint32_t *seq,
    const uint16_t *fb,
    cp08_audio_state_t *aud
) {
    _Alignas(4) static uint8_t pkt_buf[CP08_HDR_BYTES + CP08_VIDEO_SUBHDR_BYTES + CP08_SCREEN_W * CP08_BAND_H * 2U];
    const uint32_t band_pixels_bytes = CP08_SCREEN_W * CP08_BAND_H * 2U;

    for (uint32_t band = 0; band < CP08_BAND_COUNT; ++band) {
#ifdef __linux__
        if (is_ffs) {
            if (g_stop || !atomic_load(&g_usb_enabled)) {
                return -1;
            }
            if (maybe_send_audio(fd, seq, aud) != 0) {
                return -1;
            }
        }
#else
        (void)aud;
#endif
        cp08_hdr_t hdr;
        cp08_video_rect_t rect;
        hdr.magic = CP08_MAGIC;
        hdr.type = CP08_PKT_VIDEO_RECT;
        hdr.flags = (band == CP08_BAND_COUNT - 1U) ? CP08_FLAG_EOF : 0U;
        hdr.seq = (*seq)++;
        hdr.payload_len = CP08_VIDEO_SUBHDR_BYTES + band_pixels_bytes;

        rect.x = 0U;
        rect.y = (uint16_t)(band * CP08_BAND_H);
        rect.w = CP08_SCREEN_W;
        rect.h = CP08_BAND_H;

        memcpy(pkt_buf, &hdr, sizeof(hdr));
        memcpy(pkt_buf + CP08_HDR_BYTES, &rect, sizeof(rect));
        memcpy(
            pkt_buf + CP08_HDR_BYTES + CP08_VIDEO_SUBHDR_BYTES,
            (const uint8_t *)fb + (size_t)band * band_pixels_bytes,
            band_pixels_bytes
        );

        size_t total = CP08_HDR_BYTES + CP08_VIDEO_SUBHDR_BYTES + band_pixels_bytes;
        if (send_raw_packet(fd, is_ffs, pkt_buf, total) != 0) {
            return -1;
        }
    }
    return 0;
}

static const char *state_name(uint32_t s) {
    switch (s) {
        case CP08_STATE_PUSH: return "PUSH";
        case CP08_STATE_REPEAT: return "REPEAT";
        case CP08_STATE_RELEASE: return "RELEASE";
        default: return "UNKNOWN";
    }
}

static void handle_uplink_packet(const uint8_t *buf, size_t len) {
    if (len < CP08_HDR_BYTES) {
        fprintf(stderr, "warn: short uplink packet (%zu B)\n", len);
        return;
    }
    cp08_hdr_t hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != CP08_MAGIC || CP08_HDR_BYTES + hdr.payload_len != len) {
        fprintf(stderr, "warn: invalid uplink hdr magic=0x%08x payload=%u len=%zu\n",
                hdr.magic, hdr.payload_len, len);
        return;
    }
    const uint8_t *payload = buf + CP08_HDR_BYTES;

    if (hdr.type == CP08_PKT_TOUCH && hdr.payload_len == sizeof(cp08_touch_t)) {
        cp08_touch_t t;
        memcpy(&t, payload, sizeof(t));
        atomic_store(&g_touch_x, (int)t.x);
        atomic_store(&g_touch_y, (int)t.y);
        atomic_store(&g_touch_active, (t.state != CP08_STATE_RELEASE) ? 1 : 0);
        atomic_fetch_add(&g_rx_touch_cnt, 1U);
        printf("RX TOUCH seq=%u state=%s x=%u y=%u ts=%u\n",
               hdr.seq, state_name(t.state), t.x, t.y, t.ts);
        fflush(stdout);
    } else if (hdr.type == CP08_PKT_KEY && hdr.payload_len == sizeof(cp08_key_t)) {
        cp08_key_t k;
        memcpy(&k, payload, sizeof(k));
        atomic_fetch_add(&g_rx_key_cnt, 1U);
        printf("RX KEY seq=%u code=0x%08x state=%s ts=%u\n",
               hdr.seq, k.code, state_name(k.state), k.ts);
        fflush(stdout);
    } else if (hdr.type == CP08_PKT_ENCODER && hdr.payload_len == sizeof(cp08_encoder_t)) {
        cp08_encoder_t e;
        memcpy(&e, payload, sizeof(e));
        atomic_fetch_add(&g_rx_enc_cnt, 1U);
        printf("RX ENCODER seq=%u code=0x%08x direct=%d pulse=%u\n",
               hdr.seq, e.code, e.direct, e.pulse);
        fflush(stdout);
    } else if (hdr.type == CP08_PKT_STATUS && hdr.payload_len == sizeof(cp08_status_t)) {
        cp08_status_t s;
        memcpy(&s, payload, sizeof(s));
        atomic_store(&g_host_visible, s.visible ? 1 : 0);
        atomic_fetch_add(&g_rx_status_cnt, 1U);
        printf("RX STATUS seq=%u visible=%u impose=%u audio_fmt=%u rx_frames=%u\n",
               hdr.seq, s.visible, s.impose_active, s.audio_format, s.rx_frames);
        fflush(stdout);
    } else {
        fprintf(stderr, "warn: unknown uplink type=0x%04x payload=%u\n",
                hdr.type, hdr.payload_len);
    }
}

static void consume_uplink_stream(int fd) {
    uint8_t buf[512];
    while (!g_stop) {
        cp08_hdr_t hdr;
        size_t got = 0;
        while (got < sizeof(hdr)) {
            ssize_t n = read(fd, ((uint8_t *)&hdr) + got, sizeof(hdr) - got);
            if (n == 0) return;
            if (n < 0) {
                if (errno == EINTR) continue;
                return;
            }
            got += (size_t)n;
        }
        if (hdr.magic != CP08_MAGIC || hdr.payload_len > sizeof(buf) - sizeof(hdr)) {
            fprintf(stderr, "warn: stream resync/error magic=0x%08x len=%u\n",
                    hdr.magic, hdr.payload_len);
            return;
        }
        memcpy(buf, &hdr, sizeof(hdr));
        size_t pgot = 0;
        while (pgot < hdr.payload_len) {
            ssize_t n = read(fd, buf + sizeof(hdr) + pgot, hdr.payload_len - pgot);
            if (n <= 0) return;
            pgot += (size_t)n;
        }
        handle_uplink_packet(buf, sizeof(hdr) + hdr.payload_len);
    }
}

#ifdef __linux__

struct cp08_ffs_descriptors {
    struct usb_functionfs_descs_head_v2 header;
    uint32_t fs_count;
    uint32_t hs_count;
    struct {
        struct usb_interface_descriptor intf;
        struct usb_endpoint_descriptor_no_audio ep_in;
        struct usb_endpoint_descriptor_no_audio ep_out;
    } __attribute__((packed)) fs_descs, hs_descs;
} __attribute__((packed));

#define CP08_STR_INTERFACE "CP08 Streamer"

struct cp08_ffs_strings {
    struct usb_functionfs_strings_head header;
    struct {
        uint16_t code;
        const char str1[sizeof(CP08_STR_INTERFACE)];
    } __attribute__((packed)) lang0;
} __attribute__((packed));

static const struct cp08_ffs_descriptors g_ffs_descs = {
    .header = {
        .magic = FUNCTIONFS_DESCRIPTORS_MAGIC_V2,
        .flags = FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC,
        .length = sizeof(struct cp08_ffs_descriptors),
    },
    .fs_count = 3,
    .hs_count = 3,
    .fs_descs = {
        .intf = {
            .bLength = sizeof(struct usb_interface_descriptor),
            .bDescriptorType = USB_DT_INTERFACE,
            .bInterfaceNumber = 0,
            .bAlternateSetting = 0,
            .bNumEndpoints = 2,
            .bInterfaceClass = CP08_USB_IFACE_CLASS,
            .bInterfaceSubClass = CP08_USB_IFACE_SUBCLASS,
            .bInterfaceProtocol = CP08_USB_IFACE_PROTOCOL,
            .iInterface = 1,
        },
        .ep_in = {
            .bLength = sizeof(struct usb_endpoint_descriptor_no_audio),
            .bDescriptorType = USB_DT_ENDPOINT,
            .bEndpointAddress = 1 | USB_DIR_IN,
            .bmAttributes = USB_ENDPOINT_XFER_BULK,
            .wMaxPacketSize = 64,
        },
        .ep_out = {
            .bLength = sizeof(struct usb_endpoint_descriptor_no_audio),
            .bDescriptorType = USB_DT_ENDPOINT,
            .bEndpointAddress = 2 | USB_DIR_OUT,
            .bmAttributes = USB_ENDPOINT_XFER_BULK,
            .wMaxPacketSize = 64,
        },
    },
    .hs_descs = {
        .intf = {
            .bLength = sizeof(struct usb_interface_descriptor),
            .bDescriptorType = USB_DT_INTERFACE,
            .bInterfaceNumber = 0,
            .bAlternateSetting = 0,
            .bNumEndpoints = 2,
            .bInterfaceClass = CP08_USB_IFACE_CLASS,
            .bInterfaceSubClass = CP08_USB_IFACE_SUBCLASS,
            .bInterfaceProtocol = CP08_USB_IFACE_PROTOCOL,
            .iInterface = 1,
        },
        .ep_in = {
            .bLength = sizeof(struct usb_endpoint_descriptor_no_audio),
            .bDescriptorType = USB_DT_ENDPOINT,
            .bEndpointAddress = 1 | USB_DIR_IN,
            .bmAttributes = USB_ENDPOINT_XFER_BULK,
            .wMaxPacketSize = 512,
        },
        .ep_out = {
            .bLength = sizeof(struct usb_endpoint_descriptor_no_audio),
            .bDescriptorType = USB_DT_ENDPOINT,
            .bEndpointAddress = 2 | USB_DIR_OUT,
            .bmAttributes = USB_ENDPOINT_XFER_BULK,
            .wMaxPacketSize = 512,
        },
    },
};

static const struct cp08_ffs_strings g_ffs_strings = {
    .header = {
        .magic = FUNCTIONFS_STRINGS_MAGIC,
        .length = sizeof(struct cp08_ffs_strings),
        .str_count = 1,
        .lang_count = 1,
    },
    .lang0 = {
        .code = 0x0409,
        .str1 = CP08_STR_INTERFACE,
    },
};

static int bind_udc(const char *gadget_name, const char *udc_arg) {
    char udc_name[256] = {0};
    if (strcmp(udc_arg, "auto") == 0) {
        DIR *d = opendir("/sys/class/udc");
        if (!d) {
            perror("opendir(/sys/class/udc)");
            return -1;
        }
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (ent->d_name[0] != '.') {
                snprintf(udc_name, sizeof(udc_name), "%s", ent->d_name);
                break;
            }
        }
        closedir(d);
        if (udc_name[0] == '\0') {
            fprintf(stderr, "error: no UDC found under /sys/class/udc\n");
            return -1;
        }
    } else {
        snprintf(udc_name, sizeof(udc_name), "%s", udc_arg);
    }

    char path[256];
    snprintf(path, sizeof(path), "/sys/kernel/config/usb_gadget/%s/UDC", gadget_name);
    int fd = open(path, O_WRONLY);
    if (fd < 0) {
        perror("open(UDC)");
        return -1;
    }
    ssize_t n = write(fd, udc_name, strlen(udc_name));
    close(fd);
    if (n < 0) {
        perror("write(UDC)");
        return -1;
    }
    printf("bound gadget '%s' to UDC '%s'\n", gadget_name, udc_name);
    fflush(stdout);
    return 0;
}

static void unbind_udc(const char *gadget_name) {
    char path[256];
    snprintf(path, sizeof(path), "/sys/kernel/config/usb_gadget/%s/UDC", gadget_name);
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        /* ConfigFS expects a newline write to trigger UDC unbind */
        ssize_t rc = write(fd, "\n", 1);
        (void)rc;
        close(fd);
    }
}

static void sleep_us(unsigned int usec) {
    struct timespec ts = {
        .tv_sec = (time_t)(usec / 1000000u),
        .tv_nsec = (long)((usec % 1000000u) * 1000u),
    };
    (void)nanosleep(&ts, NULL);
}

static void *ep0_thread(void *arg) {
    int ep0 = *(int *)arg;
    struct usb_functionfs_event ev;
    struct pollfd pfd = { .fd = ep0, .events = POLLIN };
    while (!g_stop) {
        int pr = poll(&pfd, 1, 100);
        if (pr <= 0) continue;
        ssize_t n = read(ep0, &ev, sizeof(ev));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            if (errno == EBADF || g_stop) break;
            perror("read(ep0)");
            sleep_us(50000);
            continue;
        }
        if ((size_t)n < sizeof(ev)) continue;
        switch (ev.type) {
            case FUNCTIONFS_BIND:
                printf("EP0: BIND\n");
                break;
            case FUNCTIONFS_UNBIND:
                atomic_store(&g_usb_enabled, 0);
                printf("EP0: UNBIND\n");
                break;
            case FUNCTIONFS_ENABLE:
                atomic_store(&g_host_visible, 1);
                atomic_store(&g_need_show, 1);
                atomic_store(&g_usb_enabled, 1);
                printf("EP0: ENABLE (host configured)\n");
                break;
            case FUNCTIONFS_DISABLE:
                atomic_store(&g_usb_enabled, 0);
                printf("EP0: DISABLE\n");
                break;
            case FUNCTIONFS_SUSPEND:
                atomic_store(&g_usb_enabled, 0);
                printf("EP0: SUSPEND\n");
                break;
            case FUNCTIONFS_RESUME:
                /* Preserve user-selected g_host_visible across USB suspend/resume */
                atomic_store(&g_usb_enabled, 1);
                printf("EP0: RESUME\n");
                break;
            case FUNCTIONFS_SETUP: {
                /* Stall unsupported class/vendor EP0 requests per FunctionFS ABI */
                ssize_t stall_rc = (ev.u.setup.bRequestType & USB_DIR_IN)
                    ? read(ep0, NULL, 0)
                    : write(ep0, NULL, 0);
                (void)stall_rc;
                printf("EP0: SETUP stalled (bRequestType=0x%02x bRequest=0x%02x)\n",
                       ev.u.setup.bRequestType, ev.u.setup.bRequest);
                break;
            }
            default:
                printf("EP0: event type=%u\n", (unsigned)ev.type);
                break;
        }
        fflush(stdout);
    }
    return NULL;
}

static void *ep2_rx_thread(void *arg) {
    int ep2 = *(int *)arg;
    uint8_t buf[512];
    /*
     * Note: Linux FunctionFS does NOT implement .poll on ep1/ep2 (only ep0),
     * so read(ep2) blocks until a Bulk OUT packet arrives, UDC is unbound
     * (ESHUTDOWN), or SIGUSR1 interrupts it (EINTR without SA_RESTART).
     */
    while (!g_stop) {
        if (!atomic_load(&g_usb_enabled)) {
            sleep_us(50000);
            continue;
        }
        ssize_t n = read(ep2, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                if (g_stop) break;
                continue;
            }
            if (errno == EBADF || g_stop) {
                break;
            }
            if (errno != ESHUTDOWN && errno != ENODEV && errno != EPIPE) {
                perror("read(ep2)");
            }
            sleep_us(50000);
            continue;
        }
        if (n > 0) {
            handle_uplink_packet(buf, (size_t)n);
        }
    }
    atomic_store(&g_rx_exited, 1);
    return NULL;
}

static int run_ffs(
    const char *ffs_dir,
    const char *bind_udc_arg,
    int fps,
    bool enable_audio,
    bool audio_be,
    double freq_l,
    double freq_r
) {
    const char *gadget_name = getenv("CP08_GADGET_NAME");
    if (!gadget_name || gadget_name[0] == '\0') {
        gadget_name = "cp08";
    }
    bool bound_by_us = false;
    atomic_store(&g_rx_exited, 0);

    char path[256];
    snprintf(path, sizeof(path), "%s/ep0", ffs_dir);
    int ep0 = open(path, O_RDWR);
    if (ep0 < 0) {
        perror("open(ep0)");
        return 1;
    }
    if (write(ep0, &g_ffs_descs, sizeof(g_ffs_descs)) < 0) {
        perror("write(ffs_descs)");
        close(ep0);
        return 1;
    }
    if (write(ep0, &g_ffs_strings, sizeof(g_ffs_strings)) < 0) {
        perror("write(ffs_strings)");
        close(ep0);
        return 1;
    }

    /*
     * Open ep1/ep2 and launch EP0/EP2 worker threads BEFORE binding UDC so no
     * early BIND/ENABLE/SETUP event can be missed. Block SIGINT/SIGTERM in the
     * worker threads so Ctrl+C is always delivered to main() to interrupt a
     * blocking write(ep1) with EINTR.
     */
    snprintf(path, sizeof(path), "%s/ep1", ffs_dir);
    int ep1 = open(path, O_WRONLY);
    if (ep1 < 0) {
        perror("open(ep1)");
        close(ep0);
        return 1;
    }
    snprintf(path, sizeof(path), "%s/ep2", ffs_dir);
    int ep2 = open(path, O_RDONLY);
    if (ep2 < 0) {
        perror("open(ep2)");
        close(ep1);
        close(ep0);
        return 1;
    }

    uint16_t *fb = (uint16_t *)malloc(CP08_FRAME_BYTES);
    if (!fb) {
        fprintf(stderr, "error: malloc(%u) failed\n", CP08_FRAME_BYTES);
        close(ep2);
        close(ep1);
        close(ep0);
        return 1;
    }

    sigset_t block_set, old_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, SIGINT);
    sigaddset(&block_set, SIGTERM);
    (void)pthread_sigmask(SIG_BLOCK, &block_set, &old_set);

    pthread_t th_ep0, th_rx;
    if (pthread_create(&th_ep0, NULL, ep0_thread, &ep0) != 0) {
        (void)pthread_sigmask(SIG_SETMASK, &old_set, NULL);
        perror("pthread_create(ep0)");
        free(fb);
        close(ep2);
        close(ep1);
        close(ep0);
        return 1;
    }
    if (pthread_create(&th_rx, NULL, ep2_rx_thread, &ep2) != 0) {
        (void)pthread_sigmask(SIG_SETMASK, &old_set, NULL);
        perror("pthread_create(ep2)");
        g_stop = 1;
        (void)pthread_kill(th_ep0, SIGUSR1);
        pthread_join(th_ep0, NULL);
        free(fb);
        close(ep2);
        close(ep1);
        close(ep0);
        return 1;
    }
    (void)pthread_sigmask(SIG_SETMASK, &old_set, NULL);

    if (bind_udc_arg && bind_udc_arg[0] != '\0') {
        if (bind_udc(gadget_name, bind_udc_arg) != 0) {
            g_stop = 1;
            for (int tries = 0; tries < 50 && !atomic_load(&g_rx_exited); ++tries) {
                (void)pthread_kill(th_rx, SIGUSR1);
                sleep_us(20000);
            }
            (void)pthread_kill(th_ep0, SIGUSR1);
            pthread_join(th_rx, NULL);
            pthread_join(th_ep0, NULL);
            free(fb);
            close(ep2);
            close(ep1);
            close(ep0);
            return 1;
        }
        bound_by_us = true;
    }

    uint32_t seq = 0;
    uint32_t frame_idx = 0;
    const uint64_t frame_period_ns = 1000000000ULL / (uint64_t)(fps > 0 ? fps : 30);
    uint64_t next_frame_ns = monotonic_ns();
    cp08_audio_state_t aud = {
        .enabled = enable_audio,
        .big_endian = audio_be,
        .phase_l = 0.0,
        .phase_r = 0.0,
        .freq_l = freq_l,
        .freq_r = freq_r,
        .next_audio_ns = next_frame_ns,
        .audio_period_ns = 21333333ULL, /* 1024 samples @ 48 kHz */
    };

    printf("waiting for 08IT USB host (FunctionFS %s, gadget=%s, %d fps, audio=%s)\n",
           ffs_dir,
           gadget_name,
           fps,
           enable_audio ? (audio_be ? "PCM48-BE" : "PCM48-LE") : "off");
    fflush(stdout);

    while (!g_stop) {
        if (!atomic_load(&g_usb_enabled)) {
            sleep_us(20000);
            uint64_t reset_ns = monotonic_ns();
            next_frame_ns = reset_ns;
            aud.next_audio_ns = reset_ns;
            continue;
        }

        if (atomic_exchange(&g_need_show, 0)) {
            if (send_ctrl_pkt(ep1, true, &seq, CP08_CTRL_SHOW, 0) != 0) {
                atomic_store(&g_need_show, 1);
                sleep_us(50000);
                continue;
            }
            uint64_t reset_ns = monotonic_ns();
            next_frame_ns = reset_ns;
            aud.next_audio_ns = reset_ns;
        }

        if (maybe_send_audio(ep1, &seq, &aud) != 0) {
            sleep_us(50000);
            aud.next_audio_ns = monotonic_ns();
            continue;
        }

        uint64_t now = monotonic_ns();
        if (atomic_load(&g_host_visible) && now >= next_frame_ns) {
            render_test_frame(fb, frame_idx++);
            if (send_video_frame(ep1, true, &seq, fb, &aud) != 0) {
                sleep_us(50000);
                next_frame_ns = monotonic_ns();
                continue;
            }
            next_frame_ns += frame_period_ns;
            if (next_frame_ns + frame_period_ns < now) {
                next_frame_ns = now + frame_period_ns;
            }
        } else {
            sleep_us(1000);
        }
    }

    g_stop = 1;
    if (bound_by_us) {
        unbind_udc(gadget_name);
    }
    /* Retry SIGUSR1 until ep2_rx_thread exits to prevent lost-wakeup deadlock */
    for (int tries = 0; tries < 50 && !atomic_load(&g_rx_exited); ++tries) {
        (void)pthread_kill(th_rx, SIGUSR1);
        sleep_us(20000);
    }
    (void)pthread_kill(th_ep0, SIGUSR1);
    pthread_join(th_rx, NULL);
    pthread_join(th_ep0, NULL);
    free(fb);
    close(ep2);
    close(ep1);
    close(ep0);
    return 0;
}
#endif

static int run_loopback(
    const char *tx_path,
    const char *rx_path,
    uint32_t frames,
    uint32_t audio_chunks,
    bool audio_be,
    double freq_l,
    double freq_r
) {
    if (rx_path && rx_path[0] != '\0') {
        int rfd = open(rx_path, O_RDONLY);
        if (rfd < 0) {
            perror("open(rx_file)");
            return 1;
        }
        consume_uplink_stream(rfd);
        close(rfd);
    }

    int tfd = open(tx_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd < 0) {
        perror("open(tx_file)");
        return 1;
    }

    uint16_t *fb = (uint16_t *)malloc(CP08_FRAME_BYTES);
    if (!fb) {
        close(tfd);
        return 1;
    }

    uint32_t seq = 0;
    double phase_l = 0.0, phase_r = 0.0;

    if (send_ctrl_pkt(tfd, false, &seq, CP08_CTRL_SHOW, 0) != 0) {
        free(fb);
        close(tfd);
        return 1;
    }
    for (uint32_t f = 0; f < frames; ++f) {
        render_test_frame(fb, f);
        if (send_video_frame(tfd, false, &seq, fb, NULL) != 0) {
            free(fb);
            close(tfd);
            return 1;
        }
    }
    for (uint32_t a = 0; a < audio_chunks; ++a) {
        if (send_audio_sine_chunk(tfd, false, &seq, &phase_l, &phase_r, freq_l, freq_r, audio_be) != 0) {
            free(fb);
            close(tfd);
            return 1;
        }
    }
    if (send_ctrl_pkt(tfd, false, &seq, CP08_CTRL_PING, 0) != 0) {
        free(fb);
        close(tfd);
        return 1;
    }

    free(fb);
    close(tfd);
    printf("LOOPBACK_DONE frames=%u audio_chunks=%u rx_touch=%u rx_key=%u rx_enc=%u rx_status=%u\n",
           frames,
           audio_chunks,
           atomic_load(&g_rx_touch_cnt),
           atomic_load(&g_rx_key_cnt),
           atomic_load(&g_rx_enc_cnt),
           atomic_load(&g_rx_status_cnt));
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s --ffs /dev/ffs-cp08 [--bind-udc auto|<udc>] [--fps 30] [--no-audio] [--audio-be] [--audio-hz 440]\n"
        "  %s --loopback <tx_out.bin> [--rx <rx_in.bin>] [--frames 2] [--audio-chunks 2] [--audio-be]\n",
        prog, prog);
}

int main(int argc, char **argv) {
    const char *ffs_dir = NULL;
    const char *bind_udc_arg = NULL;
    const char *loopback_tx = NULL;
    const char *loopback_rx = NULL;
    int fps = 30;
    uint32_t frames = 2;
    uint32_t audio_chunks = 2;
    bool enable_audio = true;
    bool audio_be = false;
    double freq_l = 440.0;
    double freq_r = 554.36526; /* C#5 for stereo channel check */

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--ffs") == 0 && i + 1 < argc) {
            ffs_dir = argv[++i];
        } else if (strcmp(argv[i], "--bind-udc") == 0 && i + 1 < argc) {
            bind_udc_arg = argv[++i];
        } else if (strcmp(argv[i], "--fps") == 0 && i + 1 < argc) {
            fps = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--no-audio") == 0) {
            enable_audio = false;
        } else if (strcmp(argv[i], "--audio-be") == 0) {
            audio_be = true;
        } else if (strcmp(argv[i], "--audio-hz") == 0 && i + 1 < argc) {
            freq_l = atof(argv[++i]);
            freq_r = freq_l * 1.25992105;
        } else if (strcmp(argv[i], "--loopback") == 0 && i + 1 < argc) {
            loopback_tx = argv[++i];
        } else if (strcmp(argv[i], "--rx") == 0 && i + 1 < argc) {
            loopback_rx = argv[++i];
        } else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            frames = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--audio-chunks") == 0 && i + 1 < argc) {
            audio_chunks = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so blocking ep1/ep2 I/O interrupts cleanly */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
#ifdef __linux__
    sa.sa_handler = on_wake_signal;
    sigaction(SIGUSR1, &sa, NULL);
#endif

    if (loopback_tx) {
        return run_loopback(loopback_tx, loopback_rx, frames, audio_chunks, audio_be, freq_l, freq_r);
    }

#ifdef __linux__
    if (ffs_dir) {
        return run_ffs(ffs_dir, bind_udc_arg, fps, enable_audio, audio_be, freq_l, freq_r);
    }
#else
    (void)bind_udc_arg;
    (void)fps;
    (void)enable_audio;
    if (ffs_dir) {
        fprintf(stderr, "error: --ffs requires Linux FunctionFS (run on Radxa ZERO 3E)\n");
        return 2;
    }
#endif

    usage(argv[0]);
    return 2;
}
