/*
 * CP08 v1 Carlinkit CPC200-CCPA (AutoKit) bridge daemon for Radxa ZERO 3E.
 *
 * Architecture:
 *   [iPhone] -> [Carlinkit CPC200-CCPA (USB 3.0 Host, libusb-1.0)]
 *            -> H.264 Annex-B -> GStreamer HW pipeline (v4l2slh264dec + v4l2convert RGB16)
 *            -> PCM audio (16/24/44.1/48 kHz mono/stereo) -> linear 48 kHz stereo resampler
 *            -> CP08 v1 FunctionFS gadget (/dev/ffs-cp08) -> [08IT SH-4]
 *   [08IT SH-4] -> CP08 TOUCH / KEY / ENCODER -> AutoKit Touch / Command -> [Carlinkit]
 *
 * Build modes:
 *   - Portable (--self-test): no external dependencies, compiles on macOS/Linux.
 *   - Hardware (-DHAVE_CARLINKIT_HW): links libusb-1.0 + GStreamer 1.0 + gst-app-1.0
 *     on Radxa ZERO 3E (Armbian mainline Linux with rkvdec + rockchip-rga).
 */

#define _POSIX_C_SOURCE 200809L

#include "autokit_proto.h"
#include "cp08_proto.h"

#include <errno.h>
#include <math.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_CARLINKIT_HW
#include <fcntl.h>
#include <gst/app/gstappsink.h>
#include <gst/app/gstappsrc.h>
#include <gst/gst.h>
#include <libusb-1.0/libusb.h>
#include <pthread.h>
#endif

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* -------------------------------------------------------------------------
 * Portable AutoKit packet builders & CP08 uplink -> AutoKit translator
 * ------------------------------------------------------------------------- */

static size_t autokit_build_open(uint8_t *out, size_t cap, uint32_t w, uint32_t h, uint32_t fps) {
    if (cap < AUTOKIT_HDR_BYTES + sizeof(autokit_open_t)) return 0;
    autokit_hdr_t hdr;
    autokit_open_t body;
    autokit_init_hdr(&hdr, AUTOKIT_MSG_OPEN, (uint32_t)sizeof(body));
    body.width = w;
    body.height = h;
    body.fps = fps;
    body.format = 5U; /* H.264 Annex-B */
    body.packet_max = 49152U;
    body.ibox_version = 2U;
    body.phone_work_mode = 2U;
    memcpy(out, &hdr, sizeof(hdr));
    memcpy(out + sizeof(hdr), &body, sizeof(body));
    return sizeof(hdr) + sizeof(body);
}

static size_t autokit_build_cmd(uint8_t *out, size_t cap, uint32_t cmd) {
    if (cap < AUTOKIT_HDR_BYTES + 4U) return 0;
    autokit_hdr_t hdr;
    autokit_init_hdr(&hdr, AUTOKIT_MSG_COMMAND, 4U);
    memcpy(out, &hdr, sizeof(hdr));
    memcpy(out + sizeof(hdr), &cmd, sizeof(cmd));
    return sizeof(hdr) + 4U;
}

static size_t autokit_build_heartbeat(uint8_t *out, size_t cap) {
    if (cap < AUTOKIT_HDR_BYTES) return 0;
    autokit_hdr_t hdr;
    autokit_init_hdr(&hdr, AUTOKIT_MSG_HEARTBEAT, 0U);
    memcpy(out, &hdr, sizeof(hdr));
    return sizeof(hdr);
}

static size_t autokit_build_touch(
    uint8_t *out, size_t cap, uint32_t action, uint16_t x_px, uint16_t y_px
) {
    if (cap < AUTOKIT_HDR_BYTES + sizeof(autokit_touch_t)) return 0;
    autokit_hdr_t hdr;
    autokit_touch_t body;
    autokit_init_hdr(&hdr, AUTOKIT_MSG_TOUCH, (uint32_t)sizeof(body));
    body.action = action;
    body.x = autokit_scale_coord(x_px, CP08_SCREEN_W);
    body.y = autokit_scale_coord(y_px, CP08_SCREEN_H);
    body.flags = 0U;
    memcpy(out, &hdr, sizeof(hdr));
    memcpy(out + sizeof(hdr), &body, sizeof(body));
    return sizeof(hdr) + sizeof(body);
}

static size_t autokit_build_send_file(
    uint8_t *out, size_t cap, const char *remote_path, const void *content, uint32_t content_len
) {
    uint32_t name_len = (uint32_t)strlen(remote_path) + 1U; /* include NUL */
    uint32_t payload_len = 4U + name_len + 4U + content_len;
    if (cap < AUTOKIT_HDR_BYTES + payload_len) return 0;
    autokit_hdr_t hdr;
    autokit_init_hdr(&hdr, AUTOKIT_MSG_SEND_FILE, payload_len);
    size_t pos = 0;
    memcpy(out + pos, &hdr, sizeof(hdr));
    pos += sizeof(hdr);
    memcpy(out + pos, &name_len, 4U);
    pos += 4U;
    memcpy(out + pos, remote_path, name_len);
    pos += name_len;
    memcpy(out + pos, &content_len, 4U);
    pos += 4U;
    if (content_len > 0U) {
        memcpy(out + pos, content, content_len);
        pos += content_len;
    }
    return pos;
}

typedef void (*autokit_tx_fn)(const uint8_t *pkt, size_t len, void *user);

static void translate_cp08_uplink_to_autokit(
    const uint8_t *buf, size_t len, autokit_tx_fn tx_cb, void *user
) {
    if (!buf || len < CP08_HDR_BYTES || !tx_cb) return;
    cp08_hdr_t hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != CP08_MAGIC || CP08_HDR_BYTES + hdr.payload_len != len) return;

    const uint8_t *payload = buf + CP08_HDR_BYTES;
    uint8_t out[64];

    if (hdr.type == CP08_PKT_TOUCH && hdr.payload_len == sizeof(cp08_touch_t)) {
        cp08_touch_t t;
        memcpy(&t, payload, sizeof(t));
        uint32_t act;
        if (t.state == CP08_STATE_PUSH) act = AUTOKIT_TOUCH_DOWN;
        else if (t.state == CP08_STATE_REPEAT) act = AUTOKIT_TOUCH_MOVE;
        else if (t.state == CP08_STATE_RELEASE) act = AUTOKIT_TOUCH_UP;
        else return;
        size_t n = autokit_build_touch(out, sizeof(out), act, t.x, t.y);
        if (n > 0) tx_cb(out, n, user);
    } else if (hdr.type == CP08_PKT_KEY && hdr.payload_len == sizeof(cp08_key_t)) {
        cp08_key_t k;
        memcpy(&k, payload, sizeof(k));
        uint32_t cmd = 0;
        if (k.code == CP08_KEY_ENTER) {
            if (k.state == CP08_STATE_PUSH) cmd = AUTOKIT_CMD_SELECT_DOWN;
            else if (k.state == CP08_STATE_RELEASE) cmd = AUTOKIT_CMD_SELECT_UP;
        } else if (k.code == CP08_KEY_BACK && k.state == CP08_STATE_RELEASE) {
            cmd = AUTOKIT_CMD_BACK;
        } else if (k.state == CP08_STATE_PUSH || k.state == CP08_STATE_REPEAT) {
            if (k.code == CP08_KEY_DPAD_0 || k.code == CP08_KEY_DPAD_3) cmd = AUTOKIT_CMD_LEFT;
            else if (k.code == CP08_KEY_DPAD_1 || k.code == CP08_KEY_DPAD_2) cmd = AUTOKIT_CMD_RIGHT;
        }
        if (cmd != 0) {
            size_t n = autokit_build_cmd(out, sizeof(out), cmd);
            if (n > 0) tx_cb(out, n, user);
        }
    } else if (hdr.type == CP08_PKT_ENCODER && hdr.payload_len == sizeof(cp08_encoder_t)) {
        cp08_encoder_t e;
        memcpy(&e, payload, sizeof(e));
        if (e.code == CP08_ENC_MENU && e.direct != 0) {
            uint32_t cmd = (e.direct > 0) ? AUTOKIT_CMD_RIGHT : AUTOKIT_CMD_LEFT;
            uint32_t pulses = (e.pulse > 0U && e.pulse <= 16U) ? e.pulse : 1U;
            size_t n = autokit_build_cmd(out, sizeof(out), cmd);
            for (uint32_t i = 0; i < pulses && n > 0; ++i) {
                tx_cb(out, n, user);
            }
        }
    }
}

/* -------------------------------------------------------------------------
 * Portable linear PCM resampler -> 48 kHz 16-bit stereo (PCM48 for 08IT)
 * ------------------------------------------------------------------------- */

typedef struct {
    double frac_pos;
    int16_t prev_l;
    int16_t prev_r;
    bool has_prev;
    uint32_t last_rate;
    uint32_t last_ch;
} cp08_resampler_t;

static int16_t clamp_s16(double v) {
    if (v >= 32767.0) return 32767;
    if (v <= -32768.0) return -32768;
    return (int16_t)llround(v);
}

static size_t cp08_pcm_resample_to_48k(
    cp08_resampler_t *rs,
    const uint8_t *in_bytes,
    size_t in_len,
    uint32_t in_rate,
    uint32_t in_ch,
    uint8_t *out_bytes,
    size_t out_cap
) {
    if (!rs || !in_bytes || !out_bytes || in_rate == 0U || (in_ch != 1U && in_ch != 2U)) {
        return 0;
    }
    const size_t frame_bytes = (size_t)in_ch * 2U;
    const size_t in_frames = in_len / frame_bytes;
    if (in_frames == 0U) return 0;

    if (in_rate == 48000U && in_ch == 2U) {
        rs->frac_pos = 0.0;
        rs->has_prev = false;
        rs->last_rate = in_rate;
        rs->last_ch = in_ch;
        size_t copy = in_frames * 4U;
        if (copy > out_cap) copy = (out_cap / 4U) * 4U;
        memcpy(out_bytes, in_bytes, copy);
        return copy;
    }

    if (rs->last_rate != in_rate || rs->last_ch != in_ch) {
        rs->frac_pos = 0.0;
        rs->has_prev = false;
        rs->last_rate = in_rate;
        rs->last_ch = in_ch;
    }

    /*
     * 1-sample streaming linear interpolation:
     *   - index -1 is the previous chunk's last sample (prev_l / prev_r)
     *   - indices 0..in_frames-1 are the current chunk
     * Stopping at pos >= in_frames - 1 leaves frac_pos - in_frames in [-1, 0)
     * so the next chunk smoothly interpolates across prev -> in_next[0].
     */
    const double step = (double)in_rate / 48000.0;
    const double limit = (double)(in_frames - 1U);
    size_t out_pos = 0;
    bool cap_exhausted = false;

    while (rs->frac_pos < limit) {
        if (out_pos + 4U > out_cap) {
            cap_exhausted = true;
            break;
        }
        double pos = rs->frac_pos;
        int64_t idx = (int64_t)floor(pos);
        double alpha = pos - (double)idx;

        int16_t l0, r0, l1, r1;
        if (idx < 0) {
            l0 = rs->has_prev ? rs->prev_l : 0;
            r0 = rs->has_prev ? rs->prev_r : 0;
        } else {
            size_t u0 = (size_t)idx;
            if (u0 >= in_frames) u0 = in_frames - 1U;
            memcpy(&l0, in_bytes + u0 * frame_bytes, 2U);
            if (in_ch == 2U) memcpy(&r0, in_bytes + u0 * frame_bytes + 2U, 2U);
            else r0 = l0;
        }

        size_t u1 = (idx + 1 < 0) ? 0U : (size_t)(idx + 1);
        if (u1 >= in_frames) u1 = in_frames - 1U;
        memcpy(&l1, in_bytes + u1 * frame_bytes, 2U);
        if (in_ch == 2U) memcpy(&r1, in_bytes + u1 * frame_bytes + 2U, 2U);
        else r1 = l1;

        int16_t ol = clamp_s16((double)l0 + ((double)l1 - (double)l0) * alpha);
        int16_t or_ = clamp_s16((double)r0 + ((double)r1 - (double)r0) * alpha);
        memcpy(out_bytes + out_pos, &ol, 2U);
        memcpy(out_bytes + out_pos + 2U, &or_, 2U);
        out_pos += 4U;

        rs->frac_pos += step;
    }

    memcpy(&rs->prev_l, in_bytes + (in_frames - 1U) * frame_bytes, 2U);
    if (in_ch == 2U) memcpy(&rs->prev_r, in_bytes + (in_frames - 1U) * frame_bytes + 2U, 2U);
    else rs->prev_r = rs->prev_l;
    rs->has_prev = true;
    if (cap_exhausted) {
        /* Resync cleanly to chunk boundary instead of pushing frac_pos deep negative */
        rs->frac_pos = -1.0;
    } else {
        rs->frac_pos -= (double)in_frames;
        if (rs->frac_pos < -1.0) rs->frac_pos = -1.0;
    }
    return out_pos;
}

/* -------------------------------------------------------------------------
 * Portable --self-test (exercised by pytest on macOS and Linux)
 * ------------------------------------------------------------------------- */

typedef struct {
    uint32_t count;
    uint32_t last_type;
    uint32_t last_cmd;
    autokit_touch_t last_touch;
} self_test_sink_t;

static void self_test_tx_cb(const uint8_t *pkt, size_t len, void *user) {
    self_test_sink_t *s = (self_test_sink_t *)user;
    autokit_hdr_t hdr;
    if (len < sizeof(hdr)) return;
    memcpy(&hdr, pkt, sizeof(hdr));
    if (!autokit_validate_hdr(&hdr, 1024U)) return;
    s->count++;
    s->last_type = hdr.type;
    if (hdr.type == AUTOKIT_MSG_COMMAND && hdr.length == 4U) {
        memcpy(&s->last_cmd, pkt + sizeof(hdr), 4U);
    } else if (hdr.type == AUTOKIT_MSG_TOUCH && hdr.length == sizeof(autokit_touch_t)) {
        memcpy(&s->last_touch, pkt + sizeof(hdr), sizeof(autokit_touch_t));
    }
}

static int run_self_test(void) {
    uint8_t buf[128];
    size_t n = autokit_build_open(buf, sizeof(buf), CP08_SCREEN_W, CP08_SCREEN_H, 30U);
    if (n != AUTOKIT_HDR_BYTES + sizeof(autokit_open_t)) return 1;
    autokit_hdr_t hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (!autokit_validate_hdr(&hdr, 64U) || hdr.type != AUTOKIT_MSG_OPEN) return 2;

    uint32_t dpi = 160U;
    size_t nf = autokit_build_send_file(buf, sizeof(buf), "/tmp/screen_dpi", &dpi, sizeof(dpi));
    if (nf != AUTOKIT_HDR_BYTES + 4U + 16U + 4U + 4U) return 3;

    size_t nhb = autokit_build_heartbeat(buf, sizeof(buf));
    if (nhb != AUTOKIT_HDR_BYTES) return 4;

    /* Test CP08 -> AutoKit translation: TOUCH + ENTER + ENCODER */
    self_test_sink_t sink = {0};
    struct __attribute__((packed)) { cp08_hdr_t h; cp08_touch_t t; } tp = {
        .h = { CP08_MAGIC, CP08_PKT_TOUCH, 0, 1, sizeof(cp08_touch_t) },
        .t = { CP08_STATE_PUSH, 799, 240, 100 },
    };
    translate_cp08_uplink_to_autokit((const uint8_t *)&tp, sizeof(tp), self_test_tx_cb, &sink);
    if (sink.count != 1 || sink.last_type != AUTOKIT_MSG_TOUCH ||
        sink.last_touch.action != AUTOKIT_TOUCH_DOWN || sink.last_touch.x != 10000U ||
        sink.last_touch.y < 5000U || sink.last_touch.y > 5020U) {
        return 5;
    }

    struct __attribute__((packed)) { cp08_hdr_t h; cp08_key_t k; } kp = {
        .h = { CP08_MAGIC, CP08_PKT_KEY, 0, 2, sizeof(cp08_key_t) },
        .k = { CP08_KEY_BACK, CP08_STATE_RELEASE, 101 },
    };
    translate_cp08_uplink_to_autokit((const uint8_t *)&kp, sizeof(kp), self_test_tx_cb, &sink);
    if (sink.count != 2 || sink.last_type != AUTOKIT_MSG_COMMAND ||
        sink.last_cmd != AUTOKIT_CMD_BACK) {
        return 6;
    }

    struct __attribute__((packed)) { cp08_hdr_t h; cp08_encoder_t e; } ep = {
        .h = { CP08_MAGIC, CP08_PKT_ENCODER, 0, 3, sizeof(cp08_encoder_t) },
        .e = { CP08_ENC_MENU, -1, 3 },
    };
    translate_cp08_uplink_to_autokit((const uint8_t *)&ep, sizeof(ep), self_test_tx_cb, &sink);
    if (sink.count != 5 || sink.last_cmd != AUTOKIT_CMD_LEFT) return 7;

    /* Test resampler across 2 consecutive 16 kHz mono ramp chunks: verify
     * smooth interpolation across the chunk boundary (no sample-and-hold step). */
    cp08_resampler_t rs = {0};
    uint8_t in16_a[160 * 2];
    uint8_t in16_b[160 * 2];
    uint8_t out48_a[4096];
    uint8_t out48_b[4096];
    for (int i = 0; i < 160; ++i) {
        int16_t sa = (int16_t)(i * 90);
        int16_t sb = (int16_t)((160 + i) * 90);
        memcpy(in16_a + i * 2, &sa, 2);
        memcpy(in16_b + i * 2, &sb, 2);
    }
    size_t got16_a = cp08_pcm_resample_to_48k(&rs, in16_a, sizeof(in16_a), 16000U, 1U, out48_a, sizeof(out48_a));
    size_t got16_b = cp08_pcm_resample_to_48k(&rs, in16_b, sizeof(in16_b), 16000U, 1U, out48_b, sizeof(out48_b));
    if (got16_a != 477U * 4U || got16_b != 480U * 4U) return 8;
    int16_t last_a = 0, b0 = 0, b1 = 0, b2 = 0, b3 = 0;
    memcpy(&last_a, out48_a + got16_a - 4U, 2);
    memcpy(&b0, out48_b + 0U, 2);
    memcpy(&b1, out48_b + 4U, 2);
    memcpy(&b2, out48_b + 8U, 2);
    memcpy(&b3, out48_b + 12U, 2);
    /* Ramp slope is +90 per 16 kHz sample -> exactly +30 per 48 kHz output sample */
    if (last_a != 14280 || b0 != 14310 || b1 != 14340 || b2 != 14370 || b3 != 14400) return 9;

    /* Test 48 kHz fast-path resets resampler state for subsequent 16 kHz stream */
    uint8_t in48[16 * 4];
    memset(in48, 0, sizeof(in48));
    if (cp08_pcm_resample_to_48k(&rs, in48, sizeof(in48), 48000U, 2U, out48_a, sizeof(out48_a)) != sizeof(in48)) {
        return 10;
    }
    if (rs.last_rate != 48000U || rs.has_prev) return 11;

    /* Test 44.1 kHz stereo across 2 chunks (no boundary discontinuity) */
    uint8_t in44[441 * 4];
    for (int i = 0; i < 441; ++i) {
        int16_t s = (int16_t)(i * 20);
        memcpy(in44 + i * 4, &s, 2);
        memcpy(in44 + i * 4 + 2, &s, 2);
    }
    size_t got44_a = cp08_pcm_resample_to_48k(&rs, in44, sizeof(in44), 44100U, 2U, out48_a, sizeof(out48_a));
    size_t got44_b = cp08_pcm_resample_to_48k(&rs, in44, sizeof(in44), 44100U, 2U, out48_b, sizeof(out48_b));
    if (got44_a < 1900U || got44_a > 1936U || got44_b < 1900U || got44_b > 1936U ||
        (got44_a % 4U) != 0U || (got44_b % 4U) != 0U) {
        return 12;
    }

    /* Test small out_cap recovery: frac_pos must stay >= -1.0 (no negative drift) */
    uint8_t tiny[32];
    (void)cp08_pcm_resample_to_48k(&rs, in16_a, sizeof(in16_a), 16000U, 1U, tiny, sizeof(tiny));
    if (rs.frac_pos < -1.0) return 13;

    printf("AUTOKIT_SELF_TEST=PASS cmds=%u pcm16_out=%zu pcm44_out=%zu\n",
           sink.count, got16_b, got44_b);
    return 0;
}

#ifdef HAVE_CARLINKIT_HW
/* -------------------------------------------------------------------------
 * Hardware Radxa ZERO 3E path: GStreamer (rkvdec + rockchip-rga) & libusb
 * ------------------------------------------------------------------------- */

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static GstElement *build_hw_decoder_pipeline(
    GstElement **out_appsrc, GstElement **out_appsink, bool force_sw
) {
    const char *dec = force_sw ? "avdec_h264" : "v4l2slh264dec";
    const char *conv = force_sw ? "videoconvert" : "v4l2convert";
    if (!force_sw && !gst_element_factory_find("v4l2slh264dec")) {
        fprintf(stderr, "warn: v4l2slh264dec not found, falling back to avdec_h264\n");
        dec = "avdec_h264";
    }
    if (!force_sw && !gst_element_factory_find("v4l2convert")) {
        fprintf(stderr, "warn: v4l2convert not found, falling back to videoconvert\n");
        conv = "videoconvert";
    }

    char desc[512];
    snprintf(
        desc,
        sizeof(desc),
        "appsrc name=src is-live=false format=time "
        "caps=video/x-h264,stream-format=byte-stream,alignment=nal ! "
        "h264parse ! %s ! %s ! "
        "video/x-raw,format=RGB16,width=%u,height=%u ! "
        "appsink name=sink sync=false drop=false max-buffers=4",
        dec,
        conv,
        CP08_SCREEN_W,
        CP08_SCREEN_H
    );

    GError *err = NULL;
    GstElement *pipe = gst_parse_launch(desc, &err);
    if (!pipe) {
        fprintf(stderr, "error: gst_parse_launch failed: %s\n", err ? err->message : "unknown");
        if (err) g_error_free(err);
        return NULL;
    }
    *out_appsrc = gst_bin_get_by_name(GST_BIN(pipe), "src");
    *out_appsink = gst_bin_get_by_name(GST_BIN(pipe), "sink");
    printf("pipeline: %s ! %s -> RGB16 %ux%u\n", dec, conv, CP08_SCREEN_W, CP08_SCREEN_H);
    fflush(stdout);
    return pipe;
}

typedef struct {
    GstElement *appsrc;
    const char *path;
} feeder_ctx_t;

static void *h264_file_feeder(void *arg) {
    feeder_ctx_t *f = (feeder_ctx_t *)arg;
    FILE *fp = fopen(f->path, "rb");
    if (!fp) {
        perror("fopen(h264)");
        gst_app_src_end_of_stream(GST_APP_SRC(f->appsrc));
        return NULL;
    }
    uint8_t chunk[32768];
    size_t n;
    while (!g_stop && (n = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        GstBuffer *buf = gst_buffer_new_allocate(NULL, n, NULL);
        gst_buffer_fill(buf, 0, chunk, n);
        GstFlowReturn ret = gst_app_src_push_buffer(GST_APP_SRC(f->appsrc), buf);
        if (ret != GST_FLOW_OK) break;
    }
    fclose(fp);
    gst_app_src_end_of_stream(GST_APP_SRC(f->appsrc));
    return NULL;
}

static int run_h264_bench(const char *h264_path, bool force_sw) {
    gst_init(NULL, NULL);
    GstElement *appsrc = NULL, *appsink = NULL;
    GstElement *pipe = build_hw_decoder_pipeline(&appsrc, &appsink, force_sw);
    if (!pipe) return 1;

    if (gst_element_set_state(pipe, GST_STATE_PLAYING) == GST_STATE_CHANGE_FAILURE) {
        fprintf(stderr, "error: failed to start GStreamer pipeline\n");
        gst_object_unref(appsrc);
        gst_object_unref(appsink);
        gst_object_unref(pipe);
        return 1;
    }

    feeder_ctx_t fctx = { .appsrc = appsrc, .path = h264_path };
    pthread_t th;
    pthread_create(&th, NULL, h264_file_feeder, &fctx);

    uint64_t t0 = monotonic_ns();
    uint64_t first_frame_ns = 0;
    uint32_t frames = 0;
    size_t last_size = 0;

    while (!g_stop) {
        GstSample *sample = gst_app_sink_pull_sample(GST_APP_SINK(appsink));
        if (!sample) break;
        GstBuffer *buf = gst_sample_get_buffer(sample);
        if (buf) {
            GstMapInfo map;
            if (gst_buffer_map(buf, &map, GST_MAP_READ)) {
                last_size = map.size;
                if (frames == 0) first_frame_ns = monotonic_ns() - t0;
                frames++;
                gst_buffer_unmap(buf, &map);
            }
        }
        gst_sample_unref(sample);
    }

    uint64_t dt_ns = monotonic_ns() - t0;
    pthread_join(th, NULL);
    gst_element_set_state(pipe, GST_STATE_NULL);
    gst_object_unref(appsrc);
    gst_object_unref(appsink);
    gst_object_unref(pipe);

    double dt_s = (double)dt_ns / 1e9;
    double fps = dt_s > 0.0 ? (double)frames / dt_s : 0.0;
    printf("H264_BENCH_OK mode=%s frames=%u frame_bytes=%zu first_frame_ms=%.2f total_s=%.3f fps=%.2f\n",
           force_sw ? "SW" : "HW",
           frames,
           last_size,
           (double)first_frame_ns / 1e6,
           dt_s,
           fps);
    return (frames > 0 && last_size == CP08_FRAME_BYTES) ? 0 : 1;
}

static int probe_carlinkit_usb(void) {
    libusb_context *ctx = NULL;
    if (libusb_init(&ctx) != 0) {
        fprintf(stderr, "error: libusb_init failed\n");
        return 1;
    }
    libusb_device_handle *h = libusb_open_device_with_vid_pid(ctx, AUTOKIT_USB_VID, AUTOKIT_USB_PID_CCPA);
    if (!h) {
        h = libusb_open_device_with_vid_pid(ctx, AUTOKIT_USB_VID, AUTOKIT_USB_PID_ALT);
    }
    if (!h) {
        printf("Carlinkit CPC200-CCPA (%04x:%04x/%04x) not attached on USB Host.\n",
               AUTOKIT_USB_VID, AUTOKIT_USB_PID_CCPA, AUTOKIT_USB_PID_ALT);
        libusb_exit(ctx);
        return 1;
    }
    printf("Carlinkit CPC200-CCPA detected and opened successfully!\n");
    libusb_close(h);
    libusb_exit(ctx);
    return 0;
}
#endif

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s --self-test\n"
#ifdef HAVE_CARLINKIT_HW
        "  %s --bench-h264 <input.h264> [--sw]\n"
        "  %s --probe-carlinkit\n"
#endif
        , prog
#ifdef HAVE_CARLINKIT_HW
        , prog, prog
#endif
    );
}

int main(int argc, char **argv) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    bool self_test = false;
#ifdef HAVE_CARLINKIT_HW
    const char *bench_h264 = NULL;
    bool force_sw = false;
    bool probe_usb = false;
#endif

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
#ifdef HAVE_CARLINKIT_HW
        } else if (strcmp(argv[i], "--bench-h264") == 0 && i + 1 < argc) {
            bench_h264 = argv[++i];
        } else if (strcmp(argv[i], "--sw") == 0) {
            force_sw = true;
        } else if (strcmp(argv[i], "--probe-carlinkit") == 0) {
            probe_usb = true;
#endif
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (self_test) {
        return run_self_test();
    }
#ifdef HAVE_CARLINKIT_HW
    if (bench_h264) {
        return run_h264_bench(bench_h264, force_sw);
    }
    if (probe_usb) {
        return probe_carlinkit_usb();
    }
#endif

    usage(argv[0]);
    return 2;
}
