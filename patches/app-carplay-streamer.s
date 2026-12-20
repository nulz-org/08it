// Position-independent SH-4 CarPlay USB 2.0 HS Bulk client (CP08 v1)
// targeting X2J92044 APP.BIN (SH7770 / SH-4A, VxWorks, little-endian).
//
// Layer 2 ABI v2.0 plugin header (+0x00..+0x1F, at CARPLAY_VA = 0x0A0EEC00):
//   +0x00  magic = 0x38305043 ("CP08")
//   +0x04  abi_version = 0x00020000
//   +0x08  install(r4=warm_flag) -> r0 (0 OK / -1 err)
//   +0x0C  restore(r4=warm_flag) -> r0 (0 OK / -1 busy)
//   +0x10  tick_20ms = 0x00000000 (dedicated CP08_RX task)
//   +0x14  ctrl_cmd(r4=cmd, r5=arg0, r6=arg1) -> r0
//   +0x18  state_va = 0x0A00E500 (CARPLAY_STATE_VA, 4 KiB static BSS)
//   +0x1C  reserved = 0x00000000
//
// Fixed PIC entry table (+0x20 onward; body [0x20:] is 100% PIC):
//   +0x20 (+0x00)  cp08_apply_packet(ctx=r4, pkt=r5, pkt_len=r6) -> 0 OK / -1 err
//   +0x24 (+0x04)  cp08_touch_hook(state=r4, x=r5, y=r6) -> 0 consumed or chain
//   +0x28 (+0x08)  cp08_sw_hook(raw_msg=r4, out_evt=r5) -> 0 consumed or chain
//   +0x2C (+0x0C)  cp08_set_visible(ctx=r4, visible=r5) -> 0 OK
//   +0x30 (+0x10)  cp08_usb_init(ep0_pipe=r4) -> 0 OK / -1 err
//   +0x34 (+0x14)  cp08_usb_insert(drv_num=r4) -> 0 OK
//   +0x38 (+0x18)  cp08_usb_remove(drv_num=r4) -> 0 OK
//   +0x3C (+0x1C)  cp08_sync_impose(ctx=r4) -> 0 OK
//   +0x40 (+0x20)  cp08_usb_cb(cb_arg=r4, status=r5, req_id=r6, actual=r7) -> msgQSend
//   +0x44 (+0x24)  cp08_worker_step(ctx=r4) -> 0 idle / 1 rx pkt / -1 err
//   +0x48 (+0x28)  cp08_worker_loop(ctx=r4) -> runs until ctx->stop_flag != 0
//   +0x4C (+0x2C)  cp08_install(ctx=r4) -> allocates buffers, hooks, registers USB
//   +0x50 (+0x30)  cp08_uninstall(ctx=r4) -> stops worker, restores hooks, frees all
//   +0x54 (+0x34)  cp08_noop() -> 0
//   +0x68 (+0x48)  cp08_ctx_ptr_slot (.long 0x00000000, written at runtime by install)
//
// Context layout (`cp08_ctx`, 0x300 = 768 bytes, 4-byte aligned):
//   +0x00  magic (0x38305043)          +0x40  usb_connected
//   +0x04  visible (0|1)               +0x44  usb_iface
//   +0x08  impose_active (0|1)         +0x48  usb_pipe_in
//   +0x0C  back_buf_idx (0|1)          +0x4C  usb_pipe_out
//   +0x10  fb0 (32-B aligned, 0xbb800) +0x50  rx_msgq
//   +0x14  fb1 (32-B aligned, 0xbb800) +0x54  tx_msgq
//   +0x18  rx_buf (32-B aligned, 64K)  +0x58  worker_tid
//   +0x1C  rx_frames                   +0x5C  stop_flag
//   +0x20  audio_fmt (0|7|8|9)         +0x60  tx_seq
//   +0x24  audio_buf_idx (0|1)         +0x64  entry_base (module_base + 0x20)
//   +0x28  last_touch_x                +0x68  orig_touch_fn (chained)
//   +0x2C  last_touch_y                +0x6C  orig_sw_fn (chained)
//   +0x30  back_repeat_cnt             +0x70  usb_drv_num (-1 if uninstalled)
//   +0x34  back_long_fired             +0x74  err_count
//   +0x38  tx_head (0..15)             +0x78  usb_sem (semMCreate)
//   +0x3C  tx_tail (0..15)             +0x7C  worker_exited (0|1)
//   +0x80..+0xB3  dsp_req[52]          +0xB4  fb0_raw (OSM_Malloc ptr)
//   +0xB8  fb1_raw                     +0xBC  rx_buf_raw
//   +0xC0..+0xCF  task_name ("CP08_RX\0")
//   +0xD0..+0xDB  cb_reply[12]         +0xDC  tx_req_id
//   +0xE0  state_sem (semMCreate)      +0xE4  frame_in_progress (0|1)
//   +0xE8  rx_in_flight (0|1)          +0xEC  rx_req_id
//   +0x100..+0x2FF  tx_ring[16 x 32 B]

cp08_plugin_header:
.long 0x38305043
.long 0x00020000
.long cp08_l2_install
.long cp08_l2_restore
.long 0x00000000
.long cp08_l2_ctrl_cmd
.long 0x0A00E500
.long 0x00000000

entry_table:
bra cp08_apply_packet
nop
bra cp08_touch_hook
nop
bra cp08_sw_hook
nop
bra cp08_set_visible
nop
bra cp08_usb_init
nop
bra cp08_usb_insert
nop
bra cp08_usb_remove
nop
bra cp08_sync_impose
nop
bra cp08_usb_cb
nop
bra cp08_worker_step
nop
bra cp08_worker_loop
nop
bra cp08_install
nop
bra cp08_uninstall
nop

// +0x34: stub returning 0 for required VxWorks I/O driver callbacks
cp08_noop:
rts
mov #0x0,r0

// +0x38: PIC helper returning module_base in r0
get_module_base:
mova cp08_ctx_ptr_slot,r0
rts
add #-0x48,r0

.align 4
// +0x40: PIC helper returning *(cp08_ctx_ptr_slot) in r0
get_ctx_ptr:
mov.l cp08_ctx_ptr_slot,r0
rts
nop

.align 4
// +0x48: runtime pointer to cp08_ctx (written by cp08_install)
cp08_ctx_ptr_slot:
.long 0x00000000

// ---------------------------------------------------------------------------
// Internal helper: cp08_enq_uplink(ctx=r4, type=r5, plen=r6, w0=r7,
//                                  w1=@(0,r15), w2=@(4,r15), w3=@(8,r15))
// Protected by taskLock/taskUnlock so touch, switch, and worker tasks can
// enqueue concurrently without corrupting tx_head or tx_seq.
// Returns 0 on success, -1 if ring is full.
// ---------------------------------------------------------------------------
cp08_enq_uplink:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r8
mov r5,r9
mov r6,r10
mov r7,r11
mov.l fn_task_lock,r1
jsr @r1
nop
mov.l @(0x38,r8),r1
mov r1,r2
add #0x1,r2
mov #0xf,r0
and r0,r2
mov.l @(0x3c,r8),r3
cmp/eq r2,r3
bt enq_full
// slot = ctx + 0x100 + (tx_head << 5)
mov r1,r0
shll2 r0
shll2 r0
shll r0
mov.l c_ring_off,r3
add r3,r0
add r8,r0
// header: magic, (flags<<16)|type, seq++, payload_len
mov.l c_cp08_magic,r3
mov.l r3,@(0x0,r0)
mov.l r9,@(0x4,r0)
mov r8,r3
add #0x60,r3
mov.l @r3,r1
mov.l r1,@(0x8,r0)
add #0x1,r1
mov.l r1,@r3
mov.l r10,@(0xc,r0)
// payload words w0, w1, w2, and optional w3 (caller args sit at r15 + 0x18)
mov.l r11,@(0x10,r0)
mov.l @(0x18,r15),r1
mov.l r1,@(0x14,r0)
mov.l @(0x1c,r15),r1
mov.l r1,@(0x18,r0)
mov #0x10,r1
cmp/eq r1,r10
bf enq_commit
mov.l @(0x20,r15),r1
mov.l r1,@(0x1c,r0)
enq_commit:
mov.l r2,@(0x38,r8)
mov #0x0,r12
bra enq_unlock
nop
enq_full:
mov #-0x1,r12
enq_unlock:
mov.l fn_task_unlock,r1
jsr @r1
nop
mov r12,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// ---------------------------------------------------------------------------
// Internal helper: cp08_enq_status(ctx=r4)
// Enqueues CP08_PKT_STATUS(visible, impose_active, audio_fmt, rx_frames).
// ---------------------------------------------------------------------------
cp08_enq_status:
mov.l r8,@-r15
sts.l PR,@-r15
mov r4,r8
add #-0xc,r15
mov.l @(0x8,r8),r0
mov.l r0,@(0x0,r15)
mov.l @(0x20,r8),r0
mov.l r0,@(0x4,r15)
mov.l @(0x1c,r8),r0
mov.l r0,@(0x8,r15)
mov r8,r4
mov.l c_pkt_status_1,r5
mov #0x10,r6
mov.l @(0x4,r8),r7
bsr cp08_enq_uplink
nop
add #0xc,r15
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

// ---------------------------------------------------------------------------
// Internal helper: cp08_read_impose() -> 0 or 1 in r0
// Reads live ImposeMgr active count at *(*0x09fe670c + 0x14).
// ---------------------------------------------------------------------------
cp08_read_impose:
mov.l c_impose_mgr_ptr,r0
mov.l @r0,r1
mov #0x0,r0
tst r1,r1
bt read_imp_done
mov.l @(0x14,r1),r2
tst r2,r2
bt read_imp_done
mov #0x1,r0
read_imp_done:
rts
nop

// ---------------------------------------------------------------------------
// Internal helpers: state_sem lock/unlock (ctx=r4, preserves r0..r3 via stack?
// No, caller passes ctx in r4; only touches r0, r1, r4, r5).
// ---------------------------------------------------------------------------
cp08_state_lock:
sts.l PR,@-r15
mov.l c_state_sem_off,r0
add r4,r0
mov.l @r0,r4
tst r4,r4
bt slock_done
mov #-0x1,r5
mov.l fn_sem_take_1,r1
jsr @r1
nop
slock_done:
lds.l @r15+,PR
rts
nop

cp08_state_unlock:
sts.l PR,@-r15
mov.l c_state_sem_off,r0
add r4,r0
mov.l @r0,r4
tst r4,r4
bt sunlock_done
mov.l fn_sem_give_1,r1
jsr @r1
nop
sunlock_done:
lds.l @r15+,PR
rts
nop

// ---------------------------------------------------------------------------
// Internal helper: cp08_dsp_stop_locked(ctx=r4)
// Stops IOM_Dsp decode and clears audio_fmt under state_sem so cp08_usb_remove,
// ctrl_audio_stop, and cp08_uninstall never race pkt_audio.
// ---------------------------------------------------------------------------
cp08_dsp_stop_locked:
mov.l r8,@-r15
sts.l PR,@-r15
mov r4,r8
bsr cp08_state_lock
nop
mov.l @(0x20,r8),r0
tst r0,r0
bt dsp_stop_unlock
mov #0x0,r4
mov #0x0,r5
mov.l fn_dsp_stop_0,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x20,r8)
dsp_stop_unlock:
mov r8,r4
bsr cp08_state_unlock
nop
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

// ---------------------------------------------------------------------------
// +0x1C: cp08_sync_impose(ctx=r4)
// Polls ImposeMgr active count and updates Plane 3 clipping window
// (h=400 when OSD active, h=480 when idle) under state_sem.
// ---------------------------------------------------------------------------
cp08_sync_impose:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
bsr cp08_state_lock
nop
bsr cp08_read_impose
nop
mov r0,r9
mov.l @(0x8,r8),r0
cmp/eq r0,r9
bt sync_done
mov.l r9,@(0x8,r8)
// Only touch Plane 3 window while CarPlay overlay is visible
mov.l @(0x4,r8),r0
tst r0,r0
bt sync_done
mov.l c_screen_h,r0
tst r9,r9
bt sync_set_win
mov.l c_impose_h,r0
sync_set_win:
add #-0x4,r15
mov.l r0,@r15
mov #0x3,r4
mov #0x0,r5
mov #0x0,r6
mov.l c_screen_w,r7
mov.l fn_du_set_win,r1
jsr @r1
nop
add #0x4,r15
sync_done:
mov r8,r4
bsr cp08_state_unlock
nop
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #0x0,r0

// ---------------------------------------------------------------------------
// +0x0C: cp08_set_visible(ctx=r4, visible=r5)
// Mutex-guarded Plane 1 <-> Plane 3 swap in Slot 1 using xglDispLayer and
// live ImposeMgr polling so OSD bars are never covered on show.
// Re-programs private Plane 3 registers (0xFFF80400..0xFFF8043C) on show
// without unsynchronized DS1PR writes, surviving MDP_ctrl cold-boot overwrite
// (0x0824037c) and SFL1 --stage-only, and refuses to steal Plane 3 if visible.
// ---------------------------------------------------------------------------
cp08_set_visible:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
mov #0x0,r9
tst r5,r5
bt vis_norm
mov #0x1,r9
vis_norm:
mov r8,r4
bsr cp08_state_lock
nop
mov.l @(0x4,r8),r0
cmp/eq r0,r9
bt vis_done_near
tst r9,r9
bt vis_hide_near
// Guard under state_sem: never show Plane 3 after USB disconnect
mov r8,r1
add #0x40,r1
mov.l @r1,r0
tst r0,r0
bt vis_done_near
// Refuse to steal Plane 3 if already visible (e.g. SFL1 update HUD active)
mov #0x3,r4
mov.l fn_du_is_vis,r1
jsr @r1
nop
tst r0,r0
bf vis_done_near
// Program private Plane 3 register bank without touching DS1PR
mov #0x3,r4
mov #0x2,r5
mov.l fn_du_set_cmode,r1
jsr @r1
nop
mov #0x3,r4
mov.l @(0x10,r8),r5
mov.l @(0x14,r8),r6
mov #0x0,r7
mov.l fn_du_set_bufs,r1
jsr @r1
nop
mov #0x3,r4
mov.l c_screen_w,r5
mov.l c_screen_h,r6
mov.l fn_du_set_stride,r1
jsr @r1
nop
mov.l c_du_p3_off38,r1
mov #0x0,r0
mov.l r0,@r1
mov #0x3,r4
mov #0x0,r5
mov #0x0,r6
mov.l fn_du_set_pos_v,r1
jsr @r1
nop
// Resync back_buf_idx to opposite of hardware active buffer & clear frame_in_progress
mov #0x3,r4
mov.l fn_du_get_act_v,r1
jsr @r1
nop
xor #0x1,r0
mov.l r0,@(0xc,r8)
mov.l c_vis_fprog_off,r1
add r8,r1
mov #0x0,r0
mov.l r0,@r1
mov.l r9,@(0x4,r8)
// Show: refresh live ImposeMgr state before setting Plane 3 clipping window
bsr cp08_read_impose
nop
mov.l r0,@(0x8,r8)
mov r0,r1
mov.l c_screen_h,r0
tst r1,r1
bt vis_win_ready
mov.l c_impose_h,r0
vis_win_ready:
add #-0x4,r15
mov.l r0,@r15
mov #0x3,r4
mov #0x0,r5
mov #0x0,r6
mov.l c_screen_w,r7
mov.l fn_du_set_win,r1
jsr @r1
nop
add #0x4,r15
mov #0x1,r4
mov #0x3,r5
mov.l fn_xgl_swap_layer,r1
jsr @r1
nop
mov #0x3,r4
mov #0x1,r5
mov.l fn_xgl_disp_layer,r1
jsr @r1
nop
vis_done_near:
bra vis_done
nop
vis_hide_near:
// Hide: disable Plane 3 via mutex-safe xglDispLayer, then restore Plane 1
mov.l r9,@(0x4,r8)
mov #0x3,r4
mov #0x0,r5
mov.l fn_xgl_disp_layer,r1
jsr @r1
nop
mov #0x1,r4
mov #0x3,r5
mov.l fn_xgl_swap_layer,r1
jsr @r1
nop
vis_done:
mov r8,r4
bsr cp08_state_unlock
nop
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #0x0,r0

.align 4
c_ring_off:
.long 0x00000100
c_cp08_magic:
.long 0x38305043
c_pkt_status_1:
.long 0x00000104
c_impose_mgr_ptr:
.long 0x09FE670C
c_state_sem_off:
.long 0x000000E0
c_vis_fprog_off:
.long 0x000000E4
c_du_p3_off38:
.long 0xFFF80438
c_screen_w:
.long 0x00000320
c_screen_h:
.long 0x000001E0
c_impose_h:
.long 0x00000190
fn_task_lock:
.long 0x0936F160
fn_task_unlock:
.long 0x0936F1E0
fn_sem_take_1:
.long 0x092E6800
fn_sem_give_1:
.long 0x092E65E0
fn_du_is_vis:
.long 0x080B6808
fn_du_set_cmode:
.long 0x080B72C0
fn_du_set_bufs:
.long 0x080B72E0
fn_du_set_stride:
.long 0x080B735C
fn_du_set_pos_v:
.long 0x080B6950
fn_du_get_act_v:
.long 0x080B7340
fn_du_set_win:
.long 0x080B6A4C
fn_xgl_disp_layer:
.long 0x08022308
fn_xgl_swap_layer:
.long 0x080223AC
fn_dsp_stop_0:
.long 0x0846089C

// ---------------------------------------------------------------------------
// +0x00: cp08_apply_packet(ctx=r4, pkt=r5, pkt_len=r6)
// Validates and applies one downlink CP08 packet (VIDEO_RECT, AUDIO_PCM, CTRL).
// Returns 0 on success, -1 on validation or DSP error.
// ---------------------------------------------------------------------------
cp08_apply_packet:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r4,r8
mov r5,r9
mov r6,r10
tst r8,r8
bt pkt_err_near
tst r9,r9
bt pkt_err_near
mov #0x10,r0
cmp/hs r0,r10
bf pkt_err_near
mov.l c_max_pkt_len,r0
cmp/hi r0,r10
bt pkt_err_near
mov.l @r9,r0
mov.l c_magic_pkt,r1
cmp/eq r0,r1
bf pkt_err_near
mov.l @(0xc,r9),r11
mov r11,r0
add #0x10,r0
cmp/eq r0,r10
bf pkt_err_near
// r11 = payload_len, r12 = type (u16), r13 = flags (u16)
mov.w @(0x4,r9),r0
extu.w r0,r12
mov.w @(0x6,r9),r0
extu.w r0,r13
mov #0x1,r0
cmp/eq r0,r12
bt pkt_video
mov #0x2,r0
cmp/eq r0,r12
bt pkt_audio_tramp
mov #0x3,r0
cmp/eq r0,r12
bt pkt_ctrl_tramp
pkt_err_near:
bra pkt_err
nop
pkt_audio_tramp:
bra pkt_audio
nop
pkt_ctrl_tramp:
bra pkt_ctrl
nop

// --- CP08_PKT_VIDEO_RECT (0x0001) ---
pkt_video:
mov #0xa,r0
cmp/hs r0,r11
bf pkt_err_near
mov r9,r1
add #0x10,r1
mov.w @r1,r0
extu.w r0,r2
mov.w @(0x2,r1),r0
extu.w r0,r3
mov.w @(0x4,r1),r0
extu.w r0,r12
mov.w @(0x6,r1),r0
extu.w r0,r14
// Validate w > 0, h > 0, x + w <= 800, y + h <= 480
tst r12,r12
bt pkt_err_near
tst r14,r14
bt pkt_err_near
mov r2,r0
add r12,r0
mov.l c_vid_w,r1
cmp/hi r1,r0
bt pkt_err_near
mov r3,r0
add r14,r0
mov.l c_vid_h,r1
cmp/hi r1,r0
bt pkt_err_near
// Validate w * h * 2 == payload_len - 8
mul.l r12,r14
sts MACL,r0
shll r0
mov r11,r1
add #-0x8,r1
cmp/eq r0,r1
bf pkt_err_near
// On start of a new frame (frame_in_progress == 0), sync back_buf_idx from
// hardware DU_getActiveBufIdx(3) ^ 1 so async VSYNC coalescing can never
// desynchronize software back_buf_idx from the live displayed buffer.
mov.l c_frame_prog_off,r0
add r8,r0
mov.l @r0,r1
tst r1,r1
bf vid_buf_synced
mov.l r2,@-r15
mov.l r3,@-r15
mov #0x3,r4
mov.l fn_du_get_active_1,r1
jsr @r1
nop
xor #0x1,r0
mov.l r0,@(0xc,r8)
mov.l c_frame_prog_off,r0
add r8,r0
mov #0x1,r1
mov.l r1,@r0
mov.l @r15+,r3
mov.l @r15+,r2
vid_buf_synced:
// Select back buffer: fb0 if back_buf_idx == 0 else fb1
mov.l @(0xc,r8),r0
tst r0,r0
bt vid_use_fb0
mov.l @(0x14,r8),r10
bra vid_have_fb
nop
vid_use_fb0:
mov.l @(0x10,r8),r10
vid_have_fb:
tst r10,r10
bt pkt_err_near
// Fast path when x == 0 && w == 800: single contiguous memcpy
tst r2,r2
bf vid_slow_copy
mov.l c_vid_w,r0
cmp/eq r0,r12
bf vid_slow_copy
// dst = back_buf + y * 1600; src = pkt + 24; len = h * 1600
mov.l c_row_bytes,r0
mul.l r3,r0
sts MACL,r4
add r10,r4
mov r9,r5
add #0x18,r5
mul.l r14,r0
sts MACL,r6
mov.l fn_memcpy_1,r1
jsr @r1
nop
bra vid_check_eof
nop

// General sub-rectangle copy (row by row)
vid_slow_copy:
// r11 = dst_row = back_buf + y * 1600 + x * 2
mov.l c_row_bytes,r0
mul.l r3,r0
sts MACL,r11
add r10,r11
mov r2,r0
shll r0
add r0,r11
// r9 = src_row = pkt + 24; r12 = row_copy_bytes = w * 2; r14 = rows left
add #0x18,r9
shll r12
vid_row_loop:
mov r11,r4
mov r9,r5
mov r12,r6
mov.l fn_memcpy_1,r1
jsr @r1
nop
mov.l c_row_bytes,r0
add r0,r11
add r12,r9
dt r14
bf vid_row_loop

vid_check_eof:
mov #0x1,r0
tst r0,r13
bt pkt_ok_near
// Flush back_buf, VSYNC swap Plane 3, flip back_buf_idx, rx_frames++, sync impose
mov #0x1,r4
mov r10,r5
mov.l c_frame_bytes,r6
mov.l fn_cache_flush,r1
jsr @r1
nop
mov #0x3,r4
mov.l fn_du_swap,r1
jsr @r1
nop
mov.l @(0xc,r8),r0
xor #0x1,r0
mov.l r0,@(0xc,r8)
mov.l c_frame_prog_off,r0
add r8,r0
mov #0x0,r1
mov.l r1,@r0
mov.l @(0x1c,r8),r0
add #0x1,r0
mov.l r0,@(0x1c,r8)
mov r8,r4
bsr cp08_sync_impose
nop
pkt_ok_near:
bra pkt_ok
nop

.align 4
c_max_pkt_len:
.long 0x0000FE00
c_magic_pkt:
.long 0x38305043
c_vid_w:
.long 0x00000320
c_vid_h:
.long 0x000001E0
c_row_bytes:
.long 0x00000640
c_frame_bytes:
.long 0x000BB800
c_frame_prog_off:
.long 0x000000E4
fn_memcpy_1:
.long 0x093381E0
fn_cache_flush:
.long 0x092E2560
fn_du_swap:
.long 0x080B70D4
fn_du_get_active_1:
.long 0x080B7340

// --- CP08_PKT_AUDIO_PCM (0x0002) ---
pkt_audio:
mov #0x8,r0
cmp/hs r0,r11
bt audio_len_ok
audio_err_near:
bra pkt_err
nop
audio_len_ok:
// r12 = pcm_len = payload_len - 4; require <= 0x8000 and 4-byte multiple
mov r11,r12
add #-0x4,r12
mov.l c_max_pcm,r0
cmp/hi r0,r12
bt audio_err_near
mov r12,r0
tst #0x3,r0
bf audio_err_near
// r13 = audio format (7=PCM32, 8=PCM44, 9=PCM48)
mov r9,r1
add #0x10,r1
mov.w @r1,r13
extu.w r13,r13
mov #0x7,r0
cmp/hs r0,r13
bf audio_err_near
mov #0x9,r0
cmp/hi r0,r13
bt audio_err_near
// Serialize IOM_Dsp state with cp08_usb_remove/ctrl_audio_stop under state_sem
mov r8,r4
bsr cp08_state_lock
nop
mov r8,r1
add #0x40,r1
mov.l @r1,r0
tst r0,r0
bt audio_err_unlock
// Start or reconfigure IOM_Dsp if format changed
mov.l @(0x20,r8),r0
cmp/eq r0,r13
bt audio_copy
tst r0,r0
bt audio_start_new
mov #0x0,r4
mov #0x0,r5
mov.l fn_dsp_stop_1,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x20,r8)
audio_start_new:
// Zero 52-byte req at ctx + 0x80 and set u16 at +0x88 = format
mov r8,r4
add #0x7f,r4
add #0x1,r4
mov #0x0,r5
mov #0x34,r6
mov.l fn_memset_1,r1
jsr @r1
nop
mov r8,r4
add #0x7f,r4
add #0x1,r4
mov r13,r0
mov.w r0,@(0x8,r4)
mov.l fn_dsp_start,r1
jsr @r1
nop
tst r0,r0
bf audio_err_unlock
// Clear IOM_Dsp reply taskId (0x0d32a0b8) so 0x08467580 skips OSM_MsgSend
// to our raw taskSpawn worker instead of logging errors 47x/sec.
mov.l c_dsp_reply_tid,r1
mov #0x0,r0
mov.l r0,@r1
mov.l r13,@(0x20,r8)
mov #0x0,r0
mov.l r0,@(0x24,r8)
audio_copy:
// Select ping-pong buffer: 0x0d31a09c (idx 0) or 0x0d32209c (idx 1)
mov.l @(0x24,r8),r14
mov.l c_dsp_buf0,r10
tst r14,r14
bt audio_buf_ready
mov.l c_max_pcm,r0
add r0,r10
audio_buf_ready:
mov r10,r4
mov r9,r5
add #0x14,r5
mov r12,r6
mov.l fn_memcpy_2,r1
jsr @r1
nop
// Flush D-cache for CXD_DSP DMA coherence before requestWriteStream
mov #0x1,r4
mov r10,r5
mov r12,r6
mov.l fn_cache_flush_2,r1
jsr @r1
nop
mov r14,r4
mov r12,r5
mov.l fn_dsp_write,r1
jsr @r1
nop
tst r0,r0
bf audio_err_unlock
mov r14,r0
xor #0x1,r0
mov.l r0,@(0x24,r8)
mov r8,r4
bsr cp08_state_unlock
nop
bra pkt_ok
nop
audio_err_unlock:
mov r8,r4
bsr cp08_state_unlock
nop
bra pkt_err
nop

// --- CP08_PKT_CTRL (0x0003) ---
pkt_ctrl:
mov #0x8,r0
cmp/eq r0,r11
bf pkt_err
mov r9,r1
add #0x10,r1
mov.l @r1,r0
cmp/eq #0x1,r0
bt ctrl_show
cmp/eq #0x2,r0
bt ctrl_hide
cmp/eq #0x3,r0
bt ctrl_audio_stop
cmp/eq #0x4,r0
bt ctrl_ping
bra pkt_err
nop

ctrl_show:
mov r8,r4
mov #0x1,r5
bsr cp08_set_visible
nop
bra pkt_ok
nop

ctrl_hide:
mov r8,r4
mov #0x0,r5
bsr cp08_set_visible
nop
bra pkt_ok
nop

ctrl_audio_stop:
mov r8,r4
bsr cp08_dsp_stop_locked
nop
bra pkt_ok
nop

ctrl_ping:
mov r8,r4
bsr cp08_enq_status
nop

pkt_ok:
mov #0x0,r0
bra pkt_ret
nop
pkt_err:
mov #-0x1,r0
pkt_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 4
c_max_pcm:
.long 0x00008000
c_dsp_buf0:
.long 0x0D31A09C
c_dsp_reply_tid:
.long 0x0D32A0B8
fn_dsp_start:
.long 0x08460418
fn_dsp_stop_1:
.long 0x0846089C
fn_dsp_write:
.long 0x08460FF0
fn_memset_1:
.long 0x09338280
fn_memcpy_2:
.long 0x093381E0
fn_cache_flush_2:
.long 0x092E2560

// ---------------------------------------------------------------------------
// +0x04: cp08_touch_hook(state=r4, x=r5, y=r6)
// Installed at IOM_Sw_touchNotify literal 0x08338c30 (stock 0x08338134).
// ---------------------------------------------------------------------------
cp08_touch_hook:
sts.l PR,@-r15
bsr get_ctx_ptr
nop
tst r0,r0
bt touch_pass_stock
mov.l @(0x4,r0),r1
tst r1,r1
bt touch_pass_chain
// Active CarPlay overlay: save callee-saved regs and enqueue CP08_PKT_TOUCH
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov r0,r8
mov r4,r9
mov #0x2,r0
cmp/eq r0,r9
bt touch_release
// PUSH / REPEAT: clamp x <= 799, invert y = 479 - y (clamped 0..479), cache
mov r5,r10
mov.l c_touch_max_x,r0
cmp/hi r0,r10
bf touch_x_ok
mov r0,r10
touch_x_ok:
mov.l c_touch_max_y,r0
mov r6,r11
cmp/hi r0,r11
bf touch_y_in
mov r0,r11
touch_y_in:
sub r11,r0
mov r0,r11
mov.l r10,@(0x28,r8)
mov.l r11,@(0x2c,r8)
bra touch_send
nop
touch_release:
// Live 08IT reports (0, 0) on RELEASE: replay cached last coordinates
mov.l @(0x28,r8),r10
mov.l @(0x2c,r8),r11
touch_send:
mov.l fn_tick_get_1,r1
jsr @r1
nop
// Pack w1 = (y << 16) | x, w2 = ts
shll16 r11
or r10,r11
add #-0xc,r15
mov.l r11,@(0x0,r15)
mov.l r0,@(0x4,r15)
mov #0x0,r0
mov.l r0,@(0x8,r15)
mov r8,r4
mov.l c_pkt_touch,r5
mov #0xc,r6
mov r9,r7
bsr cp08_enq_uplink
nop
add #0xc,r15
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
mov #0x0,r0

touch_pass_chain:
mov r0,r1
add #0x68,r1
mov.l @r1,r0
tst r0,r0
bf touch_jmp_r0
touch_pass_stock:
mov.l fn_stock_touch,r0
touch_jmp_r0:
lds.l @r15+,PR
jmp @r0
nop

// ---------------------------------------------------------------------------
// +0x08: cp08_sw_hook(raw_msg=r4, out_evt=r5)
// Installed at HMI_Sw caller literal 0x0914c664 (stock 0x0914c684).
// ---------------------------------------------------------------------------
cp08_sw_hook:
sts.l PR,@-r15
bsr get_ctx_ptr
nop
tst r0,r0
bf sw_have_ctx
bra sw_pass_fast
nop
sw_have_ctx:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov r0,r8
mov r4,r9
mov r5,r10
mov.w @(0xa,r9),r0
extu.w r0,r0
mov.l c_evt_sw,r1
cmp/eq r0,r1
bt sw_is_button
mov.l c_evt_enc,r1
cmp/eq r0,r1
bt sw_is_encoder
bra sw_pass_restore
nop

sw_is_encoder:
// Only intercept menu rotary dial (0x01040000) while CarPlay is visible;
// volume encoder (0x01040001) always passes through to stock HMI + OSD.
mov.l @(0x4,r8),r0
tst r0,r0
bt sw_pass_near
mov.l @(0xc,r9),r11
mov.l c_enc_menu,r0
cmp/eq r0,r11
bf sw_pass_near
add #-0xc,r15
mov.l @(0x14,r9),r0
mov.l r0,@(0x0,r15)
mov.l @(0x18,r9),r0
mov.l r0,@(0x4,r15)
mov #0x0,r0
mov.l r0,@(0x8,r15)
mov r8,r4
mov.l c_pkt_encoder,r5
mov #0xc,r6
mov r11,r7
bsr cp08_enq_uplink
nop
add #0xc,r15
bra sw_consume
nop
sw_pass_near:
bra sw_pass_restore
nop

sw_is_button:
mov.l @(0xc,r9),r11
mov.l c_key_back,r0
cmp/eq r0,r11
bt sw_handle_back
// Non-BACK keys only intercepted while CarPlay overlay is visible
mov.l @(0x4,r8),r0
tst r0,r0
bt sw_pass_near
mov.l c_key_enter,r0
cmp/eq r0,r11
bt sw_forward_key
// 8-way D-pad 0x01020200..0x01020207: forward cardinals (0,2,4,6), swallow diagonals (1,3,5,7)
mov.l c_key_dpad_base,r0
mov r11,r1
sub r0,r1
mov #0x7,r0
cmp/hi r0,r1
bt sw_pass_near
mov r1,r0
tst #0x1,r0
bf sw_consume_near
bra sw_forward_key
nop

sw_handle_back:
mov.l @(0x10,r9),r0
tst r0,r0
bt sw_back_push
cmp/eq #0x1,r0
bt sw_back_repeat
cmp/eq #0x2,r0
bt sw_back_release
bra sw_pass_restore
nop

sw_back_push:
mov #0x0,r0
mov.l r0,@(0x30,r8)
mov.l r0,@(0x34,r8)
mov.l @(0x4,r8),r0
tst r0,r0
bf sw_consume_near
// When hidden & USB connected, defer short BACK to RELEASE (back_long_fired=2)
// so holding BACK to enter CarPlay never triggers a spurious back-nav in HMI!
mov r8,r1
add #0x40,r1
mov.l @r1,r0
tst r0,r0
bt sw_pass_near
mov #0x2,r0
mov.l r0,@(0x34,r8)
bra sw_consume_near
nop

sw_back_repeat:
mov.l @(0x30,r8),r0
add #0x1,r0
mov.l r0,@(0x30,r8)
cmp/eq #0x2,r0
bf sw_back_rep_other
// 2nd native REPEAT -> long-press BACK toggles CarPlay overlay.
// Guard: never show blank Plane 3 when USB gadget is disconnected.
mov.l @(0x4,r8),r0
tst r0,r0
bf sw_back_do_toggle
mov r8,r1
add #0x40,r1
mov.l @r1,r2
tst r2,r2
bf sw_back_do_toggle
mov #0x0,r0
mov.l r0,@(0x34,r8)
bra sw_pass_restore
nop
sw_back_do_toggle:
mov #0x1,r1
mov.l r1,@(0x34,r8)
xor #0x1,r0
mov r0,r5
mov r8,r4
bsr cp08_set_visible
nop
// Notify host immediately of visibility toggle
mov r8,r4
bsr cp08_enq_status
nop
sw_consume_near:
bra sw_consume
nop
sw_back_rep_other:
mov.l @(0x34,r8),r0
tst r0,r0
bf sw_consume_near
mov.l @(0x4,r8),r0
tst r0,r0
bf sw_consume_near
bra sw_pass_restore
nop

sw_back_release:
mov.l @(0x34,r8),r0
cmp/eq #0x1,r0
bt sw_back_rel_long
cmp/eq #0x2,r0
bt sw_back_rel_synth
bra sw_back_rel_short
nop
sw_back_rel_long:
// Suppress RELEASE after long-press toggle
mov #0x0,r0
mov.l r0,@(0x34,r8)
bra sw_consume
nop
sw_back_rel_synth:
// Short BACK while hidden & USB connected: replay as synthetic PUSH (state=0)
// to chained hook, restore raw_msg->state=2, and return chained hook's result!
mov #0x0,r0
mov.l r0,@(0x34,r8)
mov.l r0,@(0x10,r9)
mov r8,r1
add #0x6c,r1
mov.l @r1,r1
tst r1,r1
bf sw_synth_call
mov.l fn_stock_sw,r1
sw_synth_call:
mov r9,r4
mov r10,r5
jsr @r1
nop
mov #0x2,r1
mov.l r1,@(0x10,r9)
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop
sw_back_rel_short:
mov.l @(0x4,r8),r0
tst r0,r0
bt sw_pass_restore
// Short BACK inside CarPlay -> emit symmetric PUSH + RELEASE pair
mov.l fn_tick_get_2,r1
jsr @r1
nop
add #-0xc,r15
mov #0x0,r1
mov.l r1,@(0x0,r15)
mov.l r0,@(0x4,r15)
mov.l r1,@(0x8,r15)
mov r8,r4
mov.l c_pkt_key,r5
mov #0xc,r6
mov r11,r7
bsr cp08_enq_uplink
nop
add #0xc,r15
// Fall through to emit RELEASE via sw_forward_key

sw_forward_key:
mov.l fn_tick_get_2,r1
jsr @r1
nop
add #-0xc,r15
mov.l @(0x10,r9),r1
mov.l r1,@(0x0,r15)
mov.l r0,@(0x4,r15)
mov #0x0,r0
mov.l r0,@(0x8,r15)
mov r8,r4
mov.l c_pkt_key,r5
mov #0xc,r6
mov r11,r7
bsr cp08_enq_uplink
nop
add #0xc,r15

sw_consume:
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
mov #0x0,r0

sw_pass_restore:
mov r8,r1
add #0x6c,r1
mov.l @r1,r0
tst r0,r0
bf sw_jmp_chain
mov.l fn_stock_sw,r0
sw_jmp_chain:
mov r9,r4
mov r10,r5
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
jmp @r0
nop
sw_pass_fast:
lds.l @r15+,PR
mov.l fn_stock_sw,r0
jmp @r0
nop

.align 4
c_touch_max_x:
.long 0x0000031F
c_touch_max_y:
.long 0x000001DF
c_pkt_touch:
.long 0x00000101
c_pkt_key:
.long 0x00000102
c_pkt_encoder:
.long 0x00000103
c_evt_sw:
.long 0x00004A38
c_evt_enc:
.long 0x00004A39
c_key_enter:
.long 0x01020000
c_key_back:
.long 0x01020001
c_key_dpad_base:
.long 0x01020200
c_enc_menu:
.long 0x01040000
fn_tick_get_1:
.long 0x09370340
fn_tick_get_2:
.long 0x09370340
fn_stock_touch:
.long 0x08338134
fn_stock_sw:
.long 0x0914C684

// ---------------------------------------------------------------------------
// Internal helpers: cp08_attach_hooks(ctx=r4) / cp08_detach_hooks(ctx=r4)
// Shared by cp08_install, cp08_uninstall, and Layer 2 warm hot-reload.
// Guarded against double-attach so orig_touch_fn/orig_sw_fn are never clobbered.
// ---------------------------------------------------------------------------
cp08_attach_hooks:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
add #0x40,r8
mov.l @(0x24,r8),r9
mov.l @(0x28,r8),r0
tst r0,r0
bf att_chk_sw
mov.l c_l2_touch_lit,r4
mov.l @r4,r0
mov.l r0,@(0x28,r8)
mov r9,r0
add #0x4,r0
mov.l r0,@r4
mov #0x4,r5
mov.l fn_l2_text_upd,r1
jsr @r1
nop
att_chk_sw:
mov.l @(0x2c,r8),r0
tst r0,r0
bf att_done
mov.l c_l2_sw_lit,r4
mov.l @r4,r0
mov.l r0,@(0x2c,r8)
mov r9,r0
add #0x8,r0
mov.l r0,@r4
mov #0x4,r5
mov.l fn_l2_text_upd,r1
jsr @r1
nop
att_done:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #0x0,r0

// Returns 1 if at least one hook was restored, 0 otherwise.
cp08_detach_hooks:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
add #0x40,r8
mov #0x0,r9
mov.l @(0x28,r8),r0
tst r0,r0
bt det_chk_sw
mov.l c_l2_touch_lit,r4
mov.l r0,@r4
mov #0x4,r5
mov.l fn_l2_text_upd,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x28,r8)
mov #0x1,r9
det_chk_sw:
mov.l @(0x2c,r8),r0
tst r0,r0
bt det_done
mov.l c_l2_sw_lit,r4
mov.l r0,@r4
mov #0x4,r5
mov.l fn_l2_text_upd,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x2c,r8)
mov #0x1,r9
det_done:
mov r9,r0
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// ---------------------------------------------------------------------------
// Layer 2 ABI v2.0 Plugin Entry Points (invoked by MFDM in FIFO/LIFO order):
//   cp08_l2_install(warm_flag=r4) -> 0 OK / -1 err
//   cp08_l2_restore(warm_flag=r4) -> 0 OK / -1 busy
//   cp08_l2_ctrl_cmd(cmd=r4, arg0=r5, arg1=r6) -> result
// ---------------------------------------------------------------------------
cp08_l2_install:
sts.l PR,@-r15
bsr get_ctx_ptr
nop
tst r0,r0
bt l2_inst_cold
mov r0,r4
bsr cp08_attach_hooks
nop
bra l2_inst_ret
nop
l2_inst_cold:
mov.l c_l2_state_va,r4
bsr cp08_install
nop
l2_inst_ret:
lds.l @r15+,PR
rts
nop

cp08_l2_restore:
mov.l r8,@-r15
sts.l PR,@-r15
mov r4,r8
bsr get_ctx_ptr
nop
tst r0,r0
bt l2_rest_ok
mov r0,r4
tst r8,r8
bt l2_rest_cold
bsr cp08_detach_hooks
nop
l2_rest_ok:
mov #0x0,r0
bra l2_rest_ret
nop
l2_rest_cold:
bsr cp08_uninstall
nop
l2_rest_ret:
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

// ctrl_cmd: 1=get_status bitmask, 2=set_visible(arg0), 3=get_rx_frames, 4=get_ctx_va
cp08_l2_ctrl_cmd:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8
mov r5,r9
bsr get_ctx_ptr
nop
mov r0,r10
mov r8,r0
cmp/eq #0x4,r0
bt l2_cmd_ctx_va
cmp/eq #0x1,r0
bt l2_cmd_status
cmp/eq #0x3,r0
bt l2_cmd_frames
cmp/eq #0x2,r0
bf l2_cmd_err
// cmd 2: set_visible(arg0)
tst r10,r10
bt l2_cmd_err
tst r9,r9
bt l2_cmd_vis_go
mov r10,r1
add #0x40,r1
mov.l @r1,r0
tst r0,r0
bt l2_cmd_err
l2_cmd_vis_go:
mov r10,r4
mov r9,r5
bsr cp08_set_visible
nop
mov r10,r4
bsr cp08_enq_status
nop
mov #0x0,r0
bra l2_cmd_ret
nop
l2_cmd_ctx_va:
mov r10,r0
bra l2_cmd_ret
nop
l2_cmd_frames:
tst r10,r10
bt l2_cmd_zero
mov.l @(0x1c,r10),r0
bra l2_cmd_ret
nop
l2_cmd_status:
tst r10,r10
bt l2_cmd_zero
mov #0x1,r0
mov r10,r1
add #0x40,r1
mov.l @r1,r2
tst r2,r2
bt l2_st_vis
or #0x2,r0
l2_st_vis:
mov.l @(0x4,r10),r2
tst r2,r2
bt l2_st_aud
or #0x4,r0
l2_st_aud:
mov.l @(0x20,r10),r2
tst r2,r2
bt l2_st_imp
or #0x8,r0
l2_st_imp:
mov.l @(0x8,r10),r2
tst r2,r2
bt l2_cmd_ret
or #0x10,r0
bra l2_cmd_ret
nop
l2_cmd_zero:
mov #0x0,r0
bra l2_cmd_ret
nop
l2_cmd_err:
mov #-0x1,r0
l2_cmd_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 4
c_l2_state_va:
.long 0x0A00E500
c_l2_touch_lit:
.long 0x08338C30
c_l2_sw_lit:
.long 0x0914C664
fn_l2_text_upd:
.long 0x092E2E40

// ---------------------------------------------------------------------------
// Internal helpers: usb_sem lock/unlock (ctx_plus_40=r4)
// Synchronizes cp08_worker_step with cp08_usb_remove so uhubDisconnectPort
// cannot free pDev/pipes while a transfer is in flight.
// ---------------------------------------------------------------------------
cp08_usb_lock:
sts.l PR,@-r15
mov.l @(0x38,r4),r4
tst r4,r4
bt ulock_done
mov #-0x1,r5
mov.l fn_sem_take_2,r1
jsr @r1
nop
ulock_done:
lds.l @r15+,PR
rts
nop

cp08_usb_unlock:
sts.l PR,@-r15
mov.l @(0x38,r4),r4
tst r4,r4
bt uunlock_done
mov.l fn_sem_give_2,r1
jsr @r1
nop
uunlock_done:
lds.l @r15+,PR
rts
nop

// ---------------------------------------------------------------------------
// Internal helper: cp08_drain_msgq(qid=r4, scratch_buf=r5)
// Non-blocking drain of any stale completion messages before submitting a USB
// transfer (matches stock bulk driver 0x084acc70).
// ---------------------------------------------------------------------------
cp08_drain_msgq:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
mov r5,r9
drain_loop:
mov r8,r4
mov r9,r5
mov #0xc,r6
mov #0x0,r7
mov.l fn_msgq_recv_1,r1
jsr @r1
nop
mov #-0x1,r1
cmp/eq r1,r0
bf drain_loop
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// ---------------------------------------------------------------------------
// +0x10: cp08_usb_init(ep0_pipe=r4)
// Called by usbdAttach with *(pDev + 0x118) = ep0_pipe.
// Extracts pIface = *(ep0_pipe + 4) and stores in ctx->usb_iface.
// ---------------------------------------------------------------------------
cp08_usb_init:
sts.l PR,@-r15
tst r4,r4
bt usb_init_err
mov.l @(0x4,r4),r1
tst r1,r1
bt usb_init_err
bsr get_ctx_ptr
nop
tst r0,r0
bt usb_init_err
add #0x40,r0
mov.l r1,@(0x4,r0)
lds.l @r15+,PR
rts
mov #0x0,r0
usb_init_err:
lds.l @r15+,PR
rts
mov #-0x1,r0

// ---------------------------------------------------------------------------
// +0x14: cp08_usb_insert(drv_num=r4)
// ---------------------------------------------------------------------------
cp08_usb_insert:
mov.l r8,@-r15
sts.l PR,@-r15
bsr get_ctx_ptr
nop
tst r0,r0
bt usb_ins_done
mov r0,r8
add #0x40,r8
mov r8,r4
bsr cp08_usb_lock
nop
mov #0x1,r1
mov.l r1,@(0x0,r8)
mov r8,r4
bsr cp08_usb_unlock
nop
usb_ins_done:
lds.l @r15+,PR
mov.l @r15+,r8
rts
mov #0x0,r0

// ---------------------------------------------------------------------------
// +0x18: cp08_usb_remove(drv_num=r4)
// Acquires usb_sem so worker cannot hold freed pDev/pipes after uhubDisconnectPort
// returns, clears USB handles & rx_in_flight/frame_in_progress, releases usb_sem,
// hides Plane 3, stops DSP, and clears stale uplink tx_ring under taskLock.
// ---------------------------------------------------------------------------
cp08_usb_remove:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
bsr get_ctx_ptr
nop
tst r0,r0
bt usb_rem_done
mov r0,r8
mov r8,r9
add #0x40,r9
mov r9,r4
bsr cp08_usb_lock
nop
mov #0x0,r0
mov.l r0,@(0x0,r9)
mov.l r0,@(0x4,r9)
mov.l r0,@(0x8,r9)
mov.l r0,@(0xc,r9)
mov.l c_rem_fprog_off,r1
add r8,r1
mov.l r0,@(0x0,r1)
mov.l r0,@(0x4,r1)
mov.l r0,@(0x8,r1)
mov r9,r4
bsr cp08_usb_unlock
nop
mov r8,r4
mov #0x0,r5
bsr cp08_set_visible
nop
mov r8,r4
bsr cp08_dsp_stop_locked
nop
// Flush stale uplink events so the next USB session starts with an empty ring
mov.l fn_task_lock_2,r1
jsr @r1
nop
mov.l @(0x38,r8),r0
mov.l r0,@(0x3c,r8)
mov.l fn_task_unlock_2,r1
jsr @r1
nop
usb_rem_done:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #0x0,r0

// ---------------------------------------------------------------------------
// +0x20: cp08_usb_cb(cb_arg=r4, status=r5, req_id=r6, actual_bytes=r7)
// Async usbdDataTransfer callback -> sends 12-byte reply to msgQ (cb_arg).
// ---------------------------------------------------------------------------
cp08_usb_cb:
sts.l PR,@-r15
add #-0x10,r15
mov.l r5,@(0x4,r15)
mov.l r6,@(0x8,r15)
mov.l r7,@(0xc,r15)
mov #0x0,r0
mov.l r0,@(0x0,r15)
mov r15,r5
add #0x4,r5
mov #0xc,r6
mov #0x0,r7
mov.l fn_msgq_send,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 4
fn_sem_take_2:
.long 0x092E6800
fn_sem_give_2:
.long 0x092E65E0
fn_msgq_recv_1:
.long 0x0936ADE0
fn_msgq_send:
.long 0x0936AA60
fn_task_lock_2:
.long 0x0936F160
fn_task_unlock_2:
.long 0x0936F1E0
c_rem_fprog_off:
.long 0x000000E4

// ---------------------------------------------------------------------------
// +0x24: cp08_worker_step(ctx=r4)
// Single iteration of CP08_RX task with persistent Bulk IN (no periodic RX abort):
//   1. Under usb_sem: ensures Bulk IN and Bulk OUT pipes independently exist.
//   2. Under usb_sem: drains ALL queued uplink packets from tx_ring (with D-cache
//      flush, usbdAbortRequest on TX timeout, and status==0 && req_id recovery).
//   3. Under usb_sem: if rx_in_flight == 0, drains rx_msgq and submits one
//      persistent Bulk IN transfer (<= 0xFE00 = 65024 B, USBD_SHORT_XFER_OK,
//      timeout=-1) saving rx_req_id at ctx+0xEC and setting rx_in_flight = 1.
//   4. Releases usb_sem and waits up to 2 ticks (20 ms) on rx_msgq WITHOUT
//      aborting the in-flight Bulk IN on timeout (eliminates packet loss & mid-band
//      truncation while keeping ImposeMgr and uplink latency <= 20 ms).
//   5. On RX completion: re-acquires usb_sem, clears rx_in_flight, verifies
//      usb_connected/status/req_id, releases usb_sem, checks actual_bytes >= 16,
//      invalidates rx_buf D-cache, and dispatches to cp08_apply_packet.
// Returns: 0 idle, 1 RX packet applied, -1 USB/protocol error.
// ---------------------------------------------------------------------------
cp08_worker_step:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r4,r8
mov r8,r9
add #0x40,r9
mov r9,r4
bsr cp08_usb_lock
nop
mov.l @(0x0,r9),r0
tst r0,r0
bt step_idle_early
mov.l @(0x4,r9),r0
tst r0,r0
bf step_chk_in_pipe
step_idle_early:
bra step_idle_unlock
nop
step_chk_in_pipe:
// Ensure Bulk IN pipe exists
mov.l @(0x8,r9),r0
tst r0,r0
bf step_chk_out_pipe
mov.l @(0x4,r9),r4
mov #0x0,r5
mov #0x2,r6
mov r9,r7
add #0x8,r7
mov.l fn_usbd_create_pipe,r1
jsr @r1
nop
tst r0,r0
bf step_err_unlock_near
step_chk_out_pipe:
// Ensure Bulk OUT pipe exists independently (recovers from partial pipe failure)
mov.l @(0xc,r9),r0
tst r0,r0
bf step_tx_loop
mov.l @(0x4,r9),r4
mov #0x1,r5
mov #0x2,r6
mov r9,r7
add #0xc,r7
mov.l fn_usbd_create_pipe,r1
jsr @r1
nop
tst r0,r0
bf step_err_unlock_near

// Drain ALL pending uplink packets before waiting on persistent Bulk IN
step_tx_loop:
mov.l @(0x3c,r8),r10
mov.l @(0x38,r8),r0
cmp/eq r0,r10
bt step_submit_rx
// Drain stale tx_msgq replies
mov.l @(0x14,r9),r4
mov r9,r5
add #0x7f,r5
add #0x11,r5
bsr cp08_drain_msgq
nop
// r11 = slot_ptr = ctx + 0x100 + (tx_tail << 5)
mov r10,r11
shll2 r11
shll2 r11
shll r11
mov.l c_ring_off_2,r0
add r0,r11
add r8,r11
// Flush tx_ring slot from D-cache for USB OUT DMA
mov #0x1,r4
mov r11,r5
mov.l @(0xc,r11),r6
add #0x10,r6
mov.l fn_cache_flush_3,r1
jsr @r1
nop
// Submit Bulk OUT transfer (timeout = 0xffffffff, tx_req_id at ctx + 0xDC)
mov.l @(0xc,r11),r0
add #0x10,r0
add #-0x14,r15
mov.l r0,@(0x0,r15)
mov #-0x1,r0
mov.l r0,@(0x4,r15)
mov.l @(0x24,r9),r0
add #0x20,r0
mov.l r0,@(0x8,r15)
mov.l @(0x14,r9),r0
mov.l r0,@(0xc,r15)
mov r9,r0
add #0x7f,r0
add #0x1d,r0
mov.l r0,@(0x10,r15)
mov.l @(0xc,r9),r4
mov #0x2,r5
mov.l c_ope_out,r6
mov r11,r7
mov.l fn_usbd_xfer,r1
jsr @r1
nop
add #0x14,r15
tst r0,r0
bf step_tx_err_advance
// Wait up to 20 ticks (200 ms) for TX completion
mov.l @(0x14,r9),r4
mov r9,r5
add #0x7f,r5
add #0x11,r5
mov #0xc,r6
mov #0x14,r7
mov.l fn_msgq_recv_2,r1
jsr @r1
nop
mov #0xc,r1
cmp/eq r1,r0
bt step_tx_check_reply
// Timeout: abort in-flight TX and drain reply; if transfer just finished with
// status==0 && req_id==tx_req_id, treat it as succeeded instead of failing.
mov.l @(0xc,r9),r4
mov r9,r1
add #0x7f,r1
add #0x1d,r1
mov.l @r1,r5
mov.l fn_usbd_abort,r1
jsr @r1
nop
tst r0,r0
bf step_tx_err_advance
mov.l @(0x14,r9),r4
mov r9,r5
add #0x7f,r5
add #0x11,r5
mov #0xc,r6
mov #0x14,r7
mov.l fn_msgq_recv_2,r1
jsr @r1
nop
mov #0xc,r1
cmp/eq r1,r0
bf step_tx_err_advance
step_tx_check_reply:
// Verify cb_reply.status == 0 and cb_reply.req_id == tx_req_id
mov r9,r1
add #0x7f,r1
add #0x11,r1
mov.l @(0x0,r1),r0
tst r0,r0
bf step_tx_err_advance
mov.l @(0x4,r1),r2
mov.l @(0xc,r1),r3
cmp/eq r2,r3
bf step_tx_err_advance
add #0x1,r10
mov #0xf,r0
and r0,r10
mov.l r10,@(0x3c,r8)
bra step_tx_loop
nop
step_tx_err_advance:
add #0x1,r10
mov #0xf,r0
and r0,r10
mov.l r10,@(0x3c,r8)
step_err_unlock_near:
bra step_err_unlock
nop

step_submit_rx:
// Keep one persistent Bulk IN transfer armed across idle ticks
mov.l c_rx_inflight_off,r1
add r8,r1
mov.l @r1,r0
tst r0,r0
bf step_wait_rx_unlock
// Drain stale rx_msgq replies before arming a fresh Bulk IN
mov.l @(0x10,r9),r4
mov r9,r5
add #0x7f,r5
add #0x11,r5
bsr cp08_drain_msgq
nop
// Submit one Bulk IN transfer (<= 0xFE00 = 65024 B, USBD_SHORT_XFER_OK, timeout=-1)
add #-0x14,r15
mov.l c_rx_max,r0
mov.l r0,@(0x0,r15)
mov #-0x1,r0
mov.l r0,@(0x4,r15)
mov.l @(0x24,r9),r0
add #0x20,r0
mov.l r0,@(0x8,r15)
mov.l @(0x10,r9),r0
mov.l r0,@(0xc,r15)
mov.l c_rx_inflight_off,r0
add r8,r0
add #0x4,r0
mov.l r0,@(0x10,r15)
mov.l @(0x8,r9),r4
mov #0x2,r5
mov.l c_ope_in,r6
mov.l @(0x18,r8),r7
mov.l fn_usbd_xfer,r1
jsr @r1
nop
add #0x14,r15
tst r0,r0
bf step_err_unlock
mov.l c_rx_inflight_off,r1
add r8,r1
mov #0x1,r0
mov.l r0,@r1

step_wait_rx_unlock:
// Release usb_sem BEFORE blocking on rx_msgq so cp08_usb_remove never stalls
mov r9,r4
bsr cp08_usb_unlock
nop
// Wait up to 2 ticks (20 ms) for RX completion; leave Bulk IN armed on timeout!
mov.l @(0x10,r9),r4
mov r9,r5
add #0x7f,r5
add #0x11,r5
mov #0xc,r6
mov #0x2,r7
mov.l fn_msgq_recv_2,r1
jsr @r1
nop
mov #0xc,r1
cmp/eq r1,r0
bf step_idle
// Completion arrived: synchronize rx_in_flight & usb_connected under usb_sem
mov r9,r4
bsr cp08_usb_lock
nop
mov.l @(0x0,r9),r0
tst r0,r0
bt step_idle_unlock
mov.l c_rx_inflight_off,r1
add r8,r1
mov #0x0,r0
mov.l r0,@(0x0,r1)
mov.l @(0x4,r1),r11
mov r9,r4
bsr cp08_usb_unlock
nop
// Verify status == 0 and cb_reply.req_id == rx_req_id
mov r9,r1
add #0x7f,r1
add #0x11,r1
mov.l @(0x0,r1),r0
tst r0,r0
bf step_err
mov.l @(0x4,r1),r2
cmp/eq r2,r11
bf step_err
mov.l @(0x8,r1),r10
// Reject ZLP / short packets (< 16 B) BEFORE cacheSh7750Invalidate (bytes==0 guard)
mov #0x10,r0
cmp/hs r0,r10
bf step_err
// Invalidate rx_buf D-cache so CPU reads fresh USB IN DMA bytes
mov #0x1,r4
mov.l @(0x18,r8),r5
mov r10,r6
mov.l fn_cache_inval,r1
jsr @r1
nop
mov r8,r4
mov.l @(0x18,r8),r5
mov r10,r6
bsr cp08_apply_packet
nop
tst r0,r0
bf step_err
mov #0x1,r0
bra step_ret
nop

step_idle_unlock:
mov r9,r4
bsr cp08_usb_unlock
nop
bra step_idle
nop

step_err_unlock:
mov r9,r4
bsr cp08_usb_unlock
nop
step_err:
mov.l @(0x34,r9),r0
add #0x1,r0
mov.l r0,@(0x34,r9)
mov #-0x1,r0
bra step_ret
nop
step_idle:
mov #0x0,r0
step_ret:
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// ---------------------------------------------------------------------------
// +0x28: cp08_worker_loop(ctx=r4)
// VxWorks task entry spawned by cp08_install. On stop_flag != 0, cleanly aborts
// any armed persistent Bulk IN transfer and sets worker_exited = 1 before return.
// ---------------------------------------------------------------------------
cp08_worker_loop:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8
mov r8,r9
add #0x40,r9
loop_again:
mov.l @(0x1c,r9),r0
tst r0,r0
bf loop_exit
// Poll ImposeMgr every iteration (<= 20 ms latency even when video is static)
mov r8,r4
bsr cp08_sync_impose
nop
mov r8,r4
bsr cp08_worker_step
nop
tst r0,r0
bt loop_check_idle_sleep
mov #0x0,r1
cmp/gt r0,r1
bf loop_again
bra loop_sleep
nop
loop_check_idle_sleep:
// When persistent Bulk IN is armed, cp08_worker_step already blocked 20 ms on
// rx_msgq; skip redundant OSM_Sleep(20). Sleep only when disconnected/unarmed.
mov.l c_rx_inflight_off,r1
add r8,r1
mov.l @r1,r0
tst r0,r0
bf loop_again
loop_sleep:
mov #0x14,r4
mov.l fn_osm_sleep,r1
jsr @r1
nop
bra loop_again
nop
loop_exit:
// Cancel any armed persistent Bulk IN before exiting so rx_buf is quiescent
mov r9,r4
bsr cp08_usb_lock
nop
mov.l c_rx_inflight_off,r1
add r8,r1
mov.l @r1,r0
tst r0,r0
bt loop_exit_unlock
mov #0x0,r0
mov.l r0,@(0x0,r1)
mov.l @(0x4,r1),r5
mov.l @(0x8,r9),r4
mov.l fn_usbd_abort,r1
jsr @r1
nop
mov r0,r10
mov r9,r4
bsr cp08_usb_unlock
nop
tst r10,r10
bf loop_mark_exited
mov.l @(0x10,r9),r4
mov r9,r5
add #0x7f,r5
add #0x11,r5
mov #0xc,r6
mov #0x14,r7
mov.l fn_msgq_recv_2,r1
jsr @r1
nop
bra loop_mark_exited
nop
loop_exit_unlock:
mov r9,r4
bsr cp08_usb_unlock
nop
loop_mark_exited:
mov #0x1,r0
mov.l r0,@(0x3c,r9)
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #0x0,r0

.align 4
c_ring_off_2:
.long 0x00000100
c_rx_inflight_off:
.long 0x000000E8
c_rx_max:
.long 0x0000FE00
c_ope_in:
.long 0x80000000
c_ope_out:
.long 0x40000001
fn_cache_flush_3:
.long 0x092E2560
fn_cache_inval:
.long 0x092E2AC0
fn_msgq_recv_2:
.long 0x0936ADE0
fn_usbd_create_pipe:
.long 0x084C4234
fn_usbd_xfer:
.long 0x084C4D70
fn_usbd_abort:
.long 0x084C51EC
fn_osm_sleep:
.long 0x08209D50

// ---------------------------------------------------------------------------
// +0x30: cp08_uninstall(ctx=r4)
// Restores hooks, hides Plane 3, stops audio. If USB gadget is still attached,
// returns -1 WITHOUT killing CP08_RX so a subsequent cp08_l2_install re-attaches
// to the live worker. Otherwise stops worker, waits for clean exit, clears
// cp08_ctx_ptr_slot, uninstalls USB driver, and frees all resources.
// ---------------------------------------------------------------------------
cp08_uninstall:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r4,r8
tst r8,r8
bt uninst_done_near
mov r8,r9
add #0x40,r9
// Restore chained touch and switch literals (track in r11 if any hook was active)
mov r8,r4
bsr cp08_detach_hooks
nop
mov r0,r11
mov r8,r4
mov #0x0,r5
bsr cp08_set_visible
nop
mov r8,r4
bsr cp08_dsp_stop_locked
nop
// Safety guard BEFORE stopping CP08_RX: if USB gadget is still attached, refuse
// teardown while keeping CP08_RX alive (prevents uhub UAF AND zombie worker!).
mov.l @(0x0,r9),r0
tst r0,r0
bf uninst_busy_near
// Signal worker exit and wait up to 100 x 20 ms if worker was spawned
mov #0x1,r0
mov.l r0,@(0x1c,r9)
mov.l @(0x18,r9),r0
tst r0,r0
bt uninst_chk_usb2
mov #0x64,r10
uninst_wait_loop:
mov.l @(0x3c,r9),r0
tst r0,r0
bf uninst_chk_usb2
mov #0x14,r4
mov.l fn_osm_sleep_2,r1
jsr @r1
nop
dt r10
bf uninst_wait_loop
bra uninst_busy_near
nop
uninst_done_near:
bra uninst_done
nop
uninst_busy_near:
bra uninst_busy
nop
uninst_chk_usb2:
// Re-check usb_connected in case a gadget attached while waiting for worker exit
mov.l @(0x0,r9),r0
tst r0,r0
bf uninst_busy_near
// Clear cp08_ctx_ptr_slot BEFORE deleting driver/semaphores
mov.l @(0x24,r9),r0
tst r0,r0
bt uninst_hook_quiesce
add #0x48,r0
mov #0x0,r1
mov.l r1,@r0
uninst_hook_quiesce:
// Brief quiesce after restoring hooks so in-flight IOM_SW/HMI_Sw finishes
tst r11,r11
bt uninst_usb_drv
mov #0x14,r4
mov.l fn_osm_sleep_2,r1
jsr @r1
nop
uninst_usb_drv:
// Uninstall USB class driver if registered (usb_drv_num != -1)
mov.l @(0x30,r9),r4
mov #-0x1,r0
cmp/eq r0,r4
bt uninst_rxq
mov.l fn_usb_drv_uninst,r1
jsr @r1
nop
mov #-0x1,r0
mov.l r0,@(0x30,r9)
uninst_rxq:
mov.l @(0x10,r9),r4
tst r4,r4
bt uninst_txq
mov.l fn_msgq_delete,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x10,r9)
uninst_txq:
mov.l @(0x14,r9),r4
tst r4,r4
bt uninst_usem
mov.l fn_msgq_delete,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x14,r9)
uninst_usem:
mov.l @(0x38,r9),r4
tst r4,r4
bt uninst_ssem
mov.l fn_sem_delete,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x38,r9)
uninst_ssem:
mov.l c_uninst_ssem_off,r10
add r8,r10
mov.l @r10,r4
tst r4,r4
bt uninst_free_fb0
mov.l fn_sem_delete,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@r10
uninst_free_fb0:
mov r9,r10
add #0x74,r10
mov.l @r10,r4
tst r4,r4
bt uninst_free_fb1
mov.l fn_osm_free,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@r10
mov.l r0,@(0x10,r8)
uninst_free_fb1:
mov r9,r10
add #0x78,r10
mov.l @r10,r4
tst r4,r4
bt uninst_free_rx
mov.l fn_osm_free,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@r10
mov.l r0,@(0x14,r8)
uninst_free_rx:
mov r9,r10
add #0x7c,r10
mov.l @r10,r4
tst r4,r4
bt uninst_done
mov.l fn_osm_free,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@r10
mov.l r0,@(0x18,r8)
uninst_done:
mov #0x0,r0
bra uninst_ret
nop
uninst_busy:
mov #-0x1,r0
uninst_ret:
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 4
c_uninst_ssem_off:
.long 0x000000E0
fn_osm_sleep_2:
.long 0x08209D50
fn_usb_drv_uninst:
.long 0x084C1F64
fn_msgq_delete:
.long 0x0936A6A0
fn_sem_delete:
.long 0x0936C1E0
fn_osm_free:
.long 0x082096BC

// ---------------------------------------------------------------------------
// +0x2C: cp08_install(ctx=r4)
// Allocates 32-B-aligned zeroed fb0/fb1/rx_buf, msgQs, mutexes, spawns CP08_RX,
// installs USB class driver, patches hooks. Rolls back via cp08_uninstall on
// any error. Returns 0 on success, -1 on failure.
// ---------------------------------------------------------------------------
cp08_install:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8
tst r8,r8
bt inst_reject
// Guard against double-install while already active (prevents ctx clobber & hook recursion)
bsr get_ctx_ptr
nop
tst r0,r0
bt inst_ctx_ok
inst_reject:
bra inst_null_err
nop
inst_ctx_ok:
// Zero 0x300-byte context
mov r8,r4
mov #0x0,r5
mov.l c_ctx_size,r6
mov.l fn_memset_2,r1
jsr @r1
nop
// Discover PIC module_base and bind cp08_ctx_ptr_slot
bsr get_module_base
nop
mov r0,r10
mov r8,r9
add #0x40,r9
mov.l r10,@(0x24,r9)
mov #-0x1,r0
mov.l r0,@(0x30,r9)
mov r10,r0
add #0x48,r0
mov.l r8,@r0
mov.l c_magic_inst,r0
mov.l r0,@(0x0,r8)
// Write task name "CP08_RX\0" at ctx + 0xC0
mov r9,r1
add #0x7f,r1
add #0x1,r1
mov.l c_task_name_0,r0
mov.l r0,@(0x0,r1)
mov.l c_task_name_1,r0
mov.l r0,@(0x4,r1)
// Allocate fb0 (0xbb800 + 32 -> 32-B aligned), zero + flush
mov.l c_fb_alloc,r4
mov.l fn_osm_malloc,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov r9,r1
add #0x74,r1
mov.l r0,@r1
add #0x1f,r0
mov.l c_align32_mask,r2
and r2,r0
mov.l r0,@(0x10,r8)
mov r0,r4
mov #0x0,r5
mov.l c_fb_size,r6
mov.l fn_memset_2,r1
jsr @r1
nop
mov #0x1,r4
mov.l @(0x10,r8),r5
mov.l c_fb_size,r6
mov.l fn_cache_flush_4,r1
jsr @r1
nop
// Allocate fb1 (0xbb800 + 32 -> 32-B aligned), zero + flush
mov.l c_fb_alloc,r4
mov.l fn_osm_malloc,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov r9,r1
add #0x78,r1
mov.l r0,@r1
add #0x1f,r0
mov.l c_align32_mask,r2
and r2,r0
mov.l r0,@(0x14,r8)
mov r0,r4
mov #0x0,r5
mov.l c_fb_size,r6
mov.l fn_memset_2,r1
jsr @r1
nop
mov #0x1,r4
mov.l @(0x14,r8),r5
mov.l c_fb_size,r6
mov.l fn_cache_flush_4,r1
jsr @r1
nop
// Allocate rx_buf (0x10000 + 32 -> 32-B aligned), clear D-cache (no dirty lines)
mov.l c_rxbuf_alloc,r4
mov.l fn_osm_malloc,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov r9,r1
add #0x7c,r1
mov.l r0,@r1
add #0x1f,r0
mov.l c_align32_mask,r2
and r2,r0
mov.l r0,@(0x18,r8)
mov #0x1,r4
mov r0,r5
mov.l c_rxbuf_size,r6
mov.l fn_cache_clear,r1
jsr @r1
nop
// Create rx_msgq, tx_msgq, usb_sem, state_sem
mov #0x4,r4
mov #0xc,r5
mov #0x0,r6
mov.l fn_msgq_create,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov.l r0,@(0x10,r9)
mov #0x4,r4
mov #0xc,r5
mov #0x0,r6
mov.l fn_msgq_create,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov.l r0,@(0x14,r9)
// Create usb_sem & state_sem with SEM_Q_PRIORITY | SEM_INVERSION_SAFE (0x09)
mov #0x9,r4
mov.l fn_sem_m_create,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov.l r0,@(0x38,r9)
mov #0x9,r4
mov.l fn_sem_m_create,r1
jsr @r1
nop
tst r0,r0
bt inst_rollback_near
mov.l c_inst_ssem_off,r1
add r8,r1
mov.l r0,@r1
bra inst_spawn_and_usb
nop
inst_null_err:
mov #-0x1,r0
bra inst_ret
nop
inst_rollback_near:
bra inst_rollback
nop

inst_spawn_and_usb:
// Do NOT touch Plane 3 DU registers at cold boot (MDP_ctrl 0x0824037c runs later
// at lower priority and resets Plane 3); cp08_set_visible(1) configures Plane 3 on demand.
mov #0x1,r0
mov.l r0,@(0xc,r8)
// Spawn CP08_RX worker task BEFORE usbClassDrvInstall so a taskSpawn failure
// cannot collide with an already-attached USB gadget during rollback!
add #-0x2c,r15
mov r10,r0
add #0x28,r0
mov.l r0,@(0x0,r15)
mov.l r8,@(0x4,r15)
mov #0x0,r0
mov.l r0,@(0x8,r15)
mov.l r0,@(0xc,r15)
mov.l r0,@(0x10,r15)
mov.l r0,@(0x14,r15)
mov.l r0,@(0x18,r15)
mov.l r0,@(0x1c,r15)
mov.l r0,@(0x20,r15)
mov.l r0,@(0x24,r15)
mov.l r0,@(0x28,r15)
mov r9,r4
add #0x7f,r4
add #0x1,r4
mov #0x78,r5
mov #0x0,r6
mov.l c_stack_size,r7
mov.l fn_task_spawn,r1
jsr @r1
nop
add #0x2c,r15
mov #-0x1,r1
cmp/eq r1,r0
bt inst_rollback
mov.l r0,@(0x18,r9)
// Register USB class driver: 15 args (4 regs + 11 stack words = 0x2c B):
//   r4..r7 = (cId=0xFF, scId=0xCA, vId=0x1209, pId=0x0817)
//   stack  = (pInit, pCheck, pInsert, pRemove, create, delete[ignored], open, close, read, write, ioctl)
add #-0x2c,r15
mov r10,r0
add #0x10,r0
mov.l r0,@(0x0,r15)
mov #0x0,r0
mov.l r0,@(0x4,r15)
mov r10,r0
add #0x14,r0
mov.l r0,@(0x8,r15)
mov r10,r0
add #0x18,r0
mov.l r0,@(0xc,r15)
mov #0x0,r0
mov.l r0,@(0x10,r15)
mov.l r0,@(0x14,r15)
mov r10,r0
add #0x34,r0
mov.l r0,@(0x18,r15)
mov.l r0,@(0x1c,r15)
mov #0x0,r1
mov.l r1,@(0x20,r15)
mov.l r1,@(0x24,r15)
mov.l r0,@(0x28,r15)
mov.l c_usb_class,r4
mov.l c_usb_subclass,r5
mov.l c_usb_vid,r6
mov.l c_usb_pid,r7
mov.l fn_usb_drv_install,r1
jsr @r1
nop
add #0x2c,r15
mov #-0x1,r1
cmp/eq r1,r0
bt inst_rollback
mov.l r0,@(0x30,r9)
// Patch touch literal (0x08338c30) and switch literal (0x0914c664)
mov r8,r4
bsr cp08_attach_hooks
nop
mov #0x0,r0
bra inst_ret
nop
inst_rollback:
mov r8,r4
bsr cp08_uninstall
nop
mov #-0x1,r0
inst_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 4
c_ctx_size:
.long 0x00000300
c_magic_inst:
.long 0x38305043
c_task_name_0:
.long 0x38305043
c_task_name_1:
.long 0x0058525F
c_fb_size:
.long 0x000BB800
c_fb_alloc:
.long 0x000BB820
c_rxbuf_size:
.long 0x00010000
c_rxbuf_alloc:
.long 0x00010020
c_align32_mask:
.long 0xFFFFFFE0
c_inst_ssem_off:
.long 0x000000E0
c_usb_class:
.long 0x000000FF
c_usb_subclass:
.long 0x000000CA
c_usb_vid:
.long 0x00001209
c_usb_pid:
.long 0x00000817
c_stack_size:
.long 0x00004000
fn_memset_2:
.long 0x09338280
fn_osm_malloc:
.long 0x08209608
fn_cache_flush_4:
.long 0x092E2560
fn_cache_clear:
.long 0x092E2780
fn_msgq_create:
.long 0x0936A360
fn_sem_m_create:
.long 0x0936C960
fn_usb_drv_install:
.long 0x084C1B08
fn_task_spawn:
.long 0x0936DBC0
