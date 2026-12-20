// ===========================================================================
// 08IT Universal MFD Logger & Accel Timer Module (MFD_LOG, ABI v2.0, SH-4 LE)
// Placed at MFD_LOG_VA = 0x0A0BEC00 inside proven-free VMENU TTS zero tail
// ([0x0A0BEC00..0x0A0CEC00), 64 KiB code slot).
// Pre-built 3,940-byte MLVLG v2 header blob at MLG_HDR_VA = 0x09FFF500.
// Static BSS in reclaimed INDEX pointer table:
//   - MLOG_STATE  @ 0x0A000500..0x0A0014FF (4 KiB; +0x800 = 2 KiB USB copy buf)
//   - MLG_BUF_A   @ 0x0A001500..0x0A0054FF (16 KiB ping-pong buffer A)
//   - MLG_BUF_B   @ 0x0A005500..0x0A0094FF (16 KiB ping-pong buffer B)
//
// Features:
//   1. Auto Acceleration Timer (0-60 / 0-100 / 100-200 km/h & 0-400m + trap)
//      using 0x280 0.01 km/h raw CAN speed with 1 ms linear sub-tick
//      interpolation and trapezoidal millimeter distance integration.
//   2. Full 50 Hz 44-channel MLVLG v2 (MegaLogViewer Rev 0.94, big-endian)
//      binary HDD ring logger (/dev4/USER/MFD/MLOG/MFD_NNNN.mlg, 32 x 16 MB)
//      + chunked USB offload (/x/MFD/MLOG/MFD_NNNN.mlg) serialized on
//      HDLMFD_File background task.
//   3. Atomic A/B PCFG.A / PCFG.B persistence (CRC-32 + seq_num, legacy
//      PCFG.dat fallback) serialized asynchronously on HDLMFD_File (ZERO
//      blocking open() on prio-151 HDLMFD_Task).
//   4. Typed ctrl_cmd RPC interface (opcodes 1..11, zero private BSS pokes).
// ===========================================================================

.org 0x0A0BEC00

// ---------------------------------------------------------------------------
// Uniform 32-byte Layer 2 Plugin Header (defs/mfd-abi.toml)
// ---------------------------------------------------------------------------
pc_hdr:
.long 0x474C464D            // +0x00: magic "MFLG"
.long 0x00020000            // +0x04: ABI v2.0
.long phase_c_install       // +0x08: fn(r4=warm_flag) -> 0
.long phase_c_restore       // +0x0C: fn(r4=warm_flag) -> 0
.long phase_c_tick          // +0x10: fn(r4=now_tick, r5=MFS1) -> 0
.long phase_c_ctrl_cmd      // +0x14: fn(r4=cmd, r5=arg0, r6=arg1) -> r0
.long 0x0A000500            // +0x18: MLOG_STATE_VA
.long 0x00000000            // +0x1C: reserved

// ===========================================================================
// 1. phase_c_install(warm), phase_c_restore(warm) & phase_c_ctrl_cmd()
// ===========================================================================
.align 2
phase_c_install:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15

// Cold-zero MLOG_STATE strictly once per boot (guarded by "MFLG" at +0xFC)
// so warm hot-reload preserves active MLG session, accel records & PCFG!
mov.l pc_inst_state_va,r8
mov.l pc_inst_off_mlg,r9
add r8,r9                   // r9 = MLOG_STATE + 0x100
mov r9,r1
add #-0x4,r1                // r1 = MLOG_STATE + 0xFC (cold-init magic)
mov.l @r1,r0
mov.l pc_inst_magic_val,r2
cmp/eq r2,r0
bf pc_inst_cold
mov #0x1,r0
mov.l r0,@(0x00,r8)         // installed = 1
mov #0x48,r0
mov #0x0,r1
mov.l r1,@(r0,r9)           // clear mlg_mfs_cached so mailboxes re-resolve if MFS1 changed
bra pc_inst_bind_hooks
nop

pc_inst_cold:
// Zero MLOG_STATE (0x0A000500..0x0A0008FF = 1024 B)
mov r8,r1
mov.l pc_inst_clr_cnt,r2    // 256 longs
mov #0x0,r0
pc_inst_clr:
mov.l r0,@r1
add #0x4,r1
dt r2
bf pc_inst_clr

// Defaults: magic="MFLG", installed=1, usb_auto_copy=1, ecu_widgets_en=1,
// mlg_fd=-1, mlg_file_seq=1, hdd_next_seq=1, usb_src_fd=-1, usb_dst_fd=-1
mov r9,r1
add #-0x4,r1
mov.l pc_inst_magic_val,r0
mov.l r0,@r1                // MLOG_STATE + 0xFC = "MFLG"
mov #0x1,r0
mov.l r0,@(0x00,r8)         // installed = 1
mov.l r0,@(0x08,r8)         // usb_auto_copy = 1 (ON by default)
add #-0x8,r1                // MLOG_STATE + 0xF4 (ecu_widgets_en)
mov.l r0,@r1                // ecu_widgets_en = 1 (ON by default)
mov #-0x1,r0
mov.l r0,@(0x04,r9)         // mlg_fd = -1
mov #0x1,r0
mov.l r0,@(0x30,r9)         // mlg_file_seq = 1
mov.l pc_inst_hdd_va,r1     // MLOG_STATE + 0x220
mov.l r0,@(0x04,r1)         // hdd_next_seq = 1
mov #-0x1,r0
mov.l r0,@(0x30,r1)         // usb_src_fd = -1
mov.l r0,@(0x34,r1)         // usb_dst_fd = -1

// Seed default status string at 0x0A000790 (PCFG loads asynchronously on HDLMFD_File!)
mov.l pc_inst_fn_fstat,r1
jsr @r1
nop

pc_inst_bind_hooks:
// Install MFD_LOG hooks ONLY (cid 25 L1/L2, cid 27 idle "--", HDLMFD_File 0x11d2, Small SPEED center)
mov.l pc_inst_h_l1_va,r1
mov.l pc_inst_fn_l1,r0
mov.l r0,@r1
mov.l pc_inst_h_l2_va,r1
mov.l pc_inst_fn_l2,r0
mov.l r0,@r1
mov.l pc_inst_h_c27_va,r1
mov.l pc_inst_fn_c27,r0
mov.l r0,@r1
mov.l pc_inst_h_fw_va,r1
mov.l pc_inst_fn_fw,r0
mov.l r0,@r1

// Center stock Small SPEED (0x091F591C): x+31->x+10, align 0x24->0x22, w 140->240
mov.l pc_inst_spd_x_va,r1
mov.w pc_inst_spd_x_new,r0
mov.w r0,@r1
mov.l pc_inst_spd_a_va,r1
mov.w pc_inst_spd_a_new,r0
mov.w r0,@r1
mov.l pc_inst_spd_w_va,r1
mov.w pc_inst_spd_w_new,r0
mov.w r0,@r1

// Flush D/I cache around patched literals 0x091EFBA8, 0x091F00A0..A8, and 0x091F59E0..A30
mov.l pc_inst_fl1_va,r4
mov #0x40,r5
mov.l pc_inst_csync,r1
jsr @r1
nop
mov.l pc_inst_fl2_va,r4
mov #0x40,r5
mov.l pc_inst_csync,r1
jsr @r1
nop
mov.l pc_inst_fl3_va,r4
mov #0x60,r5
mov.l pc_inst_csync,r1
jsr @r1
nop

pc_inst_ret:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// phase_c_restore(r4=warm_flag):
//   - warm_flag == 1 (USB hot-reload): restores UI/render hooks, keeps active MLG session &
//     0x09F0CCD8 intact while busy/open so nothing drops mid-reload!
//   - warm_flag == 0 (full DEACTIVATE): stops MLG session & serializes close + 0x09F0CCD8
//     unhook on HDLMFD_File via FIFO msg 0x57 (with full sync fallback including USB fds).
.align 2
phase_c_restore:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15

mov r4,r10                  // r10 = warm_flag
mov.l pc_inst_state_va,r8
mov #0x0,r0
tst r10,r10
bf pc_rst_keep_inst
mov.l r0,@(0x00,r8)         // installed = 0 only on full DEACTIVATE (warm == 0)!
pc_rst_keep_inst:

// Always clear stock HMI "USB LOGGING" banner (0x0A171BEE = 0)
mov.l pc_inst_hmi_act_va,r1
mov.w r0,@r1

// Restore render hooks & stock Small SPEED alignment
mov.l pc_inst_h_l1_va,r1
mov.l pc_inst_stk_l1,r0
mov.l r0,@r1
mov.l pc_inst_h_l2_va,r1
mov.l pc_inst_stk_l2,r0
mov.l r0,@r1
mov.l pc_inst_h_c27_va,r1
mov.l pc_inst_stk_c27,r0
mov.l r0,@r1
mov.l pc_inst_spd_x_va,r1
mov.w pc_inst_spd_x_stk,r0
mov.w r0,@r1
mov.l pc_inst_spd_a_va,r1
mov.w pc_inst_spd_a_stk,r0
mov.w r0,@r1
mov.l pc_inst_spd_w_va,r1
mov.w pc_inst_spd_w_stk,r0
mov.w r0,@r1

mov.l pc_inst_off_mlg,r0
add r8,r0
mov r0,r9                   // r9 = MLOG_STATE + 0x100

// Warm reload: keep active MLG session alive & keep 0x09F0CCD8 hooked if busy/open!
tst r10,r10
bt pc_rst_cold_stop
mov.l @(0x20,r9),r1         // mlg_flush_busy?
tst r1,r1
bf pc_rst_fl
mov.l @(0x04,r9),r0         // mlg_fd >= 0?
cmp/pz r0
bt pc_rst_fl
mov.l pc_inst_hdd_va,r1
mov.l @(0x30,r1),r0         // usb_src_fd >= 0?
cmp/pz r0
bt pc_rst_fl
mov.l @(0x34,r1),r0         // usb_dst_fd >= 0?
cmp/pz r0
bt pc_rst_fl
mov.l pc_inst_h_fw_va,r1
mov.l pc_inst_stk_fw,r0
mov.l r0,@r1
bra pc_rst_fl
nop

pc_rst_cold_stop:
// Full DEACTIVATE: stop MLG session & serialize close + 0x09F0CCD8 unhook via FIFO msg 0x57
mov #0x0,r0
mov.l r0,@(0x00,r9)         // mlg_active = 0
mov.l @(0x20,r9),r1         // mlg_flush_busy?
tst r1,r1
bf pc_rst_send_fin
mov.l @(0x04,r9),r0         // mlg_fd >= 0?
cmp/pz r0
bt pc_rst_send_fin
mov.l pc_inst_hdd_va,r1
mov.l @(0x30,r1),r0         // usb_src_fd >= 0?
cmp/pz r0
bt pc_rst_send_fin
mov.l @(0x34,r1),r0         // usb_dst_fd >= 0?
cmp/pz r0
bt pc_rst_send_fin
// Idle & no open fd: safe to restore HDLMFD_File 0x11d2 handler pointer right now
mov.l pc_inst_h_fw_va,r1
mov.l pc_inst_stk_fw,r0
mov.l r0,@r1
bra pc_rst_fl
nop

pc_rst_send_fin:
add #-0x20,r15
mov r15,r5
mov #0x0,r0
mov.l r0,@(0x00,r5)
mov.l r0,@(0x04,r5)
mov.l r0,@(0x08,r5)
mov.l r0,@(0x0C,r5)
mov.l r0,@(0x14,r5)
mov.l r0,@(0x18,r5)
mov.l r0,@(0x1C,r5)
mov.w pc_inst_msg_11d2,r0
mov.w r0,@(0x08,r5)
mov #0x57,r0
mov.l r0,@(0x10,r5)
mov.l pc_inst_ftask_va,r1
mov.l @r1,r4
tst r4,r4
bt pc_rst_fin_fail
mov #0x0,r6
mov.l pc_inst_osmsend,r1
jsr @r1
nop
tst r0,r0
bt pc_rst_fin_sent
pc_rst_fin_fail:
add #0x20,r15
// Send failed (no HDLMFD_File task): only do sync fallback when idle; close BOTH USB & MLG fds!
mov.l @(0x20,r9),r1
tst r1,r1
bf pc_rst_fl
mov.l pc_inst_h_fw_va,r1
mov.l pc_inst_stk_fw,r0
mov.l r0,@r1
// Close usb_src_fd & usb_dst_fd if open (C11 fix!)
mov.l pc_inst_hdd_va,r10
mov.l @(0x30,r10),r4
cmp/pz r4
bf pc_rst_cu_dst
mov #-0x1,r0
mov.l r0,@(0x30,r10)
mov.l pc_inst_close_va,r1
jsr @r1
nop
pc_rst_cu_dst:
mov.l @(0x34,r10),r4
cmp/pz r4
bf pc_rst_cu_clr
mov #-0x1,r0
mov.l r0,@(0x34,r10)
mov.l pc_inst_close_va,r1
jsr @r1
nop
pc_rst_cu_clr:
mov #0x0,r0
mov.l r0,@(0x24,r10)        // usb_sync_busy = 0
mov.l r0,@(0x28,r10)        // usb_sync_seq = 0
// Flush & close mlg_fd if open
mov.l @(0x04,r9),r4         // mlg_fd
cmp/pz r4
bf pc_rst_fl
mov.l @(0x1C,r9),r6         // mlg_buf_pos
tst r6,r6
bt pc_rst_do_close
mov.l @(0x18,r9),r0         // mlg_active_buf (0=A, 1=B)
tst r0,r0
bt pc_rst_buf_a
mov.l pc_inst_buf_b_va,r5
bra pc_rst_do_wr
nop
pc_rst_buf_a:
mov.l pc_inst_buf_a_va,r5
pc_rst_do_wr:
mov #0x0,r0
mov.l r0,@(0x1C,r9)         // mlg_buf_pos = 0
mov.l pc_inst_write_va,r1
jsr @r1
nop
mov.l @(0x04,r9),r4         // reload mlg_fd
pc_rst_do_close:
mov #-0x1,r2
mov.l r2,@(0x04,r9)         // mlg_fd = -1
mov.l pc_inst_hdd_va,r1     // 0x0A000720 (PC_HDD)
mov #0x0,r0
mov.l r0,@(0x14,r1)         // hdd_active_seq = 0 (closed segment now eligible for USB offload!)
mov.l pc_inst_close_va,r1
jsr @r1
nop
bra pc_rst_fl
nop

pc_rst_fin_sent:
add #0x20,r15

pc_rst_fl:
mov.l pc_inst_fl1_va,r4
mov #0x40,r5
mov.l pc_inst_csync,r1
jsr @r1
nop
mov.l pc_inst_fl2_va,r4
mov #0x40,r5
mov.l pc_inst_csync,r1
jsr @r1
nop
mov.l pc_inst_fl3_va,r4
mov #0x60,r5
mov.l pc_inst_csync,r1
jsr @r1
nop

pc_rst_ret:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 2
pc_inst_msg_11d2:
.word 0x11D2
pc_inst_spd_x_new:
.word 0x750A                // add #10, r5 (centered Small SPEED)
pc_inst_spd_x_stk:
.word 0x751F                // add #31, r5 (stock Small SPEED)
pc_inst_spd_a_new:
.word 0xE122                // mov #0x22, r1 (center H+V)
pc_inst_spd_a_stk:
.word 0xE124                // mov #0x24, r1 (stock right-align)
pc_inst_spd_w_new:
.word 0x00F0                // w = 240 (10 + 240/2 = 130)
pc_inst_spd_w_stk:
.word 0x008C                // w = 140 (stock)

// ---------------------------------------------------------------------------
// phase_c_ctrl_cmd(r4=cmd, r5=arg0, r6=arg1) -> r0
//   1: GET_ACCEL_MODE      -> 0/1
//   2: SET_ACCEL_MODE(v)   -> sets accel_mode, schedules async PCFG save
//   3: RESET_ACCEL         -> sets atomic accel_reset_req = 1 (C10-safe!)
//   4: GET_USB_AUTO        -> 0/1
//   5: SET_USB_AUTO(v)     -> sets usb_auto_copy, schedules async PCFG save
//   6: REQUEST_SYNC        -> sets atomic mlg_force_rotate_req + usb_force_sync (C10-safe!)
//   7: FORMAT_STATUS       -> formats live status & returns 0x0A000790
//   8: GET_ACCEL_HASH      -> 0 if accel_mode==0; else 30-bit hash of all 11+ accel words
//                             | bit30 (active) | bit31 (running)
//   9: GET_CFG_FLAGS       -> (cfg_loaded<<4) | (ecu_widgets_en<<1) | auto_usb_serial
//  10: SET_CFG_FLAG(f, v)  -> field 0=auto_usb_serial, 1=ecu_widgets_en; async PCFG save
//  11: GET_STATUS_STR_VA   -> returns 0x0A000790
// ---------------------------------------------------------------------------
.align 2
phase_c_ctrl_cmd:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l pc_inst_state_va,r8   // 0x0A000500
mov r4,r0
cmp/eq #0x1,r0
bt pc_cc_1
cmp/eq #0x2,r0
bt pc_cc_2
cmp/eq #0x3,r0
bt pc_cc_3
cmp/eq #0x4,r0
bt pc_cc_4
cmp/eq #0x5,r0
bt pc_cc_5
cmp/eq #0x6,r0
bt pc_cc_6
cmp/eq #0x7,r0
bt pc_cc_7
cmp/eq #0x8,r0
bt pc_cc_8
cmp/eq #0x9,r0
bt pc_cc_9
cmp/eq #0x0A,r0
bt pc_cc_10
cmp/eq #0x0B,r0
bt pc_cc_11
bra pc_cc_ret
mov #0x0,r0

pc_cc_1:
bra pc_cc_ret
mov.l @(0x04,r8),r0

pc_cc_2:
mov r5,r0
and #0x1,r0
mov.l r0,@(0x04,r8)         // accel_mode
mov r0,r5
mov.l pc_inst_psav_va,r1    // 0x0A0005D8 (pcfg_save_req)
mov #0x1,r0
mov.l r0,@r1
mov.l pc_inst_md_va,r1
jsr @r1
nop
bra pc_cc_ret
mov r5,r0

pc_cc_3:
// Atomic reset request processed on HDLMFD_Task in phase_c_tick!
mov.l pc_inst_arst_va,r1    // 0x0A0005CC (accel_reset_req)
mov #0x1,r0
mov.l r0,@r1
bra pc_cc_ret
mov #0x1,r0

pc_cc_4:
bra pc_cc_ret
mov.l @(0x08,r8),r0

pc_cc_5:
mov r5,r0
and #0x1,r0
mov.l r0,@(0x08,r8)         // usb_auto_copy
mov r0,r5
mov.l pc_inst_psav_va,r1    // 0x0A0005D8 (pcfg_save_req)
mov #0x1,r0
mov.l r0,@r1
bra pc_cc_ret
mov r5,r0

pc_cc_6:
// C10 FIX: NEVER call pc_mlg_trigger_flush from HMI_menu! Set atomic flags for HDLMFD_Task!
mov.l pc_inst_frot_va,r1    // 0x0A0005D0 (mlg_force_rotate_req)
mov #0x1,r0
mov.l r0,@r1
mov.l pc_inst_hdd_va,r2     // 0x0A000720 (PC_HDD)
mov.l r0,@(0x3C,r2)         // usb_force_sync = 1
mov #0x0,r0
mov.l r0,@(0x20,r2)         // usb_sync_cd = 0
mov.l r0,@(0x2C,r2)         // clear usb_sync_err so manual Sync recovers without USB replug!
bra pc_cc_ret
mov #0x1,r0

pc_cc_7:
mov.l pc_inst_fn_fstat,r1
jsr @r1
nop
pc_cc_11:
mov.l pc_inst_str5,r0       // 0x0A000790
bra pc_cc_ret
nop

pc_cc_8:
// LOG_CMD_GET_ACCEL_HASH: 0 if accel_mode == 0; else 30-bit hash over all accel words | bit30 | bit31(running)
mov.l @(0x04,r8),r0         // accel_mode
tst r0,r0
bt pc_cc_ret
mov #0x0,r0                 // hash accumulator
mov r8,r1
add #0x14,r1                // start at +0x14 (stand_state) -> hash 22 words (+0x14..+0x68)
mov #0x16,r3
pc_cc_hlp:
mov.l @r1+,r2
shll r0
xor r2,r0
add #0x11,r0
dt r3
bf pc_cc_hlp
mov.l pc_inst_hmask,r2      // 0x3FFFFFFF
and r2,r0
mov.l pc_inst_hact,r2       // 0x40000000 (bit30: accel_active)
or r2,r0
// Check running: stand_state (+0x14) == 2 || roll_state (+0x28) == 2
mov.l @(0x14,r8),r1
mov #0x2,r2
cmp/eq r2,r1
bt pc_cc_hrun
mov.l @(0x28,r8),r1
cmp/eq r2,r1
bf pc_cc_ret
pc_cc_hrun:
mov.l pc_inst_hrun,r2       // 0x80000000 (bit31: running)
bra pc_cc_ret
or r2,r0

pc_cc_9:
// GET_CFG_FLAGS: (log_en_cfg<<5) | (cfg_loaded<<4) | (ecu_widgets_en<<1) | auto_usb_serial
//   bit0: auto_usb_serial, bit1: ecu_widgets_en, bit4: cfg_loaded,
//   bit5: log_en_saved (PCFG owns HDD Data Log), bit6: log_en_val (0/1)
mov.l pc_inst_cfgl_va,r1    // 0x0A0005E8
mov.l @(0x10,r1),r0         // +0xF8 log_en_cfg (bits 0..1)
and #0x3,r0
shll2 r0
shll2 r0
shll r0                     // << 5
mov r0,r2                   // r2 = acc
mov.l @(0x00,r1),r0         // cfg_loaded
and #0x1,r0
shll2 r0
shll2 r0                    // << 4
or r0,r2
mov.l @(0x0C,r1),r0         // +0xF4 ecu_widgets_en
and #0x1,r0
shll r0                     // << 1
or r0,r2
mov.l @(0x08,r1),r0         // +0xF0 auto_usb_serial
and #0x1,r0
bra pc_cc_ret
or r2,r0

pc_cc_10:
// SET_CFG_FLAG(arg0=field 0..3, arg1=val 0/1)
//   0: auto_usb_serial, 1: ecu_widgets_en, 2: log_enabled (sets saved+dev4_confirmed+save),
//   3: confirm_dev4 (no save)
mov r6,r0
and #0x1,r0
mov.l pc_inst_cfgl_va,r1    // 0x0A0005E8
tst r5,r5
bf pc_cc_10_f1
mov.l r0,@(0x08,r1)         // +0xF0 auto_usb_serial
bra pc_cc_10_sv
nop
pc_cc_10_f1:
mov #0x1,r2
cmp/eq r2,r5
bf pc_cc_10_f2
mov.l r0,@(0x0C,r1)         // +0xF4 ecu_widgets_en
bra pc_cc_10_sv
nop
pc_cc_10_f2:
mov #0x2,r2
cmp/eq r2,r5
bf pc_cc_10_f3
shll r0
or #0x1,r0                  // bit0=1 (saved), bit1=val
mov.l r0,@(0x10,r1)         // +0xF8 log_en_cfg
mov #0x1,r2
mov.l r2,@(0x04,r1)         // +0xEC dev4_confirmed = 1
mov r6,r0
and #0x1,r0                 // return val in r0
bra pc_cc_10_sv
nop
pc_cc_10_f3:
mov #0x3,r2
cmp/eq r2,r5
bf pc_cc_ret
mov #0x1,r0
mov.l r0,@(0x04,r1)         // +0xEC dev4_confirmed = 1
bra pc_cc_ret
nop
pc_cc_10_sv:
mov r0,r5
mov.l pc_inst_psav_va,r1    // 0x0A0005D8 (pcfg_save_req)
mov #0x1,r0
mov.l r0,@r1
mov r5,r0

pc_cc_ret:
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

.align 4
pc_inst_hdd_va:
.long 0x0A000720
pc_inst_fn_fstat:
.long pc_fmt_log_status
pc_inst_str5:
.long 0x0A000790            // dynamic Settings logger status buffer
pc_inst_h_c27_va:
.long 0x091F00A8
pc_inst_fn_c27:
.long pc_l2_cid27
pc_inst_stk_c27:
.long 0x091FC338
pc_inst_spd_x_va:
.long 0x091F59E4
pc_inst_spd_a_va:
.long 0x091F59F6
pc_inst_spd_w_va:
.long 0x091F5A26
pc_inst_fl3_va:
.long 0x091F59E0
pc_inst_magic_val:
.long 0x474C464D            // "MFLG" one-time cold-init magic
pc_inst_ftask_va:
.long 0x0CBFEB08            // HDLMFD_File OSM task handle
pc_inst_osmsend:
.long 0x08209D74            // OSM_SendMsg
pc_inst_state_va:
.long 0x0A000500
pc_inst_arst_va:
.long 0x0A0005CC            // accel_reset_req
pc_inst_frot_va:
.long 0x0A0005D0            // mlg_force_rotate_req
pc_inst_psav_va:
.long 0x0A0005D8            // pcfg_save_req
pc_inst_cfgl_va:
.long 0x0A0005E8            // cfg_loaded (+0x08=auto_usb_serial, +0x0C=ecu_widgets_en)
pc_inst_md_va:
.long pc_mark_dirty
pc_inst_hmask:
.long 0x3FFFFFFF
pc_inst_hact:
.long 0x40000000
pc_inst_hrun:
.long 0x80000000
pc_inst_clr_cnt:
.long 0x00000100
pc_inst_off_mlg:
.long 0x00000100
pc_inst_h_l1_va:
.long 0x091EFBA8
pc_inst_fn_l1:
.long phase_c_l1_cid25
pc_inst_stk_l1:
.long 0x091FB590
pc_inst_h_l2_va:
.long 0x091F00A0
pc_inst_fn_l2:
.long phase_c_l2_cid25
pc_inst_stk_l2:
.long 0x091FB5E8
pc_inst_h_fw_va:
.long 0x09F0CCD8            // HDLMFD_File 0x11d2 fn_ptr
pc_inst_fn_fw:
.long phase_c_file_write
pc_inst_stk_fw:
.long 0x09216874
pc_inst_fl1_va:
.long 0x091EFBA0
pc_inst_fl2_va:
.long 0x091F0090
pc_inst_csync:
.long 0x092E2E40
pc_inst_close_va:
.long 0x0933F940
pc_inst_write_va:
.long 0x0933FAA0
pc_inst_hmi_act_va:
.long 0x0A171BEE
pc_inst_buf_a_va:
.long 0x0A001500
pc_inst_buf_b_va:
.long 0x0A005500

// ===========================================================================
// 2. Utility helpers (zero FPU, zero external libc dependencies)
//    - pc_udiv32(r4=num, r5=den) -> r0=quot, r1=rem (clobbers r2,r3)
//    - pc_fmt_cs(r4=cs, r5=dst_buf) -> formats "XX.XX" or "--.--" if cs==0
//    - pc_fmt_u32(r4=val, r5=dst_buf) -> returns ptr to NUL in r0
//    - pc_queue_marker(r4=str_ptr) -> queues 50-byte ASCII marker for MLG
// ===========================================================================
.align 2
pc_udiv32:
tst r5,r5
bf pc_udiv_go
mov #0x0,r0
rts
mov #0x0,r1
pc_udiv_go:
mov #0x0,r0                 // quot
mov #0x0,r1                 // rem
mov #0x20,r2                // 32 bits
pc_udiv_lp:
shll r4                     // MSB of num -> T
rotcl r1                    // rem = (rem << 1) | T
cmp/hs r5,r1
bf pc_udiv_no
sub r5,r1
sett
bra pc_udiv_st
nop
pc_udiv_no:
clrt
pc_udiv_st:
rotcl r0
dt r2
bf pc_udiv_lp
rts
nop

// Format centiseconds (r4) into r5 as "X.XX" or "XX.XX" (or "--.--" if 0).
// Clamps to 9999 (99.99 s). Returns ptr to NUL in r0.
.align 2
pc_fmt_cs:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r5,r8
tst r4,r4
bf pc_fcs_nz
mov #0x2D,r0                // '-'
mov.b r0,@r8
add #0x1,r8
mov.b r0,@r8
add #0x1,r8
mov #0x2E,r0                // '.'
mov.b r0,@r8
add #0x1,r8
mov #0x2D,r0
mov.b r0,@r8
add #0x1,r8
mov.b r0,@r8
add #0x1,r8
mov #0x0,r0
mov.b r0,@r8
bra pc_fcs_ret
mov r8,r0

pc_fcs_nz:
mov.l pc_fcs_9999,r1
cmp/hi r1,r4
bf pc_fcs_ok
mov r1,r4
pc_fcs_ok:
mov #0x64,r5                // 100
bsr pc_udiv32               // r0=secs (0..99), r1=cs (0..99)
nop
mov r1,r9                   // save cs
// Format secs (1 or 2 digits)
mov r0,r4
mov #0x0A,r5
bsr pc_udiv32               // r0=tens, r1=ones
nop
tst r0,r0
bt pc_fcs_ones
add #0x30,r0
mov.b r0,@r8
add #0x1,r8
pc_fcs_ones:
add #0x30,r1
mov.b r1,@r8
add #0x1,r8
mov #0x2E,r0                // '.'
mov.b r0,@r8
add #0x1,r8
// Format 2-digit cs
mov r9,r4
mov #0x0A,r5
bsr pc_udiv32
nop
add #0x30,r0
mov.b r0,@r8
add #0x1,r8
add #0x30,r1
mov.b r1,@r8
add #0x1,r8
mov #0x0,r0
mov.b r0,@r8
mov r8,r0

pc_fcs_ret:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Copy NUL-terminated ASCII from r4 into r5 (max 49 chars), returns ptr to NUL in r0.
.align 2
pc_strcpy_end:
mov r5,r0
pc_sc_lp:
mov.b @r4+,r1
mov.b r1,@r0
tst r1,r1
bt pc_sc_done
bra pc_sc_lp
add #0x1,r0
pc_sc_done:
rts
nop

// Queue ASCII marker string (r4) into PC_STATE + 0x1E0 (50 bytes NUL-padded).
.align 2
pc_queue_marker:
mov.l pc_qm_dst_va,r1       // PC_STATE + 0x1E0
mov r1,r2
add #0x4,r2                 // mlg_marker_txt[50]
mov #0x31,r3                // max 49 chars
pc_qm_lp:
mov.b @r4+,r0
mov.b r0,@r2
tst r0,r0
bt pc_qm_pad
add #0x1,r2
dt r3
bf pc_qm_lp
mov #0x0,r0
mov.b r0,@r2
pc_qm_pad:
mov r1,r3
add #0x36,r3                // end = +0x1E0 + 4 + 50
mov #0x0,r0
pc_qm_z:
cmp/hs r3,r2
bt pc_qm_set
mov.b r0,@r2
bra pc_qm_z
add #0x1,r2
pc_qm_set:
mov #0x1,r0
mov.l r0,@r1                // mlg_marker_pending = 1
rts
nop

// Mark perf_cache.dirty_all = 1 so Page F immediately redraws on mode/reset change.
.align 2
pc_mark_dirty:
mov.l pc_md_rt_va,r1        // V6_RT_BASE (0x0ECCD630)
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt pc_md_ret
mov.l pc_md_pc_off,r0       // 0x5384 (perf_cache.dirty_all)
add r0,r2
mov #0x1,r0
mov.l r0,@r2
pc_md_ret:
rts
nop

.align 4
pc_fcs_9999:
.long 0x0000270F
pc_qm_dst_va:
.long 0x0A0006E0
pc_md_rt_va:
.long 0x0ECCD630
pc_md_pc_off:
.long 0x00005384

// ---------------------------------------------------------------------------
// 2b. pc_l2_cid27, pc_fmt_u32, Atomic A/B pc_load_pcfg_ab & pc_save_pcfg_ab
// ---------------------------------------------------------------------------

// Hook on 0x091F00A8 (cid 27 ELAPSED TIME L2, stock 0x091FC338).
// When stock Lap Timer is idle (sp[8] == NULL), stock draws nothing; draw centered "--".
.align 2
pc_l2_cid27:
mov.l @(0x08,r15),r0        // pbVar3 (non-NULL when Lap Timer active)
tst r0,r0
bt pc_c27_idle
mov.l pc_so_stk_c27,r1      // 0x091FC338
jmp @r1
nop
pc_c27_idle:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                   // ctx
mov r5,r9
exts.w r9,r9                // x
mov r6,r10
exts.w r10,r10              // y
add #-0x40,r15
add #-0x40,r15              // -0x80: 0..15 out args, 16..127 ctx_save (112 B >= stock 100 B!)
mov r8,r4
mov r15,r5
add #0x10,r5
mov.l pc_so_sctx,r1
jsr @r1
nop
mov r8,r4
mov.l pc_so_c27_d,r5        // 0x00DEDEE7 (stock ELAPSED TIME day)
mov.l pc_so_c27_n,r6        // 0x00B5B5BD (stock ELAPSED TIME night)
mov.l pc_so_scol,r1
jsr @r1
nop
mov r8,r4
mov #0x2,r5                 // digital font 2
mov.l pc_so_sfnt,r1
jsr @r1
nop
mov r8,r4
mov #0x38,r5                // 56 px
mov #0x38,r6
mov.l pc_so_sfsz,r1
jsr @r1
nop
// draw_text(ctx, x+10, y+85, w=240, h=72, max=6, "--", align=0x22)
mov #0x48,r0                // h = 72
mov.l r0,@(0x00,r15)
mov #0x6,r0
mov.l r0,@(0x04,r15)
mov.l pc_so_dash_str,r0     // "--"
mov.l r0,@(0x08,r15)
mov #0x22,r0                // center H+V
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
add #0x0A,r5                // x + 10
mov r10,r6
add #0x55,r6                // y + 85 (exact stock seconds band)
mov.w pc_so_w240,r7         // w = 240
mov.l pc_so_dtxt,r1
jsr @r1
nop
mov r8,r4
mov r15,r5
add #0x10,r5
mov.l pc_so_rctx,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop
.align 2
pc_so_w240:
.word 0x00F0

// Format unsigned integer (r4, 0..9999) into r5 with no leading zeros. Returns ptr to NUL in r0.
.align 2
pc_fmt_u32:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r5,r8
tst r4,r4
bf pc_fu_nz
mov #0x30,r0
mov.b r0,@r8
add #0x1,r8
bra pc_fu_end
nop
pc_fu_nz:
add #-0x10,r15              // temp reversed digits
mov #0x0,r9                 // digit count
pc_fu_lp:
mov #0x0A,r5
mov.l pc_so_udiv_va,r1
jsr @r1                     // r0=quot, r1=rem
nop
add #0x30,r1
mov r15,r2
add r9,r2
mov.b r1,@r2
add #0x1,r9
mov r0,r4
tst r4,r4
bf pc_fu_lp
pc_fu_rev:
add #-0x1,r9
mov r15,r2
add r9,r2
mov.b @r2,r0
mov.b r0,@r8
add #0x1,r8
tst r9,r9
bf pc_fu_rev
add #0x10,r15
pc_fu_end:
mov #0x0,r0
mov.b r0,@r8
mov r8,r0
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Helper: pc_read_one_pcfg(r4=path, r5=buf_32b) -> r0=ver (0=bad, 1="PCF1", 2="PCF2", 3="PCF3"), r1=seq
// Strictly called on HDLMFD_File task!
.align 2
pc_read_one_pcfg:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r5,r9                   // buf (32 B)
mov #0x0,r5                 // O_RDONLY
mov #0x0,r6
mov.l pc_so_open_va,r1
jsr @r1
nop
mov r0,r8
cmp/pz r8
bf pc_rop_fail
mov r8,r4
mov r9,r5
mov #0x20,r6                // read up to 32 B (28 B PCF3 / 20 B PCF2 / 16 B PCF1)
mov.l pc_so_read_va,r1
jsr @r1
nop
mov.l r0,@-r15
mov r8,r4
mov.l pc_so_close_va,r1
jsr @r1
nop
mov.l @r15+,r0              // read len
mov.l @(0x00,r9),r2         // magic
cmp/eq #0x20,r0
bt pc_rop_v3
cmp/eq #0x14,r0
bt pc_rop_v2
cmp/eq #0x10,r0
bf pc_rop_fail
mov.l pc_so_pcfg_mag,r1     // "PCF1"
cmp/eq r1,r2
bf pc_rop_fail
mov #0x1,r0
bra pc_rop_ret
mov #0x0,r1

pc_rop_v2:
mov.l pc_so_pcfg_mag2,r1    // "PCF2"
cmp/eq r1,r2
bf pc_rop_fail
mov #0x2,r0
bra pc_rop_ret
mov #0x0,r1

pc_rop_v3:
// Format "PCF3" (32 B): +0x00 magic, +0x04 ver=3, +0x08 crc32(bytes 0x0C..0x1F = 20 B),
// +0x0C seq, +0x10 accel_mode, +0x14 usb_auto_copy, +0x18 ecu_widgets_en, +0x1C auto_usb_serial
mov.l pc_so_pcfg_mag3,r1    // "PCF3"
cmp/eq r1,r2
bf pc_rop_fail
mov.l @(0x04,r9),r0
cmp/eq #0x3,r0
bf pc_rop_fail
mov #0x0,r4
mov r9,r5
add #0x0C,r5
mov #0x14,r6                // 20 bytes (seq + 4 flags)
mov.l pc_so_crc32_va,r1     // 0x0905D4E0
jsr @r1
nop
mov.l @(0x08,r9),r1
cmp/eq r1,r0
bf pc_rop_fail
mov #0x3,r0
bra pc_rop_ret
mov.l @(0x0C,r9),r1         // seq

pc_rop_fail:
mov #0x0,r0
mov #0x0,r1
pc_rop_ret:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Atomic A/B PCFG Loader (PCFG.A / PCFG.B, legacy fallback PCFG.dat) on HDLMFD_File!
.align 2
pc_load_pcfg_ab:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
add #-0x40,r15              // r15+0x00 = bufA (32 B), r15+0x20 = bufB (32 B)

// 1) Probe PCFG.A
mov.l pc_so_pcfga_va,r4
mov r15,r5
bsr pc_read_one_pcfg
nop
mov r0,r8                   // verA
mov r1,r9                   // seqA

// 2) Probe PCFG.B
mov.l pc_so_pcfgb_va,r4
mov r15,r5
add #0x20,r5
bsr pc_read_one_pcfg
nop
mov r0,r10                  // verB
mov r1,r11                  // seqB

mov #0x3,r0
cmp/eq r0,r10
bf pc_lpa_chk_a
cmp/eq r0,r8
bf pc_lpa_use_b
cmp/hi r9,r11               // seqB > seqA?
bf pc_lpa_use_a
pc_lpa_use_b:
mov r15,r12
add #0x20,r12               // winner = bufB
mov r11,r9                  // seq = seqB
bra pc_lpa_apply_v3
nop

pc_lpa_chk_a:
cmp/eq r0,r8
bf pc_lpa_legacy
pc_lpa_use_a:
mov r15,r12                 // winner = bufA
pc_lpa_apply_v3:
// Always record persisted pcfg_seq (+0x00) first; if user already toggled a setting
// before cold load completed (pcfg_save_req @ +0x04 != 0), preserve their fresh RAM
// flags and mark cfg_loaded = 1 so cmd=8 immediately persists next_seq = pcfg_seq + 1!
mov.l pc_so_pseq_va,r1      // 0x0A0005D4 (pcfg_seq), +0x04 = pcfg_save_req
mov.l r9,@r1                // pcfg_seq = winner_seq
mov.l @(0x04,r1),r0         // pcfg_save_req?
tst r0,r0
bf pc_lpa_mark_loaded
mov.l pc_so_state_va,r2
mov.l @(0x10,r12),r0
and #0x1,r0
mov.l r0,@(0x04,r2)         // accel_mode
mov.l @(0x14,r12),r0
and #0x1,r0
mov.l r0,@(0x08,r2)         // usb_auto_copy
mov.l @(0x18,r12),r0
and #0x1,r0
mov.l pc_so_ecucfg_va,r1
mov.l r0,@r1                // ecu_widgets_en
mov.l @(0x1C,r12),r0        // packed: bit0=auto_usb_serial, bits1..2=log_en_cfg
mov r0,r3
and #0x1,r0
mov.l pc_so_usbcfg_va,r1
mov.l r0,@r1                // auto_usb_serial
shlr r3
mov r3,r0
and #0x3,r0                 // log_en_cfg (bit0=saved, bit1=val)
mov.l pc_so_cfgl_va,r1
mov.l r0,@(0x10,r1)         // 0x0A0005F8 = log_en_cfg
tst #0x1,r0                 // log_en_saved == 1?
bt pc_lpa_mark_loaded
shlr r0                     // log_en_val (0/1)
tst r0,r0
bt pc_lpa_set_lsw
mov.l pc_so_nismo_va,r1     // 0x0A171C44
mov.l r0,@r1                // Nismo = 1 (required for LapLogSw)
pc_lpa_set_lsw:
mov.l pc_so_lapsw_va,r1     // 0x0A171C40
mov.l r0,@r1                // LapLogSw = log_en_val
pc_lpa_mark_loaded:
mov.l pc_so_cfgl_va,r1
mov #0x1,r0
mov.l r0,@r1                // cfg_loaded = 1
bra pc_lpa_ret
nop

pc_lpa_legacy:
// Legacy fallback: /dev4/USER/MFD/MTR/PCFG.dat ("PCF2" or "PCF1")
mov.l pc_so_pcfg_path,r4
mov r15,r5
bsr pc_read_one_pcfg
nop
tst r0,r0
bt pc_lpa_none
mov r0,r8
mov.l pc_so_pseq_va,r1      // +0x04 = pcfg_save_req
mov.l @(0x04,r1),r0
tst r0,r0
bf pc_lpa_leg_ok            // user toggled setting before load -> preserve RAM flags!
mov.l pc_so_state_va,r2
mov.l @(0x04,r15),r0
and #0x1,r0
mov.l r0,@(0x04,r2)         // accel_mode
mov.l @(0x08,r15),r0
and #0x1,r0
mov.l r0,@(0x08,r2)         // usb_auto_copy
mov.l @(0x0C,r15),r0
and #0x1,r0
mov.l pc_so_ecucfg_va,r1
mov.l r0,@r1                // ecu_widgets_en
mov #0x2,r0
cmp/eq r0,r8
bf pc_lpa_leg_ok
mov.l @(0x10,r15),r0
and #0x1,r0
mov.l pc_so_usbcfg_va,r1
mov.l r0,@r1                // auto_usb_serial
pc_lpa_leg_ok:
mov.l pc_so_cfgl_va,r1
mov #0x1,r0
mov.l r0,@r1                // cfg_loaded = 1
bra pc_lpa_ret
nop

pc_lpa_none:
// Mark cfg_loaded=1 when no file exists IF /dev4 is mounted (0x0A170CE8 == 1 OR dev4_confirmed != 0)!
mov.l pc_so_cfgl_va,r1      // 0x0A0005E8 (+0x04 = dev4_confirmed)
mov.l @(0x04,r1),r0
tst r0,r0
bf pc_lpa_none_ok
mov.l pc_so_rflg_va,r2
mov.l @r2,r0
cmp/eq #0x1,r0
bf pc_lpa_ret
pc_lpa_none_ok:
mov #0x1,r0
mov.l r0,@r1                // cfg_loaded = 1
pc_lpa_ret:
add #0x40,r15
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Atomic A/B PCFG Saver (32 B "PCF3" with CRC-32 + seq_num, alternating .A / .B) on HDLMFD_File!
.align 2
pc_save_pcfg_ab:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
add #-0x20,r15              // 32-byte PCF3 record on stack

// Ensure /dev4/USER/MFD and /dev4/USER/MFD/MTR directories exist
mov.l pc_so_dir1_va,r4
mov.l pc_so_mkdir_va,r1
jsr @r1
nop
mov.l pc_so_dir2_va,r4
mov.l pc_so_mkdir_va,r1
jsr @r1
nop

mov.l pc_so_pseq_va,r1      // 0x0A0005D4 (pcfg_seq)
mov.l @r1,r9
add #0x1,r9                 // next_seq = pcfg_seq + 1
mov.l pc_so_pcfg_mag3,r0    // "PCF3"
mov.l r0,@(0x00,r15)
mov #0x3,r0
mov.l r0,@(0x04,r15)        // ver = 3
mov.l r9,@(0x0C,r15)        // seq = next_seq
mov.l pc_so_state_va,r2
mov.l @(0x04,r2),r0
and #0x1,r0
mov.l r0,@(0x10,r15)        // accel_mode
mov.l @(0x08,r2),r0
and #0x1,r0
mov.l r0,@(0x14,r15)        // usb_auto_copy
mov.l pc_so_ecucfg_va,r1
mov.l @r1,r0
and #0x1,r0
mov.l r0,@(0x18,r15)        // ecu_widgets_en
mov.l pc_so_usbcfg_va,r1
mov.l @r1,r0
and #0x1,r0                 // bit0: auto_usb_serial
mov.l pc_so_cfgl_va,r1
mov.l @(0x10,r1),r1         // log_en_cfg (bits 0..1)
mov #0x3,r2
and r2,r1
shll r1                     // bits 1..2
or r1,r0
mov.l r0,@(0x1C,r15)        // packed auto_usb_serial | (log_en_cfg << 1)

// Compute CRC-32 over bytes 0x0C..0x1F (20 bytes)
mov #0x0,r4
mov r15,r5
add #0x0C,r5
mov #0x14,r6
mov.l pc_so_crc32_va,r1
jsr @r1
nop
mov.l r0,@(0x08,r15)

// Alternate A/B slot: even next_seq -> PCFG.A, odd -> PCFG.B
mov r9,r0
tst #0x1,r0
bt pc_spa_use_a
mov.l pc_so_pcfgb_va,r4
bra pc_spa_open
nop
pc_spa_use_a:
mov.l pc_so_pcfga_va,r4
pc_spa_open:
mov.l pc_so_oflags,r5       // 0x601
mov.l pc_so_omode,r6        // 0x1B6
mov.l pc_so_open_va,r1
jsr @r1
nop
mov r0,r8
cmp/pz r8
bf pc_spa_ret
mov r8,r4
mov r15,r5
mov #0x20,r6                // 32 B
mov.l pc_so_write_va,r1
jsr @r1
nop
mov.l r0,@-r15
mov r8,r4
mov.l pc_so_close_va,r1
jsr @r1
nop
mov.l @r15+,r0
cmp/eq #0x20,r0             // Commit pcfg_seq ONLY if full 32 B written!
bf pc_spa_ret
mov.l pc_so_pseq_va,r1
mov.l r9,@r1
pc_spa_ret:
add #0x20,r15
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 4
pc_so_stk_c27:
.long 0x091FC338
pc_so_sctx:
.long 0x091F9C08
pc_so_rctx:
.long 0x091F9C68
pc_so_scol:
.long 0x091F9E3C
pc_so_sfnt:
.long 0x0800A090
pc_so_sfsz:
.long 0x0800A0EC
pc_so_dtxt:
.long 0x091F9EC4
pc_so_c27_d:
.long 0x00DEDEE7
pc_so_c27_n:
.long 0x00B5B5BD
pc_so_dash_str:
.long pc_str_dash2
pc_so_udiv_va:
.long pc_udiv32
pc_so_state_va:
.long 0x0A000500
pc_so_pseq_va:
.long 0x0A0005D4
pc_so_ecucfg_va:
.long 0x0A0005F4
pc_so_usbcfg_va:
.long 0x0A0005F0
pc_so_cfgl_va:
.long 0x0A0005E8
pc_so_rflg_va:
.long 0x0A170CE8
pc_so_nismo_va:
.long 0x0A171C44
pc_so_lapsw_va:
.long 0x0A171C40
pc_so_pcfg_mag:
.long 0x31464350            // "PCF1"
pc_so_pcfg_mag2:
.long 0x32464350            // "PCF2"
pc_so_pcfg_mag3:
.long 0x33464350            // "PCF3"
pc_so_pcfg_path:
.long pc_str_pcfg_path
pc_so_pcfga_va:
.long pc_str_pcfg_a
pc_so_pcfgb_va:
.long pc_str_pcfg_b
pc_so_dir1_va:
.long pc_str_hdir1
pc_so_dir2_va:
.long pc_str_hdir_mtr
pc_so_crc32_va:
.long 0x0905D4E0
pc_so_mkdir_va:
.long 0x09354F80
pc_so_open_va:
.long 0x0933F560
pc_so_read_va:
.long 0x0933FA40
pc_so_write_va:
.long 0x0933FAA0
pc_so_close_va:
.long 0x0933F940
pc_so_oflags:
.long 0x00000601
pc_so_omode:
.long 0x000001B6

// ===========================================================================
// 3. phase_c_reset_accel() - Clear LAST/BEST accel records & re-arm cleanly
// ===========================================================================
.align 2
phase_c_reset_accel:
sts.l PR,@-r15
mov.l pc_ra_state_va,r1
mov #0x0,r0
mov.l r0,@(0x14,r1)         // stand_state = IDLE
mov.l r0,@(0x18,r1)         // stand_t0_ms
mov.l r0,@(0x1C,r1)         // stand_flags
mov.l r0,@(0x20,r1)         // stand_dist_num
mov.l r0,@(0x24,r1)         // stand_live_cs
mov.l r0,@(0x28,r1)         // roll_state = IDLE
mov.l r0,@(0x2C,r1)         // roll_t0_ms
mov.l r0,@(0x30,r1)         // roll_live_cs
mov.l r0,@(0x34,r1)         // last_0_60_cs
mov.l r0,@(0x38,r1)         // best_0_60_cs
mov.l r0,@(0x3C,r1)         // last_0_100_cs
add #0x40,r1
mov.l r0,@(0x00,r1)         // best_0_100_cs
mov.l r0,@(0x04,r1)         // last_100_200_cs
mov.l r0,@(0x08,r1)         // best_100_200_cs
mov.l r0,@(0x0C,r1)         // last_400m_cs
mov.l r0,@(0x10,r1)         // best_400m_cs
mov.l r0,@(0x14,r1)         // last_trap_kmh
mov.l r0,@(0x18,r1)         // best_trap_kmh
mov.l r0,@(0x1C,r1)         // hero_cs
mov.l r0,@(0x20,r1)         // hero_mode
mov.l r0,@(0x28,r1)         // dist_m
bsr pc_mark_dirty
nop
mov #0x0,r0
lds.l @r15+,PR
rts
nop

.align 4
pc_ra_state_va:
.long 0x0A000500

// ===========================================================================
// 4. phase_c_tick(r4=now_tick, r5=MFS1) - Called every 20 ms from worker
// ===========================================================================
.align 2
phase_c_tick:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r4,r8                   // r8 = now_tick (10 ms units)
mov r5,r9                   // r9 = MFS1
mov.l pc_tk_state_va,r10    // r10 = PC_STATE (0x0A000500)
mov.l @(0x00,r10),r0        // installed?
tst r0,r0
bt pc_tk_ret_near

// 1. Atomic accel_reset_req (set by ctrl_cmd(3) on HMI_menu, executed safely on HDLMFD_Task!)
mov.l pc_tk_arst_va,r1      // 0x0A0005CC
mov.l @r1,r0
tst r0,r0
bt pc_tk_chk_ecu_sync
mov #0x0,r0
mov.l r0,@r1
bsr phase_c_reset_accel
nop

pc_tk_chk_ecu_sync:
// 2. Once async PCFG load finishes (cfg_loaded == 1), sync ecu_widgets_en -> ECU_CTRL via typed RPC!
mov.l pc_tk_cfgl_va,r1      // 0x0A0005E8 (cfg_loaded)
mov.l @r1,r0
tst r0,r0
bt pc_tk_mbs
mov.l pc_tk_esyn_va,r2      // 0x0A0005E0 (ecu_synced)
mov.l @r2,r0
tst r0,r0
bf pc_tk_mbs
mov.l pc_tk_ecuc_va,r3      // 0x0A0CEC00
mov.l @(0x00,r3),r0
mov.l pc_tk_ecuc_mag,r4     // "ECUC"
cmp/eq r4,r0
bf pc_tk_mark_esyn
mov.l @(0x04,r3),r0
mov.l pc_tk_abi_v2,r4       // 0x00020000
cmp/eq r4,r0
bf pc_tk_mark_esyn
mov.l @(0x14,r3),r3         // ECU_CTRL ctrl_cmd
tst r3,r3
bt pc_tk_mark_esyn
mov #0x1,r0
mov.l r0,@r2                // ecu_synced = 1
mov #0x2,r4                 // ECU_CMD_SET_ENABLED
mov.l pc_tk_ecucfg_va,r1    // 0x0A0005F4
mov.l @r1,r5
mov #0x0,r6
jsr @r3
nop
bra pc_tk_mbs
nop
pc_tk_mark_esyn:
mov #0x1,r0
mov.l r0,@r2

pc_tk_mbs:
// Resolve 13 CAN mailbox pointers if MFS1 != cached
mov.l pc_tk_off_mlg,r11
add r10,r11                 // r11 = PC_STATE + 0x100
tst r9,r9
bt pc_tk_read_spd
mov.l pc_tk_off_mfs_c,r0    // 0x48 inside +0x100
mov.l @(r0,r11),r1
cmp/eq r9,r1
bt pc_tk_read_spd
mov.l r9,@(r0,r11)          // cache MFS1
bsr pc_resolve_mboxes
nop

pc_tk_read_spd:
// Atomically read exact 0.01 km/h speed from 0x280 mailbox (index 2) via seqlock.
// Fallback to INPUT_VALUE_TABLE[8] (0x0A170A40: +0x00 mode==2, +0x08 value1=centi-km/h).
add #-0x10,r15              // 12-byte aligned atomic mailbox snapshot buffer
mov #0x0,r12                // r12 = cur_spd_001
mov #0x0,r13                // r13 = spd_valid
mov #0x2,r4                 // idx 2 = 0x280
mov r15,r5
mov.l pc_tk_fn_rmb,r1
jsr @r1
nop
tst r0,r0
bt pc_tk_spd_fb
mov.l @(0x08,r15),r3        // mb_tick
mov r8,r0
sub r3,r0                   // signed age in 10 ms ticks
cmp/pz r0                   // if mb_tick ticked slightly ahead of worker now_tick -> fresh!
bf pc_tk_age_ok
mov #0x64,r2                // 100 ticks = 1.0 s
cmp/hi r2,r0
bt pc_tk_spd_fb
pc_tk_age_ok:
mov.b @(0x04,r15),r0        // 0x280[4] hi
extu.b r0,r12
shll8 r12
mov.b @(0x05,r15),r0        // 0x280[5] lo
extu.b r0,r0
or r0,r12                   // r12 = u16 BE (0.01 km/h)
// Sanity clamp <= 35000 (350.00 km/h)
mov.l pc_tk_spd_max,r2
cmp/hi r2,r12
bt pc_tk_spd_fb
bra pc_tk_spd_ok
mov #0x1,r13

pc_tk_ret_near:
bra pc_tk_ret
nop

pc_tk_spd_fb:
mov.l pc_tk_in_spd_va,r1    // INPUT_VALUE_TABLE[8] @ 0x0A170A40
mov.l @(0x00,r1),r0         // mode: 2 = active
cmp/eq #0x2,r0
bf pc_tk_spd_ok
mov.l @(0x08,r1),r2         // value1 = speed in 0.01 km/h (SLOT_KIND_PACKED_PAIR)
mov.l pc_tk_spd_max,r3
cmp/hi r3,r2
bt pc_tk_spd_ok
mov r2,r12
mov #0x1,r13

pc_tk_spd_ok:
add #0x10,r15               // release snapshot buffer
mov.l pc_tk_off_sval,r0     // +0x64 = spd_valid
mov.l r13,@(r0,r10)

// Run Accel Timer update & MLG Logger update
mov r8,r4                   // now_tick
mov r12,r5                  // cur_spd_001
mov r13,r6                  // spd_valid
mov.l pc_tk_fn_accel,r1
jsr @r1
nop

mov r8,r4                   // now_tick
mov r12,r5                  // cur_spd_001
mov.l pc_tk_fn_mlg,r1
jsr @r1
nop

pc_tk_ret:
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

// Helper: resolve 13 CAN IDs in pc_can_id_tbl against MFS1 (r9 = CONTROL+0x50)
// into r11+0x4C. Exact stage-1 layout:
//   reg_count      = *(u32*)(r9 - 0x04)  (CONTROL + 0x4C, clamped <= 32)
//   reg_ids[]      = (u16*)(r9 + 0x60)   (CONTROL + 0xB0, inline array)
//   mailboxes_base = *(u32*)(r9 + 0x4C)  (CONTROL + 0x690)
.align 2
pc_resolve_mboxes:
mov.l pc_rm_tbl_va,r4       // 13 x u16 CAN IDs
mov r11,r5
add #0x4C,r5                // dst: mlg_mb_ptrs[0..12]
mov #0x0D,r6                // 13 IDs
mov r9,r1
add #-0x4,r1
mov.l @r1,r7                // reg_count = *(u32*)(MFS1 - 4)
mov #0x20,r0                // safety clamp <= 32
cmp/hi r0,r7
bf pc_rm_outer
mov #0x0,r7
pc_rm_outer:
mov.w @r4+,r0
extu.w r0,r2                // target can_id
mov #0x0,r0
mov.l r0,@r5                // default NULL
tst r7,r7
bt pc_rm_next
mov r9,r1
add #0x60,r1                // reg_ids[] = MFS1 + 0x60 (CONTROL + 0xB0)
mov #0x0,r3                 // idx
pc_rm_inner:
cmp/hs r7,r3
bt pc_rm_next
mov.w @r1+,r0
extu.w r0,r0
cmp/eq r2,r0
bf pc_rm_in_nx
// Found at index r3 -> mailbox = *(u32*)(MFS1 + 0x4C) + r3 * 40
mov r9,r1
add #0x4C,r1
mov.l @r1,r1                // mailboxes_base
tst r1,r1
bt pc_rm_next
mov r3,r0
shll2 r0                    // r3 * 4
mov r0,r2
shll2 r0                    // r3 * 16
shll r0                     // r3 * 32
shll r2                     // r3 * 8
add r2,r0                   // r3 * 40
add r0,r1
mov.l r1,@r5
bra pc_rm_next
nop
pc_rm_in_nx:
bra pc_rm_inner
add #0x1,r3
pc_rm_next:
add #0x4,r5
dt r6
bf pc_rm_outer
rts
nop

.align 4
pc_tk_state_va:
.long 0x0A000500
pc_tk_off_mlg:
.long 0x00000100
pc_tk_off_mfs_c:
.long 0x00000048
pc_tk_spd_max:
.long 0x000088B8            // 35000 (350.00 km/h)
pc_tk_fn_rmb:
.long pc_read_mb_safe
pc_tk_in_spd_va:
.long 0x0A170A40            // INPUT_VALUE[8] (SPEED)
pc_tk_off_sval:
.long 0x00000064
pc_tk_fn_accel:
.long pc_accel_update
pc_tk_fn_mlg:
.long pc_mlg_update
pc_tk_ecuc_va:
.long 0x0A0CEC00
pc_tk_ecuc_mag:
.long 0x43554345
pc_tk_abi_v2:
.long 0x00020000
pc_tk_arst_va:
.long 0x0A0005CC
pc_tk_esyn_va:
.long 0x0A0005E0
pc_tk_cfgl_va:
.long 0x0A0005E8
pc_tk_ecucfg_va:
.long 0x0A0005F4
pc_rm_tbl_va:
.long pc_can_id_tbl

// ===========================================================================
// 5. pc_accel_update(r4=now_tick, r5=cur_spd_001, r6=spd_valid)
//    - Standing start: 0-60 km/h (6000), 0-100 km/h (10000), 0-400m (288e6)
//    - Rolling start:  100-200 km/h (10000 -> 20000, armed < 9800, abort < 9500)
//    - Sub-tick 1 ms linear interpolation + exact centisecond rounding.
// ===========================================================================
.align 2
pc_accel_update:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l pc_ac_state_va,r10    // PC_STATE
mov r4,r8                   // now_tick
mov r5,r9                   // cur_spd_001
tst r6,r6
bf pc_ac_spd_valid
bsr pc_ac_invalid_spd
nop
bra pc_ac_done_near
nop
pc_ac_spd_valid:

// Compute now_ms = now_tick * 10, prev_ms = prev_tick * 10, dt_ms = clamp(10..200)
mov.l @(0x0C,r10),r11       // r11 = prev_spd_001 (from last cur_spd_001)
mov.l @(0x04,r10),r0        // (actually prev_tick is at +0x10; keep +0x04=accel_mode!)
// Wait: layout check:
//   +0x00 installed, +0x04 accel_mode, +0x08 mlg_auto_mode,
//   +0x0C cur_spd_001, +0x10 prev_tick
mov.l @(0x10,r10),r1        // prev_tick
mov.l r8,@(0x10,r10)        // prev_tick = now_tick
mov.l r9,@(0x0C,r10)        // cur_spd_001 = cur_spd_001

// First valid sample? Just seed prev_tick & cur_spd_001
tst r1,r1
bt pc_ac_done_near

// dt_ticks = now_tick - prev_tick
mov r8,r12
sub r1,r12
cmp/pl r12
bf pc_ac_done_near
mov #0x14,r0                // 20 ticks = 200 ms max dt
cmp/hi r0,r12
bf pc_ac_dt_ok
mov #0x14,r12
pc_ac_dt_ok:
// r12 = dt_ms = dt_ticks * 10
mov r12,r0
shll2 r12
add r0,r12
shll r12
// r13 = now_ms = now_tick * 10
mov r8,r13
shll2 r13
add r8,r13
shll r13
// r14 = prev_ms = now_ms - dt_ms
mov r13,r14
sub r12,r14

// Compute live Longitudinal G (0.01 G, s32 @ PC_STATE+0x6C) over 5-sample (~100 ms) speed window
bsr pc_update_long_g
nop

// -------------------------------------------------------------------------
// A. STANDING-START STATE MACHINE (0-60 / 0-100 / 0-400m)
//    stand_state (+0x14): 0=IDLE, 1=ARMED, 2=RUNNING, 3=DONE
// -------------------------------------------------------------------------
mov.l @(0x14,r10),r0
cmp/eq #0x2,r0
bt pc_ac_st_run
// IDLE(0), ARMED(1), or DONE(3): arm whenever cur_spd <= 100 (1.00 km/h)
mov #0x64,r1
cmp/hi r1,r9
bt pc_ac_st_chk_go
mov #0x1,r0
mov.l r0,@(0x14,r10)        // stand_state = ARMED
bra pc_ac_roll
nop

pc_ac_done_near:
bra pc_ac_done
nop

pc_ac_st_chk_go:
// If ARMED(1) and cur_spd >= 200 (2.00 km/h) -> LAUNCH!
mov.l @(0x14,r10),r0
cmp/eq #0x1,r0
bf pc_ac_roll_near
mov #0x64,r1
add r1,r1                   // 200 (2.00 km/h)
cmp/hs r1,r9
bf pc_ac_roll_near
mov #0x2,r0
mov.l r0,@(0x14,r10)        // stand_state = RUNNING
mov.l r14,@(0x18,r10)       // stand_t0_ms = prev_ms (launch tick)
mov #0x0,r0
mov.l r0,@(0x1C,r10)        // stand_flags = 0
mov.l r0,@(0x20,r10)        // stand_dist_num = 0
mov.l r0,@(0x24,r10)        // stand_live_cs = 0
mov.l pc_ac_off_distm,r1
add r10,r1
mov.l r0,@r1                // dist_m = 0
// Fall straight into pc_ac_st_run on this same tick!
bra pc_ac_st_run
nop

pc_ac_roll_near:
bra pc_ac_roll
nop

pc_ac_st_run:
// If speed drops back <= 100 (1.00 km/h) -> abort & re-arm
mov #0x64,r1
cmp/hi r1,r9
bt pc_ac_st_active
mov #0x1,r0
mov.l r0,@(0x14,r10)        // stand_state = ARMED
bra pc_ac_roll
nop

pc_ac_st_active:
// Update live elapsed centiseconds = (now_ms - stand_t0_ms + 5) / 10
mov.l @(0x18,r10),r0
mov r13,r4
sub r0,r4
// Timeout abort if > 60,000 ms (60 s)
mov.l pc_ac_60s_ms,r1
cmp/hi r1,r4
bf pc_ac_st_t_ok
mov #0x0,r0
mov.l r0,@(0x14,r10)        // stand_state = IDLE
bra pc_ac_roll
nop
pc_ac_st_t_ok:
add #0x5,r4
mov #0x0A,r5
bsr pc_udiv32
nop
mov.l r0,@(0x24,r10)        // stand_live_cs
// Hero display = live standing timer ONLY while 0-100 not yet completed (stand_flags & 2 == 0).
// Once 0-100 finishes, Hero holds exact 0-100 time (until 100-200 run or next launch).
mov r0,r1
mov.l @(0x1C,r10),r0        // stand_flags
tst #0x2,r0
bf pc_ac_st_dist
mov.l pc_ac_off_hero,r2
add r10,r2
mov.l r1,@r2                // hero_cs
mov.l pc_ac_off_hmode,r2
add r10,r2
mov #0x1,r0
mov.l r0,@r2                // hero_mode = 1 (0-100 RUN)
pc_ac_st_dist:

// Accumulate trapezoidal distance: dist_num += (prev_spd + cur_spd) * dt_ms
// Units: 1/720 mm. 400.00 m = 288,000,000 (0x112A8800).
mov.l @(0x20,r10),r7        // prev_dist_num
mov r11,r0
add r9,r0                   // prev_spd + cur_spd
dmulu.l r0,r12              // (prev_spd + cur_spd) * dt_ms
sts MACL,r6                 // delta_dist_num
mov r7,r0
add r6,r0                   // new_dist_num
mov.l r0,@(0x20,r10)

// Update live dist_m = new_dist_num / 720000 (approx for display)
mov.l r6,@-r15
mov.l r7,@-r15
mov r0,r4
mov.l pc_ac_720k,r5
bsr pc_udiv32
nop
mov.l pc_ac_off_distm,r1
add r10,r1
mov.l r0,@r1
mov.l @r15+,r7              // restore prev_dist_num
mov.l @r15+,r6              // restore delta_dist_num

// --- Split 1: 0-60 km/h (6000) ---
mov.l @(0x1C,r10),r0
tst #0x1,r0
bf pc_ac_chk_100
mov.l pc_ac_6000_l,r1
cmp/hs r1,r9
bf pc_ac_chk_100
mov r1,r4                   // target = 6000
bsr pc_interp_cs            // r0 = exact cs from stand_t0_ms
nop
mov.l r0,@(0x34,r10)        // last_0_60_cs
mov.l @(0x38,r10),r1        // best_0_60_cs
tst r1,r1
bt pc_ac_b60
cmp/hs r1,r0
bt pc_ac_f60
pc_ac_b60:
mov.l r0,@(0x38,r10)
pc_ac_f60:
mov.l @(0x1C,r10),r0
or #0x1,r0
mov.l r0,@(0x1C,r10)

pc_ac_chk_100:
// --- Split 2: 0-100 km/h (10000) ---
mov.l @(0x1C,r10),r0
tst #0x2,r0
bf pc_ac_chk_400
mov.w pc_ac_10000,r1
cmp/hs r1,r9
bf pc_ac_chk_400
mov r1,r4                   // target = 10000
bsr pc_interp_cs            // r0 = exact cs
nop
mov.l r0,@(0x3C,r10)        // last_0_100_cs
mov r10,r2
add #0x40,r2
mov.l @(0x00,r2),r1         // best_0_100_cs
tst r1,r1
bt pc_ac_b100
cmp/hs r1,r0
bt pc_ac_f100
pc_ac_b100:
mov.l r0,@(0x00,r2)
pc_ac_f100:
// Hero = completed 0-100 time & queue MLG marker "0-100: X.XXs"
mov.l pc_ac_off_hero,r1
add r10,r1
mov.l r0,@r1
mov.l pc_ac_off_hmode,r1
add r10,r1
mov #0x3,r2
mov.l r2,@r1                // hero_mode = 3 (0-100 DONE)
mov r0,r4
mov.l pc_ac_m_0100,r5       // "0-100: "
bsr pc_emit_split_marker
nop
mov.l @(0x1C,r10),r0
or #0x2,r0
mov.l r0,@(0x1C,r10)

pc_ac_chk_400:
// --- Split 3: 0-400m (dist_num >= 288,000,000 = 0x112A8800) ---
mov.l @(0x1C,r10),r0
tst #0x4,r0
bf pc_ac_roll
mov.l @(0x20,r10),r2        // new_dist_num
mov.l pc_ac_400m_num,r3     // 288,000,000
cmp/hs r3,r2
bf pc_ac_roll
// Interpolate crossing within tick using prev_dist_num (r7) & delta (r6)
mov r3,r4
sub r7,r4                   // rem_dist = 288e6 - prev_dist_num
cmp/pz r4
bt pc_ac_400_pos
mov #0x0,r4
pc_ac_400_pos:
tst r6,r6
bt pc_ac_400_z
// (rem_dist * dt_ms) / delta_dist_num -> use (rem_dist / (delta/dt)) or shift right by 8 to avoid 32-bit overflow!
// Since delta <= 70000 * 200 = 14,000,000, rem_dist <= 14,000,000; >> 4 gives <= 875,000 * 200 = 175e6 (< 2^31)!
shlr2 r4
shlr2 r4
shlr2 r6
shlr2 r6
tst r6,r6
bt pc_ac_400_z
dmulu.l r4,r12
sts MACL,r4
mov r6,r5
bsr pc_udiv32               // r0 = sub_ms
nop
bra pc_ac_400_calc
nop
pc_ac_400_z:
mov #0x0,r0
pc_ac_400_calc:
add r14,r0                  // cross_ms = prev_ms + sub_ms
mov.l @(0x18,r10),r1        // stand_t0_ms
sub r1,r0
add #0x5,r0
mov r0,r4
mov #0x0A,r5
bsr pc_udiv32               // r0 = 400m centiseconds
nop
mov r0,r7                   // save 400m_cs
// Trap speed = (cur_spd_001 + 50) / 100
mov r9,r4
add #0x32,r4
mov #0x64,r5
bsr pc_udiv32               // r0 = trap_kmh
nop
mov r0,r6                   // save trap_kmh

mov r10,r2
add #0x40,r2
mov.l r7,@(0x0C,r2)         // last_400m_cs (+0x4C)
mov.l r6,@(0x14,r2)         // last_trap_kmh (+0x54)
mov.l @(0x10,r2),r1         // best_400m_cs (+0x50)
tst r1,r1
bt pc_ac_b400
cmp/hs r1,r7
bt pc_ac_f400
pc_ac_b400:
mov.l r7,@(0x10,r2)         // best_400m_cs
mov.l r6,@(0x18,r2)         // best_trap_kmh (+0x58)
pc_ac_f400:
mov #0x3,r0
mov.l r0,@(0x14,r10)        // stand_state = DONE
mov.l @(0x1C,r10),r0
or #0x4,r0
mov.l r0,@(0x1C,r10)
// Queue MLG marker "0-400m: XX.XXs"
mov r7,r4
mov.l pc_ac_m_400m,r5
bsr pc_emit_split_marker
nop

// -------------------------------------------------------------------------
// B. ROLLING-START STATE MACHINE (100-200 km/h, independent & concurrent)
//    roll_state (+0x28): 0=IDLE, 1=ARMED (<98 km/h), 2=RUNNING, 3=DONE
// -------------------------------------------------------------------------
pc_ac_roll:
mov.l @(0x28,r10),r0
cmp/eq #0x2,r0
bt pc_ac_rl_run
// Arm whenever cur_spd < 9800 (98.00 km/h)
mov.w pc_ac_9800,r1
cmp/hs r1,r9
bt pc_ac_rl_chk_go
mov #0x1,r0
mov.l r0,@(0x28,r10)        // roll_state = ARMED
bra pc_ac_done
nop

pc_ac_rl_chk_go:
// If ARMED(1) and cur_spd >= 10000 (100.00 km/h) -> START 100-200!
mov.l @(0x28,r10),r0
cmp/eq #0x1,r0
bf pc_ac_done
mov.w pc_ac_10000,r1
cmp/hs r1,r9
bf pc_ac_done
// Interpolate exact 100.00 km/h crossing ms!
mov r1,r4
bsr pc_interp_ms            // r0 = exact cross_ms
nop
mov.l r0,@(0x2C,r10)        // roll_t0_ms
mov #0x2,r0
mov.l r0,@(0x28,r10)        // roll_state = RUNNING
mov #0x0,r0
mov.l r0,@(0x30,r10)        // roll_live_cs = 0
bra pc_ac_done
nop

pc_ac_rl_run:
// Abort & re-arm if speed drops < 9500 (95.00 km/h)
mov.w pc_ac_9500,r1
cmp/hs r1,r9
bt pc_ac_rl_act
mov #0x1,r0
mov.l r0,@(0x28,r10)        // roll_state = ARMED
bra pc_ac_done
nop

pc_ac_rl_act:
// Live elapsed cs = (now_ms - roll_t0_ms + 5) / 10
mov.l @(0x2C,r10),r0
mov r13,r4
sub r0,r4
mov.l pc_ac_60s_ms,r1
cmp/hi r1,r4
bf pc_ac_rl_tok
mov #0x0,r0
mov.l r0,@(0x28,r10)        // timeout -> IDLE
bra pc_ac_done
nop
pc_ac_rl_tok:
add #0x5,r4
mov #0x0A,r5
bsr pc_udiv32
nop
mov.l r0,@(0x30,r10)        // roll_live_cs
// Show live 100-200 on Hero clock only when no standing 0-100/0-400m run is active
mov r0,r2
mov.l @(0x14,r10),r0
cmp/eq #0x2,r0
bt pc_ac_rl_skip_hero
mov.l pc_ac_off_hero,r1
add r10,r1
mov.l r2,@r1
mov.l pc_ac_off_hmode,r1
add r10,r1
mov #0x2,r0
mov.l r0,@r1                // hero_mode = 2 (100-200 RUN)
pc_ac_rl_skip_hero:

// Check crossing 200.00 km/h (20000)
mov.w pc_ac_20000,r1
cmp/hs r1,r9
bf pc_ac_done
mov r1,r4
bsr pc_interp_ms            // r0 = exact 200.00 crossing ms
nop
mov.l @(0x2C,r10),r1        // roll_t0_ms
sub r1,r0
add #0x5,r0
mov r0,r4
mov #0x0A,r5
bsr pc_udiv32               // r0 = 100-200 centiseconds
nop
mov r10,r2
add #0x40,r2
mov.l r0,@(0x04,r2)         // last_100_200_cs (+0x44)
mov.l @(0x08,r2),r1         // best_100_200_cs (+0x48)
tst r1,r1
bt pc_ac_b200
cmp/hs r1,r0
bt pc_ac_f200
pc_ac_b200:
mov.l r0,@(0x08,r2)
pc_ac_f200:
mov #0x3,r1
mov.l r1,@(0x28,r10)        // roll_state = DONE
mov.l pc_ac_off_hero,r1
add r10,r1
mov.l r0,@r1
mov.l pc_ac_off_hmode,r1
add r10,r1
mov #0x4,r2
mov.l r2,@r1                // hero_mode = 4 (100-200 DONE)
mov r0,r4
mov.l pc_ac_m_1020,r5       // "100-200: "
bsr pc_emit_split_marker
nop

pc_ac_done:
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

.align 2
pc_ac_9500:
.word 0x251C                // 9500 (95.00 km/h)
pc_ac_9800:
.word 0x2648                // 9800 (98.00 km/h)
pc_ac_10000:
.word 0x2710                // 10000 (100.00 km/h)
pc_ac_20000:
.word 0x4E20                // 20000 (200.00 km/h)

// Helper: interpolate exact crossing ms for target speed r4
// Uses r11=prev_spd, r9=cur_spd, r12=dt_ms, r14=prev_ms. Returns r0=cross_ms.
.align 2
pc_interp_ms:
sts.l PR,@-r15
mov r9,r5
sub r11,r5                  // dv = cur_spd - prev_spd
cmp/pl r5
bf pc_im_now
mov r4,r0
sub r11,r0                  // target - prev_spd
cmp/pz r0
bt pc_im_pos
mov #0x0,r0
pc_im_pos:
dmulu.l r0,r12              // (target - prev_spd) * dt_ms
sts MACL,r4
bsr pc_udiv32               // r0 = sub_ms
nop
add r14,r0                  // prev_ms + sub_ms
bra pc_im_ret
nop
pc_im_now:
mov r13,r0
pc_im_ret:
lds.l @r15+,PR
rts
nop

// Helper: interpolate exact centiseconds from stand_t0_ms for target speed r4
.align 2
pc_interp_cs:
sts.l PR,@-r15
bsr pc_interp_ms
nop
mov.l @(0x18,r10),r1        // stand_t0_ms
sub r1,r0
cmp/pz r0
bt pc_ics_pos
mov #0x0,r0
pc_ics_pos:
add #0x5,r0
mov r0,r4
mov #0x0A,r5
bsr pc_udiv32               // r0 = cs
nop
lds.l @r15+,PR
rts
nop

// Helper: format "<prefix><XX.XX>s" into stack buf and call pc_queue_marker
// Inputs: r4=cs, r5=prefix_str. Preserves r8..r14.
.align 2
pc_emit_split_marker:
mov.l r4,@-r15
sts.l PR,@-r15
add #-0x30,r15              // 48-byte temp string buf
mov r5,r4
mov r15,r5
bsr pc_strcpy_end           // r0 = end of prefix
nop
mov.l @(0x34,r15),r4        // saved cs
mov r0,r5
bsr pc_fmt_cs               // r0 = end of "XX.XX"
nop
mov #0x73,r1                // 's'
mov.b r1,@r0
add #0x1,r0
mov #0x0,r1
mov.b r1,@r0
mov r15,r4
bsr pc_queue_marker
nop
add #0x30,r15
lds.l @r15+,PR
mov.l @r15+,r4
rts
nop

.align 4
pc_ac_6000_l:
.long 0x00001770            // 6000 (60.00 km/h)
pc_ac_state_va:
.long 0x0A000500
pc_ac_60s_ms:
.long 0x0000EA60            // 60,000 ms
pc_ac_400m_num:
.long 0x112A8800            // 288,000,000 (400.00 m in 1/720 mm)
pc_ac_720k:
.long 0x000AFC80            // 720,000 (1.00 m in 1/720 mm)
pc_ac_off_hero:
.long 0x0000005C
pc_ac_off_hmode:
.long 0x00000060
pc_ac_off_distm:
.long 0x00000068
pc_ac_m_0100:
.long pc_str_m_0100
pc_ac_m_1020:
.long pc_str_m_1020
pc_ac_m_400m:
.long pc_str_m_400m

// Helper: compute live Longitudinal G (0.01 G, s32 @ PC_STATE+0x6C) over 5-sample (~100 ms) window
// Uses r9=cur_spd_001, r10=PC_STATE, r13=now_ms. Preserves r8..r14.
.align 2
pc_update_long_g:
sts.l PR,@-r15
mov r10,r1
add #0x70,r1                // r1 = &spd_hist[0]
mov.l @(0x28,r1),r2         // hist_idx (0..4)
mov.l @(0x2C,r1),r3         // hist_cnt (0..5)
mov #0x5,r0
cmp/hs r0,r3
bf pc_lg_push
mov r2,r0
shll2 r0                    // idx * 4
mov.l @(r0,r1),r4           // old_spd_001
add #0x14,r0                // +0x14 -> ms_hist[idx]
mov.l @(r0,r1),r5           // old_ms
mov r13,r6
sub r5,r6                   // dt_win_ms
mov #0x14,r0                // >= 20 ms
cmp/hs r0,r6
bf pc_lg_zero
mov.w pc_lg_500,r0          // <= 500 ms
cmp/hi r0,r6
bt pc_lg_zero
mov r9,r5
sub r4,r5                   // dv = cur_spd_001 - old_spd_001 (signed)
mov #0x0,r7                 // neg_flag = 0
cmp/pz r5
bt pc_lg_pos
neg r5,r5
mov #0x1,r7
pc_lg_pos:
// long_g_001 = (|dv| * 28325 + dt_win_ms * 500) / (dt_win_ms * 1000)
mov.l pc_lg_k_28325,r0
dmulu.l r5,r0
sts MACL,r4                 // |dv| * 28325
mov.w pc_lg_1000,r0
dmulu.l r6,r0
sts MACL,r5                 // den = dt_win_ms * 1000
mov r5,r0
shlr r0
add r0,r4                   // + den/2 for rounding
mov.l r1,@-r15
mov.l r2,@-r15
mov.l r3,@-r15
mov.l r7,@-r15
bsr pc_udiv32               // r0 = |long_g_001|
nop
mov.l @r15+,r7
mov.l @r15+,r3
mov.l @r15+,r2
mov.l @r15+,r1
mov.w pc_lg_250,r4          // clamp <= 250 (2.50 G)
cmp/hi r4,r0
bf pc_lg_sgn
mov r4,r0
pc_lg_sgn:
tst r7,r7
bt pc_lg_st
neg r0,r0
bra pc_lg_st
nop
pc_lg_zero:
mov #0x0,r0
pc_lg_st:
mov r1,r4
add #-0x4,r4                // PC_STATE + 0x6C
mov.l r0,@r4
pc_lg_push:
mov r2,r0
shll2 r0
mov.l r9,@(r0,r1)           // spd_hist[idx] = cur_spd_001
add #0x14,r0
mov.l r13,@(r0,r1)          // ms_hist[idx] = now_ms
add #0x1,r2
mov #0x5,r0
cmp/hs r0,r2
bf pc_lg_iok
mov #0x0,r2
pc_lg_iok:
mov.l r2,@(0x28,r1)         // hist_idx
cmp/hs r0,r3
bt pc_lg_ret
add #0x1,r3
mov.l r3,@(0x2C,r1)         // hist_cnt
pc_lg_ret:
lds.l @r15+,PR
rts
nop

.align 2
pc_lg_250:
.word 0x00FA                // 250 (2.50 G clamp)
pc_lg_500:
.word 0x01F4                // 500 ms max window
pc_lg_1000:
.word 0x03E8                // 1000
.align 4
pc_lg_k_28325:
.long 0x00006EA5            // 28325 = 1e6 / 35.30394

// Helper: handle invalid speed (spd_valid == 0) while active runs may be in progress.
// Uses r8=now_tick, r10=PC_STATE. Zeroes live LongG and aborts active runs on >2 s speed loss or >60 s run time.
.align 2
pc_ac_invalid_spd:
mov #0x6C,r1
add r10,r1
mov #0x0,r0
mov.l r0,@r1                // cur_long_g_001 = 0
mov.l @(0x10,r10),r1        // prev_tick (last valid speed tick)
mov r8,r2
sub r1,r2                   // lost_ticks = now_tick - prev_tick
mov #0x64,r3
add r3,r3                   // 200 ticks = 2.0 s speed-loss timeout
cmp/hi r3,r2
bt pc_inv_abort_both
mov r8,r4
shll2 r4
add r8,r4
shll r4                     // r4 = now_ms = now_tick * 10
mov.l pc_inv_60s_ms,r3
mov.l @(0x14,r10),r0
cmp/eq #0x2,r0
bf pc_inv_chk_rl
mov.l @(0x18,r10),r1
mov r4,r2
sub r1,r2
cmp/hi r3,r2
bf pc_inv_chk_rl
mov #0x0,r0
mov.l r0,@(0x14,r10)        // stand_state = IDLE
pc_inv_chk_rl:
mov.l @(0x28,r10),r0
cmp/eq #0x2,r0
bf pc_inv_ret
mov.l @(0x2C,r10),r1
mov r4,r2
sub r1,r2
cmp/hi r3,r2
bf pc_inv_ret
mov #0x0,r0
mov.l r0,@(0x28,r10)        // roll_state = IDLE
bra pc_inv_ret
nop
pc_inv_abort_both:
// >2.0 s speed loss: disarm both ARMED(1) and RUNNING(2) (preserve DONE=3 on stand_state)
// and clear prev_tick so the next valid speed sample re-initializes cleanly without a bogus run!
mov #0x0,r0
mov.l r0,@(0x10,r10)        // prev_tick = 0
mov.l @(0x14,r10),r1
mov #0x3,r2
cmp/eq r2,r1
bt pc_inv_ab_rl
mov.l r0,@(0x14,r10)        // stand_state = IDLE
pc_inv_ab_rl:
mov.l r0,@(0x28,r10)        // roll_state = IDLE
pc_inv_ret:
rts
nop
.align 4
pc_inv_60s_ms:
.long 0x0000EA60            // 60,000 ms

// ===========================================================================
// 6. pc_mlg_update(r4=now_tick, r5=cur_spd_001) - 50 Hz HDD Ring MLVLG v2 Logger
//    - Always keeps stock Page F USB banner OFF (0x0A171BEE = 0).
//    - Records continuously to /dev4/USER/MFD/MLOG/MFD_NNNN.mlg (32 x 16 MB = 512 MB
//      ring buffer) whenever LapLogSw == 1, completely independent of USB stick.
//    - Automatically offloads closed HDD segments to /x/MFD/MLOG/ in 256 KB chunks
//      via HDLMFD_File (cmd = 5) whenever FAT32 USB is ready & usb_auto_copy == 1.
// ===========================================================================
.align 2
pc_mlg_update:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r4,r8                   // now_tick
mov r5,r9                   // cur_spd_001
mov.l pc_mu_state_va,r10    // PC_STATE (0x0A000500)
mov.l pc_mu_off_mlg,r11
add r10,r11                 // r11 = PC_STATE + 0x100
mov.l pc_mu_hdd_va,r14      // r14 = PC_HDD (0x0A000720)

// Always suppress stock Page F "USB LOGGING" banner (logger status lives only in Settings)
mov.l pc_mu_hmi_act_va,r1
mov #0x0,r0
mov.w r0,@r1

// Decrement HDD error cooldown (r11+0x3C) and USB sync cooldown (r14+0x20) if > 0
mov.l @(0x3C,r11),r0
tst r0,r0
bt pc_mu_dec_ucd
add #-0x1,r0
mov.l r0,@(0x3C,r11)
pc_mu_dec_ucd:
mov.l @(0x20,r14),r0
tst r0,r0
bt pc_mu_poll_usb
add #-0x1,r0
mov.l r0,@(0x20,r14)

pc_mu_poll_usb:
// Poll HDLMFD_tbl (0x0EC46C84) for FAT32 USB readiness (non-blocking)
mov #0x0,r2                 // default usb_ready = 0
mov.l pc_mu_htbl_va,r1
mov.l @(0x18,r1),r0         // cf_insert_st == 2 (RECOGCOMP)
cmp/eq #0x2,r0
bf pc_mu_usb_st
mov.l @(0x24,r1),r0         // media_type == 8 (USB)
cmp/eq #0x8,r0
bf pc_mu_usb_st
mov.l @(0x20,r1),r0         // cf_err == 0
tst r0,r0
bf pc_mu_usb_st
mov.l @(0x10,r1),r0         // cf_remainH != 0?
tst r0,r0
bf pc_mu_usb_yes
mov.l @(0x14,r1),r0         // cf_remainL > 100,000 B?
mov.l pc_mu_min_free,r3
cmp/hi r3,r0
bf pc_mu_usb_st
pc_mu_usb_yes:
mov #0x1,r2
pc_mu_usb_st:
mov.l @(0x1C,r14),r3        // usb_prev_ready
mov.l r2,@(0x18,r14)        // usb_ready
mov.l r2,@(0x1C,r14)        // usb_prev_ready
tst r2,r2
bt pc_mu_usb_gone
// USB present: on rising edge (0 -> 1), reset error/count and wait 1 s before sync
tst r3,r3
bf pc_mu_chk_sw
mov #0x0,r0
mov.l r0,@(0x2C,r14)        // usb_sync_err = 0
mov.l r0,@(0x38,r14)        // usb_copied_cnt = 0
mov #0x32,r0                // 50 ticks = 1.0 s mount settle
mov.l r0,@(0x20,r14)        // usb_sync_cd = 50
bra pc_mu_chk_sw
nop

pc_mu_usb_gone:
mov #0x0,r0
mov.l r0,@(0x2C,r14)        // usb_sync_err = 0
mov.l r0,@(0x20,r14)        // usb_sync_cd = 0
mov.l r0,@(0x3C,r14)        // usb_force_sync = 0
// If a chunked USB copy was open when USB was pulled, close its fds in HDLMFD_File!
mov.l @(0x24,r14),r0        // usb_sync_busy?
tst r0,r0
bt pc_mu_chk_sw
mov.l @(0x20,r11),r0        // mlg_flush_busy?
tst r0,r0
bf pc_mu_chk_sw
mov #0x6,r5                 // cmd = 6 (USB_SYNC_ABORT)
bsr pc_mlg_trigger_flush
nop

pc_mu_chk_sw:
// 0. Schedule async PCFG load/save (cmd=7/8) & C10 atomic mlg_force_rotate_req on HDLMFD_Task!
bsr pc_mu_sched_async
nop
tst r0,r0
bf pc_mu_ret_near

// 1. Check LapLogSw (0x0A171C40)
mov.l pc_mu_lsw_va,r1
mov.l @r1,r0
tst r0,r0
bf pc_mu_sw_on
// Switch OFF -> stop HDD session if active, status = 0 (OFF), still allow USB offload!
mov #0x0,r0
mov.l r0,@(0x34,r11)        // mlg_status = 0 (OFF)
mov.l @(0x00,r11),r0        // mlg_active?
tst r0,r0
bf pc_mu_try_stop
mov.l @(0x04,r11),r0        // stray open mlg_fd >= 0?
cmp/pz r0
bf pc_mu_chk_usb_sync_near
pc_mu_try_stop:
mov.l @(0x20,r11),r0        // mlg_flush_busy?
tst r0,r0
bf pc_mu_ret_near
mov.l @(0x1C,r11),r6        // mlg_buf_pos
tst r6,r6
bt pc_mu_close_only
mov #0x3,r5                 // cmd = 3 (WRITE_AND_CLOSE)
bra pc_mu_do_close_flush
nop
pc_mu_close_only:
mov #0x4,r5                 // cmd = 4 (CLOSE_ONLY)
pc_mu_do_close_flush:
bsr pc_mlg_trigger_flush
nop
tst r0,r0
bf pc_mu_ret_near
mov #0x0,r0
mov.l r0,@(0x00,r11)        // mlg_active = 0
bra pc_mu_ret_near
nop

pc_mu_chk_usb_sync_near:
bra pc_mu_chk_usb_sync
nop
pc_mu_ret_near:
bra pc_mu_ret
nop

pc_mu_sw_on:
// 2. HDD Error Cooldown check
mov.l @(0x3C,r11),r0
tst r0,r0
bt pc_mu_want_rec
pc_mu_cool_hold:
mov.l @(0x20,r11),r0        // mlg_flush_busy?
tst r0,r0
bf pc_mu_cool_st
mov #0x0,r0
mov.l r0,@(0x00,r11)        // mlg_active = 0
mov.l r0,@(0x1C,r11)        // mlg_buf_pos = 0
pc_mu_cool_st:
mov #0x3,r0
mov.l r0,@(0x34,r11)        // mlg_status = 3 (HDD ERR)
bra pc_mu_chk_usb_sync
nop

pc_mu_want_rec:
// Start new HDD segment if mlg_active == 0
mov.l @(0x00,r11),r0
tst r0,r0
bf pc_mu_rec_active
mov.l @(0x20,r11),r0        // wait if previous flush/sync still in flight
tst r0,r0
bf pc_mu_ret_near
mov.l @(0x3C,r11),r0        // re-check cooldown right after flush_busy==0
tst r0,r0
bf pc_mu_cool_hold
mov.l @(0x04,r11),r0        // stray open mlg_fd >= 0?
cmp/pz r0
bf pc_mu_init_sess
mov #0x4,r5                 // cmd = 4 (CLOSE_ONLY)
bsr pc_mlg_trigger_flush
nop
bra pc_mu_ret_near
nop
pc_mu_init_sess:
mov #0x1,r0
mov.l r0,@(0x00,r11)        // mlg_active = 1
mov.l r8,@(0x08,r11)        // mlg_start_tick = now_tick
mov #0x0,r0
mov.l r0,@(0x0C,r11)        // mlg_counter = 0
mov.l r0,@(0x10,r11)        // mlg_samples = 0
mov.l r0,@(0x14,r11)        // mlg_bytes_written = 0
mov.l r0,@(0x18,r11)        // mlg_active_buf = 0
mov.l r0,@(0x1C,r11)        // mlg_buf_pos = 0
mov.l r0,@(0x38,r11)        // mlg_drops = 0
mov #0x0,r2
mov #0x40,r0
mov.l r2,@(r0,r11)          // prev_lap_active = 0
mov #0x44,r0
mov.l r2,@(r0,r11)          // prev_lap_sect = 0
mov #0x0,r0
mov.l pc_mu_mpend_va,r1
mov.l r0,@r1                // clear any stale pre-session marker

pc_mu_rec_active:
// Suppress stock proprietary TLOG*.dat writer while MLG is active
mov.l pc_mu_stk_tlog_va,r1
mov #0x0,r0
mov.w r0,@r1
// Status = 1 (HDD REC), or 2 (USB SYNC) if background offload active
mov #0x1,r0
mov.l @(0x24,r14),r1        // usb_sync_busy?
tst r1,r1
bt pc_mu_st_set
mov #0x2,r0
pc_mu_st_set:
mov.l r0,@(0x34,r11)

// Edge-detect stock Lap Timer state -> automatic MLG marker!
mov.l pc_mu_lap_rec_va,r1
mov.w @r1,r2
extu.w r2,r2                // cur lap active (0/1)
mov #0x40,r0
mov.l @(r0,r11),r3          // prev lap active
cmp/eq r2,r3
bt pc_mu_chk_lap_cnt
mov.l r2,@(r0,r11)
tst r2,r2
bt pc_mu_lap_stop_m
mov.l pc_mu_m_lstart,r4     // "LAP START"
bsr pc_queue_marker
nop
bra pc_mu_pack
nop
pc_mu_lap_stop_m:
mov.l pc_mu_m_lstop,r4      // "LAP STOP"
bsr pc_queue_marker
nop
bra pc_mu_pack
nop

pc_mu_chk_lap_cnt:
tst r2,r2
bt pc_mu_pack
mov.l pc_mu_lap_sect_va,r1
mov.w @r1,r2
extu.w r2,r2
mov #0x44,r0
mov.l @(r0,r11),r3
cmp/eq r2,r3
bt pc_mu_pack
mov.l r2,@(r0,r11)
tst r2,r2
bt pc_mu_pack
mov.l pc_mu_m_lmark,r4      // "LAP MARKER"
bsr pc_queue_marker
nop

pc_mu_pack:
// Active buffer pointer -> r12, pos -> r13
mov.l @(0x18,r11),r0
tst r0,r0
bt pc_mu_use_a
mov.l pc_mu_buf_b_va,r12
bra pc_mu_got_buf
nop
pc_mu_use_a:
mov.l pc_mu_buf_a_va,r12
pc_mu_got_buf:
mov.l @(0x1C,r11),r13       // buf_pos

// Check space for 80-byte data block (MLG_DATA_BLOCK_SIZE = 80)
mov r13,r0
add #0x50,r0                // pos + 80
mov.l pc_mu_buf_sz,r1       // 16384
cmp/hi r1,r0
bf pc_mu_write_rec
// Buffer full -> if flush not busy, flush now, else count drop
mov.l @(0x20,r11),r0
tst r0,r0
bt pc_mu_swap_now
mov.l @(0x38,r11),r0
add #0x1,r0
mov.l r0,@(0x38,r11)        // mlg_drops++
bra pc_mu_ret
nop
pc_mu_swap_now:
mov #0x1,r5                 // cmd = OPEN_OR_WRITE
bsr pc_mlg_trigger_flush
nop
tst r0,r0
bt pc_mu_swap_ok
mov.l @(0x38,r11),r0
add #0x1,r0
mov.l r0,@(0x38,r11)
bra pc_mu_ret
nop
pc_mu_swap_ok:
mov.l @(0x18,r11),r0
tst r0,r0
bt pc_mu_use_a2
mov.l pc_mu_buf_b_va,r12
bra pc_mu_got_b2
nop
pc_mu_use_a2:
mov.l pc_mu_buf_a_va,r12
pc_mu_got_b2:
mov #0x0,r13

pc_mu_write_rec:
// Pack 80-byte MLVLG v2 data block at r12 + r13
mov r12,r4
add r13,r4
mov r8,r5                   // now_tick
mov r9,r6                   // cur_spd_001
mov.l pc_mu_fn_pack,r1
jsr @r1
nop
add #0x50,r13               // pos += 80
mov.l r13,@(0x1C,r11)
mov.l @(0x10,r11),r0
add #0x1,r0
mov.l r0,@(0x10,r11)        // mlg_samples++

// Emit pending 54-byte marker block if queued and fits
mov.l pc_mu_mpend_va,r1     // PC_STATE + 0x1E0
mov.l @r1,r0
tst r0,r0
bt pc_mu_chk_thresh
mov r13,r0
add #0x36,r0                // pos + 54
mov.l pc_mu_buf_sz,r2
cmp/hi r2,r0
bt pc_mu_chk_thresh
mov r12,r4
add r13,r4
mov #0x1,r0                 // block_type = 1 (MARKER)
mov.b r0,@r4
add #0x1,r4
mov.l @(0x0C,r11),r0        // counter
mov.b r0,@r4
add #0x1,r4
add #0x1,r0
and #0xFF,r0
mov.l r0,@(0x0C,r11)
mov.l @(0x08,r11),r2
mov r8,r0
sub r2,r0
mov.w pc_mu_1000,r2
mulu.w r2,r0
sts MACL,r0
mov r0,r2
shlr8 r2
mov.b r2,@r4                // ts hi
add #0x1,r4
mov.b r0,@r4                // ts lo
add #0x1,r4
mov r1,r5
add #0x4,r5
mov #0x32,r6                // 50
pc_mu_mcpy:
mov.b @r5+,r0
mov.b r0,@r4
add #0x1,r4
dt r6
bf pc_mu_mcpy
mov #0x0,r0
mov.l r0,@r1                // mlg_marker_pending = 0
add #0x36,r13               // pos += 54
mov.l r13,@(0x1C,r11)

pc_mu_chk_thresh:
mov.l @(0x20,r11),r0        // flush_busy?
tst r0,r0
bf pc_mu_ret
// Rotate segment at 16 MB (0x01000000): close cleanly & let next tick start new seq!
mov.l @(0x14,r11),r0        // mlg_bytes_written
add r13,r0                  // + current buf_pos
mov.l pc_mu_seg_max,r1      // 0x01000000 (16 MB)
cmp/hs r1,r0
bf pc_mu_chk_14k
mov #0x3,r5                 // cmd = 3 (WRITE_AND_CLOSE)
bsr pc_mlg_trigger_flush
nop
tst r0,r0
bf pc_mu_ret
mov #0x0,r0
mov.l r0,@(0x00,r11)        // mlg_active = 0 -> next tick opens fresh segment!
bra pc_mu_ret
nop

pc_mu_chk_14k:
// Trigger async HDD flush once >= 14,336 B (14 KB, ~3.6 s)
mov.l pc_mu_fl_thr,r1       // 0x3800
cmp/hs r1,r13
bf pc_mu_chk_usb_sync
mov #0x1,r5                 // cmd = 1 (OPEN_OR_WRITE)
bsr pc_mlg_trigger_flush
nop
bra pc_mu_ret
nop

// 3. Background Chunked USB Offload Scheduler (runs ONLY when HDD flush is idle)
pc_mu_chk_usb_sync:
mov.l @(0x20,r11),r0        // mlg_flush_busy?
tst r0,r0
bf pc_mu_ret
mov.l @(0x18,r14),r0        // usb_ready == 1?
tst r0,r0
bt pc_mu_ret
mov.l @(0x2C,r14),r0        // usb_sync_err == 0?
tst r0,r0
bf pc_mu_ret
mov.l @(0x20,r14),r0        // usb_sync_cd == 0?
tst r0,r0
bf pc_mu_ret
// Require Auto Copy ON (PC_STATE+0x08) OR manual usb_force_sync (r14+0x3C)
mov.l @(0x08,r10),r0
tst r0,r0
bf pc_mu_usb_do
mov.l @(0x3C,r14),r0
tst r0,r0
bt pc_mu_ret
pc_mu_usb_do:
// If mid-file copy (usb_sync_busy==1) or index not loaded yet -> trigger cmd=5
mov.l @(0x24,r14),r0        // usb_sync_busy
tst r0,r0
bf pc_mu_usb_fire_fast
mov.l @(0x00,r14),r0        // hdd_idx_loaded == 0?
tst r0,r0
bt pc_mu_usb_fire_slow
// Check if at least one closed HDD segment exists that isn't copied yet
mov.l @(0x0C,r14),r0        // hdd_file_count
tst r0,r0
bt pc_mu_usb_idle
bsr pc_find_next_usb_seq    // returns candidate seq in r0 (0 = none ready)
nop
tst r0,r0
bt pc_mu_usb_idle
pc_mu_usb_fire_fast:
mov #0x2,r0                 // 40 ms between 256 KB chunks
mov.l r0,@(0x20,r14)
mov #0x5,r5                 // cmd = 5 (USB_SYNC chunk)
bsr pc_mlg_trigger_flush
nop
bra pc_mu_ret
nop
pc_mu_usb_fire_slow:
mov #0x64,r0                // 2.0 s cooldown after initial index load
mov.l r0,@(0x20,r14)
mov #0x5,r5                 // cmd = 5 (loads MLGIDX.dat + starts sync if needed)
bsr pc_mlg_trigger_flush
nop
bra pc_mu_ret
nop
pc_mu_usb_idle:
mov #0x0,r0
mov.l r0,@(0x3C,r14)        // clear usb_force_sync
mov #0x64,r0                // re-check every 2.0 s
mov.l r0,@(0x20,r14)

pc_mu_ret:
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

// Helper: pc_find_next_usb_seq(r14 = PC_HDD) -> r0 = next closed seq (1..9999) or 0 if none.
// Pure arithmetic over [oldest_seq .. oldest_seq + file_count - 1] mod 9999 (1-based).
// Clobbers r0..r3 only.
.align 2
pc_find_next_usb_seq:
mov.l @(0x0C,r14),r3        // r3 = file_count (0..32)
tst r3,r3
bt pc_fnu_none
mov.l @(0x08,r14),r1        // r1 = oldest_seq (1..9999)
tst r1,r1
bt pc_fnu_none
mov.l @(0x10,r14),r2        // r2 = last_usb_seq (0..9999)
tst r2,r2
bt pc_fnu_start0
// dist = (last_usb >= oldest) ? (last_usb - oldest) : (9999 - oldest + last_usb)
mov r2,r0
cmp/hs r1,r2
bt pc_fnu_sub
mov.w pc_mu_9999,r0
sub r1,r0
add r2,r0
bra pc_fnu_chk_d
nop
pc_fnu_sub:
sub r1,r0                   // r0 = dist
pc_fnu_chk_d:
cmp/hs r3,r0                // dist >= file_count -> last_usb fell out of ring -> start at 0
bt pc_fnu_start0
add #0x1,r0                 // start_i = dist + 1
cmp/hs r3,r0                // start_i >= file_count -> all files already copied!
bt pc_fnu_none
bra pc_fnu_calc
nop
pc_fnu_start0:
mov #0x0,r0                 // start_i = 0
pc_fnu_calc:
// cand = oldest + start_i; if (cand > 9999) cand -= 9999
add r1,r0
mov.w pc_mu_9999,r2
cmp/hi r2,r0
bf pc_fnu_act_chk
sub r2,r0
pc_fnu_act_chk:
// Do not copy the currently-open active HDD segment!
mov.l @(0x14,r14),r2        // hdd_active_seq
cmp/eq r2,r0
bt pc_fnu_none
rts
nop
pc_fnu_none:
rts
mov #0x0,r0

// Helper: post async 0x11d2 (data[1]=0x56) to HDLMFD_File.
// Input: r5=cmd (1=OPEN_OR_WRITE, 3=WRITE_AND_CLOSE, 4=CLOSE_ONLY, 5=USB_SYNC, 6=USB_ABORT),
//        r11=PC_STATE+0x100.
// For cmd < 5: swaps ping-pong buffer & rolls back on OSM_SendMsg failure.
// For cmd >= 5: leaves active ping-pong buffer untouched!
// Output: r0 = 0 on OSM_SendMsg success, -1 on failure.
.align 2
pc_mlg_trigger_flush:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r5,r10                  // save cmd in r10
mov #0x5,r0
cmp/hs r0,r10
bt pc_tf_noswap
mov.l @(0x18,r11),r8        // r8 = old active_buf (0 or 1)
tst r8,r8
bt pc_tf_a
mov.l pc_mu_buf_b_va,r2
mov #0x0,r3                 // next active = A
bra pc_tf_sw
nop
pc_tf_a:
mov.l pc_mu_buf_a_va,r2
mov #0x1,r3                 // next active = B
pc_tf_sw:
mov.l @(0x1C,r11),r9        // r9 = old mlg_buf_pos (flush_len)
mov.l r3,@(0x18,r11)        // swap active_buf
mov #0x0,r0
mov.l r0,@(0x1C,r11)        // new active buf_pos = 0
mov.l r2,@(0x24,r11)        // mlg_flush_ptr
mov.l r9,@(0x28,r11)        // mlg_flush_len
bra pc_tf_post
nop
pc_tf_noswap:
mov #0x0,r0
mov.l r0,@(0x24,r11)
mov.l r0,@(0x28,r11)
pc_tf_post:
mov.l r10,@(0x2C,r11)       // mlg_flush_cmd
mov #0x1,r0
mov.l r0,@(0x20,r11)        // mlg_flush_busy = 1

// Build 32-byte OSM message at PC_STATE + 0x1C0
mov.l pc_tf_osm_va,r5
mov #0x0,r0
mov.l r0,@(0x00,r5)
mov.l r0,@(0x04,r5)
mov.l r0,@(0x08,r5)
mov.l r0,@(0x0C,r5)
mov.l r0,@(0x14,r5)
mov.l r0,@(0x18,r5)
mov.l r0,@(0x1C,r5)
mov.w pc_tf_msg_id,r0       // 0x11D2
mov.w r0,@(0x08,r5)
mov #0x56,r0                // data[1] = 0x56
mov.l r0,@(0x10,r5)

mov.l pc_tf_ftask_va,r1
mov.l @r1,r4
tst r4,r4
bt pc_tf_no_task
mov #0x0,r6
mov.l pc_tf_osmsend_va,r1
jsr @r1
nop
tst r0,r0
bf pc_tf_no_task
bra pc_tf_ret
mov #0x0,r0
pc_tf_no_task:
mov #0x5,r0
cmp/hs r0,r10
bt pc_tf_clr_only
mov.l r8,@(0x18,r11)        // restore active_buf
mov.l r9,@(0x1C,r11)        // restore mlg_buf_pos
pc_tf_clr_only:
mov #0x0,r0
mov.l r0,@(0x20,r11)        // mlg_flush_busy = 0
mov #-0x1,r0
pc_tf_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 2
pc_mu_1000:
.word 0x03E8
pc_mu_9999:
.word 0x270F
pc_tf_msg_id:
.word 0x11D2
.align 4
pc_mu_state_va:
.long 0x0A000500
pc_mu_off_mlg:
.long 0x00000100
pc_mu_hdd_va:
.long 0x0A000720
pc_mu_lsw_va:
.long 0x0A171C40
pc_mu_htbl_va:
.long 0x0EC46C84
pc_mu_min_free:
.long 0x000186A0            // 100,000 B
pc_mu_seg_max:
.long 0x01000000            // 16,777,216 B (16 MB per HDD segment; 32x16MB = 512 MB ring)
pc_mu_lap_rec_va:
.long 0x0EC44B6C
pc_mu_lap_sect_va:
.long 0x0EC46C28            // 0x0EC45CB4 + 0xF74
pc_mu_stk_tlog_va:
.long 0x0C9E63E8
pc_mu_hmi_act_va:
.long 0x0A171BEE
pc_mu_buf_a_va:
.long 0x0A001500
pc_mu_buf_b_va:
.long 0x0A005500
pc_mu_buf_sz:
.long 0x00004000            // 16,384 B
pc_mu_fl_thr:
.long 0x00003800            // 14,336 B (14 KB)
pc_mu_fn_pack:
.long pc_mlg_pack_record
pc_mu_mpend_va:
.long 0x0A0006E0
pc_mu_m_lstart:
.long pc_str_m_lstart
pc_mu_m_lstop:
.long pc_str_m_lstop
pc_mu_m_lmark:
.long pc_str_m_lmark
pc_tf_osm_va:
.long 0x0A0006C0
pc_tf_ftask_va:
.long 0x0CBFEB08
pc_tf_osmsend_va:
.long 0x08209D74

// Helper: pc_mu_sched_async() -> r0=1 if an async HDLMFD_File op was queued (caller returns), 0 else.
// Runs strictly on HDLMFD_Task (single producer for pc_mlg_trigger_flush!).
// Handles: (a) cold-boot PCFG A/B load (cmd=7), (b) dirty PCFG A/B save (cmd=8),
//          (c) C10 atomic mlg_force_rotate_req from ctrl_cmd(6) (cmd=3/4).
.align 2
pc_mu_sched_async:
sts.l PR,@-r15
mov.l @(0x20,r11),r0        // mlg_flush_busy?
tst r0,r0
bf pc_msa_no

// (a) Cold-boot async PCFG load once /dev4 mounts (or every 1 s poll)
mov.l pc_msa_cfgl_va,r1     // 0x0A0005E8 (cfg_loaded, +0x04 = dev4_confirmed)
mov.l @r1,r0
tst r0,r0
bf pc_msa_chk_save
mov.l @(0x04,r1),r0
tst r0,r0
bf pc_msa_fire_load
mov.l pc_msa_rflg_va,r2     // 0x0A170CE8
mov.l @r2,r0
cmp/eq #0x1,r0
bt pc_msa_fire_load
add #-0x4,r1                // 0x0A0005E4 (cfg_poll_cnt)
mov.l @r1,r0
add #0x1,r0
mov #0x32,r2                // 50 ticks = 1.0 s
cmp/hs r2,r0
bt pc_msa_poll_rst
mov.l r0,@r1
bra pc_msa_chk_rot          // NEVER run cmd=8 PCFG_SAVE_AB before cfg_loaded == 1!
nop
pc_msa_poll_rst:
mov #0x0,r0
mov.l r0,@r1
pc_msa_fire_load:
mov #0x7,r5                 // cmd = 7 (PCFG_LOAD_AB)
bsr pc_mlg_trigger_flush
nop
tst r0,r0
bt pc_msa_yes
bra pc_msa_no
nop

// (b) Dirty PCFG save (scheduled by ctrl_cmd 2/5/10)
pc_msa_chk_save:
mov.l pc_msa_psav_va,r1     // 0x0A0005D8 (pcfg_save_req)
mov.l @r1,r0
tst r0,r0
bt pc_msa_chk_rot
mov #0x0,r0
mov.l r0,@r1
mov #0x8,r5                 // cmd = 8 (PCFG_SAVE_AB)
bsr pc_mlg_trigger_flush
nop
tst r0,r0
bt pc_msa_yes
// Re-arm save_req if OSM_SendMsg failed so save is never lost
mov.l pc_msa_psav_va,r1
mov #0x1,r0
mov.l r0,@r1
bra pc_msa_no
nop

// (c) C10 atomic mlg_force_rotate_req (set by ctrl_cmd(6) on HMI_menu)
pc_msa_chk_rot:
mov.l pc_msa_frot_va,r1     // 0x0A0005D0 (mlg_force_rotate_req)
mov.l @r1,r0
tst r0,r0
bt pc_msa_no
mov #0x0,r0
mov.l r0,@r1                // clear mlg_force_rotate_req
mov.l r0,@(0x3C,r11)        // clear hdd_err_cd to allow immediate retry
mov.l @(0x00,r11),r0        // mlg_active?
tst r0,r0
bf pc_msa_do_rot
mov.l @(0x04,r11),r0        // stray open mlg_fd >= 0?
cmp/pz r0
bf pc_msa_no
pc_msa_do_rot:
mov.l @(0x1C,r11),r0        // mlg_buf_pos
tst r0,r0
bt pc_msa_rot_cl
mov #0x3,r5                 // cmd = 3 (WRITE_AND_CLOSE)
bra pc_msa_rot_go
nop
pc_msa_rot_cl:
mov #0x4,r5                 // cmd = 4 (CLOSE_ONLY)
pc_msa_rot_go:
bsr pc_mlg_trigger_flush
nop
tst r0,r0
bt pc_msa_rot_ok
// Re-arm mlg_force_rotate_req if OSM_SendMsg failed
mov.l pc_msa_frot_va,r1
mov #0x1,r0
mov.l r0,@r1
bra pc_msa_no
nop
pc_msa_rot_ok:
mov #0x0,r0
mov.l r0,@(0x00,r11)        // mlg_active = 0 (closed segment now eligible for USB offload!)
pc_msa_yes:
lds.l @r15+,PR
rts
mov #0x1,r0
pc_msa_no:
lds.l @r15+,PR
rts
mov #0x0,r0

.align 4
pc_msa_cfgl_va:
.long 0x0A0005E8
pc_msa_rflg_va:
.long 0x0A170CE8
pc_msa_psav_va:
.long 0x0A0005D8
pc_msa_frot_va:
.long 0x0A0005D0

// ===========================================================================
// 7. pc_mlg_pack_record(r4=dst_80b, r5=now_tick, r6=cur_spd_001)
//    Packs 4-byte MLVLG v2 header + 75-byte big-endian payload + 1-byte CRC.
//    Matches tools/app_mfd_phase_c.py MLG_FIELDS (44 fields) byte-for-byte!
// ===========================================================================
.align 2
pc_mlg_pack_record:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
add #-0x10,r15              // r15[0..11] = aligned 12-byte atomic CAN mailbox snapshot

mov r4,r8                   // r8 = block base
mov r5,r9                   // now_tick
mov r6,r10                  // cur_spd_001
mov.l pc_pk_mlg_va,r11      // PC_STATE + 0x100

// --- Block Header (4 B): type=0, counter, ts_10us BE ---
mov #0x0,r0
mov.b r0,@(0x00,r8)
mov.l @(0x0C,r11),r0        // counter
mov.b r0,@(0x01,r8)
add #0x1,r0
and #0xFF,r0
mov.l r0,@(0x0C,r11)
mov.l @(0x08,r11),r1        // start_tick
mov r9,r2
sub r1,r2                   // elapsed_ticks (10 ms)
mov.l pc_pk_1000_l,r0
mulu.w r0,r2
sts MACL,r1                 // ts_10us = elapsed_ticks * 1000
mov r1,r0
shlr8 r0
mov.b r0,@(0x02,r8)
mov r1,r0
mov.b r0,@(0x03,r8)

// r12 = payload ptr (r8 + 4), zero-init 75 bytes first
mov r8,r12
add #0x4,r12
mov r12,r1
mov #0x4B,r3                // 75 bytes
mov #0x0,r0
pc_pk_zero:
mov.b r0,@r1
add #0x1,r1
dt r3
bf pc_pk_zero

// +0x00 (4 B): Time_ms (U32 BE) = elapsed_ticks * 10
mov r2,r1
shll2 r1
add r2,r1
shll r1                     // r1 = elapsed_ms
mov r1,r0
shlr16 r0
shlr8 r0
mov.b r0,@(0x00,r12)
mov r1,r0
shlr16 r0
mov.b r0,@(0x01,r12)
mov r1,r0
shlr8 r0
mov.b r0,@(0x02,r12)
mov r1,r0
mov.b r0,@(0x03,r12)

// +0x04 (2 B): Speed (U16 BE) = cur_spd_001
mov r10,r0
shlr8 r0
mov.b r0,@(0x04,r12)
mov r10,r0
mov.b r0,@(0x05,r12)

// Set neutral defaults for offset-encoded fields before reading mailboxes:
// +0x09 Coolant=40, +0x0A Oil=50, +0x0B IAT=50, +0x10 APC=110
mov #0x28,r0                // 40
mov.b r0,@(0x09,r12)
mov #0x32,r0                // 50
mov.b r0,@(0x0A,r12)
mov.b r0,@(0x0B,r12)
mov r12,r1
add #0x10,r1
mov #0x6E,r0                // 110
mov.b r0,@(0x00,r1)
// +0x26..0x2B CVTC = 128 (0x80)
mov r12,r1
add #0x26,r1
mov #-0x80,r0               // 0x80
mov.b r0,@(0x00,r1)
mov.b r0,@(0x01,r1)
mov.b r0,@(0x02,r1)
mov.b r0,@(0x03,r1)
mov.b r0,@(0x04,r1)
mov.b r0,@(0x05,r1)
// +0x30..0x37 STFT/LTFT = 0x6400 (25600 -> 0.0%)
mov r12,r1
add #0x30,r1
mov #0x64,r0
mov.b r0,@(0x00,r1)         // +0x30
mov.b r0,@(0x02,r1)         // +0x32
mov.b r0,@(0x04,r1)         // +0x34
mov.b r0,@(0x06,r1)         // +0x36
// +0x3C..0x3F LatG/YawRate = 0x8000 (32768 -> 0.0)
mov r12,r1
add #0x3C,r1
mov #-0x80,r0
mov.b r0,@(0x00,r1)
mov.b r0,@(0x02,r1)

// --- Read CAN mailboxes atomically via pc_read_mb_safe(r4=idx, r5=r15) -> r0=1/0 ---
// idx 1: 0x180 -> RPM (+0x06..0x07), AccelPedal (+0x08)
mov #0x1,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_551
mov.b @(0x00,r15),r0
mov.b r0,@(0x06,r12)
mov.b @(0x01,r15),r0
mov.b r0,@(0x07,r12)
mov.b @(0x05,r15),r0
mov.b r0,@(0x08,r12)

pc_pk_551:
// idx 5: 0x551 -> CoolantTemp (+0x09)
mov #0x5,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f0
mov.b @(0x00,r15),r0
mov.b r0,@(0x09,r12)

pc_pk_6f0:
// idx 6: 0x6F0 -> +0x0D..0x13 = bytes 1..7 verbatim (7 bytes!)
mov #0x6,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f1
mov r15,r1
add #0x1,r1
mov r12,r2
add #0x0D,r2
mov #0x7,r3
pc_pk_c6f0:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf pc_pk_c6f0

pc_pk_6f1:
// idx 7: 0x6F1 -> +0x14..0x1A = bytes 0..6 verbatim (7 bytes!)
mov #0x7,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f2
mov r15,r1
mov r12,r2
add #0x14,r2
mov #0x7,r3
pc_pk_c6f1:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf pc_pk_c6f1

pc_pk_6f2:
// idx 8: 0x6F2 -> +0x1B..0x1E = bytes 0..3 verbatim (4 bytes!)
mov #0x8,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f3
mov r15,r1
mov r12,r2
add #0x1B,r2
mov #0x4,r3
pc_pk_c6f2:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf pc_pk_c6f2

pc_pk_6f3:
// idx 9: 0x6F3 -> +0x1F..0x24 = bytes 0..5, +0x25 = byte 7
mov #0x9,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f5
mov r15,r1
mov r12,r2
add #0x1F,r2
mov #0x6,r3
pc_pk_c6f3:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf pc_pk_c6f3
add #0x1,r1                 // skip byte 6 -> byte 7
mov.b @r1,r0
mov.b r0,@r2                // +0x25 = ActiveMap

pc_pk_6f5:
// idx 10: 0x6F5 -> +0x26..0x28 = bytes 0..2, +0x29..0x2B = bytes 5..7
mov #0x0A,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f6
mov r12,r2
add #0x26,r2
mov.b @(0x00,r15),r0
mov.b r0,@(0x00,r2)
mov.b @(0x01,r15),r0
mov.b r0,@(0x01,r2)
mov.b @(0x02,r15),r0
mov.b r0,@(0x02,r2)
mov.b @(0x05,r15),r0
mov.b r0,@(0x03,r2)
mov.b @(0x06,r15),r0
mov.b r0,@(0x04,r2)
mov.b @(0x07,r15),r0
mov.b r0,@(0x05,r2)

pc_pk_6f6:
// idx 11: 0x6F6 -> +0x2C..0x33 = bytes 0..7 verbatim (8 bytes!)
mov #0x0B,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_6f7
mov r15,r1
mov r12,r2
add #0x2C,r2
mov #0x8,r3
pc_pk_c6f6:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf pc_pk_c6f6

pc_pk_6f7:
// idx 12: 0x6F7 -> IAT(+0x0B)=b0, Oil(+0x0A)=b1, Batt(+0x0C)=b2, LTFT(+0x34..0x37)=b4..7
mov #0x0C,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_2b4
mov.b @(0x00,r15),r0
mov.b r0,@(0x0B,r12)        // IAT
mov.b @(0x01,r15),r0
mov.b r0,@(0x0A,r12)        // OilTemp
mov.b @(0x02,r15),r0
mov.b r0,@(0x0C,r12)        // Battery
mov r12,r2
add #0x34,r2
mov.b @(0x04,r15),r0
mov.b r0,@(0x00,r2)
mov.b @(0x05,r15),r0
mov.b r0,@(0x01,r2)
mov.b @(0x06,r15),r0
mov.b r0,@(0x02,r2)
mov.b @(0x07,r15),r0
mov.b r0,@(0x03,r2)

pc_pk_2b4:
// idx 4: 0x2B4 -> BrakePress (+0x38..0x39) = b0..1
mov #0x4,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_002
mov r12,r2
add #0x38,r2
mov.b @(0x00,r15),r0
mov.b r0,@(0x00,r2)
mov.b @(0x01,r15),r0
mov.b r0,@(0x01,r2)

pc_pk_002:
// idx 0: 0x002 -> SteerAngle (+0x3A..0x3B) = LE b0..1 swapped to BE!
// Fallback to stock HDLMFD_current_data.rudder_strg_0 (0x0EC45CB4 + 0x0E) when 0x002 is not in MFS1.
mov #0x0,r4
mov r15,r5
bsr pc_read_mb_safe
nop
mov r12,r2
add #0x3A,r2
tst r0,r0
bt pc_pk_002_fb
mov.b @(0x01,r15),r0        // hi byte first
mov.b r0,@(0x00,r2)
mov.b @(0x00,r15),r0        // lo byte second
mov.b r0,@(0x01,r2)
bra pc_pk_2a0
nop
pc_pk_002_fb:
mov.l pc_pk_strg_va,r1      // 0x0EC45CC2 (s16 LE rudder_strg_0, 0.1 deg)
mov.b @(0x01,r1),r0
mov.b r0,@(0x00,r2)
mov.b @(0x00,r1),r0
mov.b r0,@(0x01,r2)

pc_pk_2a0:
// idx 3: 0x2A0 -> LatG (+0x3C..0x3D)=b1..2, YawRate (+0x3E..0x3F)=b3..4
mov #0x3,r4
mov r15,r5
bsr pc_read_mb_safe
nop
tst r0,r0
bt pc_pk_tail
mov r12,r2
add #0x3C,r2
mov.b @(0x01,r15),r0
mov.b r0,@(0x00,r2)
mov.b @(0x02,r15),r0
mov.b r0,@(0x01,r2)
mov.b @(0x03,r15),r0
mov.b r0,@(0x02,r2)
mov.b @(0x04,r15),r0
mov.b r0,@(0x03,r2)

pc_pk_tail:
// +0x40 (1 B): Gear from INPUT_VALUE_TABLE[20] (ext 21 = 0x0A1709E0 + 20*12 = 0x0A170AD0)
// SLOT_KIND_PACKED_PAIR: +0x00 mode==2, +0x04 value0 = (range_code | auto_bit6) << 6
mov r12,r2
add #0x40,r2
mov.l pc_pk_in_gear,r1
mov.l @(0x00,r1),r0         // mode == 2 (active)?
cmp/eq #0x2,r0
bf pc_pk_lg
mov.l @(0x04,r1),r0         // value0
shlr2 r0
shlr2 r0
shlr2 r0                    // >> 6
and #0x3F,r0
mov.b r0,@(0x00,r2)

pc_pk_lg:
// +0x41 (2 B): Computed Longitudinal G (0.01 G, s16 BE) from PC_STATE + 0x6C
mov.l pc_pk_lg_va,r1
mov.l @r1,r3
mov r3,r0
shlr8 r0
mov.b r0,@(0x01,r2)
mov r3,r0
mov.b r0,@(0x02,r2)

pc_pk_gps:
// +0x43 (4 B) GPS_Lat, +0x47 (4 B) GPS_Lon from 0x0EC45CB4 + 0x90/+0x94 (BE)
mov.l pc_pk_gps_va,r1       // 0x0EC45D44
mov.l @(0x00,r1),r3         // lat
mov r3,r0
shlr16 r0
shlr8 r0
mov.b r0,@(0x03,r2)
mov r3,r0
shlr16 r0
mov.b r0,@(0x04,r2)
mov r3,r0
shlr8 r0
mov.b r0,@(0x05,r2)
mov r3,r0
mov.b r0,@(0x06,r2)

mov.l @(0x04,r1),r3         // lon
mov r3,r0
shlr16 r0
shlr8 r0
mov.b r0,@(0x07,r2)
mov r3,r0
shlr16 r0
mov.b r0,@(0x08,r2)
mov r3,r0
shlr8 r0
mov.b r0,@(0x09,r2)
mov r3,r0
mov.b r0,@(0x0A,r2)

// --- Trailing 1-byte CRC = unsigned byte sum of 75 payload bytes ---
mov r12,r1
mov #0x4B,r3                // 75
mov #0x0,r0
pc_pk_crc:
mov.b @r1+,r2
extu.b r2,r2
add r2,r0
dt r3
bf pc_pk_crc
mov.b r0,@r1                // @ (r12 + 75) = @(r8 + 79)

add #0x10,r15               // release snapshot buffer
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Helper: pc_read_mb_safe(r4=mb_idx 0..12, r5=aligned_dst_12b, r11=PC_STATE+0x100)
// Atomically snapshots 8-byte CAN payload + 4-byte mb_tick using pub_gen seqlock (<= 4 tries).
// Returns r0 = 1 on clean snapshot, 0 if mailbox absent/unpopulated/torn. Preserves r8..r14.
.align 2
pc_read_mb_safe:
mov r4,r0
shll2 r0
add #0x4C,r0
mov.l @(r0,r11),r1          // mailbox ptr
tst r1,r1
bt pc_rmb_fail
mov #0x4,r6                 // max 4 seqlock attempts
pc_rmb_try:
mov.l @(0x20,r1),r2         // g1 = pub_gen
tst r2,r2
bt pc_rmb_fail
mov r2,r0
and #0x1,r0
shll2 r0
shll2 r0                    // slot_off = (g1 & 1) * 16
mov r1,r3
add r0,r3                   // active slot
mov.l @(0x00,r3),r0
mov.l r0,@(0x00,r5)
mov.l @(0x04,r3),r0
mov.l r0,@(0x04,r5)
mov.l @(0x08,r3),r0
mov.l r0,@(0x08,r5)         // mb_tick
mov.l @(0x20,r1),r0         // g2 = pub_gen
cmp/eq r2,r0
bt pc_rmb_ok
dt r6
bf pc_rmb_try
pc_rmb_fail:
rts
mov #0x0,r0
pc_rmb_ok:
rts
mov #0x1,r0

.align 4
pc_pk_1000_l:
.long 0x000003E8
pc_pk_mlg_va:
.long 0x0A000600
pc_pk_strg_va:
.long 0x0EC45CC2            // 0x0EC45CB4 + 0x0E (s16 LE rudder_strg_0)
pc_pk_in_gear:
.long 0x0A170AD0            // INPUT_VALUE_TABLE[20] (ext 21 = Gear)
pc_pk_lg_va:
.long 0x0A00056C            // PC_STATE + 0x6C (cur_long_g_001)
pc_pk_gps_va:
.long 0x0EC45D44            // 0x0EC45CB4 + 0x90 (gps_lat, gps_lon)

// ===========================================================================
// 8. phase_c_file_write(r4=osm_msg) - Runs on HDLMFD_File background task!
//    Hook on 0x09F0CCD8 (msg 0x11d2 fn_ptr). Handles:
//      data[1] == 0x56: MLG flush (cmd 1/3/4), chunked USB offload (cmd 5),
//                       USB sync abort (cmd 6)
//      data[1] == 0x57: serialized restore finalize (close all fds + unhook)
//    All stock data[1] != 0x56/0x57 pass straight to stock 0x09216874.
// ===========================================================================
.align 2
phase_c_file_write:
mov.l @(0x10,r4),r0
cmp/eq #0x56,r0
bt pc_fw_mlg
cmp/eq #0x57,r0
bt pc_fw_finalize
mov.l pc_fw_stk_va,r1       // 0x09216874
jmp @r1
nop

pc_fw_finalize:
mov.l r8,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov.l pc_fw_state_va,r1
mov.l @(0x00,r1),r0
tst r0,r0
bf pc_fw_fin_ret            // re-installed before FIFO ran -> skip
mov.l pc_fw_mlg_va,r8       // PC_STATE + 0x100
mov.l pc_fw_hdd_va,r14      // PC_HDD (0x0A000720)
bsr pc_fw_close_usb_fds
nop
mov.l @(0x04,r8),r4         // mlg_fd
cmp/pz r4
bf pc_fw_fin_unhook
mov.l @(0x1C,r8),r6         // mlg_buf_pos
tst r6,r6
bt pc_fw_fin_close
mov.l @(0x18,r8),r0         // mlg_active_buf (0=A, 1=B)
tst r0,r0
bt pc_fw_fin_ba
mov.l pc_fw_buf_b_va,r5
bra pc_fw_fin_wr
nop
pc_fw_fin_ba:
mov.l pc_fw_buf_a_va,r5
pc_fw_fin_wr:
mov #0x0,r0
mov.l r0,@(0x1C,r8)
mov.l pc_fw_write_va,r1
jsr @r1
nop
mov.l @(0x04,r8),r4
pc_fw_fin_close:
mov #-0x1,r0
mov.l r0,@(0x04,r8)         // mlg_fd = -1
mov #0x0,r0
mov.l r0,@(0x14,r14)        // hdd_active_seq = 0
mov.l pc_fw_close_va,r1
jsr @r1
nop
pc_fw_fin_unhook:
mov #0x0,r0
mov.l r0,@(0x1C,r8)
mov.l r0,@(0x20,r8)
mov.l pc_fw_h_va,r1         // 0x09F0CCD8
mov.l pc_fw_stk_va,r0       // 0x09216874
mov.l r0,@r1
pc_fw_fin_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r8
rts
nop

pc_fw_mlg:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l pc_fw_mlg_va,r8       // PC_STATE + 0x100
mov.l pc_fw_hdd_va,r14      // PC_HDD (0x0A000720)
mov.l @(0x24,r8),r9         // flush_ptr
mov.l @(0x28,r8),r10        // flush_len
mov.l @(0x2C,r8),r11        // flush_cmd (1,3,4=HDD, 5=USB_SYNC, 6=USB_ABORT)
mov.l @(0x04,r8),r12        // mlg_fd

// cmd == 5 -> chunked HDD->USB offload (256 KB max per call)
mov r11,r0
cmp/eq #0x5,r0
bf pc_fw_chk_cmd6
bsr pc_fw_usb_sync
nop
bra pc_fw_ok
nop

pc_fw_chk_cmd6:
// cmd == 6 -> abort open USB sync fds (e.g. USB unplugged mid-copy)
cmp/eq #0x6,r0
bf pc_fw_chk_cmd7
bsr pc_fw_close_usb_fds
nop
bra pc_fw_ok
nop

pc_fw_chk_cmd7:
// cmd == 7 -> async atomic A/B PCFG load on HDLMFD_File!
cmp/eq #0x7,r0
bf pc_fw_chk_cmd8
mov.l pc_fw_fn_lpcfg,r1
jsr @r1
nop
bra pc_fw_ok
nop

pc_fw_chk_cmd8:
// cmd == 8 -> async atomic A/B PCFG save on HDLMFD_File!
cmp/eq #0x8,r0
bf pc_fw_chk_cmd4
mov.l pc_fw_fn_spcfg,r1
jsr @r1
nop
bra pc_fw_ok
nop

pc_fw_chk_cmd4:
// cmd == 4 (CLOSE_ONLY) -> skip open & write
cmp/eq #0x4,r0
bt pc_fw_do_close

// If fd < 0, open next segment in 512 MB HDD ring (/dev4/USER/MFD/MLOG/MFD_NNNN.mlg)
cmp/pz r12
bt pc_fw_do_write
bsr pc_fw_open_new          // returns fd in r0 (>=0) or -1
nop
mov r0,r12
cmp/pz r12
bf pc_fw_fail

pc_fw_do_write:
tst r10,r10
bt pc_fw_chk_close
mov r12,r4                  // fd
mov r9,r5                   // buf
mov r10,r6                  // len
mov.l pc_fw_write_va,r1     // 0x0933FAA0
jsr @r1
nop
cmp/eq r10,r0
bf pc_fw_fail
mov.l @(0x14,r8),r0
add r10,r0
mov.l r0,@(0x14,r8)         // mlg_bytes_written += len

pc_fw_chk_close:
mov r11,r0
cmp/eq #0x3,r0
bt pc_fw_do_close
mov.l pc_fw_state_va,r1
mov.l @(0x00,r1),r0         // installed == 0?
tst r0,r0
bf pc_fw_ok

pc_fw_do_close:
cmp/pz r12
bf pc_fw_ok
mov r12,r4
mov.l pc_fw_close_va,r1
jsr @r1
nop
mov #-0x1,r0
mov.l r0,@(0x04,r8)         // mlg_fd = -1
mov #0x0,r0
mov.l r0,@(0x14,r14)        // hdd_active_seq = 0 (segment now eligible for USB offload!)
bra pc_fw_ok
nop

pc_fw_fail:
cmp/pz r12
bf pc_fw_fail_st
mov r12,r4
mov.l pc_fw_close_va,r1
jsr @r1
nop
pc_fw_fail_st:
mov #-0x1,r0
mov.l r0,@(0x04,r8)         // mlg_fd = -1
mov #0x0,r0
mov.l r0,@(0x14,r14)        // hdd_active_seq = 0
mov.l r0,@(0x00,r8)         // mlg_active = 0
mov #0x3,r0
mov.l r0,@(0x34,r8)         // mlg_status = 3 (HDD ERR)
mov.w pc_fw_cool_250,r0     // 5 s retry cooldown
mov.l r0,@(0x3C,r8)

pc_fw_ok:
// C11 FIX: NEVER unhook 0x09F0CCD8 here! A queued 0x57 finalize message may still
// be sitting in HDLMFD_File's FIFO; ONLY pc_fw_finalize (0x57) unhooks 0x09F0CCD8!
mov #0x0,r0
mov.l r0,@(0x20,r8)         // mlg_flush_busy = 0
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 2
pc_fw_cool_250:
.word 0x00FA                // 250 ticks = 5 s
.align 4
pc_fw_fn_lpcfg:
.long pc_load_pcfg_ab
pc_fw_fn_spcfg:
.long pc_save_pcfg_ab
pc_fw_stk_va:
.long 0x09216874
pc_fw_h_va:
.long 0x09F0CCD8
pc_fw_state_va:
.long 0x0A000500
pc_fw_mlg_va:
.long 0x0A000600
pc_fw_hdd_va:
.long 0x0A000720
pc_fw_close_va:
.long 0x0933F940
pc_fw_write_va:
.long 0x0933FAA0
pc_fw_buf_a_va:
.long 0x0A001500
pc_fw_buf_b_va:
.long 0x0A005500

// Helper: close open usb_src_fd / usb_dst_fd and clear usb_sync_busy/seq.
// Input: r14 = PC_HDD. Preserves r8..r14.
.align 2
pc_fw_close_usb_fds:
sts.l PR,@-r15
mov.l @(0x30,r14),r4        // usb_src_fd
cmp/pz r4
bf pc_cuf_dst
mov #-0x1,r0
mov.l r0,@(0x30,r14)
mov.l pc_fa_close_va,r1
jsr @r1
nop
pc_cuf_dst:
mov.l @(0x34,r14),r4        // usb_dst_fd
cmp/pz r4
bf pc_cuf_clr
mov #-0x1,r0
mov.l r0,@(0x34,r14)
mov.l pc_fa_close_va,r1
jsr @r1
nop
pc_cuf_clr:
mov #0x0,r0
mov.l r0,@(0x24,r14)        // usb_sync_busy = 0
mov.l r0,@(0x28,r14)        // usb_sync_seq = 0
lds.l @r15+,PR
rts
nop

// Helper: format "<prefix><NNNN>.mlg" into dst (r4=dst, r5=prefix_str, r6=seq 1..9999).
// Preserves r8..r14.
.align 2
pc_fw_fmt_path:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r6,r8                   // seq
mov r4,r0
mov r5,r4                   // prefix
mov r0,r5                   // dst
mov.l pc_fa_strcpy_va,r1
jsr @r1
nop
mov r0,r9                   // write cursor
// Thousands digit
mov r8,r4
mov.w pc_fa_1000,r5
mov.l pc_fa_udiv_va,r2
jsr @r2
nop
add #0x30,r0
mov.b r0,@r9
add #0x1,r9
// Hundreds digit
mov r1,r4
mov #0x64,r5
mov.l pc_fa_udiv_va,r2
jsr @r2
nop
add #0x30,r0
mov.b r0,@r9
add #0x1,r9
// Tens & ones
mov r1,r4
mov #0x0A,r5
mov.l pc_fa_udiv_va,r2
jsr @r2
nop
add #0x30,r0
mov.b r0,@r9
add #0x1,r9
add #0x30,r1
mov.b r1,@r9
add #0x1,r9
mov.l pc_fa_ext,r4          // ".mlg"
mov r9,r5
mov.l pc_fa_strcpy_va,r1
jsr @r1
nop
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Helper: load /dev4/USER/MFD/MLOG/MLGIDX.dat (20 B) into PC_HDD (r14).
// C12 FIX: Refuse to set hdd_idx_loaded=1 while /dev4 is not mounted (*(u32*)0x0A170CE8 != 1)!
// Ensures /dev4/USER/MFD and /dev4/USER/MFD/MLOG directories exist.
.align 2
pc_fw_load_idx:
mov.l r8,@-r15
sts.l PR,@-r15
add #-0x18,r15              // 20 B index buffer + align
mov.l pc_fa_rflg_va,r1      // 0x0A170CE8
mov.l @r1,r0
cmp/eq #0x1,r0
bf pc_li_not_ready
mov.l pc_fa_hdir1,r4        // "/dev4/USER/MFD"
mov.l pc_fa_mkdir_va,r1
jsr @r1
nop
mov.l pc_fa_hdir2,r4        // "/dev4/USER/MFD/MLOG"
mov.l pc_fa_mkdir_va,r1
jsr @r1
nop
// Default fresh ring state before reading index
mov #0x1,r0
mov.l r0,@(0x04,r14)        // hdd_next_seq = 1
mov #0x0,r0
mov.l r0,@(0x08,r14)        // hdd_oldest_seq = 0
mov.l r0,@(0x0C,r14)        // hdd_file_count = 0
mov.l r0,@(0x10,r14)        // hdd_last_usb_seq = 0
// Open /dev4/USER/MFD/MLOG/MLGIDX.dat (O_RDONLY)
mov.l pc_fa_idx_path,r4
mov #0x0,r5
mov #0x0,r6
mov.l pc_fa_open_va,r1
jsr @r1
nop
mov r0,r8
cmp/pz r8
bf pc_li_done
mov r8,r4
mov r15,r5
mov #0x14,r6                // 20 bytes
mov.l pc_fa_read_va,r1
jsr @r1
nop
mov.l r0,@-r15
mov r8,r4
mov.l pc_fa_close_va,r1
jsr @r1
nop
mov.l @r15+,r0
cmp/eq #0x14,r0
bf pc_li_done
mov.l @(0x00,r15),r0        // magic == "MLI1"
mov.l pc_fa_idx_mag,r1
cmp/eq r1,r0
bf pc_li_done
mov.l @(0x04,r15),r1        // next_seq: 1..9999
tst r1,r1
bt pc_li_done
mov.w pc_fa_9999,r2
cmp/hi r2,r1
bt pc_li_done
mov.l @(0x0C,r15),r3        // file_count <= 32
mov #0x20,r2
cmp/hi r2,r3
bt pc_li_done
mov.l r1,@(0x04,r14)        // hdd_next_seq
mov.l @(0x08,r15),r0
mov.l r0,@(0x08,r14)        // hdd_oldest_seq
mov.l r3,@(0x0C,r14)        // hdd_file_count
mov.l @(0x10,r15),r0
mov.l r0,@(0x10,r14)        // hdd_last_usb_seq
pc_li_done:
mov #0x1,r0
mov.l r0,@(0x00,r14)        // hdd_idx_loaded = 1
pc_li_not_ready:
add #0x18,r15
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

// Helper: persist 20 B ring index to /dev4/USER/MFD/MLOG/MLGIDX.dat.
.align 2
pc_fw_save_idx:
mov.l r8,@-r15
sts.l PR,@-r15
add #-0x18,r15
mov.l pc_fa_idx_mag,r0
mov.l r0,@(0x00,r15)
mov.l @(0x04,r14),r0
mov.l r0,@(0x04,r15)        // hdd_next_seq
mov.l @(0x08,r14),r0
mov.l r0,@(0x08,r15)        // hdd_oldest_seq
mov.l @(0x0C,r14),r0
mov.l r0,@(0x0C,r15)        // hdd_file_count
mov.l @(0x10,r14),r0
mov.l r0,@(0x10,r15)        // hdd_last_usb_seq
mov.l pc_fa_idx_path,r4
mov.l pc_fa_oflags,r5
mov.l pc_fa_omode,r6
mov.l pc_fa_open_va,r1
jsr @r1
nop
mov r0,r8
cmp/pz r8
bf pc_si_done
mov r8,r4
mov r15,r5
mov #0x14,r6
mov.l pc_fa_write_va,r1
jsr @r1
nop
mov r8,r4
mov.l pc_fa_close_va,r1
jsr @r1
nop
pc_si_done:
add #0x18,r15
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

.align 2
pc_fa_1000:
.word 0x03E8
pc_fa_9999:
.word 0x270F
.align 4
pc_fa_open_va:
.long 0x0933F560
pc_fa_read_va:
.long 0x0933FA40
pc_fa_write_va:
.long 0x0933FAA0
pc_fa_close_va:
.long 0x0933F940
pc_fa_mkdir_va:
.long 0x09354F80
pc_fa_rflg_va:
.long 0x0A170CE8
pc_fa_hdir1:
.long pc_str_hdir1
pc_fa_hdir2:
.long pc_str_hdir2
pc_fa_idx_path:
.long pc_str_idx_path
pc_fa_idx_mag:
.long 0x31494C4D            // "MLI1"
pc_fa_ext:
.long pc_str_mlg_ext
pc_fa_oflags:
.long 0x00000601
pc_fa_omode:
.long 0x000001B6
pc_fa_udiv_va:
.long pc_udiv32
pc_fa_strcpy_va:
.long pc_strcpy_end

// Helper: open next segment in 512 MB HDD ring (evicts oldest when file_count >= 32),
// writes 3,940-byte MLVLG v2 header, persists MLGIDX.dat. Returns fd or -1.
// Inputs: r8 = PC_STATE + 0x100, r14 = PC_HDD.
.align 2
pc_fw_open_new:
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15

mov.l @(0x00,r14),r0        // hdd_idx_loaded?
tst r0,r0
bf pc_fon_ev_init
bsr pc_fw_load_idx
nop
mov.l @(0x00,r14),r0        // C12: /dev4 still not mounted? Fail cleanly without evicting/opening!
tst r0,r0
bt pc_fon_fail_near

pc_fon_ev_init:
mov #0x0,r10                // r10 = evicted_any flag
// Evict oldest HDD segments while file_count >= 32 (512 MB ring cap)
pc_fon_evict_lp:
mov.l @(0x0C,r14),r0        // hdd_file_count
mov #0x20,r1                // 32 files * 16 MB = 512 MB
cmp/hs r1,r0
bf pc_fon_ev_done
mov #0x1,r10                // evicted_any = 1
mov.l @(0x08,r14),r9        // r9 = hdd_oldest_seq
tst r9,r9
bt pc_fon_ev_dec
// If background USB sync is currently reading this exact evicted file, abort USB copy first!
mov.l @(0x24,r14),r0
tst r0,r0
bt pc_fon_ev_unl
mov.l @(0x28,r14),r0
cmp/eq r9,r0
bf pc_fon_ev_unl
bsr pc_fw_close_usb_fds
nop
pc_fon_ev_unl:
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_hpfx,r5
mov r9,r6
bsr pc_fw_fmt_path
nop
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_unlink_va,r1    // 0x0933F820
jsr @r1
nop
// Advance oldest_seq (1..9999 wrap)
add #0x1,r9
mov.w pc_fh_9999,r1
cmp/hi r1,r9
bf pc_fon_ev_st
mov #0x1,r9
pc_fon_ev_st:
mov.l r9,@(0x08,r14)
pc_fon_ev_dec:
mov.l @(0x0C,r14),r0
add #-0x1,r0
mov.l r0,@(0x0C,r14)
bra pc_fon_evict_lp
nop

pc_fon_fail_near:
bra pc_fon_fail
nop

pc_fon_ev_done:
// C12 FIX: persist MLGIDX.dat immediately after eviction so index stays consistent
// even if subsequent open/write(hdr) for the new segment fails!
tst r10,r10
bt pc_fon_open
bsr pc_fw_save_idx
nop

pc_fon_open:
mov.l @(0x04,r14),r9        // seq = hdd_next_seq (1..9999)
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_hpfx,r5
mov r9,r6
bsr pc_fw_fmt_path
nop
// Remove any leftover file at this seq slot before recreating
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_unlink_va,r1
jsr @r1
nop
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_oflags,r5
mov.l pc_fh_omode,r6
mov.l pc_fh_open_va,r1
jsr @r1
nop
cmp/pz r0
bf pc_fon_fail
mov r0,r10                  // r10 = new fd
// Write 3,940-byte MLVLG v2 header blob (0x09FFF500)
mov r10,r4
mov.l pc_fh_hdr_va,r5
mov.l pc_fh_hdr_sz,r6
mov.l pc_fh_write_va,r1
jsr @r1
nop
mov.l pc_fh_hdr_sz,r1
cmp/eq r1,r0
bf pc_fon_fail_close
// Commit open segment & ring metadata
mov.l r10,@(0x04,r8)        // mlg_fd
mov.l r1,@(0x14,r8)         // mlg_bytes_written = 3940
mov.l r9,@(0x30,r8)         // mlg_file_seq = seq
mov.l r9,@(0x14,r14)        // hdd_active_seq = seq
mov.l @(0x0C,r14),r0        // file_count == 0?
tst r0,r0
bf pc_fon_inc_cnt
mov.l r9,@(0x08,r14)        // hdd_oldest_seq = seq
pc_fon_inc_cnt:
add #0x1,r0
mov.l r0,@(0x0C,r14)        // hdd_file_count++
add #0x1,r9
mov.w pc_fh_9999,r1
cmp/hi r1,r9
bf pc_fon_nseq
mov #0x1,r9
pc_fon_nseq:
mov.l r9,@(0x04,r14)        // hdd_next_seq
bsr pc_fw_save_idx
nop
bra pc_fon_ret
mov r10,r0

pc_fon_fail_close:
mov r10,r4
mov.l pc_fh_close_va,r1
jsr @r1
nop
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_unlink_va,r1
jsr @r1
nop
mov #-0x1,r0
mov.l r0,@(0x04,r8)
pc_fon_fail:
mov #-0x1,r0
pc_fon_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
nop

// Helper: copy up to 256 KB (128 x 2 KB) of oldest closed HDD segment to /x/MFD/MLOG/.
// Inputs: r14 = PC_HDD. Preserves r8..r14.
.align 2
pc_fw_usb_sync:
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15

mov.l @(0x00,r14),r0        // hdd_idx_loaded?
tst r0,r0
bf pc_us_chk_open
bsr pc_fw_load_idx
nop

pc_us_chk_open:
mov.l @(0x30,r14),r0        // usb_src_fd >= 0?
cmp/pz r0
bt pc_us_copy_chunks
// Pick next closed HDD segment
mov.l pc_fh_fnu_va,r1       // pc_find_next_usb_seq
jsr @r1
nop
mov r0,r9                   // cand seq
tst r9,r9
bt pc_us_done_all
// Ensure /x/MFD and /x/MFD/MLOG exist on USB
mov.l pc_fh_udir1,r4
mov.l pc_fh_mkdir_va,r1
jsr @r1
nop
mov.l pc_fh_udir2,r4
mov.l pc_fh_mkdir_va,r1
jsr @r1
nop
// Format src (/dev4/...) & dst (/x/...)
mov.l pc_fh_hpath_va,r4
mov.l pc_fh_hpfx,r5
mov r9,r6
bsr pc_fw_fmt_path
nop
mov.l pc_fh_upath_va,r4
mov.l pc_fh_upfx,r5
mov r9,r6
bsr pc_fw_fmt_path
nop
// Open src on HDD
mov.l pc_fh_hpath_va,r4
mov #0x0,r5
mov #0x0,r6
mov.l pc_fh_open_va,r1
jsr @r1
nop
mov r0,r10                  // sfd
cmp/pz r10
bt pc_us_open_dst
// Missing HDD file -> skip seq so ring does not stall
mov.l r9,@(0x10,r14)        // hdd_last_usb_seq = cand
bsr pc_fw_save_idx
nop
bra pc_us_ret
nop
pc_us_open_dst:
mov.l pc_fh_upath_va,r4
mov.l pc_fh_oflags,r5
mov.l pc_fh_omode,r6
mov.l pc_fh_open_va,r1
jsr @r1
nop
cmp/pz r0
bt pc_us_opened
// USB create failed -> close sfd & flag usb_sync_err
mov r10,r4
mov.l pc_fh_close_va,r1
jsr @r1
nop
mov #0x1,r0
mov.l r0,@(0x2C,r14)        // usb_sync_err = 1
bra pc_us_ret
nop
pc_us_opened:
mov.l r10,@(0x30,r14)       // usb_src_fd
mov.l r0,@(0x34,r14)        // usb_dst_fd
mov.l r9,@(0x28,r14)        // usb_sync_seq
mov #0x1,r0
mov.l r0,@(0x24,r14)        // usb_sync_busy = 1

pc_us_copy_chunks:
mov.w pc_fh_128,r9          // up to 128 x 2 KB = 256 KB per call
pc_us_lp:
mov.l @(0x30,r14),r4        // usb_src_fd
mov.l pc_fh_cbuf_va,r5      // 0x0A000D00
mov.w pc_fh_2048,r6         // 2048 B
mov.l pc_fh_read_va,r1
jsr @r1
nop
mov r0,r10                  // n_read
cmp/pz r10
bf pc_us_io_err
tst r10,r10
bt pc_us_eof
mov.l @(0x34,r14),r4        // usb_dst_fd
mov.l pc_fh_cbuf_va,r5
mov r10,r6
mov.l pc_fh_write_va,r1
jsr @r1
nop
cmp/eq r10,r0
bf pc_us_wr_err
dt r9
bf pc_us_lp
bra pc_us_ret
nop

pc_us_eof:
// File copy complete!
mov.l @(0x28,r14),r9        // completed usb_sync_seq
bsr pc_fw_close_usb_fds
nop
mov.l r9,@(0x10,r14)        // hdd_last_usb_seq = completed seq
mov.l @(0x38,r14),r0
add #0x1,r0
mov.l r0,@(0x38,r14)        // usb_copied_cnt++
bsr pc_fw_save_idx
nop
bra pc_us_ret
nop

pc_us_wr_err:
mov #0x1,r0
mov.l r0,@(0x2C,r14)        // usb_sync_err = 1
pc_us_io_err:
bsr pc_fw_close_usb_fds
nop
bra pc_us_ret
nop

pc_us_done_all:
mov #0x0,r0
mov.l r0,@(0x24,r14)        // usb_sync_busy = 0
mov.l r0,@(0x3C,r14)        // usb_force_sync = 0
pc_us_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
nop

.align 2
pc_fh_9999:
.word 0x270F
pc_fh_128:
.word 0x0080
pc_fh_2048:
.word 0x0800
.align 4
pc_fh_open_va:
.long 0x0933F560
pc_fh_read_va:
.long 0x0933FA40
pc_fh_write_va:
.long 0x0933FAA0
pc_fh_close_va:
.long 0x0933F940
pc_fh_unlink_va:
.long 0x0933F820            // VxWorks unlink/remove
pc_fh_mkdir_va:
.long 0x09354F80
pc_fh_hpfx:
.long pc_str_hmlg_pfx       // "/dev4/USER/MFD/MLOG/MFD_"
pc_fh_udir1:
.long pc_str_dir1           // "/x/MFD"
pc_fh_udir2:
.long pc_str_dir2           // "/x/MFD/MLOG"
pc_fh_upfx:
.long pc_str_mlg_pfx        // "/x/MFD/MLOG/MFD_"
pc_fh_hpath_va:
.long 0x0A000680
pc_fh_upath_va:
.long 0x0A000760
pc_fh_cbuf_va:
.long 0x0A000D00
pc_fh_oflags:
.long 0x00000601
pc_fh_omode:
.long 0x000001B6
pc_fh_hdr_va:
.long 0x09FFF500
pc_fh_hdr_sz:
.long 0x00000F64
pc_fh_fnu_va:
.long pc_find_next_usb_seq

// ===========================================================================
// 9. Auto Accel Timer L1/L2 Hooks (0x091EFBA8 & 0x091F00A0)
// ===========================================================================
//      1: "Auto Copy Logs to USB"           [checkbox -> usb_auto_copy]
//      2: "Accel Timer (0-100 / 100-200)"   [checkbox -> accel_mode]
//      3: "Reset Accel Times"               [action   -> phase_c_reset_accel]
//      4: "ECU Control Widgets"             [checkbox -> ecu_widgets_en (Picker + 0x6FF TX)]
//      5: Dynamic logger status @0x0A000790 [action   -> flush & sync to USB]
// ===========================================================================

// Format live logger status string into 0x0A000790 (UI SID 0x5F06).
.align 2
pc_fmt_log_status:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov.l pc_fls_dst_va,r8      // 0x0A000790
mov.l pc_fls_mlg_va,r9      // PC_STATE + 0x100
mov.l pc_fls_hdd_va,r10     // PC_HDD (0x0A000720)

mov.l pc_fls_lsw_va,r1
mov.l @r1,r0
tst r0,r0
bf pc_fls_on
// OFF: still report active USB Syncing or USB Full even when LapLogSw == 0!
mov.l pc_fls_s_off,r4       // "Status: OFF (HDD "
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov r0,r8
mov.l @(0x0C,r10),r4        // hdd_file_count
mov r8,r5
mov.l pc_fls_fu32_va,r1
jsr @r1
nop
mov r0,r8
mov.l @(0x24,r10),r0        // usb_sync_busy?
tst r0,r0
bf pc_fls_off_sync
mov.l @(0x2C,r10),r0        // usb_sync_err?
tst r0,r0
bf pc_fls_off_full
mov.l pc_fls_s_32c,r4       // "/32)"
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
bra pc_fls_ret
nop
pc_fls_off_sync:
mov.l pc_fls_s_32b,r4       // "/32 | "
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov.l pc_fls_s_usync,r4     // "Syncing"
mov r0,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov #0x29,r1                // ')'
mov.b r1,@r0
add #0x1,r0
mov #0x0,r1
mov.b r1,@r0
bra pc_fls_ret
nop
pc_fls_off_full:
mov.l pc_fls_s_32b,r4       // "/32 | "
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov.l pc_fls_s_ufull,r4     // "USB Full"
mov r0,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov #0x29,r1                // ')'
mov.b r1,@r0
add #0x1,r0
mov #0x0,r1
mov.b r1,@r0
bra pc_fls_ret
nop

pc_fls_on:
mov.l @(0x34,r9),r0         // mlg_status == 3 (HDD ERR)?
cmp/eq #0x3,r0
bf pc_fls_rec
mov.l pc_fls_s_herr,r4      // "Status: HDD ERR (Tap to retry)"
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
bra pc_fls_ret
nop

pc_fls_rec:
mov.l pc_fls_s_rec,r4       // "Status: REC HDD "
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov r0,r8
mov.l @(0x0C,r10),r4        // hdd_file_count
mov r8,r5
mov.l pc_fls_fu32_va,r1
jsr @r1
nop
mov.l pc_fls_s_32b,r4       // "/32 | "
mov r0,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop
mov r0,r8
// USB suffix
mov.l @(0x24,r10),r0        // usb_sync_busy?
tst r0,r0
bf pc_fls_usync
mov.l @(0x18,r10),r0        // usb_ready?
tst r0,r0
bt pc_fls_unousb
mov.l @(0x2C,r10),r0        // usb_sync_err?
tst r0,r0
bf pc_fls_ufull
mov.l pc_fls_s_uok,r4       // "USB OK"
bra pc_fls_uapp
nop
pc_fls_usync:
mov.l pc_fls_s_usync,r4     // "Syncing"
bra pc_fls_uapp
nop
pc_fls_unousb:
mov.l pc_fls_s_unousb,r4    // "No USB"
bra pc_fls_uapp
nop
pc_fls_ufull:
mov.l pc_fls_s_ufull,r4     // "USB Full"
pc_fls_uapp:
mov r8,r5
mov.l pc_fls_scpy_va,r1
jsr @r1
nop

pc_fls_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

.align 4
pc_fls_dst_va:
.long 0x0A000790
pc_fls_mlg_va:
.long 0x0A000600
pc_fls_hdd_va:
.long 0x0A000720
pc_fls_lsw_va:
.long 0x0A171C40
pc_fls_scpy_va:
.long pc_strcpy_end
pc_fls_fu32_va:
.long pc_fmt_u32
pc_fls_s_off:
.long pc_str_st_off
pc_fls_s_rec:
.long pc_str_st_rec
pc_fls_s_32c:
.long pc_str_st_32c
pc_fls_s_32b:
.long pc_str_st_32b
pc_fls_s_herr:
.long pc_str_st_herr
pc_fls_s_uok:
.long pc_str_st_uok
pc_fls_s_usync:
.long pc_str_st_usync
pc_fls_s_unousb:
.long pc_str_st_unousb
pc_fls_s_ufull:
.long pc_str_st_ufull

// Old Page F footer Settings menu removed — all global MFD settings now live
// in General Settings -> Other -> GT-R MFD (Section 10 below).

// ===========================================================================
// 10. Page F Big Left Widget L1 & L2 Renderers (cid 25 = 512x357)
//     - accel_mode == 0 -> tail-jump to stock 0x091FB590 / 0x091FB5E8!
//     - accel_mode == 1 -> crisp native GT-R Accel Timer dashboard!
// ===========================================================================
.align 2
phase_c_l1_cid25:
mov.l pc_ui_state_va,r1
mov.l @(0x04,r1),r0         // accel_mode
tst r0,r0
bf pc_l1_accel
mov.l pc_ui_stk_l1,r1       // 0x091FB590
jmp @r1
nop

pc_l1_accel:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r4,r8                   // ctx
mov r5,r9
exts.w r9,r9                // x
mov r6,r10
exts.w r10,r10              // y
add #-0x80,r15              // 0..15 out args, 24..127 ctx_save

// save_ctx(ctx, sp+0x18)
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l pc_ui_sctx,r1
jsr @r1
nop

// A3: Explicitly enable XGL_FILL (0x2000) across background fill and 468x1 px divider lines
//     (0x091F9C08 saveCtx does not save/set XGL_FILL; <=1024 px rects use software 0x08014C74).
mov r8,r4
mov #0x20,r5
shll8 r5                    // 0x2000 = XGL_FILL
mov.l pc_ui_isen,r1         // 0x080056EC
jsr @r1
nop
mov r0,r11                  // save prior XGL_FILL state
tst r11,r11
bf pc_l1_fill_on
mov r8,r4
mov #0x20,r5
shll8 r5
mov.l pc_ui_enbl,r1         // 0x080075E4
jsr @r1
nop
pc_l1_fill_on:

// Opaque non-zero pitch-black fill (0x00080808 -> RGB565 0x0841, avoids chroma-key 0x0000)
mov r8,r4
mov.l pc_ui_col_blk,r5
mov.l pc_ui_col_blk,r6
mov.l pc_ui_scol,r1
jsr @r1
nop
mov.w pc_ui_h_m4,r0         // 353
add r10,r0
mov.l r0,@(0x00,r15)        // y2
mov.w pc_ui_w_m4,r7         // 508
add r9,r7                   // x2
mov r8,r4
mov r9,r5
add #0x4,r5
mov r10,r6
add #0x4,r6
mov.l pc_ui_rect,r1
jsr @r1
nop

// Draw stock GT-R Big glossy bezel (img_id = 0x00800001)
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov r8,r4
mov r9,r5
mov r10,r6
mov.l pc_ui_frm_big,r7
mov.l pc_ui_dimg,r1
jsr @r1
nop

// Draw 4 thin GT-R divider lines (y+122, y+162, y+206, y+250, y+294)
mov r8,r4
mov.l pc_ui_col_div_d,r5
mov.l pc_ui_col_div_n,r6
mov.l pc_ui_scol,r1
jsr @r1
nop
mov.w pc_ui_ly0,r4          // 122
bsr pc_draw_hline
nop
mov.w pc_ui_ly1,r4          // 156
bsr pc_draw_hline
nop
mov.w pc_ui_ly2,r4          // 198
bsr pc_draw_hline
nop
mov.w pc_ui_ly3,r4          // 240
bsr pc_draw_hline
nop
mov.w pc_ui_ly4,r4          // 282
bsr pc_draw_hline
nop

// A3: Restore prior XGL_FILL (0x2000) state if it was originally disabled
tst r11,r11
bf pc_l1_fill_done
mov r8,r4
mov #0x20,r5
shll8 r5
mov.l pc_ui_dsbl,r1         // 0x08007938
jsr @r1
nop
pc_l1_fill_done:

// Column headers (font 1, size 20, gray): "SPLIT" | "LAST" | "BEST" at y+126
mov r8,r4
mov #0x1,r5
mov.l pc_ui_sfnt,r1
jsr @r1
nop
mov r8,r4
mov #0x14,r5                // 20 px
mov #0x14,r6
mov.l pc_ui_sfsz,r1
jsr @r1
nop
mov r8,r4
mov.l pc_ui_col_hdr_d,r5
mov.l pc_ui_col_hdr_n,r6
mov.l pc_ui_scol,r1
jsr @r1
nop

// "SPLIT" @ x+26, y+210, w=150, h=24, left (0x21)
mov #0x18,r0
mov.l r0,@(0x00,r15)
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov.l pc_ui_s_split,r0
mov.l r0,@(0x08,r15)
mov #0x21,r0
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
add #0x1A,r5
mov r10,r6
mov.w pc_ui_yhdr,r0         // 210
add r0,r6
mov.w pc_ui_w150,r7
mov.l pc_ui_dtxt,r1
jsr @r1
nop

// "LAST" @ x+190, y+210, w=135, h=24, right (0x24)
mov #0x18,r0
mov.l r0,@(0x00,r15)
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov.l pc_ui_s_last,r0
mov.l r0,@(0x08,r15)
mov #0x24,r0
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov.w pc_ui_x195,r0
add r0,r5
mov r10,r6
mov.w pc_ui_yhdr,r0
add r0,r6
mov.w pc_ui_w135,r7
mov.l pc_ui_dtxt,r1
jsr @r1
nop

// "BEST" @ x+340, y+210, w=135, h=24, right (0x24)
mov #0x18,r0
mov.l r0,@(0x00,r15)
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov.l pc_ui_s_best,r0
mov.l r0,@(0x08,r15)
mov #0x24,r0
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov.w pc_ui_x345,r0
add r0,r5
mov r10,r6
mov.w pc_ui_yhdr,r0
add r0,r6
mov.w pc_ui_w135,r7
mov.l pc_ui_dtxt,r1
jsr @r1
nop

// Static split row labels (size 24, light gray) at y+162, +204, +246, +288
mov r8,r4
mov #0x18,r5                // 24 px
mov #0x18,r6
mov.l pc_ui_sfsz,r1
jsr @r1
nop
mov r8,r4
mov.l pc_ui_col_lbl_d,r5
mov.l pc_ui_col_lbl_n,r6
mov.l pc_ui_scol,r1
jsr @r1
nop

mov.w pc_ui_ry0,r4          // 162
mov.l pc_ui_s_r0,r5         // "0-60 km/h"
bsr pc_draw_row_lbl
nop
mov.w pc_ui_ry1,r4          // 204
mov.l pc_ui_s_r1,r5         // "0-100 km/h"
bsr pc_draw_row_lbl
nop
mov.w pc_ui_ry2,r4          // 246
mov.l pc_ui_s_r2,r5         // "100-200"
bsr pc_draw_row_lbl
nop
mov.w pc_ui_ry3,r4          // 288
mov.l pc_ui_s_r3,r5         // "0-400 m"
bsr pc_draw_row_lbl
nop

// Bottom widget title "ACCEL TIMER" (matching stock "TIME LOG" @ y+324)
mov r8,r4
mov #0x16,r5                // 22 px
mov #0x16,r6
mov.l pc_ui_sfsz,r1
jsr @r1
nop
mov #0x1C,r0
mov.l r0,@(0x00,r15)
mov #0x18,r0
mov.l r0,@(0x04,r15)
mov.l pc_ui_s_title,r0
mov.l r0,@(0x08,r15)
mov #0x22,r0                // center
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
add #0x10,r5
mov r10,r6
mov.w pc_ui_ytit,r0         // 324
add r0,r6
mov.w pc_ui_wtit,r7         // 480
mov.l pc_ui_dtxt,r1
jsr @r1
nop

// restore_ctx
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l pc_ui_rctx,r1
jsr @r1
nop

add #0x40,r15
add #0x40,r15
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Helper: draw horizontal 1px divider line at y + r4, x+22..x+490
.align 2
pc_draw_hline:
sts.l PR,@-r15
add #-0x10,r15
mov r10,r6
add r4,r6                   // y1
mov r6,r0
add #0x1,r0
mov.l r0,@(0x00,r15)        // y2 = y1 + 1
mov r9,r5
add #0x16,r5                // x1 = x + 22
mov.w pc_ui_x490,r7
add r9,r7                   // x2 = x + 490
mov r8,r4
mov.l pc_ui_rect,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

// Helper: draw split row label r5 at y + r4, x+26, w=165, h=32, left
.align 2
pc_draw_row_lbl:
sts.l PR,@-r15
add #-0x10,r15
mov #0x20,r0
mov.l r0,@(0x00,r15)        // h = 32
mov #0x10,r0
mov.l r0,@(0x04,r15)        // max 16 chars
mov.l r5,@(0x08,r15)        // str
mov #0x21,r0                // left + vcenter
mov.l r0,@(0x0C,r15)
mov r10,r6
add r4,r6                   // y + row_y
mov r8,r4
mov r9,r5
add #0x1A,r5                // x + 26
mov.w pc_ui_w165,r7
mov.l pc_ui_dtxt,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
pc_ui_w_m4:
.word 0x01FC                // 508
pc_ui_h_m4:
.word 0x0161                // 353
// Bottom-up 08IT GDI coordinates (y=0 bottom, y=357 top)
pc_ui_ly0:
.word 0x00EE                // 238 (under Hero clock)
pc_ui_ly1:
.word 0x00CE                // 206 (under SPLIT/LAST/BEST headers)
pc_ui_ly2:
.word 0x00A4                // 164 (under 0-60)
pc_ui_ly3:
.word 0x007A                // 122 (under 0-100)
pc_ui_ly4:
.word 0x0050                // 80  (under 100-200)
pc_ui_yhdr:
.word 0x00D2                // 210 (column headers)
pc_ui_ry0:
.word 0x00AA                // 170 (0-60 km/h)
pc_ui_ry1:
.word 0x0080                // 128 (0-100 km/h)
pc_ui_ry2:
.word 0x0056                // 86  (100-200)
pc_ui_ry3:
.word 0x002C                // 44  (0-400 m)
pc_ui_ytit:
.word 0x000A                // 10  (bottom title matching TIME LOG)
pc_ui_wtit:
.word 0x01E0                // 480
pc_ui_w150:
.word 0x0096                // 150
pc_ui_w165:
.word 0x00A5                // 165
pc_ui_w135:
.word 0x0087                // 135
pc_ui_x195:
.word 0x00BE                // 190
pc_ui_x345:
.word 0x0154                // 340
pc_ui_x490:
.word 0x01E4                // 484
.align 4
pc_ui_state_va:
.long 0x0A000500
pc_ui_stk_l1:
.long 0x091FB590
pc_ui_sctx:
.long 0x091F9C08
pc_ui_rctx:
.long 0x091F9C68
pc_ui_isen:
.long 0x080056EC
pc_ui_enbl:
.long 0x080075E4
pc_ui_dsbl:
.long 0x08007938
pc_ui_scol:
.long 0x091F9E3C
pc_ui_rect:
.long 0x08014BDC
pc_ui_dimg:
.long 0x091F9CE0
pc_ui_sfnt:
.long 0x0800A090
pc_ui_sfsz:
.long 0x0800A0EC
pc_ui_dtxt:
.long 0x091F9EC4
pc_ui_frm_big:
.long 0x00800001
pc_ui_col_blk:
.long 0x00080808
pc_ui_col_div_d:
.long 0x00484848
pc_ui_col_div_n:
.long 0x00343434
pc_ui_col_hdr_d:
.long 0x00909090
pc_ui_col_hdr_n:
.long 0x00707070
pc_ui_col_lbl_d:
.long 0x00D6D6D6
pc_ui_col_lbl_n:
.long 0x00ADADAD
pc_ui_s_split:
.long pc_str_u_split
pc_ui_s_last:
.long pc_str_u_last
pc_ui_s_best:
.long pc_str_u_best
pc_ui_s_r0:
.long pc_str_u_r0
pc_ui_s_r1:
.long pc_str_u_r1
pc_ui_s_r2:
.long pc_str_u_r2
pc_ui_s_r3:
.long pc_str_u_r3
pc_ui_s_title:
.long pc_str_u_title

// ---------------------------------------------------------------------------
// phase_c_l2_cid25 - Dynamic 50 Hz Accel Timer + MLG USB Status Overlay
// ---------------------------------------------------------------------------
.align 2
phase_c_l2_cid25:
mov.l pc_l2_state_va,r1
mov.l @(0x04,r1),r0         // accel_mode
tst r0,r0
bf pc_l2_accel
mov.l pc_l2_stk_l2,r1       // 0x091FB5E8
jmp @r1
nop

pc_l2_accel:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r8                   // ctx
mov r5,r9
exts.w r9,r9                // x
mov r6,r10
exts.w r10,r10              // y
mov.l pc_l2_state_va,r11    // PC_STATE
add #-0x50,r15
add #-0x50,r15              // -0xA0: 0..15 out args, 16..47 fmt_buf(32B), 48..159 ctx_save

// save_ctx(ctx, sp+0x30)
mov r8,r4
mov r15,r5
add #0x30,r5
mov.l pc_l2_sctx,r1
jsr @r1
nop

// --- 1. Top-Left Status Badge (font 1, size 22, x+24, y+18, w=230, h=28) ---
mov r8,r4
mov #0x1,r5
mov.l pc_l2_sfnt,r1
jsr @r1
nop
mov r8,r4
mov #0x16,r5                // 22 px
mov #0x16,r6
mov.l pc_l2_sfsz,r1
jsr @r1
nop

// Pick status string & color: standing run (0-100 / 0-400M) takes priority over roll_state
mov.l @(0x14,r11),r0        // stand_state
cmp/eq #0x2,r0
bt pc_l2_st_r100
mov r0,r1                   // save stand_state in r1
mov.l @(0x28,r11),r0        // roll_state == 2 (100-200 RUN)?
cmp/eq #0x2,r0
bt pc_l2_st_r200
mov r1,r0
cmp/eq #0x1,r0
bt pc_l2_st_arm
cmp/eq #0x3,r0
bt pc_l2_st_done
// IDLE -> "STOP TO ARM"
mov.l pc_l2_s_stop,r12
mov.l pc_l2_col_dim_d,r5
mov.l pc_l2_col_dim_n,r6
bra pc_l2_st_draw
nop
pc_l2_st_arm:
mov.l pc_l2_s_ready,r12
mov.l pc_l2_col_wht_d,r5    // OEM GT-R white (no neon green)
mov.l pc_l2_col_wht_n,r6
bra pc_l2_st_draw
nop
pc_l2_st_r100:
mov.l @(0x1C,r11),r0        // stand_flags: bit1 = 0-100 done -> show RUN 0-400M!
tst #0x2,r0
bf pc_l2_st_r400
mov.l pc_l2_s_run1,r12
bra pc_l2_st_rcol
nop
pc_l2_st_r400:
mov.l pc_l2_s_run400,r12
pc_l2_st_rcol:
mov.l pc_l2_col_red_d,r5
mov.l pc_l2_col_red_n,r6
bra pc_l2_st_draw
nop
pc_l2_st_r200:
mov.l pc_l2_s_run2,r12
mov.l pc_l2_col_blu_d,r5    // OEM GT-R steel-blue (no bright yellow)
mov.l pc_l2_col_blu_n,r6
bra pc_l2_st_draw
nop
pc_l2_st_done:
mov.l pc_l2_s_done,r12
mov.l pc_l2_col_wht_d,r5
mov.l pc_l2_col_wht_n,r6
pc_l2_st_draw:
mov r8,r4
mov.l pc_l2_scol,r1
jsr @r1
nop
mov #0x1C,r0
mov.l r0,@(0x00,r15)
mov #0x18,r0
mov.l r0,@(0x04,r15)
mov.l r12,@(0x08,r15)
mov #0x21,r0                // left
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
add #0x18,r5
mov r10,r6
mov.w pc_l2_ystat,r0        // y+314 (top row in bottom-up GDI)
add r0,r6
mov.w pc_l2_w230,r7
mov.l pc_l2_dtxt,r1
jsr @r1
nop

// --- 2. Hero Big Timer (font 2, size 64, x+24, y+48, w=460, h=70, right) ---
// (Logger status badge removed from Page F; displayed only inside Page F -> Settings)
pc_l2_hero:
mov r8,r4
mov #0x2,r5                 // digital font 2
mov.l pc_l2_sfnt,r1
jsr @r1
nop
mov r8,r4
mov #0x40,r5                // 64 px
mov #0x40,r6
mov.l pc_l2_sfsz,r1
jsr @r1
nop
mov r8,r4
mov.l pc_l2_col_wht_d,r5
mov.l pc_l2_col_wht_n,r6
mov.l pc_l2_scol,r1
jsr @r1
nop

mov.l pc_l2_off_hero,r0     // +0x5C = hero_cs
mov.l @(r0,r11),r4
mov r15,r5
add #0x10,r5                // fmt_buf
mov.l pc_l2_fn_fcs,r1
jsr @r1
nop
// Append " s"
mov #0x20,r1
mov.b r1,@r0
add #0x1,r0
mov #0x73,r1
mov.b r1,@r0
add #0x1,r0
mov #0x0,r1
mov.b r1,@r0

mov #0x46,r0                // h = 70
mov.l r0,@(0x00,r15)
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov r15,r0
add #0x10,r0
mov.l r0,@(0x08,r15)
mov #0x24,r0                // right
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
add #0x18,r5
mov r10,r6
mov.w pc_l2_yhero,r0        // y+242 (upper hero clock band)
add r0,r6
mov.w pc_l2_w456,r7
mov.l pc_l2_dtxt,r1
jsr @r1
nop

// --- 4. Four Split Rows (font 2, size 28): LAST (white) & BEST (green/white) ---
mov r8,r4
mov #0x1C,r5                // 28 px
mov #0x1C,r6
mov.l pc_l2_sfsz,r1
jsr @r1
nop

// Row 0: 0-60 km/h (last=+0x34, best=+0x38, y+162)
mov.l @(0x34,r11),r4
mov.l @(0x38,r11),r5
mov.w pc_l2_ry0,r6
bsr pc_draw_split_vals
nop

// Row 1: 0-100 km/h (last=+0x3C, best=+0x40, y+204)
mov.l @(0x3C,r11),r4
mov r11,r1
add #0x40,r1
mov.l @(0x00,r1),r5
mov.w pc_l2_ry1,r6
bsr pc_draw_split_vals
nop

// Row 2: 100-200 km/h (last=+0x44, best=+0x48, y+246)
mov r11,r1
add #0x40,r1
mov.l @(0x04,r1),r4
mov.l @(0x08,r1),r5
mov.w pc_l2_ry2,r6
bsr pc_draw_split_vals
nop

// Row 3: 0-400 m (last=+0x4C, best=+0x50, y+288)
mov r11,r1
add #0x40,r1
mov.l @(0x0C,r1),r4
mov.l @(0x10,r1),r5
mov.w pc_l2_ry3,r6
bsr pc_draw_split_vals
nop

// restore_ctx
mov r8,r4
mov r15,r5
add #0x30,r5
mov.l pc_l2_rctx,r1
jsr @r1
nop

add #0x50,r15
add #0x50,r15
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Helper: draw LAST (r4) at x+195 and BEST (r5) at x+345 for row y + r6
.align 2
pc_draw_split_vals:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
sts.l PR,@-r15
add #-0x30,r15              // 0..15 out args, 16..47 fmt_buf

// LAST (white)
mov r8,r4
mov.l pc_l2_col_wht_d,r5
mov.l pc_l2_col_wht_n,r6
mov.l pc_l2_scol,r1
jsr @r1
nop
mov.l @(0x3C,r15),r4        // saved last_cs
mov r15,r5
add #0x10,r5
mov.l pc_l2_fn_fcs,r1
jsr @r1
nop
mov #0x20,r0
mov.l r0,@(0x00,r15)        // h=32
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov r15,r0
add #0x10,r0
mov.l r0,@(0x08,r15)
mov #0x24,r0                // right
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov.w pc_l2_x195,r0
add r0,r5
mov.l @(0x34,r15),r6        // saved row_y
add r10,r6
mov.w pc_l2_w135,r7
mov.l pc_l2_dtxt,r1
jsr @r1
nop

// BEST (OEM GT-R steel-blue if set, dim gray if --.--)
mov.l @(0x38,r15),r4        // saved best_cs
tst r4,r4
bt pc_dsv_dim
mov.l pc_l2_col_blu_d,r5
mov.l pc_l2_col_blu_n,r6
bra pc_dsv_col
nop
pc_dsv_dim:
mov.l pc_l2_col_dim_d,r5
mov.l pc_l2_col_dim_n,r6
pc_dsv_col:
mov r8,r4
mov.l pc_l2_scol,r1
jsr @r1
nop
mov.l @(0x38,r15),r4
mov r15,r5
add #0x10,r5
mov.l pc_l2_fn_fcs,r1
jsr @r1
nop
mov #0x20,r0
mov.l r0,@(0x00,r15)
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov r15,r0
add #0x10,r0
mov.l r0,@(0x08,r15)
mov #0x24,r0
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov.w pc_l2_x345,r0
add r0,r5
mov.l @(0x34,r15),r6
add r10,r6
mov.w pc_l2_w135,r7
mov.l pc_l2_dtxt,r1
jsr @r1
nop

add #0x30,r15
lds.l @r15+,PR
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
rts
nop

.align 2
pc_l2_w230:
.word 0x00E6
pc_l2_x270:
.word 0x0104                // 260
pc_l2_w216:
.word 0x00D8                // 216 (right edge 476)
pc_l2_w456:
.word 0x01C4                // 452 (right edge 476)
pc_l2_ystat:
.word 0x013A                // 314 (top status bar)
pc_l2_yhero:
.word 0x00F2                // 242 (hero clock)
pc_l2_x195:
.word 0x00BE                // 190
pc_l2_x345:
.word 0x0154                // 340
pc_l2_w135:
.word 0x0087                // 135 (right edge 475)
pc_l2_ry0:
.word 0x00AA                // 170 (0-60 km/h)
pc_l2_ry1:
.word 0x0080                // 128 (0-100 km/h)
pc_l2_ry2:
.word 0x0056                // 86  (100-200)
pc_l2_ry3:
.word 0x002C                // 44  (0-400 m)
.align 4
pc_l2_state_va:
.long 0x0A000500
pc_l2_stk_l2:
.long 0x091FB5E8
pc_l2_sctx:
.long 0x091F9C08
pc_l2_rctx:
.long 0x091F9C68
pc_l2_scol:
.long 0x091F9E3C
pc_l2_sfnt:
.long 0x0800A090
pc_l2_sfsz:
.long 0x0800A0EC
pc_l2_dtxt:
.long 0x091F9EC4
pc_l2_fn_fcs:
.long pc_fmt_cs
pc_l2_off_mst:
.long 0x00000134
pc_l2_off_hero:
.long 0x0000005C
pc_l2_col_wht_d:
.long 0x00FFFFFF
pc_l2_col_wht_n:
.long 0x00D6D6D6
pc_l2_col_dim_d:
.long 0x00909090
pc_l2_col_dim_n:
.long 0x00707070
pc_l2_col_red_d:
.long 0x00F70000
pc_l2_col_red_n:
.long 0x00C60000
pc_l2_col_blu_d:
.long 0x007BAED6            // OEM GT-R steel-blue (day)
pc_l2_col_blu_n:
.long 0x005E88A8            // OEM GT-R steel-blue (night)
pc_l2_s_stop:
.long pc_str_st_stop
pc_l2_s_ready:
.long pc_str_st_ready
pc_l2_s_run1:
.long pc_str_st_run1
pc_l2_s_run400:
.long pc_str_st_run400
pc_l2_s_run2:
.long pc_str_st_run2
pc_l2_s_done:
.long pc_str_st_done

// ===========================================================================
// 11. Read-only Tables & Strings
// ===========================================================================
.align 2
pc_can_id_tbl:
.word 0x0002                // 0: SteeringAngle
.word 0x0180                // 1: RPM, AccelPedal
.word 0x0280                // 2: VehicleSpeed (0.01 km/h)
.word 0x02A0                // 3: LatG, YawRate
.word 0x02B4                // 4: BrakePress
.word 0x0551                // 5: CoolantTemp
.word 0x06F0                // 6: BFS, EngLoad, APC, Timing, KnockTiming
.word 0x06F1                // 7: MAF, Throttle, FuelInhibit, KnockCount
.word 0x06F2                // 8: InjPW B1/B2
.word 0x06F3                // 9: AFR B1/B2, AFFactor, ActiveMap
.word 0x06F5                // 10: CVTC In/Ex
.word 0x06F6                // 11: MAF V, STFT B1/B2
.word 0x06F7                // 12: IAT, OilTemp, Battery, LTFT B1/B2


pc_str_dash2:
// "--"
.byte 0x2D,0x2D,0x00
pc_str_hdir_mtr:
// "/dev4/USER/MFD/MTR"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x00
pc_str_pcfg_a:
// "/dev4/USER/MFD/MTR/PCFG.A"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x2F,0x50,0x43,0x46,0x47,0x2E,0x41,0x00
pc_str_pcfg_b:
// "/dev4/USER/MFD/MTR/PCFG.B"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x2F,0x50,0x43,0x46,0x47,0x2E,0x42,0x00
pc_str_pcfg_path:
// "/dev4/USER/MFD/MTR/PCFG.dat"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x2F,0x50,0x43,0x46,0x47,0x2E,0x64,0x61,0x74,0x00
pc_str_hdir1:
// "/dev4/USER/MFD"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x00
pc_str_hdir2:
// "/dev4/USER/MFD/MLOG"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x4C,0x4F,0x47,0x00
pc_str_idx_path:
// "/dev4/USER/MFD/MLOG/MLGIDX.dat"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x4C,0x4F,0x47,0x2F,0x4D,0x4C,0x47,0x49,0x44,0x58,0x2E,0x64,0x61,0x74,0x00
pc_str_hmlg_pfx:
// "/dev4/USER/MFD/MLOG/MFD_"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x4C,0x4F,0x47,0x2F,0x4D,0x46,0x44,0x5F,0x00
pc_str_dir1:
.byte 0x2F,0x78,0x2F,0x4D,0x46,0x44,0x00                                    // "/x/MFD"
pc_str_dir2:
.byte 0x2F,0x78,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x4C,0x4F,0x47,0x00           // "/x/MFD/MLOG"
pc_str_mlg_pfx:
.byte 0x2F,0x78,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x4C,0x4F,0x47,0x2F,0x4D,0x46,0x44,0x5F,0x00
pc_str_mlg_ext:
.byte 0x2E,0x6D,0x6C,0x67,0x00
pc_str_st_off:
// "Status: OFF (HDD "
.byte 0x53,0x74,0x61,0x74,0x75,0x73,0x3A,0x20,0x4F,0x46,0x46,0x20,0x28,0x48,0x44,0x44,0x20,0x00
pc_str_st_rec:
// "Status: REC HDD "
.byte 0x53,0x74,0x61,0x74,0x75,0x73,0x3A,0x20,0x52,0x45,0x43,0x20,0x48,0x44,0x44,0x20,0x00
pc_str_st_32c:
// "/32)"
.byte 0x2F,0x33,0x32,0x29,0x00
pc_str_st_32b:
// "/32 | "
.byte 0x2F,0x33,0x32,0x20,0x7C,0x20,0x00
pc_str_st_herr:
// "Status: HDD ERR (Tap to retry)"
.byte 0x53,0x74,0x61,0x74,0x75,0x73,0x3A,0x20,0x48,0x44,0x44,0x20,0x45,0x52,0x52,0x20,0x28,0x54,0x61,0x70,0x20,0x74,0x6F,0x20,0x72,0x65,0x74,0x72,0x79,0x29,0x00
pc_str_st_uok:
// "USB OK"
.byte 0x55,0x53,0x42,0x20,0x4F,0x4B,0x00
pc_str_st_usync:
// "Syncing"
.byte 0x53,0x79,0x6E,0x63,0x69,0x6E,0x67,0x00
pc_str_st_unousb:
// "No USB"
.byte 0x4E,0x6F,0x20,0x55,0x53,0x42,0x00
pc_str_st_ufull:
// "USB Full"
.byte 0x55,0x53,0x42,0x20,0x46,0x75,0x6C,0x6C,0x00
pc_str_m_0100:
.byte 0x30,0x2D,0x31,0x30,0x30,0x3A,0x20,0x00
pc_str_m_1020:
.byte 0x31,0x30,0x30,0x2D,0x32,0x30,0x30,0x3A,0x20,0x00
pc_str_m_400m:
.byte 0x30,0x2D,0x34,0x30,0x30,0x6D,0x3A,0x20,0x00
pc_str_m_lstart:
.byte 0x4C,0x41,0x50,0x20,0x53,0x54,0x41,0x52,0x54,0x00
pc_str_m_lstop:
.byte 0x4C,0x41,0x50,0x20,0x53,0x54,0x4F,0x50,0x00
pc_str_m_lmark:
.byte 0x4C,0x41,0x50,0x20,0x4D,0x41,0x52,0x4B,0x45,0x52,0x00
pc_str_u_split:
.byte 0x53,0x50,0x4C,0x49,0x54,0x00
pc_str_u_last:
.byte 0x4C,0x41,0x53,0x54,0x00
pc_str_u_best:
.byte 0x42,0x45,0x53,0x54,0x00
pc_str_u_r0:
.byte 0x30,0x2D,0x36,0x30,0x20,0x6B,0x6D,0x2F,0x68,0x00
pc_str_u_r1:
.byte 0x30,0x2D,0x31,0x30,0x30,0x20,0x6B,0x6D,0x2F,0x68,0x00
pc_str_u_r2:
.byte 0x31,0x30,0x30,0x2D,0x32,0x30,0x30,0x00
pc_str_u_r3:
.byte 0x30,0x2D,0x34,0x30,0x30,0x20,0x6D,0x00
pc_str_u_title:
.byte 0x41,0x43,0x43,0x45,0x4C,0x20,0x54,0x49,0x4D,0x45,0x52,0x00
pc_str_st_stop:
.byte 0x53,0x54,0x4F,0x50,0x20,0x54,0x4F,0x20,0x41,0x52,0x4D,0x00
pc_str_st_ready:
.byte 0x52,0x45,0x41,0x44,0x59,0x00
pc_str_st_run1:
.byte 0x52,0x55,0x4E,0x20,0x30,0x2D,0x31,0x30,0x30,0x00
pc_str_st_run400:
.byte 0x52,0x55,0x4E,0x20,0x30,0x2D,0x34,0x30,0x30,0x4D,0x00
pc_str_st_run2:
.byte 0x52,0x55,0x4E,0x20,0x31,0x30,0x30,0x2D,0x32,0x30,0x30,0x00
pc_str_st_done:
.byte 0x44,0x4F,0x4E,0x45,0x00,0x00,0x00,0x00
.align 4
pc_end:
.long 0x454E4421
