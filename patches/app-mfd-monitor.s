// ===========================================================================
// MFD_MON: Tabular Multi-Parameter View + Threshold Warnings + Peak Hold
// Layer 2 ABI v2.0 5th Companion Plugin ("MMON")
//
// Placement (defs/mfd-abi.toml):
//   Code VA:  0x0A0DEC00 .. 0x0A0EEC00 (64 KiB VMENU slot, min_headroom 16 KiB)
//   State VA: 0x0A00C500 .. 0x0A00E500 (8 KiB static BSS in INDEX ptr table)
//
// Features (100% zero-FPU, zero malloc, acyclic Layer 2 plugin):
//   1. Four customizable Multi-Parameter Tables (cid 60..63, Table 1..4):
//      - Big slot (522x366): 6 clean rows (NAME left, VALUE + unit right)
//      - Small slot (260x182): 4 clean rows (NAME left, VALUE + unit right)
//      - Offline CAN rows show "---" with zero false warnings
//      - Editable directly on head unit via checkbox Picker Stage 4
//   2. Threshold Warnings (from TOML view_meta warn_low / warn_high):
//      - Table row: soft dark-red tint + crisp red value/unit (no outer border)
//      - Analog Dial (Big/Small): crisp red center digital value + red peak tick
//      - Digital Numeric (Big/Small): pure black glossy card + crisp red value
//      - Segmented / Gradient Bar (Small): crisp red peak line + red title
//      - Minimal off-page footer alert (borderless crimson fade + red text)
//      - Optional Warning Beep (OFF [default] / Once / Repeat, 0.5s hysteresis)
//   3. Peak Hold (OFF / Session [default] / 5s Decay):
//      - Analog Dial (Big/Small): crisp 3px amber/red peak tick inside scale arc
//      - Digital Numeric (Big/Small): quiet corner peak number (no box)
//      - Segmented / Gradient Bar (Small): crisp 3px horizontal peak line in cavity
//   4. Atomic A/B persistence: /dev4/USER/MFD/MTR/MFDMON.A & MFDMON.B
//      (64-byte record, magic "MMON", ver=1, seq_num + CRC-32, HMI_menu only)
// ===========================================================================
//
// MON_STATE (0x0A00C500, 8 KiB BSS):
//   +0x000: u32 magic           ("MMON" = 0x4E4F4D4D)
//   +0x004: u32 installed       (0/1)
//   +0x008: u32 cfg_boot_done   (0/1)
//   +0x00C: u32 cfg_seq         (monotonic u32 A/B seq_num)
//   +0x010: u32 gauge_warnings  (0/1, default 1)
//   +0x014: u32 warn_beep_mode  (0=OFF [default], 1=Once, 2=Repeat)
//   +0x018: u32 peak_hold_mode  (0=OFF, 1=Session [default], 2=5s Decay)
//   +0x01C: u32 beep_req        (0/1 HDLMFD_Task -> HMI_menu)
//   +0x020: u32 offpage_cid     (0 or 2..55)
//   +0x024: s32 offpage_val     (scaled display value)
//   +0x028: u32 footer_dirty_rev
//   +0x02C: u32 footer_last_rev
//   +0x030: u32 footer_w        (live 0x01602713 widget ptr)
//   +0x034: u32 saved_footer_fn (saved original *(footer_w + 0xEC))
//   +0x038: u32 mfd_main_on     (0/1)
//   +0x03C: u32 tick_counter
//   +0x040: u32 saved_hooks[4]  ([0]=L0 0x09990D3C, [1]=L1 0x09990D40,
//                                [2]=L2 0x09990D44, [3]=main_msg 0x09EFD424)
//   +0x050: u8  tables[4][6]    (24 B: 4 tables x 6 row cids)
//   +0x068: u32 footer_last_cid (change detector)
//   +0x06C: s32 footer_last_val (change detector)
//   +0x070: u32 tbl_dirty_rev
//   +0x074: u32 saved_open_hook (chained 0x09EFD1D8 Screen OPEN -> MFD_UI -> stock)
//   +0x078: u32 tick_style_flags (bit0: 0=dial 50/50, 1=dial 100% on scale;
//                                 bit1: 0=bar left edge, 1=bar on axis)
//   +0x07C: u32 peak_view_mode  (0=LIVE, 1=PEAK MAX, 2=PEAK MIN)
//   +0x080: s32 peak_hi[64]     (256 B)
//   +0x180: s32 peak_lo[64]     (256 B)
//   +0x280: s32 cur_val[64]     (256 B)
//   +0x380: u8  cur_valid[64]   (64 B)
//   +0x3C0: u8  peak_valid[64]  (64 B)
//   +0x400: u8  warn_active[64] (64 B: 0=ok, 1=high, 2=low)
//   +0x440: u8  beep_armed[64]  (64 B)
//   +0x480: u8  ok_streak[64]   (64 B)
//   +0x4C0: u16 peak_age[64]    (128 B)
//   +0x540: u16 beep_cd[64]     (128 B)
//   +0x5C0: char dyn_beep_str[40]
//   +0x5E8: char dyn_peak_str[40]
//   +0x610: char dyn_tbhdr_str[40]
//   +0x638: char fmt_buf[40]
//   +0x660: char footer_buf[48]
//   +0x690: u8   io_buf[128]
//   +0x710: u32  cached_scr_w    (live root scr_w ptr matching footer_w cache, 0=invalid)
//   +0x740: u16  warn_streak[64]  (128 B: 20ms ticks continuously in warning)
//   +0x7C0: u8   offpage_qual[64] (64 B: 1=qualified for footer after >=5s / instant knock)
//   +0x800: u32  offpage_count    (0..64)
//   +0x804: u32  offpage_idx      (0..offpage_count-1)
//   +0x808: u32  offpage_rot_ticks (0..149 -> 3.0s carousel period)
//   +0x80C: u32  offpage_last_idx
//   +0x810: u32  offpage_last_cnt
//   +0x814: u32  reset_flash_ticks (countdown 75 -> 1.5s "PEAKS RESET" banner)
//   +0x818: u32  global_beep_cd   (20ms ticks: global metronome / anti-burst cooldown)
//   +0x81C: u32  tick_warn_flags  (bit0=any_warn, bit1=once_trig per 20ms pass)
//   +0x820: u8   offpage_list[64] (64 B)
//   +0x860: char param_cfg_bufs[36][64] (2,304 B -> ends at +0x1160)
//   +0x1160: u8  param_cfg_cids[36]     (36 B -> ends at +0x1184)
//   +0x11A0: char param_det_bufs[8][64] (512 B -> ends at +0x13A0 <= 0x2000)
// ===========================================================================

// ---------------------------------------------------------------------------
// 0. Uniform 32-byte Layer 2 Plugin Header (at 0x0A0DEC00)
// ---------------------------------------------------------------------------
.align 4
mfd_mon_header:
.long 0x4E4F4D4D              // +0x00: magic "MMON"
.long 0x00020000              // +0x04: ABI v2.0
.long mfd_mon_install         // +0x08: install(r4=warm_flag) -> r0=0
.long mfd_mon_restore         // +0x0C: restore(r4=warm_flag) -> r0=0
.long mfd_mon_tick_20ms       // +0x10: tick_20ms(r4=now_tick, r5=MFS1) -> r0=0
.long mfd_mon_ctrl_cmd        // +0x14: ctrl_cmd(r4=cmd, r5=arg0, r6=arg1) -> r0
.long 0x0A00C500              // +0x18: state_va (MON_STATE)
.long 0x00000000              // +0x1C: reserved

// ---------------------------------------------------------------------------
// 1. mfd_mon_install(r4 = warm_flag) -> r0 = 0
// ---------------------------------------------------------------------------
.align 2
mfd_mon_install:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r12                    // r12 = warm_flag
mov.l mn_in_st_va,r8          // r8 = MON_STATE (0x0A00C500)

// Check cold vs warm: if warm==0 or magic != "MMON", zero state & load defaults
mov.l @(0x00,r8),r0
mov.l mn_in_magic,r1
cmp/eq r1,r0
bf mn_in_cold
tst r12,r12
bf mn_in_after_init

mn_in_cold:
// Zero 0x0740 bytes of MON_STATE
mov r8,r4
mov.l mn_in_clr_sz,r5         // 0x01D0 * 4 = 0x0740 bytes
mov #0x0,r0
mn_in_zl:
mov.l r0,@r4
add #0x4,r4
dt r5
bf mn_in_zl

mov.l mn_in_magic,r0
mov.l r0,@(0x00,r8)           // magic = "MMON"
mov #0x1,r0
mov.l r0,@(0x10,r8)           // gauge_warnings = 1 (ON)
mov #0x0,r0
mov.l r0,@(0x14,r8)           // warn_beep_mode = 0 (OFF by default per user!)
mov #0x1,r0
mov.l r0,@(0x18,r8)           // peak_hold_mode = 1 (Session)

// Copy 24 bytes of TOML default tables[4][6] -> MON_STATE + 0x50
mov.l mn_in_dtbl_va,r4
mov r8,r5
add #0x50,r5
mov #0x18,r6
mn_in_cp_tbl:
mov.b @r4+,r0
mov.b r0,@r5
add #0x1,r5
dt r6
bf mn_in_cp_tbl

// Arm all 64 beep_armed[0..63] = 1
mov.w mn_in_off_barm,r0       // 0x0440
add r8,r0
mov #0x40,r6
mov #0x1,r1
mn_in_arm_l:
mov.b r1,@r0
add #0x1,r0
dt r6
bf mn_in_arm_l

mn_in_after_init:
// Bind all 24 MFD_MON UI SIDs (0x5F1F..0x5F36)
mov.l mn_in_stbl_va,r9        // 0x09FE6A60
mov.l mn_in_sid_tbl,r10       // (sid, str_va) pairs
mov #0x18,r11                 // 24 entries
mn_in_bsid_l:
mov.l @r10+,r0                // sid
mov.l @r10+,r1                // str_va
shll2 r0
mov.l r1,@(r0,r9)
dt r11
bf mn_in_bsid_l

// Format dynamic strings (Warning Beep, Peak Hold, Edit Table Rows header)
bsr mon_format_dyn_strs
nop

// Register cid 60..63 into heap_buf + 0x4640 (view_meta[60..63])
bsr mon_register_view_meta
nop

// Install 4 chained hooks if not already installed
mov.l @(0x04,r8),r0           // installed?
tst r0,r0
bf mn_in_done

mov.l mn_in_htbl_va,r10       // 4 x (site_va, hook_fn)
mov r8,r11
add #0x40,r11                 // &saved_hooks[0]
mov #0x4,r6
mn_in_hk_l:
mov.l @r10+,r2                // site_va
mov.l @r10+,r3                // hook_fn
mov.l @r2,r0                  // orig
mov.l r0,@r11
add #0x4,r11
mov.l r3,@r2
dt r6
bf mn_in_hk_l

// Install 5th chained hook on 0x09EFD1D8 (MFD_MAIN OPEN) -> saved_open_hook @ MON_STATE+0x74
mov.l mn_in_h4_va,r2          // 0x09EFD1D8
mov.l @r2,r1
mov #0x74,r0
mov.l r1,@(r0,r8)
mov.l mn_in_h4_fn,r3          // mon_main_open_hook
mov.l r3,@r2

// Flush cache for all 5 hook sites
mov.l mn_in_h0_va,r4          // 0x09990D3C
mov #0x10,r5
mov.l mn_in_ctu_va,r1         // 0x092E2E40
jsr @r1
nop
mov.l mn_in_h3_va,r4          // 0x09EFD424
mov #0x4,r5
mov.l mn_in_ctu_va,r1
jsr @r1
nop
mov.l mn_in_h4_va,r4          // 0x09EFD1D8
mov #0x4,r5
mov.l mn_in_ctu_va,r1
jsr @r1
nop

mov #0x1,r0
mov.l r0,@(0x04,r8)           // installed = 1

mn_in_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// 2. mfd_mon_restore(r4 = warm_flag) -> r0 = 0
// ---------------------------------------------------------------------------
.align 2
mfd_mon_restore:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r4,r9                     // warm_flag
mov.l mn_in_st_va,r8          // MON_STATE

// Unhook live footer_w + 0xEC ONLY while MFD Main is active and still pointing to our hook (no UAF!)
mov.l @(0x38,r8),r0           // mfd_main_on?
tst r0,r0
bt mn_rs_clr_ftr
mov.l @(0x30,r8),r2           // footer_w
mov.l @(0x34,r8),r3           // saved_footer_fn
tst r2,r2
bt mn_rs_clr_ftr
tst r3,r3
bt mn_rs_clr_ftr
mov.w mn_rs_ec_off,r0         // 0x00EC
mov.l @(r0,r2),r1
mov.l mn_rs_fp_fn,r4          // mon_footer_paint_hook
cmp/eq r4,r1
bf mn_rs_clr_ftr
mov.l r3,@(r0,r2)
mn_rs_clr_ftr:
mov #0x0,r0
mov.l r0,@(0x30,r8)
mov.l r0,@(0x34,r8)

mn_rs_hk:
mov.l @(0x04,r8),r0           // installed?
tst r0,r0
bt mn_rs_cold_clr

// Restore 4 hooks in reverse order
mov.l mn_in_htbl_va,r10
mov r8,r11
add #0x40,r11                 // &saved_hooks[0]
mov #0x4,r6
mn_rs_hkl:
mov.l @r10+,r2                // site_va
add #0x4,r10                  // skip hook_fn
mov.l @r11+,r3                // saved
tst r3,r3
bt mn_rs_hkn
mov.l r3,@r2
mn_rs_hkn:
dt r6
bf mn_rs_hkl

// Restore 5th hook 0x09EFD1D8 (MFD_MAIN OPEN) from MON_STATE+0x74
mov #0x74,r0
mov.l @(r0,r8),r3
tst r3,r3
bt mn_rs_fl_ctu
mov.l mn_in_h4_va,r2          // 0x09EFD1D8
mov.l r3,@r2
mov #0x0,r1
mov.l r1,@(r0,r8)

mn_rs_fl_ctu:
mov.l mn_in_h0_va,r4
mov #0x10,r5
mov.l mn_in_ctu_va,r1
jsr @r1
nop
mov.l mn_in_h3_va,r4
mov #0x4,r5
mov.l mn_in_ctu_va,r1
jsr @r1
nop
mov.l mn_in_h4_va,r4
mov #0x4,r5
mov.l mn_in_ctu_va,r1
jsr @r1
nop

mov #0x0,r0
mov.l r0,@(0x04,r8)           // installed = 0

mn_rs_cold_clr:
// If cold restore (warm == 0), clear view_meta[60..63] and SIDs 0x5F1F..0x5F26
tst r9,r9
bf mn_rs_done

mov.l mn_in_hb_ptr,r1         // 0x0ECCD640
mov.l @r1,r2
tst r2,r2
bt mn_rs_clr_sids
mov.l mn_in_vm60_off,r0       // 0x4640 + 60*32 = 0x4DC0
add r2,r0
mov #0x20,r6                  // 4 * 32 = 128 B = 32 words
mov #0x0,r1
mn_rs_zvm:
mov.l r1,@r0
add #0x4,r0
dt r6
bf mn_rs_zvm

mn_rs_clr_sids:
mov.l mn_in_stbl_va,r2        // 0x09FE6A60
mov.w mn_rs_sid_base,r0       // 0x5F1F
shll2 r0
add r0,r2
mov #0x45,r6                  // 69 entries: 0x5F1F..0x5F63 (static + param cfg + param detail)
mov #0x0,r1
mn_rs_zsid:
mov.l r1,@r2
add #0x4,r2
dt r6
bf mn_rs_zsid

mn_rs_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
mn_in_off_barm:
.word 0x0440
mn_rs_ec_off:
.word 0x00EC
mn_rs_sid_base:
.word 0x5F1F
.align 4
mn_in_clr_sz:
.long 0x00000218              // 0x0218 * 4 = 0x0860 bytes
mn_in_st_va:
.long 0x0A00C500
mn_in_magic:
.long 0x4E4F4D4D              // "MMON"
mn_in_dtbl_va:
.long mon_default_tables
mn_in_stbl_va:
.long 0x09FE6A60
mn_in_sid_tbl:
.long mon_sid_bind_tbl
mn_in_htbl_va:
.long mon_hook_table
mn_in_h0_va:
.long 0x09990D3C
mn_in_h3_va:
.long 0x09EFD424
mn_in_h4_va:
.long 0x09EFD1D8
mn_in_h4_fn:
.long mon_main_open_hook
mn_rs_fp_fn:
.long mon_footer_paint_hook
mn_in_ctu_va:
.long 0x092E2E40
mn_in_hb_ptr:
.long 0x0ECCD640
mn_in_vm60_off:
.long 0x00004DC0              // 0x4640 + 60*32

// Default tables[4][6] matching configs/custom-mfd.toml [tables]
.align 4
mon_default_tables:
.byte 2, 3, 45, 7, 41, 44     // Table 1: WATER, OIL, AFR AVG, IGN TIMING, KNOCK, BATTERY
.byte 5, 34, 47, 48, 49, 35   // Table 2: AFR B1, AFR B2, STFT AVG, LTFT AVG, INJ PW, MAF
.byte 8, 20, 36, 22, 4, 6     // Table 3: SPEED, GEAR, THROTTLE, BRAKE, ENG LOAD, IAT
.byte 2, 3, 5, 34, 41, 44     // Table 4: WATER, OIL, AFR B1, AFR B2, KNOCK, BATTERY

.align 4
mon_hook_table:
.long 0x09990D3C, mon_l0_hook
.long 0x09990D40, mon_l1_hook
.long 0x09990D44, mon_l2_hook
.long 0x09EFD424, mon_main_msg_hook

.align 4
mon_sid_bind_tbl:
.long 0x00005F1F, mon_str_t1_pkr
.long 0x00005F20, mon_str_t2_pkr
.long 0x00005F21, mon_str_t3_pkr
.long 0x00005F22, mon_str_t4_pkr
.long 0x00005F23, mon_str_t1_sh
.long 0x00005F24, mon_str_t2_sh
.long 0x00005F25, mon_str_t3_sh
.long 0x00005F26, mon_str_t4_sh
.long 0x00005F27, mon_str_edit_tbl
.long 0x00005F28, mon_str_rst_peak
.long 0x00005F29, mon_str_gwarn
.long 0x00005F2A, 0x0A00CAC0  // dyn_beep_str
.long 0x00005F2B, 0x0A00CAE8  // dyn_peak_str
.long 0x00005F2C, mon_str_h_gwarn
.long 0x00005F2D, mon_str_h_beep
.long 0x00005F2E, mon_str_h_peak
.long 0x00005F2F, 0x0A00CB10  // dyn_tbhdr_str
.long 0x00005F30, mon_str_tbhdr_hint
.long 0x00005F31, mon_str_param_cfg
.long 0x00005F32, mon_str_h_pcfg
.long 0x00005F33, mon_str_pcfg_brc
.long 0x00005F34, mon_str_h_pcfg_ro
.long 0x00005F35, mon_str_pdet_brc
.long 0x00005F36, mon_str_h_pdet

// ---------------------------------------------------------------------------
// 2b. Register view_meta[60..63] for Table 1..4 (1-click VIEW_SPECIAL)
// ---------------------------------------------------------------------------
.align 2
mon_register_view_meta:
mov.l mn_rv_hb_ptr,r1
mov.l @r1,r2                  // heap_buf
tst r2,r2
bt mn_rv_done
mov.l mn_rv_vm60_off,r3       // heap_buf + 0x4DC0
add r2,r3
mov #0x3C,r4                  // cid = 60
mov.w mn_rv_tsid0,r5          // 0x5F23
mov.w mn_rv_psid0,r6          // 0x5F1F
mov #0x4,r7
mn_rv_loop:
// Zero 32 bytes first
mov r3,r1
mov #0x8,r2
mov #0x0,r0
mn_rv_z:
mov.l r0,@r1
add #0x4,r1
dt r2
bf mn_rv_z
// Populate fields: +0x00 cid, +0x01 fmt=1, +0x02 caps=0x10 (CAP_SPECIAL), +0x03 flags=0
// +0x04 title_sid, +0x18 picker_sid
mov.b r4,@r3                  // +0x00 cid
mov #0x1,r0
mov.b r0,@(0x01,r3)
mov #0x10,r0                  // CAP_SPECIAL (1-click in Picker Step 2!)
mov.b r0,@(0x02,r3)
mov r5,r0
mov.w r0,@(0x04,r3)
mov r3,r1
add #0x18,r1
mov r6,r0
mov.w r0,@r1
add #0x1,r4
add #0x1,r5
add #0x1,r6
add #0x20,r3
dt r7
bf mn_rv_loop
mn_rv_done:
rts
nop

.align 2
mn_rv_tsid0:
.word 0x5F23
mn_rv_psid0:
.word 0x5F1F
.align 4
mn_rv_hb_ptr:
.long 0x0ECCD640
mn_rv_vm60_off:
.long 0x00004DC0

// ---------------------------------------------------------------------------
// 3. Helper: Format dynamic strings (Warning Beep, Peak Hold, Table Header)
// ---------------------------------------------------------------------------
.align 2
mon_format_dyn_strs:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l mn_fd_st_va,r8

// dyn_beep_str @ +0x5C0
mov.l @(0x14,r8),r0           // warn_beep_mode (0/1/2)
cmp/eq #0x1,r0
bt mn_fd_b1
cmp/eq #0x2,r0
bt mn_fd_b2
mov.l mn_fd_sb0,r4
bra mn_fd_bcp
nop
mn_fd_b1:
mov.l mn_fd_sb1,r4
bra mn_fd_bcp
nop
mn_fd_b2:
mov.l mn_fd_sb2,r4
mn_fd_bcp:
mov.l mn_fd_dst_b,r5
bsr mon_strcpy
nop

// dyn_peak_str @ +0x5E8
mov.l @(0x18,r8),r0           // peak_hold_mode (0/1/2)
cmp/eq #0x1,r0
bt mn_fd_p1
cmp/eq #0x2,r0
bt mn_fd_p2
mov.l mn_fd_sp0,r4
bra mn_fd_pcp
nop
mn_fd_p1:
mov.l mn_fd_sp1,r4
bra mn_fd_pcp
nop
mn_fd_p2:
mov.l mn_fd_sp2,r4
mn_fd_pcp:
mov.l mn_fd_dst_p,r5
bsr mon_strcpy
nop

lds.l @r15+,PR
rts
mov.l @r15+,r8

// Helper: format "Edit Table Rows  (N / 6)" into dyn_tbhdr_str (r4 = count 0..6)
.align 2
mon_fmt_tbhdr:
sts.l PR,@-r15
mov.l r4,@-r15
mov.l mn_fd_stbh,r4           // "Edit Table Rows  ("
mov.l mn_fd_dst_h,r5          // 0x0A00CB10
bsr mon_strcpy
nop
mov.l @r15+,r4
add #0x30,r4                  // '0' + N
mov.b r4,@r0
add #0x1,r0
mov r0,r5
mov.l mn_fd_stbh2,r4          // " / 6)"
bsr mon_strcpy
nop
lds.l @r15+,PR
rts
nop

.align 2
mon_strcpy:
mov.b @r4+,r0
mov.b r0,@r5
tst r0,r0
bt mn_sc_dn
bra mon_strcpy
add #0x1,r5
mn_sc_dn:
rts
mov r5,r0

.align 4
mn_fd_st_va:
.long 0x0A00C500
mn_fd_dst_b:
.long 0x0A00CAC0
mn_fd_dst_p:
.long 0x0A00CAE8
mn_fd_dst_h:
.long 0x0A00CB10
mn_fd_sb0:
.long mon_str_beep_off
mn_fd_sb1:
.long mon_str_beep_once
mn_fd_sb2:
.long mon_str_beep_rep
mn_fd_sp0:
.long mon_str_peak_off
mn_fd_sp1:
.long mon_str_peak_ses
mn_fd_sp2:
.long mon_str_peak_5s
mn_fd_stbh:
.long mon_str_tbhdr_pre
mn_fd_stbh2:
.long mon_str_tbhdr_suf

// ---------------------------------------------------------------------------
// 4. Atomic A/B Persistence: MFDMON.A & MFDMON.B (HMI_menu task ONLY!)
//    64-byte record:
//      +0x00 u32 magic ("MMON")
//      +0x04 u32 version (1)
//      +0x08 u32 seq_num
//      +0x0C u32 reserved0 (0)
//      +0x10 u32 gauge_warnings
//      +0x14 u32 warn_beep_mode
//      +0x18 u32 peak_hold_mode
//      +0x1C u8  tables[4][6] (24 B)
//      +0x34 u32 reserved[2]
//      +0x3C u32 crc32 (0x0905D4E0(0, buf, 0x3C))
// ---------------------------------------------------------------------------
// mon_read_one_ab(r4 = path_va, r5 = dst_buf) -> r0 = 1 if valid, 0 else
.align 2
mon_read_one_ab:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r5,r8                     // dst_buf
mov #0x0,r5                   // O_RDONLY
mov #0x0,r6
mov.l mn_ab_open_va,r1        // 0x0933F7B0
jsr @r1
nop
mov r0,r9                     // fd
cmp/pz r9
bf mn_ro_fail
mov r9,r4
mov r8,r5
mov #0x40,r6                  // 64 bytes
mov.l mn_ab_read_va,r1        // 0x0933F844
jsr @r1
nop
mov.l r0,@-r15                // nread
mov r9,r4
mov.l mn_ab_clos_va,r1        // 0x0933F814
jsr @r1
nop
mov.l @r15+,r0
mov #0x40,r1
cmp/eq r1,r0
bf mn_ro_fail
// Validate magic == "MMON" && ver == 1
mov.l @(0x00,r8),r0
mov.l mn_ab_magic,r1
cmp/eq r1,r0
bf mn_ro_fail
mov.l @(0x04,r8),r0
cmp/eq #0x1,r0
bf mn_ro_fail
// Validate hardware CRC-32(0, dst_buf, 0x3C) == *(u32*)(dst_buf + 0x3C)
mov #0x0,r4
mov r8,r5
mov #0x3C,r6
mov.l mn_ab_crc_va,r1         // 0x0905D4E0
jsr @r1
nop
mov.l @(0x3C,r8),r1
cmp/eq r1,r0
bf mn_ro_fail
mov #0x1,r0
bra mn_ro_ret
nop
mn_ro_fail:
mov #0x0,r0
mn_ro_ret:
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// mon_try_boot_cfg(): default entry (dev4_confirmed=0)
// mon_boot_load_ex(r4=dev4_confirmed) -> r0:
//   0 = provisional TOML defaults (no file & dev4 not confirmed; cfg_boot_done stays 0)
//   1 = loaded valid MFDMON.A/B from HDD (cfg_boot_done = 1)
//   2 = confirmed TOML defaults (no file & dev4 confirmed; cfg_boot_done = 1)
//   3 = already loaded (cfg_boot_done == 1 on entry, no-op)
.align 2
mon_try_boot_cfg:
mov #0x0,r4
mon_boot_load_ex:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r12                    // r12 = dev4_confirmed (0/1)
mov.l mn_ab_st_va,r8
mov.l @(0x08,r8),r0           // cfg_boot_done?
tst r0,r0
bf mn_tb_alr

mov.l mn_ab_iob_va,r9         // bufA @ 0x0A00CB90 (64 B)
mov r9,r10
add #0x40,r10                 // bufB @ 0x0A00CBD0 (64 B)

mov.l mn_ab_ptha,r4
mov r9,r5
bsr mon_read_one_ab
nop
mov r0,r11                    // validA

mov.l mn_ab_pthb,r4
mov r10,r5
bsr mon_read_one_ab
nop                           // r0 = validB

// Pick winner: if both valid, wrap-safe (s32)(seqB - seqA) > 0 -> B else A
tst r11,r11
bt mn_tb_chk_b
tst r0,r0
bt mn_tb_use_a
mov.l @(0x08,r10),r1          // seqB
mov.l @(0x08,r9),r2           // seqA
sub r2,r1
cmp/pl r1                     // (s32)(seqB - seqA) > 0?
bt mn_tb_use_b
bra mn_tb_use_a
nop
mn_tb_chk_b:
tst r0,r0
bt mn_tb_no_file              // neither exists -> check dev4_confirmed / 0x0A170CE8!
mn_tb_use_b:
mov r10,r9
mn_tb_use_a:
mov #0x1,r0
mov.l r0,@(0x08,r8)           // cfg_boot_done = 1 (valid HDD file proves /dev4 is mounted!)
// Apply record at r9 to MON_STATE
mov.l @(0x08,r9),r0
mov.l r0,@(0x0C,r8)           // cfg_seq
mov.l @(0x10,r9),r0
tst r0,r0
bt mn_tb_w0
mov #0x1,r0
mn_tb_w0:
mov.l r0,@(0x10,r8)           // gauge_warnings (0/1)
mov.l @(0x14,r9),r0
mov #0x2,r1
cmp/hi r1,r0
bf mn_tb_b_ok
mov #0x0,r0
mn_tb_b_ok:
mov.l r0,@(0x14,r8)           // warn_beep_mode (0..2)
mov.l @(0x18,r9),r0
mov #0x2,r1
cmp/hi r1,r0
bf mn_tb_p_ok
mov #0x1,r0
mn_tb_p_ok:
mov.l r0,@(0x18,r8)           // peak_hold_mode (0..2)

// Copy 24 bytes tables[4][6] (+0x1C -> MON_STATE + 0x50)
mov r9,r4
add #0x1C,r4
mov r8,r5
add #0x50,r5
mov #0x18,r6
mn_tb_cpt:
mov.b @r4+,r0
mov.b r0,@r5
add #0x1,r5
dt r6
bf mn_tb_cpt

bsr mon_format_dyn_strs
nop
bra mn_tb_done
mov #0x1,r0                   // 1 = LOADED_FROM_HDD

mn_tb_no_file:
tst r12,r12
bf mn_tb_def_ok
mov.l mn_ab_rstd_va,r1        // 0x0A170CE8
mov.l @r1,r0
cmp/eq #0x1,r0
bt mn_tb_def_ok
bra mn_tb_done
mov #0x0,r0                   // 0 = PROVISIONAL_DEFAULTS (cfg_boot_done stays 0)
mn_tb_def_ok:
mov #0x1,r0
mov.l r0,@(0x08,r8)           // cfg_boot_done = 1
bra mn_tb_done
mov #0x2,r0                   // 2 = CONFIRMED_DEFAULTS
mn_tb_alr:
mov #0x3,r0                   // 3 = ALREADY_LOADED

mn_tb_done:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// mon_save_cfg_ab(): atomically write next slot (.A if new_seq odd, .B if even)
.align 2
mon_save_cfg_ab:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov.l mn_ab_st_va,r8
mov.l @(0x08,r8),r0           // require cfg_boot_done == 1!
tst r0,r0
bt mn_sv_done

mov.l mn_ab_iob_va,r9         // io_buf (64 B)
// Zero 64 bytes
mov r9,r1
mov #0x10,r2
mov #0x0,r0
mn_sv_z:
mov.l r0,@r1
add #0x4,r1
dt r2
bf mn_sv_z

// Compute next monotonic seq_num in r11 (commit to MON_STATE ONLY after verified write == 0x40!)
mov.l @(0x0C,r8),r11
add #0x1,r11

mov.l mn_ab_magic,r0
mov.l r0,@(0x00,r9)
mov #0x1,r0
mov.l r0,@(0x04,r9)
mov.l r11,@(0x08,r9)          // seq_num
mov.l @(0x10,r8),r0
mov.l r0,@(0x10,r9)           // gauge_warnings
mov.l @(0x14,r8),r0
mov.l r0,@(0x14,r9)           // warn_beep_mode
mov.l @(0x18,r8),r0
mov.l r0,@(0x18,r9)           // peak_hold_mode

mov r8,r4
add #0x50,r4
mov r9,r5
add #0x1C,r5
mov #0x18,r6
mn_sv_cpt:
mov.b @r4+,r0
mov.b r0,@r5
add #0x1,r5
dt r6
bf mn_sv_cpt

// Compute CRC-32(0, io_buf, 0x3C) -> io_buf + 0x3C
mov #0x0,r4
mov r9,r5
mov #0x3C,r6
mov.l mn_ab_crc_va,r1
jsr @r1
nop
mov.l r0,@(0x3C,r9)

// Ensure /dev4/USER/MFD and /dev4/USER/MFD/MTR directories exist (fresh HDD / Factory Clear!)
mov.l mn_ab_dir1,r4
mov.w mn_ab_dmode,r5          // 0x01FF
mov.l mn_ab_mkd_va,r1         // 0x09354F80
jsr @r1
nop
mov.l mn_ab_dir2,r4
mov.w mn_ab_dmode,r5
mov.l mn_ab_mkd_va,r1
jsr @r1
nop

// Choose .A (seq odd) or .B (seq even)
mov r11,r0
tst #0x1,r0
bt mn_sv_b
mov.l mn_ab_ptha,r4
bra mn_sv_wr
nop
mn_sv_b:
mov.l mn_ab_pthb,r4
mn_sv_wr:
mov.w mn_ab_oflags,r5         // 0x0601 (O_WRONLY|O_CREAT|O_TRUNC)
mov.w mn_ab_omode,r6          // 0x01B6
mov.l mn_ab_open_va,r1
jsr @r1
nop
mov r0,r10                    // fd
cmp/pz r10
bf mn_sv_done
mov r10,r4
mov r9,r5
mov #0x40,r6
mov.l mn_ab_writ_va,r1        // 0x0933FAA0
jsr @r1
nop
mov.l r0,@-r15                // save write_rc
mov r10,r4
mov.l mn_ab_clos_va,r1
jsr @r1
nop
mov.l @r15+,r0                // write_rc
cmp/eq #0x40,r0               // commit cfg_seq ONLY on verified full 64 B write!
bf mn_sv_done
mov.l r11,@(0x0C,r8)

mn_sv_done:
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
mn_ab_oflags:
.word 0x0601
mn_ab_omode:
.word 0x01B6
mn_ab_dmode:
.word 0x01FF
.align 4
mn_ab_st_va:
.long 0x0A00C500
mn_ab_magic:
.long 0x4E4F4D4D
mn_ab_rstd_va:
.long 0x0A170CE8
mn_ab_iob_va:
.long 0x0A00CB90
mn_ab_open_va:
.long 0x0933F560
mn_ab_read_va:
.long 0x0933FA40
mn_ab_writ_va:
.long 0x0933FAA0
mn_ab_clos_va:
.long 0x0933F940
mn_ab_mkd_va:
.long 0x09354F80
mn_ab_crc_va:
.long 0x0905D4E0
mn_ab_dir1:
.long mon_str_dir1
mn_ab_dir2:
.long mon_str_dir2
mn_ab_ptha:
.long mon_str_ptha
mn_ab_pthb:
.long mon_str_pthb

// ---------------------------------------------------------------------------
// 5. Typed RPC Handler: mfd_mon_ctrl_cmd(r4=cmd, r5=arg0, r6=arg1) -> r0
//    1:  GET_WARNINGS -> 0/1
//    2:  SET_WARNINGS(arg0=0/1) -> 0/1
//    3:  GET_BEEP_MODE -> 0/1/2
//    4:  SET_BEEP_MODE(arg0=0..2) -> 0..2
//    5:  GET_PEAK_MODE -> 0/1/2
//    6:  SET_PEAK_MODE(arg0=0..2) -> 0..2
//    7:  IS_ROW_IN_TABLE(arg0=tbl 0..3, arg1=cid) -> 0/1
//    8:  TOGGLE_TABLE_ROW(arg0=tbl 0..3, arg1=cid) -> 0/1 or -1 (full)
//    9:  GET_TABLE_COUNT(arg0=tbl 0..3) -> 0..6 (also formats SID 0x5F2F!)
//    10: RESET_PEAK(arg0=cid or 60..63 or 0xFF=all) -> 0
//    11: SAVE_CFG -> 0
//    12: FORMAT_SETTINGS_STRS -> 0 (also calls mon_try_boot_cfg!)
//    13: BOOT_LOAD(arg0=dev4_confirmed 0/1) -> 0/1/2/3
// ---------------------------------------------------------------------------
.align 2
mfd_mon_ctrl_cmd:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov.l mn_cc_st_va0,r8
mov.l @(0x04,r8),r0           // installed? (guards cold-init window before mfd_mon_install(0)!)
tst r0,r0
bt mn_cc_ret0
mov r4,r0
cmp/eq #0x1,r0
bt mn_cc_1
cmp/eq #0x2,r0
bt mn_cc_2
cmp/eq #0x3,r0
bt mn_cc_3
cmp/eq #0x4,r0
bt mn_cc_4
cmp/eq #0x5,r0
bt mn_cc_5
cmp/eq #0x6,r0
bt mn_cc_6
cmp/eq #0x7,r0
bt mn_cc_7_jmp
cmp/eq #0x8,r0
bt mn_cc_8_jmp
cmp/eq #0x9,r0
bt mn_cc_9_jmp
cmp/eq #0xA,r0
bt mn_cc_10_jmp
cmp/eq #0xB,r0
bt mn_cc_11_jmp
cmp/eq #0xC,r0
bt mn_cc_12_jmp
cmp/eq #0xD,r0
bt mn_cc_13_jmp
cmp/eq #0xE,r0
bt mn_cc_14_jmp
cmp/eq #0xF,r0
bt mn_cc_15_jmp
cmp/eq #0x10,r0
bt mn_cc_16_jmp
cmp/eq #0x11,r0
bt mn_cc_17_jmp
cmp/eq #0x12,r0
bt mn_cc_18_jmp
mn_cc_ret0:
mov #0x0,r0
bra mn_cc_ret
nop

mn_cc_7_jmp:
bra mn_cc_7
nop
mn_cc_8_jmp:
bra mn_cc_8
nop
mn_cc_9_jmp:
bra mn_cc_9
nop
mn_cc_10_jmp:
bra mn_cc_10
nop
mn_cc_11_jmp:
bra mn_cc_11
nop
mn_cc_12_jmp:
bra mn_cc_12
nop
mn_cc_13_jmp:
bra mn_cc_13
nop
mn_cc_14_jmp:
bra mn_cc_14
nop
mn_cc_15_jmp:
bra mn_cc_15
nop
mn_cc_16_jmp:
bra mn_cc_16
nop
mn_cc_17_jmp:
bra mn_cc_17
nop
mn_cc_18_jmp:
bra mn_cc_18
nop

.align 4
mn_cc_st_va0:
.long 0x0A00C500

mn_cc_1:
mov.l @(0x10,r8),r0
bra mn_cc_ret
nop

mn_cc_2:
mov r5,r9
tst r9,r9
bt mn_cc_2_s
mov #0x1,r9
mn_cc_2_s:
bsr mon_try_boot_cfg
nop
mov.l r9,@(0x10,r8)
bsr mon_mark_dirty_all
nop
bsr mon_save_cfg_ab
nop
mov r9,r0
bra mn_cc_ret
nop

mn_cc_3:
mov.l @(0x14,r8),r0
bra mn_cc_ret
nop

mn_cc_4:
mov r5,r9
mov #0x2,r1
cmp/hi r1,r9
bf mn_cc_4_s
mov #0x0,r9
mn_cc_4_s:
bsr mon_try_boot_cfg
nop
mov.l r9,@(0x14,r8)
bsr mon_format_dyn_strs
nop
bsr mon_save_cfg_ab
nop
mov r9,r0
bra mn_cc_ret
nop

mn_cc_5:
mov.l @(0x18,r8),r0
bra mn_cc_ret
nop

mn_cc_6:
mov r5,r9
mov #0x2,r1
cmp/hi r1,r9
bf mn_cc_6_s
mov #0x0,r9
mn_cc_6_s:
bsr mon_try_boot_cfg
nop
mov.l r9,@(0x18,r8)
tst r9,r9
bf mn_cc_6_sv
// Peak mode OFF -> clear all peak_valid[0..63]
mov.w mn_cc_pv_off0,r0
add r8,r0
mov #0x40,r6
mov #0x0,r1
mn_cc_6_z:
mov.b r1,@r0
add #0x1,r0
dt r6
bf mn_cc_6_z
mn_cc_6_sv:
bsr mon_format_dyn_strs
nop
bsr mon_mark_dirty_all
nop
bsr mon_save_cfg_ab
nop
mov r9,r0
bra mn_cc_ret
nop
.align 2
mn_cc_pv_off0:
.word 0x03C0

// cmd 7: IS_ROW_IN_TABLE(r5=tbl 0..3, r6=cid) -> 0/1
mn_cc_7:
mov #0x3,r1
cmp/hi r1,r5
bt mn_cc_z0
mov r5,r2
add r2,r2
add r5,r2
add r2,r2                     // tbl * 6
add #0x50,r2
add r8,r2
mov #0x6,r3
mn_cc_7l:
mov.b @r2+,r0
extu.b r0,r0
cmp/eq r6,r0
bt mn_cc_o1
dt r3
bf mn_cc_7l
mn_cc_z0:
mov #0x0,r0
bra mn_cc_ret
nop
mn_cc_o1:
mov #0x1,r0
bra mn_cc_ret
nop

// cmd 8: TOGGLE_TABLE_ROW(r5=tbl 0..3, r6=cid) -> 1 (added), 0 (removed), -1 (full)
mn_cc_8:
mov #0x3,r1
cmp/hi r1,r5
bt mn_cc_neg1
tst r6,r6
bt mn_cc_neg1
mov r5,r9                     // tbl
mov r6,r10                    // cid
bsr mon_try_boot_cfg
nop
mov r9,r2
add r2,r2
add r9,r2
add r2,r2                     // tbl * 6
add #0x50,r2
add r8,r2                     // r2 = &tables[tbl][0]
// Search if cid already present -> remove & compact left!
mov #0x0,r3
mn_cc_8_scan:
mov r3,r0
mov.b @(r0,r2),r1
extu.b r1,r1
cmp/eq r10,r1
bt mn_cc_8_rem
add #0x1,r3
mov #0x6,r0
cmp/eq r0,r3
bf mn_cc_8_scan
// Not present -> find first zero slot
mov #0x0,r3
mn_cc_8_add:
mov r3,r0
mov.b @(r0,r2),r1
tst r1,r1
bt mn_cc_8_put
add #0x1,r3
mov #0x6,r0
cmp/eq r0,r3
bf mn_cc_8_add
// All 6 slots full!
mn_cc_neg1:
mov #-0x1,r0
bra mn_cc_ret
nop
mn_cc_8_put:
mov r3,r0
mov r10,r1
mov.b r1,@(r0,r2)
mov #0x1,r11                  // result = 1 (checked)
bra mn_cc_8_upd
nop
mn_cc_8_rem:
// Compact left from r3..4, zero slot 5
mn_cc_8_sh:
mov #0x5,r0
cmp/eq r0,r3
bt mn_cc_8_z5
mov r3,r0
add #0x1,r0
mov.b @(r0,r2),r1
mov r3,r0
mov.b r1,@(r0,r2)
bra mn_cc_8_sh
add #0x1,r3
mn_cc_8_z5:
mov #0x0,r1
mov #0x5,r0
mov.b r1,@(r0,r2)
mov #0x0,r11                  // result = 0 (unchecked)
mn_cc_8_upd:
// Increment tbl_dirty_rev (+0x70) & refresh "Edit Table Rows (N / 6)" header
mov #0x70,r0
mov.l @(r0,r8),r1
add #0x1,r1
mov.l r1,@(r0,r8)
mov r9,r4
bsr mon_count_tbl_and_hdr
nop
bsr mon_mark_dirty_all
nop
mov r11,r0
bra mn_cc_ret
nop

// cmd 9: GET_TABLE_COUNT(r5=tbl 0..3) -> count 0..6 (and formats SID 0x5F2F)
mn_cc_9:
mov r5,r9
bsr mon_try_boot_cfg
nop
mov r9,r4
bsr mon_count_tbl_and_hdr
nop
bra mn_cc_ret
nop

// cmd 10: RESET_PEAK(r5 = cid | 60..63 table | 0xFF all)
mn_cc_10:
mov #0x0F,r0
shll2 r0
shll2 r0
shll2 r0                      // 0x03C0
add r8,r0                     // r0 = &peak_valid[0]
mov #-0x1,r1
extu.b r1,r1
cmp/eq r1,r5
bt mn_cc_10_all
mov #0x3C,r1                  // 60
cmp/hs r1,r5
bf mn_cc_10_one
mov #0x40,r1                  // 64
cmp/hs r1,r5
bt mn_cc_10_all
// Reset all 6 rows of table (r5 - 60)
mov r5,r2
add #-0x3C,r2
mov r2,r3
add r2,r2
add r3,r2
add r2,r2                     // (r5 - 60) * 6
add #0x50,r2
add r8,r2
mov #0x6,r6
mov #0x0,r7
mn_cc_10_tl:
mov.b @r2+,r1
extu.b r1,r1
tst r1,r1
bt mn_cc_10_tn
mov #0x40,r3
cmp/hs r3,r1
bt mn_cc_10_tn
mov r0,r4
add r1,r4
mov.b r7,@r4
mn_cc_10_tn:
dt r6
bf mn_cc_10_tl
bra mn_cc_10_fin
nop
mn_cc_10_one:
mov #0x40,r1
cmp/hs r1,r5
bt mn_cc_10_fin
add r5,r0
mov #0x0,r1
mov.b r1,@r0
bra mn_cc_10_fin
nop
mn_cc_10_all:
mov #0x40,r6
mov #0x0,r1
mn_cc_10_al:
mov.b r1,@r0
add #0x1,r0
dt r6
bf mn_cc_10_al
mn_cc_10_fin:
bsr mon_mark_dirty_all
nop
mov #0x0,r0
bra mn_cc_ret
nop

// cmd 11: SAVE_CFG
mn_cc_11:
bsr mon_try_boot_cfg
nop
bsr mon_save_cfg_ab
nop
mov #0x0,r0
bra mn_cc_ret
nop

// cmd 12: FORMAT_SETTINGS_STRS (called by MFD_UI on GT-R MFD submenu open!)
mn_cc_12:
bsr mon_try_boot_cfg
nop
bsr mon_format_dyn_strs
nop
bra mn_cc_ret
mov #0x0,r0

// cmd 13: BOOT_LOAD(arg0=dev4_confirmed 0/1) -> 0/1/2/3
mn_cc_13:
mov r5,r4
bsr mon_boot_load_ex
nop
bra mn_cc_ret
nop

// cmd 14: PEAK_KEY_SHORT -> cycle peak_view_mode (0 LIVE -> 1 MAX -> 2 MIN -> 0 LIVE)
// No-op when peak_hold_mode == 0 (OFF) so we never show an empty "---" screen!
mn_cc_14:
mov.l @(0x18,r8),r0           // peak_hold_mode
tst r0,r0
bt mn_cc_14_off
mov #0x7C,r0
mov.l @(r0,r8),r9
add #0x1,r9
mov #0x2,r1
cmp/hi r1,r9
bf mn_cc_14_st
mov #0x0,r9
mn_cc_14_st:
mov.l r9,@(r0,r8)             // peak_view_mode = r9
mov.w mn_cc_rfl_off,r0        // 0x0814
mov #0x0,r1
mov.l r1,@(r0,r8)             // reset_flash_ticks = 0
mov.l @(0x28,r8),r1
add #0x1,r1
mov.l r1,@(0x28,r8)           // footer_dirty_rev++
mov #0x1,r1
mov.l r1,@(0x1C,r8)           // beep_req = 1 (plays stock beep on HMI_menu)
bsr mon_mark_dirty_all
nop
bsr mon_inval_main_widgets    // immediately repaint all 7 live widgets + footer on HMI_menu!
nop
mov r9,r0
bra mn_cc_ret
nop
mn_cc_14_off:
bra mn_cc_ret
mov #0x0,r0

// cmd 15: PEAK_KEY_HOLD -> RESET_PEAK(0xFF), exit to LIVE, 1.5s "PEAKS RESET" banner + beep
mn_cc_15:
mov.l @(0x18,r8),r0           // peak_hold_mode
tst r0,r0
bt mn_cc_14_off
mov #0x7C,r0
mov #0x0,r1
mov.l r1,@(r0,r8)             // peak_view_mode = 0 (LIVE)
mov.w mn_cc_rfl_off,r0        // 0x0814
mov #0x4B,r1                  // 75 ticks = 1.5s
mov.l r1,@(r0,r8)
mov.l @(0x28,r8),r1
add #0x1,r1
mov.l r1,@(0x28,r8)           // footer_dirty_rev++
mov #0x1,r1
mov.l r1,@(0x1C,r8)           // beep_req = 1
bsr mon_inval_main_widgets    // clear old peak ticks & show "PEAKS RESET" immediately!
nop
mov #-0x1,r5
extu.b r5,r5
bra mn_cc_10                  // reuse RESET_PEAK(0xFF) + mon_mark_dirty_all
nop

// cmd 16: BUILD_PARAM_CFG -> formats active view_meta[2..55] into SIDs 0x5F38..0x5F5B, returns count
mn_cc_16:
bsr mon_build_param_cfg
nop
bra mn_cc_ret
nop

// cmd 17: CLEAR_PEAK_VIEW -> resets peak_view_mode & reset_flash_ticks to 0 on MFD exit
mn_cc_17:
mov #0x7C,r0
mov #0x0,r1
mov.l r1,@(r0,r8)
mov.w mn_cc_rfl_off,r0        // 0x0814
mov.l r1,@(r0,r8)
mov.l @(0x28,r8),r1
add #0x1,r1
mov.l r1,@(0x28,r8)           // footer_dirty_rev++
mov #0x0,r0
bra mn_cc_ret
nop

// cmd 18: BUILD_PARAM_DETAIL(arg0=idx 0..35) -> formats live MFDC details into SIDs 0x5F5C..0x5F63, returns count
mn_cc_18:
mov r5,r4
bsr mon_build_param_detail
nop

mn_cc_ret:
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
mn_cc_rfl_off:
.word 0x0814

// ---------------------------------------------------------------------------
// 5b. Helper: mon_build_param_cfg() -> r0 = count (0..36)
//     Formats each configured view_meta[2..55] entry into MON_STATE+0x860 + idx*48:
//       "<TITLE>: <MIN>..<MAX>[  W<<LO>][ ><HI>]"
//     and binds UI SIDs 0x5F38..0x5F38+count-1 in 0x09FE6A60.
// ---------------------------------------------------------------------------
.align 2
mon_build_param_cfg:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l mn_bp_st_va,r8          // MON_STATE
mov.l mn_bp_hb_ptr,r1
mov.l @r1,r9                  // heap_buf
tst r9,r9
bf mn_bp_hb_ok
bra mn_bp_done_0
nop
mn_bp_hb_ok:
mov #0x0,r10                  // count = 0
mov #0x2,r11                  // cid = 2..55
mov.w mn_bp_buf_off,r14       // 0x0860
add r8,r14                    // r14 = current dst_buf

mn_bp_loop:
mov #0x38,r0                  // 56
cmp/hs r0,r11
bt mn_bp_done_near
mov #0x24,r0                  // max 36 entries
cmp/hs r0,r10
bt mn_bp_done_near
mov #0x21,r0                  // skip cid 33 (Blank)
cmp/eq r0,r11
bt mn_bp_next_near

// &view_meta[cid] -> r12
mov r11,r12
shll2 r12
shll2 r12
shll r12
mov.l mn_bp_vm_off,r0         // 0x4640
add r9,r0
add r0,r12
mov.b @(0x00,r12),r0
extu.b r0,r0
cmp/eq r11,r0
bf mn_bp_next_near
bra mn_bp_chk_f
nop
mn_bp_done_near:
bra mn_bp_done
nop
mn_bp_next_near:
bra mn_bp_next
nop
mn_bp_chk_f:
// Skip float32* graph-only pointers (VM_FLAG_GRAPH_F32_PTR = bit 2) & entries without title_sid
mov.b @(0x03,r12),r0
tst #0x04,r0
bf mn_bp_next
mov.w @(0x04,r12),r0          // title_sid
extu.w r0,r0
tst r0,r0
bt mn_bp_next
shll2 r0
mov.l mn_bp_stbl,r2
mov.l @(r0,r2),r4             // title str ptr
tst r4,r4
bt mn_bp_next

// Copy title (capped at 20 chars so total line fits strictly within 64-byte slot!) -> r14, cursor in r13
mov r14,r13
mov #0x14,r2                  // max 20 title chars
mn_bp_tcpy:
mov.b @r4+,r0
tst r0,r0
bt mn_bp_tsep
mov.b r0,@r13
add #0x1,r13
dt r2
bf mn_bp_tcpy
mn_bp_tsep:
mov #0x3A,r0                  // ':'
mov.b r0,@r13
add #0x1,r13
mov #0x20,r0                  // ' '
mov.b r0,@r13
add #0x1,r13

// Handle discrete enum formats cleanly ("Enum M1..M5", "Enum R,N,1..6") instead of raw min..max!
mov.b @(0x01,r12),r0
extu.b r0,r0
cmp/eq #0x5,r0                // DIAL_FMT_MAP
bt mn_bp_enum_map
cmp/eq #0x8,r0                // DIAL_FMT_GEAR
bt mn_bp_enum_gear

// Append min_val (using vm.fmt)
mov r13,r4
mov.l @(0x08,r12),r5          // min_val
mov.b @(0x01,r12),r0
extu.b r0,r6                  // fmt
mov #0x1,r7                   // valid
mov.l mn_bp_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x2E,r0                  // '.'
mov.b r0,@r13
add #0x1,r13
mov.b r0,@r13                 // '.'
add #0x1,r13

// Append max_val
mov r13,r4
mov.l @(0x0C,r12),r5          // max_val
mov.b @(0x01,r12),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_bp_fmt,r1
jsr @r1
nop
add r0,r13
bra mn_bp_chk_warn
nop

mn_bp_enum_map:
mov.l mn_bp_emap,r4
bra mn_bp_enum_cp
nop
mn_bp_enum_gear:
mov.l mn_bp_egear,r4
mn_bp_enum_cp:
mov r13,r5
mov.l mn_bp_scpy,r1
jsr @r1
nop
mov r0,r13
bra mn_bp_term
nop

mn_bp_chk_warn:
// Append thresholds if warn_low (bit 0) or warn_high (bit 1) set
mov.b @(0x03,r12),r0
tst #0x03,r0
bt mn_bp_term
mov #0x20,r0                  // ' '
mov.b r0,@r13
add #0x1,r13
mov.b r0,@r13                 // ' '
add #0x1,r13
mov #0x57,r0                  // 'W'
mov.b r0,@r13
add #0x1,r13

mov.b @(0x03,r12),r0
tst #0x01,r0                  // WARN_LOW?
bt mn_bp_chk_hi
mov #0x3C,r0                  // '<'
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.l @(0x10,r12),r5          // warn_low
mov.b @(0x01,r12),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_bp_fmt,r1
jsr @r1
nop
add r0,r13
mov.b @(0x03,r12),r0
tst #0x02,r0                  // also WARN_HIGH? add space
bt mn_bp_term
mov #0x20,r0
mov.b r0,@r13
add #0x1,r13

mn_bp_chk_hi:
mov.b @(0x03,r12),r0
tst #0x02,r0                  // WARN_HIGH?
bt mn_bp_term
mov #0x3E,r0                  // '>'
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.l @(0x14,r12),r5          // warn_high
mov.b @(0x01,r12),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_bp_fmt,r1
jsr @r1
nop
add r0,r13

mn_bp_term:
mov #0x0,r0
mov.b r0,@r13                 // NUL-terminate

// Save cid into param_cfg_cids[count] (MON_STATE + 0x1160) & bind 0x09FE6A60[0x5F38 + count] = r14
mov.w mn_bp_cids_off,r0       // 0x1160
add r8,r0
mov r11,r1
mov.b r1,@(r0,r10)
mov.w mn_bp_sid0,r0           // 0x5F38
add r10,r0
shll2 r0
mov.l mn_bp_stbl,r2
mov.l r14,@(r0,r2)

add #0x40,r14                 // next 64-byte slot (36 * 64 = 2,304 B -> +0x1160 <= 0x2000)
add #0x1,r10                  // count++

mn_bp_next:
bra mn_bp_loop
add #0x1,r11

mn_bp_done_0:
mov #0x0,r10
mn_bp_done:
mov r10,r0
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
mn_bp_buf_off:
.word 0x0860
mn_bp_cids_off:
.word 0x1160
mn_bp_sid0:
.word 0x5F38
.align 4
mn_bp_st_va:
.long 0x0A00C500
mn_bp_hb_ptr:
.long 0x0ECCD640
mn_bp_vm_off:
.long 0x00004640
mn_bp_stbl:
.long 0x09FE6A60
mn_bp_scpy:
.long mon_strcpy
mn_bp_fmt:
.long mon_fmt_val
mn_bp_emap:
.long mon_str_enum_map
mn_bp_egear:
.long mon_str_enum_gear

// ---------------------------------------------------------------------------
// 5c. Helper: mon_build_param_detail(r4 = list_idx 0..35) -> r0 = row_count (0..7)
//     Reads live MFDC (via *(u32*)0x0ECCD630) and view_meta[cid], formats
//     CAN ID, bitfield layout, scaling formula, valid/clamp, timeout, range,
//     and thresholds into MON_STATE+0x11A0 (8 x 64 B) bound to SIDs 0x5F5C..0x5F63.
// ---------------------------------------------------------------------------
.align 2
mon_build_param_detail:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
add #-0x10,r15                // sp+0=desc_ptr, sp+4=active_cfg, sp+8=cid, sp+12=row_cnt

mov.l mn_pd_st_va0,r8         // MON_STATE
mov #0x24,r0
cmp/hs r0,r4
bf mn_pd_idx_ok
bra mn_pd_ret0
nop
mn_pd_idx_ok:
mov #0x11,r0
shll8 r0
add #0x60,r0                  // 0x1160 (param_cfg_cids)
add r8,r0
mov.b @(r0,r4),r10
extu.b r10,r10                // r10 = cid
tst r10,r10
bf mn_pd_cid_ok
bra mn_pd_ret0
nop
mn_pd_cid_ok:
mov.l r10,@(0x08,r15)
mov.l mn_pd_hb_ptr0,r1
mov.l @r1,r9                  // heap_buf
tst r9,r9
bf mn_pd_hb_ok
bra mn_pd_ret0
nop
mn_pd_hb_ok:
// &view_meta[cid] -> r11
mov r10,r11
shll2 r11
shll2 r11
shll r11
mov.l mn_pd_vm_off0,r0        // 0x4640
add r9,r0
add r0,r11

// Locate matching MfdDesc in live active_cfg = *(u32*)0x0ECCD630 (target_ext_id == cid + 1, slot_kind != 3)
mov #0x0,r0
mov.l r0,@(0x00,r15)          // desc_ptr = 0
mov.l r0,@(0x04,r15)          // active_cfg = 0
mov.l mn_pd_rt_va0,r1         // 0x0ECCD630
mov.l @r1,r2                  // active_cfg
tst r2,r2
bt mn_pd_no_desc
mov.l @r2,r0
mov.l mn_pd_mfdc_mag0,r1      // "MFDC" = 0x4344464D
cmp/eq r1,r0
bf mn_pd_no_desc
mov.l r2,@(0x04,r15)
mov.w @(0x16,r2),r0           // desc_count
extu.w r0,r3
tst r3,r3
bt mn_pd_no_desc
mov.l @(0x20,r2),r4           // descs_off
add r2,r4                     // r4 = &descs[0]
mov r10,r5
add #0x1,r5                   // want target_ext_id = cid + 1
mn_pd_dl:
mov.b @(0x06,r4),r0           // target_ext_id
extu.b r0,r0
cmp/eq r5,r0
bf mn_pd_dn
mov.b @(0x07,r4),r0           // slot_kind
extu.b r0,r0
cmp/eq #0x3,r0                // skip gforce_ring_f32
bt mn_pd_dn
mov.l r4,@(0x00,r15)          // found MfdDesc!
bra mn_pd_no_desc
nop
mn_pd_dn:
add #0x28,r4                  // next 40-byte MfdDesc
dt r3
bf mn_pd_dl
bra mn_pd_no_desc
nop
.align 4
mn_pd_st_va0:
.long 0x0A00C500
mn_pd_hb_ptr0:
.long 0x0ECCD640
mn_pd_rt_va0:
.long 0x0ECCD630
mn_pd_vm_off0:
.long 0x00004640
mn_pd_mfdc_mag0:
.long 0x4344464D

mn_pd_no_desc:
mov #0x0,r0
mov.l r0,@(0x0C,r15)          // row_cnt = 0
mov #0x11,r14
shll8 r14
add #0x50,r14
add #0x50,r14                 // 0x11A0 (param_det_bufs)
add r8,r14                    // r14 = current 64-byte row buffer

// --- Row 0: "<TITLE>  (cid <N>, <fmt>)" ---
mov r14,r13
mov.w @(0x04,r11),r0
extu.w r0,r0
shll2 r0
mov.l mn_pd_stbl,r2
mov.l @(r0,r2),r4
tst r4,r4
bt mn_pd_r0_cid
mov #0x14,r2
mn_pd_r0_tc:
mov.b @r4+,r0
tst r0,r0
bt mn_pd_r0_cid
mov.b r0,@r13
add #0x1,r13
dt r2
bf mn_pd_r0_tc
mn_pd_r0_cid:
mov.l mn_pd_s_cid,r4          // "  (cid "
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov r10,r5                    // cid
mov #0x0,r6                   // FMT_INT
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov.l mn_pd_s_com,r4          // ", "
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
// Format name from vm.fmt (0..8)
mov.b @(0x01,r11),r0
extu.b r0,r0
mov #0x8,r1
cmp/hi r1,r0
bf mn_pd_fok
mov #0x0,r0
mn_pd_fok:
shll2 r0
mov.l mn_pd_ftbl,r1
mov.l @(r0,r1),r4
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov #0x29,r0                  // ')'
mov.b r0,@r13
add #0x1,r13
mov #0x0,r0
mov.b r0,@r13
bsr mon_pd_commit_row
nop

// --- Check if MfdDesc found ---
mov.l @(0x00,r15),r12         // r12 = desc_ptr
tst r12,r12
bf mn_pd_has_desc
// Stock built-in row: "CAN: Stock 08IT built-in decoder"
mov.l mn_pd_s_stk,r4
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
bsr mon_pd_commit_row
nop
bra mn_pd_range_row
nop

mn_pd_has_desc:
// --- Row 1: "CAN: 0x<HEX3>  B<byte>.<bit> <len>b <s|u><BE|LE>" ---
mov.l mn_pd_s_can,r4          // "CAN: 0x"
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
// Look up can_id = active_cfg.can_ids[desc.can_id_idx]
mov.l @(0x04,r15),r2          // active_cfg
mov.l @(0x1C,r2),r0           // can_ids_off
add r2,r0
mov.w @r12,r1                 // can_id_idx (+0x00)
extu.w r1,r1
shll r1
mov.w @(r0,r1),r5             // can_id (u16)
extu.w r5,r5
mov r13,r4
bsr mon_fmt_hex3
nop
add #0x3,r13
mov.l mn_pd_s_b,r4            // "  B"
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.b @(0x02,r12),r0          // start_byte
extu.b r0,r5
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x2E,r0                  // '.'
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.b @(0x03,r12),r0          // start_bit
extu.b r0,r5
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x20,r0
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.b @(0x04,r12),r0          // bit_length
extu.b r0,r5
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x62,r0                  // 'b'
mov.b r0,@r13
add #0x1,r13
mov #0x20,r0
mov.b r0,@r13
add #0x1,r13
// 's' if flags bit 0 else 'u'
mov.b @(0x05,r12),r0
tst #0x01,r0
bf mn_pd_sgn
mov #0x75,r0                  // 'u'
bra mn_pd_endn
nop
mn_pd_sgn:
mov #0x73,r0                  // 's'
mn_pd_endn:
mov.b r0,@r13
add #0x1,r13
// "BE" if flags bit 1 else "LE"
mov.b @(0x05,r12),r0
tst #0x02,r0
bf mn_pd_be
mov #0x4C,r0                  // 'L'
bra mn_pd_e2
nop
mn_pd_be:
mov #0x42,r0                  // 'B'
mn_pd_e2:
mov.b r0,@r13
add #0x1,r13
mov #0x45,r0                  // 'E'
mov.b r0,@r13
add #0x1,r13
mov #0x0,r0
mov.b r0,@r13
bsr mon_pd_commit_row
nop

// --- Row 2: "Conv: (raw * <scale_fp> >> <rshift>) + <offset_out>" ---
mov.l mn_pd_s_conv,r4         // "Conv: (raw*"
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.l @(0x0C,r12),r5          // scale_fp
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov.l mn_pd_s_shr,r4          // ">>"
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.b @(0x08,r12),r0          // rshift
extu.b r0,r5
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x29,r0                  // ')'
mov.b r0,@r13
add #0x1,r13
mov.l @(0x10,r12),r5          // offset_out
cmp/pz r5
bf mn_pd_off_neg
mov #0x2B,r0                  // '+'
mov.b r0,@r13
add #0x1,r13
mn_pd_off_neg:
mov r13,r4
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x0,r0
mov.b r0,@r13
bsr mon_pd_commit_row
nop

// --- Row 3: "Valid: <vmin>..<vmax>  Clamp: <cmin>..<cmax>" ---
mov.l mn_pd_s_val,r4          // "Valid: "
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.l @(0x14,r12),r5          // valid_min
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x2E,r0
mov.b r0,@r13
add #0x1,r13
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.l @(0x18,r12),r5          // valid_max
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov.l mn_pd_s_clp,r4          // "  Clamp: "
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.l @(0x1C,r12),r5          // clamp_min
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x2E,r0
mov.b r0,@r13
add #0x1,r13
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.l @(0x20,r12),r5          // clamp_max
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x0,r0
mov.b r0,@r13
bsr mon_pd_commit_row
nop

// --- Row 4: "Timeout: <ms> ms (<clear|hold|off>)" ---
mov.l mn_pd_s_to,r4           // "Timeout: "
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov.w @(0x0A,r12),r0          // timeout_ticks (10ms units)
extu.w r0,r5
mov #0x0A,r1
mul.l r1,r5
sts MACL,r5
mov r13,r4
mov #0x0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov.b @(0x05,r12),r0          // flags: bit2=timeout_disable, bit3=hold_last
tst #0x04,r0
bf mn_pd_to_off
tst #0x08,r0
bf mn_pd_to_hld
mov.l mn_pd_s_tclr,r4         // " ms (clear)"
bra mn_pd_to_cp
nop
mn_pd_to_off:
mov.l mn_pd_s_toff,r4         // " ms (off)"
bra mn_pd_to_cp
nop
mn_pd_to_hld:
mov.l mn_pd_s_thld,r4         // " ms (hold)"
mn_pd_to_cp:
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
bsr mon_pd_commit_row
nop

mn_pd_range_row:
// --- Row N-2: "Range: <min>..<max> [unit]" ---
mov.l mn_pd_s_rng,r4          // "Range: "
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov.b @(0x01,r11),r0
extu.b r0,r0
cmp/eq #0x5,r0
bt mn_pd_rmap
cmp/eq #0x8,r0
bt mn_pd_rgear
mov r13,r4
mov.l @(0x08,r11),r5          // min_val
mov.b @(0x01,r11),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov #0x2E,r0
mov.b r0,@r13
add #0x1,r13
mov.b r0,@r13
add #0x1,r13
mov r13,r4
mov.l @(0x0C,r11),r5          // max_val
mov.b @(0x01,r11),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov.w @(0x06,r11),r0          // unit_sid
extu.w r0,r0
tst r0,r0
bt mn_pd_rterm
shll2 r0
mov.l mn_pd_stbl,r2
mov.l @(r0,r2),r4
tst r4,r4
bt mn_pd_rterm
mov #0x20,r0
mov.b r0,@r13
add #0x1,r13
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
bra mn_pd_rterm
nop
mn_pd_rmap:
mov.l mn_pd_emap,r4
bra mn_pd_rcp
nop
mn_pd_rgear:
mov.l mn_pd_egear,r4
mn_pd_rcp:
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mn_pd_rterm:
mov #0x0,r0
mov.b r0,@r13
bsr mon_pd_commit_row
nop

// --- Row N-1: "Warn: Low<=<lo> High>=<hi>" or "Warn: None" ---
mov.l mn_pd_s_wrn,r4          // "Warn: "
mov r14,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov.b @(0x03,r11),r0
tst #0x03,r0
bf mn_pd_whas
mov.l mn_pd_s_none,r4         // "None"
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
bra mn_pd_wcom
nop
mn_pd_whas:
mov.b @(0x03,r11),r0
tst #0x01,r0
bt mn_pd_whi
mov.l mn_pd_s_wlo,r4          // "Low<="
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.l @(0x10,r11),r5
mov.b @(0x01,r11),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mov.b @(0x03,r11),r0
tst #0x02,r0
bt mn_pd_wterm
mov #0x20,r0
mov.b r0,@r13
add #0x1,r13
mov.b r0,@r13
add #0x1,r13
mn_pd_whi:
mov.b @(0x03,r11),r0
tst #0x02,r0
bt mn_pd_wterm
mov.l mn_pd_s_whi,r4          // "High>="
mov r13,r5
mov.l mn_pd_scpy,r1
jsr @r1
nop
mov r0,r13
mov r13,r4
mov.l @(0x14,r11),r5
mov.b @(0x01,r11),r0
extu.b r0,r6
mov #0x1,r7
mov.l mn_pd_fmt,r1
jsr @r1
nop
add r0,r13
mn_pd_wterm:
mov #0x0,r0
mov.b r0,@r13
mn_pd_wcom:
bsr mon_pd_commit_row
nop

mov.l @(0x0C,r15),r0          // return row_cnt
bra mn_pd_exit
nop
mn_pd_ret0:
mov #0x0,r0
mn_pd_exit:
add #0x10,r15
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Helper: commit row at r14 -> SID 0x5F5C + row_cnt, advance r14 += 64, row_cnt++
.align 2
mon_pd_commit_row:
mov.l @(0x0C,r15),r1          // row_cnt (caller sp+0x0C)
mov #0x08,r0
cmp/hs r0,r1
bt mn_pdc_dn
mov.w mn_pd_sid0,r0           // 0x5F5C
add r1,r0
shll2 r0
mov.l mn_pd_stbl,r2
mov.l r14,@(r0,r2)
add #0x40,r14
add #0x1,r1
mov.l r1,@(0x0C,r15)
mn_pdc_dn:
rts
nop

// Helper: mon_fmt_hex3(r4=dst, r5=val 0..0xFFF) writes 3 uppercase ASCII hex chars
.align 2
mon_fmt_hex3:
sts.l PR,@-r15
mov r5,r0
shlr8 r0
and #0x0F,r0
bsr mon_hex_nib
nop
mov.b r0,@r4
add #0x1,r4
mov r5,r0
shlr2 r0
shlr2 r0
and #0x0F,r0
bsr mon_hex_nib
nop
mov.b r0,@r4
add #0x1,r4
mov r5,r0
and #0x0F,r0
bsr mon_hex_nib
nop
mov.b r0,@r4
lds.l @r15+,PR
rts
nop

.align 2
mon_hex_nib:
mov #0x09,r2
cmp/hi r2,r0
bt mn_hn_a
add #0x30,r0                  // '0'..'9'
rts
nop
mn_hn_a:
add #0x37,r0                  // 'A'..'F' (10 + 0x37 = 0x41)
rts
nop

.align 2
mn_pd_cids_off:
.word 0x1160
mn_pd_buf_off:
.word 0x11A0
mn_pd_sid0:
.word 0x5F5C
.align 4
mn_pd_st_va:
.long 0x0A00C500
mn_pd_hb_ptr:
.long 0x0ECCD640
mn_pd_rt_va:
.long 0x0ECCD630
mn_pd_vm_off:
.long 0x00004640
mn_pd_stbl:
.long 0x09FE6A60
mn_pd_mfdc_mag:
.long 0x4344464D              // "MFDC"
mn_pd_scpy:
.long mon_strcpy
mn_pd_fmt:
.long mon_fmt_val
mn_pd_ftbl:
.long mon_fmt_name_tbl
mn_pd_s_cid:
.long mon_str_pd_cid
mn_pd_s_com:
.long mon_str_pd_com
mn_pd_s_stk:
.long mon_str_pd_stk
mn_pd_s_can:
.long mon_str_pd_can
mn_pd_s_b:
.long mon_str_pd_b
mn_pd_s_conv:
.long mon_str_pd_conv
mn_pd_s_shr:
.long mon_str_pd_shr
mn_pd_s_val:
.long mon_str_pd_val
mn_pd_s_clp:
.long mon_str_pd_clp
mn_pd_s_to:
.long mon_str_pd_to
mn_pd_s_tclr:
.long mon_str_pd_tclr
mn_pd_s_toff:
.long mon_str_pd_toff
mn_pd_s_thld:
.long mon_str_pd_thld
mn_pd_s_rng:
.long mon_str_pd_rng
mn_pd_s_wrn:
.long mon_str_pd_wrn
mn_pd_s_none:
.long mon_str_pd_none
mn_pd_s_wlo:
.long mon_str_pd_wlo
mn_pd_s_whi:
.long mon_str_pd_whi
mn_pd_emap:
.long mon_str_enum_map
mn_pd_egear:
.long mon_str_enum_gear

// Helper: count non-zero rows in table r4 (0..3) and format dyn_tbhdr_str
.align 2
mon_count_tbl_and_hdr:
sts.l PR,@-r15
mov #0x3,r1
cmp/hi r1,r4
bt mn_cth_0
mov r4,r2
add r2,r2
add r4,r2
add r2,r2
add #0x50,r2
mov.l mn_cc_st_va,r1
add r1,r2
mov #0x0,r3                   // count
mov #0x6,r6
mn_cth_l:
mov.b @r2+,r0
tst r0,r0
bt mn_cth_n
add #0x1,r3
mn_cth_n:
dt r6
bf mn_cth_l
mov r3,r4
mov.l r3,@-r15
bsr mon_fmt_tbhdr
nop
mov.l @r15+,r0
lds.l @r15+,PR
rts
nop
mn_cth_0:
mov #0x0,r0
lds.l @r15+,PR
rts
nop

// Helper: force MFDM perf_dirty_all = 1 (heap_buf + 0x5384)
.align 2
mon_mark_dirty_all:
mov.l mn_cc_hb_ptr,r1
mov.l @r1,r2
tst r2,r2
bt mn_mda_dn
mov.l mn_cc_pda_off,r0        // 0x5384
add r2,r0
mov #0x1,r1
mov.l r1,@r0
mn_mda_dn:
rts
nop

// Helper: invalidate all 7 live MFD Main widgets (0x0C821DB0) + footer_w on HMI_menu
// Safe no-op when mfd_main_on == 0!
.align 2
mon_inval_main_widgets:
mov.l mn_cc_st_va,r1
mov.l @(0x38,r1),r0           // mfd_main_on?
tst r0,r0
bt mn_imw_ret
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r1,r9                     // MON_STATE
mov.l mn_cc_wtbl,r8           // 0x0C821DB0 (7 entries, stride 12)
mov #0x7,r2
mn_imw_lp:
mov.l @r8,r4
add #0x0C,r8
tst r4,r4
bt mn_imw_nx
mov.l r2,@-r15
mov.l mn_cc_inval,r1          // 0x08A9A59C
jsr @r1
nop
mov.l @r15+,r2
mn_imw_nx:
dt r2
bf mn_imw_lp
mov.l @(0x30,r9),r4           // footer_w
tst r4,r4
bt mn_imw_dn
mov.l mn_cc_inval,r1
jsr @r1
nop
mn_imw_dn:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
mn_imw_ret:
rts
nop

.align 2
mn_cc_pv_off:
.word 0x03C0
.align 4
mn_cc_st_va:
.long 0x0A00C500
mn_cc_hb_ptr:
.long 0x0ECCD640
mn_cc_pda_off:
.long 0x00005384
mn_cc_wtbl:
.long 0x0C821DB0
mn_cc_inval:
.long 0x08A9A59C

// ---------------------------------------------------------------------------
// 6. 50 Hz Background Engine: mfd_mon_tick_20ms(r4=now_tick, r5=MFS1) -> r0=0
//    Runs on HDLMFD_Task (zero FPU, zero file I/O, zero GDI calls!).
// ---------------------------------------------------------------------------
.align 2
mfd_mon_tick_20ms:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l mn_tk_st_va0,r8         // r8 = MON_STATE
mov.l @(0x04,r8),r0           // installed?
tst r0,r0
bt mn_tk_done_near
mov.l mn_tk_hb_ptr0,r1
mov.l @r1,r9                  // r9 = heap_buf
tst r9,r9
bt mn_tk_done_near

// Increment tick_counter
mov.l @(0x3C,r8),r0
add #0x1,r0
mov.l r0,@(0x3C,r8)

// Decrement reset_flash_ticks (1.5s "PEAKS RESET" footer banner); bump footer_dirty_rev on expiry
mov #0x08,r0
shll8 r0
add #0x14,r0                  // 0x0814 reset_flash_ticks
mov.l @(r0,r8),r1
tst r1,r1
bt mn_tk_chk_pp
add #-0x1,r1
mov.l r1,@(r0,r8)
tst r1,r1
bf mn_tk_chk_pp
mov.l @(0x28,r8),r1
add #0x1,r1
mov.l r1,@(0x28,r8)           // footer_dirty_rev++

mn_tk_chk_pp:
// Reset per-tick global warning/beep flags (MON_STATE + 0x81C: bit0=any_warn, bit1=once_trig)
mov #0x08,r0
shll8 r0
add #0x1C,r0
mov #0x0,r1
mov.l r1,@(r0,r8)

// Scan all valid parameters cid = 2..55
mov #0x2,r10                  // r10 = cid
mn_tk_loop:
mov #0x38,r0                  // 56
cmp/hs r0,r10
bf mn_tk_in_rng
bra mn_tk_beep_glob
nop
mn_tk_in_rng:

// Check view_meta[cid] populated (vm.cid == cid)
mov r10,r11
shll2 r11
shll2 r11
shll r11                      // cid * 32
mov.l mn_tk_vm_off0,r0        // 0x4640
add r9,r0
add r0,r11                    // r11 = &view_meta[cid]
mov.b @(0x00,r11),r0
extu.b r0,r0
cmp/eq r10,r0
bt mn_tk_vm_ok
bra mn_tk_next
nop
mn_tk_vm_ok:

// Read raw value & valid flag for cid (r10) -> r0=scaled_val, r1=valid (0/1)
mov r10,r4
mov r11,r5
mov r9,r6
bsr mon_read_cid_val
nop
mov r0,r12                    // r12 = scaled_val
mov r1,r13                    // r13 = valid (0/1)

// Store cur_val[cid] (+0x280) and cur_valid[cid] (+0x380)
mov r10,r2
shll2 r2
mov.w mn_tk_cv_top,r0         // 0x0280
add r8,r0
mov.l r12,@(r0,r2)
mov.w mn_tk_cval_top,r0       // 0x0380
add r8,r0
mov r13,r1
mov.b r1,@(r0,r10)

// If offline (valid == 0): clear warn_active, warn_streak, offpage_qual, ok_streak; leave peak alone
tst r13,r13
bf mn_tk_online
mov.w mn_tk_wa_top,r0         // 0x0400
add r8,r0
mov #0x0,r1
mov.b r1,@(r0,r10)
mov.w mn_tk_oks_top,r0        // 0x0480
add r8,r0
mov.b r1,@(r0,r10)
mov.w mn_tk_opq_top,r0        // 0x07C0
add r8,r0
mov.b r1,@(r0,r10)
mov.w mn_tk_ws_top,r0         // 0x0740
add r8,r0
mov r10,r2
shll r2
mov.w r1,@(r0,r2)
bra mn_tk_next
nop

mn_tk_done_near:
bra mn_tk_done
nop
.align 2
mn_tk_cv_top:
.word 0x0280
mn_tk_cval_top:
.word 0x0380
mn_tk_wa_top:
.word 0x0400
mn_tk_oks_top:
.word 0x0480
mn_tk_ws_top:
.word 0x0740
mn_tk_opq_top:
.word 0x07C0

mn_tk_online:
// --- A. Peak Hold update (skip discrete enum formats: MAP=5, GEAR=8) ---
mov.l @(0x18,r8),r14          // peak_hold_mode (0=OFF, 1=Session, 2=5s Decay)
tst r14,r14
bt mn_tk_warn_eval
mov.b @(0x01,r11),r0          // vm.fmt
extu.b r0,r0
cmp/eq #0x5,r0                // DIAL_FMT_MAP (M1..M5)
bt mn_tk_warn_eval
cmp/eq #0x8,r0                // DIAL_FMT_GEAR
bt mn_tk_warn_eval

mov.w mn_tk_pv_off0,r0        // 0x03C0
add r8,r0
mov.b @(r0,r10),r1            // peak_valid[cid]
mov r10,r2
shll2 r2
mov.w mn_tk_phi_off0,r3       // 0x0080
add r8,r3
mov.w mn_tk_plo_off0,r4       // 0x0180
add r8,r4
mov r10,r5
shll r5
mov.w mn_tk_page_off0,r6      // 0x04C0
add r8,r6                     // r6 + r5 = &peak_age[cid]

tst r1,r1
bt mn_tk_pk_init

// Check 5s decay (peak_hold_mode == 2 && peak_age >= 250)
mov #0x2,r7
cmp/eq r7,r14
bf mn_tk_pk_cmp
mov r6,r7
add r5,r7
mov.w @r7,r0
extu.w r0,r0
add #0x1,r0
mov.w r0,@r7
mov.w mn_tk_250_0,r1
cmp/hs r1,r0
bf mn_tk_pk_cmp
// Expired 5s decay -> snap peak to current; mark perf_cache.dirty_all = 1 ONLY if peak actually moved! (A7)
mov r2,r0                     // cid * 4
mov.l @(r0,r3),r1             // peak_hi[cid]
cmp/eq r12,r1
bf mn_tk_dk_dirty
mov.l @(r0,r4),r1             // peak_lo[cid]
cmp/eq r12,r1
bt mn_tk_pk_init              // static sensor -> skip dirty_all!
mn_tk_dk_dirty:
mov.l mn_tk_pcda_off0,r0      // 0x5384
mov #0x1,r1
mov.l r1,@(r0,r9)             // heap_buf->perf_cache.dirty_all = 1
bra mn_tk_pk_init
nop

mn_tk_pk_cmp:
// Update peak_hi if cur_val > peak_hi (r3=&peak_hi[0], r4=&peak_lo[0], r2=cid*4)
mov r2,r0
mov.l @(r0,r3),r1
cmp/gt r1,r12
bf mn_tk_pk_lo
mov.l r12,@(r0,r3)
mov r6,r7
add r5,r7
mov #0x0,r1
mov.w r1,@r7                  // reset peak_age = 0
mn_tk_pk_lo:
// Update peak_lo if cur_val < peak_lo
mov r2,r0
mov.l @(r0,r4),r1
cmp/gt r12,r1
bf mn_tk_warn_eval
mov.l r12,@(r0,r4)
mov r6,r7
add r5,r7
mov #0x0,r1
mov.w r1,@r7
bra mn_tk_warn_eval
nop

mn_tk_pk_init:
mov r2,r0
mov.l r12,@(r0,r3)            // peak_hi = cur_val
mov.l r12,@(r0,r4)            // peak_lo = cur_val
mov.w mn_tk_pv_off0,r0
add r8,r0
mov #0x1,r1
mov.b r1,@(r0,r10)            // peak_valid = 1
mov r6,r7
add r5,r7
mov #0x0,r0
mov.w r0,@r7                  // peak_age = 0

// --- B. Warning evaluation (from TOML view_meta warn_low / warn_high) ---
mn_tk_warn_eval:
mov #0x0,r14                  // r14 = new warn state (0=ok, 1=high, 2=low)
mov.l @(0x10,r8),r0           // gauge_warnings == 1?
tst r0,r0
bt mn_tk_w_store

mov.b @(0x03,r11),r0          // vm.flags
tst #0x2,r0                   // VM_FLAG_WARN_HIGH?
bt mn_tk_chk_wlo
mov.l @(0x14,r11),r1          // vm.warn_high
cmp/ge r1,r12                 // val >= warn_high?
bf mn_tk_chk_wlo
mov #0x1,r14
bra mn_tk_w_store
nop

mn_tk_chk_wlo:
mov.b @(0x03,r11),r0
tst #0x1,r0                   // VM_FLAG_WARN_LOW?
bt mn_tk_w_store
mov.l @(0x10,r11),r1          // vm.warn_low
cmp/gt r1,r12                 // val > warn_low?
bt mn_tk_w_store
mov #0x2,r14

mn_tk_w_store:
mov.w mn_tk_wa_off0,r0        // 0x0400
add r8,r0
mov r14,r1
mov.b r1,@(r0,r10)            // warn_active[cid] = r14

// Hysteresis & Beep logic
mov.w mn_tk_barm_off0,r2      // 0x0440
add r8,r2                     // beep_armed[cid]
mov.w mn_tk_oks_off0,r3       // 0x0480
add r8,r3                     // ok_streak[cid]
mov r10,r5
shll r5
mov.w mn_tk_bcd_off0,r6       // 0x0540
add r8,r6
add r5,r6                     // &beep_cd[cid]

tst r14,r14
bf mn_tk_w_is_on

// OK state (A5):
//   - Immediately clear offpage_qual[cid] = 0 so red footer NEVER shows a normal live value!
//   - Pull warn_streak[cid] back to <= 225 (0.5s re-qualify margin) to prevent 25-50 Hz footer
//     strobing on 1-LSB threshold jitter while still re-qualifying quickly after a <2s OK dip!
//   - Increment ok_streak up to 255:
//     * >= 25 ticks (0.5s): re-arm beep
//     * >= 100 ticks (2.0s): clear warn_streak[cid] = 0
mov.w mn_tk_opq_off0,r0       // 0x07C0
add r8,r0
mov #0x0,r5
mov.b r5,@(r0,r10)            // offpage_qual[cid] = 0 immediately!
mov.w mn_tk_ws_off0,r0        // 0x0740
add r8,r0
mov r10,r5
shll r5
mov.w @(r0,r5),r4
extu.w r4,r4
mov #-0x1F,r1
extu.b r1,r1                  // 225 (250 - 25 ticks = 0.5s anti-strobe margin)
cmp/hi r1,r4
bf mn_tk_ok_inc
mov.w r1,@(r0,r5)             // clamp warn_streak = 225
mn_tk_ok_inc:

mov r10,r0
mov.b @(r0,r3),r4
extu.b r4,r4
mov #-0x1,r1
extu.b r1,r1
cmp/hs r1,r4
bt mn_tk_ok_chk
add #0x1,r4
mov.b r4,@(r0,r3)
mn_tk_ok_chk:
mov #0x19,r1                  // 25 ticks = 0.5s
cmp/hs r1,r4
bf mn_tk_next
// Re-arm beep
mov r10,r0
mov #0x1,r5
mov.b r5,@(r0,r2)             // beep_armed = 1
mov #0x0,r5
mov.w r5,@r6                  // beep_cd = 0
// Release hysteresis on warn_streak: clear warn_streak after 100 ticks (2.0s) continuous OK
mov #0x64,r1                  // 100
cmp/hs r1,r4
bf mn_tk_next
mov.w mn_tk_ws_off0,r0        // 0x0740
add r8,r0
mov r10,r5
shll r5
mov #0x0,r4
mov.w r4,@(r0,r5)             // warn_streak[cid] = 0
bra mn_tk_next
nop

mn_tk_w_is_on:
mov r10,r0
mov #0x0,r4
mov.b r4,@(r0,r3)             // ok_streak = 0

// Sustain gate for off-page footer: increment warn_streak[cid] (u16),
// qualify immediately on cid==41 (KNOCK CNT) or after >= 250 ticks (5.0s)!
mov.w mn_tk_ws_off0,r0        // 0x0740
add r8,r0
mov r10,r5
shll r5
mov.w @(r0,r5),r4
extu.w r4,r4
mov.w mn_tk_ffff,r7
extu.w r7,r7
cmp/eq r7,r4
bt mn_tk_ws_chk
add #0x1,r4
mov.w r4,@(r0,r5)
mn_tk_ws_chk:
mov #0x29,r7                  // cid 41 = KNOCK CNT (instant qualification!)
cmp/eq r7,r10
bt mn_tk_qual_set
mov.w mn_tk_250_0,r7          // 250 ticks = 5.0s sustain gate
cmp/hs r7,r4
bf mn_tk_beep_chk
mn_tk_qual_set:
mov.w mn_tk_opq_off0,r0       // 0x07C0
add r8,r0
mov #0x1,r7
mov.b r7,@(r0,r10)            // offpage_qual[cid] = 1

mn_tk_beep_chk:
// Record global any_warn (bit 0) and once_trig (bit 1 if freshly entering warning while armed)
mov #0x08,r0
shll8 r0
add #0x1C,r0                  // MON_STATE + 0x81C (tick_warn_flags)
mov.l @(r0,r8),r0
or #0x01,r0                   // any_warn = 1
mov r0,r7
mov r10,r0
mov.b @(r0,r2),r4             // beep_armed[cid]?
tst r4,r4
bt mn_tk_bflg_st
mov #0x0,r4
mov.b r4,@(r0,r2)             // disarm cid until 0.5s continuous OK
mov r7,r0
or #0x02,r0                   // once_trig = 1
mov r0,r7
mn_tk_bflg_st:
mov #0x08,r0
shll8 r0
add #0x1C,r0
mov.l r7,@(r0,r8)

mn_tk_next:
bra mn_tk_loop
add #0x1,r10

// --- B2. Global Unified Beep Metronome (zero burst / zero 5s silence gap!) ---
//   mode 0 (OFF):    silent, reset global_beep_cd = 0
//   mode 1 (Once):   fire on once_trig with 0.24s (12-tick) anti-burst guard
//   mode 2 (Repeat): steady continuous metronome every 0.40s (20 ticks) while any_warn != 0!
mn_tk_beep_glob:
mov #0x08,r0
shll8 r0
add #0x18,r0                  // 0x0818 global_beep_cd
mov.l @(r0,r8),r1             // cd
tst r1,r1
bt mn_tk_bg_mode
add #-0x1,r1
mov.l r1,@(r0,r8)
mn_tk_bg_mode:
mov.l @(0x14,r8),r2           // warn_beep_mode (0/1/2)
tst r2,r2
bt mn_tk_bg_clr
mov #0x08,r0
shll8 r0
add #0x1C,r0                  // 0x081C tick_warn_flags
mov.l @(r0,r8),r3
mov #0x02,r0
cmp/eq r0,r2
bt mn_tk_bg_rep
// mode 1 (Once): check once_trig (bit 1) && cd == 0
mov r3,r0
tst #0x02,r0
bt mn_tk_tables
tst r1,r1
bf mn_tk_tables
mov #0x0C,r1                  // 12 ticks = 0.24s anti-burst guard
bra mn_tk_bg_fire
nop
mn_tk_bg_rep:
// mode 2 (Repeat): steady 0.40s (20-tick) continuous beep while any_warn (bit 0) != 0!
mov r3,r0
tst #0x01,r0
bt mn_tk_bg_clr               // all warnings cleared -> stop immediately & reset cd = 0
tst r1,r1
bf mn_tk_tables
mov #0x14,r1                  // 20 ticks = 0.40s steady metronome!
mn_tk_bg_fire:
mov #0x08,r0
shll8 r0
add #0x18,r0
mov.l r1,@(r0,r8)             // save new global_beep_cd
mov #0x1,r0
mov.l r0,@(0x1C,r8)           // beep_req = 1
bra mn_tk_tables
nop
mn_tk_bg_clr:
mov #0x08,r0
shll8 r0
add #0x18,r0
mov #0x0,r1
mov.l r1,@(r0,r8)
bra mn_tk_tables
nop

.align 2
mn_tk_phi_off0:
.word 0x0080
mn_tk_plo_off0:
.word 0x0180
mn_tk_cv_off0:
.word 0x0280
mn_tk_cval_off0:
.word 0x0380
mn_tk_pv_off0:
.word 0x03C0
mn_tk_wa_off0:
.word 0x0400
mn_tk_barm_off0:
.word 0x0440
mn_tk_oks_off0:
.word 0x0480
mn_tk_page_off0:
.word 0x04C0
mn_tk_bcd_off0:
.word 0x0540
mn_tk_ws_off0:
.word 0x0740
mn_tk_opq_off0:
.word 0x07C0
mn_tk_rfl_off0:
.word 0x0814
mn_tk_ppk_off0:
.word 0x0818
mn_tk_250_0:
.word 0x00FA
mn_tk_ffff:
.word 0xFFFF
.align 4
mn_tk_st_va0:
.long 0x0A00C500
mn_tk_hb_ptr0:
.long 0x0ECCD640
mn_tk_vm_off0:
.long 0x00004640
mn_tk_pcda_off0:
.long 0x00005384

// --- C. Publish per-table dirty hashes to EXT_INPUT_VALUE[27..30] (cid 60..63) ---
mn_tk_tables:
mov #0x0,r10                  // tbl = 0..3
mn_tk_tl:
mov r10,r2
add r2,r2
add r10,r2
add r2,r2                     // tbl * 6
add #0x50,r2
add r8,r2                     // &tables[tbl][0]
mov #0x70,r0
mov.l @(r0,r8),r12            // seed hash with tbl_dirty_rev
mov #0x7C,r0
mov.l @(r0,r8),r0             // peak_view_mode (0=LIVE, 1=MAX, 2=MIN)
shll8 r0
xor r0,r12
mov.l @(0x10,r8),r0
xor r0,r12
mov #0x6,r6
mn_tk_th:
mov.b @r2+,r11                // row_cid
extu.b r11,r11
shll r12
xor r11,r12
tst r11,r11
bt mn_tk_thn
mov #0x38,r0
cmp/hs r0,r11
bt mn_tk_thn
mov r11,r3
shll2 r3
mov #0x7C,r0
mov.l @(r0,r8),r0             // peak_view_mode (0=LIVE, 1=MAX, 2=MIN)
tst r0,r0
bf mn_tk_th_pk
mov.w mn_tk_cv_off,r0
add r8,r0
mov.l @(r0,r3),r4             // cur_val[row_cid] (LIVE only!)
xor r4,r12
mov.w mn_tk_cval_off,r0
add r8,r0
mov.b @(r0,r11),r4
shll8 r4
xor r4,r12
mov.w mn_tk_wa_off,r0
add r8,r0
mov.b @(r0,r11),r4
shll2 r4
xor r4,r12
bra mn_tk_thn
nop
mn_tk_th_pk:
mov.w mn_tk_phi_off,r0
add r8,r0
mov.l @(r0,r3),r4             // peak_hi[row_cid]
xor r4,r12
mov.w mn_tk_plo_off,r0
add r8,r0
mov.l @(r0,r3),r4             // peak_lo[row_cid]
xor r4,r12
mov.w mn_tk_pv_off,r0
add r8,r0
mov.b @(r0,r11),r4
shll2 r4
xor r4,r12
mn_tk_thn:
dt r6
bf mn_tk_th

// Write hash to EXT_INPUT_VALUE[26 + tbl] = heap_buf + 0x4200 + (26 + tbl)*12 (cid 60..63 - 34)
mov r10,r3
add #0x1A,r3                  // 26 + tbl (EXT_INPUT_VALUE base is cid 34!)
mov #0x0C,r4
mulu.w r4,r3
sts MACL,r3
mov.l mn_tk_eiv_off,r0        // 0x4200
add r9,r0
add r0,r3
mov.l r12,@(0x04,r3)          // value0 = table visual hash
mov #0x0,r0
mov.l r0,@(0x08,r3)           // value1 = 0
mov #0x2,r0
mov.l r0,@(0x00,r3)           // mode = 2 (Input Value active!)

add #0x1,r10
mov #0x4,r0
cmp/eq r0,r10
bf mn_tk_tl

// --- D. Off-page global warning carousel (sustained >=5s / instant knock, 3s rotate) ---
mov #0x0,r12                  // selected offpage_cid = 0
mov #0x0,r13                  // selected offpage_val = 0
mov #0x0,r14                  // offpage_count = 0
mov.l @(0x10,r8),r0           // gauge_warnings == 1?
tst r0,r0
bt mn_tk_fp_empty

// Collect all cid = 2..55 with offpage_qual[cid] != 0 AND NOT visible on current page
mov #0x2,r10
mn_tk_op_l:
mov #0x38,r0
cmp/hs r0,r10
bt mn_tk_op_sel
mov.w mn_tk_opq_off,r0        // 0x07C0
add r8,r0
mov.b @(r0,r10),r1
tst r1,r1
bt mn_tk_op_n
// Check if r10 is visible on current scene (direct PAL slot OR inside a visible Table 60..63!)
mov r10,r4
mov r8,r5
bsr mon_is_cid_visible
nop
tst r0,r0
bf mn_tk_op_n
// Append r10 to offpage_list[r14] (MON_STATE + 0x820)
mov.w mn_tk_opl_off,r0        // 0x0820
add r8,r0
mov r10,r1
mov.b r1,@(r0,r14)
add #0x1,r14
mn_tk_op_n:
bra mn_tk_op_l
add #0x1,r10

mn_tk_op_sel:
tst r14,r14
bt mn_tk_fp_empty

// Store offpage_count (+0x800)
mov.w mn_tk_opc_off,r0        // 0x0800
mov.l r14,@(r0,r8)

// Load & clamp offpage_idx (+0x804)
mov.w mn_tk_opi_off,r0        // 0x0804
mov.l @(r0,r8),r1
cmp/hs r14,r1
bf mn_tk_op_rot
mov #0x0,r1
mov.l r1,@(r0,r8)
mov.w mn_tk_opr_off,r0        // 0x0808
mov #0x0,r2
mov.l r2,@(r0,r8)

mn_tk_op_rot:
// If offpage_count >= 2: rotate every 150 ticks (3.0s)
mov #0x2,r2
cmp/hs r2,r14
bf mn_tk_op_pick
mov.w mn_tk_opr_off,r0        // 0x0808
mov.l @(r0,r8),r2
add #0x1,r2
mov.w mn_tk_150,r3            // 150 ticks = 3.0s
cmp/hs r3,r2
bf mn_tk_op_rsave
mov #0x0,r2
add #0x1,r1
cmp/hs r14,r1
bf mn_tk_op_isave
mov #0x0,r1
mn_tk_op_isave:
mov.w mn_tk_opi_off,r0
mov.l r1,@(r0,r8)
mov.w mn_tk_opr_off,r0
mn_tk_op_rsave:
mov.l r2,@(r0,r8)

mn_tk_op_pick:
// r1 = offpage_idx (< r14) -> fetch cid from offpage_list[r1]
mov.w mn_tk_opl_off,r0        // 0x0820
add r8,r0
mov.b @(r0,r1),r12
extu.b r12,r12
mov r12,r2
shll2 r2
mov.w mn_tk_cv_off,r0
add r8,r0
mov.l @(r0,r2),r13            // offpage_val = cur_val[cid]
bra mn_tk_fp_pub
nop

mn_tk_fp_empty:
mov #0x0,r1
mov.w mn_tk_opc_off,r0
mov.l r1,@(r0,r8)             // offpage_count = 0
mov.w mn_tk_opi_off,r0
mov.l r1,@(r0,r8)             // offpage_idx = 0
mov.w mn_tk_opr_off,r0
mov.l r1,@(r0,r8)             // offpage_rot_ticks = 0

mn_tk_fp_pub:
mov.l r12,@(0x20,r8)          // offpage_cid
mov.l r13,@(0x24,r8)          // offpage_val
// Immediate footer_dirty_rev++ if offpage_cid, offpage_idx, or offpage_count changed;
// throttle value-only changes to ~6.25 Hz (tick_count & 7 == 0) to save HMI_menu CPU! (B1)
mov #0x68,r0
mov.l @(r0,r8),r2
cmp/eq r12,r2
bf mn_tk_fp_bump
mov.w mn_tk_opi_off,r0
mov.l @(r0,r8),r2
mov.w mn_tk_oli_off,r0        // 0x080C
mov.l @(r0,r8),r3
cmp/eq r2,r3
bf mn_tk_fp_bump
mov.w mn_tk_opc_off,r0
mov.l @(r0,r8),r2
mov.w mn_tk_olc_off,r0        // 0x0810
mov.l @(r0,r8),r3
cmp/eq r2,r3
bf mn_tk_fp_bump
mov #0x6C,r0
mov.l @(r0,r8),r2
cmp/eq r13,r2
bt mn_tk_done
mov.l @(0x3C,r8),r0           // tick_count
tst #0x07,r0
bf mn_tk_done

mn_tk_fp_bump:
mov #0x68,r0
mov.l r12,@(r0,r8)
mov #0x6C,r0
mov.l r13,@(r0,r8)
mov.w mn_tk_opi_off,r0
mov.l @(r0,r8),r2
mov.w mn_tk_oli_off,r0
mov.l r2,@(r0,r8)
mov.w mn_tk_opc_off,r0
mov.l @(r0,r8),r2
mov.w mn_tk_olc_off,r0
mov.l r2,@(r0,r8)
mov.l @(0x28,r8),r0
add #0x1,r0
mov.l r0,@(0x28,r8)           // footer_dirty_rev++

mn_tk_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
mn_tk_phi_off:
.word 0x0080
mn_tk_plo_off:
.word 0x0180
mn_tk_cv_off:
.word 0x0280
mn_tk_cval_off:
.word 0x0380
mn_tk_pv_off:
.word 0x03C0
mn_tk_wa_off:
.word 0x0400
mn_tk_opq_off:
.word 0x07C0
mn_tk_opc_off:
.word 0x0800
mn_tk_opi_off:
.word 0x0804
mn_tk_opr_off:
.word 0x0808
mn_tk_oli_off:
.word 0x080C
mn_tk_olc_off:
.word 0x0810
mn_tk_opl_off:
.word 0x0820
mn_tk_150:
.word 0x0096                  // 150 ticks = 3.0s carousel period
.align 4
mn_tk_st_va:
.long 0x0A00C500
mn_tk_hb_ptr:
.long 0x0ECCD640
mn_tk_vm_off:
.long 0x00004640
mn_tk_eiv_off:
.long 0x00004200

// ---------------------------------------------------------------------------
// 6b. Helper: mon_is_cid_visible(r4=cid, r5=MON_STATE) -> r0 = 1 if visible on bound_scene
//     Uses pb_state.bound_scene (heap_buf + 0x4594, fallback CUR_SCENE) and skips
//     hidden slots 1, 2, 4, 5 on 1+2 pages (pal[0] != 0)! (A2)
// ---------------------------------------------------------------------------
.align 2
mon_is_cid_visible:
mov.l mn_iv_hb_ptr,r1         // 0x0ECCD640
mov.l @r1,r1
tst r1,r1
bt mn_iv_fb_sc
mov.l mn_iv_bs_off,r0         // 0x4594 (pb_state.bound_scene)
mov.l @(r0,r1),r0
tst r0,r0
bf mn_iv_pos
mn_iv_fb_sc:
mov.l mn_iv_sc_va,r1          // 0x0A171788 (cur_scene fallback)
mov.l @r1,r0
cmp/pz r0
bt mn_iv_pos
neg r0,r0
mn_iv_pos:
cmp/pl r0
bf mn_iv_no
mov #0x0B,r1
cmp/hi r1,r0
bt mn_iv_no
add #-0x1,r0
mov #0x1C,r1                  // 7 * 4
mulu.w r1,r0
sts MACL,r0
mov.l mn_iv_pal_va,r2         // 0x0C821DFC
add r0,r2                     // &PAL[sc-1][0]
mov.l @r2,r0                  // pal[0]: != 0 means 1+2 layout (visible slots: 0, 3, 6 only!)
tst r0,r0
movt r7                       // r7 = 1 if 6-small (pal[0] == 0), 0 if 1+2 (pal[0] != 0)
mov #0x0,r3                   // slot_idx = 0..6
mn_iv_sl:
mov.l @r2+,r1                 // slot_cid
// On 1+2 layout (r7 == 0), skip hidden slots 1, 2, 4, 5!
tst r7,r7
bf mn_iv_chk_sl
tst r3,r3
bt mn_iv_chk_sl               // slot 0 visible
mov #0x3,r0
cmp/eq r0,r3
bt mn_iv_chk_sl               // slot 3 visible
mov #0x6,r0
cmp/eq r0,r3
bf mn_iv_sn                   // slots 1, 2, 4, 5 hidden!
mn_iv_chk_sl:
cmp/eq r4,r1
bt mn_iv_yes
// If slot_cid is Table 60..63, check its 6 rows (or 4 rows for small slot_idx > 0)
mov #0x3C,r6
cmp/hs r6,r1
bf mn_iv_sn
mov #0x40,r6
cmp/hs r6,r1
bt mn_iv_sn
add #-0x3C,r1                 // tbl 0..3
mov r1,r6
add r1,r1
add r6,r1
add r1,r1                     // tbl * 6
add #0x50,r1
add r5,r1
mov #0x6,r6
tst r3,r3                     // slot 0 = Big (6 rows), else Small (4 rows)
bt mn_iv_tl
mov #0x4,r6
mn_iv_tl:
mov.b @r1+,r0
extu.b r0,r0
cmp/eq r4,r0
bt mn_iv_yes
dt r6
bf mn_iv_tl
mn_iv_sn:
add #0x1,r3
mov #0x7,r0
cmp/eq r0,r3
bf mn_iv_sl
mn_iv_no:
rts
mov #0x0,r0
mn_iv_yes:
rts
mov #0x1,r0

.align 4
mn_iv_hb_ptr:
.long 0x0ECCD640
mn_iv_bs_off:
.long 0x00004594
mn_iv_sc_va:
.long 0x0A171788
mn_iv_pal_va:
.long 0x0C821DFC

// ---------------------------------------------------------------------------
// 6c. Helper: mon_read_cid_val(r4=cid, r5=vm_ptr, r6=heap_buf)
//     -> r0 = scaled display s32, r1 = valid (1=ok, 0=offline/invalid)
//     Reads INPUT_VALUE[cid] (cid < 33) or EXT_INPUT_VALUE[cid-34] (cid >= 34).
//     cid == 33 is Blank (returns invalid). Rejects VM_FLAG_GRAPH_F32_PTR (bit 2).
//     Unpacks SLOT_KIND_PACKED_PAIR ((value0<<16)|(value1&0xFFFF)) for both
//     VM_FLAG_SPEED_CENTI (bit 3, then rounds / 100 matching MFDM v6_pb_read_val)
//     and DIAL_FMT_GEAR (vm.fmt == 8, raw 32-bit R35 gear word for mon_fmt_val).
// ---------------------------------------------------------------------------
.align 2
mon_read_cid_val:
sts.l PR,@-r15
mov #0x21,r0                  // 33 (Blank)
cmp/eq r0,r4
bt mn_rc_inv
mov #0x22,r0                  // 34 (EXT_INPUT_VALUE[0])
cmp/hs r0,r4
bt mn_rc_ext
// cid < 33 -> INPUT_VALUE @ 0x0A1709E0 + cid*12
mov #0x0C,r1
mulu.w r1,r4
sts MACL,r0
mov.l mn_rc_iv_va,r2          // 0x0A1709E0
add r0,r2
bra mn_rc_rd
nop
mn_rc_ext:
// cid >= 34 -> EXT_INPUT_VALUE @ heap_buf + 0x4200 + (cid-34)*12
mov r4,r0
add #-0x22,r0
mov #0x0C,r1
mulu.w r1,r0
sts MACL,r0
mov.l mn_rc_eiv_off,r2        // 0x4200
add r6,r2
add r0,r2
mn_rc_rd:
mov.l @(0x00,r2),r0           // mode: 2 = Input Value active (0 = offline/disabled)
cmp/eq #0x2,r0
bf mn_rc_inv
mov.l @(0x04,r2),r4           // raw value0
// Check invalid sentinel 0x80000000
mov.l mn_rc_invs,r1
cmp/eq r1,r4
bt mn_rc_inv
// Reject VM_FLAG_GRAPH_F32_PTR (bit 2 = 0x04: value0 is a float32* ring ptr, not scalar!)
mov.b @(0x03,r5),r0
tst #0x04,r0
bf mn_rc_inv
// Unpack SLOT_KIND_PACKED_PAIR for VM_FLAG_SPEED_CENTI (bit 3) and DIAL_FMT_GEAR (vm.fmt == 8)
mov r0,r3                     // save vm.flags
tst #0x08,r0
bf mn_rc_unpack
mov.b @(0x01,r5),r0           // vm.fmt
cmp/eq #0x8,r0                // DIAL_FMT_GEAR?
bf mn_rc_nodiv
mn_rc_unpack:
mov.l @(0x08,r2),r1           // value1 (low 16 bits)
extu.w r1,r1
shll16 r4
or r1,r4                      // 32-bit (value0<<16)|(value1&0xFFFF)
mov r3,r0
tst #0x08,r0                  // VM_FLAG_SPEED_CENTI -> round(/100); DIAL_FMT_GEAR -> raw word
bt mn_rc_nodiv
cmp/pz r4
bt mn_rc_spos
neg r4,r4
add #0x32,r4                  // +50 nearest rounding
mov #0x64,r5                  // 100
bsr mon_udiv32
nop
neg r0,r0
mov r0,r4
bra mn_rc_nodiv
nop
mn_rc_spos:
add #0x32,r4                  // +50 nearest rounding
mov #0x64,r5                  // 100
bsr mon_udiv32
nop
mov r0,r4
mn_rc_nodiv:
mov r4,r0
mov #0x1,r1
lds.l @r15+,PR
rts
nop
mn_rc_inv:
mov #0x0,r0
mov #0x0,r1
lds.l @r15+,PR
rts
nop

// Signed 32-bit division: r0 = (s32)r4 / (u32)r5 (r5 > 0)
.align 2
mon_sdiv32:
sts.l PR,@-r15
cmp/pz r4
bt mn_sd_pos
neg r4,r4
bsr mon_udiv32
nop
neg r0,r0
lds.l @r15+,PR
rts
nop
mn_sd_pos:
bsr mon_udiv32
nop
lds.l @r15+,PR
rts
nop

// Unsigned 32-bit division: r0 = (u32)r4 / (u32)r5, r1 = remainder
.align 2
mon_udiv32:
tst r5,r5
bt mn_ud_z
mov #0x0,r0                   // quotient
mov #0x0,r1                   // remainder
mov #0x20,r2                  // 32 bits
mn_ud_l:
shll r4                       // MSB -> T
rotcl r1                      // rem = (rem << 1) | T
shll r0
cmp/hs r5,r1
bf mn_ud_n
sub r5,r1
add #0x1,r0
mn_ud_n:
dt r2
bf mn_ud_l
rts
nop
mn_ud_z:
mov #0x0,r0
rts
mov #0x0,r1

.align 4
mn_rc_iv_va:
.long 0x0A1709E0
mn_rc_eiv_off:
.long 0x00004200
mn_rc_invs:
.long 0x80000000

// ---------------------------------------------------------------------------
// 7. Value Formatter: mon_fmt_val(r4=dst, r5=val, r6=fmt, r7=valid) -> r0=len
//    Handles: 0/1/7=int, 2=dec1, 3=dec2, 4=signed_int, 5=map(M1..M5), 8=gear
//    If valid == 0 -> writes "---"
// ---------------------------------------------------------------------------
.align 2
mon_fmt_val:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                     // dst start
mov r4,r9                     // cursor
mov r5,r10                    // val

tst r7,r7
bf mn_fv_ok
mov #0x2D,r0                  // '-'
mov.b r0,@r9
add #0x1,r9
mov.b r0,@r9
add #0x1,r9
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop

mn_fv_ok:
// fmt == 5: Active Map ("M1".."M5")
mov r6,r0
cmp/eq #0x5,r0
bf mn_fv_c8
mov #0x4D,r0                  // 'M'
mov.b r0,@r9
add #0x1,r9
mov r10,r4
mov r9,r5
bsr mon_append_u32
nop
mov r0,r9
bra mn_fv_term
nop

// fmt == 8: Gear Position (R35 word: g = (val >> 22) & 0x7F;
//   low 6 bits: 7=P, 8=R, 9=N, 1..6=D1..D6 (bit 6 set) or M1..M6 (bit 6 clear),
//   0 + bit 6 set = D, otherwise '-')
mn_fv_c8:
cmp/eq #0x8,r0
bf mn_fv_num
mov r10,r1
shlr16 r1
shlr2 r1
shlr2 r1
shlr2 r1
mov r1,r2
mov #0x3F,r0
and r0,r1                     // r1 = low 6 bits (1..6, 7=P, 8=R, 9=N)
mov #0x40,r0
and r0,r2                     // r2 = Auto D bit (0x40)
mov r1,r0
cmp/eq #0x7,r0
bt mn_fv_gp
cmp/eq #0x8,r0
bt mn_fv_gr
cmp/eq #0x9,r0
bt mn_fv_gn
tst r1,r1
bt mn_fv_gd_only
mov #0x6,r0
cmp/hi r0,r1
bt mn_fv_gdash
tst r2,r2
bf mn_fv_gauto
mov #0x4D,r0                  // 'M'
bra mn_fv_g2ch
nop
mn_fv_gauto:
mov #0x44,r0                  // 'D'
mn_fv_g2ch:
mov.b r0,@r9
add #0x1,r9
mov r1,r0
add #0x30,r0                  // '1'..'6'
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop
mn_fv_gd_only:
tst r2,r2
bt mn_fv_gdash
mov #0x44,r0                  // 'D'
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop
mn_fv_gp:
mov #0x50,r0                  // 'P'
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop
mn_fv_gr:
mov #0x52,r0                  // 'R'
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop
mn_fv_gn:
mov #0x4E,r0                  // 'N'
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop
mn_fv_gdash:
mov #0x2D,r0                  // '-'
mov.b r0,@r9
add #0x1,r9
bra mn_fv_term
nop

mn_fv_num:
// Sign handling: negative -> '-', fmt==4 && >0 -> '+'
cmp/pz r10
bt mn_fv_pos
mov #0x2D,r0                  // '-'
mov.b r0,@r9
add #0x1,r9
neg r10,r10
bra mn_fv_mag
nop
mn_fv_pos:
mov r6,r0
cmp/eq #0x4,r0
bf mn_fv_mag
tst r10,r10
bt mn_fv_mag
mov #0x2B,r0                  // '+'
mov.b r0,@r9
add #0x1,r9

mn_fv_mag:
mov r6,r0
cmp/eq #0x2,r0                // dec1 (/10)
bt mn_fv_d1
cmp/eq #0x3,r0                // dec2 (/100)
bt mn_fv_d2
// Plain integer
mov r10,r4
mov r9,r5
bsr mon_append_u32
nop
mov r0,r9
bra mn_fv_term
nop

mn_fv_d1:
mov r10,r4
mov #0x0A,r5
bsr mon_udiv32
nop                           // r0=whole, r1=tenths
mov.l r1,@-r15
mov r0,r4
mov r9,r5
bsr mon_append_u32
nop
mov r0,r9
mov #0x2E,r0                  // '.'
mov.b r0,@r9
add #0x1,r9
mov.l @r15+,r1
add #0x30,r1
mov.b r1,@r9
add #0x1,r9
bra mn_fv_term
nop

mn_fv_d2:
mov r10,r4
mov #0x64,r5
bsr mon_udiv32
nop                           // r0=whole, r1=hundredths
mov.l r1,@-r15
mov r0,r4
mov r9,r5
bsr mon_append_u32
nop
mov r0,r9
mov #0x2E,r0
mov.b r0,@r9
add #0x1,r9
mov.l @r15+,r4
mov #0x0A,r5
bsr mon_udiv32
nop                           // r0=tens, r1=ones
add #0x30,r0
mov.b r0,@r9
add #0x1,r9
add #0x30,r1
mov.b r1,@r9
add #0x1,r9

mn_fv_term:
mov #0x0,r0
mov.b r0,@r9
mov r9,r0
sub r8,r0                     // strlen
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Append unsigned integer r4 into buffer r5 -> returns end ptr in r0
.align 2
mon_append_u32:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
add #-0x10,r15
mov r5,r8                     // dst
mov #0x0,r9                   // ndigits
mov r4,r10                    // n
tst r10,r10
bf mn_auc_l
mov #0x30,r0
mov.b r0,@r8
add #0x1,r8
bra mn_auc_dn
nop
mn_auc_l:
tst r10,r10
bt mn_auc_rev
mov r10,r4
mov #0x0A,r5
bsr mon_udiv32
nop                           // r0=q, r1=rem
mov r0,r10
add #0x30,r1
mov r9,r0
mov.b r1,@(r0,r15)
bra mn_auc_l
add #0x1,r9
mn_auc_rev:
tst r9,r9
bt mn_auc_dn
add #-0x1,r9
mov r9,r0
mov.b @(r0,r15),r1
mov.b r1,@r8
bra mn_auc_rev
add #0x1,r8
mn_auc_dn:
mov r8,r0
add #0x10,r15
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// 8. GDI Helpers (HMI_menu task, strictly zero FPU, preserves XGL_FILL 0x2000)
// ---------------------------------------------------------------------------
.align 2
mon_init_ctx:
sts.l PR,@-r15
mov.l r8,@-r15
mov r4,r8
mov.l mn_ic_fui,r5            // 0x80000002
mov.l mn_ic_sfnt,r1           // 0x0800A090
jsr @r1
nop
mov r8,r4
mov.l mn_ic_ftbl,r1           // *(u32*)0x09FE6958
mov.l @r1,r5
mov.l mn_ic_sftbl,r1          // 0x0800A14C
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l mn_ic_a1dc,r1           // 0x0800A1DC
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l mn_ic_a05c,r1           // 0x0800A05C
jsr @r1
nop
mov r8,r4
mov #0x40,r5
mov.l mn_ic_75e4,r1           // 0x080075E4
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l mn_ic_a498,r1           // 0x0800A498
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l mn_ic_a19c,r1           // 0x0800A19C
jsr @r1
nop
mov r8,r4
mov.l mn_ic_bgd,r5
mov.l mn_ic_bgn,r6
mov.l mn_ic_sbg,r1            // 0x091F9EAC
jsr @r1
nop
mov r8,r4
mov.l mn_ic_c364v,r5          // 0x7E1F
mov.l mn_ic_c364,r1           // 0x0800C364
jsr @r1
nop
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

// Hoisted XGL_FILL (0x2000) helpers + fast rect drawer (B1/B2/B3)
// mon_xgl_fill_begin(r8=gc) -> r0 = was_fill_en
.align 2
mon_xgl_fill_begin:
sts.l PR,@-r15
mov r8,r4
mov.w mn_fr_x2000,r5
mov.l mn_fr_isen,r1           // 0x080056EC
jsr @r1
nop
tst r0,r0
bf mn_xfb_ret
mov r8,r4
mov.w mn_fr_x2000,r5
mov.l mn_ic_75e4,r1           // 0x080075E4
jsr @r1
nop
mov #0x0,r0
mn_xfb_ret:
lds.l @r15+,PR
rts
nop

// mon_xgl_fill_end(r4=was_fill_en, r8=gc)
.align 2
mon_xgl_fill_end:
tst r4,r4
bf mn_xfe_ret
sts.l PR,@-r15
mov r8,r4
mov.w mn_fr_x2000,r5
mov.l mn_fr_dis,r1            // 0x08007938
jsr @r1
nop
lds.l @r15+,PR
mn_xfe_ret:
rts
nop

// mon_fill_rect_fast(r4=x0, r5=y0, r6=x1, r7=y1) relative to ox=r9, oy=r10, gc=r8 (XGL_FILL already ON!)
.align 2
mon_fill_rect_fast:
sts.l PR,@-r15
add #-0x10,r15
mov r7,r0
add r10,r0
mov.l r0,@(0x00,r15)          // y1 + oy
mov r6,r7
add r9,r7                     // x1 + ox
mov r5,r6
add r10,r6                    // y0 + oy
mov r4,r5
add r9,r5                     // x0 + ox
mov r8,r4                     // gc
mov.l mn_fr_rect,r1           // 0x08014BDC
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

// mon_fill_rect(r4=x0, r5=y0, r6=x1, r7=y1) relative to ox=r9, oy=r10, gc=r8
// Preserves XGL_FILL (0x2000) so stock vector gauges never break!
.align 2
mon_fill_rect:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
bsr mon_xgl_fill_begin
nop
mov.l r0,@-r15                // sp+0 = was_fill_en
mov.l @(0x14,r15),r4
mov.l @(0x10,r15),r5
mov.l @(0x0C,r15),r6
mov.l @(0x08,r15),r7
bsr mon_fill_rect_fast
nop
mov.l @r15+,r4                // was_fill_en
bsr mon_xgl_fill_end
nop
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

.align 2
mn_fr_x2000:
.word 0x2000
.align 4
mn_ic_fui:
.long 0x80000002
mn_ic_sfnt:
.long 0x0800A090
mn_ic_ftbl:
.long 0x09FE6958
mn_ic_sftbl:
.long 0x0800A14C
mn_ic_a1dc:
.long 0x0800A1DC
mn_ic_a05c:
.long 0x0800A05C
mn_ic_75e4:
.long 0x080075E4
mn_ic_a498:
.long 0x0800A498
mn_ic_a19c:
.long 0x0800A19C
mn_ic_bgd:
.long 0x00101010
mn_ic_bgn:
.long 0x00080808
mn_ic_sbg:
.long 0x091F9EAC
mn_ic_c364v:
.long 0x00007E1F
mn_ic_c364:
.long 0x0800C364
mn_fr_isen:
.long 0x080056EC
mn_fr_rect:
.long 0x08014BDC
mn_fr_dis:
.long 0x08007938

// ---------------------------------------------------------------------------
// 9. Chained Paint Hooks: L0 (0x09990D3C) & L1 (0x09990D40) for Tables 60..63
// ---------------------------------------------------------------------------
.align 2
mon_l0_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
// Resolve cid via widget property 0 (0x08A9BA9C(widget, 0))
mov #0x0,r5
mov.l mn_l0_gprop,r1          // 0x08A9BA9C
jsr @r1
nop
mov #0x3C,r1                  // 60
cmp/hs r1,r0
bf mn_l0_chain
mov #0x40,r1                  // 64
cmp/hs r1,r0
bt mn_l0_chain

// Table cid 60..63 -> L0 draws non-zero pitch-black backdrop (0x00080808), matching v6_pb_l0_hook
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l @(0x1C,r15),r4          // widget
mov.l @(0x18,r15),r8          // ctx
mov.l @(0x14,r15),r9          // x
exts.w r9,r9
mov.l @(0x10,r15),r10         // y
exts.w r10,r10
add #-0x80,r15
mov.l r4,@(0x14,r15)
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l0_sctx,r1
jsr @r1
nop
mov r8,r4
bsr mon_init_ctx
nop
mov.l @(0x14,r15),r4
mov r15,r5
add #0x10,r5                  // &w
mov r15,r6
add #0x12,r6                  // &h
mov.l mn_l0_gsz,r1
jsr @r1
nop
mov r8,r4
mov.l mn_l0_cblk,r5           // 0x00080808 (non-zero black, never chroma-key!)
mov r5,r6
mov.l mn_l0_scol,r1
jsr @r1
nop
mov.w @(0x10,r15),r0
exts.w r0,r6
add #-0x4,r6                  // w - 4
mov.w @(0x12,r15),r0
exts.w r0,r7
add #-0x4,r7                  // h - 4
mov #0x4,r4
mov #0x4,r5
bsr mon_fill_rect
nop
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l0_rctx,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

mn_l0_chain:
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l mn_l0_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r1           // saved_hooks[0]
jmp @r1
nop

.align 2
mon_l1_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov #0x0,r5
mov.l mn_l0_gprop,r1
jsr @r1
nop
mov #0x3C,r1
cmp/hs r1,r0
bf mn_l1_chain
mov #0x40,r1
cmp/hs r1,r0
bt mn_l1_chain
// Table cid 60..63 -> L1 draws pitch-black interior + glossy OEM card bezel (exact v6_pb_l1_hook!)
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l @(0x1C,r15),r4          // widget
mov.l @(0x18,r15),r8          // ctx
mov.l @(0x14,r15),r9          // x
exts.w r9,r9
mov.l @(0x10,r15),r10         // y
exts.w r10,r10
add #-0x80,r15
mov.l r4,@(0x14,r15)
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l0_sctx,r1
jsr @r1
nop
mov r8,r4
bsr mon_init_ctx
nop
mov.l @(0x14,r15),r4
mov r15,r5
add #0x10,r5                  // &w
mov r15,r6
add #0x12,r6                  // &h
mov.l mn_l0_gsz,r1
jsr @r1
nop
mov r8,r4
mov.l mn_l0_cblk,r5           // 0x00080808
mov r5,r6
mov.l mn_l0_scol,r1
jsr @r1
nop
mov.w @(0x10,r15),r0
exts.w r0,r6
add #-0x4,r6
mov.w @(0x12,r15),r0
exts.w r0,r7
add #-0x4,r7
mov #0x4,r4
mov #0x4,r5
bsr mon_fill_rect
nop
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov.l mn_l0_frm_big,r7        // 0x00800001 (Big glossy bezel)
mov.w @(0x10,r15),r0
exts.w r0,r0
mov.w mn_l0_w300,r1
cmp/gt r1,r0
bt mn_l1_dimg
add #0x0C,r7                  // 0x0080000D (Small glossy bezel)
mn_l1_dimg:
mov r8,r4
mov r9,r5
mov r10,r6
mov.l mn_l0_dimg_fn,r1        // 0x091F9CE0
jsr @r1
nop
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l0_rctx,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

mn_l1_chain:
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l mn_l0_st_va,r1
add #0x40,r1
mov.l @(0x04,r1),r1           // saved_hooks[1]
jmp @r1
nop

.align 2
mn_l0_w300:
.word 0x012C
.align 4
mn_l0_st_va:
.long 0x0A00C500
mn_l0_gprop:
.long 0x08A9BA9C
mn_l0_sctx:
.long 0x091F9C08
mn_l0_rctx:
.long 0x091F9C68
mn_l0_gsz:
.long 0x08A982CC
mn_l0_cblk:
.long 0x00080808
mn_l0_scol:
.long 0x091F9E3C
mn_l0_frm_big:
.long 0x00800001
mn_l0_dimg_fn:
.long 0x091F9CE0

// ---------------------------------------------------------------------------
// 10. Chained L2 Paint Hook (0x09990D44):
//     - cid 60..63: Renders 6-row Big / 4-row Small Multi-Parameter Table!
//     - cid 2..55:  Calls saved_hooks[2] first, then overlays:
//       * Dial: amber/red radial peak tick inside arc + red center value on warn
//       * Digital Numeric: quiet corner peak number (NO crimson card fill!)
//       * Segmented/Gradient Bar: amber/red horizontal peak line + red title on warn
// ---------------------------------------------------------------------------
.align 2
mon_l2_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15

mov #0x0,r5
mov.l mn_l2_gprop,r1          // 0x08A9BA9C(widget, 0) -> cid
jsr @r1
nop
mov r0,r1                     // cid
mov #0x3C,r2                  // 60
cmp/hs r2,r1
bf mn_l2_nt_jmp
mov #0x40,r2                  // 64
cmp/hs r2,r1
bf mn_l2_is_tbl
mn_l2_nt_jmp:
bra mn_l2_non_tbl
nop
mn_l2_is_tbl:

// --- Case A: Tabular Widget (cid 60..63) ---
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
mov r1,r12                    // r12 = cid (60..63)
mov.l @(0x2C,r15),r4          // widget
mov.l @(0x28,r15),r8          // ctx
mov.l @(0x24,r15),r9          // ox
exts.w r9,r9
mov.l @(0x20,r15),r10         // oy
exts.w r10,r10
add #-0x80,r15
mov.l r4,@(0x14,r15)          // widget

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l2_sctx,r1
jsr @r1
nop
mov r8,r4
bsr mon_init_ctx
nop

mov.l @(0x14,r15),r4
mov r15,r5
add #0x10,r5                  // &w
mov r15,r6
add #0x12,r6                  // &h
mov.l mn_l2_gsz,r1
jsr @r1
nop

// Render Table rows (r12 = cid 60..63, w = @(0x10,r15), gc=r8, ox=r9, oy=r10)
mov.w @(0x10,r15),r0
exts.w r0,r4                  // w
mov r12,r5                    // cid 60..63
bsr mon_draw_table
nop

// Draw stock D-pad focus frame if focused && !pressed
mov.l @(0x14,r15),r12         // widget
mov.l mn_l2_gfoc,r1           // 0x08A99660
jsr @r1
nop
cmp/eq r12,r0
bf mn_l2_tbl_rctx
mov.l mn_l2_gprs,r1           // 0x08A958DC
jsr @r1
nop
cmp/eq r12,r0
bt mn_l2_tbl_rctx
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov.l mn_l2_foc_big,r7        // 0x00800007
mov.w @(0x10,r15),r0
exts.w r0,r0
mov #0x4B,r1
shll2 r1                      // 300 (0x012C)
cmp/gt r1,r0
bt mn_l2_tfoc
add #0x5,r7                   // 0x0080000C
mn_l2_tfoc:
mov r8,r4
mov r9,r5
mov r10,r6
mov.l mn_l2_dimg,r1
jsr @r1
nop

mn_l2_tbl_rctx:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l2_rctx,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

// --- Case B: Standard / Custom Gauge (cid 2..55) ---
mn_l2_non_tbl:
// Check Peak Replay peak_view_mode (0=LIVE, 1=PEAK MAX, 2=PEAK MIN)
mov.l mn_l2_st_va,r2
mov #0x7C,r0
mov.l @(r0,r2),r0             // peak_view_mode
tst r0,r0
bt mn_l2_live_paint
// Filter scalar/speed cid in 2..55 (skip 33 Blank)
mov #0x2,r3
cmp/hs r3,r1
bf mn_l2_live_paint
mov #0x38,r3                  // 56
cmp/hs r3,r1
bt mn_l2_live_paint
mov #0x21,r3                  // 33 Blank
cmp/eq r3,r1
bt mn_l2_live_paint
bra mn_l2_peak_paint
nop

mn_l2_live_paint:
// Save cid (r1) on stack so we NEVER call 0x08A9BA9C(widget, 0) twice (B3)!
mov.l r1,@-r15                // sp+0 = cid, sp+4=PR, sp+8=r7, sp+12=r6, sp+16=r5, sp+20=r4(widget)
// A1: Stock 0x091F28AC blits red warning glow BEFORE checking (flags & 1) invalid!
//     If scalar dial cid (2..55, !15..32, !33) has (widget+0x4C & 1) != 0, temporarily substitute
//     midpoint (vm.min + vm.max)/2 into widget+0x98 around saved_hooks[2] (0x091F2CE4 still draws "***"!).
mov #0x0,r0
mov.l r0,@-r15
mov.l r0,@-r15                // sp+0 = orig_val, sp+4 = restore_flag, sp+8 = cid, sp+28 = widget
mov #0x2,r2
cmp/hs r2,r1
bf mn_l2_call_stk
mov #0x38,r2                  // 56
cmp/hs r2,r1
bt mn_l2_call_stk
mov #0x21,r2                  // 33 Blank
cmp/eq r2,r1
bt mn_l2_call_stk
mov #0x0F,r2
cmp/hs r2,r1
bf mn_l2_chk_inv
mov #0x16,r2                  // cid 22 (BRAKE) is a stock scalar DIAL!
cmp/eq r2,r1
bt mn_l2_chk_inv
mov #0x21,r2
cmp/hs r2,r1
bf mn_l2_call_stk             // skip 15..21 & 23..32 stock specials
mn_l2_chk_inv:
mov.l @(0x1C,r15),r4          // widget
mov #0x4C,r0
mov.l @(r0,r4),r0             // widget->flags (+0x4C)
tst #0x1,r0                   // invalid/offline?
bt mn_l2_call_stk
mov.l mn_l2_hb_ptr,r2
mov.l @r2,r2                  // heap_buf
tst r2,r2
bt mn_l2_call_stk
mov r1,r3
shll2 r3
shll2 r3
shll r3
mov.l mn_l2_vm_off,r0         // 0x4640
add r2,r0
add r0,r3                     // &view_meta[cid]
mov.b @(0x00,r3),r0
extu.b r0,r0
cmp/eq r1,r0
bf mn_l2_call_stk
mov.b @(0x03,r3),r0
tst #0x04,r0                  // VM_FLAG_GRAPH_F32_PTR? skip!
bf mn_l2_call_stk
mov r3,r4
bsr mon_calc_safe_val         // r0 = neutral non-warning midpoint (handles KNOCK CNT warn_high=1!)
nop
mov r0,r5
mov.l @(0x1C,r15),r4          // reload widget
mov #0x4C,r0
shll r0                       // 0x98
mov.l @(r0,r4),r6             // orig widget->val
mov.l r6,@(0x00,r15)
mov #0x1,r6
mov.l r6,@(0x04,r15)          // restore_flag = 1
mov.l r5,@(r0,r4)             // write safe non-warning value

mn_l2_call_stk:
// Call saved_hooks[2](widget, ctx, x, y) so underlying gauge paints normally!
mov.l @(0x1C,r15),r4          // widget
mov.l @(0x18,r15),r5          // ctx
mov.l @(0x14,r15),r6          // x
mov.l @(0x10,r15),r7          // y
mov.l mn_l2_st_va,r2
add #0x40,r2
mov.l @(0x08,r2),r2           // saved_hooks[2]
jsr @r2
nop

// Restore widget->val if A1 invalid-midpoint guard swapped it
mov.l @(0x04,r15),r0
tst r0,r0
bt mn_l2_after_stk
mov.l @(0x1C,r15),r4          // widget
mov.l @(0x00,r15),r5          // orig_val
mov #0x4C,r0
shll r0                       // 0x98
mov.l r5,@(r0,r4)

mn_l2_after_stk:
add #0x08,r15                 // pop orig_val & restore_flag -> sp+0 = cid, sp+4=PR, sp+20=widget
mov.l @r15+,r1                // pop cid -> sp+0=PR, sp+16=widget!

// B3 Fast early-exit BEFORE saveCtx: check peak_hold_mode, cid range, peak_valid[cid], heap_buf & view!
mov.l mn_l2_st_va,r2
mov.l @(0x18,r2),r0           // peak_hold_mode
tst r0,r0
bt mn_l2_ret_fast_near
mov #0x2,r3
cmp/hs r3,r1
bf mn_l2_ret_fast_near
mov #0x38,r3                  // 56
cmp/hs r3,r1
bt mn_l2_ret_fast_near
mov #0x0F,r0
shll2 r0
shll2 r0
shll2 r0                      // 0x03C0 (peak_valid offset)
add r2,r0
mov.b @(r0,r1),r0             // peak_valid[cid]?
tst r0,r0
bt mn_l2_ret_fast_near
mov.l mn_l2_hb_ptr,r2
mov.l @r2,r3                  // heap_buf
tst r3,r3
bt mn_l2_ret_fast_near
// Quick view_mode pre-check BEFORE saveCtx (skips Numeric/Graph/Special with ZERO XGL calls!)
mov.l r1,@-r15                // save cid
mov.l r3,@-r15                // save heap_buf
mov.l @(0x18,r15),r4          // widget (shifted +8)
mov r3,r5                     // heap_buf
bsr mon_resolve_slot_view
nop                           // r0 = view_mode (0=Auto, 1=Dial, 2=Numeric, 3=EcoBar, 4=Graph, 6=TrqBar)
mov.l @r15+,r3                // heap_buf
mov.l @r15+,r1                // cid
cmp/eq #0x2,r0                // VIEW_NUMERIC -> skip!
bt mn_l2_ret_fast_near
cmp/eq #0x4,r0                // VIEW_GRAPH -> skip!
bt mn_l2_ret_fast_near
tst r0,r0
bf mn_l2_do_ovl               // VIEW_DIAL(1), VIEW_ECO_BAR(3), VIEW_TORQUE_BAR(6) -> paint!
// VIEW_AUTO(0): skip Speed(8) & stock specials 15..32 EXCEPT cid 22 (BRAKE stock DIAL)!
mov #0x8,r2
cmp/eq r2,r1
bt mn_l2_ret_fast_near
mov #0x16,r2                  // cid 22 (BRAKE dial)
cmp/eq r2,r1
bt mn_l2_do_ovl
mov #0x0F,r2
cmp/hs r2,r1
bf mn_l2_do_ovl
mov #0x21,r2
cmp/hs r2,r1
bf mn_l2_ret_fast_near

mn_l2_do_ovl:
// Overlay Peak Hold ticks cleanly on top of painted dial/bar (NO mon_init_ctx, hoisted XGL_FILL!)
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
mov r1,r12                    // r12 = cid (2..55)
mov r0,r11                    // r11 = resolved view_mode
mov.l @(0x2C,r15),r4          // widget
mov.l @(0x28,r15),r8          // ctx
mov.l @(0x24,r15),r9          // ox
exts.w r9,r9
mov.l @(0x20,r15),r10         // oy
exts.w r10,r10
add #-0x80,r15
mov.l r4,@(0x14,r15)          // widget

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l2_sctx,r1
jsr @r1
nop
bsr mon_xgl_fill_begin        // hoist XGL_FILL(0x2000) ONCE for all peak ticks! (B3)
nop
mov.l r0,@(0x0C,r15)          // save was_fill_en

mov.l @(0x14,r15),r4
mov r15,r5
add #0x10,r5                  // &w
mov r15,r6
add #0x12,r6                  // &h
mov.l mn_l2_gsz,r1
jsr @r1
nop

mov.w @(0x10,r15),r0
exts.w r0,r4                  // w
mov r12,r5                    // cid
mov r11,r6                    // pre-resolved view_mode!
bsr mon_draw_gauge_overlay
nop

mov.l @(0x0C,r15),r4          // was_fill_en
bsr mon_xgl_fill_end
nop
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_l2_rctx,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
bra mn_l2_ret_fast
nop

mn_l2_ret_fast_near:
bra mn_l2_ret_fast
nop

// Peak Replay Peak MAX / Peak MIN temporary widget-field substitution!
// Stock L2 (0x091EFCC0) and MFDM v6_pb_l2_hook BOTH read *(s32*)(widget + 0x98) via 0x08AD3860
// and *(u32*)(widget + 0x4C) (bit 0 = invalid) via 0x08A9BA9C(widget, 1).
// Widgets belong exclusively to HMI_menu -> ZERO race with HDLMFD_Task & ZERO live CAN mutation!
mn_l2_peak_paint:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
add #-0x10,r15                // sp+0=orig_val(+0x98), sp+4=orig_flags(+0x4C), sp+8=widget
mov r1,r8                     // r8 = cid (2..55)
mov.l mn_l2_st_va,r9          // r9 = MON_STATE
mov.l mn_l2_hb_ptr,r1
mov.l @r1,r10                 // r10 = heap_buf
tst r10,r10
bt mn_l2_pp_fallback

// Skip stock special widgets (cid 15..21 & 23..32: G, Gear, Steer, Accel, TimeLog) -> render live!
// NOTE: cid 22 (BRAKE) IS a stock scalar DIAL and participates in Peak Review!
mov #0x0F,r0
cmp/hs r0,r8
bf mn_l2_pp_vm
mov #0x16,r0                  // cid 22 (BRAKE)
cmp/eq r0,r8
bt mn_l2_pp_vm
mov #0x21,r0                  // 33
cmp/hs r0,r8
bf mn_l2_pp_fallback

mn_l2_pp_vm:
// Lookup &view_meta[cid] -> r11; skip graph float32* ptrs & enum formats (MAP=5, GEAR=8)
mov r8,r11
shll2 r11
shll2 r11
shll r11
mov.l mn_l2_vm_off,r0         // 0x4640
add r10,r0
add r0,r11
mov.b @(0x00,r11),r0
extu.b r0,r0
cmp/eq r8,r0
bf mn_l2_pp_fallback
mov.b @(0x03,r11),r0
tst #0x04,r0                  // VM_FLAG_GRAPH_F32_PTR?
bf mn_l2_pp_fallback
mov.b @(0x01,r11),r0
extu.b r0,r0
cmp/eq #0x5,r0                // DIAL_FMT_MAP
bt mn_l2_pp_fallback
cmp/eq #0x8,r0                // DIAL_FMT_GEAR
bt mn_l2_pp_fallback

// Save original widget->val (+0x98) and widget->flags (+0x4C)
mov.l @(0x34,r15),r12         // r12 = widget
mov.l r12,@(0x08,r15)
mov #0x4C,r0
mov.l @(r0,r12),r1            // orig_flags (+0x4C)
mov.l r1,@(0x04,r15)
shll r0                       // 0x98
mov.l @(r0,r12),r2            // orig_val (+0x98)
mov.l r2,@(0x00,r15)

// Check peak_valid[cid]
mov #0x0F,r0
shll2 r0
shll2 r0
shll2 r0                      // 0x03C0 (peak_valid offset)
add r9,r0
mov.b @(r0,r8),r0
tst r0,r0
bf mn_l2_pp_has_pk
// No peak recorded yet -> mark invalid (bit 0 of widget + 0x4C = 1 -> "---" / "***")
// AND write safe non-warning value into widget + 0x98 so stock 0x091F28AC NEVER blits red glow behind "***"! (A1)
mov r1,r0
or #0x01,r0
mov r0,r1
mov #0x4C,r0
mov.l r1,@(r0,r12)
mov r11,r4
bsr mon_calc_safe_val
nop
mov r0,r1
mov #0x4C,r0
shll r0                       // 0x98
mov.l r1,@(r0,r12)
bra mn_l2_pp_call
nop

mn_l2_pp_has_pk:
// Clear invalid bit 0 of widget + 0x4C so even offline gauges display their stored peak!
mov #-0x02,r0                 // ~1
and r0,r1
mov #0x4C,r0
mov.l r1,@(r0,r12)

mov r8,r2
shll2 r2
mov #0x7C,r0
mov.l @(r0,r9),r0             // peak_view_mode (1=MAX, 2=MIN)
cmp/eq #0x2,r0
bt mn_l2_pp_lo
mov.w mn_l2_phi_off,r0        // 0x0080 (peak_hi)
bra mn_l2_pp_rd
nop
mn_l2_pp_lo:
mov.w mn_l2_plo_off,r0        // 0x0180 (peak_lo)
mn_l2_pp_rd:
add r9,r0
mov.l @(r0,r2),r4             // r4 = peak_val (display int)
// Scale SPEED_CENTI (VM_FLAG_SPEED_CENTI = bit 3): widget+0x98 stores s32 centi-km/h (peak_val * 100)
mov.b @(0x03,r11),r0
tst #0x08,r0
bt mn_l2_pp_wr
mov #0x64,r1                  // 100
mul.l r1,r4                   // 32-bit multiply!
sts MACL,r4
mn_l2_pp_wr:
mov #0x4C,r0
shll r0                       // 0x98
mov.l r4,@(r0,r12)

mn_l2_pp_call:
// Saved (r4, r5, r6, r7) are at r15 + 0x10 + 5*4 + 0x04..0x10 = 0x28..0x34
mov.l @(0x34,r15),r4          // widget
mov.l @(0x30,r15),r5          // ctx
mov.l @(0x2C,r15),r6          // x
mov.l @(0x28,r15),r7          // y
mov r9,r2
add #0x40,r2
mov.l @(0x08,r2),r2           // saved_hooks[2]
jsr @r2
nop

// Restore exact original widget->val (+0x98) and widget->flags (+0x4C)!
mov.l @(0x08,r15),r12
mov #0x4C,r0
mov.l @(0x04,r15),r1
mov.l r1,@(r0,r12)
shll r0                       // 0x98
mov.l @(0x00,r15),r1
mov.l r1,@(r0,r12)
bra mn_l2_pp_exit
nop

mn_l2_pp_fallback:
mov.l @(0x34,r15),r4
mov.l @(0x30,r15),r5
mov.l @(0x2C,r15),r6
mov.l @(0x28,r15),r7
mov r9,r2
add #0x40,r2
mov.l @(0x08,r2),r2
jsr @r2
nop

mn_l2_pp_exit:
add #0x10,r15
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8

mn_l2_ret_fast:
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

// Leaf helper: mon_calc_safe_val(r4 = &view_meta[cid]) -> r0 = neutral non-warning value
//   Computes signed midpoint of [safe_lo, safe_hi] strictly outside warn_low & warn_high
//   (fixes cid 41 KNOCK CNT min=0, max=20, warn_high=1 -> safe=[0,0] -> 0!), scaled *100 for SPEED_CENTI.
.align 2
mon_calc_safe_val:
mov.b @(0x03,r4),r0           // vm.flags
mov r0,r3
mov.l @(0x08,r4),r5           // safe_lo = vm.min_val
mov r3,r0
tst #0x01,r0                  // VM_FLAG_WARN_LOW?
bt mn_csv_hi
mov.l @(0x10,r4),r5           // vm.warn_low
add #0x1,r5                   // warn_low + 1
mn_csv_hi:
mov.l @(0x0C,r4),r6           // safe_hi = vm.max_val
mov r3,r0
tst #0x02,r0                  // VM_FLAG_WARN_HIGH?
bt mn_csv_mid
mov.l @(0x14,r4),r6           // vm.warn_high
add #-0x1,r6                  // warn_high - 1
mn_csv_mid:
cmp/gt r6,r5                  // safe_lo > safe_hi?
bf mn_csv_ok
mov.l @(0x08,r4),r1           // fallback: vm.min_val
bra mn_csv_scl
nop
mn_csv_ok:
mov r5,r1
add r6,r1
shar r1                       // signed (safe_lo + safe_hi) >> 1
mn_csv_scl:
mov r3,r0
tst #0x08,r0                  // VM_FLAG_SPEED_CENTI?
bt mn_csv_ret
mov #0x64,r2
mul.l r2,r1
sts MACL,r1
mn_csv_ret:
rts
mov r1,r0

.align 2
mn_l2_w300:
.word 0x012C
mn_l2_phi_off:
.word 0x0080
mn_l2_plo_off:
.word 0x0180
mn_l2_pv_off:
.word 0x03C0
mn_l2_ppk_off:
.word 0x0818
.align 4
mn_l2_st_va:
.long 0x0A00C500
mn_l2_hb_ptr:
.long 0x0ECCD640
mn_l2_vm_off:
.long 0x00004640
mn_l2_eiv_off:
.long 0x00004200
mn_l2_iv_va:
.long 0x0A1709E0
mn_l2_gprop:
.long 0x08A9BA9C
mn_l2_sctx:
.long 0x091F9C08
mn_l2_rctx:
.long 0x091F9C68
mn_l2_gsz:
.long 0x08A982CC
mn_l2_gfoc:
.long 0x08A99660
mn_l2_gprs:
.long 0x08A958DC
mn_l2_foc_big:
.long 0x00800007
mn_l2_dimg:
.long 0x091F9CE0

// ---------------------------------------------------------------------------
// 11. Tabular View Renderer: mon_draw_table(r4=w, r5=cid 60..63)
//     Uses gc=r8, ox=r9, oy=r10.
//     Big (w > 300): 6 rows (row_h = 56, y_bu = 296, 240, 184, 128, 72, 16)
//     Small (w <= 300): 4 rows (row_h = 39, y_bu = 130, 91, 52, 13)
//     No header row, no separate PEAK column, no outer card border, no 4px bar!
// ---------------------------------------------------------------------------
.align 2
mon_draw_table:
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
add #-0x20,r15                // 0..15 out args, 16=is_big, 20=row_idx, 24=tbl_ptr, 28=heap_buf

mov #0x4B,r1
shll2 r1                      // 300 (0x012C)
cmp/gt r1,r4
movt r0                       // r0 = is_big (1=Big, 0=Small)
mov.l r0,@(0x10,r15)

// Resolve &tables[cid - 60][0]
add #-0x3C,r5                 // 0..3
mov r5,r2
add r5,r5
add r2,r5
add r5,r5                     // tbl * 6
add #0x50,r5
mov.l mn_dt_st_va0,r14        // r14 = MON_STATE
add r14,r5
mov.l r5,@(0x18,r15)          // tbl_ptr

mov.l mn_dt_hb_ptr0,r1
mov.l @r1,r0
mov.l r0,@(0x1C,r15)          // heap_buf
tst r0,r0
bf mn_dt_hb_ok
bra mn_dt_done_near
nop

mn_dt_hb_ok:
// B2: Draw all 5 (Big) / 3 (Small) horizontal separators in ONE hoisted XGL_FILL + set_color batch!
bsr mon_xgl_fill_begin
nop
mov.l r0,@-r15                // save was_fill_en
mov r8,r4
mov.l mn_dt_csep_d0,r5        // 0x00242830
mov.l mn_dt_csep_n0,r6
mov.l mn_dt_scol0,r1
jsr @r1
nop
mov #0x1,r11                  // sep row_idx = 1..5 (Big) or 1..3 (Small)
mn_dt_sep_lp:
mov.l @(0x14,r15),r0          // is_big (+4 shift)
tst r0,r0
bt mn_dt_sep_sm
mov #0x6,r1
cmp/hs r1,r11
bt mn_dt_sep_dn
mov #0x38,r13                 // row_h = 56
mulu.w r13,r11
sts MACL,r0
mov.w mn_dt_ybig0_0,r5        // 296
sub r0,r5
add r13,r5                    // y0 = row_y + row_h
mov #0x16,r4                  // x0 = 22
mov.w mn_dt_xb1_0,r6          // x1 = 500
bra mn_dt_sep_dr
nop
mn_dt_sep_sm:
mov #0x4,r1
cmp/hs r1,r11
bt mn_dt_sep_dn
mov #0x27,r13                 // row_h = 39
mulu.w r13,r11
sts MACL,r0
mov.w mn_dt_ysm0_0,r5         // 130
sub r0,r5
add r13,r5                    // y0 = row_y + row_h
mov #0x10,r4                  // x0 = 16
mov.w mn_dt_xs1_0,r6          // x1 = 244
mn_dt_sep_dr:
mov r5,r7
add #0x1,r7                   // y1 = y0 + 1
bsr mon_fill_rect_fast
nop
bra mn_dt_sep_lp
add #0x1,r11
mn_dt_sep_dn:
mov.l @r15+,r4                // restore was_fill_en
bsr mon_xgl_fill_end
nop

mov #0x0,r0
mov.l r0,@(0x14,r15)          // row_idx = 0

mn_dt_row_loop:
mov.l @(0x10,r15),r0          // is_big?
tst r0,r0
bt mn_dt_chk4
mov #0x6,r1
bra mn_dt_cmpn
nop
mn_dt_chk4:
mov #0x4,r1
mn_dt_cmpn:
mov.l @(0x14,r15),r11         // r11 = row_idx
cmp/hs r1,r11
bf mn_dt_row_ok
bra mn_dt_done_near
nop
mn_dt_row_ok:

// Compute row bottom-up Y coordinate (r12 = row_y_bu) and row_h (r13)
mov.l @(0x10,r15),r0
tst r0,r0
bt mn_dt_sm_y
// Big: row_h = 56 (0x38), y_bu = 296 - row_idx * 56
mov #0x38,r13
mulu.w r13,r11
sts MACL,r0
mov.w mn_dt_ybig0_0,r12       // 296
sub r0,r12
bra mn_dt_load_cid
nop
mn_dt_sm_y:
// Small: row_h = 39 (0x27), y_bu = 130 - row_idx * 39
mov #0x27,r13
mulu.w r13,r11
sts MACL,r0
mov.w mn_dt_ysm0_0,r12        // 130
sub r0,r12

mn_dt_load_cid:
// Read row_cid = tbl_ptr[row_idx]
mov.l @(0x18,r15),r1
mov r11,r0
mov.b @(r0,r1),r11            // r11 = row_cid
extu.b r11,r11
tst r11,r11
bt mn_dt_nr_jmp
mov #0x38,r0
cmp/hs r0,r11
bf mn_dt_cid_ok
mn_dt_nr_jmp:
bra mn_dt_next_row
nop
mn_dt_cid_ok:

// Check valid & warn for row_cid (supports Peak Replay peak_view_mode: 0=LIVE, 1=MAX, 2=MIN!)
mov #0x7C,r0
mov.l @(r0,r14),r1            // peak_view_mode
tst r1,r1
bf mn_dt_peak_vw
mov.w mn_dt_cval_off0,r0      // 0x0380 (cur_valid)
add r14,r0
mov.b @(r0,r11),r2            // valid
mov.w mn_dt_wa_off0,r0        // 0x0400 (warn_active)
add r14,r0
mov.b @(r0,r11),r3            // warn (0/1/2)
bra mn_dt_gw_chk
nop
mn_dt_peak_vw:
mov.w mn_dt_pv_off0,r0        // 0x03C0 (peak_valid)
add r14,r0
mov.b @(r0,r11),r2            // valid
mov #0x0,r3                   // eval warn against vm threshold below if valid
tst r2,r2
bt mn_dt_w_tint
mov.l @(0x1C,r15),r4          // heap_buf
mov r11,r5
shll2 r5
shll2 r5
shll r5
mov.l mn_dt_vm_off0,r0        // 0x4640
add r4,r0
add r0,r5                     // r5 = &view_meta[row_cid]
mov r11,r4
shll2 r4
mov r1,r0
cmp/eq #0x2,r0
bt mn_dt_pk_wlo
// peak_view_mode == 1 (MAX): red if (vm.flags & 2) && peak_hi >= warn_high
mov.w mn_dt_phi_off0,r0       // 0x0080
add r14,r0
mov.l @(r0,r4),r6
mov.b @(0x03,r5),r0
tst #0x02,r0
bt mn_dt_gw_chk
mov.l @(0x14,r5),r7           // warn_high
cmp/ge r7,r6
bf mn_dt_gw_chk
mov #0x1,r3
bra mn_dt_gw_chk
nop
mn_dt_pk_wlo:
// peak_view_mode == 2 (MIN): red if (vm.flags & 1) && peak_lo <= warn_low
mov.w mn_dt_plo_off0,r0       // 0x0180
add r14,r0
mov.l @(r0,r4),r6
mov.b @(0x03,r5),r0
tst #0x01,r0
bt mn_dt_gw_chk
mov.l @(0x10,r5),r7           // warn_low
cmp/gt r7,r6
bt mn_dt_gw_chk
mov #0x2,r3

mn_dt_gw_chk:
mov.l @(0x10,r14),r0          // gauge_warnings
tst r0,r0
bf mn_dt_wchk
mov #0x0,r3
mn_dt_wchk:
tst r2,r2
bf mn_dt_w_tint
mov #0x0,r3

mn_dt_w_tint:
// Save valid & is_warn on stack (NO row background fill per OEM minimalism; red value+unit only!)
mov.l r2,@-r15                // sp+4 = valid
mov.l r3,@-r15                // sp+0 = is_warn
bra mn_dt_draw_name
nop

.align 2
mn_dt_w300_0:
.word 0x012C
mn_dt_ybig0_0:
.word 0x0128
mn_dt_ysm0_0:
.word 0x0082
mn_dt_xb1_0:
.word 0x01F4
mn_dt_xs1_0:
.word 0x00F4
mn_dt_phi_off0:
.word 0x0080
mn_dt_plo_off0:
.word 0x0180
mn_dt_cval_off0:
.word 0x0380
mn_dt_pv_off0:
.word 0x03C0
mn_dt_wa_off0:
.word 0x0400
.align 4
mn_dt_st_va0:
.long 0x0A00C500
mn_dt_hb_ptr0:
.long 0x0ECCD640
mn_dt_vm_off0:
.long 0x00004640
mn_dt_csep_d0:
.long 0x00242830
mn_dt_csep_n0:
.long 0x001C2026
mn_dt_scol0:
.long 0x091F9E3C

mn_dt_draw_name:
// Resolve &view_meta[row_cid] -> title_sid (+0x04), unit_sid (+0x06), fmt (+0x01)
mov.l @(0x24,r15),r2          // heap_buf (+8 shift)
mov r11,r1
shll2 r1
shll2 r1
shll r1
mov.l mn_dt_vm_off,r0
add r2,r0
add r0,r1                     // r1 = &view_meta[row_cid]
mov.l r1,@-r15                // sp+0 = vm_ptr, sp+4 = is_warn, sp+8 = valid

// Set UI font size (24 Big / 16 Small; font 0x80000002 already set by mon_init_ctx! B2)
mov #0x10,r5                  // 16 Small
mov.l @(0x1C,r15),r0          // is_big (+12 shift)
tst r0,r0
bt mn_dt_nsz
mov #0x18,r5                  // 24 Big
mn_dt_nsz:
mov r8,r4
mov r5,r6
mov.l mn_dt_sfsz,r1
jsr @r1
nop

// Name color: dim if offline, white if warn, silver if normal
mov.l @(0x08,r15),r0          // valid
tst r0,r0
bt mn_dt_nc_dim
mov.l @(0x04,r15),r0          // is_warn
tst r0,r0
bf mn_dt_nc_wht
mov.l mn_dt_csil_d,r5
mov.l mn_dt_csil_n,r6
bra mn_dt_nc_set
nop
mn_dt_nc_wht:
mov.l mn_dt_cwht_d,r5
mov.l mn_dt_cwht_n,r6
bra mn_dt_nc_set
nop
mn_dt_nc_dim:
mov.l mn_dt_cdim_d,r5
mov.l mn_dt_cdim_n,r6
mn_dt_nc_set:
mov r8,r4
mov.l mn_dt_scol,r1
jsr @r1
nop

// Lookup title string from 0x09FE6A60[vm.title_sid]
mov.l @(0x00,r15),r1          // vm_ptr
mov.w @(0x04,r1),r0
extu.w r0,r0
shll2 r0
mov.l mn_dt_stbl,r2
mov.l @(r0,r2),r3             // title str ptr
tst r3,r3
bt mn_dt_val_part

add #-0x10,r15                // outgoing args for 0x091F9EC4
mov.l r13,@(0x00,r15)         // h = row_h
mov #0x0E,r0                  // max 14 chars
mov.l r0,@(0x04,r15)
mov.l r3,@(0x08,r15)          // str
mov #0x21,r0                  // left + vcenter
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
add #0x16,r5                  // x + 22 Small / +28 Big
mov #0x78,r7                  // w = 120 Small
mov.l @(0x2C,r15),r0          // is_big (+28 shift)
tst r0,r0
bt mn_dt_dn_go
add #0x06,r5                  // x + 28 Big
mov.w mn_dt_wnbig,r7          // 240 Big
mn_dt_dn_go:
mov r10,r6
add r12,r6
mov.l mn_dt_dtxt,r1
jsr @r1
nop
add #0x10,r15

mn_dt_val_part:
// Format cur_val / peak_hi / peak_lo (based on peak_view_mode) into fmt_buf (0x0A00CB38)
mov r11,r2
shll2 r2
mov #0x7C,r0
mov.l @(r0,r14),r0            // peak_view_mode (0=LIVE, 1=MAX, 2=MIN)
tst r0,r0
bt mn_dt_v_live
cmp/eq #0x2,r0
bt mn_dt_v_lo
mov.w mn_dt_phi_off,r0        // 0x0080 (peak_hi)
bra mn_dt_v_rd
nop
mn_dt_v_lo:
mov.w mn_dt_plo_off,r0        // 0x0180 (peak_lo)
bra mn_dt_v_rd
nop
mn_dt_v_live:
mov.w mn_dt_cv_off,r0         // 0x0280 (cur_val)
mn_dt_v_rd:
add r14,r0
mov.l @(r0,r2),r5             // val
mov.l @(0x00,r15),r1          // vm_ptr
mov.b @(0x01,r1),r0
extu.b r0,r6                  // vm.fmt
mov.l @(0x08,r15),r7          // valid
mov.l mn_dt_fbuf,r4           // 0x0A00CB38
bsr mon_fmt_val
nop

// Value font size: 30 Big / 21 Small (font 2 digital or UI font)
mov #0x15,r5                  // 21 Small
mov.l @(0x1C,r15),r0          // is_big (+12 shift)
tst r0,r0
bt mn_dt_vsz
mov #0x1E,r5                  // 30 Big
mn_dt_vsz:
mov r8,r4
mov r5,r6
mov.l mn_dt_sfsz,r1
jsr @r1
nop

// Value color: dim if offline, red if warn, white if normal
mov.l @(0x08,r15),r0          // valid
tst r0,r0
bt mn_dt_vc_dim
mov.l @(0x04,r15),r0          // is_warn
tst r0,r0
bf mn_dt_vc_red
mov.l mn_dt_cwht_d,r5
mov.l mn_dt_cwht_n,r6
bra mn_dt_vc_set
nop
mn_dt_vc_red:
mov.l mn_dt_cred_d,r5
mov.l mn_dt_cred_n,r6
bra mn_dt_vc_set
nop
mn_dt_vc_dim:
mov.l mn_dt_cdim_d,r5
mov.l mn_dt_cdim_n,r6
mn_dt_vc_set:
mov r8,r4
mov.l mn_dt_scol,r1
jsr @r1
nop

// Draw right-aligned value
add #-0x10,r15
mov.l r13,@(0x00,r15)         // h = row_h
mov #0x0C,r0
mov.l r0,@(0x04,r15)
mov.l mn_dt_fbuf,r0
mov.l r0,@(0x08,r15)
mov #0x24,r0                  // right + vcenter
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov.w mn_dt_xvsm,r0           // x + 130 Small
mov #0x50,r7                  // w = 80 Small (ends at 210)
mov.l @(0x2C,r15),r1          // is_big
tst r1,r1
bt mn_dt_dv_go
mov.w mn_dt_xvbig,r0          // x + 280 Big
mov.w mn_dt_wvbig,r7          // w = 165 Big (ends at 445)
mn_dt_dv_go:
add r0,r5
mov r10,r6
add r12,r6
mov.l mn_dt_dtxt,r1
jsr @r1
nop
add #0x10,r15

// Draw unit right of value (only if online && unit_sid != 0)
mov.l @(0x08,r15),r0          // valid?
tst r0,r0
bt mn_dt_pop3
mov.l @(0x00,r15),r1          // vm_ptr
mov.w @(0x06,r1),r0
extu.w r0,r0
tst r0,r0
bt mn_dt_pop3
shll2 r0
mov.l mn_dt_stbl,r2
mov.l @(r0,r2),r3             // unit str ptr
tst r3,r3
bt mn_dt_pop3

mov.l r3,@-r15                // save unit str ptr
mov #0x0C,r5                  // 12 Small
mov.l @(0x20,r15),r0          // is_big (+16 shift)
tst r0,r0
bt mn_dt_usz
mov #0x11,r5                  // 17 Big
mn_dt_usz:
mov r8,r4
mov r5,r6
mov.l mn_dt_sfsz,r1
jsr @r1
nop
// Unit color: red if warn, muted if normal
mov.l @(0x08,r15),r0          // is_warn (+4 shift)
tst r0,r0
bf mn_dt_uc_red
mov.l mn_dt_cmut_d,r5
mov.l mn_dt_cmut_n,r6
bra mn_dt_uc_set
nop
mn_dt_uc_red:
mov.l mn_dt_cred_d,r5
mov.l mn_dt_cred_n,r6
mn_dt_uc_set:
mov r8,r4
mov.l mn_dt_scol,r1
jsr @r1
nop
mov.l @r15+,r3                // unit str ptr

add #-0x10,r15
mov.l r13,@(0x00,r15)
mov #0x08,r0
mov.l r0,@(0x04,r15)
mov.l r3,@(0x08,r15)
mov #0x21,r0                  // left + vcenter
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov.w mn_dt_xusm,r0           // x + 214 Small
mov #0x20,r7                  // w = 32 Small
mov.l @(0x2C,r15),r1          // is_big
tst r1,r1
bt mn_dt_du_go
mov.w mn_dt_xubig,r0          // x + 452 Big
mov #0x36,r7                  // w = 54 Big
mn_dt_du_go:
add r0,r5
mov r10,r6
add r12,r6
mov.l mn_dt_dtxt,r1
jsr @r1
nop
add #0x10,r15

mn_dt_pop3:
add #0x0C,r15                 // pop vm_ptr, is_warn, valid

mn_dt_next_row:
mov.l @(0x14,r15),r0
add #0x1,r0
mov.l r0,@(0x14,r15)
bra mn_dt_row_loop
nop

mn_dt_done_near:
add #0x20,r15
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r11

.align 2
mn_dt_w300:
.word 0x012C
mn_dt_ybig0:
.word 0x0128                  // 296 (bottom-up top row of Big card)
mn_dt_ysm0:
.word 0x0082                  // 130 (bottom-up top row of Small card)
mn_dt_xb1:
.word 0x01F4                  // 500
mn_dt_xs1:
.word 0x00F4                  // 244
mn_dt_wnbig:
.word 0x00F0                  // 240
mn_dt_xvsm:
.word 0x0082                  // 130
mn_dt_xvbig:
.word 0x0118                  // 280
mn_dt_wvbig:
.word 0x00A5                  // 165
mn_dt_xusm:
.word 0x00D6                  // 214
mn_dt_xubig:
.word 0x01C4                  // 452
mn_dt_phi_off:
.word 0x0080
mn_dt_plo_off:
.word 0x0180
mn_dt_cv_off:
.word 0x0280
mn_dt_cval_off:
.word 0x0380
mn_dt_wa_off:
.word 0x0400
.align 4
mn_dt_st_va:
.long 0x0A00C500
mn_dt_hb_ptr:
.long 0x0ECCD640
mn_dt_vm_off:
.long 0x00004640
mn_dt_stbl:
.long 0x09FE6A60
mn_dt_fbuf:
.long 0x0A00CB38
mn_dt_fui:
.long 0x80000002
mn_dt_sfnt:
.long 0x0800A090
mn_dt_sfsz:
.long 0x0800A0EC
mn_dt_scol:
.long 0x091F9E3C
mn_dt_dtxt:
.long 0x091F9EC4
mn_dt_csep_d:
.long 0x00242830
mn_dt_csep_n:
.long 0x001C2026
mn_dt_crbg_d:
.long 0x003E0A0D
mn_dt_crbg_n:
.long 0x002E080A
mn_dt_cwht_d:
.long 0x00EEF0F4
mn_dt_cwht_n:
.long 0x00C0C4CC
mn_dt_csil_d:
.long 0x00B6BDC8
mn_dt_csil_n:
.long 0x008E94A0
mn_dt_cmut_d:
.long 0x00808894
mn_dt_cmut_n:
.long 0x00646B76
mn_dt_cdim_d:
.long 0x00545A64
mn_dt_cdim_n:
.long 0x0040454E
mn_dt_cred_d:
.long 0x00FF3838
mn_dt_cred_n:
.long 0x00D82C2C

// ---------------------------------------------------------------------------
// 12. Gauge Overlay Renderer: mon_draw_gauge_overlay(r4=w, r5=cid, r6=view_mode)
//     Called with XGL_FILL (0x2000) ALREADY enabled by mon_l2_hook (B3)!
// ---------------------------------------------------------------------------
.align 2
mon_draw_gauge_overlay:
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
add #-0x18,r15                // 0..15 out args, 16=w, 20=view_mode

mov.l r4,@(0x10,r15)          // w
mov r5,r12                    // r12 = cid (2..55)
mov.l r6,@(0x14,r15)          // pre-resolved view_mode (B3)
mov.l mn_go_st_va0,r14        // r14 = MON_STATE
mov.l mn_go_hb_ptr0,r1
mov.l @r1,r13                 // r13 = heap_buf
tst r13,r13
bt mn_go_done_near

// Lookup &view_meta[cid] -> r11
mov r12,r11
shll2 r11
shll2 r11
shll r11
mov.l mn_go_vm_off0,r0
add r13,r0
add r0,r11                    // r11 = &view_meta[cid]
mov.b @(0x00,r11),r0
extu.b r0,r0
cmp/eq r12,r0
bf mn_go_done_near

// Dispatch by view_mode (resolve VIEW_AUTO=0 accurately against stock widgets! A4)
mov.l @(0x14,r15),r0
tst r0,r0
bf mn_go_disp_v
// VIEW_AUTO (0): Speed(8)->skip, Torque(10)->TrqBar, Brake(22)->Dial, other 15..32->skip, else Dial iff CAP_DIAL!
// NOTE (A4): cid 9 (Accelerator Opening) and cid 22 (Brake) are stock DIALs!
mov #0x8,r1
cmp/eq r1,r12
bt mn_go_done_near
mov #0xA,r1                   // cid 10 (Torque Bar)
cmp/eq r1,r12
bt mn_go_bar_jmp
mov #0x16,r1                  // cid 22 (Brake stock DIAL)
cmp/eq r1,r12
bt mn_go_auto_cap
mov #0xF,r1
cmp/hs r1,r12
bf mn_go_auto_cap
mov #0x21,r1                  // 33
cmp/hs r1,r12
bf mn_go_done_near            // cid 15..21 & 23..32 are stock special widgets -> skip!
mn_go_auto_cap:
mov.b @(0x02,r11),r0          // vm.capabilities
tst #0x1,r0                   // CAP_DIAL?
bf mn_go_dial
bra mn_go_done_near
nop

mn_go_disp_v:
cmp/eq #0x1,r0                // VIEW_DIAL
bt mn_go_dial
cmp/eq #0x3,r0                // VIEW_ECO_BAR
bt mn_go_bar_jmp
cmp/eq #0x6,r0                // VIEW_TORQUE_BAR
bt mn_go_bar_jmp
bra mn_go_done_near
nop

mn_go_bar_jmp:
bra mn_go_bar
nop
mn_go_done_near:
bra mn_go_done
nop

// --- 12a. DIAL OVERLAY: bidirectional amber/red radial peak tick(s), NO red center digit repaint ---
mn_go_dial:
mov.l @(0x18,r14),r0          // peak_hold_mode
tst r0,r0
bt mn_go_done_near
mov.w mn_go_pv_off0,r0        // 0x03C0
add r14,r0
mov.b @(r0,r12),r0
tst r0,r0
bt mn_go_done_near

// 1) Draw peak_hi radial tick
mov r12,r2
shll2 r2
mov.w mn_go_phi_off0,r0       // 0x0080
add r14,r0
mov.l @(r0,r2),r4             // peak_hi
mov.l r4,@-r15                // save peak_hi
mov #0x0,r5                   // is_warn = 0
mov.l @(0x10,r14),r0          // gauge_warnings
tst r0,r0
bt mn_gd_hi_go
mov.b @(0x03,r11),r0
tst #0x02,r0                  // VM_FLAG_WARN_HIGH
bt mn_gd_hi_lo
mov.l @(0x14,r11),r3
cmp/ge r3,r4
bf mn_gd_hi_lo
mov #0x1,r5
bra mn_gd_hi_go
nop
mn_gd_hi_lo:
mov.b @(0x03,r11),r0
tst #0x01,r0                  // VM_FLAG_WARN_LOW (handles peak_hi == peak_lo <= warn_low!)
bt mn_gd_hi_go
mov.l @(0x10,r11),r3
cmp/gt r3,r4
bt mn_gd_hi_go
mov #0x1,r5
mn_gd_hi_go:
mov.l @(0x14,r15),r6          // w (shifted by +4 due to saved peak_hi!)
bsr mon_draw_dial_one_peak
nop

// 2) If bidirectional gauge, also draw peak_lo radial tick!
mov.l @r15+,r3                // pop saved peak_hi
mov r11,r4
bsr mon_is_bidir_vm
nop
tst r0,r0
bt mn_go_done_near
mov r12,r2
shll2 r2
mov.w mn_go_plo_off0,r0       // 0x0180
add r14,r0
mov.l @(r0,r2),r4             // peak_lo
cmp/eq r3,r4                  // identical to peak_hi? skip duplicate
bt mn_go_done_near
mov #0x0,r5                   // is_warn = 0
mov.l @(0x10,r14),r0          // gauge_warnings
tst r0,r0
bt mn_gd_lo_go
mov.b @(0x03,r11),r0
tst #0x01,r0                  // VM_FLAG_WARN_LOW
bt mn_gd_lo_go
mov.l @(0x10,r11),r3
cmp/gt r3,r4
bt mn_gd_lo_go
mov #0x1,r5
mn_gd_lo_go:
mov.l @(0x10,r15),r6          // w
bsr mon_draw_dial_one_peak
nop
bra mn_go_done
nop

// Helper: mon_draw_dial_one_peak(r4=val, r5=is_warn, r6=w) using r8=gc, r11=vm_ptr, r12=cid
.align 2
mon_draw_dial_one_peak:
sts.l PR,@-r15
mov.l r6,@-r15                // save w
mov.l r5,@-r15                // save is_warn
mov.w mn_go_w300_d,r0         // 300
cmp/gt r0,r6
bt mn_gd_sw240
mov.w mn_go_sw180,r7          // 180 deg sweep (Small Dial)
bra mn_gd_scgo
nop
mn_gd_sw240:
mov.w mn_go_sw240,r7          // 240 deg sweep (Big Dial)
mn_gd_scgo:
mov.l @(0x08,r11),r5          // min_val
mov.l @(0x0C,r11),r6          // max_val
bsr mon_scale_u32
nop                           // r0 = exact degree offset (0..240 Big, 0..180 Small)
mov.l @r15+,r1                // is_warn
mov.l r0,@-r15                // save deg_idx
mov r8,r4
tst r1,r1
bf mn_gd_pred
mov.l mn_go_camb_d0,r5        // 0x00E8AE3A (OEM amber)
mov.l mn_go_camb_n0,r6
bra mn_gd_pcol
nop
mn_gd_pred:
mov.l mn_go_cred_d0,r5
mov.l mn_go_cred_n0,r6
mn_gd_pcol:
mov.l mn_go_scol0,r1
jsr @r1
nop
mov.l @r15+,r4                // deg_idx (0..240 Big, 0..180 Small)
mov.l @r15+,r5                // w
mov r12,r6                    // cid
bsr mon_draw_dial_tick_steps
nop
lds.l @r15+,PR
rts
nop

.align 2
mn_go_phi_off0:
.word 0x0080
mn_go_plo_off0:
.word 0x0180
mn_go_pv_off0:
.word 0x03C0
mn_go_w300_d:
.word 0x012C
mn_go_sw180:
.word 0x00B4
mn_go_sw240:
.word 0x00F0
.align 4
mn_go_st_va0:
.long 0x0A00C500
mn_go_hb_ptr0:
.long 0x0ECCD640
mn_go_vm_off0:
.long 0x00004640
mn_go_camb_d0:
.long 0x00E8AE3A
mn_go_camb_n0:
.long 0x00C49230
mn_go_cred_d0:
.long 0x00FF3838
mn_go_cred_n0:
.long 0x00D82C2C
mn_go_scol0:
.long 0x091F9E3C

// --- 12b. BAR OVERLAY (Segmented/Gradient Small): compact 16px peak tick(s), NO red title! ---
mn_go_bar:
mov.l @(0x10,r15),r0          // Small only (w <= 300)
mov.w mn_go_w300,r1
cmp/gt r1,r0
bf mn_gb_small_ok
bra mn_go_done
nop
mn_gb_small_ok:
mov.l @(0x18,r14),r0          // peak_hold_mode
tst r0,r0
bt mn_go_done_near2
mov.w mn_go_pv_off,r0
add r14,r0
mov.b @(r0,r12),r0
tst r0,r0
bt mn_go_done_near2

// 1) Draw peak_hi compact 16px tick
mov r12,r2
shll2 r2
mov.w mn_go_phi_off,r0        // 0x0080
add r14,r0
mov.l @(r0,r2),r4             // peak_hi
mov.l r4,@-r15                // save peak_hi on stack
mov #0x0,r1
mov.l @(0x10,r14),r0          // gauge_warnings
tst r0,r0
bt mn_gb_hi_go
mov.b @(0x03,r11),r0
tst #0x02,r0                  // VM_FLAG_WARN_HIGH
bt mn_gb_hi_lo
mov.l @(0x14,r11),r3
cmp/ge r3,r4
bf mn_gb_hi_lo
mov #0x1,r1
bra mn_gb_hi_go
nop
mn_gb_hi_lo:
mov.b @(0x03,r11),r0
tst #0x01,r0                  // VM_FLAG_WARN_LOW (handles peak_hi == peak_lo <= warn_low!)
bt mn_gb_hi_go
mov.l @(0x10,r11),r3
cmp/gt r3,r4
bt mn_gb_hi_go
mov #0x1,r1
mn_gb_hi_go:
mov r1,r5                     // is_warn
bsr mon_draw_bar_peak_tick
nop

// 2) If bidirectional gauge, also draw peak_lo compact 16px tick!
mov.l @r15+,r3                // pop saved peak_hi
mov r11,r4
bsr mon_is_bidir_vm
nop
tst r0,r0
bt mn_go_done_near2
mov r12,r2
shll2 r2
mov.w mn_go_plo_off,r0        // 0x0180
add r14,r0
mov.l @(r0,r2),r4             // peak_lo
cmp/eq r3,r4
bt mn_go_done_near2
mov #0x0,r1
mov.l @(0x10,r14),r0          // gauge_warnings
tst r0,r0
bt mn_gb_lo_go
mov.b @(0x03,r11),r0
tst #0x01,r0                  // VM_FLAG_WARN_LOW
bt mn_gb_lo_go
mov.l @(0x10,r11),r3
cmp/gt r3,r4
bt mn_gb_lo_go
mov #0x1,r1
mn_gb_lo_go:
mov r1,r5
bsr mon_draw_bar_peak_tick
nop

mn_go_done_near2:
mn_go_done:
add #0x18,r15
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r11

// Helper: mon_draw_bar_peak_tick(r4=val, r5=is_warn) using r8=gc, r9=ox, r10=oy, r11=vm_ptr, r14=MON_STATE
// Respects MON_STATE+0x78 tick_style_flags bit 1:
//   0 (Style A): x=97..113 (16 px compact tick inside left edge of bar)
//   1 (Style B): x=76..92  (16 px compact tick directly on vertical scale axis)
.align 2
mon_draw_bar_peak_tick:
sts.l PR,@-r15
mov.l r5,@-r15                // save is_warn
mov.l @(0x08,r11),r5          // min_val
mov.l @(0x0C,r11),r6          // max_val
mov #0x5D,r7                  // 93 px (cavity height 96 - 3)
bsr mon_scale_u32
nop                           // r0 = 0..93
mov.l @r15+,r1                // is_warn
mov.l r0,@-r15                // save py
mov r8,r4
tst r1,r1
bf mn_bt_red
mov.l mn_go_camb_d,r5
mov.l mn_go_camb_n,r6
bra mn_bt_col
nop
mn_bt_red:
mov.l mn_go_cred_d,r5
mov.l mn_go_cred_n,r6
mn_bt_col:
mov.l mn_go_scol,r1
jsr @r1
nop
mov.l @r15+,r5                // py
add #0x38,r5                  // y0 = 56 + py
mov r5,r7
add #0x3,r7                   // y1 = y0 + 3
mov #0x4F,r4                  // x0 = 79 (ox 532 + 79 = 611: exact left edge of vertical bar scale ticks!)
mov #0x5C,r6                  // x1 = 92 (ox 532 + 92 = 624: exact right edge of vertical bar scale ticks, 13 px!)
mov.l mn_go_frect_fn,r1
jsr @r1
nop
lds.l @r15+,PR
rts
nop

// Helper: mon_is_bidir_vm(r4=vm_ptr) -> r0 = 1 if warn_low set OR (min_val < 0 && max_val > 0)
.align 2
mon_is_bidir_vm:
mov.b @(0x03,r4),r0
tst #0x01,r0                  // VM_FLAG_WARN_LOW?
bf mn_bd_yes
mov.l @(0x08,r4),r0           // min_val
cmp/pz r0                     // min_val >= 0?
bt mn_bd_no
mov.l @(0x0C,r4),r0           // max_val
cmp/pl r0                     // max_val > 0?
bt mn_bd_yes
mn_bd_no:
rts
mov #0x0,r0
mn_bd_yes:
rts
mov #0x1,r0

.align 2
mn_go_w300:
.word 0x012C
mn_go_phi_off:
.word 0x0080
mn_go_plo_off:
.word 0x0180
mn_go_pv_off:
.word 0x03C0
.align 4
mn_go_scol:
.long 0x091F9E3C
mn_go_camb_d:
.long 0x00E8AE3A
mn_go_camb_n:
.long 0x00C49230
mn_go_cred_d:
.long 0x00FF3838
mn_go_cred_n:
.long 0x00D82C2C
mn_go_frect_fn:
.long mon_fill_rect_fast

// ---------------------------------------------------------------------------
// 12d. Helpers for Overlay: resolve_slot_view, pick_peak_val, scale_u32, draw_dial_tick
// ---------------------------------------------------------------------------
// mon_resolve_slot_view(r4=widget, r5=heap_buf) -> r0 = VIEW_* (0=Auto, 1=Dial, 2=Numeric, 3=EcoBar, 4=Graph, 6=TrqBar)
// Uses pb_state.bound_scene (heap_buf + 0x4594, fallback CUR_SCENE) and mirrors v6_pb_resolve_view clamp (A2)!
.align 2
mon_resolve_slot_view:
mov.l mn_rv2_wtbl,r1          // 0x0C821DB0 (7 entries, stride 12!)
mov #0x0,r2
mn_rv2_l:
mov.l @r1,r0
cmp/eq r4,r0
bt mn_rv2_found
add #0x0C,r1
add #0x1,r2
mov #0x7,r0
cmp/eq r0,r2
bf mn_rv2_l
rts
mov #0x0,r0                   // fallback: VIEW_AUTO
mn_rv2_found:
// Read pb_state.bound_scene at heap_buf + 0x4594 (fallback to CUR_SCENE 0x0A171788 if 0!)
mov.l mn_rv2_bs_off,r0        // 0x4594
mov.l @(r0,r5),r0
tst r0,r0
bf mn_rv2_sp
mov.l mn_rv2_sc_va,r1         // 0x0A171788
mov.l @r1,r0
cmp/pz r0
bt mn_rv2_sp
neg r0,r0
mn_rv2_sp:
cmp/pl r0
bf mn_rv2_def
mov #0x0B,r1
cmp/hi r1,r0
bt mn_rv2_def
add #-0x1,r0
mov #0x7,r1
mulu.w r1,r0
sts MACL,r0
add r2,r0
mov.l mn_rv2_sv_off,r1        // 0x5D00
add r5,r1
mov.b @(r0,r1),r0
extu.b r0,r0
// Mirror v6_pb_resolve_view clamp: VIEW_GRAPH(4) on Small (slot!=0) -> 3;
// VIEW_SPECIAL(5) -> 0 (VIEW_AUTO); VIEW_TORQUE_BAR(6) on Big (slot==0) -> 3!
cmp/eq #0x4,r0
bf mn_rv2_c5
tst r2,r2
bt mn_rv2_ret
rts
mov #0x3,r0
mn_rv2_c5:
cmp/eq #0x5,r0
bt mn_rv2_def
cmp/eq #0x6,r0
bf mn_rv2_ret
tst r2,r2
bf mn_rv2_ret
rts
mov #0x3,r0
mn_rv2_def:
mov #0x0,r0                   // VIEW_AUTO (0)
mn_rv2_ret:
rts
nop

// mon_pick_peak_val(r4=cid, r5=vm_ptr, r6=MON_STATE) -> r0=peak_val, r1=is_peak_warn
.align 2
mon_pick_peak_val:
mov r4,r2
shll2 r2
mov.w mn_pp_phi_off,r0        // 0x0080
add r6,r0
mov.l @(r0,r2),r3             // peak_hi
mov.w mn_pp_plo_off,r0        // 0x0180
add r6,r0
mov.l @(r0,r2),r7             // peak_lo
// If VM_FLAG_WARN_LOW is set AND peak_lo <= warn_low -> show peak_lo as warning peak!
mov.b @(0x03,r5),r0
tst #0x1,r0
bt mn_pp_use_hi
mov.l @(0x10,r5),r1           // warn_low
cmp/gt r1,r7                  // peak_lo > warn_low?
bt mn_pp_use_hi
mov r7,r0
mov.l @(0x10,r6),r1           // gauge_warnings
rts
nop
mn_pp_use_hi:
mov r3,r0                     // peak_hi
mov #0x0,r1
mov.l @(0x10,r6),r2           // gauge_warnings
tst r2,r2
bt mn_pp_ret
mov r0,r3                     // save peak_hi
mov.b @(0x03,r5),r0
tst #0x2,r0                   // VM_FLAG_WARN_HIGH
bt mn_pp_ret_r3
mov.l @(0x14,r5),r2           // warn_high
cmp/ge r2,r3                  // peak_hi >= warn_high?
bf mn_pp_ret_r3
mov #0x1,r1
mn_pp_ret_r3:
mov r3,r0
mn_pp_ret:
rts
nop

// mon_scale_u32(r4=val, r5=min_v, r6=max_v, r7=range) -> r0 in [0..range]
.align 2
mon_scale_u32:
sts.l PR,@-r15
cmp/gt r5,r4
bf mn_sc_0
cmp/ge r6,r4
bt mn_sc_max
sub r5,r4                     // num = val - min_v (>0)
sub r5,r6                     // den = max_v - min_v (>0)
mul.l r7,r4                   // 32-bit num * range (safe for custom TOML ranges > 65535!)
sts MACL,r4
mov r6,r0
shlr r0                       // + (den >> 1) for nearest-integer rounding
add r0,r4
mov r6,r5
mov.l mn_rv2_udiv_fn,r1
jsr @r1
nop
cmp/hi r7,r0
bf mn_sc_ret
mn_sc_max:
mov r7,r0
bra mn_sc_ret
nop
mn_sc_0:
mov #0x0,r0
mn_sc_ret:
lds.l @r15+,PR
rts
nop

// mon_draw_dial_tick_steps(r4=deg_idx, r5=w, r6=cid)
// Draws crisp centered 3px radial peak tick flush with stock DU scale graduations using
// 241-entry 1-degree integer Q8 cos/sin LUT (idx 0 = 210 deg .. idx 240 = -30 deg).
//   Big Dial (w > 300):   240 deg sweep (210..-30 deg) -> idx = deg_idx (0..240)
//   Small Dial (w <= 300): 180 deg sweep (180..0 deg)  -> idx = deg_idx + 30 (30..210)
.align 2
mon_draw_dial_tick_steps:
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.w mn_dtk_w300,r0
cmp/gt r0,r5
bt mn_dtk_lut
add #0x1E,r4                  // +30 deg offset so 0..180 maps to 180..0 deg (idx 30..210)
mn_dtk_lut:
shll2 r4                      // * 4 bytes per (cos_q8, sin_q8)
mov.l mn_dtk_lut_va,r1
add r4,r1
mov.w @(0x00,r1),r0
mov r0,r11                    // r11 = cos_q8 (-256..+256)
mov.w @(0x02,r1),r0
mov r0,r12                    // r12 = sin_q8 (-128..+256)

// Exact live 08IT DU scale centers & tick radii (measured pixel-by-pixel on live captures):
//   Small Dial (ox=532, oy_bu=235): center (130, 54), white ticks r=84..98 (14 px) -> r=85..97 centered 3x3 (7 steps * 2)
//   Big Dial   (ox=8,   oy_bu=51):  center (260, 129), white minor r=171..186, 12h r=171..190 -> r=172..190 centered 3x3 (7 steps * 3)
mov.w mn_dtk_w300,r0
cmp/gt r0,r5
bt mn_dtk_big
mov.w mn_dtk_scx,r13          // 130
mov #0x36,r14                 // 54
mov #0x55,r4                  // r_cur = 85 (85..97 centered 3x3 -> r=84..98, exact 14 px!)
mov #0x2,r5                   // r_step = 2
mov #0x3,r6                   // sq = 3
mov #0x7,r7                   // count = 7
bra mn_dtk_loop_go
nop
mn_dtk_big:
mov.w mn_dtk_bcx,r13          // 260
mov.w mn_dtk_bcy,r14          // 129
mov.w mn_dtk_br0_b,r4         // r_cur = 172 (172..190 centered 3x3 -> r=171..191, flush with scale!)
mov #0x3,r5                   // r_step = 3
mov #0x3,r6                   // sq = 3
mov #0x7,r7                   // count = 7

mn_dtk_loop_go:
mov.l r5,@-r15                // sp+8 = r_step
mov.l r6,@-r15                // sp+4 = sq
mov.l r4,@-r15                // sp+0 = r_cur
mov.l r7,@-r15                // sp+0 = count, sp+4=r_cur, sp+8=sq, sp+12=r_step
mn_dtk_st_l:
mov.l @(0x04,r15),r2          // r_cur
// px = cx + (r_cur * cos_q8) >> 8, centered 3x3 -> [px-1, px+2)
muls.w r2,r11
sts MACL,r4
shar r4
shar r4
shar r4
shar r4
shar r4
shar r4
shar r4
shar r4
add r13,r4
add #-0x1,r4                  // x0 = px - 1
// py = cy + (r_cur * sin_q8) >> 8, centered 3x3 -> [py-1, py+2)
muls.w r2,r12
sts MACL,r5
shar r5
shar r5
shar r5
shar r5
shar r5
shar r5
shar r5
shar r5
add r14,r5
add #-0x1,r5                  // y0 = py - 1
mov.l @(0x08,r15),r0          // sq = 3
mov r4,r6
add r0,r6                     // x1 = px + 2
mov r5,r7
add r0,r7                     // y1 = py + 2
mov.l mn_rv2_frect_fn,r1
jsr @r1
nop
mov.l @(0x04,r15),r0          // r_cur
mov.l @(0x0C,r15),r1          // r_step
add r1,r0
mov.l r0,@(0x04,r15)
mov.l @(0x00,r15),r0          // count
add #-0x1,r0
mov.l r0,@(0x00,r15)
tst r0,r0
bf mn_dtk_st_l
add #0x10,r15

lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r11

.align 2
mn_pp_phi_off:
.word 0x0080
mn_pp_plo_off:
.word 0x0180
mn_dtk_w300:
.word 0x012C
mn_dtk_scx:
.word 0x0082                  // 130
mn_dtk_bcx:
.word 0x0104                  // 260
mn_dtk_bcy:
.word 0x0081                  // 129
mn_dtk_br0_b:
.word 0x00AC                  // 172 (172..190 centered -> r=171..191)
.align 4
mn_dtk_st_va:
.long 0x0A00C500
mn_rv2_wtbl:
.long 0x0C821DB0
mn_rv2_sc_va:
.long 0x0A171788
mn_rv2_bs_off:
.long 0x00004594
mn_rv2_sv_off:
.long 0x00005D00
mn_dtk_lut_va:
.long mon_trig_lut
mn_rv2_udiv_fn:
.long mon_udiv32
mn_rv2_frect_fn:
.long mon_fill_rect_fast

// ---------------------------------------------------------------------------
// 13. Chained Main Msg Hook (0x09EFD424) + Minimal Borderless Footer Alert
// ---------------------------------------------------------------------------
.align 2
mon_main_msg_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15

mov.l mn_mm_st_va0,r8         // MON_STATE
mov.l @(0x04,r8),r0           // installed?
tst r0,r0
bt mn_mm_chain

// Live root screen check via HMS_getActiveScreen() (0x08AAAA18 -> *(u32*)0x09FE683C).
// Sees NULL and new scr_w immediately on screen recreate / bank switch (zero UAF!).
mov.l mn_mm_gscr0,r1          // 0x08AAAA18
jsr @r1
nop
mov r0,r9                     // r9 = live scr_w
tst r9,r9
bt mn_mm_not_main
mov.l @r9,r1                  // *(u32*)scr_w = screen_id
mov.l mn_mm_sid_main0,r2      // 0x01A02711
cmp/eq r2,r1
bf mn_mm_not_main

// Active on MFD Main!
mov #0x1,r1
mov.l r1,@(0x38,r8)           // mfd_main_on = 1

// 1) Standalone/hot-load fallback: boot MFDMON.A/B ONLY once 0x0A170CE8 != 0!
//    During cold boot (0x0A170CE8 == 0), MFD_UI orchestrates boot via cmd 13 (zero I/O storm!).
mov.l @(0x08,r8),r1
tst r1,r1
bf mn_mm_chk_ftr
mov.l mn_mm_rstd0,r1          // 0x0A170CE8
mov.l @r1,r1
tst r1,r1
bt mn_mm_chk_ftr
mov #0x1,r4                   // dev4_confirmed = 1
mov.l mn_mm_boot_fn0,r1
jsr @r1
nop

mn_mm_chk_ftr:
// 2) B5 UAF-safe fast-path: skip recursive HMS_findWidget(0x01602713) ONLY when
//    live scr_w == cached_scr_w (+0x0710) AND footer_w != 0 AND *(footer_w + 0xEC) == mon_footer_paint_hook!
mov.w mn_mm_csw_off0,r0       // 0x0710
mov.l @(r0,r8),r2
cmp/eq r9,r2
bf mn_mm_find_ftr
mov.l @(0x30,r8),r1           // cached footer_w
tst r1,r1
bt mn_mm_find_ftr
mov.w mn_mm_ec_off0,r0        // 0x00EC
mov.l @(r0,r1),r2
mov.l mn_mm_fp_fn0,r3
cmp/eq r3,r2
bt mn_mm_inval_ftr

mn_mm_find_ftr:
mov r9,r4                     // live scr_w
mov.l mn_mm_ftr_id0,r5        // 0x01602713
mov.l mn_mm_fwid0,r1          // 0x08A9A618
jsr @r1
nop
tst r0,r0
bt mn_mm_beep
mov r0,r1                     // r1 = footer_w
mov.w mn_mm_csw_off0,r0       // 0x0710
mov.l r9,@(r0,r8)             // cached_scr_w = live scr_w
mov.w mn_mm_ec_off0,r0        // r0 = 0x00EC
mov.l @(r0,r1),r2             // current paint fn
mov.l mn_mm_fp_fn0,r3         // mon_footer_paint_hook
cmp/eq r3,r2
bf mn_mm_inst_ftr
mov.l r1,@(0x30,r8)
bra mn_mm_inval_ftr
nop
mn_mm_inst_ftr:
// Save original footer paint fn & install hook!
mov.l r1,@(0x30,r8)           // footer_w
mov.l r2,@(0x34,r8)           // saved_footer_fn
mov.l r3,@(r0,r1)
// If any footer overlay (PEAKS RESET, PEAK MAX/MIN, or off-page alert) is active on newly-hooked footer_w, force immediate repaint!
mov.w mn_mm_rf_off0,r0        // 0x0814 reset_flash_ticks
mov.l @(r0,r8),r1
tst r1,r1
bf mn_mm_force_inv
mov #0x7C,r0                  // peak_view_mode
mov.l @(r0,r8),r1
tst r1,r1
bf mn_mm_force_inv
mov.l @(0x10,r8),r0           // gauge_warnings
tst r0,r0
bt mn_mm_inval_ftr
mov.l @(0x20,r8),r0           // offpage_cid
tst r0,r0
bt mn_mm_inval_ftr
mn_mm_force_inv:
mov.l @(0x28,r8),r1
bra mn_mm_do_inval
mov.l r1,@(0x2C,r8)

mn_mm_inval_ftr:
// 3) If footer_dirty_rev != footer_last_rev, invalidate footer_w!
mov.l @(0x28,r8),r1
mov.l @(0x2C,r8),r2
cmp/eq r1,r2
bt mn_mm_beep
mov.l r1,@(0x2C,r8)
mn_mm_do_inval:
mov.l @(0x30,r8),r4
tst r4,r4
bt mn_mm_beep
mov.l mn_mm_inval0,r1         // 0x08A9A59C
jsr @r1
nop

mn_mm_beep:
// 4) Consume beep_req -> play stock OEM beep safely on HMI_menu!
mov.l @(0x1C,r8),r0
tst r0,r0
bt mn_mm_chain
mov #0x0,r0
mov.l r0,@(0x1C,r8)
mov.l mn_mm_beep_fn0,r1       // 0x08A83BA8
jsr @r1
nop
bra mn_mm_chain
nop

mn_mm_not_main:
mov #0x0,r1
mov.l r1,@(0x38,r8)
mov.l r1,@(0x30,r8)           // clear stale footer_w ptr on leaving MFD Main (no UAF!)
mov.l r1,@(0x34,r8)
mov.w mn_mm_csw_off0,r0       // 0x0710
mov.l r1,@(r0,r8)             // cached_scr_w = 0

mn_mm_chain:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l mn_mm_st_va0,r1
add #0x40,r1
mov.l @(0x0C,r1),r1           // saved_hooks[3]
jmp @r1
nop
.align 2
mn_mm_ec_off0:
.word 0x00EC
mn_mm_csw_off0:
.word 0x0710
mn_mm_rf_off0:
.word 0x0814
.align 4
mn_mm_st_va0:
.long 0x0A00C500
mn_mm_gscr0:
.long 0x08AAAA18
mn_mm_sid_main0:
.long 0x01A02711
mn_mm_ftr_id0:
.long 0x01602713
mn_mm_fwid0:
.long 0x08A9A618
mn_mm_fp_fn0:
.long mon_footer_paint_hook
mn_mm_inval0:
.long 0x08A9A59C
mn_mm_beep_fn0:
.long 0x08A83BA8
mn_mm_boot_fn0:
.long mon_boot_load_ex
mn_mm_rstd0:
.long 0x0A170CE8

// Chained Screen OPEN hook (0x09EFD1D8 -> saved_open_hook -> MFD_UI -> stock 0x091E2E04):
// Runs AFTER stock OPEN creates widgets and BEFORE the very first PAINT of the new page,
// hooking footer_w (0x01602713 + 0xEC) so off-page footer alerts draw on frame 0 with ZERO flicker!
.align 2
mon_main_open_hook:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov.l mn_mo_st_va,r8          // MON_STATE (0x0A00C500)
mov #0x74,r0
mov.l @(r0,r8),r1             // saved_open_hook
tst r1,r1
bt mn_mo_ret0
jsr @r1                       // r4..r7 strictly preserved for MFD_UI & stock OPEN!
nop
mov.l r0,@-r15                // preserve stock OPEN return value
mov.l @(0x04,r8),r0           // installed?
tst r0,r0
bt mn_mo_done
mov.l mn_mo_gscr,r1           // 0x08AAAA18
jsr @r1
nop
mov r0,r9                     // r9 = live scr_w
tst r9,r9
bt mn_mo_done
mov.l @r9,r1
mov.l mn_mo_sid_m,r2          // 0x01A02711
cmp/eq r2,r1
bf mn_mo_done
mov #0x1,r1
mov.l r1,@(0x38,r8)           // mfd_main_on = 1
mov r9,r4                     // scr_w
mov.l mn_mo_ftr_id,r5         // 0x01602713
mov.l mn_mo_fwid,r1           // 0x08A9A618
jsr @r1
nop
tst r0,r0
bt mn_mo_done
mov r0,r1                     // footer_w
mov.w mn_mo_csw_off,r0        // 0x0710
mov.l r9,@(r0,r8)             // cached_scr_w = live scr_w
mov.w mn_mo_ec_off,r0         // 0x00EC
mov.l @(r0,r1),r2             // current paint fn
mov.l mn_mo_fp_fn,r3          // mon_footer_paint_hook
cmp/eq r3,r2
bf mn_mo_inst
mov.l r1,@(0x30,r8)
bra mn_mo_sync
nop
mn_mo_inst:
mov.l r1,@(0x30,r8)           // footer_w
mov.l r2,@(0x34,r8)           // saved_footer_fn
mov.l r3,@(r0,r1)             // install hook BEFORE first PAINT!
mn_mo_sync:
mov.l @(0x28,r8),r0
mov.l r0,@(0x2C,r8)
mn_mo_done:
mov.l @r15+,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8
mn_mo_ret0:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
mn_mo_ec_off:
.word 0x00EC
mn_mo_csw_off:
.word 0x0710
.align 4
mn_mo_st_va:
.long 0x0A00C500
mn_mo_gscr:
.long 0x08AAAA18
mn_mo_sid_m:
.long 0x01A02711
mn_mo_ftr_id:
.long 0x01602713
mn_mo_fwid:
.long 0x08A9A618
mn_mo_fp_fn:
.long mon_footer_paint_hook

// Minimal borderless OEM footer paint hook on 0x01602713 + 0xEC
// Stock paint ABI: r4=widget, r5=gc, r6=x, r7=y
// Priority:
//   1) reset_flash_ticks != 0 -> subtle amber fade + "PEAKS RESET"
//   2) peak_view_mode != 0    -> subtle amber fade + "PEAK MAX" (1) / "PEAK MIN" (2)
//   3) gauge_warnings && offpage_cid != 0 -> crimson fade + "[k/N] <TITLE>  <VAL> <UNIT>" (or "<TITLE>  <VAL> <UNIT>")
//   4) otherwise -> stock footer_fn ("PRESET N")
.align 2
mon_footer_paint_hook:
mov.l mn_mm_st_va,r1
mov #0x08,r0
shll8 r0
add #0x14,r0                  // 0x0814 reset_flash_ticks
mov.l @(r0,r1),r2
tst r2,r2
bf mn_fp_mode_rst
mov #0x7C,r0                  // peak_view_mode
mov.l @(r0,r1),r2
tst r2,r2
bf mn_fp_mode_pk
mov.l @(0x10,r1),r0           // gauge_warnings == 1?
tst r0,r0
bt mn_fp_stk_jmp
mov.l @(0x20,r1),r0           // offpage_cid != 0?
tst r0,r0
bf mn_fp_mode_warn
mn_fp_stk_jmp:
bra mn_fp_stock
nop

mn_fp_mode_rst:
mov #0x1,r2                   // banner_kind = 1 ("PEAKS RESET")
bra mn_fp_active
mov #0x0,r0                   // cid = 0
mn_fp_mode_pk:
// r2 = 1 (PEAK MAX) or 2 (PEAK MIN) -> banner_kind = r2 + 1 (2 or 3)
add #0x1,r2
bra mn_fp_active
mov #0x0,r0
mn_fp_mode_warn:
mov #0x0,r2                   // banner_kind = 0 (crimson off-page warn), r0 = offpage_cid

mn_fp_active:
// Paint minimal borderless fade + crisp amber/red banner text
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15
add #-0x48,r15
add #-0x48,r15                // 0x90 frame: 0..15 out, 16..23 w/h, 24..127 ctx_save, 0x80=val, 0x84=cnt, 0x88=idx

mov r5,r8                     // gc
mov r6,r9                     // ox
exts.w r9,r9
mov r7,r10                    // oy
exts.w r10,r10
mov r0,r12                    // offpage_cid (0 if amber banner)
mov r2,r13                    // banner_kind (0=warn, 1=PEAKS RESET, 2=PEAK MAX, 3=PEAK MIN)

// Consistent cross-task snapshot of (cid, val, cnt, idx) via seqlock retry (zero torn reads!)
tst r13,r13
bf mn_fp_snap_done
mov.l mn_mm_st_va,r1
mov #0x4,r7                   // max 4 attempts
mn_fp_snap_lp:
mov.l @(0x28,r1),r6           // rev1 = footer_dirty_rev
mov.l @(0x20,r1),r12          // cid
mov.l @(0x24,r1),r2           // val
mov #0x08,r0
shll8 r0                      // 0x0800
mov.l @(r0,r1),r3             // cnt
add #0x04,r0                  // 0x0804
mov.l @(r0,r1),r4             // idx
mov.l @(0x28,r1),r5           // rev2
cmp/eq r6,r5
bf mn_fp_snap_retry
mov.l @(0x20,r1),r5
cmp/eq r12,r5
bf mn_fp_snap_retry
mov.l @(0x24,r1),r5
cmp/eq r2,r5
bf mn_fp_snap_retry
bra mn_fp_snap_ok
nop
mn_fp_snap_retry:
dt r7
bf mn_fp_snap_lp
mn_fp_snap_ok:
mov r15,r5
add #0x40,r5
add #0x40,r5                  // r5 = sp + 0x80
mov.l r2,@(0x00,r5)           // snap_val
mov.l r3,@(0x04,r5)           // snap_cnt
mov.l r4,@(0x08,r5)           // snap_idx
tst r12,r12
bf mn_fp_snap_done
// Warning cleared concurrently -> unwind and delegate cleanly to stock footer!
add #0x48,r15
add #0x48,r15
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l mn_mm_st_va,r1
bra mn_fp_stock
nop

mn_fp_snap_done:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_fp_sctx,r1
jsr @r1
nop
mov r8,r4
mov.l mn_fp_ictx_fn,r1
jsr @r1
nop

// Get widget w, h (saved r4 at 0x90 + 10*4 = 0xB8)
mov #0x5C,r0
shll r0                       // 0xB8
mov.l @(r0,r15),r4            // saved r4 (widget)
mov r15,r5
add #0x10,r5                  // &w
mov r15,r6
add #0x12,r6                  // &h
mov.l mn_fp_gsz,r1
jsr @r1
nop

// B1: Zero-overdraw 8-band RGB565-exact horizontal gradient (1.0x pixel fill, 1 hoisted XGL_FILL!):
//   - Top & bottom 4 px black borders: (0, 0, w, 4) and (0, h-4, w, h)
//   - 8 non-overlapping 12 px left & right wing bands (i = 0..7 -> 96 px feather, exact 5-bit R 0..56!)
//   - 1 center band [96 .. w-96, 4 .. h-4] in 0x003C0609 (crimson) or 0x003C2D09 (amber)
mov.w @(0x10,r15),r0
exts.w r0,r11                 // w
mov.w @(0x12,r15),r0
exts.w r0,r0                  // h
mov.l r0,@(0x14,r15)

mov.l mn_fp_xfb_fn,r1
jsr @r1                       // mon_xgl_fill_begin -> r0 = was_fill_en
nop
mov.l r0,@-r15                // sp+0 = was_fill_en (+4 shift -> h at @(0x18,r15))

// Black top & bottom 4 px border strips
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l mn_fp_scol,r1
jsr @r1
nop
mov #0x0,r4
mov #0x0,r5
mov r11,r6
mov #0x4,r7
mov.l mn_fp_frect_fn,r1       // mon_fill_rect_fast
jsr @r1
nop
mov #0x0,r4
mov.l @(0x18,r15),r7          // h
mov r7,r5
add #-0x4,r5                  // h - 4
mov r11,r6
mov.l mn_fp_frect_fn,r1
jsr @r1
nop

// 8 non-overlapping 12 px wing bands on both sides (i = 0..7 -> exact 8 RGB565 R levels!)
mov #0x0,r2                   // i = 0..7
mn_fp_grad_lp:
mov #0x8,r0
cmp/hs r0,r2
bt mn_fp_grad_ctr
mov r2,r5
shll2 r5
shll r5                       // R = i * 8 (0..56)
shll16 r5
tst r13,r13
bf mn_fp_g_amb
mov r2,r0
add r2,r0
add r2,r0                     // i * 3
shlr2 r0                      // G = (i * 3) >> 2 (crimson)
bra mn_fp_g_pk
nop
mn_fp_g_amb:
mov r2,r0
add r2,r0
add r2,r0                     // i * 3
shll r0                       // G = i * 6 (amber)
mn_fp_g_pk:
shll8 r0
or r0,r5
or r2,r5                      // B = i -> 0x00RRGGBB
mov r5,r6
mov.l r2,@-r15                // save i (+8 shift -> h at @(0x1C,r15))
mov r8,r4
mov.l mn_fp_scol,r1
jsr @r1
nop
// Left wing: [i*12 .. (i+1)*12, 4 .. h-4]
mov.l @(0x00,r15),r2          // i
mov r2,r4
shll2 r4
mov r4,r0
add r4,r4
add r0,r4                     // x0 = i * 12
mov r4,r6
add #0x0C,r6                  // x1 = x0 + 12
mov #0x4,r5
mov.l @(0x1C,r15),r7          // h
add #-0x4,r7                  // h - 4
mov.l mn_fp_frect_fn,r1
jsr @r1
nop
// Right wing: [w - (i+1)*12 .. w - i*12, 4 .. h-4]
mov.l @(0x00,r15),r2          // i
mov r2,r0
shll2 r0
mov r0,r3
add r0,r0
add r3,r0                     // i * 12
mov r11,r6
sub r0,r6                     // x1 = w - i * 12
mov r6,r4
add #-0x0C,r4                 // x0 = x1 - 12
mov #0x4,r5
mov.l @(0x1C,r15),r7          // h
add #-0x4,r7
mov.l mn_fp_frect_fn,r1
jsr @r1
nop
mov.l @r15+,r2                // restore i
bra mn_fp_grad_lp
add #0x1,r2

mn_fp_grad_ctr:
// Center band [96 .. w-96, 4 .. h-4] in peak crimson (0x003C0609) or amber (0x003C2D09)
mov r8,r4
tst r13,r13
bf mn_fp_ctr_amb
mov.l mn_fp_ccrm,r5           // 0x003C0609
bra mn_fp_ctr_col
nop
mn_fp_ctr_amb:
mov.l mn_fp_camb_bg,r5        // 0x003C2D09
mn_fp_ctr_col:
mov r5,r6
mov.l mn_fp_scol,r1
jsr @r1
nop
mov #0x60,r4                  // x0 = 96
mov r11,r6
add #-0x60,r6                 // x1 = w - 96
cmp/gt r4,r6
bf mn_fp_grad_dn
mov #0x4,r5
mov.l @(0x18,r15),r7          // h
add #-0x4,r7
mov.l mn_fp_frect_fn,r1
jsr @r1
nop
mn_fp_grad_dn:
mov.l @r15+,r4                // pop was_fill_en
mov.l mn_fp_xfe_fn,r1
jsr @r1                       // mon_xgl_fill_end
nop

// Choose text string: amber static banner (banner_kind 1..3) vs formatted off-page warning (0)
tst r13,r13
bt mn_fp_fmt_warn
mov.l mn_fp_str_rst,r4        // kind 1: "PEAKS RESET"
mov #0x1,r0
cmp/eq r0,r13
bt mn_fp_cpy_amb
mov.l mn_fp_str_pmax,r4       // kind 2: "PEAK MAX"
mov #0x2,r0
cmp/eq r0,r13
bt mn_fp_cpy_amb
mov.l mn_fp_str_pmin,r4       // kind 3: "PEAK MIN"
mn_fp_cpy_amb:
mov.l mn_fp_fbuf,r5
mov.l mn_fp_scpy_fn,r1
jsr @r1
nop
bra mn_fp_draw
nop

mn_fp_fmt_warn:
// Format "[k/N] <TITLE>  <VAL> <UNIT>" (if offpage_count >= 2) or "<TITLE>  <VAL> <UNIT>"
mov.l mn_fp_hb_ptr,r1
mov.l @r1,r2
tst r2,r2
bt mn_fp_rctx_j
mov r12,r3
shll2 r3
shll2 r3
shll r3
mov.l mn_fp_vm_off,r0
add r2,r0
add r0,r3                     // r3 = &view_meta[offpage_cid]
mov.l r3,@-r15                // save vm_ptr

mov.l mn_fp_fbuf,r5           // cursor in footer_buf
// Check snap_cnt (sp + 0x84 + 4 due to pushed vm_ptr = sp + 0x88) >= 2 -> prepend "[<idx+1>/<cnt>] "
mov r15,r1
add #0x44,r1
add #0x40,r1                  // r1 = &snap_val (shifted +4 for vm_ptr on stack!)
mov.l @(0x04,r1),r2           // snap_cnt
mov #0x2,r0
cmp/hs r0,r2
bf mn_fp_no_idx
mov #0x5B,r0                  // '['
mov.b r0,@r5
add #0x1,r5
mov.l @(0x08,r1),r0           // snap_idx
add #0x1,r0                   // 1-based index
mov.l r2,@-r15                // save cnt
mov.l r5,@-r15                // save cursor
mov r5,r4
mov r0,r5
mov #0x0,r6                   // FMT_INT
mov #0x1,r7
mov.l mn_fp_fmt_fn,r1
jsr @r1
nop
mov.l @r15+,r5
add r0,r5
mov #0x2F,r0                  // '/'
mov.b r0,@r5
add #0x1,r5
mov.l @r15+,r2                // cnt
mov.l r5,@-r15
mov r5,r4
mov r2,r5
mov #0x0,r6                   // FMT_INT
mov #0x1,r7
mov.l mn_fp_fmt_fn,r1
jsr @r1
nop
mov.l @r15+,r5
add r0,r5
mov #0x5D,r0                  // ']'
mov.b r0,@r5
add #0x1,r5
mov #0x20,r0                  // ' '
mov.b r0,@r5
add #0x1,r5
bra mn_fp_no_idx
nop
mn_fp_rctx_j:
bra mn_fp_rctx
nop

mn_fp_no_idx:
// Copy title
mov.l @(0x00,r15),r3          // vm_ptr
mov.w @(0x04,r3),r0
extu.w r0,r0
shll2 r0
mov.l mn_fp_stbl,r2
mov.l @(r0,r2),r4
tst r4,r4
bt mn_fp_sp
mov.l mn_fp_scpy_fn,r1
jsr @r1
nop
mov r0,r5
mn_fp_sp:
mov #0x20,r0
mov.b r0,@r5
add #0x1,r5
mov.b r0,@r5
add #0x1,r5
// Append formatted snap_val (sp + 0x80 + 4 due to pushed vm_ptr = sp + 0x84)
mov.l @(0x00,r15),r3          // vm_ptr
mov r15,r1
add #0x44,r1
add #0x40,r1
mov.l @(0x00,r1),r2           // snap_val
mov r5,r4                     // dst
mov r2,r5                     // val
mov.b @(0x01,r3),r0
extu.b r0,r6                  // fmt
mov #0x1,r7                   // valid
mov.l r4,@-r15
mov.l mn_fp_fmt_fn,r1
jsr @r1
nop
mov.l @r15+,r5
add r0,r5                     // cursor after val
// Append space + unit if unit_sid != 0
mov.l @r15+,r3                // vm_ptr
mov.w @(0x06,r3),r0
extu.w r0,r0
tst r0,r0
bt mn_fp_draw
shll2 r0
mov.l mn_fp_stbl,r2
mov.l @(r0,r2),r4
tst r4,r4
bt mn_fp_draw
mov #0x20,r0
mov.b r0,@r5
add #0x1,r5
mov.l mn_fp_scpy_fn,r1
jsr @r1
nop

mn_fp_draw:
mov r8,r4
mov.l mn_fp_fui,r5
mov.l mn_fp_sfnt,r1
jsr @r1
nop
mov r8,r4
mov #0x1C,r5                  // 28 px (matches OEM footer title!)
mov #0x1C,r6
mov.l mn_fp_sfsz,r1
jsr @r1
nop
mov r8,r4
tst r13,r13
bf mn_fp_camb
mov.l mn_fp_cred_d,r5
mov.l mn_fp_cred_n,r6
bra mn_fp_tcol
nop
mn_fp_camb:
mov.l mn_fp_camb_d,r5
mov.l mn_fp_camb_n,r6
mn_fp_tcol:
mov.l mn_fp_scol,r1
jsr @r1
nop
mov.l @(0x14,r15),r0          // h
mov.l r0,@(0x00,r15)
mov #0x28,r0
mov.l r0,@(0x04,r15)
mov.l mn_fp_fbuf,r0
mov.l r0,@(0x08,r15)
mov #0x22,r0                  // center H+V
mov.l r0,@(0x0C,r15)
mov r8,r4
mov r9,r5
mov r10,r6
mov r11,r7
mov.l mn_fp_dtxt,r1
jsr @r1
nop

mn_fp_rctx:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l mn_fp_rctx_fn,r1
jsr @r1
nop
add #0x48,r15
add #0x48,r15
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

mn_fp_stock:
mov.l @(0x34,r1),r1           // saved_footer_fn
tst r1,r1
bt mn_fp_ret0
jmp @r1
nop
mn_fp_ret0:
rts
nop

.align 2
mn_mm_ec_off:
.word 0x00EC
mn_fp_rf_off:
.word 0x0814
mn_fp_oc_off:
.word 0x0800
mn_fp_oi_off:
.word 0x0804
.align 4
mn_mm_st_va:
.long 0x0A00C500
mn_mm_gscr:
.long 0x08AAAA18
mn_mm_sid_main:
.long 0x01A02711
mn_mm_ftr_id:
.long 0x01602713
mn_mm_fwid:
.long 0x08A9A618
mn_mm_fp_fn:
.long mon_footer_paint_hook
mn_mm_inval:
.long 0x08A9A59C
mn_mm_beep_fn:
.long 0x08A83BA8
mn_fp_sctx:
.long 0x091F9C08
mn_fp_rctx_fn:
.long 0x091F9C68
mn_fp_gsz:
.long 0x08A982CC
mn_fp_scol:
.long 0x091F9E3C
mn_fp_sfnt:
.long 0x0800A090
mn_fp_sfsz:
.long 0x0800A0EC
mn_fp_dtxt:
.long 0x091F9EC4
mn_fp_fui:
.long 0x80000002
mn_fp_hb_ptr:
.long 0x0ECCD640
mn_fp_vm_off:
.long 0x00004640
mn_fp_stbl:
.long 0x09FE6A60
mn_fp_fbuf:
.long 0x0A00CB60
mn_fp_cg1:
.long 0x00220406
mn_fp_cg2:
.long 0x003A070A
mn_fp_ag1_c:
.long 0x00221806
mn_fp_ag2_c:
.long 0x0038280A
mn_fp_cred_d:
.long 0x00FF3838
mn_fp_cred_n:
.long 0x00D82C2C
mn_fp_camb_d:
.long 0x00E8AE3A
mn_fp_camb_n:
.long 0x00C49230
mn_fp_str_pmax:
.long mon_str_pk_max
mn_fp_str_pmin:
.long mon_str_pk_min
mn_fp_str_rst:
.long mon_str_pk_rst
mn_mm_boot_fn:
.long mon_try_boot_cfg
mn_fp_ictx_fn:
.long mon_init_ctx
mn_fp_ccrm:
.long 0x003C0609
mn_fp_camb_bg:
.long 0x003C2D09
mn_fp_xfb_fn:
.long mon_xgl_fill_begin
mn_fp_xfe_fn:
.long mon_xgl_fill_end
mn_fp_frect_fn:
.long mon_fill_rect_fast
mn_fp_scpy_fn:
.long mon_strcpy
mn_fp_fmt_fn:
.long mon_fmt_val

// ---------------------------------------------------------------------------
// 14. Static Data: Integer Q8 Cos/Sin LUT (241 entries: 210 deg -> -30 deg, exact 1-deg step)
//     Index 0 = 210 deg, Index 30 = 180 deg (-256, 0), Index 120 = 90 deg (0, +256),
//     Index 210 = 0 deg (+256, 0), Index 240 = -30 deg (+222, -128)
// ---------------------------------------------------------------------------
.align 4
mon_trig_lut:
.word 0xFF22, 0xFF80, 0xFF20, 0xFF84, 0xFF1E, 0xFF88, 0xFF1C, 0xFF8C, 0xFF1A, 0xFF90
.word 0xFF18, 0xFF94, 0xFF16, 0xFF98, 0xFF14, 0xFF9C, 0xFF13, 0xFFA0, 0xFF11, 0xFFA4
.word 0xFF0F, 0xFFA8, 0xFF0E, 0xFFAD, 0xFF0D, 0xFFB1, 0xFF0B, 0xFFB5, 0xFF0A, 0xFFB9
.word 0xFF09, 0xFFBE, 0xFF08, 0xFFC2, 0xFF07, 0xFFC6, 0xFF06, 0xFFCB, 0xFF05, 0xFFCF
.word 0xFF04, 0xFFD4, 0xFF03, 0xFFD8, 0xFF02, 0xFFDC, 0xFF02, 0xFFE1, 0xFF01, 0xFFE5
.word 0xFF01, 0xFFEA, 0xFF01, 0xFFEE, 0xFF00, 0xFFF3, 0xFF00, 0xFFF7, 0xFF00, 0xFFFC
.word 0xFF00, 0x0000, 0xFF00, 0x0004, 0xFF00, 0x0009, 0xFF00, 0x000D, 0xFF01, 0x0012
.word 0xFF01, 0x0016, 0xFF01, 0x001B, 0xFF02, 0x001F, 0xFF02, 0x0024, 0xFF03, 0x0028
.word 0xFF04, 0x002C, 0xFF05, 0x0031, 0xFF06, 0x0035, 0xFF07, 0x003A, 0xFF08, 0x003E
.word 0xFF09, 0x0042, 0xFF0A, 0x0047, 0xFF0B, 0x004B, 0xFF0D, 0x004F, 0xFF0E, 0x0053
.word 0xFF0F, 0x0058, 0xFF11, 0x005C, 0xFF13, 0x0060, 0xFF14, 0x0064, 0xFF16, 0x0068
.word 0xFF18, 0x006C, 0xFF1A, 0x0070, 0xFF1C, 0x0074, 0xFF1E, 0x0078, 0xFF20, 0x007C
.word 0xFF22, 0x0080, 0xFF25, 0x0084, 0xFF27, 0x0088, 0xFF29, 0x008B, 0xFF2C, 0x008F
.word 0xFF2E, 0x0093, 0xFF31, 0x0096, 0xFF34, 0x009A, 0xFF36, 0x009E, 0xFF39, 0x00A1
.word 0xFF3C, 0x00A5, 0xFF3F, 0x00A8, 0xFF42, 0x00AB, 0xFF45, 0x00AF, 0xFF48, 0x00B2
.word 0xFF4B, 0x00B5, 0xFF4E, 0x00B8, 0xFF51, 0x00BB, 0xFF55, 0x00BE, 0xFF58, 0x00C1
.word 0xFF5B, 0x00C4, 0xFF5F, 0x00C7, 0xFF62, 0x00CA, 0xFF66, 0x00CC, 0xFF6A, 0x00CF
.word 0xFF6D, 0x00D2, 0xFF71, 0x00D4, 0xFF75, 0x00D7, 0xFF78, 0x00D9, 0xFF7C, 0x00DB
.word 0xFF80, 0x00DE, 0xFF84, 0x00E0, 0xFF88, 0x00E2, 0xFF8C, 0x00E4, 0xFF90, 0x00E6
.word 0xFF94, 0x00E8, 0xFF98, 0x00EA, 0xFF9C, 0x00EC, 0xFFA0, 0x00ED, 0xFFA4, 0x00EF
.word 0xFFA8, 0x00F1, 0xFFAD, 0x00F2, 0xFFB1, 0x00F3, 0xFFB5, 0x00F5, 0xFFB9, 0x00F6
.word 0xFFBE, 0x00F7, 0xFFC2, 0x00F8, 0xFFC6, 0x00F9, 0xFFCB, 0x00FA, 0xFFCF, 0x00FB
.word 0xFFD4, 0x00FC, 0xFFD8, 0x00FD, 0xFFDC, 0x00FE, 0xFFE1, 0x00FE, 0xFFE5, 0x00FF
.word 0xFFEA, 0x00FF, 0xFFEE, 0x00FF, 0xFFF3, 0x0100, 0xFFF7, 0x0100, 0xFFFC, 0x0100
.word 0x0000, 0x0100, 0x0004, 0x0100, 0x0009, 0x0100, 0x000D, 0x0100, 0x0012, 0x00FF
.word 0x0016, 0x00FF, 0x001B, 0x00FF, 0x001F, 0x00FE, 0x0024, 0x00FE, 0x0028, 0x00FD
.word 0x002C, 0x00FC, 0x0031, 0x00FB, 0x0035, 0x00FA, 0x003A, 0x00F9, 0x003E, 0x00F8
.word 0x0042, 0x00F7, 0x0047, 0x00F6, 0x004B, 0x00F5, 0x004F, 0x00F3, 0x0053, 0x00F2
.word 0x0058, 0x00F1, 0x005C, 0x00EF, 0x0060, 0x00ED, 0x0064, 0x00EC, 0x0068, 0x00EA
.word 0x006C, 0x00E8, 0x0070, 0x00E6, 0x0074, 0x00E4, 0x0078, 0x00E2, 0x007C, 0x00E0
.word 0x0080, 0x00DE, 0x0084, 0x00DB, 0x0088, 0x00D9, 0x008B, 0x00D7, 0x008F, 0x00D4
.word 0x0093, 0x00D2, 0x0096, 0x00CF, 0x009A, 0x00CC, 0x009E, 0x00CA, 0x00A1, 0x00C7
.word 0x00A5, 0x00C4, 0x00A8, 0x00C1, 0x00AB, 0x00BE, 0x00AF, 0x00BB, 0x00B2, 0x00B8
.word 0x00B5, 0x00B5, 0x00B8, 0x00B2, 0x00BB, 0x00AF, 0x00BE, 0x00AB, 0x00C1, 0x00A8
.word 0x00C4, 0x00A5, 0x00C7, 0x00A1, 0x00CA, 0x009E, 0x00CC, 0x009A, 0x00CF, 0x0096
.word 0x00D2, 0x0093, 0x00D4, 0x008F, 0x00D7, 0x008B, 0x00D9, 0x0088, 0x00DB, 0x0084
.word 0x00DE, 0x0080, 0x00E0, 0x007C, 0x00E2, 0x0078, 0x00E4, 0x0074, 0x00E6, 0x0070
.word 0x00E8, 0x006C, 0x00EA, 0x0068, 0x00EC, 0x0064, 0x00ED, 0x0060, 0x00EF, 0x005C
.word 0x00F1, 0x0058, 0x00F2, 0x0053, 0x00F3, 0x004F, 0x00F5, 0x004B, 0x00F6, 0x0047
.word 0x00F7, 0x0042, 0x00F8, 0x003E, 0x00F9, 0x003A, 0x00FA, 0x0035, 0x00FB, 0x0031
.word 0x00FC, 0x002C, 0x00FD, 0x0028, 0x00FE, 0x0024, 0x00FE, 0x001F, 0x00FF, 0x001B
.word 0x00FF, 0x0016, 0x00FF, 0x0012, 0x0100, 0x000D, 0x0100, 0x0009, 0x0100, 0x0004
.word 0x0100, 0x0000, 0x0100, 0xFFFC, 0x0100, 0xFFF7, 0x0100, 0xFFF3, 0x00FF, 0xFFEE
.word 0x00FF, 0xFFEA, 0x00FF, 0xFFE5, 0x00FE, 0xFFE1, 0x00FE, 0xFFDC, 0x00FD, 0xFFD8
.word 0x00FC, 0xFFD4, 0x00FB, 0xFFCF, 0x00FA, 0xFFCB, 0x00F9, 0xFFC6, 0x00F8, 0xFFC2
.word 0x00F7, 0xFFBE, 0x00F6, 0xFFB9, 0x00F5, 0xFFB5, 0x00F3, 0xFFB1, 0x00F2, 0xFFAD
.word 0x00F1, 0xFFA8, 0x00EF, 0xFFA4, 0x00ED, 0xFFA0, 0x00EC, 0xFF9C, 0x00EA, 0xFF98
.word 0x00E8, 0xFF94, 0x00E6, 0xFF90, 0x00E4, 0xFF8C, 0x00E2, 0xFF88, 0x00E0, 0xFF84
.word 0x00DE, 0xFF80

// ---------------------------------------------------------------------------
// 15. Static Strings & End Marker
// ---------------------------------------------------------------------------
.align 4
mon_str_t1_pkr:
.byte 0x54,0x61,0x62,0x6C,0x65,0x20,0x31,0x3A,0x20,0x45,0x6E,0x67,0x69,0x6E,0x65,0x20,0x48,0x65,0x61,0x6C,0x74,0x68,0x00  // "Table 1: Engine Health"
mon_str_t2_pkr:
.byte 0x54,0x61,0x62,0x6C,0x65,0x20,0x32,0x3A,0x20,0x46,0x75,0x65,0x6C,0x20,0x26,0x20,0x54,0x72,0x69,0x6D,0x73,0x00  // "Table 2: Fuel & Trims"
mon_str_t3_pkr:
.byte 0x54,0x61,0x62,0x6C,0x65,0x20,0x33,0x3A,0x20,0x43,0x68,0x61,0x73,0x73,0x69,0x73,0x20,0x26,0x20,0x44,0x72,0x69,0x76,0x65,0x00  // "Table 3: Chassis & Drive"
mon_str_t4_pkr:
.byte 0x54,0x61,0x62,0x6C,0x65,0x20,0x34,0x3A,0x20,0x43,0x75,0x73,0x74,0x6F,0x6D,0x20,0x54,0x61,0x62,0x6C,0x65,0x00  // "Table 4: Custom Table"
mon_str_t1_sh:
.byte 0x54,0x41,0x42,0x4C,0x45,0x20,0x31,0x00  // "TABLE 1"
mon_str_t2_sh:
.byte 0x54,0x41,0x42,0x4C,0x45,0x20,0x32,0x00  // "TABLE 2"
mon_str_t3_sh:
.byte 0x54,0x41,0x42,0x4C,0x45,0x20,0x33,0x00  // "TABLE 3"
mon_str_t4_sh:
.byte 0x54,0x41,0x42,0x4C,0x45,0x20,0x34,0x00  // "TABLE 4"
mon_str_beep_off:
.byte 0x57,0x61,0x72,0x6E,0x69,0x6E,0x67,0x20,0x42,0x65,0x65,0x70,0x3A,0x20,0x4F,0x46,0x46,0x00  // "Warning Beep: OFF"
mon_str_beep_once:
.byte 0x57,0x61,0x72,0x6E,0x69,0x6E,0x67,0x20,0x42,0x65,0x65,0x70,0x3A,0x20,0x4F,0x6E,0x63,0x65,0x00  // "Warning Beep: Once"
mon_str_beep_rep:
.byte 0x57,0x61,0x72,0x6E,0x69,0x6E,0x67,0x20,0x42,0x65,0x65,0x70,0x3A,0x20,0x52,0x65,0x70,0x65,0x61,0x74,0x00  // "Warning Beep: Repeat"
mon_str_peak_off:
.byte 0x50,0x65,0x61,0x6B,0x20,0x48,0x6F,0x6C,0x64,0x3A,0x20,0x4F,0x46,0x46,0x00  // "Peak Hold: OFF"
mon_str_peak_ses:
.byte 0x50,0x65,0x61,0x6B,0x20,0x48,0x6F,0x6C,0x64,0x3A,0x20,0x53,0x65,0x73,0x73,0x69,0x6F,0x6E,0x00  // "Peak Hold: Session"
mon_str_peak_5s:
.byte 0x50,0x65,0x61,0x6B,0x20,0x48,0x6F,0x6C,0x64,0x3A,0x20,0x35,0x73,0x20,0x44,0x65,0x63,0x61,0x79,0x00  // "Peak Hold: 5s Decay"
mon_str_tbhdr_pre:
.byte 0x45,0x64,0x69,0x74,0x20,0x54,0x61,0x62,0x6C,0x65,0x20,0x52,0x6F,0x77,0x73,0x20,0x20,0x28,0x00  // "Edit Table Rows  ("
mon_str_tbhdr_suf:
.byte 0x20,0x2F,0x20,0x36,0x29,0x00  // " / 6)"
mon_str_dir1:
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x00  // "/dev4/USER/MFD"
mon_str_dir2:
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x00  // "/dev4/USER/MFD/MTR"
mon_str_ptha:
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x2F,0x4D,0x46,0x44,0x4D,0x4F,0x4E,0x2E,0x41,0x00  // "/dev4/USER/MFD/MTR/MFDMON.A"
mon_str_pthb:
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x2F,0x4D,0x46,0x44,0x4D,0x4F,0x4E,0x2E,0x42,0x00  // "/dev4/USER/MFD/MTR/MFDMON.B"
mon_str_edit_tbl:
.byte 0x45,0x64,0x69,0x74,0x20,0x54,0x61,0x62,0x6C,0x65,0x20,0x52,0x6F,0x77,0x73,0x00  // "Edit Table Rows"
mon_str_rst_peak:
.byte 0x52,0x65,0x73,0x65,0x74,0x20,0x50,0x65,0x61,0x6B,0x00  // "Reset Peak"
mon_str_gwarn:
.byte 0x47,0x61,0x75,0x67,0x65,0x20,0x57,0x61,0x72,0x6E,0x69,0x6E,0x67,0x73,0x00  // "Gauge Warnings"
mon_str_h_gwarn:
.byte 0x48,0x69,0x67,0x68,0x6C,0x69,0x67,0x68,0x74,0x20,0x67,0x61,0x75,0x67,0x65,0x73,0x20,0x69,0x6E,0x20,0x72,0x65,0x64,0x20,0x77,0x68,0x65,0x6E,0x20,0x54,0x4F,0x4D,0x4C,0x20,0x74,0x68,0x72,0x65,0x73,0x68,0x6F,0x6C,0x64,0x73,0x20,0x61,0x72,0x65,0x20,0x65,0x78,0x63,0x65,0x65,0x64,0x65,0x64,0x00
mon_str_h_beep:
.byte 0x41,0x75,0x64,0x69,0x6F,0x20,0x61,0x6C,0x65,0x72,0x74,0x20,0x77,0x68,0x65,0x6E,0x20,0x61,0x20,0x74,0x68,0x72,0x65,0x73,0x68,0x6F,0x6C,0x64,0x20,0x77,0x61,0x72,0x6E,0x69,0x6E,0x67,0x20,0x74,0x72,0x69,0x67,0x67,0x65,0x72,0x73,0x00
mon_str_h_peak:
.byte 0x53,0x68,0x6F,0x77,0x20,0x70,0x65,0x61,0x6B,0x20,0x76,0x61,0x6C,0x75,0x65,0x20,0x69,0x6E,0x64,0x69,0x63,0x61,0x74,0x6F,0x72,0x20,0x6F,0x6E,0x20,0x64,0x69,0x61,0x6C,0x73,0x2C,0x20,0x62,0x61,0x72,0x73,0x20,0x61,0x6E,0x64,0x20,0x64,0x69,0x67,0x69,0x74,0x61,0x6C,0x20,0x67,0x61,0x75,0x67,0x65,0x73,0x00
mon_str_tbhdr_hint:
.byte 0x54,0x61,0x70,0x20,0x70,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x73,0x20,0x74,0x6F,0x20,0x73,0x68,0x6F,0x77,0x20,0x69,0x6E,0x20,0x74,0x61,0x62,0x6C,0x65,0x20,0x28,0x6D,0x61,0x78,0x20,0x36,0x29,0x00
mon_str_param_cfg:
.byte 0x50,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x20,0x43,0x6F,0x6E,0x66,0x69,0x67,0x00  // "Parameter Config"
mon_str_h_pcfg:
.byte 0x56,0x69,0x65,0x77,0x20,0x61,0x63,0x74,0x69,0x76,0x65,0x20,0x4D,0x46,0x44,0x20,0x70,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x20,0x72,0x61,0x6E,0x67,0x65,0x73,0x20,0x61,0x6E,0x64,0x20,0x77,0x61,0x72,0x6E,0x69,0x6E,0x67,0x20,0x74,0x68,0x72,0x65,0x73,0x68,0x6F,0x6C,0x64,0x73,0x00  // "View active MFD parameter ranges and warning thresholds"
mon_str_pcfg_brc:
.byte 0x50,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x20,0x43,0x6F,0x6E,0x66,0x69,0x67,0x00  // "Parameter Config"
mon_str_h_pcfg_ro:
.byte 0x54,0x61,0x70,0x20,0x61,0x20,0x70,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x20,0x74,0x6F,0x20,0x76,0x69,0x65,0x77,0x20,0x43,0x41,0x4E,0x20,0x49,0x44,0x20,0x61,0x6E,0x64,0x20,0x73,0x63,0x61,0x6C,0x69,0x6E,0x67,0x20,0x64,0x65,0x74,0x61,0x69,0x6C,0x73,0x00  // "Tap a parameter to view CAN ID and scaling details"
mon_str_pdet_brc:
.byte 0x50,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x20,0x44,0x65,0x74,0x61,0x69,0x6C,0x73,0x00  // "Parameter Details"
mon_str_h_pdet:
.byte 0x4C,0x69,0x76,0x65,0x20,0x4D,0x46,0x44,0x43,0x20,0x43,0x41,0x4E,0x20,0x66,0x72,0x61,0x6D,0x65,0x20,0x26,0x20,0x73,0x63,0x61,0x6C,0x69,0x6E,0x67,0x20,0x64,0x65,0x74,0x61,0x69,0x6C,0x73,0x20,0x28,0x72,0x65,0x61,0x64,0x2D,0x6F,0x6E,0x6C,0x79,0x29,0x00  // "Live MFDC CAN frame & scaling details (read-only)"
mon_str_pk_max:
.byte 0x50,0x45,0x41,0x4B,0x20,0x4D,0x41,0x58,0x00  // "PEAK MAX"
mon_str_pk_min:
.byte 0x50,0x45,0x41,0x4B,0x20,0x4D,0x49,0x4E,0x00  // "PEAK MIN"
mon_str_pk_rst:
.byte 0x50,0x45,0x41,0x4B,0x53,0x20,0x52,0x45,0x53,0x45,0x54,0x00  // "PEAKS RESET"
mon_str_enum_map:
.byte 0x45,0x6E,0x75,0x6D,0x20,0x4D,0x31,0x2E,0x2E,0x4D,0x35,0x00  // "Enum M1..M5"
mon_str_enum_gear:
.byte 0x45,0x6E,0x75,0x6D,0x20,0x52,0x2C,0x4E,0x2C,0x31,0x2E,0x2E,0x36,0x00  // "Enum R,N,1..6"
mon_str_pd_cid:
.byte 0x20,0x20,0x28,0x63,0x69,0x64,0x20,0x00  // "  (cid "
mon_str_pd_com:
.byte 0x2C,0x20,0x00  // ", "
mon_str_pd_stk:
.byte 0x43,0x41,0x4E,0x3A,0x20,0x53,0x74,0x6F,0x63,0x6B,0x20,0x30,0x38,0x49,0x54,0x20,0x62,0x75,0x69,0x6C,0x74,0x2D,0x69,0x6E,0x20,0x64,0x65,0x63,0x6F,0x64,0x65,0x72,0x00  // "CAN: Stock 08IT built-in decoder"
mon_str_pd_can:
.byte 0x43,0x41,0x4E,0x3A,0x20,0x30,0x78,0x00  // "CAN: 0x"
mon_str_pd_b:
.byte 0x20,0x20,0x42,0x00  // "  B"
mon_str_pd_conv:
.byte 0x43,0x6F,0x6E,0x76,0x3A,0x20,0x28,0x72,0x61,0x77,0x2A,0x00  // "Conv: (raw*"
mon_str_pd_shr:
.byte 0x3E,0x3E,0x00  // ">>"
mon_str_pd_val:
.byte 0x56,0x61,0x6C,0x69,0x64,0x3A,0x20,0x00  // "Valid: "
mon_str_pd_clp:
.byte 0x20,0x20,0x43,0x6C,0x61,0x6D,0x70,0x3A,0x20,0x00  // "  Clamp: "
mon_str_pd_to:
.byte 0x54,0x69,0x6D,0x65,0x6F,0x75,0x74,0x3A,0x20,0x00  // "Timeout: "
mon_str_pd_tclr:
.byte 0x20,0x6D,0x73,0x20,0x28,0x63,0x6C,0x65,0x61,0x72,0x29,0x00  // " ms (clear)"
mon_str_pd_toff:
.byte 0x20,0x6D,0x73,0x20,0x28,0x6F,0x66,0x66,0x29,0x00  // " ms (off)"
mon_str_pd_thld:
.byte 0x20,0x6D,0x73,0x20,0x28,0x68,0x6F,0x6C,0x64,0x29,0x00  // " ms (hold)"
mon_str_pd_rng:
.byte 0x52,0x61,0x6E,0x67,0x65,0x3A,0x20,0x00  // "Range: "
mon_str_pd_wrn:
.byte 0x57,0x61,0x72,0x6E,0x3A,0x20,0x00  // "Warn: "
mon_str_pd_none:
.byte 0x4E,0x6F,0x6E,0x65,0x00  // "None"
mon_str_pd_wlo:
.byte 0x4C,0x6F,0x77,0x3C,0x3D,0x00  // "Low<="
mon_str_pd_whi:
.byte 0x48,0x69,0x67,0x68,0x3E,0x3D,0x00  // "High>="
mon_str_fn_int:
.byte 0x69,0x6E,0x74,0x00  // "int"
mon_str_fn_dec1:
.byte 0x64,0x65,0x63,0x31,0x00  // "dec1"
mon_str_fn_dec2:
.byte 0x64,0x65,0x63,0x32,0x00  // "dec2"
mon_str_fn_sgn:
.byte 0x73,0x67,0x6E,0x00  // "sgn"
mon_str_fn_map:
.byte 0x6D,0x61,0x70,0x00  // "map"
mon_str_fn_gear:
.byte 0x67,0x65,0x61,0x72,0x00  // "gear"
mon_str_fn_raw:
.byte 0x72,0x61,0x77,0x00  // "raw"
.align 4
mon_fmt_name_tbl:
.long mon_str_fn_int          // 0: default/int
.long mon_str_fn_int          // 1: int
.long mon_str_fn_dec1         // 2: dec1
.long mon_str_fn_dec2         // 3: dec2
.long mon_str_fn_sgn          // 4: signed
.long mon_str_fn_map          // 5: map
.long mon_str_fn_raw          // 6: none
.long mon_str_fn_raw          // 7: reserved
.long mon_str_fn_gear         // 8: gear
.align 4
mon_end_marker:
.long 0x454E4421              // "END!"
