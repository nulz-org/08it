// ===========================================================================
// 08IT Universal MFD UI Platform Module (MFD_UI, ABI v2.0, SH-4 LE, zero FPU)
// ===========================================================================
// Placed at MFD_UI_VA = 0x0A0AEC00 inside proven-free VMENU TTS zero tail
// ([0x0A0AEC00..0x0A0BEC00), 64 KiB code slot).
// Static BSS in reclaimed INDEX pointer table [0x0A009500..0x0A00B500) (8 KiB):
//   - UI_STATE   @ 0x0A009500..0x0A009CFF (2,048 B)
//   - BANK_STORE @ 0x0A009D00..0x0A00A47F (3 x 640 B = 1,920 B)
//   - BNK_IO_BUF @ 0x0A00A500..0x0A00ACFF (2,048 B, strictly HMI_menu-only)
//
// Owns (100% vehicle-agnostic, zero model-specific coupling):
//   1. 3-Bank Page Multiplier (1/2/3 x 11 stock pages = up to 33 pages) with
//      atomic A/B MFDBNK.A / MFDBNK.B persistence (CRC-32 + seq_num, legacy
//      MFDBNK.dat fallback), single-funnel Bank 1 persistence via MFDM's
//      atomic A/B MFDLAY writer (pb_ext_api + 0x00), and configurable
//      Number of Banks (1 / 2 / 3).
//   2. Clean 3-Step Picker (Slot & Page Menu -> Select Parameter -> Display
//      Style) with direct pb_ext_api.mfdm_pkr_action_fn calls (zero stage
//      mutation hack).
//   3. Bank Focus Mode (red GT-R focus ring on top-right bank circles 1..N,
//      IT-Commander UP/LEFT/RIGHT/diagonals/rotary/ENTER/DOWN/BACK, clean
//      eat_rel_key surviving goto_sheet).
//   4. Settings -> Other -> GT-R MFD submenu (6 items including Number of
//      Banks) + Auto USB Serial, with strict OPEN/CLOSE split, HELP untouched,
//      0x00001003 & physical BACK press/release filtering, 12 system-event
//      gating, explicit HMS_SetFocus, and typed ctrl_cmd RPC to MFD_LOG &
//      ECU_CTRL (zero private BSS pokes).
// ===========================================================================

.org 0x0A0AEC00

// ---------------------------------------------------------------------------
// Uniform 32-byte Layer 2 Plugin Header (defs/mfd-abi.toml)
// ---------------------------------------------------------------------------
ui_hdr_magic:
.long 0x4955464D            // +0x00: "MFUI"
ui_hdr_abi:
.long 0x00020000            // +0x04: ABI v2.0
ui_hdr_install:
.long mfd_ui_install        // +0x08: fn(r4=warm_flag) -> 0
ui_hdr_restore:
.long mfd_ui_restore        // +0x0C: fn(r4=warm_flag) -> 0
ui_hdr_tick:
.long mfd_ui_tick_20ms      // +0x10: fn(r4=now_tick, r5=MFS1) -> 0
ui_hdr_ctrl:
.long mfd_ui_ctrl_cmd       // +0x14: fn(r4=cmd, r5=arg0, r6=arg1) -> r0
ui_hdr_state:
.long 0x0A009500            // +0x18: UI_STATE_VA
ui_hdr_rsv:
.long 0x00000000            // +0x1C: reserved

// ===========================================================================
// 1. Plugin Lifecycle: install / restore / tick_20ms / ctrl_cmd
// ===========================================================================
// UI_STATE @ 0x0A009500:
//   +0x00 init_magic ("MFU1" = 0x3155464D)
//   +0x04 installed (0/1)
//   +0x08 mfd_main_on (0/1)
//   +0x0C bank_req (0=none, 1..3 = target+1)
//   +0x10 active_bank (0/1/2)
//   +0x14 b0_seeded (0/1)
//   +0x18 bnk_boot_done (0/1)
//   +0x1C bank_count (1/2/3, default 3)
//   +0x20 bnk_seq (u32 A/B seq)
//   +0x24 banks_seeded_mask (bit1=Bank2, bit2=Bank3)
//   +0x28 bank_focus_active (0/1)
//   +0x2C bank_focus_cur (0/1/2)
//   +0x30 bank_focus_prev_w (u32)
//   +0x34 eat_rel_key (u32)
//   +0x38 map_planes_hidden (bit0=Plane 4, bit1=Plane 5, bit2=restore_armed)
//   +0x3C inval_hdr_pend (0/1)
//   +0x40 gtr_mfd_sub_open (0/1)
//   +0x44 others_menu_w (u32)
//   +0x48 eat_other_back_rel (0/1)
//   +0x4C auto_usb_serial (0/1)
//   +0x50 usb_ser_boot_done (0/1)
//   +0x54 touch_captured (0/1)
//   +0x58 footer_refresh_pend (0/1)
//   +0x5C pcfg_synced (0/1)
//   +0x60..+0xBB saved_hooks[23] (23 x 4 B = 92 B)
//   +0xC0..+0xDF bank_count_str[32] ("Number of Banks: 3")
//   +0xE0 edit_tbl_idx (0..3, Picker Stage 4)
//   +0xE4 ctx_slot_cid (u32, cached cur_slot_cid on Stage 3 open)
//   +0xEC mfd_btn_rep_cnt (u32, CARWINGS/FUNCTION hold repeat counter)
//   +0xF0 mfd_btn_state (0=idle, 1=down_on_mfd, 2=long_fired; swallows orphan RELEASE on MFD entry!)
//   +0x100..+0x19F pkr_ctx_items[8] (up to 7 items + sentinel x 20 B)

.align 2
mfd_ui_install:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r9                   // r9 = warm_flag (0=cold/activate, 1=warm hot-reload)

mov.l ui_in_st_va,r8        // 0x0A009500
mov.l @(0x00,r8),r0
mov.l ui_in_magic,r1        // "MFU1"
cmp/eq r1,r0
bt ui_in_warm

// Cold BSS clear once per boot (2,048 B = 512 longs @ 0x0A009500..0x0A009CFF)
mov r8,r2
mov #0x02,r3
shll8 r3                    // 512 longs = 2,048 B
mov #0x0,r0
ui_in_zlp:
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_in_zlp

mov.l r1,@(0x00,r8)         // init_magic = "MFU1"
mov #0x3,r0
mov.l r0,@(0x1C,r8)         // bank_count = 3 (default)

// Seed clean blank 6-gauge grids for Bank 2 & Bank 3 once
mov.l ui_in_b1_va,r4        // 0x0A009F80
bsr ui_seed_blank_bank
nop
mov.l ui_in_b2_va,r4        // 0x0A00A200
bsr ui_seed_blank_bank
nop
mov #0x6,r0                 // bit1 | bit2 = Bank 2 & Bank 3 seeded
mov.l r0,@(0x24,r8)
bra ui_in_common
nop

ui_in_warm:
// Clear transient UI/input flags while preserving active_bank, bank_count, bank_store & bnk_seq!
mov #0x0,r0
mov.l r0,@(0x08,r8)         // mfd_main_on = 0
mov.l r0,@(0x0C,r8)         // bank_req = 0
mov.l r0,@(0x28,r8)         // bank_focus_active = 0
mov.l r0,@(0x34,r8)         // eat_rel_key = 0
mov.l r0,@(0x3C,r8)         // inval_hdr_pend = 0
mov r8,r2
add #0x40,r2
mov.l r0,@(0x00,r2)         // gtr_mfd_sub_open = 0
mov.l r0,@(0x04,r2)         // others_menu_w = 0
mov.l r0,@(0x08,r2)         // eat_other_back_rel = 0
mov.l r0,@(0x14,r2)         // touch_captured = 0
mov r8,r2
add #0x70,r2
add #0x7C,r2                // UI_STATE + 0xEC
mov.l r0,@(0x00,r2)         // mfd_btn_rep_cnt = 0
mov.l r0,@(0x04,r2)         // mfd_btn_long_fired = 0

ui_in_common:
// Format "Number of Banks: N" string at UI_STATE + 0xC0 & bind all MFD_UI UI SIDs
bsr ui_fmt_bank_count_str
nop
bsr ui_bind_sids
nop
// Register pb_state callbacks (+0x24 ext_save_cb, +0x28 ext_pkr_open_cb, +0x30 ext_active_bank)
bsr ui_bind_mfdm_ext
nop
// On warm hot-reload (r9 != 0), re-bind active bank's page titles over new_cfg->str_pool!
tst r9,r9
bt ui_in_chk_inst
mov.l @(0x10,r8),r0         // active_bank
tst r0,r0
bt ui_in_chk_inst
mov.l ui_in_btl_va,r1
jsr @r1
nop

ui_in_chk_inst:
// Install all 23 hooks if not already installed (on warm reload, restore(1) ran first so installed == 0!)
mov.l @(0x04,r8),r0
tst r0,r0
bf ui_in_done

mov.l ui_in_htbl_va,r4      // ui_hook_tbl (23 x {target_va, repl_va})
mov r8,r5
add #0x60,r5                // saved_hooks[0..22] @ UI_STATE + 0x60
mov #0x17,r6                // 23 hooks
ui_in_hlp:
mov.l @r4+,r2               // target_va
mov.l @r4+,r3               // replacement_va
mov.l @r2,r0                // save original
mov.l r0,@r5
add #0x4,r5
mov.l r3,@r2                // install hook
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov r2,r4
mov #0x4,r5
mov.l ui_in_csync_va,r1     // 0x092E2E40
jsr @r1
nop
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
dt r6
bf ui_in_hlp

// Gate all 12 Settings -> Other system events (0x098F1348 + i*0x18, i=0..11) -> ui_others_sysev_hook
mov.l ui_in_sysev_va,r2     // 0x098F1348
mov.l ui_in_sysev_fn,r3     // ui_others_sysev_hook
mov #0x0C,r6
ui_in_selp:
mov.l r3,@r2
add #0x18,r2
dt r6
bf ui_in_selp

mov #0x1,r0
mov.l r0,@(0x04,r8)         // installed = 1

ui_in_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// mfd_ui_restore(r4=warm_flag):
//   - warm_flag == 1 (USB hot-reload unwind): unhooks cleanly, PRESERVING
//     active_bank, bank_store & live RAM!
//   - warm_flag == 0 (full DEACTIVATE): snapshots active bank, restores Bank 1
//     into live RAM, unbinds pb_state, clears SIDs, restores all hooks to stock!
// ---------------------------------------------------------------------------
.align 2
mfd_ui_restore:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r9                   // warm_flag
mov.l ui_in_st_va,r8
mov.l @(0x04,r8),r0         // installed?
tst r0,r0
bt ui_rs_done

// On full DEACTIVATE (warm == 0), restore Bank 1 to live RAM if currently on Bank 2/3
tst r9,r9
bf ui_rs_unhook
mov.l @(0x10,r8),r4         // active_bank
tst r4,r4
bt ui_rs_unb
mov.l @(0x14,r8),r0         // b0_seeded?
tst r0,r0
bt ui_rs_unb
bsr ui_snap_live_to_bank
nop
mov #0x0,r0
mov.l r0,@(0x10,r8)         // active_bank = 0
mov #0x0,r4
bsr ui_load_bank_to_live
nop

ui_rs_unb:
mov.l ui_in_rmap_va,r1      // restore Plane 4/5 if MFD_UI hid them before DEACTIVATE
jsr @r1
nop
bsr ui_unbind_mfdm_ext
nop
bsr ui_clear_sids
nop

ui_rs_unhook:
// Restore 12 Settings -> Other system events -> 0x08B0358C
mov.l ui_in_sysev_va,r2     // 0x098F1348
mov.l ui_in_sysev_stk,r3    // 0x08B0358C
mov #0x0C,r6
ui_rs_selp:
mov.l r3,@r2
add #0x18,r2
dt r6
bf ui_rs_selp

// Restore all 23 hooks from saved_hooks[0..22]
mov.l ui_in_htbl_va,r4
mov r8,r5
add #0x60,r5
mov #0x17,r6
ui_rs_hlp:
mov.l @r4+,r2               // target_va
add #0x4,r4                 // skip replacement_va
mov.l @r5+,r0               // saved original
mov.l r0,@r2
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov r2,r4
mov #0x4,r5
mov.l ui_in_csync_va,r1
jsr @r1
nop
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
dt r6
bf ui_rs_hlp

mov #0x0,r0
mov.l r0,@(0x04,r8)         // installed = 0
mov r8,r2
add #0x40,r2
mov.l r0,@(0x00,r2)         // gtr_mfd_sub_open = 0

ui_rs_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// mfd_ui_tick_20ms(r4=now_tick, r5=MFS1):
//   Strictly lightweight (ZERO HDD I/O on HDLMFD_Task!):
//   Once MFD_LOG reports PCFG loaded (bit 4 of GET_CFG_FLAGS), syncs
//   auto_usb_serial (+0x4C) & launches USB CDC serial one-shot if enabled.
// ---------------------------------------------------------------------------
.align 2
mfd_ui_tick_20ms:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ui_in_st_va,r8
mov.l @(0x04,r8),r0         // installed?
tst r0,r0
bt ui_tk_ret
mov r8,r2
add #0x40,r2
mov.l @(0x10,r2),r0         // usb_ser_boot_done?
tst r0,r0
bf ui_tk_ret

// Query MFD_LOG GET_CFG_FLAGS (cmd 9): bit0=auto_usb_serial, bit4=cfg_loaded
mov.l ui_in_mlog_va,r4
mov.l ui_in_mlog_mag,r5
mov #0x9,r6                 // LOG_CMD_GET_CFG_FLAGS
mov #0x0,r7
bsr ui_call_plugin_cmd
nop
tst #0x10,r0                // bit4: PCFG loaded?
bt ui_tk_ret
mov r8,r3
add #0x40,r3
mov #0x1,r1
mov.l r1,@(0x10,r3)         // usb_ser_boot_done = 1
and #0x1,r0
mov.l r0,@(0x0C,r3)         // auto_usb_serial
tst r0,r0
bt ui_tk_ret
mov.l ui_in_cdcst_va,r1     // 0x09F83E40
mov.l @r1,r0
tst r0,r0
bf ui_tk_ret                // already active
mov #0x2,r4
mov.l ui_in_cdcfn_va,r1     // 0x084EF81C(2)
jsr @r1
nop
ui_tk_ret:
mov #0x0,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// mfd_ui_ctrl_cmd(r4=cmd, r5=arg0, r6=arg1) -> r0
//   1: GET_BANK_COUNT -> 1..3
//   2: SET_BANK_COUNT(arg0=1..3) -> new count (forces Bank 0 if active >= count)
//   3: GET_ACTIVE_BANK -> 0..2
//   4: DEFERRED_SAVE -> calls ui_ext_save_cb
//   5: CLEAR_BANK_FOCUS -> clears bank_focus_active & queues header bar repaint
// ---------------------------------------------------------------------------
.align 2
mfd_ui_ctrl_cmd:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ui_in_st_va,r8
mov r4,r0
cmp/eq #0x1,r0
bt ui_cc_gbc
cmp/eq #0x2,r0
bt ui_cc_sbc
cmp/eq #0x3,r0
bt ui_cc_gab
cmp/eq #0x4,r0
bt ui_cc_dsv
cmp/eq #0x5,r0
bt ui_cc_cbf
bra ui_cc_ret
mov #0x0,r0

ui_cc_cbf:
mov.l @(0x28,r8),r0         // bank_focus_active?
tst r0,r0
bt ui_cc_ret
mov #0x0,r0
mov.l r0,@(0x28,r8)         // bank_focus_active = 0
mov #0x1,r0
mov.l r0,@(0x3C,r8)         // inval_hdr_pend = 1
bra ui_cc_ret
mov #0x0,r0

ui_cc_gbc:
mov.l @(0x1C,r8),r0
bra ui_cc_ret
nop

ui_cc_gab:
mov.l @(0x10,r8),r0
bra ui_cc_ret
nop

ui_cc_dsv:
bsr ui_ext_save_cb
nop
bra ui_cc_ret
mov #0x0,r0

ui_cc_sbc:
// CRITICAL: Never save MFDBNK.A/B with unbooted empty Bank 2/3! Boot banks first if needed.
mov.l r5,@-r15
mov.l @(0x18,r8),r0         // bnk_boot_done?
tst r0,r0
bf ui_cc_sbc_booted
mov.l ui_in_tbb_va,r1
jsr @r1
nop
ui_cc_sbc_booted:
mov.l @r15+,r5
// Clamp arg0 (r5) into [1..3]
mov r5,r0
cmp/pl r0
bt ui_cc_s1
mov #0x1,r0
ui_cc_s1:
mov #0x3,r1
cmp/hi r1,r0
bf ui_cc_s2
mov #0x3,r0
ui_cc_s2:
mov.l r0,@(0x1C,r8)         // bank_count
mov #0x0,r1
mov.l r1,@(0x28,r8)         // bank_focus_active = 0
bsr ui_fmt_bank_count_str
nop
// If active_bank >= bank_count, force immediate switch to Bank 0!
mov.l @(0x10,r8),r1         // active_bank
mov.l @(0x1C,r8),r2         // bank_count
cmp/hs r2,r1                // active_bank >= bank_count?
bf ui_cc_save_bc
mov #0x0,r4
mov.l ui_in_bsw_va,r1
jsr @r1
nop
bra ui_cc_sbc_ret
nop
ui_cc_save_bc:
mov.l @(0x18,r8),r0         // only persist if bnk_boot_done == 1 (never overwrite HDD with empty grids!)
tst r0,r0
bt ui_cc_sbc_ret
mov.l ui_in_sbnk_va,r1
jsr @r1
nop
ui_cc_sbc_ret:
mov.l @(0x1C,r8),r0
ui_cc_ret:
lds.l @r15+,PR
rts
mov.l @r15+,r8

// Helper: ui_call_plugin_cmd(r4=plug_va, r5=magic, r6=cmd, r7=arg0) -> r0 (arg1=0)
// Safe typed RPC with magic + ABI v2.0 check. Returns 0 if plugin absent.
.align 2
ui_call_plugin_cmd:
mov.l @(0x00,r4),r0
cmp/eq r5,r0
bf ui_cpc_nil
mov.l @(0x04,r4),r0
mov.l ui_in_abi_v2,r1
cmp/eq r1,r0
bf ui_cpc_nil
mov.l @(0x14,r4),r1         // ctrl_cmd
tst r1,r1
bt ui_cpc_nil
mov r6,r4
mov r7,r5
mov #0x0,r6
jmp @r1
nop
ui_cpc_nil:
rts
mov #0x0,r0

// Helper: ui_call_plugin_cmd2(r4=plug_va, r5=magic, r6=cmd, r7=arg0, stack[0]=arg1) -> r0
.align 2
ui_call_plugin_cmd2:
mov.l @(0x00,r4),r0
cmp/eq r5,r0
bf ui_cpc_nil
mov.l @(0x04,r4),r0
mov.l ui_in_abi_v2,r1
cmp/eq r1,r0
bf ui_cpc_nil
mov.l @(0x14,r4),r1
tst r1,r1
bt ui_cpc_nil
mov r6,r4
mov r7,r5
mov.l @(0x00,r15),r6
jmp @r1
nop

.align 4
ui_in_st_va:
.long 0x0A009500
ui_in_magic:
.long 0x3155464D            // "MFU1"
ui_in_abi_v2:
.long 0x00020000
ui_in_b1_va:
.long 0x0A009F80            // bank_store[1]
ui_in_b2_va:
.long 0x0A00A200            // bank_store[2]
ui_in_htbl_va:
.long ui_hook_tbl
ui_in_csync_va:
.long 0x092E2E40
ui_in_sysev_va:
.long 0x098F1348
ui_in_sysev_fn:
.long ui_others_sysev_hook
ui_in_sysev_stk:
.long 0x08B0358C
ui_in_mlog_va:
.long 0x0A0BEC00
ui_in_mlog_mag:
.long 0x474C464D            // "MFLG"
ui_in_cdcst_va:
.long 0x09F83E40
ui_in_cdcfn_va:
.long 0x084EF81C
ui_in_bsw_va:
.long ui_bank_switch
ui_in_sbnk_va:
.long ui_save_bnk_ab
ui_in_tbb_va:
.long ui_try_boot_banks
ui_in_btl_va:
.long ui_bind_bank_titles
ui_in_rmap_va:
.long ui_restore_map_planes

.align 4
ui_hook_tbl:
.long 0x09A815BC, ui_paint_hdr_hook       // [0]  Header bank circles 1..N
.long 0x09EFD214, ui_sheet_open_hook      // [1]  Gauge sheet OPEN (chains MFDM)
.long 0x09EFD424, ui_main_msg_hook        // [2]  MFD Main message loop
.long 0x09EFD1FC, ui_main_close_hook      // [3]  MFD Main CLOSE
.long 0x09EFD9F4, ui_pkr_sel_hook         // [4]  Picker Select (chains MFDM)
.long 0x09EFDA18, ui_pkr_back_hook_1      // [5]  Picker BACK key 1 (chains MFDM)
.long 0x09EFDA30, ui_pkr_back_hook_2      // [6]  Picker BACK key 2 (chains MFDM)
.long 0x09EFDA48, ui_pkr_back_btn_hook    // [7]  Picker BACK touch (chains MFDM)
.long 0x08338C30, ui_touch_hook           // [8]  IOM_Sw touch (chains stock / ECU_CTRL)
.long 0x0914C664, ui_sw_hook              // [9]  HMI_Sw keys/rotary (chains stock / ECU_CTRL)
.long 0x098F1294, ui_others_open_hook     // [10] Settings -> Other OPEN (r5==4)
.long 0x098F12A0, ui_others_close_hook    // [11] Settings -> Other CLOSE (r5==8)
.long 0x098F12AC, ui_others_sel_hook      // [12] Settings -> Other SELECT
.long 0x098F12B8, ui_others_focus_hook    // [13] Settings -> Other FOCUS
.long 0x098F12C4, ui_others_scroll_hook   // [14] Settings -> Other SCROLL
.long 0x098F12E8, ui_others_exit1003_hook // [15] Settings -> Other 0x00001003
.long 0x098F1300, ui_others_back_touch    // [16] Settings -> Other Touch BACK
.long 0x098F1330, ui_others_back_key      // [17] Settings -> Other Physical BACK (0x00140023)
.long 0x09EFD1D8, ui_main_open_hook       // [18] MFD Main Screen OPEN (r5==4, before FUN_091e5730!)
.long 0x09EFD544, ui_meter_read_ans_hook  // [19] MSG_TYPE_HDLMFD_METER_READ_ANS (0x0053000B)
.long 0x091E8138, ui_restore_mtrinfo_hook // [20] HMI_restoreMeterInfo (Nismo/LapLog only, never clobber 0x0C821DFC!)
.long 0x09EFD1F0, ui_main_ev_close_hook   // [21] MFD Main Screen CLOSE (r5==8, arms deferred Plane 4/5 restore!)
.long 0x08AE4B48, ui_hmi_post_swap_hook   // [22] HMI post-swap hook (0x08AE47C0 -> 0x08A9C370, restores after VSync!)

// ===========================================================================
// 2. SID Management, Bank Storage & Atomic A/B MFDBNK.A / MFDBNK.B
// ===========================================================================
.align 2
ui_fmt_bank_count_str:
mov.l ui_sd_st_va,r1        // 0x0A009500
mov.l @(0x1C,r1),r3         // bank_count (1..3)
mov r1,r2
add #0x60,r2
add #0x60,r2                // r2 = UI_STATE + 0xC0
mov.l ui_sd_bc_pfx,r4       // "Number of Banks: "
ui_fbc_cp:
mov.b @r4+,r0
tst r0,r0
bt ui_fbc_dig
mov.b r0,@r2
bra ui_fbc_cp
add #0x1,r2
ui_fbc_dig:
mov r3,r0
add #0x30,r0
mov.b r0,@r2
add #0x1,r2
mov #0x0,r0
mov.b r0,@r2
rts
nop

// Bind all MFD_UI-owned UI SIDs in 0x09FE6A60 (0x5F01..0x5F07, 0x5F10..0x5F1E)
.align 2
ui_bind_sids:
sts.l PR,@-r15
// 0x5F01..0x5F07 (7 pointers @ 0x09FE6A60 + 0x5F01*4 = 0x09FFE664)
mov.l ui_sd_01_va,r1
mov.l ui_sd_t01_va,r2
mov #0x7,r3
ui_bs_lp1:
mov.l @r2+,r0
mov.l r0,@r1
add #0x4,r1
dt r3
bf ui_bs_lp1
// Refresh dynamic logger status pointer @ SID 0x5F06 from MFD_LOG ctrl_cmd(11) if resident
mov.l ui_sd_mlog_va,r4
mov.l ui_sd_mlog_mag,r5
mov #0x0B,r6                // LOG_CMD_GET_STATUS_STR_VA
mov #0x0,r7
bsr ui_call_plugin_cmd
nop
tst r0,r0
bt ui_bs_p2
mov.l ui_sd_06_va,r1
mov.l r0,@r1
ui_bs_p2:
// 0x5F10..0x5F1E (15 pointers @ 0x09FE6A60 + 0x5F10*4 = 0x09FFE6A0)
mov.l ui_sd_10_va,r1
mov.l ui_sd_t10_va,r2
mov #0x0F,r3
ui_bs_lp2:
mov.l @r2+,r0
mov.l r0,@r1
add #0x4,r1
dt r3
bf ui_bs_lp2
lds.l @r15+,PR
rts
nop

.align 2
ui_clear_sids:
mov #0x0,r0
mov.l ui_sd_01_va,r1
mov #0x7,r3
ui_cs_lp1:
mov.l r0,@r1
add #0x4,r1
dt r3
bf ui_cs_lp1
mov.l ui_sd_10_va,r1
mov #0x0F,r3
ui_cs_lp2:
mov.l r0,@r1
add #0x4,r1
dt r3
bf ui_cs_lp2
rts
nop

// Seed one 640-byte bank slot (r4 = &bank_store[idx]) with 11 clean 6-gauge empty grids
.align 2
ui_seed_blank_bank:
mov r4,r2
mov #0x0B,r3                // 11 pages
ui_sbb_p:
mov #0x0,r0
mov.l r0,@(0x00,r2)         // pal0 = 0 (6-gauge)
mov #0x1,r0
mov.l r0,@(0x04,r2)
mov.l r0,@(0x08,r2)
mov.l r0,@(0x0C,r2)
mov.l r0,@(0x10,r2)
mov.l r0,@(0x14,r2)
mov.l r0,@(0x18,r2)
add #0x1C,r2
dt r3
bf ui_sbb_p
// Zero 77 bytes slot_view
mov #0x0,r0
mov #0x4D,r3
ui_sbb_v:
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_sbb_v
// Set 11 bytes layout_kind = 1 (6-gauge)
mov #0x1,r0
mov #0x0B,r3
ui_sbb_lk:
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_sbb_lk
// Zero remaining 244 bytes (61 longs: custom_titles[220] + pad[24])
mov #0x0,r0
mov #0x3D,r3
ui_sbb_ct:
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_sbb_ct
rts
nop

// Return r0 = &bank_store[r4] (0x0A009D00 + r4 * 640)
.align 2
ui_bank_ptr:
mov r4,r0
mov.w ui_sd_640,r1
mulu.w r1,r0
sts MACL,r0
mov.l ui_sd_b0_va,r1        // 0x0A009D00
rts
add r1,r0

.align 2
ui_sd_640:
.word 0x0280
.align 4
ui_sd_st_va:
.long 0x0A009500
ui_sd_b0_va:
.long 0x0A009D00
ui_sd_bc_pfx:
.long ui_str_bc_pfx
ui_sd_01_va:
.long 0x09FFE664            // 0x09FE6A60 + 0x5F01 * 4
ui_sd_06_va:
.long 0x09FFE678            // 0x09FE6A60 + 0x5F06 * 4
ui_sd_10_va:
.long 0x09FFE6A0            // 0x09FE6A60 + 0x5F10 * 4
ui_sd_t01_va:
.long ui_sid_tbl_01
ui_sd_t10_va:
.long ui_sid_tbl_10
ui_sd_mlog_va:
.long 0x0A0BEC00
ui_sd_mlog_mag:
.long 0x474C464D

// Sync stock 0x0A171B32 (11 x 16 B editable) & heap_buf + 0x5D70 (layout_kind[11])
.align 2
ui_sync_editable_11:
mov.l ui_bk_ed_va,r1        // 0x0A171B32
mov.l ui_bk_pal_va,r2       // 0x0C821DFC
mov.l ui_bk_rt_va,r7        // 0x0ECCD630
mov.l @(0x10,r7),r7         // heap_buf
tst r7,r7
bt ui_se11_go
mov.l ui_bk_off_lk,r0       // 0x5D70
add r0,r7
ui_se11_go:
mov #0x0B,r3
ui_se11_lp:
mov.w @r1,r0
extu.w r0,r4
add #0x2,r1
add #-0x1,r4
mov #0x1C,r0
mulu.w r0,r4
sts MACL,r0
mov.l @(r0,r2),r0
tst r0,r0
bt ui_se11_6sm
mov #0x1,r5
mov #0x0,r6
bra ui_se11_wr
nop
ui_se11_6sm:
mov #0x0,r5
mov #0x1,r6
ui_se11_wr:
tst r7,r7
bt ui_se11_ed
mov r4,r0
mov.b r6,@(r0,r7)
ui_se11_ed:
mov #0x1,r0
mov.w r5,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r0,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r0,@r1
add #0x2,r1
dt r3
bf ui_se11_lp
rts
nop

// Bind 0x09FE6A60[ui_sids[17..27]] for all 11 pages of active_bank
.align 2
ui_bind_bank_titles:
mov.l ui_bk_rt_va,r1
mov.l @(0x10,r1),r6         // heap_buf
tst r6,r6
bt ui_bbt_ret
mov.l ui_bk_st_va,r1
mov.l @(0x10,r1),r7         // active_bank
mov.l ui_bk_off_ui17,r1     // 0x45C2
add r6,r1
mov.l ui_bk_off_ct,r2       // 0x5DA0
add r6,r2
tst r7,r7
bf ui_bbt_b23
mov.l ui_bk_off_dt,r4       // 0x5EE0
add r6,r4
bra ui_bbt_lp0
nop
ui_bbt_b23:
mov r7,r0
cmp/eq #0x1,r0
bf ui_bbt_b3
mov.l ui_bk_b2t_va,r4
bra ui_bbt_lp0
nop
ui_bbt_b3:
mov.l ui_bk_b3t_va,r4
ui_bbt_lp0:
mov.l ui_bk_ustr_va,r5      // 0x09FE6A60
mov #0x0B,r3
ui_bbt_lp:
mov.w @r1+,r0
extu.w r0,r7
tst r7,r7
bt ui_bbt_nx
mov.b @r2,r0
tst r0,r0
bt ui_bbt_def
mov r2,r0
add #0x13,r0
mov #0x0,r6
mov.b r6,@r0
mov r2,r6
bra ui_bbt_st
nop
ui_bbt_def:
mov.l @r4,r6
tst r6,r6
bt ui_bbt_nx
ui_bbt_st:
mov r7,r0
shll2 r0
mov.l r6,@(r0,r5)
ui_bbt_nx:
add #0x14,r2
add #0x4,r4
dt r3
bf ui_bbt_lp
ui_bbt_ret:
rts
nop

// Snapshot live RAM -> bank_store[r4]
.align 2
ui_snap_live_to_bank:
sts.l PR,@-r15
bsr ui_bank_ptr
nop
mov r0,r2
mov.l ui_bk_pal_va,r1
mov #0x4D,r3
ui_slb_p:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_slb_p
mov.l ui_bk_rt_va,r1
mov.l @(0x10,r1),r5
tst r5,r5
bt ui_slb_ret
mov.l ui_bk_off_sv,r1
add r5,r1
mov #0x4D,r3
ui_slb_sv:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_slb_sv
mov.l ui_bk_off_lk,r1
add r5,r1
mov #0x0B,r3
ui_slb_lk:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_slb_lk
mov.l ui_bk_off_ct,r1
add r5,r1
mov #0x37,r3
ui_slb_ct:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_slb_ct
ui_slb_ret:
lds.l @r15+,PR
rts
nop

// Load bank_store[r4] -> live RAM, reset dyn_graph/eco_hist, sync editable & titles
.align 2
ui_load_bank_to_live:
sts.l PR,@-r15
bsr ui_bank_ptr
nop
mov r0,r1
mov.l ui_bk_pal_va,r2
mov #0x4D,r3
ui_lbl_p:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_lbl_p
mov.l ui_bk_rt_va,r2
mov.l @(0x10,r2),r5
tst r5,r5
bt ui_lbl_sync
mov.l ui_bk_off_sv,r2
add r5,r2
mov #0x4D,r3
ui_lbl_sv:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_lbl_sv
mov.l ui_bk_off_lk,r2
add r5,r2
mov #0x0B,r3
ui_lbl_lk:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_lbl_lk
mov.l ui_bk_off_ct,r2
add r5,r2
mov #0x37,r3
ui_lbl_ct:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_lbl_ct
// Reset dyn_graph.scene (+0x4E40) & eco_hist.scene (+0x51A0) so history never bleeds across banks!
mov #0x0,r2
mov.l ui_bk_off_dg,r0
mov.l r2,@(r0,r5)
mov.l ui_bk_off_eh,r0
mov.l r2,@(r0,r5)
// Mark perf_cache.dirty_all = 1
mov.l ui_bk_off_pcda,r0
mov #0x1,r2
mov.l r2,@(r0,r5)
ui_lbl_sync:
bsr ui_sync_editable_11
nop
bsr ui_bind_bank_titles
nop
lds.l @r15+,PR
rts
nop

// Register / unregister MFDM pb_state extension callbacks (+0x24/+0x28/+0x30)
.align 2
ui_bind_mfdm_ext:
mov.l ui_bk_rt_va,r1
mov.l @(0x10,r1),r2
tst r2,r2
bt ui_bme_ret
mov.l ui_bk_off_st,r0       // 0x4560
add r0,r2
mov.l ui_bk_esv_va,r0
mov.l r0,@(0x24,r2)
mov.l ui_bk_epk_va,r0
mov.l r0,@(0x28,r2)
mov.l ui_bk_st_va,r1
mov.l @(0x10,r1),r0         // active_bank
mov.l r0,@(0x30,r2)
ui_bme_ret:
rts
nop

.align 2
ui_unbind_mfdm_ext:
mov.l ui_bk_rt_va,r1
mov.l @(0x10,r1),r2
tst r2,r2
bt ui_ume_ret
mov.l ui_bk_off_st,r0
add r0,r2
mov #0x0,r0
mov.l r0,@(0x24,r2)
mov.l r0,@(0x28,r2)
mov.l r0,@(0x30,r2)
ui_ume_ret:
rts
nop

// Single-funnel HMI_menu-only persistence callback (registered at pb_state.ext_save_cb):
//   - Bank 1 -> calls MFDM's SINGLE atomic A/B MFDLAY writer (pb_ext_api + 0x00) & sets b0_seeded=1!
//   - Bank 2/3 -> writes ONLY atomic A/B MFDBNK.A / MFDBNK.B (ZERO Bank 1 overwrite!)
.align 2
ui_ext_save_cb:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
bsr ui_bind_bank_titles
nop
mov.l ui_bk_st_va,r9
mov.l @(0x10,r9),r8         // active_bank
mov r8,r4
bsr ui_snap_live_to_bank
nop
tst r8,r8
bf ui_esv_bnk
// Mark b0_seeded = 1 if hdd_loaded != 0 (fixes silent Bank 1 save drop!)
mov.l ui_bk_rt_va,r1
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt ui_esv_ret
mov.l ui_bk_off_hld,r0      // 0x5D80
mov.b @(r0,r2),r0
tst r0,r0
bt ui_esv_ret               // NEVER overwrite existing MFDLAY before hdd_loaded == 1!
mov #0x1,r0
mov.l r0,@(0x14,r9)         // b0_seeded = 1
ui_esv_call_mfdm:
// Call MFDM's SINGLE atomic A/B MFDLAY saver via pb_ext_api + 0x00 (r9=heap_buf)!
mov.l ui_bk_off_ext,r0      // 0x5240
mov.l @(r0,r2),r1           // mfdm_save_mfdlay_fn
tst r1,r1
bt ui_esv_ret
mov r2,r9                   // MFDM v6_p2_sv_local expects r9 = heap_buf
jsr @r1
nop
bra ui_esv_ret
nop
ui_esv_bnk:
bsr ui_save_bnk_ab
nop
ui_esv_ret:
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
ui_bk_ed_va:
.long 0x0A171B32
ui_bk_pal_va:
.long 0x0C821DFC
ui_bk_rt_va:
.long 0x0ECCD630
ui_bk_st_va:
.long 0x0A009500
ui_bk_ustr_va:
.long 0x09FE6A60
ui_bk_off_st:
.long 0x00004560
ui_bk_off_ui17:
.long 0x000045C2
ui_bk_off_dg:
.long 0x00004E40
ui_bk_off_eh:
.long 0x000051A0
ui_bk_off_ext:
.long 0x00005240
ui_bk_off_pcda:
.long 0x00005384
ui_bk_off_sv:
.long 0x00005D00
ui_bk_off_lk:
.long 0x00005D70
ui_bk_off_hld:
.long 0x00005D80
ui_bk_off_ct:
.long 0x00005DA0
ui_bk_off_dt:
.long 0x00005EE0
ui_bk_b2t_va:
.long ui_b2_title_ptrs
ui_bk_b3t_va:
.long ui_b3_title_ptrs
ui_bk_esv_va:
.long ui_ext_save_cb
ui_bk_epk_va:
.long ui_pkr_open_ctx

// Unified synchronous HMI_menu boot loader for MFDLAY.A/B + MFDBNK.A/B + MFDMON.A/B.
// Strictly on HMI_menu thread BEFORE first frame render (zero HDLMFD_Task race!).
//   ui_try_boot_banks():        calls ui_sync_boot_all(dev4_confirmed=0)
//   ui_sync_boot_all(r4=conf):  returns r0 = 1 if non-default HDD data loaded, 0 otherwise.
.align 2
ui_try_boot_banks:
mov #0x0,r4
ui_sync_boot_all:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r10                  // r10 = dev4_confirmed (0/1)
mov #0x0,r12                // r12 = changed_mask
mov.l ui_io_st_va,r8
bsr ui_bind_mfdm_ext
nop
mov.l ui_io_rflg_va,r1      // 0x0A170CE8
mov.l @r1,r0
cmp/eq #0x1,r0
bf ui_sba_step1
mov #0x1,r10                // 0x0A170CE8 == 1 proves /dev4 is mounted

ui_sba_step1:
// Step 1: Synchronously load MFDLAY.A/B (or MFDC.page_defs) via MFDM pb_ext_api + 0x0C
mov.l ui_io_rt_va,r1        // 0x0ECCD630
mov.l @(0x10,r1),r9         // r9 = heap_buf
tst r9,r9
bt ui_sba_step3
mov.l ui_io_off_ext,r0      // 0x5240
mov r9,r1
add r0,r1
mov.l @(0x0C,r1),r1         // mfdm_boot_load_fn
tst r1,r1
bt ui_sba_step2
mov r10,r4                  // dev4_confirmed
jsr @r1
nop
// r0: 0=provisional page_defs, 1=loaded from HDD, 2=confirmed defaults, 3=already loaded
tst r0,r0
bt ui_sba_step2
mov #0x1,r10                // non-zero proves /dev4 mounted or already confirmed
cmp/eq #0x1,r0
bf ui_sba_step2
mov #0x1,r0
or r0,r12                   // changed |= 1 (MFDLAY loaded from HDD)

ui_sba_step2:
// Step 2: Load MFDBNK.A/B & mount active bank into 0x0C821DFC before first frame
mov.l @(0x18,r8),r0         // bnk_boot_done?
tst r0,r0
bf ui_sba_step3
mov.l ui_io_off_hld,r0      // 0x5D80
mov.b @(r0,r9),r0           // hdd_loaded?
tst r0,r0
bf ui_sba_bnk_confirmed

// hdd_loaded == 0 (MFDLAY absent & 0x0A170CE8 == 0): probe MFDBNK.A/B in case Bank 2/3 exists without MFDLAY
bsr ui_load_bnk_ab
nop
tst r0,r0
bt ui_sba_step3             // neither MFDLAY nor MFDBNK found yet & /dev4 unconfirmed -> keep provisional page_defs!
// Valid MFDBNK.A/B proves /dev4 is mounted! Confirm MFDM hdd_loaded=1 (page_defs) & snapshot Bank 1.
mov #0x1,r10
mov.l ui_io_off_ext,r0
mov r9,r1
add r0,r1
mov.l @(0x0C,r1),r1         // mfdm_boot_load_fn(1)
tst r1,r1
bt ui_sba_bnk_snap_only
mov #0x1,r4
jsr @r1
nop
ui_sba_bnk_snap_only:
mov.l @(0x14,r8),r0         // b0_seeded?
tst r0,r0
bf ui_sba_bnk_post_ld
mov #0x0,r4
bsr ui_snap_live_to_bank
nop
mov #0x1,r0
mov.l r0,@(0x14,r8)         // b0_seeded = 1
bra ui_sba_bnk_post_ld
nop

ui_sba_bnk_confirmed:
// Snapshot Bank 1 -> bank_store[0] ONLY if active_bank == 0 && b0_seeded == 0
mov.l @(0x10,r8),r0         // active_bank
tst r0,r0
bf ui_sba_bnk_ld
mov.l @(0x14,r8),r0         // b0_seeded
tst r0,r0
bf ui_sba_bnk_ld
mov #0x0,r4
bsr ui_snap_live_to_bank
nop
mov #0x1,r0
mov.l r0,@(0x14,r8)         // b0_seeded = 1
ui_sba_bnk_ld:
bsr ui_load_bnk_ab
nop

ui_sba_bnk_post_ld:
mov #0x1,r0
mov.l r0,@(0x18,r8)         // bnk_boot_done = 1
bsr ui_fmt_bank_count_str
nop
bsr ui_bind_mfdm_ext
nop
// Clamp active_bank < bank_count
mov.l @(0x10,r8),r4         // active_bank
mov.l @(0x1C,r8),r1         // bank_count
cmp/hs r1,r4
bf ui_sba_chk_ab
mov #0x0,r4
mov.l r4,@(0x10,r8)
ui_sba_chk_ab:
tst r4,r4
bt ui_sba_step3             // Bank 1 already mounted in live 0x0C821DFC
bsr ui_load_bank_to_live
nop
mov #0x2,r0
or r0,r12                   // changed |= 2 (Bank 2/3 mounted)

ui_sba_step3:
// Step 3: Synchronously load MFDMON.A/B (Table 1..4 rows, warnings, peak hold, beep) via cmd 13
mov.l ui_io_mmon_va,r4      // 0x0A0DEC00
mov.l ui_io_mmon_mag,r5     // "MMON"
mov #0x0D,r6                // MON_CMD_BOOT_LOAD (13)
mov r10,r7                  // dev4_confirmed
mov.l ui_io_cpc_va,r1       // ui_call_plugin_cmd
jsr @r1
nop
cmp/eq #0x1,r0              // loaded valid MFDMON.A/B from HDD?
bf ui_sba_ret
mov #0x4,r0
or r0,r12                   // changed |= 4 (MFDMON loaded from HDD)
// If Step 1/2 had /dev4 unconfirmed (MFDMON-only machine), propagate confirmation back!
tst r10,r10
bf ui_sba_ret
mov #0x1,r10
tst r9,r9
bt ui_sba_s3_bnk
mov.l ui_io_off_ext,r0
mov r9,r1
add r0,r1
mov.l @(0x0C,r1),r1         // mfdm_boot_load_fn(1) -> confirms hdd_loaded = 1 (preserves RAM)
tst r1,r1
bt ui_sba_s3_bnk
mov #0x1,r4
jsr @r1
nop
ui_sba_s3_bnk:
mov.l @(0x18,r8),r0         // bnk_boot_done?
tst r0,r0
bf ui_sba_ret
mov.l @(0x14,r8),r0         // b0_seeded?
tst r0,r0
bf ui_sba_s3_bd
mov #0x0,r4
bsr ui_snap_live_to_bank
nop
mov #0x1,r0
mov.l r0,@(0x14,r8)         // b0_seeded = 1
ui_sba_s3_bd:
mov #0x1,r0
mov.l r0,@(0x18,r8)         // bnk_boot_done = 1
bsr ui_fmt_bank_count_str
nop
bsr ui_bind_mfdm_ext
nop

ui_sba_ret:
mov #0x0,r0
tst r12,r12
bt ui_sba_done
mov #0x1,r0                 // r0 = 1 if any HDD data loaded/mounted
ui_sba_done:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Atomic A/B MFDBNK.A / MFDBNK.B Loader (legacy fallback: MFDBNK.dat)
// Validates CRC-32 + pal < 64 + slot_view <= 6!
.align 2
ui_load_bnk_ab:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15
mov.l ui_io_st_va,r8
mov.l ui_io_buf_va,r9       // 0x0A00A500

// 1) Probe MFDBNK.A
mov.l ui_io_pa_va,r4
bsr ui_read_one_bnk
nop
mov r0,r10                  // ver_a (0/1/2)
mov r1,r11                  // seq_a

// 2) Probe MFDBNK.B
mov.l ui_io_pb_va,r4
bsr ui_read_one_bnk
nop
mov r0,r12                  // ver_b (0/1/2)
mov r1,r13                  // seq_b

tst r12,r12
bt ui_lb_chk_a
tst r10,r10
bt ui_lb_use_b
cmp/hi r11,r13              // seq_b > seq_a?
bf ui_lb_use_a
ui_lb_use_b:
mov r12,r10                 // ver = ver_b
mov r13,r11                 // seq = seq_b
bra ui_lb_apply
nop

ui_lb_chk_a:
tst r10,r10
bt ui_lb_leg
ui_lb_use_a:
mov.l ui_io_pa_va,r4
bsr ui_read_one_bnk
nop
mov r0,r10
mov r1,r11
bra ui_lb_apply
nop

ui_lb_leg:
mov.l ui_io_pd_va,r4        // legacy MFDBNK.dat
bsr ui_read_one_bnk
nop
mov r0,r10
mov #0x0,r11
tst r10,r10
bt ui_lb_ret

ui_lb_apply:
mov.l r11,@(0x20,r8)        // bnk_seq = winner seq
// Extract active_bank & bank_count:
//   ver == 2: payload+0x270 = active_bank (u8), payload+0x271 = bank_count (u8)
//   ver == 1 (legacy): header+0x0C = active_bank, bank_count = 3
mov #0x2,r0
cmp/eq r0,r10
bt ui_lb_v2_meta
mov.l @(0x0C,r9),r0         // active_bank
mov #0x3,r1                 // bank_count = 3
bra ui_lb_chk_meta
nop
ui_lb_v2_meta:
mov.w ui_io_off_meta,r2     // 0x0280 (0x10 + 0x270)
add r9,r2
mov.b @(0x00,r2),r0
extu.b r0,r0                // active_bank
mov r0,r3
mov.b @(0x01,r2),r0
extu.b r0,r1                // bank_count
mov r3,r0
ui_lb_chk_meta:
mov #0x2,r2
cmp/hi r2,r0
bf ui_lb_ab_ok
mov #0x0,r0
ui_lb_ab_ok:
mov.l r0,@(0x10,r8)         // active_bank
cmp/pl r1
bt ui_lb_bc_hi
mov #0x3,r1
ui_lb_bc_hi:
mov #0x3,r2
cmp/hi r2,r1
bf ui_lb_bc_ok
mov #0x3,r1
ui_lb_bc_ok:
mov.l r1,@(0x1C,r8)         // bank_count

// Copy 1,280 B (320 longs) -> bank_store[1..2] (0x0A009F80)
mov r9,r1
add #0x10,r1
mov.l ui_io_b1_va,r2
mov.w ui_io_320,r3
ui_lb_cp:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_lb_cp

// Sanitize loaded pal[p][s] < 64 and slot_view[p][s] <= 6 in bank_store[1] & bank_store[2]
mov.l ui_io_b1_va,r4
bsr ui_sanitize_bank
nop
mov.l ui_io_b2_va,r4
bsr ui_sanitize_bank
nop
mov #0x1,r0                 // loaded valid MFDBNK from HDD!
bra ui_lb_ret
nop

ui_lb_ret:
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Sanitize 640-byte bank slot (r4): clamp any pal >= 64 -> 1 (Blank), slot_view > 6 -> 0
.align 2
ui_sanitize_bank:
mov r4,r1
mov #0x4D,r3                // 77 pal entries
mov #0x40,r5
ui_sb_p:
mov.l @r1,r0
cmp/hs r5,r0
bf ui_sb_p_ok
mov #0x1,r0
mov.l r0,@r1
ui_sb_p_ok:
add #0x4,r1
dt r3
bf ui_sb_p
mov #0x4D,r3                // 77 slot_view entries
mov #0x6,r5
ui_sb_v:
mov.b @r1,r0
extu.b r0,r0
cmp/hi r5,r0
bf ui_sb_v_ok
mov #0x0,r0
mov.b r0,@r1
ui_sb_v_ok:
add #0x1,r1
dt r3
bf ui_sb_v
rts
nop

// Helper: ui_read_one_bnk(r4=path, r9=BNK_IO_BUF) -> r0=ver (0/1/2), r1=seq_num
.align 2
ui_read_one_bnk:
mov.l r8,@-r15
sts.l PR,@-r15
mov #0x0,r5
mov #0x0,r6
mov.l ui_io_opn_va,r1
jsr @r1
nop
mov r0,r8
cmp/pz r8
bf ui_rob_fail
mov r8,r4
mov r9,r5
mov.w ui_io_fsz,r6          // 0x0510 = 1296 B
mov.l ui_io_rd_va,r1
jsr @r1
nop
mov.l r0,@-r15
mov r8,r4
mov.l ui_io_cl_va,r1
jsr @r1
nop
mov.l @r15+,r0
mov.w ui_io_fsz,r1
cmp/eq r1,r0
bf ui_rob_fail
mov.l @(0x00,r9),r0
mov.l ui_io_mag,r1          // "MFDB"
cmp/eq r1,r0
bf ui_rob_fail
mov.l @(0x04,r9),r8         // ver (1 or 2)
mov r8,r0
cmp/eq #0x2,r0
bt ui_rob_crc
cmp/eq #0x1,r0
bf ui_rob_fail
ui_rob_crc:
mov #0x0,r4
mov r9,r5
add #0x0C,r5
mov.w ui_io_csz,r6          // 0x0504 (1284 B: seq/active + 2x640 B)
mov.l ui_io_crc_va,r1
jsr @r1
nop
mov.l @(0x08,r9),r1
cmp/eq r1,r0
bf ui_rob_fail
mov r8,r0                   // ver (1 or 2)
mov #0x2,r2
cmp/eq r2,r0
bt ui_rob_v2s
bra ui_rob_ret
mov #0x0,r1                 // v1 legacy seq = 0
ui_rob_v2s:
mov.l @(0x0C,r9),r1         // v2 seq_num
bra ui_rob_ret
nop
ui_rob_fail:
mov #0x0,r0
mov #0x0,r1
ui_rob_ret:
lds.l @r15+,PR
rts
mov.l @r15+,r8

// Atomic A/B MFDBNK.A / MFDBNK.B Saver (ver=2, CRC-32, mkdir, write()==1296 check!)
.align 2
ui_save_bnk_ab:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov.l ui_io_st_va,r8
mov.l ui_io_buf_va,r9       // 0x0A00A500

mov.l @(0x20,r8),r12
add #0x1,r12                // next_seq = bnk_seq + 1
mov.l ui_io_mag,r0          // "MFDB"
mov.l r0,@(0x00,r9)
mov #0x2,r0                 // version = 2 (atomic A/B)
mov.l r0,@(0x04,r9)
mov.l r12,@(0x0C,r9)        // seq_num = next_seq

// Copy bank_store[1..2] (320 longs) -> r9 + 0x10
mov.l ui_io_b1_va,r1
mov r9,r2
add #0x10,r2
mov.w ui_io_320,r3
ui_sb_cp:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_sb_cp

// Embed active_bank & bank_count into bank_store[1]'s reserved tail (r9 + 0x280)
mov.w ui_io_off_meta,r2
add r9,r2
mov.l @(0x10,r8),r0         // active_bank
mov.b r0,@(0x00,r2)
mov.l @(0x1C,r8),r0         // bank_count
mov.b r0,@(0x01,r2)

// Compute CRC-32 over [r9 + 0x0C .. r9 + 0x510) (1,284 B)
mov #0x0,r4
mov r9,r5
add #0x0C,r5
mov.w ui_io_csz,r6
mov.l ui_io_crc_va,r1
jsr @r1
nop
mov.l r0,@(0x08,r9)

// Ensure directories exist
mov.l ui_io_d1_va,r4
mov.w ui_io_dmod,r5
mov.l ui_io_mkd_va,r1
jsr @r1
nop
mov.l ui_io_d2_va,r4
mov.w ui_io_dmod,r5
mov.l ui_io_mkd_va,r1
jsr @r1
nop

// Select alternating A/B slot: even -> MFDBNK.A, odd -> MFDBNK.B
mov r12,r0
tst #0x1,r0
bf ui_sb_use_b
mov.l ui_io_pa_va,r4
bra ui_sb_open
nop
ui_sb_use_b:
mov.l ui_io_pb_va,r4
ui_sb_open:
mov.w ui_io_oflg,r5         // 0x0601
mov.w ui_io_omod,r6         // 0x01B6
mov.l ui_io_opn_va,r1
jsr @r1
nop
mov r0,r10
cmp/pz r10
bf ui_sb_ret
mov r10,r4
mov r9,r5
mov.w ui_io_fsz,r6          // 1296
mov.l ui_io_wr_va,r1
jsr @r1
nop
mov.l r0,@-r15              // save write_rc
mov r10,r4
mov.l ui_io_cl_va,r1
jsr @r1
nop
mov.l @r15+,r0              // write_rc
mov.w ui_io_fsz,r1
cmp/eq r1,r0                // commit bnk_seq ONLY on verified full 1,296 B write!
bf ui_sb_ret
mov.l r12,@(0x20,r8)
ui_sb_ret:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
ui_io_fsz:
.word 0x0510                // 1296 B
ui_io_csz:
.word 0x0504                // 1284 B
ui_io_320:
.word 0x0140                // 320 longs
ui_io_off_meta:
.word 0x0280                // 0x10 + 0x270
ui_io_oflg:
.word 0x0601
ui_io_omod:
.word 0x01B6
ui_io_dmod:
.word 0x01FF
.align 4
ui_io_st_va:
.long 0x0A009500
ui_io_buf_va:
.long 0x0A00A500
ui_io_b1_va:
.long 0x0A009F80
ui_io_b2_va:
.long 0x0A00A200
ui_io_rflg_va:
.long 0x0A170CE8
ui_io_rt_va:
.long 0x0ECCD630
ui_io_off_ext:
.long 0x00005240
ui_io_off_hld:
.long 0x00005D80
ui_io_mmon_va:
.long 0x0A0DEC00
ui_io_mmon_mag:
.long 0x4E4F4D4D            // "MMON"
ui_io_cpc_va:
.long ui_call_plugin_cmd
ui_io_mag:
.long 0x4244464D            // "MFDB"
ui_io_d1_va:
.long ui_str_dir1
ui_io_d2_va:
.long ui_str_dir2
ui_io_pa_va:
.long ui_str_bnka
ui_io_pb_va:
.long ui_str_bnkb
ui_io_pd_va:
.long ui_str_bnkd
ui_io_crc_va:
.long 0x0905D4E0
ui_io_opn_va:
.long 0x0933F560
ui_io_rd_va:
.long 0x0933FA40
ui_io_wr_va:
.long 0x0933FAA0
ui_io_cl_va:
.long 0x0933F940
ui_io_mkd_va:
.long 0x09354F80

// ===========================================================================
// 3. Bank Switching, Sheet Lifecycle Hooks & Clean 3-Step Picker
// ===========================================================================
// ui_bank_switch(r4=target_bank 0..bank_count-1) -> r0 = 1 if switched, 0 if no-op/refused
.align 2
ui_bank_switch:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
mov.l ui_nh_st_va,r9
mov.l @(0x1C,r9),r0         // bank_count (1..3)
cmp/hs r0,r8                // target >= bank_count?
bt ui_bsw_noop

// Ensure cold-boot bank init ran before leaving Bank 0
mov.l @(0x18,r9),r0         // bnk_boot_done?
tst r0,r0
bf ui_bsw_chk_seed
mov.l ui_nh_tbb_va,r1
jsr @r1
nop
mov.l @(0x18,r9),r0
tst r0,r0
bf ui_bsw_chk_seed
mov.l ui_nh_rt_va,r1
mov.l @(0x10,r1),r2
tst r2,r2
bt ui_bsw_chk_seed
mov.l ui_nh_off_hld,r0
mov.b @(r0,r2),r0
tst r0,r0
bt ui_bsw_noop

ui_bsw_chk_seed:
mov.l @(0x14,r9),r0         // b0_seeded?
tst r0,r0
bf ui_bsw_chk_same
mov #0x0,r4
bsr ui_snap_live_to_bank
nop
mov #0x1,r0
mov.l r0,@(0x14,r9)

ui_bsw_chk_same:
mov.l @(0x10,r9),r4         // cur active_bank
cmp/eq r8,r4
bt ui_bsw_noop

// Snapshot current live bank -> bank_store[cur], mount target bank -> live RAM
bsr ui_snap_live_to_bank
nop
mov.l r8,@(0x10,r9)
bsr ui_bind_mfdm_ext
nop
mov r8,r4
bsr ui_load_bank_to_live
nop
mov.l ui_nh_sbnk_va,r1
jsr @r1
nop

mov #0x0,r0
mov.l r0,@(0x28,r9)         // bank_focus_active = 0

// A7: Force full L2 perf_cache redraw on bank switch (heap_buf + 0x5384)
mov.l ui_nh_rt_va,r1        // 0x0ECCD630
mov.l @(0x10,r1),r1         // heap_buf (0x0ECCD640)
tst r1,r1
bt ui_bsw_no_pda
mov.l ui_nh_off_pda,r0      // 0x00005384 (perf_cache.dirty_all)
add r0,r1
mov #0x1,r0
mov.l r0,@r1
ui_bsw_no_pda:

mov.l @(0x08,r9),r0         // mfd_main_on?
tst r0,r0
bt ui_bsw_ok

mov #0x1,r4
mov.l ui_nh_stkssc_va,r1    // 0x091E66E8 (set_scene(1))
jsr @r1
nop
bsr ui_inval_hdr_bar
nop
mov.l ui_nh_mfdsh_va,r1     // *(u32*)0x09990EF4
mov.l @r1,r4
mov #0x1,r5                 // always Page 1!
mov #0x0,r6
mov.l ui_nh_goto_va,r1      // 0x08AAADA0
jsr @r1
nop

ui_bsw_ok:
mov #0x1,r0
bra ui_bsw_ret
nop
ui_bsw_noop:
mov #0x0,r0
ui_bsw_ret:
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Invalidate MFD header bar widget (0x01602B15) on active screen
.align 2
ui_inval_hdr_bar:
sts.l PR,@-r15
mov.l ui_nh_gscr_va,r1
jsr @r1
nop
tst r0,r0
bt ui_ihb_ret
mov r0,r4
mov.l ui_nh_hdr_wid,r5      // 0x01602B15
mov.l ui_nh_findw_va,r1     // 0x08A9A618
jsr @r1
nop
tst r0,r0
bt ui_ihb_ret
mov r0,r4
mov.l ui_nh_inval_va,r1     // 0x08A9A520
jsr @r1
nop
ui_ihb_ret:
lds.l @r15+,PR
rts
nop

// [1] ui_sheet_open_hook (chained on 0x09EFD214 -> saved_hooks[1] = MFDM v6_pb_sheet_open_hook)
//     NEVER clears eat_rel_key (so ENTER RELEASE during bank switch is properly swallowed!)
//     0x09EFD214 is the sheet-level OPEN callback (0x091E314C, fires once per sheet open with r5==4).
.align 2
ui_sheet_open_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15

mov r5,r0
cmp/eq #0x4,r0              // HMS sheet OPEN event?
bf ui_so_chain
mov.l ui_nh_st_va,r2
mov #0x1,r0
mov.l r0,@(0x08,r2)         // mfd_main_on = 1
mov.l ui_nh_sed_va,r1       // ui_sync_editable_11
jsr @r1
nop

// Restore r4..r7 and chain to MFDM v6_pb_sheet_open_hook (saved_hooks[1] @ UI_STATE + 0x64)
ui_so_chain:
mov.l @(0x10,r15),r4
mov.l @(0x0C,r15),r5
mov.l @(0x08,r15),r6
mov.l @(0x04,r15),r7
mov.l ui_nh_st_va,r1
add #0x60,r1
mov.l @(0x04,r1),r1
tst r1,r1
bt ui_so_post
jsr @r1
nop

ui_so_post:
mov.l @(0x0C,r15),r0        // original r5 (event id)
cmp/eq #0x4,r0
bf ui_so_done
mov.l ui_nh_st_va,r2
mov #0x0,r0
mov.l r0,@(0x28,r2)         // bank_focus_active = 0 (keep eat_rel_key intact!)
mov #0x1,r0
mov.l r0,@(0x08,r2)         // mfd_main_on = 1
// If Bank 2/3 Reset Page requested footer title refresh on MFD Main entry, call 0x091E66E8 NOW!
add #0x40,r2
mov.l @(0x18,r2),r0         // footer_refresh_pend
tst r0,r0
bt ui_so_done
mov #0x0,r1
mov.l r1,@(0x18,r2)
mov r0,r4                   // scene (1..11)
mov.l ui_nh_stkssc_va,r1    // 0x091E66E8 (safe: active screen is now 0x01A02711!)
jsr @r1
nop
ui_so_done:
mov #0x0,r0
lds.l @r15+,PR
add #0x10,r15
rts
nop

// [2] ui_main_msg_hook (chained on 0x09EFD424 -> saved_hooks[2])
.align 2
ui_main_msg_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
mov.l r8,@-r15
sts.l PR,@-r15

mov #0x0,r8                 // r8 = hotload_changed (0/1)
mov.l ui_nh_st_va,r2
mov.l @(0x04,r2),r0         // installed?
tst r0,r0
bt ui_mm_pass
// Hot-load / re-activate fallback ONLY once 0x0A170CE8 != 0!
// On cold boot (0x0A170CE8 == 0), ui_main_open_hook + ui_meter_read_ans_hook own boot (zero I/O storm!).
mov.l @(0x18,r2),r0         // bnk_boot_done?
tst r0,r0
bf ui_mm_chk_scr
mov.l ui_nh_rflg_va,r1      // 0x0A170CE8
mov.l @r1,r0
tst r0,r0
bt ui_mm_chk_scr
mov #0x1,r4                 // dev4_confirmed = 1
mov.l ui_nh_sba_va,r1       // ui_sync_boot_all(1) -> r0 = changed
jsr @r1
nop
mov r0,r8                   // save hotload_changed

ui_mm_chk_scr:
// Keep mfd_main_on synced with HMS_getActiveScreen() == 0x01A02711;
// if leaving MFD Main (camera/overlay), clear bank_focus_active!
mov.l ui_nh_gscr_va,r1
jsr @r1
nop
mov #0x0,r3
tst r0,r0
bt ui_mm_set_on
mov.l @r0,r0
mov.l ui_nh_mfdsh_va,r1
mov.l @r1,r1
cmp/eq r1,r0
bf ui_mm_set_on
mov #0x1,r3
ui_mm_set_on:
mov.l ui_nh_st_va,r2
mov.l r3,@(0x08,r2)         // mfd_main_on = r3
tst r3,r3
bf ui_mm_chk_hot
mov.l r3,@(0x28,r2)         // camera/overlay -> clear bank_focus_active!
mov r2,r1
add #0x40,r1
mov.l r3,@(0x14,r1)         // camera/overlay -> clear touch_captured (prevent stuck release eat)!
bra ui_mm_chk_inval
nop

ui_mm_chk_hot:
// If hot-load just mounted real HDD layouts/Bank 2/3 while MFD Main is open, reload sheet once!
tst r8,r8
bt ui_mm_chk_inval
mov.l ui_nh_sed_va,r1       // ui_sync_editable_11
jsr @r1
nop
bsr ui_inval_hdr_bar
nop
mov.l ui_nh_csc_va,r1       // 0x0A171788 (cur_scene)
mov.l @r1,r5
cmp/pl r5
bt ui_mm_hot_hi
mov #0x1,r5
bra ui_mm_hot_go
nop
ui_mm_hot_hi:
mov #0x0B,r0
cmp/gt r0,r5
bf ui_mm_hot_go
mov #0x1,r5
ui_mm_hot_go:
mov.l ui_nh_mfdsh_va,r1
mov.l @r1,r4                // 0x01A02711
mov #0x0,r6
mov.l ui_nh_goto_va,r1      // 0x08AAADA0
jsr @r1
nop
mov.l ui_nh_st_va,r2

ui_mm_chk_inval:
mov.l @(0x3C,r2),r0         // inval_hdr_pend?
tst r0,r0
bt ui_mm_chk_breq
mov #0x0,r0
mov.l r0,@(0x3C,r2)
bsr ui_inval_hdr_bar
nop
mov.l ui_nh_st_va,r2

ui_mm_chk_breq:
mov.l @(0x0C,r2),r0         // bank_req (1..3)?
tst r0,r0
bt ui_mm_pass
mov #0x0,r1
mov.l r1,@(0x0C,r2)
add #-0x1,r0
mov r0,r4
mov.l r4,@-r15
mov.l ui_nh_beep_va,r1
jsr @r1
nop
mov.l @r15+,r4
bsr ui_bank_switch
nop

ui_mm_pass:
lds.l @r15+,PR
mov.l @r15+,r8
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l ui_nh_st_va,r1
add #0x60,r1
mov.l @(0x08,r1),r1         // saved_hooks[2]
jmp @r1
nop

// [3] ui_main_close_hook (chained on 0x09EFD1FC -> saved_hooks[3])
//     NEVER clears eat_rel_key (so ENTER RELEASE during bank switch is properly swallowed!)
.align 2
ui_main_close_hook:
mov.l ui_nh_st_va,r2
mov #0x0,r0
mov.l r0,@(0x08,r2)         // mfd_main_on = 0
mov.l r0,@(0x0C,r2)         // bank_req = 0
mov.l r0,@(0x28,r2)         // bank_focus_active = 0
mov.l r0,@(0x3C,r2)         // inval_hdr_pend = 0
mov r2,r1
add #0x40,r1
mov.l r0,@(0x14,r1)         // touch_captured = 0
add #0x20,r1                // UI_STATE + 0x60
mov.l @(0x0C,r1),r1         // saved_hooks[3]
jmp @r1
nop

// [18] ui_main_open_hook (0x09EFD1D8, Screen OPEN r5==4, BEFORE stock 0x091E2E04 & FUN_091e5730!)
//      1. Sets 0x09FE5CEC=1 and hides DU map planes (Plane 4/5) before /dev4 I/O.
//      2. Synchronously loads MFDLAY.A/B + MFDBNK.A/B + MFDMON.A/B into 0x0C821DFC BEFORE the
//         first frame is rendered, and sets 0x0A171784 = 1 so stock FUN_091e5730 never overwrites
//         0x0C821DFC with factory R35 defaults from 0x0A170880!
.align 2
ui_main_open_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15

bsr ui_hide_map_planes
nop
mov #0x0,r4                 // dev4_confirmed = 0 (provisional page_defs if /dev4 not yet mounted)
mov.l ui_nh_sba_va,r1       // ui_sync_boot_all
jsr @r1
nop
// Mark stock FUN_091e5730 palette init done (0x0A171784 = 1) so it NEVER clobbers 0x0C821DFC!
mov.l ui_nh_inid_va,r1      // 0x0A171784
mov #0x1,r0
mov.l r0,@r1
mov.l ui_nh_sed_va,r1       // ui_sync_editable_11
jsr @r1
nop

lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l ui_nh_st_va,r1
add #0x60,r1
add #0x48,r1                // UI_STATE + 0x60 + 18*4 = saved_hooks[18] (0x091E2E04)
mov.l @r1,r1
jmp @r1
nop

// [20] ui_restore_mtrinfo_hook (0x091E8138, replaces stock HMI_restoreMeterInfo @ 0x091E703C):
//      Restores ONLY Nismo mode (+0x74) and LapLogSw (+0x78) from MTRINFO_BUF (0x0C829FD0)
//      (or preserves MFD_LOG PCFG-owned HDD Data Log when bit 5 of GET_CFG_FLAGS is set!)
//      and sets 0x0A170CE8 = 1. NEVER overwrites 0x0C821DFC or active_scene with stale MTRINFO.dat!
.align 2
ui_restore_mtrinfo_hook:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov.l ui_nh_mtrb_va,r8      // 0x0C829FD0
add #0x74,r8                // MTRINFO_BUF + 0x74 (nismo_mode)
mov.l @r8,r9                // r9 = stock nismo_mode
mov.l ui_nh_mlog_va,r4
mov.l ui_nh_mlog_mag,r5
mov #0x9,r6                 // LOG_CMD_GET_CFG_FLAGS
mov #0x0,r7
mov.l ui_nh_cpc_va,r1       // ui_call_plugin_cmd
jsr @r1
nop
mov r0,r10
tst #0x20,r0                // bit 5 (log_en_saved) == 1?
bt ui_rmi_stock
shlr2 r10
shlr2 r10
shlr2 r10
mov r10,r0
and #0x1,r0
mov r0,r10                  // r10 = log_en_val (0/1)
or r10,r9                   // ensure Nismo == 1 when logger ON
mov r9,r4
mov.l ui_nh_snis_va,r1      // 0x091E9170 (set_nismo_mode)
jsr @r1
nop
mov r10,r4
bra ui_rmi_slap
nop
ui_rmi_stock:
mov r9,r4
mov.l ui_nh_snis_va,r1      // 0x091E9170 (set_nismo_mode)
jsr @r1
nop
mov #0x0,r4
mov r9,r0
cmp/eq #0x1,r0
bf ui_rmi_slap
mov.l @(0x04,r8),r4         // MTRINFO_BUF + 0x78 (lap_log_sw)
ui_rmi_slap:
mov.l ui_nh_slap_va,r1      // 0x091E9134 (set_lap_log_sw)
jsr @r1
nop
mov.l ui_nh_rflg_va,r1      // 0x0A170CE8
mov #0x1,r0
mov.l r0,@r1
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// [19] ui_meter_read_ans_hook (0x09EFD544, MSG_TYPE_HDLMFD_METER_READ_ANS 0x0053000B):
//      Replaces stock 0x091E38DC's blind HMS_gotoSheet(MFD_MAIN, mtrinfo_scene, 0) flash!
//      1. Sets 0x0A170CE8 = 1 (proves /dev4 is mounted).
//      2. Runs ui_sync_boot_all(dev4_confirmed=1) (instant no-op if already loaded on frame 0!).
//      3. If MFD Main is active: enables the 3 bottom buttons (0x09990EF8/FC/00).
//         - If already booted on frame 0 (or clean machine with TOML defaults already shown):
//           starts periodic gauge timer 0x00010028 directly (matching 0x091E30AA..0x091E30C6)
//           with ZERO HMS_gotoSheet flash!
//         - Only if frame 0 missed /dev4 AND real HDD data just loaded: reloads sheet once!
.align 2
ui_meter_read_ans_hook:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15

mov.l ui_nh_st_va,r8
mov.l ui_nh_rflg_va,r1      // 0x0A170CE8 = 1
mov #0x1,r0
mov.l r0,@r1

mov.l @(0x18,r8),r9         // r9 = was_booted (bnk_boot_done before sync)
mov #0x1,r4                 // dev4_confirmed = 1
mov.l ui_nh_sba_va,r1       // ui_sync_boot_all(1) -> r0 = changed (0/1)
jsr @r1
nop
mov r0,r10                  // r10 = changed

// Check if MFD Main is currently the active screen
mov.l ui_nh_gscr_va,r1      // 0x08AAAA18
jsr @r1
nop
mov r0,r11                  // r11 = active screen ptr
tst r11,r11
bt ui_mra_ret
mov.l @r11,r0
mov.l ui_nh_mfdsh_va,r1     // *(u32*)0x09990EF4 = 0x01A02711
mov.l @r1,r1
cmp/eq r1,r0
bf ui_mra_ret

// Enable the 3 bottom buttons (0x09990EF8, 0x09990EFC, 0x09990F00) disabled by FUN_091e5730
mov.l ui_nh_btn0_va,r8      // 0x09990EF8
mov #0x3,r2
ui_mra_btn_lp:
mov.l r2,@-r15
mov r11,r4
mov.l @r8+,r5               // widget ID
mov.l ui_nh_findw_va,r1     // 0x08A9A618
jsr @r1
nop
tst r0,r0
bt ui_mra_btn_nx
mov r0,r4
mov #0x1,r5
mov.l ui_nh_enw_va,r1       // 0x08A993AC (set widget enabled)
jsr @r1
nop
ui_mra_btn_nx:
mov.l @r15+,r2
dt r2
bf ui_mra_btn_lp

// Only reload sheet if real HDD data just loaded on METER_READ_ANS (changed != 0)!
tst r10,r10
bt ui_mra_start_tmr

mov #0x1,r4
mov.l ui_nh_stkssc_va,r1    // 0x091E66E8 (set_scene(1))
jsr @r1
nop
bsr ui_inval_hdr_bar
nop
mov.l ui_nh_mfdsh_va,r1
mov.l @r1,r4
mov #0x1,r5                 // Page 1
mov #0x0,r6
mov.l ui_nh_goto_va,r1      // 0x08AAADA0 (also starts periodic timer via event 0x1000!)
jsr @r1
nop
bra ui_mra_ret
nop

ui_mra_start_tmr:
// Start periodic gauge timer 0x00010028 directly (exact match of stock 0x091E30AA..0x091E30C6)
mov.l ui_nh_tper_va,r1      // 0x0A170CE4 (u16 period)
mov.w @r1,r5
extu.w r5,r5
mov.l ui_nh_tmid_va,r4      // 0x00010028
mov.l ui_nh_stmr_va,r1      // 0x091E7E88
jsr @r1
nop
mov.l ui_nh_tcnt_va,r1      // 0x0A170CEC = 0
mov #0x0,r0
mov.l r0,@r1
mov.l ui_nh_gtck_va,r1      // 0x09370340
jsr @r1
nop
mov.l ui_nh_ttck_va,r1      // 0x0A170CF0 = now_tick
mov.l r0,@r1
// Latch stock MFD hint banner (0x01A02715) one-shot flag 0x0A17178C = 1 (3s, no repeat on page switch!)
mov.l ui_nh_ghnt_va,r1      // 0x091ED6C0
jsr @r1
nop
tst r0,r0
bf ui_mra_hnt_done
mov #0x1,r4
mov.l ui_nh_shnt_va,r1      // 0x091E67C4
jsr @r1
nop
ui_mra_hnt_done:
bsr ui_inval_hdr_bar
nop

ui_mra_ret:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
ui_nh_sba_va:
.long ui_sync_boot_all
ui_nh_sed_va:
.long ui_sync_editable_11
ui_nh_inid_va:
.long 0x0A171784
ui_nh_rflg_va:
.long 0x0A170CE8
ui_nh_mtrb_va:
.long 0x0C829FD0
ui_nh_snis_va:
.long 0x091E9170
ui_nh_slap_va:
.long 0x091E9134
ui_nh_btn0_va:
.long 0x09990EF8
ui_nh_enw_va:
.long 0x08A993AC
ui_nh_tper_va:
.long 0x0A170CE4
ui_nh_tmid_va:
.long 0x00010028
ui_nh_stmr_va:
.long 0x091E7E88
ui_nh_tcnt_va:
.long 0x0A170CEC
ui_nh_ttck_va:
.long 0x0A170CF0
ui_nh_gtck_va:
.long 0x09370340
ui_nh_ghnt_va:
.long 0x091ED6C0
ui_nh_shnt_va:
.long 0x091E67C4
ui_nh_csc_va:
.long 0x0A171788
ui_nh_mlog_va:
.long 0x0A0BEC00
ui_nh_mlog_mag:
.long 0x474C464D
ui_nh_cpc_va:
.long ui_call_plugin_cmd

.align 4
ui_nh_st_va:
.long 0x0A009500
ui_nh_rt_va:
.long 0x0ECCD630
ui_nh_off_hld:
.long 0x00005D80
ui_nh_tbb_va:
.long ui_try_boot_banks
ui_nh_sbnk_va:
.long ui_save_bnk_ab
ui_nh_gscr_va:
.long 0x08AAAA18
ui_nh_hdr_wid:
.long 0x01602B15
ui_nh_findw_va:
.long 0x08A9A618
ui_nh_inval_va:
.long 0x08A9A520
ui_nh_mfdsh_va:
.long 0x09990EF4
ui_nh_goto_va:
.long 0x08AAADA0
ui_nh_stkssc_va:
.long 0x091E66E8
ui_nh_beep_va:
.long 0x08A83BA8
ui_nh_off_pda:
.long 0x00005384

// ---------------------------------------------------------------------------
// 3b. DU Map Plane Visibility Guard (Plane 4 main map & Plane 5 split map)
//     Hides map planes while MFD Main is open so Plane 2 translucent dial L0
//     glow (ALPHAR=0x7F) behind Plane 1's 0x7E1F cutouts renders over pure
//     hardware black.
//     UI_STATE + 0x38 bitmask:
//       bit 0 (0x1) = Plane 4 hidden by MFD_UI
//       bit 1 (0x2) = Plane 5 hidden by MFD_UI
//       bit 2 (0x4) = restore_armed (left MFD Main; restore AFTER destination
//                     screen finishes Plane 1 render + VSync swap in 0x08AE47C0!)
// ---------------------------------------------------------------------------
.align 2
ui_hide_map_planes:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ui_mp_st_va,r8        // 0x0A009500
mov.l @(0x38,r8),r0         // disarm any deferred restore while preserving bits 0..1
and #0x3,r0
mov.l r0,@(0x38,r8)
mov.l ui_mp_setmfd_va,r1    // 0x08A66694 (set 0x09FE5CEC = 1 BEFORE /dev4 I/O)
jsr @r1
nop
// Plane 4 (main map) -> bit 0 of UI_STATE + 0x38
mov #0x4,r4
mov.l ui_mp_isvis_va,r1     // 0x080B6808 (DU_isPlaneVisible)
jsr @r1
nop
tst r0,r0
bt ui_hmp_p5
mov.l @(0x38,r8),r0
or #0x1,r0
mov.l r0,@(0x38,r8)
mov #0x4,r4
mov #0x0,r5
mov.l ui_mp_displ_va,r1     // 0x08022308 (xglDispLayer)
jsr @r1
nop
ui_hmp_p5:
// Plane 5 (split map) -> bit 1 of UI_STATE + 0x38
mov #0x5,r4
mov.l ui_mp_isvis_va,r1     // 0x080B6808
jsr @r1
nop
tst r0,r0
bt ui_hmp_ret
mov.l @(0x38,r8),r0
or #0x2,r0
mov.l r0,@(0x38,r8)
mov #0x5,r4
mov #0x0,r5
mov.l ui_mp_displ_va,r1     // 0x08022308
jsr @r1
nop
ui_hmp_ret:
lds.l @r15+,PR
rts
mov.l @r15+,r8

.align 2
ui_restore_map_planes:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ui_mp_st_va,r1        // 0x0A009500
mov.l @(0x38,r1),r8         // map_planes_hidden bitmask (bits 0..1 = planes, bit 2 = armed)
tst r8,r8
bt ui_rmp_ret
mov #0x0,r0
mov.l r0,@(0x38,r1)         // clear mask + armed bit before restoring
mov r8,r0
tst #0x1,r0
bt ui_rmp_p5
mov #0x4,r4
mov #0x1,r5
mov.l ui_mp_displ_va,r1     // 0x08022308 (xglDispLayer(4, 1))
jsr @r1
nop
ui_rmp_p5:
mov r8,r0
tst #0x2,r0
bt ui_rmp_ret
mov #0x5,r4
mov #0x1,r5
mov.l ui_mp_displ_va,r1     // 0x08022308 (xglDispLayer(5, 1))
jsr @r1
nop
ui_rmp_ret:
lds.l @r15+,PR
rts
mov.l @r15+,r8

// [21] ui_main_ev_close_hook (0x09EFD1F0, Screen CLOSE r5==8, chains stock 0x091E2E04):
//      Arms deferred DU map plane restore (bit 2 of UI_STATE + 0x38) ONLY when truly
//      leaving MFD Main (next_screen != 0x01A02711, zero flicker on internal page/bank
//      switches!). Plane 4/5 stays hidden until the destination screen finishes its first
//      Plane 1 render + VSync swap in ui_hmi_post_swap_hook (zero map bleed-through during
//      cold-boot Settings / destination screen load!).
//      NOTE: 0x08AAAB08 executes memcpy(dst, 0x0BDA0888, 0x0C) (12 bytes!), matching
//      stock 0x091E2E04's 12-byte stack frame; allocate 16 bytes (0x10) on stack.
.align 2
ui_main_ev_close_hook:
mov.l r8,@-r15
sts.l PR,@-r15
add #-0x10,r15              // [sp+0..11] = 12-byte next-screen struct for 0x08AAAB08

// Chain stock 0x091E2E04(r4, r5, r6, r7) via saved_hooks[21] (UI_STATE + 0x60 + 21*4 = +0xB4)
mov.l ui_mp_st_va,r1
add #0x60,r1
add #0x54,r1
mov.l @r1,r1
jsr @r1
nop
mov r0,r8                   // preserve return value

mov #0x0,r0
mov.l r0,@r15
mov.l r0,@(0x04,r15)
mov.l r0,@(0x08,r15)
mov r15,r4
mov.l ui_mp_gnxt_va,r1      // 0x08AAAB08 (HMS_getNextScreenInfo(&info_12b))
jsr @r1
nop
cmp/eq #0x1,r0
bf ui_mec_arm               // no next screen id -> leaving MFD Main
mov.l @r15,r2               // next_id (offset 0 of 12-byte struct)
mov.l ui_mp_mfdsh_va,r1     // *(u32*)0x09990EF4 = 0x01A02711
mov.l @r1,r1
cmp/eq r1,r2
bt ui_mec_ret               // staying on MFD Main (page/bank switch) -> keep Plane 4/5 hidden!
ui_mec_arm:
// Clear Peak Replay peak view mode & button hold state whenever truly leaving MFD Main!
mov.l ui_mp_st_va,r1        // 0x0A009500
mov r1,r2
add #0x70,r2
add #0x7C,r2                // UI_STATE + 0xEC
mov #0x0,r0
mov.l r0,@(0x00,r2)         // mfd_btn_rep_cnt = 0
mov.l r0,@(0x04,r2)         // mfd_btn_long_fired = 0
mov.l ui_mp_mmon_va,r4      // 0x0A0DEC00
mov.l ui_mp_mmon_mg,r5      // "MMON"
mov #0x11,r6                // MON_CMD_CLEAR_PEAK_VIEW (17)
mov #0x0,r7
mov.l ui_mp_call_fn,r1
jsr @r1
nop
mov.l ui_mp_st_va,r1        // 0x0A009500
mov.l @(0x38,r1),r0
tst #0x3,r0                 // any map plane currently hidden by MFD_UI?
bt ui_mec_ret
or #0x4,r0                  // arm deferred restore for ui_hmi_post_swap_hook
mov.l r0,@(0x38,r1)
ui_mec_ret:
mov r8,r0
add #0x10,r15
lds.l @r15+,PR
rts
mov.l @r15+,r8

.align 4
ui_mp_mmon_va:
.long 0x0A0DEC00
ui_mp_mmon_mg:
.long 0x4E4F4D4D
ui_mp_call_fn:
.long ui_call_plugin_cmd

// [22] ui_hmi_post_swap_hook (0x08AE4B48, called by 0x08AE47C0 AFTER Plane 1 render,
//      xglSwapBufferAsync, hardware VSync wait 0x08040F9C, xglFinish, xglFlush):
//      1. Chains original 0x08A9C370() via saved_hooks[22] (UI_STATE + 0xB8).
//      2. Skips while HMS screen switch is active (*(u32*)0x09FE6870 != 0) or a
//         screen transition effect is running (*(u32*)0x09FE6850 != 0xFFFFFFFF).
//      3. When cur_screen (0x0BDA0870) != 0x01A02711 and restore_armed (bit 2):
//         restores DU map planes (Plane 4/5) now that Plane 1 displays the new screen!
//      4. When cur_screen == 0x01A02711 and restore_armed == 0:
//         catches late cold-boot MDP enabling Plane 4/5 after MFD OPEN and re-hides it!
.align 2
ui_hmi_post_swap_hook:
sts.l PR,@-r15

// Chain original 0x08A9C370() via saved_hooks[22] (UI_STATE + 0x60 + 22*4 = +0xB8)
mov.l ui_mp_st_va,r1
add #0x60,r1
add #0x58,r1
mov.l @r1,r1
jsr @r1
nop

mov.l ui_mp_insw_va,r1      // 0x09FE6870 (HMS in_screen_switch)
mov.l @r1,r0
tst r0,r0
bf ui_hps_ret

mov.l ui_mp_effst_va,r1     // 0x09FE6850 (HMS transition effect state, -1 = idle)
mov.l @r1,r0
add #0x1,r0                 // -1 + 1 == 0 when idle
tst r0,r0
bf ui_hps_ret

mov.l ui_mp_curscr_va,r1    // 0x0BDA0870 (HMS cur_screen_id)
mov.l @r1,r2
mov.l ui_mp_mfdsh_va,r1     // *(u32*)0x09990EF4 = 0x01A02711
mov.l @r1,r1
cmp/eq r1,r2
bt ui_hps_on_mfd

mov.l ui_mp_st_va,r1
mov.l @(0x38,r1),r0
tst #0x4,r0                 // bit 2 = restore_armed?
bt ui_hps_ret
bsr ui_restore_map_planes
nop
bra ui_hps_ret
nop

ui_hps_on_mfd:
mov.l ui_mp_st_va,r1
mov.l @(0x38,r1),r0
tst #0x4,r0                 // never re-hide if deferred restore is armed
bf ui_hps_ret
mov #0x4,r4
mov.l ui_mp_isvis_va,r1     // 0x080B6808 (DU_isPlaneVisible(4))
jsr @r1
nop
tst r0,r0
bf ui_hps_rehide
mov #0x5,r4
mov.l ui_mp_isvis_va,r1     // 0x080B6808 (DU_isPlaneVisible(5))
jsr @r1
nop
tst r0,r0
bt ui_hps_ret
ui_hps_rehide:
bsr ui_hide_map_planes
nop

ui_hps_ret:
lds.l @r15+,PR
rts
nop

.align 4
ui_mp_st_va:
.long 0x0A009500
ui_mp_mfdsh_va:
.long 0x09990EF4
ui_mp_curscr_va:
.long 0x0BDA0870
ui_mp_insw_va:
.long 0x09FE6870
ui_mp_effst_va:
.long 0x09FE6850
ui_mp_setmfd_va:
.long 0x08A66694
ui_mp_isvis_va:
.long 0x080B6808
ui_mp_displ_va:
.long 0x08022308
ui_mp_gnxt_va:
.long 0x08AAAB08

// ===========================================================================
// 4. Clean 3-Step Picker (Context Menu -> Parameter -> Style)
// ===========================================================================
// ui_pkr_open_ctx(r4=heap_buf, r5=pb_state) — single-pass Stage 3 Context Menu!
// Fixes: callee-saved r13 for scene (no r4 clobber across jsr 0x091E76FC!),
// strict 1..11 / 1..7 bounds check, typed RPC to MFD_LOG for Accel mode.
.align 2
ui_pkr_open_ctx:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15
mov r4,r9                   // heap_buf
mov r5,r12                  // pb_state

mov #0x3,r0
mov.l r0,@(0x04,r12)        // pb_state.picker_stage = 3 (Context Menu)
mov #0x0,r0
mov.l r0,@(0x18,r12)        // picker_disabled_mask = 0

mov.l ui_pk_ctx_va,r10      // UI_STATE + 0x100 (pkr_ctx_items[6])
mov.l ui_pk_tpl_va,r11      // 0x09990D70
mov #0x0,r8                 // item_count

// Item 0: 0x0110 "Select Gauge" (SID 0x5F1D)
mov.w ui_pk_id_selg,r4
mov.w ui_pk_sid_selg,r5
bsr ui_pk_push_ctx
nop

// Fetch & bounds-check scene (1..11) in callee-saved r13
mov.l ui_pk_gsc_va,r1
jsr @r1
nop
mov r0,r13
cmp/pl r13
bf ui_psc_lay_skip
mov #0x0B,r0
cmp/hi r0,r13
bt ui_psc_lay_skip

// Resolve cur_slot_cid for valid scene (1..11) & slot (1..7) and cache at UI_STATE + 0xE4
mov #0x0,r0
mov.l ui_pk_st_va,r1
add #0x70,r1
add #0x70,r1                // UI_STATE + 0xE0
mov.l r0,@(0x04,r1)         // ctx_slot_cid = 0
mov.l ui_pk_gsl_va,r1       // 0x091E76FC
jsr @r1
nop
cmp/pl r0                   // slot >= 1?
bf ui_psc_lay
mov #0x7,r1
cmp/hi r1,r0                // slot <= 7?
bt ui_psc_lay
add #-0x1,r0
mov r0,r2                   // slot0 = 0..6
mov r13,r4
add #-0x1,r4                // scene0 = 0..10
mov #0x7,r1
mulu.w r1,r4
sts MACL,r0
add r2,r0
shll2 r0
mov.l ui_pk_pal_va,r1
mov.l @(r0,r1),r0           // cur_slot_cid
mov.l ui_pk_st_va,r1
add #0x70,r1
add #0x70,r1                // UI_STATE + 0xE0
mov.l r0,@(0x04,r1)         // cache ctx_slot_cid

// Optional Item: 0x0111 "Reset Accel Times" ONLY if cur_slot_cid == 25 && MFD_LOG accel_mode == 1!
cmp/eq #0x19,r0             // cid == 25?
bf ui_psc_chk_mon
mov.l ui_pk_mlog_va,r4
mov.l ui_pk_mlog_mag,r5
mov #0x1,r6                 // LOG_CMD_GET_ACCEL_MODE
mov #0x0,r7
mov.l ui_pk_cpc_va,r1
jsr @r1
nop
tst r0,r0
bt ui_psc_chk_mon
mov.w ui_pk_id_racc,r4      // 0x0111
mov.w ui_pk_sid_racc,r5     // 0x5F04
bsr ui_pk_push_ctx
nop

ui_psc_chk_mon:
// Optional MFD_MON context items: "Edit Table Rows" (cid 60..63) & "Reset Peak" (cid 2..55 && peak!=0)
mov.l ui_pk_mmon_va,r1
mov.l @(0x00,r1),r0
mov.l ui_pk_mmon_mag,r2
cmp/eq r2,r0
bf ui_psc_lay
mov.l ui_pk_st_va,r1
add #0x70,r1
add #0x70,r1
mov.l @(0x04,r1),r0         // ctx_slot_cid
mov #0x3C,r1                // 60
cmp/hs r1,r0
bf ui_psc_chk_pk
mov #0x40,r1                // 64
cmp/hs r1,r0
bt ui_psc_lay
mov.w ui_pk_id_etbl,r4      // 0x0112
mov.w ui_pk_sid_etbl,r5     // 0x5F27 ("Edit Table Rows")
bsr ui_pk_push_ctx
nop
bra ui_psc_lay
nop

ui_psc_chk_pk:
mov #0x2,r1
cmp/hs r1,r0
bf ui_psc_lay
mov #0x38,r1                // 56
cmp/hs r1,r0
bt ui_psc_lay
mov.l ui_pk_mmon_va,r4
mov.l ui_pk_mmon_mag,r5
mov #0x5,r6                 // MON_CMD_GET_PEAK_MODE
mov #0x0,r7
mov.l ui_pk_cpc_va,r1
jsr @r1
nop
tst r0,r0
bt ui_psc_lay
mov.w ui_pk_id_rpk,r4       // 0x0113
mov.w ui_pk_sid_rpk,r5      // 0x5F28 ("Reset Peak")
bsr ui_pk_push_ctx
nop

ui_psc_lay:
// Item: 0x0102 Switch Layout
mov r13,r0
add #-0x1,r0
mov #0x1C,r1
mulu.w r1,r0
sts MACL,r0
mov.l ui_pk_pal_va,r1
mov.l @(r0,r1),r0           // pal[sc-1][0]
mov.l ui_pk_off_ui,r2
add r9,r2
tst r0,r0
bt ui_psc_l12
mov.w @(0x10,r2),r0         // ui_sids[8] ("Switch Layout to 6 Gauges")
bra ui_psc_lp
extu.w r0,r5
ui_psc_l12:
mov.w @(0x12,r2),r0         // ui_sids[9] ("Switch Layout to 1+2 Gauges")
extu.w r0,r5
ui_psc_lp:
mov.w ui_pk_id_lay,r4
bsr ui_pk_push_ctx
nop

ui_psc_lay_skip:
// Item: 0x0103 Rename Page
mov.l ui_pk_off_ui,r2
add r9,r2
mov.w @(0x14,r2),r0
extu.w r0,r5
mov.w ui_pk_id_ren,r4
bsr ui_pk_push_ctx
nop

// Item: 0x0104 Reset Page to Default
mov.l ui_pk_off_ui,r2
add r9,r2
mov.w @(0x16,r2),r0
extu.w r0,r5
mov.w ui_pk_id_rst,r4
bsr ui_pk_push_ctx
nop

// Sentinel zero entry
mov #0x0,r0
mov.l r0,@(0x00,r10)
mov.l r0,@(0x04,r10)
mov.l r0,@(0x08,r10)
mov.l r0,@(0x0C,r10)
mov.l r0,@(0x10,r10)

mov.l @(0x0C,r12),r4        // list_w
tst r4,r4
bt ui_psc_ret
mov #0x0,r5
mov.l ui_pk_setsel_va,r1
jsr @r1
nop
mov.l @(0x0C,r12),r4
mov.l ui_pk_delall_va,r1
jsr @r1
nop
mov.l @(0x0C,r12),r4
mov.l ui_pk_ctx_va,r5
mov r8,r6
mov.l ui_pk_ins_va,r1
jsr @r1
nop
mov.l @(0x0C,r12),r4
mov #0x1,r5
mov.l ui_pk_en1_va,r1
jsr @r1
nop
mov.l @(0x0C,r12),r4
mov #0x1,r5
mov.l ui_pk_en2_va,r1
jsr @r1
nop
mov.l @(0x0C,r12),r4
mov #0x0,r5
mov.l ui_pk_setsel_va,r1
jsr @r1
nop
mov.w ui_pk_sid_ctx,r4      // 0x5F1A ("Slot & Page Menu")
mov.l ui_pk_strnew_va,r1
jsr @r1
nop
tst r0,r0
bt ui_psc_redr
mov.l r0,@-r15
mov.l @(0x0C,r12),r4
mov r0,r5
mov.l ui_pk_sethdr_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_pk_strdel_va,r1
jsr @r1
nop
ui_psc_redr:
mov.l @(0x14,r12),r4        // sheet_p1 (NOT list_w!) matching FUN_08a9c760(sheet_p1, 3)
mov #0x3,r5
mov.l ui_pk_redraw_va,r1
jsr @r1
nop

ui_psc_ret:
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
ui_pk_push_ctx:
mov #0x0,r0
mov.l r4,@(0x00,r10)
mov.l r11,@(0x04,r10)
mov.l r5,@(0x08,r10)
mov.l r0,@(0x0C,r10)
mov.l r0,@(0x10,r10)
add #0x14,r10
rts
add #0x1,r8

.align 2
ui_pk_id_lay:
.word 0x0102
ui_pk_id_ren:
.word 0x0103
ui_pk_id_rst:
.word 0x0104
ui_pk_id_selg:
.word 0x0110
ui_pk_id_racc:
.word 0x0111
ui_pk_id_etbl:
.word 0x0112
ui_pk_id_rpk:
.word 0x0113
ui_pk_sid_ctx:
.word 0x5F1A
ui_pk_sid_selg:
.word 0x5F1D
ui_pk_sid_racc:
.word 0x5F04
ui_pk_sid_etbl:
.word 0x5F27
ui_pk_sid_rpk:
.word 0x5F28
.align 4
ui_pk_st_va:
.long 0x0A009500
ui_pk_mlog_va:
.long 0x0A0BEC00
ui_pk_mlog_mag:
.long 0x474C464D
ui_pk_mmon_va:
.long 0x0A0DEC00
ui_pk_mmon_mag:
.long 0x4E4F4D4D
ui_pk_ctx_va:
.long 0x0A009600            // UI_STATE + 0x100
ui_pk_tpl_va:
.long 0x09990D70
ui_pk_pal_va:
.long 0x0C821DFC
ui_pk_off_ui:
.long 0x000045A0
ui_pk_gsc_va:
.long 0x091E76C8
ui_pk_gsl_va:
.long 0x091E76FC
ui_pk_setsel_va:
.long 0x08ABC3E8
ui_pk_delall_va:
.long 0x08AC7614
ui_pk_ins_va:
.long 0x08A85C60
ui_pk_en1_va:
.long 0x08ABD1AC
ui_pk_en2_va:
.long 0x08B114A4
ui_pk_strnew_va:
.long 0x08ADC248
ui_pk_sethdr_va:
.long 0x08B11460
ui_pk_strdel_va:
.long 0x08ADC478
ui_pk_redraw_va:
.long 0x08A9C760
ui_pk_cpc_va:
.long ui_call_plugin_cmd

// [4] ui_pkr_sel_hook (chained on 0x09EFD9F4 -> saved_hooks[4])
//     ZERO picker_stage mutation hack: calls pb_ext_api.mfdm_pkr_action_fn directly!
.align 2
ui_pkr_sel_hook:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15
mov r4,r8

mov.l ui_pks_st_va,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ui_pks_pass_top
mov.l ui_pks_rt_va,r1
mov.l @(0x10,r1),r9         // heap_buf
tst r9,r9
bt ui_pks_pass_top
mov.l ui_pks_off_st,r12
add r9,r12                  // pb_state
mov.l @(0x04,r12),r10       // picker_stage
mov r10,r0
cmp/eq #0x2,r0              // Stage 2 (Style) -> chain to MFDM
bt ui_pks_pass_top

mov r8,r4
mov.l ui_pks_sidx_va,r1
jsr @r1
nop
mov r0,r13                  // r13 = sel_idx
cmp/pz r13
bf ui_pks_pass_top
mov r8,r4
mov r13,r5
mov.l ui_pks_scid_va,r1
jsr @r1
nop
mov r0,r11                  // selected item_id

// Stage 4: Checkbox Table Row Editor (uid = 0x200 + cid)
mov r10,r0
cmp/eq #0x4,r0
bf ui_pks_chk_s3
mov r11,r4
mov r13,r5
mov r8,r6
mov r12,r7
bsr ui_pkr_tbl_tap
nop
bra ui_pks_ret0_near
nop

ui_pks_chk_s3:
// Stage 3 Context Menu
mov r10,r0
cmp/eq #0x3,r0
bt ui_pks_is_s3
bra ui_pks_chk_s1
nop
ui_pks_is_s3:
mov.w ui_pks_id_selg0,r0
cmp/eq r0,r11
bf ui_pks_chk_racc
mov.l @(0x2C,r12),r1        // pb_state.ext_pkr_params_fn
tst r1,r1
bt ui_pks_ret0_near
jsr @r1
nop
ui_pks_ret0_near:
bra ui_pks_ret0
nop

ui_pks_pass_top:
bra ui_pks_pass
nop

ui_pks_chk_racc:
mov.w ui_pks_id_racc0,r0
cmp/eq r0,r11
bf ui_pks_chk_etbl
// Atomic Accel Timer reset via MFD_LOG ctrl_cmd(3)!
mov.l ui_pks_mlog_va,r4
mov.l ui_pks_mlog_mag,r5
mov #0x3,r6                 // LOG_CMD_RESET_ACCEL
mov #0x0,r7
mov.l ui_pks_cpc_va,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x04,r12)        // picker_stage = 0
mov.l ui_pks_gsc_va,r1
jsr @r1
nop
mov r0,r5
mov.l ui_pks_mfdsh_va,r1
mov.l @r1,r4
mov #0x0,r6
mov.l ui_pks_goto_va,r1
jsr @r1
nop
bra ui_pks_ret0
nop

ui_pks_chk_etbl:
mov.w ui_pks_id_etbl0,r0    // 0x0112 ("Edit Table Rows")
cmp/eq r0,r11
bf ui_pks_chk_rpk
mov r9,r4                   // heap_buf
mov r12,r5                  // pb_state
bsr ui_pkr_open_tbl_editor
nop
bra ui_pks_ret0
nop

ui_pks_chk_rpk:
mov.w ui_pks_id_rpk0,r0     // 0x0113 ("Reset Peak")
cmp/eq r0,r11
bf ui_pks_chk_brst
mov.l ui_pks_st_va,r1
add #0x70,r1
add #0x70,r1
mov.l @(0x04,r1),r7         // ctx_slot_cid
mov.l ui_pks_mmon_va,r4
mov.l ui_pks_mmon_mag,r5
mov #0x0A,r6                // MON_CMD_RESET_PEAK
mov.l ui_pks_cpc_va,r1
jsr @r1
nop
mov #0x0,r0
mov.l r0,@(0x04,r12)        // picker_stage = 0
mov.l ui_pks_gsc_va,r1
jsr @r1
nop
mov r0,r5
mov.l ui_pks_mfdsh_va,r1
mov.l @r1,r4
mov #0x0,r6
mov.l ui_pks_goto_va,r1
jsr @r1
nop
bra ui_pks_ret0
nop

ui_pks_chk_brst:
mov.w ui_pks_id_rst0,r0     // 0x0104
cmp/eq r0,r11
bf ui_pks_to_mfdm_act
mov.l ui_pks_st_va,r1
mov.l @(0x10,r1),r0         // active_bank
tst r0,r0
bt ui_pks_to_mfdm_act       // Bank 1 -> direct MFDM action!

// Bank 2/3 Reset Page -> clean 6-gauge empty grid
mov.l ui_pks_gsc_va,r1
jsr @r1
nop
mov r0,r10                  // scene (1..11)
add #-0x1,r0
mov r0,r4
mov #0x1C,r1
mulu.w r1,r4
sts MACL,r0
mov.l ui_pks_pal_va,r2
add r0,r2
mov #0x0,r0
mov.l r0,@(0x00,r2)
mov #0x1,r0
mov.l r0,@(0x04,r2)
mov.l r0,@(0x08,r2)
mov.l r0,@(0x0C,r2)
mov.l r0,@(0x10,r2)
mov.l r0,@(0x14,r2)
mov.l r0,@(0x18,r2)
mov #0x7,r1
mulu.w r1,r4
sts MACL,r0
mov.l ui_pks_off_sv,r2
add r9,r2
add r0,r2
mov #0x0,r0
mov #0x7,r3
ui_pkr_zsv:
mov.b r0,@r2
add #0x1,r2
dt r3
bf ui_pkr_zsv
mov #0x14,r1
mulu.w r1,r4
sts MACL,r0
mov.l ui_pks_off_ct,r2
add r9,r2
add r0,r2
mov #0x0,r0
mov #0x5,r3
ui_pkr_zct:
mov.l r0,@r2
add #0x4,r2
dt r3
bf ui_pkr_zct
mov #0x0,r0
mov.l r0,@(0x04,r12)        // picker_stage = 0
mov.l ui_pks_off_pcda,r0
mov #0x1,r1
mov.l r1,@(r0,r9)
mov.l ui_pks_sed_va,r1
jsr @r1
nop
mov.l ui_pks_esv_va,r1
jsr @r1
nop
// Defer footer refresh (0x091E66E8) to ui_sheet_open_hook when MFD Main is active (fixes Picker-screen no-op!)
mov.l ui_pks_st_va,r1
add #0x40,r1
mov.l r10,@(0x18,r1)        // footer_refresh_pend = scene
mov.l ui_pks_mfdsh_va,r1
mov.l @r1,r4
mov r10,r5
mov #0x0,r6
mov.l ui_pks_goto_va,r1
jsr @r1
nop
bra ui_pks_ret0
nop

ui_pks_to_mfdm_act:
// Direct call to MFDM pb_ext_api.mfdm_pkr_action_fn (+0x04) WITHOUT mutating picker_stage!
mov.l ui_pks_off_ext,r1     // 0x5240
add r9,r1
mov.l @(0x04,r1),r1         // mfdm_pkr_action_fn(r4=action_uid)
tst r1,r1
bt ui_pks_ret0
mov r11,r4
jsr @r1
nop
bra ui_pks_ret0
nop

.align 2
ui_pks_id_selg0:
.word 0x0110
ui_pks_id_racc0:
.word 0x0111
ui_pks_id_etbl0:
.word 0x0112
ui_pks_id_rpk0:
.word 0x0113
ui_pks_id_rst0:
.word 0x0104

ui_pks_chk_s1:
// Stage 1: 1-click commit for native-only custom widgets (cid 56..63: ECU_CTRL + Table 1..4)
mov r10,r0
cmp/eq #0x1,r0
bf ui_pks_pass
mov #0x38,r1
cmp/hs r1,r11
bf ui_pks_pass
mov #0x3F,r1
cmp/hi r1,r11
bt ui_pks_pass
mov.l ui_pks_gsc_va,r1
jsr @r1
nop
mov r0,r10
mov.l ui_pks_gsl_va,r1
jsr @r1
nop
add #-0x1,r0
mov r0,r6
mov r10,r2
add #-0x1,r2
mov #0x7,r1
mulu.w r1,r2
sts MACL,r2
add r6,r2
mov r2,r0
shll2 r0
mov.l ui_pks_pal_va,r1
mov.l r11,@(r0,r1)
mov.l ui_pks_off_sv,r1
add r9,r1
add r2,r1
mov #0x5,r0                 // VIEW_SPECIAL
mov.b r0,@r1
mov #0x0,r0
mov.l r0,@(0x04,r12)
mov.l ui_pks_off_pcda,r0
mov #0x1,r1
mov.l r1,@(r0,r9)
mov.l ui_pks_sed_va,r1
jsr @r1
nop
mov.l ui_pks_esv_va,r1
jsr @r1
nop
mov.l ui_pks_mfdsh_va,r1
mov.l @r1,r4
mov r10,r5
mov #0x0,r6
mov.l ui_pks_goto_va,r1
jsr @r1
nop
bra ui_pks_ret0
nop

ui_pks_pass:
mov r8,r4
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l ui_pks_st_va,r1
add #0x60,r1
mov.l @(0x10,r1),r1         // saved_hooks[4]
jmp @r1
nop

ui_pks_ret0:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// [5][6][7] Picker BACK hooks (strictly preserve r4..r7, chain via saved_hooks[5]/[6]/[7]!)
.align 2
ui_pkr_back_hook_1:
mov.l r6,@-r15
mov #0x14,r6                // saved_hooks[5] offset from +0x60
bra ui_pbk_entry
nop

.align 2
ui_pkr_back_hook_2:
mov.l r6,@-r15
mov #0x18,r6                // saved_hooks[6] offset from +0x60
bra ui_pbk_entry
nop

.align 2
ui_pkr_back_btn_hook:
mov.l @r5,r0
mov.l ui_pks_bkev_id,r1     // 0x00010020
cmp/eq r1,r0
bt ui_pbk_btn_go
mov.l ui_pks_st_va,r1
add #0x60,r1
mov.l @(0x1C,r1),r1         // saved_hooks[7]
jmp @r1
nop
ui_pbk_btn_go:
mov.l r6,@-r15
mov #0x1C,r6                // saved_hooks[7] offset from +0x60

ui_pbk_entry:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r9,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov.l ui_pks_st_va,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ui_pbk_pass
mov.l ui_pks_rt_va,r1
mov.l @(0x10,r1),r9
tst r9,r9
bt ui_pbk_pass
mov.l ui_pks_off_st,r12
add r9,r12
mov.l @(0x04,r12),r0        // picker_stage
cmp/eq #0x2,r0              // Style (2) -> MFDM steps back to Param (1)
bt ui_pbk_pass
cmp/eq #0x1,r0              // Param (1) -> step back to Context Menu (3)
bt ui_pbk_s1_ctx
cmp/eq #0x4,r0              // Table Editor (4) -> atomic SAVE_CFG & return to Context Menu (3)
bt ui_pbk_s4_ctx
// Context Menu (3) or 0 -> clear stage & chain to exit Picker
mov #0x0,r0
mov.l r0,@(0x04,r12)
bra ui_pbk_pass
nop

ui_pbk_s4_ctx:
mov.l ui_pks_mmon_va,r4
mov.l ui_pks_mmon_mag,r5
mov #0x0B,r6                // MON_CMD_SAVE_CFG
mov #0x0,r7
mov.l ui_pks_cpc_va,r1
jsr @r1
nop

ui_pbk_s1_ctx:
mov r9,r4
mov r12,r5
bsr ui_pkr_open_ctx
nop
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r9
add #0x0C,r15               // discard saved r5, r4, r6
rts
nop

ui_pbk_pass:
mov.l ui_pks_st_va,r1
add #0x60,r1
add r6,r1
mov.l @r1,r1                // target saved_hooks[5/6/7]
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r9
mov.l @r15+,r5
mov.l @r15+,r4
mov.l @r15+,r6              // restore original r6!
jmp @r1
nop

.align 2
ui_pks_id_selg:
.word 0x0110
ui_pks_id_racc:
.word 0x0111
ui_pks_id_etbl:
.word 0x0112
ui_pks_id_rpk:
.word 0x0113
ui_pks_id_rst:
.word 0x0104
.align 4
ui_pks_st_va:
.long 0x0A009500
ui_pks_rt_va:
.long 0x0ECCD630
ui_pks_off_st:
.long 0x00004560
ui_pks_off_ext:
.long 0x00005240
ui_pks_off_pcda:
.long 0x00005384
ui_pks_off_sv:
.long 0x00005D00
ui_pks_off_ct:
.long 0x00005DA0
ui_pks_pal_va:
.long 0x0C821DFC
ui_pks_mlog_va:
.long 0x0A0BEC00
ui_pks_mlog_mag:
.long 0x474C464D
ui_pks_mmon_va:
.long 0x0A0DEC00
ui_pks_mmon_mag:
.long 0x4E4F4D4D
ui_pks_sidx_va:
.long 0x08AC7724
ui_pks_scid_va:
.long 0x08AC8C30
ui_pks_gsc_va:
.long 0x091E76C8
ui_pks_gsl_va:
.long 0x091E76FC
ui_pks_mfdsh_va:
.long 0x09990EF4
ui_pks_goto_va:
.long 0x08AAADA0
ui_pks_bkev_id:
.long 0x00010020
ui_pks_cpc_va:
.long ui_call_plugin_cmd
ui_pks_sed_va:
.long ui_sync_editable_11
ui_pks_esv_va:
.long ui_ext_save_cb

// ---------------------------------------------------------------------------
// 4b. Picker Stage 4: Native Checkbox "Edit Table Rows (N / 6)" Editor
// ---------------------------------------------------------------------------
// ui_pkr_open_tbl_editor(r4=heap_buf, r5=pb_state)
.align 2
ui_pkr_open_tbl_editor:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r4,r9                   // heap_buf
mov r5,r12                  // pb_state
mov.l @(0x0C,r12),r8        // list_w
tst r8,r8
bt ui_te_ret_near

// Resolve tbl_idx = ctx_slot_cid - 60 (must be 0..3)
mov.l ui_te_st_va,r1
add #0x70,r1
add #0x70,r1                // UI_STATE + 0xE0
mov.l @(0x04,r1),r0         // ctx_slot_cid
add #-0x3C,r0
cmp/pz r0
bf ui_te_ret_near
mov #0x3,r2
cmp/hi r2,r0
bt ui_te_ret_near
mov.l r0,@(0x00,r1)         // edit_tbl_idx = 0..3
mov r0,r13                  // r13 = tbl_idx

// Boot MFDMON.A/B if needed & format "Edit Table Rows (N / 6)" header SID 0x5F2F
mov.l ui_te_mmon_va,r4
mov.l ui_te_mmon_mag,r5
mov #0x9,r6                 // MON_CMD_GET_TABLE_COUNT
mov r13,r7
mov.l ui_te_call_fn,r1
jsr @r1
nop

// Enter Stage 4 & clear Picker list
mov #0x4,r0
mov.l r0,@(0x04,r12)        // picker_stage = 4
mov r8,r4
mov #0x0,r5
mov.l ui_te_setsel_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_te_delall_va,r1
jsr @r1
nop

// Iterate numeric view_meta[2..55] (skipping 15..19 G-Force & 25..32 Lap/Special)
mov #0x2,r10                // r10 = cid
ui_te_lp:
mov #0x38,r0                // 56
cmp/hs r0,r10
bt ui_te_done_rows
mov #0x0F,r0
cmp/hs r0,r10
bf ui_te_chk_vm
mov #0x14,r0                // 20
cmp/hs r0,r10
bf ui_te_nx                 // skip 15..19
mov #0x19,r0                // 25
cmp/hs r0,r10
bf ui_te_chk_vm
mov #0x21,r0                // 33
cmp/hs r0,r10
bf ui_te_nx                 // skip 25..32

ui_te_chk_vm:
mov r10,r11
shll2 r11
shll2 r11
shll r11                    // cid * 32
mov.l ui_te_vm_off,r0       // 0x4640
add r9,r0
add r0,r11                  // r11 = &view_meta[cid]
mov.b @(0x00,r11),r0
extu.b r0,r0
cmp/eq r10,r0
bf ui_te_nx
mov r11,r1
add #0x18,r1
mov.w @r1,r0                // vm.picker_sid
extu.w r0,r6
tst r6,r6
bt ui_te_nx

// Append checkbox row (template 0x00C0101A, sid=vm.picker_sid, uid=0x200+cid)
mov r8,r4
mov.l ui_te_chk_tpl,r5
mov.w ui_te_uid_base,r7     // 0x0200
add r10,r7
mov.l ui_te_appr_fn,r1
jsr @r1
nop
mov r0,r14                  // row_idx
cmp/pz r14
bf ui_te_nx

// Query MFD_MON ctrl_cmd(7, tbl_idx, cid) -> checked (0/1)
mov.l r10,@-r15             // stack[0] = arg1 (cid)
mov.l ui_te_mmon_va,r4
mov.l ui_te_mmon_mag,r5
mov #0x7,r6                 // MON_CMD_GET_TABLE_ROW
mov r13,r7                  // arg0 = tbl_idx
mov.l ui_te_call2_fn,r1
jsr @r1
nop
add #0x4,r15
mov r8,r4
mov r14,r5
mov r0,r6
mov.l ui_te_setchk_va,r1
jsr @r1
nop

ui_te_nx:
bra ui_te_lp
add #0x1,r10

ui_te_ret_near:
bra ui_te_ret
nop

ui_te_done_rows:
mov r8,r4
mov #0x1,r5
mov.l ui_te_en1_va,r1
jsr @r1
nop
mov r8,r4
mov #0x1,r5
mov.l ui_te_en2_va,r1
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l ui_te_setsel_va,r1
jsr @r1
nop
mov.w ui_te_sid_hdr,r4      // 0x5F2F ("Edit Table Rows (N / 6)")
mov.l ui_te_strnew_va,r1
jsr @r1
nop
tst r0,r0
bt ui_te_redr
mov.l r0,@-r15
mov r8,r4
mov r0,r5
mov.l ui_te_sethdr_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_te_strdel_va,r1
jsr @r1
nop
ui_te_redr:
mov.l @(0x14,r12),r4        // sheet_p1
mov #0x3,r5
mov.l ui_te_redraw_va,r1
jsr @r1
nop

ui_te_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ui_pkr_tbl_tap(r4=uid, r5=sel_idx, r6=list_w, r7=pb_state)
.align 2
ui_pkr_tbl_tap:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r6,r8                   // list_w
mov r5,r9                   // sel_idx
mov r7,r10                  // pb_state

mov.w ui_te_uid_base,r1     // 0x0200
cmp/hs r1,r4
bf ui_tt_ret
sub r1,r4                   // r4 = cid
mov #0x38,r1
cmp/hs r1,r4
bt ui_tt_ret

mov.l ui_te_st_va,r1
add #0x70,r1
add #0x70,r1
mov.l @(0x00,r1),r7         // edit_tbl_idx
mov.l r4,@-r15              // stack[0] = cid
mov.l ui_te_mmon_va,r4
mov.l ui_te_mmon_mag,r5
mov #0x8,r6                 // MON_CMD_TOGGLE_TABLE_ROW
mov.l ui_te_call2_fn,r1
jsr @r1
nop
add #0x4,r15
mov r0,r11                  // 0=off, 1=on, -1=full
cmp/pz r11
bt ui_tt_upd
// 6/6 full -> reject beep
mov.l ui_te_beep_va,r1
jsr @r1
nop
bra ui_tt_ret
nop

ui_tt_upd:
mov r8,r4
mov r9,r5
mov r11,r6
mov.l ui_te_setchk_va,r1
jsr @r1
nop
// Refresh header "Edit Table Rows (N / 6)"
mov.w ui_te_sid_hdr,r4
mov.l ui_te_strnew_va,r1
jsr @r1
nop
tst r0,r0
bt ui_tt_rf
mov.l r0,@-r15
mov r8,r4
mov r0,r5
mov.l ui_te_sethdr_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_te_strdel_va,r1
jsr @r1
nop
ui_tt_rf:
mov r8,r4
mov #-0x1,r5                // C9: preserve scroll!
mov.l ui_te_setsel_va,r1
jsr @r1
nop
mov.l @(0x14,r10),r4        // sheet_p1
mov #0x3,r5
mov.l ui_te_redraw_va,r1
jsr @r1
nop

ui_tt_ret:
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
ui_te_uid_base:
.word 0x0200
ui_te_sid_hdr:
.word 0x5F2F
.align 4
ui_te_st_va:
.long 0x0A009500
ui_te_mmon_va:
.long 0x0A0DEC00
ui_te_mmon_mag:
.long 0x4E4F4D4D
ui_te_vm_off:
.long 0x00004640
ui_te_chk_tpl:
.long 0x00C0101A
ui_te_call_fn:
.long ui_call_plugin_cmd
ui_te_call2_fn:
.long ui_call_plugin_cmd2
ui_te_appr_fn:
.long ui_others_append_row
ui_te_setsel_va:
.long 0x08ABC3E8
ui_te_delall_va:
.long 0x08AC7614
ui_te_setchk_va:
.long 0x08AC7CE8
ui_te_en1_va:
.long 0x08ABD1AC
ui_te_en2_va:
.long 0x08B114A4
ui_te_strnew_va:
.long 0x08ADC248
ui_te_sethdr_va:
.long 0x08B11460
ui_te_strdel_va:
.long 0x08ADC478
ui_te_redraw_va:
.long 0x08A9C760
ui_te_beep_va:
.long 0x08A83BA8

// ===========================================================================
// 5. Touch Hook (Top-Bar Bank Circles) & Switch Hook (Bank Focus Mode)
// ===========================================================================
// [8] ui_touch_hook(r4=state, r5=tx, r6=ty_bu) @ 0x08338C30 (chains saved_hooks[8])
.align 2
ui_touch_hook:
mov.l ui_th_st_va,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ui_th_pass_top
mov.l @(0x08,r1),r0         // mfd_main_on?
tst r0,r0
bt ui_th_pass_top

mov r4,r0
tst r0,r0                   // 0 = PUSH
bt ui_th_push
cmp/eq #0x2,r0              // 2 = RELEASE
bt ui_th_rel
add #0x40,r1
mov.l @(0x14,r1),r0         // REPEAT: swallow if captured
tst r0,r0
bt ui_th_pass_top
rts
mov #0x0,r0

ui_th_rel:
add #0x40,r1
mov.l @(0x14,r1),r0
tst r0,r0
bt ui_th_pass_top
mov #0x0,r0
mov.l r0,@(0x14,r1)
rts
mov #0x0,r0

ui_th_pass_top:
bra ui_th_pass
nop

ui_th_push:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
sts.l PR,@-r15
mov.l ui_th_gscr_va,r1
jsr @r1
nop
mov r0,r3
lds.l @r15+,PR
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
tst r3,r3
bt ui_th_pass_top
mov.l @r3,r0
mov.l ui_th_main_id,r3      // 0x01A02711
cmp/eq r3,r0
bf ui_th_pass_top

mov.l ui_th_st_va,r1
// Clear any stale touch_captured on fresh PUSH before hit-test
mov r1,r2
add #0x40,r2
mov #0x0,r0
mov.l r0,@(0x14,r2)
// Clear bank_focus_active & queue header repaint on any touch on MFD Main
mov.l @(0x28,r1),r0
tst r0,r0
bt ui_th_chk_bar
mov #0x0,r0
mov.l r0,@(0x28,r1)
mov #0x1,r0
mov.l r0,@(0x3C,r1)         // inval_hdr_pend = 1

ui_th_chk_bar:
// Only intercept top-bar bank circles when bank_count >= 2!
mov.l @(0x1C,r1),r7         // bank_count (1..3)
mov #0x2,r0
cmp/hs r0,r7
bf ui_th_pass
mov.w ui_th_y420,r0
cmp/hs r0,r6
bf ui_th_pass
mov.w ui_th_x626,r0
cmp/hs r0,r5
bf ui_th_pass
mov.w ui_th_x790,r0
cmp/hi r0,r5
bt ui_th_pass
mov #0x0,r3                 // visual_slot = 0 (x=626..679)
mov.w ui_th_x680,r0
cmp/hs r0,r5
bf ui_th_chk_bc
mov #0x1,r3                 // visual_slot = 1 (x=680..729)
mov.w ui_th_x730,r0
cmp/hs r0,r5
bf ui_th_chk_bc
mov #0x2,r3                 // visual_slot = 2 (x=730..790)
ui_th_chk_bc:
// Mirror right-aligned circles: shift = 3 - bank_count (0 for 3 banks, 1 for 2 banks)
mov #0x3,r0
sub r7,r0                   // r0 = shift
cmp/hs r0,r3                // visual_slot >= shift?
bf ui_th_pass               // left of Bank 1 circle -> pass through!
sub r0,r3                   // target_bank = visual_slot - shift (0..bank_count-1)
cmp/hs r7,r3
bt ui_th_pass
mov r1,r2
add #0x40,r2
mov #0x1,r0
mov.l r0,@(0x14,r2)         // touch_captured = 1
mov.l @(0x10,r1),r0         // active_bank
cmp/eq r3,r0
bt ui_th_ret0
add #0x1,r3
mov.l r3,@(0x0C,r1)         // bank_req = target + 1
ui_th_ret0:
rts
mov #0x0,r0

ui_th_pass:
mov.l ui_th_st_va,r1
add #0x60,r1
mov.l @(0x20,r1),r1         // saved_hooks[8]
jmp @r1
nop

.align 2
ui_th_y420:
.word 0x01A4
ui_th_x626:
.word 0x0272
ui_th_x680:
.word 0x02A8
ui_th_x730:
.word 0x02DA
ui_th_x790:
.word 0x0316
.align 4
ui_th_st_va:
.long 0x0A009500
ui_th_gscr_va:
.long 0x08AAAA18
ui_th_main_id:
.long 0x01A02711

// [9] ui_sw_hook(r4=raw_msg, r5=out_evt) @ 0x0914C664 (chains saved_hooks[9])
//     Bank Focus Mode ONLY (when bank_count >= 2).
//     Fixes:
//       - eat_rel_key survives goto_sheet (C6!)
//       - Diagonals 0x01020201/3/5/7 step cleanly instead of dropping focus (HIGH-7!)
//       - Refused/same-bank ui_bank_switch restores prev_w & invalidates header (HIGH-7!)
.align 2
ui_sw_hook:
mov.l ui_sw_st_va,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ui_sw_pass_near
mov.l @(0x08,r1),r0         // mfd_main_on?
tst r0,r0
bt ui_sw_pass_near

mov.l r4,@-r15
mov.l r5,@-r15
sts.l PR,@-r15
mov.l ui_sw_gscr_va,r1
jsr @r1
nop
mov r0,r3
lds.l @r15+,PR
mov.l @r15+,r5
mov.l @r15+,r4
tst r3,r3
bt ui_sw_pass_near
mov.l @r3,r0
mov.l ui_sw_main_id,r3
cmp/eq r3,r0
bf ui_sw_pass_near

mov.l ui_sw_st_va,r1
mov.w @(0x0A,r4),r0         // event_id (0x4A38 btn / 0x4A39 rotary)
extu.w r0,r2
mov.l ui_sw_ev_enc,r0
cmp/eq r0,r2
bt ui_sw_enc_jmp
mov.l ui_sw_ev_sw,r0
cmp/eq r0,r2
bf ui_sw_pass_near

// Priority 1: Bank Focus Mode active?
mov.l @(0x28,r1),r0
tst r0,r0
bf ui_sw_bfoc_jmp

// Priority 2: Swallow paired REPEAT/RELEASE of eat_rel_key!
mov.l @(0x34,r1),r0         // eat_rel_key
tst r0,r0
bt ui_sw_chk_peak_btn
mov.l @(0x10,r4),r3         // state (0=PUSH, 1=REPEAT, 2=RELEASE)
tst r3,r3
bt ui_sw_clr_eat
mov.l @(0x0C,r4),r6         // key_code
cmp/eq r0,r6
bf ui_sw_chk_peak_btn
mov r3,r0
cmp/eq #0x2,r0              // RELEASE clears eat_rel_key
bf ui_sw_ret0
mov #0x0,r0
mov.l r0,@(0x34,r1)
ui_sw_ret0:
rts
mov #0x0,r0
ui_sw_clr_eat:
mov #0x0,r0
mov.l r0,@(0x34,r1)

ui_sw_chk_peak_btn:
// Priority 2.5: Peak Replay Peak MAX / Peak MIN / Peak Reset on CARWINGS (0x01020033) or FUNCTION (0x0102003F)
mov.l @(0x0C,r4),r2         // key_code
mov.l ui_sw_k_carw,r0       // 0x01020033 (CARWINGS / MFD)
cmp/eq r0,r2
bt ui_sw_pbtn_jmp
mov.l ui_sw_k_func,r0       // 0x0102003F (FUNCTION)
cmp/eq r0,r2
bf ui_sw_chk_lift
ui_sw_pbtn_jmp:
bra ui_sw_pbtn_hit
nop

ui_sw_chk_lift:
// Only lift from top-row gauge widget on UP PUSH when bank_count >= 2!
mov.l @(0x1C,r1),r0
mov #0x2,r2
cmp/hs r2,r0
bf ui_sw_pass_near
mov.l @(0x0C,r4),r2
mov.l ui_sw_dpad_up,r0      // 0x01020200
cmp/eq r0,r2
bf ui_sw_pass_near
mov.l @(0x10,r4),r0         // state == 0 (PUSH)?
tst r0,r0
bf ui_sw_pass_near

mov.l r4,@-r15
mov.l r5,@-r15
sts.l PR,@-r15
mov.l ui_sw_gfoc_va,r1      // 0x08A99660
jsr @r1
nop
mov r0,r6
lds.l @r15+,PR
mov.l @r15+,r5
mov.l @r15+,r4
tst r6,r6
bt ui_sw_pass_near

mov.l ui_sw_wtbl_va,r2      // 0x0C821DB0 (slots 0..3 = top row)
mov #0x4,r3
ui_sw_top_lp:
mov.l @r2,r0
cmp/eq r6,r0
bt ui_sw_lift_go
add #0x0C,r2
dt r3
bf ui_sw_top_lp
bra ui_sw_pass_near
nop

ui_sw_lift_go:
sts.l PR,@-r15
mov.l ui_sw_st_va,r2
mov #0x1,r0
mov.l r0,@(0x28,r2)         // bank_focus_active = 1
mov.l @(0x10,r2),r0         // active_bank
mov.l r0,@(0x2C,r2)         // bank_focus_cur = active_bank
mov.l r6,@(0x30,r2)         // bank_focus_prev_w = r6
mov.l @(0x10,r6),r4         // r6->parent
tst r4,r4
bt ui_sw_lb_inv
mov.l r6,@-r15
mov.l ui_sw_cfoc_va,r1      // 0x08A99CA0
jsr @r1
nop
mov.l @r15+,r6
ui_sw_lb_inv:
mov r6,r4
mov.l ui_sw_inval_va,r1
jsr @r1
nop
mov.l ui_sw_beep_va,r1
jsr @r1
nop
bsr ui_inval_hdr_bar
nop
lds.l @r15+,PR
rts
mov #0x0,r0

ui_sw_enc_jmp:
bra ui_sw_enc
nop
ui_sw_bfoc_jmp:
bra ui_sw_bfoc_btn
nop
ui_sw_pass_near:
bra ui_sw_pass
nop

ui_sw_enc:
mov.l @(0x28,r1),r0         // bank_focus_active?
tst r0,r0
bt ui_sw_pass_near
mov.l @(0x0C,r4),r0
mov.l ui_sw_enc_id,r2       // 0x01040000
cmp/eq r2,r0
bf ui_sw_pass_near
mov.l @(0x10,r4),r0
cmp/eq #0x1,r0
bt ui_sw_ecw
cmp/eq #0x2,r0
bt ui_sw_eccw
bra ui_sw_pass_near
nop
ui_sw_ecw:
mov #0x1,r7
bra ui_sw_bfoc_step
nop
ui_sw_eccw:
mov #-0x1,r7
bra ui_sw_bfoc_step
nop

ui_sw_bfoc_btn:
mov.l @(0x0C,r4),r2         // key_code
mov.l @(0x10,r4),r3         // state (0=PUSH)
mov.l ui_sw_k_ent,r0        // 0x01020000
cmp/eq r0,r2
bt ui_sw_bf_is_ent
mov.l ui_sw_k_bk,r0         // 0x01020001
cmp/eq r0,r2
bt ui_sw_bf_is_can
mov.l ui_sw_dpad_up,r0      // 0x01020200 (base of 8-way D-pad: 0=U,1=UR,2=R,3=DR,4=D,5=DL,6=L,7=UL)
mov r2,r6
sub r0,r6                   // delta 0..7 if D-pad
mov #0x7,r0
cmp/hi r0,r6
bt ui_sw_bf_other           // not D-pad -> panel hard key!
// 8-way D-pad dispatch (handles diagonals cleanly without losing focus!)
mov r6,r0
tst r0,r0                   // 0 = UP -> swallow
bt ui_sw_bf_ret0
cmp/eq #0x4,r0              // 4 = DOWN -> cancel
bt ui_sw_bf_is_can
cmp/eq #0x1,r0              // 1 = UR -> RIGHT
bt ui_sw_bf_is_rt
cmp/eq #0x2,r0              // 2 = RIGHT
bt ui_sw_bf_is_rt
cmp/eq #0x3,r0              // 3 = DR -> RIGHT
bt ui_sw_bf_is_rt
// 5=DL, 6=L, 7=UL -> LEFT
bra ui_sw_bf_is_lt
nop

ui_sw_bf_other:
// Panel hard key (MAP/AUDIO/SETTING/etc.): restore prev_w, exit Bank Focus, repaint header & pass!
mov.l r4,@-r15
mov.l r5,@-r15
sts.l PR,@-r15
mov.l ui_sw_st_va,r1
mov #0x0,r0
mov.l r0,@(0x28,r1)
mov.l @(0x30,r1),r4         // prev_w
tst r4,r4
bt ui_sw_bfo_hdr
mov.l ui_sw_sfoc_va,r1
jsr @r1
nop
ui_sw_bfo_hdr:
bsr ui_inval_hdr_bar
nop
lds.l @r15+,PR
mov.l @r15+,r5
mov.l @r15+,r4
// If CARWINGS / FUNCTION pressed during Bank Focus, route to Peak Replay handler instead of stock!
mov.l ui_sw_st_va,r1
mov.l @(0x0C,r4),r2
mov.l ui_sw_k_carw,r0
cmp/eq r0,r2
bt ui_sw_bfo_pbtn
mov.l ui_sw_k_func,r0
cmp/eq r0,r2
bf ui_sw_bfo_pass
ui_sw_bfo_pbtn:
bra ui_sw_pbtn_hit
nop
ui_sw_bfo_pass:
bra ui_sw_pass
nop

ui_sw_bf_is_ent:
tst r3,r3
bf ui_sw_bf_ret0
bra ui_sw_bf_enter
nop
ui_sw_bf_is_can:
tst r3,r3
bf ui_sw_bf_ret0
bra ui_sw_bf_cancel
nop
ui_sw_bf_is_rt:
tst r3,r3
bf ui_sw_bf_ret0
mov #0x1,r7
bra ui_sw_bfoc_step
nop
ui_sw_bf_is_lt:
tst r3,r3
bf ui_sw_bf_ret0
mov #-0x1,r7

ui_sw_bfoc_step:
mov.l ui_sw_st_va,r2
mov.l @(0x1C,r2),r3         // bank_count (2 or 3)
add #-0x1,r3                // max_idx = bank_count - 1
mov.l @(0x2C,r2),r0         // bank_focus_cur
add r7,r0
cmp/pz r0
bt ui_sw_bfs_hi
mov r3,r0                   // wrap -1 -> max_idx
bra ui_sw_bfs_st
nop
ui_sw_bfs_hi:
cmp/gt r3,r0
bf ui_sw_bfs_st
mov #0x0,r0                 // wrap > max_idx -> 0
ui_sw_bfs_st:
mov.l r0,@(0x2C,r2)
sts.l PR,@-r15
mov.l ui_sw_beep_va,r1
jsr @r1
nop
bsr ui_inval_hdr_bar
nop
lds.l @r15+,PR
ui_sw_bf_ret0:
rts
mov #0x0,r0

ui_sw_bf_cancel:
sts.l PR,@-r15
mov.l ui_sw_st_va,r1
mov #0x0,r0
mov.l r0,@(0x28,r1)         // bank_focus_active = 0
mov.l r2,@(0x34,r1)         // eat_rel_key = key_code
mov.l @(0x30,r1),r6         // prev_w
tst r6,r6
bt ui_sw_bfc_beep
mov.l r6,@-r15
mov r6,r4
mov.l ui_sw_sfoc_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_sw_inval_va,r1
jsr @r1
nop
ui_sw_bfc_beep:
mov.l ui_sw_beep_va,r1
jsr @r1
nop
bsr ui_inval_hdr_bar
nop
lds.l @r15+,PR
rts
mov #0x0,r0

ui_sw_bf_enter:
sts.l PR,@-r15
mov.l ui_sw_st_va,r1
mov #0x0,r0
mov.l r0,@(0x28,r1)         // bank_focus_active = 0
mov.l r2,@(0x34,r1)         // eat_rel_key = ENTER (survives goto_sheet!)
mov.l @(0x2C,r1),r6         // target_bank
mov.l r6,@-r15
mov.l ui_sw_beep_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_sw_bsw_va,r1
jsr @r1                     // returns 1 if switched, 0 if same-bank or refused!
nop
tst r0,r0
bf ui_sw_bfe_ret
// Same-bank or refused -> restore prev_w & repaint header cleanly!
mov.l ui_sw_st_va,r1
mov.l @(0x30,r1),r6
tst r6,r6
bt ui_sw_bfe_hdr
mov.l r6,@-r15
mov r6,r4
mov.l ui_sw_sfoc_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_sw_inval_va,r1
jsr @r1
nop
ui_sw_bfe_hdr:
bsr ui_inval_hdr_bar
nop
ui_sw_bfe_ret:
lds.l @r15+,PR
rts
mov #0x0,r0

ui_sw_pbtn_hit:
mov.l ui_sw_mmon_va,r3      // 0x0A0DEC00
mov.l @(0x00,r3),r0
mov.l ui_sw_mmon_mg,r2      // "MMON"
cmp/eq r2,r0
bf ui_sw_pass               // MFD_MON not loaded -> fall through to stock button
mov r1,r2
add #0x70,r2
add #0x7C,r2                // r2 = UI_STATE + 0xEC (rep_cnt, +4 mfd_btn_state: 0=idle,1=down,2=long)
mov.l @(0x10,r4),r3         // state: 0=PUSH, 1=REPEAT, 2=RELEASE
tst r3,r3
bt ui_sw_pb_push
mov r3,r0
cmp/eq #0x2,r0
bt ui_sw_pb_rel
// REPEAT (1): fire Peak Reset (cmd 15) on rep_cnt >= 2 ONLY if button was pressed ON MFD Main (state == 1)!
mov.l @(0x04,r2),r0         // mfd_btn_state
cmp/eq #0x1,r0
bf ui_sw_pb_ret0
mov.l @(0x00,r2),r0         // rep_cnt
add #0x1,r0
mov.l r0,@(0x00,r2)
cmp/eq #0x2,r0
bf ui_sw_pb_ret0
mov #0x2,r0
mov.l r0,@(0x04,r2)         // mfd_btn_state = 2 (long_fired)
sts.l PR,@-r15
mov.l ui_sw_mmon_va,r4
mov.l ui_sw_mmon_mg,r5
mov #0x0F,r6                // MON_CMD_PEAK_KEY_HOLD (15)
mov #0x0,r7
mov.l ui_sw_call_fn,r1
jsr @r1
nop
lds.l @r15+,PR
rts
mov #0x0,r0
ui_sw_pb_push:
mov #0x0,r0
mov.l r0,@(0x00,r2)         // rep_cnt = 0
mov #0x1,r0
mov.l r0,@(0x04,r2)         // mfd_btn_state = 1 (down_on_mfd)
ui_sw_pb_ret0:
rts
mov #0x0,r0
ui_sw_pb_rel:
mov.l @(0x04,r2),r3         // save old mfd_btn_state
mov #0x0,r0
mov.l r0,@(0x00,r2)         // rep_cnt = 0
mov.l r0,@(0x04,r2)         // mfd_btn_state = 0 (idle)
mov r3,r0
cmp/eq #0x1,r0              // ONLY fire short press if PUSH happened on MFD Main (swallows orphan entry RELEASE & post-hold RELEASE!)
bf ui_sw_pb_ret0
sts.l PR,@-r15
mov.l ui_sw_mmon_va,r4
mov.l ui_sw_mmon_mg,r5
mov #0x0E,r6                // MON_CMD_PEAK_KEY_SHORT (14)
mov #0x0,r7
mov.l ui_sw_call_fn,r1
jsr @r1
nop
lds.l @r15+,PR
rts
mov #0x0,r0

ui_sw_pass:
mov.l ui_sw_st_va,r1
add #0x60,r1
mov.l @(0x24,r1),r1         // saved_hooks[9]
jmp @r1
nop

.align 4
ui_sw_st_va:
.long 0x0A009500
ui_sw_gscr_va:
.long 0x08AAAA18
ui_sw_main_id:
.long 0x01A02711
ui_sw_ev_sw:
.long 0x00004A38
ui_sw_ev_enc:
.long 0x00004A39
ui_sw_enc_id:
.long 0x01040000
ui_sw_k_ent:
.long 0x01020000
ui_sw_k_bk:
.long 0x01020001
ui_sw_k_carw:
.long 0x01020033
ui_sw_k_func:
.long 0x0102003F
ui_sw_mmon_va:
.long 0x0A0DEC00
ui_sw_mmon_mg:
.long 0x4E4F4D4D
ui_sw_call_fn:
.long ui_call_plugin_cmd
ui_sw_dpad_up:
.long 0x01020200
ui_sw_gfoc_va:
.long 0x08A99660
ui_sw_sfoc_va:
.long 0x08A99940
ui_sw_cfoc_va:
.long 0x08A99CA0
ui_sw_wtbl_va:
.long 0x0C821DB0
ui_sw_inval_va:
.long 0x08A9A520
ui_sw_beep_va:
.long 0x08A83BA8
ui_sw_bsw_va:
.long ui_bank_switch

// ===========================================================================
// 6. Header Bank Circles 1..N Paint Hook (0x09A815BC -> saved_hooks[0])
//    Hidden completely when bank_count == 1 or screen != 0x01A02711!
// ===========================================================================
.align 2
ui_paint_hdr_hook:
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

mov.l ui_hd_st_va,r1
add #0x60,r1
mov.l @(0x00,r1),r1         // saved_hooks[0]
jsr @r1
nop

mov.l ui_hd_st_va,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ui_hd_exit_near
mov.l @(0x1C,r1),r0         // bank_count >= 2?
mov #0x2,r2
cmp/hs r2,r0
bf ui_hd_exit_near

mov.l @(0x28,r15),r4        // widget ptr
tst r4,r4
bt ui_hd_exit_near
mov.l @r4,r0
mov.l ui_hd_hdr_wid,r2      // 0x01602B15
cmp/eq r2,r0
bf ui_hd_exit_near

mov.l ui_hd_gscr_va,r1
jsr @r1
nop
tst r0,r0
bt ui_hd_exit_near
mov.l @r0,r0
mov.l ui_hd_main_w,r2       // 0x01A02711
cmp/eq r2,r0
bt ui_hd_go
ui_hd_exit_near:
bra ui_hd_exit
nop

ui_hd_go:
mov.l @(0x24,r15),r8        // gc
mov.l @(0x20,r15),r9        // ox
exts.w r9,r9
mov.l @(0x1C,r15),r10       // oy
exts.w r10,r10

add #-0x40,r15
add #-0x40,r15              // sp+0..7 draw_txt, sp+8 bx, sp+12 bank_count, sp+16..127 ctx_save
mov r8,r4
mov r15,r5
add #0x10,r5
mov.l ui_hd_sctx_va,r1
jsr @r1
nop
mov r8,r4
mov #0x1,r5
mov.l ui_hd_sfnt_va,r1
jsr @r1
nop

mov.l ui_hd_st_va,r1
mov.l @(0x10,r1),r11        // active_bank
mov.l @(0x1C,r1),r0         // bank_count (2 or 3)
mov.l r0,@(0x0C,r15)
mov.l @(0x28,r1),r0         // bank_focus_active
tst r0,r0
bt ui_hd_nofoc
mov.l @(0x2C,r1),r12        // bank_focus_cur
bra ui_hd_lp0
nop
ui_hd_nofoc:
mov #-0x1,r12

ui_hd_lp0:
mov #0x0,r13                // bank_idx = 0..bank_count-1
ui_hd_lp:
// Right-aligned: for 3 banks -> x=635,685,735; for 2 banks -> x=685,735 (always flush-right at x=778!)
mov.l @(0x0C,r15),r2        // bank_count (2 or 3)
mov #0x3,r0
sub r2,r0                   // shift = 3 - bank_count (0 for 3, 1 for 2)
add r13,r0                  // visual_slot = shift + bank_idx
mov #0x32,r1                // 50 px pitch
mulu.w r1,r0
sts MACL,r0
mov.w ui_hd_x635,r4
add r0,r4
mov.l r4,@(0x08,r15)        // bx

cmp/eq r11,r13
bt ui_hd_is_act
cmp/eq r12,r13
bt ui_hd_is_foc
mov.l ui_hd_img_nrm,r6
mov #0x04,r5
bsr ui_draw_img
nop
mov.l ui_hd_txt_c,r4
bra ui_hd_txt
nop

ui_hd_is_foc:
mov.l ui_hd_img_red,r6
mov #0x04,r5
bsr ui_draw_img
nop
mov.l ui_hd_wht,r4
bra ui_hd_txt
nop

ui_hd_is_act:
mov.l ui_hd_img_amb,r6
mov #0x04,r5
bsr ui_draw_img
nop
cmp/eq r12,r13
bf ui_hd_act_col
mov.l @(0x08,r15),r4
mov #0x04,r5
bsr ui_draw_red_ring
nop
ui_hd_act_col:
mov.l ui_hd_drk,r4

ui_hd_txt:
bsr ui_set_col
nop
mov #0x18,r4
bsr ui_set_fsize
nop
mov r13,r0
shll2 r0
mov.l ui_hd_digs_va,r1
mov.l @(r0,r1),r0
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r15),r4
mov #0x04,r5
mov #0x2B,r6
mov #0x2B,r7
bsr ui_draw_txt
nop

add #0x1,r13
mov.l @(0x0C,r15),r0        // bank_count
cmp/hs r0,r13
bf ui_hd_lp

mov r8,r4
mov r15,r5
add #0x10,r5
mov.l ui_hd_rctx_va,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15

ui_hd_exit:
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
add #0x10,r15
rts
nop

// Minimal XGL helpers for header circles & red focus ring
.align 2
ui_set_col:
sts.l PR,@-r15
mov r4,r5
mov r4,r6
mov r8,r4
mov.l ui_dr_scol_va,r1
jsr @r1
nop
lds.l @r15+,PR
rts
nop

.align 2
ui_set_fsize:
sts.l PR,@-r15
mov r4,r5
mov r4,r6
mov r8,r4
mov.l ui_dr_sfsz_va,r1
jsr @r1
nop
lds.l @r15+,PR
rts
nop

.align 2
ui_draw_txt:
sts.l PR,@-r15
mov.l @(0x04,r15),r2
mov.l @(0x08,r15),r3
add #-0x10,r15
mov.l r7,@(0x00,r15)
mov #0x30,r0
mov.l r0,@(0x04,r15)
mov.l r2,@(0x08,r15)
mov.l r3,@(0x0C,r15)
mov r6,r7
mov r5,r6
add r10,r6
mov r4,r5
add r9,r5
mov r8,r4
mov.l ui_dr_dtxt_va,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ui_draw_img:
sts.l PR,@-r15
add #-0x10,r15
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov r6,r7
mov r5,r6
add r10,r6
mov r4,r5
add r9,r5
mov r8,r4
mov.l ui_dr_dimg_va,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ui_fill_rect:
sts.l PR,@-r15
add #-0x10,r15
mov r7,r0
add r10,r0
mov.l r0,@(0x00,r15)
mov r6,r7
add r9,r7
mov r5,r6
add r10,r6
mov r4,r5
add r9,r5
mov r8,r4
mov.l ui_dr_rect_va,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

// 3px GT-R red circle ring (#F70000) centered in 43x43 at (r4=bx, r5=by), preserving XGL_FILL (0x2000)
.align 2
ui_draw_red_ring:
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r4,r11
add #0x15,r11
mov r5,r12
add #0x15,r12
mov r8,r4
mov.w ui_hd_xgl_fill,r5
mov.l ui_hd_xglis_va,r1
jsr @r1
nop
mov.l r0,@-r15
tst r0,r0
bf ui_drr_col
mov r8,r4
mov.w ui_hd_xgl_fill,r5
mov.l ui_hd_xglen_va,r1
jsr @r1
nop
ui_drr_col:
mov.l ui_hd_red_c,r4
bsr ui_set_col
nop
mov.l ui_hd_rtbl_va,r13
mov #0x0,r14
ui_drr_lp:
mov.b @r13+,r0
extu.b r0,r2
mov.b @r13+,r0
extu.b r0,r3
mov.l r2,@-r15
mov.l r3,@-r15
mov r11,r4
add r2,r4
mov r11,r6
add r3,r6
add #0x1,r6
mov r12,r7
add r14,r7
mov r7,r5
add #-0x1,r5
bsr ui_fill_rect
nop
mov.l @(0x04,r15),r2
mov.l @(0x00,r15),r3
mov r11,r4
sub r3,r4
mov r11,r6
sub r2,r6
add #0x1,r6
mov r12,r7
add r14,r7
mov r7,r5
add #-0x1,r5
bsr ui_fill_rect
nop
tst r14,r14
bt ui_drr_nx
mov.l @(0x04,r15),r2
mov.l @(0x00,r15),r3
mov r11,r4
add r2,r4
mov r11,r6
add r3,r6
add #0x1,r6
mov r12,r7
sub r14,r7
mov r7,r5
add #-0x1,r5
bsr ui_fill_rect
nop
mov.l @(0x04,r15),r2
mov.l @(0x00,r15),r3
mov r11,r4
sub r3,r4
mov r11,r6
sub r2,r6
add #0x1,r6
mov r12,r7
sub r14,r7
mov r7,r5
add #-0x1,r5
bsr ui_fill_rect
nop
ui_drr_nx:
add #0x8,r15
add #0x1,r14
mov #0x14,r0
cmp/hs r0,r14
bf ui_drr_lp
mov.l @r15+,r0
tst r0,r0
bf ui_drr_done
mov r8,r4
mov.w ui_hd_xgl_fill,r5
mov.l ui_hd_xgldis_va,r1
jsr @r1
nop
ui_drr_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r11

.align 2
ui_hd_x635:
.word 0x027B
ui_hd_xgl_fill:
.word 0x2000
.align 4
ui_hd_st_va:
.long 0x0A009500
ui_hd_hdr_wid:
.long 0x01602B15
ui_hd_main_w:
.long 0x01A02711
ui_hd_gscr_va:
.long 0x08AAAA18
ui_hd_sctx_va:
.long 0x091F9C08
ui_hd_rctx_va:
.long 0x091F9C68
ui_hd_sfnt_va:
.long 0x0800A090
ui_hd_img_nrm:
.long 0x0080001C
ui_hd_img_amb:
.long 0x0080001A
ui_hd_img_red:
.long 0x0080001D
ui_hd_txt_c:
.long 0x008C8C8C
ui_hd_wht:
.long 0x00DEDEE7
ui_hd_drk:
.long 0x0012100C
ui_hd_red_c:
.long 0x00F70000
ui_hd_digs_va:
.long ui_dig_ptrs
ui_hd_rtbl_va:
.long ui_ring_spans
ui_hd_xglis_va:
.long 0x080056EC
ui_hd_xglen_va:
.long 0x080075E4
ui_hd_xgldis_va:
.long 0x08007938
ui_dr_rect_va:
.long 0x08014BDC
ui_dr_scol_va:
.long 0x091F9E3C
ui_dr_sfsz_va:
.long 0x0800A0EC
ui_dr_dtxt_va:
.long 0x091F9EC4
ui_dr_dimg_va:
.long 0x091F9CE0

ui_ring_spans:
.byte 17,19, 17,19, 17,19, 17,19, 17,19, 17,19, 16,18, 16,18
.byte 15,17, 15,17, 14,16, 13,16, 12,15, 11,14, 10,13,  8,12
.byte  5,11,  0, 9,  0, 7,  0, 4

// ===========================================================================
// 7. Settings -> Other -> GT-R MFD Submenu + Auto USB Serial
//    All CRITICAL/HIGH fixes from audit:
//      - Strict OPEN (r5==4) vs CLOSE (r5==8) separation (C7!)
//      - 0x098F1318 (HELP) NOT hooked; 0x098F12E8 (0x00001003) hooked (C8!)
//      - Physical BACK (0x00140023) filters r5[3]==0 && (r5[4]==0||2) + beep +
//        eat_other_back_rel (C8!)
//      - 12 system events (0x098F1348..0x098F1450) gated when sub_open == 1!
//      - 0x08ABC3E8(menu, -1) on toggle (C9!)
//      - Explicit HMS_SetFocus (0x08AC6E74 -> 0x08A99940) on enter/exit!
//      - HMS_newm BEFORE HMS_addrow (zero orphan rows on OOM!)
//      - Number of Banks (1 / 2 / 3) row (uid 0xF7)!
//      - Typed ctrl_cmd RPC to MFD_LOG & ECU_CTRL (ZERO raw BSS pokes, ZERO
//        direct pc_mlg_trigger_flush from HMI_menu! C10!)
// ===========================================================================

// Shared helper: append 1 row (HMS_newm FIRST so allocation failure leaves 0 orphan rows!)
// Inputs: r4=menu, r5=tpl_id, r6=sid, r7=uid -> r0 = row_idx (or -1)
.align 2
ui_others_append_row:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r8                   // menu
mov r5,r9                   // tpl_id
mov r6,r10                  // sid
mov r7,r11                  // uid

mov r9,r4
mov.l ui_ot0_newm_va,r1     // 0x08ACB8B0
jsr @r1
nop
mov r0,r9                   // mitem
tst r9,r9
bt ui_oar_fail

mov r8,r4
mov #0x1,r5
mov.l ui_ot0_addrow_va,r1   // 0x08AC72E8
jsr @r1
nop
mov r0,r12                  // row_idx
cmp/pz r12
bt ui_oar_str
// addrow failed -> free temp mitem cleanly!
mov r9,r4
mov.l ui_ot0_delm_va,r1     // 0x08ACB910
jsr @r1
nop
bra ui_oar_fail
nop

ui_oar_str:
mov r10,r4
mov.l ui_ot0_strnew_va,r1
jsr @r1
nop
tst r0,r0
bt ui_oar_att
mov.l r0,@-r15
mov r9,r4
mov.l ui_ot0_getlbl_va,r1
jsr @r1
nop
tst r0,r0
bt ui_oar_fstr
mov r0,r4
mov.l @r15,r5
mov.l ui_ot0_settxt_va,r1
jsr @r1
nop
ui_oar_fstr:
mov.l @r15+,r4
mov.l ui_ot0_strdel_va,r1
jsr @r1
nop

ui_oar_att:
mov r8,r4
mov r12,r5
mov r9,r6
mov.l ui_ot0_setm_va,r1     // 0x08AC9914 (deep-clones mitem)
jsr @r1
nop
mov r9,r4
mov.l ui_ot0_delm_va,r1     // 0x08ACB910 (frees temp mitem)
jsr @r1
nop
mov r8,r4
mov r12,r5
mov r11,r6
mov.l ui_ot0_setuid_va,r1
jsr @r1
nop
bra ui_oar_ret
mov r12,r0

ui_oar_fail:
mov #-0x1,r0
ui_oar_ret:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Helper: focus specific row index (r4=menu, r5=row_idx) via 0x08AC6E74 -> 0x08A99940
.align 2
ui_others_focus_row:
sts.l PR,@-r15
mov.l ui_ot0_getrow_va,r1   // 0x08AC6E74
jsr @r1
nop
tst r0,r0
bt ui_ofr_ret
mov r0,r4
mov.l ui_ot0_sfoc_va,r1     // 0x08A99940
jsr @r1
nop
ui_ofr_ret:
lds.l @r15+,PR
rts
nop

// Helper: refresh live text of row (r4=row_idx, r5=sid) in-place on live cloned mitem (ZERO UAF!)
.align 2
ui_others_refresh_row_lbl:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r5,r9                   // sid
mov.l ui_ot0_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0         // gtr_mfd_sub_open == 1?
cmp/eq #0x1,r0
bf ui_orrl_ret
mov.l @(0x04,r1),r2         // others_menu_w
tst r2,r2
bt ui_orrl_ret
mov r4,r5                   // row_idx
mov r2,r4                   // menu
mov.l ui_ot0_getm_va,r1     // 0x08AC9A3C(menu, row_idx)
jsr @r1
nop
tst r0,r0
bt ui_orrl_ret
mov r0,r4
mov.l ui_ot0_getlbl_va,r1   // 0x08ACC974(mitem)
jsr @r1
nop
mov r0,r8                   // live label_w
tst r8,r8
bt ui_orrl_ret
mov r9,r4                   // sid
mov.l ui_ot0_strnew_va,r1
jsr @r1
nop
tst r0,r0
bt ui_orrl_ret
mov.l r0,@-r15
mov r8,r4
mov r0,r5
mov.l ui_ot0_settxt_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_ot0_strdel_va,r1
jsr @r1
nop
ui_orrl_ret:
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// [10] ui_others_open_hook (0x098F1294 -> saved_hooks[10]): strictly r5 == 4 (OPEN)!
.align 2
ui_others_open_hook:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8                   // menu
mov r5,r9                   // event (expect 4)

mov.l ui_ot0_st_va,r1
mov r1,r2
add #0x40,r2
mov #0x0,r0
mov.l r0,@(0x00,r2)         // gtr_mfd_sub_open = 0
mov.l r8,@(0x04,r2)         // others_menu_w = menu
mov.l r0,@(0x08,r2)         // eat_other_back_rel = 0

// Chain stock OPEN (saved_hooks[10] @ UI_STATE + 0x88)
mov r1,r2
add #0x60,r2
mov.l @(0x28,r2),r1
jsr @r1
nop

// Strictly append rows ONLY on r5 == 4 (OPEN)!
mov #0x4,r0
cmp/eq r0,r9
bf ui_oo_ret

// Append "GT-R MFD" (uid 0xF1, SID 0x5F12)
mov r8,r4
mov.l ui_ot0_pln_tpl,r5
mov.w ui_ot0_sid_mfd,r6
mov.w ui_ot0_uid_f1,r7
bsr ui_others_append_row
nop

// Append "Auto USB Serial" (uid 0xF0, SID 0x5F10, checkbox)
mov r8,r4
mov.l ui_ot0_chk_tpl,r5
mov.w ui_ot0_sid_usb,r6
mov.w ui_ot0_uid_f0,r7
bsr ui_others_append_row
nop
mov r0,r9
cmp/pz r9
bf ui_oo_refr
// Read auto_usb_serial from MFD_LOG GET_CFG_FLAGS (bit 0) if resident, else UI_STATE + 0x4C
mov.l ui_ot0_mlog_va,r4
mov.l ui_ot0_mlog_mag,r5
mov #0x9,r6
mov #0x0,r7
mov.l ui_ot0_call_fn,r1
jsr @r1
nop
mov.l ui_ot0_st_va,r1
add #0x40,r1
tst #0x10,r0
bt ui_oo_use_loc
and #0x1,r0
mov.l r0,@(0x0C,r1)
ui_oo_use_loc:
mov.l @(0x0C,r1),r6
mov r8,r4
mov r9,r5
mov.l ui_ot0_setchk_va,r1
jsr @r1
nop

ui_oo_refr:
mov r8,r4
mov #-0x1,r5
mov.l ui_ot0_refr_va,r1
jsr @r1
nop
ui_oo_ret:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// [11] ui_others_close_hook (0x098F12A0 -> saved_hooks[11]): event 8 = CLOSE!
//      Resets sub_open & sanitizes 0x0A01D2C4 if closing from inside GT-R MFD!
//      NEVER appends rows on CLOSE! (Fixes C7!)
.align 2
ui_others_close_hook:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ui_ot0_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r8         // r8 = was_sub_open
mov #0x0,r0
mov.l r0,@(0x00,r1)         // gtr_mfd_sub_open = 0
mov.l r0,@(0x04,r1)         // others_menu_w = 0
mov.l r0,@(0x08,r1)         // eat_other_back_rel = 0

// Chain stock CLOSE (saved_hooks[11] @ UI_STATE + 0x8C)
add #0x20,r1                // UI_STATE + 0x60
mov.l @(0x2C,r1),r1
jsr @r1
nop

// If closed while inside GT-R MFD submenu, sanitize saved stock focus UID (0x0A01D2C4)
// so next Settings -> Other OPEN doesn't choke looking for 0xF2..0xFA!
tst r8,r8
bt ui_oc_ret
mov.l ui_ot0_savuid_va,r1   // 0x0A01D2C4
mov #0x0,r0
mov.w r0,@r1
ui_oc_ret:
mov #0x0,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

// Gate for all 12 Settings -> Other system events (0x098F1348..0x098F1450)
.align 2
ui_others_sysev_hook:
mov.l ui_ot0_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0         // gtr_mfd_sub_open == 1?
tst r0,r0
bf ui_osy_eat
mov.l ui_ot0_sysev_stk,r1   // 0x08B0358C
jmp @r1
nop
ui_osy_eat:
rts
mov #0x0,r0

.align 2
ui_ot0_sid_usb:
.word 0x5F10
ui_ot0_sid_mfd:
.word 0x5F12
ui_ot0_uid_f0:
.word 0x00F0
ui_ot0_uid_f1:
.word 0x00F1
.align 4
ui_ot0_st_va:
.long 0x0A009500
ui_ot0_mlog_va:
.long 0x0A0BEC00
ui_ot0_mlog_mag:
.long 0x474C464D
ui_ot0_savuid_va:
.long 0x0A01D2C4
ui_ot0_sysev_stk:
.long 0x08B0358C
ui_ot0_pln_tpl:
.long 0x00C01019
ui_ot0_chk_tpl:
.long 0x00C0101A
ui_ot0_newm_va:
.long 0x08ACB8B0
ui_ot0_addrow_va:
.long 0x08AC72E8
ui_ot0_strnew_va:
.long 0x08ADC248
ui_ot0_getlbl_va:
.long 0x08ACC974
ui_ot0_settxt_va:
.long 0x08AE2500
ui_ot0_strdel_va:
.long 0x08ADC478
ui_ot0_setm_va:
.long 0x08AC9914
ui_ot0_getm_va:
.long 0x08AC9A3C
ui_ot0_delm_va:
.long 0x08ACB910
ui_ot0_setuid_va:
.long 0x08AC7AB4
ui_ot0_setchk_va:
.long 0x08AC7CE8
ui_ot0_refr_va:
.long 0x08ABC3E8
ui_ot0_getrow_va:
.long 0x08AC6E74
ui_ot0_sfoc_va:
.long 0x08A99940
ui_ot0_call_fn:
.long ui_call_plugin_cmd

// Populate "Settings -> Other -> GT-R MFD" submenu (6 items: 0xF2..0xF5, 0xF7 Banks, 0xF6 Status)
.align 2
ui_populate_gtr_mfd_sub:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8                   // menu

mov.l ui_ot_st_va,r1
add #0x40,r1
mov #0x1,r0
mov.l r0,@(0x00,r1)         // gtr_mfd_sub_open = 1
mov.l r8,@(0x04,r1)         // others_menu_w = menu
mov #0x0,r0
mov.l r0,@(0x08,r1)         // eat_other_back_rel = 0

// Ensure persisted MFDLAY/MFDBNK/MFDMON are booted on HMI_menu BEFORE formatting or editing.
// User reached Settings -> Other -> GT-R MFD interactively, so /dev4 is mounted (dev4_confirmed = 1).
mov #0x1,r4
mov.l ui_ot_sba_fn,r1
jsr @r1
nop
// Also confirm /dev4 to MFD_LOG so clean-machine PCFG saves succeed even when 0x0A170CE8 == 0!
mov.l ui_ot_mlog_va,r4
mov.l ui_ot_mlog_mag,r5
mov #0x0A,r6                // LOG_CMD_SET_CFG_FLAG
mov #0x3,r7                 // field 3 = confirm_dev4
mov.l ui_ot_call_fn,r1
jsr @r1
nop

// Refresh dynamic status string via MFD_LOG ctrl_cmd(7) & Bank Count string
mov.l ui_ot_mlog_va,r4
mov.l ui_ot_mlog_mag,r5
mov #0x7,r6                 // LOG_CMD_FORMAT_STATUS
mov #0x0,r7
mov.l ui_ot_call_fn,r1
jsr @r1
nop
tst r0,r0
bt ui_pg_brc
mov.l ui_ot_sid06_va,r1
mov.l r0,@r1
ui_pg_brc:
mov.l ui_ot_fmtbc_fn,r1
jsr @r1
nop

// Breadcrumb: "Settings > Other > GT-R MFD" + invalidate sheet
mov.l ui_ot_gscr_va,r1
jsr @r1
nop
tst r0,r0
bt ui_pg_clr
mov.l r0,@-r15
mov r0,r4
mov.w ui_ot_sid_set,r5      // 0x29E6 ("Settings")
mov.w ui_ot_sid_sub,r6      // 0x5F13 ("Other > GT-R MFD")
mov.l ui_ot_brc_va,r1       // 0x08B0E898
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_ot_inval_va,r1     // 0x08A9A59C
jsr @r1
nop

ui_pg_clr:
mov r8,r4
mov #0x0,r5
mov.l ui_ot_refr_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_ot_delall_va,r1
jsr @r1
nop

// Row 0 (uid 0xF2): HDD Data Log (50Hz) [checkbox -> stock LapLogSw]
mov r8,r4
mov.l ui_ot_chk_tpl,r5
mov.w ui_ot_sid_f2,r6
mov.w ui_ot_uid_f2,r7
bsr ui_others_append_row
nop
mov r0,r9
cmp/pz r9
bf ui_pg_r1
mov.l ui_ot_glsw_va,r1
jsr @r1
nop
mov r8,r4
mov r9,r5
mov r0,r6
mov.l ui_ot_setchk_va,r1
jsr @r1
nop

ui_pg_r1:
// Row 1 (uid 0xF3): Auto Copy Logs to USB [checkbox -> MFD_LOG ctrl_cmd(4)]
mov r8,r4
mov.l ui_ot_chk_tpl,r5
mov.w ui_ot_sid_f3,r6
mov.w ui_ot_uid_f3,r7
bsr ui_others_append_row
nop
mov r0,r9
cmp/pz r9
bf ui_pg_r2
mov.l ui_ot_mlog_va,r4
mov.l ui_ot_mlog_mag,r5
mov #0x4,r6                 // LOG_CMD_GET_USB_AUTO
mov #0x0,r7
mov.l ui_ot_call_fn,r1
jsr @r1
nop
mov r8,r4
mov r9,r5
mov r0,r6
mov.l ui_ot_setchk_va,r1
jsr @r1
nop

ui_pg_r2:
// Row 2 (uid 0xF4): Accel Timer [checkbox -> MFD_LOG ctrl_cmd(1)]
mov r8,r4
mov.l ui_ot_chk_tpl,r5
mov.w ui_ot_sid_f4,r6
mov.w ui_ot_uid_f4,r7
bsr ui_others_append_row
nop
mov r0,r9
cmp/pz r9
bf ui_pg_r3
mov.l ui_ot_mlog_va,r4
mov.l ui_ot_mlog_mag,r5
mov #0x1,r6                 // LOG_CMD_GET_ACCEL_MODE
mov #0x0,r7
mov.l ui_ot_call_fn,r1
jsr @r1
nop
mov r8,r4
mov r9,r5
mov r0,r6
mov.l ui_ot_setchk_va,r1
jsr @r1
nop

ui_pg_r3:
// Row 3 (uid 0xF5): ECU Control Widgets [checkbox -> ECU_CTRL ctrl_cmd(1)]
mov r8,r4
mov.l ui_ot_chk_tpl,r5
mov.w ui_ot_sid_f5,r6
mov.w ui_ot_uid_f5,r7
bsr ui_others_append_row
nop
mov r0,r9
cmp/pz r9
bf ui_pg_r4
mov.l ui_ot_ecuc_va,r4
mov.l ui_ot_ecuc_mag,r5
mov #0x1,r6                 // ECU_CMD_GET_ENABLED
mov #0x0,r7
mov.l ui_ot_call_fn,r1
jsr @r1
nop
mov r8,r4
mov r9,r5
mov r0,r6
mov.l ui_ot_setchk_va,r1
jsr @r1
nop

ui_pg_r4:
// Row 4 (uid 0xF7): Number of Banks: 1/2/3 [plain cycling row, SID 0x5F07]
mov r8,r4
mov.l ui_ot_pln_tpl,r5
mov.w ui_ot_sid_f7,r6
mov.w ui_ot_uid_f7,r7
bsr ui_others_append_row
nop

// Optional Rows 5..7 (when MFD_MON is loaded): Gauge Warnings, Warning Beep, Peak Hold
mov.l ui_ot_mmon_va,r1
mov.l @(0x00,r1),r0
mov.l ui_ot_mmon_mag,r2
cmp/eq r2,r0
bf ui_pg_stat
// Boot MFDMON.A/B & refresh dynamic strings (SID 0x5F2A / 0x5F2B)
mov.l ui_ot_mmon_va,r4
mov.l ui_ot_mmon_mag,r5
mov #0x0C,r6                // MON_CMD_FORMAT_SETTINGS_STRS
mov #0x0,r7
mov.l ui_ot_call_fn,r1
jsr @r1
nop
// Row 5 (uid 0xF8): Gauge Warnings [checkbox, SID 0x5F29]
mov r8,r4
mov.l ui_ot_chk_tpl,r5
mov.w ui_ot_sid_f8,r6
mov.w ui_ot_uid_f8,r7
bsr ui_others_append_row
nop
mov r0,r9
cmp/pz r9
bf ui_pg_r6
mov.l ui_ot_mmon_va,r4
mov.l ui_ot_mmon_mag,r5
mov #0x1,r6                 // MON_CMD_GET_WARNINGS
mov #0x0,r7
mov.l ui_ot_call_fn,r1
jsr @r1
nop
mov r8,r4
mov r9,r5
mov r0,r6
mov.l ui_ot_setchk_va,r1
jsr @r1
nop
ui_pg_r6:
// Row 6 (uid 0xF9): Warning Beep: OFF/Once/Repeat [plain cycle, SID 0x5F2A]
mov r8,r4
mov.l ui_ot_pln_tpl,r5
mov.w ui_ot_sid_f9,r6
mov.w ui_ot_uid_f9,r7
bsr ui_others_append_row
nop
// Row 7 (uid 0xFA): Peak Hold: OFF/Session/5s [plain cycle, SID 0x5F2B]
mov r8,r4
mov.l ui_ot_pln_tpl,r5
mov.w ui_ot_sid_fa,r6
mov.w ui_ot_uid_fa,r7
bsr ui_others_append_row
nop
// Row 8 (uid 0xFB): Parameter Config [plain submenu, SID 0x5F31]
mov r8,r4
mov.l ui_ot_pln_tpl,r5
mov.w ui_ot_sid_fb,r6
mov.w ui_ot_uid_fb,r7
bsr ui_others_append_row
nop

ui_pg_stat:
// Last Row (uid 0xF6): Dynamic Logger Status [plain action -> flush & sync]
mov r8,r4
mov.l ui_ot_pln_tpl,r5
mov.w ui_ot_sid_f6,r6
mov.w ui_ot_uid_f6,r7
bsr ui_others_append_row
nop

// Scroll to 0, explicitly focus Row 0 via 0x08AC6E74 -> 0x08A99940, and show Row 0 Help hint!
mov r8,r4
mov #0x0,r5
mov.l ui_ot_refr_va,r1
jsr @r1
nop
mov r8,r4
mov #0x0,r5
bsr ui_others_focus_row
nop
mov.w ui_ot_sid_hf2,r4      // 0x5F15
mov.l ui_ot_shnt_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_ot_inval_va,r1
jsr @r1
nop

lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
ui_ot_sid_usb:
.word 0x5F10
ui_ot_sid_mfd:
.word 0x5F12
ui_ot_sid_sub:
.word 0x5F13
ui_ot_sid_set:
.word 0x29E6
ui_ot_sid_f2:
.word 0x5F01
ui_ot_sid_f3:
.word 0x5F02
ui_ot_sid_f4:
.word 0x5F03
ui_ot_sid_f5:
.word 0x5F05
ui_ot_sid_f6:
.word 0x5F06
ui_ot_sid_f7:
.word 0x5F07
ui_ot_sid_f8:
.word 0x5F29
ui_ot_sid_f9:
.word 0x5F2A
ui_ot_sid_fa:
.word 0x5F2B
ui_ot_sid_fb:
.word 0x5F31
ui_ot_sid_pcb:
.word 0x5F33
ui_ot_sid_hro:
.word 0x5F34
ui_ot_sid_pc0:
.word 0x5F38
ui_ot_sid_hf2:
.word 0x5F15
ui_ot_uid_f0:
.word 0x00F0
ui_ot_uid_f1:
.word 0x00F1
ui_ot_uid_f2:
.word 0x00F2
ui_ot_uid_f3:
.word 0x00F3
ui_ot_uid_f4:
.word 0x00F4
ui_ot_uid_f5:
.word 0x00F5
ui_ot_uid_f6:
.word 0x00F6
ui_ot_uid_f7:
.word 0x00F7
ui_ot_uid_f8:
.word 0x00F8
ui_ot_uid_f9:
.word 0x00F9
ui_ot_uid_fa:
.word 0x00FA
ui_ot_uid_fb:
.word 0x00FB
.align 4
ui_ot_st_va:
.long 0x0A009500
ui_ot_mlog_va:
.long 0x0A0BEC00
ui_ot_mlog_mag:
.long 0x474C464D
ui_ot_ecuc_va:
.long 0x0A0CEC00
ui_ot_ecuc_mag:
.long 0x43554345
ui_ot_mmon_va:
.long 0x0A0DEC00
ui_ot_mmon_mag:
.long 0x4E4F4D4D
ui_ot_sid06_va:
.long 0x09FFE678
ui_ot_savuid_va:
.long 0x0A01D2C4
ui_ot_sysev_stk:
.long 0x08B0358C
ui_ot_pln_tpl:
.long 0x00C01019
ui_ot_chk_tpl:
.long 0x00C0101A
ui_ot_newm_va:
.long 0x08ACB8B0
ui_ot_addrow_va:
.long 0x08AC72E8
ui_ot_strnew_va:
.long 0x08ADC248
ui_ot_getlbl_va:
.long 0x08ACC974
ui_ot_settxt_va:
.long 0x08AE2500
ui_ot_strdel_va:
.long 0x08ADC478
ui_ot_setm_va:
.long 0x08AC9914
ui_ot_getm_va:
.long 0x08AC9A3C
ui_ot_delm_va:
.long 0x08ACB910
ui_ot_setuid_va:
.long 0x08AC7AB4
ui_ot_setchk_va:
.long 0x08AC7CE8
ui_ot_refr_va:
.long 0x08ABC3E8
ui_ot_delall_va:
.long 0x08AC7614
ui_ot_getrow_va:
.long 0x08AC6E74
ui_ot_sfoc_va:
.long 0x08A99940
ui_ot_gscr_va:
.long 0x08AAAA18
ui_ot_brc_va:
.long 0x08B0E898
ui_ot_inval_va:
.long 0x08A9A59C
ui_ot_glsw_va:
.long 0x091E9148
ui_ot_shnt_va:
.long 0x08B154A8
ui_ot_call_fn:
.long ui_call_plugin_cmd
ui_ot_fmtbc_fn:
.long ui_fmt_bank_count_str
ui_ot_sba_fn:
.long ui_sync_boot_all

// Populate "Settings -> Other -> GT-R MFD -> Parameter Config" read-only list (gtr_mfd_sub_open = 2)
.align 2
ui_populate_param_cfg_sub:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                   // menu

mov.l ui_pc_st_va,r1
add #0x40,r1
mov #0x2,r0
mov.l r0,@(0x00,r1)         // gtr_mfd_sub_open = 2 (Parameter Config)
mov.l r8,@(0x04,r1)         // others_menu_w = menu
mov #0x0,r0
mov.l r0,@(0x08,r1)         // eat_other_back_rel = 0

// Breadcrumb: "Settings > Parameter Config" + invalidate sheet
mov.l ui_pc_gscr_va,r1
jsr @r1
nop
tst r0,r0
bt ui_pc_clr
mov.l r0,@-r15
mov r0,r4
mov.w ui_pc_sid_set,r5      // 0x29E6 ("Settings")
mov.w ui_pc_sid_pcb,r6      // 0x5F33 ("Parameter Config")
mov.l ui_pc_brc_va,r1       // 0x08B0E898
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_pc_inval_va,r1     // 0x08A9A59C
jsr @r1
nop

ui_pc_clr:
mov r8,r4
mov #0x0,r5
mov.l ui_pc_refr_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_pc_delall_va,r1
jsr @r1
nop

// Build dynamic parameter config rows via MFD_MON ctrl_cmd(16) -> SIDs 0x5F38..0x5F5B
mov.l ui_pc_mmon_va,r4
mov.l ui_pc_mmon_mg,r5
mov #0x10,r6                // MON_CMD_BUILD_PARAM_CFG (16)
mov #0x0,r7
mov.l ui_pc_call_fn,r1
jsr @r1
nop
mov r0,r9                   // count (0..36)
mov #0x24,r1
cmp/hi r1,r9
bf ui_pc_cnt_ok
mov #0x24,r9
ui_pc_cnt_ok:
mov #0x0,r10                // i = 0
ui_pc_lp:
cmp/hs r9,r10
bt ui_pc_done_rows
mov r8,r4
mov.l ui_pc_pln_tpl,r5      // 0x00C01019 (plain row)
mov.w ui_pc_sid_pc0,r6      // 0x5F38
add r10,r6                  // 0x5F38 + i
mov #0x01,r7
shll8 r7                    // 0x0100
add r10,r7                  // uid = 0x0100 + i
bsr ui_others_append_row
nop
add #0x1,r10
bra ui_pc_lp
nop

ui_pc_done_rows:
mov r8,r4
mov #0x0,r5
mov.l ui_pc_refr_va,r1
jsr @r1
nop
mov r8,r4
mov #0x0,r5
bsr ui_others_focus_row
nop
mov.w ui_pc_sid_hro,r4      // 0x5F34 ("Active ranges and warning thresholds (read-only)")
mov.l ui_pc_shnt_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_pc_inval_va,r1
jsr @r1
nop

lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
ui_pc_sid_set:
.word 0x29E6
ui_pc_sid_pcb:
.word 0x5F33
ui_pc_sid_hro:
.word 0x5F34
ui_pc_sid_pc0:
.word 0x5F38
.align 4
ui_pc_st_va:
.long 0x0A009500
ui_pc_mmon_va:
.long 0x0A0DEC00
ui_pc_mmon_mg:
.long 0x4E4F4D4D
ui_pc_pln_tpl:
.long 0x00C01019
ui_pc_gscr_va:
.long 0x08AAAA18
ui_pc_brc_va:
.long 0x08B0E898
ui_pc_inval_va:
.long 0x08A9A59C
ui_pc_refr_va:
.long 0x08ABC3E8
ui_pc_delall_va:
.long 0x08AC7614
ui_pc_shnt_va:
.long 0x08B154A8
ui_pc_call_fn:
.long ui_call_plugin_cmd

// Populate "Settings -> Other -> GT-R MFD -> Parameter Config -> Parameter Details" (gtr_mfd_sub_open = 3)
// Args: r4 = menu, r5 = param_cfg_idx (0..35)
.align 2
ui_populate_param_detail_sub:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r4,r8                   // menu
mov r5,r11                  // param_cfg_idx

mov.l ui_pd_st_va,r1
add #0x40,r1
mov #0x3,r0
mov.l r0,@(0x00,r1)         // gtr_mfd_sub_open = 3 (Parameter Details)
mov.l r8,@(0x04,r1)         // others_menu_w = menu
mov #0x0,r0
mov.l r0,@(0x08,r1)         // eat_other_back_rel = 0

// Breadcrumb: "Settings > Parameter Details" + invalidate sheet
mov.l ui_pd_gscr_va,r1
jsr @r1
nop
tst r0,r0
bt ui_pd_clr
mov.l r0,@-r15
mov r0,r4
mov.w ui_pd_sid_set,r5      // 0x29E6 ("Settings")
mov.w ui_pd_sid_pdb,r6      // 0x5F35 ("Parameter Details")
mov.l ui_pd_brc_va,r1       // 0x08B0E898
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_pd_inval_va,r1     // 0x08A9A59C
jsr @r1
nop

ui_pd_clr:
mov r8,r4
mov #0x0,r5
mov.l ui_pd_refr_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_pd_delall_va,r1
jsr @r1
nop

// Build dynamic parameter detail rows via MFD_MON ctrl_cmd(18, idx) -> SIDs 0x5F5C..0x5F63
mov.l ui_pd_mmon_va,r4
mov.l ui_pd_mmon_mg,r5
mov #0x12,r6                // MON_CMD_BUILD_PARAM_DETAIL (18)
mov r11,r7                  // param_cfg_idx
mov.l ui_pd_call_fn,r1
jsr @r1
nop
mov r0,r9                   // count (0..8)
cmp/pz r9
bt ui_pd_pos
mov #0x0,r9
ui_pd_pos:
mov #0x8,r1
cmp/hi r1,r9
bf ui_pd_cnt_ok
mov #0x8,r9
ui_pd_cnt_ok:
mov #0x0,r10                // i = 0
ui_pd_lp:
cmp/hs r9,r10
bt ui_pd_done_rows
mov r8,r4
mov.l ui_pd_pln_tpl,r5      // 0x00C01019 (plain row)
mov.w ui_pd_sid_pd0,r6      // 0x5F5C
add r10,r6                  // 0x5F5C + i
mov.w ui_pd_uid0,r7         // 0x0140
add r10,r7                  // uid = 0x0140 + i
bsr ui_others_append_row
nop
add #0x1,r10
bra ui_pd_lp
nop

ui_pd_done_rows:
mov r8,r4
mov #0x0,r5
mov.l ui_pd_refr_va,r1
jsr @r1
nop
mov r8,r4
mov #0x0,r5
bsr ui_others_focus_row
nop
mov.w ui_pd_sid_hpd,r4      // 0x5F36 ("Live MFDC CAN frame & scaling details (read-only)")
mov.l ui_pd_shnt_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_pd_inval_va,r1
jsr @r1
nop

lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
ui_pd_sid_set:
.word 0x29E6
ui_pd_sid_pdb:
.word 0x5F35
ui_pd_sid_hpd:
.word 0x5F36
ui_pd_sid_pd0:
.word 0x5F5C
ui_pd_uid0:
.word 0x0140
.align 4
ui_pd_st_va:
.long 0x0A009500
ui_pd_mmon_va:
.long 0x0A0DEC00
ui_pd_mmon_mg:
.long 0x4E4F4D4D
ui_pd_pln_tpl:
.long 0x00C01019
ui_pd_gscr_va:
.long 0x08AAAA18
ui_pd_brc_va:
.long 0x08B0E898
ui_pd_inval_va:
.long 0x08A9A59C
ui_pd_refr_va:
.long 0x08ABC3E8
ui_pd_delall_va:
.long 0x08AC7614
ui_pd_shnt_va:
.long 0x08B154A8
ui_pd_call_fn:
.long ui_call_plugin_cmd

// [12] ui_others_sel_hook (0x098F12AC -> saved_hooks[12]): uid 0xF0..0xF7
//      Fixes C9 (uses 0x08ABC3E8(menu, -1)!) and C10 (typed RPC LOG_CMD_REQUEST_SYNC!)
.align 2
ui_others_sel_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                   // menu

mov.l ui_os_getsel_v2,r1
jsr @r1
nop
mov r0,r9                   // sel_idx
cmp/pz r9
bf ui_os_stk_near
mov r8,r4
mov r9,r5
mov.l ui_os_getuid_v2,r1
jsr @r1
nop
mov r0,r10                  // uid
// Parameter Config rows (gtr_mfd_sub_open == 2 AND 0x0100 <= uid <= 0x0123) drill into Parameter Details;
// Parameter Details rows (gtr_mfd_sub_open == 3 AND 0x0140 <= uid <= 0x0147) are read-only!
mov.l ui_os0_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0
cmp/eq #0x2,r0
bf ui_os_chk_det
mov #0x01,r1
shll8 r1                    // 0x0100
cmp/hs r1,r10
bf ui_os_chk_f0
mov r10,r2
sub r1,r2                   // idx = uid - 0x0100
mov #0x23,r0                // 35 (max 36 rows: 0x0100..0x0123)
cmp/hi r0,r2
bt ui_os_chk_f0
mov r8,r4
mov r2,r5
bsr ui_populate_param_detail_sub
nop
bra ui_os_ro_done
nop
ui_os_chk_det:
cmp/eq #0x3,r0
bf ui_os_chk_f0
mov #0x01,r1
shll8 r1                    // 0x0100
add #0x40,r1                // 0x0140
cmp/hs r1,r10
bf ui_os_chk_f0
mov r10,r2
sub r1,r2                   // uid - 0x0140
mov #0x7,r0                 // max 8 rows: 0x0140..0x0147
cmp/hi r0,r2
bf ui_os_ro_done
ui_os_chk_f0:
mov #-0x10,r1               // 0xFFFFFFF0 -> extu.b = 0xF0
extu.b r1,r1
cmp/hs r1,r10
bf ui_os_stk_near
mov #-0x05,r2               // 0xFFFFFFFB -> extu.b = 0xFB
extu.b r2,r2
cmp/hi r2,r10
bt ui_os_stk_near

mov r10,r0
sub r1,r0                   // 0..11 (0xF0..0xFB)
tst r0,r0
bt ui_os_u0
cmp/eq #0x1,r0
bt ui_os_u1
cmp/eq #0x2,r0
bt ui_os_u2
cmp/eq #0x3,r0
bf ui_os_chk4
bra ui_os_u3
nop
ui_os_chk4:
cmp/eq #0x4,r0
bf ui_os_chk5
bra ui_os_u4
nop
ui_os_chk5:
cmp/eq #0x5,r0
bf ui_os_chk6
bra ui_os_u5
nop
ui_os_chk6:
cmp/eq #0x6,r0
bf ui_os_chk7
bra ui_os_u6
nop
ui_os_chk7:
cmp/eq #0x7,r0
bf ui_os_chk8
bra ui_os_u7
nop
ui_os_chk8:
cmp/eq #0x8,r0
bf ui_os_chk9
bra ui_os_u8
nop
ui_os_chk9:
cmp/eq #0x9,r0
bf ui_os_chk10
bra ui_os_u9
nop
ui_os_chk10:
cmp/eq #0xA,r0
bf ui_os_chk11
bra ui_os_u10
nop
ui_os_chk11:
bra ui_os_u11
nop

ui_os_ro_done:
bra ui_os_done
nop
ui_os_stk_near:
bra ui_os_stock
nop

ui_os_u0:
// uid 0xF0: Toggle Auto USB Serial (persisted via MFD_LOG SET_CFG_FLAG(0, val))
mov.l ui_os0_st_va,r1
add #0x40,r1
mov.l @(0x0C,r1),r0
xor #0x1,r0
and #0x1,r0
mov.l r0,@(0x0C,r1)
mov.l r0,@-r15              // push arg1 = new val
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x0A,r6                // LOG_CMD_SET_CFG_FLAG
mov #0x0,r7                 // field 0 = auto_usb_serial
mov.l ui_os_call2_fn,r1
jsr @r1
nop
mov.l @r15+,r6              // new val
mov r8,r4
mov r9,r5
mov.l ui_os0_setchk_va,r1
jsr @r1
nop
mov r8,r4
mov #-0x1,r5
mov.l ui_os0_refr_va,r1
jsr @r1
nop
mov.l ui_os0_st_va,r1
add #0x40,r1
mov.l @(0x0C,r1),r0
tst r0,r0
bt ui_os_done_near
mov.l ui_os0_cdcst_va,r1
mov.l @r1,r0
tst r0,r0
bf ui_os_done_near
mov #0x2,r4
mov.l ui_os0_cdcfn_va,r1
jsr @r1
nop
ui_os_done_near:
bra ui_os_done
nop

ui_os_u1:
// uid 0xF1: Open GT-R MFD submenu
mov r8,r4
bsr ui_populate_gtr_mfd_sub
nop
bra ui_os_done
nop

ui_os_u2:
// uid 0xF2: Toggle HDD Data Log (50Hz) -> persist in MFD_LOG PCFG (works when 0x0A170CE8 == 0!) + stock MTRINFO
mov.l ui_os0_glsw_va,r1
jsr @r1
nop
tst r0,r0
bf ui_os_u2_off
mov.l ui_os0_nismo_va,r1
mov #0x1,r2
mov.l r2,@r1
mov #0x1,r4
bra ui_os_u2_set
nop
ui_os_u2_off:
mov #0x0,r4
ui_os_u2_set:
mov.l ui_os0_slsw_va,r1
jsr @r1
nop
mov.l ui_os0_glsw_va,r1
jsr @r1
nop
mov.l r0,@-r15              // stack[0] = new val (0/1) for ui_call_plugin_cmd2 & setchk
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x0A,r6                // LOG_CMD_SET_CFG_FLAG
mov #0x2,r7                 // field 2 = log_enabled
mov.l ui_os_call2_fn,r1
jsr @r1
nop
mov.l @r15+,r6              // new val (0/1)
mov r8,r4
mov r9,r5
mov.l ui_os0_setchk_va,r1
jsr @r1
nop
mov.l ui_os0_save_va,r1
jsr @r1
nop
bra ui_os_refr_st
nop

ui_os_u3:
// uid 0xF3: Toggle Auto Copy Logs to USB via MFD_LOG ctrl_cmd(4/5)
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x4,r6
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
xor #0x1,r0
and #0x1,r0
mov.l r0,@-r15
mov r0,r7
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x5,r6
mov.l ui_os_call_fn,r1
jsr @r1
nop
mov.l @r15+,r6
mov r8,r4
mov r9,r5
mov.l ui_os0_setchk_va,r1
jsr @r1
nop
bra ui_os_refr_st
nop

ui_os_u4:
// uid 0xF4: Toggle Accel Timer via MFD_LOG ctrl_cmd(1/2)
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x1,r6
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
xor #0x1,r0
and #0x1,r0
mov.l r0,@-r15
mov r0,r7
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x2,r6
mov.l ui_os_call_fn,r1
jsr @r1
nop
mov.l @r15+,r6
mov r8,r4
mov r9,r5
mov.l ui_os0_setchk_va,r1
jsr @r1
nop
bra ui_os_dirty
nop

ui_os_u5:
// uid 0xF5: Toggle ECU Control Widgets via ECU_CTRL ctrl_cmd(1/2) + persist in MFD_LOG PCFG
mov.l ui_os0_ecuc_va,r4
mov.l ui_os0_ecuc_mag,r5
mov #0x1,r6                 // ECU_CMD_GET_ENABLED
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
xor #0x1,r0
and #0x1,r0
mov.l r0,@-r15
mov r0,r7
mov.l ui_os0_ecuc_va,r4
mov.l ui_os0_ecuc_mag,r5
mov #0x2,r6                 // ECU_CMD_SET_ENABLED (updates view_meta immediately!)
mov.l ui_os_call_fn,r1
jsr @r1
nop
// Persist ecu_widgets_en in PCFG via MFD_LOG SET_CFG_FLAG(1, val)
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x0A,r6
mov #0x1,r7
mov.l ui_os_call2_fn,r1     // stack[0] already holds new val!
jsr @r1
nop
mov.l @r15+,r6
mov r8,r4
mov r9,r5
mov.l ui_os0_setchk_va,r1
jsr @r1
nop
bra ui_os_dirty
nop

ui_os_u6:
// uid 0xF6: Status / Sync -> strictly set atomic flags via MFD_LOG ctrl_cmd(6) (ZERO HMI_menu race!)
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x6,r6                 // LOG_CMD_REQUEST_SYNC
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
bra ui_os_refr_st
nop

ui_os_u7:
// uid 0xF7: Cycle Number of Banks: 1 -> 2 -> 3 -> 1 (forces Bank 1 when shrinking!)
mov.l ui_os0_st_va,r1
mov.l @(0x1C,r1),r0         // bank_count (1..3)
add #0x1,r0
mov #0x3,r2
cmp/hi r2,r0
bf ui_os_u7_set
mov #0x1,r0
ui_os_u7_set:
mov #0x2,r4                 // UI_CMD_SET_BANK_COUNT
mov r0,r5
mov #0x0,r6
mov.l ui_os_ctrl_fn,r1
jsr @r1
nop
// Refresh Row 4 label in-place on live cloned mitem (SID 0x5F07)
mov #0x4,r4
mov.l ui_os_sid_f7_l,r5
bsr ui_others_refresh_row_lbl
nop
bra ui_os_dirty
nop

ui_os_u8:
// uid 0xF8: Toggle Gauge Warnings via MFD_MON ctrl_cmd(1/2)
mov.l ui_os_mmon_va,r4
mov.l ui_os_mmon_mag,r5
mov #0x1,r6                 // MON_CMD_GET_WARNINGS
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
xor #0x1,r0
and #0x1,r0
mov.l r0,@-r15
mov r0,r7
mov.l ui_os_mmon_va,r4
mov.l ui_os_mmon_mag,r5
mov #0x2,r6                 // MON_CMD_SET_WARNINGS (persists MFDMON.A/B!)
mov.l ui_os_call_fn,r1
jsr @r1
nop
mov.l @r15+,r6
mov r8,r4
mov r9,r5
mov.l ui_os0_setchk_va,r1
jsr @r1
nop
bra ui_os_dirty
nop

ui_os_u9:
// uid 0xF9: Cycle Warning Beep: OFF(0) -> Once(1) -> Repeat(2) -> OFF(0)
mov.l ui_os_mmon_va,r4
mov.l ui_os_mmon_mag,r5
mov #0x3,r6                 // MON_CMD_GET_BEEP_MODE
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
add #0x1,r0
mov #0x2,r2
cmp/hi r2,r0
bf ui_os_u9_s
mov #0x0,r0
ui_os_u9_s:
mov r0,r7
mov.l ui_os_mmon_va,r4
mov.l ui_os_mmon_mag,r5
mov #0x4,r6                 // MON_CMD_SET_BEEP_MODE
mov.l ui_os_call_fn,r1
jsr @r1
nop
mov r9,r4
mov.l ui_os_sid_f9_l,r5     // 0x5F2A
bsr ui_others_refresh_row_lbl
nop
bra ui_os_dirty
nop

ui_os_u10:
// uid 0xFA: Cycle Peak Hold: OFF(0) -> Session(1) -> 5s(2) -> OFF(0)
mov.l ui_os_mmon_va,r4
mov.l ui_os_mmon_mag,r5
mov #0x5,r6                 // MON_CMD_GET_PEAK_MODE
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
add #0x1,r0
mov #0x2,r2
cmp/hi r2,r0
bf ui_os_u10_s
mov #0x0,r0
ui_os_u10_s:
mov r0,r7
mov.l ui_os_mmon_va,r4
mov.l ui_os_mmon_mag,r5
mov #0x6,r6                 // MON_CMD_SET_PEAK_MODE
mov.l ui_os_call_fn,r1
jsr @r1
nop
mov r9,r4
mov.l ui_os_sid_fa_l,r5     // 0x5F2B
bsr ui_others_refresh_row_lbl
nop
bra ui_os_dirty
nop

ui_os_u11:
// uid 0xFB: Open Parameter Config read-only submenu
mov r8,r4
bsr ui_populate_param_cfg_sub
nop
bra ui_os_done
nop

ui_os_refr_st:
// Refresh status string & update Status row live label (Row 9 if MFD_MON loaded, else Row 5!)
mov.l ui_os0_mlog_va,r4
mov.l ui_os0_mlog_mag,r5
mov #0x7,r6                 // LOG_CMD_FORMAT_STATUS
mov #0x0,r7
mov.l ui_os_call_fn,r1
jsr @r1
nop
tst r0,r0
bt ui_os_dirty
mov.l ui_os0_sid06_va,r1
mov.l r0,@r1
mov #0x5,r4
mov.l ui_os_mmon_va,r1
mov.l @(0x00,r1),r0
mov.l ui_os_mmon_mag,r2
cmp/eq r2,r0
bf ui_os_rst_go
mov #0x9,r4                 // Row 9 when MFD_MON adds rows 5..8!
ui_os_rst_go:
mov.l ui_os_sid_f6_l,r5
bsr ui_others_refresh_row_lbl
nop

ui_os_dirty:
// Mark MFDM perf_cache.dirty_all = 1
mov.l ui_os0_rt_va,r1
mov.l @(0x10,r1),r2
tst r2,r2
bt ui_os_refr_list
mov.l ui_os0_off_pcda,r0
mov #0x1,r1
mov.l r1,@(r0,r2)
ui_os_refr_list:
// CRITICAL FIX (C9): pass -1 (NOT r9!) to 0x08ABC3E8 so top_scroll_index is preserved!
mov r8,r4
mov #-0x1,r5
mov.l ui_os0_refr_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_os0_inval_va,r1
jsr @r1
nop

ui_os_done:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
add #0x10,r15
mov #0x0,r0
rts
nop

ui_os_stock:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l ui_os0_st_va,r1
add #0x60,r1
mov.l @(0x30,r1),r1         // saved_hooks[12]
jmp @r1
nop

.align 4
ui_os_getsel_v2:
.long 0x08AC7724
ui_os_getuid_v2:
.long 0x08AC8C30
ui_os_call_fn:
.long ui_call_plugin_cmd
ui_os_call2_fn:
.long ui_call_plugin_cmd2
ui_os_ctrl_fn:
.long mfd_ui_ctrl_cmd
ui_os_sid_f7_l:
.long 0x00005F07
ui_os_sid_f6_l:
.long 0x00005F06
ui_os_sid_f9_l:
.long 0x00005F2A
ui_os_sid_fa_l:
.long 0x00005F2B
ui_os_mmon_va:
.long 0x0A0DEC00
ui_os_mmon_mag:
.long 0x4E4F4D4D
ui_os0_st_va:
.long 0x0A009500
ui_os0_rt_va:
.long 0x0ECCD630
ui_os0_off_pcda:
.long 0x00005384
ui_os0_mlog_va:
.long 0x0A0BEC00
ui_os0_mlog_mag:
.long 0x474C464D
ui_os0_ecuc_va:
.long 0x0A0CEC00
ui_os0_ecuc_mag:
.long 0x43554345
ui_os0_sid06_va:
.long 0x09FFE678
ui_os0_nismo_va:
.long 0x0A171C44
ui_os0_setchk_va:
.long 0x08AC7CE8
ui_os0_refr_va:
.long 0x08ABC3E8
ui_os0_inval_va:
.long 0x08A9A59C
ui_os0_glsw_va:
.long 0x091E9148
ui_os0_slsw_va:
.long 0x091E9134
ui_os0_save_va:
.long 0x091E6FD4
ui_os0_cdcst_va:
.long 0x09F83E40
ui_os0_cdcfn_va:
.long 0x084EF81C

// Shared submenu exit helper:
//   - If gtr_mfd_sub_open == 3 (Parameter Details) -> return to Parameter Config (state 2)!
//   - If gtr_mfd_sub_open == 2 (Parameter Config)  -> return to GT-R MFD submenu (state 1)!
//   - If gtr_mfd_sub_open == 1 (GT-R MFD)          -> return to Settings -> Other (state 0)!
.align 2
ui_exit_gtr_mfd_sub:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ui_os_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0         // old gtr_mfd_sub_open (1, 2 or 3)
mov.l @(0x04,r1),r8         // others_menu_w
cmp/eq #0x3,r0
bf ui_egm_chk2
// Exit Parameter Details (3) -> Parameter Config (2)
tst r8,r8
bt ui_egm_ret
mov r8,r4
bsr ui_populate_param_cfg_sub
nop
bra ui_egm_ret
nop
ui_egm_chk2:
cmp/eq #0x2,r0
bf ui_egm_to_other
// Exit Parameter Config (2) -> GT-R MFD (1)
tst r8,r8
bt ui_egm_ret
mov r8,r4
bsr ui_populate_gtr_mfd_sub
nop
bra ui_egm_ret
nop
ui_egm_to_other:
mov #0x0,r0
mov.l r0,@(0x00,r1)         // gtr_mfd_sub_open = 0

// Restore breadcrumb "Settings > Other" & invalidate sheet
mov.l ui_os_gscr_va,r1
jsr @r1
nop
tst r0,r0
bt ui_egm_repop
mov.l r0,@-r15
mov r0,r4
mov.w ui_os_sid_set,r5      // 0x29E6
mov.w ui_os_sid_oth,r6      // 0x2A6C
mov.l ui_os_brc_va,r1
jsr @r1
nop
mov.l @r15+,r4
mov.l ui_os_inval_va,r1
jsr @r1
nop

ui_egm_repop:
tst r8,r8
bt ui_egm_ret
mov r8,r4
mov #0x0,r5
mov.l ui_os_refr_va,r1
jsr @r1
nop
mov r8,r4
mov.l ui_os_delall_va,r1
jsr @r1
nop
mov r8,r4
mov #0x4,r5                 // event = 4 (OPEN) so stock repopulates all 6 rows!
mov #0x0,r6
mov #0x0,r7
bsr ui_others_open_hook
nop
mov r8,r4
mov #0x0,r5
mov.l ui_os_refr_va,r1
jsr @r1
nop
mov r8,r4
mov #0x0,r5
bsr ui_others_focus_row     // explicitly restore focus to Row 0!
nop
mov r8,r4
mov.l ui_os_inval_va,r1
jsr @r1
nop
mov r8,r4
mov #0x40,r5
mov #0x0,r6
mov #0x0,r7
mov.l ui_os_stk_foc,r1      // 0x08B034C4 -> restore Row 0 Help hint
jsr @r1
nop
ui_egm_ret:
mov #0x0,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

// [15] ui_others_exit1003_hook (0x098F12E8 -> saved_hooks[15])
.align 2
ui_others_exit1003_hook:
mov.l ui_os_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0
tst r0,r0
bf ui_oe1003_sub
add #0x20,r1                // UI_STATE + 0x60
mov.l @(0x3C,r1),r1         // saved_hooks[15]
jmp @r1
nop
ui_oe1003_sub:
// Mirror stock 0x08B035AC: only fire when r5[3] == 0x1003!
mov.l @(0x0C,r5),r0
mov.w ui_os_ev1003,r2
extu.w r2,r2
cmp/eq r2,r0
bf ui_oe1003_ret0
sts.l PR,@-r15
mov.l ui_os_beep_va,r1
jsr @r1
nop
bsr ui_exit_gtr_mfd_sub
nop
lds.l @r15+,PR
rts
nop
ui_oe1003_ret0:
rts
mov #0x0,r0

// [16] ui_others_back_touch (0x098F1300 -> saved_hooks[16])
.align 2
ui_others_back_touch:
mov.l ui_os_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0
tst r0,r0
bf ui_obt_sub
add #0x60,r1                // UI_STATE + 0xA0 (saved_hooks[16])
mov.l @(0x00,r1),r1
jmp @r1
nop
ui_obt_sub:
bra ui_exit_gtr_mfd_sub
nop

// [17] ui_others_back_key (0x098F1330 -> saved_hooks[17], physical BACK 0x00140023)
//      Strictly mirrors stock 0x08B0353C press/release filtering + eat_other_back_rel! (Fixes C8!)
.align 2
ui_others_back_key:
mov.l ui_os_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r0         // gtr_mfd_sub_open?
tst r0,r0
bf ui_obk_sub
// Not in submenu: swallow trailing REPEAT (keep armed!) and RELEASE (disarm!) after PUSH exit!
mov.l @(0x08,r1),r0         // eat_other_back_rel
tst r0,r0
bt ui_obk_stock
mov.l @(0x10,r5),r0         // r5[4]: 0=PUSH, 1=REPEAT, 2=RELEASE
tst r0,r0
bt ui_obk_clr_stk           // fresh PUSH -> disarm & forward to stock
cmp/eq #0x2,r0
bf ui_obk_eat_keep          // REPEAT (1) -> swallow, keep eat_other_back_rel armed!
mov #0x0,r0
mov.l r0,@(0x08,r1)         // RELEASE (2) -> disarm & swallow!
ui_obk_eat_keep:
rts
mov #0x0,r0
ui_obk_clr_stk:
mov #0x0,r0
mov.l r0,@(0x08,r1)
ui_obk_stock:
add #0x60,r1                // UI_STATE + 0xA0 (+4 = saved_hooks[17])
mov.l @(0x04,r1),r1
jmp @r1
nop

ui_obk_sub:
// Inside submenu (1 or 2): match stock r5[3] == 0 && (r5[4] == 0 || r5[4] == 2)
mov.l @(0x0C,r5),r0         // r5[3]
tst r0,r0
bf ui_obk_eat
mov.l @(0x10,r5),r0         // r5[4]: 0=push, 2=release-act
tst r0,r0
bt ui_obk_fire_push
cmp/eq #0x2,r0
bf ui_obk_eat
// Swallow paired RELEASE if eat_other_back_rel was armed by nested 2->1 PUSH exit!
mov.l @(0x08,r1),r0
tst r0,r0
bt ui_obk_rel_exit
mov #0x0,r0
mov.l r0,@(0x08,r1)
rts
mov #0x0,r0
ui_obk_rel_exit:
// r5[4] == 2: play beep + exit submenu!
sts.l PR,@-r15
mov.l ui_os_beep_va,r1
jsr @r1
nop
bsr ui_exit_gtr_mfd_sub
nop
lds.l @r15+,PR
rts
nop
ui_obk_fire_push:
// r5[4] == 0: exit submenu first (ui_others_open_hook clears eat_other_back_rel),
// THEN arm eat_other_back_rel = 1 so the paired release does not exit Settings -> Other!
sts.l PR,@-r15
bsr ui_exit_gtr_mfd_sub
nop
mov.l ui_os_st_va,r1
add #0x40,r1
mov #0x1,r0
mov.l r0,@(0x08,r1)
lds.l @r15+,PR
rts
mov #0x0,r0
ui_obk_eat:
rts
mov #0x0,r0

// [13][14] ui_others_focus_hook / ui_others_scroll_hook: Help hints for uid 0xF0..0xF7
.align 2
ui_others_focus_hook:
mov #0x34,r0                // saved_hooks[13] offset from +0x60
bra ui_of_common
nop
.align 2
ui_others_scroll_hook:
mov #0x38,r0                // saved_hooks[14] offset from +0x60

ui_of_common:
mov.l r8,@-r15
sts.l PR,@-r15
mov r4,r8
mov.l ui_os_st_va,r1
mov r1,r2
add #0x40,r2
mov.l @(0x00,r2),r2         // gtr_mfd_sub_open?
tst r2,r2
bf ui_of_chk
add #0x60,r1
mov.l @(r0,r1),r1           // saved_hooks[13/14]
jsr @r1
nop

ui_of_chk:
mov #0x1,r4
mov.l ui_os_gfoc_va,r1      // 0x08A99680
jsr @r1
nop
tst r0,r0
bt ui_of_ret
mov r8,r4
mov r0,r5
mov.l ui_os_fpos_va,r1      // 0x08ABED84
jsr @r1
nop
cmp/eq #-0x1,r0
bt ui_of_ret
mov r8,r4
mov r0,r5
mov.l ui_os_fidx_va,r1      // 0x08ABEF9C
jsr @r1
nop
cmp/eq #-0x1,r0
bt ui_of_ret
mov r8,r4
mov r0,r5
mov.l ui_os_getuid_va,r1
jsr @r1
nop
// Parameter Config rows (gtr_mfd_sub_open == 2 AND 0x0100 <= uid <= 0x0123) use Help hint 0x5F34;
// Parameter Details rows (gtr_mfd_sub_open == 3 AND 0x0140 <= uid <= 0x0147) use Help hint 0x5F36!
mov.l ui_os_st_va,r1
add #0x40,r1
mov.l @(0x00,r1),r2
mov #0x2,r1
cmp/eq r1,r2
bf ui_of_chk_det
mov #0x01,r1
shll8 r1                    // 0x0100
cmp/hs r1,r0
bf ui_of_f0_fb
mov r0,r2
sub r1,r2
mov #0x23,r1                // 35 (0x0100..0x0123)
cmp/hi r1,r2
bt ui_of_f0_fb
mov.w ui_os_sid_hro,r4      // 0x5F34
bra ui_of_shnt_go
nop
ui_of_chk_det:
mov #0x3,r1
cmp/eq r1,r2
bf ui_of_f0_fb
mov #0x01,r1
shll8 r1                    // 0x0100
add #0x40,r1                // 0x0140
cmp/hs r1,r0
bf ui_of_f0_fb
mov r0,r2
sub r1,r2
mov #0x7,r1                 // max 8 rows (0x0140..0x0147)
cmp/hi r1,r2
bt ui_of_f0_fb
mov.w ui_os_sid_hpd,r4      // 0x5F36
bra ui_of_shnt_go
nop
ui_of_f0_fb:
mov.w ui_os_uid_f0,r1
cmp/hs r1,r0
bf ui_of_ret
mov.w ui_os_uid_fb,r2
cmp/hi r2,r0
bt ui_of_ret
sub r1,r0                   // 0..11
shll r0
mov.l ui_os_htbl_va,r1
mov.w @(r0,r1),r0
extu.w r0,r4
ui_of_shnt_go:
mov.l ui_os_shnt_va,r1
jsr @r1
nop
ui_of_ret:
mov #0x0,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

.align 2
ui_os_uid_f0:
.word 0x00F0
ui_os_uid_fb:
.word 0x00FB
ui_os_sid_hro:
.word 0x5F34
ui_os_sid_hpd:
.word 0x5F36
ui_os_sid_set:
.word 0x29E6
ui_os_sid_oth:
.word 0x2A6C
ui_os_ev1003:
.word 0x1003
ui_os_hint_sids:
.word 0x5F11                // 0xF0: Auto USB Serial
.word 0x5F14                // 0xF1: GT-R MFD
.word 0x5F15                // 0xF2: HDD Data Log
.word 0x5F16                // 0xF3: Auto Copy Logs
.word 0x5F17                // 0xF4: Accel Timer
.word 0x5F18                // 0xF5: ECU Control Widgets
.word 0x5F19                // 0xF6: Status / Sync
.word 0x5F1E                // 0xF7: Number of Banks
.word 0x5F2C                // 0xF8: Gauge Warnings
.word 0x5F2D                // 0xF9: Warning Beep
.word 0x5F2E                // 0xFA: Peak Hold
.word 0x5F32                // 0xFB: Parameter Config
.align 4
ui_os_st_va:
.long 0x0A009500
ui_os_rt_va:
.long 0x0ECCD630
ui_os_off_pcda:
.long 0x00005384
ui_os_mlog_va:
.long 0x0A0BEC00
ui_os_mlog_mag:
.long 0x474C464D
ui_os_ecuc_va:
.long 0x0A0CEC00
ui_os_ecuc_mag:
.long 0x43554345
ui_os_sid06_va:
.long 0x09FFE678
ui_os_nismo_va:
.long 0x0A171C44
ui_os_getuid_va:
.long 0x08AC8C30
ui_os_setchk_va:
.long 0x08AC7CE8
ui_os_refr_va:
.long 0x08ABC3E8
ui_os_inval_va:
.long 0x08A9A59C
ui_os_delall_va:
.long 0x08AC7614
ui_os_glsw_va:
.long 0x091E9148
ui_os_slsw_va:
.long 0x091E9134
ui_os_save_va:
.long 0x091E6FD4
ui_os_cdcst_va:
.long 0x09F83E40
ui_os_cdcfn_va:
.long 0x084EF81C
ui_os_gscr_va:
.long 0x08AAAA18
ui_os_brc_va:
.long 0x08B0E898
ui_os_stk_foc:
.long 0x08B034C4
ui_os_beep_va:
.long 0x08A83BA8
ui_os_gfoc_va:
.long 0x08A99680
ui_os_fpos_va:
.long 0x08ABED84
ui_os_fidx_va:
.long 0x08ABEF9C
ui_os_shnt_va:
.long 0x08B154A8
ui_os_htbl_va:
.long ui_os_hint_sids

// ===========================================================================
// 8. Static Tables & Neutral String Pool (ZERO model coupling!)
// ===========================================================================
.align 4
ui_sid_tbl_01:
.long ui_str_hdd_log        // 0x5F01
.long ui_str_auto_usb       // 0x5F02
.long ui_str_accel          // 0x5F03
.long ui_str_rst_accel      // 0x5F04
.long ui_str_ecu_en         // 0x5F05
.long ui_str_stat_def       // 0x5F06 (overridden dynamically by MFD_LOG)
.long 0x0A0095C0            // 0x5F07 (dynamic "Number of Banks: N" @ UI_STATE + 0xC0)

ui_sid_tbl_10:
.long ui_str_usb_ser        // 0x5F10
.long ui_str_h_usb_ser      // 0x5F11
.long ui_str_gtr_mfd        // 0x5F12
.long ui_str_gtr_brc        // 0x5F13
.long ui_str_h_gtr          // 0x5F14
.long ui_str_h_log          // 0x5F15
.long ui_str_h_auto_usb     // 0x5F16
.long ui_str_h_accel        // 0x5F17
.long ui_str_h_ecu          // 0x5F18
.long ui_str_h_stat         // 0x5F19
.long ui_str_pkr_ctx        // 0x5F1A
.long ui_str_pkr_prm        // 0x5F1B
.long ui_str_pkr_sty        // 0x5F1C
.long ui_str_pkr_selg       // 0x5F1D
.long ui_str_h_banks        // 0x5F1E

ui_dig_ptrs:
.long ui_str_d1
.long ui_str_d2
.long ui_str_d3

ui_b2_title_ptrs:
.long ui_str_b2_0, ui_str_b2_1, ui_str_b2_2, ui_str_b2_3, ui_str_b2_4
.long ui_str_b2_5, ui_str_b2_6, ui_str_b2_7, ui_str_b2_8, ui_str_b2_9, ui_str_b2_10

ui_b3_title_ptrs:
.long ui_str_b3_0, ui_str_b3_1, ui_str_b3_2, ui_str_b3_3, ui_str_b3_4
.long ui_str_b3_5, ui_str_b3_6, ui_str_b3_7, ui_str_b3_8, ui_str_b3_9, ui_str_b3_10

ui_str_dir1:
// "/dev4/USER/MFD"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x00
ui_str_dir2:
// "/dev4/USER/MFD/MTR"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D,0x54,0x52,0x00
ui_str_bnka:
// "/dev4/USER/MFD/MTR/MFDBNK.A"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D
.byte 0x54,0x52,0x2F,0x4D,0x46,0x44,0x42,0x4E,0x4B,0x2E,0x41,0x00
ui_str_bnkb:
// "/dev4/USER/MFD/MTR/MFDBNK.B"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D
.byte 0x54,0x52,0x2F,0x4D,0x46,0x44,0x42,0x4E,0x4B,0x2E,0x42,0x00
ui_str_bnkd:
// "/dev4/USER/MFD/MTR/MFDBNK.dat"
.byte 0x2F,0x64,0x65,0x76,0x34,0x2F,0x55,0x53,0x45,0x52,0x2F,0x4D,0x46,0x44,0x2F,0x4D
.byte 0x54,0x52,0x2F,0x4D,0x46,0x44,0x42,0x4E,0x4B,0x2E,0x64,0x61,0x74,0x00

ui_str_bc_pfx:
// "Number of Banks: "
.byte 0x4E,0x75,0x6D,0x62,0x65,0x72,0x20,0x6F,0x66,0x20,0x42,0x61,0x6E,0x6B,0x73,0x3A,0x20,0x00
ui_str_hdd_log:
// "HDD Data Log (50Hz)"
.byte 0x48,0x44,0x44,0x20,0x44,0x61,0x74,0x61,0x20,0x4C,0x6F,0x67,0x20,0x28,0x35,0x30,0x48,0x7A,0x29,0x00
ui_str_auto_usb:
// "Auto Copy Logs to USB"
.byte 0x41,0x75,0x74,0x6F,0x20,0x43,0x6F,0x70,0x79,0x20,0x4C,0x6F,0x67,0x73,0x20,0x74,0x6F,0x20,0x55,0x53,0x42,0x00
ui_str_accel:
// "Accel Timer (0-100 / 100-200)"
.byte 0x41,0x63,0x63,0x65,0x6C,0x20,0x54,0x69,0x6D,0x65,0x72,0x20,0x28,0x30,0x2D,0x31,0x30,0x30,0x20,0x2F,0x20,0x31,0x30,0x30,0x2D,0x32,0x30,0x30,0x29,0x00
ui_str_rst_accel:
// "Reset Accel Times"
.byte 0x52,0x65,0x73,0x65,0x74,0x20,0x41,0x63,0x63,0x65,0x6C,0x20,0x54,0x69,0x6D,0x65,0x73,0x00
ui_str_ecu_en:
// "ECU Control Widgets"
.byte 0x45,0x43,0x55,0x20,0x43,0x6F,0x6E,0x74,0x72,0x6F,0x6C,0x20,0x57,0x69,0x64,0x67,0x65,0x74,0x73,0x00
ui_str_stat_def:
// "Status: Logger Inactive"
.byte 0x53,0x74,0x61,0x74,0x75,0x73,0x3A,0x20,0x4C,0x6F,0x67,0x67,0x65,0x72,0x20,0x49,0x6E,0x61,0x63,0x74,0x69,0x76,0x65,0x00
ui_str_usb_ser:
// "Auto USB Serial"
.byte 0x41,0x75,0x74,0x6F,0x20,0x55,0x53,0x42,0x20,0x53,0x65,0x72,0x69,0x61,0x6C,0x00
ui_str_h_usb_ser:
// "Start USB debug console on boot (disables USB)"
.byte 0x53,0x74,0x61,0x72,0x74,0x20,0x55,0x53,0x42,0x20,0x64,0x65,0x62,0x75,0x67,0x20,0x63,0x6F,0x6E,0x73,0x6F,0x6C,0x65,0x20,0x6F,0x6E,0x20,0x62,0x6F,0x6F,0x74,0x20,0x28,0x64,0x69,0x73,0x61,0x62,0x6C,0x65,0x73,0x20,0x55,0x53,0x42,0x29,0x00
ui_str_gtr_mfd:
// "GT-R MFD"
.byte 0x47,0x54,0x2D,0x52,0x20,0x4D,0x46,0x44,0x00
ui_str_gtr_brc:
// "Other > GT-R MFD"
.byte 0x4F,0x74,0x68,0x65,0x72,0x20,0x3E,0x20,0x47,0x54,0x2D,0x52,0x20,0x4D,0x46,0x44,0x00
ui_str_h_gtr:
// "Configure GT-R MFD banks, logger, accel timer and ECU widgets"
.byte 0x43,0x6F,0x6E,0x66,0x69,0x67,0x75,0x72,0x65,0x20,0x47,0x54,0x2D,0x52,0x20,0x4D,0x46,0x44,0x20,0x62,0x61,0x6E,0x6B,0x73,0x2C,0x20,0x6C,0x6F,0x67,0x67,0x65,0x72,0x2C,0x20,0x61,0x63,0x63,0x65,0x6C,0x20,0x74,0x69,0x6D,0x65,0x72,0x20,0x61,0x6E,0x64,0x20,0x45,0x43,0x55,0x20,0x77,0x69,0x64,0x67,0x65,0x74,0x73,0x00
ui_str_h_log:
// "Record 50Hz CAN logs to HDD"
.byte 0x52,0x65,0x63,0x6F,0x72,0x64,0x20,0x35,0x30,0x48,0x7A,0x20,0x43,0x41,0x4E,0x20,0x6C,0x6F,0x67,0x73,0x20,0x74,0x6F,0x20,0x48,0x44,0x44,0x00
ui_str_h_auto_usb:
// "Automatically copy HDD logs when USB flash is inserted"
.byte 0x41,0x75,0x74,0x6F,0x6D,0x61,0x74,0x69,0x63,0x61,0x6C,0x6C,0x79,0x20,0x63,0x6F,0x70,0x79,0x20,0x48,0x44,0x44,0x20,0x6C,0x6F,0x67,0x73,0x20,0x77,0x68,0x65,0x6E,0x20,0x55,0x53,0x42,0x20,0x66,0x6C,0x61,0x73,0x68,0x20,0x69,0x73,0x20,0x69,0x6E,0x73,0x65,0x72,0x74,0x65,0x64,0x00
ui_str_h_accel:
// "Replace Lap Timer with 0-100 / 100-200 / 400m Accel Timer"
.byte 0x52,0x65,0x70,0x6C,0x61,0x63,0x65,0x20,0x4C,0x61,0x70,0x20,0x54,0x69,0x6D,0x65,0x72,0x20,0x77,0x69,0x74,0x68,0x20,0x30,0x2D,0x31,0x30,0x30,0x20,0x2F,0x20,0x31,0x30,0x30,0x2D,0x32,0x30,0x30,0x20,0x2F,0x20,0x34,0x30,0x30,0x6D,0x20,0x41,0x63,0x63,0x65,0x6C,0x20,0x54,0x69,0x6D,0x65,0x72,0x00
ui_str_h_ecu:
// "Show modular ECU Control widgets in gauge picker"
.byte 0x53,0x68,0x6F,0x77,0x20,0x6D,0x6F,0x64,0x75,0x6C,0x61,0x72,0x20,0x45,0x43,0x55,0x20,0x43,0x6F,0x6E,0x74,0x72,0x6F,0x6C,0x20,0x77,0x69,0x64,0x67,0x65,0x74,0x73,0x20,0x69,0x6E,0x20,0x67,0x61,0x75,0x67,0x65,0x20,0x70,0x69,0x63,0x6B,0x65,0x72,0x00
ui_str_h_stat:
// "Select to flush active log and sync logs to USB"
.byte 0x53,0x65,0x6C,0x65,0x63,0x74,0x20,0x74,0x6F,0x20,0x66,0x6C,0x75,0x73,0x68,0x20,0x61,0x63,0x74,0x69,0x76,0x65,0x20,0x6C,0x6F,0x67,0x20,0x61,0x6E,0x64,0x20,0x73,0x79,0x6E,0x63,0x20,0x6C,0x6F,0x67,0x73,0x20,0x74,0x6F,0x20,0x55,0x53,0x42,0x00
ui_str_h_banks:
// "Select number of active 11-page gauge banks (1, 2 or 3)"
.byte 0x53,0x65,0x6C,0x65,0x63,0x74,0x20,0x6E,0x75,0x6D,0x62,0x65,0x72,0x20,0x6F,0x66,0x20,0x61,0x63,0x74,0x69,0x76,0x65,0x20,0x31,0x31,0x2D,0x70,0x61,0x67,0x65,0x20,0x67,0x61,0x75,0x67,0x65,0x20,0x62,0x61,0x6E,0x6B,0x73,0x20,0x28,0x31,0x2C,0x20,0x32,0x20,0x6F,0x72,0x20,0x33,0x29,0x00
ui_str_pkr_ctx:
// "Slot & Page Menu"
.byte 0x53,0x6C,0x6F,0x74,0x20,0x26,0x20,0x50,0x61,0x67,0x65,0x20,0x4D,0x65,0x6E,0x75,0x00
ui_str_pkr_prm:
// "Select Parameter"
.byte 0x53,0x65,0x6C,0x65,0x63,0x74,0x20,0x50,0x61,0x72,0x61,0x6D,0x65,0x74,0x65,0x72,0x00
ui_str_pkr_sty:
// "Select Display Style"
.byte 0x53,0x65,0x6C,0x65,0x63,0x74,0x20,0x44,0x69,0x73,0x70,0x6C,0x61,0x79,0x20,0x53,0x74,0x79,0x6C,0x65,0x00
ui_str_pkr_selg:
// "Select Gauge"
.byte 0x53,0x65,0x6C,0x65,0x63,0x74,0x20,0x47,0x61,0x75,0x67,0x65,0x00

ui_str_d1:
.byte 0x31,0x00
ui_str_d2:
.byte 0x32,0x00
ui_str_d3:
.byte 0x33,0x00

ui_str_b2_0:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x31,0x00
ui_str_b2_1:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x32,0x00
ui_str_b2_2:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x33,0x00
ui_str_b2_3:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x34,0x00
ui_str_b2_4:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x41,0x00
ui_str_b2_5:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x42,0x00
ui_str_b2_6:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x43,0x00
ui_str_b2_7:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x44,0x00
ui_str_b2_8:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x45,0x00
ui_str_b2_9:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x46,0x00
ui_str_b2_10:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x32,0x20,0x2D,0x20,0x47,0x00

ui_str_b3_0:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x31,0x00
ui_str_b3_1:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x32,0x00
ui_str_b3_2:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x33,0x00
ui_str_b3_3:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x34,0x00
ui_str_b3_4:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x41,0x00
ui_str_b3_5:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x42,0x00
ui_str_b3_6:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x43,0x00
ui_str_b3_7:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x44,0x00
ui_str_b3_8:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x45,0x00
ui_str_b3_9:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x46,0x00
ui_str_b3_10:
.byte 0x42,0x41,0x4E,0x4B,0x20,0x33,0x20,0x2D,0x20,0x47,0x00
.align 4
