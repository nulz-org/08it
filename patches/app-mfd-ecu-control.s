// ===========================================================================
// 08IT MFD - Modular ECU Control Widgets Plugin (ECU_CTRL, ABI v2.0, SH-4 LE)
// ===========================================================================
// Placed at ECU_CTRL_VA = 0x0A0CEC00 inside proven-free VMENU TTS zero tail
// ([0x0A0CEC00..0x0A0DEC00), 64 KiB code slot).
// Static BSS in reclaimed INDEX pointer table [0x0A00B500..0x0A00C500) (4 KiB).
//
// Owns ONLY Modular ECU Control Widgets (cid 56..59):
//   - L0 / L1 / L2 OEM GT-R widget renderers (56 Engine Map, 57 Launch Ctrl,
//     58 Rotational Idle, 59 Telemetry)
//   - CAN TX 0x6FF (CRC-16/CCITT-FALSE, backoff retry) & RX 0x6F8/6F3/6F2/6F7
//   - Single-pass pixel-exact touch & Inner IT-Commander Control Focus
//   - Typed ctrl_cmd(1=GET_ENABLED, 2=SET_ENABLED) RPC
//   (3-Bank Page Multiplier, 3-Step Picker & Bank Focus live in MFD_UI.)
// ===========================================================================

.org 0x0A0CEC00

ecu_hdr_magic:
.long 0x43554345            // +0x00: "ECUC"
ecu_hdr_abi:
.long 0x00020000            // +0x04: ABI v2.0
ecu_hdr_install:
.long ecu_ctrl_install      // +0x08: fn(r4=warm_flag) -> 0
ecu_hdr_restore:
.long ecu_ctrl_restore      // +0x0C: fn(r4=warm_flag) -> 0
ecu_hdr_tick:
.long ecu_ctrl_tick_20ms    // +0x10: fn(r4=now_tick, r5=MFS1) -> 0
ecu_hdr_ctrl:
.long ecu_ctrl_ctrl_cmd     // +0x14: fn(r4=cmd, r5=arg0, r6=arg1) -> r0
ecu_hdr_state:
.long 0x0A00B500            // +0x18: ECU_STATE_VA
ecu_hdr_rsv:
.long 0x00000000            // +0x1C: reserved

// ===========================================================================
// 1. ecu_ctrl_install(warm), ecu_ctrl_restore(warm) & ecu_ctrl_ctrl_cmd()
// ===========================================================================
.align 2
ecu_ctrl_install:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15

mov.l ec_in_state_va,r8     // r8 = ECU_STATE (0x0A00B500)
// Cold BSS clear once per boot (protected by magic "ECU1" at +0x00)
mov.l @r8,r0
mov.l ec_in_magic,r1        // 0x31554345 ("ECU1")
cmp/eq r1,r0
bt ec_in_warm

mov r8,r2
mov.w ec_in_bss_cnt,r3      // 512 longs = 2,048 B (0x0A00B500..0x0A00BCFF)
mov #0x0,r0
ec_in_zlp:
mov.l r0,@r2
add #0x4,r2
dt r3
bf ec_in_zlp
mov.l r1,@r8                // init_magic = "ECU1"
mov #0x1,r0
mov.l r0,@(0x0C,r8)         // ecu_state_rev = 1
// Default ecu_widgets_en = 1 (ON) on cold boot (overridden via MFD_LOG ctrl_cmd(2))
mov.l ec_in_pen_va,r2       // 0x0A00B664
mov.l r0,@r2
bra ec_in_chk_inst
nop

ec_in_warm:
// Clear transient UI/input flags on reinstall while preserving tx_handle & ecu_widgets_en!
mov #0x0,r0
mov.l r0,@(0x08,r8)
mov.l r0,@(0x10,r8)         // inner_active = 0
mov.l r0,@(0x14,r8)
mov.l r0,@(0x18,r8)
mov.l r0,@(0x34,r8)         // pending_cmd_flag = 0
mov r8,r2
add #0x40,r2
mov.l r0,@(0x20,r2)         // touch_pending (+0x60) = 0
mov.l r0,@(0x2C,r2)         // touch_captured (+0x6C) = 0
add #0x40,r2
mov.l r0,@(0x2C,r2)         // mboxes_resolved (+0xAC) = 0
mov.l ec_in_mmain_va,r2     // 0x0A00B668
mov.l r0,@(0x00,r2)         // mfd_main_on = 0
mov.l ec_in_eat_va,r2       // 0x0A00B754 (eat_rel_key)
mov.l r0,@(0x00,r2)
mov.l ec_in_iinv_va,r2      // 0x0A00BA84 (inval_inner_pend)
mov.l r0,@(0x00,r2)
bsr ec_clr_slot_rects
nop

ec_in_chk_inst:
// Bind UI strings 0x5F08..0x5F0F and sync view_meta[56..59] according to ecu_widgets_en
bsr ec_bind_strings_and_vmeta
nop
mov.l ec_in_pen_va,r2       // 0x0A00B664 (ecu_widgets_en)
mov.l @r2,r0
mov.l ec_in_lwen_va,r3      // 0x0A00B73C (last_w_en)
mov.l r0,@r3
tst r0,r0
bf ec_in_vm_ok
bsr ec_clear_vmeta
nop
ec_in_vm_ok:

mov.l @(0x04,r8),r0         // already installed?
tst r0,r0
bf ec_in_done

// Install all 8 functional hooks from ec_hook_tbl, saving originals in ECU_STATE + 0x170
mov.l ec_in_htbl_va,r4
mov r8,r5
mov.w ec_in_sav_off,r0      // 0x0170
add r0,r5
mov #0x08,r6                // 8 hooks
ec_in_hlp:
mov.l @r4+,r2               // target_va
mov.l @r4+,r3               // replacement_va
mov.l @r2,r0                // save original
mov.l r0,@r5
add #0x4,r5
mov.l r3,@r2                // patch hook
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov r2,r4
mov #0x4,r5
mov.l ec_in_csync_va,r1     // 0x092E2E40
jsr @r1
nop
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
dt r6
bf ec_in_hlp

mov #0x1,r0
mov.l r0,@(0x04,r8)         // installed = 1

ec_in_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// ecu_ctrl_restore(r4=warm_flag) -> 0
.align 2
ecu_ctrl_restore:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r9                   // warm_flag

mov.l ec_in_state_va,r8
mov.l @(0x04,r8),r0
tst r0,r0
bt ec_rs_done

mov #0x0,r0
mov.l r0,@(0x08,r8)
mov.l r0,@(0x10,r8)         // inner_active = 0
mov.l r0,@(0x34,r8)         // pending_cmd_flag = 0
mov r8,r2
add #0x40,r2
mov.l r0,@(0x20,r2)         // touch_pending = 0
mov.l r0,@(0x2C,r2)         // touch_captured = 0
mov.l ec_in_mmain_va,r2
mov.l r0,@(0x00,r2)         // mfd_main_on = 0
mov.l ec_in_eat_va,r2
mov.l r0,@(0x00,r2)         // eat_rel_key = 0
mov.l ec_in_iinv_va,r2
mov.l r0,@(0x00,r2)         // inval_inner_pend = 0
mov.l r0,@(0x04,r8)         // installed = 0
bsr ec_clr_slot_rects
nop
bsr ec_clear_vmeta
nop

// On full DEACTIVATE (warm == 0), clear UI SIDs 0x5F08..0x5F0F!
tst r9,r9
bf ec_rs_unhook
bsr ec_clear_sids
nop

ec_rs_unhook:
// Restore all 8 functional hooks from saved_hooks[0..7] at ECU_STATE + 0x170
mov.l ec_in_htbl_va,r4
mov r8,r5
mov.w ec_in_sav_off,r0      // 0x0170
add r0,r5
mov #0x08,r6                // 8 hooks
ec_rs_hlp:
mov.l @r4+,r2               // target_va
add #0x4,r4                 // skip replacement_va
mov.l @r5+,r3               // original_va
mov.l r3,@r2
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov r2,r4
mov #0x4,r5
mov.l ec_in_csync_va,r1
jsr @r1
nop
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
dt r6
bf ec_rs_hlp

ec_rs_done:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// ecu_ctrl_ctrl_cmd(r4=cmd, r5=arg0, r6=arg1) -> r0
//   1: ECU_CMD_GET_ENABLED -> 0/1
//   2: ECU_CMD_SET_ENABLED(arg0=0/1) -> updates ecu_widgets_en & view_meta[56..59] immediately!
.align 2
ecu_ctrl_ctrl_cmd:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l ec_in_state_va,r8
mov r4,r0
cmp/eq #0x1,r0
bt ec_cc_get
cmp/eq #0x2,r0
bt ec_cc_set
mov #0x0,r0
bra ec_cc_ret
nop

ec_cc_get:
mov.l ec_in_pen_va,r1
mov.l @r1,r0
bra ec_cc_ret
nop

ec_cc_set:
mov r5,r0
and #0x1,r0
mov.l ec_in_pen_va,r1
mov.l r0,@r1
mov.l ec_in_lwen_va,r2
mov.l r0,@r2
mov.l r0,@-r15
tst r0,r0
bt ec_cc_dis
bsr ec_bind_strings_and_vmeta
nop
bra ec_cc_set_done
nop
ec_cc_dis:
mov #0x0,r0
mov.l r0,@(0x10,r8)         // inner_active = 0
bsr ec_clear_vmeta
nop
ec_cc_set_done:
mov.l @(0x0C,r8),r0
add #0x1,r0
mov.l r0,@(0x0C,r8)         // bump ecu_state_rev
mov.l @r15+,r0
ec_cc_ret:
lds.l @r15+,PR
mov.l @r15+,r8
rts
nop

.align 2
ec_in_bss_cnt:
.word 0x0200                // 512 longs = 2,048 B (0x0A00B500..0x0A00BCFF)
ec_in_sav_off:
.word 0x0170                // saved_hooks[0..7] @ ECU_STATE + 0x170..0x18F
.align 4
ec_in_state_va:
.long 0x0A00B500
ec_in_magic:
.long 0x31554345            // "ECU1"
ec_in_pen_va:
.long 0x0A00B664            // ECU_STATE.ecu_widgets_en
ec_in_lwen_va:
.long 0x0A00B73C            // ECU_STATE.last_w_en
ec_in_mmain_va:
.long 0x0A00B668            // mfd_main_on
ec_in_eat_va:
.long 0x0A00B754            // eat_rel_key
ec_in_iinv_va:
.long 0x0A00BA84            // inval_inner_pend
ec_in_htbl_va:
.long ec_hook_tbl
ec_in_csync_va:
.long 0x092E2E40

// 8 clean functional hook pairs (ALL chained via saved_hooks[0..7] @ ECU_STATE + 0x170):
//   [0] 0x09990D3C -> ecu_w_l0_hook
//   [1] 0x09990D40 -> ecu_w_l1_hook
//   [2] 0x09990D44 -> ecu_w_l2_hook
//   [3] 0x09EFD214 -> ecu_sheet_open_hook
//   [4] 0x09EFD424 -> ecu_main_msg_hook
//   [5] 0x09EFD1FC -> ecu_main_close_hook
//   [6] 0x08338C30 -> ecu_ctrl_touch_hook
//   [7] 0x0914C664 -> ecu_ctrl_sw_hook
.align 4
ec_hook_tbl:
.long 0x09990D3C
.long ecu_w_l0_hook
.long 0x09990D40
.long ecu_w_l1_hook
.long 0x09990D44
.long ecu_w_l2_hook
.long 0x09EFD214
.long ecu_sheet_open_hook
.long 0x09EFD424
.long ecu_main_msg_hook
.long 0x09EFD1FC
.long ecu_main_close_hook
.long 0x08338C30
.long ecu_ctrl_touch_hook
.long 0x0914C664
.long ecu_ctrl_sw_hook

// ---------------------------------------------------------------------------
// Helpers: ec_clr_slot_rects, ec_bind_strings_and_vmeta, ec_clear_vmeta, ec_clear_sids
// ---------------------------------------------------------------------------
.align 2
ec_clr_slot_rects:
mov.l ec_vm_srect_va,r1     // ECU_STATE + 0x1C0 (7 * 16 + 4 = 116 B -> 29 longs)
mov #0x1D,r2
mov #0x0,r0
ec_csr_lp:
mov.l r0,@r1
add #0x4,r1
dt r2
bf ec_csr_lp
rts
nop

.align 2
ec_clear_sids:
mov.l ec_vm_ustr_va,r1      // 0x09FE6A60 + 0x5F08 * 4 = 0x09FFE680
mov #0x8,r3
mov #0x0,r0
ec_cs_lp:
mov.l r0,@r1
add #0x4,r1
dt r3
bf ec_cs_lp
rts
nop

.align 2
ec_bind_strings_and_vmeta:
// 1. Bind UI SIDs 0x5F08..0x5F0F (8 ECU widget strings) in 0x09FE6A60
mov.l ec_vm_ustr_va,r1      // 0x09FFE680
mov.l ec_vm_slist_va,r2
mov #0x8,r3
ec_bs_lp:
mov.l @r2+,r0
mov.l r0,@r1
add #0x4,r1
dt r3
bf ec_bs_lp

// 2. Inject 4 MfdViewMeta records into heap_buf + 0x4640 for cid 56..59
//    Collision-safe: only write slot if vm.cid == 0 OR (vm.cid == r3 && vm.picker_sid == r4)!
mov.l ec_vm_rt_va,r1        // 0x0ECCD630
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt ec_bs_ret
mov.l ec_vm_off_vm,r0       // 0x4640 + 56*32 = 0x4D40
add r0,r2                   // r2 = &view_meta[56]
mov #0x38,r3                // cid = 56
mov.w ec_vm_psid0,r4        // 0x5F08 (picker_sid)
mov.w ec_vm_tsid0,r5        // 0x5F0C (title_sid)
mov #0x4,r6                 // 4 widgets (56..59)
ec_vm_lp:
mov.b @(0x00,r2),r0
extu.b r0,r0
tst r0,r0
bt ec_vm_wr
cmp/eq r3,r0
bf ec_vm_next               // occupied by another cid? skip
mov r2,r1
add #0x18,r1
mov.w @r1,r0
extu.w r0,r0
cmp/eq r4,r0
bf ec_vm_next               // user TOML defined custom cid 56..59? NEVER overwrite!
ec_vm_wr:
mov r2,r1
mov #0x8,r7
mov #0x0,r0
ec_vm_z:
mov.l r0,@r1
add #0x4,r1
dt r7
bf ec_vm_z
mov r3,r0
mov.b r0,@(0x00,r2)
mov #0x1,r0
mov.b r0,@(0x01,r2)
mov #0x10,r0                // CAP_SPECIAL
mov.b r0,@(0x02,r2)
mov r5,r0
mov.w r0,@(0x04,r2)         // title_sid
mov #0x1,r0
mov.l r0,@(0x0C,r2)         // max_val = 1
mov.l ec_vm_wlo,r0
mov.l r0,@(0x10,r2)
mov.l ec_vm_whi,r0
mov.l r0,@(0x14,r2)
mov r2,r1
add #0x18,r1
mov r4,r0
mov.w r0,@r1                // picker_sid (+0x18)
ec_vm_next:
add #0x20,r2
add #0x1,r3
add #0x1,r4
add #0x1,r5
dt r6
bf ec_vm_lp
ec_bs_ret:
rts
nop

.align 2
ec_clear_vmeta:
mov.l ec_vm_rt_va,r1
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt ec_cv_ret
mov.l ec_vm_off_vm,r0       // 0x4D40
add r0,r2
mov.w ec_vm_psid0,r4        // 0x5F08
mov #0x4,r6
ec_cv_lp:
mov r2,r1
add #0x18,r1
mov.w @r1,r0
extu.w r0,r0
cmp/eq r4,r0
bf ec_cv_nx
mov #0x0,r0
mov.b r0,@(0x00,r2)         // clear vm.cid
ec_cv_nx:
add #0x20,r2
add #0x1,r4
dt r6
bf ec_cv_lp
ec_cv_ret:
rts
nop

.align 2
ec_vm_psid0:
.word 0x5F08
ec_vm_tsid0:
.word 0x5F0C
.align 4
ec_vm_srect_va:
.long 0x0A00B6C0
ec_vm_ustr_va:
.long 0x09FFE680            // 0x09FE6A60 + 0x5F08 * 4
ec_vm_slist_va:
.long ec_vm_str_tbl
ec_vm_rt_va:
.long 0x0ECCD630
ec_vm_off_vm:
.long 0x00004D40            // 0x4640 + 56 * 32
ec_vm_wlo:
.long 0x80000001
ec_vm_whi:
.long 0x7FFFFFFF

.align 4
ec_vm_str_tbl:
.long ec_str_pk56
.long ec_str_pk57
.long ec_str_pk58
.long ec_str_pk59
.long ec_str_t56
.long ec_str_t57
.long ec_str_t58
.long ec_str_t59

// ===========================================================================
// 3. Sheet Lifecycle Hooks (chained via saved_hooks[3..5])
// ===========================================================================
// [3] ecu_sheet_open_hook (0x09EFD214 -> saved_hooks[3] @ 0x0A00B67C)
//     0x09EFD214 is the sheet-level OPEN callback (0x091E314C, fires once per sheet open with r5==4).
.align 2
ecu_sheet_open_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov r5,r0
cmp/eq #0x4,r0              // HMS sheet OPEN event?
bf ec_so_chain
mov.l ec_lc_st_va,r1
mov #0x0,r0
mov.l r0,@(0x10,r1)         // inner_active = 0
mov.l ec_lc_mmain_va,r2
mov #0x1,r0
mov.l r0,@r2                // mfd_main_on = 1
bsr ec_clr_slot_rects
nop
ec_so_chain:
mov.l @(0x10,r15),r4
mov.l @(0x0C,r15),r5
mov.l @(0x08,r15),r6
mov.l @(0x04,r15),r7
mov.l ec_lc_sav3_va,r1      // saved_hooks[3]
mov.l @r1,r1
tst r1,r1
bt ec_so_ret
jsr @r1
nop
ec_so_ret:
lds.l @r15+,PR
add #0x10,r15
rts
nop

// [4] ecu_main_msg_hook (0x09EFD424 -> saved_hooks[4] @ 0x0A00B680)
.align 2
ecu_main_msg_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15

mov.l ec_lc_st_va,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ec_mm_chain

// Sync mfd_main_on with HMS_getActiveScreen() == 0x01A02711; clear inner_active on overlay!
mov.l ec_lc_gscr_va,r1
jsr @r1
nop
mov #0x0,r3
tst r0,r0
bt ec_mm_set_on
mov.l @r0,r0
mov.l ec_lc_mid_va,r1       // 0x01A02711
cmp/eq r1,r0
bf ec_mm_set_on
mov #0x1,r3
ec_mm_set_on:
mov.l ec_lc_mmain_va,r1
mov.l r3,@r1
tst r3,r3
bf ec_mm_beep
mov.l ec_lc_st_va,r1
mov #0x0,r0
mov.l r0,@(0x10,r1)         // overlay/camera active -> clear inner_active!
add #0x40,r1
mov.l r0,@(0x2C,r1)         // overlay/camera active -> clear touch_captured!

ec_mm_beep:
mov.l ec_lc_bp_va,r1        // beep_pend (0x0A00B738)
mov.l @r1,r0
tst r0,r0
bt ec_mm_iinv
mov #0x0,r0
mov.l r0,@r1
mov.l ec_lc_beep_va,r1      // 0x08A83BA8
jsr @r1
nop

ec_mm_iinv:
mov.l ec_lc_iinv_va,r1      // inval_inner_pend (0x0A00BA84)
mov.l @r1,r0
tst r0,r0
bt ec_mm_chain
mov #0x0,r0
mov.l r0,@r1
mov.l ec_lc_iw_va,r1        // inner_widget (0x0A00B660)
mov.l @r1,r4
tst r4,r4
bt ec_mm_chain
mov.l ec_lc_inv_va,r1       // 0x08A9A520
jsr @r1
nop

ec_mm_chain:
mov.l @(0x10,r15),r4
mov.l @(0x0C,r15),r5
mov.l @(0x08,r15),r6
mov.l @(0x04,r15),r7
mov.l ec_lc_sav4_va,r1      // saved_hooks[4]
mov.l @r1,r1
tst r1,r1
bt ec_mm_ret
jsr @r1
nop
ec_mm_ret:
lds.l @r15+,PR
add #0x10,r15
rts
nop

// [5] ecu_main_close_hook (0x09EFD1FC -> saved_hooks[5] @ 0x0A00B684)
.align 2
ecu_main_close_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov.l ec_lc_st_va,r1
mov #0x0,r0
mov.l r0,@(0x10,r1)         // inner_active = 0
mov.l ec_lc_mmain_va,r2
mov.l r0,@r2                // mfd_main_on = 0
bsr ec_clr_slot_rects
nop
mov.l @(0x10,r15),r4
mov.l @(0x0C,r15),r5
mov.l @(0x08,r15),r6
mov.l @(0x04,r15),r7
mov.l ec_lc_sav5_va,r1      // saved_hooks[5]
mov.l @r1,r1
tst r1,r1
bt ec_mc_ret
jsr @r1
nop
ec_mc_ret:
lds.l @r15+,PR
add #0x10,r15
rts
nop

.align 4
ec_lc_st_va:
.long 0x0A00B500
ec_lc_iw_va:
.long 0x0A00B660
ec_lc_mmain_va:
.long 0x0A00B668
ec_lc_sav3_va:
.long 0x0A00B67C
ec_lc_sav4_va:
.long 0x0A00B680
ec_lc_sav5_va:
.long 0x0A00B684
ec_lc_bp_va:
.long 0x0A00B738
ec_lc_iinv_va:
.long 0x0A00BA84
ec_lc_gscr_va:
.long 0x08AAAA18
ec_lc_mid_va:
.long 0x01A02711
ec_lc_beep_va:
.long 0x08A83BA8
ec_lc_inv_va:
.long 0x08A9A520


// ===========================================================================
// 5. Unified Touch & Physical D-pad / Rotary Focus Hooks
// ===========================================================================
// 5a. ec_hit_test_widget(r4=tx, r5=ty_td)
//     Scans cached slot_rects[0..6] (ECU_STATE + 0x1C0).
//     If (tx, ty_td) hits an interactive button inside any visible ECU widget
//     (cid 56..59, dy >= 40 so title header passes through to stock Picker!),
//     returns r0 = global ctrl_idx (0..11), r1 = cid (56..59), r2 = local btn_idx.
//     Otherwise returns r0 = -1. Clobbers r0..r7.
.align 2
ec_hit_test_widget:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l ec_ht_srect_va,r1     // ECU_STATE + 0x1C0
mov #0x7,r7
ec_htw_slp:
mov.l @(0x04,r1),r6         // r6 = cid (preserve across mov.w r0 loads!)
mov #0x38,r2
cmp/hs r2,r6
bf ec_htw_snx
mov #0x3B,r2
cmp/hi r2,r6
bt ec_htw_snx
mov.w @(0x08,r1),r0
exts.w r0,r2
mov r4,r8
sub r2,r8                   // r8 = dx
cmp/pz r8
bf ec_htw_snx
mov.w @(0x0C,r1),r0
exts.w r0,r2                // r2 = ww
cmp/ge r2,r8
bt ec_htw_snx
mov.w @(0x0A,r1),r0
exts.w r0,r3
mov r5,r9
sub r3,r9                   // r9 = dy
mov #0x28,r3                // dy < 40 -> title bar -> pass through to Picker!
cmp/ge r3,r9
bf ec_htw_snx
mov.w @(0x0E,r1),r0
exts.w r0,r3
cmp/ge r3,r9
bt ec_htw_snx

// Inside widget body (r6=cid, r2=ww, r8=dx, r9=dy)
mov r6,r0
add #-0x38,r0
shll2 r0
shll2 r0
mov.l ec_ht_wdesc_va,r3
add r0,r3                   // r3 = &ec_w_desc_tbl[cid-56]
mov.l @(0x00,r3),r7         // btn_count
mov.w ec_ht_w300,r0
cmp/gt r0,r2
bt ec_htw_big
mov.l @(0x08,r3),r1         // sm_rects_ptr
bra ec_htw_blp0
nop
ec_htw_big:
mov.l @(0x0C,r3),r1         // big_rects_ptr
ec_htw_blp0:
mov #0x0,r2                 // local btn_idx
ec_htw_blp:
cmp/hs r7,r2
bt ec_htw_miss
mov.w @(0x00,r1),r0
exts.w r0,r5                // r5 = bx
cmp/ge r5,r8                // dx >= bx?
bf ec_htw_bnx
mov.w @(0x04,r1),r0
exts.w r0,r4
add r5,r4                   // r4 = bx + bw
cmp/ge r4,r8                // dx >= bx + bw?
bt ec_htw_bnx
mov.w @(0x02,r1),r0
exts.w r0,r5                // r5 = by
cmp/ge r5,r9                // dy >= by?
bf ec_htw_bnx
mov.w @(0x06,r1),r0
exts.w r0,r4
add r5,r4                   // r4 = by + bh
cmp/ge r4,r9                // dy >= by + bh?
bt ec_htw_bnx
// HIT! Return r0 = ctrl_base + btn_idx, r1 = cid, r2 = btn_idx
mov.l @(0x04,r3),r0         // ctrl_base
add r2,r0                   // global ctrl_idx (0..11)
mov r6,r1                   // cid (56..59)
mov.l @r15+,r9
rts
mov.l @r15+,r8

ec_htw_bnx:
add #0x8,r1
bra ec_htw_blp
add #0x1,r2

ec_htw_snx:
add #0x10,r1
dt r7
bf ec_htw_slp
ec_htw_miss:
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #-0x1,r0

.align 2
ec_ht_w300:
.word 0x012C
.align 4
ec_ht_srect_va:
.long 0x0A00B6C0
ec_ht_wdesc_va:
.long ec_w_desc_tbl

// 5b. ecu_ctrl_touch_hook(r4=state, r5=tx, r6=ty_bu) @ 0x08338C30 (IOM_Sw task)
//     Single-pass hit-test: resolves (ctrl_idx, cid, btn_idx) once on PUSH and queues
//     directly (ZERO re-hit-test 20 ms later!). Chains saved_hooks[6] (MFD_UI / stock)!
.align 2
ecu_ctrl_touch_hook:
mov.l ec_th_st_va,r1        // ECU_STATE
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ec_th_pass_top
mov.l ec_th_mmain_va,r2     // 0x0A00B668
mov.l @(0x00,r2),r0         // mfd_main_on?
tst r0,r0
bt ec_th_pass_top
add #0x40,r1                // r1 = ECU_STATE + 0x40 (pending=+0x20, ctrl=+0x24, cid=+0x28, cap=+0x2C)

// state: 0=PUSH, 1=REPEAT, 2=RELEASE
mov r4,r0
tst r0,r0
bt ec_th_push
cmp/eq #0x2,r0
bt ec_th_rel
mov.l @(0x2C,r1),r0         // REPEAT: consume if captured
tst r0,r0
bt ec_th_pass_top
rts
mov #0x0,r0

ec_th_rel:
mov.l @(0x2C,r1),r0
tst r0,r0
bt ec_th_pass_top
mov #0x0,r0
mov.l r0,@(0x2C,r1)         // touch_captured = 0
rts
mov #0x0,r0

ec_th_pass_top:
bra ec_th_pass
nop

ec_th_push:
// Guard: strictly require HMS_getActiveScreen() == 0x01A02711!
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
sts.l PR,@-r15
mov.l ec_th_getscr_va,r1    // 0x08AAAA18
jsr @r1
nop
mov r0,r3
lds.l @r15+,PR
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
tst r3,r3
bt ec_th_pass_top
mov.l @r3,r0
mov.l ec_th_main_id,r3      // 0x01A02711
cmp/eq r3,r0
bf ec_th_pass_top

// Clear stale touch_captured & inner D-pad focus on any fresh PUSH on MFD Main
mov.l ec_th_st_va,r7
mov r7,r1
add #0x40,r1
mov #0x0,r0
mov.l r0,@(0x2C,r1)         // touch_captured = 0
mov.l @(0x10,r7),r0         // was inner_active != 0?
tst r0,r0
bt ec_th_chk_widgets
mov #0x0,r0
mov.l r0,@(0x10,r7)         // inner_active = 0
mov.l @(0x0C,r7),r0
add #0x1,r0
mov.l r0,@(0x0C,r7)         // bump ecu_state_rev
mov.l ec_th_iinv_va,r7      // 0x0A00BA84 (inval_inner_pend)
mov #0x1,r0
mov.l r0,@r7

ec_th_chk_widgets:
// Top bar (y_bu >= 420) & Footer (y_bu < 56) ALWAYS chain to MFD_UI / stock!
mov.w ec_th_y420,r0
cmp/hs r0,r6
bt ec_th_pass
mov #0x38,r0                // 56
cmp/hs r0,r6
bf ec_th_pass
// Only test widgets if ECU Control Widgets == ON and at least one ECU widget is visible
mov.l ec_th_pen_va,r0
mov.l @r0,r0
tst r0,r0
bt ec_th_pass
mov.l ec_th_vis_va,r0       // 0x0A00B730 (ecu_widgets_visible)
mov.l @r0,r0
tst r0,r0
bt ec_th_pass

// Single-pass hit-test: returns r0=ctrl_idx (-1 if miss), r1=cid, r2=local btn_idx!
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
sts.l PR,@-r15
mov r5,r4                   // tx
mov r6,r5                   // ty_bu
bsr ec_hit_test_widget
nop
mov r0,r7                   // r7 = ctrl_idx (0..11) or -1
mov r1,r3                   // r3 = cid (56..59)
mov r2,r0                   // r0 = local btn_idx
lds.l @r15+,PR
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
cmp/pz r7
bf ec_th_pass               // Not on a button (title/empty/regular gauge) -> chain!

// Hit! Store resolved (ctrl_idx, cid, btn_idx) atomically & consume touch!
mov.l ec_th_tbtn_va,r1      // 0x0A00B6BC (touch_btn)
mov.l r0,@r1
mov.l ec_th_st_va,r1
add #0x40,r1
mov.l r7,@(0x24,r1)         // touch_ctrl_idx (+0x64)
mov.l r3,@(0x28,r1)         // touch_cid (+0x68)
mov #0x1,r0
mov.l r0,@(0x2C,r1)         // touch_captured (+0x6C) = 1
mov.l r0,@(0x20,r1)         // touch_pending (+0x60) = 1
mov.l ec_th_bpend_va,r2     // 0x0A00B738 (beep_pend)
mov.l r0,@r2
// Notify MFD_UI (if present) via typed ctrl_cmd(5) to clear any active Bank Focus ring!
mov.l ec_th_mfui_va,r1      // 0x0A0AEC00
mov.l @(0x00,r1),r0
mov.l ec_th_mfui_mag,r2     // "MFUI"
cmp/eq r2,r0
bf ec_th_hit_ret
mov.l @(0x04,r1),r0
mov.l ec_th_abi_v2,r2       // 0x00020000
cmp/eq r2,r0
bf ec_th_hit_ret
mov.l @(0x14,r1),r1         // mfd_ui_ctrl_cmd
tst r1,r1
bt ec_th_hit_ret
sts.l PR,@-r15
mov #0x5,r4                 // UI_CMD_CLEAR_BANK_FOCUS
mov #0x0,r5
mov #0x0,r6
jsr @r1
nop
lds.l @r15+,PR
ec_th_hit_ret:
rts
mov #0x0,r0

ec_th_pass:
mov.l ec_th_sav6_va,r1      // saved_hooks[6] @ 0x0A00B688 (MFD_UI ui_touch_hook / stock)
mov.l @r1,r1
jmp @r1
nop

.align 2
ec_th_y420:
.word 0x01A4
.align 4
ec_th_st_va:
.long 0x0A00B500
ec_th_mfui_va:
.long 0x0A0AEC00
ec_th_mfui_mag:
.long 0x4955464D            // "MFUI"
ec_th_abi_v2:
.long 0x00020000
ec_th_pen_va:
.long 0x0A00B664
ec_th_mmain_va:
.long 0x0A00B668
ec_th_sav6_va:
.long 0x0A00B688
ec_th_tbtn_va:
.long 0x0A00B6BC
ec_th_iinv_va:
.long 0x0A00BA84
ec_th_vis_va:
.long 0x0A00B730
ec_th_bpend_va:
.long 0x0A00B738
ec_th_getscr_va:
.long 0x08AAAA18
ec_th_main_id:
.long 0x01A02711

// 5c. ecu_ctrl_sw_hook(r4=raw_msg, r5=out_evt) @ 0x0914C664 (HMI_menu task)
//     Owns ONLY Inner ECU Control Focus Mode (cid 56..59); chains saved_hooks[7] (MFD_UI / stock)!
.align 2
ecu_ctrl_sw_hook:
mov.l ec_sw_st_top,r1
mov.l @(0x04,r1),r0         // installed?
tst r0,r0
bt ec_sw_pass_near
mov.l ec_sw_mmain_top,r2
mov.l @(0x00,r2),r0         // mfd_main_on?
tst r0,r0
bt ec_sw_pass_near

// Strictly require HMS_getActiveScreen() == 0x01A02711!
mov.l r4,@-r15
mov.l r5,@-r15
sts.l PR,@-r15
mov.l ec_sw_top_gscr,r1     // 0x08AAAA18
jsr @r1
nop
mov r0,r3
lds.l @r15+,PR
mov.l @r15+,r5
mov.l @r15+,r4
tst r3,r3
bt ec_sw_pass_near
mov.l @r3,r0
mov.l ec_sw_top_mid,r3      // 0x01A02711
cmp/eq r3,r0
bf ec_sw_pass_near
mov.l ec_sw_st_top,r1

mov.w @(0x0A,r4),r0         // u16 event_id @ +0x0A (0x4A38=btn, 0x4A39=encoder)
extu.w r0,r2
mov.l ec_sw_ev_enc_top,r0   // 0x4A39 (rotary)
cmp/eq r0,r2
bt ec_sw_enc_jmp
mov.l ec_sw_ev_sw_top,r0    // 0x4A38 (button/D-pad)
cmp/eq r0,r2
bf ec_sw_pass_near

// Swallow paired REPEAT/RELEASE of eat_rel_key (e.g. BACK exiting inner ECU focus)!
mov.l ec_sw_eat_top,r2      // 0x0A00B754 (eat_rel_key)
mov.l @(0x00,r2),r0
tst r0,r0
bt ec_sw_chk_inner_p2
mov.l @(0x10,r4),r3         // state (0=PUSH, 1=REPEAT, 2=RELEASE)
tst r3,r3
bt ec_sw_clr_eat
mov.l @(0x0C,r4),r6         // key_code
cmp/eq r0,r6
bf ec_sw_chk_inner_p2
mov r3,r0
cmp/eq #0x2,r0              // RELEASE clears eat_rel_key
bf ec_sw_eat_ret0
mov #0x0,r0
mov.l r0,@(0x00,r2)
ec_sw_eat_ret0:
rts
mov #0x0,r0
ec_sw_clr_eat:
mov #0x0,r0
mov.l r0,@(0x00,r2)

ec_sw_chk_inner_p2:
// Priority 1: Inner ECU Control Focus Mode (inner_active == 1)?
mov.l @(0x10,r1),r0
tst r0,r0
bf ec_sw_inner_btn_jmp

// Priority 2: ENTER on an active focused ECU widget (cid 56..59) enters inner focus!
mov.l @(0x0C,r4),r2         // key_code
mov.l ec_sw_kent_top,r0     // 0x01020000 (ENTER)
cmp/eq r0,r2
bt ec_sw_in_block_focus_near
bra ec_sw_pass_near
nop

ec_sw_in_block_focus_near:
bra ec_sw_in_block_focus
nop
ec_sw_enc_jmp:
bra ec_sw_chk_inner_enc
nop
ec_sw_pass_near:
bra ec_sw_pass
nop
ec_sw_inner_btn_jmp:
bra ec_sw_inner_btn
nop

.align 4
ec_sw_st_top:
.long 0x0A00B500
ec_sw_mmain_top:
.long 0x0A00B668
ec_sw_eat_top:
.long 0x0A00B754
ec_sw_ev_sw_top:
.long 0x00004A38
ec_sw_ev_enc_top:
.long 0x00004A39
ec_sw_kent_top:
.long 0x01020000
ec_sw_top_gscr:
.long 0x08AAAA18
ec_sw_top_mid:
.long 0x01A02711

// Handle 0x4A39 physical rotary encoder ONLY in Inner ECU Focus Mode!
ec_sw_chk_inner_enc:
mov.l @(0x10,r1),r0         // inner_active?
tst r0,r0
bt ec_sw_pass_near
mov.l @(0x0C,r4),r0
mov.l ec_sw_enc_menu,r2     // 0x01040000
cmp/eq r2,r0
bf ec_sw_pass_near
mov.l @(0x10,r4),r0         // 1=CW, 2=CCW
cmp/eq #0x1,r0
bt ec_sw_enc_nx
cmp/eq #0x2,r0
bf ec_sw_pass_near
bra ec_sw_in_prev
nop
ec_sw_enc_nx:
bra ec_sw_in_next
nop

ec_sw_pass_near2:
bra ec_sw_pass
nop

// --- In Stock Widget Focus Mode (*(u32*)0x0A170CF8 != 0, inner_active == 0) ---
ec_sw_in_block_focus:
// Intercept ONLY ENTER (0x01020000) when HMS_getFocusedWidget() is an ECU widget!
mov.l @(0x0C,r4),r2
mov.l ec_sw_key_ent,r0      // 0x01020000
cmp/eq r0,r2
bf ec_sw_pass_near2
// Check focused widget handle against slot_rects[0..6]
mov.l r4,@-r15
mov.l r5,@-r15
sts.l PR,@-r15
mov.l ec_sw_gfoc_va,r1      // 0x08A99660
jsr @r1
nop
mov r0,r6                   // r6 = focused widget handle
lds.l @r15+,PR
mov.l @r15+,r5
mov.l @r15+,r4
tst r6,r6
bt ec_sw_pass_near2
mov.l ec_sw_srect_va,r2     // ECU_STATE + 0x1C0
mov #0x0,r3                 // slot idx = 0..6
ec_sw_fslp:
mov.l @(0x00,r2),r0         // widget_ptr
cmp/eq r6,r0
bt ec_sw_fshit
add #0x10,r2
add #0x1,r3
mov #0x7,r0
cmp/hs r0,r3
bf ec_sw_fslp
bra ec_sw_pass_near2
nop
ec_sw_fshit:
mov.l @(0x04,r2),r7         // cid
mov #0x38,r0
cmp/hs r0,r7
bf ec_sw_pass_near2
mov #0x3B,r0
cmp/hi r0,r7
bt ec_sw_pass_near2
// Bug #4 fix: if ECU Control Widgets == OFF (0x0A00B664 == 0), pass ENTER to stock Picker!
mov.l ec_sw_pen_va,r0
mov.l @r0,r0
tst r0,r0
bt ec_sw_pass_near2
// Focused widget IS an active ECU Control Widget!
mov.l @(0x10,r4),r0         // act on PUSH (state == 0), swallow RELEASE
tst r0,r0
bt ec_sw_bf_push
rts
mov #0x0,r0
ec_sw_bf_push:
mov.l ec_sw_st_va,r1
mov #0x1,r0
mov.l r0,@(0x10,r1)         // inner_active = 1
mov.l r3,@(0x14,r1)         // inner_slot = r3
mov.l r7,@(0x18,r1)         // inner_cid = r7
mov.l ec_sw_iw_va,r2        // inner_widget (+0x160)
mov.l r6,@r2
// Default inner_btn = 0 (for Engine Map cid 56, preselect active_map - 1 if 1..5!)
mov #0x0,r0
mov #0x38,r2
cmp/eq r2,r7
bf ec_sw_set_ib
mov.l ec_sw_amap_va,r2      // active_map (+0x94)
mov.l @r2,r2
cmp/pl r2
bf ec_sw_set_ib
mov #0x5,r3
cmp/hi r3,r2
bt ec_sw_set_ib
add #-0x1,r2
mov r2,r0
ec_sw_set_ib:
mov.l r0,@(0x24,r1)         // inner_btn
// Bump ecu_state_rev, play stock HMI beep & invalidate widget immediately!
mov.l @(0x0C,r1),r0
add #0x1,r0
mov.l r0,@(0x0C,r1)
sts.l PR,@-r15
mov.l r6,@-r15
mov.l ec_sw_beep_va,r2      // 0x08A83BA8
jsr @r2
nop
mov.l @r15+,r4
mov.l ec_sw_inval_va,r2     // 0x08A9A520
jsr @r2
nop
lds.l @r15+,PR
rts
mov #0x0,r0

// --- Inner Control Focus Mode (inner_active == 1) ---
ec_sw_inner_btn:
mov.l @(0x0C,r4),r2         // key_code
mov.l @(0x10,r4),r3         // state (0=PUSH)
// BACK (0x01020001) exits inner control focus cleanly!
mov.l ec_sw_key_bk,r0       // 0x01020001
cmp/eq r0,r2
bt ec_sw_in_back
// ENTER (0x01020000) triggers inner_btn!
mov.l ec_sw_key_ent,r0
cmp/eq r0,r2
bt ec_sw_in_enter
// 8-way D-pad 0x01020200..0x01020207 (0=U,2=R,4=D,6=L, odd 1/3/5/7=diagonals); unknown hard keys exit & chain!
mov.l ec_sw_dpad_base,r0
mov r2,r6
sub r0,r6
mov #0x7,r0
cmp/hi r0,r6
bt ec_sw_in_unk_key
mov r6,r0
tst #0x1,r0
bf ec_sw_cons0              // diagonal D-pad in inner focus: consume cleanly
tst r3,r3                   // PUSH only
bf ec_sw_cons0
mov r6,r0
cmp/eq #0x0,r0              // UP
bt ec_sw_in_prev
cmp/eq #0x6,r0              // LEFT
bt ec_sw_in_prev
bra ec_sw_in_next
nop

ec_sw_in_unk_key:
// System hard key (MAP/AUDIO/SETTING/CAMERA/etc.): clear inner_active & pass through!
mov.l ec_sw_st_va,r1
mov #0x0,r0
mov.l r0,@(0x10,r1)         // inner_active = 0
bra ec_sw_pass
nop

// RIGHT (2) or DOWN (4) -> next
ec_sw_in_next:
mov.l ec_sw_st_va,r1
mov.l @(0x18,r1),r0         // inner_cid (56..59)
add #-0x38,r0
shll2 r0
shll2 r0
mov.l ec_sw_wdesc_va,r2
add r0,r2
mov.l @(0x00,r2),r3         // btn_count
mov.l @(0x24,r1),r0         // inner_btn
add #0x1,r0
cmp/hs r3,r0
bf ec_sw_in_stbtn
mov #0x0,r0
bra ec_sw_in_stbtn
nop

ec_sw_in_prev:
mov.l ec_sw_st_va,r1
mov.l @(0x18,r1),r0
add #-0x38,r0
shll2 r0
shll2 r0
mov.l ec_sw_wdesc_va,r2
add r0,r2
mov.l @(0x00,r2),r3         // btn_count
mov.l @(0x24,r1),r0
add #-0x1,r0
cmp/pz r0
bt ec_sw_in_stbtn
mov r3,r0
add #-0x1,r0
ec_sw_in_stbtn:
mov.l r0,@(0x24,r1)
bra ec_sw_in_inval
nop

ec_sw_in_back:
tst r3,r3
bf ec_sw_cons0
mov.l ec_sw_st_va,r1
mov #0x0,r0
mov.l r0,@(0x10,r1)         // inner_active = 0
// Arm eat_rel_key = BACK (0x01020001) so paired RELEASE never falls through to stock!
mov.l ec_sw_eat_bot,r1
mov.l r2,@r1
bra ec_sw_in_inval
nop

ec_sw_in_enter:
tst r3,r3
bf ec_sw_cons0
mov.l ec_sw_st_va,r1
mov.l @(0x18,r1),r6         // inner_cid (56..59)
mov r6,r0
add #-0x38,r0
shll2 r0
shll2 r0
mov.l ec_sw_wdesc_va,r2
add r0,r2
mov.l @(0x04,r2),r4         // ctrl_base
mov.l @(0x24,r1),r5         // inner_btn
add r5,r4                   // r4 = global ctrl_idx (0..11)
mov.l ec_sw_acid_va,r2      // ack_cid (+0xCC)
mov.l r6,@r2
mov.l ec_sw_pr_va,r2        // press_cid (+0x1B0)
mov.l r6,@(0x00,r2)
mov.l r5,@(0x04,r2)         // press_btn
mov #0x6,r0
mov.l r0,@(0x08,r2)         // press_ticks = 6 (~120 ms)
sts.l PR,@-r15
mov.l ec_sw_act_va,r2
jsr @r2
nop
lds.l @r15+,PR

ec_sw_in_inval:
mov.l ec_sw_st_va,r1
mov.l @(0x0C,r1),r0
add #0x1,r0
mov.l r0,@(0x0C,r1)         // bump ecu_state_rev
sts.l PR,@-r15
mov.l ec_sw_beep_va,r2      // 0x08A83BA8 (stock HMI beep)
jsr @r2
nop
mov.l ec_sw_iw_va,r2
mov.l @r2,r4                // inner_widget
tst r4,r4
bt ec_sw_in_pop
mov.l ec_sw_inval_va,r2
jsr @r2
nop
ec_sw_in_pop:
lds.l @r15+,PR
ec_sw_cons0:
rts
mov #0x0,r0

ec_sw_pass:
mov.l ec_sw_sav7_va,r1      // saved_hooks[7] @ 0x0A00B68C (MFD_UI ui_sw_hook / stock)
mov.l @r1,r1
jmp @r1
nop

.align 4
ec_sw_st_va:
.long 0x0A00B500
ec_sw_amap_va:
.long 0x0A00B594
ec_sw_acid_va:
.long 0x0A00B5CC
ec_sw_iw_va:
.long 0x0A00B660
ec_sw_pen_va:
.long 0x0A00B664
ec_sw_sav7_va:
.long 0x0A00B68C
ec_sw_pr_va:
.long 0x0A00B6B0
ec_sw_srect_va:
.long 0x0A00B6C0
ec_sw_eat_bot:
.long 0x0A00B754
ec_sw_gfoc_va:
.long 0x08A99660
ec_sw_inval_va:
.long 0x08A9A520
ec_sw_beep_va:
.long 0x08A83BA8
ec_sw_act_va:
.long ecu_activate_control
ec_sw_wdesc_va:
.long ec_w_desc_tbl
ec_sw_enc_menu:
.long 0x01040000
ec_sw_key_ent:
.long 0x01020000
ec_sw_key_bk:
.long 0x01020001
ec_sw_dpad_base:
.long 0x01020200

// ===========================================================================
// 6. ecu_activate_control(r4 = idx 0..11) + CAN TX Engine (CRC-16/CCITT-FALSE)
// ===========================================================================
.align 2
ecu_activate_control:
mov.l ec_ac_pen_va,r2       // 0x0A00B664 (ECU Control Widgets toggle: 0 = CAN 0x6FF TX disabled!)
mov.l @r2,r0
tst r0,r0
bf ec_ac_en_ok
rts
nop
ec_ac_en_ok:
mov.l ec_ac_state_va,r1
mov r4,r0
mov #0x0B,r2
cmp/hi r2,r0
bf ec_ac_in_rng
rts
nop
ec_ac_in_rng:

// 0..4 -> 0x40 MAP_SELECT (slot=0..4, persist=1; JK08A auto-persists stationary)
mov #0x4,r2
cmp/hi r2,r0
bt ec_ac_chk5
mov.l ec_ac_op40,r2
mov r4,r3
shll16 r3
or r3,r2
bra ec_ac_queue
mov #0x0,r3

ec_ac_chk5:
cmp/eq #0x5,r0
bf ec_ac_chk6
rts
nop

ec_ac_chk6:
cmp/eq #0x6,r0
bf ec_ac_chk7
mov.l @(0x2C,r1),r0
add #-0x1,r0
mov #-0x14,r2
cmp/gt r2,r0
bt ec_ac_lm_ok
mov r2,r0
ec_ac_lm_ok:
mov.l r0,@(0x2C,r1)
mov.l ec_ac_op41_dn,r2
bra ec_ac_queue
mov #0x0,r3

ec_ac_chk7:
cmp/eq #0x7,r0
bf ec_ac_chk8
mov.l @(0x2C,r1),r0
add #0x1,r0
mov #0x14,r2
cmp/gt r0,r2
bt ec_ac_lp_ok
mov r2,r0
ec_ac_lp_ok:
mov.l r0,@(0x2C,r1)
mov.l ec_ac_op41_up,r2
bra ec_ac_queue
mov #0x0,r3

ec_ac_chk8:
cmp/eq #0x8,r0
bf ec_ac_chk9
mov #0x0,r0
mov.l r0,@(0x2C,r1)
mov.l ec_ac_op41_rst,r2
bra ec_ac_queue
mov #0x0,r3

ec_ac_chk9:
cmp/eq #0x9,r0
bf ec_ac_chk10
mov r1,r3
add #0x40,r3
mov.l @(0x3C,r3),r0         // f8_tel_status (+0x7C)
tst #0x40,r0                // bit 6 = live Rotational Idle active (0x6F8[3] & 0x40)
bf ec_ac_ri_off
mov.l ec_ac_op42_on,r2
bra ec_ac_queue
mov #0x0,r3
ec_ac_ri_off:
mov.l ec_ac_op42_off,r2
bra ec_ac_queue
mov #0x0,r3

ec_ac_chk10:
cmp/eq #0x0A,r0
bf ec_ac_chk11
mov r1,r3
add #0x40,r3
mov.l @(0x30,r3),r0         // ecu_online (+0x70)
tst r0,r0
bf ec_ac_st_stop
mov.l ec_ac_op01,r2
bra ec_ac_queue
mov #0x0,r3
ec_ac_st_stop:
mov.l ec_ac_op02,r2
bra ec_ac_queue
mov #0x0,r3

ec_ac_chk11:
mov r1,r3
add #0x40,r3
mov.l @(0x3C,r3),r0         // f8_tel_status (+0x7C)
tst #0x10,r0
bf ec_ac_auto_off
mov.l ec_ac_op03_on,r2
bra ec_ac_queue
mov #0x0,r3
ec_ac_auto_off:
mov.l ec_ac_op03_off,r2
mov #0x0,r3

ec_ac_queue:
mov.l r2,@(0x38,r1)
mov.l r3,@(0x3C,r1)
mov #0x1,r0
mov r1,r2
add #0x40,r2
mov.l r0,@(0x10,r2)         // ack_state = 1 (SENDING...)
mov.l r0,@(0x34,r1)         // pending_cmd_flag = 1
mov.l @(0x0C,r1),r0
add #0x1,r0
mov.l r0,@(0x0C,r1)         // bump ecu_state_rev

ec_ac_ret:
rts
nop

.align 4
ec_ac_state_va:
.long 0x0A00B500
ec_ac_pen_va:
.long 0x0A00B664
ec_ac_op01:
.long 0x01000000
ec_ac_op02:
.long 0x02000000
ec_ac_op03_off:
.long 0x03000000
ec_ac_op03_on:
.long 0x03010000
ec_ac_op40:
.long 0x40000100
ec_ac_op41_dn:
.long 0x4100FF00
ec_ac_op41_up:
.long 0x41000100
ec_ac_op41_rst:
.long 0x41010000
ec_ac_op42_off:
.long 0x42000000
ec_ac_op42_on:
.long 0x42010000

.align 2
ecu_build_0x6ff:
mov r5,r0
shlr16 r0
shlr8 r0
mov.b r0,@r4
mov r5,r0
shlr16 r0
mov.b r0,@(0x1,r4)
mov r5,r0
shlr8 r0
mov.b r0,@(0x2,r4)
mov r5,r0
mov.b r0,@(0x3,r4)
mov r6,r0
shlr16 r0
shlr8 r0
mov.b r0,@(0x4,r4)
mov r6,r0
shlr16 r0
mov.b r0,@(0x5,r4)

// CRC-16/CCITT-FALSE (init=0xFFFF, poly=0x1021) over bytes 0..5
mov #-0x1,r1
shll16 r1
mov.l ec_tx_poly,r7
mov r4,r2
mov #0x6,r5
ec_crc_blp:
mov.b @r2+,r0
extu.b r0,r0
shll16 r0
shll8 r0
xor r0,r1
mov #0x8,r3
ec_crc_bit:
shll r1
bf ec_crc_nx
xor r7,r1
ec_crc_nx:
dt r3
bf ec_crc_bit
dt r5
bf ec_crc_blp

shlr16 r1
mov r1,r0
shlr8 r0
mov.b r0,@(0x6,r4)
mov r1,r0
mov.b r0,@(0x7,r4)
rts
mov r1,r0

.align 2
ecu_ensure_tx_handle:
mov.l @(0x1C,r8),r0
tst r0,r0
bf ec_etx_have
mov.l @(0x20,r8),r0
tst r0,r0
bf ec_etx_fail0

mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15

mov r8,r9
mov.w ec_tx_dcb_off,r0      // 0x00D0
add r0,r9

mov r9,r4
mov.l ec_tx_setdcb_va,r1    // 0x08B3E5A0
jsr @r1
nop
tst r0,r0
bf ec_etx_err

mov.w ec_tx_can_id,r0       // 0x06FF
mov.l r0,@(0x10,r9)

// MGR_Can_Regist(40-byte DCB by value on stack, Renesas SHC ABI)
add #-0x28,r15
mov.l @(0x00,r9),r0
mov.l r0,@(0x00,r15)
mov.l @(0x04,r9),r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r9),r0
mov.l r0,@(0x08,r15)
mov.l @(0x0C,r9),r0
mov.l r0,@(0x0C,r15)
mov.l @(0x10,r9),r0
mov.l r0,@(0x10,r15)
mov.l @(0x14,r9),r0
mov.l r0,@(0x14,r15)
mov.l @(0x18,r9),r0
mov.l r0,@(0x18,r15)
mov.l @(0x1C,r9),r0
mov.l r0,@(0x1C,r15)
mov.l @(0x20,r9),r0
mov.l r0,@(0x20,r15)
mov.l @(0x24,r9),r0
mov.l r0,@(0x24,r15)
mov.l ec_tx_regist_va,r1    // 0x08B3E600
jsr @r1
nop
add #0x28,r15
mov r0,r10
add #-0x1,r0
mov #0x3E,r1
cmp/hi r1,r0
bt ec_etx_err

mov r10,r4
mov.l ec_tx_start_va,r1     // 0x08B3EA24
jsr @r1
nop
tst r0,r0
bf ec_etx_err

mov.l r10,@(0x1C,r8)
mov r10,r0
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
nop

ec_etx_err:
// Backoff retry: wait 100 ticks (2.0 s) before retrying MGR_Can_Regist instead of permanent lockout!
mov #0x64,r0
mov.l r0,@(0x20,r8)
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
ec_etx_fail0:
rts
mov #0x0,r0

ec_etx_have:
rts
nop

.align 2
ec_tx_dcb_off:
.word 0x00D0
ec_tx_can_id:
.word 0x06FF
.align 4
ec_tx_poly:
.long 0x10210000
ec_tx_setdcb_va:
.long 0x08B3E5A0
ec_tx_regist_va:
.long 0x08B3E600
ec_tx_start_va:
.long 0x08B3EA24

// ===========================================================================
// 7. ecu_ctrl_tick_20ms() - Called from phase_c_tick in HDLMFD_Task @ 50 Hz
//    Polls CAN whenever ANY ECU widget is visible, on Page H, or awaiting ACK,
//    and publishes ecu_state_rev into EXT_INPUT_VALUE[22..25] (cid 56..59)
//    so stock 50 Hz v6_perf_redraw_hook redraws ONLY changed widgets!
// ===========================================================================
.align 2
ecu_ctrl_tick_20ms:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15

mov.l ec_tk_st_top,r8       // ECU_STATE + 0x00
mov r8,r11
add #0x40,r11               // ECU_STATE + 0x40
mov r11,r12
add #0x40,r12               // ECU_STATE + 0x80
mov.l @(0x04,r8),r0         // installed?
tst r0,r0
bt ec_tk_ret_near

mov.l ec_tk_t10_top,r1      // 0x09370340
jsr @r1
nop
mov r0,r9                   // now_tick

// Decrement tx_retry_cd (+0x20) if > 0 (allows CAN TX registration retry after 2 s)
mov.l @(0x20,r8),r0
tst r0,r0
bt ec_tk_ack_cd
add #-0x1,r0
mov.l r0,@(0x20,r8)

ec_tk_ack_cd:
// 3-second (150 ticks) auto-clear on terminal ack_state (2..9) stored at ECU_STATE + 0xA0
mov.l @(0x20,r12),r0        // ack_clear_cd (+0xA0)
tst r0,r0
bt ec_tk_pr_dec
add #-0x1,r0
mov.l r0,@(0x20,r12)
tst r0,r0
bf ec_tk_pr_dec
mov.l @(0x10,r11),r0        // only auto-clear if still in terminal state >= 2
mov #0x2,r1
cmp/hs r1,r0
bf ec_tk_pr_dec
mov #0x0,r0
mov.l r0,@(0x10,r11)        // ack_state = 0 (READY)
mov.l ec_tk_acid_va,r2
mov.l r0,@r2                // ack_cid = 0
mov.l @(0x0C,r8),r0
add #0x1,r0
mov.l r0,@(0x0C,r8)         // bump ecu_state_rev

ec_tk_pr_dec:
// Decrement button tap flash counter if active
mov.l ec_tk_pr_va,r2        // press_cid @ 0x0A00B6B0 (+8 = press_ticks)
mov.l @(0x08,r2),r0
tst r0,r0
bt ec_tk_mbs
add #-0x1,r0
mov.l r0,@(0x08,r2)
tst r0,r0
bf ec_tk_mbs
mov #0x0,r0
mov.l r0,@(0x00,r2)         // clear press_cid
mov.l @(0x0C,r8),r0
add #0x1,r0
mov.l r0,@(0x0C,r8)         // bump rev to clear tap flash

ec_tk_mbs:
mov.l @(0x2C,r12),r0        // mboxes_resolved (+0xAC)?
tst r0,r0
bf ec_tk_mbs_ok
bsr ec_resolve_mboxes
nop

ec_tk_mbs_ok:
// Single-pass touch consume: read pre-resolved (ctrl_idx, cid, btn_idx) directly (ZERO re-hit-test!)
mov.l @(0x20,r11),r0        // touch_pending (+0x60)
tst r0,r0
bt ec_tk_poll_can
mov #0x0,r0
mov.l r0,@(0x20,r11)
mov.l @(0x24,r11),r0        // r0 = ctrl_idx (0..11)
mov.l @(0x28,r11),r1        // r1 = cid (56..59)
mov.l ec_tk_tbtn_va,r2
mov.l @r2,r2                // r2 = local btn_idx
cmp/pz r0
bf ec_tk_poll_can
mov.l ec_tk_acid_va,r3
mov.l r1,@r3
mov.l ec_tk_pr_va,r3
mov.l r1,@(0x00,r3)         // press_cid
mov.l r2,@(0x04,r3)         // press_btn
mov #0x6,r4
mov.l r4,@(0x08,r3)         // press_ticks = 6
mov r0,r4
mov.l ec_tk_act_top,r1
jsr @r1
nop

ec_tk_poll_can:
// Poll CAN whenever: awaiting ACK, pending TX, OR any ECU widget visible on current page!
mov.l @(0x10,r11),r0        // ack_state
cmp/eq #0x1,r0
bt ec_tk_do_poll
mov.l @(0x34,r8),r0         // pending_cmd_flag
mov.l ec_tk_vis_va,r1       // ecu_widgets_visible
mov.l @r1,r1
or r1,r0
tst r0,r0
bt ec_tk_ret_near
bra ec_tk_do_poll
nop

ec_tk_ret_near:
bra ec_tk_ret
nop

.align 4
ec_tk_st_top:
.long 0x0A00B500
ec_tk_acid_va:
.long 0x0A00B5CC
ec_tk_pr_va:
.long 0x0A00B6B0
ec_tk_tbtn_va:
.long 0x0A00B6BC
ec_tk_vis_va:
.long 0x0A00B730
ec_tk_t10_top:
.long 0x09370340
ec_tk_act_top:
.long ecu_activate_control

ec_tk_do_poll:
add #-0x10,r15

// 1) Mailbox 0: 0x6F8 (status + ACK)
mov #0x0,r4
mov r15,r5
bsr ec_read_mb_safe
nop
tst r0,r0
bt ec_tk_f8_off
mov.l @(0x08,r15),r3
mov r9,r0
sub r3,r0
cmp/pz r0
bf ec_tk_f8_fresh
mov #0x64,r2
add r2,r2                   // 200 ticks = 2.0 s
cmp/hi r2,r0
bt ec_tk_f8_off
ec_tk_f8_fresh:
mov #0x1,r0
mov.l r0,@(0x30,r11)        // ecu_online (+0x70) = 1
mov.b @(0x00,r15),r0
extu.b r0,r0
mov.l r0,@(0x34,r11)        // f8_ver
mov.b @(0x01,r15),r0
extu.b r0,r1
shll8 r1
mov.b @(0x02,r15),r0
extu.b r0,r0
or r0,r1
mov.l r1,@(0x38,r11)        // f8_crc
mov.b @(0x03,r15),r0
extu.b r0,r0
mov.l r0,@(0x3C,r11)        // f8_tel_status
mov.b @(0x04,r15),r0
extu.b r0,r0
mov.l r0,@(0x00,r12)        // f8_overruns
mov.b @(0x05,r15),r0
extu.b r0,r0
mov.l r0,@(0x04,r12)        // f8_aborts
mov.b @(0x06,r15),r0
extu.b r0,r0
mov.l r0,@(0x08,r12)        // f8_watch_state
mov.b @(0x07,r15),r0
extu.b r0,r0
mov.l r0,@(0x0C,r12)        // f8_cmd_status
mov.l r3,@(0x10,r12)        // f8_mb_tick
bra ec_tk_f3
nop
ec_tk_f8_off:
mov #0x0,r0
mov.l r0,@(0x30,r11)
mov.l r0,@(0x3C,r11)        // clear stale f8_tel_status bits when ECU offline

ec_tk_f3:
// 2) Mailbox 1: 0x6F3[7] = active_map_index (0..4 -> 1..5)
mov #0x1,r4
mov r15,r5
bsr ec_read_mb_safe
nop
tst r0,r0
bt ec_tk_f3_off
mov.l @(0x08,r15),r3
mov r9,r0
sub r3,r0
cmp/pz r0
bf ec_tk_f3_ok
mov #0x64,r2
add r2,r2
cmp/hi r2,r0
bt ec_tk_f3_off
ec_tk_f3_ok:
mov.b @(0x07,r15),r0
extu.b r0,r0
mov #0x4,r2
cmp/hi r2,r0
bf ec_tk_f3_add
mov #0x0,r0
ec_tk_f3_add:
add #0x1,r0
mov.l r0,@(0x14,r12)        // active_map (+0x94)
bra ec_tk_f2
nop
ec_tk_f3_off:
mov #0x0,r0
mov.l r0,@(0x14,r12)

ec_tk_f2:
// 3) Mailbox 2: 0x6F2[7] = rolling_launch_phase
mov #0x2,r4
mov r15,r5
bsr ec_read_mb_safe
nop
tst r0,r0
bt ec_tk_f2_off
mov.l @(0x08,r15),r3
mov r9,r0
sub r3,r0
cmp/pz r0
bf ec_tk_f2_ok
mov #0x64,r2
add r2,r2
cmp/hi r2,r0
bt ec_tk_f2_off
ec_tk_f2_ok:
mov.b @(0x07,r15),r0
extu.b r0,r0
mov.l r0,@(0x18,r12)        // launch_phase (+0x98)
bra ec_tk_f7
nop
ec_tk_f2_off:
mov #0x0,r0
mov.l r0,@(0x18,r12)

ec_tk_f7:
// 4) Mailbox 3: 0x6F7[3] = rolling_launch_abort_reason
mov #0x3,r4
mov r15,r5
bsr ec_read_mb_safe
nop
tst r0,r0
bt ec_tk_f7_off
mov.l @(0x08,r15),r3
mov r9,r0
sub r3,r0
cmp/pz r0
bf ec_tk_f7_ok
mov #0x64,r2
add r2,r2
cmp/hi r2,r0
bt ec_tk_f7_off
ec_tk_f7_ok:
mov.b @(0x03,r15),r0
extu.b r0,r0
mov.l r0,@(0x1C,r12)        // launch_abort (+0x9C)
bra ec_tk_pop_mb
nop
ec_tk_f7_off:
mov #0x0,r0
mov.l r0,@(0x1C,r12)

ec_tk_pop_mb:
add #0x10,r15

// --- Send queued 0x6FF frame (>= 20 ms spacing) ---
mov.l @(0x34,r8),r0
tst r0,r0
bt ec_tk_chk_ack
mov.l @(0x04,r11),r0
tst r0,r0
bt ec_tk_send_now
mov.l @(0x00,r11),r1
mov r9,r0
sub r1,r0
cmp/pz r0
bf ec_tk_send_now
mov #0x2,r2
cmp/hs r2,r0
bf ec_tk_chk_ack

ec_tk_send_now:
mov #0x0,r0
mov.l r0,@(0x34,r8)
mov r12,r10
add #0x78,r10               // tx_frame[8] @ ECU_STATE + 0xF8
mov r10,r4
mov.l @(0x38,r8),r5
mov.l @(0x3C,r8),r6
mov.l ec_tk_bld_va,r1
jsr @r1
nop
mov r12,r2
add #0x40,r2                // ECU_STATE + 0xC0
mov.l r0,@(0x08,r2)         // last_tx_crc (+0xC8)
mov.l @(0x38,r8),r1
mov.l r1,@(0x08,r11)        // last_tx_w0 (+0x48)
mov.l @(0x3C,r8),r1
or r0,r1
mov.l r1,@(0x0C,r11)        // last_tx_w1 (+0x4C)
mov #0x1,r0
mov.l r0,@(0x04,r11)        // last_tx_valid (+0x44)

mov.l ec_tk_etx_va,r1
jsr @r1
nop
tst r0,r0
bt ec_tk_tx_fail

mov r0,r4
mov r10,r5
mov #0x8,r6
mov.l ec_tk_canw_va,r1      // 0x08B3EC38
jsr @r1
nop
cmp/eq #0x8,r0
bf ec_tk_tx_fail

mov.l r9,@(0x00,r11)        // last_tx_tick
mov.l r9,@(0x14,r11)        // ack_wait_tick
mov.l @(0x10,r12),r0        // f8_mb_tick
mov.l r0,@(0x18,r11)        // ack_base_mb_tick
mov.l @(0x0C,r12),r0        // f8_cmd_status
shlr2 r0
shlr2 r0
and #0x0F,r0
mov.l r0,@(0x1C,r11)        // ack_base_rej
mov #0x1,r0
mov.l r0,@(0x10,r11)        // ack_state = 1 (SENDING)
mov r12,r2
add #0x40,r2
mov.l @(0x04,r2),r0         // tx_count (+0xC4)
add #0x1,r0
mov.l r0,@(0x04,r2)
bra ec_tk_hash
nop

ec_tk_tx_fail:
mov #0x9,r0                 // ack_state = 9 (SEND FAILED)
mov.l r0,@(0x10,r11)
mov #0x4B,r0
add r0,r0                   // 150 ticks = 3 s auto-clear timer
mov.l r0,@(0x20,r12)
bra ec_tk_hash
nop

// --- Evaluate pending ACK from 0x6F8 ---
ec_tk_chk_ack:
mov.l @(0x10,r11),r0
cmp/eq #0x1,r0
bf ec_tk_hash
mov.l @(0x30,r11),r0
tst r0,r0
bt ec_tk_ack_tmo
mov.l @(0x10,r12),r1
mov.l @(0x18,r11),r2
cmp/eq r2,r1
bt ec_tk_ack_tmo
mov.l @(0x14,r11),r2
mov r1,r0
sub r2,r0
cmp/pz r0
bf ec_tk_ack_tmo

mov.l @(0x0C,r12),r1
mov r1,r0
and #0x0F,r0
mov r0,r2                   // err_code
mov r1,r0
shlr2 r0
shlr2 r0
and #0x0F,r0
mov r0,r3                   // reject_cnt
mov.l @(0x1C,r11),r4
cmp/eq r4,r3
bf ec_tk_ack_err
tst r2,r2
bf ec_tk_ack_err
mov #0x2,r0                 // ack_state = 2 (APPLIED)
mov.l r0,@(0x10,r11)
mov #0x4B,r0
add r0,r0                   // 150 ticks = 3 s auto-clear timer
mov.l r0,@(0x20,r12)
bra ec_tk_hash
nop

ec_tk_ack_err:
tst r2,r2
bf ec_tk_ae_nz
mov #0x2,r2
ec_tk_ae_nz:
mov #0x5,r0
cmp/hi r0,r2
bf ec_tk_ae_st
mov #0x2,r2
ec_tk_ae_st:
add #0x2,r2                 // 1->3..5->7
mov.l r2,@(0x10,r11)
mov #0x4B,r0
add r0,r0                   // 150 ticks = 3 s auto-clear timer
mov.l r0,@(0x20,r12)
bra ec_tk_hash
nop

ec_tk_ack_tmo:
mov.l @(0x14,r11),r1
mov r9,r0
sub r1,r0
cmp/pz r0
bf ec_tk_hash
mov #0x32,r2                // 500 ms
cmp/hi r2,r0
bf ec_tk_hash
mov #0x8,r0                 // ack_state = 8 (NO RESPONSE)
mov.l r0,@(0x10,r11)
mov #0x4B,r0
add r0,r0                   // 150 ticks = 3 s auto-clear timer
mov.l r0,@(0x20,r12)

// --- Per-widget visual hashes (cid 56..59) -> publish independently into EXT_INPUT_VALUE[22..25] ---
// CRITICAL: Do NOT feed ecu_state_rev back into the hash (prevents self-incrementing 50 Hz redraw storm).
// Only widgets whose own visible state/focus/press/ACK changed will get a new val0 token!
ec_tk_hash:
add #-0x10,r15              // sp+0..+12 = [h56, h57, h58, h59]

// h56 (cid 56: Engine Map -> active_map)
mov.l @(0x14,r12),r0        // active_map
mov #0x38,r4                // cid 56
bsr ec_mix_widget_ui
nop
mov.l r0,@(0x00,r15)        // h56

// h57 (cid 57: Launch Control -> launch_steps, launch_phase, launch_abort)
mov.l @(0x2C,r8),r0         // launch_steps
shll2 r0
mov.l @(0x18,r12),r1        // launch_phase
xor r1,r0
shll2 r0
mov.l @(0x1C,r12),r1        // launch_abort
xor r1,r0
mov #0x39,r4                // cid 57
bsr ec_mix_widget_ui
nop
mov.l r0,@(0x04,r15)        // h57

// h58 (cid 58: Rotational Idle -> live f8_tel_status bit 6)
mov.l @(0x3C,r11),r0        // f8_tel_status
and #0x40,r0
mov #0x3A,r4                // cid 58
bsr ec_mix_widget_ui
nop
mov.l r0,@(0x08,r15)        // h58

// h59 (cid 59: ECU Telemetry -> f8_tel_status, f8_ver, f8_crc, f8_overruns, f8_aborts, f8_watch_state, f8_cmd_status)
mov.l @(0x3C,r11),r0        // f8_tel_status
shll2 r0
mov.l @(0x34,r11),r1        // f8_ver
xor r1,r0
shll2 r0
mov.l @(0x38,r11),r1        // f8_crc
xor r1,r0
shll2 r0
mov.l @(0x00,r12),r1        // f8_overruns
xor r1,r0
shll2 r0
mov.l @(0x04,r12),r1        // f8_aborts
xor r1,r0
shll2 r0
mov.l @(0x08,r12),r1        // f8_watch_state
xor r1,r0
shll2 r0
mov.l @(0x0C,r12),r1        // f8_cmd_status
xor r1,r0
mov #0x3B,r4                // cid 59
bsr ec_mix_widget_ui
nop
mov.l r0,@(0x0C,r15)        // h59

// Combine h56..h59 -> bump ecu_state_rev ONLY when combined UI hash genuinely changed
mov.l @(0x00,r15),r0
shll2 r0
mov.l @(0x04,r15),r1
xor r1,r0
shll2 r0
mov.l @(0x08,r15),r1
xor r1,r0
shll2 r0
mov.l @(0x0C,r15),r1
xor r1,r0
mov.l @(0x28,r12),r2        // prev_ui_hash (+0xA8)
cmp/eq r2,r0
bt ec_tk_pub_ext
mov.l r0,@(0x28,r12)
mov.l @(0x0C,r8),r1
add #0x1,r1
mov.l r1,@(0x0C,r8)         // bump ecu_state_rev once per real state change

ec_tk_pub_ext:
// Publish {mode=2, val0=h[k], val1=0} independently into EXT_INPUT_VALUE[22..25] (cid 56..59)
mov.l ec_tk_extp_va,r1      // 0x0ECCDB18
mov.l @r1,r1
tst r1,r1
bt ec_tk_pop_ret
mov.w ec_tk_ext_off,r0      // (56 - 34) * 12 = 264 = 0x0108
add r0,r1
mov #0x2,r2                 // mode = 2 (valid)
mov #0x0,r4
mov r15,r6
mov #0x4,r5
ec_tk_pex_lp:
mov.l @r6+,r3               // val0 = per-widget visual hash h[k]
mov.l r3,@(0x04,r1)
mov.l r4,@(0x08,r1)
mov.l r2,@(0x00,r1)
add #0x0C,r1
dt r5
bf ec_tk_pex_lp

ec_tk_pop_ret:
add #0x10,r15
ec_tk_ret:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
nop

// Helper: mix common & per-cid UI state (online, enabled, ACK, press flash, inner focus) into r0
// Inputs: r0=seed hash, r4=cid (56..59), r8=ECU_STATE, r11=ECU_STATE+0x40. Clobbers r1..r3.
.align 2
ec_mix_widget_ui:
shll2 r0
mov.l @(0x30,r11),r1        // ecu_online
xor r1,r0
shll2 r0
mov.l ec_tk_pen_bot,r2      // ecu_widgets_en (0x0A00B664)
mov.l @r2,r1
xor r1,r0
shll2 r0
// Mix ack_state ONLY if ack_cid == cid
mov.l ec_tk_acid_bot,r2     // ack_cid (0x0A00B5CC)
mov.l @r2,r1
cmp/eq r4,r1
bf ec_mx_no_ack
mov.l @(0x10,r11),r1        // ack_state
xor r1,r0
ec_mx_no_ack:
shll2 r0
// Mix (press_btn + 1) ONLY if press_cid == cid
mov.l ec_tk_pr_bot,r2       // press_cid/press_btn (0x0A00B6B0)
mov.l @(0x00,r2),r1
cmp/eq r4,r1
bf ec_mx_no_pr
mov.l @(0x04,r2),r1
add #0x1,r1
xor r1,r0
ec_mx_no_pr:
shll2 r0
// Mix (inner_btn + 1) ONLY if inner_active != 0 && inner_cid == cid
mov.l @(0x10,r8),r1         // inner_active
tst r1,r1
bt ec_mx_done
mov.l @(0x18,r8),r1         // inner_cid
cmp/eq r4,r1
bf ec_mx_done
mov.l @(0x24,r8),r1         // inner_btn
add #0x1,r1
xor r1,r0
ec_mx_done:
// Guarantee non-zero distinct token per cid (XOR with cid)
xor r4,r0
rts
nop

// --- Resolve 4 MFS1 mailboxes [0x6F8, 0x6F3, 0x6F2, 0x6F7] ---
.align 2
ec_resolve_mboxes:
mov.l ec_rm_mfs1_va,r1      // 0x0ECCD560
mov.l @(0x00,r1),r0
mov.l ec_rm_mfs1_mag,r2
cmp/eq r2,r0
bf ec_rm_ret
mov r1,r2
add #-0x4,r2
mov.l @r2,r7
tst r7,r7
bt ec_rm_ret
mov #0x20,r0
cmp/hi r0,r7
bf ec_rm_cnt_ok
mov #0x20,r7
ec_rm_cnt_ok:
mov r1,r2
add #0x4C,r2
mov.l @r2,r0
tst r0,r0
bt ec_rm_ret

mov.l ec_rm_ids_va,r4
mov r8,r5
mov.w ec_rm_dst_off,r0      // 0x00B0
add r0,r5
mov #0x4,r6
ec_rm_out:
mov.w @r4+,r0
extu.w r0,r2
mov #0x0,r0
mov.l r0,@r5
mov.l ec_rm_mfs1_va,r1
add #0x60,r1
mov #0x0,r3
ec_rm_in:
cmp/hs r7,r3
bt ec_rm_next
mov.w @r1+,r0
extu.w r0,r0
cmp/eq r2,r0
bf ec_rm_step
mov.l ec_rm_mfs1_va,r1
add #0x4C,r1
mov.l @r1,r1
mov r3,r0
shll2 r0
mov r0,r2
shll2 r0
shll r0
shll r2
add r2,r0                   // r3 * 40
add r0,r1
mov.l r1,@r5
bra ec_rm_next
nop
ec_rm_step:
bra ec_rm_in
add #0x1,r3
ec_rm_next:
add #0x4,r5
dt r6
bf ec_rm_out
mov #0x1,r0
mov.l r0,@(0x2C,r12)        // mboxes_resolved = 1
ec_rm_ret:
rts
nop

.align 2
ec_read_mb_safe:
mov r4,r0
shll2 r0
mov.w ec_rm_dst_off,r1
add r1,r0
mov.l @(r0,r8),r1
tst r1,r1
bt ec_rmb_fail
mov #0x4,r6
ec_rmb_try:
mov.l @(0x20,r1),r2
tst r2,r2
bt ec_rmb_fail
mov r2,r0
and #0x1,r0
shll2 r0
shll2 r0
mov r1,r3
add r0,r3
mov.l @(0x00,r3),r0
mov.l r0,@(0x00,r5)
mov.l @(0x04,r3),r0
mov.l r0,@(0x04,r5)
mov.l @(0x08,r3),r0
mov.l r0,@(0x08,r5)
mov.l @(0x20,r1),r0
cmp/eq r2,r0
bt ec_rmb_ok
dt r6
bf ec_rmb_try
ec_rmb_fail:
rts
mov #0x0,r0
ec_rmb_ok:
rts
mov #0x1,r0

.align 2
ec_rm_dst_off:
.word 0x00B0
ec_tk_ext_off:
.word 0x0108                // (56 - 34) * 12 = 264
.align 4
ec_tk_bld_va:
.long ecu_build_0x6ff
ec_tk_etx_va:
.long ecu_ensure_tx_handle
ec_tk_canw_va:
.long 0x08B3EC38
ec_tk_extp_va:
.long 0x0ECCDB18
ec_tk_pen_bot:
.long 0x0A00B664
ec_tk_pr_bot:
.long 0x0A00B6B0
ec_tk_acid_bot:
.long 0x0A00B5CC
ec_rm_mfs1_va:
.long 0x0ECCD560
ec_rm_mfs1_mag:
.long 0x3153464D
ec_rm_ids_va:
.long ec_can_ids_tbl

.align 2
ec_can_ids_tbl:
.word 0x06F8
.word 0x06F3
.word 0x06F2
.word 0x06F7

// ===========================================================================
// 8. Formatting & OEM GDI Drawing Helpers (HMI_menu task, zero FPU)
// ===========================================================================
.align 2
ec_init_ctx:
sts.l PR,@-r15
mov.l r8,@-r15
mov r4,r8
mov.l ec_ic_fui,r5          // 0x80000002
mov.l ec_ic_sfnt,r1         // 0x0800A090
jsr @r1
nop
mov r8,r4
mov.l ec_ic_ftbl,r1         // *(u32*)0x09FE6958
mov.l @r1,r5
mov.l ec_ic_sftbl,r1        // 0x0800A14C
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l ec_ic_a1dc,r1         // 0x0800A1DC
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l ec_ic_a05c,r1         // 0x0800A05C
jsr @r1
nop
mov r8,r4
mov #0x40,r5
mov.l ec_ic_75e4,r1         // 0x080075E4
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l ec_ic_a498,r1         // 0x0800A498
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l ec_ic_a19c,r1         // 0x0800A19C
jsr @r1
nop
mov r8,r4
mov.l ec_ic_bgd,r5
mov.l ec_ic_bgn,r6
mov.l ec_ic_sbg,r1          // 0x091F9EAC
jsr @r1
nop
mov r8,r4
mov.l ec_ic_c364v,r5        // 0x7E1F
mov.l ec_ic_c364,r1         // 0x0800C364
jsr @r1
nop
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

.align 4
ec_ic_fui:
.long 0x80000002
ec_ic_sfnt:
.long 0x0800A090
ec_ic_ftbl:
.long 0x09FE6958
ec_ic_sftbl:
.long 0x0800A14C
ec_ic_a1dc:
.long 0x0800A1DC
ec_ic_a05c:
.long 0x0800A05C
ec_ic_75e4:
.long 0x080075E4
ec_ic_a498:
.long 0x0800A498
ec_ic_a19c:
.long 0x0800A19C
ec_ic_bgd:
.long 0x00101010
ec_ic_bgn:
.long 0x00080808
ec_ic_sbg:
.long 0x091F9EAC
ec_ic_c364v:
.long 0x00007E1F
ec_ic_c364:
.long 0x0800C364

.align 2
ec_strcpy:
mov.b @r4+,r0
mov.b r0,@r5
tst r0,r0
bt ec_sc_done
bra ec_strcpy
add #0x1,r5
ec_sc_done:
rts
mov r5,r0

.align 2
ec_fmt_u8_dec:
extu.b r4,r1
mov #0x0,r2
mov #0x0,r3
mov #0x64,r6
ec_fd_h:
cmp/hs r6,r1
bf ec_fd_h_dn
sub r6,r1
bra ec_fd_h
add #0x1,r3
ec_fd_h_dn:
tst r3,r3
bt ec_fd_t
mov r3,r0
add #0x30,r0
mov.b r0,@r5
add #0x1,r5
mov #0x1,r2
ec_fd_t:
mov #0x0,r3
mov #0x0A,r6
ec_fd_tl:
cmp/hs r6,r1
bf ec_fd_t_dn
sub r6,r1
bra ec_fd_tl
add #0x1,r3
ec_fd_t_dn:
mov r3,r0
or r2,r0
tst r0,r0
bt ec_fd_o
mov r3,r0
add #0x30,r0
mov.b r0,@r5
add #0x1,r5
ec_fd_o:
mov r1,r0
add #0x30,r0
mov.b r0,@r5
add #0x1,r5
mov #0x0,r0
mov.b r0,@r5
rts
mov r5,r0

// ec_fill_rect(r4=x0, r5=y0, r6=x1, r7=y1) using gc=r8, ox=r9, oy=r10
// Preserves XGL_FILL (0x2000) across L0/L1/L2 fills so stock vector gauges never break!
.align 2
ec_fill_rect:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov r8,r4
mov.w ec_dr_x2000,r5        // 0x2000 (XGL_FILL)
mov.l ec_dr_isen_va,r1      // 0x080056EC
jsr @r1
nop
mov.l r0,@-r15              // sp+0 = was_fill_en
tst r0,r0
bf ec_fr_draw
mov r8,r4
mov.w ec_dr_x2000,r5
mov.l ec_dr_en_va,r1        // 0x080075E4
jsr @r1
nop
ec_fr_draw:
mov.l @(0x14,r15),r4        // x0
mov.l @(0x10,r15),r5        // y0
mov.l @(0x0C,r15),r6        // x1
mov.l @(0x08,r15),r7        // y1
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
mov.l ec_dr_rect_va,r1
jsr @r1
nop
add #0x10,r15
mov.l @r15+,r0              // was_fill_en
tst r0,r0
bf ec_fr_done
mov r8,r4
mov.w ec_dr_x2000,r5
mov.l ec_dr_dis_va,r1       // 0x08007938
jsr @r1
nop
ec_fr_done:
lds.l @r15+,PR
add #0x10,r15
rts
nop

.align 2
ec_set_col:
sts.l PR,@-r15
mov r4,r5
mov r4,r6
mov r8,r4
mov.l ec_dr_scol_va,r1
jsr @r1
nop
lds.l @r15+,PR
rts
nop

.align 2
ec_set_fsize:
sts.l PR,@-r15
mov r4,r5
mov r4,r6
mov r8,r4
mov.l ec_dr_sfsz_va,r1
jsr @r1
nop
lds.l @r15+,PR
rts
nop

// ec_draw_txt(r4=x, r5=y, r6=w, r7=h, stack[0]=cstr, stack[4]=align)
.align 2
ec_draw_txt:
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
mov.l ec_dr_dtxt_va,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

// ec_draw_img(r4=x, r5=y, r6=img_id) using gc=r8, ox=r9, oy=r10
.align 2
ec_draw_img:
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
mov.l ec_dr_dimg_va,r1
jsr @r1
nop
add #0x10,r15
lds.l @r15+,PR
rts
nop

// ec_draw_oem_btn(r4=x, r5=y, r6=w, r7=highlight_mode)
// Draws 100% native 08IT 3-part bevel button sprites from CLUSTER1.RCL (h=47, w=50+14*N):
//   highlight_mode == 0 (Normal):  0x022000B1 (25x47) + 0x022000B2 (14x47)*N + 0x022000B3 (25x47)
//   highlight_mode == 1 (Focused): 0x022001E6 (25x47) + 0x022001E7 (14x47)*N + 0x022001E8 (25x47)
//   highlight_mode == 2 (Pressed): 0x02200216 (25x47) + 0x02200217 (14x47)*N + 0x02200218 (25x47)
// Verified present with exact 25x47 / 14x47 / 25x47 dimensions in both COLOR0 and COLOR3.
.align 2
ec_draw_oem_btn:
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r4,r12                  // x0
mov r5,r13                  // y0
mov r4,r14
add r6,r14
add #-0x19,r14              // x_right_cap = x0 + w - 25

// Select native 3-part sprite base from highlight_mode (r7)
mov r7,r0
cmp/eq #0x1,r0
bt ec_dob_use_foc
cmp/eq #0x2,r0
bt ec_dob_use_prs
mov.l ec_dob_nrm_id,r11     // 0x022000B1 (Normal)
bra ec_dob_blit
nop
ec_dob_use_foc:
mov.l ec_dob_foc_id,r11     // 0x022001E6 (Exact 25x47 sibling OEM Focused sprite from 0x098F44A0!)
bra ec_dob_blit
nop
ec_dob_use_prs:
mov.l ec_dob_prs_id,r11     // 0x02200216 (Exact 25x47 sibling OEM Pressed sprite from 0x098F44A0!)

ec_dob_blit:
mov r12,r4
mov r13,r5
mov r11,r6
bsr ec_draw_img
nop
mov r12,r0
add #0x19,r0
mov r0,r12
add #0x1,r11                // mid tile (+1)
ec_dob_clp:
cmp/ge r14,r12
bt ec_dob_right
mov r12,r4
mov r13,r5
mov r11,r6
bsr ec_draw_img
nop
bra ec_dob_clp
add #0x0E,r12

ec_dob_right:
add #0x1,r11                // right cap (+2)
mov r14,r4
mov r13,r5
mov r11,r6
bsr ec_draw_img
nop

ec_dob_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
rts
nop

// Helper: compute highlight_mode (0/1/2) for (r4=cid, r5=local_btn_idx, r6=widget)
// Returns r0 = 2 if brief touch press active, 1 if inner D-pad focused on THIS widget+btn, else 0!
.align 2
ec_btn_hl_mode:
mov.l ec_hl_pr_va,r1        // press_cid @ 0x0A00B6B0
mov.l @(0x08,r1),r0         // press_ticks
tst r0,r0
bt ec_hl_chk_in
mov.l @(0x00,r1),r0         // press_cid
cmp/eq r4,r0
bf ec_hl_chk_in
mov.l @(0x04,r1),r0         // press_btn
cmp/eq r5,r0
bf ec_hl_chk_in
rts
mov #0x2,r0
ec_hl_chk_in:
mov.l ec_hl_st_va,r1
mov.l @(0x10,r1),r0         // inner_active?
tst r0,r0
bt ec_hl_0
mov.l ec_hl_iw_va,r2        // inner_widget
mov.l @r2,r0
cmp/eq r6,r0
bf ec_hl_0
mov.l @(0x24,r1),r0         // inner_btn
cmp/eq r5,r0
bf ec_hl_0
rts
mov #0x1,r0
ec_hl_0:
rts
mov #0x0,r0

// Helper: resolve ACK status string ptr (r0) and color (r1) for ack_state (r4=0..9)
.align 2
ec_ack_str_col:
mov r4,r0
mov #0x9,r2
cmp/hi r2,r0
bf ec_asc_ok
mov #0x0,r0
mov #0x0,r4                 // clamp r4 as well so color matches "READY" (silver)!
ec_asc_ok:
shll2 r0
mov.l ec_asc_stbl,r2
mov.l @(r0,r2),r3           // r3 = string ptr (preserve across color check!)
// Color: 0=silver, 1=steel-blue, 2=white, 3..9=crimson red
mov r4,r0
tst r0,r0
bt ec_asc_silv
cmp/eq #0x1,r0
bt ec_asc_blu
cmp/eq #0x2,r0
bt ec_asc_wht
mov.l ec_asc_red,r1
rts
mov r3,r0
ec_asc_silv:
mov.l ec_asc_slv,r1
rts
mov r3,r0
ec_asc_blu:
mov.l ec_asc_blc,r1
rts
mov r3,r0
ec_asc_wht:
mov.l ec_asc_whc,r1
rts
mov r3,r0

.align 4
.align 2
ec_dr_x2000:
.word 0x2000
.align 4
ec_dr_isen_va:
.long 0x080056EC
ec_dr_en_va:
.long 0x080075E4
ec_dr_dis_va:
.long 0x08007938
ec_dr_rect_va:
.long 0x08014BDC
ec_dr_scol_va:
.long 0x091F9E3C
ec_dr_sfsz_va:
.long 0x0800A0EC
ec_dr_dtxt_va:
.long 0x091F9EC4
ec_dr_dimg_va:
.long 0x091F9CE0
ec_dob_nrm_id:
.long 0x022000B1
ec_dob_foc_id:
.long 0x022001E6
ec_dob_prs_id:
.long 0x02200216
ec_hl_st_va:
.long 0x0A00B500
ec_hl_iw_va:
.long 0x0A00B660
ec_hl_pr_va:
.long 0x0A00B6B0
ec_asc_stbl:
.long ec_ack_str_tbl
ec_asc_slv:
.long 0x00969696
ec_asc_blc:
.long 0x007BAED6
ec_asc_whc:
.long 0x00DEDEE7
ec_asc_red:
.long 0x00F70000


// ===========================================================================
// 10. Modular ECU Control Widget L0 / L1 / L2 Hooks (cid 56..59)
// ===========================================================================
// Helper: check if widget (r4) has cid in 56..59. Returns r0 = cid (56..59) or 0.
.align 2
ec_widget_ecu_cid:
sts.l PR,@-r15
mov #0x0,r5
mov.l ec_wl_gprop_va,r1     // 0x08A9BA9C (get_prop(widget, 0) = cid)
jsr @r1
nop
lds.l @r15+,PR
mov #0x38,r1
cmp/hs r1,r0
bf ec_wec_0
mov #0x3B,r1
cmp/hi r1,r0
bt ec_wec_0
rts
nop
ec_wec_0:
rts
mov #0x0,r0

// 10a. ecu_w_l0_hook(r4=widget, r5=gc, r6=s16 x, r7=s16 y) @ 0x09990D3C
.align 2
ecu_w_l0_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
bsr ec_widget_ecu_cid
nop
tst r0,r0
bf ec_l0_ours
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l ec_wl_sav0_va,r1      // saved_hooks[0] (MFDM v6_pb_l0_hook)
mov.l @r1,r1
jmp @r1
nop

ec_l0_ours:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l @(0x20,r15),r11       // widget
mov.l @(0x1C,r15),r8        // gc
mov.l @(0x18,r15),r9        // x
exts.w r9,r9
mov.l @(0x14,r15),r10       // y
exts.w r10,r10
add #-0x40,r15
add #-0x40,r15              // 0..15 out, 16..19 w/h, 24..127 ctx_save

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l ec_wl_sctx_va,r1
jsr @r1
nop
mov r8,r4
bsr ec_init_ctx
nop
mov r11,r4
mov r15,r5
add #0x10,r5
mov r15,r6
add #0x12,r6
mov.l ec_wl_gsz_va,r1       // 0x08A982CC
jsr @r1
nop
// Opaque non-chroma pitch-black L0 backdrop (#080808 -> RGB565 0x0841)
mov.l ec_wl_blk,r4
bsr ec_set_col
nop
mov #0x4,r4
mov #0x4,r5
mov.w @(0x10,r15),r0
exts.w r0,r6
add #-0x4,r6
mov.w @(0x12,r15),r0
exts.w r0,r7
add #-0x4,r7
bsr ec_fill_rect
nop

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l ec_wl_rctx_va,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
add #0x10,r15
rts
nop

// 10b. ecu_w_l1_hook(r4=widget, r5=gc, r6=s16 x, r7=s16 y) @ 0x09990D40
//      Draws opaque #080808 interior + stock glossy bezel (0x00800001 Big / 0x0080000D Small)
//      + factory GT-R widget title (21x21 @ y+15, centered)!
.align 2
ecu_w_l1_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
bsr ec_widget_ecu_cid
nop
tst r0,r0
bf ec_l1_ours
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l ec_wl_sav1_va,r1      // saved_hooks[1] (MFDM v6_pb_l1_hook)
mov.l @r1,r1
jmp @r1
nop

ec_l1_ours:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov r0,r12                  // cid (56..59)
mov.l @(0x24,r15),r11       // widget
mov.l @(0x20,r15),r8        // gc
mov.l @(0x1C,r15),r9        // x
exts.w r9,r9
mov.l @(0x18,r15),r10       // y
exts.w r10,r10
add #-0x40,r15
add #-0x40,r15

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l ec_wl_sctx_va,r1
jsr @r1
nop
mov r8,r4
bsr ec_init_ctx
nop
mov r11,r4
mov r15,r5
add #0x10,r5
mov r15,r6
add #0x12,r6
mov.l ec_wl_gsz_va,r1
jsr @r1
nop

// 1. Opaque #080808 interior
mov.l ec_wl_blk,r4
bsr ec_set_col
nop
mov #0x4,r4
mov #0x4,r5
mov.w @(0x10,r15),r0
exts.w r0,r6
add #-0x4,r6
mov.w @(0x12,r15),r0
exts.w r0,r7
add #-0x4,r7
bsr ec_fill_rect
nop

// 2. Stock glossy GT-R bezel (Big 0x00800001 if w > 300, else Small 0x0080000D)
mov.w @(0x10,r15),r0
exts.w r0,r2                // w
mov.w ec_wl_w300,r1
cmp/gt r1,r2
bt ec_l1_bzb
mov.l ec_wl_bz_sm,r6        // 0x0080000D
bra ec_l1_bzd
nop
ec_l1_bzb:
mov.l ec_wl_bz_big,r6       // 0x00800001
ec_l1_bzd:
mov #0x0,r4
mov #0x0,r5
bsr ec_draw_img
nop

// 3. Factory GT-R title (21x21 @ y+15, color #CECECE, centered across w-20)
mov #0x15,r4                // 21 px
bsr ec_set_fsize
nop
mov.l ec_wl_ttl_c,r4        // 0x00CECECE
bsr ec_set_col
nop
// Select Small vs Big title string for cid 56..59
mov.w @(0x10,r15),r0
exts.w r0,r2
mov.w ec_wl_w300,r1
cmp/gt r1,r2
bt ec_l1_tbig
mov.l ec_wl_tsm_tbl,r1
bra ec_l1_tdr
nop
ec_l1_tbig:
mov.l ec_wl_tbig_tbl,r1
ec_l1_tdr:
mov r12,r0
add #-0x38,r0
shll2 r0
mov.l @(r0,r1),r0           // title cstr ptr
mov.l r0,@(0x00,r15)
mov #0x22,r0                // center H+V
mov.l r0,@(0x04,r15)
mov #0x0A,r4                // x + 10
mov #0x0F,r5                // y + 15
mov.w @(0x10,r15),r0
exts.w r0,r6
add #-0x14,r6               // w - 20
mov #0x15,r7                // h = 21
bsr ec_draw_txt
nop

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l ec_wl_rctx_va,r1
jsr @r1
nop
add #0x40,r15
add #0x40,r15
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
add #0x10,r15
rts
nop

.align 2
ec_wl_w300:
.word 0x012C
.align 4
ec_wl_gprop_va:
.long 0x08A9BA9C
ec_wl_sav0_va:
.long 0x0A00B670            // saved_hooks[0]
ec_wl_sav1_va:
.long 0x0A00B674            // saved_hooks[1]
ec_wl_sctx_va:
.long 0x091F9C08
ec_wl_rctx_va:
.long 0x091F9C68
ec_wl_gsz_va:
.long 0x08A982CC
ec_wl_blk:
.long 0x00080808
ec_wl_bz_sm:
.long 0x0080000D
ec_wl_bz_big:
.long 0x00800001
ec_wl_ttl_c:
.long 0x00CECECE
ec_wl_tsm_tbl:
.long ec_tsm_ptrs
ec_wl_tbig_tbl:
.long ec_tbig_ptrs

.align 4
ec_tsm_ptrs:
.long ec_str_t56
.long ec_str_t57
.long ec_str_t58
.long ec_str_t59
ec_tbig_ptrs:
.long ec_str_t56
.long ec_str_tb57
.long ec_str_tb58
.long ec_str_t59

// 10c. ecu_w_l2_hook(r4=widget, r5=gc, r6=s16 x, r7=s16 y) @ 0x09990D44
//      - Caches widget's exact screen rect in slot_rects[s] for pixel-exact touch & D-pad!
//      - Renders live OEM controls (Small 260x182 or Big 522x366) for cid 56..59!
//      - Draws exact stock D-pad focus frame (0x00800007 Big / 0x0080000C Small) ONLY when
//        HMS_getFocusedWidget() == widget && HMS_getPressedWidget() != widget!
.align 2
ecu_w_l2_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
bsr ec_widget_ecu_cid
nop
tst r0,r0
bf ec_l2_ours
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l ec_l2_sav2_va,r1      // saved_hooks[2] (MFDM v6_pb_l2_hook)
mov.l @r1,r1
jmp @r1
nop

ec_l2_ours:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
mov r0,r12                  // r12 = cid (56..59)
mov.l @(0x2C,r15),r11       // r11 = widget
mov.l @(0x28,r15),r8        // r8 = gc
mov.l @(0x24,r15),r9        // r9 = x (top-down)
exts.w r9,r9
mov.l @(0x20,r15),r10       // r10 = y (top-down)
exts.w r10,r10
add #-0x40,r15
add #-0x40,r15              // 0..15 out, 16..19 w/h, 20 is_big, 24..127 ctx_save

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l ec_l2_sctx_va,r1
jsr @r1
nop
mov r8,r4
bsr ec_init_ctx
nop
mov r11,r4
mov r15,r5
add #0x10,r5
mov r15,r6
add #0x12,r6
mov.l ec_l2_gsz_va,r1
jsr @r1
nop

// Determine is_big (w > 300) -> r13 (0 or 1), store at @(0x14,r15)
mov.w @(0x10,r15),r0
exts.w r0,r2
mov.w ec_l2_w300,r1
cmp/gt r1,r2
movt r13
mov.l r13,@(0x14,r15)

// Cache widget's exact screen rect in slot_rects[0..6] (matched by widget_ptr in 0x0C821DB0)
mov.l ec_l2_wtbl_va,r1      // 0x0C821DB0 (7 x 12 B)
mov #0x0,r3
ec_l2_fsl:
mov.l @r1,r0
cmp/eq r11,r0
bt ec_l2_cslot
add #0x0C,r1
add #0x1,r3
mov #0x7,r0
cmp/hs r0,r3
bf ec_l2_fsl
bra ec_l2_disp
nop
ec_l2_cslot:
shll2 r3
shll2 r3                    // slot * 16
mov.l ec_l2_srect_va,r1     // ECU_STATE + 0x1C0
add r3,r1
mov.l r11,@(0x00,r1)        // widget_ptr
mov.l r12,@(0x04,r1)        // cid
mov r9,r0
mov.w r0,@(0x08,r1)         // x
mov r10,r0
mov.w r0,@(0x0A,r1)         // y
mov.w @(0x10,r15),r0
mov.w r0,@(0x0C,r1)         // w
mov.w @(0x12,r15),r0
mov.w r0,@(0x0E,r1)         // h
mov.l ec_l2_vis_va,r1       // ecu_widgets_visible = 1
mov #0x1,r0
mov.l r0,@r1

ec_l2_disp:
mov.l ec_l2_st_va,r14       // r14 = ECU_STATE
// Bug #4 fix: if ECU Control Widgets == OFF (0x0A00B664 == 0), draw clean dimmed disabled card!
mov.l ec_l2_pen_va,r1
mov.l @r1,r0
tst r0,r0
bf ec_l2_en_ok
mov.l ec_l2_fndis,r1
bra ec_l2_callw
nop
ec_l2_en_ok:
mov r12,r0
cmp/eq #0x38,r0
bt ec_l2_do56
cmp/eq #0x39,r0
bt ec_l2_do57
cmp/eq #0x3A,r0
bt ec_l2_do58
mov.l ec_l2_fn59,r1
bra ec_l2_callw
nop
ec_l2_do56:
mov.l ec_l2_fn56,r1
bra ec_l2_callw
nop
ec_l2_do57:
mov.l ec_l2_fn57,r1
bra ec_l2_callw
nop
ec_l2_do58:
mov.l ec_l2_fn58,r1
ec_l2_callw:
jsr @r1
nop

// Draw exact stock D-pad / Edit-mode focus frame (0x00800007 Big / 0x0080000C Small)
// matching FUN_091efcc0: focused==widget && pressed!=widget!
mov.l ec_l2_gfoc_va,r1      // 0x08A99660
jsr @r1
nop
cmp/eq r11,r0
bf ec_l2_done
mov.l ec_l2_gprs_va,r1      // 0x08A958DC
jsr @r1
nop
cmp/eq r11,r0
bt ec_l2_done
mov.l ec_l2_foc_big,r6      // 0x00800007
tst r13,r13                 // is_big?
bf ec_l2_fdr
add #0x5,r6                 // 0x0080000C (Small focus frame)
ec_l2_fdr:
mov #0x0,r4
mov #0x0,r5
bsr ec_draw_img
nop

ec_l2_done:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l ec_l2_rctx_va,r1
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
add #0x10,r15
rts
nop

.align 2
ec_l2_w300:
.word 0x012C
.align 4
ec_l2_st_va:
.long 0x0A00B500
ec_l2_pen_va:
.long 0x0A00B664
ec_l2_sav2_va:
.long 0x0A00B678            // saved_hooks[2]
ec_l2_srect_va:
.long 0x0A00B6C0
ec_l2_vis_va:
.long 0x0A00B730
ec_l2_wtbl_va:
.long 0x0C821DB0
ec_l2_sctx_va:
.long 0x091F9C08
ec_l2_rctx_va:
.long 0x091F9C68
ec_l2_gsz_va:
.long 0x08A982CC
ec_l2_gfoc_va:
.long 0x08A99660
ec_l2_gprs_va:
.long 0x08A958DC
ec_l2_foc_big:
.long 0x00800007
ec_l2_fn56:
.long ec_draw_w56_map
ec_l2_fn57:
.long ec_draw_w57_launch
ec_l2_fn58:
.long ec_draw_w58_rotidle
ec_l2_fn59:
.long ec_draw_w59_telem
ec_l2_fndis:
.long ec_draw_w_disabled

// --- 11e. Disabled card renderer when ECU Control Widgets == OFF (0x0A00B664 == 0) ---
.align 2
ec_draw_w_disabled:
sts.l PR,@-r15
add #-0x10,r15
mov.l ec_wd_col_m,r4        // #787878 muted silver
bsr ec_set_col
nop
mov.l ec_wd_sdis,r0         // "DISABLED"
mov.l r0,@(0x00,r15)
mov #0x22,r0                // center H+V
mov.l r0,@(0x04,r15)
tst r13,r13
bf ec_wd_big
// Small (260x182): "DISABLED" 22 px @ (10, 102, 240, 28) + "GT-R MFD Settings" 15 px @ (10, 66, 240, 20)
mov #0x16,r4
bsr ec_set_fsize
nop
mov #0x0A,r4
mov #0x66,r5                // y + 102
mov.w ec_wd_240,r6
mov #0x1C,r7
bsr ec_draw_txt
nop
mov.l ec_wd_col_d,r4        // #5C5C5C dark silver
bsr ec_set_col
nop
mov #0x0F,r4                // 15 px
bsr ec_set_fsize
nop
mov.l ec_wd_hsm,r0          // "GT-R MFD Settings"
mov.l r0,@(0x00,r15)
mov #0x0A,r4
mov #0x42,r5                // y + 66
mov.w ec_wd_240,r6
mov #0x14,r7
bsr ec_draw_txt
nop
bra ec_wd_ret
nop
ec_wd_big:
// Big (522x366): "DISABLED" 32 px @ (20, 206, 482, 40) + "Enable in Settings > Other > GT-R MFD" 20 px @ (20, 152, 482, 26)
mov #0x20,r4
bsr ec_set_fsize
nop
mov #0x14,r4
mov.w ec_wd_y206,r5
mov.w ec_wd_482,r6
mov #0x28,r7
bsr ec_draw_txt
nop
mov.l ec_wd_col_d,r4
bsr ec_set_col
nop
mov #0x14,r4                // 20 px
bsr ec_set_fsize
nop
mov.l ec_wd_hbg,r0          // "Enable in Settings > Other > GT-R MFD"
mov.l r0,@(0x00,r15)
mov #0x14,r4
mov.w ec_wd_y152,r5
mov.w ec_wd_482,r6
mov #0x1A,r7
bsr ec_draw_txt
nop
ec_wd_ret:
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ec_wd_240:
.word 0x00F0
ec_wd_482:
.word 0x01E2
ec_wd_y206:
.word 0x00CE
ec_wd_y152:
.word 0x0098
.align 4
ec_wd_col_m:
.long 0x00787878
ec_wd_col_d:
.long 0x005C5C5C
ec_wd_sdis:
.long ec_str_ack_6
ec_wd_hsm:
.long ec_str_dis_sm
ec_wd_hbg:
.long ec_str_dis_bg

// ===========================================================================
// 11. Four Modular Widget L2 Renderers (r8=gc, r9=wx, r10=wy, r11=widget,
//     r12=cid, r13=is_big, r14=ECU_STATE)
// ===========================================================================

// --- 11a. cid 56: ENGINE MAP (5x GT-R carbon circles) ---
.align 2
ec_draw_w56_map:
sts.l PR,@-r15
add #-0x10,r15              // sp+0..7 ec_draw_txt args, sp+8 rects_ptr, sp+12 btn_idx

// 1. Status line: if Small & ack_cid==56 & ack_state!=0 show ACK; else ACTIVE MAP / OFFLINE
mov.l ec_w56_acid_va,r1
mov.l @r1,r2                // ack_cid
mov r14,r3
add #0x50,r3
mov.l @r3,r4                // ack_state
tst r13,r13
bf ec_w56_st_norm           // Big has dedicated bottom ACK line!
cmp/eq r12,r2
bf ec_w56_st_norm
tst r4,r4
bt ec_w56_st_norm
bsr ec_ack_str_col          // r0=str, r1=col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
bra ec_w56_st_draw
nop

ec_w56_st_norm:
// Build "ACTIVE: MAP N" or "ECU OFFLINE" in txt_buf (ECU_STATE + 0x100)
mov.l ec_w56_txt_va,r5
mov.l ec_w56_amap_va,r1
mov.l @r1,r2                // active_map (0..5)
tst r2,r2
bt ec_w56_st_off
mov.l ec_w56_sact,r4        // "ACTIVE: MAP "
bsr ec_strcpy
nop
mov r0,r5
mov r2,r4
bsr ec_fmt_u8_dec
nop
mov.l ec_w56_wht,r4
bra ec_w56_st_sc
nop
ec_w56_st_off:
mov.l ec_w56_soff,r4        // "ECU OFFLINE"
bsr ec_strcpy
nop
mov.l ec_w56_slv,r4
ec_w56_st_sc:
bsr ec_set_col
nop
mov.l ec_w56_txt_va,r0
mov.l r0,@(0x00,r15)

ec_w56_st_draw:
tst r13,r13
bt ec_w56_st_sm
mov #0x1A,r4                // Big: 26 px @ (20, 290, 482, 30) [TOP in bottom-up Y]
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov.w ec_w56_y290,r5
mov.l ec_w56_482,r6
mov #0x1E,r7
bsr ec_draw_txt
nop
bra ec_w56_circles
nop
ec_w56_st_sm:
mov #0x10,r4                // Small: 16 px @ (10, 42, 240, 18) [just above bottom title]
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x0A,r4
mov #0x2A,r5
mov.w ec_w56_240,r6
mov #0x12,r7
bsr ec_draw_txt
nop

ec_w56_circles:
// Pick rect table (Small vs Big)
tst r13,r13
bt ec_w56_rsm
mov.l ec_w56_rbig,r0
bra ec_w56_rst
nop
ec_w56_rsm:
mov.l ec_w56_rsm_va,r0
ec_w56_rst:
mov.l r0,@(0x08,r15)        // rects_ptr
mov #0x0,r0
mov.l r0,@(0x0C,r15)        // btn_idx = 0..4

ec_w56_clp:
mov.l @(0x0C,r15),r5        // btn_idx (0..4)
mov r12,r4                  // cid = 56
mov r11,r6                  // widget
bsr ec_btn_hl_mode          // r0 = 0/1/2
nop
mov r0,r2                   // r2 = hl_mode
mov.l ec_w56_amap_va,r1
mov.l @r1,r3                // active_map (1..5)
mov.l @(0x0C,r15),r5
add #0x1,r5                 // map_num = 1..5
// Sprite priority: hl_mode!=0 -> 0x0080001A (amber focused), else active -> 0x0080001D (red ring), else 0x0080001C!
tst r2,r2
bf ec_w56_c_foc
cmp/eq r5,r3
bt ec_w56_c_act
mov.l ec_w56_img_nrm,r6     // 0x0080001C
bra ec_w56_c_blit
nop
ec_w56_c_act:
mov.l ec_w56_img_act,r6     // 0x0080001D
bra ec_w56_c_blit
nop
ec_w56_c_foc:
mov.l ec_w56_img_foc,r6     // 0x0080001A
ec_w56_c_blit:
mov.l @(0x08,r15),r1        // rect = rects_ptr + btn_idx * 8
mov.l @(0x0C,r15),r0
shll2 r0
shll r0
add r0,r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
bsr ec_draw_img
nop
// Draw digit "1".."5" (24 px, centered inside 43x43)
mov #0x18,r4
bsr ec_set_fsize
nop
mov.l ec_w56_wht,r4
bsr ec_set_col
nop
mov.l @(0x0C,r15),r0
shll2 r0
mov.l ec_w56_digs,r1
mov.l @(r0,r1),r0           // "1".."5"
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r15),r1
mov.l @(0x0C,r15),r0
shll2 r0
shll r0
add r0,r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
mov #0x2B,r6                // 43
mov #0x2B,r7                // 43
bsr ec_draw_txt
nop
mov.l @(0x0C,r15),r0
add #0x1,r0
mov.l r0,@(0x0C,r15)
cmp/eq #0x5,r0
bf ec_w56_clp

// 3. Big mode only: lower ACK feedback line @ (20, 74, 482, 26)
tst r13,r13
bt ec_w56_ret
mov #0x14,r4                // 20 px
bsr ec_set_fsize
nop
mov r14,r3
add #0x50,r3
mov.l @r3,r4                // ack_state
mov.l ec_w56_acid_va,r1
mov.l @r1,r2
cmp/eq r12,r2
bt ec_w56_ack_go
mov #0x0,r4                 // READY
ec_w56_ack_go:
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov #0x4A,r5                // y + 74
mov.l ec_w56_482,r6
mov #0x1A,r7
bsr ec_draw_txt
nop

ec_w56_ret:
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ec_w56_240:
.word 0x00F0
ec_w56_y290:
.word 0x0122                // 290 (TOP in Big bottom-up Y)
.align 4
ec_w56_482:
.long 0x000001E2
ec_w56_amap_va:
.long 0x0A00B594
ec_w56_acid_va:
.long 0x0A00B5CC
ec_w56_txt_va:
.long 0x0A00B600
ec_w56_rsm_va:
.long ec_btns_56_sm
ec_w56_rbig:
.long ec_btns_56_big
ec_w56_img_nrm:
.long 0x0080001C
ec_w56_img_act:
.long 0x0080001D
ec_w56_img_foc:
.long 0x0080001A
ec_w56_wht:
.long 0x00DEDEE7
ec_w56_slv:
.long 0x00969696
ec_w56_sact:
.long ec_str_act_map
ec_w56_soff:
.long ec_str_offline
ec_w56_digs:
.long ec_dig_ptrs

// --- 11b. cid 57: LAUNCH CONTROL (status + offset + RPM - / RPM + / RESET) ---
.align 2
ec_draw_w57_launch:
sts.l PR,@-r15
add #-0x10,r15

// Build phase + offset string in txt_buf (0x0A00B600)
mov.l ec_w57_txt_va,r5
mov.l ec_w57_lph_va,r1
mov.l @r1,r0                // launch_phase (0=IDLE, 1=ACTIVE, 2=COOLDOWN)
cmp/eq #0x1,r0
bt ec_w57_ph_act
cmp/eq #0x2,r0
bt ec_w57_ph_cld
mov.l ec_w57_sidle,r4
mov.l ec_w57_wht,r7
bra ec_w57_ph_cp
nop
ec_w57_ph_act:
mov.l ec_w57_sactv,r4
mov.l ec_w57_red,r7
bra ec_w57_ph_cp
nop
ec_w57_ph_cld:
mov.l ec_w57_scld,r4
mov.l ec_w57_blu,r7
ec_w57_ph_cp:
mov.l r7,@(0x0C,r15)        // save phase color
bsr ec_strcpy
nop
mov r0,r5
// Append "  +N" or "  -N" (launch_steps @ +0x2C)
mov #0x20,r0
mov.b r0,@r5
add #0x1,r5
mov.b r0,@r5
add #0x1,r5
mov.l @(0x2C,r14),r4        // launch_steps
cmp/pz r4
bt ec_w57_pos
mov #0x2D,r0                // '-'
mov.b r0,@r5
add #0x1,r5
neg r4,r4
bra ec_w57_fnum
nop
ec_w57_pos:
mov #0x2B,r0                // '+'
mov.b r0,@r5
add #0x1,r5
ec_w57_fnum:
bsr ec_fmt_u8_dec
nop

// Draw status line (Small: override with ACK if ack_cid==57 & ack_state!=0; Big: large status)
mov.l ec_w57_acid_va,r1
mov.l @r1,r2
mov r14,r3
add #0x50,r3
mov.l @r3,r4
tst r13,r13
bf ec_w57_st_big
cmp/eq r12,r2
bf ec_w57_st_sm_n
tst r4,r4
bt ec_w57_st_sm_n
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
bra ec_w57_st_sm_dr
nop
ec_w57_st_sm_n:
mov.l @(0x0C,r15),r4
bsr ec_set_col
nop
mov.l ec_w57_txt_va,r0
mov.l r0,@(0x00,r15)
ec_w57_st_sm_dr:
mov #0x11,r4                // 17 px
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x0A,r4
mov #0x28,r5
mov.w ec_w57_240,r6
mov #0x14,r7
bsr ec_draw_txt
nop
mov.l ec_w57_rsm,r0
bra ec_w57_btns
nop

ec_w57_st_big:
mov.l @(0x0C,r15),r4
bsr ec_set_col
nop
mov #0x1E,r4                // 30 px @ y+272 (TOP in Big bottom-up Y)
bsr ec_set_fsize
nop
mov.l ec_w57_txt_va,r0
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov.w ec_w57_y272,r5
mov.w ec_w57_482,r6
mov #0x24,r7
bsr ec_draw_txt
nop
mov.l ec_w57_rbig,r0

ec_w57_btns:
mov.l r0,@(0x08,r15)        // rects_ptr
mov #0x0,r0
mov.l r0,@(0x0C,r15)        // btn_idx = 0..2
ec_w57_blp:
mov.l @(0x0C,r15),r5
mov r12,r4
mov r11,r6
bsr ec_btn_hl_mode
nop
mov r0,r7
mov.l @(0x08,r15),r1
mov.l @(0x0C,r15),r0
shll2 r0
shll r0
add r0,r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
mov.w @(0x04,r1),r0
exts.w r0,r6
bsr ec_draw_oem_btn
nop
mov #0x13,r4                // 19 px
bsr ec_set_fsize
nop
mov.l ec_w57_wht,r4
bsr ec_set_col
nop
mov.l @(0x0C,r15),r0
shll2 r0
mov.l ec_w57_lbls,r1
mov.l @(r0,r1),r0
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r15),r1
mov.l @(0x0C,r15),r0
shll2 r0
shll r0
add r0,r1
mov.w @(0x00,r1),r0
exts.w r0,r4
add #0x04,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0B,r5
mov.w @(0x04,r1),r0
exts.w r0,r6
add #-0x08,r6
mov #0x1A,r7
bsr ec_draw_txt
nop
mov.l @(0x0C,r15),r0
add #0x1,r0
mov.l r0,@(0x0C,r15)
cmp/eq #0x3,r0
bf ec_w57_blp

// Big mode only: bottom ACK line
tst r13,r13
bt ec_w57_ret
mov #0x14,r4
bsr ec_set_fsize
nop
mov r14,r3
add #0x50,r3
mov.l @r3,r4
mov.l ec_w57_acid_va,r1
mov.l @r1,r2
cmp/eq r12,r2
bt ec_w57_ack_go
mov #0x0,r4
ec_w57_ack_go:
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov #0x4C,r5                // y + 76 (lower ACK line in Big bottom-up Y)
mov.w ec_w57_482,r6
mov #0x1A,r7
bsr ec_draw_txt
nop

ec_w57_ret:
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ec_w57_240:
.word 0x00F0
ec_w57_482:
.word 0x01E2
ec_w57_y272:
.word 0x0110
.align 4
ec_w57_lph_va:
.long 0x0A00B598
ec_w57_acid_va:
.long 0x0A00B5CC
ec_w57_txt_va:
.long 0x0A00B600
ec_w57_rsm:
.long ec_btns_57_sm
ec_w57_rbig:
.long ec_btns_57_big
ec_w57_wht:
.long 0x00DEDEE7
ec_w57_red:
.long 0x00F70000
ec_w57_blu:
.long 0x007BAED6
ec_w57_sidle:
.long ec_str_idle
ec_w57_sactv:
.long ec_str_active
ec_w57_scld:
.long ec_str_cooldown
ec_w57_lbls:
.long ec_lc_lbl_ptrs

// --- 11c. cid 58: ROTATIONAL IDLE (large OFF/ACTIVE readout + glossy toggle button + halo LED) ---
.align 2
ec_draw_w58_rotidle:
sts.l PR,@-r15
add #-0x10,r15

// 1. Large OFF / ACTIVE status from live 0x6F8[3] bit 6 (f8_tel_status & 0x40)
mov r14,r3
add #0x40,r3
mov.l @(0x3C,r3),r0         // f8_tel_status (+0x7C)
tst #0x40,r0
bt ec_w58_st_off
mov.l ec_w58_sact,r0
mov.l ec_w58_red,r4
bra ec_w58_st_c
nop
ec_w58_st_off:
mov.l ec_w58_soff,r0
mov.l ec_w58_slv,r4
ec_w58_st_c:
mov.l r0,@(0x00,r15)
bsr ec_set_col
nop
tst r13,r13
bt ec_w58_st_sm
mov #0x28,r4                // Big: 40 px @ (20, 260, 482, 46) [TOP in Big bottom-up Y]
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov.w ec_w58_y260,r5
mov.w ec_w58_482,r6
mov #0x2E,r7
bsr ec_draw_txt
nop
mov.l ec_w58_rbig,r0
bra ec_w58_btn
nop
ec_w58_st_sm:
mov #0x1C,r4                // Small: 28 px @ (10, 126, 240, 34) [TOP in Small bottom-up Y]
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x0A,r4
mov #0x7E,r5                // y + 126
mov.w ec_w58_240,r6
mov #0x22,r7
bsr ec_draw_txt
nop
mov.l ec_w58_rsm,r0

ec_w58_btn:
mov.l r0,@(0x08,r15)        // rects_ptr
mov r12,r4
mov #0x0,r5
mov r11,r6
bsr ec_btn_hl_mode
nop
mov r0,r7
mov.l @(0x08,r15),r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
mov.w @(0x04,r1),r0
exts.w r0,r6
bsr ec_draw_oem_btn
nop
// Glowing halo LED when live active (f8_tel_status & 0x40)
mov r14,r3
add #0x40,r3
mov.l @(0x3C,r3),r0
tst #0x40,r0
bt ec_w58_btxt
mov.l @(0x08,r15),r1
mov.w @(0x00,r1),r0
exts.w r0,r4
add #0x10,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0F,r5
mov.l ec_w58_led_id,r6
bsr ec_draw_img
nop
ec_w58_btxt:
mov #0x14,r4                // 20 px
bsr ec_set_fsize
nop
mov r14,r3
add #0x40,r3
mov.l @(0x3C,r3),r0
tst #0x40,r0
bt ec_w58_bt_dim
mov.l ec_w58_wht,r4
bra ec_w58_bt_dr
nop
ec_w58_bt_dim:
mov.l ec_w58_slv,r4
ec_w58_bt_dr:
bsr ec_set_col
nop
tst r13,r13
bt ec_w58_lbl_sm
mov.l ec_w58_lbig,r0
bra ec_w58_lbl_ok
nop
ec_w58_lbl_sm:
mov.l ec_w58_lsm,r0
ec_w58_lbl_ok:
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r15),r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x04,r1),r0
exts.w r0,r6
mov r14,r3
add #0x40,r3
mov.l @(0x3C,r3),r0
tst #0x40,r0
bt ec_w58_bt_cen
add #0x1C,r4
add #-0x24,r6
bra ec_w58_bt_y
nop
ec_w58_bt_cen:
add #0x0C,r4
add #-0x18,r6
ec_w58_bt_y:
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0B,r5
mov #0x1A,r7
bsr ec_draw_txt
nop

// ACK line (Small @ y+42 when active; Big @ y+76 always)
mov r14,r3
add #0x50,r3
mov.l @r3,r4
mov.l ec_w58_acid_va,r1
mov.l @r1,r2
cmp/eq r12,r2
bt ec_w58_ack_chk
mov #0x0,r4
ec_w58_ack_chk:
tst r13,r13
bf ec_w58_ack_big
tst r4,r4
bt ec_w58_ret
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
mov #0x10,r4                // 16 px
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x0A,r4
mov #0x2A,r5                // y + 42 (just above bottom title)
mov.w ec_w58_240,r6
mov #0x12,r7
bsr ec_draw_txt
nop
bra ec_w58_ret
nop
ec_w58_ack_big:
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
mov #0x14,r4
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov #0x4C,r5                // y + 76
mov.w ec_w58_482,r6
mov #0x1A,r7
bsr ec_draw_txt
nop

ec_w58_ret:
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ec_w58_240:
.word 0x00F0
ec_w58_482:
.word 0x01E2
ec_w58_y260:
.word 0x0104
.align 4
ec_w58_acid_va:
.long 0x0A00B5CC
ec_w58_rsm:
.long ec_btns_58_sm
ec_w58_rbig:
.long ec_btns_58_big
ec_w58_led_id:
.long 0x0180000F
ec_w58_wht:
.long 0x00DEDEE7
ec_w58_slv:
.long 0x00969696
ec_w58_red:
.long 0x00F70000
ec_w58_soff:
.long ec_str_off
ec_w58_sact:
.long ec_str_active
ec_w58_lsm:
.long ec_str_t58
ec_w58_lbig:
.long ec_str_tb58

// --- 11d. cid 59: ECU TELEMETRY (ONLINE/OFFLINE + STREAM + AUTOSTART + halo LEDs) ---
.align 2
ec_draw_w59_telem:
sts.l PR,@-r15
add #-0x10,r15

// 1. ONLINE / OFFLINE status (or ACK in Small when ack_cid==59)
mov.l ec_w59_acid_va,r1
mov.l @r1,r2
mov r14,r3
add #0x50,r3
mov.l @r3,r4
tst r13,r13
bf ec_w59_st_big
cmp/eq r12,r2
bf ec_w59_st_sm_n
tst r4,r4
bt ec_w59_st_sm_n
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
bra ec_w59_st_sm_dr
nop
ec_w59_st_sm_n:
mov.l ec_w59_onl_va,r1
mov.l @r1,r0                // ecu_online
tst r0,r0
bt ec_w59_sm_off
mov.l ec_w59_sonl,r0
mov.l ec_w59_wht,r4
bra ec_w59_sm_c
nop
ec_w59_sm_off:
mov.l ec_w59_soff,r0
mov.l ec_w59_slv,r4
ec_w59_sm_c:
mov.l r0,@(0x00,r15)
bsr ec_set_col
nop
ec_w59_st_sm_dr:
mov #0x10,r4                // 16 px
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x0A,r4
mov #0x27,r5
mov.l ec_w59_240,r6
mov #0x12,r7
bsr ec_draw_txt
nop
mov.l ec_w59_rsm,r0
bra ec_w59_btns
nop

ec_w59_st_big:
mov.l ec_w59_onl_va,r1
mov.l @r1,r0
tst r0,r0
bt ec_w59_bg_off
mov.l ec_w59_sbonl,r0
mov.l ec_w59_wht,r4
bra ec_w59_bg_c
nop
ec_w59_bg_off:
mov.l ec_w59_sboff,r0
mov.l ec_w59_slv,r4
ec_w59_bg_c:
mov.l r0,@(0x00,r15)
bsr ec_set_col
nop
mov #0x1C,r4                // 28 px @ y+284 (TOP in Big bottom-up Y)
bsr ec_set_fsize
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov.w ec_w59_y284,r5
mov.w ec_w59_482,r6
mov #0x22,r7
bsr ec_draw_txt
nop
mov.l ec_w59_rbig,r0

ec_w59_btns:
mov.l r0,@(0x08,r15)        // rects_ptr
// Button 0: STREAM (LED = ecu_online)
mov r12,r4
mov #0x0,r5
mov r11,r6
bsr ec_btn_hl_mode
nop
mov r0,r7
mov.l @(0x08,r15),r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
mov.w @(0x04,r1),r0
exts.w r0,r6
bsr ec_draw_oem_btn
nop
mov.l ec_w59_onl_va,r1
mov.l @r1,r2                // ecu_online
tst r2,r2
bt ec_w59_b0_txt
mov.l @(0x08,r15),r1
mov.w @(0x00,r1),r0
exts.w r0,r4
add #0x10,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0F,r5
mov.l ec_w59_led_id,r6
bsr ec_draw_img
nop
ec_w59_b0_txt:
mov #0x14,r4
bsr ec_set_fsize
nop
mov.l ec_w59_onl_va,r1
mov.l @r1,r0
tst r0,r0
bt ec_w59_b0_dim
mov.l ec_w59_wht,r4
bra ec_w59_b0_dr
nop
ec_w59_b0_dim:
mov.l ec_w59_slv,r4
ec_w59_b0_dr:
bsr ec_set_col
nop
mov.l ec_w59_sstr,r0
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r15),r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x04,r1),r0
exts.w r0,r6
mov.l ec_w59_onl_va,r2
mov.l @r2,r2
tst r2,r2
bt ec_w59_b0_cen
add #0x1C,r4
add #-0x24,r6
bra ec_w59_b0_y
nop
ec_w59_b0_cen:
add #0x0C,r4
add #-0x18,r6
ec_w59_b0_y:
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0B,r5
mov #0x1A,r7
bsr ec_draw_txt
nop

// Button 1: AUTOSTART (LED = f8_tel_status & 0x10)
mov r12,r4
mov #0x1,r5
mov r11,r6
bsr ec_btn_hl_mode
nop
mov r0,r7
mov.l @(0x08,r15),r1
add #0x8,r1                 // rect[1]
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
mov.w @(0x04,r1),r0
exts.w r0,r6
bsr ec_draw_oem_btn
nop
mov.l ec_w59_tstat_va,r1
mov.l @r1,r0
tst #0x10,r0
bt ec_w59_b1_txt
mov.l @(0x08,r15),r1
add #0x8,r1
mov.w @(0x00,r1),r0
exts.w r0,r4
add #0x10,r4
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0F,r5
mov.l ec_w59_led_id,r6
bsr ec_draw_img
nop
ec_w59_b1_txt:
mov #0x14,r4
bsr ec_set_fsize
nop
mov.l ec_w59_tstat_va,r1
mov.l @r1,r0
tst #0x10,r0
bt ec_w59_b1_dim
mov.l ec_w59_wht,r4
bra ec_w59_b1_dr
nop
ec_w59_b1_dim:
mov.l ec_w59_slv,r4
ec_w59_b1_dr:
bsr ec_set_col
nop
mov.l ec_w59_sauto,r0
mov.l r0,@(0x00,r15)
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov.l @(0x08,r15),r1
add #0x8,r1
mov.w @(0x00,r1),r0
exts.w r0,r4
mov.w @(0x04,r1),r0
exts.w r0,r6
mov.l ec_w59_tstat_va,r2
mov.l @r2,r0
tst #0x10,r0
bt ec_w59_b1_cen
add #0x1C,r4
add #-0x24,r6
bra ec_w59_b1_y
nop
ec_w59_b1_cen:
add #0x0C,r4
add #-0x18,r6
ec_w59_b1_y:
mov.w @(0x02,r1),r0
exts.w r0,r5
add #0x0B,r5
mov #0x1A,r7
bsr ec_draw_txt
nop

// Big mode only: lower ACK line @ y+74
tst r13,r13
bt ec_w59_ret
mov #0x14,r4
bsr ec_set_fsize
nop
mov r14,r3
add #0x50,r3
mov.l @r3,r4
mov.l ec_w59_acid_va,r1
mov.l @r1,r2
cmp/eq r12,r2
bt ec_w59_ack_go
mov #0x0,r4
ec_w59_ack_go:
bsr ec_ack_str_col
nop
mov.l r0,@(0x00,r15)
mov r1,r4
bsr ec_set_col
nop
mov #0x22,r0
mov.l r0,@(0x04,r15)
mov #0x14,r4
mov #0x4A,r5                // y + 74
mov.w ec_w59_482,r6
mov #0x1A,r7
bsr ec_draw_txt
nop

ec_w59_ret:
add #0x10,r15
lds.l @r15+,PR
rts
nop

.align 2
ec_w59_482:
.word 0x01E2
ec_w59_y284:
.word 0x011C
.align 4
ec_w59_240:
.long 0x000000F0
ec_w59_onl_va:
.long 0x0A00B570
ec_w59_tstat_va:
.long 0x0A00B57C
ec_w59_acid_va:
.long 0x0A00B5CC
ec_w59_rsm:
.long ec_btns_59_sm
ec_w59_rbig:
.long ec_btns_59_big
ec_w59_led_id:
.long 0x0180000F
ec_w59_wht:
.long 0x00DEDEE7
ec_w59_slv:
.long 0x00969696
ec_w59_sonl:
.long ec_str_online
ec_w59_soff:
.long ec_str_offline_s
ec_w59_sbonl:
.long ec_str_ecu_onl
ec_w59_sboff:
.long ec_str_offline
ec_w59_sstr:
.long ec_str_stream
ec_w59_sauto:
.long ec_str_autostart

// ===========================================================================
// 12. Unified Widget Descriptor Table, Relative Button Rects & Strings
// ===========================================================================
.align 4
ec_w_desc_tbl:
// cid 56: ENGINE MAP (5 btns, ctrl_base 0)
.long 0x00000005
.long 0x00000000
.long ec_btns_56_sm
.long ec_btns_56_big
// cid 57: LAUNCH CONTROL (3 btns, ctrl_base 6)
.long 0x00000003
.long 0x00000006
.long ec_btns_57_sm
.long ec_btns_57_big
// cid 58: ROTATIONAL IDLE (1 btn, ctrl_base 9)
.long 0x00000001
.long 0x00000009
.long ec_btns_58_sm
.long ec_btns_58_big
// cid 59: ECU TELEMETRY (2 btns, ctrl_base 10)
.long 0x00000002
.long 0x0000000A
.long ec_btns_59_sm
.long ec_btns_59_big

// Bottom-up relative button rects: { s16 dx, dy, dw, dh } (y=0 bottom, y=15 title, y=h top!)
.align 2
ec_btns_56_sm:
.word 17, 96, 43, 43        // MAP 1 (centered vertically)
.word 63, 96, 43, 43        // MAP 2
.word 109, 96, 43, 43       // MAP 3
.word 155, 96, 43, 43       // MAP 4
.word 201, 96, 43, 43       // MAP 5
ec_btns_56_big:
.word 76, 174, 43, 43       // MAP 1 (centered vertically)
.word 158, 174, 43, 43      // MAP 2
.word 240, 174, 43, 43      // MAP 3
.word 322, 174, 43, 43      // MAP 4
.word 404, 174, 43, 43      // MAP 5

ec_btns_57_sm:
.word 18, 119, 106, 47      // RPM - (top row)
.word 136, 119, 106, 47     // RPM + (top row)
.word 56, 66, 148, 47       // RESET (below)
ec_btns_57_big:
.word 40, 168, 134, 47      // RPM -
.word 194, 168, 134, 47     // RPM +
.word 348, 168, 134, 47     // RESET

ec_btns_58_sm:
.word 21, 66, 218, 47       // ROT. IDLE (below OFF/ACTIVE readout)
ec_btns_58_big:
.word 110, 164, 302, 47     // ROTATIONAL IDLE

ec_btns_59_sm:
.word 21, 119, 218, 47      // STREAM (top)
.word 21, 66, 218, 47       // AUTOSTART (below)
ec_btns_59_big:
.word 110, 204, 302, 47     // STREAM (top)
.word 110, 138, 302, 47     // AUTOSTART (below)

.align 4
ec_dig_ptrs:
.long ec_str_d1
.long ec_str_d2
.long ec_str_d3
.long ec_str_d4
.long ec_str_d5

ec_lc_lbl_ptrs:
.long ec_str_rpm_dn
.long ec_str_rpm_up
.long ec_str_reset

ec_ack_str_tbl:
.long ec_str_ack_0
.long ec_str_ack_1
.long ec_str_ack_2
.long ec_str_ack_3
.long ec_str_ack_4
.long ec_str_ack_5
.long ec_str_ack_6
.long ec_str_ack_7
.long ec_str_ack_8
.long ec_str_ack_9

// ASCII String Pool (pure OEM GT-R wording, neutral paths, zero model-specific names)
ec_str_pk56:
.byte 0x45,0x43,0x55,0x3A,0x20,0x45,0x6E,0x67,0x69,0x6E,0x65,0x20,0x4D,0x61,0x70,0x00   // "ECU: Engine Map"
ec_str_pk57:
.byte 0x45,0x43,0x55,0x3A,0x20,0x4C,0x61,0x75,0x6E,0x63,0x68,0x20,0x43,0x6F,0x6E,0x74,0x72,0x6F,0x6C,0x00 // "ECU: Launch Control"
ec_str_pk58:
.byte 0x45,0x43,0x55,0x3A,0x20,0x52,0x6F,0x74,0x61,0x74,0x69,0x6F,0x6E,0x61,0x6C,0x20,0x49,0x64,0x6C,0x65,0x00 // "ECU: Rotational Idle"
ec_str_pk59:
.byte 0x45,0x43,0x55,0x3A,0x20,0x54,0x65,0x6C,0x65,0x6D,0x65,0x74,0x72,0x79,0x00        // "ECU: Telemetry"
ec_str_t56:
.byte 0x45,0x4E,0x47,0x49,0x4E,0x45,0x20,0x4D,0x41,0x50,0x00                            // "ENGINE MAP"
ec_str_t57:
.byte 0x4C,0x41,0x55,0x4E,0x43,0x48,0x20,0x43,0x54,0x52,0x4C,0x00                       // "LAUNCH CTRL"
ec_str_tb57:
.byte 0x4C,0x41,0x55,0x4E,0x43,0x48,0x20,0x43,0x4F,0x4E,0x54,0x52,0x4F,0x4C,0x00        // "LAUNCH CONTROL"
ec_str_t58:
.byte 0x52,0x4F,0x54,0x2E,0x20,0x49,0x44,0x4C,0x45,0x00                                 // "ROT. IDLE"
ec_str_tb58:
.byte 0x52,0x4F,0x54,0x41,0x54,0x49,0x4F,0x4E,0x41,0x4C,0x20,0x49,0x44,0x4C,0x45,0x00   // "ROTATIONAL IDLE"
ec_str_t59:
.byte 0x45,0x43,0x55,0x20,0x54,0x45,0x4C,0x45,0x4D,0x45,0x54,0x52,0x59,0x00             // "ECU TELEMETRY"
ec_str_act_map:
.byte 0x41,0x43,0x54,0x49,0x56,0x45,0x3A,0x20,0x4D,0x41,0x50,0x20,0x00                  // "ACTIVE: MAP "
ec_str_offline:
.byte 0x45,0x43,0x55,0x20,0x4F,0x46,0x46,0x4C,0x49,0x4E,0x45,0x00                       // "ECU OFFLINE"
ec_str_ecu_onl:
.byte 0x45,0x43,0x55,0x20,0x4F,0x4E,0x4C,0x49,0x4E,0x45,0x00                            // "ECU ONLINE"
ec_str_online:
.byte 0x4F,0x4E,0x4C,0x49,0x4E,0x45,0x00                                                // "ONLINE"
ec_str_offline_s:
.byte 0x4F,0x46,0x46,0x4C,0x49,0x4E,0x45,0x00                                           // "OFFLINE"
ec_str_d1:
.byte 0x31,0x00
ec_str_d2:
.byte 0x32,0x00
ec_str_d3:
.byte 0x33,0x00
ec_str_d4:
.byte 0x34,0x00
ec_str_d5:
.byte 0x35,0x00
ec_str_idle:
.byte 0x49,0x44,0x4C,0x45,0x00                                                          // "IDLE"
ec_str_active:
.byte 0x41,0x43,0x54,0x49,0x56,0x45,0x00                                                // "ACTIVE"
ec_str_cooldown:
.byte 0x43,0x4F,0x4F,0x4C,0x44,0x4F,0x57,0x4E,0x00                                      // "COOLDOWN"
ec_str_off:
.byte 0x4F,0x46,0x46,0x00                                                               // "OFF"
ec_str_rpm_dn:
.byte 0x52,0x50,0x4D,0x20,0x2D,0x00                                                     // "RPM -"
ec_str_rpm_up:
.byte 0x52,0x50,0x4D,0x20,0x2B,0x00                                                     // "RPM +"
ec_str_reset:
.byte 0x52,0x45,0x53,0x45,0x54,0x00                                                     // "RESET"
ec_str_stream:
.byte 0x53,0x54,0x52,0x45,0x41,0x4D,0x00                                                // "STREAM"
ec_str_autostart:
.byte 0x41,0x55,0x54,0x4F,0x53,0x54,0x41,0x52,0x54,0x00                                 // "AUTOSTART"
ec_str_ack_0:
.byte 0x52,0x45,0x41,0x44,0x59,0x00                                                     // "READY"
ec_str_ack_1:
.byte 0x53,0x45,0x4E,0x44,0x49,0x4E,0x47,0x2E,0x2E,0x2E,0x00                            // "SENDING..."
ec_str_ack_2:
.byte 0x41,0x50,0x50,0x4C,0x49,0x45,0x44,0x00                                           // "APPLIED"
ec_str_ack_3:
.byte 0x42,0x41,0x44,0x20,0x43,0x52,0x43,0x00                                           // "BAD CRC"
ec_str_ack_4:
.byte 0x55,0x4E,0x4B,0x4E,0x4F,0x57,0x4E,0x20,0x43,0x4D,0x44,0x00                       // "UNKNOWN CMD"
ec_str_ack_5:
.byte 0x49,0x4E,0x56,0x41,0x4C,0x49,0x44,0x20,0x41,0x52,0x47,0x00                       // "INVALID ARG"
ec_str_ack_6:
.byte 0x44,0x49,0x53,0x41,0x42,0x4C,0x45,0x44,0x00                                      // "DISABLED"
ec_str_ack_7:
.byte 0x45,0x43,0x55,0x20,0x42,0x55,0x53,0x59,0x00                                      // "ECU BUSY"
ec_str_ack_8:
.byte 0x4E,0x4F,0x20,0x52,0x45,0x53,0x50,0x4F,0x4E,0x53,0x45,0x00                       // "NO RESPONSE"
ec_str_ack_9:
.byte 0x53,0x45,0x4E,0x44,0x20,0x46,0x41,0x49,0x4C,0x45,0x44,0x00                       // "SEND FAILED"
ec_str_dis_sm:
.byte 0x47,0x54,0x2D,0x52,0x20,0x4D,0x46,0x44,0x20,0x53,0x65,0x74,0x74,0x69,0x6E,0x67,0x73,0x00 // "GT-R MFD Settings"
ec_str_dis_bg:
.byte 0x45,0x6E,0x61,0x62,0x6C,0x65,0x20,0x69,0x6E,0x20,0x53,0x65,0x74,0x74,0x69,0x6E,0x67,0x73,0x20,0x3E,0x20,0x4F,0x74,0x68,0x65,0x72,0x20,0x3E,0x20,0x47,0x54,0x2D,0x52,0x20,0x4D,0x46,0x44,0x00 // "Enable in Settings > Other > GT-R MFD"
.align 4
