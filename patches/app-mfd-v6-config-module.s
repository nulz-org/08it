// Position-independent SH-4 MFM1-v6 unified custom MFD runtime module.
//
// Compatible with the existing immutable stage-1 (MFD1 / MFS1) ABI.
// Supports:
//   - event 0 (PREPARE): read & validate /x/MFD/config.bin (MFDC v3)
//   - event 1 (ACTIVATE): allocate 16896-byte heap workspace (5x graph rings,
//     512-entry undo journal, 384-entry bound_sids cur/tmp, Stage 2 extended
//     scales/resources/picker/short-title tables), bind custom UI strings into
//     0x09fe6a60, apply whitelisted MFD RAM patches + Stage 2 custom dial slots
//     (content_id 34..63), copy dial_fmt[64] -> 0x0eccdb20, activate descriptors
//   - event 2 (WORKER, 20 ms HDLMFD_Task): hot-swap any staged USB config,
//     decode arbitrary bitfields across <= 17 CAN IDs via 64-bit fixed-point
//     dmuls.l (zero FPU), and publish scalar_int32 (stock 0x0a1709e0 & Stage 2
//     0x0eccdb60), packed_pair, packed_u32, and Q16->IEEE-754 float32 rings
//   - event 3 (DEACTIVATE): disable active Input Value routes, restore Stage 2
//     table pointers/counts & whitelisted RAM, clear custom SIDs/dial_fmt, free
//   - event 4 (USB_HOT_RELOAD): read & validate /x/MFD/config.toml or /x/MFD/config.bin
//     in USB task context and stage pending pointer for worker atomic swap
//   - callback_entry: ISR copy-only double-buffered CAN mailbox producer.

.org 0x10000000

// ---------------------------------------------------------------------------
// Entry 0 (+0x0000): int v6_event_entry(u32 event=r4, void *base=r5, void *svc=r6)
// ---------------------------------------------------------------------------
v6_event_entry:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
sts.l MACH,@-r15
sts.l MACL,@-r15

mov r4,r8           // r8 = event_id
mov r5,r9           // r9 = module_base (MFM1 header)
mov r6,r10          // r10 = MFS1 service_table
mov.l v6_rt_base_0,r11  // r11 = 0x0ECCD630 (V6 runtime state)

mov r8,r0
cmp/eq #0x0,r0
bt v6_do_prepare
cmp/eq #0x1,r0
bt v6_do_activate
cmp/eq #0x2,r0
bt v6_do_worker
cmp/eq #0x3,r0
bt v6_do_deactivate
cmp/eq #0x4,r0
bt v6_do_usb_reload
bra v6_ev_fail
nop

v6_do_prepare:
// Free any stale staged_prep_cfg from a previous unactivated PREPARE
mov.l @(0x08,r11),r4
tst r4,r4
bt v6_prep_load
mov #0x0,r0
mov.l r0,@(0x08,r11)
mov.l @(0x14,r10),r1    // OSM_Free
jsr @r1
nop
v6_prep_load:
bsr v6_load_and_validate_cfg
nop
tst r0,r0
bt v6_ev_fail
bra v6_ev_ok
mov.l r0,@(0x08,r11)    // staged_prep_cfg = cfg_ptr

v6_do_activate:
// Require staged_prep_cfg before touching shared heap_buf
mov.l @(0x08,r11),r0
tst r0,r0
bt v6_ev_fail
// Ensure heap_buf (0x4500 B: graph rings, undo journal, sids, Stage 2 tables,
// EXT_INPUT_VALUE[30], desc_last_val[64]) is allocated and large enough.
// If upgrading live from an older smaller MFDM-v6 (heap_buf_sz @ 0x0ECCDB1C < 0x4500),
// allocate a fresh 0x4500-byte block, preserve the old undo journal, and free old_buf
// only AFTER v6_apply_cfg disables any routes that referenced old_buf.
mov #0x0,r12            // r12 = old_buf to free after v6_apply_cfg (0 = none)
mov.l v6_ev_undo_cnt_va,r1
mov.l @(0x10,r11),r0    // existing heap_buf
tst r0,r0
bt v6_act_alloc_new
mov.l @(0x10,r1),r2     // 0x0ECCDB0C + 0x10 = 0x0ECCDB1C (heap_buf_sz)
mov.l v6_rings_alloc_sz,r3
cmp/hs r3,r2
bt v6_act_reuse_buf
mov r0,r12              // upgrade from undersized legacy heap_buf -> preserve in r12
v6_act_alloc_new:
mov.l v6_rings_alloc_sz,r4
mov.l @(0x10,r10),r1    // OSM_Malloc(0x4500)
jsr @r1
nop
tst r0,r0
bt v6_act_alloc_fail
// Zero-fill 0x4500 bytes
mov r0,r1
mov.l v6_rings_alloc_sz,r2
add r1,r2
mov #0x0,r3
v6_zero_rings:
mov.l r3,@r1
add #0x4,r1
cmp/hs r2,r1
bf v6_zero_rings
mov.l v6_ev_undo_cnt_va,r1
tst r12,r12
bt v6_act_fresh_state
// Upgrading from undersized legacy heap_buf (r12): copy undo_count*8 bytes at +0x1068
// and reset bound_sid_count (legacy layout stored SIDs elsewhere).
mov.l @r1,r3            // undo_count (0..512)
mov.l v6_ev_max_undo,r2
cmp/hi r2,r3
bf v6_act_undo_clamped
mov r2,r3
mov.l r3,@r1
v6_act_undo_clamped:
tst r3,r3
bt v6_act_undo_copied
mov.l v6_ev_rings_sz,r2
mov r12,r4
add r2,r4               // src = old_buf + 0x1068
mov r0,r5
add r2,r5               // dst = new_buf + 0x1068
shll r3                 // undo_count * 2 u32 words
v6_act_copy_undo:
mov.l @r4+,r2
mov.l r2,@r5
add #0x4,r5
dt r3
bf v6_act_copy_undo
v6_act_undo_copied:
mov #0x0,r3
bra v6_act_publish_buf
mov.l r3,@(0x14,r11)    // bound_sid_count = 0
v6_act_fresh_state:
mov #0x0,r3
mov.l r3,@r1            // undo_count = 0
mov.l r3,@(0x14,r11)    // bound_sid_count = 0
v6_act_publish_buf:
mov.l r0,@(0x10,r11)    // heap_buf = new_buf
mov.l v6_rings_alloc_sz,r2
mov.l r2,@(0x10,r1)     // 0x0ECCDB1C (heap_buf_sz) = 0x4500
v6_act_reuse_buf:
// Always publish heap-backed EXT_INPUT_VALUE[30] ptr (heap_buf + 0x4200) at 0x0ECCDB18
mov.l @(0x10,r11),r0
mov.l v6_ev_ext_in_off,r2
add r2,r0
mov.l r0,@(0x0c,r1)     // 0x0ECCDB0C + 0x0C = 0x0ECCDB18 (s2_ext_input_ptr)
mov.l @(0x08,r11),r4    // staged_prep_cfg (verified non-null at entry)
mov #0x0,r0
mov.l r0,@(0x08,r11)
bsr v6_apply_cfg
nop
tst r0,r0
bf v6_ev_fail
// Now that v6_apply_cfg has detached all old routes, safely free upgraded legacy heap_buf
tst r12,r12
bt v6_act_old_freed
mov r12,r4
mov.l @(0x14,r10),r1    // OSM_Free(old_buf)
jsr @r1
nop
v6_act_old_freed:
// Claim ownership of shared 0x0ECCD630 state so prior MFDM-v6 DEACTIVATE becomes a no-op
mov.l v6_ev_undo_cnt_va,r1
mov.l r9,@(0x04,r1)     // owner_module_base (0x0ECCDB10) = module_base
mov #0x1,r0
bra v6_ev_ok
mov.l r0,@(0x18,r11)    // active_flag = 1
v6_act_alloc_fail:
// Free staged_prep_cfg before failing ACTIVATE so no 16 KiB buffer leaks
mov.l @(0x08,r11),r4
tst r4,r4
bt v6_ev_fail
mov #0x0,r0
mov.l r0,@(0x08,r11)
mov.l @(0x14,r10),r1    // OSM_Free
jsr @r1
nop
bra v6_ev_fail
nop

v6_do_worker:
// Swap any hot-reloaded USB config atomically in HDLMFD_Task context
mov.l @(0x04,r11),r4    // pending_hot_cfg
tst r4,r4
bt v6_worker_no_swap
mov #0x0,r0
mov.l r0,@(0x04,r11)
bsr v6_apply_cfg
nop
v6_worker_no_swap:
bsr v6_run_worker
nop
bra v6_ev_ok
nop

v6_do_deactivate:
// During MFDM-v6 -> MFDM-v6 hot-upgrade, stage1_worker runs new.ACTIVATE BEFORE
// old.DEACTIVATE. Only tear down shared state if THIS module_base still owns it.
mov.l v6_ev_undo_cnt_va,r1
mov.l @(0x04,r1),r0     // owner_module_base (0x0ECCDB10)
cmp/eq r9,r0
bf v6_ev_ok
mov #0x0,r0
mov.l r0,@(0x04,r1)
bsr v6_deactivate_cleanup
nop
bra v6_ev_ok
nop

v6_do_usb_reload:
// Reject if previous hot-reload is still pending swap or deferred free is active
mov.l @(0x04,r11),r0
tst r0,r0
bf v6_ev_fail
mov.l v6_ev_def_va,r1
mov.l @r1,r0
tst r0,r0
bf v6_ev_fail
bsr v6_load_and_validate_cfg
nop
tst r0,r0
bt v6_ev_fail
mov.l r0,@(0x04,r11)    // pending_hot_cfg = cfg_ptr (worker swaps on next 20 ms tick)
v6_ev_ok:
bra v6_ev_ret
mov #0x0,r0
v6_ev_fail:
mov #-0x1,r0
v6_ev_ret:
lds.l @r15+,MACL
lds.l @r15+,MACH
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
v6_rt_base_0:
.long 0x0ECCD630
v6_rings_alloc_sz:
.long 0x00006400        // 25600 B: rings+undo+sids+Stage2+ext_in+last_val+PhaseB(16-page views/titles/graph/picker/hdd)
v6_ev_ext_in_off:
.long 0x00004200        // heap_buf + 0x4200 = EXT_INPUT_VALUE[30] (0x0ECCDB18)
v6_ev_rings_sz:
.long 0x00001068        // undo_table offset inside heap_buf (4200 B)
v6_ev_max_undo:
.long 0x00000200        // max 512 undo entries
v6_ev_def_va:
.long 0x0ECCDAF0        // deferred_free_ptr (u32) + deadline (+4) + ring_ticks[5] (+8)
v6_ev_undo_cnt_va:
.long 0x0ECCDB0C        // undo_count (u32, 0..512)

// ---------------------------------------------------------------------------
// Entry 1: ISR copy-only CAN callback (offset verified by build tool)
// Args from stage1_can_callback:
//   r0=module_base, r1=svc, r2=control, r4=gen, r5=can_id, r6=event
// ---------------------------------------------------------------------------
.align 4
v6_callback_entry:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r1,r9           // r9 = MFS1 service_table
mov r2,r10          // r10 = control (0x0ECCD510)
mov r5,r11          // r11 = can_id
// Require generation == 1 and event == 0x0100 (CAN_RECEIVE_EVENT)
mov #0x1,r0
cmp/eq r0,r4
bf v6_cb_ret
mov #0x1,r0
shll8 r0
cmp/eq r0,r6
bf v6_cb_ret

// Find can_id in control.reg_ids (control + 0xB0, count at control + 0x4C)
mov r10,r1
add #0x4c,r1
mov.l @r1,r3        // r3 = registered_count
mov r10,r2
mov.l v6_cb_reg_ids_off,r0
add r0,r2           // r2 = control + 0xB0
mov #0x0,r14
v6_cb_find:
cmp/hs r3,r14
bt v6_cb_ret
mov.w @r2,r0
extu.w r0,r0
cmp/eq r11,r0
bt v6_cb_found
add #0x2,r2
bra v6_cb_find
add #0x1,r14

v6_cb_found:
// handle = reg_handles[r14]
mov r9,r1
add #0x48,r1
mov.l @r1,r1
mov r14,r0
shll2 r0
add r0,r1
mov.l @r1,r8        // r8 = handle
tst r8,r8
bt v6_cb_ret

// Check active_flag at 0x0ECCD648: if inactive, drain into cb_snapshot
mov.l v6_cb_active_va,r1
mov.l @r1,r0
cmp/eq #0x1,r0
bf v6_cb_drain

// mailbox = mailboxes_base + r14 * 40
mov r9,r12
add #0x4c,r12
mov.l @r12,r12
mov r14,r0
shll2 r0
mov r0,r1
shll2 r0
shll r0             // r0 = r14 * 32
shll r1             // r1 = r14 * 8
add r1,r0           // r0 = r14 * 40
add r0,r12          // r12 = mailbox ptr

mov.l @(0x20,r12),r13   // r13 = pub_gen
add #0x1,r13
mov r13,r0
and #0x1,r0
shll2 r0
shll2 r0            // slot offset = (new_gen & 1) * 16
mov r12,r14
add r0,r14          // r14 = target 16-byte slot

mov r8,r4
mov r14,r5
mov.l @(0x38,r9),r1     // MGR_Can_Read(handle, slot)
jsr @r1
nop
mov r0,r10          // r10 = dlc
cmp/pz r10
bf v6_cb_release
mov #0x8,r0
cmp/hi r0,r10
bt v6_cb_release

// Store dlc at +0x0c and tick at +0x08
mov r14,r1
add #0x0c,r1
mov #0x0,r0
mov.l r0,@r1
mov.b r10,@r1
mov r9,r1
add #0x40,r1
mov.l @r1,r1            // get_tick_10ms()
jsr @r1
nop
mov.l r0,@(0x08,r14)

v6_cb_release:
mov r8,r4
mov r11,r5
mov.l @(0x3c,r9),r1     // MGR_Can_Release(handle, can_id)
jsr @r1
nop
cmp/pz r10
bf v6_cb_ret
mov #0x8,r0
cmp/hi r0,r10
bt v6_cb_ret
mov.l r13,@(0x20,r12)   // publish generation last!
bra v6_cb_ret
nop

v6_cb_drain:
mov r9,r5
add #0x58,r5
mov.l @r5,r5
mov r8,r4
mov.l @(0x38,r9),r1
jsr @r1
nop
mov r8,r4
mov r11,r5
mov.l @(0x3c,r9),r1
jsr @r1
nop

v6_cb_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
v6_cb_reg_ids_off:
.long 0x000000B0
v6_cb_active_va:
.long 0x0ECCD648

// ---------------------------------------------------------------------------
// Load and validate MFDC v3 config (delegates to Track 3 dispatcher at tail).
// Uses r8=event_id (0=PREPARE, 4=USB_HOT_RELOAD), r9=module_base, r10=MFS1, r11=V6_RT_BASE.
// Returns cfg_ptr in r0 (or 0 on failure; records last_error at +0x1C).
// ---------------------------------------------------------------------------
v6_load_and_validate_cfg:
mov.l v6_tr3_load_va,r0
bra v6_pic_call
nop

// ---------------------------------------------------------------------------
// Validate an in-memory MFDC v3 buffer (r4=buf, r5=len, r6=mode_flags).
//   mode_flags: bit0=SYNC_MFM1_CANS (cold-boot HDD cache), bit1=SAVE_HDD_EARLY,
//               bit2=SAVE_HDD_ON_OK.
// Uses r9=module_base, r10=MFS1, r11=V6_RT_BASE.
// On success returns cfg_ptr in r0; on failure frees buf, sets last_error, returns 0.
// ---------------------------------------------------------------------------
v6_validate_cfg_buf:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r4,r12          // r12 = buf
mov r5,r14          // r14 = total_read
mov r6,r13          // r13 = mode_flags

// Validate size: 136 (0x88) <= total_read <= 16384, aligned to 4
mov.l v6_hdr_sz_val,r0
cmp/hs r0,r14
bt v6_lv_sz1_ok
bra v6_lv_err_read
nop
v6_lv_sz1_ok:
mov.l v6_cfg_max_sz,r0
cmp/hi r0,r14
bf v6_lv_sz2_ok
bra v6_lv_err_read
nop
v6_lv_sz2_ok:
mov r14,r0
tst #0x3,r0
bt v6_lv_sz3_ok
bra v6_lv_err_read
nop
v6_lv_sz3_ok:
mov.l @(0x08,r12),r0    // header.total_size
cmp/eq r14,r0
bt v6_lv_sz4_ok
bra v6_lv_err_read
nop
v6_lv_sz4_ok:

// Validate magic == "MFDC" and version == 3
mov.l @r12,r0
mov.l v6_magic_val,r1
cmp/eq r1,r0
bf v6_lv_err_magic
mov.l @(0x04,r12),r0
cmp/eq #0x3,r0
bf v6_lv_err_magic

// Validate CRC-32 over [0x10 .. total_size)
mov #0x0,r4
mov r12,r5
add #0x10,r5
mov r14,r6
add #-0x10,r6
mov.l @(0x24,r10),r1    // crc32(0, ptr, len)
jsr @r1
nop
mov.l @(0x0c,r12),r1    // header.crc32
cmp/eq r1,r0
bf v6_lv_err_crc

// Validate counts: can_id_count <= 17, desc_count <= 64, str_bind_count <= 384, ram_runs <= 128, ext_slots <= 30
mov r12,r1
add #0x14,r1
mov.w @r1+,r2
extu.w r2,r2        // can_id_count
mov #0x11,r0
cmp/hi r0,r2
bt v6_lv_err_cnt
tst r2,r2
bt v6_lv_err_cnt
mov.w @r1+,r3
extu.w r3,r3        // desc_count
mov #0x40,r0
cmp/hi r0,r3
bt v6_lv_err_cnt
mov.w @r1+,r4
extu.w r4,r4        // str_bind_count
mov.l v6_max_str_binds,r0
cmp/hi r0,r4
bt v6_lv_err_cnt
mov.w @r1+,r5
extu.w r5,r5        // ram_run_count
mov.l v6_max_ram_runs,r0
cmp/hi r0,r5
bt v6_lv_err_cnt
mov r12,r1
add #0x30,r1
mov.w @r1,r0
extu.w r0,r0        // ext_slot_count (<= 30)
mov #0x1e,r1
cmp/hi r1,r0
bt v6_lv_err_cnt

// Validate section alignments, bounds, NUL termination, and str_bind offsets
mov r4,r5               // pass str_bind_count in r5 (r2=can_id_cnt, r3=desc_cnt)
bsr v6_validate_sections
nop
tst r0,r0
bf v6_lv_err_cnt

// Validate every RAM patch run lies inside WHITELISTED_RAM_RANGES (BEFORE HDD cache write!)
mov r12,r4
bsr v6_validate_ram_runs
nop
tst r0,r0
bf v6_lv_err_ram

// Pre-validate ALL descriptor safety invariants (byte/bit bounds, no u32, acyclic DAG,
// rshift, LUT, target_ext_id, can_id_idx < cfg.can_id_count) BEFORE mutating MFM1.can_ids
// or writing /dev4/USER/MFD/MTR/MFDCFG.bin!
mov r12,r4
mov #0x0,r5             // check_live_can = 0 (structural/self-consistency only)
bsr v6_validate_can_subset
nop
tst r0,r0
bf v6_lv_err_can

// If mode_flags.bit0 (SYNC_MFM1_CANS) and control.registered_count == 0 (cold boot),
// sync cfg.can_ids into MFM1 header (r9+0x2C, r9+0x40) BEFORE Stage 1 subscribes AFCAN0!
mov r13,r0
tst #0x01,r0
bt v6_lv_no_sync_can
mov.l @(0x0c,r10),r1    // control
add #0x4c,r1
mov.l @r1,r0            // registered_count
tst r0,r0
bf v6_lv_no_sync_can
mov r12,r1
add #0x14,r1
mov.w @r1,r2
extu.w r2,r2            // cfg.can_id_count (1..17)
// Compute safe slot capacity in MFM1 header: max_slots = (event_offset - 0x40) >> 1
mov.l @(0x1c,r9),r5     // event_offset == code_offset (e.g. 0x60 -> 16 slots)
add #-0x40,r5
shlr r5                 // r5 = max_slots (NEVER overwrite code at r9 + code_offset!)
cmp/hi r5,r2            // cfg.can_id_count > max_slots?
bt v6_lv_no_sync_can
mov r9,r1
add #0x2c,r1
mov.w r2,@r1            // MFM1.can_id_count
mov.l @(0x1c,r12),r3
add r12,r3              // src = cfg.can_ids
mov r9,r4
add #0x40,r4            // dst = MFM1.can_ids[0..max_slots-1]
v6_lv_sync_lp:
tst r2,r2
bt v6_lv_sync_z
mov.w @r3+,r0
add #-0x1,r2
bra v6_lv_sync_st
nop
v6_lv_sync_z:
mov #0x0,r0
v6_lv_sync_st:
mov.w r0,@r4
add #0x2,r4
dt r5
bf v6_lv_sync_lp
v6_lv_no_sync_can:

// If mode_flags.bit1 (SAVE_HDD_EARLY): persist valid MFDC to /dev4/USER/MFD/MTR/MFDCFG.bin
// BEFORE CAN subset check, so new CAN IDs (e.g. 0x6F8 EGT) activate on next cold boot!
mov r13,r0
tst #0x02,r0
bt v6_lv_chk_can
mov r12,r4
mov r14,r5
mov.l v6_tr3_save_va,r0
bsr v6_pic_call
nop

v6_lv_chk_can:
// Validate every descriptor's CAN ID exists in live allowed CAN ID table
// (control.reg_ids if registered_count > 0, else module_base + 0x40)
mov r12,r4
mov #0x1,r5             // check_live_can = 1
bsr v6_validate_can_subset
nop
tst r0,r0
bf v6_lv_err_can

// If mode_flags.bit2 (SAVE_HDD_ON_OK): persist legacy USB config after CAN subset passes
mov r13,r0
tst #0x04,r0
bt v6_lv_ok
mov r12,r4
mov r14,r5
mov.l v6_tr3_save_va,r0
bsr v6_pic_call
nop

v6_lv_ok:
// Success!
mov #0x0,r0
mov.l r0,@(0x1c,r11)    // last_error = 0
bra v6_lv_done
mov r12,r0

v6_lv_err_read:
bra v6_lv_fail
mov #0x2,r8
v6_lv_err_magic:
bra v6_lv_fail
mov #0x3,r8
v6_lv_err_crc:
bra v6_lv_fail
mov #0x4,r8
v6_lv_err_cnt:
bra v6_lv_fail
mov #0x5,r8
v6_lv_err_can:
bra v6_lv_fail
mov #0x6,r8
v6_lv_err_ram:
mov #0x7,r8
v6_lv_fail:
mov.l r8,@(0x1c,r11)
tst r12,r12
bt v6_lv_ret_zero
mov r12,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
v6_lv_ret_zero:
mov #0x0,r0
v6_lv_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

.align 4
v6_tr3_load_va:
.long v6_tr3_load_cfg
v6_tr3_save_va:
.long v6_tr3_save_hdd_cfg
v6_cfg_max_sz:
.long 0x00004000        // 16384 bytes
v6_magic_val:
.long 0x4344464D        // "MFDC"
v6_hdr_sz_val:
.long 0x00000088        // MFDC v3 header size (136 B)
v6_max_str_binds:
.long 0x00000180        // 384
v6_max_ram_runs:
.long 0x00000080        // 128

// ---------------------------------------------------------------------------
// Validate section alignments, wraparound-safe bounds, NUL termination,
// and str_bind offsets + free-SID ownership (never overwrite live APP strings).
// Inputs: r11=V6_RT_BASE, r12=cfg, r14=total_size, r2=can_id_cnt, r3=desc_cnt, r5=str_bind_cnt.
// Returns r0=0 on OK, -1 on violation.
// ---------------------------------------------------------------------------
v6_validate_sections:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l v6_vs_hdr_sz,r8   // MFDC_HEADER_SIZE = 136 (0x88)

mov.l @(0x1c,r12),r0    // can_ids_off
cmp/hs r8,r0            // off >= 0x78?
bf v6_vs_fail_hi
cmp/hi r14,r0           // off <= total_size? (prevents u32 wraparound)
bt v6_vs_fail_hi
tst #0x3,r0
bf v6_vs_fail_hi
mov r2,r1
shll r1                 // can_id_count * 2
add r0,r1
cmp/hi r14,r1
bt v6_vs_fail_hi
// Validate cfg.can_ids[0..can_id_count-1]: standard 11-bit (<= 0x7FF) & strictly increasing!
mov r12,r1
add r0,r1               // cursor = &cfg.can_ids[0]
mov r2,r4               // remaining count
mov #-0x1,r6            // prev_id = -1
mov.l v6_vs_max_can,r9  // 0x7FF
v6_vs_cid_lp:
tst r4,r4
bt v6_vs_cid_ok
mov.w @r1+,r0
extu.w r0,r0
cmp/hi r9,r0            // > 0x7FF?
bt v6_vs_fail_hi
cmp/gt r6,r0            // cur > prev?
bf v6_vs_fail_hi
mov r0,r6
bra v6_vs_cid_lp
add #-0x1,r4
v6_vs_cid_ok:

mov.l @(0x20,r12),r0    // descs_off
cmp/hs r8,r0
bf v6_vs_fail_hi
cmp/hi r14,r0
bt v6_vs_fail_hi
tst #0x3,r0
bf v6_vs_fail_hi
mov r3,r1
shll2 r1                // * 4
mov r1,r6
shll2 r1                // * 16
shll r1                 // * 32
shll r6                 // * 8
add r6,r1               // desc_count * 40
add r0,r1
cmp/hi r14,r1
bt v6_vs_fail_hi

mov.l @(0x24,r12),r0    // str_binds_off
cmp/hs r8,r0
bf v6_vs_fail_hi
cmp/hi r14,r0
bt v6_vs_fail_hi
tst #0x3,r0
bf v6_vs_fail_hi
mov r5,r1
shll2 r1                // str_bind_count * 4
add r0,r1
cmp/hi r14,r1
bt v6_vs_fail_hi

mov.l @(0x28,r12),r6    // ram_patches_off
cmp/hs r8,r6
bf v6_vs_fail_hi
mov r6,r0
tst #0x3,r0
bf v6_vs_fail_hi
mov.l @(0x34,r12),r0    // ext_slots_off
cmp/hs r8,r0
bf v6_vs_fail_hi
cmp/hi r0,r6            // ram_patches_off <= ext_slots_off
bt v6_vs_fail_hi
tst #0x3,r0
bf v6_vs_fail_hi
mov.l @(0x2c,r12),r7    // str_pool_off
cmp/hs r8,r7
bf v6_vs_fail_hi
mov r0,r6               // save ext_slots_off in r6
mov r7,r0
tst #0x3,r0
bf v6_vs_fail_hi
cmp/hi r7,r6            // ext_slots_off <= str_pool_off
bt v6_vs_fail_hi
mov r6,r0               // restore r0 = ext_slots_off
// Check ext_slots_off + ext_slot_count * 100 <= str_pool_off
mov r12,r1
add #0x30,r1
mov.w @r1,r1
extu.w r1,r1            // ext_slot_count
mov #0x64,r6            // 100 bytes per MfdExtSlot
mulu.w r6,r1
sts MACL,r6
add r0,r6
cmp/hi r7,r6            // ext_slots_off + count*100 <= str_pool_off
bt v6_vs_fail_hi
cmp/hs r14,r7           // str_pool_off < total_size
bt v6_vs_fail_hi
bra v6_vs_es_start
nop
v6_vs_fail_hi:
bra v6_vs_fail
nop
v6_vs_es_start:

// Validate every ext_slot entry: content_id in 34..63 (or 8/10 with slot_flags==0), res.id == content_id, layout_subtype <= 5
mov r0,r6
add r12,r6              // r6 = ext_slots cursor
v6_vs_es_loop:
tst r1,r1
bt v6_vs_es_done
mov.l @(0x00,r6),r0     // content_id
mov #0x22,r9
cmp/hs r9,r0
bt v6_vs_es_hi_chk
// Allow Speed(8) or Active Map(10) when slot_flags == 0 (dial scale/res only)
mov.l @(0x0c,r6),r9
tst r9,r9
bf v6_vs_fail_mid
cmp/eq #0x8,r0
bt v6_vs_es_id_ok
cmp/eq #0xa,r0
bt v6_vs_es_id_ok
v6_vs_fail_mid:
bra v6_vs_fail
nop
v6_vs_es_hi_chk:
mov #0x3f,r9
cmp/hi r9,r0
bt v6_vs_fail_mid
v6_vs_es_id_ok:
mov.l @(0x34,r6),r9     // res[0] == content_id
cmp/eq r0,r9
bf v6_vs_fail_mid
mov.l @(0x38,r6),r0     // layout_subtype <= 5
mov #0x5,r9
cmp/hi r9,r0
bt v6_vs_fail_mid
mov.l @(0x04,r6),r0     // picker_str_id <= 0xC52A
mov.l v6_vs_max_sid,r9
cmp/hi r9,r0
bt v6_vs_fail_mid
mov.l @(0x08,r6),r0     // short_str_id <= 0xC52A
cmp/hi r9,r0
bt v6_vs_fail_mid
mov r6,r4
add #0x3c,r4            // res[2..11]: 7 tick SIDs + title + unit + unit2 (0xFFFFFFFF or <= 0xC52A)
mov #0x0a,r2
v6_vs_es_r_lp:
mov.l @r4+,r0
add #0x1,r0             // 0xFFFFFFFF -> 0
tst r0,r0
bt v6_vs_es_r_ok
add #-0x1,r0
cmp/hi r9,r0
bt v6_vs_fail_mid
v6_vs_es_r_ok:
dt r2
bf v6_vs_es_r_lp
add #0x64,r6
bra v6_vs_es_loop
add #-0x1,r1
v6_vs_es_done:
// Validate Phase B v3 sections: view_meta_off (+0x78), view_meta_count (+0x7C <= 64),
// ui_sids_count (+0x7E <= 80), page_defs_off (+0x80, 176 B), ui_sids_off (+0x84)
mov r12,r1
add #0x78,r1
mov.l @(0x00,r1),r0     // view_meta_off
cmp/hs r8,r0
bf v6_vs_fail_mid
cmp/hi r7,r0            // <= str_pool_off
bt v6_vs_fail_mid
tst #0x3,r0
bf v6_vs_fail_mid
mov r0,r4               // save view_meta_off
mov.w @(0x04,r1),r0     // view_meta_count (<= 64)
extu.w r0,r6
mov #0x40,r9
cmp/hi r9,r6
bt v6_vs_fail_mid
mov r6,r3               // save view_meta_count
shll2 r6
shll2 r6
shll r6                 // count * 32 bytes per MfdViewMeta
add r4,r6
cmp/hi r7,r6
bt v6_vs_fail_mid
// Validate every view_meta[i] SID field (title/unit + picker/min/mid/max <= 0xC52A)
mov r12,r6
add r4,r6               // r6 = &view_metas[0]
mov.l v6_vs_max_sid,r9
v6_vs_vm_lp:
tst r3,r3
bt v6_vs_vm_done
mov.w @(0x04,r6),r0     // title_sid
extu.w r0,r0
cmp/hi r9,r0
bt v6_vs_fail_mid
mov.w @(0x06,r6),r0     // unit_sid
extu.w r0,r0
cmp/hi r9,r0
bt v6_vs_fail_mid
mov r6,r4
add #0x18,r4            // picker_sid, min_sid, mid_sid, max_sid (4 x u16)
mov #0x4,r0
v6_vs_vm4_lp:
mov.w @r4+,r2
extu.w r2,r2
cmp/hi r9,r2
bt v6_vs_fail_mid
dt r0
bf v6_vs_vm4_lp
add #0x20,r6
bra v6_vs_vm_lp
add #-0x1,r3
v6_vs_vm_done:
mov.l @(0x08,r1),r0     // page_defs_off
cmp/hs r8,r0
bf v6_vs_fail
cmp/hi r7,r0            // <= str_pool_off (u32 wraparound guard)
bt v6_vs_fail
tst #0x3,r0
bf v6_vs_fail
mov.l v6_vs_pdefs_sz,r9 // 11 * 16 = 176 bytes
add r0,r9
cmp/hi r7,r9
bt v6_vs_fail
mov.l @(0x0c,r1),r0     // ui_sids_off
cmp/hs r8,r0
bf v6_vs_fail
cmp/hi r7,r0            // <= str_pool_off (u32 wraparound guard)
bt v6_vs_fail
tst #0x3,r0
bf v6_vs_fail
mov r0,r4               // save ui_sids_off
mov.w @(0x06,r1),r0     // ui_sids_count (<= 80)
extu.w r0,r6
mov #0x50,r9
cmp/hi r9,r6
bt v6_vs_fail
mov r6,r3               // save ui_sids_count
shll r6
add r4,r6
cmp/hi r7,r6
bt v6_vs_fail
// Validate every ui_sids[i]: 0 or within owned UI SID whitelist [0x4589..0x48A6]
mov r12,r6
add r4,r6
mov.l v6_vs_sid_lo,r4
mov.l v6_vs_sid_hi,r9
v6_vs_us_lp:
tst r3,r3
bt v6_vs_us_done
mov.w @r6+,r0
extu.w r0,r0
tst r0,r0
bt v6_vs_us_nx
cmp/hs r4,r0
bf v6_vs_fail
cmp/hi r9,r0
bt v6_vs_fail
v6_vs_us_nx:
bra v6_vs_us_lp
add #-0x1,r3
v6_vs_us_done:

// Guarantee str_pool ends with NUL byte at cfg[total_size - 1]
mov r12,r1
add r14,r1
add #-0x1,r1
mov.b @r1,r0
tst r0,r0
bf v6_vs_fail

// Validate every str_bind:
//   1. str_off < (total_size - str_pool_off)
//   2. 0x4589 <= sid <= 0x4755
//   3. 0x09fe6a60[sid] == NULL OR sid is already owned by us (in bound_sids_cur)
mov r14,r6
sub r7,r6               // r6 = str_pool_len
mov.l @(0x24,r12),r1
add r12,r1              // r1 = str_binds ptr
mov r5,r2               // r2 = str_bind_count
mov.l v6_vs_uistr_va,r8
v6_vs_sb_loop:
tst r2,r2
bt v6_vs_ok
mov.w @r1,r3
extu.w r3,r3            // r3 = sid
mov.w @(0x02,r1),r0
extu.w r0,r0            // r0 = str_off
cmp/hs r6,r0
bt v6_vs_fail
mov.l v6_vs_sid_lo,r0
cmp/hs r0,r3
bf v6_vs_fail
mov.l v6_vs_sid_hi,r0
cmp/hi r0,r3
bt v6_vs_fail
// Check 0x09fe6a60[sid] == NULL?
mov r3,r0
shll2 r0
mov.l @(r0,r8),r0
tst r0,r0
bt v6_vs_sb_next        // NULL slot in stock APP.BIN -> safe!
// Non-NULL: accept ONLY if sid is in bound_sids_cur[0..bound_sid_count)
mov.l @(0x14,r11),r4    // old bound_sid_count
mov.l @(0x10,r11),r7    // heap_buf
tst r7,r7
bt v6_vs_fail
mov.l v6_vs_bsids_off,r0
add r0,r7               // heap_buf + 0x2068 (bound_sids_cur)
v6_vs_own_lp:
tst r4,r4
bt v6_vs_fail           // live APP.BIN string (not owned by v6) -> REJECT!
mov.w @r7+,r9
extu.w r9,r9
cmp/eq r3,r9
bt v6_vs_sb_next
bra v6_vs_own_lp
add #-0x1,r4
v6_vs_sb_next:
add #0x4,r1
bra v6_vs_sb_loop
add #-0x1,r2

v6_vs_ok:
bra v6_vs_ret
mov #0x0,r0
v6_vs_fail:
mov #-0x1,r0
v6_vs_ret:
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
v6_vs_uistr_va:
.long 0x09FE6A60
v6_vs_bsids_off:
.long 0x00002068
v6_vs_sid_lo:
.long 0x00004589
v6_vs_sid_hi:
.long 0x000048A6
v6_vs_max_sid:
.long 0x0000C52A
v6_vs_hdr_sz:
.long 0x00000088
v6_vs_pdefs_sz:
.long 0x000000B0
v6_vs_max_can:
.long 0x000007FF

// ---------------------------------------------------------------------------
// Validate descriptor safety invariants and (when r5 != 0) live CAN subset.
// Inputs: r4 = cfg_ptr, r5 = check_live_can (0 = structural only, 1 = live subset).
// Uses r9=module_base, r10=MFS1. Returns 0 on OK, -1 on error.
// ---------------------------------------------------------------------------
v6_validate_can_subset:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15

// If check_live_can == 0 (r5 == 0): validate against cfg.can_ids itself (pre-sync pass)
tst r5,r5
bf v6_vcs_live_tbl
mov r4,r1
add #0x14,r1
mov.w @r1,r12
extu.w r12,r12          // allowed_count = cfg.can_id_count
mov.l @(0x1c,r4),r13
add r4,r13              // allowed_u16_ptr = cfg.can_ids[]
bra v6_vcs_loop_init
nop

v6_vcs_live_tbl:
// Determine live allowed table: if control.registered_count > 0 use control+0xB0,
// else use module_base + 0x40 (count at module_base + 0x2C)
mov.l @(0x0c,r10),r1    // control
mov r1,r2
add #0x4c,r2
mov.l @r2,r12           // r12 = allowed_count
tst r12,r12
bt v6_vcs_use_mfm
mov.l v6_vcs_reg_off,r0
add r0,r1
mov r1,r13              // r13 = allowed_u16_ptr
bra v6_vcs_loop_init
nop
v6_vcs_use_mfm:
mov r9,r1
add #0x2c,r1
mov.w @r1,r12
extu.w r12,r12          // MFM1.can_id_count (u16 at +0x2C)
mov r9,r13
add #0x40,r13           // MFM1.can_ids[]

v6_vcs_loop_init:
// Stack frame (12 B): @(0,r15)=desc_idx, @(4,r15)=str_pool_len, @(8,r15)=cfg_ptr
add #-0xc,r15
mov.l r4,@(0x08,r15)
mov.l @(0x08,r4),r0     // total_size
mov.l @(0x2c,r4),r1     // str_pool_off
sub r1,r0
mov.l r0,@(0x04,r15)    // str_pool_len
mov #0x0,r0
mov.l r0,@(0x00,r15)    // desc_idx = 0

mov r4,r1
add #0x16,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = desc_count
mov.l @(0x20,r4),r14
add r4,r14              // r14 = descs ptr
mov.l @(0x1c,r4),r6
add r4,r6               // r6 = cfg.can_ids ptr
mov r4,r1
add #0x14,r1
mov.w @r1,r7
extu.w r7,r7            // r7 = cfg.can_id_count

v6_vcs_desc_loop:
tst r8,r8
bf v6_vcs_desc_body
bra v6_vcs_ok
nop
v6_vcs_desc_body:
mov.b @(0x05,r14),r0    // flags
tst #0x10,r0            // bit4 = DESC_FLAG_COMPUTED
bf v6_vcs_chk_comp

// Normal CAN descriptor: resolve can_id_idx in cfg.can_ids and allowed table
mov.w @r14,r0
extu.w r0,r0            // can_id_idx
cmp/hs r7,r0
bt v6_vcs_fail_near
shll r0
mov.w @(r0,r6),r5
extu.w r5,r5            // r5 = descriptor's CAN ID
mov #0x0,r2
v6_vcs_search:
cmp/hs r12,r2
bt v6_vcs_fail_near
mov r2,r0
shll r0
mov.w @(r0,r13),r1
extu.w r1,r1
cmp/eq r5,r1
bt v6_vcs_chk_can_bits
bra v6_vcs_search
add #0x1,r2

v6_vcs_chk_can_bits:
mov.b @(0x03,r14),r0
extu.b r0,r2            // start_bit
mov #0x7,r1
cmp/hi r1,r2
bt v6_vcs_fail_near
mov.b @(0x04,r14),r0
extu.b r0,r5            // bit_length
tst r5,r5
bt v6_vcs_fail_near
mov #0x20,r1
cmp/eq r1,r5            // reject unsigned 32-bit (dmuls.l is signed)
bf v6_vcs_len_ok
mov.b @(0x05,r14),r0
tst #0x01,r0
bt v6_vcs_fail_near
v6_vcs_len_ok:
add r2,r5               // start_bit + bit_length
cmp/hi r1,r5
bt v6_vcs_fail_near
add #0x7,r5
shlr2 r5
shlr r5                 // byte_count
mov.b @(0x02,r14),r0
extu.b r0,r0            // start_byte
add r5,r0
mov #0x8,r1
cmp/hi r1,r0
bt v6_vcs_fail_near
bra v6_vcs_chk_common
nop

v6_vcs_fail_near:
bra v6_vcs_fail
nop

v6_vcs_chk_comp:
// Computed descriptor: op_code <= 9, src_a < desc_idx, and (DV_DT: 1<=period<=100 | binary: src_b < desc_idx)
mov.w @r14,r0
extu.w r0,r5            // r5 = op_code (0..9)
mov #0x9,r1
cmp/hi r1,r5
bt v6_vcs_fail_near
mov.l @(0x00,r15),r2    // r2 = desc_idx
mov.b @(0x02,r14),r0
extu.b r0,r0            // src_a
cmp/hs r2,r0            // require src_a < desc_idx (acyclic DAG)
bt v6_vcs_fail_near
mov #0x8,r1
cmp/eq r1,r5            // op_code == 8 (DV_DT)?
bt v6_vcs_chk_dvdt
mov.b @(0x03,r14),r0
extu.b r0,r0            // src_b
cmp/hs r2,r0            // require src_b < desc_idx
bt v6_vcs_fail_near
bra v6_vcs_chk_common
nop
v6_vcs_chk_dvdt:
mov.b @(0x04,r14),r0
extu.b r0,r0            // period_ticks (1..100)
tst r0,r0
bt v6_vcs_fail_near
mov #0x64,r1            // 100
cmp/hi r1,r0
bt v6_vcs_fail_near

v6_vcs_chk_common:
// Validate rshift <= 28
mov.b @(0x08,r14),r0
extu.b r0,r0
mov #0x1c,r1
cmp/hi r1,r0
bt v6_vcs_fail

// Optional DESC_FLAG_LOOKUP_MAP (bit5): meta = lut_off(u16) | lut_len(u8)<<16 | def(u8)<<24
mov.b @(0x05,r14),r0
tst #0x20,r0
bt v6_vcs_chk_target
mov.l @(0x24,r14),r2
extu.w r2,r5            // lut_off
shlr16 r2
extu.b r2,r2            // lut_len
tst r2,r2
bt v6_vcs_fail
add r2,r5               // lut_off + lut_len
mov.l @(0x04,r15),r1    // str_pool_len
cmp/hi r1,r5
bt v6_vcs_fail

v6_vcs_chk_target:
// DESC_FLAG_NO_PUBLISH (bit6) requires target_ext_id == 0
mov.b @(0x05,r14),r0
tst #0x40,r0
bt v6_vcs_pub_target
mov.b @(0x06,r14),r0
extu.b r0,r0
tst r0,r0
bf v6_vcs_fail
bra v6_vcs_desc_next
nop

v6_vcs_pub_target:
// target_ext_id in 1..33 or 35..64, slot_kind <= 3 (0 for >= 35), ring_idx <= 4
mov.b @(0x06,r14),r0
extu.b r0,r0            // target_ext_id
tst r0,r0
bt v6_vcs_fail
mov #0x40,r1            // 64
cmp/hi r1,r0
bt v6_vcs_fail
cmp/eq #0x22,r0         // 34 (internal 33 Blank) is forbidden
bt v6_vcs_fail
mov r0,r2

mov.b @(0x07,r14),r0
extu.b r0,r0            // slot_kind
mov #0x3,r1
cmp/hi r1,r0
bt v6_vcs_fail
mov #0x22,r1
cmp/hi r1,r2            // target_ext_id >= 35 (Stage 2 custom dial)?
bf v6_vcs_chk_ring
tst r0,r0               // Stage 2 slots must use SLOT_KIND_SCALAR_INT32 (0)
bf v6_vcs_fail
bra v6_vcs_desc_next
nop
v6_vcs_chk_ring:
mov #0x3,r1
cmp/eq r1,r0            // gforce ring?
bf v6_vcs_desc_next
mov.b @(0x09,r14),r0
extu.b r0,r0            // ring_idx
mov #0x4,r1
cmp/hi r1,r0
bt v6_vcs_fail

v6_vcs_desc_next:
mov.l @(0x00,r15),r0
add #0x1,r0
mov.l r0,@(0x00,r15)
add #0x28,r14           // next 40-byte MfdDesc
bra v6_vcs_desc_loop
add #-0x1,r8

v6_vcs_ok:
bra v6_vcs_ret
mov #0x0,r0
v6_vcs_fail:
mov #-0x1,r0
v6_vcs_ret:
add #0xc,r15
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

.align 4
v6_vcs_reg_off:
.long 0x000000B0

// ---------------------------------------------------------------------------
// Validate all RAM patch runs lie strictly inside WHITELISTED_RAM_RANGES.
// r4 = cfg_ptr. Returns 0 on OK, -1 on violation.
// ---------------------------------------------------------------------------
v6_validate_ram_runs:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15

mov r4,r1
add #0x1a,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = ram_run_count
mov.l @(0x28,r4),r12
add r4,r12              // r12 = cursor
mov.l @(0x34,r4),r13
add r4,r13              // r13 = end of ram_patches section (ext_slots_off)
mov #0x0,r4             // r4 = cumulative total_words across all runs (<= 512)

v6_vrr_loop:
tst r8,r8
bt v6_vrr_ok
mov r12,r0
add #0x8,r0
cmp/hi r13,r0
bt v6_vrr_fail
mov.l @r12+,r5          // hdr = start_va (bit0=1 -> compact single-word run)
mov r5,r0
tst #0x1,r0
bt v6_vrr_multi
add #-0x1,r5
mov #0x1,r6
bra v6_vrr_have_cnt
nop
v6_vrr_multi:
mov.l @r12+,r6          // r6 = word_cnt
tst r6,r6
bt v6_vrr_fail
v6_vrr_have_cnt:
// Enforce 1 <= word_cnt <= 512 BEFORE shll2 (blocks u32 wraparound like 0x40000001!)
// and cumulative total_words <= 512 (guarantees undo journal never overflows).
mov.l v6_vrr_max_words,r0
cmp/hi r0,r6
bt v6_vrr_fail
add r6,r4
cmp/hi r0,r4
bt v6_vrr_fail
mov r5,r0
tst #0x3,r0             // 4-byte aligned?
bf v6_vrr_fail
mov r6,r7
shll2 r7                // r7 = byte_len (<= 2048, guaranteed no wrap)
mov r12,r0
add r7,r0
cmp/hi r13,r0           // fits inside section?
bt v6_vrr_fail
mov r5,r14
add r7,r14              // r14 = end_va
cmp/hs r14,r5           // check no wrap
bt v6_vrr_fail

// Check [r5, r14) falls completely within one of the 6 whitelisted ranges
mova v6_ram_wl_table,r0
mov r0,r1
mov #0x6,r2
v6_vrr_wl_loop:
mov.l @r1+,r3           // lo
mov.l @r1+,r0           // hi
cmp/hs r3,r5            // start_va >= lo?
bf v6_vrr_wl_next
cmp/hi r0,r14           // end_va <= hi? (i.e. NOT end_va > hi)
bf v6_vrr_wl_match
v6_vrr_wl_next:
dt r2
bf v6_vrr_wl_loop
bra v6_vrr_fail
nop

v6_vrr_wl_match:
add r7,r12              // advance past run data words
bra v6_vrr_loop
add #-0x1,r8

v6_vrr_ok:
bra v6_vrr_ret
mov #0x0,r0
v6_vrr_fail:
mov #-0x1,r0
v6_vrr_ret:
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

.align 4
v6_vrr_max_words:
.long 0x00000200        // MAX_RAM_PATCH_WORDS = 512
v6_ram_wl_table:
.long 0x09F0147C, 0x09F019AC
.long 0x0A1707E8, 0x0A1709E0
.long 0x0A17179C, 0x0A171B20
.long 0x0A172DD0, 0x0A173454
.long 0x0A1736A0, 0x0A1766A0
.long 0x0C821DFC, 0x0C821F30

// ---------------------------------------------------------------------------
// Commit validated MFDC config (r4 = new_cfg_ptr). Uses r10=MFS1, r11=V6_RT_BASE.
// Runs only in HDLMFD_Task context (ACTIVATE or WORKER hot-swap).
// Zero-UAF / zero-NULL-window ordering:
//   1. Flush any old deferred_free_ptr (already elapsed from earlier swap)
//   2. Disable active Input Value routes
//   3. Publish new active_cfg_ptr (keep old_cfg on stack for 1s deferred free)
//   4. Copy dial_fmt[32] -> 0x0ECCD610
//   5. Bind all NEW custom strings directly into 0x09fe6a60 (no NULL window!)
//   6. Apply whitelisted RAM patches (UI pointers now point to live new SIDs)
//   7. Clear ONLY stale SIDs in old_sids \ new_sids, then save new_sids
//   8. Reset graph decimation timestamps & schedule 1s deferred free of old_cfg
// ---------------------------------------------------------------------------
v6_apply_cfg:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r4,r12              // r12 = new_cfg_ptr

// 1. Flush any lingering deferred_free_ptr before starting a new commit
mov.l v6_app_def_va,r1
mov.l @r1,r4
tst r4,r4
bt v6_app_no_def_flush
mov #0x0,r0
mov.l r0,@r1
mov.l @(0x14,r10),r1    // OSM_Free
jsr @r1
nop
v6_app_no_def_flush:

// 2. Disable previously active Input Value routes
bsr v6_disable_active_routes
nop

// 3. Save old active_cfg_ptr on stack and publish new active_cfg_ptr
mov.l @(0x00,r11),r0
mov.l r0,@-r15          // @(0, r15) = old_cfg_ptr
mov.l r12,@(0x00,r11)

// 4. Copy dial_fmt[64] (cfg + 0x38) -> 0x0ECCDB20 (16 u32 words)
mov r12,r1
add #0x38,r1
mov.l v6_dial_fmt_va,r2
mov #0x10,r3
v6_copy_fmt:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_copy_fmt

// 4b. Restore any previously patched RAM words to stock values before rebinding SIDs,
//     so untouched slots in a smaller hot-reload config revert cleanly to stock labels/scales!
bsr v6_restore_ram
nop

// 5. Bind NEW custom strings directly: { u16 sid, u16 str_off } -> 0x09fe6a60[sid]
//    (All SIDs were already verified against [0x4589..0x48A6] & NULL/owned in v6_validate_sections.)
//    Record new SIDs in heap_buf + 0x2368 (bound_sids_tmp); new count -> r7 -> stack
mov r12,r1
add #0x18,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = str_bind_count
mov.l @(0x24,r12),r13
add r12,r13             // r13 = str_binds ptr
mov.l @(0x2c,r12),r14
add r12,r14             // r14 = str_pool ptr
mov.l v6_ui_str_tbl,r5
mov.l @(0x10,r11),r6    // heap_buf
mov.l v6_bound_tmp_off,r0
add r0,r6               // heap_buf + 0x2368 (bound_sids_tmp)
mov #0x0,r7             // new bound count
v6_bind_loop:
tst r8,r8
bt v6_bind_done
mov.w @r13+,r2
extu.w r2,r2            // sid
mov.w @r13+,r3
extu.w r3,r3            // str_off
add r14,r3              // heap C-string pointer
mov r2,r0
shll2 r0
mov.l r3,@(r0,r5)       // 0x09fe6a60[sid] = new_str_ptr
mov.w r2,@r6            // record new sid in bound_sids_tmp
add #0x2,r6
add #0x1,r7
bra v6_bind_loop
add #-0x1,r8
v6_bind_done:
mov.l r7,@-r15          // @(0, r15) = new_sid_count, @(4, r15) = old_cfg_ptr

// 6. Apply whitelisted RAM patch runs while recording {va, orig_val} into undo journal
//    (undo journal lives at gforce_rings_base + 4200, capacity 512 entries; undo_count == 0 now)
mov r12,r1
add #0x1a,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = ram_run_count
mov.l @(0x28,r12),r13
add r12,r13             // r13 = runs cursor
mov.l @(0x10,r11),r5    // gforce_rings_base
tst r5,r5
bt v6_patch_no_undo
mov.l v6_app_rings_sz,r0
add r0,r5               // r5 = undo_table cursor (gforce_rings_base + 4200)
v6_patch_no_undo:
mov #0x0,r6             // r6 = undo_count
v6_patch_run_loop:
tst r8,r8
bt v6_patch_done
mov.l @r13+,r1          // hdr = target_va (bit0=1 -> compact single-word run)
mov r1,r0
tst #0x1,r0
bt v6_patch_multi
add #-0x1,r1
bra v6_patch_word_loop
mov #0x1,r2
v6_patch_multi:
mov.l @r13+,r2          // word_cnt
v6_patch_word_loop:
// Save original RAM word into undo journal before overwriting (guarded against NULL)
tst r5,r5
bt v6_patch_skip_undo
mov.l @r1,r3
mov.l r1,@r5
add #0x4,r5
mov.l r3,@r5
add #0x4,r5
add #0x1,r6
v6_patch_skip_undo:
mov.l @r13+,r0
mov.l r0,@r1
add #0x4,r1
dt r2
bf v6_patch_word_loop
bra v6_patch_run_loop
add #-0x1,r8
v6_patch_done:
mov.l v6_app_undo_cnt_va,r1
mov.l r6,@r1            // store undo_count

// 6b. Populate Stage 2 extended tables (scales/resources/picker/short-title)
//     and bind APP.BIN pointers/counts (or restore stock if ext_slot_count == 0).
bsr v6_apply_stage2_slots
nop

// 6c. Apply Phase B universal view metadata, 11-page editable unlock, and L0/L1/L2 hooks.
mov.l v6_app_pb_apply_va,r0
bsr v6_pic_call
nop

// 7. Unbind ONLY stale SIDs (in bound_sids_cur but NOT in bound_sids_tmp)
mov.l @r15+,r7          // r7 = new_sid_count
mov.l @(0x14,r11),r3    // r3 = old_sid_count
mov.l @(0x10,r11),r2    // heap_buf
mov.l v6_bound_sids_off,r0
add r0,r2               // heap_buf + 0x2068 (old_sids ptr)
mov.l v6_ui_str_tbl,r5
v6_stale_outer:
tst r3,r3
bt v6_stale_done
mov.w @r2+,r1
extu.w r1,r1            // old_sid
// Search old_sid in bound_sids_tmp[0..r7)
mov.l @(0x10,r11),r4
mov.l v6_bound_tmp_off,r0
add r0,r4
mov r7,r6
v6_stale_inner:
tst r6,r6
bt v6_stale_clear
mov.w @r4+,r0
extu.w r0,r0
cmp/eq r1,r0
bt v6_stale_keep
bra v6_stale_inner
add #-0x1,r6
v6_stale_clear:
mov r1,r0
shll2 r0
mov #0x0,r6
mov.l r6,@(r0,r5)       // 0x09fe6a60[old_sid] = NULL (confirmed unused!)
v6_stale_keep:
bra v6_stale_outer
add #-0x1,r3
v6_stale_done:

// Copy bound_sids_tmp[0..r7) -> bound_sids_cur and store bound_sid_count = r7
mov.l r7,@(0x14,r11)
mov.l @(0x10,r11),r1
mov.l v6_bound_tmp_off,r0
add r0,r1
mov.l @(0x10,r11),r2
mov.l v6_bound_sids_off,r0
add r0,r2
mov r7,r3
v6_copy_sids:
tst r3,r3
bt v6_copy_sids_done
mov.w @r1+,r0
mov.w r0,@r2
add #0x2,r2
bra v6_copy_sids
add #-0x1,r3
v6_copy_sids_done:

// 8. Clear 5x float32[210] graph rings (4200 B) and ring_last_shift_tick[0..4] = 0
mov.l @(0x10,r11),r1
tst r1,r1
bt v6_skip_clr_rings
mov.l v6_app_rings_sz,r2
add r1,r2
mov #0x0,r0
v6_app_clr_rings:
mov.l r0,@r1
add #0x4,r1
cmp/hs r2,r1
bf v6_app_clr_rings
v6_skip_clr_rings:
mov.l v6_app_def_va,r2
add #0x8,r2
mov #0x0,r0
mov #0x5,r3
v6_clr_rticks:
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_clr_rticks

mov.l @r15+,r4          // r4 = old_cfg_ptr
tst r4,r4
bt v6_no_old_defer
mov.l r4,@-r15
// Live hot-swap: apply any changed [pages.*] defs directly into active RAM palettes/views
mov.l v6_app_tr3_pg_va,r0
bsr v6_pic_call
nop
mov r10,r1
add #0x40,r1
mov.l @r1,r1            // get_tick_10ms()
jsr @r1
nop
add #0x64,r0            // deadline = now_tick + 100 (1000 ms)
mov.l @r15+,r4
mov.l v6_app_def_va,r1
mov.l r4,@(0x00,r1)     // deferred_free_ptr = old_cfg_ptr
mov.l r0,@(0x04,r1)     // deferred_free_deadline = now + 100
v6_no_old_defer:

// 7. Resolve live mailbox index (desc_mb_idx[i]) & clear shadow[32]
mov.l @(0x0c,r10),r1    // control
mov r1,r2
add #0x4c,r2
mov.l @r2,r5            // r5 = control.registered_count
mov.l v6_app_reg_off,r0
add r0,r1
mov r1,r6               // r6 = control.reg_ids (u16[])

mov r12,r1
add #0x16,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = desc_count
mov.l @(0x20,r12),r13
add r12,r13             // r13 = descs ptr
mov.l @(0x1c,r12),r14
add r12,r14             // r14 = cfg.can_ids ptr
mov.l v6_mb_idx_va,r7
mov.l v6_shadow_va,r4
mov #0x0,r3             // desc loop idx
v6_res_loop:
cmp/hs r8,r3
bt v6_res_done
mov.b @(0x05,r13),r0    // flags
tst #0x10,r0            // bit4 = DESC_FLAG_COMPUTED -> no CAN mailbox
bt v6_res_can
mov #-0x2,r2            // 0xFE sentinel for computed
bra v6_res_store_idx
nop
v6_res_can:
mov.w @r13,r0
extu.w r0,r0            // cfg can_id_idx
shll r0
mov.w @(r0,r14),r1
extu.w r1,r1            // descriptor CAN ID
// Find live index in control.reg_ids[0..r5); store 0xFF if absent
mov #0x0,r2
v6_res_find:
cmp/hs r5,r2
bt v6_res_not_found
mov r2,r0
shll r0
mov.w @(r0,r6),r0
extu.w r0,r0
cmp/eq r1,r0
bt v6_res_store_idx
bra v6_res_find
add #0x1,r2
v6_res_not_found:
mov #-0x1,r2            // 0xFF sentinel
v6_res_store_idx:
mov.b r2,@r7
add #0x1,r7
// Clear shadow[i] (16 bytes) + desc_last_val[i] and store ext_id at +0x0C
mov #0x0,r0
mov.l r0,@(0x00,r4)
mov.l r0,@(0x04,r4)
mov.l r0,@(0x08,r4)
mov.l @(0x10,r11),r1    // heap_buf
tst r1,r1
bt v6_res_skip_lv
mov.l v6_last_val_off,r2
add r2,r1
mov r3,r2
shll2 r2
add r2,r1
mov.l r0,@r1
v6_res_skip_lv:
mov.b @(0x06,r13),r0
extu.b r0,r0
mov.l r0,@(0x0c,r4)
add #0x10,r4
add #0x28,r13
bra v6_res_loop
add #0x1,r3
v6_res_done:

// Increment reload_count
mov.l @(0x0c,r11),r0
add #0x1,r0
mov.l r0,@(0x0c,r11)

mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Restore all RAM words recorded in undo journal in reverse order (LIFO),
// then reset undo_count = 0. Uses r11=V6_RT_BASE; clobbers r0..r4.
// ---------------------------------------------------------------------------
v6_restore_ram:
mov.l v6_app_undo_cnt_va,r4
mov.l @r4,r3            // r3 = undo_count
tst r3,r3
bt v6_rst_ret
mov.l @(0x10,r11),r1    // gforce_rings_base
tst r1,r1
bt v6_rst_zero_cnt
mov.l v6_app_rings_sz,r0
add r0,r1               // r1 = undo_table base
// Start at &undo_table[undo_count] and walk backwards (LIFO handles duplicate VAs cleanly)
mov r3,r0
shll2 r0
shll r0                 // undo_count * 8
add r0,r1
v6_rst_loop:
add #-0x8,r1
mov.l @(0x00,r1),r2     // saved va
mov.l @(0x04,r1),r0     // saved orig_val
mov.l r0,@r2
dt r3
bf v6_rst_loop
v6_rst_zero_cnt:
mov #0x0,r0
mov.l r0,@r4            // undo_count = 0
v6_rst_ret:
rts
nop

// ---------------------------------------------------------------------------
// Full clean teardown on event 3 (DEACTIVATE):
//   disable routes -> restore stock RAM -> clear custom SIDs & dial_fmt ->
//   free active_cfg, staged_prep, pending_hot, deferred_free, and rings+undo.
// Uses r10=MFS1, r11=V6_RT_BASE.
// ---------------------------------------------------------------------------
v6_deactivate_cleanup:
sts.l PR,@-r15
mov #0x0,r0
mov.l r0,@(0x18,r11)    // active_flag = 0
bsr v6_disable_active_routes
nop
mov.l v6_app_pb_restore_va,r0
bsr v6_pic_call
nop
bsr v6_restore_stage2_tables
nop
bsr v6_restore_ram
nop
// Clear all bound custom string IDs in 0x09fe6a60 (before freeing heap_buf!)
mov.l @(0x14,r11),r3    // bound_sid_count
mov.l @(0x10,r11),r2    // heap_buf
tst r2,r2
bt v6_dc_sids_done
mov.l v6_bound_sids_off,r0
add r0,r2
mov.l v6_ui_str_tbl,r5
mov #0x0,r6
v6_dc_clr_sids:
tst r3,r3
bt v6_dc_sids_done
mov.w @r2+,r0
extu.w r0,r0
shll2 r0
mov.l r6,@(r0,r5)
bra v6_dc_clr_sids
add #-0x1,r3
v6_dc_sids_done:
mov #0x0,r6
mov.l r6,@(0x14,r11)    // bound_sid_count = 0
// Clear dial_fmt[64] (16 u32 words = 64 B @ 0x0ECCDB20..0x0ECCDB5F), s2_ext_input_ptr, and heap_buf_sz
mov.l v6_app_undo_cnt_va,r2
mov.l r6,@(0x0c,r2)     // 0x0ECCDB18 (s2_ext_input_ptr) = 0 before freeing heap_buf!
mov.l r6,@(0x10,r2)     // 0x0ECCDB1C (heap_buf_sz) = 0 before freeing heap_buf!
mov.l v6_dial_fmt_va,r2
mov #0x10,r3            // 16 u32 words (never touch 0x0ECCDB60..0x0ECCDE47 stage-1 mailboxes!)
v6_dc_clr_dfmt:
mov.l r6,@r2
add #0x4,r2
dt r3
bf v6_dc_clr_dfmt
// Free active_cfg (+0x00), pending_hot (+0x04), staged_prep (+0x08),
// rings+undo (+0x10), and deferred_free_ptr (0x0ECCDAF0) via compact helper.
mov r11,r12
bsr v6_dc_free_slot     // active_cfg_ptr (+0x00)
nop
add #0x4,r12
bsr v6_dc_free_slot     // pending_hot_cfg (+0x04)
nop
add #0x4,r12
bsr v6_dc_free_slot     // staged_prep_cfg (+0x08)
nop
add #0x8,r12
bsr v6_dc_free_slot     // gforce_rings_base (+0x10)
nop
mov.l v6_app_def_va,r12
bsr v6_dc_free_slot     // deferred_free_ptr (0x0ECCDAF0)
nop
v6_dc_done:
lds.l @r15+,PR
rts
nop
v6_dc_free_slot:
mov.l @r12,r4
tst r4,r4
bt v6_dc_fs_ret
mov #0x0,r0
mov.l @(0x14,r10),r1    // OSM_Free
jmp @r1
mov.l r0,@r12
v6_dc_fs_ret:
rts
nop

.align 4
v6_ui_str_tbl:
.long 0x09FE6A60
v6_dial_fmt_va:
.long 0x0ECCDB20
v6_mb_idx_va:
.long 0x0ECCD650
v6_shadow_va:
.long 0x0ECCD690
v6_last_val_off:
.long 0x00004368        // heap_buf + 0x4368 = desc_last_val[64] (256 B)
v6_bound_sids_off:
.long 0x00002068
v6_bound_tmp_off:
.long 0x00002368
v6_app_def_va:
.long 0x0ECCDAF0
v6_app_undo_cnt_va:
.long 0x0ECCDB0C
v6_app_rings_sz:
.long 0x00001068        // 4200 bytes (undo_table starts right after graph rings)
v6_app_reg_off:
.long 0x000000B0
v6_app_pb_apply_va:
.long v6_apply_phase_b
v6_app_pb_restore_va:
.long v6_restore_phase_b
v6_app_tr3_pg_va:
.long v6_tr3_refresh_changed_pages

// ---------------------------------------------------------------------------
// Position-independent long tail-call: target assemble-time VA in r0.
// Preserves r4..r7, r8..r14, and caller PR. Clobbers r0, r1, r2.
// ---------------------------------------------------------------------------
v6_pic_call:
sts PR,r2
bsr v6_pic_anchor
nop
v6_pic_anchor:
sts PR,r1
lds r2,PR
mov.l v6_pic_anchor_va,r2
sub r2,r1
add r1,r0
jmp @r0
nop
.align 4
v6_pic_anchor_va:
.long v6_pic_anchor

// ---------------------------------------------------------------------------
// Disable all currently active Input Value routes (mode = 0) using shadow[].
// Handles both stock (0x0A1709E0) and Stage 2 (0x0ECCDB60) slots safely.
// ---------------------------------------------------------------------------
v6_disable_active_routes:
sts.l PR,@-r15
mov.l @(0x00,r11),r1    // active_cfg_ptr
tst r1,r1
bt v6_dis_ret
mov r1,r2
add #0x16,r2
mov.w @r2,r3
extu.w r3,r3            // desc_count
mov.l v6_dis_shadow_va,r4
mov #0x0,r6
v6_dis_loop:
tst r3,r3
bt v6_dis_ret
mov.l @(0x0c,r4),r0     // last_ext_id
tst r0,r0
bt v6_dis_next
add #-0x1,r0            // internal_id = ext_id - 1
bsr v6_slot_input_ptr
nop
mov.l r6,@r2            // mode = 0
v6_dis_next:
mov.l r6,@(0x08,r4)     // shadow.valid = 0
add #0x10,r4
bra v6_dis_loop
add #-0x1,r3
v6_dis_ret:
lds.l @r15+,PR
rts
nop

.align 4
v6_dis_shadow_va:
.long 0x0ECCD690

// ---------------------------------------------------------------------------
// 20 ms worker: decode new CAN frames, check timeouts, publish HMI slots.
// Uses r10=MFS1, r11=V6_RT_BASE.
// ---------------------------------------------------------------------------
v6_run_worker:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
add #-0x18,r15          // stack frame: +0x00..+0x0F snap(16B), +0x10 now_tick, +0x14 desc_idx

mov.l @(0x00,r11),r12   // r12 = active_cfg_ptr
tst r12,r12
bf v6_wrk_has_cfg
bra v6_wrk_done
nop
v6_wrk_has_cfg:

// Get now_tick = get_tick_10ms()
mov r10,r1
add #0x40,r1
mov.l @r1,r1
jsr @r1
nop
mov.l r0,@(0x10,r15)    // now_tick

// Release deferred_free_ptr once 1-second grace period has elapsed
mov.l v6_wrk_def_va,r1
mov.l @(0x00,r1),r4
tst r4,r4
bt v6_wrk_no_def
mov.l @(0x04,r1),r2     // deadline
sub r2,r0               // (s32)(now_tick - deadline) >= 0?
cmp/pz r0
bf v6_wrk_no_def
mov #0x0,r0
mov.l r0,@(0x00,r1)
mov.l @(0x14,r10),r1    // OSM_Free
jsr @r1
nop
v6_wrk_no_def:

mov r12,r1
add #0x16,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = desc_count
mov.l @(0x20,r12),r13
add r12,r13             // r13 = current MfdDesc ptr
mov.l v6_wrk_shadow_va,r14  // r14 = current shadow ptr
mov #0x0,r0
mov.l r0,@(0x14,r15)    // desc_idx = 0

v6_wrk_loop:
mov.l @(0x14,r15),r0
cmp/hs r8,r0
bf v6_wrk_body
bra v6_wrk_done
nop
v6_wrk_body:
mov.b @(0x05,r13),r0    // flags
tst #0x10,r0            // bit4 = DESC_FLAG_COMPUTED?
bt v6_wrk_can

// Computed descriptor (evaluates earlier desc_last_val[] entries, zero CAN mailbox)
mov.l @(0x10,r15),r4    // now_tick
bsr v6_eval_computed
nop                     // returns r0=val, r1=status (0=invalid, 1=ok, 2=hold/skip)
tst r1,r1
bt v6_wrk_inv_near
mov #0x2,r2
cmp/eq r2,r1
bt v6_wrk_next_near
mov.l @(0x10,r15),r2
bra v6_wrk_post_extract
mov.l r2,@(0x08,r15)    // snap.tick = now_tick

v6_wrk_inv_near:
bra v6_wrk_invalid
nop

v6_wrk_can:
// Live mailbox ptr: mailboxes_base + desc_mb_idx[desc_idx] * 40
mov.l @(0x14,r15),r0
mov.l v6_wrk_mb_idx_va,r1
mov.b @(r0,r1),r2
extu.b r2,r2
mov #0x11,r0
cmp/hs r0,r2            // reject 0xFF sentinel or out-of-range mailbox idx
bt v6_wrk_next_near
bra v6_wrk_mb_ok
nop
v6_wrk_next_near:
bra v6_wrk_next
nop
v6_wrk_mb_ok:
mov r10,r1
add #0x4c,r1
mov.l @r1,r9            // mailboxes_base
mov r2,r0
shll2 r0
mov r0,r1
shll2 r0
shll r0
shll r1
add r1,r0
add r0,r9               // r9 = mailbox ptr

// Compare mailbox pub_gen against shadow.last_gen
mov.l @(0x20,r9),r3     // pub_gen
mov.l @(0x00,r14),r0    // shadow.last_gen
cmp/eq r3,r0
bt v6_wrk_chk_to_near

// Lock-free seqlock copy of 16-byte snapshot into @(0x00, r15)
v6_wrk_snap_retry:
mov.l @(0x20,r9),r3     // gen1
mov r3,r0
and #0x1,r0
shll2 r0
shll2 r0
mov r9,r1
add r0,r1               // slot ptr
mov.l @(0x00,r1),r4
mov.l @(0x04,r1),r5
mov.l @(0x08,r1),r6
mov.l @(0x0c,r1),r7
mov.l @(0x20,r9),r2     // gen2
cmp/eq r3,r2
bf v6_wrk_snap_retry
mov.l r4,@(0x00,r15)
mov.l r5,@(0x04,r15)
mov.l r6,@(0x08,r15)
mov.l r7,@(0x0c,r15)
mov.l r3,@(0x00,r14)    // shadow.last_gen = gen

// Decode raw signal from snapshot @(0x00, r15) using descriptor r13
mov r15,r4
mov r13,r5
bsr v6_extract_raw
nop
// r0 = signed/unsigned raw, r1=1 ok, r1=0 short
tst r1,r1
bt v6_wrk_invalid

v6_wrk_post_extract:
// Optional declarative u8 LUT in str_pool (bit5 = DESC_FLAG_LOOKUP_MAP)
mov r0,r4               // save raw in r4
mov.b @(0x05,r13),r0
tst #0x20,r0
bt v6_wrk_fp_start
mov.l @(0x24,r13),r2    // meta = lut_off(u16) | lut_len(u8)<<16 | def(u8)<<24
extu.w r2,r3            // r3 = lut_off
shlr16 r2
extu.b r2,r5            // r5 = lut_len
shlr8 r2
extu.b r2,r6            // r6 = def_val
cmp/hs r5,r4            // unsigned: r4 >= lut_len (including negative) -> def_val
bt v6_wrk_lut_def
mov.l @(0x2c,r12),r1    // str_pool_off
add r12,r1
add r3,r1               // r1 = str_pool + lut_off
mov r4,r0
mov.b @(r0,r1),r4
bra v6_wrk_fp_start
extu.b r4,r4
v6_wrk_lut_def:
mov r6,r4
bra v6_wrk_fp_start
nop

v6_wrk_chk_to_near:
bra v6_wrk_check_timeout
nop

v6_wrk_fp_start:
mov r4,r0               // r0 = raw (or LUT-mapped value)

// Fixed-point math: ((s64)raw * (s64)scale_fp + bias) >> rshift + offset_out
// Rejects any s32 overflow (either post-shift or on offset_out add) as invalid!
mov.l @(0x0c,r13),r5    // scale_fp
dmuls.l r0,r5
sts MACH,r1             // hi32
sts MACL,r2             // lo32
mov.b @(0x08,r13),r0
extu.b r0,r3            // rshift (0..28)
tst r3,r3
bt v6_fp_chk_ovf
mov r3,r0
add #-0x1,r0
mov #0x1,r4
shld r0,r4              // rounding bias = 1 << (rshift - 1)
clrt
addc r4,r2
mov #0x0,r0
addc r0,r1              // 64-bit (r1:r2) += bias
neg r3,r0
mov r1,r5
shld r0,r2              // r2 >>>= rshift (logical)
shad r0,r5              // r5 = (s32)hi32 >> rshift
mov #0x20,r0
sub r3,r0
shld r0,r1              // r1 <<= (32 - rshift)
or r1,r2                // r2 = shifted lo32
mov r5,r1               // r1 = shifted hi32
v6_fp_chk_ovf:
// Signed 32-bit range check: hi32 (r1) must equal sign-extension of r2 (r2 >> 31)
mov #-0x1f,r4
mov r2,r0
shad r4,r0
cmp/eq r1,r0
bf v6_wrk_invalid
mov.l @(0x10,r13),r0    // offset_out
addv r0,r2              // r2 += offset_out; T=1 on signed 32-bit overflow
bt v6_wrk_invalid

// Validate [valid_min, valid_max]
mov.l @(0x14,r13),r0    // valid_min
cmp/ge r0,r2
bf v6_wrk_invalid
mov.l @(0x18,r13),r0    // valid_max
cmp/gt r0,r2
bt v6_wrk_invalid

// Clamp [clamp_min, clamp_max]
mov.l @(0x1c,r13),r0    // clamp_min
cmp/ge r0,r2
bt v6_clamp_hi
mov r0,r2
v6_clamp_hi:
mov.l @(0x20,r13),r0    // clamp_max
cmp/gt r0,r2
bf v6_clamp_ok
mov r0,r2
v6_clamp_ok:

// Record valid timestamp, store desc_last_val[i], & publish (unless NO_PUBLISH)
mov.l @(0x08,r15),r0    // snap tick
mov.l r0,@(0x04,r14)    // shadow.last_tick
mov #0x1,r0
mov.l r0,@(0x08,r14)    // shadow.valid = 1
mov.l @(0x10,r11),r1    // heap_buf
mov.l v6_wrk_last_val_off,r0
add r0,r1
mov.l @(0x14,r15),r0    // desc_idx
shll2 r0
mov.l r2,@(r0,r1)       // desc_last_val[desc_idx] = clamped value
mov.b @(0x05,r13),r0    // flags
tst #0x40,r0            // bit6 = DESC_FLAG_NO_PUBLISH?
bf v6_wrk_next
mov r2,r4               // value
mov r13,r5              // desc ptr
mov.l @(0x10,r15),r6    // now_tick (for 20s graph decimation)
bsr v6_publish_slot
nop
bra v6_wrk_next
nop

v6_wrk_invalid:
mov.b @(0x05,r13),r0    // flags
tst #0x08,r0            // bit3 = INVALID_HOLD -> hold until timeout_ms expires!
bf v6_wrk_check_timeout
bsr v6_disable_one_desc
nop
bra v6_wrk_next
nop

v6_wrk_check_timeout:
mov.l @(0x08,r14),r0    // shadow.valid
tst r0,r0
bt v6_wrk_next
mov.l @(0x10,r15),r1    // now_tick
mov.l @(0x04,r14),r0    // last_tick
sub r0,r1               // elapsed = (u32)(now - last)
mov r13,r2
add #0x0a,r2
mov.w @r2,r0
extu.w r0,r0            // timeout_ticks
cmp/hi r0,r1
bf v6_wrk_next
mov.b @(0x05,r13),r0
tst #0x04,r0            // bit2 = TIMEOUT_DISABLE
bt v6_wrk_next
bsr v6_disable_one_desc
nop

v6_wrk_next:
add #0x28,r13
add #0x10,r14
mov.l @(0x14,r15),r0
add #0x1,r0
bra v6_wrk_loop
mov.l r0,@(0x14,r15)

v6_wrk_done:
// Phase B worker tick: deferred MFDLAY.dat load + 100 ms dynamic 20s graph sampling
mov.l @(0x00,r11),r12
tst r12,r12
bt v6_wrk_exit
mov.l @(0x10,r15),r4    // now_tick
mov.l v6_wrk_pb_tick_va,r0
bsr v6_pic_call
nop
v6_wrk_exit:
add #0x18,r15
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
v6_wrk_mb_idx_va:
.long 0x0ECCD650
v6_wrk_shadow_va:
.long 0x0ECCD690
v6_wrk_def_va:
.long 0x0ECCDAF0
v6_wrk_last_val_off:
.long 0x00004368
v6_wrk_pb_tick_va:
.long v6_pb_worker_tick

// ---------------------------------------------------------------------------
// Evaluate computed descriptor (r13=desc, r14=shadow, r4=now_tick).
// Ops (can_id_idx u16):
//   0=AVG, 1=MIN, 2=MAX, 3=DIFF, 4=ABS_DIFF, 5=SUM, 6=BIT_OR, 7=HYPOT, 8=DV_DT
// Returns r0=value, r1=status (0=invalid, 1=ok, 2=hold/skip).
// Preserves r8..r14.
// ---------------------------------------------------------------------------
v6_eval_computed:
mov.l v6_ec_shadow_va,r6
mov.l @(0x10,r11),r7    // heap_buf
mov.l v6_ec_last_val_off,r0
add r0,r7               // r7 = heap_buf + 0x4368 (desc_last_val[64])
// Check src_a valid
mov.b @(0x02,r13),r0
extu.b r0,r2            // src_a
mov r2,r1
shll2 r1
shll2 r1                // src_a * 16
add r6,r1               // &shadow[src_a]
mov.l @(0x08,r1),r0
tst r0,r0
bt v6_ec_invalid
mov r2,r0
shll2 r0
mov.l @(r0,r7),r2       // r2 = a = desc_last_val[src_a]

mov.w @r13,r0
extu.w r0,r0            // op_code (0..9)
cmp/eq #0x8,r0
bt v6_ec_dvdt
cmp/eq #0x9,r0
bt v6_ec_fallback_or

// Binary op (0..7): check src_b valid (save op_code in r5 while loading via r0)
mov r0,r5
mov.b @(0x03,r13),r0
extu.b r0,r3            // src_b
mov r3,r1
shll2 r1
shll2 r1
add r6,r1               // &shadow[src_b]
mov.l @(0x08,r1),r0
tst r0,r0
bt v6_ec_invalid
mov r3,r1
shll2 r1
add r7,r1
mov.l @r1,r3            // r3 = b = desc_last_val[src_b]
mov r5,r0               // restore r0 = op_code (0..7)

cmp/eq #0x0,r0
bt v6_ec_avg
cmp/eq #0x1,r0
bt v6_ec_min
cmp/eq #0x2,r0
bt v6_ec_max
cmp/eq #0x3,r0
bt v6_ec_diff
cmp/eq #0x4,r0
bt v6_ec_abs_diff
cmp/eq #0x5,r0
bt v6_ec_sum
cmp/eq #0x6,r0
bt v6_ec_bitor
cmp/eq #0x7,r0
bt v6_ec_hypot
v6_ec_invalid:
mov #0x0,r0
rts
mov #0x0,r1

v6_ec_avg:
// Overflow-free signed floor((a + b) / 2) = (a & b) + ((a ^ b) >> 1)
mov r2,r0
and r3,r0
mov r2,r1
xor r3,r1
shar r1
add r1,r0
rts
mov #0x1,r1

v6_ec_min:
cmp/ge r3,r2
bt v6_ec_ret_b
mov r2,r0
rts
mov #0x1,r1
v6_ec_ret_b:
mov r3,r0
rts
mov #0x1,r1

v6_ec_max:
cmp/gt r3,r2
bt v6_ec_ret_a
mov r3,r0
rts
mov #0x1,r1
v6_ec_ret_a:
mov r2,r0
rts
mov #0x1,r1

v6_ec_diff:
mov r2,r0
sub r3,r0
rts
mov #0x1,r1

v6_ec_abs_diff:
mov r2,r0
sub r3,r0
cmp/pz r0
bt v6_ec_ad_ok
neg r0,r0
v6_ec_ad_ok:
rts
mov #0x1,r1

v6_ec_sum:
mov r2,r0
add r3,r0
rts
mov #0x1,r1

v6_ec_bitor:
mov r2,r0
or r3,r0
rts
mov #0x1,r1

v6_ec_hypot:
sts.l PR,@-r15
mov r2,r4
mov r3,r5
bsr v6_isqrt64
nop
lds.l @r15+,PR
rts
mov #0x1,r1

v6_ec_fallback_or:
// Primary src_a (r2) already verified valid. If low 6 bits (0x3F) are non-zero
// (e.g. P/R/N/M1..M6 from 0x421), return r2 directly without reading src_b.
// Otherwise (e.g. D/DS Auto flag 0x40), OR in src_b when valid (else keep r2).
mov r2,r0
tst #0x3f,r0
bf v6_ec_fbo_ret_a
mov.b @(0x03,r13),r0
extu.b r0,r3            // src_b
mov r3,r1
shll2 r1
shll2 r1
add r6,r1               // &shadow[src_b]
mov.l @(0x08,r1),r0
tst r0,r0
bt v6_ec_fbo_ret_a
mov r3,r1
shll2 r1
add r7,r1
mov.l @r1,r3            // b = desc_last_val[src_b]
mov r2,r0
or r3,r0
rts
mov #0x1,r1
v6_ec_fbo_ret_a:
mov r2,r0
rts
mov #0x1,r1

v6_ec_dvdt:
// Unary smoothed delta over fixed period_ticks (@+0x04):
//   shadow.valid == 0 -> arm prev_a = a, return 0 (ok)
//   dt < period_ticks -> return hold (r1 = 2)
//   dt > 100 ticks    -> reset prev_a = a, return 0 (ok)
//   else              -> delta = a - prev_a; prev_a = a; return delta (ok)
mov.l @(0x08,r14),r0
tst r0,r0
bt v6_ec_dvdt_reset
mov.l @(0x04,r14),r0    // prev_tick
mov r4,r1
sub r0,r1               // dt = (u32)(now_tick - prev_tick)
mov.b @(0x04,r13),r0
extu.b r0,r0            // period_ticks (1..100)
cmp/hs r0,r1
bf v6_ec_dvdt_hold
mov #0x64,r0            // 100 ticks (1.0 s max gap)
cmp/hi r0,r1
bt v6_ec_dvdt_reset
mov.l @(0x00,r14),r3    // prev_a
mov.l r2,@(0x00,r14)    // prev_a = a
mov r2,r0
sub r3,r0               // delta = a - prev_a
rts
mov #0x1,r1
v6_ec_dvdt_reset:
mov.l r2,@(0x00,r14)    // prev_a = a
mov #0x0,r0
rts
mov #0x1,r1
v6_ec_dvdt_hold:
mov #0x0,r0
rts
mov #0x2,r1

.align 4
v6_ec_shadow_va:
.long 0x0ECCD690
v6_ec_last_val_off:
.long 0x00004368

// ---------------------------------------------------------------------------
// Exact integer floor(sqrt(a*a + b*b)) for signed 32-bit r4=a, r5=b.
// Zero FPU, zero division, 64-bit restoring binary sqrt -> r0. Clobbers r0..r7.
// ---------------------------------------------------------------------------
v6_isqrt64:
dmuls.l r4,r4
sts MACH,r1
sts MACL,r2
dmuls.l r5,r5
sts MACH,r3
sts MACL,r4
clrt
addc r4,r2
addc r3,r1              // r1:r2 = (u64)(a*a + b*b)

mov #0x0,r3             // rem_hi = 0
mov #0x0,r4             // rem_lo = 0
mov #0x0,r0             // root = 0
mov #0x20,r5            // 32 iterations
v6_sq_lp:
shll r2
rotcl r1
rotcl r4
rotcl r3
shll r2
rotcl r1
rotcl r4
rotcl r3
mov r0,r6
mov #0x0,r7
shll r6
rotcl r7
shll r6
rotcl r7
add #0x1,r6             // trial = (root << 2) | 1
cmp/hi r7,r3
bt v6_sq_take
cmp/eq r7,r3
bf v6_sq_skip
cmp/hs r6,r4
bf v6_sq_skip
v6_sq_take:
clrt
subc r6,r4
subc r7,r3
shll r0
bra v6_sq_next
add #0x1,r0
v6_sq_skip:
shll r0
v6_sq_next:
dt r5
bf v6_sq_lp
rts
nop

// ---------------------------------------------------------------------------
// Disable single descriptor route (r13=desc, r14=shadow, r10=MFS1).
// Supports stock (0x0A1709E0), Stage 2 (0x0ECCDB60), and NO_PUBLISH (ext_id=0).
// ---------------------------------------------------------------------------
v6_disable_one_desc:
sts.l PR,@-r15
mov.b @(0x06,r13),r0
extu.b r0,r0            // target_ext_id
tst r0,r0
bt v6_dod_clear
add #-0x1,r0            // internal_id
bsr v6_slot_input_ptr
nop
mov #0x0,r1
mov.l r1,@r2            // mode = 0
v6_dod_clear:
mov #0x0,r1
mov.l r1,@(0x08,r14)    // shadow.valid = 0
lds.l @r15+,PR
rts
nop

// ---------------------------------------------------------------------------
// Extract bitfield raw value from snapshot (r4=snap, r5=desc).
// Returns r0=raw, r1=1 if DLC valid else r1=0.
// ---------------------------------------------------------------------------
v6_extract_raw:
mov.b @(0x02,r5),r0
extu.b r0,r2            // start_byte
mov.b @(0x03,r5),r0
extu.b r0,r3            // start_bit
mov.b @(0x04,r5),r0
extu.b r0,r6            // bit_length
// byte_count = (start_bit + bit_length + 7) >> 3
mov r3,r7
add r6,r7
add #0x7,r7
shlr2 r7
shlr r7                 // r7 = byte_count (1..4)
// Check start_byte + byte_count <= snap.dlc (@+0x0c)
mov.b @(0x0c,r4),r0
extu.b r0,r0
mov r2,r1
add r7,r1
cmp/hi r0,r1
bt v6_ext_short

mov.b @(0x05,r5),r0     // flags
tst #0x02,r0            // big_endian?
bt v6_ext_le

// Big-endian assemble
mov #0x0,r0
add r4,r2               // r2 = snap + start_byte
mov r7,r1               // loop counter = byte_count
v6_ext_be_loop:
shll8 r0
mov.b @r2+,r4
extu.b r4,r4
or r4,r0
dt r1
bf v6_ext_be_loop
// shift = byte_count*8 - start_bit - bit_length
mov r7,r1
shll2 r1
shll r1                 // byte_count * 8
sub r3,r1
sub r6,r1
neg r1,r1
mov r0,r4
mov r1,r0
shld r0,r4              // r4 = raw >> shift
bra v6_ext_mask
nop

v6_ext_le:
// Little-endian assemble (from highest byte down to start_byte)
mov #0x0,r0
add r4,r2
add r7,r2               // r2 = snap + start_byte + byte_count
mov r7,r1
v6_ext_le_loop:
add #-0x1,r2
shll8 r0
mov.b @r2,r4
extu.b r4,r4
or r4,r0
dt r1
bf v6_ext_le_loop
neg r3,r1
mov r0,r4
mov r1,r0
shld r0,r4              // r4 = raw >> start_bit

v6_ext_mask:
// Mask to bit_length (1..32) and sign-extend if DESC_FLAG_SIGNED
mov #0x20,r1
sub r6,r1               // 32 - bit_length
shld r1,r4              // align MSB to bit 31
mov.b @(0x05,r5),r0
tst #0x01,r0            // signed?
bf v6_ext_signed
neg r1,r1
shld r1,r4              // logical right shift (unsigned)
mov r4,r0
rts
mov #0x1,r1

v6_ext_signed:
neg r1,r1
shad r1,r4              // arithmetic right shift (signed!)
mov r4,r0
rts
mov #0x1,r1

v6_ext_short:
mov #0x0,r0
rts
mov #0x0,r1

// ---------------------------------------------------------------------------
// Publish decoded value (r4=val, r5=desc) to 0x0A1709E0 (value-first, mode-last).
// Uses r10=MFS1, r11=V6_RT_BASE.
// ---------------------------------------------------------------------------
v6_publish_slot:
sts.l PR,@-r15
mov.b @(0x06,r5),r0
extu.b r0,r0            // target_ext_id
add #-0x1,r0            // internal_id
bsr v6_slot_input_ptr
nop                     // r2 = slot_ptr (stock or Stage 2)

mov.b @(0x07,r5),r0
extu.b r0,r0            // slot_kind
cmp/eq #0x0,r0
bt v6_pub_scalar
cmp/eq #0x2,r0
bt v6_pub_scalar
cmp/eq #0x1,r0
bt v6_pub_pair
cmp/eq #0x3,r0
bt v6_pub_gforce
bra v6_pub_ret
nop

v6_pub_scalar:
mov.l r4,@(0x04,r2)     // value0 = val
mov #0x2,r0
mov.l r0,@(0x00,r2)     // mode = 2 (last!)
bra v6_pub_ret
nop

v6_pub_pair:
mov r4,r1
shlr16 r1               // value0 = (val >> 16) & 0xffff
extu.w r4,r3            // value1 = val & 0xffff
mov.l r1,@(0x04,r2)
mov.l r3,@(0x08,r2)
mov #0x2,r0
mov.l r0,@(0x00,r2)
bra v6_pub_ret
nop

v6_pub_gforce:
// Convert Q16 s32 (r4) -> IEEE-754 f32 bits in r0, decimate shift to ~20s span, publish ring_ptr
// r6 = now_tick on entry!
mov.l r2,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
bsr v6_q16_to_f32
nop
mov.l @r15+,r7          // r7 = now_tick
mov.l @r15+,r5          // r5 = desc ptr
mov.l @r15+,r2          // r2 = slot_ptr
mov r0,r4               // r4 = f32_bits

mov.l @(0x10,r11),r6    // gforce_rings_base
tst r6,r6
bt v6_pub_ret
mov.b @(0x09,r5),r0
extu.b r0,r0            // ring_idx (0..4)
// ring_ptr = gforce_rings_base + ring_idx * 840 (210 * 4)
mov.l v6_ring_stride,r1
mulu.w r0,r1
sts MACL,r1
add r1,r6               // r6 = ring_ptr

// Check 20s time decimation: ring_idx == 3 (119 pts) -> 17 ticks (170 ms),
// else (210 pts) -> 10 ticks (100 ms). Always shift on first sample (last == 0).
mov.l v6_ring_ticks_va,r1
mov r0,r3
shll2 r3
add r3,r1               // r1 = &ring_last_shift_tick[ring_idx]
mov #0x3,r3
cmp/eq r3,r0
bt v6_ring_119
mov.l v6_ring_len_210,r3
mov #0x0a,r5            // period = 10 ticks (100 ms -> 21.0 s)
bra v6_ring_chk_time
nop
v6_ring_119:
mov #0x77,r3            // 119 samples
mov #0x11,r5            // period = 17 ticks (170 ms -> 20.2 s)

v6_ring_chk_time:
mov.l @r1,r0            // last_shift_tick
tst r0,r0
bt v6_ring_do_shift     // first sample ever -> shift & record timestamp
sub r0,r7               // elapsed = (u32)(now_tick - last_shift_tick)
cmp/hs r5,r7
bf v6_ring_write_head   // elapsed < period -> update ring[0] in-place!
add r0,r7               // restore r7 = now_tick

v6_ring_do_shift:
// Record non-zero timestamp (if now_tick == 0 store 1 so 0 remains uninitialized sentinel)
tst r7,r7
bf v6_ring_ts_nz
mov #0x1,r7
v6_ring_ts_nz:
mov.l r7,@r1
// Shift ring[k] = ring[k - 1] top-down from k = ring_len - 1 down to 1
add #-0x1,r3            // count = ring_len - 1
mov r3,r1
shll2 r1
add r6,r1               // r1 = &ring[ring_len - 1]
v6_ring_loop:
mov r1,r7
add #-0x4,r7
mov.l @r7,r0
mov.l r0,@r1
mov r7,r1
dt r3
bf v6_ring_loop

v6_ring_write_head:
mov.l r4,@r6            // ring[0] = newest f32_bits
mov.l r6,@(0x04,r2)     // value0 = ring_ptr
mov #0x2,r0
mov.l r0,@(0x00,r2)     // mode = 2 (last!)

v6_pub_ret:
lds.l @r15+,PR
rts
nop

.align 4
v6_ring_stride:
.long 0x00000348        // 210 * 4 = 840 bytes
v6_ring_len_210:
.long 0x000000D2        // 210
v6_ring_ticks_va:
.long 0x0ECCDAF8        // ring_last_shift_tick[5]

// ---------------------------------------------------------------------------
// Pure integer Q16 s32 (r4) -> IEEE-754 float32 bits (r0). Zero FPU!
// Matches tools/mfd_config.py::q16_to_f32_bits() bit-for-bit.
// ---------------------------------------------------------------------------
v6_q16_to_f32:
tst r4,r4
bt v6_q16_zero
mov #0x0,r1             // sign = 0
cmp/pz r4
bt v6_q16_pos
mov #0x1,r1
rotr r1                 // r1 = 0x80000000
neg r4,r4
cmp/pz r4
bt v6_q16_pos
mov.l v6_s32_max,r4     // saturate -2^31 -> 0x7FFFFFFF
v6_q16_pos:
mov #0x1e,r2            // msb = 30
mov.l v6_bit30_mask,r3
v6_q16_norm:
tst r3,r4
bf v6_q16_norm_done
shll r4
bra v6_q16_norm
add #-0x1,r2
v6_q16_norm_done:
// Leading 1 is now at bit 30 of r4 -> mantissa = (r4 >> 7) & 0x007FFFFF
mov #-0x7,r0
shld r0,r4
mov.l v6_mant_mask,r3
and r3,r4
// exp = (111 + msb) << 23
add #0x6f,r2            // 127 - 16 = 111 = 0x6f
mov #0x17,r0
shld r0,r2
or r2,r4
or r1,r4
rts
mov r4,r0

v6_q16_zero:
rts
mov #0x0,r0

.align 4
v6_s32_max:
.long 0x7FFFFFFF
v6_bit30_mask:
.long 0x40000000
v6_mant_mask:
.long 0x007FFFFF

// ---------------------------------------------------------------------------
// Resolve Input Value slot pointer (r0=internal_id, r10=MFS1, r11=V6_RT_BASE) -> r2.
//   internal_id < 34  -> *(MFS1+0x44) + internal_id * 12 (0x0A1709E0)
//   internal_id 34..63 -> *(u32*)0x0ECCDB18 + (internal_id - 34) * 12 (heap_buf + 0x4200)
// Clobbers r0, r1, r2.
// ---------------------------------------------------------------------------
v6_slot_input_ptr:
mov #0x22,r1
cmp/ge r1,r0
bt v6_sip_ext
shll2 r0
mov r0,r1
shll r0
add r1,r0
mov r10,r2
add #0x44,r2
mov.l @r2,r2
rts
add r0,r2
v6_sip_ext:
add #-0x22,r0
shll2 r0
mov r0,r1
shll r0
add r1,r0
mov.l v6_sip_ext_ptr_va,r2
mov.l @r2,r2
rts
add r0,r2

.align 4
v6_sip_ext_ptr_va:
.long 0x0ECCDB18

// ---------------------------------------------------------------------------
// Copy r6 u32 words from r5 (src) to r4 (dst). Clobbers r0, r4, r5, r6.
// ---------------------------------------------------------------------------
v6_copy_u32:
tst r6,r6
bt v6_cu32_ret
v6_cu32_lp:
mov.l @r5+,r0
mov.l r0,@r4
add #0x4,r4
dt r6
bf v6_cu32_lp
v6_cu32_ret:
rts
nop

// ---------------------------------------------------------------------------
// Populate Stage 2 extended tables in heap_buf and wire APP.BIN pointers/counts.
// Inputs: r12=cfg_ptr, r11=V6_RT_BASE, r10=MFS1.
// ---------------------------------------------------------------------------
v6_apply_stage2_slots:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

// Clear EXT_INPUT_VALUE[0..29] (90 u32 words @ *(u32*)0x0ECCDB18 = heap_buf + 0x4200)
mov.l v6_s2_ext_in_va,r1
mov.l @r1,r1
tst r1,r1
bt v6_s2_clr_done
mov #0x5a,r2            // 90 words
mov #0x0,r0
v6_s2_clr_in:
mov.l r0,@r1
add #0x4,r1
dt r2
bf v6_s2_clr_in
v6_s2_clr_done:

// Check ext_slot_count (@+0x30) OR FLAG_STRIP_FUEL_ECO (bit4 @+0x10)
mov r12,r1
add #0x30,r1
mov.w @r1,r8
extu.w r8,r8            // r8 = ext_slot_count (0..30)
tst r8,r8
bf v6_s2_have_slots
mov.l @(0x10,r12),r0    // cfg.flags
tst #0x10,r0            // bit4 = FLAG_STRIP_FUEL_ECO
bf v6_s2_have_slots
bsr v6_restore_stage2_tables
nop
bra v6_s2_done
nop

v6_s2_have_slots:
mov.l @(0x10,r11),r9    // r9 = heap_buf
tst r9,r9
bf v6_s2_have_heap
bra v6_s2_done
nop
v6_s2_have_heap:
mov.l @(0x34,r12),r13
add r12,r13             // r13 = cfg ext_slots[0]

// --- 1. EXT_SCALES[64] @ heap_buf + 0x2668 (64 x 36 B = 2304 B) ---
mov.l v6_s2_off_scales,r0
add r9,r0
mov r0,r14              // r14 = EXT_SCALES base
mov r14,r4
mov.l v6_s2_stk_scales,r5
mov.l v6_s2_w_scales_stk,r6 // 33 * 9 = 297 u32 words
bsr v6_copy_u32
nop
// Fill EXT_SCALES[33..63] word 0 with -1.0f (0xBF800000) sentinel
mov r4,r1               // r4 is now &EXT_SCALES[33]
mov.l v6_s2_neg1_f32,r2
mov #0x1f,r3            // 31 entries
v6_s2_sc_fill:
mov.l r2,@r1
add #0x24,r1
dt r3
bf v6_s2_sc_fill
// Copy each ext_slot[i].scale[9] into EXT_SCALES[content_id]
tst r8,r8
bt v6_s2_sc_done
mov r13,r1
mov r8,r2
v6_s2_sc_lp:
mov.l @(0x00,r1),r0     // content_id (34..63)
mov #0x24,r3
mulu.w r3,r0
sts MACL,r4
add r14,r4              // dst = &EXT_SCALES[content_id]
mov r1,r5
add #0x10,r5            // src = &ext_slot.scale[0]
mov #0x9,r6
bsr v6_copy_u32
nop
add #0x64,r1
dt r2
bf v6_s2_sc_lp
v6_s2_sc_done:

// --- 2. EXT_RESOURCES[40] @ heap_buf + 0x2F68 (40 x 48 B = 1920 B) ---
mov.l v6_s2_off_res,r0
add r9,r0
mov r0,r14              // r14 = EXT_RESOURCES base
mov r14,r4
mov.l v6_s2_stk_res,r5
mov #0x78,r6            // 10 * 12 = 120 u32 words
bsr v6_copy_u32
nop
// Fill EXT_RESOURCES[10..39] word 0 with 0xFFFFFFFF sentinel
mov r4,r1
mov #-0x1,r2
mov #0x1e,r3            // 30 entries
v6_s2_res_fill:
mov.l r2,@r1
add #0x30,r1
dt r3
bf v6_s2_res_fill
// Copy ext_slot[i].res[12] sequentially into EXT_RESOURCES[10 + i]
tst r8,r8
bt v6_s2_res_done
mov r13,r1
mov r8,r2
v6_s2_res_lp:
mov r1,r5
add #0x34,r5            // src = &ext_slot.res[0]
mov #0xc,r6             // 12 words
bsr v6_copy_u32         // r4 advances 48 bytes per call!
nop
add #0x64,r1
dt r2
bf v6_s2_res_lp
v6_s2_res_done:

// --- 3. EXT_BIG_PICKER @ heap_buf + 0x36E8 & EXT_SMALL_PICKER @ +0x3AD0 ---
// Build Big Picker: if (cfg.flags & 1) copy 18 from SMALL_PICKER, else 12 from BIG_PICKER,
// filtering out Fuel Economy IDs (11, 13, 14, 23) when (cfg.flags & 0x10).
mov.l v6_s2_off_bigp,r0
add r9,r0
mov r0,r4               // dst = EXT_BIG_PICKER
mov.l @(0x10,r12),r0    // cfg.flags
mov r0,r5
and #0x10,r0
mov r0,r3               // r3 = strip_fuel_eco flag (0 or 0x10)
mov r5,r0
tst #0x1,r0
bf v6_s2_big_18
mov.l v6_s2_stk_bigp,r5
mov #0xc,r6             // 12 entries
bra v6_s2_big_cp
nop
v6_s2_big_18:
mov.l v6_s2_stk_smp,r5
mov #0x12,r6            // 18 entries
v6_s2_big_cp:
bsr v6_copy_picker_filtered
nop                     // returns r4=end dst, r7=copied_count
// Append ext_slots with bit 0 (show_in_big_picker) set
mov.l v6_s2_picker_tpl,r3
mov #0x0,r5
tst r8,r8
bt v6_s2_big_ext_done
mov r13,r1
mov r8,r2
v6_s2_big_add:
mov.l @(0x0c,r1),r0     // slot_flags
tst #0x1,r0
bt v6_s2_big_skip
mov.l @(0x00,r1),r0     // content_id
mov.l r0,@r4
mov.l r3,@(0x04,r4)     // 0x09990D70
mov.l @(0x04,r1),r0     // picker_str_id
mov.l r0,@(0x08,r4)
mov.l r5,@(0x0c,r4)
mov.l r5,@(0x10,r4)
add #0x14,r4
add #0x1,r7             // big_count++
v6_s2_big_skip:
add #0x64,r1
dt r2
bf v6_s2_big_add
v6_s2_big_ext_done:
// Append Reset entry {1, 0x09990D70, 0x1FB7, 0, 0} + 5-word zero sentinel
mov #0x1,r0
mov.l r0,@r4
mov.l r3,@(0x04,r4)
mov.l v6_s2_reset_sid,r0
mov.l r0,@(0x08,r4)
mov.l r5,@(0x0c,r4)
mov.l r5,@(0x10,r4)
add #0x14,r4
mov #0x5,r2
v6_s2_big_sent:
mov.l r5,@r4
add #0x4,r4
dt r2
bf v6_s2_big_sent
add #0x1,r7             // big_count includes Reset
mov.l r7,@-r15          // save big_count on stack

// Build Small Picker: 18 stock from SMALL_PICKER (filtered) + ext_slots with bit 1 + Reset + sentinel
mov.l v6_s2_off_smp,r0
add r9,r0
mov r0,r4
mov.l v6_s2_stk_smp,r5
mov #0x12,r6            // 18 entries
mov.l @(0x10,r12),r0
and #0x10,r0
mov r0,r3               // strip_fuel_eco
bsr v6_copy_picker_filtered
nop
mov.l v6_s2_picker_tpl,r3
mov #0x0,r5
tst r8,r8
bt v6_s2_sm_ext_done
mov r13,r1
mov r8,r2
v6_s2_sm_add:
mov.l @(0x0c,r1),r0     // slot_flags
tst #0x2,r0
bt v6_s2_sm_skip
mov.l @(0x00,r1),r0
mov.l r0,@r4
mov.l r3,@(0x04,r4)
mov.l @(0x04,r1),r0
mov.l r0,@(0x08,r4)
mov.l r5,@(0x0c,r4)
mov.l r5,@(0x10,r4)
add #0x14,r4
add #0x1,r7             // small_count++
v6_s2_sm_skip:
add #0x64,r1
dt r2
bf v6_s2_sm_add
v6_s2_sm_ext_done:
mov #0x1,r0
mov.l r0,@r4
mov.l r3,@(0x04,r4)
mov.l v6_s2_reset_sid,r0
mov.l r0,@(0x08,r4)
mov.l r5,@(0x0c,r4)
mov.l r5,@(0x10,r4)
add #0x14,r4
mov #0x5,r2
v6_s2_sm_sent:
mov.l r5,@r4
add #0x4,r4
dt r2
bf v6_s2_sm_sent
add #0x1,r7             // small_count includes Reset
mov.l r7,@-r15          // @(0,r15)=small_count, @(4,r15)=big_count

// --- 4. EXT_SHORT_TITLE @ heap_buf + 0x3EB8 (19 stock + ext_slot_count) ---
mov.l v6_s2_off_short,r0
add r9,r0
mov r0,r4
mov.l v6_s2_stk_short,r5
mov #0x39,r6            // 19 * 3 = 57 u32 words
bsr v6_copy_u32
nop
tst r8,r8
bt v6_s2_wire_app
mov r13,r1
mov r8,r2
mov #0x0,r5
v6_s2_sh_add:
mov.l @(0x00,r1),r0     // content_id
mov.l r0,@r4
mov.l @(0x08,r1),r0     // short_str_id
mov.l r0,@(0x04,r4)
mov.l r5,@(0x08,r4)
add #0x0c,r4
add #0x64,r1
dt r2
bf v6_s2_sh_add
bra v6_s2_wire_app
nop

// Helper: copy r6 20-byte picker entries from r5 -> r4; if r3 != 0 skip Fuel Eco (11,13,14,23).
// Returns updated r4 and r7 = copied count. Clobbers r0, r1, r2, r5, r6, r7.
v6_copy_picker_filtered:
mov #0x0,r7
v6_cpf_lp:
tst r6,r6
bt v6_cpf_ret
mov.l @r5,r0            // content_id
tst r3,r3
bt v6_cpf_take
cmp/eq #0x0b,r0         // 11 = FUEL/RANGE
bt v6_cpf_skip
cmp/eq #0x0d,r0         // 13 = FUEL FLOW
bt v6_cpf_skip
cmp/eq #0x0e,r0         // 14 = SECT CONSUMPTION
bt v6_cpf_skip
cmp/eq #0x17,r0         // 23 = SMART ECO
bt v6_cpf_skip
v6_cpf_take:
mov #0x5,r2
v6_cpf_w:
mov.l @r5+,r1
mov.l r1,@r4
add #0x4,r4
dt r2
bf v6_cpf_w
add #0x1,r7
bra v6_cpf_next
nop
v6_cpf_skip:
add #0x14,r5
v6_cpf_next:
bra v6_cpf_lp
add #-0x1,r6
v6_cpf_ret:
rts
nop

.align 4
v6_s2_ext_in_va:
.long 0x0ECCDB18
v6_s2_off_scales:
.long 0x00002668
v6_s2_off_res:
.long 0x00002F68
v6_s2_off_bigp:
.long 0x000036E8
v6_s2_off_smp:
.long 0x00003AD0
v6_s2_off_short:
.long 0x00003EB8
v6_s2_stk_scales:
.long 0x0A172DD0
v6_s2_w_scales_stk:
.long 0x00000129        // 33 * 9 = 297 u32 words
v6_s2_neg1_f32:
.long 0xBF800000
v6_s2_stk_res:
.long 0x0A173274
v6_s2_stk_bigp:
.long 0x0A17179C
v6_s2_stk_smp:
.long 0x0A1718B4
v6_s2_stk_short:
.long 0x0A171A44
v6_s2_picker_tpl:
.long 0x09990D70
v6_s2_reset_sid:
.long 0x00001FB7

v6_s2_wire_app:
// --- 5. Wire APP.BIN literals and instruction immediate limits ---
// 5a. ACTIVE_SCALES literal & limit (0x3F)
mov.l v6_s2_off_scales2,r0
add r9,r0
mov.l v6_s2_lit_scales,r1
mov.l r0,@r1
mov.l v6_s2_lim_scales,r1
mov.w v6_s2_op_sc63,r0
mov.w r0,@r1

// 5b. ACTIVE_RESOURCES 4 base literals, 2 (+4) literals, and 9 limit instructions
mova v6_s2_res_lits,r0
mov r0,r1
mov.l v6_s2_off_res2,r2
add r9,r2               // r2 = EXT_RESOURCES base
mov #0x4,r3
v6_s2_wr_rlit:
mov.l @r1+,r4
mov.l r2,@r4
dt r3
bf v6_s2_wr_rlit
add #0x4,r2             // EXT_RESOURCES + 4
mov.l @r1+,r4
mov.l r2,@r4
mov.l @r1+,r4
mov.l r2,@r4

// 9 ACTIVE_RESOURCES limit sites: imm = 9 + ext_slot_count (r8)
mov r8,r2
add #0x9,r2             // max_res_idx
mova v6_s2_res_lims,r0
mov r0,r1
mov #0x9,r3
v6_s2_wr_rlim:
mov.l @r1+,r4           // target insn VA
mov.l @r1+,r5           // opcode high byte (0xE100/0xE600/0xE700)
or r2,r5
mov.w r5,@r4
dt r3
bf v6_s2_wr_rlim

// 5c. Picker literals & counts
mov.l @r15+,r5          // r5 = small_count
mov.l @r15+,r4          // r4 = big_count
mov.l v6_s2_off_bigp2,r2
add r9,r2               // r2 = EXT_BIG_PICKER
mov.l v6_s2_lit_big_cid,r1
mov.l r2,@r1
// Reset str_id ptr for big: (EXT_BIG_PICKER + (big_count - 1)*20 + 8) - 0x3C
mov r4,r0
add #-0x1,r0
mov #0x14,r3
mulu.w r3,r0
sts MACL,r0
add r2,r0
add #-0x34,r0           // +8 - 0x3C = -0x34
mov.l v6_s2_lit_big_rst,r1
mov.l r0,@r1

mov.l v6_s2_off_smp2,r2
add r9,r2               // r2 = EXT_SMALL_PICKER
mov.l v6_s2_lit_sm_cid,r1
mov.l r2,@r1
// Reset str_id ptr for small: (EXT_SMALL_PICKER + (small_count - 1)*20 + 8) - 0x34
mov r5,r0
add #-0x1,r0
mov #0x14,r3
mulu.w r3,r0
sts MACL,r0
add r2,r0
add #-0x2c,r0           // +8 - 0x34 = -0x2C
mov.l v6_s2_lit_sm_rst,r1
mov.l r0,@r1

mov.l v6_s2_off_short2,r2
add r9,r2               // r2 = EXT_SHORT_TITLE
mov.l v6_s2_lit_sh0,r1
mov.l r2,@r1
add #0x4,r2
mov.l v6_s2_lit_sh4,r1
mov.l r2,@r1

// Picker counts: big (r4), small (r5), short max idx (18 + r8)
mov.w v6_s2_op_e800,r6
mov.w v6_s2_op_e100,r7
mov r4,r0
or r6,r0
mov.l v6_s2_cnt_big1,r1
mov.w r0,@r1
mov.l v6_s2_cnt_big2,r1
mov.w r0,@r1
mov r4,r0
add #-0x1,r0
or r7,r0
mov.l v6_s2_cnt_bighi,r1
mov.w r0,@r1

mov r5,r0
or r6,r0
mov.l v6_s2_cnt_sm1,r1
mov.w r0,@r1
mov.l v6_s2_cnt_sm2,r1
mov.w r0,@r1
mov r5,r0
add #-0x1,r0
or r7,r0
mov.l v6_s2_cnt_smhi,r1
mov.w r0,@r1

mov r8,r0
add #0x12,r0            // 18 + ext_slot_count = short_count - 1
or r7,r0
mov.l v6_s2_cnt_sh,r1
mov.w r0,@r1

// Mark Stage 2 active & flush I/D-cache for patched Picker + Dial code regions
mov.l v6_s2_flag_va,r1
mov #0x1,r0
mov.l r0,@r1
bsr v6_s2_flush_caches
nop

v6_s2_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Restore APP.BIN Stage 2 literals/limits to Stage 1 defaults (if active).
// ---------------------------------------------------------------------------
v6_restore_stage2_tables:
sts.l PR,@-r15
mov.l v6_s2_flag_va,r1
mov.l @r1,r0
tst r0,r0
bt v6_s2_rst_ret
mov #0x0,r0
mov.l r0,@r1

// Restore ACTIVE_SCALES literal & limit (0x20)
mov.l v6_s2_lit_scales,r1
mov.l v6_s2_stk_scales2,r0
mov.l r0,@r1
mov.l v6_s2_lim_scales,r1
mov.w v6_s2_op_sc32,r0
mov.w r0,@r1

// Restore ACTIVE_RESOURCES literals & 9 limits (#0x09)
mova v6_s2_res_lits,r0
mov r0,r1
mov.l v6_s2_stk_res2,r2
mov #0x4,r3
v6_s2_rst_rlit:
mov.l @r1+,r4
mov.l r2,@r4
dt r3
bf v6_s2_rst_rlit
add #0x4,r2
mov.l @r1+,r4
mov.l r2,@r4
mov.l @r1+,r4
mov.l r2,@r4

mov #0x9,r2
mova v6_s2_res_lims,r0
mov r0,r1
mov #0x9,r3
v6_s2_rst_rlim:
mov.l @r1+,r4
mov.l @r1+,r5
or r2,r5
mov.w r5,@r4
dt r3
bf v6_s2_rst_rlim

// Restore Picker literals & counts to Stage 1 APP0001 baseline (19 big/small, 19 short)
mov.l v6_s2_stk_smp2,r2
mov.l v6_s2_lit_big_cid,r1
mov.l r2,@r1
mov.l v6_s2_lit_sm_cid,r1
mov.l r2,@r1
mov.l v6_s2_stk_big_rst,r0
mov.l v6_s2_lit_big_rst,r1
mov.l r0,@r1
mov.l v6_s2_stk_sm_rst,r0
mov.l v6_s2_lit_sm_rst,r1
mov.l r0,@r1
mov.l v6_s2_stk_short2,r2
mov.l v6_s2_lit_sh0,r1
mov.l r2,@r1
add #0x4,r2
mov.l v6_s2_lit_sh4,r1
mov.l r2,@r1

mov.w v6_s2_op_e813,r0
mov.l v6_s2_cnt_big1,r1
mov.w r0,@r1
mov.l v6_s2_cnt_big2,r1
mov.w r0,@r1
mov.l v6_s2_cnt_sm1,r1
mov.w r0,@r1
mov.l v6_s2_cnt_sm2,r1
mov.w r0,@r1
mov.w v6_s2_op_e113,r0
mov.l v6_s2_cnt_bighi,r1
mov.w r0,@r1
mov.l v6_s2_cnt_smhi,r1
mov.w r0,@r1
mov.w v6_s2_op_e112,r0
mov.l v6_s2_cnt_sh,r1
mov.w r0,@r1

bsr v6_s2_flush_caches
nop
v6_s2_rst_ret:
lds.l @r15+,PR
rts
nop

v6_s2_flush_caches:
sts.l PR,@-r15
mov.l v6_s2_cache_sync_va,r1
mov.l v6_s2_flush_pkr_va,r4
mov.l v6_s2_flush_pkr_sz,r5
jsr @r1
nop
mov.l v6_s2_cache_sync_va,r1
mov.l v6_s2_flush_dial_va,r4
mov.l v6_s2_flush_dial_sz,r5
jsr @r1
nop
lds.l @r15+,PR
rts
nop

.align 2
v6_s2_op_sc63:
.word 0xE63F
v6_s2_op_sc32:
.word 0xE620
v6_s2_op_e800:
.word 0xE800
v6_s2_op_e100:
.word 0xE100
v6_s2_op_e813:
.word 0xE813
v6_s2_op_e113:
.word 0xE113
v6_s2_op_e112:
.word 0xE112

.align 4
v6_s2_flag_va:
.long 0x0ECCDB14
v6_s2_off_scales2:
.long 0x00002668
v6_s2_off_res2:
.long 0x00002F68
v6_s2_off_bigp2:
.long 0x000036E8
v6_s2_off_smp2:
.long 0x00003AD0
v6_s2_off_short2:
.long 0x00003EB8
v6_s2_stk_scales2:
.long 0x0A172DD0
v6_s2_stk_res2:
.long 0x0A173274
v6_s2_stk_smp2:
.long 0x0A1718B4
v6_s2_stk_short2:
.long 0x0A171A44
v6_s2_stk_big_rst:
.long 0x0A1719E8
v6_s2_stk_sm_rst:
.long 0x0A1719F0
v6_s2_lit_scales:
.long 0x091F3CC0
v6_s2_lim_scales:
.long 0x091F3C7C
v6_s2_lit_big_rst:
.long 0x091E74E8
v6_s2_lit_big_cid:
.long 0x091E74EC
v6_s2_lit_sm_rst:
.long 0x091E74F8
v6_s2_lit_sm_cid:
.long 0x091E74FC
v6_s2_lit_sh0:
.long 0x091E751C
v6_s2_lit_sh4:
.long 0x091E7520
v6_s2_cnt_big1:
.long 0x091E7352
v6_s2_cnt_big2:
.long 0x091E735A
v6_s2_cnt_bighi:
.long 0x091E7436
v6_s2_cnt_sm1:
.long 0x091E73B4
v6_s2_cnt_sm2:
.long 0x091E73BC
v6_s2_cnt_smhi:
.long 0x091E7464
v6_s2_cnt_sh:
.long 0x091E7534
v6_s2_cache_sync_va:
.long 0x092E2E40
v6_s2_flush_pkr_va:
.long 0x091E72A8
v6_s2_flush_pkr_sz:
.long 0x00000300
v6_s2_flush_dial_va:
.long 0x091F18F4
v6_s2_flush_dial_sz:
.long 0x00002600

v6_s2_res_lits:
.long 0x091F1A14
.long 0x091F1C28
.long 0x091F3730
.long 0x091F3EB4
.long 0x091F1FF8
.long 0x091F2694

v6_s2_res_lims:
.long 0x091F194E, 0x0000E600
.long 0x091F1AB8, 0x0000E700
.long 0x091F1F4A, 0x0000E100
.long 0x091F25F2, 0x0000E100
.long 0x091F3546, 0x0000E700
.long 0x091F356A, 0x0000E100
.long 0x091F3598, 0x0000E100
.long 0x091F36DE, 0x0000E100
.long 0x091F3E98, 0x0000E100

// ===========================================================================
// Phase B1: Universal Stock GT-R Views (Dial / Numeric / ECO Bar & 20-Bar
//           History / 20s Line Graph / Gradient Bar), All-11-Page Focus &
//           Editable Unlock, Page F Settings Gate, and MFDLAY.dat v2
//
// heap_buf (0x6400 B) Phase B layout (canonical contract in defs/mfd-abi.toml):
//   +0x4560 (64 B):   pb_state (+0x00 active, +0x04 stage [0=closed,1=Param,2=Style,3=Ctx],
//                     +0x08 chosen_cid, +0x0C list_w, +0x10 is_big, +0x14 sheet_p1,
//                     +0x18 disabled_mask, +0x1C kbd_active, +0x20 kbd_scene,
//                     +0x24 ext_save_cb, +0x28 ext_pkr_open_cb,
//                     +0x2C ext_pkr_params_fn, +0x30 ext_active_bank,
//                     +0x34 bound_scene, +0x38 save_req_from_worker, +0x3C abi_version)
//   +0x45A0 (160 B):  ui_sids[80] (u16 x 80; [17..27] = page 1..11 title SIDs)
//   +0x4640 (2048 B): view_meta[64] (64 x 32 B, indexed by content_id << 5)
//   +0x4E40 (864 B):  dyn_graph (+0x00 scene, +0x04 cid, +0x08 count,
//                     +0x0C last_tick, +0x10 f32[209] normalized 0.0..0.495)
//   +0x51A0 (112 B):  eco_hist (+0x00 scene, +0x04 cid, +0x08 last_tick,
//                     +0x10 u16 count, +0x14 s16 head, +0x18 f32[20] 0..10)
//   +0x5210 (48 B):   fmt_scratch[32] (+0x5230 u16 eco_sm_lvl)
//   +0x5240 (48 B):   pb_ext_api (+0x00 mfdm_save_mfdlay_fn, +0x04 mfdm_pkr_action_fn,
//                     +0x08 mfdlay_seq, +0x0C mfdm_boot_load_fn)
//   +0x5380 (128 B):  perf_cache (+0x00 last_scene, +0x04 dirty_all,
//                     +0x10 slot_cache[7] x 16 B: widget, cid_flags, tok, rsv)
//   +0x5400 (1600 B): picker_items[80] (Phase B2)
//   +0x5D00 (112 B):  slot_view[16][7]
//   +0x5D70 (16 B):   page_layout_kind[16]
//   +0x5D80 (4 B):    +0x00 hdd_loaded (u8), +0x01 pdefs_seeded (u8)
//   +0x5DA0 (320 B):  custom_titles[16][20]
//   +0x5EE0 (64 B):   default_title_ptrs[16] (u32, snapshotted once on cold boot)
//   +0x6000 (672 B):  layout_io_buf (MFDLAY.A/B v2 644 B / legacy v1 404 B)
//   +0x62A0 (96 B):   kbd_in_buf (UCS-4 20 chars, disjoint from slot_view & layout_io_buf)
//   +0x6300 (96 B):   kbd_out_buf (UCS-4 20 chars, disjoint from hdd_loaded & layout_io_buf)
// ===========================================================================

// ---------------------------------------------------------------------------
// Apply Phase B state from validated MFDC v3 (r12=cfg, r11=V6_RT_BASE, r10=MFS1).
// Supports both cold boot (warm=0) and USB hot-reload (warm=1, strict LIFO/FIFO
// plugin unwind/reinstall with full Bank 2/3 & default_title_ptrs preservation!).
// ---------------------------------------------------------------------------
v6_apply_phase_b:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l @(0x10,r11),r9        // r9 = heap_buf
tst r9,r9
bf v6_pb_have_heap
bra v6_pb_apply_done
nop
v6_pb_have_heap:

// Check FLAG_PHASE_B_VIEWS (bit 5 = 0x20) in cfg.flags (+0x10) BEFORE touching pb_state.active!
mov.l @(0x10,r12),r0
tst #0x20,r0
bf v6_pb_chk_warm
bsr v6_restore_phase_b
nop
bra v6_pb_apply_done
nop

v6_pb_chk_warm:
// Detect warm USB hot-reload (pb_state.active != 0) and push warm flag onto stack!
mov.l v6_pb_off_state,r0
add r9,r0
mov.l @r0,r1                // warm = pb_state.active (0 or 1)
mov.l r1,@-r15              // [sp+0] = warm flag
tst r1,r1
bt v6_pb_clear_ws

// Warm USB hot-reload: strictly unwind companion plugins in LIFO (warm=1) BEFORE
// touching MFDM hooks, then zero ONLY view_meta & ui_sids (preserving Bank 2/3,
// slot_view, custom_titles, default_title_ptrs, hdd_loaded, mfdlay_seq, bound_scene!).
bsr v6_pb_pc_delta_w
nop
v6_pb_pc_delta_w:
sts PR,r2
mov.l v6_pb_wdref,r1
sub r1,r2
mov.l v6_pb_l2_rst_va,r0
add r2,r0
mov #0x1,r4                 // warm = 1
jsr @r0
nop
mov.l @(0x10,r11),r9        // reload heap_buf
mov.l v6_pb_off_uisids,r1
add r9,r1
mov.l v6_pb_vm_clr_len,r2   // 0x45A0..0x4E40 = 2208 B (ui_sids + view_meta)
add r1,r2
mov #0x0,r0
v6_pb_wclr_lp:
mov.l r0,@r1
add #0x4,r1
cmp/hs r2,r1
bf v6_pb_wclr_lp
bra v6_pb_enable
nop

v6_pb_clear_ws:
// Cold boot / fresh ACTIVATE: zero Phase B working area [heap_buf + 0x4560 .. heap_buf + 0x6000)
mov.l v6_pb_off_state,r0
add r9,r0
mov r0,r1
mov.l v6_pb_clr_len,r2
add r1,r2
mov #0x0,r0
v6_pb_clr_lp:
mov.l r0,@r1
add #0x4,r1
cmp/hs r2,r1
bf v6_pb_clr_lp

v6_pb_enable:
// 1. Populate view_meta[64] indexed directly by content_id (32 B = 8 words each)
mov r12,r1
add #0x78,r1
mov.l @(0x00,r1),r13
add r12,r13                 // r13 = cfg.view_metas
mov.w @(0x04,r1),r0
extu.w r0,r8                // r8 = view_meta_count
mov.l v6_pb_off_vmeta,r14
add r9,r14                  // r14 = heap_buf + 0x4640
v6_pb_vm_lp:
tst r8,r8
bt v6_pb_vm_done
mov.b @r13,r0
extu.b r0,r0                // content_id
mov #0x40,r1
cmp/hs r1,r0
bt v6_pb_vm_next
mov r0,r4
shll2 r4
shll2 r4
shll r4                     // cid * 32
add r14,r4                  // dst = &view_meta[cid]
mov r13,r5
mov #0x8,r6                 // 8 u32 words = 32 B
v6_pb_vm_cp:
mov.l @r5+,r0
mov.l r0,@r4
add #0x4,r4
dt r6
bf v6_pb_vm_cp
v6_pb_vm_next:
add #0x20,r13
bra v6_pb_vm_lp
add #-0x1,r8
v6_pb_vm_done:

// 2. Copy ui_sids[] (<= 80 u16) into heap_buf + 0x45A0
mov r12,r1
add #0x78,r1
mov.w @(0x06,r1),r0
extu.w r0,r8                // ui_sids_count (<= 80)
mov.l @(0x0c,r1),r13
add r12,r13                 // src = cfg.ui_sids
mov.l v6_pb_off_uisids,r4
add r9,r4
v6_pb_ui_lp:
tst r8,r8
bt v6_pb_ui_done
mov.w @r13+,r0
mov.w r0,@r4
add #0x2,r4
bra v6_pb_ui_lp
add #-0x1,r8
v6_pb_ui_done:

// 2b. ALWAYS refresh default_title_ptrs[0..10] from freshly bound 0x09FE6A60[ui_sids[17..27]]
//     (v6_apply_cfg just bound new_cfg->str_pool; keeping old_cfg pointers on warm=1 would UAF
//     after 1s deferred OSM_Free!). On warm=1, re-bind Bank 1 custom_titles if active_bank == 0.
mov.l v6_pb_off_uisids,r1
add r9,r1
add #0x22,r1                // &ui_sids[17]
mov.l v6_pb_off_dtptrs,r2
add r9,r2                   // &default_title_ptrs[0]
mov.l v6_pb_uistr_va,r3     // 0x09FE6A60
mov #0x0b,r4                // 11 pages
v6_pb_sv_dt:
mov.w @r1+,r0
extu.w r0,r0
tst r0,r0
bt v6_pb_sv_dt_z
shll2 r0
mov.l @(r0,r3),r0
v6_pb_sv_dt_z:
mov.l r0,@r2
add #0x4,r2
dt r4
bf v6_pb_sv_dt

mov.l @r15,r0               // warm flag
tst r0,r0
bt v6_pb_cold_init_views
// Warm reload: if Bank 1 active (ext_active_bank == 0), re-bind non-empty custom_titles[0..10]
// (Bank 2/3 titles are re-bound by mfd_ui_install(warm=1) via ui_bind_bank_titles)
mov.l v6_pb_off_state,r1
add r9,r1
mov.l @(0x30,r1),r0         // ext_active_bank
tst r0,r0
bf v6_pb_skip_imm_lay
mov.l v6_pb_off_cttl_top,r1
add r9,r1                   // &custom_titles[0][0]
mov.l v6_pb_off_uisids,r2
add r9,r2
add #0x22,r2                // &ui_sids[17]
mov.l v6_pb_uistr_va,r3     // 0x09FE6A60
mov #0x0b,r4
v6_pb_w_rebind_ct:
mov.w @r2+,r0
extu.w r0,r5
mov.b @r1,r0
tst r0,r0
bt v6_pb_w_rb_nx
tst r5,r5
bt v6_pb_w_rb_nx
mov r5,r0
shll2 r0
mov.l r1,@(r0,r3)
v6_pb_w_rb_nx:
add #0x14,r1
dt r4
bf v6_pb_w_rebind_ct
bra v6_pb_skip_imm_lay
nop

v6_pb_cold_init_views:
// 3. Seed default slot_view[11][7] & page_layout_kind[11] from cfg.page_defs
bsr v6_pb_seed_default_views
nop

// 4. If APP.BIN already finished HMI_restoreMeterInfo (*(u32*)0x0A170CE8 == 1),
//    immediately apply MFDLAY.A/B (or legacy MFDLAY.dat / page_defs defaults).
mov.l v6_pb_restore_flg_va,r1
mov.l @r1,r0
cmp/eq #0x1,r0
bf v6_pb_skip_imm_lay
bsr v6_pb_init_layouts
nop
v6_pb_skip_imm_lay:

// 5. Unlock all 11 pages in editable table (0x0A171B32), Scene F/G pal0 touch lock,
//    Scene F/G D-pad Edit Mode focus gates (0x091E36C8/3732/3848), and Picker launch gates.
bsr v6_pb_sync_editable
nop
mov #0x8,r0                 // 0x0008 (clrt -> following bf always taken!)
mov.l v6_pb_fg_lock_va,r1   // 0x091E3250
mov.w r0,@r1
mov.l v6_pb_fg_foc1_va,r1   // 0x091E36C8 (Page F D-pad Edit Mode)
mov.w r0,@r1
mov.l v6_pb_fg_foc2_va,r1   // 0x091E3732 (Page G D-pad Edit Mode)
mov.w r0,@r1
mov.l v6_pb_fg_foc3_va,r1   // 0x091E3848 (Page G secondary key)
mov.w r0,@r1
mov.l v6_pb_fg_pkr1_va,r1   // 0x091E42BE
mov.w r0,@r1
mov.l v6_pb_fg_pkr2_va,r1   // 0x091E42D0
mov.w r0,@r1
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_fg_flush_va,r4
mov #0x40,r5
jsr @r1
nop
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_fg_foc_fl,r4    // 0x091E36C0
mov.l v6_pb_fg_foc_len,r5   // 0x000001C0 (covers 0x091E36C8..0x091E384A)
jsr @r1
nop
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_fg_pkr_fl,r4
mov #0x40,r5
jsr @r1
nop

// 6. Install L0/L1/L2 hooks, 2-step Picker hooks, and Page F Settings button hook
bsr v6_pb_pc_delta
nop
v6_pb_pc_delta:
sts PR,r2
mov.l v6_pb_delta_ref,r1
sub r1,r2                   // r2 = runtime_delta
mov.l v6_pb_l_tbl_va,r3
mov.l v6_pb_l0_va,r0
add r2,r0
mov.l r0,@(0x00,r3)
mov.l v6_pb_l1_va,r0
add r2,r0
mov.l r0,@(0x04,r3)
mov.l v6_pb_l2_va,r0
add r2,r0
mov.l r0,@(0x08,r3)
mov.l v6_pb_pkr_init_cb,r3  // 0x09EFD9DC (+0x00 init, +0x18 sel, +0x3C bk1)
mov.l v6_pb_pkr_init_va,r0
add r2,r0
mov.l r0,@(0x00,r3)
mov.l v6_pb_pkr_sel_va,r0
add r2,r0
mov.l r0,@(0x18,r3)
mov.l v6_pb_pkr_bk_va,r0
add r2,r0
mov.l r0,@(0x3c,r3)
mov.l v6_pb_pkr_bk2_cb,r3   // 0x09EFDA30 (+0x00 bk2, +0x18 bk3)
mov.l r0,@(0x00,r3)
mov.l v6_pb_pkr_bk3_va,r0
add r2,r0
mov.l r0,@(0x18,r3)
// Hook Page F Settings button (0x09EFC82C, 0x09EFC838, 0x09EFC844)
mov.l v6_pb_pfbtn_va,r0
add r2,r0
mov.l v6_pb_pfbtn_cb1,r3
mov.l r0,@(0x00,r3)
mov.l r0,@(0x0c,r3)
mov.l r0,@(0x18,r3)
// Hook stock 08IT on-screen keyboard OK button (0x098A4E68) and BACK key (0x098A4F28)
mov.l r2,@-r15              // preserve runtime_delta across cache_sync
mov.l v6_pb_kbd_ok_va,r0
add r2,r0
mov.l v6_pb_kbd_ok_cb,r3
mov.l r0,@r3
mov.l v6_pb_kbd_bk_va,r0
add r2,r0
mov.l v6_pb_kbd_bk_cb,r3
mov.l r0,@r3
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_kbd_fl_va,r4
mov.l v6_pb_kbd_fl_sz,r5
jsr @r1
nop
mov.l @r15+,r4              // r4 = runtime_delta
mov.l @r15+,r6              // r6 = warm flag (pushed at v6_pb_chk_warm)
// Publish runtime VA of v6_pb_pkr_populate_step1 at pb_state + 0x2C (ext_pkr_params_fn)
mov.l v6_pb_off_state,r1
add r9,r1
mov.l v6_pb_s1_fn_va,r0
add r4,r0
mov.l r0,@(0x2c,r1)
// Mark Phase B active before installing perf & Layer 2 plugins
mov #0x1,r0
mov.l r0,@r1
mov.l r4,@-r15
mov.l r6,@-r15
mov.l v6_pb_perf_inst_va,r0
add r4,r0
jsr @r0
nop
mov.l @r15+,r6              // r6 = warm flag
mov.l @r15+,r4              // r4 = runtime_delta
mov r9,r5                   // r5 = heap_buf
// Layer 2 post-apply: install 0x09EFD214/0x091E7CF8, publish pb_ext_api, install plugins FIFO!
mov.l v6_pb_l2_post_va,r0
add r4,r0
jsr @r0
nop

v6_pb_apply_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Seed slot_view[11][7] and page_layout_kind[11] from cfg.page_defs (no 0x0C821DFC write).
// Inputs: r9=heap_buf, r12=cfg_ptr. Clobbers r0..r6.
// ---------------------------------------------------------------------------
v6_pb_seed_default_views:
mov r12,r1
add #0x78,r1
mov.l @(0x08,r1),r2
add r12,r2                  // r2 = page_defs[0] (11 x 16 B)
mov.l v6_pb_off_sview,r3
add r9,r3                   // r3 = slot_view[0]
mov.l v6_pb_off_lkind,r4
add r9,r4                   // r4 = page_layout_kind[0]
mov #0x0b,r5                // 11 scenes
v6_pb_sdv_sc:
mov r2,r1
add #0x7,r1                 // &page_def.view[0]
mov #0x7,r6
v6_pb_sdv_sl:
mov.b @r1+,r0
mov.b r0,@r3
add #0x1,r3
dt r6
bf v6_pb_sdv_sl
mov.b @r1,r0                // page_def.layout_kind (+0x0E)
mov.b r0,@r4
add #0x1,r4
add #0x10,r2
dt r5
bf v6_pb_sdv_sc
rts
nop

// ---------------------------------------------------------------------------
// Restore stock L0/L1/L2 callbacks, Scene F/G locks, Page F Settings btn,
// and stock editable table. Uses r11=V6_RT_BASE.
// ---------------------------------------------------------------------------
v6_restore_phase_b:
sts.l PR,@-r15
mov.l @(0x10,r11),r2        // heap_buf
tst r2,r2
bt v6_pb_rst_bail
mov.l v6_pb_off_state,r1
add r2,r1
mov.l @r1,r0
tst r0,r0
bf v6_pb_rst_go
v6_pb_rst_bail:
bra v6_pb_rst_ret
nop
v6_pb_rst_go:
// Strict LIFO restore: unwind all Layer 2 plugins (ECU_CTRL -> MFD_LOG -> MFD_UI, warm=0)
// and restore 0x09EFD214 / 0x091E7CF8 BEFORE restoring MFDM hooks!
bsr v6_pb_rst_l2_d
nop
v6_pb_rst_l2_d:
sts PR,r2
mov.l v6_pb_rst_l2_ref,r1
sub r1,r2
mov.l v6_pb_l2_rst_va,r0
add r2,r0
mov #0x0,r4                 // warm = 0 (full DEACTIVATE)
jsr @r0
nop
mov.l @(0x10,r11),r2        // reload heap_buf after companion restore
mov.l v6_pb_off_state,r1
add r2,r1
mov #0x0,r0
mov.l r0,@r1                // phase_b_active = 0
mov.l v6_pb_off_lkind,r1    // 0x5D70
add r2,r1
add #0x10,r1                // heap_buf + 0x5D80 (hdd_loaded + pdefs_seeded)
mov.l r0,@r1                // clear hdd_loaded & pdefs_seeded (prevent stale re-enable)

mov.l v6_pb_l_tbl_va,r3
mov.l v6_pb_stk_l0,r0
mov.l r0,@(0x00,r3)
mov.l v6_pb_stk_l1,r0
mov.l r0,@(0x04,r3)
mov.l v6_pb_stk_l2,r0
mov.l r0,@(0x08,r3)
mov.l v6_pb_pkr_init_cb,r3  // 0x09EFD9DC (+0x00 init, +0x18 sel, +0x3C bk1)
mov.l v6_pb_stk_pi,r0
mov.l r0,@(0x00,r3)
mov.l v6_pb_stk_ps,r0
mov.l r0,@(0x18,r3)
mov.l v6_pb_stk_pb,r0
mov.l r0,@(0x3c,r3)
mov.l v6_pb_pkr_bk2_cb,r3   // 0x09EFDA30 (+0x00 bk2, +0x18 bk3)
mov.l r0,@(0x00,r3)
mov.l v6_pb_stk_pb3,r0
mov.l r0,@(0x18,r3)
mov.l v6_pb_stk_pfbtn,r0
mov.l v6_pb_pfbtn_cb1,r3
mov.l r0,@(0x00,r3)
mov.l r0,@(0x0c,r3)
mov.l r0,@(0x18,r3)
mov.l v6_pb_stk_kbd_ok,r0
mov.l v6_pb_kbd_ok_cb,r3
mov.l r0,@r3
mov.l v6_pb_stk_kbd_bk,r0
mov.l v6_pb_kbd_bk_cb,r3
mov.l r0,@r3
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_kbd_fl_va,r4
mov.l v6_pb_kbd_fl_sz,r5
jsr @r1
nop
bsr v6_pb_rst_delta
nop
v6_pb_rst_delta:
sts PR,r2
mov.l v6_pb_rst_dref,r1
sub r1,r2
mov.l v6_pb_perf_rst_va,r0
add r2,r0
jsr @r0
nop

mov.l v6_pb_fg_lock_va,r1
mov.w v6_pb_op_cmpeq_fg,r0  // 0x3100 (stock cmp/eq r0,r1)
mov.w r0,@r1
mov.l v6_pb_fg_foc1_va,r1
mov.w v6_pb_op_cmp10,r0     // 0x880A
mov.w r0,@r1
mov.l v6_pb_fg_foc2_va,r1
mov.w v6_pb_op_cmp11,r0     // 0x880B
mov.w r0,@r1
mov.l v6_pb_fg_foc3_va,r1
mov.w r0,@r1
mov.l v6_pb_fg_pkr1_va,r1
mov.w v6_pb_op_cmp10,r0
mov.w r0,@r1
mov.l v6_pb_fg_pkr2_va,r1
mov.w v6_pb_op_cmp11,r0
mov.w r0,@r1
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_fg_flush_va,r4
mov #0x40,r5
jsr @r1
nop
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_fg_foc_fl,r4
mov.l v6_pb_fg_foc_len,r5
jsr @r1
nop
mov.l v6_pb_cache_sync,r1
mov.l v6_pb_fg_pkr_fl,r4
mov #0x40,r5
jsr @r1
nop

// Restore stock editable table (scenes 1..4 editable per layout, 5..11 = 0)
mov.l v6_pb_ed_tbl_va,r1
mov.l v6_pb_pal_va,r2
mov #0x0b,r3
v6_pb_rst_ed_lp:
mov.w @r1,r0
extu.w r0,r4                // scene_id (1..11)
add #0x2,r1
mov #0x4,r0
cmp/hi r0,r4                // scene_id > 4 -> all 0
bt v6_pb_rst_ed_zero
add #-0x1,r4
mov #0x1c,r0
mulu.w r0,r4
sts MACL,r0
mov.l @(r0,r2),r0           // pal0
tst r0,r0
bt v6_pb_rst_ed_6sm
mov #0x1,r5
mov #0x0,r6
bra v6_pb_rst_ed_wr
nop
v6_pb_rst_ed_6sm:
mov #0x0,r5
mov #0x1,r6
bra v6_pb_rst_ed_wr
nop
v6_pb_rst_ed_zero:
mov #0x0,r5
mov #0x0,r6
v6_pb_rst_ed_wr:
mov.w r5,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov r5,r0
or r6,r0
mov.w r0,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r6,@r1
add #0x2,r1
mov.w r0,@r1
add #0x2,r1
dt r3
bf v6_pb_rst_ed_lp

v6_pb_rst_ret:
lds.l @r15+,PR
rts
nop

// ---------------------------------------------------------------------------
// Page F Settings button wrapper (0x09EFC82C/38/44, stock 0x091E22C4).
// Always suppresses Page F Settings button (Settings moved to Settings -> Other -> GT-R MFD).
// ---------------------------------------------------------------------------
v6_pb_pagef_btn:
mov r5,r0
cmp/eq #0x4,r0
bf v6_pb_pfbtn_stk
rts
mov #0x0,r0
v6_pb_pfbtn_stk:
mov.l v6_pb_stk_pfbtn,r1
jmp @r1
nop

// ---------------------------------------------------------------------------
// Sync editable table (0x0A171B32) so ALL 11 pages match their active layout:
//   pal0 != 0 -> Big+2Small {1,0,0,1,0,0,1}
//   pal0 == 0 -> 6Small     {0,1,1,1,1,1,1}
// Clobbers r0..r6.
// ---------------------------------------------------------------------------
v6_pb_sync_editable:
mov.l v6_pb_ed_tbl_va,r1
mov.l v6_pb_pal_va,r2
mov.l v6_pb_se_rt_va,r7
mov.l @(0x10,r7),r7         // heap_buf (or 0)
tst r7,r7
bt v6_pb_se_go
mov.l v6_pb_off_lkind,r0
add r0,r7                   // &page_layout_kind[0]
v6_pb_se_go:
mov #0x0b,r3
v6_pb_se_lp:
mov.w @r1,r0
extu.w r0,r4                // scene_id (1..11)
add #0x2,r1
add #-0x1,r4
mov #0x1c,r0
mulu.w r0,r4
sts MACL,r0
mov.l @(r0,r2),r0           // pal0
tst r0,r0
bt v6_pb_se_6sm
mov #0x1,r5
mov #0x0,r6
bra v6_pb_se_wr
nop
v6_pb_se_6sm:
mov #0x0,r5
mov #0x1,r6
v6_pb_se_wr:
// Also sync page_layout_kind[scene_id - 1] = r6 (0=1+2, 1=6Small) when heap_buf != 0
tst r7,r7
bt v6_pb_se_ed
mov r4,r0
mov.b r6,@(r0,r7)
v6_pb_se_ed:
mov #0x1,r0
mov.w r5,@r1                // ed[0]
add #0x2,r1
mov.w r6,@r1                // ed[1]
add #0x2,r1
mov.w r6,@r1                // ed[2]
add #0x2,r1
mov.w r0,@r1                // ed[3] = 1
add #0x2,r1
mov.w r6,@r1                // ed[4]
add #0x2,r1
mov.w r6,@r1                // ed[5]
add #0x2,r1
mov.w r0,@r1                // ed[6] = 1
add #0x2,r1
dt r3
bf v6_pb_se_lp
rts
nop

.align 2
v6_pb_op_clrt_fg:
.word 0x0008
v6_pb_op_cmpeq_fg:
.word 0x3100
v6_pb_op_cmp10:
.word 0x880A
v6_pb_op_cmp11:
.word 0x880B

.align 4
v6_pb_off_sview:
.long 0x00005D00
v6_pb_off_lkind:
.long 0x00005D70
v6_pb_se_rt_va:
.long 0x0ECCD630
v6_pb_off_state:
.long 0x00004560
v6_pb_off_uisids:
.long 0x000045A0
v6_pb_off_vmeta:
.long 0x00004640
v6_pb_off_dtptrs:
.long 0x00005EE0
v6_pb_off_cttl_top:
.long 0x00005DA0
v6_pb_clr_len:
.long 0x00001AA0            // 0x4560..0x6000 = 6816 B
v6_pb_vm_clr_len:
.long 0x000008A0            // 0x45A0..0x4E40 = 2208 B (ui_sids + view_meta)
v6_pb_wdref:
.long v6_pb_pc_delta_w
v6_pb_rst_l2_ref:
.long v6_pb_rst_l2_d
v6_pb_l2_post_va:
.long v6_l2_post_apply
v6_pb_l2_rst_va:
.long v6_l2_restore_ext
v6_pb_uistr_va:
.long 0x09FE6A60
v6_pb_restore_flg_va:
.long 0x0A170CE8
v6_pb_fg_lock_va:
.long 0x091E3250
v6_pb_fg_flush_va:
.long 0x091E3240
v6_pb_fg_foc1_va:
.long 0x091E36C8
v6_pb_fg_foc2_va:
.long 0x091E3732
v6_pb_fg_foc3_va:
.long 0x091E3848
v6_pb_fg_foc_fl:
.long 0x091E36C0
v6_pb_fg_foc_len:
.long 0x000001C0
v6_pb_fg_pkr1_va:
.long 0x091E42BE
v6_pb_fg_pkr2_va:
.long 0x091E42D0
v6_pb_fg_pkr_fl:
.long 0x091E42B0
v6_pb_cache_sync:
.long 0x092E2E40
v6_pb_l_tbl_va:
.long 0x09990D3C
v6_pb_stk_l0:
.long 0x091EF698
v6_pb_stk_l1:
.long 0x091EF830
v6_pb_stk_l2:
.long 0x091EFCC0
v6_pb_ed_tbl_va:
.long 0x0A171B32
v6_pb_pal_va:
.long 0x0C821DFC
v6_pb_pf_pal0_va:
.long 0x0C821EF8            // Page F (scene 10, idx 9) pal0
v6_pb_pfbtn_cb1:
.long 0x09EFC82C
v6_pb_stk_pfbtn:
.long 0x091E22C4
v6_pb_pfbtn_va:
.long v6_pb_pagef_btn
v6_pb_kbd_ok_cb:
.long 0x098A4E68
v6_pb_kbd_bk_cb:
.long 0x098A4F28
v6_pb_kbd_fl_va:
.long 0x098A4E60
v6_pb_kbd_fl_sz:
.long 0x00000100
v6_pb_stk_kbd_ok:
.long 0x08A89824
v6_pb_stk_kbd_bk:
.long 0x08A89C0C
v6_pb_kbd_ok_va:
.long v6_pb_kbd_ok
v6_pb_kbd_bk_va:
.long v6_pb_kbd_back
v6_pb_perf_inst_va:
.long v6_perf_install
v6_pb_perf_rst_va:
.long v6_perf_restore
v6_pb_s1_fn_va:
.long v6_pb_pkr_populate_step1
v6_pb_rst_dref:
.long v6_pb_rst_delta
v6_pb_delta_ref:
.long v6_pb_pc_delta
v6_pb_l0_va:
.long v6_pb_l0_hook
v6_pb_l1_va:
.long v6_pb_l1_hook
v6_pb_l2_va:
.long v6_pb_l2_hook
v6_pb_pkr_init_cb:
.long 0x09EFD9DC
v6_pb_pkr_bk2_cb:
.long 0x09EFDA30
v6_pb_pkr_init_va:
.long v6_pb_pkr_init
v6_pb_pkr_sel_va:
.long v6_pb_pkr_sel
v6_pb_pkr_bk_va:
.long v6_pb_pkr_back
v6_pb_pkr_bk3_va:
.long v6_pb_pkr_back_btn
v6_pb_stk_pi:
.long 0x091E72A8
v6_pb_stk_ps:
.long 0x091E7560
v6_pb_stk_pb:
.long 0x091E7648
v6_pb_stk_pb3:
.long 0x091E7684

// ---------------------------------------------------------------------------
// Load persisted /dev4/USER/MFD/MTR/MFDLAY.dat (v2 644 B or v1 404 B) via MFS1;
// ---------------------------------------------------------------------------
// Load MFDLAY.A/B (fallback: MFDLAY.dat); if absent or invalid,
// apply MFDC.page_defs[0..10] into 0x0C821DFC & slot_view[77].
// Inputs: r9=heap_buf, r10=MFS1, r12=cfg_ptr.
//   v6_pb_init_layouts():       forces dev4_confirmed=1 (standalone/activate)
//   v6_pb_init_layouts_ex(r4):  r4=dev4_confirmed (0/1) -> r0:
//     0 = provisional page_defs (file absent & dev4 not yet confirmed; hdd_loaded stays 0)
//     1 = loaded valid MFDLAY from HDD (hdd_loaded = 1)
//     2 = confirmed page_defs (file absent & dev4 confirmed; hdd_loaded = 1)
// ---------------------------------------------------------------------------
v6_pb_init_layouts:
mov #0x1,r4
v6_pb_init_layouts_ex:
mov.l r8,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r4,r14                  // r14 = dev4_confirmed (0/1)

// Load atomic A/B MFDLAY.A / MFDLAY.B (fallback: legacy MFDLAY.dat)
// via v6_l2_load_mfdlay_ab(r4=heap_buf, r5=MFS1) -> r0 = loaded version (0=none, 1=v1, 2=v2)
bsr v6_pb_il_anc
nop
v6_pb_il_anc:
sts PR,r1
mov.l v6_pb_il_ref,r2
sub r2,r1
mov.l v6_pb_l2_ld_va,r0
add r1,r0
mov r9,r4
mov r10,r5
jsr @r0
nop
mov r0,r8                   // r8 = loaded version (0, 1, or 2)
tst r8,r8
bt v6_pb_use_pdefs

// Valid layout in io_buf (heap_buf + 0x6000): copy 77 u32 palettes & 77 u8 views
mov.l v6_pb_off_iobuf,r13
add r9,r13
mov r13,r1
add #0x10,r1
mov.l v6_pb_pal_va2,r2
mov #0x4d,r3                // 77 words
v6_pb_ld_pal:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_pb_ld_pal

mov.l v6_pb_off_sview2,r2
add r9,r2
mov #0x4d,r3                // 77 bytes
v6_pb_ld_vw:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf v6_pb_ld_vw

// If v2, load 11 x 20 B custom_titles (at io_buf + 0x194) and bind non-empty titles
mov #0x2,r0
cmp/eq r0,r8
bf v6_pb_lay_sync
mov.l v6_pb_lay_v1_sz,r0    // 0x194
mov r13,r1
add r0,r1                   // src = io_buf + 0x194
mov.l v6_pb_off_cttl,r2
add r9,r2                   // dst = heap_buf + 0x5DA0
mov #0x37,r3                // 220 / 4 = 55 words
v6_pb_ld_cttl:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_pb_ld_cttl

// Bind non-empty custom titles into 0x09FE6A60[ui_sids[17 + sc]]
mov.l v6_pb_off_cttl,r1
add r9,r1                   // r1 = &custom_titles[0][0]
mov.l v6_pb_off_ui2,r2
add r9,r2
add #0x22,r2                // r2 = &ui_sids[17]
mov.l v6_pb_uistr_va2,r3    // 0x09FE6A60
mov #0x0b,r4                // 11 pages
v6_pb_bind_cttl:
mov.w @r2+,r0
extu.w r0,r5                // page_title_sid
mov.b @r1,r0
tst r0,r0                   // custom_titles[sc][0] != 0?
bt v6_pb_bind_ct_nx
mov r1,r6
add #0x13,r6
mov #0x0,r0
mov.b r0,@r6                // force NUL at byte 19
tst r5,r5
bt v6_pb_bind_ct_nx
mov r5,r0
shll2 r0
mov.l r1,@(r0,r3)           // 0x09FE6A60[sid] = &custom_titles[sc][0]
v6_pb_bind_ct_nx:
add #0x14,r1
dt r4
bf v6_pb_bind_cttl
bra v6_pb_lay_sync
nop

v6_pb_use_pdefs:
// Apply MFDC.page_defs[0..10] -> 0x0C821DFC & slot_view[77] ONLY ONCE per cold boot!
// Subsequent calls (e.g. CONFIRMED_DEFAULTS on METER_READ_ANS) preserve live RAM state.
mov.l v6_pb_off_hflg,r1
add r9,r1
mov.b @(0x01,r1),r0         // pdefs_seeded?
tst r0,r0
bf v6_pb_lay_sync
mov #0x1,r0
mov.b r0,@(0x01,r1)         // pdefs_seeded = 1
mov r12,r1
add #0x78,r1
mov.l @(0x08,r1),r2
add r12,r2                  // r2 = page_defs[0]
mov.l v6_pb_pal_va2,r3
mov.l v6_pb_off_sview2,r4
add r9,r4
mov #0x0b,r5                // 11 scenes
v6_pb_pd_sc:
mov r2,r1
mov #0x7,r6
v6_pb_pd_cid:
mov.b @r1+,r0
extu.b r0,r0
mov.l r0,@r3
add #0x4,r3
dt r6
bf v6_pb_pd_cid
mov #0x7,r6
v6_pb_pd_vw:
mov.b @r1+,r0
mov.b r0,@r4
add #0x1,r4
dt r6
bf v6_pb_pd_vw
add #0x10,r2
dt r5
bf v6_pb_pd_sc

v6_pb_lay_sync:
bsr v6_pb_sync_editable
nop
// Release barrier: publish hdd_loaded = 1 ONLY when a valid HDD file was loaded (r8 != 0)
// OR /dev4 mount is confirmed (r14 != 0 || *(u32*)0x0A170CE8 == 1).
tst r8,r8
bf v6_pb_il_hdd_ok
tst r14,r14
bf v6_pb_il_def_ok
mov.l v6_pb_rflg_va2,r1
mov.l @r1,r0
cmp/eq #0x1,r0
bt v6_pb_il_def_ok
bra v6_pb_il_ret
mov #0x0,r0                 // 0 = PROVISIONAL_DEFAULTS (hdd_loaded remains 0!)
v6_pb_il_def_ok:
mov.l v6_pb_off_hflg,r1
add r9,r1
mov #0x1,r0
mov.b r0,@r1
bra v6_pb_il_ret
mov #0x2,r0                 // 2 = CONFIRMED_DEFAULTS
v6_pb_il_hdd_ok:
mov.l v6_pb_off_hflg,r1
add r9,r1
mov #0x1,r0
mov.b r0,@r1
mov #0x1,r0                 // 1 = LOADED_FROM_HDD
v6_pb_il_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Phase B worker tick (called every 20 ms from v6_run_worker):
//   1. Deferred MFDLAY.dat / page_defs load once *(u32*)0x0A170CE8 == 1
//   2. 100 ms (10-tick) normalized f32[209] sampler for Big VIEW_GRAPH (stock ACCEL G)
//   3. 1000 ms (100-tick) f32[20] sampler for Big VIEW_ECO_BAR (stock ECO 20-bar)
// Inputs: r4=now_tick, r10=MFS1, r11=V6_RT_BASE, r12=active_cfg_ptr.
// ---------------------------------------------------------------------------
v6_pb_worker_tick:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r4,r8                   // r8 = now_tick
mov.l @(0x10,r11),r9        // r9 = heap_buf
tst r9,r9
bt v6_pb_wt_ret_near
mov.l v6_pb_off_state2,r1
add r9,r1
mov.l @r1,r0                // phase_b_active
tst r0,r0
bt v6_pb_wt_ret_near

// 1. Standalone fallback deferred layout load ONLY when MFD_UI is NOT managing HMI_menu boot
//    (pb_state.ext_save_cb == 0). When MFD_UI is active, HMI_menu owns all MFDLAY/MFDBNK I/O!
mov.l @(0x24,r1),r0         // pb_state.ext_save_cb
tst r0,r0
bf v6_pb_wt_chk_view
mov.l v6_pb_off_hflg,r1
add r9,r1
mov.b @r1,r0
tst r0,r0
bf v6_pb_wt_chk_view
mov.l v6_pb_rflg_va2,r1
mov.l @r1,r0
cmp/eq #0x1,r0
bf v6_pb_wt_chk_view
bsr v6_pb_init_layouts
nop

v6_pb_wt_chk_view:
// Dispatch 20 ms tick independently to all present Layer 2 plugins (MFD_UI, MFD_LOG, ECU_CTRL)
bsr v6_wt_tk_anc
nop
v6_wt_tk_anc:
sts PR,r1
mov.l v6_wt_tk_ref,r2
sub r2,r1
mov.l v6_wt_l2_tk_va,r0
add r1,r0
mov r8,r4                   // now_tick
mov r10,r5                  // MFS1
jsr @r0
nop

// 2. Read cur_scene = abs(*(s32*)0x0A171788) (1..16)
mov.l v6_pb_cur_sc_va,r1
mov.l @r1,r2
cmp/pz r2
bt v6_pb_wt_sc_pos
neg r2,r2
v6_pb_wt_sc_pos:
tst r2,r2
bt v6_pb_wt_ret_near
mov #0x10,r0
cmp/hi r0,r2
bt v6_pb_wt_ret_near

// Read Big slot view = slot_view[(scene-1)*7 + 0] -> r14 (4=GRAPH, 3=ECO_BAR)
mov r2,r3
add #-0x1,r3
mov #0x7,r0
mulu.w r0,r3
sts MACL,r0                 // (scene-1)*7
mov.l v6_pb_off_sview2,r1
add r9,r1
mov.b @(r0,r1),r0
extu.b r0,r14               // r14 = big_view
mov #0x4,r0
cmp/eq r0,r14
bt v6_pb_wt_get_cid
mov #0x3,r0
cmp/eq r0,r14
bt v6_pb_wt_get_cid
v6_pb_wt_ret_near:
bra v6_pb_wt_ret
nop

v6_pb_wt_get_cid:
// Read Big slot content_id = *(u32*)(0x0C821DFC + (scene-1)*28)
mov #0x1c,r0
mulu.w r0,r3
sts MACL,r0
mov.l v6_pb_pal_va2,r1
mov.l @(r0,r1),r3           // r3 = cid
mov #0x2,r0
cmp/hs r0,r3
bf v6_pb_wt_ret_near
mov #0x40,r0
cmp/hs r0,r3
bt v6_pb_wt_ret_near

// Lookup &view_meta[cid] (32 B stride) and confirm populated
mov r3,r5
shll2 r5
shll2 r5
shll r5                     // cid * 32
mov.l v6_pb_off_vmeta2,r0
add r9,r0
add r0,r5                   // r5 = &view_meta[cid]
mov.b @r5,r0
extu.b r0,r0
cmp/eq r3,r0
bf v6_pb_wt_ret_near

// Branch to ECO 20-bar history sampler if r14 == 3
mov #0x3,r0
cmp/eq r0,r14
bt v6_pb_wt_eco_jmp

// --- VIEW_GRAPH (4): 100 ms normalized f32[209] ring for stock ACCEL G ---
mov.l v6_pb_off_dg,r13
add r9,r13
mov.l @(0x00,r13),r0        // dg_scene
cmp/eq r2,r0
bf v6_pb_dg_reset
mov.l @(0x04,r13),r0        // dg_cid
cmp/eq r3,r0
bt v6_pb_dg_chk_tick
v6_pb_dg_reset:
mov.l r2,@(0x00,r13)
mov.l r3,@(0x04,r13)
mov #0x0,r0
mov.l r0,@(0x08,r13)        // dg_count = 0
// Zero-fill all 209 floats (0.0f)
mov r13,r1
add #0x10,r1
mov.l v6_pb_dg_len,r4       // 209
v6_pb_dg_clr:
mov.l r0,@r1
add #0x4,r1
dt r4
bf v6_pb_dg_clr
mov r8,r0
add #-0x0a,r0
mov.l r0,@(0x0c,r13)        // force immediate first sample

v6_pb_dg_chk_tick:
mov.l @(0x0c,r13),r0
mov r8,r1
sub r0,r1
mov #0x0a,r0                // 10 ticks = 100 ms
cmp/hs r0,r1
bf v6_pb_wt_ret_near
mov.l r8,@(0x0c,r13)

// Read active Input Value -> display s32 in r0
bsr v6_pb_wt_read_in
nop
tst r1,r1                   // r1 = active flag (0 = inactive)
bt v6_pb_wt_ret_near

// Normalize [vm.min_val .. vm.max_val] -> Q16 [0 .. 0x7EB8] (0.0 .. 0.495) -> f32
mov r0,r4
mov.l @(0x0c,r5),r6         // max_val (load before overwriting r5)
mov.l @(0x08,r5),r5         // min_val
bra v6_pb_dg_norm
nop
v6_pb_wt_eco_jmp:
bra v6_pb_wt_eco
nop

v6_pb_dg_norm:
mov.l v6_pb_dg_q16_hi,r7    // 0x00007EB8 (0.495 * 65536)
bsr v6_pb_scale_px
nop                         // r0 = Q16 [0..32440]
mov r0,r4
bsr v6_pb_q16_f32_pic
nop                         // r0 = IEEE-754 f32 bits [0.0f .. 0.495f]

// Shift dg_f32[0..207] -> dg_f32[1..208], store newest at dg_f32[0]
mov r13,r1
add #0x10,r1                // &dg_f32[0]
mov.l v6_pb_dg_end_off,r2   // 208 * 4 = 832
add r1,r2                   // &dg_f32[208]
mov.l v6_pb_dg_shift_cnt,r3 // 208
v6_pb_dg_sh:
mov r2,r4
add #-0x4,r4
mov.l @r4,r5
mov.l r5,@r2
mov r4,r2
dt r3
bf v6_pb_dg_sh
mov.l r0,@r1                // dg_f32[0] = newest f32
mov.l @(0x08,r13),r0
mov.l v6_pb_dg_len,r2       // 209
cmp/hs r2,r0
bt v6_pb_wt_ret
add #0x1,r0
mov.l r0,@(0x08,r13)
bra v6_pb_wt_ret
nop

// --- VIEW_ECO_BAR (3) Big: 1000 ms (100 ticks) f32[20] ring (0.0..10.0) ---
v6_pb_wt_eco:
mov.l v6_pb_off_eh,r13
add r9,r13                  // r13 = &eco_hist
mov.l @(0x00,r13),r0        // eh_scene
cmp/eq r2,r0
bf v6_pb_eh_reset
mov.l @(0x04,r13),r0        // eh_cid
cmp/eq r3,r0
bt v6_pb_eh_chk_tick
v6_pb_eh_reset:
mov.l r2,@(0x00,r13)
mov.l r3,@(0x04,r13)
mov #0x0,r0
mov.l r0,@(0x10,r13)        // count = 0
mov.l r0,@(0x14,r13)        // head = 0
mov r8,r0
add #-0x64,r0               // force immediate first sample
mov.l r0,@(0x08,r13)

v6_pb_eh_chk_tick:
mov.l @(0x08,r13),r0
mov r8,r1
sub r0,r1
mov #0x64,r0                // 100 ticks = 1000 ms
cmp/hs r0,r1
bf v6_pb_wt_ret
mov.l r8,@(0x08,r13)

bsr v6_pb_wt_read_in
nop
tst r1,r1
bt v6_pb_wt_ret

// Scale [min..max] -> integer 0..10 -> Q16 (lvl << 16) -> IEEE-754 f32
mov r0,r4
mov.l @(0x08,r5),r1         // min_val
mov.l @(0x0c,r5),r6         // max_val
mov r1,r5
mov #0x0a,r7                // 0..10
bsr v6_pb_scale_px
nop
shll16 r0                   // level << 16 (Q16)
mov r0,r4
bsr v6_pb_q16_f32_pic
nop                         // r0 = f32(0.0 .. 10.0)

// Write arr[head] = f32, head = (head + 1) % 20, if count < 20: count++
mov r13,r1
add #0x14,r1
mov.w @r1,r2                // s16 head (0..19)
exts.w r2,r2
mov r2,r3
shll2 r3
mov r13,r4
add #0x18,r4
add r3,r4
mov.l r0,@r4                // arr[head] = f32
add #0x1,r2
mov #0x14,r0                // 20
cmp/hs r0,r2
bf v6_pb_eh_hd_ok
mov #0x0,r2
v6_pb_eh_hd_ok:
mov.w r2,@r1                // store updated head
mov r13,r1
add #0x10,r1
mov.w @r1,r2
extu.w r2,r2                // u16 count
cmp/hs r0,r2
bt v6_pb_wt_ret
add #0x1,r2
mov.w r2,@r1

v6_pb_wt_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Helper: read Input Value for cid=r3, &view_meta=r5 -> r0=scaled_val, r1=active(0/1).
// Preserves r2, r3, r5, r8..r14.
v6_pb_wt_read_in:
sts.l PR,@-r15
mov #0x22,r0
cmp/hs r0,r3
bt v6_pb_wri_s2
mov #0x0c,r0
mulu.w r0,r3
sts MACL,r1
mov.l v6_pb_stk_in_va,r0
add r0,r1
bra v6_pb_wri_go
nop
v6_pb_wri_s2:
mov r3,r0
add #-0x22,r0
mov #0x0c,r1
mulu.w r1,r0
sts MACL,r1
mov.l v6_pb_ext_in_va,r0
mov.l @r0,r0
tst r0,r0
bt v6_pb_wri_inact
add r0,r1
v6_pb_wri_go:
mov.l @(0x00,r1),r0         // mode (0 = inactive)
tst r0,r0
bt v6_pb_wri_inact
mov.l @(0x04,r1),r4         // raw val (value0)
// For VM_FLAG_SPEED_CENTI (bit 3, SLOT_KIND_PACKED_PAIR): combine (value0 << 16) | (value1 & 0xFFFF)
mov.b @(0x03,r5),r0
tst #0x08,r0
bt v6_pb_wri_valok
shll16 r4
mov.l @(0x08,r1),r0
extu.w r0,r0
or r0,r4
v6_pb_wri_valok:
mov.l r2,@-r15
mov.l r3,@-r15
bsr v6_pb_read_val
nop
mov.l @r15+,r3
mov.l @r15+,r2
mov #0x1,r1
lds.l @r15+,PR
rts
nop
v6_pb_wri_inact:
mov #0x0,r1
lds.l @r15+,PR
rts
mov #0x0,r0

// PIC trampoline to v6_q16_to_f32 (r4 = Q16 -> r0 = IEEE-754 f32)
v6_pb_q16_f32_pic:
sts.l PR,@-r15
bsr v6_pb_qf_anc
nop
v6_pb_qf_anc:
sts PR,r1
mov.l v6_pb_qf_ref,r2
sub r2,r1
mov.l v6_pb_qf_va,r0
add r1,r0
jsr @r0
nop
lds.l @r15+,PR
rts
nop

.align 4
v6_pb_off_hflg:
.long 0x00005D80
v6_pb_off_ui2:
.long 0x000045A0
v6_pb_off_iobuf:
.long 0x00006000
v6_pb_off_sview2:
.long 0x00005D00
v6_pb_off_state2:
.long 0x00004560
v6_pb_off_vmeta2:
.long 0x00004640
v6_pb_off_dg:
.long 0x00004E40
v6_pb_off_eh:
.long 0x000051A0
v6_pb_off_cttl:
.long 0x00005DA0
v6_pb_uistr_va2:
.long 0x09FE6A60
v6_pb_lay_v1_sz:
.long 0x00000194            // 404 B
v6_pb_lay_v1_bsz:
.long 0x00000184            // 388 B
v6_pb_lay_v2_sz:
.long 0x00000284            // 644 B
v6_pb_lay_v2_bsz:
.long 0x00000274            // 628 B
v6_pb_lay_magic:
.long 0x4C44464D            // "MFDL" (neutral layout magic)
v6_pb_pal_va2:
.long 0x0C821DFC
v6_pb_rflg_va2:
.long 0x0A170CE8
v6_pb_cur_sc_va:
.long 0x0A171788
v6_pb_il_ref:
.long v6_pb_il_anc
v6_pb_l2_ld_va:
.long v6_l2_load_mfdlay_ab
v6_wt_tk_ref:
.long v6_wt_tk_anc
v6_wt_l2_tk_va:
.long v6_l2_plugins_tick
v6_pb_stk_in_va:
.long 0x0A1709E0
v6_pb_ext_in_va:
.long 0x0ECCDB18
v6_pb_dg_q16_hi:
.long 0x00007EB8            // 0.495 * 65536
v6_pb_dg_end_off:
.long 0x00000340            // 208 * 4
v6_pb_dg_shift_cnt:
.long 0x000000D0            // 208
v6_pb_dg_len:
.long 0x000000D1            // 209
v6_pb_qf_ref:
.long v6_pb_qf_anc
v6_pb_qf_va:
.long v6_q16_to_f32
v6_pb_lay_path:
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x2f,0x4d
.byte 0x54,0x52,0x2f,0x4d,0x46,0x44,0x4c,0x41,0x59,0x2e,0x64,0x61,0x74,0x00,0x00,0x00

// ---------------------------------------------------------------------------
// Resolve active Phase B view mode for (r4=widget_obj, r5=layer_idx 0/1/2).
// Returns:
//   r0 = view (0=stock passthrough, 1=DIAL(8/10), 2=NUMERIC, 3=BAR, 4=GRAPH)
//   r1 = content_id
//   r2 = &view_meta[cid]
//   r3 = heap_buf
// Preserves r8..r14.
// ---------------------------------------------------------------------------
v6_pb_resolve_view:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15

mov r4,r8                   // widget
mov r5,r9                   // layer_idx (0, 1, 2)

mov.l v6_pb_rt_va,r1
mov.l @(0x10,r1),r3         // r3 = heap_buf
tst r3,r3
bt v6_pb_rv_pass
mov.l v6_pb_off_state3,r0
mov.l @(r0,r3),r0           // phase_b_active
tst r0,r0
bt v6_pb_rv_pass

// Find slot (0..6) in 0x0C821DA8 + layer_idx*4 + slot*12
mov.l v6_pb_wtbl_va,r1
mov r9,r0
shll2 r0
add r0,r1                   // &widget_tbl[0][layer]
mov #0x0,r2                 // slot = 0
v6_pb_rv_find:
mov.l @r1,r0
cmp/eq r8,r0
bt v6_pb_rv_found
add #0x0c,r1
add #0x1,r2
mov #0x7,r0
cmp/hs r0,r2
bf v6_pb_rv_find
bra v6_pb_rv_pass
nop

v6_pb_rv_found:
// Read MFDM-owned pb_state.bound_scene (heap_buf + 0x4560 + 0x34), snapshotted on
// gauge sheet OPEN (0x09EFD214). Falls back to abs(*(s32*)0x0A171788) if 0.
// Standalone-safe: zero external BSS dependency!
mov.l v6_pb_off_state3,r1
add r3,r1
mov.l @(0x34,r1),r0
tst r0,r0
bf v6_pb_rv_sc_pos
mov.l v6_pb_cur_sc_va2,r1
mov.l @r1,r0
cmp/pz r0
bt v6_pb_rv_sc_pos
neg r0,r0
v6_pb_rv_sc_pos:
tst r0,r0
bt v6_pb_rv_pass
mov #0x10,r1
cmp/hi r1,r0
bt v6_pb_rv_pass

// view = slot_view[(scene-1)*7 + slot]
add #-0x1,r0
mov #0x7,r1
mulu.w r1,r0
sts MACL,r0
add r2,r0                   // idx = (scene-1)*7 + slot
mov.l v6_pb_off_sview3,r1
add r3,r1
mov.b @(r0,r1),r0
extu.b r0,r9                // r9 = view
tst r9,r9                   // VIEW_AUTO (0)?
bt v6_pb_rv_pass
mov #0x5,r0
cmp/eq r0,r9                // VIEW_SPECIAL (5)?
bt v6_pb_rv_pass

// Clamp VIEW_GRAPH (4) on Small slots (slot != 0) -> VIEW_ECO_BAR (3)
mov #0x4,r0
cmp/eq r0,r9
bf v6_pb_rv_chk_tb
tst r2,r2
bt v6_pb_rv_get_cid
bra v6_pb_rv_get_cid
mov #0x3,r9
v6_pb_rv_chk_tb:
// Clamp VIEW_TORQUE_BAR (6) on Big slot (slot == 0) -> VIEW_ECO_BAR (3)
mov #0x6,r0
cmp/eq r0,r9
bf v6_pb_rv_get_cid
tst r2,r2
bf v6_pb_rv_get_cid
mov #0x3,r9

v6_pb_rv_get_cid:
// Call get_prop(widget, 0) -> cid (save r3=heap_buf on stack)
mov.l r3,@-r15
mov r8,r4
mov #0x0,r5
mov.l v6_pb_get_prop_va,r1
jsr @r1
nop
mov.l @r15+,r3
mov r0,r1                   // r1 = cid
mov #0x2,r0
cmp/hs r0,r1
bf v6_pb_rv_pass
mov #0x40,r0
cmp/hs r0,r1
bt v6_pb_rv_pass

// If VIEW_DIAL (1), only intercept Speed (8); native dials pass through!
mov #0x1,r0
cmp/eq r0,r9
bf v6_pb_rv_chk_vm
mov r1,r0
cmp/eq #0x8,r0
bf v6_pb_rv_pass

v6_pb_rv_chk_vm:
mov r1,r2
shll2 r2
shll2 r2
shll r2                     // cid * 32
mov.l v6_pb_off_vmeta3,r0
add r3,r0
add r0,r2                   // r2 = &view_meta[cid]
mov.b @r2,r0
extu.b r0,r0
cmp/eq r1,r0                // view_meta populated for this cid?
bf v6_pb_rv_pass

mov r9,r0                   // r0 = active view (1,2,3,4,6)
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

v6_pb_rv_pass:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Convert raw Input Value (r4) using view_meta (r5) -> display s32 in r0.
// Handles VM_FLAG_GRAPH_F32_PTR (bit2) and VM_FLAG_SPEED_CENTI (bit3).
// Preserves r5, r8..r14. Clobbers r0..r4, r6, r7.
// ---------------------------------------------------------------------------
v6_pb_read_val:
mov.b @(0x03,r5),r0         // vm.flags
tst #0x04,r0                // VM_FLAG_GRAPH_F32_PTR?
bf v6_pb_rv_f32
tst #0x08,r0                // VM_FLAG_SPEED_CENTI?
bf v6_pb_rv_spd
rts
mov r4,r0

v6_pb_rv_spd:
// Signed round(raw / 100) using exact u32 divide
sts.l PR,@-r15
mov #0x0,r6                 // neg flag
cmp/pz r4
bt v6_pb_spd_pos
mov #0x1,r6
neg r4,r4
v6_pb_spd_pos:
add #0x32,r4                // +50 for nearest rounding
mov.l r5,@-r15
mov.l r6,@-r15
mov #0x64,r5                // / 100
bsr v6_pb_udiv32
nop
mov.l @r15+,r6
mov.l @r15+,r5
tst r6,r6
bt v6_pb_spd_ret
neg r0,r0
v6_pb_spd_ret:
lds.l @r15+,PR
rts
nop

v6_pb_rv_f32:
// Exact integer IEEE-754 f32 -> round(f * 100) (zero FPU)
tst r4,r4
bt v6_pb_f32_zero
mov.l @r4,r1                // u32 f32 bits at ring[0]
mov r1,r6
shlr16 r6
shlr8 r6
mov r6,r0
and #0x80,r0
mov r0,r7                   // r7 = sign bit (0 or 0x80)
mov r1,r2
shll r2                     // drop sign bit
shlr16 r2
shlr8 r2                    // r2 = exp (0..255)
mov #0x76,r0                // 118 (|f| < 2^-9 -> 0)
cmp/hs r0,r2
bf v6_pb_f32_zero
mov.l v6_pb_f32_exp_hi,r0   // 150 (2^23)
cmp/hs r0,r2
bt v6_pb_f32_sat
mov.l v6_pb_f32_mmask,r0    // 0x007FFFFF
and r0,r1
mov.l v6_pb_f32_imp,r0      // 0x00800000
or r0,r1                    // 24-bit mantissa
mov #0x64,r0                // 100
dmulu.l r1,r0
sts MACL,r1                 // mant * 100 (< 2^31)
mov.l v6_pb_f32_exp_hi,r3
sub r2,r3                   // sh = 150 - exp (1..32)
mov r3,r0
add #-0x1,r0
mov #0x1,r4
shld r0,r4                  // bias = 1 << (sh - 1)
add r4,r1
neg r3,r0
shld r0,r1                  // mag = (mant*100 + bias) >> sh
tst r7,r7
bt v6_pb_f32_pos
neg r1,r1
v6_pb_f32_pos:
rts
mov r1,r0
v6_pb_f32_sat:
mov.l v6_pb_f32_max,r0      // 99999
tst r7,r7
bt v6_pb_f32_sat_ret
neg r0,r0
v6_pb_f32_sat_ret:
rts
nop
v6_pb_f32_zero:
rts
mov #0x0,r0

// ---------------------------------------------------------------------------
// Unsigned 32-bit divide: r0 = r4 / r5, r1 = r4 % r5 (r5 > 0).
// Clobbers r0..r4, r6. Preserves r5, r7..r14.
// ---------------------------------------------------------------------------
v6_pb_udiv32:
mov #0x0,r1                 // rem = 0
mov r4,r0                   // quot (shifts in from LSB)
mov #0x20,r6                // 32 bits
v6_pb_ud_lp:
shll r0
rotcl r1
cmp/hs r5,r1
bf v6_pb_ud_skip
sub r5,r1
add #0x1,r0
v6_pb_ud_skip:
dt r6
bf v6_pb_ud_lp
rts
nop

// ---------------------------------------------------------------------------
// Scale s32 val (r4) inside [min_val(r5), max_val(r6)] -> [0..span(r7)] pixels.
// Clamps val to [min_val, max_val]. Exact 32-bit unsigned mul/div (zero overflow).
// Returns r0 = pixels (0..span). Preserves r8..r14.
// ---------------------------------------------------------------------------
v6_pb_scale_px:
sts.l PR,@-r15
cmp/ge r5,r4
bt v6_pb_sp_chk_hi
bra v6_pb_sp_ret
mov #0x0,r0
v6_pb_sp_chk_hi:
cmp/ge r6,r4
bf v6_pb_sp_calc
bra v6_pb_sp_ret
mov r7,r0
v6_pb_sp_calc:
sub r5,r6                   // den = max - min (u32 > 0)
cmp/pl r6
bf v6_pb_sp_zero
sub r5,r4                   // num = val - min (0 <= num < den)
dmulu.l r4,r7
sts MACH,r1                 // hi32
sts MACL,r0                 // lo32
// 32-step restoring division of 64-bit (r1:r0) by r6 -> r0
mov #0x20,r2
v6_pb_sp_div:
shll r0
rotcl r1
bt v6_pb_sp_sub             // carry out of bit 31 -> definitely >= r6
cmp/hs r6,r1
bf v6_pb_sp_next
v6_pb_sp_sub:
sub r6,r1
add #0x1,r0
v6_pb_sp_next:
dt r2
bf v6_pb_sp_div
bra v6_pb_sp_ret
nop
v6_pb_sp_zero:
mov #0x0,r0
v6_pb_sp_ret:
lds.l @r15+,PR
rts
nop

.align 4
v6_pb_rt_va:
.long 0x0ECCD630
v6_pb_off_state3:
.long 0x00004560
v6_pb_off_sview3:
.long 0x00005D00
v6_pb_off_vmeta3:
.long 0x00004640
v6_pb_wtbl_va:
.long 0x0C821DA8
v6_pb_cur_sc_va2:
.long 0x0A171788
v6_pb_get_prop_va:
.long 0x08A9BA9C
v6_pb_f32_exp_hi:
.long 0x00000096            // 150
v6_pb_f32_mmask:
.long 0x007FFFFF
v6_pb_f32_imp:
.long 0x00800000
v6_pb_f32_max:
.long 0x0001869F            // 99999

// ---------------------------------------------------------------------------
// Format value (r5=s32 val) into NUL-terminated buffer r4 using r6=DIAL_FMT_*
// and r7=flags (bit0 = invalid -> "---"). Returns r0 = strlen.
// Preserves r8..r14.
// ---------------------------------------------------------------------------
v6_pb_fmt_val:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8                   // r8 = start ptr
mov r4,r9                   // r9 = cursor

// Check invalid bit0
mov r7,r0
tst #0x1,r0
bt v6_pb_fv_valid
mov #0x2d,r0                // '-'
mov.b r0,@r9
add #0x1,r9
mov.b r0,@r9
add #0x1,r9
mov.b r0,@r9
add #0x1,r9
bra v6_pb_fv_nul
nop

v6_pb_fv_valid:
// Check DIAL_FMT_GEAR (8): g = (val >> 22) & 0x7F
mov r6,r0
cmp/eq #0x8,r0
bf v6_pb_fv_chk_map
mov r5,r1
shlr16 r1
shlr2 r1
shlr2 r1
shlr2 r1
mov r1,r2
mov #0x3f,r0
and r0,r1                   // r1 = low 6 bits (1..6, 7=P, 8=R, 9=N)
mov #0x40,r0
and r0,r2                   // r2 = Auto D bit (0x40)
mov r1,r0
cmp/eq #0x7,r0
bf v6_pb_fg_r
mov #0x50,r0                // 'P'
bra v6_pb_fg_ch1
nop
v6_pb_fg_r:
cmp/eq #0x8,r0
bf v6_pb_fg_n
mov #0x52,r0                // 'R'
bra v6_pb_fg_ch1
nop
v6_pb_fg_n:
cmp/eq #0x9,r0
bf v6_pb_fg_num
mov #0x4e,r0                // 'N'
bra v6_pb_fg_ch1
nop
v6_pb_fg_num:
tst r1,r1
bt v6_pb_fg_d_only
mov #0x6,r0
cmp/hi r0,r1
bt v6_pb_fg_dash
tst r2,r2
bf v6_pb_fg_d_pref
mov #0x4d,r0                // 'M'
bra v6_pb_fg_2ch
nop
v6_pb_fg_d_pref:
mov #0x44,r0                // 'D'
v6_pb_fg_2ch:
mov.b r0,@r9
add #0x1,r9
mov r1,r0
add #0x30,r0                // '1'..'6'
bra v6_pb_fg_ch1
nop
v6_pb_fg_d_only:
tst r2,r2
bt v6_pb_fg_dash
mov #0x44,r0                // 'D'
bra v6_pb_fg_ch1
nop
v6_pb_fg_dash:
mov #0x2d,r0                // '-'
v6_pb_fg_ch1:
mov.b r0,@r9
bra v6_pb_fv_nul
add #0x1,r9

v6_pb_fv_chk_map:
cmp/eq #0x5,r0              // DIAL_FMT_MAP -> "M%d"
bf v6_pb_fv_chk_sgn
mov #0x4d,r0                // 'M'
mov.b r0,@r9
add #0x1,r9
bra v6_pb_fv_num
mov #0x1,r6                 // emit as INT

v6_pb_fv_chk_sgn:
cmp/eq #0x4,r0              // DIAL_FMT_SIGNED_INT -> "+%d" if > 0
bf v6_pb_fv_num
cmp/pl r5
bf v6_pb_fv_num
mov #0x2b,r0                // '+'
mov.b r0,@r9
add #0x1,r9

v6_pb_fv_num:
// Handle negative sign
cmp/pz r5
bt v6_pb_fv_pos
mov #0x2d,r0                // '-'
mov.b r0,@r9
add #0x1,r9
neg r5,r5
v6_pb_fv_pos:
// Determine decimal places: DEC1(2)->div 10, DEC2(3)->div 100, else integer
mov r6,r0
cmp/eq #0x2,r0
bt v6_pb_fv_d1
cmp/eq #0x3,r0
bt v6_pb_fv_d2
mov r5,r4
bsr v6_pb_emit_u32
nop
bra v6_pb_fv_nul
nop

v6_pb_fv_d1:
mov r5,r4
mov #0x0a,r5
bsr v6_pb_udiv32            // r0 = int, r1 = frac (0..9)
nop
mov.l r1,@-r15
mov r0,r4
bsr v6_pb_emit_u32
nop
mov #0x2e,r0                // '.'
mov.b r0,@r9
add #0x1,r9
mov.l @r15+,r0
add #0x30,r0
mov.b r0,@r9
bra v6_pb_fv_nul
add #0x1,r9

v6_pb_fv_d2:
mov r5,r4
mov #0x64,r5
bsr v6_pb_udiv32            // r0 = int, r1 = frac (0..99)
nop
mov.l r1,@-r15
mov r0,r4
bsr v6_pb_emit_u32
nop
mov #0x2e,r0                // '.'
mov.b r0,@r9
add #0x1,r9
mov.l @r15+,r4
mov #0x0a,r5
bsr v6_pb_udiv32            // r0 = tens, r1 = ones
nop
add #0x30,r0
mov.b r0,@r9
add #0x1,r9
mov r1,r0
add #0x30,r0
mov.b r0,@r9
add #0x1,r9

v6_pb_fv_nul:
mov #0x0,r0
mov.b r0,@r9
mov r9,r0
sub r8,r0                   // return strlen
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Helper: emit unsigned decimal r4 into @r9++ (max 10 digits). Clobbers r0..r6.
v6_pb_emit_u32:
sts.l PR,@-r15
add #-0x10,r15              // 16 B reversed digit stack
mov #0x0,r7                 // count
v6_pb_eu_lp:
mov #0x0a,r5
bsr v6_pb_udiv32            // r0 = q, r1 = digit
nop
mov r1,r2
add #0x30,r2
mov r15,r3
add r7,r3
mov.b r2,@r3
add #0x1,r7
mov r0,r4
tst r4,r4
bf v6_pb_eu_lp
v6_pb_eu_out:
add #-0x1,r7
mov r15,r3
add r7,r3
mov.b @r3,r0
mov.b r0,@r9
add #0x1,r9
tst r7,r7
bf v6_pb_eu_out
add #0x10,r15
lds.l @r15+,PR
rts
nop

// ---------------------------------------------------------------------------
// Layer 0 Hook (installed at 0x09990D3C, stock 0x091EF698).
// Entry: r4=widget, r5=ctx, r6=s16 x, r7=s16 y.
// ---------------------------------------------------------------------------
v6_pb_l0_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov #0x0,r5                 // layer 0
bsr v6_pb_resolve_view
nop
tst r0,r0
bf v6_pb_l0_custom
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l v6_pb_h0_stk,r1
jmp @r1
nop

v6_pb_l0_custom:
// r0 = view (1,2,3,4,6), r1 = cid; save callee regs and setup ctx + w/h
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov r0,r13                  // view
mov r1,r12                  // cid
mov.l @(0x28,r15),r11       // widget
mov.l @(0x24,r15),r8        // ctx
mov.l @(0x20,r15),r9        // x
exts.w r9,r9
mov.l @(0x1c,r15),r10       // y
exts.w r10,r10
add #-0x80,r15              // 0..15 out args, 16..19 w/h, 24..127 ctx_save(104 B)

mov r8,r4
mov r15,r5
add #0x18,r5
mov.l v6_pb_save_ctx,r1
jsr @r1
nop
mov r8,r4
bsr v6_pb_init_ctx
nop

// get_size(widget, &w, &h)
mov r11,r4
mov r15,r5
add #0x10,r5
mov r15,r6
add #0x12,r6
mov.l v6_pb_get_sz,r1
jsr @r1
nop

mov r13,r0
cmp/eq #0x1,r0              // VIEW_DIAL (Speed/Active Map)?
bt v6_pb_l0_dial

// Non-Dial custom views (Numeric / ECO Bar / Graph / Gradient Bar):
// Paint non-zero pitch-black L0 backdrop (0x00080808 -> RGB565 0x0841, never chroma-key 0x0000!)
mov r8,r4
mov.l v6_pb_ic_bg_n,r5
mov r5,r6
mov.l v6_pb_l0_scol,r1
jsr @r1
nop
mov.w @(0x12,r15),r0
exts.w r0,r7
add r10,r7
add #-0x4,r7                // y2 = y + h - 4
mov.w @(0x10,r15),r0
exts.w r0,r6
add r9,r6
add #-0x4,r6                // x2 = x + w - 4
mov r9,r4
add #0x4,r4                 // x1 = x + 4
mov r10,r5
add #0x4,r5                 // y1 = y + 4
bsr v6_pb_xgl_fill_rect     // A3: ensures XGL_FILL(0x2000) enabled & restored!
nop
bra v6_pb_l0_done
nop

v6_pb_l0_dial:
// 0x091F18F4(ctx, x, y, w, @(0)=h, @(4)=cid)
mov.w @(0x12,r15),r0
exts.w r0,r0
mov.l r0,@(0x00,r15)
mov.l r12,@(0x04,r15)
mov.w @(0x10,r15),r0
exts.w r0,r7                // w
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_dial_l0,r1
jsr @r1
nop

v6_pb_l0_done:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l v6_pb_rest_ctx,r1
jsr @r1
nop

add #0x40,r15
add #0x40,r15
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

.align 4
v6_pb_h0_stk:
.long 0x091EF698
v6_pb_save_ctx:
.long 0x091F9C08
v6_pb_rest_ctx:
.long 0x091F9C68
v6_pb_get_sz:
.long 0x08A982CC
v6_pb_dial_l0:
.long 0x091F18F4
v6_pb_l0_scol:
.long 0x091F9E3C
v6_pb_l0_rect:
.long 0x08014BDC

// ---------------------------------------------------------------------------
// Initialize GDI context (r4=ctx) with stock 0x091EF830 / 0x091EFCC0 defaults
// (font handle from *(u32*)0x09FE6958, UI font 0x80000002, pen/fill/clip).
// Preserves r8..r14. Clobbers r0..r7.
// ---------------------------------------------------------------------------
v6_pb_init_ctx:
sts.l PR,@-r15
mov.l r8,@-r15
mov r4,r8
mov.l v6_pb_ic_font_ui,r5   // 0x80000002
mov.l v6_pb_ic_sfnt,r1      // 0x0800A090
jsr @r1
nop
mov r8,r4
mov.l v6_pb_ic_ftbl_va,r1   // *(u32*)0x09FE6958
mov.l @r1,r5
mov.l v6_pb_ic_sftbl,r1     // 0x0800A14C
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l v6_pb_ic_a1dc,r1      // 0x0800A1DC
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l v6_pb_ic_a05c,r1      // 0x0800A05C
jsr @r1
nop
mov r8,r4
mov #0x40,r5
mov.l v6_pb_ic_75e4,r1      // 0x080075E4
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov.l v6_pb_ic_a498,r1      // 0x0800A498
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov.l v6_pb_ic_a19c,r1      // 0x0800A19C
jsr @r1
nop
mov r8,r4
mov.l v6_pb_ic_bg_d,r5
mov.l v6_pb_ic_bg_n,r6
mov.l v6_pb_ic_sbg,r1       // 0x091F9EAC
jsr @r1
nop
mov r8,r4
mov.l v6_pb_ic_c364_v,r5    // 0x7E1F
mov.l v6_pb_ic_c364,r1      // 0x0800C364
jsr @r1
nop
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

// A3: PIC-safe XGL_FILL (0x2000)-preserving filled rectangle helper (r8=gc, r4=x1, r5=y1, r6=x2, r7=y2)
.align 2
v6_pb_xgl_fill_rect:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov r8,r4
mov.w v6_pb_x2000,r5
mov.l v6_pb_ic_isen,r1      // 0x080056EC
jsr @r1
nop
mov.l r0,@-r15              // sp+0 = was_fill_en
tst r0,r0
bf v6_pb_xfr_dr
mov r8,r4
mov.w v6_pb_x2000,r5
mov.l v6_pb_ic_75e4,r1      // 0x080075E4
jsr @r1
nop
v6_pb_xfr_dr:
mov.l @(0x14,r15),r5        // x1
mov.l @(0x10,r15),r6        // y1
mov.l @(0x0C,r15),r7        // x2
mov.l @(0x08,r15),r0        // y2
add #-0x10,r15
mov.l r0,@(0x00,r15)        // stack arg y2
mov r8,r4                   // gc
mov.l v6_pb_ic_rect,r1      // 0x08014BDC
jsr @r1
nop
add #0x10,r15
mov.l @r15+,r0              // was_fill_en
tst r0,r0
bf v6_pb_xfr_dn
mov r8,r4
mov.w v6_pb_x2000,r5
mov.l v6_pb_ic_dis,r1       // 0x08007938
jsr @r1
nop
v6_pb_xfr_dn:
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
rts
mov.l @r15+,r4

.align 2
v6_pb_x2000:
.word 0x2000
.align 4
v6_pb_ic_isen:
.long 0x080056EC
v6_pb_ic_dis:
.long 0x08007938
v6_pb_ic_rect:
.long 0x08014BDC
v6_pb_ic_font_ui:
.long 0x80000002
v6_pb_ic_sfnt:
.long 0x0800A090
v6_pb_ic_ftbl_va:
.long 0x09FE6958
v6_pb_ic_sftbl:
.long 0x0800A14C
v6_pb_ic_a1dc:
.long 0x0800A1DC
v6_pb_ic_a05c:
.long 0x0800A05C
v6_pb_ic_75e4:
.long 0x080075E4
v6_pb_ic_a498:
.long 0x0800A498
v6_pb_ic_a19c:
.long 0x0800A19C
v6_pb_ic_bg_d:
.long 0x00101010
v6_pb_ic_bg_n:
.long 0x00080808
v6_pb_ic_sbg:
.long 0x091F9EAC
v6_pb_ic_c364_v:
.long 0x00007E1F
v6_pb_ic_c364:
.long 0x0800C364

// ---------------------------------------------------------------------------
// Layer 1 Hook (installed at 0x09990D40, stock 0x091EF830).
// Draws opaque black interior + bezel + stock GT-R static elements for:
//   VIEW_DIAL(1: 8/10), VIEW_NUMERIC(2), VIEW_ECO_BAR(3: Small/Big),
//   VIEW_GRAPH(4: stock ACCEL G), VIEW_TORQUE_BAR(6: stock F-R TORQUE).
// ---------------------------------------------------------------------------
v6_pb_l1_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov #0x1,r5                 // layer 1
bsr v6_pb_resolve_view
nop
tst r0,r0
bf v6_pb_l1_custom
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l v6_pb_h1_stk,r1
jmp @r1
nop

v6_pb_l1_custom:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
mov r0,r11                  // view (1,2,3,4,6)
mov r1,r12                  // cid
mov r2,r13                  // &view_meta[cid]
mov r3,r14                  // heap_buf
mov.l @(0x2c,r15),r4        // widget
mov.l @(0x28,r15),r8        // ctx
mov.l @(0x24,r15),r9        // x
exts.w r9,r9
mov.l @(0x20,r15),r10       // y
exts.w r10,r10
add #-0x80,r15              // 0..15 out args, 16..19 w/h, 20 widget, 24..127 ctx_save
mov.l r4,@(0x14,r15)

// Save ctx, init GDI state & get_size(widget, &w, &h)
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l v6_pb_l1_sctx,r1
jsr @r1
nop
mov r8,r4
bsr v6_pb_init_ctx
nop
mov.l @(0x14,r15),r4
mov r15,r5
add #0x10,r5
mov r15,r6
add #0x12,r6
mov.l v6_pb_l1_gsz,r1
jsr @r1
nop

// For non-Dial views, fill non-zero pitch-black interior (0x00080808) BEFORE bezel!
mov r11,r0
cmp/eq #0x1,r0
bt v6_pb_l1_bezel
mov r8,r4
mov.l v6_pb_l1_blk,r5
mov r5,r6
mov.l v6_pb_l1_scol,r1
jsr @r1
nop
mov.w @(0x12,r15),r0
exts.w r0,r7
add r10,r7
add #-0x4,r7                // y2 = y + h - 4
mov.w @(0x10,r15),r0
exts.w r0,r6
add r9,r6
add #-0x4,r6                // x2 = x + w - 4
mov r9,r4
add #0x4,r4                 // x1 = x + 4
mov r10,r5
add #0x4,r5                 // y1 = y + 4
bsr v6_pb_xgl_fill_rect     // A3: ensures XGL_FILL(0x2000) enabled & restored!
nop

v6_pb_l1_bezel:
// Draw glossy bezel frame: Big (w > 300) = 0x00800001, Small = 0x0080000D
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov.w @(0x10,r15),r0
exts.w r0,r2                // w
mov.l v6_pb_w_thresh,r1     // 300
cmp/gt r1,r2
bt v6_pb_l1_frm_big
mov.l v6_pb_frm_sm,r7
bra v6_pb_l1_frm_draw
nop
v6_pb_l1_frm_big:
mov.l v6_pb_frm_big,r7
v6_pb_l1_frm_draw:
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_l1_dimg,r1
jsr @r1
nop

// Dispatch on view (r11)
mov r11,r0
cmp/eq #0x1,r0
bt v6_pb_l1_dial
cmp/eq #0x2,r0
bt v6_pb_l1_num
cmp/eq #0x3,r0
bt v6_pb_l1_eco_jmp
cmp/eq #0x4,r0
bt v6_pb_l1_graph_jmp
cmp/eq #0x6,r0
bt v6_pb_l1_trq_jmp
bra v6_pb_l1_done_near
nop
v6_pb_l1_eco_jmp:
bra v6_pb_l1_eco
nop
v6_pb_l1_graph_jmp:
bra v6_pb_l1_graph
nop
v6_pb_l1_trq_jmp:
bra v6_pb_l1_trq
nop

// --- L1 VIEW_DIAL (Speed / Active Map) ---
v6_pb_l1_dial:
mov.w @(0x12,r15),r0
exts.w r0,r0
mov.l r0,@(0x00,r15)        // h
mov.l r12,@(0x04,r15)       // cid
mov.w @(0x10,r15),r0
exts.w r0,r7                // w
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_dial_l1,r1
jsr @r1
nop
bra v6_pb_l1_done_near
nop

// --- L1 VIEW_NUMERIC (pixel-exact factory GT-R SPEED layout: 0x0A175384 / 0x0A1754A4) ---
// Small: Title 21x21 @ (x+26, y+15, w=208, h=21), Unit 19x19 @ (x+50, y+53, w=160, h=19), both 0xCECECE/0xA5A5A5.
// Big:   Title 21x21 @ (x+112, y+15, w=330, h=21), Unit 24x24 @ (x+112, y+72, w=330, h=26), both 0xCECECE/0xA5A5A5.
v6_pb_l1_num:
mov r8,r4
mov.l v6_pb_font_ui,r5      // 0x80000002
mov.l v6_pb_l1_sfnt,r1
jsr @r1
nop
mov #0x15,r5                // 21x21 (factory GT-R title size for both Small & Big)
mov #0x15,r6
mov r8,r4
mov.l v6_pb_l1_sfsz,r1
jsr @r1
nop
mov r8,r4
mov.l v6_pb_col_ttl_d,r5    // 0x00CECECE
mov.l v6_pb_col_ttl_n,r6    // 0x00A5A5A5
mov.l v6_pb_l1_scol,r1
jsr @r1
nop
mov.w @(0x04,r13),r0
extu.w r0,r0                // vm.title_sid
shll2 r0
mov.l v6_pb_l1_ustr,r1
mov.l @(r0,r1),r2           // title str ptr
tst r2,r2
bt v6_pb_l1n_unit
mov #0x15,r0                // box_h = 21 (factory GT-R)
mov.l r0,@(0x00,r15)
mov #0x10,r0                // max 16 chars
mov.l r0,@(0x04,r15)
mov.l r2,@(0x08,r15)
mov #0x22,r0                // center H+V
mov.l r0,@(0x0c,r15)
// Center Title horizontally on full widget width (x+10, w-20) for both Small and Big
mov r8,r4
mov.w @(0x10,r15),r0
exts.w r0,r7                // w
add #-0x14,r7               // w - 20
mov r9,r5
add #0x0a,r5                // x + 10
mov r10,r6
add #0x0f,r6                // y + 15 (factory Small & Big)
mov.l v6_pb_l1_dtxt,r1
jsr @r1
nop

v6_pb_l1n_unit:
mov.w @(0x06,r13),r0
extu.w r0,r0                // vm.unit_sid
tst r0,r0
bt v6_pb_l1_done_near
shll2 r0
mov.l v6_pb_l1_ustr,r1
mov.l @(r0,r1),r2
tst r2,r2
bt v6_pb_l1_done_near
mov.l r2,@(0x08,r15)
mov.w @(0x10,r15),r0
exts.w r0,r2
mov.l v6_pb_w_thresh,r1
cmp/gt r1,r2
bt v6_pb_l1n_big_u
mov #0x13,r5                // 19x19 Small (factory SPEED 0x0A1753A8)
mov #0x13,r6
bra v6_pb_l1n_suf
nop
v6_pb_l1n_big_u:
mov #0x18,r5                // 24x24 Big
mov #0x18,r6
v6_pb_l1n_suf:
mov r8,r4
mov.l v6_pb_l1_sfsz,r1
jsr @r1
nop
mov r8,r4
mov.l v6_pb_col_ttl_d,r5    // 0x00CECECE (factory silver, identical to stock SPEED!)
mov.l v6_pb_col_ttl_n,r6    // 0x00A5A5A5
mov.l v6_pb_l1_scol,r1
jsr @r1
nop
mov #0x10,r0
mov.l r0,@(0x04,r15)
mov #0x22,r0
mov.l r0,@(0x0c,r15)
mov r8,r4
mov.w @(0x10,r15),r0
exts.w r0,r2                // w
mov r2,r7
add #-0x14,r7               // w - 20 (exact center for both Small & Big!)
mov r9,r5
add #0x0a,r5                // x + 10
mov.l v6_pb_w_thresh,r1
cmp/gt r1,r2
bt v6_pb_l1n_u_big
mov #0x13,r0                // box_h = 19 (factory Small)
mov r10,r6
bra v6_pb_l1n_u_draw
add #0x35,r6                // y + 53 (factory SPEED Small)
v6_pb_l1n_u_big:
mov #0x1a,r0                // box_h = 26 (Big)
mov r10,r6
add #0x48,r6                // y + 72
v6_pb_l1n_u_draw:
mov.l r0,@(0x00,r15)
mov.l v6_pb_l1_dtxt,r1
jsr @r1
nop
v6_pb_l1_done_near:
bra v6_pb_l1_done
nop

.align 4
v6_pb_h1_stk:
.long 0x091EF830
v6_pb_l1_sctx:
.long 0x091F9C08
v6_pb_l1_gsz:
.long 0x08A982CC
v6_pb_l1_dimg:
.long 0x091F9CE0
v6_pb_dial_l1:
.long 0x091F1A30
v6_pb_l1_sfnt:
.long 0x0800A090
v6_pb_l1_sfsz:
.long 0x0800A0EC
v6_pb_l1_scol:
.long 0x091F9E3C
v6_pb_l1_dtxt:
.long 0x091F9EC4
v6_pb_l1_rect:
.long 0x08014BDC
v6_pb_l1_ustr:
.long 0x09FE6A60
v6_pb_w_thresh:
.long 0x0000012C            // 300
v6_pb_frm_big:
.long 0x00800001
v6_pb_frm_sm:
.long 0x0080000D
v6_pb_font_ui:
.long 0x80000002
v6_pb_col_ttl_d:
.long 0x00CECECE
v6_pb_col_ttl_n:
.long 0x00A5A5A5
v6_pb_l1_blk:
.long 0x00080808

// --- L1 VIEW_ECO_BAR (3): Stock GT-R ECO LEVEL (Small 10-seg LED / Big 20-bar History) ---
v6_pb_l1_eco:
mov.w @(0x10,r15),r0
exts.w r0,r2                // w
mov.l v6_pb_l1b_wthr,r1     // 300
cmp/gt r1,r2
bt v6_pb_l1_eco_big

// Small ECO LEVEL L1: swap title SID @ 0x0A1741A0
mov.l v6_pb_eco_sm_ttl,r1
mov.l @r1,r0
mov.l r0,@-r15              // save orig title SID
mov.w @(0x04,r13),r0
extu.w r0,r0
mov.l r0,@r1
mov r8,r4
mov r9,r5
mov r10,r6
mov r2,r7
mov.l v6_pb_eco_l1_fn,r1    // 0x091F6910
jsr @r1
nop
mov.l @r15+,r0
mov.l v6_pb_eco_sm_ttl,r1
mov.l r0,@r1
bra v6_pb_l1_done
nop

// Big ECO LEVEL L1 (20-bar History): swap unit("sec."), title, min, mid, max SIDs
v6_pb_l1_eco_big:
mov.l v6_pb_eco_bg_unit,r1  // 0x0A174278 ("min." -> "sec.")
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_eco_bg_ttl,r1   // 0x0A174350
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_eco_bg_min,r1   // 0x0A174374
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_eco_bg_mid,r1   // 0x0A174398
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_eco_bg_max,r1   // 0x0A1743BC
mov.l @r1,r0
mov.l r0,@-r15

// Write ui_sids[14] ("sec."), title_sid, min_sid, mid_sid, max_sid
mov.l v6_pb_l1b_uis_off,r3
add r14,r3
mov.w @(0x1c,r3),r0         // ui_sids[14] ("sec.")
extu.w r0,r0
mov.l v6_pb_eco_bg_unit,r1
mov.l r0,@r1
mov.w @(0x04,r13),r0        // vm.title_sid
extu.w r0,r0
mov.l v6_pb_eco_bg_ttl,r1
mov.l r0,@r1
mov r13,r3
add #0x1a,r3
mov.w @r3+,r0               // vm.min_sid (+0x1A)
extu.w r0,r0
mov.l v6_pb_eco_bg_min,r1
mov.l r0,@r1
mov.w @r3+,r0               // vm.mid_sid (+0x1C)
extu.w r0,r0
mov.l v6_pb_eco_bg_mid,r1
mov.l r0,@r1
mov.w @r3+,r0               // vm.max_sid (+0x1E)
extu.w r0,r0
mov.l v6_pb_eco_bg_max,r1
mov.l r0,@r1

mov r8,r4
mov r9,r5
mov r10,r6
mov r2,r7                   // w
mov.l v6_pb_eco_l1_fn,r1    // 0x091F6910
jsr @r1
nop

// Restore 5 saved SIDs
mov.l @r15+,r0
mov.l v6_pb_eco_bg_max,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_eco_bg_mid,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_eco_bg_min,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_eco_bg_ttl,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_eco_bg_unit,r1
mov.l r0,@r1
bra v6_pb_l1_done
nop

// --- L1 VIEW_GRAPH (4): Stock GT-R ACCEL G 20s Line Graph (Big slot) ---
v6_pb_l1_graph:
mov.l v6_pb_accg_ttl,r1     // 0x0A172048
mov.l @r1,r0
mov.l r0,@-r15
mov.w @(0x04,r13),r0
extu.w r0,r0
mov.l r0,@r1
mov r8,r4
mov r9,r5
mov r10,r6
mov.w @(0x14,r15),r0        // w (shifted +4)
exts.w r0,r7
mov.l v6_pb_accg_l1_fn,r1   // 0x091F047C
jsr @r1
nop
mov.l @r15+,r0
mov.l v6_pb_accg_ttl,r1
mov.l r0,@r1
bra v6_pb_l1_done
nop

// --- L1 VIEW_TORQUE_BAR (6): Stock GT-R F-R TORQUE Vertical Gradient Bar (Small slot) ---
v6_pb_l1_trq:
mov.l v6_pb_trq_ttl,r1      // 0x0A175B40
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_trq_lo,r1       // 0x0A175B64
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_trq_hi,r1       // 0x0A175B88
mov.l @r1,r0
mov.l r0,@-r15

mov.w @(0x04,r13),r0        // vm.title_sid
extu.w r0,r0
mov.l v6_pb_trq_ttl,r1
mov.l r0,@r1
mov r13,r3
add #0x1a,r3
mov.w @r3,r0                // vm.min_sid (+0x1A)
extu.w r0,r0
mov.l v6_pb_trq_lo,r1
mov.l r0,@r1
mov.w @(0x04,r3),r0         // vm.max_sid (+0x1E)
extu.w r0,r0
mov.l v6_pb_trq_hi,r1
mov.l r0,@r1

mov r8,r4
mov r9,r5
mov r10,r6
mov.w @(0x1c,r15),r0        // w (shifted +12)
exts.w r0,r7
mov.l v6_pb_trq_l1_fn,r1    // 0x091F8D48
jsr @r1
nop

mov.l @r15+,r0
mov.l v6_pb_trq_hi,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_trq_lo,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_trq_ttl,r1
mov.l r0,@r1

v6_pb_l1_done:
// Draw stock Edit Mode 4 corner markers (0x00800006) when get_prop(widget, 2) == 1
mov.l @(0x14,r15),r4        // widget
mov #0x2,r5
mov.l v6_pb_l1b_gprop,r1    // 0x08A9BA9C
jsr @r1
nop
cmp/eq #0x1,r0
bf v6_pb_l1_epilog
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov r9,r11
add #0x0e,r11               // x1 = x + 14
mov.w @(0x10,r15),r0
exts.w r0,r12
add r9,r12
add #-0x1a,r12              // x2 = x + w - 26
mov r10,r13
add #0x0e,r13               // cur_y = y1 = y + 14
mov #0x2,r14                // 2 rows (top, then bottom)
v6_pb_l1_c_lp:
mov r8,r4
mov r11,r5
mov r13,r6
mov.l v6_pb_l1b_cimg,r7     // 0x00800006
mov.l v6_pb_l1b_dimg,r1
jsr @r1
nop
mov r8,r4
mov r12,r5
mov r13,r6
mov.l v6_pb_l1b_cimg,r7
mov.l v6_pb_l1b_dimg,r1
jsr @r1
nop
mov.w @(0x12,r15),r0
exts.w r0,r13
add r10,r13
add #-0x1a,r13              // cur_y = y2 = y + h - 26
dt r14
bf v6_pb_l1_c_lp

v6_pb_l1_epilog:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l v6_pb_l1b_rctx,r1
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

.align 4
v6_pb_l1b_wthr:
.long 0x0000012C
v6_pb_l1b_uis_off:
.long 0x000045A0
v6_pb_eco_l1_fn:
.long 0x091F6910
v6_pb_eco_sm_ttl:
.long 0x0A1741A0
v6_pb_eco_bg_unit:
.long 0x0A174278
v6_pb_eco_bg_ttl:
.long 0x0A174350
v6_pb_eco_bg_min:
.long 0x0A174374
v6_pb_eco_bg_mid:
.long 0x0A174398
v6_pb_eco_bg_max:
.long 0x0A1743BC
v6_pb_accg_l1_fn:
.long 0x091F047C
v6_pb_accg_ttl:
.long 0x0A172048
v6_pb_trq_l1_fn:
.long 0x091F8D48
v6_pb_trq_ttl:
.long 0x0A175B40
v6_pb_trq_lo:
.long 0x0A175B64
v6_pb_trq_hi:
.long 0x0A175B88
v6_pb_l1b_gprop:
.long 0x08A9BA9C
v6_pb_l1b_cimg:
.long 0x00800006
v6_pb_l1b_dimg:
.long 0x091F9CE0
v6_pb_l1b_rctx:
.long 0x091F9C68

// ---------------------------------------------------------------------------
// Layer 2 Hook (installed at 0x09990D44, stock 0x091EFCC0).
// Draws live dynamic elements for:
//   VIEW_DIAL(1: 8/10), VIEW_NUMERIC(2), VIEW_ECO_BAR(3: Small/Big),
//   VIEW_GRAPH(4: stock ACCEL G), VIEW_TORQUE_BAR(6: stock F-R TORQUE).
// ---------------------------------------------------------------------------
v6_pb_l2_hook:
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov #0x2,r5                 // layer 2
bsr v6_pb_resolve_view
nop
tst r0,r0
bf v6_pb_l2_custom
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
mov.l v6_pb_h2_stk,r1
jmp @r1
nop

v6_pb_l2_custom:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
mov r0,r11                  // view (1,2,3,4,6)
mov r1,r12                  // cid
mov r2,r13                  // &view_meta[cid]
mov r3,r14                  // heap_buf
mov.l @(0x2c,r15),r4        // widget
mov.l @(0x28,r15),r8        // ctx
mov.l @(0x24,r15),r9        // x
exts.w r9,r9
mov.l @(0x20,r15),r10       // y
exts.w r10,r10
add #-0x80,r15              // 0..15 out, 16..19 w/h, 20 flags, 24..127 ctx_save
mov.l r4,@(0x14,r15)        // temp save widget

// Save ctx & init GDI state (ALL stock L2 delegators rely on init_ctx for font/table/0x40/0x7E1F!)
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l v6_pb_l2_sctx,r1
jsr @r1
nop
mov r8,r4
bsr v6_pb_init_ctx
nop

// get_size(widget, &w, &h)
mov.l @(0x14,r15),r4
mov r15,r5
add #0x10,r5
mov r15,r6
add #0x12,r6
mov.l v6_pb_l2_gsz,r1
jsr @r1
nop

// Read val = get_val(widget) & flags = get_prop(widget, 1)
mov.l @(0x14,r15),r4
mov.l v6_pb_l2_gval,r1
jsr @r1
nop
mov.l r0,@-r15              // save raw val
mov.l @(0x18,r15),r4        // widget (shifted +4)
mov #0x1,r5
mov.l v6_pb_l2_gprop,r1
jsr @r1
nop
exts.w r0,r0
mov.l @r15+,r4              // r4 = raw val
mov.l r0,@(0x14,r15)        // @(0x14,r15) = flags

// Convert raw val -> scaled display s32 in r0 (via vm), save in r4 for dispatch
mov r13,r5
bsr v6_pb_read_val
nop
mov r0,r4                   // r4 = scaled_val

// Check warning thresholds -> r7 = 1 if warning (and valid & MFD_MON gauge_warnings != 0), else 0
mov #0x0,r7
mov.l @(0x14,r15),r0
tst #0x1,r0                 // invalid? no warning color
bf v6_pb_l2_warn_done
mov.l r4,@-r15
bsr v6_pb_mon_warns_on
nop
mov.l @r15+,r4
tst r0,r0
bt v6_pb_l2_warn_done
mov.b @(0x03,r13),r0        // vm.flags
tst #0x1,r0                 // VM_FLAG_WARN_LOW
bt v6_pb_l2_chk_whi
mov.l @(0x10,r13),r1        // vm.warn_low
cmp/gt r1,r4                // val > warn_low?
bt v6_pb_l2_chk_whi
mov #0x1,r7
bra v6_pb_l2_warn_done
nop
v6_pb_l2_chk_whi:
mov.b @(0x03,r13),r0
tst #0x2,r0                 // VM_FLAG_WARN_HIGH
bt v6_pb_l2_warn_done
mov.l @(0x14,r13),r1        // vm.warn_high
cmp/ge r1,r4                // val >= warn_high?
bf v6_pb_l2_warn_done
mov #0x1,r7
v6_pb_l2_warn_done:

// Dispatch on view (r11): r4 = scaled_val, r7 = is_warn
mov r11,r0
cmp/eq #0x1,r0
bt v6_pb_l2_dial
cmp/eq #0x2,r0
bt v6_pb_l2_num
cmp/eq #0x3,r0
bt v6_pb_l2_eco_jmp
cmp/eq #0x4,r0
bt v6_pb_l2_graph_jmp
cmp/eq #0x6,r0
bt v6_pb_l2_trq_jmp
bra v6_pb_l2_done_near
nop
v6_pb_l2_eco_jmp:
bra v6_pb_l2_eco
nop
v6_pb_l2_graph_jmp:
bra v6_pb_l2_graph
nop
v6_pb_l2_trq_jmp:
bra v6_pb_l2_trq
nop

// --- L2 VIEW_DIAL (Speed / Active Map via stock 0x091F28AC with Renesas fr5 ABI!) ---
v6_pb_l2_dial:
mov.l v6_pb_fpscr_va,r2     // 0x0ECCB540
lds.l @r2+,fpscr
lds r4,FPUL
float FPUL,fr5              // Renesas SH-4 LE single-precision float arg in fr5!
lds.l @r2+,fpscr
mov.w @(0x12,r15),r0
exts.w r0,r0
mov.l r0,@(0x00,r15)        // h
mov.l @(0x14,r15),r0
mov.l r0,@(0x04,r15)        // flags
mov.l r12,@(0x08,r15)       // cid
mov.w @(0x10,r15),r0
exts.w r0,r7                // w
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_dial_l2,r1
jsr @r1
nop
bra v6_pb_l2_done_near
nop

// --- L2 VIEW_NUMERIC (stock SPEED-matched dead-center digital value) ---
v6_pb_l2_num:
mov.l r7,@-r15              // save is_warn
mov r4,r5                   // val
mov.l v6_pb_l2_fscr,r4
add r14,r4
mov.b @(0x01,r13),r0
extu.b r0,r6                // vm.fmt
mov.l @(0x18,r15),r7        // flags (shifted +4)
bsr v6_pb_fmt_val
nop                         // r0 = strlen
mov r0,r3                   // r3 = strlen
mov.l @r15+,r7              // restore is_warn

// Choose digital font size matching stock SPEED (0x46 Small, auto-shrink for 4/5+ chars)
mov.w @(0x10,r15),r0
exts.w r0,r2
mov.l v6_pb_l2_wthr,r1      // 300
cmp/gt r1,r2
bt v6_pb_l2n_big
mov #0x46,r5                // 70x70 Small (1..3 chars, exact factory SPEED 0x091F591C!)
mov #0x3,r0
cmp/hi r0,r3                // strlen >= 4?
bf v6_pb_l2n_set_f
mov #0x3a,r5                // 58x58 (4 chars, e.g. "14.6")
mov #0x4,r0
cmp/hi r0,r3                // strlen >= 5?
bf v6_pb_l2n_set_f
mov #0x2c,r5                // 44x44 (5+ chars)
bra v6_pb_l2n_set_f
nop
v6_pb_l2n_big:
mov #0x40,r5
add r5,r5                   // 128x128 Big (1..3 chars; 0x80 is max in FONT_setResionSize 0x080CC094)
mov #0x3,r0
cmp/hi r0,r3
bf v6_pb_l2n_set_f
mov #0x70,r5                // 112x112 Big (4 chars)
mov #0x4,r0
cmp/hi r0,r3
bf v6_pb_l2n_set_f
mov #0x58,r5                // 88x88 Big (5+ chars)
v6_pb_l2n_set_f:
mov.l r5,@-r15              // save font_sz
mov.l r7,@-r15              // save is_warn
mov r8,r4
mov #0x2,r5                 // digital font 2
mov.l v6_pb_l2_sfnt,r1
jsr @r1
nop
mov.l @r15+,r7
mov.l @r15+,r5
mov.l r7,@-r15
mov r8,r4
mov r5,r6
mov.l v6_pb_l2_sfsz,r1
jsr @r1
nop
mov.l @r15+,r7
bsr v6_pb_set_val_color
nop
// Pixel-exact factory SPEED/CLOCK box: Small y+88 (0x58), h=70 (0x46); Big y+132, h=140
mov.w @(0x10,r15),r0
exts.w r0,r2
mov.l v6_pb_l2_wthr,r1
cmp/gt r1,r2
bt v6_pb_l2n_box_big
mov #0x46,r0                // box_h = 70 (exact factory SPEED/CLOCK)
mov r10,r6
add #0x58,r6                // y + 88 (exact factory SPEED/CLOCK)
bra v6_pb_l2n_draw
nop
v6_pb_l2n_box_big:
mov.l v6_pb_l2n_bh_big,r0   // 140
mov r10,r6
mov.l v6_pb_l2n_by_big,r1   // 132
add r1,r6
v6_pb_l2n_draw:
mov.l r0,@(0x00,r15)
mov #0x10,r0                // max 16 chars
mov.l r0,@(0x04,r15)
mov.l v6_pb_l2_fscr,r0
add r14,r0
mov.l r0,@(0x08,r15)
mov #0x22,r0                // center H+V
mov.l r0,@(0x0c,r15)
mov r8,r4
mov r9,r5
add #0x0a,r5
mov r2,r7
add #-0x14,r7               // w - 20
mov.l v6_pb_l2_dtxt,r1
jsr @r1
nop
v6_pb_l2_done_near:
bra v6_pb_l2_done
nop

// Helper: set white (r7==0) or warning red (r7!=0) on ctx r8
v6_pb_set_val_color:
sts.l PR,@-r15
tst r7,r7
bt v6_pb_svc_ok
mov.l v6_pb_col_wrn_d,r5
mov.l v6_pb_col_wrn_n,r6
bra v6_pb_svc_call
nop
v6_pb_svc_ok:
mov.l v6_pb_col_val_d,r5
mov.l v6_pb_col_val_n,r6
v6_pb_svc_call:
mov r8,r4
mov.l v6_pb_l2_scol,r1
jsr @r1
nop
lds.l @r15+,PR
rts
nop

// PIC-safe local helper: query MFD_MON ctrl_cmd(1 = GET_WARNINGS); default 1 if absent.
v6_pb_mon_warns_on:
sts.l PR,@-r15
mov.l v6_pb_l2_mon_va,r1
mov.l @(0x00,r1),r0
mov.l v6_pb_l2_mon_mag,r2
cmp/eq r2,r0
bf v6_pb_mwo_def
mov.l @(0x04,r1),r0
mov.l v6_pb_l2_abi_v2,r2
cmp/eq r2,r0
bf v6_pb_mwo_def
mov.l @(0x14,r1),r2         // ctrl_cmd
tst r2,r2
bt v6_pb_mwo_def
mov #0x1,r4                 // MON_CMD_GET_WARNINGS
mov #0x0,r5
mov #0x0,r6
jsr @r2
nop
lds.l @r15+,PR
rts
nop
v6_pb_mwo_def:
mov #0x1,r0
lds.l @r15+,PR
rts
nop

.align 4
v6_pb_h2_stk:
.long 0x091EFCC0
v6_pb_l2_sctx:
.long 0x091F9C08
v6_pb_l2_gsz:
.long 0x08A982CC
v6_pb_l2_gval:
.long 0x08AD3860
v6_pb_l2_gprop:
.long 0x08A9BA9C
v6_pb_fpscr_va:
.long 0x0ECCB540
v6_pb_dial_l2:
.long 0x091F28AC
v6_pb_l2_sfnt:
.long 0x0800A090
v6_pb_l2_sfsz:
.long 0x0800A0EC
v6_pb_l2_scol:
.long 0x091F9E3C
v6_pb_l2_dtxt:
.long 0x091F9EC4
v6_pb_l2_fscr:
.long 0x00005210
v6_pb_l2_wthr:
.long 0x0000012C
v6_pb_l2n_bh_big:
.long 0x0000009C            // 156 (fits 128px Big numeric cleanly)
v6_pb_l2n_by_big:
.long 0x00000094            // 148 (center y+226 between unit y+72..98 and top bezel y+354)
v6_pb_col_val_d:
.long 0x00DEDEE7
v6_pb_col_val_n:
.long 0x00B5B5BD
v6_pb_col_wrn_d:
.long 0x00FF3838
v6_pb_col_wrn_n:
.long 0x00CC2828
v6_pb_l2_mon_va:
.long 0x0A0DEC00
v6_pb_l2_mon_mag:
.long 0x4E4F4D4D
v6_pb_l2_abi_v2:
.long 0x00020000

// --- L2 VIEW_ECO_BAR (3): Stock GT-R ECO LEVEL (Small 10-seg LED / Big 20-bar History) ---
v6_pb_l2_eco:
mov.w @(0x10,r15),r0
exts.w r0,r2                // w
mov.l v6_pb_l2b_wthr,r1     // 300
cmp/gt r1,r2
bt v6_pb_l2_eco_big

// Small: compute level 0..10 (0 if invalid) -> store u16 at heap_buf + 0x5230
mov.l @(0x14,r15),r0        // flags
tst #0x1,r0
bf v6_pb_l2e_sm_inv
mov.l @(0x08,r13),r5        // min_val
mov.l @(0x0c,r13),r6        // max_val
mov #0x0a,r7                // 0..10
bsr v6_pb_scale_px
nop
bra v6_pb_l2e_sm_st
nop
v6_pb_l2e_sm_inv:
mov #0x0,r0
v6_pb_l2e_sm_st:
mov.l v6_pb_l2b_esml_off,r3
add r14,r3                  // r3 = &eco_sm_lvl
mov.w r0,@r3

// Save 3 Small tick SIDs (0x0A1741C4/E8/420C), write vm min/mid/max SIDs
mov.l v6_pb_eco_sm_min,r1
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_eco_sm_mid,r1
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_eco_sm_max,r1
mov.l @r1,r0
mov.l r0,@-r15

mov r13,r2
add #0x1a,r2
mov.w @r2+,r0
extu.w r0,r0
mov.l v6_pb_eco_sm_min,r1
mov.l r0,@r1
mov.w @r2+,r0
extu.w r0,r0
mov.l v6_pb_eco_sm_mid,r1
mov.l r0,@r1
mov.w @r2+,r0
extu.w r0,r0
mov.l v6_pb_eco_sm_max,r1
mov.l r0,@r1

// Call 0x091F6A78(ctx, x, y, w, @(0)=h, @(4)=0, @(8)=&eco_sm_lvl, @(12)=flags)
// Note: 3 words (12 B) pushed on stack! Allocate 16 B outgoing args cleanly.
add #-0x10,r15
mov r15,r2
add #0x2c,r2                // r2 = &w (0x10 + 0x1C = 0x2C), @(2,r2) = h
mov.w @(0x02,r2),r0         // h
exts.w r0,r0
mov.l r0,@(0x00,r15)
mov #0x0,r0
mov.l r0,@(0x04,r15)
mov.l r3,@(0x08,r15)        // &eco_sm_lvl
mov.l @(0x30,r15),r0        // flags (0x14 + 0x1C = 0x30)
mov.l r0,@(0x0c,r15)
mov.w @(0x00,r2),r0         // w
exts.w r0,r7
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_eco_l2_fn,r1    // 0x091F6A78
jsr @r1
nop
add #0x10,r15

// Restore 3 Small tick SIDs
mov.l @r15+,r0
mov.l v6_pb_eco_sm_max,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_eco_sm_mid,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_eco_sm_min,r1
mov.l r0,@r1
bra v6_pb_l2_done
nop

// Big ECO LEVEL L2 (20-bar History): pass ptr = &eco_hist.count - 0x2138
v6_pb_l2_eco_big:
mov.w v6_pb_l2b_eh_off,r1
add r14,r1
mov.l @(0x04,r1),r0         // eh_cid
cmp/eq r12,r0
bf v6_pb_l2_done
mov.w v6_pb_l2b_eh_ptr,r3   // 0x51B0 - 0x2138 = 0x3078
add r14,r3                  // ptr such that ptr+0x2138=&count, +0x213C=&head, +0x2140=arr[20]
mov.w @(0x12,r15),r0
exts.w r0,r0
mov.l r0,@(0x00,r15)        // h
mov #0x0,r0
mov.l r0,@(0x04,r15)
mov.l r3,@(0x08,r15)        // param_5 = ptr
mov.l @(0x14,r15),r0
mov.l r0,@(0x0c,r15)        // flags
mov.w @(0x10,r15),r0
exts.w r0,r7                // w
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_eco_l2_fn,r1    // 0x091F6A78
jsr @r1
nop
bra v6_pb_l2_done
nop

// --- L2 VIEW_GRAPH (4): Stock GT-R ACCEL G 20s Line Graph (Big slot) ---
v6_pb_l2_graph:
mov.w v6_pb_l2b_dg_off,r3
add r14,r3                  // &dyn_graph
mov.l @(0x04,r3),r0         // dg_cid
cmp/eq r12,r0
bf v6_pb_l2_done
mov.l @(0x08,r3),r0         // dg_count >= 1?
tst r0,r0
bt v6_pb_l2_done
add #0x10,r3                // r3 = &dg_f32[0]

// Save scale_cur (0x0C8786D0), scale_prev (0x0C8786D4), Y-axis min/max SIDs
mov.l v6_pb_accg_sc_va,r1
mov.l @(0x00,r1),r0
mov.l r0,@-r15
mov.l @(0x04,r1),r0
mov.l r0,@-r15
mov.l v6_pb_accg_ymin,r1    // 0x0A17245C
mov.l @r1,r0
mov.l r0,@-r15
mov.l v6_pb_accg_ymax,r1    // 0x0A1724EC
mov.l @r1,r0
mov.l r0,@-r15

// Lock scale to 0.5f (0x3F000000) + swap Y-axis min/max SIDs
mov.l v6_pb_f32_half,r0
mov.l v6_pb_accg_sc_va,r1
mov.l r0,@(0x00,r1)
mov.l r0,@(0x04,r1)
mov r13,r2
add #0x1a,r2
mov.w @r2,r0                // vm.min_sid
extu.w r0,r0
mov.l v6_pb_accg_ymin,r1
mov.l r0,@r1
mov.w @(0x04,r2),r0         // vm.max_sid
extu.w r0,r0
mov.l v6_pb_accg_ymax,r1
mov.l r0,@r1

// Call stock 0x091F057C(ctx, x, y, w, @(0)=h, @(4)=0, @(8)=&dg_f32[0], @(12)=flags)
add #-0x10,r15              // 4 saved words (16 B) + 16 B outgoing args = 32 B shift
mov r15,r2
add #0x30,r2                // r2 = &w (0x10 + 0x20 = 0x30), @(2,r2) = h
mov.w @(0x02,r2),r0         // h
exts.w r0,r0
mov.l r0,@(0x00,r15)
mov #0x0,r0
mov.l r0,@(0x04,r15)
mov.l r3,@(0x08,r15)        // &dg_f32[0]
mov.l @(0x34,r15),r0        // flags (0x14 + 0x20 = 0x34)
mov.l r0,@(0x0c,r15)
mov.w @(0x00,r2),r0         // w
exts.w r0,r7
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_accg_l2_fn,r1   // 0x091F057C
jsr @r1
nop
add #0x10,r15

// Restore 4 saved words
mov.l @r15+,r0
mov.l v6_pb_accg_ymax,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_accg_ymin,r1
mov.l r0,@r1
mov.l @r15+,r0
mov.l v6_pb_accg_sc_va,r1
mov.l r0,@(0x04,r1)
mov.l @r15+,r0
mov.l r0,@(0x00,r1)
bra v6_pb_l2_done
nop

// --- L2 VIEW_TORQUE_BAR (6): Stock GT-R F-R TORQUE Vertical Gradient Bar (Small slot) ---
v6_pb_l2_trq:
mov.l @(0x14,r15),r0        // flags
tst #0x1,r0
bf v6_pb_l2t_inv
mov.l @(0x08,r13),r5        // min_val
mov.l @(0x0c,r13),r6        // max_val
mov #0x32,r7                // 0..50
bsr v6_pb_scale_px
nop
bra v6_pb_l2t_call
nop
v6_pb_l2t_inv:
mov #0x0,r0
v6_pb_l2t_call:
mov.l r0,@(0x08,r15)        // val = 0..50
mov.w @(0x12,r15),r0
exts.w r0,r0
mov.l r0,@(0x00,r15)        // h
mov #0x0,r0
mov.l r0,@(0x04,r15)
mov.l @(0x14,r15),r0
mov.l r0,@(0x0c,r15)        // flags
mov.w @(0x10,r15),r0
exts.w r0,r7                // w
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_trq_l2_fn,r1    // 0x091F8E24
jsr @r1
nop

v6_pb_l2_done:
// Draw stock D-pad / Edit-mode focus frame (0x00800007 Big / 0x0080000C Small)
// matching FUN_091efcc0 (0x091F00DE..0x091F0122): focused==widget && pressed!=widget
mov #0x56,r0
shll r0                     // 0xAC = widget slot on stack
mov.l @(r0,r15),r12         // r12 = widget
mov.l v6_pb_l2_gfoc_fn,r1   // 0x08A99660
jsr @r1
nop
cmp/eq r12,r0
bf v6_pb_l2_rctx_go
mov.l v6_pb_l2_gprs_fn,r1   // 0x08A958DC
jsr @r1
nop
cmp/eq r12,r0
bt v6_pb_l2_rctx_go
mov #0x0,r0
mov.l r0,@(0x00,r15)
mov.l r0,@(0x04,r15)
mov.l v6_pb_l2_foc_img,r7   // 0x00800007 (Big focus frame)
mov.w @(0x10,r15),r0
exts.w r0,r0
mov.l v6_pb_l2b_wthr,r1     // 300 px
cmp/gt r1,r0
bt v6_pb_l2_foc_draw
add #0x5,r7                 // 0x0080000C (Small focus frame)
v6_pb_l2_foc_draw:
mov r8,r4
mov r9,r5
mov r10,r6
mov.l v6_pb_l2_dimg_fn,r1   // 0x091F9CE0
jsr @r1
nop

v6_pb_l2_rctx_go:
mov r8,r4
mov r15,r5
add #0x18,r5
mov.l v6_pb_l2b_rctx,r1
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
v6_pb_l2b_dg_off:
.word 0x4E40
v6_pb_l2b_eh_off:
.word 0x51A0
v6_pb_l2b_eh_ptr:
.word 0x3078                // 0x51B0 - 0x2138
.align 4
v6_pb_l2b_wthr:
.long 0x0000012C
v6_pb_l2b_esml_off:
.long 0x00005230
v6_pb_l2_gfoc_fn:
.long 0x08A99660
v6_pb_l2_gprs_fn:
.long 0x08A958DC
v6_pb_l2_foc_img:
.long 0x00800007
v6_pb_l2_dimg_fn:
.long 0x091F9CE0
v6_pb_eco_l2_fn:
.long 0x091F6A78
v6_pb_eco_sm_min:
.long 0x0A1741C4
v6_pb_eco_sm_mid:
.long 0x0A1741E8
v6_pb_eco_sm_max:
.long 0x0A17420C
v6_pb_accg_l2_fn:
.long 0x091F057C
v6_pb_accg_sc_va:
.long 0x0C8786D0
v6_pb_accg_ymin:
.long 0x0A17245C
v6_pb_accg_ymax:
.long 0x0A1724EC
v6_pb_f32_half:
.long 0x3F000000            // 0.5f
v6_pb_trq_l2_fn:
.long 0x091F8E24
v6_pb_l2b_rctx:
.long 0x091F9C68

// ===========================================================================
// Phase B2: Flipped 2-Step Picker (Step 1 Parameter -> Step 2 View Style with
//           inactive disabled rows), Step 3 Rename Page, Dynamic Layout
//           Switcher (1+2 <-> 6), Reset Page, and MFDLAY.dat v2 HDD Save
// ===========================================================================

// ---------------------------------------------------------------------------
// Picker Init Hook (0x09EFD9DC, stock 0x091E72A8).
// Entry: r4=sheet_p1, r5=param_2.
// ---------------------------------------------------------------------------
v6_pb_pkr_init:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15

mov r4,r10                  // r10 = sheet_p1
mov.l @(0x1c,r15),r11       // r11 = parent_sheet = @(0x04, caller_SP)
mov.l v6_p2_rt_va,r1
mov.l @(0x10,r1),r9         // r9 = heap_buf
tst r9,r9
bt v6_p2_init_stk
mov.l v6_p2_off_state,r0
mov.l @(r0,r9),r0           // phase_b_active
tst r0,r0
bf v6_p2_init_active
v6_p2_init_stk:
mov r10,r4
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l v6_p2_stk_init,r1
jmp @r1
nop

v6_p2_init_active:
// Stock entry preamble: read scene/slot args via 0x08AAAA68
add #-0x10,r15
mov r15,r4
mov.l v6_p2_get_args,r1     // 0x08AAAA68
jsr @r1
nop
mov.l @(0x04,r15),r4        // scene arg
cmp/pl r4
bf v6_p2_no_sc_arg
mov.l v6_p2_set_sc,r1       // 0x091E76DC
jsr @r1
nop
v6_p2_no_sc_arg:
mov.l @(0x08,r15),r4        // slot arg
cmp/pl r4
bf v6_p2_no_sl_arg
mov.l v6_p2_set_sl,r1       // 0x091E7710
jsr @r1
nop
v6_p2_no_sl_arg:
add #0x10,r15

mov #0x0,r4
mov.l v6_p2_fn_29e4,r1      // 0x091E29E4(0)
jsr @r1
nop
mov #0x0,r4
mov #0x0,r5
mov.l v6_p2_fn_23a4,r1      // 0x091E23A4(0, 0)
jsr @r1
nop

// Resolve list widget & enable scrollbar widget
mov.l v6_p2_get_sl,r1       // 0x091E76FC() -> slot 1..7
jsr @r1
nop
mov r0,r8                   // r8 = slot (1..7)
mov r10,r4
mov.l v6_p2_lst_id_ptr,r1   // *(u32*)0x09990EE0
mov.l @r1,r5
mov.l v6_p2_find_w,r1       // 0x08A9A618
jsr @r1
nop
mov r0,r12                  // r12 = list_widget
mov r11,r4
mov.l v6_p2_sb_id_ptr,r1    // *(u32*)0x09990D80
mov.l @r1,r5
mov.l v6_p2_find_w,r1
jsr @r1
nop
mov r0,r4
mov #0x1,r5
mov.l v6_p2_set_vis,r1      // 0x08AD38AC(sb, 1)
jsr @r1
nop

// Save picker state in heap_buf + 0x4560
mov.l v6_p2_off_state,r1
add r9,r1
mov.l r12,@(0x0c,r1)        // picker_list_widget
mov #0x0,r0
mov #0x1,r2
cmp/eq r2,r8                // slot == 1 -> Big slot
bf v6_p2_not_big
mov #0x1,r0
v6_p2_not_big:
mov.l r0,@(0x10,r1)         // picker_is_big
mov.l r10,@(0x14,r1)        // picker_sheet_p1
mov #0x0,r0
mov.l r0,@(0x18,r1)         // picker_disabled_mask = 0
mov.l r0,@(0x1c,r1)         // kbd_active = 0 (clear if exited via hardware key)
// Mark perf dirty_all = 1 so exiting Picker always refreshes every slot
mov.l v6_p2_off_perf_da,r2
add r9,r2
mov #0x1,r0
mov.l r0,@r2

// If 3-step Picker extension registered ext_pkr_open_cb (+0x28), build Context Menu directly (single pass!)
mov.l @(0x28,r1),r0
tst r0,r0
bt v6_p2_in_s1
mov r9,r4                   // r4 = heap_buf
mov r1,r5                   // r5 = pb_state
jsr @r0
nop
bra v6_p2_in_dn
nop
v6_p2_in_s1:
// Standalone MFDM: populate Step 1 (Select Parameter + Page Actions)
bsr v6_pb_pkr_populate_step1
nop
v6_p2_in_dn:

mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Populate Step 1 (All Parameters + Empty + Dynamic Layout + Rename + Reset).
// Input: r9=heap_buf.
// ---------------------------------------------------------------------------
v6_pb_pkr_populate_step1:
mov.l r8,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l v6_p2_off_state,r12
add r9,r12                  // r12 = pb_state
mov #0x1,r0
mov.l r0,@(0x04,r12)        // picker_stage = 1
mov #0x0,r0
mov.l r0,@(0x18,r12)        // picker_disabled_mask = 0

// Fetch scene (1..11) -> r10, current slot cid -> r11
mov.l v6_p2_get_sc,r1       // 0x091E76C8
jsr @r1
nop
mov r0,r10                  // r10 = scene (1..11)
add #-0x1,r0
mov #0x7,r1
mulu.w r1,r0
sts MACL,r11
mov.l v6_p2_get_sl,r1       // 0x091E76FC
jsr @r1
nop
add #-0x1,r0
add r11,r0
shll2 r0
mov.l v6_p2_pal_va,r1
mov.l @(r0,r1),r11          // r11 = current slot cid
mov #-0x1,r0
mov.l r0,@-r15              // @(0,r15) = preselect_idx

mov.l v6_p2_off_items,r13
add r9,r13                  // r13 = picker_items cursor
mov #0x0,r8                 // r8 = item_count
mov.l v6_p2_off_vmeta,r14
add r9,r14
add #0x40,r14               // &view_meta[2] (2 * 32 = 64)
mov #0x2,r6                 // cid = 2..63
v6_p2_s1_lp:
mov.b @(0x00,r14),r0
extu.b r0,r0
cmp/eq r6,r0                // view_meta[cid] populated?
bf v6_p2_s1_next
// Skip Small-only CAP_SPECIAL-only params (F-R Torque=10, Steering=21) on Big slots
// so Step 2 never opens with all 6 style rows disabled!
mov.l @(0x10,r12),r0        // picker_is_big?
tst r0,r0
bt v6_p2_s1_cap_ok
mov.b @(0x02,r14),r0        // vm.caps
extu.b r0,r0
cmp/eq #0x10,r0             // CAP_SPECIAL only?
bf v6_p2_s1_cap_ok
mov r6,r0
cmp/eq #0x0a,r0             // F-R Torque (Small-only)
bt v6_p2_s1_next
cmp/eq #0x15,r0             // Steering (Small-only)
bt v6_p2_s1_next
v6_p2_s1_cap_ok:
mov #0x46,r0                // cap at 70 params (leave room for 6 actions/specials)
cmp/hs r0,r8
bt v6_p2_s1_done
cmp/eq r11,r6
bf v6_p2_s1_push
mov.l r8,@(0x00,r15)        // preselect_idx = count
v6_p2_s1_push:
mov r6,r4                   // item_id = cid
mov r14,r1
add #0x18,r1
mov.w @r1,r0
extu.w r0,r5                // vm.picker_sid (+0x18)
mov.l r6,@-r15
bsr v6_p2_push_item
nop
mov.l @r15+,r6
v6_p2_s1_next:
add #0x20,r14
add #0x1,r6
mov #0x40,r0
cmp/hs r0,r6
bf v6_p2_s1_lp

v6_p2_s1_done:
mov.w v6_p2_off_uisids,r14
add r9,r14                  // r14 = &ui_sids[0]
// Append Time Logger (25) on Big slot OR Total Time (27) on Small slot
mov.l @(0x10,r12),r0        // picker_is_big
tst r0,r0
bt v6_p2_s1_tt
mov #0x19,r4                // 25 = Time Logger
cmp/eq r11,r4
bf v6_p2_s1_tl_p
mov.l r8,@(0x00,r15)
v6_p2_s1_tl_p:
mov.w @(0x1e,r14),r0        // ui_sids[15] ("Time Logger")
extu.w r0,r5
bsr v6_p2_push_item
nop
bra v6_p2_s1_acts
nop
v6_p2_s1_tt:
mov #0x1b,r4                // 27 = Total Time
cmp/eq r11,r4
bf v6_p2_s1_tt_p
mov.l r8,@(0x00,r15)
v6_p2_s1_tt_p:
mov #0x20,r0
mov.w @(r0,r14),r0          // ui_sids[16] ("Total Time")
extu.w r0,r5
bsr v6_p2_push_item
nop

v6_p2_s1_acts:
// 0x101: Empty (Clear Slot)
mov.w v6_p2_id_base,r11     // 0x101 (cur_slot_cid in r11 no longer needed)
mov r11,r4
mov.w @(0x0e,r14),r0        // ui_sids[7]
extu.w r0,r5
bsr v6_p2_push_item
nop

// In 3-step Picker mode (pb_state.ext_pkr_open_cb != 0), Page Actions 0x102..0x104 live in Context Menu!
mov.l @(0x28,r12),r0
tst r0,r0
bf v6_p2_s1_ext_end

// 0x102: Dynamic Switch Layout ("Switch Layout to 6 Gauges" if pal0!=0 else "to 1+2 Gauges")
mov r10,r0
add #-0x1,r0
mov #0x1c,r1
mulu.w r1,r0
sts MACL,r0
mov.l v6_p2_pal_va,r1
mov.l @(r0,r1),r0           // pal0 of cur_scene
tst r0,r0
bt v6_p2_s1_lay12
mov.w @(0x10,r14),r0        // ui_sids[8] ("Switch Layout to 6 Gauges")
bra v6_p2_s1_lay_p
extu.w r0,r5
v6_p2_s1_lay12:
mov.w @(0x12,r14),r0        // ui_sids[9] ("Switch Layout to 1+2 Gauges")
extu.w r0,r5
v6_p2_s1_lay_p:
add #0x1,r11                // 0x102
mov r11,r4
bsr v6_p2_push_item
nop

// 0x103: Rename Page
add #0x1,r11                // 0x103
mov r11,r4
mov.w @(0x14,r14),r0        // ui_sids[10] ("Rename Page")
extu.w r0,r5
bsr v6_p2_push_item
nop

// 0x104: Reset Page to Default
add #0x1,r11                // 0x104
mov r11,r4
mov.w @(0x16,r14),r0        // ui_sids[11] ("Reset Page to Default")
extu.w r0,r5
bsr v6_p2_push_item
nop

bsr v6_p2_push_sentinel
nop
mov.w @(0x18,r14),r0        // ui_sids[12] ("Step 1: Select Parameter")
bra v6_p2_s1_apply
extu.w r0,r5

v6_p2_s1_ext_end:
bsr v6_p2_push_sentinel
nop
mov.w v6_p2_sid_prm,r0      // 0x5F1B ("Select Parameter")
extu.w r0,r5

v6_p2_s1_apply:
// Apply list with header r5 and preselect_idx
mov.l @r15+,r6              // preselect_idx
cmp/pz r6
bt v6_p2_s1_pres_ok
mov #0x0,r6
v6_p2_s1_pres_ok:
mov r8,r4                   // count
bsr v6_p2_apply_list
nop

lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
rts
mov.l @r15+,r8

// Helper: append {r4=id, 0x09990D70, r5=sid, 0, 0} at @r13, r13+=20, r8++.
v6_p2_push_item:
mov.l v6_p2_tpl_va,r1
mov #0x0,r2
mov.l r4,@(0x00,r13)
mov.l r1,@(0x04,r13)
mov.l r5,@(0x08,r13)
mov.l r2,@(0x0c,r13)
mov.l r2,@(0x10,r13)
add #0x14,r13
rts
add #0x1,r8

v6_p2_push_sentinel:
mov #0x0,r0
mov.l r0,@(0x00,r13)
mov.l r0,@(0x04,r13)
mov.l r0,@(0x08,r13)
mov.l r0,@(0x0c,r13)
rts
mov.l r0,@(0x10,r13)

// Helper: bind picker_items[0..r4) to list widget, disable rows in picker_disabled_mask,
// set header r5=sid, preselect r6. Resets selection to 0 BEFORE delete_all (zero hms_array warning!).
// Inputs: r9=heap_buf, r12=pb_state.
v6_p2_apply_list:
mov.l r8,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r4,r8                   // count
mov r5,r13                  // hdr_sid
mov r6,r14                  // preselect_idx

// Reset selection to 0 BEFORE hms_list_delete_all -> silences hms_array.c:1098!
mov.l @(0x0c,r12),r4
mov #0x0,r5
mov.l v6_p2_set_sel,r1      // 0x08ABC3E8
jsr @r1
nop
mov.l @(0x0c,r12),r4
mov.l v6_p2_clear_items,r1  // 0x08AC7614 (hms_list_delete_all)
jsr @r1
nop
mov.l @(0x0c,r12),r4
mov.l v6_p2_off_items,r5
add r9,r5                   // picker_items
mov r8,r6                   // count
mov.l v6_p2_set_items,r1    // 0x08A85C60
jsr @r1
nop

// Apply picker_disabled_mask to hms_menuitem objects BEFORE refresh/bind:
// item = 0x08AC9A3C(list, row); 0x08ACEA80(item, 3) [gray]; 0x08AD00E8(item, 0) [disabled]
mov.l @(0x18,r12),r10       // mask
tst r10,r10
bt v6_p2_al_refresh
mov #0x0,r11                // row_idx = 0
v6_p2_al_dis_lp:
cmp/hs r8,r11
bt v6_p2_al_refresh
mov r10,r0
tst #0x1,r0
bt v6_p2_al_dis_nx
mov.l @(0x0c,r12),r4        // list_widget
mov r11,r5                  // row_idx
mov.l v6_p2_get_item,r1     // 0x08AC9A3C(list, row) -> hms_menuitem (type 0x0C)
jsr @r1
nop
tst r0,r0
bt v6_p2_al_dis_nx
mov.l r0,@-r15              // save menuitem
mov r0,r4
mov #0x3,r5                 // display_mode = 3 (stock gray/inactive)
mov.l v6_p2_set_disp,r1     // 0x08ACEA80(menuitem, 3)
jsr @r1
nop
mov.l @r15+,r4              // restore menuitem
mov #0x0,r5                 // enable = 0 (unclickable/dimmed native inactive)
mov.l v6_p2_set_en,r1       // 0x08ACE768(menuitem, 0)
jsr @r1
nop
v6_p2_al_dis_nx:
shlr r10
bra v6_p2_al_dis_lp
add #0x1,r11

v6_p2_al_refresh:
// Auto-number ONLY parameter rows on Stage 1:
//   - 3-step mode (ext_pkr_open_cb != 0): exclude trailing "Empty (Clear Slot)" (count - 1)
//   - standalone mode: exclude 4 trailing action items (count - 4)
// Display Style (2) and Context Menu (3) have zero row numbering.
mov.l @(0x04,r12),r0        // stage (1=Param, 2=Style, 3=Ctx)
cmp/eq #0x1,r0
bf v6_p2_al_en
mov r8,r6
mov.l @(0x28,r12),r0        // 3-step mode?
tst r0,r0
bt v6_p2_al_std
add #-0x1,r6                // exclude trailing 0x101 Empty (Clear Slot)
bra v6_p2_al_nchk
nop
v6_p2_al_std:
add #-0x4,r6                // standalone: exclude 4 trailing action items
v6_p2_al_nchk:
cmp/pl r6
bf v6_p2_al_en
mov.l @(0x0c,r12),r4
mov #0x0,r5
mov.l v6_p2_refresh,r1      // 0x091E7754
jsr @r1
nop
v6_p2_al_en:
mov.l @(0x0c,r12),r4
mov #0x1,r5
mov.l v6_p2_en1,r1          // 0x08ABD1AC
jsr @r1
nop
mov.l @(0x0c,r12),r4
mov #0x1,r5
mov.l v6_p2_en2,r1          // 0x08B114A4
jsr @r1
nop

v6_p2_al_presel:
mov.l @(0x0c,r12),r4
mov r14,r5                  // preselect_idx
mov.l v6_p2_set_sel,r1      // 0x08ABC3E8
jsr @r1
nop
// Set header string via 0x08ADC248(sid) -> 0x08B11460(list, str) -> 0x08ADC478(str)
mov r13,r4
mov.l v6_p2_str_get,r1      // 0x08ADC248
jsr @r1
nop
tst r0,r0
bt v6_p2_al_redraw
mov r0,r13
mov.l @(0x0c,r12),r4
mov r13,r5
mov.l v6_p2_set_hdr,r1      // 0x08B11460
jsr @r1
nop
mov r13,r4
mov.l v6_p2_str_rel,r1      // 0x08ADC478
jsr @r1
nop
v6_p2_al_redraw:
mov.l @(0x14,r12),r4        // sheet_p1
mov #0x3,r5
mov.l v6_p2_redraw,r1       // 0x08A9C760
jsr @r1
nop

lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r11
mov.l @r15+,r10
rts
mov.l @r15+,r8

.align 2
v6_p2_off_uisids:
.word 0x45A0
v6_p2_id_base:
.word 0x0101
v6_p2_sid_prm:
.word 0x5F1B
.align 4
v6_p2_rt_va:
.long 0x0ECCD630
v6_p2_off_state:
.long 0x00004560
v6_p2_off_perf_da:
.long 0x00005384
v6_p2_off_vmeta:
.long 0x00004640
v6_p2_off_items:
.long 0x00005400
v6_p2_pal_va:
.long 0x0C821DFC
v6_p2_tpl_va:
.long 0x09990D70
v6_p2_stk_init:
.long 0x091E72A8
v6_p2_get_args:
.long 0x08AAAA68
v6_p2_set_sc:
.long 0x091E76DC
v6_p2_set_sl:
.long 0x091E7710
v6_p2_get_sc:
.long 0x091E76C8
v6_p2_get_sl:
.long 0x091E76FC
v6_p2_fn_29e4:
.long 0x091E29E4
v6_p2_fn_23a4:
.long 0x091E23A4
v6_p2_lst_id_ptr:
.long 0x09990EE0
v6_p2_sb_id_ptr:
.long 0x09990D80
v6_p2_find_w:
.long 0x08A9A618
v6_p2_set_vis:
.long 0x08AD38AC
v6_p2_clear_items:
.long 0x08AC7614
v6_p2_set_items:
.long 0x08A85C60
v6_p2_refresh:
.long 0x091E7754
v6_p2_en1:
.long 0x08ABD1AC
v6_p2_en2:
.long 0x08B114A4
v6_p2_get_item:
.long 0x08AC9A3C
v6_p2_set_disp:
.long 0x08ACEA80
v6_p2_set_en:
.long 0x08ACE768
v6_p2_set_sel:
.long 0x08ABC3E8
v6_p2_str_get:
.long 0x08ADC248
v6_p2_set_hdr:
.long 0x08B11460
v6_p2_str_rel:
.long 0x08ADC478
v6_p2_redraw:
.long 0x08A9C760

// ---------------------------------------------------------------------------
// Populate Step 2 (View Styles for chosen cid=r4, marking unavailable rows
// inactive via picker_disabled_mask!). Input: r4=cid, r9=heap_buf.
// ---------------------------------------------------------------------------
v6_pb_pkr_populate_step2:
mov.l r8,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l v6_p2s_off_state,r12
add r9,r12
mov #0x2,r0
mov.l r0,@(0x04,r12)        // picker_stage = 2
mov.l r4,@(0x08,r12)        // picker_chosen_cid = cid
mov r4,r10                  // r10 = chosen cid

// Read vm.capabilities -> r11
mov r10,r1
shll2 r1
shll2 r1
shll r1                     // cid * 32
mov.l v6_p2s_off_vmeta,r0
add r9,r0
add r0,r1
mov.b @(0x02,r1),r0
extu.b r0,r11               // r11 = caps

// Compute 6-bit disabled_mask in r6 (bit k = 1 -> row k disabled/gray)
mov #0x0,r6
mov.l @(0x10,r12),r7        // r7 = is_big (0 or 1)
// Row 0: Analog Dial (CAP_DIAL = 0x01)
mov r11,r0
tst #0x01,r0
bf v6_p2_s2_c1
add #0x01,r6
v6_p2_s2_c1:
// Row 1: Digital Numeric (CAP_NUMERIC = 0x02)
mov r11,r0
tst #0x02,r0
bf v6_p2_s2_c2
add #0x02,r6
v6_p2_s2_c2:
// Row 2: Segmented Bar / 20-Bar History (CAP_ECO_BAR = 0x04)
mov r11,r0
tst #0x04,r0
bf v6_p2_s2_c3
add #0x04,r6
v6_p2_s2_c3:
// Row 3: 20s Line Graph (CAP_GRAPH = 0x08 && is_big == 1)
tst r7,r7
bt v6_p2_s2_d3
mov r11,r0
tst #0x08,r0
bf v6_p2_s2_c4
v6_p2_s2_d3:
add #0x08,r6
v6_p2_s2_c4:
// Row 4: Gradient Bar (CAP_TORQUE_BAR = 0x20 && is_big == 0)
tst r7,r7
bf v6_p2_s2_d4
mov r11,r0
tst #0x20,r0
bf v6_p2_s2_c5
v6_p2_s2_d4:
add #0x10,r6
v6_p2_s2_c5:
// Row 5: Native / Special (CAP_SPECIAL = 0x10 && slot-size compatible)
mov r11,r0
tst #0x10,r0
bt v6_p2_s2_d5
// Check Big-only specials (15..18) vs Small-only specials (8,10,21)
mov r10,r0
cmp/eq #0x08,r0             // SPEED (Small-only)
bt v6_p2_s2_sp_sm
cmp/eq #0x0a,r0             // FR.TORQUE (Small-only)
bt v6_p2_s2_sp_sm
cmp/eq #0x15,r0             // STEERING (Small-only)
bt v6_p2_s2_sp_sm
mov #0x10,r1
cmp/hs r1,r0
bf v6_p2_s2_c6
mov #0x11,r1
cmp/hi r1,r0                // 16..17 (Big-only G graphs; 15 & 18 support Small!)
bt v6_p2_s2_c6
// Big-only special: disable if !is_big
tst r7,r7
bt v6_p2_s2_d5
bra v6_p2_s2_c6
nop
v6_p2_s2_sp_sm:
// Small-only special: disable if is_big
tst r7,r7
bf v6_p2_s2_d5
bra v6_p2_s2_c6
nop
v6_p2_s2_d5:
add #0x20,r6
v6_p2_s2_c6:
mov.l r6,@(0x18,r12)        // picker_disabled_mask

// Push all 6 style rows (IDs 0x201..0x206) via compact loop
mov.w v6_p2s_off_items,r13
add r9,r13
mov.w v6_p2s_off_uisids,r14
add r9,r14
mov #0x0,r8
mov.w v6_p2s_v2_base,r11    // 0x201..0x206 (caps no longer needed)
mov #0x0,r6                 // idx = 0..5
v6_p2_s2_plp:
mov r6,r0
cmp/eq #0x2,r0
bf v6_p2_s2_p_n2
tst r7,r7                   // row 2: Small -> ui_sids[2], Big -> ui_sids[3]
bt v6_p2_s2_p_ld
bra v6_p2_s2_p_ld
add #0x1,r0
v6_p2_s2_p_n2:
mov #0x3,r1
cmp/hs r1,r0                // rows 3..5 -> ui_sids[4..6]
bf v6_p2_s2_p_ld
add #0x1,r0
v6_p2_s2_p_ld:
shll r0
mov.w @(r0,r14),r0
extu.w r0,r5
mov r11,r4
bsr v6_p2_push_item
nop
add #0x1,r11
add #0x1,r6
mov #0x6,r0
cmp/hs r0,r6
bf v6_p2_s2_plp
bsr v6_p2_push_sentinel
nop

// Pick first enabled row as preselect_idx (0..5)
mov.l @(0x18,r12),r1        // disabled_mask
mov #0x0,r6
v6_p2_s2_f1:
mov r1,r0
tst #0x1,r0
bt v6_p2_s2_f1_ok
shlr r1
add #0x1,r6
mov #0x6,r0
cmp/hs r0,r6
bf v6_p2_s2_f1
mov #0x0,r6
v6_p2_s2_f1_ok:
mov r8,r4                   // count = 6
mov.l @(0x28,r12),r0        // 3-step mode? use clean "Select Display Style" (0x5F1C)
tst r0,r0
bf v6_p2_s2_h3
mov.w @(0x1a,r14),r0        // ui_sids[13] ("Step 2: Select View Style")
bra v6_p2_s2_hgo
extu.w r0,r5
v6_p2_s2_h3:
mov.w v6_p2s_sid_sty,r0     // 0x5F1C ("Select Display Style")
extu.w r0,r5
v6_p2_s2_hgo:
bsr v6_p2_apply_list
nop

lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Launch factory 08IT on-screen alphanumeric keyboard (0x01A0178D) for Rename Page.
// Input: r4=scene (1..11), r9=heap_buf.
// ---------------------------------------------------------------------------
v6_pb_open_kbd:
mov.l r8,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
add #-0x10,r15

mov r4,r8                   // scene (1..11)
mov.l v6_p2s_off_state,r12
add r9,r12
mov #0x1,r0
mov.l r0,@(0x1c,r12)        // kbd_active = 1
mov.l r8,@(0x20,r12)        // kbd_scene = scene

// Init kbd_in_buf (heap+0x62A0) & kbd_out_buf (heap+0x6300) via 0x083B63AC(buf, buf+8, 20)
// Completely disjoint from slot_view (0x5D00), layout_kind (0x5D70), hdd_loaded (0x5D80), and layout_io_buf (0x6000..0x6284)!
mov.w v6_p2s_off_kin,r10
add r9,r10
mov.w v6_p2s_off_kout,r11
add r9,r11
mov r10,r4
mov r10,r5
add #0x8,r5
mov #0x14,r6                // cap = 20
mov.l v6_p2s_str_init,r1    // 0x083B63AC
jsr @r1
nop
mov r11,r4
mov r11,r5
add #0x8,r5
mov #0x14,r6                // cap = 20
mov.l v6_p2s_str_init,r1
jsr @r1
nop

// Seed kbd_in_buf UCS-4 chars from current 0x09FE6A60[ui_sids[17 + sc - 1]]
mov.w v6_p2s_off_uisids,r14
add r9,r14
mov r8,r0
add #-0x1,r0
shll r0
add #0x22,r0                // offset to ui_sids[17 + sc - 1]
mov.w @(r0,r14),r0
extu.w r0,r0
shll2 r0
mov.l v6_p2s_uistr_va,r1
mov.l @(r0,r1),r1           // current ASCII title ptr
mov r10,r2
add #0x8,r2                 // dst = kbd_in_buf + 8 (u32[])
mov #0x0,r3                 // len = 0
tst r1,r1
bt v6_p2_kbd_seed_end
v6_p2_kbd_seed_lp:
mov #0x10,r0                // max 16 chars
cmp/hs r0,r3
bt v6_p2_kbd_seed_end
mov.b @r1+,r0
extu.b r0,r0
tst r0,r0
bt v6_p2_kbd_seed_end
mov.l r0,@r2
add #0x4,r2
bra v6_p2_kbd_seed_lp
add #0x1,r3
v6_p2_kbd_seed_end:
mov #0x0,r0
mov.l r0,@r2                // NUL u32 terminator
mov r3,r0
mov.w r0,@(0x02,r10)        // len (u16)

// Call 0x08A8BCBC(in_buf, 16, 0x60, 0x0020, 0, *(u32*)0x09990EF4, out_buf)
mov #0x0,r0
mov.l r0,@(0x00,r15)        // allow_empty = 0
mov.l v6_p2s_mfd_sh,r1
mov.l @r1,r0
mov.l r0,@(0x04,r15)        // target_sheet = MFD main sheet
mov.l r11,@(0x08,r15)       // out_buf
mov r10,r4
mov #0x10,r5                // max_len = 16
mov #0x60,r6                // ASCII A-Z + 0-9/symbols
mov #0x20,r7                // unmasked uppercase ASCII mode
mov.l v6_p2s_kbd_init,r1    // 0x08A8BCBC
jsr @r1
nop
tst r0,r0
bf v6_p2_kbd_fail

// Clear picker_stage = 0 ONLY after 0x08A8BCBC succeeds (never leave Picker stuck on failure!)
mov #0x0,r0
mov.l r0,@(0x04,r12)

// Open factory keyboard sheet 0x01A0178D via 0x08AAAF8C(kbd_sh, 0, 0xFF04, grp_sh)
mov.l v6_p2s_kbd_sh,r1
mov.l @r1,r4
mov #0x0,r5
mov.l v6_p2s_kbd_flg,r6     // 0x0000FF04
mov.l v6_p2s_grp_sh,r1
mov.l @r1,r7
mov.l v6_p2s_open_sh,r1     // 0x08AAAF8C
jsr @r1
nop
bra v6_p2_kbd_ret
nop

v6_p2_kbd_fail:
mov #0x0,r0
mov.l r0,@(0x1c,r12)        // kbd_active = 0

v6_p2_kbd_ret:
add #0x10,r15
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
rts
mov.l @r15+,r8

.align 2
v6_p2s_off_uisids:
.word 0x45A0
v6_p2s_off_items:
.word 0x5400
v6_p2s_off_kin:
.word 0x62A0
v6_p2s_off_kout:
.word 0x6300
v6_p2s_v2_base:
.word 0x0201
v6_p2s_sid_sty:
.word 0x5F1C
.align 4
v6_p2s_off_state:
.long 0x00004560
v6_p2s_off_vmeta:
.long 0x00004640
v6_p2s_uistr_va:
.long 0x09FE6A60
v6_p2s_str_init:
.long 0x083B63AC
v6_p2s_kbd_init:
.long 0x08A8BCBC
v6_p2s_open_sh:
.long 0x08AAAF8C
v6_p2s_mfd_sh:
.long 0x09990EF4
v6_p2s_kbd_sh:
.long 0x09A11FFC
v6_p2s_grp_sh:
.long 0x09A81658
v6_p2s_kbd_flg:
.long 0x0000FF04

// ---------------------------------------------------------------------------
// Picker Select Hook (0x09EFD9F4, stock 0x091E7560). Entry: r4=list_widget.
// ---------------------------------------------------------------------------
v6_pb_pkr_sel:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15

mov r4,r8                   // list_widget
mov.l v6_p2c_rt_va,r1
mov.l @(0x10,r1),r9         // heap_buf
tst r9,r9
bt v6_p2_sel_stk
mov.l v6_p2c_off_state,r12
add r9,r12
mov.l @(0x00,r12),r0        // phase_b_active
tst r0,r0
bf v6_p2_sel_active
v6_p2_sel_stk:
mov r8,r4
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l v6_p2c_stk_sel,r1
jmp @r1
nop

v6_p2_sel_active:
mov r8,r4
mov.l v6_p2c_sel_idx,r1     // 0x08AC7724(list)
jsr @r1
nop
cmp/pz r0
bf v6_p2_sel_ret_near
mov r8,r4
mov r0,r5
mov.l v6_p2c_sel_cid,r1     // 0x08AC8C30(list, idx)
jsr @r1
nop
mov r0,r10                  // r10 = item_id

// Fetch scene (1..11) -> r11 and slot0 (0..6) -> r8
mov.l v6_p2c_get_sc,r1
jsr @r1
nop
mov r0,r11                  // scene (1..11)
mov.l v6_p2c_get_sl,r1
jsr @r1
nop
add #-0x1,r0
mov r0,r8                   // slot0 (0..6)

mov.l @(0x04,r12),r0        // picker_stage
cmp/eq #0x2,r0
bt v6_p2_sel_step2_jmp
cmp/eq #0x1,r0
bf v6_p2_sel_ret_near

// --- Step 1 dispatch: cid (2..63) vs action (0x101..0x104) ---
mov.l v6_p2c_id_base,r1     // 0x101
cmp/hs r1,r10
bt v6_p2_sel_s1_act
// Direct native-only widgets (25 Time Logger, 27 Total Time): commit immediately as VIEW_SPECIAL(5)!
mov r10,r0
cmp/eq #0x19,r0
bt v6_p2_s1_dir_sp
cmp/eq #0x1b,r0
bt v6_p2_s1_dir_sp
// Standard parameter -> Step 2 (Select View Style)
mov r10,r4
bsr v6_pb_pkr_populate_step2
nop
v6_p2_sel_ret_near:
bra v6_p2_sel_ret
nop
v6_p2_sel_step2_jmp:
bra v6_p2_sel_step2
nop

v6_p2_s1_dir_sp:
mov #0x5,r0                 // VIEW_SPECIAL
bra v6_p2_commit_slot
mov r10,r1                  // cid

v6_p2_sel_s1_act:
// Compute base_idx = (scene-1)*7 in r2, pal_row in r3, view_row in r4
mov r11,r2
add #-0x1,r2
mov #0x7,r1
mulu.w r1,r2
sts MACL,r2                 // r2 = (scene-1)*7
mov r2,r3
shll2 r3
mov.l v6_p2c_pal_va,r1
add r1,r3                   // r3 = &0x0C821DFC[scene-1][0]
mov.l v6_p2c_off_sview,r4
add r9,r4
add r2,r4                   // r4 = &slot_view[scene-1][0]

mov.l v6_p2c_id_base,r1
mov r10,r0
sub r1,r0                   // 0..3
cmp/eq #0x0,r0              // 0x101 = Empty (Clear Slot)
bt v6_p2_act_empty
cmp/eq #0x1,r0              // 0x102 = Switch Layout
bt v6_p2_act_layout
cmp/eq #0x2,r0              // 0x103 = Rename Page
bt v6_p2_act_rename
cmp/eq #0x3,r0              // 0x104 = Reset Page to Default
bt v6_p2_act_reset_jmp
bra v6_p2_sel_ret
nop
v6_p2_act_reset_jmp:
bra v6_p2_act_reset
nop

v6_p2_act_rename:
mov r11,r4                  // scene (1..11)
bsr v6_pb_open_kbd
nop
bra v6_p2_sel_ret
nop

v6_p2_act_empty:
mov r8,r0
shll2 r0
mov #0x1,r1                 // Blank (1)
mov.l r1,@(r0,r3)
mov r8,r0
mov #0x0,r1
mov.b r1,@(r0,r4)           // VIEW_AUTO
bra v6_p2_commit_exit_near
nop

v6_p2_act_layout:
mov.l @(0x00,r3),r0         // pal0
tst r0,r0
bt v6_p2_lay_to_12
// Currently 1+2 -> switch to 6 Small!
// Bug #11 safety: never copy Big-only native widgets (15..18, 24..26, 28) into Small pal1!
mov.b @r4,r1                // view0
extu.b r1,r1
mov r1,r5
tst r5,r5                   // VIEW_AUTO(0) or VIEW_SPECIAL(5)?
bt v6_p2_l6_chk_bo
mov #0x5,r2
cmp/eq r2,r5
bf v6_p2_l6_copy
v6_p2_l6_chk_bo:
mov #0x10,r2
cmp/hs r2,r0
bf v6_p2_l6_copy
mov #0x11,r2
cmp/hi r2,r0                // 16..17 -> Big-only (15 & 18 support Small!)
bf v6_p2_l6_blank
mov #0x18,r2
cmp/hs r2,r0
bf v6_p2_l6_copy
mov #0x1c,r2
cmp/hi r2,r0                // 24..28 (except 27 Total Time) -> Big-only!
bt v6_p2_l6_copy
cmp/eq #0x1b,r0             // 27 = Total Time (Small OK)
bt v6_p2_l6_copy
v6_p2_l6_blank:
mov #0x1,r0                 // Blank (1)
mov #0x0,r1                 // VIEW_AUTO
v6_p2_l6_copy:
mov.l r0,@(0x04,r3)         // pal1
mov #0x4,r2
cmp/eq r2,r1                // VIEW_GRAPH not valid on Small -> VIEW_ECO_BAR (3)
bf v6_p2_l6_vok
mov #0x3,r1
v6_p2_l6_vok:
mov r1,r0
mov.b r0,@(0x01,r4)         // view1
mov #0x0,r0
mov.l r0,@(0x00,r3)         // pal0 = 0
mov.b r0,@(0x00,r4)         // view0 = 0
// Ensure pal2, pal4, pal5 are at least Blank (1) so they appear editable
mov #0x1,r1
mov.l @(0x08,r3),r0
tst r0,r0
bf v6_p2_l6_p4
mov.l r1,@(0x08,r3)
v6_p2_l6_p4:
mov.l @(0x10,r3),r0
tst r0,r0
bf v6_p2_l6_p5
mov.l r1,@(0x10,r3)
v6_p2_l6_p5:
mov.l @(0x14,r3),r0
tst r0,r0
bf v6_p2_lay_sync
mov.l r1,@(0x14,r3)
bra v6_p2_lay_sync
nop

v6_p2_lay_to_12:
// Currently 6 Small -> switch to 1+2 Big+2Small!
mov.l @(0x04,r3),r0         // pal1
tst r0,r0
bf v6_p2_l12_chk_so
mov #0x2,r0                 // default Coolant (2) if pal1 was 0
v6_p2_l12_chk_so:
mov r0,r6                   // save pal1 in r6
mov.b @(0x01,r4),r0         // view1
extu.b r0,r1
mov r6,r0                   // restore pal1 in r0
// Do not copy Small-only native widgets (8, 10, 21, 27) in AUTO/SPECIAL into Big pal0
tst r1,r1
bt v6_p2_l12_so_t
mov #0x5,r2
cmp/eq r2,r1
bf v6_p2_l12_copy
v6_p2_l12_so_t:
cmp/eq #0x08,r0
bt v6_p2_l12_blank
cmp/eq #0x0a,r0
bt v6_p2_l12_blank
cmp/eq #0x15,r0
bt v6_p2_l12_blank
cmp/eq #0x1b,r0
bf v6_p2_l12_copy
v6_p2_l12_blank:
mov #0x1,r0                 // Blank (1)
mov #0x0,r1
v6_p2_l12_copy:
mov.l r0,@(0x00,r3)         // pal0 = pal1
mov #0x6,r2
cmp/eq r2,r1                // VIEW_TORQUE_BAR (Small-only) -> VIEW_ECO_BAR (3, Big 20-bar)
bf v6_p2_l12_vok
mov #0x3,r1
v6_p2_l12_vok:
mov.b r1,@r4                // view0
mov #0x0,r0
mov.l r0,@(0x04,r3)
mov.l r0,@(0x08,r3)
mov.l r0,@(0x10,r3)
mov.l r0,@(0x14,r3)
mov.b r0,@(0x01,r4)
mov.b r0,@(0x02,r4)
mov.b r0,@(0x04,r4)
mov.b r0,@(0x05,r4)
bra v6_p2_lay_sync
nop

v6_p2_act_reset:
mov.l v6_p2c_rt_va,r1
mov.l @(0x00,r1),r5         // active_cfg_ptr
tst r5,r5
bt v6_p2_commit_exit_near
mov r5,r1
add #0x78,r1
mov.l @(0x08,r1),r2         // page_defs_off
add r5,r2
mov r11,r0
add #-0x1,r0
shll2 r0
shll2 r0                    // (scene-1)*16
add r0,r2                   // r2 = &page_defs[scene-1]
mov #0x7,r6
v6_p2_rst_cid:
mov.b @r2+,r0
extu.b r0,r0
mov.l r0,@r3
add #0x4,r3
dt r6
bf v6_p2_rst_cid
mov #0x7,r6
v6_p2_rst_vw:
mov.b @r2+,r0
mov.b r0,@r4
add #0x1,r4
dt r6
bf v6_p2_rst_vw
// Also clear custom_titles[sc-1] and restore default_title_ptrs[sc-1]
mov r11,r3
add #-0x1,r3                // r3 = sc - 1
mov #0x14,r1
mulu.w r1,r3
sts MACL,r1
mov.w v6_p2c_off_cttl,r2
add r9,r2
add r1,r2
mov #0x0,r1
mov.b r1,@r2                // custom_titles[sc-1][0] = 0
mov r3,r0
shll2 r0
mov.w v6_p2c_off_dtptrs,r2
add r9,r2
mov.l @(r0,r2),r5           // default_title_ptrs[sc-1]
mov r3,r0
shll r0
add #0x22,r0
mov.w v6_p2c_off_uisids,r2
add r9,r2
mov.w @(r0,r2),r0           // ui_sids[17 + sc - 1]
extu.w r0,r0
tst r0,r0
bt v6_p2_lay_sync
shll2 r0
mov.l v6_p2c_uistr_va,r2
mov.l r5,@(r0,r2)

v6_p2_lay_sync:
bsr v6_p2_sync_pic
nop
v6_p2_commit_exit_near:
bra v6_p2_commit_exit
nop

.align 2
v6_p2c_off_uisids:
.word 0x45A0
v6_p2c_off_cttl:
.word 0x5DA0
v6_p2c_off_dtptrs:
.word 0x5EE0
.align 4
v6_p2c_rt_va:
.long 0x0ECCD630
v6_p2c_off_state:
.long 0x00004560
v6_p2c_off_sview:
.long 0x00005D00
v6_p2c_uistr_va:
.long 0x09FE6A60
v6_p2c_id_base:
.long 0x00000101
v6_p2c_pal_va:
.long 0x0C821DFC
v6_p2c_get_sc:
.long 0x091E76C8
v6_p2c_get_sl:
.long 0x091E76FC
v6_p2c_sel_idx:
.long 0x08AC7724
v6_p2c_sel_cid:
.long 0x08AC8C30
v6_p2c_stk_sel:
.long 0x091E7560

// --- Step 2 commit: r10 = 0x201..0x206 -> map to VIEW_* and verify not disabled ---
v6_p2_sel_step2:
mov.l v6_p2b_v2_base,r1     // 0x201
mov r10,r0
sub r1,r0                   // row = 0..5
mov #0x5,r1
cmp/hi r1,r0
bt v6_p2_sel_ret
// Check picker_disabled_mask & (1 << row)
mov #0x1,r1
shld r0,r1
mov.l @(0x18,r12),r2
tst r1,r2
bf v6_p2_sel_ret            // disabled row -> ignore!
// Map row 0..5 -> VIEW_DIAL(1), NUMERIC(2), ECO_BAR(3), GRAPH(4), TORQUE_BAR(6), SPECIAL(5)
cmp/eq #0x4,r0
bt v6_p2_s2_map_trq
cmp/eq #0x5,r0
bt v6_p2_s2_map_sp
add #0x1,r0                 // 0..3 -> 1..4
bra v6_p2_s2_do_c
nop
v6_p2_s2_map_trq:
mov #0x6,r0
bra v6_p2_s2_do_c
nop
v6_p2_s2_map_sp:
mov #0x5,r0
v6_p2_s2_do_c:
mov.l @(0x08,r12),r1        // picker_chosen_cid
v6_p2_commit_slot:
// Inputs: r0 = view_mode, r1 = cid, r8 = slot0, r11 = scene
mov r0,r5
mov r1,r6
mov r11,r2
add #-0x1,r2
mov #0x7,r1
mulu.w r1,r2
sts MACL,r2
add r8,r2                   // idx = (scene-1)*7 + slot0
mov r2,r0
shll2 r0
mov.l v6_p2b_pal_va,r1
mov.l r6,@(r0,r1)           // 0x0C821DFC[idx] = cid
mov.l v6_p2b_off_sview,r1
add r9,r1
add r2,r1
mov.b r5,@r1
bra v6_p2_commit_exit
nop

v6_p2_commit_exit:
mov #0x0,r0
mov.l r0,@(0x04,r12)        // picker_stage = 0
bsr v6_pb_save_hdd_layout
nop
mov.l v6_p2b_ret_sh_ptr,r1  // *(u32*)0x09990EF4
mov.l @r1,r4
mov r11,r5                  // scene
mov #0x0,r6
mov.l v6_p2b_goto_sh,r1     // 0x08AAADA0
jsr @r1
nop

v6_p2_sel_ret:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Stock 08IT Keyboard OK Button Hook (0x098A4E68, stock 0x08A89824).
// Saves edited UCS-4 string from 0x0BD95258 -> custom_titles[sc-1] (ASCII),
// persists MFDLAY.dat v2, and returns to MFD page. Passes through when idle!
// ---------------------------------------------------------------------------
v6_pb_kbd_ok:
sts.l PR,@-r15
bsr v6_pb_kbd_check
nop
lds.l @r15+,PR
tst r0,r0
bf v6_kbd_ok_run
v6_kbd_ok_stk:
mov.l v6_p2b_stk_kok,r1     // 0x08A89824
jmp @r1
nop

v6_kbd_ok_run:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15

mov r2,r9                   // heap_buf
mov r3,r12                  // pb_state
mov #0x0,r0
mov.l r0,@(0x1c,r12)        // kbd_active = 0
mov.l @(0x20,r12),r11       // scene (1..11)

// Compute dst = &custom_titles[scene-1][0] in r8, clear 20 B
mov r11,r6
add #-0x1,r6                // sc0 (0..10)
mov #0x14,r1
mulu.w r1,r6
sts MACL,r1
mov.l v6_p2b_off_cttl,r8
add r9,r8
add r1,r8                   // r8 = &custom_titles[sc0][0]
mov r8,r2
mov #0x0,r0
mov #0x14,r3
v6_kbd_clr:
mov.b r0,@r2
add #0x1,r2
dt r3
bf v6_kbd_clr

// Convert UCS-4 string at 0x0BD9504C (len @ +2, u32[] @ +8) -> ASCII into r8
mov.l v6_p2b_kbd_src,r1     // 0x0BD9504C
mov.w @(0x02,r1),r0
extu.w r0,r3                // len
mov #0x10,r0                // clamp to 16 chars
cmp/hi r0,r3
bf v6_kbd_len_ok
mov #0x10,r3
v6_kbd_len_ok:
tst r3,r3
bt v6_kbd_bind
add #0x8,r1                 // src = u32[]
mov r8,r2                   // dst = char[]
v6_kbd_cp:
mov.l @r1+,r0               // tagged codepoint (e.g. 0x80010047 = 'G')
extu.w r0,r0                // low 16 bits = Unicode/ASCII codepoint
mov #0x20,r4
cmp/hs r4,r0
bf v6_kbd_ch_fw
mov #0x7e,r4
cmp/hi r4,r0
bf v6_kbd_ch_st             // 0x20..0x7E ASCII!
v6_kbd_ch_fw:
mov.l v6_p2b_fw_lo,r4       // 0xFF01
cmp/hs r4,r0
bf v6_kbd_ch_sp
mov.l v6_p2b_fw_hi,r4       // 0xFF5E
cmp/hi r4,r0
bt v6_kbd_ch_sp
mov.l v6_p2b_fw_sub,r4      // 0xFEE0
sub r4,r0
bra v6_kbd_ch_st
nop
v6_kbd_ch_sp:
mov #0x20,r0
v6_kbd_ch_st:
mov.b r0,@r2
add #0x1,r2
dt r3
bf v6_kbd_cp

v6_kbd_bind:
mov r8,r5                   // new title ptr
mov.b @r5,r0
tst r0,r0
bf v6_kbd_bind_go
mov r6,r0
shll2 r0
mov.l v6_p2b_off_dtptrs,r2
add r9,r2
mov.l @(r0,r2),r5           // restore default_title_ptrs[sc0] if empty
v6_kbd_bind_go:
mov r6,r0
shll r0
add #0x22,r0
mov.l v6_p2b_off_uisids,r2
add r9,r2
mov.w @(r0,r2),r0           // ui_sids[17 + sc0]
extu.w r0,r0
tst r0,r0
bt v6_kbd_save_ret
shll2 r0
mov.l v6_p2b_uistr_va,r2
mov.l r5,@(r0,r2)

v6_kbd_save_ret:
bsr v6_pb_save_hdd_layout
nop
mov.l v6_p2b_ret_sh_ptr,r1
mov.l @r1,r4
mov r11,r5                  // scene
mov #0x0,r6
mov.l v6_p2b_goto_sh,r1
jsr @r1
nop
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Stock 08IT Keyboard BACK Hook (0x098A4F28, stock 0x08A89C0C).
// Cancels Rename Page cleanly back to MFD page; passes through when idle!
// ---------------------------------------------------------------------------
v6_pb_kbd_back:
sts.l PR,@-r15
bsr v6_pb_kbd_check
nop
lds.l @r15+,PR
tst r0,r0
bf v6_kbd_bk_ours
v6_kbd_bk_stk:
mov.l v6_p2b_stk_kbk,r1     // 0x08A89C0C
jmp @r1
nop

// Shared helper: checks kbd_active != 0 AND *(u32*)0x09FE6634 == heap_buf + 0x5D80.
// Returns r0=1 (with r2=heap_buf, r3=pb_state) if active keyboard belongs to MFD, else r0=0.
v6_pb_kbd_check:
mov.l v6_p2b_rt_va,r1
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt v6_kbd_chk_no
mov.l v6_p2b_off_state,r3
add r2,r3
mov.l @(0x1c,r3),r0         // kbd_active
tst r0,r0
bt v6_kbd_chk_no
mov.l v6_p2b_kout_ptr,r1
mov.l @r1,r0
mov.l v6_p2b_off_kout,r1
add r2,r1
cmp/eq r1,r0
bt v6_kbd_chk_yes
mov #0x0,r0
mov.l r0,@(0x1c,r3)         // stale kbd_active -> clear & pass through
v6_kbd_chk_no:
rts
mov #0x0,r0
v6_kbd_chk_yes:
rts
mov #0x1,r0

v6_kbd_bk_ours:
sts.l PR,@-r15
mov #0x0,r0
mov.l r0,@(0x1c,r3)         // kbd_active = 0
mov.l @(0x20,r3),r5         // scene (1..11)
mov.l v6_p2b_ret_sh_ptr,r1
mov.l @r1,r4
mov #0x0,r6
mov.l v6_p2b_goto_sh,r1
jsr @r1
nop
mov #0x0,r0
lds.l @r15+,PR
rts
nop

// PIC trampoline to v6_pb_sync_editable
v6_p2_sync_pic:
sts.l PR,@-r15
bsr v6_p2_sp_anc
nop
v6_p2_sp_anc:
sts PR,r1
mov.l v6_p2b_sp_ref,r2
sub r2,r1
mov.l v6_p2b_sync_va,r0
add r1,r0
jsr @r0
nop
lds.l @r15+,PR
rts
nop

// ---------------------------------------------------------------------------
// Picker BACK Hook (0x09EFDA18 / 0x09EFDA30, stock 0x091E7648) &
// Picker Touch BACK Button Hook (0x09EFDA48, stock 0x091E7684).
// Stage 2 (Style) -> Stage 1 (Param) in-place; else exits Picker.
// ---------------------------------------------------------------------------
v6_pb_pkr_back_btn:
mov.l @r5,r0
mov.l v6_p2b_bk_evid,r1     // 0x00010020
cmp/eq r1,r0
bt v6_p2_bk_btn_go
mov.l v6_p2b_stk_bk3,r1     // 0x091E7684
jmp @r1
nop
v6_p2_bk_btn_go:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
bra v6_p2_bk_cmn
mov #0x1,r8                 // is_btn = 1

v6_pb_pkr_back:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov #0x0,r8                 // is_btn = 0

v6_p2_bk_cmn:
mov.l v6_p2b_rt_va,r1
mov.l @(0x10,r1),r9         // heap_buf
tst r9,r9
bt v6_p2_bk_stk
mov.l v6_p2b_off_state,r1
add r9,r1
mov.l @(0x00,r1),r0         // phase_b_active
tst r0,r0
bt v6_p2_bk_stk
mov.l @(0x04,r1),r0         // picker_stage
cmp/eq #0x2,r0
bf v6_p2_bk_exit
bsr v6_pb_pkr_populate_step1
nop
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8
v6_p2_bk_exit:
mov #0x0,r0
mov.l r0,@(0x04,r1)         // picker_stage = 0
v6_p2_bk_stk:
tst r8,r8
bf v6_p2_bk_stk3
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
mov.l v6_p2b_stk_bk,r1
jmp @r1
nop
v6_p2_bk_stk3:
lds.l @r15+,PR
mov.l @r15+,r9
mov.l @r15+,r8
mov.l v6_p2b_stk_bk3,r1
jmp @r1
nop

// ---------------------------------------------------------------------------
// Persist all 11 pages + slot_view[77] + custom_titles[11][20] to
// /dev4/USER/MFD/MTR/MFDLAY.dat v2 (644 B = 0x284).
// If pb_state.ext_save_cb (+0x24) is registered, delegates to Bank Manager
// so Bank 2/3 edits NEVER touch MFDLAY.dat! Input: r9=heap_buf. Clobbers r0..r7.
// ---------------------------------------------------------------------------
v6_pb_save_hdd_layout:
mov.l v6_p2b_off_state,r0
add r9,r0
mov.l @(0x24,r0),r1         // pb_state.ext_save_cb
tst r1,r1
bt v6_p2_sv_local
jmp @r1
nop
v6_p2_sv_local:
sts.l PR,@-r15
bsr v6_p2_sv_anc
nop
v6_p2_sv_anc:
sts PR,r1
mov.l v6_p2b_sv_ref,r2
sub r2,r1
mov.l v6_p2b_l2_sv_va,r0
add r1,r0
mov r9,r4                   // r4 = heap_buf
jsr @r0
nop
lds.l @r15+,PR
rts
nop

.align 2
v6_p2b_off_iobuf:
.word 0x6000
v6_p2b_lay_bsz:
.word 0x0274                // 628 B
v6_p2b_lay_sz:
.word 0x0284                // 644 B
v6_p2b_open_flg:
.word 0x0601
v6_p2b_open_mod:
.word 0x01B6
.align 4
v6_p2b_rt_va:
.long 0x0ECCD630
v6_p2b_off_state:
.long 0x00004560
v6_p2b_off_uisids:
.long 0x000045A0
v6_p2b_off_sview:
.long 0x00005D00
v6_p2b_off_cttl:
.long 0x00005DA0
v6_p2b_off_dtptrs:
.long 0x00005EE0
v6_p2b_off_kout:
.long 0x00006300
v6_p2b_v2_base:
.long 0x00000201
v6_p2b_uistr_va:
.long 0x09FE6A60
v6_p2b_pal_va:
.long 0x0C821DFC
v6_p2b_ret_sh_ptr:
.long 0x09990EF4
v6_p2b_goto_sh:
.long 0x08AAADA0
v6_p2b_stk_bk:
.long 0x091E7648
v6_p2b_stk_bk3:
.long 0x091E7684
v6_p2b_stk_kok:
.long 0x08A89824
v6_p2b_stk_kbk:
.long 0x08A89C0C
v6_p2b_kbd_src:
.long 0x0BD95258
v6_p2b_fw_lo:
.long 0x0000FF01
v6_p2b_fw_hi:
.long 0x0000FF5E
v6_p2b_fw_sub:
.long 0x0000FEE0
v6_p2b_bk_evid:
.long 0x00010020
v6_p2b_kout_ptr:
.long 0x09FE6634
v6_p2b_sp_ref:
.long v6_p2_sp_anc
v6_p2b_sync_va:
.long v6_pb_sync_editable
v6_p2b_lay_magic:
.long 0x4C44464D            // "MFDL"
v6_p2b_crc32_va:
.long 0x0905D4E0
v6_p2b_open_va:
.long 0x0933F560
v6_p2b_write_va:
.long 0x0933FAA0
v6_p2b_close_va:
.long 0x0933F940
v6_p2b_sv_ref:
.long v6_p2_sv_anc
v6_p2b_l2_sv_va:
.long v6_l2_save_mfdlay_ab

// ===========================================================================
// Track 2 Performance Subsystem:
//   - v6_perf_div_hook (0x091E3BF8): div=1 (full 50 Hz) for all live gauges
//   - v6_perf_timer_hook (0x091E3C20): clamp 10..60 ms + drift resync (fixes
//     stock 08IT timer-death bug when delay_ms < 10)
//   - v6_perf_redraw_hook (0x091E3C28): per-slot dirty-value skip with 64-tick
//     staggered safety refresh
//   - base_period_ms (0x0A170CE4): 33 ms -> 20 ms (exact 2x 10 ms tick, 50 Hz)
//   - HMI_menu priority boost: 204 -> 158 (above VICS/LOC/RGD/Navists, below
//     XGL/HMI_input/HDLMFD/IOM_hdd/CAN/USB/Audio)
// ===========================================================================
.align 2
v6_perf_install:
sts.l PR,@-r15
mov.l r8,@-r15
mov r4,r8                   // r8 = runtime_delta
mov.l v6_pf_fl_va,r3        // 0x091E3BF0 (+0x08 div, +0x30 tmr, +0x38 rdr)
mov.l v6_pf_div_va,r0
add r8,r0
mov.l r0,@(0x08,r3)
mov.l v6_pf_tmr_va,r0
add r8,r0
mov.l r0,@(0x30,r3)
mov.l v6_pf_rdr_va,r0
add r8,r0
mov.l r0,@(0x38,r3)
mov #0x14,r6                // 20 ms
mov.w v6_pf_prio_hi,r8      // 158
bra v6_pf_finish
nop

v6_perf_restore:
sts.l PR,@-r15
mov.l r8,@-r15
mov.l v6_pf_fl_va,r3        // 0x091E3BF0 (+0x08 div, +0x30 tmr, +0x38 rdr)
mov.l v6_pf_stk_div,r0
mov.l r0,@(0x08,r3)
mov.l v6_pf_stk_tmr,r0
mov.l r0,@(0x30,r3)
mov.l v6_pf_stk_rdr,r0
mov.l r0,@(0x38,r3)
mov #0x21,r6                // 33 ms
mov.w v6_pf_prio_stk,r8     // 204

v6_pf_finish:
mov.l v6_pf_base_va,r1      // 0x0A170CE4 (+0x08 timer_cnt, +0x0C start_time)
mov.w r6,@r1                // base_period_ms (written before cache_sync clobbers r6!)
mov r3,r4                   // 0x091E3BF0
mov #0x40,r5
mov.l v6_pf_csync,r1
jsr @r1
nop
mov.l v6_pf_hmi_tid,r1      // 0x0CBFEBA4
mov.l @r1,r4
tst r4,r4
bt v6_pf_fin_done
mov.l r4,@-r15
mov.l v6_pf_time10,r1       // 0x09370340
jsr @r1
nop
mov.l v6_pf_base_va,r1
mov #0x0,r2
mov.l r2,@(0x08,r1)         // timer_cnt = 0
mov.l r0,@(0x0c,r1)         // start_time_10ms = now
mov.l @r15+,r4              // HMI_menu TID
mov r8,r5                   // prio (158 or 204)
mov.l v6_pf_tprio,r1        // 0x0936EF20
jsr @r1
nop
v6_pf_fin_done:
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

// --- Hook 1: v6_perf_div_hook(short cid) -> div ---
v6_perf_div_hook:
mov #0x1c,r0                // cid 28 (event-driven) -> 0
cmp/eq r0,r4
bt v6_pfd_zero
mov #0x18,r0                // cid 24 (GPS clock) -> 10 (5 Hz)
cmp/eq r0,r4
bt v6_pfd_ten
mov #0x14,r0                // cid 20 (Gear Efficiency) -> 5 (10 Hz)
cmp/eq r0,r4
bt v6_pfd_five
rts
mov #0x1,r0                 // all live gauges -> div=1 (50 Hz, quantized by redraw hook)
v6_pfd_zero:
rts
mov #0x0,r0
v6_pfd_five:
rts
mov #0x5,r0
v6_pfd_ten:
rts
mov #0x0a,r0

// --- Hook 2: v6_perf_timer_hook(u32 timer_id, int delay_ms) ---
// Clamps delay_ms into [10..60] ms and resyncs timer_cnt/start_time on drift.
v6_perf_timer_hook:
mov #0x0a,r0                // 10 ms min
cmp/ge r0,r5                // delay_ms >= 10?
bf v6_pft_clamp
mov #0x3c,r0                // 60 ms max
cmp/gt r0,r5                // delay_ms > 60?
bt v6_pft_clamp
mov.l v6_pf_stk_tmr,r1
jmp @r1
nop

v6_pft_clamp:
mov #0x14,r5                // clamp to 20 ms
sts.l PR,@-r15
mov.l r4,@-r15
mov.l r5,@-r15
mov.l v6_pf_hmi_tid,r1
mov.l @r1,r0
tst r0,r0
bt v6_pft_call
mov.l v6_pf_time10,r1
jsr @r1
nop
mov.l v6_pf_base_va,r1
mov #0x0,r2
mov.l r2,@(0x08,r1)         // timer_cnt = 0
mov.l r0,@(0x0c,r1)         // start_time = now
v6_pft_call:
mov.l @r15+,r5
mov.l @r15+,r4
lds.l @r15+,PR
mov.l v6_pf_stk_tmr,r1
jmp @r1
nop

.align 2
v6_pf_prio_hi:
.word 0x009E                // 158
v6_pf_prio_stk:
.word 0x00CC                // 204
.align 4
v6_pf_fl_va:
.long 0x091E3BF0
v6_pf_div_va:
.long v6_perf_div_hook
v6_pf_tmr_va:
.long v6_perf_timer_hook
v6_pf_rdr_va:
.long v6_l2_perf_redraw_hook
v6_pf_stk_div:
.long 0x091E6F98
v6_pf_stk_tmr:
.long 0x091E7E88
v6_pf_stk_rdr:
.long 0x08A9A59C
v6_pf_csync:
.long 0x092E2E40
v6_pf_base_va:
.long 0x0A170CE4
v6_pf_time10:
.long 0x09370340
v6_pf_hmi_tid:
.long 0x0CBFEBA4
v6_pf_tprio:
.long 0x0936EF20

// Legacy v6_perf_redraw_hook replaced by unified quantized v6_l2_perf_redraw_hook below.

// ===========================================================================
// Track 3: Neutral HDD Config Cache (/dev4/USER/MFD/MTR/MFDCFG.bin),
//          Cold-Boot MFM1.can_ids Sync, Native USB TOML Compiler Hook
//          (/x/MFD/config.toml -> 0x098DB800 / RAM override 0x0ECCDAE8),
//          and Live [pages.*] Diff Hot-Swap
// ===========================================================================
.align 2
v6_tr3_load_cfg:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

// Branch by event_id (r8): 0 = PREPARE (cold boot), 4 = USB_HOT_RELOAD
tst r8,r8
bf v6_tr3_usb

// --- PREPARE (event 0):
//   Cold boot (control.registered_count == 0): HDD MFDCFG.bin -> MFS1 fallback (embedded MFDC)
//   Live /x/MFDM upgrade (registered_count > 0): MFS1 USB config -> HDD MFDCFG.bin fallback ---
mov.l @(0x0c,r10),r1        // control
add #0x4c,r1
mov.l @r1,r0                // control.registered_count
tst r0,r0
bf v6_tr3_prep_live

// Cold boot: try HDD cache MFDCFG.bin first via stock open/read/close
mova v6_tr3_hdd_cfg,r0
mov r0,r4
mov #0x1,r5                 // use_stock_io = 1 (bypass embedded_autoload RAM stub!)
mov.l v6_tr3_max16k,r6
bsr v6_tr3_read_file
nop
tst r0,r0
bt v6_tr3_prep_fb
// Validate HDD MFDCFG.bin with SYNC_MFM1_CANS (bit0 = 1)
mov r0,r4
mov r1,r5
mov #0x1,r6
bsr v6_tr3_call_val
nop
tst r0,r0
bf v6_tr3_ret_near
bra v6_tr3_prep_fb
nop

v6_tr3_prep_live:
// Live /x/MFDM hot-upgrade: prefer explicit USB /x/MFD/config.bin, fallback to HDD MFDCFG.bin
mova v6_tr3_usb_binp,r0
mov r0,r4
mov #0x0,r5
mov.l v6_tr3_max16k,r6
bsr v6_tr3_read_file
nop
tst r0,r0
bt v6_tr3_prep_live_hdd
mov r0,r4
mov r1,r5
mov #0x0,r6
bsr v6_tr3_call_val
nop
tst r0,r0
bf v6_tr3_ret_near
v6_tr3_prep_live_hdd:
mova v6_tr3_hdd_cfg,r0
mov r0,r4
mov #0x1,r5
mov.l v6_tr3_max16k,r6
bsr v6_tr3_read_file
nop
tst r0,r0
bt v6_tr3_err_r1_near
mov r0,r4
mov r1,r5
mov #0x0,r6
bsr v6_tr3_call_val
nop
bra v6_tr3_ret
nop
v6_tr3_err_r1_near:
bra v6_tr3_err_r1
nop

v6_tr3_prep_fb:
// Fallback: read /x/MFD/config.bin via MFS1 (embedded MFDC or USB)
mova v6_tr3_usb_binp,r0
mov r0,r4
mov #0x0,r5
mov.l v6_tr3_max16k,r6
bsr v6_tr3_read_file
nop
tst r0,r0
bf v6_tr3_pfb_val
bra v6_tr3_err_r1
nop
v6_tr3_pfb_val:
mov r0,r4
mov r1,r5
mov #0x0,r6
bsr v6_tr3_call_val
nop
bra v6_tr3_ret
nop

v6_tr3_ret_near:
bra v6_tr3_ret
nop

// --- USB_HOT_RELOAD (event 4): 1) /x/MFD/config.toml, 2) /x/MFD/config.bin ---
v6_tr3_usb:
mova v6_tr3_usb_toml,r0
mov r0,r4
mov #0x0,r5
mov.w v6_tr3_max_toml,r6    // 16383 (reserve 1 B for NUL)
bsr v6_tr3_read_file
nop
tst r0,r0
bf v6_tr3_got_toml
mov r1,r0                   // Only fall back to config.bin if ENOENT (r1 == 1)!
cmp/eq #0x1,r0
bf v6_tr3_err_r1_top
bra v6_tr3_usb_bin
nop
v6_tr3_err_r1_top:
bra v6_tr3_err_r1
nop
v6_tr3_got_toml:
mov r0,r12                  // r12 = toml_buf
mov r1,r13                  // r13 = toml_len
mov r12,r2
add r13,r2
mov #0x0,r0
mov.b r0,@r2                // NUL-terminate toml_buf[toml_len]

// Resolve TOML compiler header: *(u32*)0x0ECCDAE8 override, else 0x098DB800
mov.l v6_tr3_ovr_va,r1
mov.l @r1,r8
tst r8,r8
bf v6_tr3_chk_thdr
mov.l v6_tr3_toml_va,r8
v6_tr3_chk_thdr:
mov.l @r8,r0
mov.l v6_tr3_tmag,r1
cmp/eq r1,r0
bf v6_tr3_toml_bad_hdr
mov.l @(0x04,r8),r0
cmp/eq #0x1,r0
bf v6_tr3_toml_bad_hdr

// Resolve base_mfdc: embedded 0x098D9300 if "MFDC" v3, else active_cfg @(0x00, r11)
mov.l v6_tr3_emb_cfg,r6
mov.l @r6,r0
mov.l v6_tr3_vmag,r1
cmp/eq r1,r0
bf v6_tr3_base_act
mov.l @(0x04,r6),r0
cmp/eq #0x3,r0
bt v6_tr3_base_ok
v6_tr3_base_act:
mov.l @(0x00,r11),r6
tst r6,r6
bt v6_tr3_toml_bad_hdr
v6_tr3_base_ok:
mov.l r6,@-r15              // save base_mfdc

// Allocate out_mfdc (16 KB) and scratch_8k (8 KB)
mov.l v6_tr3_max16k,r4
mov.l @(0x10,r10),r1        // OSM_Malloc
jsr @r1
nop
tst r0,r0
bt v6_tr3_toml_oom1
mov r0,r14                  // r14 = out_mfdc

mov.w v6_tr3_scr8k,r4
mov.l @(0x10,r10),r1        // OSM_Malloc
jsr @r1
nop
tst r0,r0
bt v6_tr3_toml_oom2

// Stack args for toml_compile_overlay: @(0,sp)=scratch_8k, @(4,sp)=MFS1.crc32
mov.l @r15+,r6              // r6 = base_mfdc
mov.l @(0x24,r10),r1        // MFS1.crc32
mov.l r1,@-r15              // @(4,sp)
mov.l r0,@-r15              // @(0,sp) = scratch_8k
mov r12,r4                  // toml_buf
mov r13,r5                  // toml_len
mov r14,r7                  // out_mfdc
add #0x08,r8                // entry = hdr + 0x08
jsr @r8
nop
mov r0,r8                   // r8 = compile rc (s32)

// Free scratch_8k and toml_buf immediately
mov.l @r15+,r4              // scratch_8k
add #0x4,r15                // pop crc32 arg
mov.l @(0x14,r10),r1        // OSM_Free
jsr @r1
nop
mov r12,r4                  // toml_buf
mov.l @(0x14,r10),r1
jsr @r1
nop

// Check compile rc: >0 valid MFDC size, ==0 reset_hdd_config, <0 error
tst r8,r8
bt v6_tr3_do_reset
cmp/pz r8
bf v6_tr3_toml_err

// rc > 0: validate out_mfdc with SAVE_HDD_EARLY (bit1 = 2)
mov r14,r4
mov r8,r5
mov #0x2,r6
bsr v6_tr3_call_val
nop
bra v6_tr3_ret
nop

v6_tr3_do_reset:
// Truncate HDD MFDCFG.bin and reuse already-allocated r14 (16 KB) for factory default MFDC!
mov #0x0,r4
mov #0x0,r5
bsr v6_tr3_save_hdd_cfg     // truncates MFDCFG.bin to 0 bytes
nop
mov.l v6_tr3_emb_cfg,r12
mov.l @r12,r0
mov.l v6_tr3_vmag,r1
cmp/eq r1,r0
bf v6_tr3_rst_leg
mov.l @(0x04,r12),r0
cmp/eq #0x3,r0
bf v6_tr3_rst_leg
mov.l @(0x08,r12),r13       // embedded total_size
mov r12,r2
mov r14,r3
mov r13,r4
v6_tr3_rst_cp:
mov.b @r2+,r0
mov.b r0,@r3
add #0x1,r3
dt r4
bf v6_tr3_rst_cp
mov r14,r4
mov r13,r5
mov #0x0,r6                 // do not re-save default to HDD
bsr v6_tr3_call_val
nop
bra v6_tr3_ret
nop
v6_tr3_rst_leg:
mov r14,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
bra v6_tr3_prep_fb
nop

v6_tr3_toml_err:
mov r14,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
neg r8,r0
mov.l v6_tr3_err200,r1
or r1,r0
mov.l r0,@(0x1c,r11)
bra v6_tr3_ret_z
nop

v6_tr3_toml_oom2:
mov r14,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
v6_tr3_toml_oom1:
add #0x4,r15                // pop saved base_mfdc
mov r12,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
v6_tr3_oom_ret:
mov #0x8,r0
mov.l r0,@(0x1c,r11)
bra v6_tr3_ret_z
nop

v6_tr3_toml_bad_hdr:
mov r12,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
mov.l v6_tr3_err201,r0
mov.l r0,@(0x1c,r11)
bra v6_tr3_ret_z
nop

// Priority 2: /x/MFD/config.bin (precompiled binary on neutral USB path)
v6_tr3_usb_bin:
mova v6_tr3_usb_binp,r0
mov r0,r4
mov #0x0,r5
mov.l v6_tr3_max16k,r6
bsr v6_tr3_read_file
nop
tst r0,r0
bf v6_tr3_ubin_ok
bra v6_tr3_err_r1
nop
v6_tr3_ubin_ok:
mov r0,r4
mov r1,r5
mov #0x2,r6                 // SAVE_HDD_EARLY
bsr v6_tr3_call_val
nop
bra v6_tr3_ret
nop

v6_tr3_err_r1:
mov.l r1,@(0x1c,r11)
v6_tr3_ret_z:
mov #0x0,r0
v6_tr3_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

// PIC trampoline back to v6_validate_cfg_buf(r4, r5, r6)
v6_tr3_call_val:
mova v6_tr3_anc,r0
mov.l v6_tr3_anc_va,r1
sub r1,r0
mov.l v6_tr3_val_va,r1
add r0,r1
jmp @r1
nop
.align 2
v6_tr3_max_toml:
.word 0x3FFF
v6_tr3_scr8k:
.word 0x2000
.align 4
v6_tr3_anc:
v6_tr3_anc_va:
.long v6_tr3_anc
v6_tr3_val_va:
.long v6_validate_cfg_buf
v6_tr3_max16k:
.long 0x00004000
v6_tr3_ovr_va:
.long 0x0ECCDAE8
v6_tr3_toml_va:
.long 0x098DB800
v6_tr3_emb_cfg:
.long 0x098D9300
v6_tr3_tmag:
.long 0x4C4D4F54            // "TOML"
v6_tr3_vmag:
.long 0x4344464D            // "MFDC"
v6_tr3_err200:
.long 0x00000200
v6_tr3_err201:
.long 0x00000201
v6_tr3_hdd_cfg:
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x2f,0x4d
.byte 0x54,0x52,0x2f,0x4d,0x46,0x44,0x43,0x46,0x47,0x2e,0x62,0x69,0x6e,0x00,0x00,0x00
v6_tr3_usb_toml:
.byte 0x2f,0x78,0x2f,0x4d,0x46,0x44,0x2f,0x63,0x6f,0x6e,0x66,0x69,0x67,0x2e,0x74,0x6f
.byte 0x6d,0x6c,0x00,0x00
v6_tr3_usb_binp:
.byte 0x2f,0x78,0x2f,0x4d,0x46,0x44,0x2f,0x63,0x6f,0x6e,0x66,0x69,0x67,0x2e,0x62,0x69
.byte 0x6e,0x00,0x00,0x00

// ---------------------------------------------------------------------------
// Helper: v6_tr3_read_file(r4=path, r5=use_stock_io, r6=max_read)
// Returns r0=buf (OSM_Malloc 16 KB) and r1=bytes_read; or r0=0 and r1=err(1/2/8).
// ---------------------------------------------------------------------------
.align 2
v6_tr3_read_file:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r5,r8                   // use_stock_io
mov r6,r14                  // max_read
mov #0x0,r12                // buf
mov #-0x1,r13               // fd

// open(path, 0, 0)
mov #0x0,r5
mov #0x0,r6
tst r8,r8
bf v6_rf_sopen
mov.l @(0x18,r10),r1
bra v6_rf_do_open
nop
v6_rf_sopen:
mov.l v6_tr3_open_va,r1
v6_rf_do_open:
jsr @r1
nop
cmp/pz r0
bf v6_rf_eopen
mov r0,r13

// OSM_Malloc(16384)
mov.l v6_tr3_rf_16k,r4
mov.l @(0x10,r10),r1
jsr @r1
nop
tst r0,r0
bt v6_rf_ealloc
mov r0,r12

// Read loop up to max_read (r14), track total in @(0, sp)
mov #0x0,r0
mov.l r0,@-r15
v6_rf_lp:
mov.l @(0x00,r15),r2        // total_read
mov r14,r6
sub r2,r6
tst r6,r6
bf v6_rf_chunk
// Hit max_read cap: probe 1 extra byte on stack to reject oversized/truncated files!
add #-0x4,r15
mov r13,r4
mov r15,r5
mov #0x1,r6
bsr v6_rf_call_read
nop
add #0x4,r15
tst r0,r0                   // != 0 means extra byte (> max_read) OR read error (< 0) -> reject!
bf v6_rf_eread
bra v6_rf_rdone
nop
v6_rf_chunk:
mov r13,r4
mov r12,r5
add r2,r5
bsr v6_rf_call_read
nop
cmp/pz r0
bf v6_rf_eread
tst r0,r0
bt v6_rf_rdone
mov.l @(0x00,r15),r2
add r0,r2
bra v6_rf_lp
mov.l r2,@(0x00,r15)

v6_rf_rdone:
mov.l @r15+,r14             // r14 = total_read
mov r13,r4
bsr v6_rf_call_close
nop
mov r12,r0
mov r14,r1
bra v6_rf_ret
nop

v6_rf_eread:
add #0x4,r15
mov #0x2,r14
bra v6_rf_fail
nop
v6_rf_ealloc:
mov #0x8,r14
bra v6_rf_fail
nop
v6_rf_eopen:
mov #0x1,r14
v6_rf_fail:
cmp/pz r13
bf v6_rf_nocl
mov r13,r4
bsr v6_rf_call_close
nop
v6_rf_nocl:
tst r12,r12
bt v6_rf_nofr
mov r12,r4
mov.l @(0x14,r10),r1
jsr @r1
nop
v6_rf_nofr:
mov #0x0,r0
mov r14,r1
v6_rf_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

v6_rf_call_read:
tst r8,r8
bf v6_rf_cr_stk
mov.l @(0x1c,r10),r1
jmp @r1
nop
v6_rf_cr_stk:
mov.l v6_tr3_read_va,r1
jmp @r1
nop

v6_rf_call_close:
tst r8,r8
bf v6_rf_cc_stk
mov.l @(0x20,r10),r1
jmp @r1
nop
v6_rf_cc_stk:
mov.l v6_tr3_close_va,r1
jmp @r1
nop

// ---------------------------------------------------------------------------
// Helper: v6_tr3_save_hdd_cfg(r4=buf, r5=len)
// Persists compiled MFDC to /dev4/USER/MFD/MTR/MFDCFG.bin (len=0 truncates).
// Preserves r8..r14.
// ---------------------------------------------------------------------------
.align 2
v6_tr3_save_hdd_cfg:
mov.l r8,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15

mov r4,r12                  // buf
mov r5,r13                  // len
// Resolve PIC pointer to shared v6_tr3_hdd_cfg (saves 32 B duplicate string)
mova v6_tr3_shc_self,r0
mov.l v6_tr3_shc_self,r1
sub r1,r0
mov.l v6_tr3_hddp_va,r4
add r0,r4
mov.w v6_tr3_oflg,r5        // O_WRONLY|O_CREAT|O_TRUNC = 0x601
mov.w v6_tr3_omod,r6        // 0x1B6
mov.l v6_tr3_open_va,r1     // 0x0933F560
jsr @r1
nop
mov r0,r8                   // fd
cmp/pz r8
bf v6_shc_done
tst r13,r13
bt v6_shc_close
mov r8,r4
mov r12,r5
mov r13,r6
mov.l v6_tr3_write_va,r1    // 0x0933FAA0
jsr @r1
nop
cmp/eq r13,r0
bt v6_shc_close
// Short write / I/O error -> return -1 after closing
mov #-0x1,r13
bra v6_shc_close
nop
v6_shc_close:
mov r8,r4
mov.l v6_tr3_close_va,r1    // 0x0933F940
jsr @r1
nop
mov r13,r0
cmp/pz r0
bf v6_shc_done
mov #0x0,r0
v6_shc_done:
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// Helper: v6_tr3_refresh_changed_pages(r4=old_cfg, r12=new_cfg, r11=V6_RT_BASE)
// Live hot-swap diff: for any page 0..10 whose page_def changed, update RAM
// palettes (0x0C821DFC), slot_view, layout_kind, and invalidate perf_cache!
// ---------------------------------------------------------------------------
.align 2
v6_tr3_refresh_changed_pages:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov.l @(0x10,r11),r9        // heap_buf
tst r9,r9
bt v6_rcp_done
mov.w v6_tr3_off_hflg,r1
add r9,r1
mov.b @r1,r0                // hdd_loaded == 1?
tst r0,r0
bt v6_rcp_done
// Never overwrite Bank 2/3 live RAM or MFDLAY.dat on USB TOML hot-reload when ext_active_bank != 0!
mov.w v6_tr3_off_st,r1
add r9,r1
mov.l @(0x30,r1),r0         // pb_state.ext_active_bank
tst r0,r0
bf v6_rcp_done

mov r4,r1
add #0x78,r1
mov.l @(0x08,r1),r13        // old_cfg.page_defs_off
add r4,r13
mov r12,r1
add #0x78,r1
mov.l @(0x08,r1),r14        // new_cfg.page_defs_off
add r12,r14

mov #0x0,r7                 // any_changed = 0
mov #0x0,r8                 // p = 0..10
v6_rcp_lp:
mov #0x0b,r0
cmp/hs r0,r8
bt v6_rcp_sync
// Compare 4 u32 words of page_def[p] via compact loop
mov r13,r2
mov r14,r3
mov #0x4,r4
v6_rcp_cmp:
mov.l @r2+,r0
mov.l @r3+,r1
cmp/eq r1,r0
bf v6_rcp_apply
dt r4
bf v6_rcp_cmp
bra v6_rcp_nxt
nop

v6_rcp_apply:
mov #0x1,r7                 // any_changed = 1
// Copy 7 cids -> 0x0C821DFC + p*28 (p*32 - p*4)
mov r8,r2
shll2 r2
mov r2,r3
shll2 r2
shll r2                     // p*32
sub r3,r2                   // p*28
mov.l v6_tr3_pal_va,r3
add r2,r3                   // dst palette
mov r14,r1                  // src cids[0..6]
mov #0x7,r4
v6_rcp_c1:
mov.b @r1+,r0
extu.b r0,r0
mov.l r0,@r3
add #0x4,r3
dt r4
bf v6_rcp_c1
// Copy 7 views -> heap_buf + 0x4500 + p*7 (p*8 - p)
mov r8,r2
shll2 r2
shll r2                     // p*8
sub r8,r2                   // p*7
mov.w v6_tr3_off_sv,r3
add r9,r3
add r2,r3
mov #0x7,r4
v6_rcp_c2:
mov.b @r1+,r0
mov.b r0,@r3
add #0x1,r3
dt r4
bf v6_rcp_c2
// Copy layout_kind -> heap_buf + 0x4550 + p
mov.b @(0x0e,r14),r0
mov.w v6_tr3_off_lk,r3
add r9,r3
add r8,r3
mov.b r0,@r3
// Invalidate perf_cache scene marker so live screen redraws immediately
mov.w v6_tr3_off_pc,r3
add r9,r3
mov #0x0,r0
mov.l r0,@r3

v6_rcp_nxt:
add #0x10,r13
add #0x10,r14
bra v6_rcp_lp
add #0x1,r8

v6_rcp_sync:
// If any [pages.*] changed on hot-reload, resync editable table (0x0A171B32) and defer
// HDD persistence to HMI_menu via pb_state.save_req_from_worker (+0x38) — ZERO HDLMFD_Task race!
tst r7,r7
bt v6_rcp_done
bsr v6_p2_sync_pic
nop
mov.w v6_tr3_off_st,r1      // 0x4560
add r9,r1
mov #0x1,r0
mov.l r0,@(0x38,r1)         // pb_state.save_req_from_worker = 1

v6_rcp_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
v6_tr3_oflg:
.word 0x0601
v6_tr3_omod:
.word 0x01B6
v6_tr3_off_hflg:
.word 0x5D80
v6_tr3_off_sv:
.word 0x5D00
v6_tr3_off_lk:
.word 0x5D70
v6_tr3_off_pc:
.word 0x5380
v6_tr3_off_st:
.word 0x4560
.align 4
v6_tr3_rf_16k:
.long 0x00004000
v6_tr3_open_va:
.long 0x0933F560
v6_tr3_read_va:
.long 0x0933FA40
v6_tr3_write_va:
.long 0x0933FAA0
v6_tr3_close_va:
.long 0x0933F940
v6_tr3_pal_va:
.long 0x0C821DFC
v6_tr3_shc_self:
.long v6_tr3_shc_self
v6_tr3_hddp_va:
.long v6_tr3_hdd_cfg


// ===========================================================================
// Layer 2 Core Engine (defs/mfd-abi.toml ABI v2.0 = 0x00020000):
//   - Flat Plugin Host: FIFO install / LIFO restore / independent 20 ms tick
//     for MFD_UI (0x0A0AEC00 "MFUI"), MFD_LOG (0x0A0BEC00 "MFLG"),
//     and ECU_CTRL (0x0A0CEC00 "ECUC").
//   - MFDM-owned bound_scene & deferred save flush hook (0x09EFD214).
//   - MFDM-owned picker auto-number hook (0x091E7CF8).
//   - Direct Picker Action entry (pb_ext_api + 0x04) without picker_stage hack.
//   - Atomic A/B MFDLAY.A / MFDLAY.B persistence with CRC-32 + seq_num
//     (legacy fallback: MFDLAY.dat).
//   - Single unified quantized perf_redraw_hook (zero duplicate in MFD_LOG).
// ===========================================================================

// ---------------------------------------------------------------------------
// 1. v6_l2_post_apply(r4=runtime_delta, r5=heap_buf, r6=warm_flag)
// ---------------------------------------------------------------------------
.align 2
v6_l2_post_apply:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                   // runtime_delta
mov r5,r9                   // heap_buf
mov r6,r10                  // warm_flag (0=cold, 1=warm USB hot-reload)

// Initialize pb_state.bound_scene (+0x34) if 0 or cold, and publish abi_version (+0x3C)
mov.l v6_l2_off_st,r1
add r9,r1                   // r1 = pb_state
mov.l v6_l2_abi_v2,r0
mov.l r0,@(0x3c,r1)         // pb_state.abi_version = 0x00020000
tst r10,r10
bf v6_l2_pa_pub
mov.l v6_l2_cursc_va,r2
mov.l @r2,r0
cmp/pz r0
bt v6_l2_pa_sc_ok
neg r0,r0
v6_l2_pa_sc_ok:
tst r0,r0
bf v6_l2_pa_sc_st
mov #0x1,r0
v6_l2_pa_sc_st:
mov.l r0,@(0x34,r1)         // pb_state.bound_scene

v6_l2_pa_pub:
// Publish pb_ext_api @ heap_buf + 0x5240 (+0x00 save_mfdlay, +0x04 pkr_action, +0x0C boot_load)
mov.l v6_l2_off_ext,r1
add r9,r1
mov.l v6_l2_fn_svlay,r0
add r8,r0
mov.l r0,@(0x00,r1)
mov.l v6_l2_fn_pkact,r0
add r8,r0
mov.l r0,@(0x04,r1)
mov.l v6_l2_fn_btlay,r0
add r8,r0
mov.l r0,@(0x0C,r1)

// Hook 0x09EFD214 (gauge sheet OPEN -> v6_pb_sheet_open_hook)
mov.l v6_l2_h_sopen,r1
mov.l v6_l2_fn_sopen,r0
add r8,r0
mov.l r0,@r1

// Hook 0x091E7CF8 (Picker auto-number -> v6_pb_pkr_num_hook) + flush I/D-cache
mov.l v6_l2_h_pnum,r1
mov.l v6_l2_fn_pnum,r0
add r8,r0
mov.l r0,@r1
mov.l v6_l2_pnum_fl,r4      // 0x091E7CE0
mov #0x40,r5
mov.l v6_l2_csync,r1
jsr @r1
nop

// Install companion plugins in strict FIFO order (0: MFD_UI, 1: MFD_LOG, 2: ECU_CTRL)
mov r10,r4                  // r4 = warm_flag
bsr v6_l2_plugins_install
nop

lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// 2. v6_l2_restore_ext(r4=warm_flag)
//    LIFO unwind all plugins (ECU_CTRL -> MFD_LOG -> MFD_UI);
//    when warm_flag == 0, also restore 0x09EFD214 and 0x091E7CF8 to stock.
// ---------------------------------------------------------------------------
.align 2
v6_l2_restore_ext:
mov.l r8,@-r15
sts.l PR,@-r15
mov r4,r8                   // warm_flag
bsr v6_l2_plugins_restore
nop
tst r8,r8
bf v6_l2_re_done            // warm unwind: MFDM will re-install its own hooks immediately
mov.l v6_l2_h_sopen,r1
mov.l v6_l2_stk_sopen,r0    // 0x091E314C
mov.l r0,@r1
mov.l v6_l2_h_pnum,r1
mov.l v6_l2_stk_pnum,r0     // 0x091E7754
mov.l r0,@r1
mov.l v6_l2_pnum_fl,r4
mov #0x40,r5
mov.l v6_l2_csync,r1
jsr @r1
nop
v6_l2_re_done:
lds.l @r15+,PR
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// 3. Flat Plugin Registry Loops: install (FIFO), restore (LIFO), tick (FIFO)
//    Each entry in v6_l2_plug_tbl is { code_va, magic } (8 B x 5 entries).
// ---------------------------------------------------------------------------
.align 2
v6_l2_plugins_install:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                   // warm_flag
mova v6_l2_plug_tbl,r0
mov r0,r9
mov #0x5,r10
v6_l2_pi_lp:
mov.l @r9+,r1               // code_va
mov.l @r9+,r2               // expected magic
mov.l @(0x00,r1),r0
cmp/eq r2,r0
bf v6_l2_pi_nx
mov.l @(0x04,r1),r0
mov.l v6_l2_abi_v2,r3
cmp/eq r3,r0
bf v6_l2_pi_nx
mov.l @(0x08,r1),r0         // plugin->install(warm_flag)
tst r0,r0
bt v6_l2_pi_nx
mov r8,r4
jsr @r0
nop
v6_l2_pi_nx:
dt r10
bf v6_l2_pi_lp
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
v6_l2_plugins_restore:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8                   // warm_flag
mova v6_l2_plug_tbl,r0
add #0x20,r0                // start at entry 4 (CARPLAY -> MFD_MON -> ECU_CTRL -> MFD_LOG -> MFD_UI)
mov r0,r9
mov #0x5,r10
v6_l2_pr_lp:
mov.l @(0x00,r9),r1         // code_va
mov.l @(0x04,r9),r2         // expected magic
mov.l @(0x00,r1),r0
cmp/eq r2,r0
bf v6_l2_pr_nx
mov.l @(0x04,r1),r0
mov.l v6_l2_abi_v2,r3
cmp/eq r3,r0
bf v6_l2_pr_nx
mov.l @(0x0c,r1),r0         // plugin->restore(warm_flag)
tst r0,r0
bt v6_l2_pr_nx
mov r8,r4
jsr @r0
nop
v6_l2_pr_nx:
add #-0x08,r9
dt r10
bf v6_l2_pr_lp
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
v6_l2_plugins_tick:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
sts.l PR,@-r15
mov r4,r8                   // now_tick
mov r5,r11                  // MFS1
mova v6_l2_plug_tbl,r0
mov r0,r9
mov #0x5,r10
v6_l2_pt_lp:
mov.l @r9+,r1               // code_va
mov.l @r9+,r2               // expected magic
mov.l @(0x00,r1),r0
cmp/eq r2,r0
bf v6_l2_pt_nx
mov.l @(0x04,r1),r0
mov.l v6_l2_abi_v2,r3
cmp/eq r3,r0
bf v6_l2_pt_nx
mov.l @(0x10,r1),r0         // plugin->tick_20ms(now_tick, MFS1)
tst r0,r0
bt v6_l2_pt_nx
mov r8,r4
mov r11,r5
jsr @r0
nop
v6_l2_pt_nx:
dt r10
bf v6_l2_pt_lp
lds.l @r15+,PR
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
v6_l2_plug_tbl:
.long 0x0A0AEC00            // 0: MFD_UI
.long 0x4955464D            // "MFUI"
.long 0x0A0BEC00            // 1: MFD_LOG
.long 0x474C464D            // "MFLG"
.long 0x0A0CEC00            // 2: ECU_CTRL
.long 0x43554345            // "ECUC"
v6_l2_mon_va:
.long 0x0A0DEC00            // 3: MFD_MON
v6_l2_mon_mag:
.long 0x4E4F4D4D            // "MMON"
v6_l2_cp_va:
.long 0x0A0EEC00            // 4: CARPLAY
v6_l2_cp_mag:
.long 0x38305043            // "CP08"
v6_l2_abi_v2:
.long 0x00020000
v6_l2_off_st:
.long 0x00004560
v6_l2_off_ext:
.long 0x00005240
v6_l2_cursc_va:
.long 0x0A171788
v6_l2_fn_svlay:
.long v6_p2_sv_local
v6_l2_fn_pkact:
.long v6_pb_pkr_action
v6_l2_fn_btlay:
.long v6_pb_boot_load_layouts
v6_l2_h_sopen:
.long 0x09EFD214
v6_l2_fn_sopen:
.long v6_pb_sheet_open_hook
v6_l2_stk_sopen:
.long 0x091E314C
v6_l2_h_pnum:
.long 0x091E7CF8
v6_l2_fn_pnum:
.long v6_pb_pkr_num_hook
v6_l2_stk_pnum:
.long 0x091E7754
v6_l2_pnum_fl:
.long 0x091E7CE0
v6_l2_csync:
.long 0x092E2E40

// ---------------------------------------------------------------------------
// 4. MFDM-owned Gauge Sheet OPEN hook (0x09EFD214, stock 0x091E314C):
//    - Snapshots bound_scene into pb_state + 0x34 (standalone-safe!)
//    - Flushes deferred save_req_from_worker (+0x38) strictly on HMI_menu!
// ---------------------------------------------------------------------------
.align 2
v6_pb_sheet_open_hook:
mov.l v6_l2_h_rt_va,r1      // V6_RT_BASE (0x0ECCD630)
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt v6_l2_so_stk
mov.l v6_l2_h_st_off,r0
add r2,r0                   // r0 = pb_state
mov.l @(0x00,r0),r3         // active?
tst r3,r3
bt v6_l2_so_stk
mov.l v6_l2_h_cursc,r1
mov.l @r1,r3
cmp/pz r3
bt v6_l2_so_pos
neg r3,r3
v6_l2_so_pos:
tst r3,r3
bt v6_l2_so_chk_sv
mov.l r3,@(0x34,r0)         // pb_state.bound_scene = abs(cur_scene)
v6_l2_so_chk_sv:
mov.l @(0x38,r0),r3         // save_req_from_worker?
tst r3,r3
bt v6_l2_so_stk
// Worker deferred save is strictly for Bank 1 (MFDLAY.A/B): if Bank 2/3 is active, keep flag pending!
mov.l @(0x30,r0),r3         // ext_active_bank
tst r3,r3
bf v6_l2_so_stk
mov #0x0,r3
mov.l r3,@(0x38,r0)         // clear save_req_from_worker
mov.l r4,@-r15
mov.l r5,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
sts.l PR,@-r15
mov r2,r4                   // r4 = heap_buf
bsr v6_l2_save_mfdlay_ab
nop
lds.l @r15+,PR
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r5
mov.l @r15+,r4
v6_l2_so_stk:
mov.l v6_l2_h_stksop,r1     // 0x091E314C
jmp @r1
nop

// ---------------------------------------------------------------------------
// 5. MFDM-owned Picker auto-number hook (0x091E7CF8, stock 0x091E7754):
//    - Stages 0, 2 (Style), 3 (Context Menu): suppress auto-numbering completely.
//    - Stage 1 (Select Parameter): exclude trailing unnumbered tail rows
//      (-1 for "Empty (Clear Slot)" in 3-step mode, -4 in standalone mode)
//      so scrolling never numbers trailing action rows!
// ---------------------------------------------------------------------------
.align 2
v6_pb_pkr_num_hook:
mov.l v6_l2_h_rt_va,r1
mov.l @(0x10,r1),r2         // heap_buf
tst r2,r2
bt v6_l2_pn_stk
mov.l v6_l2_h_st_off,r0
add r2,r0                   // r0 = pb_state
mov.l @(0x04,r0),r1         // picker_stage
mov #0x1,r2
cmp/eq r2,r1                // stage 1 (Select Parameter)?
bf v6_l2_pn_skip            // stages 0, 2, 3 -> suppress!
mov.l @(0x28,r0),r1         // ext_pkr_open_cb != 0 -> 3-step mode
tst r1,r1
bf v6_l2_pn_3step
add #-0x4,r6                // standalone: exclude 4 trailing Page Actions
bra v6_l2_pn_chk
nop
v6_l2_pn_3step:
add #-0x1,r6                // 3-step: exclude trailing "Empty (Clear Slot)"
v6_l2_pn_chk:
cmp/pl r6                   // count > 0?
bf v6_l2_pn_skip
v6_l2_pn_stk:
mov.l v6_l2_h_stkpnm,r1     // 0x091E7754
jmp @r1
nop
v6_l2_pn_skip:
rts
mov #0x0,r0

// ---------------------------------------------------------------------------
// 6. Direct Picker Action Entry (published at pb_ext_api + 0x04):
//    int v6_pb_pkr_action(u32 action_uid = 0x101..0x104)
//    Executes Switch Layout / Rename Page / Reset Page directly WITHOUT
//    mutating pb_state.picker_stage!
// ---------------------------------------------------------------------------
.align 2
v6_pb_pkr_action:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r10                  // r10 = action_uid (0x101..0x104)
mov.l v6_l2_h_rt_va,r1
mov.l @(0x10,r1),r9         // r9 = heap_buf
tst r9,r9
bt v6_l2_pa_bail
mov.l v6_l2_h_st_off,r12
add r9,r12                  // r12 = pb_state
mov.l v6_l2_h_gsc,r1        // 0x091E76C8
jsr @r1
nop
mov r0,r11                  // r11 = scene (1..11)
mov.l v6_l2_h_gsl,r1        // 0x091E76FC
jsr @r1
nop
add #-0x1,r0
mov r0,r8                   // r8 = slot0 (0..6)
// Tail-jump via PIC into v6_p2_sel_s1_act (which pops PR, r12..r8 and returns 0!)
bsr v6_l2_pa_anc
nop
v6_l2_pa_anc:
sts PR,r1
mov.l v6_l2_pa_ref,r2
sub r2,r1
mov.l v6_l2_pa_dst,r0
add r1,r0
jmp @r0
nop
v6_l2_pa_bail:
mov #0x0,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// 6b. Synchronous HMI_menu Boot Layout Loader (published at pb_ext_api + 0x0C):
//     int v6_pb_boot_load_layouts(u32 dev4_confirmed = r4) -> r0:
//       0 = provisional page_defs (no file & dev4 not yet confirmed; hdd_loaded=0)
//       1 = loaded valid MFDLAY from HDD (hdd_loaded=1)
//       2 = confirmed page_defs (no file & dev4 confirmed; hdd_loaded=1)
//       3 = already loaded (hdd_loaded == 1 on entry, no-op)
// ---------------------------------------------------------------------------
.align 2
v6_pb_boot_load_layouts:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r8                   // r8 = dev4_confirmed
mov.l v6_l2_h_rt_va,r11     // 0x0ECCD630
mov.l @(0x00,r11),r12       // r12 = active_cfg
tst r12,r12
bt v6_l2_bl_nil
mov.l @(0x10,r11),r9        // r9 = heap_buf
tst r9,r9
bt v6_l2_bl_nil
mov.l v6_l2_bl_hld,r0       // 0x5D80
mov.b @(r0,r9),r0
tst r0,r0
bf v6_l2_bl_alr
mov.l v6_l2_bl_mfs1,r10     // 0x0ECCD560
bsr v6_l2_bl_anc
nop
v6_l2_bl_anc:
sts PR,r1
mov.l v6_l2_bl_ref,r2
sub r2,r1
mov.l v6_l2_bl_dst,r0
add r1,r0
mov r8,r4                   // dev4_confirmed
jsr @r0
nop
bra v6_l2_bl_ret
nop
v6_l2_bl_alr:
bra v6_l2_bl_ret
mov #0x3,r0                 // 3 = ALREADY_LOADED
v6_l2_bl_nil:
mov #0x0,r0
v6_l2_bl_ret:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
v6_l2_h_rt_va:
.long 0x0ECCD630
v6_l2_h_st_off:
.long 0x00004560
v6_l2_h_cursc:
.long 0x0A171788
v6_l2_h_stksop:
.long 0x091E314C
v6_l2_h_stkpnm:
.long 0x091E7754
v6_l2_h_gsc:
.long 0x091E76C8
v6_l2_h_gsl:
.long 0x091E76FC
v6_l2_pa_ref:
.long v6_l2_pa_anc
v6_l2_pa_dst:
.long v6_p2_sel_s1_act
v6_l2_bl_hld:
.long 0x00005D80
v6_l2_bl_mfs1:
.long 0x0ECCD560
v6_l2_bl_ref:
.long v6_l2_bl_anc
v6_l2_bl_dst:
.long v6_pb_init_layouts_ex

// ---------------------------------------------------------------------------
// 7. Atomic A/B MFDLAY.A / MFDLAY.B Loader & Saver (with CRC-32 + seq_num)
//    v6_l2_load_mfdlay_ab(r4=heap_buf, r5=MFS1) -> r0 = loaded ver (0/1/2)
//    Validates BOTH .A and .B, picks highest seq_num (+0x0C), saves mfdlay_seq
//    at heap_buf + 0x5248, and falls back to legacy MFDLAY.dat.
// ---------------------------------------------------------------------------
.align 2
v6_l2_load_mfdlay_ab:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r4,r9                   // heap_buf
mov r5,r10                  // MFS1
mov #0x0,r11                // valid_a (ver 0/1/2)
mov #0x0,r12                // seq_a
mov #0x0,r13                // valid_b (ver 0/1/2)
mov #0x0,r14                // seq_b

// 1) Probe MFDLAY.A
mova v6_l2_p_laya,r0
mov r0,r4
bsr v6_l2_read_one_lay
nop
mov r0,r11                  // ver_a (0 if invalid)
mov r1,r12                  // seq_a

// 2) Probe MFDLAY.B
mova v6_l2_p_layb,r0
mov r0,r4
bsr v6_l2_read_one_lay
nop
mov r0,r13                  // ver_b
mov r1,r14                  // seq_b

// Pick winning A/B slot: if valid_b && (!valid_a || (s32)(seq_b - seq_a) > 0) -> B is already in io_buf!
tst r13,r13
bt v6_l2_ab_chk_a
tst r11,r11
bt v6_l2_ab_use_b
mov r14,r0
sub r12,r0
cmp/pl r0                   // (s32)(seq_b - seq_a) > 0? (wrap-safe)
bf v6_l2_ab_use_a
v6_l2_ab_use_b:
mov r13,r8                  // winner ver = ver_b
mov r14,r1                  // winner seq = seq_b
bra v6_l2_ab_store_seq
nop

v6_l2_ab_chk_a:
tst r11,r11
bt v6_l2_ab_legacy
v6_l2_ab_use_a:
// Re-read MFDLAY.A into io_buf (since probing .B overwrote io_buf)
mova v6_l2_p_laya,r0
mov r0,r4
bsr v6_l2_read_one_lay
nop
mov r0,r8                   // winner ver = ver_a
mov r1,r1                   // winner seq = seq_a
bra v6_l2_ab_store_seq
nop

v6_l2_ab_legacy:
// Legacy fallback: MFDLAY.dat (mfdlay_seq = 0)
mova v6_l2_p_layd,r0
mov r0,r4
bsr v6_l2_read_one_lay
nop
mov r0,r8                   // ver (0, 1, or 2)
mov #0x0,r1                 // legacy seq = 0

v6_l2_ab_store_seq:
mov.l v6_l2_io_ext_off,r2   // 0x5240
add r9,r2
mov.l r1,@(0x08,r2)         // pb_ext_api.mfdlay_seq = winner_seq
mov r8,r0                   // return loaded ver (0/1/2)
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// Helper: v6_l2_read_one_lay(r4=path, r9=heap_buf, r10=MFS1)
// Reads into heap_buf + 0x6000, validates magic, version, size & CRC-32.
// Returns r0 = ver (0=invalid, 1=v1, 2=v2), r1 = seq_num. Preserves r9..r14.
.align 2
v6_l2_read_one_lay:
mov.l r8,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov #0x0,r5
mov #0x0,r6
mov.l @(0x18,r10),r1        // MFS1->open
jsr @r1
nop
mov r0,r8                   // fd
cmp/pz r8
bf v6_l2_rol_fail
mov.l v6_l2_io_buf_off,r13
add r9,r13                  // r13 = io_buf (heap_buf + 0x6000)
mov r8,r4
mov r13,r5
mov.l v6_l2_io_v2_sz,r6     // 644
mov.l @(0x1c,r10),r1        // MFS1->read
jsr @r1
nop
mov r0,r14                  // bytes_read
mov r8,r4
mov.l @(0x20,r10),r1        // MFS1->close
jsr @r1
nop
// Validate magic ("MFDL")
mov.l @(0x00,r13),r0
mov.l v6_l2_io_mag,r1
cmp/eq r1,r0
bf v6_l2_rol_fail
v6_l2_rol_mag_ok:
mov.l @(0x04,r13),r0        // version (1=legacy v1, 2=legacy v2, 3=A/B v3 w/ seq_num in CRC!)
cmp/eq #0x3,r0
bt v6_l2_rol_v3
cmp/eq #0x2,r0
bt v6_l2_rol_v2
cmp/eq #0x1,r0
bf v6_l2_rol_fail
mov.l v6_l2_io_v1_sz,r1
cmp/eq r1,r14
bf v6_l2_rol_fail
mov r13,r5
add #0x10,r5
mov.l v6_l2_io_v1_bsz,r6    // 388
bra v6_l2_rol_crc
mov #0x1,r8                 // ver = 1
v6_l2_rol_v2:
mov.l v6_l2_io_v2_sz,r1
cmp/eq r1,r14
bf v6_l2_rol_fail
mov r13,r5
add #0x10,r5
mov.l v6_l2_io_v2_bsz,r6    // 628 (legacy v2: body [0x10..0x284))
bra v6_l2_rol_crc
mov #0x2,r8                 // return 2 (v2+ body layout)
v6_l2_rol_v3:
mov.l v6_l2_io_v2_sz,r1
cmp/eq r1,r14
bf v6_l2_rol_fail
mov r13,r5
add #0x0c,r5                // v3: CRC covers [0x0C..0x284) = seq_num + body (632 B)!
mov.l v6_l2_io_v3_bsz,r6    // 632
mov #0x2,r8                 // return 2 (same body layout as v2)
v6_l2_rol_crc:
mov #0x0,r4
mov.l @(0x24,r10),r1        // MFS1->crc32
jsr @r1
nop
mov.l @(0x08,r13),r1
cmp/eq r1,r0
bf v6_l2_rol_fail
mov r8,r0                   // r0 = ver (1 or 2)
mov.l @(0x0c,r13),r1        // r1 = seq_num
bra v6_l2_rol_ret
nop
v6_l2_rol_fail:
mov #0x0,r0
mov #0x0,r1
v6_l2_rol_ret:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
rts
mov.l @r15+,r8

// ---------------------------------------------------------------------------
// 8. Atomic A/B MFDLAY.A / MFDLAY.B Saver (SINGLE serializer for Bank 1!)
//    v6_l2_save_mfdlay_ab(r4=heap_buf)
// ---------------------------------------------------------------------------
.align 2
v6_l2_save_mfdlay_ab:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15
mov r4,r9                   // heap_buf

// Compute next_seq = pb_ext_api.mfdlay_seq + 1 in r12
mov.l v6_l2_io_ext_off,r1
add r9,r1
mov.l @(0x08,r1),r12
add #0x1,r12

mov.l v6_l2_io_buf_off,r13
add r9,r13                  // r13 = io_buf (644 B)
mov.l v6_l2_io_mag,r0       // "MFDL"
mov.l r0,@(0x00,r13)
mov #0x3,r0                 // version = 3 (A/B with seq_num covered by CRC-32)
mov.l r0,@(0x04,r13)
mov.l r12,@(0x0c,r13)       // seq_num = next_seq

// Copy 77 u32 palettes (0x0C821DFC -> io_buf + 0x10)
mov.l v6_l2_io_pal_va,r1
mov r13,r2
add #0x10,r2
mov #0x4d,r3                // 77
v6_l2_sv_pal:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_l2_sv_pal

// Copy 77 u8 slot_view (heap_buf + 0x5D00) + 3 zero pad
mov.l v6_l2_io_sv_off,r1
add r9,r1
mov #0x4d,r3
v6_l2_sv_vw:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf v6_l2_sv_vw
mov #0x0,r0
mov.b r0,@r2
add #0x1,r2
mov.b r0,@r2
add #0x1,r2
mov.b r0,@r2
add #0x1,r2

// Copy 220 B custom_titles[11][20] (55 words) + 20 B zero pad (5 words)
mov.l v6_l2_io_ct_off,r1
add r9,r1
mov #0x37,r3
v6_l2_sv_ct:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_l2_sv_ct
mov #0x0,r0
mov #0x5,r3
v6_l2_sv_pad:
mov.l r0,@r2
add #0x4,r2
dt r3
bf v6_l2_sv_pad

// Compute CRC-32 over [0x0C..0x284) (632 B = seq_num + body)
mov #0x0,r4
mov r13,r5
add #0x0c,r5
mov.l v6_l2_io_v3_bsz,r6
mov.l v6_l2_io_crc_va,r1
jsr @r1
nop
mov.l r0,@(0x08,r13)

// Ensure /dev4/USER/MFD and /dev4/USER/MFD/MTR directories exist
mova v6_l2_p_dir1,r0
mov r0,r4
mov.w v6_l2_io_dmod,r5      // 0x1FF
mov.l v6_l2_io_mkd_va,r1    // 0x09354F80
jsr @r1
nop
mova v6_l2_p_dir2,r0
mov r0,r4
mov.w v6_l2_io_dmod,r5
mov.l v6_l2_io_mkd_va,r1
jsr @r1
nop

// Choose alternating slot: (next_seq & 1) == 0 -> MFDLAY.A, else MFDLAY.B
mov r12,r0
tst #0x1,r0
bf v6_l2_sv_use_b
mova v6_l2_p_laya,r0
bra v6_l2_sv_open
mov r0,r4
v6_l2_sv_use_b:
mova v6_l2_p_layb,r0
mov r0,r4
v6_l2_sv_open:
mov.w v6_l2_io_oflg,r5      // 0x0601 (O_WRONLY|O_CREAT|O_TRUNC)
mov.w v6_l2_io_omod,r6      // 0x01B6
mov.l v6_l2_io_opn_va,r1
jsr @r1
nop
mov r0,r8                   // fd
cmp/pz r8
bf v6_l2_sv_done
mov r8,r4
mov r13,r5
mov.l v6_l2_io_v2_sz,r6     // 644
mov.l v6_l2_io_wr_va,r1
jsr @r1
nop
mov.l r0,@-r15              // save write_rc
mov r8,r4
mov.l v6_l2_io_cl_va,r1
jsr @r1
nop
mov.l @r15+,r0              // write_rc
mov.l v6_l2_io_v2_sz,r1
cmp/eq r1,r0                // commit mfdlay_seq ONLY on verified full 644 B write!
bf v6_l2_sv_done
mov.l v6_l2_io_ext_off,r1
add r9,r1
mov.l r12,@(0x08,r1)

v6_l2_sv_done:
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 2
v6_l2_io_oflg:
.word 0x0601
v6_l2_io_omod:
.word 0x01B6
v6_l2_io_dmod:
.word 0x01FF
.align 4
v6_l2_io_ext_off:
.long 0x00005240
v6_l2_io_buf_off:
.long 0x00006000
v6_l2_io_sv_off:
.long 0x00005D00
v6_l2_io_ct_off:
.long 0x00005DA0
v6_l2_io_pal_va:
.long 0x0C821DFC
v6_l2_io_mag:
.long 0x4C44464D            // "MFDL"
v6_l2_io_v1_sz:
.long 0x00000194            // 404
v6_l2_io_v1_bsz:
.long 0x00000184            // 388
v6_l2_io_v2_sz:
.long 0x00000284            // 644
v6_l2_io_v2_bsz:
.long 0x00000274            // 628 (legacy v2)
v6_l2_io_v3_bsz:
.long 0x00000278            // 632 (v3: seq_num + body)
v6_l2_io_crc_va:
.long 0x0905D4E0
v6_l2_io_opn_va:
.long 0x0933F560
v6_l2_io_wr_va:
.long 0x0933FAA0
v6_l2_io_cl_va:
.long 0x0933F940
v6_l2_io_mkd_va:
.long 0x09354F80
.align 4
v6_l2_p_dir1:
// "/dev4/USER/MFD"
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x00,0x00
.align 4
v6_l2_p_dir2:
// "/dev4/USER/MFD/MTR"
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x2f,0x4d
.byte 0x54,0x52,0x00,0x00
.align 4
v6_l2_p_laya:
// "/dev4/USER/MFD/MTR/MFDLAY.A"
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x2f,0x4d
.byte 0x54,0x52,0x2f,0x4d,0x46,0x44,0x4c,0x41,0x59,0x2e,0x41,0x00
.align 4
v6_l2_p_layb:
// "/dev4/USER/MFD/MTR/MFDLAY.B"
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x2f,0x4d
.byte 0x54,0x52,0x2f,0x4d,0x46,0x44,0x4c,0x41,0x59,0x2e,0x42,0x00
.align 4
v6_l2_p_layd:
// "/dev4/USER/MFD/MTR/MFDLAY.dat"
.byte 0x2f,0x64,0x65,0x76,0x34,0x2f,0x55,0x53,0x45,0x52,0x2f,0x4d,0x46,0x44,0x2f,0x4d
.byte 0x54,0x52,0x2f,0x4d,0x46,0x44,0x4c,0x41,0x59,0x2e,0x64,0x61,0x74,0x00,0x00,0x00

// ---------------------------------------------------------------------------
// 9. Unified Quantized Performance Redraw Hook (0x091E3C28)
//    - Single owner in MFDM (zero duplicate in MFD_LOG!)
//    - Uses MFDM-owned pb_state.bound_scene (fallback abs(cur_scene))
//    - cid 25 queries MFD_LOG ctrl_cmd(8) for Accel hash (zero private BSS!)
//    - cid 26/27 ALWAYS use stock Lap Timer state (0x091E8228)
// ---------------------------------------------------------------------------
.align 2
v6_l2_perf_redraw_hook:
sts.l PR,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
mov r4,r8                   // r8 = widget

mov.l v6_pr2_rt_base,r1     // V6_RT_BASE (0x0ECCD630)
mov.l @(0x10,r1),r14        // r14 = heap_buf
tst r14,r14
bt v6_pr2_draw_near

// Find slot index s (0..6) in 0x0C821DB0 (stride 12)
mov.l v6_pr2_wtbl,r1
mov #0x0,r9
v6_pr2_find_sl:
mov.l @r1,r0
cmp/eq r8,r0
bt v6_pr2_sl_ok
add #0x0c,r1
add #0x1,r9
mov #0x7,r0
cmp/hs r0,r9
bf v6_pr2_find_sl
v6_pr2_draw_near:
bra v6_pr2_do_draw
nop

v6_pr2_sl_ok:
// Read MFDM-owned pb_state.bound_scene (fallback abs(cur_scene))
mov.l v6_pr2_off_st,r1
add r14,r1
mov.l @(0x34,r1),r10
tst r10,r10
bf v6_pr2_sc_ok
mov.l v6_pr2_sc_va,r1
mov.l @r1,r10
cmp/pz r10
bt v6_pr2_sc_ok
neg r10,r10
v6_pr2_sc_ok:
cmp/pl r10
bf v6_pr2_draw_near
mov #0x10,r0
cmp/gt r0,r10
bt v6_pr2_draw_near

// r11 = &perf_cache (heap_buf + 0x5380)
mov.l v6_pr2_off_pc,r11
add r14,r11
mov.l @(0x00,r11),r0        // last_scene
cmp/eq r10,r0
bf v6_pr2_inv_all
mov.l @(0x04,r11),r0        // dirty_all
tst r0,r0
bt v6_pr2_chk_slot

v6_pr2_inv_all:
mov.l r10,@(0x00,r11)
mov #0x0,r0
mov.l r0,@(0x04,r11)
mov r11,r1
add #0x10,r1
mov #0x7,r2
v6_pr2_clr_lp:
mov.l r0,@r1
add #0x10,r1
dt r2
bf v6_pr2_clr_lp

v6_pr2_chk_slot:
mov r8,r4
mov #0x0,r5
mov.l v6_pr2_gprop,r1
jsr @r1
nop
mov r0,r12                  // r12 = cid
mov r8,r4
mov #0x1,r5
mov.l v6_pr2_gprop,r1
jsr @r1
nop
extu.w r0,r0
mov r12,r1                  // r1 = cid
shll16 r12
or r0,r12                   // r12 = (cid << 16) | flags

// Always redraw Clock (24) — already throttled to 5 Hz by div=10
mov #0x18,r0
cmp/eq r0,r1
bt v6_pr2_draw_mid

// Conditional Stopwatch / Accel Timer (cid 25) vs Stock Lap Timer (cid 26, 27)
mov #0x19,r0
cmp/eq r0,r1
bt v6_pr2_sw25_jmp
mov #0x1a,r0
cmp/eq r0,r1
bt v6_pr2_swst_jmp
mov #0x1b,r0
cmp/eq r0,r1
bt v6_pr2_swst_jmp
bra v6_pr2_non_sw
nop

v6_pr2_draw_mid:
bra v6_pr2_do_draw
nop
v6_pr2_sw25_jmp:
bra v6_pr2_sw_cid25
nop
v6_pr2_swst_jmp:
bra v6_pr2_sw_stock_load
nop

v6_pr2_non_sw:
mov r10,r2
add #-0x1,r2
mov r2,r3
shll2 r2
shll r2                     // (sc-1)*8
sub r3,r2                   // (sc-1)*7
add r9,r2                   // + s
mov.l v6_pr2_off_sv,r3
add r14,r3
mov r2,r0
mov.b @(r0,r3),r0
extu.b r0,r2                // r2 = view (0..6)

mov.l v6_pr2_off_lk,r3
add r14,r3
mov r10,r0
add #-0x1,r0
mov.b @(r0,r3),r0
extu.b r0,r6                // r6 = layout_kind

// Case A/B: Big-slot (s==0 && lk==0) VIEW_GRAPH (4) or VIEW_ECO_BAR (3)
tst r9,r9
bf v6_pr2_not_big_hist
tst r6,r6
bf v6_pr2_not_big_hist
mov #0x4,r0
cmp/eq r0,r2
bt v6_pr2_use_dg
mov #0x3,r0
cmp/eq r0,r2
bt v6_pr2_use_eh
bra v6_pr2_not_big_hist
nop
v6_pr2_use_dg:
mov.l v6_pr2_off_dgt,r3
add r14,r3
mov.l @r3,r13
bra v6_pr2_cmp_jmp
nop
v6_pr2_use_eh:
mov.l v6_pr2_off_eht,r3
add r14,r3
mov.l @r3,r13
bra v6_pr2_cmp_jmp
nop

v6_pr2_not_big_hist:
// Case C: G-force ring channels (cid 15..19)
mov #0x0f,r0
cmp/hs r0,r1
bf v6_pr2_not_gf
mov #0x13,r0
cmp/hi r0,r1
bt v6_pr2_not_gf
tst r2,r2
bt v6_pr2_gf_tick
mov #0x5,r0
cmp/eq r0,r2
bt v6_pr2_gf_tick
mov.l v6_pr2_val_off,r0
mov.l @(r0,r8),r3
tst r3,r3
bt v6_pr2_draw_mid
mov.l @r3,r13
bra v6_pr2_cmp_jmp
nop
v6_pr2_gf_tick:
mov r1,r3
add #-0x0f,r3
shll2 r3
mov.l v6_pr2_rticks,r2
add r2,r3
mov.l @r3,r13
v6_pr2_cmp_jmp:
bra v6_pr2_compare
nop

v6_pr2_not_gf:
mov.l v6_pr2_val_off,r0
mov.l @(r0,r8),r4           // raw val

// Case D: Speed (cid 8) in VIEW_AUTO (0) or VIEW_NUMERIC (2) -> quantize 0.50 km/h
mov #0x08,r0
cmp/eq r0,r1
bf v6_pr2_not_spd
tst r2,r2
bt v6_pr2_q_spd
mov #0x2,r0
cmp/eq r0,r2
bf v6_pr2_not_spd
v6_pr2_q_spd:
mov r12,r0
tst #0x1,r0
bf v6_pr2_tok_inv
mov #0x32,r5
bsr v6_l2_udiv32
nop
mov r0,r13
bra v6_pr2_cmp_jmp
nop

v6_pr2_tok_inv:
mov #-0x1,r13
bra v6_pr2_cmp_jmp
nop

v6_pr2_not_spd:
// Case E: Small VIEW_ECO_BAR (3 -> 0..10) or VIEW_TORQUE_BAR (6 -> 0..50)
mov #0x3,r0
cmp/eq r0,r2
bt v6_pr2_q_eco
mov #0x6,r0
cmp/eq r0,r2
bt v6_pr2_q_trq
bra v6_pr2_chk_dial
nop
v6_pr2_q_eco:
mov #0x0a,r7
bra v6_pr2_q_bar_go
nop
v6_pr2_q_trq:
mov #0x32,r7
v6_pr2_q_bar_go:
mov r12,r0
tst #0x1,r0
bf v6_pr2_tok_inv
mov r1,r5                   // cid
mov r14,r6                  // heap_buf
mov #0x0,r0                 // want_warn = 0
bsr v6_l2_perf_quant
nop
mov r0,r13
bra v6_pr2_compare
nop

v6_pr2_chk_dial:
// Case F: Analog Dial — VIEW_DIAL (1) OR stock dial (view == 0 && cid in {2..7,9,11,13,22})
mov #0x1,r0
cmp/eq r0,r2
bt v6_pr2_is_dial
tst r2,r2
bf v6_pr2_scalar_val
mov #0x18,r0
cmp/hs r0,r1
bt v6_pr2_scalar_val
mov #0x1,r0
shld r1,r0
mov.l v6_pr2_dial_msk,r3
tst r3,r0
bt v6_pr2_scalar_val

v6_pr2_is_dial:
tst r6,r6                   // lk == 0 (Big 1+2)? no stagger
bt v6_pr2_dial_quant
mov r9,r3
shll2 r3
shll2 r3
add #0x10,r3
add r11,r3
mov.l @(0x00,r3),r0
cmp/eq r8,r0
bf v6_pr2_dial_quant
mov.l v6_pr2_tick_va,r3
mov.l @r3,r0
mov r0,r3
and #0x3f,r0
cmp/eq r9,r0
bt v6_pr2_dial_quant
mov r3,r0
xor r9,r0
tst #0x1,r0
bf v6_pr2_skip_near

v6_pr2_dial_quant:
mov r12,r0
tst #0x1,r0
bf v6_pr2_tok_inv
mov #0x64,r7                // 100 steps (Small)
tst r9,r9
bf v6_pr2_dq_call
tst r6,r6
bf v6_pr2_dq_call
add r7,r7                   // 200 steps (Big)
v6_pr2_dq_call:
mov r1,r5
mov r14,r6
mov #0x1,r0                 // want_warn = 1
bsr v6_l2_perf_quant
nop
mov r0,r13
bra v6_pr2_compare
nop

v6_pr2_skip_near:
bra v6_pr2_skip
nop

v6_pr2_scalar_val:
// B2: Rate-limit Tables (cid 60..63) & VIEW_NUMERIC (view == 2) to 12.5 Hz (every 4 ticks, staggered by slot)
//     while keeping first paint (cache.widget != widget), dirty_all, and 64-tick forced refresh instant!
mov #0x2,r0
cmp/eq r0,r2                // VIEW_NUMERIC?
bt v6_pr2_sc_stgr
mov #0x3C,r0                // 60
cmp/hs r0,r1
bf v6_pr2_sc_go
mov #0x40,r0                // 64
cmp/hs r0,r1
bt v6_pr2_sc_go
v6_pr2_sc_stgr:
mov r9,r3
shll2 r3
shll2 r3
add #0x10,r3
add r11,r3
mov.l @(0x00,r3),r0         // cache[slot].widget
cmp/eq r8,r0                // first paint / page switch / dirty_all? -> NEVER skip!
bf v6_pr2_sc_go
mov.l v6_pr2_tick_va,r3
mov.l @r3,r0
mov r0,r3
and #0x3f,r0
cmp/eq r9,r0                // 64-tick forced refresh -> NEVER skip!
bt v6_pr2_sc_go
mov r3,r0
and #0x03,r0                // tick & 3
mov r0,r3
mov r9,r0
and #0x03,r0                // slot & 3
cmp/eq r3,r0
bf v6_pr2_skip_near
v6_pr2_sc_go:
mov r4,r13
bra v6_pr2_compare
nop

// --- cid 25: Check MFD_LOG ctrl_cmd(8) for Accel Timer mode; fallback stock Lap Timer ---
v6_pr2_sw_cid25:
mov.l v6_pr2_val_off,r0
mov.l @(r0,r8),r4           // raw widget val
mov.l v6_pr2_mlog_va,r1     // 0x0A0BEC00
mov.l @(0x00,r1),r0
mov.l v6_pr2_mlog_mag,r2    // "MFLG"
cmp/eq r2,r0
bf v6_pr2_sw_stock
mov.l @(0x04,r1),r0
mov.l v6_pr2_abi_v2,r2
cmp/eq r2,r0
bf v6_pr2_sw_stock
mov.l @(0x14,r1),r1         // ctrl_cmd
tst r1,r1
bt v6_pr2_sw_stock
mov.l r4,@-r15
mov #0x8,r4                 // LOG_CMD_GET_ACCEL_HASH = 8
mov #0x0,r5
mov #0x0,r6
jsr @r1
nop
mov.l @r15+,r4              // restore raw val
// Bit 30 (0x40000000): accel_mode active; Bit 31 (0x80000000): running!
mov.l v6_pr2_b30_msk,r1
tst r1,r0
bt v6_pr2_sw_stock
cmp/pz r0                   // bit 31 set (negative)? -> running!
bf v6_pr2_sw_run
mov r0,r13
xor r4,r13
bra v6_pr2_compare
nop

v6_pr2_sw_stock_load:
mov.l v6_pr2_val_off,r0
mov.l @(r0,r8),r4
v6_pr2_sw_stock:
mov.l r4,@-r15
mov.l v6_pr2_swst_fn,r1     // 0x091E8228
jsr @r1
nop
mov.l @r15+,r4
mov #0x0a,r1
cmp/eq r1,r0
bt v6_pr2_sw_run
mov.l v6_pr2_swbf_va,r1     // 0x0C82279C
mov.l @r1,r13
xor r4,r13
bra v6_pr2_compare
nop

v6_pr2_sw_run:
mov r9,r3
shll2 r3
shll2 r3
add #0x10,r3
add r11,r3
mov.l @(0x00,r3),r0
cmp/eq r8,r0
bf v6_pr2_sw_run_now
mov.l v6_pr2_tick_va,r1
mov.l @r1,r0
tst #0x1,r0
bf v6_pr2_skip
v6_pr2_sw_run_now:
mov.l v6_pr2_tick_va,r1
mov.l @r1,r13

v6_pr2_compare:
mov r9,r3
shll2 r3
shll2 r3
add #0x10,r3
add r11,r3
mov.l v6_pr2_tick_va,r1
mov.l @r1,r0
and #0x3f,r0
cmp/eq r9,r0
bt v6_pr2_update
mov.l @(0x00,r3),r0
cmp/eq r8,r0
bf v6_pr2_update
mov.l @(0x04,r3),r0
cmp/eq r12,r0
bf v6_pr2_update
mov.l @(0x08,r3),r0
cmp/eq r13,r0
bt v6_pr2_skip

v6_pr2_update:
mov.l r8,@(0x00,r3)
mov.l r12,@(0x04,r3)
mov.l r13,@(0x08,r3)

v6_pr2_do_draw:
mov r8,r4
mov.l v6_pr2_stk_rdr,r1
jsr @r1
nop

v6_pr2_skip:
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

.align 4
v6_pr2_rt_base:
.long 0x0ECCD630
v6_pr2_wtbl:
.long 0x0C821DB0
v6_pr2_off_st:
.long 0x00004560
v6_pr2_sc_va:
.long 0x0A171788
v6_pr2_off_pc:
.long 0x00005380
v6_pr2_gprop:
.long 0x08A9BA9C
v6_pr2_off_sv:
.long 0x00005D00
v6_pr2_off_lk:
.long 0x00005D70
v6_pr2_off_dgt:
.long 0x00004E4C
v6_pr2_off_eht:
.long 0x000051A8
v6_pr2_rticks:
.long 0x0ECCDAF8
v6_pr2_val_off:
.long 0x00000098
v6_pr2_tick_va:
.long 0x0A170874
v6_pr2_stk_rdr:
.long 0x08A9A59C
v6_pr2_dial_msk:
.long 0x00402AFC
v6_pr2_mlog_va:
.long 0x0A0BEC00
v6_pr2_mlog_mag:
.long 0x474C464D            // "MFLG"
v6_pr2_abi_v2:
.long 0x00020000
v6_pr2_b30_msk:
.long 0x40000000
v6_pr2_swst_fn:
.long 0x091E8228
v6_pr2_swbf_va:
.long 0x0C82279C

// ---------------------------------------------------------------------------
// 10. Zero-FPU Visual Quantizer (v6_l2_perf_quant) + v6_l2_udiv32
// ---------------------------------------------------------------------------
.align 2
v6_l2_perf_quant:
sts.l PR,@-r15
mov.l r8,@-r15
mov r0,r8                   // want_warn
mov #0x40,r0
cmp/hs r0,r5
bt v6_pq_raw
mov r5,r2
shll2 r2
shll2 r2
shll r2
mov.l v6_pq_vm_off,r0
add r6,r0
add r0,r2
mov.b @(0x00,r2),r0
extu.b r0,r0
cmp/eq r5,r0
bf v6_pq_raw
mov.b @(0x03,r2),r0
extu.b r0,r3
tst #0x04,r0
bf v6_pq_raw
tst #0x08,r0
bt v6_pq_disp_ok
mov.l r2,@-r15
mov.l r3,@-r15
mov.l r7,@-r15
mov #0x0,r6
cmp/pz r4
bt v6_pq_sp_pos
mov #0x1,r6
neg r4,r4
v6_pq_sp_pos:
add #0x32,r4
mov #0x64,r5
bsr v6_l2_udiv32
nop
tst r6,r6
bt v6_pq_sp_done
neg r0,r0
v6_pq_sp_done:
mov r0,r4
mov.l @r15+,r7
mov.l @r15+,r3
mov.l @r15+,r2

v6_pq_disp_ok:
mov.l @(0x08,r2),r5
mov.l @(0x0c,r2),r6
cmp/gt r5,r6
bf v6_pq_raw
mov r4,r1
cmp/ge r5,r4
bt v6_pq_chk_hi
mov #0x0,r0
bra v6_pq_warn
nop
v6_pq_chk_hi:
cmp/ge r6,r4
bf v6_pq_div_go
mov r7,r0
bra v6_pq_warn
nop
v6_pq_div_go:
sub r5,r6
sub r5,r4
dmulu.l r4,r7
mov.l r1,@-r15
sts MACH,r1
sts MACL,r0
mov #0x20,r5
v6_pq_div_lp:
shll r0
rotcl r1
bt v6_pq_div_sub
cmp/hs r6,r1
bf v6_pq_div_nxt
v6_pq_div_sub:
sub r6,r1
add #0x1,r0
v6_pq_div_nxt:
dt r5
bf v6_pq_div_lp
mov.l @r15+,r1

v6_pq_warn:
tst r8,r8
bt v6_pq_ret
shll r0
mov r0,r4
mov r3,r0
tst #0x01,r0
bt v6_pq_whi
mov.l @(0x10,r2),r5
cmp/gt r5,r1
bt v6_pq_whi
mov r4,r0
or #0x01,r0
bra v6_pq_ret
nop
v6_pq_whi:
mov r3,r0
tst #0x02,r0
bt v6_pq_w_done
mov.l @(0x14,r2),r5
cmp/ge r5,r1
bf v6_pq_w_done
mov r4,r0
or #0x01,r0
bra v6_pq_ret
nop
v6_pq_w_done:
mov r4,r0
bra v6_pq_ret
nop
v6_pq_raw:
mov r4,r0
v6_pq_ret:
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

// Unsigned 32-bit divide: r0 = r4 / r5 (0 if r5 == 0). Clobbers r0, r1, r2, r3.
.align 2
v6_l2_udiv32:
tst r5,r5
bt v6_ud_zero
mov r4,r0
mov #0x0,r1
mov #0x20,r2
v6_ud_lp:
shll r0
rotcl r1
cmp/hs r5,r1
bf v6_ud_nx
sub r5,r1
add #0x1,r0
v6_ud_nx:
dt r2
bf v6_ud_lp
rts
nop
v6_ud_zero:
rts
mov #0x0,r0

.align 4
v6_pq_vm_off:
.long 0x00004640
