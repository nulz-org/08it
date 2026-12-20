// Embedded cold-boot autoload wrapper + USB PLD/eject hooks + per-dial digital
// readout formatter + Stage 2 custom slot hooks for X2J92044 APP.BIN (v6).
//
// Placed at 0x098D4700 in the unused aligned tail of the byte-packed Option A
// Compact string pool (0x098D4700..0x098D922E, 19246 bytes available), alongside
// embedded copies of:
//   - MFD1    (stage-1 core, 1406 bytes padded to 1408) at 0x098D4D00
//   - MFDM-v6 (MFM1 unified custom config runtime)      at 0x098D5280
//   - MFDC    (compiled default config.bin)             immediately after MFDM-v6
//
// Size and address literals for MFDM-v6 and MFDC are patched dynamically by
// tools/app_mfd_persistent_bundle.py during APP0001 composition.
//
// On the first 20 ms HDLMFD_Task worker tick after HDLMFD_Init completes
// (control.magic == "MFD1", control.ready == 1, control.stage1_entry == 0),
// this wrapper:
//   1. Sets control.ready = 2 (single-shot guard against error retry loops).
//   2. Copies embedded MFD1 into 0x0ECCDF90 and flushes instruction cache.
//   3. Calls stage1_entry(0, 0x0ECCD510) to initialize the MFS1 service table.
//   4. Allocates 65536 bytes via OSM_malloc, copies embedded MFDM-v6, flushes
//      instruction cache, and invokes MFDM-v6 prepare (event 0) using a temporary
//      stack copy of MFS1 whose open/read/close/usb_eligibility pointers stream
//      the embedded MFDC blob directly from RAM.
//   5. Publishes the prepared module as pending and sets stage1_entry so the
//      immediately following tail-jump into stage0 descriptor_worker_wrapper
//      activates MFDM-v6 and registers its preloaded CAN IDs in the same tick.
//
// Subsequent ticks take an 8-instruction fast path straight to stage0
// descriptor_worker_wrapper. USB hot-reload of /x/MFDM and
// /x/MFD/config.toml and /x/MFD/config.bin continues to work live in RAM.

.org 0x098D4700
boot_worker_wrapper:
mov.l control_block_va,r1
mov.l @r1,r0
mov.l mfd1_magic,r2
cmp/eq r2,r0
bf fast_tail_jump
mov.l @(0x8,r1),r0
cmp/eq #0x1,r0
bf fast_tail_jump
mov.l @(0xc,r1),r0
tst r0,r0
bt embedded_autoload
fast_tail_jump:
mov.l stage0_worker_va,r1
jmp @r1
nop

embedded_autoload:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r1,r8
mov #0x2,r0
mov.l r0,@(0x8,r8)

// Copy embedded MFD1 (1408 bytes = 352 u32 words) to 0x0ECCDF90.
mov.l embedded_mfd1_va,r1
mov.l stage1_buf_va,r2
mov.l mfd1_word_count,r3
copy_mfd1_loop:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf copy_mfd1_loop

// Flush cache for stage-1 code payload [0x0ECCDF9C, +1394).
mov.l stage1_entry_va,r4
mov.l stage1_payload_size,r5
mov.l cache_sync_va,r1
jsr @r1
nop
tst r0,r0
bf autoload_done

// Initialize stage-1 MFS1 service table at 0x0ECCD560.
mov #0x0,r4
mov r8,r5
mov.l stage1_entry_va,r1
jsr @r1
nop
mov.l @(0x4,r8),r0
mov.l stage1_abi_ver,r1
cmp/eq r1,r0
bf autoload_done

// Allocate 65536-byte OSM heap buffer for MFDM-v5.
mov #0x1,r4
shll16 r4
mov.l osm_malloc_va,r1
jsr @r1
nop
tst r0,r0
bt autoload_done
mov r0,r9

// Copy embedded MFDM-v5 (5196 bytes = 1299 u32 words) into heap buffer.
mov.l embedded_mfdm_va,r1
mov r9,r2
mov.l mfdm_word_count,r3
copy_mfdm_loop:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf copy_mfdm_loop

// Flush cache for MFDM-v5 image.
mov r9,r4
mov.l mfdm_byte_size,r5
mov.l cache_sync_va,r1
jsr @r1
nop
tst r0,r0
bf autoload_free_mfdm

// Build temporary stack copy of MFS1 (0x60 bytes) with RAM-reader hooks.
add #-0x60,r15
mov r8,r1
add #0x50,r1
mov r15,r2
mov #0x18,r3
copy_mfs1_loop:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf copy_mfs1_loop

mov.l stub_open_va,r0
mov.l r0,@(0x18,r15)
mov.l stub_read_va,r0
mov.l r0,@(0x1c,r15)
mov.l stub_close_va,r0
mov.l r0,@(0x20,r15)
mov.l stub_usb_ok_va,r0
mov.l r0,@(0x2c,r15)

// Invoke MFDM-v5 prepare (event 0) using stack MFS1.
mov.l @(0x1c,r9),r1
add r9,r1
mov #0x0,r4
mov r9,r5
mov r15,r6
mov r8,r7
jsr @r1
nop
add #0x60,r15
tst r0,r0
bf autoload_free_mfdm

// Publish prepared MFDM-v5 as pending and enable stage-1 worker entry.
mov.l @(0x1c,r9),r1
add r9,r1
mov.l r1,@(0x20,r8)
mov.l @(0x20,r9),r1
tst r1,r1
bt autoload_no_callback
add r9,r1
autoload_no_callback:
mov.l r1,@(0x24,r8)
mov.l @(0x38,r8),r1
add #0x1,r1
mov.l r1,@(0x3c,r8)
mov.l r9,@(0x1c,r8)
mov.l stage1_entry_va,r1
mov.l r1,@(0xc,r8)
bra autoload_done
nop

autoload_free_mfdm:
mov r9,r4
mov.l osm_free_va,r1
jsr @r1
nop

autoload_done:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
mov.l stage0_worker_va,r1
jmp @r1
nop

// RAM-backed file stubs for MFDM prepare (caller-saved registers only).
stub_usb_ok:
rts
mov #0x0,r0

stub_open:
mov.l ram_cursor_va,r0
mov #0x0,r1
rts
mov.l r1,@r0

stub_close:
mov #0x0,r0
rts
mov.l r0,@r4

stub_read:
mov.l @r4,r1
mov.l embedded_mfdp_size,r2
cmp/hs r2,r1
bt stub_read_eof
sub r1,r2
cmp/hi r2,r6
bf stub_read_count_ok
mov r2,r6
stub_read_count_ok:
tst r6,r6
bt stub_read_eof
mov.l embedded_mfdp_va,r3
add r1,r3
mov r6,r7
stub_read_loop:
mov.b @r3+,r0
mov.b r0,@r5
add #0x1,r5
dt r7
bf stub_read_loop
add r6,r1
mov.l r1,@r4
rts
mov r6,r0
stub_read_eof:
rts
mov #0x0,r0

.align 4
control_block_va:
.long 0x0ECCD510
mfd1_magic:
.long 0x3144464D
stage0_worker_va:
.long 0x082D96A8
embedded_mfd1_va:
.long 0x098D4D00
stage1_buf_va:
.long 0x0ECCDF90
mfd1_word_count:
.long 0x00000160
stage1_entry_va:
.long 0x0ECCDF9C
stage1_payload_size:
.long 0x00000572
cache_sync_va:
.long 0x092E2E40
stage1_abi_ver:
.long 0x00010000
osm_malloc_va:
.long 0x08209608
osm_free_va:
.long 0x082096BC
embedded_mfdm_va:
.long 0x098D5280
mfdm_word_count:
.long 0x000002CE
mfdm_byte_size:
.long 0x00000B38
stub_open_va:
.long stub_open
stub_read_va:
.long stub_read
stub_close_va:
.long stub_close
stub_usb_ok_va:
.long stub_usb_ok
ram_cursor_va:
.long 0x0ECCD554
embedded_mfdp_va:
.long 0x098D881C
embedded_mfdp_size:
.long 0x000009D4

// SYS_Load FILE_READING dotfile filter (redirected from literal 0x082D28D4).
// Skips hidden macOS files like "._APP0001" or ".DS_Store" while forwarding
// ordinary APP filenames to stock SYS_Load_readFile (0x082D175C).
.align 4
filter_dotfile_read:
mov r5,r1
mov r5,r2
filter_scan_slash:
mov.b @r1+,r0
tst r0,r0
bt filter_scan_done
cmp/eq #0x2f,r0
bf filter_scan_slash
bra filter_scan_slash
mov r1,r2
filter_scan_done:
mov.b @r2,r0
cmp/eq #0x2e,r0
bf filter_call_stock
rts
mov #0x0,r0
filter_call_stock:
mov.l stock_sys_load_read_va,r1
jmp @r1
nop

.align 4
stock_sys_load_read_va:
.long 0x082D175C

// Short-read-safe, <= 64 KiB chunked PLD_read wrapper (redirected from
// 0x082DFE2C in FUN_082DFD04 and 0x082E1C2C in PLD_copyStg).
// Signature: (r4=devNo, r5=fd, r6=buf, r7=want) -> r0=total bytes read or <0 on error.
.align 4
pld_read_chunked_exact:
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
mov #0x0,r12

emb_read_loop:
cmp/pl r11
bf emb_read_done
mov.l emb_pld_max_chunk,r7
cmp/hi r7,r11
bt emb_read_capped
mov r11,r7
emb_read_capped:
mov r8,r4
mov r9,r5
mov r10,r6
mov.l stock_pld_read_va,r1
jsr @r1
nop
cmp/pz r0
bf emb_read_err
tst r0,r0
bt emb_read_done
add r0,r12
add r0,r10
sub r0,r11
bra emb_read_loop
nop

emb_read_done:
mov r12,r0
emb_read_err:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
stock_pld_read_va:
.long 0x082E146C
emb_pld_max_chunk:
.long 0x00010000

// Reject empty/NULL path in PLD_openStg probes (0x082DFBA4 in APP/DSP/XTP
// FUN_082DFB10 and 0x082E469C in CNFTBL FUN_082E4620): on USB dosFs FAT32,
// open("/x" + "", O_RDONLY) succeeds as a directory fd, causing missing
// optional components (DSP/XTP/CNFTBL) to enter sum-check and fail with
// result=6 after APP.BIN already succeeded.
.align 4
pld_open_nonempty:
tst r5,r5
bt emb_open_reject
mov.b @r5,r0
tst r0,r0
bt emb_open_reject
mov.l stock_pld_open_va,r1
jmp @r1
nop
emb_open_reject:
rts
mov #-0x1,r0

.align 4
stock_pld_open_va:
.long 0x082E170C

// Native USB PLD auto-trigger wrapper (redirected from usb_warning_publication
// literal 0x089D9ACC: 0x082D9680 -> usb_pld_auto_wrapper).
// Calls stage-0 usb_warning_wrapper (0x082D9680) first, preserving stock warning
// text and /x/MFDM hot-reload. Then, on USB-ready (r4 == 3), if the 14-byte
// PLD->USB patch is active, SYS_Load is idle (state 1), and
// /x/ZZPROG/X2J/APP/APP0001 exists on USB, clones IOM_Stg devNo 7 -> devNo 5
// and invokes SYS_Load setObj(5) + transition(0, 2, 3) to start Program Loading
// automatically without needing any trigger file on the USB stick.
.align 4
usb_pld_auto_wrapper:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov r4,r8
mov.l stage0_usb_entry_va,r1
jsr @r1
nop
mov r0,r12

mov r8,r0
cmp/eq #0x3,r0
bf auto_pld_ret

// Guard 1: 14-byte PLD->USB patch active (*(u16 *)0x082E2472 == 0xE903).
mov.l auto_pld_check_va,r1
mov.w @r1,r0
extu.w r0,r0
mov.l auto_pld_expected,r2
cmp/eq r2,r0
bf auto_pld_ret

// Guard 2: SYS_Load idle in state 1 NORMAL (*(u32 *)0x0A6825E4 == 1).
mov.l eject_sys_load_st_va,r1
mov.l @r1,r0
cmp/eq #0x1,r0
bf auto_pld_ret

// Guard 3: /x/ZZPROG/X2J/APP/APP0001 exists on USB.
mov.l auto_app_path_va,r4
mov #0x0,r5
mov #0x0,r6
mov.l auto_file_open_va,r1
jsr @r1
nop
cmp/pz r0
bf auto_try_mfdc_reload
mov r0,r4
mov.l auto_file_close_va,r1
jsr @r1
nop

// Clone IOM_Stg devNo 7 -> devNo 5 in 0x0D2F6D78 (10 slots x 100 bytes).
mov.l auto_iom_table_va,r8
mov #0x0,r9
mov #0x0,r10
mov #0x0,r11
mov #0xa,r3
auto_iom_scan:
mov.l @r8,r0
cmp/eq #0x7,r0
bf auto_not_7
mov r8,r9
auto_not_7:
cmp/eq #0x5,r0
bf auto_not_5
mov r8,r10
auto_not_5:
tst r0,r0
bf auto_iom_next
tst r11,r11
bf auto_iom_next
mov r8,r11
auto_iom_next:
add #0x64,r8
dt r3
bf auto_iom_scan

tst r9,r9
bt auto_pld_ret
tst r10,r10
bf auto_start_pld
tst r11,r11
bt auto_pld_ret

mov r9,r1
mov r11,r2
mov #0x19,r3
auto_iom_copy:
mov.l @r1+,r0
mov.l r0,@r2
add #0x4,r2
dt r3
bf auto_iom_copy
mov #0x5,r0
mov.l r0,@r11

auto_start_pld:
mov #0x5,r4
mov.l auto_set_obj_va,r1
jsr @r1
nop
mov #0x0,r4
mov #0x2,r5
mov #0x3,r6
mov.l auto_transition_va,r1
jsr @r1
nop
bra auto_pld_ret
nop

// No APP0001 update on USB: notify active MFDM-v6 (event 4) to hot-reload
// /x/MFD/config.toml or /x/MFD/config.bin live into RAM if present.
// Guards against racing with a pending stage-1 MFDM swap and verifies
// MFM1.build_id high halfword == 0x5636 ("V6") before invoking event 4.
auto_try_mfdc_reload:
mov.l auto_ctrl_va,r1
mov.l @(0x1c,r1),r0         // pending_base must be 0 (no MFDM swap in flight)
tst r0,r0
bf auto_pld_ret
mov.l @(0x10,r1),r5         // active_base
tst r5,r5
bt auto_pld_ret
mov.l @(0x14,r1),r2         // active_event
tst r2,r2
bt auto_pld_ret
mov.l @(0x30,r5),r0         // MFM1.build_id >> 16 == 0x5636 ("V6")?
shlr16 r0
mov.l auto_v6_tag,r3
cmp/eq r3,r0
bf auto_pld_ret
mov #0x4,r4                 // event 4 = USB_HOT_RELOAD
mov r1,r6
add #0x50,r6                // MFS1 service_table (0x0ECCD560)
mov r1,r7                   // control (0x0ECCD510)
jsr @r2
nop

auto_pld_ret:
mov r12,r0
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
stage0_usb_entry_va:
.long 0x082D9680
auto_pld_check_va:
.long 0x082E2472
auto_pld_expected:
.long 0x0000E903
auto_app_path_va:
.long auto_app_path_text
auto_file_open_va:
.long 0x0933F560
auto_file_close_va:
.long 0x0933F940
auto_iom_table_va:
.long 0x0D2F6D78
auto_set_obj_va:
.long 0x082D1D94
auto_transition_va:
.long 0x082D1F74
auto_ctrl_va:
.long 0x0ECCD510
auto_v6_tag:
.long 0x00005636
auto_app_path_text:
.byte 0x2f,0x78,0x2f,0x5a,0x5a,0x50,0x52,0x4f
.byte 0x47,0x2f,0x58,0x32,0x4a,0x2f,0x41,0x50
.byte 0x50,0x2f,0x41,0x50,0x50,0x30,0x30,0x30
.byte 0x31,0x00

// USB unplug auto-reboot wrappers:
//   - usb_eject_reboot_wrapper: redirected from USB2_Mgr_removeDevice literals
//     (0x089D9BA0, 0x089D9BE4, 0x089D9C28 -> stock 0x089D9E34).
//   - usb_hddcheck_remove_wrapper: redirected from hddCheck REMOVE literal
//     (0x084EA17C -> stock 0x084E2C60).
// Both invoke the stock function first, then check if SYS_Load is in
// LOADING_COMP (14) or UPLOAD_COMP_WAIT (15) with active media obj == 5 (USB).
// When matched, clears obj to 0 (single-shot), writes "BOOT" to 0xB5FFFF84,
// calls optional *0x0D1B3C38(), and sends MSG_TYPE_RESET (0x64) to SYS_Pwr
// (*0x0CBFECD8) with whitelisted taskId = *0x0CBFECD8 (table[0] in 0x082CB0F8)
// because stock 0x082BE0E4 passes taskIdSelf() which SYS_Pwr rejects for USB_MGR.
.align 4
usb_eject_reboot_wrapper:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l stock_usb_warning_va,r1
jsr @r1
nop
bra eject_check_reboot
mov r0,r8

.align 4
usb_hddcheck_remove_wrapper:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l stock_hddcheck_sts_va,r1
jsr @r1
nop
mov r0,r8

eject_check_reboot:
mov.l eject_sys_load_st_va,r1
mov.l @r1,r0
cmp/eq #0xe,r0
bt eject_state_ok
cmp/eq #0xf,r0
bf eject_reboot_ret
eject_state_ok:
mov.l eject_sys_load_obj_va,r1
mov.l @r1,r0
cmp/eq #0x5,r0
bf eject_reboot_ret
// Single-shot: clear obj so duplicate remove hooks cannot send twice.
mov #0x0,r0
mov.l r0,@r1

// Exact 0x082BE0E4 reset sequence with whitelisted SYS_Pwr taskId (*0x0CBFECD8).
mov.l sram_boot_magic_va,r1
mov.l sram_boot_magic_val,r2
mov.l r2,@r1
mov.l reboot_cb_ptr_va,r1
mov.l @r1,r1
tst r1,r1
bt eject_skip_cb
jsr @r1
nop
eject_skip_cb:
add #-0x20,r15
mov r15,r4
mov #0x20,r5
mov.l eject_bzero_va,r1
jsr @r1
nop
mov #0x64,r0
mov.w r0,@(0x8,r15)
mov.l sys_pwr_task_ptr_va,r1
mov.l @r1,r4
mov.l r4,@(0xc,r15)
mov r15,r5
mov.l eject_send_timeout,r6
mov.l eject_osm_send_va,r1
jsr @r1
nop
add #0x20,r15

eject_reboot_ret:
mov r8,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

.align 4
stock_usb_warning_va:
.long 0x089D9E34
stock_hddcheck_sts_va:
.long 0x084E2C60
eject_sys_load_st_va:
.long 0x0A6825E4
eject_sys_load_obj_va:
.long 0x0A6825EC
sram_boot_magic_va:
.long 0xB5FFFF84
sram_boot_magic_val:
.long 0x544F4F42
reboot_cb_ptr_va:
.long 0x0D1B3C38
eject_bzero_va:
.long 0x09357CE0
sys_pwr_task_ptr_va:
.long 0x0CBFECD8
eject_send_timeout:
.long 0x00001388
eject_osm_send_va:
.long 0x08209D74

// Per-dial digital readout formatter hook (redirected from FUN_091f28ac
// literals 0x091f2fc8 ("***") and 0x091f30ac ("%d") -> stock 0x091e8ae8).
// Inputs from FUN_091f28ac:
//   r4 = buf (32 B), r5 = 0x20, r6 = fmt_str (0x09f02250 "***" or 0x09f02254 "%d"),
//   r7 = (s16)val, r14 = FUN_091f28ac frame ptr where:
//     *(s16 *)(r14 + 0x010c) = internal_id (2..22)
//     *(s32 *)(r14 + 0x00d0) = full signed int32 value
// Formats according to *(u8 *)(0x0ECCDB20 + internal_id) for internal_id 0..63:
//   0 = stock_default (INT for 2,3,6,11; NONE for others)
//   1 = INT ("%d"), 2 = DEC1 ("14.7"), 3 = DEC2 ("14.70"),
//   4 = SIGNED_INT ("+24"/"-5"), 5 = MAP ("M3"), 6 = NONE ("")
.align 4
dial_digital_fmt_hook:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8                   // r8 = out buf

// Read internal_id = *(s16 *)(r14 + 0x010c)
mov.l dfmt_id_off,r0
mov.w @(r0,r14),r1
exts.w r1,r1
cmp/pz r1
bf dfmt_empty_near
mov #0x40,r0
cmp/hs r0,r1
bt dfmt_empty_near

// Lookup fmt = *(u8 *)(0x0ECCDB20 + internal_id)
mov.l dfmt_table_va,r2
mov r1,r0
mov.b @(r0,r2),r0
extu.b r0,r2                // r2 = fmt code
tst r2,r2
bf dfmt_have_code
// fmt == 0 (stock default): INT (1) for internal_id in {2, 3, 6, 11}, else NONE (6)
mov r1,r0
cmp/eq #0x2,r0
bt dfmt_default_int
cmp/eq #0x3,r0
bt dfmt_default_int
cmp/eq #0x6,r0
bt dfmt_default_int
cmp/eq #0xb,r0
bt dfmt_default_int
dfmt_empty_near:
bra dfmt_write_empty
nop
dfmt_default_int:
mov #0x1,r2

dfmt_have_code:
mov r2,r0
cmp/eq #0x6,r0              // NONE?
bt dfmt_write_empty

// If caller passed "***" (0x09F02250), forward straight to stock snprintf
mov.l dfmt_stars_str,r0
cmp/eq r0,r6
bf dfmt_format_val
mov.l dfmt_snprintf_va,r1
jsr @r1
nop
bra dfmt_ret
nop

dfmt_format_val:
// Read full signed 32-bit value from *(s32 *)(r14 + 0x00d0)
mov.l dfmt_val_off,r0
mov.l @(r0,r14),r7          // r7 = full s32 val

mov r2,r0
cmp/eq #0x5,r0              // MAP ("M%d")
bf dfmt_chk_signed
mov #0x4d,r0                // 'M'
mov.b r0,@r8
bra dfmt_emit_int
add #0x1,r8

dfmt_chk_signed:
cmp/eq #0x4,r0              // SIGNED_INT ("+%d" if > 0)
bf dfmt_chk_dec
cmp/pl r7
bf dfmt_emit_int
mov #0x2b,r0                // '+'
mov.b r0,@r8
bra dfmt_emit_int
add #0x1,r8

dfmt_chk_dec:
cmp/eq #0x2,r0              // DEC1 (/10)
bt dfmt_do_dec1
cmp/eq #0x3,r0              // DEC2 (/100)
bt dfmt_do_dec2

dfmt_emit_int:
mov r8,r4
mov #0x1e,r5
mov.l dfmt_pct_d_str,r6
mov.l dfmt_snprintf_va,r1
jsr @r1
nop
bra dfmt_ret
nop

dfmt_do_dec1:
bra dfmt_do_dec_common
mov #0xa,r9                 // divisor = 10
dfmt_do_dec2:
mov #0x64,r9                // divisor = 100

dfmt_do_dec_common:
// Handle negative sign and clamp unsigned magnitude <= 999999 (blocks INT32_MIN / UI stall)
cmp/pz r7
bt dfmt_dec_pos
mov #0x2d,r0                // '-'
mov.b r0,@r8
add #0x1,r8
neg r7,r7
dfmt_dec_pos:
mov.l dfmt_max_dec_mag,r0
cmp/hi r0,r7
bf dfmt_dec_mag_ok
mov r0,r7
dfmt_dec_mag_ok:
// Fast bounded unsigned divmod by r9 (10 or 100): <= 99 big + <= 9 med + <= 99 sm steps
mov #0x0,r3                 // quotient
mov r7,r2                   // remainder
mov.l dfmt_step_1000,r4
mov r9,r5
mulu.w r4,r5
sts MACL,r5                 // step = r9 * 1000 (computed once!)
dfmt_div_big:
cmp/hs r5,r2
bf dfmt_div_med
sub r5,r2
bra dfmt_div_big
add r4,r3
dfmt_div_med:
mov #0x64,r4                // 100
mov r9,r5
mulu.w r4,r5
sts MACL,r5                 // step = r9 * 100
dfmt_div_med_lp:
cmp/hs r5,r2
bf dfmt_div_sm
sub r5,r2
bra dfmt_div_med_lp
add r4,r3
dfmt_div_sm:
cmp/hs r9,r2
bf dfmt_div_done
sub r9,r2
bra dfmt_div_sm
add #0x1,r3
dfmt_div_done:
// Print integer part r3 into r8 via snprintf(r8, 16, "%d", r3)
mov.l r2,@-r15
mov r8,r4
mov #0x10,r5
mov.l dfmt_pct_d_str,r6
mov r3,r7
mov.l dfmt_snprintf_va,r1
jsr @r1
nop
mov.l @r15+,r2              // restore remainder
// Advance r8 to NUL terminator
dfmt_seek_nul:
mov.b @r8,r0
tst r0,r0
bt dfmt_at_nul
bra dfmt_seek_nul
add #0x1,r8
dfmt_at_nul:
mov #0x2e,r0                // '.'
mov.b r0,@r8
add #0x1,r8
mov #0x64,r0
cmp/eq r0,r9
bf dfmt_one_frac
// Two fractional digits (r2 = 0..99)
mov #0x0,r3
dfmt_tens_lp:
mov #0xa,r0
cmp/hs r0,r2
bf dfmt_tens_done
sub r0,r2
bra dfmt_tens_lp
add #0x1,r3
dfmt_tens_done:
add #0x30,r3
mov.b r3,@r8
add #0x1,r8
dfmt_one_frac:
add #0x30,r2
mov.b r2,@r8
add #0x1,r8
mov #0x0,r0
bra dfmt_ret
mov.b r0,@r8

dfmt_write_empty:
mov #0x0,r0
mov.b r0,@r8

dfmt_ret:
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
dfmt_id_off:
.long 0x0000010C
dfmt_val_off:
.long 0x000000D0
dfmt_table_va:
.long 0x0ECCDB20
dfmt_stars_str:
.long 0x09F02250
dfmt_pct_d_str:
.long 0x09F02254
dfmt_snprintf_va:
.long 0x091E8AE8
dfmt_step_1000:
.long 0x000003E8
dfmt_max_dec_mag:
.long 0x000F423F            // 999999 (max 99999.9 / 9999.99)

// ---------------------------------------------------------------------------
// Stage 2: MFD_HMI_retrieveMetric wrapper (redirected from 0x091E3574,
// 0x091E3C04, 0x091E41E0). Serves custom dial content_id 34..63 from the
// heap-backed EXT_INPUT_VALUE[30] array pointed to by *(u32*)0x0ECCDB18
// (30 x 12-byte entries: {u32 route, s32 value, u32 reserved}).
// Any stock content_id (< 34 or >= 64) tail-jumps directly to 0x091E44B8.
// ---------------------------------------------------------------------------
.align 4
retrieve_metric_hook:
exts.w r4,r0
mov #0x22,r1
cmp/ge r1,r0
bf rmh_call_stock
mov #0x40,r1
cmp/ge r1,r0
bt rmh_call_stock
add #-0x22,r0
mov #0x0c,r1
mulu.w r1,r0
sts MACL,r0
mov.l rmh_ext_input_ptr_va,r1
mov.l @r1,r1                // heap_buf + 0x4200 (0 when inactive)
tst r1,r1
bt rmh_invalid
add r0,r1
mov.l @r1,r0                // mode == 2?
cmp/eq #0x2,r0
bf rmh_invalid
mov.l @(0x4,r1),r0          // value
mov.l r0,@r5                // *out_val = value
rts
mov #0x0,r0
rmh_invalid:
rts
mov #0x1,r0
rmh_call_stock:
mov.l rmh_stock_retrieve_va,r1
jmp @r1
nop

.align 4
rmh_ext_input_ptr_va:
.long 0x0ECCDB18
rmh_stock_retrieve_va:
.long 0x091E44B8

// ---------------------------------------------------------------------------
// Stage 2: Layer 0 dial frame guard (redirected from literal 0x091EF828).
// Layer 0 switch at 0x091EF754 redirects id > 30 to the dial case; this guard
// skips stock non-dial ids 31 and 32 while forwarding all dials (and custom
// ids 34..63) to stock dial_l0_draw (0x091F18F4).
// ---------------------------------------------------------------------------
.align 4
dial_l0_guard_hook:
mov.l @(0x4,r15),r0
cmp/eq #0x1f,r0
bt l0g_skip
cmp/eq #0x20,r0
bt l0g_skip
mov.l l0g_stock_l0_va,r1
jmp @r1
nop
l0g_skip:
rts
nop

.align 4
l0g_stock_l0_va:
.long 0x091F18F4
