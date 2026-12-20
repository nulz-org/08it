// Nondeployable persistent stage-1 core for the exact X2J92044 APP image.
//
// Stage 0 places this payload at 0x0eccdf9c and calls stage1_entry with:
//   r4 = 0 for the native 20 ms MFD worker
//   r4 = 1 for a native USB-ready event
//   r5 = fixed control block at 0x0eccd510
//
// The core initializes the versioned control and service ABI, reads /x/MFDM
// into one 65536-byte OSM allocation, validates the MFM1 module container,
// registers one stable callback per immutable standard CAN ID, and changes
// the active module only in the worker context. It is a byte-sizing and static
// verification fixture. It has no target execution proof and is not approved
// for hardware use.

.org 0x0ECCDF9C
stage1_entry:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15
mov r5,r8
bsr stage1_initialize
mov r4,r9
tst r0,r0
bf stage1_entry_return
mov #0x1,r0
cmp/eq r0,r9
bt stage1_entry_usb
tst r9,r9
bf stage1_entry_return
bra stage1_worker
nop
stage1_entry_usb:
bra stage1_usb_loader
nop
stage1_entry_return:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// The low ABI byte is an atomic initialization lock. Stage 0 clears the full
// ABI word on each MFD initialization. The winner publishes version 1.0 last.
stage1_initialize:
mov.l @(0x4,r8),r0
mov.l init_abi_version,r1
cmp/eq r1,r0
bt stage1_initialize_ready
mov r8,r0
add #0x4,r0
tas.b @r0
bf stage1_initialize_observer
mov r8,r1
add #0x10,r1
mov.l init_clear_end,r2
mov #0x0,r0
stage1_initialize_clear:
mov.l r0,@r1
add #0x4,r1
cmp/eq r2,r1
bf stage1_initialize_clear
mov.l init_service_template,r1
mov r8,r2
add #0x50,r2
mov #0x18,r0
stage1_initialize_services:
mov.l @r1+,r3
mov.l r3,@r2
add #0x4,r2
dt r0
bf stage1_initialize_services
mov.l init_abi_version,r0
mov.l r0,@(0x4,r8)
stage1_initialize_ready:
mov #0x0,r0
rts
nop
stage1_initialize_observer:
mov.l @(0x4,r8),r0
mov.l init_abi_version,r1
cmp/eq r1,r0
bt stage1_initialize_ready
rts
mov #-0x1,r0

.align 4
init_abi_version:
.long 0x00010000
init_clear_end:
.long 0x0ECCDF90
init_service_template:
.long service_template

// MFS1 service table copied to control +0x50 during initialization.
service_template:
.long 0x3153464D
.long 0x00010000
.long 0x00000060
.long 0x0ECCD510
.long 0x08209608
.long 0x082096BC
.long 0x0933F560
.long 0x0933FA40
.long 0x0933F940
.long 0x0905D4E0
.long 0x092E2E40
.long 0x08F42CBC
.long 0x08B3E600
.long 0x08B3EA24
.long 0x08B3EB90
.long 0x092078F4
.long 0x09370340
.long 0x0A1709E0
.long 0x0ECCDF14
.long 0x0ECCDBA0
.long 0x0ECCDE48
.long 0x0ECCDF58
.long 0x0ECCDF80
.long stage1_can_callback

stage1_module_path:
.byte 0x2f,0x78,0x2f,0x4d,0x46,0x44,0x4d,0x00

// USB context owns file input, candidate validation, prepare, and pending
// publication. It never changes the active module or registration state.
stage1_usb_loader:
mov.l @(0x1c,r8),r0
tst r0,r0
bf stage1_usb_return
mov r8,r14
add #0x50,r14
mov.l @(0x2c,r14),r1
jsr @r1
nop
tst r0,r0
bf stage1_usb_return
mov.l @(0x10,r14),r1
mov #0x1,r4
shll16 r4
jsr @r1
nop
tst r0,r0
bt stage1_usb_return
mov r0,r10
mov.l usb_module_path,r4
mov #0x0,r5
mov #0x0,r6
mov.l @(0x18,r14),r1
jsr @r1
mov #0x0,r12
cmp/pz r0
bf stage1_usb_free
mov r0,r11
stage1_usb_read:
mov #0x1,r6
shll16 r6
sub r12,r6
mov r6,r13
mov r11,r4
mov r10,r5
add r12,r5
mov.l @(0x1c,r14),r1
jsr @r1
nop
cmp/pz r0
bf stage1_usb_close_fail
cmp/hi r13,r0
bt stage1_usb_close_fail
tst r0,r0
bt stage1_usb_eof
add r0,r12
mov #0x1,r1
shll16 r1
cmp/eq r1,r12
bt stage1_usb_close_fail
bra stage1_usb_read
nop
stage1_usb_eof:
mov r11,r4
mov.l @(0x20,r14),r1
jsr @r1
nop
tst r0,r0
bf stage1_usb_free
mov.l @(0x2c,r14),r1
jsr @r1
nop
tst r0,r0
bf stage1_usb_free
bra stage1_validate_module
nop
stage1_usb_validated:
mov r10,r4
mov r12,r5
mov.l @(0x28,r14),r1
jsr @r1
nop
tst r0,r0
bf stage1_usb_reject
mov.l @(0x1c,r10),r1
add r10,r1
mov #0x0,r4
mov r10,r5
mov r14,r6
mov r8,r7
jsr @r1
nop
tst r0,r0
bf stage1_usb_reject
mov.l @(0x1c,r10),r1
add r10,r1
mov.l r1,@(0x20,r8)
mov.l @(0x20,r10),r1
tst r1,r1
bt stage1_usb_no_callback
add r10,r1
stage1_usb_no_callback:
mov.l r1,@(0x24,r8)
mov.l @(0x38,r8),r1
add #0x1,r1
mov.l r1,@(0x3c,r8)
mov.l r10,@(0x1c,r8)
stage1_usb_return:
bra stage1_entry_return
nop
stage1_usb_close_fail:
mov r11,r4
mov.l @(0x20,r14),r1
jsr @r1
nop
stage1_usb_reject:
stage1_usb_free:
mov r10,r4
mov.l @(0x14,r14),r1
jsr @r1
nop
bra stage1_entry_return
nop

.align 4
usb_module_path:
.long stage1_module_path

// Validate fixed header fields and both CRC-32 values. r10 is the candidate
// base, r12 is its bounded file size, r14 is the MFS1 service table.
stage1_validate_module:
mov #0x41,r1
cmp/hi r1,r12
bf stage1_validate_fail
mov.l @r10,r0
mov.l validate_magic,r1
cmp/eq r1,r0
bf stage1_validate_fail
mov.l @(0x4,r10),r0
mov.l validate_version_header,r1
cmp/eq r1,r0
bf stage1_validate_fail
mov.l @(0x8,r10),r0
cmp/eq r12,r0
bf stage1_validate_fail
mov.l @(0x10,r10),r0
mov.l validate_service_version,r1
cmp/eq r1,r0
bf stage1_validate_fail
mov.l @(0x14,r10),r0
mov.l validate_service_crc,r1
cmp/eq r1,r0
bf stage1_validate_fail
mov.l @(0x18,r10),r0
tst r0,r0
bf stage1_validate_fail
mov.l @(0x24,r10),r0
cmp/eq #0x40,r0
bf stage1_validate_fail
mov.l @(0x34,r10),r0
mov.l @(0x38,r10),r1
or r1,r0
mov.l @(0x3c,r10),r1
or r1,r0
tst r0,r0
bf stage1_validate_fail
mov r10,r1
add #0x2c,r1
mov.l @r1,r2
mov r2,r9
extu.w r9,r9
cmp/eq r9,r2
bf stage1_validate_fail
mov #0x11,r1
cmp/hi r1,r9
bt stage1_validate_fail
mov r9,r0
shll r0
add #0x43,r0
and #0xfc,r0
mov r0,r11
mov r12,r1
add #-0x2,r1
cmp/hs r11,r1
bf stage1_validate_fail
mov.l @(0xc,r10),r13
mov #0x0,r4
mov r10,r5
add #0x40,r5
mov r12,r6
add #-0x40,r6
mov.l @(0x24,r14),r1
jsr @r1
nop
cmp/eq r13,r0
bf stage1_validate_fail
mov.l @(0x28,r10),r13
mov #0x0,r4
mov r10,r5
add #0x40,r5
mov r9,r6
shll r6
mov.l @(0x24,r14),r1
jsr @r1
nop
cmp/eq r13,r0
bf stage1_validate_fail
bra stage1_validate_layout
nop
stage1_validate_fail:
bra stage1_usb_reject
nop

.align 4
validate_magic:
.long 0x314D464D
validate_version_header:
.long 0x00400001
validate_service_version:
.long 0x00010000
validate_service_crc:
.long 0x67425613

// Validate sorted standard IDs, optional fixed-set equality, zero padding, and
// instruction-aligned event and callback offsets.
stage1_validate_layout:
mov r11,r13
mov r12,r5
add #-0x2,r5
mov r10,r11
add #0x40,r11
mov.l validate_lock_address,r1
mov.l @r1,r7
tst r7,r7
bt stage1_validate_ids
mov.l validate_count_address,r1
mov.l @r1,r0
cmp/eq r9,r0
bf stage1_validate_layout_fail
mov.l validate_ids_address,r6
stage1_validate_ids:
mov r9,r2
tst r2,r2
bt stage1_validate_padding
mov #0x0,r3
mov #0x0,r4
stage1_validate_id_loop:
mov.w @r11,r0
extu.w r0,r0
mov.w validate_max_can_id,r1
extu.w r1,r1
cmp/hi r1,r0
bt stage1_validate_layout_fail
tst r4,r4
bt stage1_validate_id_first
cmp/hi r3,r0
bf stage1_validate_layout_fail
stage1_validate_id_first:
tst r7,r7
bt stage1_validate_id_matched
mov.w @r6,r1
extu.w r1,r1
cmp/eq r1,r0
bf stage1_validate_layout_fail
add #0x2,r6
stage1_validate_id_matched:
mov r0,r3
add #0x1,r4
add #0x2,r11
dt r2
bf stage1_validate_id_loop
stage1_validate_padding:
mov r10,r1
add r13,r1
cmp/eq r1,r11
bt stage1_validate_event
mov.w @r11,r0
extu.w r0,r0
tst r0,r0
bf stage1_validate_layout_fail
stage1_validate_event:
mov.l @(0x1c,r10),r1
mov r1,r0
tst #0x1,r0
bf stage1_validate_layout_fail
cmp/hs r13,r1
bf stage1_validate_layout_fail
cmp/hs r1,r5
bf stage1_validate_layout_fail
mov.l @(0x20,r10),r1
tst r9,r9
bt stage1_validate_no_callback
tst r1,r1
bt stage1_validate_layout_fail
mov r1,r0
tst #0x1,r0
bf stage1_validate_layout_fail
cmp/hs r13,r1
bf stage1_validate_layout_fail
cmp/hs r1,r5
bf stage1_validate_layout_fail
bra stage1_validate_layout_ok
nop
stage1_validate_no_callback:
tst r1,r1
bf stage1_validate_layout_fail
stage1_validate_layout_ok:
bra stage1_usb_validated
nop
stage1_validate_layout_fail:
bra stage1_usb_reject
nop

.align 4
validate_lock_address:
.long 0x0ECCD5E4
validate_count_address:
.long 0x0ECCD55C
validate_ids_address:
.long 0x0ECCD5C0
validate_max_can_id:
.word 0x07FF

// Worker context owns callback blocking, one-time registration, module
// activation, active-base publication, and old-allocation retirement.
stage1_worker:
mov r8,r14
add #0x50,r14
mov.l @(0x1c,r8),r10
tst r10,r10
bt stage1_worker_active
mov #0x1,r0
mov.l r0,@(0x34,r8)
mov.l @(0x30,r8),r0
tst r0,r0
bf stage1_worker_return
bra stage1_register_can_set
nop
stage1_worker_registered:
mov.l @(0x20,r8),r1
mov #0x1,r4
mov r10,r5
mov r14,r6
mov r8,r7
jsr @r1
nop
tst r0,r0
bf stage1_worker_activate_fail
mov.l @(0x10,r8),r11
tst r11,r11
bt stage1_worker_commit
mov.l @(0x14,r8),r1
mov #0x3,r4
mov r11,r5
mov r14,r6
mov r8,r7
jsr @r1
nop
tst r0,r0
bf stage1_worker_deactivate_fail
stage1_worker_commit:
mov.l @(0x20,r8),r0
mov.l r0,@(0x14,r8)
mov.l @(0x24,r8),r0
mov.l r0,@(0x18,r8)
mov.l @(0x3c,r8),r0
mov.l r0,@(0x38,r8)
mov.l r10,@(0x10,r8)
mov #0x0,r0
mov.l r0,@(0x1c,r8)
mov.l r0,@(0x34,r8)
tst r11,r11
bt stage1_worker_active
mov r11,r4
mov.l @(0x14,r14),r1
jsr @r1
nop
bra stage1_worker_active
nop
stage1_worker_activate_fail:
mov #0x0,r0
mov.l r0,@(0x1c,r8)
mov.l r0,@(0x34,r8)
mov r10,r4
mov.l @(0x14,r14),r1
jsr @r1
nop
bra stage1_worker_active
nop
stage1_worker_deactivate_fail:
mov.l @(0x20,r8),r1
mov #0x3,r4
mov r10,r5
mov r14,r6
mov r8,r7
jsr @r1
nop
bra stage1_worker_activate_fail
nop
stage1_worker_active:
mov.l @(0x10,r8),r5
tst r5,r5
bt stage1_worker_return
mov.l @(0x14,r8),r1
mov #0x2,r4
mov r14,r6
mov r8,r7
jsr @r1
nop
stage1_worker_return:
bra stage1_entry_return
nop

// Register and start each immutable ID in order. A returned handle is stored
// before MGR_CAN_Start. A start failure retains that handle and retries start
// without consuming another manager record.
stage1_register_can_set:
mov.l register_lock_address,r1
mov.l @r1,r0
tst r0,r0
bf stage1_register_existing
mov r10,r1
add #0x2c,r1
mov.w @r1,r0
extu.w r0,r9
mov.l register_count_address,r1
mov.l r9,@r1
mov r10,r11
add #0x40,r11
mov.l register_ids_address,r12
mov r9,r0
tst r0,r0
bt stage1_register_lock
stage1_register_copy_ids:
mov.w @r11,r1
mov.w r1,@r12
add #0x2,r11
add #0x2,r12
dt r0
bf stage1_register_copy_ids
stage1_register_lock:
mov #0x1,r0
mov.l register_lock_address,r1
mov.l r0,@r1
bra stage1_register_load_state
nop
stage1_register_existing:
mov.l register_count_address,r1
mov.l @r1,r9
stage1_register_load_state:
mov.l register_started_address,r13
mov.l @r13,r11
stage1_register_loop:
cmp/hs r9,r11
bt stage1_register_done
mov r11,r0
shll2 r0
mov.l register_handles_address,r12
add r0,r12
mov.l @r12,r0
tst r0,r0
bf stage1_register_start
mov.l register_request_address,r1
mov.l register_callback_address,r0
mov.l r0,@r1
mov #0x1,r0
mov.l r0,@(0x4,r1)
mov.l register_ids_address,r2
mov r11,r0
shll r0
add r0,r2
mov.w @r2,r0
extu.w r0,r0
mov.l r0,@(0x8,r1)
mov #0x1,r0
mov.l r0,@(0xc,r1)
mov #-0x1,r0
mov.l r0,@(0x10,r1)
mov #0x30,r0
mov.l r0,@(0x14,r1)
mov #-0x1,r0
mov.l r0,@(0x18,r1)
mov.l r0,@(0x1c,r1)
mov #0x0,r0
mov.l r0,@(0x20,r1)
mov #0x31,r0
mov.l r0,@(0x24,r1)
add #-0x28,r15
mov r15,r2
mov #0xA,r0
stage1_register_copy_request:
mov.l @r1+,r3
mov.l r3,@r2
add #0x4,r2
dt r0
bf stage1_register_copy_request
mov.l @(0x30,r14),r1
jsr @r1
nop
add #0x28,r15
tst r0,r0
bt stage1_register_fail
mov.l r0,@r12
stage1_register_start:
mov.l @r12,r4
mov.l @(0x34,r14),r1
jsr @r1
nop
tst r0,r0
bf stage1_register_fail
add #0x1,r11
mov.l r11,@r13
bra stage1_register_loop
nop
stage1_register_done:
bra stage1_worker_registered
nop
stage1_register_fail:
bra stage1_worker_return
nop

.align 4
register_lock_address:
.long 0x0ECCD5E4
register_count_address:
.long 0x0ECCD55C
register_started_address:
.long 0x0ECCD5E8
register_ids_address:
.long 0x0ECCD5C0
register_handles_address:
.long 0x0ECCDF14
register_request_address:
.long 0x0ECCDF58
register_callback_address:
.long stage1_can_callback

// Stable manager callback. The dynamic callback receives the original manager
// ABI in r4-r7 plus r0=module base, r1=service table, and r2=control block.
// When callbacks are blocked, receive state is read and cleared locally.
stage1_can_callback:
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
mov r7,r11
mov.l callback_control,r14
mov r14,r1
add #0x4c,r1
mov.l @r1,r0
mov r14,r2
add #0x58,r2
add #0x58,r2
mov r14,r7
add #0x50,r7
mov r7,r3
add #0x48,r3
mov.l @r3,r3
mov #0x0,r12
stage1_callback_find:
cmp/hs r0,r12
bt stage1_callback_return
mov.w @r2,r1
extu.w r1,r1
cmp/eq r9,r1
bt stage1_callback_found
add #0x2,r2
add #0x4,r3
bra stage1_callback_find
add #0x1,r12
stage1_callback_found:
mov.l @r3,r13
tst r13,r13
bt stage1_callback_return
mov r14,r12
add #0x50,r12
mov.l @(0x34,r14),r0
tst r0,r0
bf stage1_callback_drain
mov.l @(0x10,r14),r0
tst r0,r0
bt stage1_callback_drain
mov.l @(0x30,r14),r1
add #0x1,r1
mov.l r1,@(0x30,r14)
mov.l @(0x34,r14),r1
tst r1,r1
bf stage1_callback_release_drain
mov.l @(0x10,r14),r0
mov.l @(0x18,r14),r3
tst r0,r0
bt stage1_callback_release_drain
tst r3,r3
bt stage1_callback_release_drain
mov r12,r1
mov r14,r2
mov r8,r4
mov r9,r5
mov r10,r6
mov r11,r7
jsr @r3
nop
mov.l @(0x30,r14),r0
add #-0x1,r0
mov.l r0,@(0x30,r14)
bra stage1_callback_return
nop
stage1_callback_release_drain:
mov.l @(0x30,r14),r0
add #-0x1,r0
mov.l r0,@(0x30,r14)
stage1_callback_drain:
mov #0x1,r0
shll8 r0
cmp/eq r0,r10
bf stage1_callback_return
mov r13,r4
mov r12,r1
add #0x58,r1
mov.l @r1,r5
mov.l @(0x38,r12),r1
jsr @r1
nop
mov r13,r4
mov r9,r5
mov.l @(0x3c,r12),r1
jsr @r1
nop
stage1_callback_return:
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
callback_control:
.long 0x0ECCD510
