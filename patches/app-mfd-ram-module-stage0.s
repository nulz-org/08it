// Nondeployable stage-0 sizing fixture for the exact X2J92044 APP image.
//
// The USB wrapper preserves the stock warning writer and loads a persistent
// stage-1 core after selector 3. The worker wrapper preserves the native MFD
// update and calls that core. Stage 1 occupies the fixed 1408-byte tail of the
// separately verified 4 KiB RAM reservation. It receives event 0 from the
// 20 ms worker and event 1 from USB Manager. Subsequent dynamic-module reload,
// callback quiescence, target execution proof, and target tests remain outside
// this sizing fixture.
//
// Stage-1 container, little-endian:
//   +0x00 u32 magic          = ASCII "MFD1"
//   +0x04 u32 total_size     = complete file size, 14..1407
//   +0x08 u32 payload_crc32  = CRC-32 over [0x0c,total_size)
//   +0x0c payload entry      = position-independent SH-4 entry
//
// Entry ABI:
//   r4 = event (0 worker tick, 1 USB ready)
//   r5 = fixed control block at 0x0eccd510

.org 0x082D9680
usb_warning_wrapper:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15
mov r4,r8
mov.l usb_warning_stock,r1
jsr @r1
nop
mov r0,r9
mov r8,r0
cmp/eq #0x3,r0
bf usb_warning_return
bsr stage1_usb_ready
nop
usb_warning_return:
mov r9,r0
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
usb_warning_stock:
.long 0x089D9E34

descriptor_worker_wrapper:
mov.l r8,@-r15
sts.l PR,@-r15
mov.l descriptor_worker_stock,r1
jsr @r1
nop
mov r0,r8
mov.l control_block,r5
mov.l @r5,r0
mov.l module_magic,r2
cmp/eq r2,r0
bf worker_return
mov.l @(0xc,r5),r1
mov.l stage1_entry_address,r2
cmp/eq r2,r1
bf worker_return
mov #0x0,r4
jsr @r1
nop
worker_return:
mov r8,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

.align 4
descriptor_worker_stock:
.long 0x09201DA0

stage1_usb_ready:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
sts.l PR,@-r15
mov.l control_block,r11
mov.l module_magic,r12
mov.l @r11,r0
cmp/eq r12,r0
bf loader_return
mov.l @(0xc,r11),r1
mov.l stage1_entry_address,r8
cmp/eq r8,r1
bt call_stage1_usb
mov.l @(0x8,r11),r0
cmp/eq #0x1,r0
bf loader_return
mov.l module_path,r4
mov #0x0,r5
mov #0x0,r6
mov.l file_open,r1
jsr @r1
mov #0x0,r10
cmp/pz r0
bf loader_return
mov r0,r8
mov.l stage1_buffer,r9
mov.w stage1_capacity,r12
read_loop:
mov r12,r6
sub r10,r6
mov r9,r5
add r10,r5
mov r8,r4
mov.l file_read,r1
jsr @r1
nop
cmp/pz r0
bf close_and_fail
tst r0,r0
bt read_complete
add r0,r10
cmp/eq r12,r10
bt close_and_fail
bra read_loop
nop
read_complete:
mov r8,r4
mov.l file_close,r1
jsr @r1
nop
tst r0,r0
bf loader_return
mov #0xd,r1
cmp/hi r1,r10
bf loader_return
mov.l @r9,r0
mov.l module_magic,r1
cmp/eq r1,r0
bf loader_return
mov.l @(0x4,r9),r0
cmp/eq r10,r0
bf loader_return
mov.l @(0x8,r9),r8
mov #0x0,r4
mov r9,r5
add #0xc,r5
mov r10,r6
add #-0xc,r6
mov.l crc32,r1
jsr @r1
nop
cmp/eq r8,r0
bf loader_return
mov.l usb_eligibility,r1
jsr @r1
nop
tst r0,r0
bf loader_return
mov r9,r4
add #0xc,r4
mov r10,r5
add #-0xc,r5
mov.l cache_sync,r1
jsr @r1
nop
tst r0,r0
bf loader_return
mov.l stage1_entry_address,r8
call_stage1_usb:
mov #0x1,r4
mov r8,r1
jsr @r1
mov r11,r5
mov.l r8,@(0xc,r11)
bra loader_return
nop
close_and_fail:
mov r8,r4
mov.l file_close,r1
jsr @r1
nop
loader_return:
lds.l @r15+,PR
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

descriptor_init_wrapper:
mov.l control_block,r1
mov #0x0,r0
mov.l r0,@(0x8,r1)
mov.l r0,@(0x4,r1)
mov.l r0,@(0xc,r1)
mov.l module_magic,r2
mov.l r2,@r1
mov #0x1,r0
mov.l r0,@(0x8,r1)
mov.l descriptor_init_stock,r1
jmp @r1
nop

.align 4
control_block:
.long 0x0ECCD510
stage1_buffer:
.long 0x0ECCDF90
stage1_entry_address:
.long 0x0ECCDF9C
module_magic:
.long 0x3144464D
module_path:
.long module_path_text
file_open:
.long 0x0933F560
file_read:
.long 0x0933FA40
file_close:
.long 0x0933F940
usb_eligibility:
.long 0x08F42CBC
crc32:
.long 0x0905D4E0
cache_sync:
.long 0x092E2E40
descriptor_init_stock:
.long 0x09208148
stage1_capacity:
.word 0x0580
module_path_text:
.byte 0x2f,0x78,0x2f,0x4d,0x46,0x44,0x31,0x00
