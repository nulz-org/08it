// Position-independent SH-4 raw-binary micro-loader (MRL1) for fast RAM staging.
//
// Uploaded via ~24 lockstep `m` words (<1 s) into the tail of the stager
// OSM_Malloc buffer (e.g. alloc_va + 0xF00), then invoked in <= 1024-byte
// chunks to receive the main SFL1 stager at full USB 2.0 HS binary speed:
//   call <mini_va>,<dst_va>,<len>
//
// Entry ABI:
//   r4 = dst_va (destination RAM address)
//   r5 = len    (byte count, 1..1024)
//   returns 0 when all `len` bytes were received, nonzero on error/EOF.
//
// Protocol:
//   1. Switches /tyCo/usb fd 0 to raw mode: ioctl(0, FIOSETOPTIONS=3, 0).
//   2. Writes 4-byte "RDY1" (0x31594452) token to fd 1.
//   3. Loops read(0, dst, rem) until rem == 0 or read() <= 0.
//   4. Restores /tyCo/usb fd 0 to OPT_TERMINAL: ioctl(0, FIOSETOPTIONS=3, 0x7F).
//   5. Returns remaining byte count (0 = success).

.org 0x00000000
mrl1_entry:
mov.l r8,@-r15
mov.l r9,@-r15
sts.l PR,@-r15

mov r4,r8                   // r8 = dst
mov r5,r9                   // r9 = rem

// ioctl(0, FIOSETOPTIONS=3, 0)
mov #0x0,r4
mov #0x3,r5
mov #0x0,r6
mov.l mrl_ioctl_va,r1
jsr @r1
nop

// Push "RDY1" onto stack and write(1, sp, 4)
mov.l mrl_rdy_magic,r0
mov.l r0,@-r15
mov #0x1,r4
mov r15,r5
mov #0x4,r6
mov.l mrl_write_va,r1
jsr @r1
nop
add #0x4,r15

// Loop read(0, r8, r9) until r9 == 0 or read <= 0
mrl_rx_loop:
tst r9,r9
bt mrl_done
mov #0x0,r4
mov r8,r5
mov r9,r6
mov.l mrl_read_va,r1
jsr @r1
nop
cmp/pl r0
bf mrl_done
add r0,r8
sub r0,r9
bra mrl_rx_loop
nop

mrl_done:
// Restore ioctl(0, FIOSETOPTIONS=3, 0x7F)
mov #0x0,r4
mov #0x3,r5
mov #0x7F,r6
mov.l mrl_ioctl_va,r1
jsr @r1
nop

mov r9,r0                   // 0 on complete read, remaining bytes on EOF/err
lds.l @r15+,PR
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
mrl_rdy_magic:
.long 0x31594452            // "RDY1"
mrl_ioctl_va:
.long 0x0933FB00
mrl_read_va:
.long 0x0933FA40
mrl_write_va:
.long 0x0933FAA0
