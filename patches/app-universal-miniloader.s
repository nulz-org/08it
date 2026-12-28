// Universal position-independent SH-4 raw-binary micro-loader (UMRL).
//
// Zero hardcoded firmware addresses: receives target VxWorks ioLib entry points
// through a 12-byte config struct (`cfg_va`), streams 1..1024 raw bytes over
// /tyCo/usb fd 0 at full USB 2.0 HS speed, restores OPT_TERMINAL, and verifies
// the received RAM buffer with an inline IEEE 802.3 CRC-32 check.
//
// Entry ABI:
//   r4 = dst_va         (destination RAM address, nonzero)
//   r5 = len            (byte count, 1..1024)
//   r6 = cfg_va         (4-byte aligned pointer to { u32 ioctl, u32 read, u32 write })
//   r7 = expected_crc32 (IEEE 802.3 CRC-32 over dst_va[0..len-1])
//
// Return value (r0):
//    0         : all `len` bytes received and CRC-32 matched `expected_crc32`
//   >0 (1..len): remaining byte count after short read / EOF
//   -1         : all bytes received, but inline CRC-32 did not match `expected_crc32`
//   -2         : invalid arguments / zero function pointer in `cfg_va`

.org 0x00000000
umrl_entry:
// Validate arguments before calling any firmware pointer
tst r4,r4
bt umrl_bad_arg
tst r5,r5
bt umrl_bad_arg
tst r6,r6
bt umrl_bad_arg
mov r6,r0
tst #0x3,r0
bf umrl_bad_arg
mov.l @(0x00,r6),r0         // ioctl_va
tst r0,r0
bt umrl_bad_arg
mov.l @(0x04,r6),r0         // read_va
tst r0,r0
bt umrl_bad_arg
mov.l @(0x08,r6),r0         // write_va
tst r0,r0
bf umrl_args_ok

umrl_bad_arg:
rts
mov #-0x2,r0

umrl_args_ok:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
sts.l PR,@-r15

mov r4,r8                   // r8  = dst cursor
mov r5,r9                   // r9  = remaining bytes
mov r6,r10                  // r10 = cfg_va
mov r4,r11                  // r11 = dst start (for CRC-32)
mov r5,r12                  // r12 = total len (for CRC-32)
mov r7,r13                  // r13 = expected_crc32

// Switch /tyCo/usb fd 0 to raw binary mode: ioctl(0, FIOSETOPTIONS=3, 0)
mov #0x0,r4
mov #0x3,r5
mov #0x0,r6
mov.l @(0x00,r10),r1
jsr @r1
nop

// Push "RDY1" (0x31594452) onto stack and write(1, sp, 4)
mov.l umrl_rdy_magic,r0
mov.l r0,@-r15
mov #0x1,r4
mov r15,r5
mov #0x4,r6
mov.l @(0x08,r10),r1
jsr @r1
nop
add #0x4,r15

// Loop read(0, r8, r9) until r9 == 0 or read() <= 0
umrl_rx_loop:
tst r9,r9
bt umrl_rx_done
mov #0x0,r4
mov r8,r5
mov r9,r6
mov.l @(0x04,r10),r1
jsr @r1
nop
cmp/pl r0
bf umrl_rx_done
add r0,r8
sub r0,r9
bra umrl_rx_loop
nop

umrl_rx_done:
// Always restore /tyCo/usb fd 0 to OPT_TERMINAL: ioctl(0, FIOSETOPTIONS=3, 0x7F)
mov #0x0,r4
mov #0x3,r5
mov #0x7F,r6
mov.l @(0x00,r10),r1
jsr @r1
nop

// Short read / EOF -> return remaining byte count (> 0)
tst r9,r9
bf umrl_short_read

// Bitwise IEEE 802.3 CRC-32 over [r11, r11 + r12)
mov #-0x1,r0                // crc = 0xFFFFFFFF
mov r11,r1                  // ptr = dst_start
mov r12,r2                  // cnt = total_len (>= 1)
mov.l umrl_crc_poly,r3      // 0xEDB88320

umrl_crc_byte:
mov.b @r1+,r4
extu.b r4,r4
xor r4,r0
mov #0x8,r5
umrl_crc_bit:
shlr r0                     // T = old LSB; r0 >>= 1 (logical)
bf umrl_crc_noxor
xor r3,r0
umrl_crc_noxor:
dt r5
bf umrl_crc_bit
dt r2
bf umrl_crc_byte

not r0,r0                   // final bitwise invert
cmp/eq r13,r0
bt umrl_crc_ok
mov #-0x1,r0                // -1 = CRC mismatch
bra umrl_epilogue
nop

umrl_crc_ok:
mov #0x0,r0
bra umrl_epilogue
nop

umrl_short_read:
mov r9,r0

umrl_epilogue:
lds.l @r15+,PR
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

.align 4
umrl_rdy_magic:
.long 0x31594452            // "RDY1"
umrl_crc_poly:
.long 0xEDB88320            // IEEE 802.3 reflected CRC-32 polynomial
