// Universal strictly read-only position-independent SH-4 USB CDC dumper (URD1).
//
// Zero hardcoded firmware addresses, zero hardcoded /dev1/<FAMILY>/ paths, and
// zero file-write, unlink, rename, or NOR-write code paths. Operates on any
// Nissan/Infiniti 08IT APP.BIN firmware once minimal VxWorks kernel primitives
// are discovered via read-only `d` inspection and passed in `urd1_param`.
//
// Entry ABI:
//   r4 = 0x31445255 ("URD1" LE magic guard)
//   r5 = param_va   (4-byte aligned pointer to 128-byte urd1_param struct)
//   returns 0 on clean CMD_QUIT, -1 on guard/param error, -2 on malloc failure,
//   -3 on serial transport error.
//
// struct urd1_param (128 bytes at r13):
//   +0x00: magic          (u32 = 0x31445255 "URD1")
//   +0x04: self_base      (u32 = exact runtime VA of URD1 offset 0x0000)
//   +0x08: text_start     (u32 = 0x08002000)
//   +0x0C: text_end       (u32 = APP header text_end, for optional scan)
//   +0x10: fn_malloc      (u32, required)
//   +0x14: fn_free        (u32, required)
//   +0x18: fn_open        (u32, required)
//   +0x1C: fn_close       (u32, required)
//   +0x20: fn_read        (u32, required)
//   +0x24: fn_write       (u32, required)
//   +0x28: fn_ioctl       (u32, required)
//   +0x2C: fn_lseek       (u32, required)
//   +0x30: fn_task_delay  (u32, optional; scanned on-device if 0)
//   +0x34: fn_co          (u32, optional; scanned on-device with fn_cf if both 0)
//   +0x38: fn_cf          (u32, optional; scanned on-device with fn_co if both 0)
//   +0x3C: resolved_flags (u32 output: bit0=co/cf active, bit1=taskDelay active,
//                                      bit2=co scanned, bit3=cf scanned,
//                                      bit4=taskDelay scanned)
//   +0x40..+0x5F: path_bin (32 B NUL-terminated ASCII, e.g. /dev1/X1G/APP/APP.BIN)
//   +0x60..+0x7F: path_bak (32 B NUL-terminated ASCII, e.g. /dev1/X1G/APP/APP.BAK)
//
// Workspace allocated via fn_malloc(0x10C00) in r14:
//   +0x0000: lock_held      (u32, 1 if fn_co(0x1e) acquired)
//   +0x0004: exit_code      (i32, 0 on clean CMD_QUIT, -3 on transport error)
//   +0x0008: resolved_flags (u32)
//   +0x000C: reserved       (u32)
//   +0x0020..+0x0037: resp_buf    (24 B SFR1 response packet)
//   +0x0040..+0x0057: req_hdr     (24 B SFL1 request header)
//   +0x0100..+0x04FF: crc_table   (1024 B IEEE 802.3 CRC-32 lookup table)
//   +0x0500..+0x08FF: req_payload (1024 B incoming request payload scratch)
//   +0x0C00..+0x10BFF: io_buf     (65536 B read-only I/O buffer)
//
// Wire framing (100% compatible with SFL1/SFR1 read-only subset):
//   CMD_READY     (0): target banner (val0=0x00010001 RO profile, val1=resolved_flags)
//   CMD_PROBE     (1): arg0=0 (path_bin) or 1 (path_bak) -> val0=size, val1=crc32
//   CMD_QUIT      (7): clean teardown -> OPT_TERMINAL restore, cf(), free(), return 0
//   CMD_READ_BASE (8): arg0=offset, arg1=len (1..65536) -> SFR1 + raw bytes
//   CMD_READ_MEM  (9): arg0=addr,   arg1=len (1..65536) -> SFR1 + raw bytes
//   All other commands (including SFL1 write/promote 2..6) -> ERR_CMD (-4).

.org 0x00000000
urd1_entry:
// Guard 1: r4 == "URD1" (0x31445255), r5 != 0, (r5 & 3) == 0
mov.l urd_p1_magic_guard,r2
cmp/eq r2,r4
bf urd_bad_guard
tst r5,r5
bt urd_bad_guard
mov r5,r0
tst #0x3,r0
bf urd_bad_guard

// Guard 2: param->magic == "URD1", param->self_base != 0, all 8 required fns != 0
mov.l @(0x00,r5),r1
cmp/eq r2,r1
bf urd_bad_guard
mov.l @(0x04,r5),r0         // self_base
tst r0,r0
bt urd_bad_guard
mov.l @(0x10,r5),r0         // fn_malloc
tst r0,r0
bt urd_bad_guard
mov.l @(0x14,r5),r0         // fn_free
tst r0,r0
bt urd_bad_guard
mov.l @(0x18,r5),r0         // fn_open
tst r0,r0
bt urd_bad_guard
mov.l @(0x1C,r5),r0         // fn_close
tst r0,r0
bt urd_bad_guard
mov.l @(0x20,r5),r0         // fn_read
tst r0,r0
bt urd_bad_guard
mov.l @(0x24,r5),r0         // fn_write
tst r0,r0
bt urd_bad_guard
mov.l @(0x28,r5),r0         // fn_ioctl
tst r0,r0
bt urd_bad_guard
mov.l @(0x2C,r5),r0         // fn_lseek
tst r0,r0
bt urd_bad_guard

// Guard 3: path_bin[0] != 0
mov r5,r1
add #0x40,r1
mov.b @r1,r0
tst r0,r0
bf urd_guard_ok

urd_bad_guard:
rts
mov #-0x1,r0

urd_guard_ok:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
mov.l r14,@-r15
sts.l PR,@-r15

mov r5,r13                  // r13 = param_va (preserved throughout session)
mov.l @(0x04,r13),r12       // r12 = self_base (PIC base)

// Allocate 0x10C00-byte workspace via param->fn_malloc
mov.l urd_p1_ws_size,r4
mov.l @(0x10,r13),r1
jsr @r1
nop
tst r0,r0
bf urd_alloc_ok
mov #-0x2,r0
bra urd_epilogue
nop

urd_alloc_ok:
mov r0,r14                  // r14 = workspace

// Zero workspace header [0..0x3F] (16 words)
mov r14,r1
mov #0x10,r2
mov #0x0,r0
urd_zero_ws:
mov.l r0,@r1
add #0x4,r1
dt r2
bf urd_zero_ws

// Build 256-entry IEEE 802.3 CRC-32 table at r14 + 0x0100
bsr urd_crc32_init
nop

// Resolve optional primitives (CONSOLE_co_lock, CONSOLE_cf_unlock, taskDelay)
// via on-device masked SH-4 signature scan over [text_start, text_end).
mov #0x0,r8                 // r8 = resolved_flags accumulator

// Optional co/cf pair: scan only when both are 0; only activate when both != 0
mov.l @(0x34,r13),r0        // fn_co
mov.l @(0x38,r13),r1        // fn_cf
tst r0,r0
bf urd_check_co_pair
tst r1,r1
bf urd_check_co_pair

// Scan for CONSOLE_co_lock
mov.l urd_p1_sig_co_off,r4
add r12,r4
bsr urd_scan_sig
nop
mov r0,r9                   // cand_co
tst r9,r9
bt urd_check_co_pair

// Scan for CONSOLE_cf_unlock
mov.l urd_p1_sig_cf_off,r4
add r12,r4
bsr urd_scan_sig
nop
tst r0,r0
bt urd_check_co_pair

// Both uniquely found (hits == 1): store into param and set scanned flags
mov.l r9,@(0x34,r13)
mov.l r0,@(0x38,r13)
mov #0x0C,r0                // bit2=co_scanned | bit3=cf_scanned
or r0,r8

urd_check_co_pair:
mov.l @(0x34,r13),r0
tst r0,r0
bt urd_check_delay
mov.l @(0x38,r13),r0
tst r0,r0
bt urd_check_delay
mov #0x01,r0                // bit0 = co/cf active
or r0,r8

urd_check_delay:
mov.l @(0x30,r13),r0        // fn_task_delay
tst r0,r0
bf urd_delay_active

mov.l urd_p1_sig_delay_off,r4
add r12,r4
bsr urd_scan_sig
nop
tst r0,r0
bt urd_flags_done
mov.l r0,@(0x30,r13)
mov #0x10,r0                // bit4 = taskDelay scanned
or r0,r8

urd_delay_active:
mov #0x02,r0                // bit1 = taskDelay active
or r0,r8

urd_flags_done:
mov.l r8,@(0x3C,r13)        // export resolved_flags to param
mov.l r8,@(0x08,r14)        // save resolved_flags in workspace

// Acquire console lock co(0x1e) when both co and cf are resolved
mov r8,r0
tst #0x01,r0
bt urd_co_skip
mov #0x1E,r4
mov.l @(0x34,r13),r1        // fn_co
jsr @r1
nop
tst r0,r0
bf urd_co_skip
mov #0x1,r0
mov.l r0,@(0x00,r14)        // lock_held = 1

urd_co_skip:
// Switch fd 0 (/tyCo/usb) to raw binary mode: ioctl(0, FIOSETOPTIONS=3, 0)
mov #0x0,r4
mov #0x3,r5
mov #0x0,r6
mov.l @(0x28,r13),r1        // fn_ioctl
jsr @r1
nop

// Send READY banner: cmd=0, seq=0, status=0, val0=0x00010001 (RO profile), val1=resolved_flags
mov #0x0,r4
mov #0x0,r5
mov.l urd_p1_proto_ver,r6
mov.l @(0x08,r14),r7
bsr urd_send_resp
nop
tst r0,r0
bt urd_main_loop
mov #-0x3,r0
mov.l r0,@(0x04,r14)        // exit_code = -3
bra urd_cleanup
nop

// ===========================================================================
// Main framed SFL1/SFR1 request loop (strictly read-only command subset)
// ===========================================================================
urd_main_loop:
// Sync on 4-byte magic: 'S'(0x53), 'F'(0x46), 'L'(0x4C), '1'(0x31)
mov #0x0,r8                 // match state 0..3
urd_sync_loop:
mov r14,r5
add #0x40,r5                // req_hdr
add r8,r5                   // &req_hdr[state]
mov #0x0,r4                 // fd 0
mov #0x1,r6                 // 1 byte
mov.l @(0x20,r13),r1        // fn_read
jsr @r1
nop
cmp/pl r0                   // r0 > 0?
bt urd_sync_got_byte
mov #-0x3,r0
mov.l r0,@(0x04,r14)        // EOF / read error -> clean exit (-3)
bra urd_cleanup
nop

urd_sync_got_byte:
mov r14,r1
add #0x40,r1
add r8,r1
mov.b @r1,r0
extu.b r0,r0

mov.l urd_p1_req_magic_off,r2
add r12,r2
add r8,r2
mov.b @r2,r3
extu.b r3,r3
cmp/eq r3,r0
bt urd_sync_advance

// Mismatch: if byte == 'S' (0x53), retain at req_hdr[0] and state = 1
cmp/eq #0x53,r0
bf urd_sync_reset
mov r14,r1
add #0x40,r1
mov.b r0,@r1
mov #0x1,r8
bra urd_sync_loop
nop

urd_sync_reset:
mov #0x0,r8
bra urd_sync_loop
nop

urd_sync_advance:
add #0x1,r8
mov r8,r0
cmp/eq #0x4,r0
bf urd_sync_loop

// Read remaining 20 header bytes into req_hdr + 4
mov #0x0,r4
mov r14,r5
add #0x44,r5
mov #0x14,r6
bsr urd_read_exact
nop
tst r0,r0
bt urd_hdr_ok
mov #-0x3,r0
mov.l r0,@(0x04,r14)
bra urd_cleanup
nop

urd_hdr_ok:
mov r14,r1
add #0x40,r1
mov.l @(0x04,r1),r8         // r8  = (seq << 16) | cmd
mov.l @(0x08,r1),r9         // r9  = arg0
mov.l @(0x0C,r1),r10        // r10 = arg1
mov.l @(0x10,r1),r11        // r11 = plen

// Validate plen <= 1024
mov.l urd_p1_max_payload,r2
cmp/hi r2,r11
bf urd_len_ok
mov r8,r4
mov #-0x3,r5                // ERR_LEN
mov r11,r6
mov r2,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_len_ok:
tst r11,r11
bt urd_check_crc
mov #0x0,r4
mov.l urd_p1_payload_off,r5
add r14,r5
mov r11,r6
bsr urd_read_exact
nop
tst r0,r0
bt urd_check_crc
mov #-0x3,r0
mov.l r0,@(0x04,r14)
bra urd_cleanup
nop

urd_check_crc:
mov #0x0,r4
mov r14,r5
add #0x40,r5
mov #0x14,r6
bsr urd_crc32_update
nop
tst r11,r11
bt urd_crc_done
mov r0,r4
mov.l urd_p1_payload_off,r5
add r14,r5
mov r11,r6
bsr urd_crc32_update
nop

urd_crc_done:
mov r14,r1
add #0x40,r1
mov.l @(0x14,r1),r2         // wire crc32
cmp/eq r2,r0
bt urd_dispatch
mov r8,r4
mov #-0x2,r5                // ERR_CRC
mov r0,r6
mov r2,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

// ===========================================================================
// Strictly read-only command dispatch (short bt -> bra trampolines)
// ===========================================================================
urd_dispatch:
extu.w r8,r0
cmp/eq #0x1,r0
bt urd_cmd_probe
cmp/eq #0x7,r0
bt urd_cmd_quit
cmp/eq #0x8,r0
bt urd_tramp_read_base
cmp/eq #0x9,r0
bt urd_tramp_read_mem

// Any other command (including SFL1 write/promote 2..6) is unconditionally rejected
mov r8,r4
mov #-0x4,r5                // ERR_CMD
mov r0,r6
mov #0x0,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_tramp_read_base:
bra urd_cmd_read_base
nop

urd_tramp_read_mem:
bra urd_cmd_read_mem
nop

// ---------------------------------------------------------------------------
// CMD 7: QUIT
// ---------------------------------------------------------------------------
urd_cmd_quit:
mov r8,r4
mov #0x0,r5
mov #0x0,r6
mov #0x0,r7
bsr urd_send_resp
nop
mov #0x0,r0
mov.l r0,@(0x04,r14)        // exit_code = 0
bra urd_cleanup
nop

// Pool 1 (reachable from urd1_entry .. urd_cmd_quit)
.align 4
urd_p1_magic_guard:
.long 0x31445255            // "URD1"
urd_p1_ws_size:
.long 0x00010C00            // 68,608 B workspace
urd_p1_proto_ver:
.long 0x00010001            // v1.0 read-only profile
urd_p1_max_payload:
.long 0x00000400            // 1024 B max request payload
urd_p1_payload_off:
.long 0x00000500
urd_p1_req_magic_off:
.long urd_req_magic_bytes
urd_p1_sig_co_off:
.long urd_sig_co
urd_p1_sig_cf_off:
.long urd_sig_cf
urd_p1_sig_delay_off:
.long urd_sig_delay

// ---------------------------------------------------------------------------
// CMD 1: PROBE (arg0: 0=path_bin, 1=path_bak) -> O_RDONLY hash
// ---------------------------------------------------------------------------
urd_cmd_probe:
tst r9,r9
bt urd_probe_bin
mov #0x1,r0
cmp/eq r0,r9
bt urd_probe_bak
mov r8,r4
mov #-0x5,r5                // ERR_ARG
mov r9,r6
mov #0x0,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_probe_bin:
mov r13,r4
add #0x40,r4                // path_bin
bra urd_probe_open
nop

urd_probe_bak:
mov r13,r4
add #0x60,r4                // path_bak
mov.b @r4,r0
tst r0,r0
bf urd_probe_open
mov r8,r4
mov #-0xB,r5                // -11: ERR_OPEN_BIN (empty bak path)
mov #-0x1,r6
mov #0x0,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_probe_open:
// open(path, O_RDONLY=0, 0)
mov #0x0,r5
mov #0x0,r6
mov.l @(0x18,r13),r1        // fn_open
jsr @r1
nop
cmp/pz r0
bt urd_probe_opened
mov r8,r4
mov #-0xB,r5                // -11: ERR_OPEN_BIN
mov r0,r6
mov #0x0,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_probe_opened:
mov r0,r9                   // r9  = fd
mov #0x0,r10                // r10 = total_size
mov #0x0,r11                // r11 = running_crc32

urd_probe_loop:
mov r9,r4
mov.l urd_p2_io_buf_off,r5
add r14,r5
mov.l urd_p2_io_buf_size,r6
mov.l @(0x20,r13),r1        // fn_read
jsr @r1
nop
tst r0,r0
bt urd_probe_eof
cmp/pl r0
bt urd_probe_chunk

// Read error: close(fd) and report ERR_BASE_READ (-14)
mov.l r0,@-r15
mov r9,r4
mov.l @(0x1C,r13),r1        // fn_close
jsr @r1
nop
mov.l @r15+,r7              // val1 = read rc
mov r8,r4
mov #-0xE,r5                // -14: ERR_BASE_READ
mov r10,r6                  // val0 = bytes read so far
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_probe_chunk:
add r0,r10                  // total_size += n
mov r11,r4                  // seed
mov.l urd_p2_io_buf_off,r5
add r14,r5
mov r0,r6                   // n
bsr urd_crc32_update
nop
mov r0,r11
bra urd_probe_loop
nop

urd_probe_eof:
mov r9,r4
mov.l @(0x1C,r13),r1        // fn_close
jsr @r1
nop
mov r8,r4
mov #0x0,r5
mov r10,r6                  // val0 = total_size
mov r11,r7                  // val1 = crc32
bsr urd_send_resp
nop
bra urd_main_loop
nop

// ---------------------------------------------------------------------------
// CMD 8: READ_BASE (arg0 = file_offset, arg1 = length 1..65536) -> O_RDONLY
// ---------------------------------------------------------------------------
urd_cmd_read_base:
tst r10,r10
bt urd_rb_bad_arg
mov.l urd_p2_io_buf_size,r2
cmp/hi r2,r10
bf urd_rb_arg_ok

urd_rb_bad_arg:
mov r8,r4
mov #-0x5,r5                // ERR_ARG
mov r9,r6
mov r10,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_rb_arg_ok:
// open(path_bin, O_RDONLY=0, 0)
mov r13,r4
add #0x40,r4
mov #0x0,r5
mov #0x0,r6
mov.l @(0x18,r13),r1        // fn_open
jsr @r1
nop
cmp/pz r0
bt urd_rb_opened
mov r8,r4
mov #-0xB,r5                // -11: ERR_OPEN_BIN
mov r0,r6
mov #0x0,r7
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_rb_opened:
mov r0,r11                  // r11 = fd
// lseek(fd, offset=r9, SEEK_SET=0)
mov r11,r4
mov r9,r5
mov #0x0,r6
mov.l @(0x2C,r13),r1        // fn_lseek
jsr @r1
nop
cmp/pz r0
bt urd_rb_seek_ok
mov.l r0,@-r15
mov r11,r4
mov.l @(0x1C,r13),r1        // fn_close
jsr @r1
nop
mov.l @r15+,r7
mov r8,r4
mov #-0xD,r5                // -13: ERR_SEEK
mov r9,r6
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_rb_seek_ok:
// Read up to r10 bytes into io_buf (looping through short reads until EOF)
mov #0x0,r9                 // r9 = bytes_read so far
urd_rb_read_loop:
cmp/hs r10,r9               // bytes_read >= requested?
bt urd_rb_read_done
mov r11,r4                  // fd
mov.l urd_p2_io_buf_off,r5
add r14,r5
add r9,r5                   // io_buf + bytes_read
mov r10,r6
sub r9,r6                   // requested - bytes_read
mov.l @(0x20,r13),r1        // fn_read
jsr @r1
nop
tst r0,r0
bt urd_rb_read_done         // EOF
cmp/pl r0
bt urd_rb_got_bytes

// Read error: close(fd) and return ERR_BASE_READ (-14)
mov.l r0,@-r15
mov r11,r4
mov.l @(0x1C,r13),r1        // fn_close
jsr @r1
nop
mov.l @r15+,r7
mov r8,r4
mov #-0xE,r5                // -14: ERR_BASE_READ
mov r9,r6
bsr urd_send_resp
nop
bra urd_main_loop
nop

urd_rb_got_bytes:
add r0,r9
bra urd_rb_read_loop
nop

urd_rb_read_done:
mov r11,r4
mov.l @(0x1C,r13),r1        // fn_close
jsr @r1
nop

// Compute CRC-32 over io_buf[0..r9-1] (0 when r9 == 0)
mov #0x0,r11
tst r9,r9
bt urd_rb_send
mov #0x0,r4
mov.l urd_p2_io_buf_off,r5
add r14,r5
mov r9,r6
bsr urd_crc32_update
nop
mov r0,r11

urd_rb_send:
mov r8,r4
mov #0x0,r5
mov r9,r6                   // val0 = actual byte count
mov r11,r7                  // val1 = crc32
bsr urd_send_resp
nop
tst r0,r0
bf urd_transport_abort
tst r9,r9
bt urd_main_loop_b1
mov #0x1,r4
mov.l urd_p2_io_buf_off,r5
add r14,r5
mov r9,r6
bsr urd_write_exact
nop
tst r0,r0
bt urd_main_loop_b1

urd_transport_abort:
mov #-0x3,r0
mov.l r0,@(0x04,r14)
bra urd_cleanup
nop

urd_main_loop_b1:
bra urd_main_loop
nop

// ---------------------------------------------------------------------------
// CMD 9: READ_MEM (arg0 = src_va, arg1 = length 1..65536) -> bytewise copy
// ---------------------------------------------------------------------------
urd_cmd_read_mem:
tst r10,r10
bt urd_rm_bad_arg
mov.l urd_p2_io_buf_size,r2
cmp/hi r2,r10
bf urd_rm_arg_ok

urd_rm_bad_arg:
mov r8,r4
mov #-0x5,r5                // ERR_ARG
mov r9,r6
mov r10,r7
bsr urd_send_resp
nop
bra urd_main_loop_b1
nop

urd_rm_arg_ok:
// Bytewise copy from r9 (src_va) into io_buf (safe for unaligned/NOR reads)
mov r9,r1
mov.l urd_p2_io_buf_off,r2
add r14,r2
mov r10,r3
urd_rm_copy:
mov.b @r1+,r0
mov.b r0,@r2
add #0x1,r2
dt r3
bf urd_rm_copy

// Compute CRC-32 over io_buf[0..r10-1]
mov #0x0,r4
mov.l urd_p2_io_buf_off,r5
add r14,r5
mov r10,r6
bsr urd_crc32_update
nop
mov r0,r11

// Send SFR1 header (val0 = len, val1 = crc32), then raw bytes
mov r8,r4
mov #0x0,r5
mov r10,r6
mov r11,r7
bsr urd_send_resp
nop
tst r0,r0
bf urd_transport_abort
mov #0x1,r4
mov.l urd_p2_io_buf_off,r5
add r14,r5
mov r10,r6
bsr urd_write_exact
nop
tst r0,r0
bf urd_transport_abort
bra urd_main_loop_b1
nop

// Pool 2 (reachable from urd_cmd_probe .. urd_cmd_read_mem)
.align 4
urd_p2_io_buf_off:
.long 0x00000C00
urd_p2_io_buf_size:
.long 0x00010000            // 65,536 B

// ===========================================================================
// Clean teardown: drain TX -> restore OPT_TERMINAL -> cf() -> free(ws)
// ===========================================================================
urd_cleanup:
// Allow /tyCo/usb TX ring to flush final SFR1 reply before restoring OPT_CRMOD
mov.l @(0x30,r13),r1        // fn_task_delay
tst r1,r1
bt urd_skip_delay
mov #0xA,r4                 // 10 ticks (~100 ms)
jsr @r1
nop

urd_skip_delay:
// Restore fd 0 to OPT_TERMINAL: ioctl(0, FIOSETOPTIONS=3, 0x7F)
mov #0x0,r4
mov #0x3,r5
mov #0x7F,r6
mov.l @(0x28,r13),r1        // fn_ioctl
jsr @r1
nop

// Release console lock cf() only if acquired
mov.l @(0x00,r14),r0
tst r0,r0
bt urd_skip_cf
mov.l @(0x38,r13),r1        // fn_cf
jsr @r1
nop

urd_skip_cf:
// Load exit_code before freeing workspace
mov.l @(0x04,r14),r8
mov r14,r4
mov.l @(0x14,r13),r1        // fn_free
jsr @r1
nop
mov r8,r0

urd_epilogue:
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ===========================================================================
// Helper: urd_crc32_init() -> builds 256-entry IEEE CRC-32 table at ws+0x0100
// ===========================================================================
urd_crc32_init:
mov.l urd_p3_crc_tbl_off,r1
add r14,r1
mov.l urd_p3_crc_poly,r3
mov #0x0,r4
mov.l urd_p3_c256,r6
urd_ci_outer:
mov r4,r0
mov #0x8,r5
urd_ci_inner:
shlr r0
bf urd_ci_noxor
xor r3,r0
urd_ci_noxor:
dt r5
bf urd_ci_inner
mov.l r0,@r1
add #0x4,r1
add #0x1,r4
cmp/eq r6,r4
bf urd_ci_outer
rts
nop

// ===========================================================================
// Helper: urd_crc32_update(r4=seed, r5=buf, r6=len) -> r0=crc32
// ===========================================================================
urd_crc32_update:
tst r6,r6
bf urd_cu_go
rts
mov r4,r0

urd_cu_go:
mov.l urd_p3_crc_tbl_off,r7
add r14,r7
not r4,r2                   // r2 = ~seed
urd_cu_loop:
mov.b @r5+,r0
extu.b r0,r0
xor r2,r0
extu.b r0,r0
shll2 r0
mov.l @(r0,r7),r3
shlr8 r2
xor r3,r2
dt r6
bf urd_cu_loop
rts
not r2,r0

// ===========================================================================
// Helper: urd_scan_sig(r4=sig_table_va) -> unique match VA in r0 (0 if != 1)
//
// sig_table layout: 16 x u16 pattern[0..15] followed by 16 x u16 mask[0..15].
// Pattern[0] must have bit 15 == 0 and mask[0] == 0xFFFF (all 3 sigs use 0x2F86).
// ===========================================================================
urd_scan_sig:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15

mov r4,r8                   // r8  = sig_table
mov #0x0,r9                 // r9  = hits
mov #0x0,r10                // r10 = last_match_va

mov.l @(0x08,r13),r1        // r1 = text_start
mov.l @(0x0C,r13),r2        // r2 = text_end
cmp/hi r1,r2                // text_end > text_start?
bf urd_scan_zero
mov r2,r0
sub r1,r0                   // span = text_end - text_start
mov #0x20,r5
cmp/hs r5,r0                // span >= 32?
bf urd_scan_zero

add #-0x1E,r2               // end_limit = text_end - 30 (last start = text_end - 32)
mov.w @r8,r3                // pat[0] (0x2F86, non-negative signed 16-bit)

urd_scan_fast:
mov.w @r1+,r0
cmp/eq r3,r0
bt urd_scan_verify
urd_scan_next:
cmp/hi r1,r2
bt urd_scan_fast
bra urd_scan_finish
nop

urd_scan_verify:
mov r1,r5                   // r5 = cand + 2
mov r8,r6
add #0x2,r6                 // pat + 2
mov r8,r7
add #0x22,r7                // msk + 2
mov #0xF,r11                // 15 remaining insns
urd_scan_cmp:
mov.w @r5+,r0
extu.w r0,r0
mov.w @r7+,r4
extu.w r4,r4
and r4,r0
mov.w @r6+,r4
extu.w r4,r4
cmp/eq r4,r0
bf urd_scan_next
dt r11
bf urd_scan_cmp

// All 16 masked halfwords matched
add #0x1,r9
mov r1,r10
add #-0x2,r10
mov #0x2,r0
cmp/hs r0,r9                // abort early if hits >= 2 (ambiguous)
bf urd_scan_next

urd_scan_zero:
mov #0x0,r0
bra urd_scan_ret
nop

urd_scan_finish:
mov #0x1,r0
cmp/eq r0,r9
bf urd_scan_zero
mov r10,r0

urd_scan_ret:
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ===========================================================================
// Helper: urd_read_exact(r4=fd, r5=buf, r6=len) -> 0 on full read, -1 on EOF/err
// ===========================================================================
urd_read_exact:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8
mov r5,r9
mov r6,r10

urd_re_loop:
tst r10,r10
bt urd_re_ok
mov r8,r4
mov r9,r5
mov r10,r6
mov.l @(0x20,r13),r1        // fn_read
jsr @r1
nop
cmp/pl r0
bf urd_re_err
add r0,r9
sub r0,r10
bra urd_re_loop
nop

urd_re_ok:
mov #0x0,r0
bra urd_re_ret
nop

urd_re_err:
mov #-0x1,r0

urd_re_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ===========================================================================
// Helper: urd_write_exact(r4=fd, r5=buf, r6=len) -> 0 on full write, -1 on err
// ===========================================================================
urd_write_exact:
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
sts.l PR,@-r15
mov r4,r8
mov r5,r9
mov r6,r10

urd_we_loop:
tst r10,r10
bt urd_we_ok
mov r8,r4
mov r9,r5
mov r10,r6
mov.l @(0x24,r13),r1        // fn_write
jsr @r1
nop
cmp/pl r0
bf urd_we_err
add r0,r9
sub r0,r10
bra urd_we_loop
nop

urd_we_ok:
mov #0x0,r0
bra urd_we_ret
nop

urd_we_err:
mov #-0x1,r0

urd_we_ret:
lds.l @r15+,PR
mov.l @r15+,r10
mov.l @r15+,r9
rts
mov.l @r15+,r8

// ===========================================================================
// Helper: urd_send_resp(r4=(seq<<16)|cmd, r5=status, r6=val0, r7=val1) -> 0/-1
// ===========================================================================
urd_send_resp:
sts.l PR,@-r15
mov r14,r1
add #0x20,r1                // resp_buf
mov.l urd_p3_resp_magic,r0  // "SFR1"
mov.l r0,@(0x00,r1)
mov.l r4,@(0x04,r1)
mov.l r5,@(0x08,r1)
mov.l r6,@(0x0C,r1)
mov.l r7,@(0x10,r1)

// Inline CRC-32 over resp_buf[0..19]
mov #0x0,r4
mov r1,r5
mov #0x14,r6
bsr urd_crc32_update
nop
mov r14,r1
add #0x20,r1
mov.l r0,@(0x14,r1)

// Write all 24 bytes to fd 1
mov #0x1,r4
mov r1,r5
mov #0x18,r6
bsr urd_write_exact
nop
lds.l @r15+,PR
rts
nop

// ===========================================================================
// Pool 3 and PIC data tables
// ===========================================================================
.align 4
urd_p3_crc_tbl_off:
.long 0x00000100
urd_p3_crc_poly:
.long 0xEDB88320
urd_p3_c256:
.long 0x00000100
urd_p3_resp_magic:
.long 0x31524653            // "SFR1"

urd_req_magic_bytes:
.byte 0x53, 0x46, 0x4C, 0x31    // "SFL1"

// 16-insn masked SH-4 signatures (unique across all 7 analyzed JDM+EU builds)
.align 4
urd_sig_co:
.word 0x2F86, 0x2F96, 0x2FE6, 0x4F22, 0x6EF3, 0xD100, 0x410B, 0x6943
.word 0x2008, 0x8F27, 0xE0FF, 0xD800, 0xD100, 0x410B, 0x0009, 0x6182
.word 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFF00, 0xFFFF, 0xFFFF
.word 0xFFFF, 0xFFFF, 0xFFFF, 0xFF00, 0xFF00, 0xFFFF, 0xFFFF, 0xFFFF

urd_sig_cf:
.word 0x2F86, 0x2FE6, 0x4F22, 0xD100, 0x410B, 0x6EF3, 0x2008, 0x8F17
.word 0xE0FF, 0xD800, 0xD100, 0x410B, 0x0009, 0x6182, 0x3100, 0x8F0F
.word 0xFFFF, 0xFFFF, 0xFFFF, 0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
.word 0xFFFF, 0xFF00, 0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF

urd_sig_delay:
.word 0x2F86, 0xD100, 0xD200, 0x2F96, 0x2FA6, 0x2FE6, 0x4F22, 0x6843
.word 0x6222, 0x6A13, 0x6912, 0x4215, 0x8F12, 0x6EF3, 0xD100, 0x410B
.word 0xFFFF, 0xFF00, 0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
.word 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFF00, 0xFFFF
