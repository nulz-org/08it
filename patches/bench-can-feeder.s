// Position-independent SH-4 background CAN mailbox feeder (DFED) for bench
// showcase recording over USB CDC with zero external CAN hardware.
//
// Uploaded temporarily into an OSM_Malloc buffer alongside a pre-encoded
// schedule of CAN frame snapshots, started via:
//   call <code_va>,<ctx_va>
// and cleanly stopped when the host writes ctx->stop_flag = 1 and waits for
// ctx->state == 2 before calling OSM_Free.
//
// Context layout (ctx @ 4-byte aligned address, 64 bytes):
//   +0x00 u32 magic           0x44454644 ("DFED")
//   +0x04 u32 stop_flag       0 = run, nonzero = stop and exit worker task
//   +0x08 u32 state           0 = idle, 1 = running, 2 = exited cleanly
//   +0x0C u32 tick_index      current schedule tick (0..num_ticks-1)
//   +0x10 u32 num_ticks       total ticks in schedule (>= 1)
//   +0x14 u32 frames_per_tick fixed CAN records per tick (1..17)
//   +0x18 u32 delay_ticks     VxWorks taskDelay interval (>= 1; 5 = 50 ms)
//   +0x1C u32 loop_mode       1 = wrap to 0, 0 = hold last tick
//   +0x20 u32 fn_task_spawn   VxWorks taskSpawn VA
//   +0x24 u32 fn_task_delay   VxWorks taskDelay VA
//   +0x28 u32 fn_tick_get     VxWorks tickGet VA
//   +0x2C u32 mailboxes_base  MFS1 mailboxes array VA (17 x 40 B)
//   +0x30 u32 data_ptr        array of num_ticks * frames_per_tick 12-B records
//   +0x34 u32 task_id         taskSpawn return value written by dfed_start
//   +0x38 u32 cycles_done     monotonic heartbeat incremented each worker cycle
//   +0x3C char task_name[4]   NUL-terminated VxWorks task name ("DFD\0")
//
// Record layout (12 bytes, 4-byte aligned):
//   +0x00 u8  mb_idx          0..16 (0xFF = skip)
//   +0x01 u8  dlc             0..8
//   +0x02 u16 reserved        0
//   +0x04 u32 data_lo         CAN payload bytes 0..3 (LE)
//   +0x08 u32 data_hi         CAN payload bytes 4..7 (LE)

.org 0x00000000

// Entry 0 (+0x0000): int dfed_start(void *ctx = r4) -> task_id or -1
dfed_start:
mov.l r8,@-r15
sts.l PR,@-r15
mov r4,r8
tst r8,r8
bt dfed_start_err

mov.l @(0x00,r8),r0         // magic == "DFED"?
mov.l dfed_magic,r1
cmp/eq r1,r0
bf dfed_start_err

mov.l @(0x10,r8),r0         // num_ticks >= 1?
tst r0,r0
bt dfed_start_err

mov.l @(0x14,r8),r0         // 1 <= frames_per_tick <= 17?
tst r0,r0
bt dfed_start_err
mov #0x11,r1
cmp/hi r1,r0
bt dfed_start_err

mov.l @(0x20,r8),r0         // fn_task_spawn != 0?
tst r0,r0
bt dfed_start_err
mov.l @(0x24,r8),r0         // fn_task_delay != 0?
tst r0,r0
bt dfed_start_err
mov.l @(0x28,r8),r0         // fn_tick_get != 0?
tst r0,r0
bt dfed_start_err
mov.l @(0x2C,r8),r0         // mailboxes_base != 0?
tst r0,r0
bt dfed_start_err
mov.l @(0x30,r8),r0         // data_ptr != 0?
tst r0,r0
bt dfed_start_err

// Reset runtime status fields before spawning worker
mov #0x0,r0
mov.l r0,@(0x04,r8)         // stop_flag = 0
mov.l r0,@(0x08,r8)         // state = 0
mov.l r0,@(0x0C,r8)         // tick_index = 0
mov.l r0,@(0x34,r8)         // task_id = 0
mov.l r0,@(0x38,r8)         // cycles_done = 0

// taskSpawn(name, prio=125, opts=0, stack=4096, entry=dfed_worker, ctx, 0..0)
add #-0x2C,r15
mova dfed_worker,r0
mov.l r0,@(0x00,r15)        // entryPt = runtime PIC dfed_worker
mov.l r8,@(0x04,r15)        // arg1 = ctx
mov #0x0,r0
mov.l r0,@(0x08,r15)
mov.l r0,@(0x0C,r15)
mov.l r0,@(0x10,r15)
mov.l r0,@(0x14,r15)
mov.l r0,@(0x18,r15)
mov.l r0,@(0x1C,r15)
mov.l r0,@(0x20,r15)
mov.l r0,@(0x24,r15)
mov.l r0,@(0x28,r15)

mov r8,r4
add #0x3C,r4                // name = ctx + 0x3C ("DFD\0")
mov #0x7D,r5                // priority = 125 (above HDLMFD_Task 151, below USB/HMI)
mov #0x0,r6                 // options = 0
mov.l dfed_stack_sz,r7      // stackSize = 4096
mov.l @(0x20,r8),r1         // fn_task_spawn
jsr @r1
nop
add #0x2C,r15
mov.l r0,@(0x34,r8)         // task_id = rc
lds.l @r15+,PR
rts
mov.l @r15+,r8

dfed_start_err:
mov #-0x1,r0
lds.l @r15+,PR
rts
mov.l @r15+,r8

.align 4
dfed_magic:
.long 0x44454644            // "DFED"
dfed_stack_sz:
.long 0x00001000            // 4096 B task stack

// Worker task entry (4-byte aligned for mova): int dfed_worker(void *ctx = r4)
.align 4
dfed_worker:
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

mov r4,r8                   // r8 = ctx
mov #0x1,r0
mov.l r0,@(0x08,r8)         // state = 1 (running)

dfed_loop:
mov.l @(0x04,r8),r0         // stop_flag != 0?
tst r0,r0
bf dfed_exit

mov.l @(0x0C,r8),r9         // r9 = cur_tick
mov.l @(0x10,r8),r1         // r1 = num_ticks
cmp/hs r1,r9
bf dfed_ti_ok
mov #0x0,r9
dfed_ti_ok:
mov.l @(0x14,r8),r10        // r10 = frames_per_tick
dmulu.l r9,r10
sts MACL,r0                 // r0 = cur_tick * frames_per_tick
shll2 r0                    // * 4
mov r0,r1
shll r0                     // * 8
add r1,r0                   // * 12
mov.l @(0x30,r8),r11        // data_ptr
add r0,r11                  // r11 = &records[cur_tick * frames_per_tick]

mov.l @(0x28,r8),r1         // tickGet()
jsr @r1
nop
mov r0,r12                  // r12 = now_tick
mov.l @(0x2C,r8),r13        // r13 = mailboxes_base

dfed_floop:
mov.b @(0x00,r11),r0        // mb_idx
extu.b r0,r2
mov.b @(0x01,r11),r0        // dlc
extu.b r0,r3
mov #0x11,r0                // reject mb_idx >= 17 (including 0xFF skip)
cmp/hs r0,r2
bt dfed_fnext
mov #0x08,r0                // reject dlc > 8
cmp/hi r0,r3
bt dfed_fnext

// mb = mailboxes_base + mb_idx * 40
mov r2,r0
shll2 r0                    // * 4
mov r0,r1
shll2 r0
shll r0                     // * 32
shll r1                     // * 8
add r1,r0                   // * 40
add r13,r0
mov r0,r4                   // r4 = mailbox ptr

// Seqlock double-buffered publish matching v6_callback_entry
mov.l @(0x20,r4),r5         // pub_gen
add #0x1,r5                 // new_gen
mov r5,r0
and #0x1,r0
shll2 r0
shll2 r0                    // (new_gen & 1) * 16
mov r4,r6
add r0,r6                   // r6 = target 16-byte slot

mov.l @(0x04,r11),r0        // payload[0..3]
mov.l r0,@(0x00,r6)
mov.l @(0x08,r11),r0        // payload[4..7]
mov.l r0,@(0x04,r6)
mov.l r12,@(0x08,r6)        // tick_10ms
mov.l r3,@(0x0C,r6)         // dlc in byte 0, upper 3 bytes zero (LE)
mov.l r5,@(0x20,r4)         // publish new_gen last

dfed_fnext:
add #0x0C,r11
dt r10
bf dfed_floop

// Heartbeat & advance tick_index
mov.l @(0x38,r8),r0
add #0x1,r0
mov.l r0,@(0x38,r8)

add #0x1,r9
mov.l @(0x10,r8),r1         // num_ticks
cmp/hs r1,r9
bf dfed_set_ti
mov.l @(0x1C,r8),r0         // loop_mode
tst r0,r0
bt dfed_hold_last
mov #0x0,r9
bra dfed_set_ti
nop
dfed_hold_last:
mov r1,r9
add #-0x1,r9
dfed_set_ti:
mov.l r9,@(0x0C,r8)

// Sleep delay_ticks (minimum 1 tick so worker never starves CPU)
mov.l @(0x18,r8),r4
cmp/pl r4
bt dfed_do_dly
mov #0x1,r4
dfed_do_dly:
mov.l @(0x24,r8),r1         // taskDelay(r4)
jsr @r1
nop
bra dfed_loop
nop

dfed_exit:
mov #0x2,r0
mov.l r0,@(0x08,r8)         // state = 2 (exited cleanly)
lds.l @r15+,MACL
lds.l @r15+,MACH
lds.l @r15+,PR
mov.l @r15+,r14
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
rts
mov #0x0,r0
