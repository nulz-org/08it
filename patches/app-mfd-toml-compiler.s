// Native SH-4 LE on-device TOML parser & MFDC v3 overlay compiler.
//
// Placed at 0x098DB800 inside the verified zero-reference cave [0x098DB800..0x098DDEF0)
// (9,968 bytes available, right after embedded MFDC in the freed INDEX pool).
//
// ABI Header (0x098DB800):
//   +0x00 u32 magic   = 0x4C4D4F54 ("TOML")
//   +0x04 u32 version = 1
//   +0x08 entry: s32 toml_compile_overlay(
//       r4 = const char *toml_ptr,     // NUL-terminated UTF-8/ASCII TOML
//       r5 = u32 toml_len,             // byte length (< 16384)
//       r6 = const u8 *base_mfdc,      // valid MFDC v3 base container
//       r7 = u8 *out_mfdc,             // 16384-byte output buffer
//       @(0, sp) = u8 *scratch_8k,     // 8192-byte scratch workspace
//       @(4, sp) = crc32_fn            // u32 fn(u32 seed, void *ptr, u32 len)
//   ) -> s32:
//       > 0  : total compiled MFDC v3 size in bytes (4-byte aligned, CRC-32 finalized)
//       == 0 : [mfd] reset_hdd_config = true requested
//       < 0  : error code (-1 bad args, -2 syntax, -3 capacity/limit)
//
// Supported TOML sections:
//   [mfd]              reset_hdd_config, default_timeout_ms
//   [signal.<name>]    can_id, start_byte, start_bit, bit_length, type (U08/S08/U8/S8/U16/S16/S32),
//                      byte_order ("big"|"little"), scale, offset, valid_min, valid_max,
//                      clamp_min, clamp_max, unit
//   [computed.<name>]  op (avg/min/max/diff/sub/abs_diff/sum/add/bit_or/hypot/fallback_or),
//                      a, b, sources = ["a", "b"], scale, offset, valid_min, valid_max,
//                      clamp_min, clamp_max, unit
//   [slot.<name>]      content_id, signal, title, picker/picker_title, unit, scale_min, scale_max,
//                      warn_low, warn_high, ticks = [...], digital_format, layout_subtype
//   [page.<1..4|A..G>] layout ("6"|"6small"|"small6"|"1+2"), slots = ["name[:view]", ...]
//
// Zero FPU usage (pure integer Q16 -> IEEE-754 float32 conversion).

.org 0x098DB800

toml_hdr_magic:
.long 0x4C4D4F54            // "TOML"
toml_hdr_ver:
.long 0x00000001            // ABI v1

// ===========================================================================
// Entry (+0x08): toml_compile_overlay
// ===========================================================================
toml_compile_overlay:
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
// Saved 10 regs = 40 B (0x28): caller @(0,sp) is @(0x28,r15), @(4,sp) is @(0x2C,r15)
mov.l @(0x28,r15),r14       // r14 = scratch_8k
mov.l @(0x2C,r15),r13       // r13 = crc32_fn

// Validate arguments
tst r4,r4
bt tc_err1
tst r6,r6
bt tc_err1
tst r7,r7
bt tc_err1
tst r14,r14
bt tc_err1
tst r13,r13
bt tc_err1
mov.l tc_max_in_sz,r0
cmp/hs r0,r5                // toml_len >= 16384?
bt tc_err1
mov.l @r6,r0                // base_mfdc.magic == "MFDC"?
mov.l tc_mfdc_magic,r1
cmp/eq r1,r0
bf tc_err1
mov.l @(0x04,r6),r0         // base_mfdc.version == 3?
cmp/eq #0x3,r0
bf tc_err1

// Zero scratch_8k (2048 u32 words)
mov r14,r1
mov.l tc_scratch_words,r2
mov #0x0,r0
tc_zero_lp:
mov.l r0,@r1
add #0x4,r1
dt r2
bf tc_zero_lp

// Initialize scratch header (+0x00..+0x3F)
//   +0x00 reset_hdd=0
//   +0x04 default_timeout_ticks=200 (2000 ms)
//   +0x14 str_cur=1 (offset 0 reserved as empty string "")
//   +0x20 base_mfdc, +0x24 out_mfdc, +0x28 crc32_fn
mov.l tc_def_tmo,r0
mov.l r0,@(0x04,r14)
mov #0x1,r0
mov.l r0,@(0x14,r14)
mov.l r6,@(0x20,r14)
mov.l r7,@(0x24,r14)
mov.l r13,@(0x28,r14)

// Ensure NUL-terminated input (caller already placed NUL at toml_ptr[toml_len])
mov r4,r8                   // r8 = cursor
mov r4,r9
add r5,r9                   // r9 = end_ptr

// Parse TOML lines into scratch
bsr tc_parse_all
nop
tst r0,r0
bf tc_ret                   // negative error code

// Check if reset_hdd_config = true
mov.l @(0x00,r14),r0
tst r0,r0
bf tc_ret_zero

// Emit merged MFDC v3 into out_mfdc
mov.l tc_fn_emit,r0
jsr @r0
nop
bra tc_ret
nop

tc_ret_zero:
mov #0x0,r0
bra tc_ret
nop
tc_err1:
mov #-0x1,r0
tc_ret:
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
tc_max_in_sz:
.long 0x00004000
tc_mfdc_magic:
.long 0x4344464D            // "MFDC"
tc_scratch_words:
.long 0x00000800            // 2048 words = 8192 B
tc_def_tmo:
.long 0x000000C8            // 200 ticks (2000 ms)
tc_fn_emit:
.long tc_emit_mfdc

// ===========================================================================
// Helper: tc_skip_ws (r8 = cursor, r9 = end) -> advances past ' ', '\t', '\r'
// ===========================================================================
tc_skip_ws:
cmp/hs r9,r8
bt tc_sw_done
mov.b @r8,r0
cmp/eq #0x20,r0
bt tc_sw_inc
cmp/eq #0x09,r0
bt tc_sw_inc
cmp/eq #0x0d,r0
bf tc_sw_done
tc_sw_inc:
bra tc_skip_ws
add #0x1,r8
tc_sw_done:
rts
nop

// Helper: tc_skip_line (r8 = cursor, r9 = end) -> advances past '\n'
tc_skip_line:
cmp/hs r9,r8
bt tc_sl_done
mov.b @r8+,r0
cmp/eq #0x0a,r0
bf tc_skip_line
tc_sl_done:
rts
nop

// Helper: tc_streq_ci (r4 = str_a, r5 = str_b) -> r0 = 1 if equal (ASCII CI), else 0
tc_streq_ci:
tc_sc_lp:
mov.b @r4+,r1
extu.b r1,r1
mov.b @r5+,r2
extu.b r2,r2
// fold A-Z -> a-z for r1
mov #0x41,r0
cmp/hs r0,r1
bf tc_sc_r2
mov #0x5a,r0
cmp/hi r0,r1
bt tc_sc_r2
add #0x20,r1
tc_sc_r2:
mov #0x41,r0
cmp/hs r0,r2
bf tc_sc_cmp
mov #0x5a,r0
cmp/hi r0,r2
bt tc_sc_cmp
add #0x20,r2
tc_sc_cmp:
cmp/eq r1,r2
bf tc_sc_no
tst r1,r1
bf tc_sc_lp
rts
mov #0x1,r0
tc_sc_no:
rts
mov #0x0,r0

// Helper: tc_alloc_str (r4 = src_cstr, r14 = scratch) -> r0 = u16 offset in scratch_str (or 0 on overflow)
tc_alloc_str:
mov.l @(0x14,r14),r2        // str_cur
mov.l tc_as_base,r3         // 0x0C00
add r14,r3
add r2,r3                   // dst = scratch + 0x0C00 + str_cur
mov r2,r6                   // save start off
mov.l tc_as_max,r5          // 5100
tc_as_lp:
cmp/hs r5,r2
bt tc_as_ovf
mov.b @r4+,r0
mov.b r0,@r3
add #0x1,r3
add #0x1,r2
tst r0,r0
bf tc_as_lp
mov.l r2,@(0x14,r14)
rts
mov r6,r0
tc_as_ovf:
rts
mov #0x0,r0

.align 4
tc_as_base:
.long 0x00000C00
tc_as_max:
.long 0x000013EC            // 5100 B inside 5120 B scratch_str

// Helper: tc_parse_ident (r8=cur, r9=end, r4=dst, r5=max_len) -> r0=len, updates r8
// Stops on whitespace, '=', ']', '[', '.', '#', ',', '\n', '\r', '"'
tc_parse_ident:
mov #0x0,r2                 // len
tc_pi_lp:
cmp/hs r9,r8
bt tc_pi_end
mov.b @r8,r0
extu.b r0,r1
// Allow A-Z, a-z, 0-9, '_', '-'
mov #0x30,r0
cmp/hs r0,r1
bf tc_pi_chk_dash
mov #0x39,r0
cmp/hi r0,r1
bf tc_pi_ok
mov #0x41,r0
cmp/hs r0,r1
bf tc_pi_end
mov #0x5a,r0
cmp/hi r0,r1
bf tc_pi_ok
mov #0x5f,r0                // '_'
cmp/eq r0,r1
bt tc_pi_ok
mov #0x61,r0
cmp/hs r0,r1
bf tc_pi_end
mov #0x7a,r0
cmp/hi r0,r1
bt tc_pi_end
bra tc_pi_ok
nop
tc_pi_chk_dash:
mov #0x2d,r0                // '-'
cmp/eq r0,r1
bf tc_pi_end
tc_pi_ok:
add #0x1,r8
cmp/hs r5,r2                // len >= max_len? (keep consuming, drop overflow chars)
bt tc_pi_lp
mov r1,r0
mov.b r0,@r4
add #0x1,r4
bra tc_pi_lp
add #0x1,r2
tc_pi_end:
mov #0x0,r0
mov.b r0,@r4
rts
mov r2,r0

// Helper: tc_parse_quoted (r8=cur at '"', r9=end, r4=dst, r5=max_len) -> r0=len (>=0) or -1
// Converts UTF-8 "°C" (0xC2 0xB0 0x43) -> EUC-JP (0xA1 0xEE) automatically!
tc_parse_quoted:
cmp/hs r9,r8
bt tc_pq_err
mov.b @r8,r0
cmp/eq #0x22,r0             // '"'
bf tc_pq_err
add #0x1,r8
mov #0x0,r2                 // len
tc_pq_lp:
cmp/hs r9,r8
bt tc_pq_err
mov.b @r8+,r0
extu.b r0,r1
mov #0x22,r0                // closing '"'
cmp/eq r0,r1
bt tc_pq_done
mov #0x0a,r0                // unclosed newline
cmp/eq r0,r1
bt tc_pq_err
mov #0x5c,r0                // backslash escape
cmp/eq r0,r1
bf tc_pq_chk_deg
cmp/hs r9,r8
bt tc_pq_err
mov.b @r8+,r0
extu.b r0,r1
bra tc_pq_put1
nop
tc_pq_chk_deg:
// Check UTF-8 0xC2 0xB0 0x43 ("°C") -> emit 0xA1 0xEE
mov #-0x3e,r0               // 0xC2
extu.b r0,r0
cmp/eq r0,r1
bf tc_pq_put1
mov r8,r3
add #0x2,r3
cmp/hi r9,r3
bt tc_pq_put1
mov.b @r8,r0
extu.b r0,r0
mov #-0x50,r3               // 0xB0
extu.b r3,r3
cmp/eq r3,r0
bf tc_pq_put1
mov.b @(0x01,r8),r0
cmp/eq #0x43,r0             // 'C'
bf tc_pq_put1
add #0x2,r8                 // consumed 0xB0, 'C'
mov r2,r0
add #0x1,r0
cmp/hs r5,r0
bt tc_pq_lp
mov #-0x5f,r0               // 0xA1
mov.b r0,@r4
add #0x1,r4
mov #-0x12,r0               // 0xEE
mov.b r0,@r4
add #0x1,r4
bra tc_pq_lp
add #0x2,r2
tc_pq_put1:
cmp/hs r5,r2
bt tc_pq_lp
mov r1,r0
mov.b r0,@r4
add #0x1,r4
bra tc_pq_lp
add #0x1,r2
tc_pq_done:
mov #0x0,r0
mov.b r0,@r4
rts
mov r2,r0
tc_pq_err:
rts
mov #-0x1,r0

// Helper: tc_chk_val_end (r8=cur, r9=end) -> r0=1 if at valid value delimiter, else 0.
// Rejects trailing junk like "1e-3", "10_000", "12abc", "1.2.3". Preserves r1..r14.
tc_chk_val_end:
cmp/hs r9,r8
bt tc_cve_ok
mov.b @r8,r0
tst r0,r0                   // NUL
bt tc_cve_ok
cmp/eq #0x20,r0             // ' '
bt tc_cve_ok
cmp/eq #0x09,r0             // '\t'
bt tc_cve_ok
cmp/eq #0x0d,r0             // '\r'
bt tc_cve_ok
cmp/eq #0x0a,r0             // '\n'
bt tc_cve_ok
cmp/eq #0x23,r0             // '#'
bt tc_cve_ok
cmp/eq #0x2c,r0             // ','
bt tc_cve_ok
cmp/eq #0x5d,r0             // ']'
bt tc_cve_ok
rts
mov #0x0,r0
tc_cve_ok:
rts
mov #0x1,r0

// Helper: tc_parse_int (r8=cur, r9=end) -> r0=s32 val, r1=ok(1/0), updates r8.
// Strict delimiter check at end (rejects "12abc", "10_000", "12.5").
tc_parse_int:
sts.l PR,@-r15
bsr tc_parse_int_raw
nop
tst r1,r1
bt tc_pint_wret
mov r0,r2
bsr tc_chk_val_end
nop
tst r0,r0
bf tc_pint_wok
mov #0x0,r1
bra tc_pint_wret
mov #0x0,r0
tc_pint_wok:
mov r2,r0
tc_pint_wret:
lds.l @r15+,PR
rts
nop

// Helper: tc_parse_int_raw (r8=cur, r9=end) -> r0=s32 val, r1=ok(1/0), updates r8
// Supports optional +/- and 0x hex or decimal with strict 32-bit overflow guards.
tc_parse_int_raw:
mov #0x0,r2                 // neg
mov #0x0,r3                 // acc
mov #0x0,r4                 // digits
cmp/hs r9,r8
bt tc_pint_done
mov.b @r8,r0
cmp/eq #0x2d,r0             // '-'
bf tc_pint_plus
mov #0x1,r2
bra tc_pint_chkhex
add #0x1,r8
tc_pint_plus:
cmp/eq #0x2b,r0             // '+'
bf tc_pint_chkhex
add #0x1,r8
tc_pint_chkhex:
mov r8,r5
add #0x2,r5
cmp/hi r9,r5
bt tc_pint_dec
mov.b @r8,r0
cmp/eq #0x30,r0             // '0'
bf tc_pint_dec
mov.b @(0x01,r8),r0
cmp/eq #0x78,r0             // 'x'
bt tc_pint_hex
cmp/eq #0x58,r0             // 'X'
bf tc_pint_dec
tc_pint_hex:
add #0x2,r8
tc_pint_hlp:
cmp/hs r9,r8
bt tc_pint_done
mov.b @r8,r0
extu.b r0,r1
mov #0x30,r0
cmp/hs r0,r1
bf tc_pint_done
mov #0x39,r0
cmp/hi r0,r1
bt tc_pint_haf
add #-0x30,r1
bra tc_pint_hacc
nop
tc_pint_haf:
mov r1,r0
or #0x20,r0
mov r0,r1
mov #0x61,r0
cmp/hs r0,r1
bf tc_pint_done
mov #0x66,r0
cmp/hi r0,r1
bt tc_pint_done
add #-0x57,r1               // 'a' -> 10
tc_pint_hacc:
// Guard against > 8 significant hex digits (32-bit overflow: top nibble of r3 already non-zero)
mov r3,r0
shlr16 r0
shlr8 r0
shlr2 r0
shlr2 r0
tst r0,r0
bf tc_pint_fail
shll2 r3
shll2 r3
or r1,r3
add #0x1,r8
bra tc_pint_hlp
add #0x1,r4

tc_pint_dec:
cmp/hs r9,r8
bt tc_pint_done
mov.b @r8,r0
extu.b r0,r1
mov #0x30,r0
cmp/hs r0,r1
bf tc_pint_done
mov #0x39,r0
cmp/hi r0,r1
bt tc_pint_done
add #-0x30,r1
// Guard against 32-bit decimal overflow: r3 must be <= 214748364 (0x0CCCCCCC)
mov.l tc_pint_max10,r5
cmp/hi r5,r3
bt tc_pint_fail
// r3 = r3 * 10 + r1
mov r3,r5
shll2 r3                    // *4
add r5,r3                   // *5
shll r3                     // *10
add r1,r3
// Check signed range: positive <= 0x7FFFFFFF, negative <= 0x80000000
tst r2,r2
bf tc_pint_dneg
cmp/pz r3
bf tc_pint_fail
bra tc_pint_dnext
nop
tc_pint_dneg:
mov.l tc_pint_min32,r5      // 0x80000000
cmp/hi r5,r3
bt tc_pint_fail
tc_pint_dnext:
add #0x1,r8
bra tc_pint_dec
add #0x1,r4

tc_pint_done:
tst r4,r4
bt tc_pint_fail
tst r2,r2
bt tc_pint_pos
neg r3,r3
tc_pint_pos:
mov #0x1,r1
rts
mov r3,r0
tc_pint_fail:
mov #0x0,r1
rts
mov #0x0,r0

.align 4
tc_pint_max10:
.long 0x0CCCCCCC            // 214748364
tc_pint_min32:
.long 0x80000000

// Helper: tc_parse_q16 (r8=cur, r9=end) -> r0=s32 Q16, r1=ok(1/0), updates r8
// Parses optional +/- decimal integer and optional .dddddd -> exact Q16, rejects hex/junk!
tc_parse_q16:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov #0x0,r10                // neg
cmp/hs r9,r8
bt tc_pq16_fail_n
mov.b @r8,r0
cmp/eq #0x2d,r0
bf tc_pq16_pl
mov #0x1,r10
bra tc_pq16_int
add #0x1,r8
tc_pq16_pl:
cmp/eq #0x2b,r0
bf tc_pq16_int
add #0x1,r8
tc_pq16_int:
// Guard against double sign ("--5.0") AND hex prefix ("0x10.5"):
cmp/hs r9,r8
bt tc_pq16_fail_n
mov.b @r8,r0
extu.b r0,r1
mov #0x30,r0
cmp/hs r0,r1
bf tc_pq16_fail_n
mov #0x39,r0
cmp/hi r0,r1
bt tc_pq16_fail_n
mov r1,r0
cmp/eq #0x30,r0             // '0': forbid '0x'/'0X' in Q16 float!
bf tc_pq16_pint
mov r8,r2
add #0x1,r2
cmp/hs r9,r2
bt tc_pq16_pint
mov.b @r2,r0
or #0x20,r0
cmp/eq #0x78,r0             // 'x'
bt tc_pq16_fail_n
bra tc_pq16_pint
nop
tc_pq16_fail_n:
bra tc_pq16_fail
nop
tc_pq16_pint:
bsr tc_parse_int_raw
nop
tst r1,r1
bt tc_pq16_fail
// Range check: Q16 fits [-32768.0 .. +32767.99998] -> int_part <= 32767 (+) or <= 32768 (-)
mov #0x01,r2
shll8 r2
shll2 r2
shll2 r2
shll2 r2
shll r2                     // r2 = 32768 (0x8000)
cmp/hi r2,r0                // int_part > 32768?
bt tc_pq16_fail
cmp/eq r2,r0                // int_part == 32768?
bf tc_pq16_shl
tst r10,r10                 // +32768 overflows signed Q16!
bt tc_pq16_fail
tc_pq16_shl:
shll16 r0
mov r0,r11                  // r11 = int_part << 16 (u32 magnitude)
// Optional '.' fractional digits (up to 6 digits -> exact 64-bit round(frac * 65536 / 10^d))
cmp/hs r9,r8
bt tc_pq16_fin
mov.b @r8,r0
cmp/eq #0x2e,r0             // '.'
bf tc_pq16_fin
add #0x1,r8
mov #0x0,r2                 // frac_val (0..999999)
mov #0x1,r3                 // denom (1..1000000)
mov #0x6,r4                 // max 6 digits tracked
tc_pq16_flp:
cmp/hs r9,r8
bt tc_pq16_fcalc
mov.b @r8,r0
extu.b r0,r1
mov #0x30,r0
cmp/hs r0,r1
bf tc_pq16_fcalc
mov #0x39,r0
cmp/hi r0,r1
bt tc_pq16_fcalc
add #0x1,r8
tst r4,r4
bt tc_pq16_flp              // consume extra precision digits safely
add #-0x1,r4
add #-0x30,r1
// frac_val = frac_val * 10 + digit; denom *= 10
mov r2,r5
shll2 r2
add r5,r2
shll r2
add r1,r2
mov r3,r5
shll2 r3
add r5,r3
shll r3
bra tc_pq16_flp
nop

tc_pq16_fcalc:
// Compute round((frac_val << 16) / denom) via 64-by-32 restoring division!
// r5:r2 = (frac_val << 16) + (denom >> 1) (64-bit: r5 = frac_val >> 16, r2 = frac_val << 16)
mov r2,r5
shlr16 r5                   // hi32 = frac_val >> 16
shll16 r2                   // lo32 = frac_val << 16
mov r3,r0
shlr r0                     // denom >> 1 (half-LSB rounding)
clrt
addc r0,r2
mov #0x0,r0
addc r0,r5                  // r5:r2 = dividend
mov #0x0,r6                 // quot
mov #0x20,r7                // 32 iterations
tc_pq16_div:
shll r6
shll r2                     // MSB -> T
rotcl r5                    // rem = (rem << 1) | T
cmp/hs r3,r5                // rem >= denom?
bf tc_pq16_dnxt
sub r3,r5
add #0x1,r6
tc_pq16_dnxt:
dt r7
bf tc_pq16_div
// Add frac_q16 (0..0x10000) with overflow check:
//   positive (r10==0): magnitude must stay <= 0x7FFFFFFF (cmp/pz r11)
//   negative (r10==1): magnitude must stay <= 0x80000000 (cannot exceed 32768.0)
mov r11,r2                  // old int_q16
add r6,r11                  // new magnitude
cmp/hs r2,r11               // unsigned wrap?
bf tc_pq16_fail
tst r10,r10
bf tc_pq16_chk_neg
cmp/pz r11                  // positive must have bit31 == 0!
bf tc_pq16_fail
bra tc_pq16_pos
nop
tc_pq16_chk_neg:
mov #0x01,r2
shll16 r2
shll8 r2
shll2 r2
shll2 r2
shll2 r2
shll r2                     // r2 = 0x80000000
cmp/hi r2,r11               // > 32768.0?
bt tc_pq16_fail
neg r11,r11
bra tc_pq16_pos
nop

tc_pq16_fin:
tst r10,r10
bt tc_pq16_pos
neg r11,r11
tc_pq16_pos:
// Reject trailing non-delimiter junk ("1e-3", "10_000", "1.2.3")
bsr tc_chk_val_end
nop
tst r0,r0
bt tc_pq16_fail
mov r11,r0
mov #0x1,r1
bra tc_pq16_ret
nop
tc_pq16_fail:
mov #0x0,r0
mov #0x0,r1
tc_pq16_ret:
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

// ===========================================================================
// Pure integer Q16 s32 (r4) -> IEEE-754 float32 bits (r0). Zero FPU!
// ===========================================================================
tc_q16_to_f32:
tst r4,r4
bt tc_qf_zero
mov #0x0,r2
cmp/pz r4
bt tc_qf_pos
neg r4,r4
mov #0x1,r2
tc_qf_pos:
mov #0x1f,r3
mov #0x1,r5
shll16 r5
shll8 r5
shll2 r5
shll2 r5
shll2 r5
shll r5                     // 0x80000000
tc_qf_msb:
tst r5,r4
bf tc_qf_found
shlr r5
bra tc_qf_msb
add #-0x1,r3
tc_qf_found:
mov r3,r6
add #0x6f,r6                // exp = 111 + msb
mov #0x17,r0
cmp/hi r0,r3
bt tc_qf_shr
mov #0x17,r0
sub r3,r0
mov r4,r1
tc_qf_shl:
tst r0,r0
bt tc_qf_pack
shll r1
bra tc_qf_shl
add #-0x1,r0
tc_qf_shr:
mov r3,r0
add #-0x17,r0
mov r4,r1
tc_qf_shrlp:
tst r0,r0
bt tc_qf_pack
shlr r1
bra tc_qf_shrlp
add #-0x1,r0
tc_qf_pack:
mov.l tc_qf_m23,r0
and r0,r1
mov r6,r0
shll16 r0
shll2 r0
shll2 r0
shll2 r0
shll r0
or r1,r0
tst r2,r2
bt tc_qf_done
mov.l tc_qf_sign,r5
or r5,r0
tc_qf_done:
rts
nop
tc_qf_zero:
rts
mov #0x0,r0

// Helper: tc_q16_mul_to_f32 (r4 = s32 q16, r6 = s32 mult) -> r0 = IEEE-754 f32 bits
// Uses 64-bit dmuls.l so dec1/dec2 scales (e.g. 8000*10 or 400*100) NEVER overflow s32!
// Preserves r7..r14 (clobbers r0..r6).
tc_q16_mul_to_f32:
dmuls.l r6,r4
sts MACH,r1                 // hi32 (signed)
sts MACL,r0                 // lo32
mov r1,r3
or r0,r3
tst r3,r3
bt tc_qf_zero
mov #0x0,r2                 // neg = 0
cmp/pz r1
bt tc_qmf_pos
mov #0x1,r2                 // neg = 1
// 64-bit negate r1:r0 = -(r1:r0)
mov #0x0,r3
clrt
subc r0,r3
mov r3,r0
mov #0x0,r3
subc r1,r3
mov r3,r1
tc_qmf_pos:
tst r1,r1                   // fits in u32?
bf tc_qmf_hi64
mov r0,r4                   // unsigned 32-bit magnitude -> reuse tc_qf_pos!
bra tc_qf_pos
nop
tc_qmf_hi64:
// Shift r1:r0 left until bit 31 of r1 is 1; exp = 143 + r3, mant = (r1 >> 8) & 0x7FFFFF
mov #0x1f,r3
mov.l tc_qf_sign,r5         // 0x80000000
tc_qmf_norm:
tst r5,r1
bf tc_qmf_pack
shll r0
rotcl r1
bra tc_qmf_norm
add #-0x1,r3
tc_qmf_pack:
mov r3,r6
add #0x7f,r6
add #0x10,r6                // exp = 143 + msb_hi (127 + 16 + msb_hi)
shlr8 r1                    // 23-bit mantissa in bits 22..0
bra tc_qf_pack
nop

.align 4
tc_qf_m23:
.long 0x007FFFFF
tc_qf_sign:
.long 0x80000000

// ===========================================================================
// Main TOML Parser: tc_parse_all (r8=cur, r9=end, r14=scratch) -> r0 (0 ok, <0 err)
// ===========================================================================
tc_parse_all:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
add #-0x40,r15              // local buffers: @(0,sp)=key[32], @(32,sp)=val_str[32]

// Skip optional UTF-8 BOM (EF BB BF) at start of TOML file (signed 8-bit: -0x11, -0x45, -0x41)
mov r8,r1
add #0x3,r1
cmp/hi r9,r1
bt tc_pa_line
mov.b @(0x00,r8),r0
cmp/eq #-0x11,r0
bf tc_pa_line
mov.b @(0x01,r8),r0
cmp/eq #-0x45,r0
bf tc_pa_line
mov.b @(0x02,r8),r0
cmp/eq #-0x41,r0
bf tc_pa_line
add #0x3,r8

tc_pa_line:
bsr tc_skip_ws
nop
cmp/hs r9,r8
bt tc_pa_ok_n
mov.b @r8,r0
tst r0,r0
bt tc_pa_ok_n
cmp/eq #0x0a,r0             // blank line
bt tc_pa_next
cmp/eq #0x23,r0             // '#' comment
bt tc_pa_next
cmp/eq #0x5b,r0             // '[' section header
bt tc_pa_section

// Key = Value line
mov r15,r4
mov #0x1f,r5
bsr tc_parse_ident
nop
tst r0,r0
bt tc_pa_syn_n
bsr tc_skip_ws
nop
cmp/hs r9,r8
bt tc_pa_syn_n
mov.b @r8,r0
cmp/eq #0x3d,r0             // '='
bf tc_pa_syn_n
add #0x1,r8
bsr tc_skip_ws
nop
bra tc_pa_disp
nop
tc_pa_ok_n:
bra tc_pa_ok
nop
tc_pa_syn_n:
bra tc_pa_syn_err
nop
tc_pa_disp:

// Dispatch based on cur_sec_kind @(0x18, r14)
mov.l @(0x18,r14),r0
cmp/eq #0x1,r0
bt tc_pa_k_mfd
cmp/eq #0x2,r0
bt tc_pa_k_sig
cmp/eq #0x3,r0
bt tc_pa_k_sig              // computed shares signal handler
cmp/eq #0x4,r0
bt tc_pa_k_slot
cmp/eq #0x5,r0
bt tc_pa_k_page
bra tc_pa_next              // ignore unknown section keys cleanly
nop

tc_pa_k_mfd:
bsr tc_handle_mfd_kv
nop
bra tc_pa_chk_rc
nop
tc_pa_k_sig:
bsr tc_handle_sig_kv
nop
bra tc_pa_chk_rc
nop
tc_pa_k_slot:
bsr tc_handle_slot_kv
nop
bra tc_pa_chk_rc
nop
tc_pa_k_page:
bsr tc_handle_page_kv
nop
tc_pa_chk_rc:
tst r0,r0
bf tc_pa_err_ret

tc_pa_next:
// If an ignored key/section left r8 at '[', skip the entire multi-line array [...] cleanly!
bsr tc_skip_ws
nop
cmp/hs r9,r8
bt tc_pa_skip_ln
mov.b @r8,r0
cmp/eq #0x5b,r0             // '['
bf tc_pa_skip_ln
mov #0x0,r2                 // nesting depth
tc_pa_arr_lp:
cmp/hs r9,r8
bt tc_pa_syn_err            // unclosed '[' at EOF -> syntax error!
mov.b @r8,r0
add #0x1,r8
cmp/eq #0x5b,r0             // '['
bt tc_pa_arr_inc
cmp/eq #0x5d,r0             // ']'
bt tc_pa_arr_dec
cmp/eq #0x23,r0             // '#' comment inside multi-line array
bt tc_pa_arr_cmt
cmp/eq #0x22,r0             // '"' quoted string inside array
bf tc_pa_arr_lp
tc_pa_arr_str:
cmp/hs r9,r8
bt tc_pa_syn_err
mov.b @r8,r0
add #0x1,r8
cmp/eq #0x5c,r0             // '\\' escape
bf tc_pa_arr_sq
cmp/hs r9,r8
bt tc_pa_syn_err
bra tc_pa_arr_str
add #0x1,r8
tc_pa_arr_sq:
cmp/eq #0x22,r0
bf tc_pa_arr_str
bra tc_pa_arr_lp
nop
tc_pa_arr_cmt:
mov.l r2,@-r15
bsr tc_skip_line
nop
mov.l @r15+,r2
bra tc_pa_arr_lp
nop
tc_pa_arr_inc:
bra tc_pa_arr_lp
add #0x1,r2
tc_pa_arr_dec:
dt r2
bf tc_pa_arr_lp
tc_pa_skip_ln:
bsr tc_skip_line
nop
bra tc_pa_line
nop

tc_pa_section:
add #0x1,r8                 // skip '['
bsr tc_skip_ws
nop
mov r15,r4                  // section kind -> @(0,sp)
mov #0x1f,r5
bsr tc_parse_ident
nop
tst r0,r0
bt tc_pa_syn_err
// Optional '.<name>' -> @(32,sp)
mov r15,r4
add #0x20,r4
mov #0x0,r0
mov.b r0,@r4
cmp/hs r9,r8
bt tc_pa_syn_err
mov.b @r8,r0
cmp/eq #0x2e,r0             // '.'
bf tc_pa_sec_end
add #0x1,r8
// Support optional quotes around section name, e.g. [pages."4"]
cmp/hs r9,r8
bt tc_pa_syn_err
mov.b @r8,r0
cmp/eq #0x22,r0
bf tc_pa_sec_unq
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_pa_syn_err
bra tc_pa_sec_end
nop
tc_pa_sec_unq:
mov #0x1f,r5
bsr tc_parse_ident
nop
tc_pa_sec_end:
bsr tc_skip_ws
nop
cmp/hs r9,r8
bt tc_pa_syn_err
mov.b @r8,r0
cmp/eq #0x5d,r0             // ']'
bf tc_pa_syn_err
add #0x1,r8

// Activate section
bsr tc_open_section
nop
tst r0,r0
bf tc_pa_err_ret
bra tc_pa_next
nop

tc_pa_syn_err:
mov #-0x2,r0
bra tc_pa_err_ret
nop
tc_pa_ok:
mov #0x0,r0
tc_pa_err_ret:
add #0x40,r15
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

// ===========================================================================
// tc_open_section: @(0,r15+0? caller sp is r15+0! Wait: after bsr, caller's
// key[32] is at r15+0, name[32] is at r15+32 before our prologue!)
// Let's pass r10=kind_str, r11=name_str explicitly? No, read @(0x10,r15) after saving 4 regs!
// Actually cleaner: save PR, r10, r11, r12 (16 B) -> kind=@(0x10,r15), name=@(0x30,r15).
// ===========================================================================
tc_open_section:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov r15,r10
add #0x10,r10               // r10 = kind_str
mov r10,r11
add #0x20,r11               // r11 = name_str

// Default unknown section = 0
mov #0x0,r0
mov.l r0,@(0x18,r14)

// Check "mfd"
mov r10,r4
mova tc_s_mfd,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_os_chk_sig
mov #0x1,r0
mov.l r0,@(0x18,r14)
bra tc_os_ok
nop

tc_os_chk_sig:
mov r10,r4
mova tc_s_signal,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bf tc_os_new_sig

mov r10,r4
mova tc_s_computed,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bf tc_os_new_comp
bra tc_os_chk_slot
nop

tc_os_new_sig:
mov #0x2,r12                // sec_kind = 2 (signal)
bra tc_os_alloc_sig
nop
tc_os_new_comp:
mov #0x3,r12                // sec_kind = 3 (computed)
tc_os_alloc_sig:
// Reject empty section name ("[signal]", "[signal.]", "[computed]")
mov.b @r11,r0
tst r0,r0
bt tc_os_err_near
mov.l @(0x08,r14),r2        // sig_cnt
mov #0x10,r0
cmp/hs r0,r2                // >= 16?
bt tc_os_ovf_near
mov r2,r3
add #0x1,r3
mov.l r3,@(0x08,r14)
// ptr = scratch + 0x40 + idx * 64
shll2 r2
shll2 r2
shll2 r2                    // *64
add #0x40,r2
add r14,r2
mov r2,r10                  // r10 = sig_ptr
// Store name_off
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_os_ovf_near
mov.w r0,@(0x00,r10)
// Init defaults: bit_len=8, flags=0x0C, scale_q16=0x10000, valid/clamp=+-1000000, tmo=default
mov #0x8,r0
mov.b r0,@(0x08,r10)        // bit_length = 8
mov #0x0c,r0
mov.b r0,@(0x09,r10)        // flags = TIMEOUT_DISABLE | INVALID_HOLD
mov r12,r0
cmp/eq #0x3,r0
bf tc_os_notc
mov #0x1,r0
mov.b r0,@(0x0a,r10)        // is_computed = 1
mov #0x0,r0
mov.b r0,@(0x0b,r10)        // op_code = 0 (COMP_OP_AVG)
tc_os_notc:
mov.l tc_q16_one,r0
mov.l r0,@(0x10,r10)        // scale_q16 = 1.0
mov.l tc_lim_lo,r0
mov.l r0,@(0x18,r10)        // valid_min
mov.l r0,@(0x20,r10)        // clamp_min
mov.l tc_lim_hi,r0
mov.l r0,@(0x1c,r10)        // valid_max
mov.l r0,@(0x24,r10)        // clamp_max
mov.l @(0x04,r14),r0        // default_timeout_ticks
mov r10,r1
add #0x28,r1
mov.w r0,@r1
mov.l r12,@(0x18,r14)
mov.l r10,@(0x1c,r14)
bra tc_os_ok
nop
tc_os_err_near:
mov #-0x2,r0
bra tc_os_ret
nop
tc_os_ovf_near:
bra tc_os_ovf
nop

tc_os_chk_slot:
mov r10,r4
mova tc_s_slot,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_os_chk_page
// Reject empty slot name ("[slot]", "[slot.]")
mov.b @r11,r0
tst r0,r0
bt tc_os_err_near
mov.l @(0x0c,r14),r2        // slot_cnt
mov #0x10,r0
cmp/hs r0,r2
bt tc_os_ovf
mov r2,r3
add #0x1,r3
mov.l r3,@(0x0c,r14)
// ptr = scratch + 0x440 + idx * 96 (idx*64 + idx*32)
mov r2,r3
shll2 r2
shll2 r2
shll2 r2                    // *64
shll2 r3
shll2 r3
shll r3                     // *32
add r3,r2                   // *96
mov.l tc_off_slots,r0
add r0,r2
add r14,r2
mov r2,r10                  // slot_ptr
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_os_ovf
mov.w r0,@(0x00,r10)        // name_off
mov #0x3,r0
mov.b r0,@(0x0d,r10)        // slot_flags = 3 (Big + Small)
mov #0x4,r0
mov.l r0,@(0x18,r14)
mov.l r10,@(0x1c,r14)
bra tc_os_ok
nop

tc_os_chk_page:
mov r10,r4
mova tc_s_page,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bf tc_os_pg_parse
mov r10,r4
mova tc_s_pages,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_os_ok                 // ignore unknown sections
tc_os_pg_parse:
// Require exact single-character page name ('1'..'4' or 'A'..'G'/'a'..'g', followed by NUL)
mov.b @(0x01,r11),r0
tst r0,r0
bf tc_os_ok
// Map page name: '1'..'4' -> 0..3, 'A'..'G'/'a'..'g' -> 4..10
mov.b @r11,r0
extu.b r0,r1
mov #0x31,r0                // '1'
cmp/hs r0,r1
bf tc_os_ok
mov #0x34,r0                // '4'
cmp/hi r0,r1
bt tc_os_pg_alpha
add #-0x31,r1               // 0..3
bra tc_os_pg_set
nop
tc_os_pg_alpha:
mov r1,r0
or #0x20,r0                 // lowercase
mov r0,r1
mov #0x61,r0                // 'a'
cmp/hs r0,r1
bf tc_os_ok
mov #0x67,r0                // 'g'
cmp/hi r0,r1
bt tc_os_ok
add #-0x5d,r1               // 'a'(0x61) - 0x5d = 4 .. 'g' -> 10
tc_os_pg_set:
// ptr = scratch + 0xA40 + idx * 32
mov r1,r2
shll2 r2
shll2 r2
shll r2                     // *32
mov.l tc_off_pages,r0
add r0,r2
add r14,r2
mov #0x1,r0
mov.b r0,@(0x00,r2)         // present = 1
mov #0x5,r0
mov.l r0,@(0x18,r14)
mov.l r2,@(0x1c,r14)

tc_os_ok:
mov #0x0,r0
bra tc_os_ret
nop
tc_os_ovf:
mov #-0x3,r0
tc_os_ret:
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

.align 4
tc_q16_one:
.long 0x00010000
tc_lim_lo:
.long 0xFFF0BDC0            // -1000000
tc_lim_hi:
.long 0x000F4240            // +1000000
tc_off_slots:
.long 0x00000440
tc_off_pages:
.long 0x00000A40
tc_s_mfd:
.byte 0x6d,0x66,0x64,0x00
tc_s_signal:
.byte 0x73,0x69,0x67,0x6e,0x61,0x6c,0x00,0x00
tc_s_computed:
.byte 0x63,0x6f,0x6d,0x70,0x75,0x74,0x65,0x64,0x00,0x00,0x00,0x00
tc_s_slot:
.byte 0x73,0x6c,0x6f,0x74,0x00,0x00,0x00,0x00
tc_s_page:
.byte 0x70,0x61,0x67,0x65,0x00,0x00,0x00,0x00
tc_s_pages:
.byte 0x70,0x61,0x67,0x65,0x73,0x00,0x00,0x00

// ===========================================================================
// KV Handler 1: [mfd] (caller key=@(0x0C,r15) after saving PR,r10,r11)
// ===========================================================================
tc_handle_mfd_kv:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov r15,r10
add #0x0c,r10               // key_str
mov r10,r11
add #0x20,r11               // tmp_buf[32]

mov r10,r4
mova tc_k_rst,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hm_tmo
mov r11,r4
mov #0x1f,r5
bsr tc_parse_ident
nop
mov r11,r4
mova tc_v_true,r0
mov r0,r5
bsr tc_streq_ci
nop
mov.l r0,@(0x00,r14)        // reset_hdd = 1 if "true"
bra tc_hm_ok
nop

tc_hm_tmo:
mov r10,r4
mova tc_k_dtmo,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hm_ok
bsr tc_parse_int
nop
tst r1,r1
bt tc_hm_err
// Require 10 <= ms <= 655350 (1..65535 ticks @ 10 ms)
mov #0x0a,r1
cmp/ge r1,r0
bf tc_hm_err
mov.l tc_max_tmo_ms,r1      // 655350
cmp/gt r1,r0
bt tc_hm_err
// ticks = ms / 10 (approx (ms * 6554) >> 16, clamped >= 1)
mov.l tc_div10_k,r1
dmulu.l r0,r1
sts MACH,r0
sts MACL,r1
shlr16 r1
shll16 r0
or r1,r0
mov.l r0,@(0x04,r14)

tc_hm_ok:
mov #0x0,r0
bra tc_hm_ret
nop
tc_hm_err:
mov #-0x2,r0
tc_hm_ret:
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

.align 4
tc_div10_k:
.long 0x0000199A            // round(65536 / 10) = 6554
tc_max_tmo_ms:
.long 0x0009FFF6            // 655,350 ms (65,535 ticks)
tc_k_rst:
.byte 0x72,0x65,0x73,0x65,0x74,0x5f,0x68,0x64,0x64,0x5f,0x63,0x6f,0x6e,0x66,0x69,0x67,0x00,0x00,0x00,0x00
tc_k_dtmo:
.byte 0x64,0x65,0x66,0x61,0x75,0x6c,0x74,0x5f,0x74,0x69,0x6d,0x65,0x6f,0x75,0x74,0x5f,0x6d,0x73,0x00,0x00
tc_v_true:
.byte 0x74,0x72,0x75,0x65,0x00,0x00,0x00,0x00

// ===========================================================================
// KV Handler 2: [signal.<name>] and [computed.<name>]
// ===========================================================================
tc_handle_sig_kv:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov r15,r10
add #0x10,r10               // key_str
mov r10,r11
add #0x20,r11               // tmp_buf[32]
mov.l @(0x1c,r14),r12       // sig_ptr

// can_id
mov r10,r4
mova tc_ks_cid,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_sb
bsr tc_parse_int
nop
tst r1,r1
bt tc_hs_err_near
tst r0,r0
bt tc_hs_err_near
mov.l tc_hs_max_can,r1      // 0x7FF (11-bit standard CAN ID)
cmp/hi r1,r0
bt tc_hs_err_near
mov r12,r2
add #0x04,r2
mov.w r0,@r2                // can_id
bra tc_hs_ok_near
nop

tc_hs_sb:
mov r10,r4
mova tc_ks_sb,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_sbit
bsr tc_parse_int
nop
tst r1,r1
bt tc_hs_err_near
mov #0x7,r1
cmp/hi r1,r0
bt tc_hs_err_near
mov.b r0,@(0x06,r12)        // start_byte (0..7)
bra tc_hs_ok_near
nop

tc_hs_sbit:
mov r10,r4
mova tc_ks_sbit,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_blen
bsr tc_parse_int
nop
tst r1,r1
bt tc_hs_err_near
mov #0x7,r1
cmp/hi r1,r0
bt tc_hs_err_near
mov.b r0,@(0x07,r12)        // start_bit (0..7)
bra tc_hs_ok_near
nop

tc_hs_blen:
mov r10,r4
mova tc_ks_blen,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_type
bsr tc_parse_int
nop
tst r1,r1
bt tc_hs_err_near
tst r0,r0
bt tc_hs_err_near
mov #0x20,r1
cmp/hi r1,r0
bt tc_hs_err_near
mov.b r0,@(0x08,r12)        // bit_length (1..32)
// Mark explicit bit_length (sig.parsed_mask bit0 @ +0x2C) so type="U16" won't overwrite it!
mov r12,r2
add #0x2c,r2
mov.b @r2,r0
or #0x01,r0
mov.b r0,@r2
bra tc_hs_ok_near
nop

tc_hs_err_near:
bra tc_hs_err
nop
tc_hs_ok_near:
bra tc_hs_ok
nop

tc_hs_type:
mov r10,r4
mova tc_ks_type,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_bo
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pl r0                   // require non-empty quoted type string
bf tc_hs_err_near
// First char must be 'S'/'s' (signed) or 'U'/'u' (unsigned); explicitly set or clear bit 0!
mov.b @r11,r0
or #0x20,r0
cmp/eq #0x73,r0             // 's'
bt tc_hs_t_sgn
cmp/eq #0x75,r0             // 'u'
bf tc_hs_err_near
mov #0x0,r2                 // r2 = 0 (unsigned)
mov.b @(0x09,r12),r0
and #0xfe,r0                // clear DESC_FLAG_SIGNED
mov.b r0,@(0x09,r12)
bra tc_hs_t_bits
nop
tc_hs_t_sgn:
mov #0x1,r2                 // r2 = 1 (signed)
mov.b @(0x09,r12),r0
or #0x01,r0                 // set DESC_FLAG_SIGNED
mov.b r0,@(0x09,r12)
tc_hs_t_bits:
// Support exact "8", "08", "16", "32" (with NUL terminator) to match signals-catalog.toml ("U08"/"S08")
mov.b @(0x01,r11),r0
cmp/eq #0x38,r0             // '8' -> must end with NUL
bt tc_hs_t8_1
cmp/eq #0x30,r0             // '0' -> must be "08\0"
bt tc_hs_t08
cmp/eq #0x31,r0             // '1' -> must be "16\0"
bt tc_hs_t16
cmp/eq #0x33,r0             // '3' -> must be "32\0" (signed only)
bf tc_hs_err_near
mov.b @(0x02,r11),r0
cmp/eq #0x32,r0             // '2'
bf tc_hs_err_near
mov.b @(0x03,r11),r0
tst r0,r0
bf tc_hs_err_near
tst r2,r2                   // U32 is forbidden by MFDC runtime validator!
bt tc_hs_err_near
mov #0x20,r0
bra tc_hs_tset
nop
tc_hs_t8_1:
mov.b @(0x02,r11),r0
tst r0,r0
bf tc_hs_err_near
mov #0x08,r0
bra tc_hs_tset
nop
tc_hs_t08:
mov.b @(0x02,r11),r0
cmp/eq #0x38,r0             // '8'
bf tc_hs_err_near
mov.b @(0x03,r11),r0
tst r0,r0
bf tc_hs_err_near
mov #0x08,r0
bra tc_hs_tset
nop
tc_hs_t16:
mov.b @(0x02,r11),r0
cmp/eq #0x36,r0             // '6'
bf tc_hs_err_near
mov.b @(0x03,r11),r0
tst r0,r0
bf tc_hs_err_near
mov #0x10,r0
tc_hs_tset:
// Only set bit_length from type if bit_length was NOT explicitly specified earlier!
mov r0,r2
mov r12,r3
add #0x2c,r3
mov.b @r3,r0
tst #0x01,r0
bf tc_hs_ok_near
mov r2,r0
mov.b r0,@(0x08,r12)
bra tc_hs_ok_near
nop

tc_hs_bo:
mov r10,r4
mova tc_ks_bo,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_scale
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pl r0                   // require non-empty quoted byte_order ("big" or "little")
bf tc_hs_err_near
mov r11,r4
mova tc_v_big,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_bo_lt
mov.b @(0x09,r12),r0
or #0x02,r0                 // DESC_FLAG_BIG_ENDIAN
mov.b r0,@(0x09,r12)
bra tc_hs_ok_near
nop
tc_hs_bo_lt:
mov r11,r4
mova tc_v_little,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_err_near2
mov.b @(0x09,r12),r0
and #0xfd,r0                // clear DESC_FLAG_BIG_ENDIAN
mov.b r0,@(0x09,r12)
bra tc_hs_ok_near2
nop

tc_hs_scale:
mov r10,r4
mova tc_ks_scale,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_off
bsr tc_parse_q16
nop
tst r1,r1
bt tc_hs_err_near2
mov.l r0,@(0x10,r12)        // scale_q16
bra tc_hs_ok_near2
nop

tc_hs_off:
mov r10,r4
mova tc_ks_off,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_vmin
bsr tc_parse_q16
nop
tst r1,r1
bt tc_hs_err_near2
mov.l r0,@(0x14,r12)        // offset_q16
bra tc_hs_ok_near2
nop

tc_hs_vmin:
mov r10,r4
mova tc_ks_vmin,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_vmax
bsr tc_parse_q16            // fractional Q16!
nop
tst r1,r1
bt tc_hs_err_near2
mov.l r0,@(0x18,r12)
mov r12,r2
add #0x2c,r2
mov.b @r2,r0
or #0x02,r0                 // parsed_mask |= bit1 (vmin Q16)
mov.b r0,@r2
bra tc_hs_ok_near2
nop

tc_hs_vmax:
mov r10,r4
mova tc_ks_vmax,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_cmin
bsr tc_parse_q16            // fractional Q16!
nop
tst r1,r1
bt tc_hs_err_near2
mov.l r0,@(0x1c,r12)
mov r12,r2
add #0x2c,r2
mov.b @r2,r0
or #0x04,r0                 // parsed_mask |= bit2 (vmax Q16)
mov.b r0,@r2
bra tc_hs_ok_near2
nop

tc_hs_cmin:
mov r10,r4
mova tc_ks_cmin,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_cmax
bsr tc_parse_q16            // fractional Q16!
nop
tst r1,r1
bt tc_hs_err_near2
mov.l r0,@(0x20,r12)
mov r12,r2
add #0x2c,r2
mov.b @r2,r0
or #0x08,r0                 // parsed_mask |= bit3 (cmin Q16)
mov.b r0,@r2
bra tc_hs_ok_near2
nop

tc_hs_cmax:
mov r10,r4
mova tc_ks_cmax,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_unit
bsr tc_parse_q16            // fractional Q16!
nop
tst r1,r1
bt tc_hs_err_near2
mov.l r0,@(0x24,r12)
mov r12,r2
add #0x2c,r2
mov.b @r2,r0
or #0x10,r0                 // parsed_mask |= bit4 (cmax Q16)
mov.b r0,@r2
bra tc_hs_ok_near2
nop

tc_hs_err_near2:
bra tc_hs_err
nop
tc_hs_ovf_near2:
bra tc_hs_ovf
nop
tc_hs_ok_near2:
bra tc_hs_ok
nop

tc_hs_unit:
mov r10,r4
mova tc_ks_unit,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_op
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hs_err_near2
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hs_ovf_near2
mov.w r0,@(0x02,r12)        // unit_off
bra tc_hs_ok_near2
nop

tc_hs_op:
mov r10,r4
mova tc_ks_op,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_srca
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hs_err_near2
// Match runtime COMP_OP_*: avg=0, min=1, max=2, diff=3, abs_diff=4, sum=5, bit_or=6, hypot=7, fallback_or=9
mova tc_op_tbl,r0
mov r0,r3
tc_hs_oplp:
mov.l @(0x00,r3),r5
tst r5,r5
bt tc_hs_err_near2
mov r11,r4
mov.l r3,@-r15
bsr tc_streq_ci
nop
mov.l @r15+,r3
tst r0,r0
bf tc_hs_opset
bra tc_hs_oplp
add #0x08,r3
tc_hs_opset:
mov.l @(0x04,r3),r0
mov.b r0,@(0x0b,r12)
bra tc_hs_ok
nop

tc_hs_srca:
mov r10,r4
mova tc_ks_a,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_srcb
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hs_err
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hs_ovf
mov r12,r2
add #0x0c,r2
mov.w r0,@r2                // src_a_off
bra tc_hs_ok
nop

tc_hs_srcb:
mov r10,r4
mova tc_ks_b,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_srcs
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hs_err
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hs_ovf
mov r12,r2
add #0x0e,r2
mov.w r0,@r2                // src_b_off
bra tc_hs_ok
nop

tc_hs_srcs:
// Support Python/catalog canonical `sources = ["sig_a", "sig_b"]` for [computed.*]!
mov r10,r4
mova tc_ks_srcs,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hs_ok
cmp/hs r9,r8
bt tc_hs_err
mov.b @r8,r0
cmp/eq #0x5b,r0             // '['
bf tc_hs_err
add #0x1,r8
mov #0x0,r2                 // elem_idx (0=src_a, 1=src_b)
tc_hs_slp:
mov.l r2,@-r15
bsr tc_skip_ws
nop
mov.l @r15+,r2
cmp/hs r9,r8
bt tc_hs_err                // unclosed '[' at EOF
mov.b @r8,r0
cmp/eq #0x5d,r0             // ']'
bt tc_hs_sdone
cmp/eq #0x23,r0             // '#' comment
bf tc_hs_ssep
mov.l r2,@-r15
bsr tc_skip_line
nop
mov.l @r15+,r2
bra tc_hs_slp
nop
tc_hs_ssep:
cmp/eq #0x2c,r0             // ','
bt tc_hs_sskip
cmp/eq #0x0a,r0             // '\n'
bf tc_hs_sstr
tc_hs_sskip:
bra tc_hs_slp
add #0x1,r8
tc_hs_sstr:
mov.l r2,@-r15
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
mov.l @r15+,r2
cmp/pl r0                   // require non-empty source name
bf tc_hs_err
mov.l r2,@-r15
mov r11,r4
bsr tc_alloc_str
nop
mov.l @r15+,r2
tst r0,r0
bt tc_hs_ovf
tst r2,r2
bf tc_hs_s1
mov r12,r3
add #0x0c,r3
mov.w r0,@r3                // src_a_off
bra tc_hs_snxt
nop
tc_hs_s1:
mov #0x1,r3
cmp/eq r3,r2
bf tc_hs_err                // > 2 sources not supported
mov r12,r3
add #0x0e,r3
mov.w r0,@r3                // src_b_off
tc_hs_snxt:
bra tc_hs_slp
add #0x1,r2
tc_hs_sdone:
mov #0x2,r0
cmp/eq r0,r2                // require exactly 2 sources
bf tc_hs_err

tc_hs_ok:
mov #0x0,r0
bra tc_hs_ret
nop
tc_hs_err:
mov #-0x2,r0
bra tc_hs_ret
nop
tc_hs_ovf:
mov #-0x3,r0
tc_hs_ret:
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

.align 4
tc_hs_max_can:
.long 0x000007FF
tc_ks_cid:
.byte 0x63,0x61,0x6e,0x5f,0x69,0x64,0x00,0x00
tc_ks_sb:
.byte 0x73,0x74,0x61,0x72,0x74,0x5f,0x62,0x79,0x74,0x65,0x00,0x00
tc_ks_sbit:
.byte 0x73,0x74,0x61,0x72,0x74,0x5f,0x62,0x69,0x74,0x00,0x00,0x00
tc_ks_blen:
.byte 0x62,0x69,0x74,0x5f,0x6c,0x65,0x6e,0x67,0x74,0x68,0x00,0x00
tc_ks_type:
.byte 0x74,0x79,0x70,0x65,0x00,0x00,0x00,0x00
tc_ks_bo:
.byte 0x62,0x79,0x74,0x65,0x5f,0x6f,0x72,0x64,0x65,0x72,0x00,0x00
tc_ks_scale:
.byte 0x73,0x63,0x61,0x6c,0x65,0x00,0x00,0x00
tc_ks_off:
.byte 0x6f,0x66,0x66,0x73,0x65,0x74,0x00,0x00
tc_ks_vmin:
.byte 0x76,0x61,0x6c,0x69,0x64,0x5f,0x6d,0x69,0x6e,0x00,0x00,0x00
tc_ks_vmax:
.byte 0x76,0x61,0x6c,0x69,0x64,0x5f,0x6d,0x61,0x78,0x00,0x00,0x00
tc_ks_cmin:
.byte 0x63,0x6c,0x61,0x6d,0x70,0x5f,0x6d,0x69,0x6e,0x00,0x00,0x00
tc_ks_cmax:
.byte 0x63,0x6c,0x61,0x6d,0x70,0x5f,0x6d,0x61,0x78,0x00,0x00,0x00
tc_ks_unit:
.byte 0x75,0x6e,0x69,0x74,0x00,0x00,0x00,0x00
tc_ks_op:
.byte 0x6f,0x70,0x00,0x00
tc_ks_a:
.byte 0x61,0x00,0x00,0x00
tc_ks_b:
.byte 0x62,0x00,0x00,0x00
tc_ks_srcs:
.byte 0x73,0x6f,0x75,0x72,0x63,0x65,0x73,0x00
tc_v_big:
.byte 0x62,0x69,0x67,0x00
tc_v_little:
.byte 0x6c,0x69,0x74,0x74,0x6c,0x65,0x00,0x00
tc_op_tbl:
.long tc_op0, 0, tc_op1, 1, tc_op2, 2, tc_op3, 3, tc_op3b, 3
.long tc_op4, 4, tc_op5, 5, tc_op5b, 5, tc_op6, 6, tc_op7, 7
.long tc_op9, 9, 0, 0
tc_op0:
.byte 0x61,0x76,0x67,0x00                               // avg (0)
tc_op1:
.byte 0x6d,0x69,0x6e,0x00                               // min (1)
tc_op2:
.byte 0x6d,0x61,0x78,0x00                               // max (2)
tc_op3:
.byte 0x64,0x69,0x66,0x66,0x00,0x00,0x00,0x00           // diff (3)
tc_op3b:
.byte 0x73,0x75,0x62,0x00                               // sub (3)
tc_op4:
.byte 0x61,0x62,0x73,0x5f,0x64,0x69,0x66,0x66,0x00,0x00,0x00,0x00 // abs_diff (4)
tc_op5:
.byte 0x73,0x75,0x6d,0x00                               // sum (5)
tc_op5b:
.byte 0x61,0x64,0x64,0x00                               // add (5)
tc_op6:
.byte 0x62,0x69,0x74,0x5f,0x6f,0x72,0x00,0x00           // bit_or (6)
tc_op7:
.byte 0x68,0x79,0x70,0x6f,0x74,0x00,0x00,0x00           // hypot (7)
tc_op8:
.byte 0x64,0x76,0x5f,0x64,0x74,0x00,0x00,0x00           // dv_dt (8)
tc_op9:
.byte 0x66,0x61,0x6c,0x6c,0x62,0x61,0x63,0x6b,0x5f,0x6f,0x72,0x00 // fallback_or (9)

// Mid-file bra trampolines (extend +-4096 B bsr range for slot/page KV handlers)
.align 2
tc_j_streq:
bra tc_streq_ci
nop
tc_j_skipws:
bra tc_skip_ws
nop
tc_j_skipln:
bra tc_skip_line
nop
tc_j_pquot:
bra tc_parse_quoted
nop
tc_j_astr:
bra tc_alloc_str
nop

// ===========================================================================
// KV Handler 3: [slot.<name>]
// ===========================================================================
tc_handle_slot_kv:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov r15,r10
add #0x10,r10               // key_str
mov r10,r11
add #0x20,r11               // tmp_buf[32]
mov.l @(0x1c,r14),r12       // slot_ptr

// content_id (bit0)
mov r10,r4
mova tc_kl_cid,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hl_sig
bsr tc_parse_int
nop
tst r1,r1
bt tc_hl_err_n1
// Validate 2 <= content_id <= 63 and content_id != 33 (Blank) to prevent dial_fmt[64] OOB!
mov #0x2,r1
cmp/ge r1,r0
bf tc_hl_err_n1
mov #0x3f,r1
cmp/gt r1,r0
bt tc_hl_err_n1
cmp/eq #0x21,r0             // 33 (Blank) forbidden
bt tc_hl_err_n1
mov.b r0,@(0x0a,r12)
mov.l @(0x10,r12),r0
or #0x01,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n1
nop

tc_hl_sig:
mov r10,r4
mova tc_kl_sig,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hl_ttl
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hl_err_n1
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hl_ovf_n1
mov.w r0,@(0x02,r12)        // sig_off
mov.l @(0x10,r12),r0
or #0x02,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n1
nop

tc_hl_ttl:
mov r10,r4
mova tc_kl_ttl,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hl_pkr
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hl_err_n1
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hl_ovf_n1
mov.w r0,@(0x04,r12)        // title_off
mov.l @(0x10,r12),r0
or #0x04,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n1
nop

tc_hl_err_n1:
bra tc_hl_err
nop
tc_hl_ovf_n1:
bra tc_hl_ovf
nop
tc_hl_ok_n1:
bra tc_hl_ok
nop

tc_hl_pkr:
mov r10,r4
mova tc_kl_pkr,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bf tc_hl_pkr_do
mov r10,r4
mova tc_kl_pkr2,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hl_unit
tc_hl_pkr_do:
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hl_err_n1
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hl_ovf_n1
mov.w r0,@(0x06,r12)        // picker_off
mov.l @(0x10,r12),r0
or #0x08,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n1
nop

tc_hl_unit:
mov r10,r4
mova tc_kl_unit,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hl_smin
mov r11,r4
mov #0x1f,r5
bsr tc_parse_quoted
nop
cmp/pz r0
bf tc_hl_err_n1
mov r11,r4
bsr tc_alloc_str
nop
tst r0,r0
bt tc_hl_ovf_n1
mov.w r0,@(0x08,r12)        // unit_off
mov.l @(0x10,r12),r0
or #0x10,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n1
nop

tc_hl_smin:
mov r10,r4
mova tc_kl_smin,r0
mov r0,r5
bsr tc_streq_ci
nop
tst r0,r0
bt tc_hl_smax
bsr tc_parse_q16
nop
tst r1,r1
bt tc_hl_err_n1
mov.l r0,@(0x14,r12)
mov.l @(0x10,r12),r0
or #0x20,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n1
nop

tc_hl_smax:
mov r10,r4
mova tc_kl_smax,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hl_wlo
bsr tc_parse_q16
nop
tst r1,r1
bt tc_hl_err_n2
mov.l r0,@(0x18,r12)
mov.l @(0x10,r12),r0
or #0x40,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n2
nop

tc_hl_wlo:
mov r10,r4
mova tc_kl_wlo,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hl_whi
bsr tc_parse_q16
nop
tst r1,r1
bt tc_hl_err_n2
mov.l r0,@(0x1c,r12)
mov.l @(0x10,r12),r0
or #0x80,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n2
nop

tc_hl_whi:
mov r10,r4
mova tc_kl_whi,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hl_ticks
bsr tc_parse_q16
nop
tst r1,r1
bt tc_hl_err_n2
mov.l r0,@(0x20,r12)
mov.l @(0x10,r12),r0
mov.l tc_bit8,r1
or r1,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok_n2
nop

tc_hl_err_n2:
bra tc_hl_err
nop
tc_hl_ok_n2:
bra tc_hl_ok
nop

tc_hl_ticks:
mov r10,r4
mova tc_kl_ticks,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hl_dfmt
// Parse ["t0", "t1", ...] up to 7 ticks into slot + 0x24 (supports # comments in multi-line arrays)
cmp/hs r9,r8
bt tc_hl_err_n2
mov.b @r8,r0
cmp/eq #0x5b,r0             // '['
bf tc_hl_err_n2
add #0x1,r8
mov #0x0,r2                 // tick_cnt
tc_hl_tlp:
mov.l r2,@-r15
bsr tc_j_skipws
nop
mov.l @r15+,r2
cmp/hs r9,r8
bt tc_hl_err                // unclosed '[' at EOF -> syntax error!
mov.b @r8,r0
cmp/eq #0x5d,r0             // ']'
bt tc_hl_tdone
cmp/eq #0x23,r0             // '#' inline comment inside multi-line array!
bf tc_hl_tchk_sep
mov.l r2,@-r15
bsr tc_j_skipln
nop
mov.l @r15+,r2
bra tc_hl_tlp
nop
tc_hl_tchk_sep:
cmp/eq #0x2c,r0             // ','
bt tc_hl_tskip
cmp/eq #0x0a,r0             // '\n' (multi-line array)
bf tc_hl_tstr
tc_hl_tskip:
bra tc_hl_tlp
add #0x1,r8
tc_hl_tstr:
mov.l r2,@-r15
mov r11,r4
mov #0x1f,r5
bsr tc_j_pquot
nop
mov.l @r15+,r2
cmp/pz r0
bf tc_hl_err
mov #0x7,r0
cmp/hs r0,r2
bt tc_hl_tlp
mov.l r2,@-r15
mov r11,r4
bsr tc_j_astr
nop
mov.l @r15+,r2
tst r0,r0
bt tc_hl_ovf
mov r2,r3
shll r3
add #0x24,r3
add r12,r3
mov.w r0,@r3
bra tc_hl_tlp
add #0x1,r2
tc_hl_tdone:
mov r2,r0
mov.b r0,@(0x0e,r12)        // tick_cnt
mov.l @(0x10,r12),r0
mov.l tc_bit9,r1
or r1,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok
nop

tc_hl_dfmt:
mov r10,r4
mova tc_kl_dfmt,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hl_lsub
mov r11,r4
mov #0x1f,r5
bsr tc_j_pquot
nop
cmp/pz r0
bf tc_hl_err
mov #0x0,r2
mova tc_dfmt_tbl,r0
mov r0,r3
tc_hl_dflp:
mov.l @r3+,r5
tst r5,r5
bt tc_hl_err
mov r11,r4
mov.l r2,@-r15
mov.l r3,@-r15
bsr tc_j_streq
nop
mov.l @r15+,r3
mov.l @r15+,r2
tst r0,r0
bf tc_hl_dfset
bra tc_hl_dflp
add #0x1,r2
tc_hl_dfset:
mov r2,r0
mov.b r0,@(0x0b,r12)        // digital_fmt
mov.l @(0x10,r12),r0
mov.l tc_bit10,r1
or r1,r0
mov.l r0,@(0x10,r12)
bra tc_hl_ok
nop

tc_hl_lsub:
mov r10,r4
mova tc_kl_lsub,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hl_ok
bsr tc_parse_int
nop
tst r1,r1
bt tc_hl_err
mov #0x5,r1                 // layout_subtype must be in 0..5
cmp/hi r1,r0
bt tc_hl_err
mov.b r0,@(0x0c,r12)
mov.l @(0x10,r12),r0
mov.l tc_bit11,r1
or r1,r0
mov.l r0,@(0x10,r12)

tc_hl_ok:
mov #0x0,r0
bra tc_hl_ret
nop
tc_hl_err:
mov #-0x2,r0
bra tc_hl_ret
nop
tc_hl_ovf:
mov #-0x3,r0
tc_hl_ret:
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

.align 4
tc_bit8:
.long 0x00000100
tc_bit9:
.long 0x00000200
tc_bit10:
.long 0x00000400
tc_bit11:
.long 0x00000800
tc_kl_cid:
.byte 0x63,0x6f,0x6e,0x74,0x65,0x6e,0x74,0x5f,0x69,0x64,0x00,0x00
tc_kl_sig:
.byte 0x73,0x69,0x67,0x6e,0x61,0x6c,0x00,0x00
tc_kl_ttl:
.byte 0x74,0x69,0x74,0x6c,0x65,0x00,0x00,0x00
tc_kl_pkr:
.byte 0x70,0x69,0x63,0x6b,0x65,0x72,0x00,0x00
tc_kl_pkr2:
.byte 0x70,0x69,0x63,0x6b,0x65,0x72,0x5f,0x74,0x69,0x74,0x6c,0x65,0x00,0x00,0x00,0x00
tc_kl_unit:
.byte 0x75,0x6e,0x69,0x74,0x00,0x00,0x00,0x00
tc_kl_smin:
.byte 0x73,0x63,0x61,0x6c,0x65,0x5f,0x6d,0x69,0x6e,0x00,0x00,0x00
tc_kl_smax:
.byte 0x73,0x63,0x61,0x6c,0x65,0x5f,0x6d,0x61,0x78,0x00,0x00,0x00
tc_kl_wlo:
.byte 0x77,0x61,0x72,0x6e,0x5f,0x6c,0x6f,0x77,0x00,0x00,0x00,0x00
tc_kl_whi:
.byte 0x77,0x61,0x72,0x6e,0x5f,0x68,0x69,0x67,0x68,0x00,0x00,0x00
tc_kl_ticks:
.byte 0x74,0x69,0x63,0x6b,0x73,0x00,0x00,0x00
tc_kl_dfmt:
.byte 0x64,0x69,0x67,0x69,0x74,0x61,0x6c,0x5f,0x66,0x6f,0x72,0x6d,0x61,0x74,0x00,0x00
tc_kl_lsub:
.byte 0x6c,0x61,0x79,0x6f,0x75,0x74,0x5f,0x73,0x75,0x62,0x74,0x79,0x70,0x65,0x00,0x00
tc_dfmt_tbl:
.long tc_df0, tc_df1, tc_df2, tc_df3, tc_df4, tc_df5, tc_df6, tc_df7, tc_df8, 0
tc_df0:
.byte 0x64,0x65,0x66,0x61,0x75,0x6c,0x74,0x00     // default (0)
tc_df1:
.byte 0x69,0x6e,0x74,0x00                         // int (1)
tc_df2:
.byte 0x64,0x65,0x63,0x31,0x00,0x00,0x00,0x00     // dec1 (2)
tc_df3:
.byte 0x64,0x65,0x63,0x32,0x00,0x00,0x00,0x00     // dec2 (3)
tc_df4:
.byte 0x73,0x69,0x67,0x6e,0x65,0x64,0x5f,0x69,0x6e,0x74,0x00,0x00 // signed_int (4)
tc_df5:
.byte 0x6d,0x61,0x70,0x00                         // map (5)
tc_df6:
.byte 0x6e,0x6f,0x6e,0x65,0x00,0x00,0x00,0x00     // none (6)
tc_df7:
.byte 0x73,0x70,0x65,0x65,0x64,0x00,0x00,0x00     // speed (7)
tc_df8:
.byte 0x67,0x65,0x61,0x72,0x00,0x00,0x00,0x00     // gear (8)

// ===========================================================================
// KV Handler 4: [page.<1..4|A..G>] (layout, slots)
// ===========================================================================
tc_handle_page_kv:
sts.l PR,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov r15,r10
add #0x10,r10               // key_str
mov r10,r11
add #0x20,r11               // tmp_buf[32]
mov.l @(0x1c,r14),r12       // page_ptr

mov r10,r4
mova tc_kp_lay,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hp_slots
mov r11,r4
mov #0x1f,r5
bsr tc_j_pquot
nop
cmp/pz r0
bf tc_hp_err_near
mov #0x1,r0
mov.b r0,@(0x01,r12)        // has_layout = 1
mov.b @r11,r0
cmp/eq #0x36,r0             // '6' ("6" / "6small")
bt tc_hp_l1
or #0x20,r0
cmp/eq #0x73,r0             // 's' ("small6")
bf tc_hp_l0
tc_hp_l1:
mov #0x1,r0
bra tc_hp_lset
nop
tc_hp_l0:
mov #0x0,r0
tc_hp_lset:
mov.b r0,@(0x02,r12)        // layout_kind
tc_hp_ok_near:
bra tc_hp_ok
nop
tc_hp_err_near:
bra tc_hp_err
nop

tc_hp_slots:
mov r10,r4
mova tc_kp_slots,r0
mov r0,r5
bsr tc_j_streq
nop
tst r0,r0
bt tc_hp_ok_near
cmp/hs r9,r8
bt tc_hp_err_near
mov.b @r8,r0
cmp/eq #0x5b,r0             // '['
bf tc_hp_err_near
add #0x1,r8
mov #0x0,r2                 // slot_i
tc_hp_slp:
mov.l r2,@-r15
bsr tc_j_skipws
nop
mov.l @r15+,r2
cmp/hs r9,r8
bt tc_hp_err_near           // unclosed '[' at EOF -> syntax error!
mov.b @r8,r0
cmp/eq #0x5d,r0             // ']'
bt tc_hp_sdone
cmp/eq #0x23,r0             // '#' inline comment inside multi-line array!
bf tc_hp_schk_sep
mov.l r2,@-r15
bsr tc_j_skipln
nop
mov.l @r15+,r2
bra tc_hp_slp
nop
tc_hp_schk_sep:
cmp/eq #0x2c,r0             // ','
bt tc_hp_sskip
cmp/eq #0x0a,r0             // '\n' (multi-line array)
bf tc_hp_sstr
tc_hp_sskip:
bra tc_hp_slp
add #0x1,r8
tc_hp_sstr:
mov.l r2,@-r15
mov r11,r4
mov #0x1f,r5
bsr tc_j_pquot
nop
mov.l @r15+,r2
cmp/pz r0
bf tc_hp_err
mov #0x7,r0
cmp/hs r0,r2
bt tc_hp_slp
// Split optional ":view" inside r11
mov r11,r3
mov #0x0,r5                 // view_id = 0 (AUTO)
tc_hp_scol:
mov.b @r3,r0
tst r0,r0
bt tc_hp_sstore
cmp/eq #0x3a,r0             // ':'
bt tc_hp_fcol
bra tc_hp_scol
add #0x1,r3
tc_hp_fcol:
mov #0x0,r0
mov.b r0,@r3                // terminate slot name
add #0x1,r3
// Match view: dial=1 (default=0!), num=2, bar/eco/hist=3, graph=4 (gradient_bar=6!), special=5, v/t=6
mov.b @r3,r0
or #0x20,r0
cmp/eq #0x64,r0             // 'd': "dial" -> 1, "default" -> 0 (AUTO)
bf tc_hp_not_d
mov.b @(0x01,r3),r0
or #0x20,r0
cmp/eq #0x69,r0             // 'i' in "dial"
bt tc_hp_v1
bra tc_hp_sstore            // "default" stays 0 (VIEW_AUTO)
nop
tc_hp_not_d:
cmp/eq #0x6e,r0             // 'n'
bt tc_hp_v2
cmp/eq #0x62,r0             // 'b'
bt tc_hp_v3
cmp/eq #0x65,r0             // 'e'
bt tc_hp_v3
cmp/eq #0x68,r0             // 'h'
bt tc_hp_v3
cmp/eq #0x67,r0             // 'g': "gradient_bar" -> 6, "graph" -> 4 (guard against NUL before +3!)
bf tc_hp_not_g
mov.b @(0x01,r3),r0
tst r0,r0
bt tc_hp_v4
mov.b @(0x02,r3),r0
tst r0,r0
bt tc_hp_v4
mov.b @(0x03,r3),r0
or #0x20,r0
cmp/eq #0x64,r0             // 'd' in "gra[d]ient_bar"
bt tc_hp_v6
bra tc_hp_v4
nop
tc_hp_not_g:
cmp/eq #0x73,r0             // 's'
bt tc_hp_v5
cmp/eq #0x76,r0             // 'v'
bt tc_hp_v6
cmp/eq #0x74,r0             // 't'
bf tc_hp_sstore
tc_hp_v6:
mov #0x6,r5
bra tc_hp_sstore
nop
tc_hp_v1:
mov #0x1,r5
bra tc_hp_sstore
nop
tc_hp_v2:
mov #0x2,r5
bra tc_hp_sstore
nop
tc_hp_v3:
mov #0x3,r5
bra tc_hp_sstore
nop
tc_hp_v4:
mov #0x4,r5
bra tc_hp_sstore
nop
tc_hp_v5:
mov #0x5,r5
tc_hp_sstore:
mov.l r2,@-r15
mov.l r5,@-r15
mov r11,r4
mov.l tc_hp_fn_astr,r0
jsr @r0
nop
mov.l @r15+,r5
mov.l @r15+,r2
tst r0,r0
bt tc_hp_ovf
mov r2,r3
shll r3
add #0x04,r3
add r12,r3
mov.w r0,@r3                // slot_name_offs[i]
mov r2,r3
add #0x12,r3
add r12,r3
mov r5,r0
mov.b r0,@r3                // slot_views[i]
bra tc_hp_slp
add #0x1,r2
tc_hp_sdone:
mov r2,r0
mov.b r0,@(0x03,r12)        // slot_count

tc_hp_ok:
mov #0x0,r0
bra tc_hp_ret
nop
tc_hp_err:
mov #-0x2,r0
bra tc_hp_ret
nop
tc_hp_ovf:
mov #-0x3,r0
tc_hp_ret:
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
lds.l @r15+,PR
rts
nop

.align 4
tc_hp_fn_astr:
.long tc_alloc_str
tc_kp_lay:
.byte 0x6c,0x61,0x79,0x6f,0x75,0x74,0x00,0x00
tc_kp_slots:
.byte 0x73,0x6c,0x6f,0x74,0x73,0x00,0x00,0x00

// ===========================================================================
// Helper: tc_alloc_sid (r14=scratch) -> r0=free u16 SID in [next_sid..0x48A6]
// Scans live UI string table 0x09FE6A60 for NULL slot (never touches live APP strings!).
// ===========================================================================
tc_alloc_sid:
mov.l @(0x2c,r14),r1        // next_sid
mov.l tc_sid_hi,r2          // 0x48A6
mov.l tc_uistr_va,r3        // 0x09FE6A60
tc_asid_lp:
cmp/hi r2,r1
bt tc_asid_fail
mov r1,r0
shll2 r0
mov.l @(r0,r3),r0
tst r0,r0
bf tc_asid_nxt              // non-NULL stock APP string -> skip!
// Free slot! Advance next_sid = r1 + 1 and return r1
mov r1,r0
add #0x1,r1
mov.l r1,@(0x2c,r14)
rts
nop
tc_asid_nxt:
bra tc_asid_lp
add #0x1,r1
tc_asid_fail:
rts
mov #0x0,r0

.align 4
tc_sid_hi:
.long 0x000048A6
tc_uistr_va:
.long 0x09FE6A60

// ===========================================================================
// Helper: tc_resolve_slot_cid(r4=name_cstr, r14=scratch) -> r0=cid (2..63) or 0
// Matches decimal number, stock slot name, parsed TOML slot name, or base view_meta title!
// ===========================================================================
tc_resolve_slot_cid:
sts.l PR,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov r4,r10                  // name_cstr

// 1. Check exact decimal integer ("2".."63", != 33) - decimal digits ONLY (forbids "0x10", "100_psi", "02_sensor")!
mov r10,r8
mov #0x0,r2                 // acc
mov #0x0,r3                 // digits
tc_rc_dec_lp:
mov.b @r8,r0
extu.b r0,r1
tst r1,r1
bt tc_rc_dec_done
mov #0x30,r0
cmp/hs r0,r1
bf tc_rc_parsed
mov #0x39,r0
cmp/hi r0,r1
bt tc_rc_parsed
add #-0x30,r1
mov #0x2,r0
cmp/hs r0,r3                // > 2 digits -> > 99 -> cannot be in [2..63]
bt tc_rc_parsed
mov r2,r4
shll2 r2
add r4,r2
shll r2
add r1,r2
add #0x1,r8
bra tc_rc_dec_lp
add #0x1,r3
tc_rc_dec_done:
tst r3,r3
bt tc_rc_parsed
mov r2,r0
mov #0x2,r1
cmp/ge r1,r0
bf tc_rc_parsed
mov #0x3f,r1
cmp/gt r1,r0
bt tc_rc_parsed
cmp/eq #0x21,r0
bt tc_rc_parsed
bra tc_rc_ret
nop

tc_rc_parsed:
// 2. Check parsed TOML slots[0..slot_cnt-1]
mov.l @(0x0c,r14),r8        // slot_cnt
mov.l tc_rc_off_sl,r9
add r14,r9
tc_rc_plp:
tst r8,r8
bt tc_rc_stock
mov.w @(0x00,r9),r0
extu.w r0,r0
mov.l tc_rc_off_str,r5
add r14,r5
add r0,r5
mov r10,r4
mov.l tc_fs_fn_seq,r0
jsr @r0
nop
tst r0,r0
bf tc_rc_phit
add #0x60,r9                // stride 96 B
bra tc_rc_plp
add #-0x1,r8
tc_rc_phit:
mov.b @(0x0a,r9),r0
extu.b r0,r0
tst r0,r0
bf tc_rc_ret
bra tc_rc_stock
nop

tc_rc_stock:
// 3. Check stock slot name table
mova tc_stk_slot_tbl,r0
mov r0,r9
tc_rc_slp:
mov.l @(0x00,r9),r5
tst r5,r5
bt tc_rc_none
mov r10,r4
mov.l tc_fs_fn_seq,r0
jsr @r0
nop
tst r0,r0
bf tc_rc_shit
add #0x08,r9
bra tc_rc_slp
nop
tc_rc_shit:
mov.l @(0x04,r9),r0
bra tc_rc_ret
nop

tc_rc_none:
mov #0x0,r0
tc_rc_ret:
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

.align 4
tc_rc_off_sl:
.long 0x00000440
tc_rc_off_str:
.long 0x00000C00
tc_stk_slot_tbl:
.long tc_sn_none, 1, tc_sn_emp, 1
.long tc_sn_wt, 2, tc_sn_ot, 3, tc_sn_op, 4, tc_sn_tp, 5, tc_sn_tt, 6
.long tc_sn_bo, 7, tc_sn_sp, 8, tc_sn_ac, 9, tc_sn_tq, 10, tc_sn_fr, 10
.long tc_sn_abg, 15, tc_sn_acg, 16, tc_sn_brg, 17, tc_sn_crg, 18, tc_sn_abrg, 19
.long tc_sn_gr, 20, tc_sn_st, 21, tc_sn_bk, 22, tc_sn_tl, 25, tc_sn_ttm, 27
.long tc_sn_afr2, 34, tc_sn_maf, 35, tc_sn_thr, 36
.long tc_sn_sb1, 37, tc_sn_sb2, 38, tc_sn_lb1, 39, tc_sn_lb2, 40
.long tc_sn_knk, 41, tc_sn_cvt, 42, tc_sn_ip1, 43, tc_sn_btv, 44, tc_sn_bt, 44
.long tc_sn_afr, 45, tc_sn_afd, 46, tc_sn_sav, 47, tc_sn_lav, 48
.long tc_sn_ipa, 49, tc_sn_map, 50, 0, 0
tc_sn_none:
.byte 0x6e,0x6f,0x6e,0x65,0x00,0x00,0x00,0x00
tc_sn_emp:
.byte 0x65,0x6d,0x70,0x74,0x79,0x00,0x00,0x00
tc_sn_abg:
.byte 0x61,0x62,0x73,0x6f,0x6c,0x75,0x74,0x65,0x5f,0x67,0x00,0x00
tc_sn_acg:
.byte 0x61,0x63,0x63,0x65,0x6c,0x5f,0x67,0x00
tc_sn_brg:
.byte 0x62,0x72,0x61,0x6b,0x65,0x5f,0x67,0x00
tc_sn_crg:
.byte 0x63,0x6f,0x72,0x6e,0x65,0x72,0x69,0x6e,0x67,0x5f,0x67,0x00
tc_sn_abrg:
.byte 0x61,0x63,0x63,0x65,0x6c,0x5f,0x62,0x72,0x61,0x6b,0x69,0x6e,0x67,0x5f,0x67,0x00
tc_sn_tl:
.byte 0x74,0x69,0x6d,0x65,0x5f,0x6c,0x6f,0x67,0x00,0x00,0x00,0x00
tc_sn_ttm:
.byte 0x74,0x6f,0x74,0x61,0x6c,0x5f,0x74,0x69,0x6d,0x65,0x00,0x00
tc_sn_wt:
.byte 0x77,0x61,0x74,0x65,0x72,0x5f,0x74,0x65,0x6d,0x70,0x00,0x00
tc_sn_ot:
.byte 0x65,0x6e,0x67,0x5f,0x6f,0x69,0x6c,0x5f,0x74,0x65,0x6d,0x70,0x00,0x00,0x00,0x00
tc_sn_op:
.byte 0x65,0x6e,0x67,0x5f,0x6f,0x69,0x6c,0x5f,0x70,0x72,0x65,0x73,0x00,0x00,0x00,0x00
tc_sn_tp:
.byte 0x74,0x6d,0x5f,0x6f,0x69,0x6c,0x5f,0x70,0x72,0x65,0x73,0x00
tc_sn_tt:
.byte 0x74,0x6d,0x5f,0x6f,0x69,0x6c,0x5f,0x74,0x65,0x6d,0x70,0x00
tc_sn_bo:
.byte 0x62,0x6f,0x6f,0x73,0x74,0x00,0x00,0x00
tc_sn_sp:
.byte 0x73,0x70,0x65,0x65,0x64,0x00,0x00,0x00
tc_sn_ac:
.byte 0x61,0x63,0x63,0x65,0x6c,0x00,0x00,0x00
tc_sn_tq:
.byte 0x74,0x6f,0x72,0x71,0x75,0x65,0x00,0x00
tc_sn_fr:
.byte 0x66,0x72,0x5f,0x74,0x6f,0x72,0x71,0x75,0x65,0x00,0x00,0x00
tc_sn_gr:
.byte 0x67,0x65,0x61,0x72,0x00,0x00,0x00,0x00
tc_sn_st:
.byte 0x73,0x74,0x65,0x65,0x72,0x69,0x6e,0x67,0x00,0x00,0x00,0x00
tc_sn_bk:
.byte 0x62,0x72,0x61,0x6b,0x65,0x00,0x00,0x00
tc_sn_afr2:
.byte 0x61,0x66,0x72,0x5f,0x62,0x32,0x00,0x00
tc_sn_maf:
.byte 0x6d,0x61,0x66,0x5f,0x66,0x6c,0x6f,0x77,0x00,0x00,0x00,0x00
tc_sn_thr:
.byte 0x74,0x68,0x72,0x6f,0x74,0x74,0x6c,0x65,0x00,0x00,0x00,0x00
tc_sn_sb1:
.byte 0x73,0x74,0x66,0x74,0x5f,0x62,0x31,0x00
tc_sn_sb2:
.byte 0x73,0x74,0x66,0x74,0x5f,0x62,0x32,0x00
tc_sn_lb1:
.byte 0x6c,0x74,0x66,0x74,0x5f,0x62,0x31,0x00
tc_sn_lb2:
.byte 0x6c,0x74,0x66,0x74,0x5f,0x62,0x32,0x00
tc_sn_knk:
.byte 0x6b,0x6e,0x6f,0x63,0x6b,0x5f,0x63,0x6e,0x74,0x00,0x00,0x00
tc_sn_cvt:
.byte 0x63,0x76,0x74,0x63,0x5f,0x69,0x6e,0x00
tc_sn_ip1:
.byte 0x69,0x6e,0x6a,0x5f,0x70,0x77,0x5f,0x62,0x31,0x00,0x00,0x00
tc_sn_btv:
.byte 0x62,0x61,0x74,0x74,0x65,0x72,0x79,0x5f,0x76,0x00,0x00,0x00
tc_sn_bt:
.byte 0x62,0x61,0x74,0x74,0x65,0x72,0x79,0x00
tc_sn_afr:
.byte 0x61,0x66,0x72,0x5f,0x61,0x76,0x67,0x00
tc_sn_afd:
.byte 0x61,0x66,0x72,0x5f,0x64,0x65,0x6c,0x74,0x61,0x00,0x00,0x00
tc_sn_sav:
.byte 0x73,0x74,0x66,0x74,0x5f,0x61,0x76,0x67,0x00,0x00,0x00,0x00
tc_sn_lav:
.byte 0x6c,0x74,0x66,0x74,0x5f,0x61,0x76,0x67,0x00,0x00,0x00,0x00
tc_sn_ipa:
.byte 0x69,0x6e,0x6a,0x5f,0x70,0x77,0x5f,0x61,0x76,0x67,0x00,0x00
tc_sn_map:
.byte 0x61,0x63,0x74,0x69,0x76,0x65,0x5f,0x6d,0x61,0x70,0x00,0x00

// ===========================================================================
// Helper: tc_find_sig_by_name(r4=name_cstr, r14=scratch) -> r0=sig_ptr (or 0)
// ===========================================================================
tc_find_sig_by_name:
sts.l PR,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov r4,r10
mov.l @(0x08,r14),r8        // sig_cnt
mov r14,r9
add #0x40,r9
tc_fs_lp:
tst r8,r8
bt tc_fs_none
mov.w @(0x00,r9),r0
extu.w r0,r0
mov.l tc_fs_off_str,r5
add r14,r5
add r0,r5
mov r10,r4
mov.l tc_fs_fn_seq,r0
jsr @r0
nop
tst r0,r0
bf tc_fs_hit
add #0x40,r9
bra tc_fs_lp
add #-0x1,r8
tc_fs_hit:
mov r9,r0
bra tc_fs_ret
nop
tc_fs_none:
mov #0x0,r0
tc_fs_ret:
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

.align 4
tc_fs_off_str:
.long 0x00000C00
tc_fs_fn_seq:
.long tc_streq_ci

// ===========================================================================
// Helper: tc_memcpy(r4=dst, r5=src, r6=len)
// ===========================================================================
tc_memcpy:
tst r6,r6
bt tc_mc_done
mov r6,r1
tc_mc_lp:
mov.b @r5+,r0
mov.b r0,@r4
add #0x1,r4
dt r1
bf tc_mc_lp
tc_mc_done:
rts
nop

// ===========================================================================
// MFDC v3 Overlay Merger & Emitter: tc_emit_mfdc(r14=scratch) -> s32 total_size or <0
//
// Builds a clean, valid, CRC-32-finalized MFDC v3 binary in out_mfdc by:
//   1. Finding max base SID -> seeding next_sid = max + 1
//   2. Assigning content_id for every parsed slot (explicit / stock / next free 34..63)
//   3. Appending new CAN IDs, Descriptors (raw + computed), ExtSlots (100 B),
//      ViewMetas (32 B), StringBindings + StrPool entries, dial_fmt[64], and PageDefs[11]
//   4. Computing exact CRC-32 over [0x10 .. total_size)
// ===========================================================================
tc_emit_mfdc:
sts.l PR,@-r15
mov.l r8,@-r15
mov.l r9,@-r15
mov.l r10,@-r15
mov.l r11,@-r15
mov.l r12,@-r15
mov.l r13,@-r15
// Emit state lives in scratch + 0x0BA0..0x0BCF (immune to caller stack pushes!):
//   +0x00: out_can_off   +0x04: out_desc_off
//   +0x08: out_sb_off    +0x0C: out_ram_off
//   +0x10: out_ext_off   +0x14: out_vm_off
//   +0x18: out_pd_off    +0x1C: out_ui_off
//   +0x20: out_sp_off    +0x24: out_sp_cur
//   +0x28: out_vm_cnt    +0x2C: base_desc_cnt

mov.l @(0x20,r14),r12       // r12 = base_mfdc
mov.l @(0x24,r14),r13       // r13 = out_mfdc

// Copy 136-byte base header (including flags & dial_fmt[64]!) into out_mfdc
mov r13,r4
mov r12,r5
mov #0x44,r6
shll r6                     // 136
bsr tc_memcpy
nop

// 1. Find max base SID -> next_sid = max + 1
mov r12,r1
add #0x18,r1
mov.w @r1,r2
extu.w r2,r2                // base str_bind_count
mov.l @(0x24,r12),r3
add r12,r3                  // base str_binds ptr
mov.w tc_em_sid_lo_w,r4     // 0x4589
tc_em_msid:
tst r2,r2
bt tc_em_msid_done
mov.w @r3,r0
extu.w r0,r0
cmp/hi r4,r0
bf tc_em_msid_nxt
mov r0,r4
tc_em_msid_nxt:
add #0x4,r3
bra tc_em_msid
add #-0x1,r2
tc_em_msid_done:
add #0x1,r4
mov.l r4,@(0x2c,r14)        // next_sid

// 2. Resolve content_id for every parsed slot[0..slot_cnt-1]
// Find highest used ext content_id in base (starts at 33 so first free >= 34)
mov #0x21,r8                // max_cid = 33
mov r12,r1
add #0x30,r1
mov.w @r1,r2
extu.w r2,r2                // base ext_slot_count
mov.l @(0x34,r12),r3
add r12,r3
// Build 30-bit occupancy bitmask in r8 for ext content_ids 34..63 (bit k = cid 34+k)
// so auto-allocation finds ANY free cid even when an explicit cid=63 is used!
mov #0x0,r8                 // r8 = used_mask (bits 0..29 -> cid 34..63)
tc_em_mcid:
tst r2,r2
bt tc_em_mcid_done
mov.l @r3,r0
mov #0x22,r1
cmp/hs r1,r0
bf tc_em_mcid_nxt
mov #0x3f,r1
cmp/hi r1,r0
bt tc_em_mcid_nxt
add #-0x22,r0               // k = cid - 34 (0..29)
mov #0x1,r1
shld r0,r1
or r1,r8
tc_em_mcid_nxt:
add #0x64,r3                // stride 100
bra tc_em_mcid
add #-0x1,r2
tc_em_mcid_done:

// Mark all explicit slot content_ids (34..63) in used_mask before auto-allocating!
mov.l @(0x0c,r14),r9
mov #0x44,r10
shll2 r10
shll2 r10                   // 0x0440
add r14,r10
tc_em_exmax_lp:
tst r9,r9
bt tc_em_exmax_done
mov.l @(0x10,r10),r0
tst #0x01,r0                // explicit content_id?
bt tc_em_exmax_nxt
mov.b @(0x0a,r10),r0
extu.b r0,r0
mov #0x22,r1
cmp/hs r1,r0
bf tc_em_exmax_nxt
mov #0x3f,r1
cmp/hi r1,r0
bt tc_em_exmax_nxt
add #-0x22,r0
mov #0x1,r1
shld r0,r1
or r1,r8
tc_em_exmax_nxt:
add #0x60,r10
bra tc_em_exmax_lp
add #-0x1,r9
tc_em_exmax_done:

// Assign cid to each slot[i]
mov.l @(0x0c,r14),r9        // slot_cnt
mov #0x44,r10
shll2 r10
shll2 r10                   // 0x0440
add r14,r10
tc_em_asgn_lp:
tst r9,r9
bt tc_em_asgn_done
mov.l @(0x10,r10),r0        // field_mask
tst #0x01,r0                // explicit content_id?
bf tc_em_asgn_nxt
// Try resolving slot.<name> against stock names
mov.w @(0x00,r10),r0
extu.w r0,r0
mov #0x0c,r4
shll8 r4                    // 0x0C00
add r14,r4
add r0,r4
// Temporarily zero slot.cid so tc_resolve_slot_cid doesn't match self
mov #0x0,r0
mov.b r0,@(0x0a,r10)
bsr tc_resolve_slot_cid
nop
mov #0x2,r1
cmp/hs r1,r0
bt tc_em_asgn_set
// Auto-allocate lowest free cid in 34..63 from bitmask r8
mov #0x0,r2                 // k = 0..29
tc_em_find_free:
mov #0x1e,r0                // 30
cmp/hs r0,r2
bt tc_em_ovf_near
mov #0x1,r1
shld r2,r1
tst r1,r8
bt tc_em_got_free
bra tc_em_find_free
add #0x1,r2
tc_em_got_free:
or r1,r8                    // mark k used
mov r2,r0
add #0x22,r0                // cid = 34 + k
tc_em_asgn_set:
mov.b r0,@(0x0a,r10)
tc_em_asgn_nxt:
add #0x60,r10
bra tc_em_asgn_lp
add #-0x1,r9

tc_em_ovf_near:
bra tc_em_ovf
nop
.align 2
tc_em_sid_lo_w:
.word 0x4589

tc_em_asgn_done:
// Validate parsed slots:
//   (a) unique cid across all parsed [slot.*] sections (no duplicate competing descriptors)
//   (b) every slot with `signal = "..."` MUST resolve to a parsed [signal.*] or [computed.*]
//   (c) any brand-new slot (cid not in base_mfdc.view_metas) without explicit `title` inherits slot.name
mov.l @(0x0c,r14),r10       // slot_cnt
mov.l tc_em_off_sl,r11
add r14,r11
mov #0x0,r8                 // i = 0
tc_em_vsl_lp:
cmp/hs r10,r8
bt tc_em_vsl_done
mov.b @(0x0a,r11),r0
extu.b r0,r2                // cid_i
// (a) Check duplicate cid in slots[0..i-1]
mov r8,r4
mov.l tc_em_off_sl,r5
add r14,r5
tc_em_vdup:
tst r4,r4
bt tc_em_vsig
mov.b @(0x0a,r5),r0
extu.b r0,r0
cmp/eq r2,r0
bt tc_em_syn_near
add #0x60,r5
bra tc_em_vdup
add #-0x1,r4
tc_em_vsig:
// (b) If has_signal (bit 1), verify signal exists in sigs[]
mov.l @(0x10,r11),r0
tst #0x02,r0
bt tc_em_vttl
mov.w @(0x02,r11),r0
extu.w r0,r0
mov.l tc_em_off_str,r4
add r14,r4
add r0,r4
mov.l r2,@-r15
mov.l r8,@-r15
mov.l tc_em_fn_fsig,r1
jsr @r1
nop
mov.l @r15+,r8
mov.l @r15+,r2
tst r0,r0
bt tc_em_syn_near
tc_em_vttl:
// (c) If !has_title (bit 2) and cid not in base_mfdc.view_metas, default title = slot.name!
mov.l @(0x10,r11),r0
tst #0x04,r0
bf tc_em_vsl_nxt
mov r12,r1
add #0x78,r1
mov.l @(0x00,r1),r5         // base view_meta_off
mov.w @(0x04,r1),r0         // base view_meta_count
extu.w r0,r4
add r12,r5
tc_em_vbvm:
tst r4,r4
bt tc_em_vdef_ttl
mov.b @r5,r0
extu.b r0,r0
cmp/eq r2,r0
bt tc_em_vsl_nxt
add #0x20,r5
bra tc_em_vbvm
add #-0x1,r4
tc_em_vdef_ttl:
mov.w @(0x00,r11),r0        // slot.name_off
mov.w r0,@(0x04,r11)        // slot.title_off = slot.name_off
mov.l @(0x10,r11),r0
or #0x04,r0                 // field_mask |= bit2 (title)
mov.l r0,@(0x10,r11)
tc_em_vsl_nxt:
add #0x60,r11
bra tc_em_vsl_lp
add #0x1,r8
tc_em_syn_near:
bra tc_em_syn
nop
tc_em_vsl_done:

// Pre-mark every signal referenced by any [computed.*] with its intermediate NO_PUBLISH multiplier
// in sig+0x2D: 1 for bitwise/fallback ops (6=bit_or, 9=fallback_or), 100 for arithmetic ops.
mov.l @(0x08,r14),r10       // sig_cnt
mov r14,r11
add #0x40,r11
tc_em_mkc_lp:
tst r10,r10
bt tc_em_mkc_done
mov.b @(0x0a,r11),r0        // is_computed?
tst r0,r0
bt tc_em_mkc_nxt
mov.b @(0x0b,r11),r0        // op_code
extu.b r0,r0
mov #0x64,r6                // default in_mult = 100 (0.01 precision for avg/diff/sum/min/max/hypot)
cmp/eq #0x6,r0              // bit_or
bt tc_em_mkc_m1
cmp/eq #0x9,r0              // fallback_or
bf tc_em_mkc_srca
tc_em_mkc_m1:
mov #0x1,r6
tc_em_mkc_srca:
mov r11,r1
add #0x0c,r1
mov.w @r1,r0
extu.w r0,r0
tst r0,r0
bt tc_em_syn_near
mov.l tc_em_off_str,r4
add r14,r4
add r0,r4
mov.l r6,@-r15
mov.l tc_em_fn_fsig,r1
jsr @r1
nop
mov.l @r15+,r6
tst r0,r0
bt tc_em_syn_near
mov r0,r1
add #0x2d,r1
mov.b @r1,r2
extu.b r2,r2
tst r2,r2
bt tc_em_mkc_sa_set
cmp/eq r6,r2                // conflicting arithmetic(100) vs bitwise(1) computed consumer?
bf tc_em_syn_near
tc_em_mkc_sa_set:
mov r6,r0
mov.b r0,@r1
// src_b
mov r11,r1
add #0x0e,r1
mov.w @r1,r0
extu.w r0,r0
tst r0,r0
bt tc_em_syn_near
mov.l tc_em_off_str,r4
add r14,r4
add r0,r4
mov.l r6,@-r15
mov.l tc_em_fn_fsig,r1
jsr @r1
nop
mov.l @r15+,r6
tst r0,r0
bt tc_em_syn_near
mov r0,r1
add #0x2d,r1
mov.b @r1,r2
extu.b r2,r2
tst r2,r2
bt tc_em_mkc_sb_set
cmp/eq r6,r2
bf tc_em_syn_near
tc_em_mkc_sb_set:
mov r6,r0
mov.b r0,@r1
tc_em_mkc_nxt:
add #0x40,r11
bra tc_em_mkc_lp
add #-0x1,r10
tc_em_mkc_done:

// ---------------------------------------------------------------------------
// 3. Emit Section 1: can_ids[] at out_mfdc + 0x88
// ---------------------------------------------------------------------------
mov.l tc_em_hdr_sz,r8       // r8 = out_cursor (0x88)
mov.l tc_em_st_off1,r1
add r14,r1
mov.l r8,@(0x00,r1)         // out_can_off = 0x88
mov r12,r1
add #0x14,r1
mov.w @r1,r9
extu.w r9,r9                // r9 = out_can_cnt = base.can_id_count
mov.l @(0x1c,r12),r5
add r12,r5                  // base can_ids
mov r13,r4
add r8,r4                   // out can_ids
mov r9,r6
shll r6
bsr tc_memcpy
nop
// Append any new CAN IDs from parsed non-computed sigs[0..sig_cnt-1]
mov.l @(0x08,r14),r10       // sig_cnt
mov r14,r11
add #0x40,r11
tc_em_can_lp:
tst r10,r10
bt tc_em_can_done
mov.b @(0x0a,r11),r0        // is_computed?
tst r0,r0
bf tc_em_can_nxt
mov r11,r1
add #0x04,r1
mov.w @r1,r2
extu.w r2,r2                // sig.can_id
tst r2,r2
bt tc_em_can_nxt
// Check if r2 already in out can_ids[0..r9-1]
mov r13,r3
add r8,r3
mov r9,r4
tc_em_can_chk:
tst r4,r4
bt tc_em_can_add
mov.w @r3+,r0
extu.w r0,r0
cmp/eq r2,r0
bt tc_em_can_nxt
bra tc_em_can_chk
add #-0x1,r4
tc_em_can_add:
mov #0x11,r0                // MAX_CAN_IDS = 17
cmp/hs r0,r9
bf tc_em_can_fit
bra tc_em_ovf
nop
tc_em_can_fit:
// Insert r2 into out_can_ids[0..r9-1] keeping strictly ascending order!
mov r9,r3
shll r3
add r8,r3
add r13,r3                  // r3 = &out_can_ids[r9]
mov r9,r4                   // idx = r9
tc_em_can_ins:
tst r4,r4
bt tc_em_can_put
mov r3,r5
add #-0x2,r5
mov.w @r5,r0
extu.w r0,r0                // prev = out_can_ids[idx-1]
cmp/hi r2,r0                // prev > new_id?
bf tc_em_can_put
mov.w r0,@r3                // shift prev up
mov r5,r3
bra tc_em_can_ins
add #-0x1,r4
tc_em_can_put:
mov r2,r0
mov.w r0,@r3
add #0x1,r9
tc_em_can_nxt:
add #0x40,r11
bra tc_em_can_lp
add #-0x1,r10

tc_em_can_done:
mov.l r9,@(0x30,r14)        // out_can_cnt
shll r9
add r9,r8
add #0x3,r8
mov #-0x4,r0
and r0,r8                   // 4-byte aligned cursor!

// ---------------------------------------------------------------------------
// 4. Emit Section 2: descs[] at out_mfdc + r8
// ---------------------------------------------------------------------------
mov.l tc_em_st_off1,r1
add r14,r1
mov.l r8,@(0x04,r1)         // out_desc_off
mov r12,r1
add #0x16,r1
mov.w @r1,r9
extu.w r9,r9                // r9 = out_desc_cnt = base.desc_count
mov.l tc_em_st_off1,r1
add r14,r1
mov.l r9,@(0x2c,r1)         // base_desc_cnt
mov.l @(0x20,r12),r5
add r12,r5
mov r13,r4
add r8,r4
// len = r9 * 40 (r9*32 + r9*8)
mov r9,r6
shll2 r6
shll2 r6
shll r6                     // *32
mov r9,r0
shll2 r0
shll r0                     // *8
add r0,r6
bsr tc_memcpy
nop
// Remap copied base non-computed descriptors' can_id_idx in case a smaller CAN ID was inserted
mov r9,r4                   // base_desc_cnt
mov r13,r5
add r8,r5                   // ptr to copied base descs
tc_em_rmp_lp:
tst r4,r4
bt tc_em_rmp_done
mov.b @(0x05,r5),r0         // flags
tst #0x10,r0                // DESC_FLAG_COMPUTED?
bf tc_em_rmp_nxt
mov.w @(0x00,r5),r0         // old_can_id_idx
extu.w r0,r0
shll r0
mov.l @(0x1c,r12),r1        // base can_ids_off
add r12,r1
add r0,r1
mov.w @r1,r2
extu.w r2,r2                // raw can_id
// Find raw can_id in out_can_ids
mov.l tc_em_st_off1,r1
add r14,r1
mov.l @(0x00,r1),r3
add r13,r3                  // out_can_ids
mov #0x0,r0
tc_em_rmp_f:
mov.w @r3+,r1
extu.w r1,r1
cmp/eq r2,r1
bt tc_em_rmp_set
bra tc_em_rmp_f
add #0x1,r0
tc_em_rmp_set:
mov.w r0,@(0x00,r5)
tc_em_rmp_nxt:
add #0x28,r5
bra tc_em_rmp_lp
add #-0x1,r4
tc_em_rmp_done:
add r6,r8                   // advance out_cursor past base descs

// Emit helper descriptors for any [signal] referenced by [computed] (NO_PUBLISH),
// and emit/update descriptors for every parsed [slot] that has `signal = "..."`!
// First: emit NO_PUBLISH descriptors for all parsed non-computed signals that aren't
// directly bound to a slot, OR simpler: emit a NO_PUBLISH descriptor for every raw
// signal referenced by a computed signal, recording sig.desc_idx (+0x2A)!
// Actually cleanest: iterate all parsed sigs[0..sig_cnt-1]:
//   - Find if any parsed slot references this signal (by name) -> get target_cid & digital_fmt!
//   - If bound to a slot: target_ext_id = cid + 1, flags &= ~NO_PUBLISH!
//   - Else (intermediate raw signal for computed): target_ext_id = 0, flags |= NO_PUBLISH (0x40)!
// Pre-init sig.desc_idx = 0xFFFF for all parsed signals (detects forward/self/missing refs!)
mov.l @(0x08,r14),r10
mov r14,r11
add #0x40,r11
mov #-0x1,r0                // 0xFFFF
tc_em_dinit_lp:
tst r10,r10
bt tc_em_dinit_done
mov r11,r1
add #0x2a,r1
mov.w r0,@r1
add #0x40,r11
bra tc_em_dinit_lp
add #-0x1,r10
tc_em_dinit_done:

// Two-pass emit so [computed] may appear in ANY order relative to [signal] in config.toml!
// Pass 0: raw CAN signals (is_computed == 0); Pass 1: computed signals (is_computed != 0).
// Stack frame (16 B): @(0,sp)=pass, @(4,sp)=slot_rem, @(8,sp)=slot_ptr, @(12,sp)=sig_emitted_cnt
add #-0x10,r15
mov #0x0,r0
mov.l r0,@(0x00,r15)        // pass = 0
tc_em_dsc_pass:
mov.l @(0x08,r14),r10       // sig_cnt
mov r14,r11
add #0x40,r11
tc_em_dsc_lp:
tst r10,r10
bf tc_em_dsc_more
bra tc_em_dsc_pass_end
nop
tc_em_dsc_more:
mov.l @(0x00,r15),r1        // cur pass (0 or 1)
mov.b @(0x0a,r11),r0        // is_computed (0 or 1)
extu.b r0,r0
cmp/eq r1,r0
bt tc_em_dsc_go
bra tc_em_dsc_skip
nop
tc_em_dsc_go:
// Initialize slot iterator for this signal:
// If referenced by any [computed.*] (sig+0x2D != 0), emit ONE dedicated NO_PUBLISH
// intermediate descriptor FIRST (at mult=in_mult: 100 for arithmetic, 1 for bit/fallback)
// so sig.desc_idx NEVER points to a display-scaled (dec1/dec2) slot descriptor!
mov.l @(0x0c,r14),r6        // slot_cnt
mov.l tc_em_off_sl,r7
add r14,r7
mov.l r6,@(0x04,r15)        // slot_rem
mov.l r7,@(0x08,r15)        // slot_ptr
mov #0x0,r0
mov.l r0,@(0x0c,r15)        // sig_emitted_cnt = 0
mov r11,r1
add #0x2d,r1
mov.b @r1,r0
extu.b r0,r0                // in_mult (0, 1, or 100)
tst r0,r0
bt tc_em_fsl_next_slot
mov #0x0,r2                 // target_cid = 0 -> NO_PUBLISH
mov #0x0,r3                 // digital_fmt = 0 (mult=1)
cmp/eq #0x64,r0
bf tc_em_fsl_done
bra tc_em_fsl_done
mov #0x3,r3                 // digital_fmt = 3 -> mult = 100!

tc_em_fsl_next_slot:
mov.l @(0x04,r15),r6        // slot_rem
mov.l @(0x08,r15),r7        // slot_ptr
tc_em_fsl_lp:
tst r6,r6
bt tc_em_fsl_end
mov.l @(0x10,r7),r0
tst #0x02,r0                // has signal?
bt tc_em_fsl_nxt
mov.w @(0x02,r7),r0
extu.w r0,r0
mov.l tc_em_off_str,r4
add r14,r4
add r0,r4                   // slot.sig_name
mov.w @(0x00,r11),r0
extu.w r0,r0
mov.l tc_em_off_str,r5
add r14,r5
add r0,r5                   // sig.name
mov.l r6,@-r15
mov.l r7,@-r15
mov.l tc_em_fn_seq1,r0
jsr @r0
nop
mov.l @r15+,r7
mov.l @r15+,r6
tst r0,r0
bf tc_em_fsl_hit
tc_em_fsl_nxt:
add #0x60,r7
bra tc_em_fsl_lp
add #-0x1,r6

tc_em_fsl_end:
// Done scanning slots for this signal: if >= 1 descriptor already emitted, advance to next signal!
mov.l @(0x0c,r15),r0
tst r0,r0
bt tc_em_fsl_miss
bra tc_em_dsc_skip
nop
tc_em_fsl_miss:
mov #0x0,r0
mov.l r0,@(0x04,r15)        // slot_rem = 0
mov #0x0,r2
bra tc_em_fsl_done
mov #0x0,r3

tc_em_fsl_hit:
// Advance saved iterator past this matched slot so the next iteration finds any 2nd/3rd slot!
mov r6,r0
add #-0x1,r0
mov.l r0,@(0x04,r15)
mov r7,r0
add #0x60,r0
mov.l r0,@(0x08,r15)
mov.b @(0x0a,r7),r0
extu.b r0,r2                // cid
// If slot explicitly set digital_format (bit10), use slot.digital_fmt;
// otherwise inherit base_cfg.dial_fmt[cid] (so overriding signal keeps dec1/dec2 scaling!)
mov.l @(0x10,r7),r0
mov.l tc_em_bit10,r1
tst r1,r0
bt tc_em_fsl_inh
mov.b @(0x0b,r7),r0
bra tc_em_fsl_ext
nop
tc_em_fsl_inh:
mov r12,r1
add #0x38,r1
mov r2,r0
mov.b @(r0,r1),r0           // base_cfg.dial_fmt[cid]
tc_em_fsl_ext:
extu.b r0,r3                // digital_fmt

tc_em_fsl_done:
mov #0x40,r0                // MAX_DESCS = 64
cmp/hs r0,r9
bt tc_em_ovf_pop_n2
// Check output buffer headroom for 40-byte descriptor
mov r8,r0
add #0x28,r0
mov.l tc_em_max16k,r1
cmp/hi r1,r0
bt tc_em_ovf_pop_n2
// Record sig.desc_idx = r9 only for the FIRST descriptor emitted for this signal
mov.l @(0x0c,r15),r0
tst r0,r0
bf tc_em_didx_ok
mov r11,r1
add #0x2a,r1
mov r9,r0
mov.w r0,@r1
tc_em_didx_ok:
mov.l @(0x0c,r15),r0
add #0x1,r0
mov.l r0,@(0x0c,r15)

// Build 40-byte MfdDesc at out_mfdc + r8
// First zero 40 bytes
mov r13,r7
add r8,r7                   // r7 = &out_desc
mov #0x0a,r0
mov #0x0,r1
mov r7,r4
tc_em_dz:
mov.l r1,@r4
add #0x4,r4
dt r0
bf tc_em_dz

// Compute display multiplier from DIAL_FMT_* (r3): dec1 (2) -> 10, dec2 (3) -> 100, else 1
mov #0x1,r6
mov r3,r0
cmp/eq #0x2,r0
bt tc_em_m10
cmp/eq #0x3,r0
bf tc_em_mok
mov #0x64,r6                // *100
bra tc_em_mok
nop
tc_em_m10:
mov #0x0a,r6                // *10
tc_em_mok:

// Check computed vs raw CAN signal
mov.b @(0x0a,r11),r0
tst r0,r0
bf tc_em_dsc_comp

// --- Raw CAN signal ---
// Validate bitfield fits inside 8-byte CAN frame: start_byte + ((start_bit + bit_length + 7) >> 3) <= 8
// and forbid unsigned 32-bit (bit_length == 32 && !(flags & 1))!
mov.b @(0x06,r11),r0        // start_byte
extu.b r0,r1
mov.b @(0x07,r11),r0        // start_bit
extu.b r0,r3
mov.b @(0x08,r11),r0        // bit_length
extu.b r0,r4
mov r3,r0
add r4,r0
// Validate start_bit + bit_length <= 32 (enforced by MFDM v6_validate_can_subset!)
mov #0x20,r5
cmp/hi r5,r0
bt tc_em_syn_pop_n2
add #0x7,r0
shlr2 r0
shlr r0                     // bytes = (start_bit + bit_length + 7) >> 3
add r1,r0
mov #0x8,r1
cmp/hi r1,r0
bt tc_em_syn_pop_n2
mov #0x20,r0
cmp/eq r0,r4                // bit_length == 32?
bf tc_em_bf_ok
mov.b @(0x09,r11),r0
tst #0x01,r0                // signed?
bt tc_em_syn_pop_n2         // unsigned 32-bit rejected!
tc_em_bf_ok:
// Find can_id_idx in out can_ids
mov r11,r1
add #0x04,r1
mov.w @r1,r4
extu.w r4,r4                // sig.can_id
mov.l tc_em_st_off1,r5
add r14,r5
mov.l @(0x00,r5),r5
add r13,r5                  // out can_ids
mov.l @(0x30,r14),r1        // out_can_cnt
mov #0x0,r0
tc_em_fcid:
cmp/hs r1,r0
bt tc_em_ovf_pop_n2
mov.w @r5+,r3
extu.w r3,r3
cmp/eq r4,r3
bt tc_em_fcid_ok
bra tc_em_fcid
add #0x1,r0
tc_em_fcid_ok:
mov.w r0,@(0x00,r7)         // can_id_idx
mov.b @(0x06,r11),r0
mov.b r0,@(0x02,r7)         // start_byte
mov.b @(0x07,r11),r0
mov.b r0,@(0x03,r7)         // start_bit
mov.b @(0x08,r11),r0
mov.b r0,@(0x04,r7)         // bit_length
mov.b @(0x09,r11),r0        // flags
bra tc_em_dsc_common
nop

tc_em_syn_pop_n2:
add #0x10,r15
bra tc_em_syn
nop
tc_em_ovf_pop_n2:
add #0x10,r15
tc_em_ovf_near2:
bra tc_em_ovf
nop
tc_em_dsc_pass_end:
mov.l @(0x00,r15),r0
tst r0,r0
bf tc_em_dsc_pop_done
mov #0x1,r0
mov.l r0,@(0x00,r15)
bra tc_em_dsc_pass
nop
tc_em_dsc_pop_done:
add #0x10,r15
bra tc_em_dsc_done
nop
.align 4
tc_em_hdr_sz:
.long 0x00000088
tc_em_max16k:
.long 0x00004000
tc_em_bit10:
.long 0x00000400
tc_em_sid_lo:
.long 0x00004589
tc_em_off_sl:
.long 0x00000440
tc_em_off_str:
.long 0x00000C00
tc_em_st_off1:
.long 0x00000BA0
tc_em_fn_seq1:
.long tc_streq_ci
tc_em_fn_fsig:
.long tc_find_sig_by_name

tc_em_dsc_comp:
// --- Computed signal ---
// can_id_idx = op_code (1..8), start_byte = src_a_idx, start_bit = src_b_idx, flags |= 0x10
mov.b @(0x0b,r11),r0
extu.b r0,r0
mov.w r0,@(0x00,r7)         // op_code
// Resolve src_a
mov r11,r1
add #0x0c,r1
mov.w @r1,r0
extu.w r0,r0
mov #0x0c,r4
shll8 r4                    // 0x0C00
add r14,r4
add r0,r4
mov.l r2,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
bsr tc_find_sig_by_name
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r2
tst r0,r0
bt tc_em_ovf_pop_n2
mov r0,r3                   // r3 = src_a sig_ptr
add #0x2a,r0
mov.w @r0,r0
extu.w r0,r0
cmp/hs r9,r0                // reject unresolved (0xFFFF) or cyclic (>= cur_desc_idx)!
bt tc_em_ovf_pop_n2
mov.b r0,@(0x02,r7)         // src_a_idx
// Save src_a's intermediate in_mult (sig+0x2D) into computed sig+0x2E
add #0x2d,r3
mov.b @r3,r0
mov r11,r1
add #0x2e,r1
mov.b r0,@r1
// Resolve src_b
mov r11,r1
add #0x0e,r1
mov.w @r1,r0
extu.w r0,r0
mov #0x0c,r4
shll8 r4                    // 0x0C00
add r14,r4
add r0,r4
mov.l r2,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
bsr tc_find_sig_by_name
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r2
tst r0,r0
bt tc_em_ovf_pop_n2
add #0x2a,r0
mov.w @r0,r0
extu.w r0,r0
cmp/hs r9,r0                // reject unresolved (0xFFFF) or cyclic (>= cur_desc_idx)!
bt tc_em_ovf_pop_n2
mov.b r0,@(0x03,r7)         // src_b_idx
mov #0x14,r0                // DESC_FLAG_COMPUTED (0x10) | TIMEOUT_DISABLE (0x04)

tc_em_dsc_common:
// r0 = flags, r2 = target_cid (0 -> NO_PUBLISH), r6 = mult (1/10/100)
tst r2,r2
bf tc_em_dsc_pub
or #0x40,r0                 // DESC_FLAG_NO_PUBLISH
mov.b r0,@(0x05,r7)
mov #0x0,r0
mov.b r0,@(0x06,r7)         // target_ext_id = 0
bra tc_em_dsc_math
nop
tc_em_dsc_pub:
mov.b r0,@(0x05,r7)
mov r2,r0
add #0x1,r0                 // target_ext_id = content_id + 1
mov.b r0,@(0x06,r7)
// Suppress any older base descriptor targeting the same target_ext_id
mov r0,r3                   // r3 = target_ext_id
mov.l tc_em_st_off,r1
add r14,r1
mov.l @(0x2c,r1),r4         // base_desc_cnt
mov.l @(0x04,r1),r5         // out_desc_off
add r13,r5                  // ptr to base descs in out_mfdc
tc_em_sup_lp:
tst r4,r4
bt tc_em_dsc_math
mov.b @(0x06,r5),r0
extu.b r0,r0
cmp/eq r3,r0
bf tc_em_sup_nxt
mov.b @(0x05,r5),r0
or #0x40,r0                 // DESC_FLAG_NO_PUBLISH
mov.b r0,@(0x05,r5)
mov #0x0,r0
mov.b r0,@(0x06,r5)         // target_ext_id = 0
tc_em_sup_nxt:
add #0x28,r5
bra tc_em_sup_lp
add #-0x1,r4
tc_em_dsc_math:
mov #0x10,r0                // rshift = 16 (scale_fp is exact Q16!)
mov.b r0,@(0x08,r7)
mov r11,r1
add #0x28,r1
mov.w @r1,r0
mov r7,r1
add #0x0a,r1
mov.w r0,@r1                // timeout_ticks
// scale_fp = sig.scale_q16 * mult (divided by 100 with rounding when computed src_in_mult == 100)
mov.l @(0x10,r11),r0
dmuls.l r6,r0
sts MACL,r4
sts MACH,r5
// Check if computed signal with 100x intermediate inputs (sig+0x0A==1 && sig+0x2E==100)
mov.b @(0x0a,r11),r0
tst r0,r0
bt tc_em_sc_chk32
mov r11,r1
add #0x2e,r1
mov.b @r1,r0
extu.b r0,r0
cmp/eq #0x64,r0
bf tc_em_sc_chk32
// Signed 64-by-u32 restoring division: round((r5:r4) / 100)
mov #0x0,r2                 // neg = 0
cmp/pz r5
bt tc_em_cd_pos
mov #0x1,r2
// 64-bit negate r5:r4
not r4,r4
not r5,r5
mov #0x1,r0
clrt
addc r0,r4
mov #0x0,r0
addc r0,r5
tc_em_cd_pos:
// Add 50 (half of 100) for round-to-nearest
mov #0x32,r0
clrt
addc r0,r4
mov #0x0,r0
addc r0,r5
mov #0x64,r3                // denom = 100
cmp/hs r3,r5                // hi32 >= 100 -> quotient >= 2^32 (overflow!)
bt tc_em_ovf_pop_n3
mov #0x0,r0                 // quot
mov #0x20,r1                // 32 bits
tc_em_cd_lp:
shll r0
shll r4
rotcl r5
cmp/hs r3,r5
bf tc_em_cd_nxt
sub r3,r5
add #0x1,r0
tc_em_cd_nxt:
dt r1
bf tc_em_cd_lp
// Check signed 32-bit range & apply sign
tst r2,r2
bf tc_em_cd_neg
cmp/pz r0
bf tc_em_ovf_pop_n3
bra tc_em_sc_ok
nop
tc_em_cd_neg:
cmp/pz r0                   // allow up to 0x7FFFFFFF (0x80000000 rejected conservatively)
bf tc_em_ovf_pop_n3
bra tc_em_sc_ok
neg r0,r0

tc_em_ovf_pop_n3:
bra tc_em_ovf_pop_n2
nop

tc_em_sc_chk32:
mov r4,r0
mov r5,r1
cmp/pz r0
bt tc_em_sc_pos
mov #-0x1,r2
cmp/eq r2,r1
bt tc_em_sc_ok
bra tc_em_ovf_pop_n2
nop
tc_em_sc_pos:
tst r1,r1
bt tc_em_sc_ok
bra tc_em_ovf_pop_n2
nop
tc_em_sc_ok:
mov.l r0,@(0x0c,r7)
// offset_out = round((sig.offset_q16 * mult) / 65536)
mov.l @(0x14,r11),r4
bsr tc_q16_mul_round
nop
mov.l r0,@(0x10,r7)
// valid_min/max, clamp_min/max: if explicitly parsed (Q16 bits 1..4 in @(0x2C,r11)),
// use tc_q16_mul_round; otherwise scale default +-1000000 int by mult!
mov r11,r1
add #0x2c,r1
mov.b @r1,r5                // r5 = sig.parsed_mask
mov.l @(0x18,r11),r4
mov r5,r0
tst #0x02,r0                // explicit valid_min Q16?
bt tc_em_vmin_int
bsr tc_q16_mul_round
nop
bra tc_em_vmin_st
nop
tc_em_vmin_int:
mul.l r6,r4
sts MACL,r0
tc_em_vmin_st:
mov.l r0,@(0x14,r7)

mov.l @(0x1c,r11),r4
mov r5,r0
tst #0x04,r0                // explicit valid_max Q16?
bt tc_em_vmax_int
bsr tc_q16_mul_round
nop
bra tc_em_vmax_st
nop
tc_em_vmax_int:
mul.l r6,r4
sts MACL,r0
tc_em_vmax_st:
mov.l r0,@(0x18,r7)

mov.l @(0x20,r11),r4
mov r5,r0
tst #0x08,r0                // explicit clamp_min Q16?
bt tc_em_cmin_int
bsr tc_q16_mul_round
nop
bra tc_em_cmin_st
nop
tc_em_cmin_int:
mul.l r6,r4
sts MACL,r0
tc_em_cmin_st:
mov.l r0,@(0x1c,r7)

mov.l @(0x24,r11),r4
mov r5,r0
tst #0x10,r0                // explicit clamp_max Q16?
bt tc_em_cmax_int
bsr tc_q16_mul_round
nop
bra tc_em_cmax_st
nop
tc_em_cmax_int:
mul.l r6,r4
sts MACL,r0
tc_em_cmax_st:
mov.l r0,@(0x20,r7)
// Validate valid_min <= valid_max and clamp_min <= clamp_max (signed!)
mov.l @(0x14,r7),r0         // valid_min
mov.l @(0x18,r7),r1         // valid_max
cmp/gt r1,r0                // valid_min > valid_max?
bt tc_em_syn_pop_n3
mov.l @(0x1c,r7),r0         // clamp_min
mov.l @(0x20,r7),r1         // clamp_max
cmp/gt r1,r0                // clamp_min > clamp_max?
bf tc_em_lim_ok
tc_em_syn_pop_n3:
bra tc_em_syn_pop_n2
nop
tc_em_lim_ok:

add #0x28,r8                // out_cursor += 40
add #0x1,r9                 // out_desc_cnt++
// If there are remaining slots to check for this same signal, continue scanning!
mov.l @(0x04,r15),r0
tst r0,r0
bt tc_em_dsc_skip
bra tc_em_fsl_next_slot
nop
tc_em_dsc_skip:
add #0x40,r11
bra tc_em_dsc_lp
add #-0x1,r10

tc_em_dsc_done:
mov.l r9,@(0x34,r14)        // out_desc_cnt

// Inherit sig.unit_off into slot.unit_off when slot references a parsed signal without explicit unit
mov.l @(0x0c,r14),r10
mov.l tc_em_off_sl2,r11
add r14,r11
tc_em_iu_lp:
tst r10,r10
bt tc_em_iu_done
mov.l @(0x10,r11),r0
tst #0x02,r0                // has_signal?
bt tc_em_iu_nxt
tst #0x10,r0                // already has unit?
bf tc_em_iu_nxt
mov.w @(0x02,r11),r0
extu.w r0,r0
mov.l tc_em_off_str2,r4
add r14,r4
add r0,r4
bsr tc_find_sig_by_name
nop
tst r0,r0
bt tc_em_iu_nxt
mov.w @(0x02,r0),r0         // sig.unit_off
extu.w r0,r0
tst r0,r0
bt tc_em_iu_nxt
mov.w r0,@(0x08,r11)        // slot.unit_off
mov.l @(0x10,r11),r0
or #0x10,r0
mov.l r0,@(0x10,r11)
tc_em_iu_nxt:
add #0x60,r11
bra tc_em_iu_lp
add #-0x1,r10
tc_em_iu_done:

// ---------------------------------------------------------------------------
// 5. Reserve str_binds + copy ram_patches + emit ext_slots + view_meta + page_defs + ui_sids + str_pool
// ---------------------------------------------------------------------------
mov #0x0,r9                 // new_sb_cnt
mov.l @(0x0c,r14),r10
mov.l tc_em_off_sl2,r11
add r14,r11
tc_em_csb_lp:
tst r10,r10
bt tc_em_csb_done
mov.l @(0x10,r11),r0        // field_mask in r0 (for tst #imm,r0!)
tst #0x04,r0                // title
bt tc_em_csb1
add #0x1,r9
tc_em_csb1:
tst #0x08,r0                // picker
bt tc_em_csb2
add #0x1,r9
tc_em_csb2:
tst #0x10,r0                // unit
bt tc_em_csb3
add #0x1,r9
tc_em_csb3:
mov r0,r1
mov.l tc_em_bit9,r0
tst r0,r1                   // ticks
bt tc_em_csb4
mov.b @(0x0e,r11),r0
extu.b r0,r0
add r0,r9
tc_em_csb4:
add #0x60,r11
bra tc_em_csb_lp
add #-0x1,r10

tc_em_csb_done:
// Emit str_binds base copy + reserve space for new_sb_cnt entries!
mov.l tc_em_st_off,r1
add r14,r1
mov.l r8,@(0x08,r1)         // out_sb_off
mov r12,r1
add #0x18,r1
mov.w @r1,r10
extu.w r10,r10              // base str_bind_count
mov r10,r2
add r9,r2
mov.l tc_em_max_sb,r0       // 384
cmp/hi r0,r2
bt tc_em_ovf_near3
mov.l r10,@(0x38,r14)       // out_sb_cnt (starts at base; increments as each new str added!)
mov.l @(0x24,r12),r5
add r12,r5
mov r13,r4
add r8,r4
mov r10,r6
shll2 r6
bsr tc_memcpy
nop
// Advance r8 by (base_sb + new_sb_cnt) * 4!
mov r10,r0
add r9,r0
shll2 r0
add r0,r8

// Copy base ram_patches verbatim
mov.l tc_em_st_off,r1
add r14,r1
mov.l r8,@(0x0c,r1)         // out_ram_off
mov.l @(0x28,r12),r5        // base ram_patches_off
mov.l @(0x34,r12),r6        // base ext_slots_off (immediately follows ram_patches!)
sub r5,r6                   // ram_patches byte len
add r12,r5
mov r13,r4
add r8,r4
bsr tc_memcpy
nop
add r6,r8

// Copy base ext_slots + reserve/append for new ext slots (cid >= 34 not in base)
mov.l tc_em_st_off,r1
add r14,r1
mov.l r8,@(0x10,r1)         // out_ext_off
mov r12,r1
add #0x30,r1
mov.w @r1,r9
extu.w r9,r9                // r9 = out_ext_cnt = base.ext_slot_count
mov.l @(0x34,r12),r5
add r12,r5
mov r13,r4
add r8,r4
// len = r9 * 100 (r9*64 + r9*32 + r9*4)
mov r9,r6
shll2 r6
shll2 r6
shll2 r6                    // *64
mov r9,r0
shll2 r0
shll2 r0
shll r0                     // *32
add r0,r6
mov r9,r0
shll2 r0                    // *4
add r0,r6
bsr tc_memcpy
nop
add r6,r8

// Count how many parsed slots have cid >= 34 NOT already in base ext_slots -> append blanks
mov.l @(0x0c,r14),r10
mov.l tc_em_off_sl2,r11
add r14,r11
tc_em_ne_lp:
tst r10,r10
bt tc_em_ne_done
mov.b @(0x0a,r11),r0
extu.b r0,r2                // cid
mov #0x22,r0                // 34
cmp/hs r0,r2
bf tc_em_ne_nxt
// Check if cid already in out ext_slots[0..r9-1]
mov.l tc_em_st_off,r3
add r14,r3
mov.l @(0x10,r3),r3
add r13,r3
mov r9,r4
tc_em_ne_chk:
tst r4,r4
bt tc_em_ne_add
mov.l @r3,r0
cmp/eq r2,r0
bt tc_em_ne_nxt
add #0x64,r3
bra tc_em_ne_chk
add #-0x1,r4
tc_em_ne_add:
mov #0x1e,r0                // MAX_EXT_SLOTS = 30
cmp/hs r0,r9
bt tc_em_ovf_near3
// Zero 100 bytes, write content_id at +0x00 and +0x34, fill res[2..11] (+0x3C..+0x63) = 0xFFFFFFFF!
mov r13,r3
add r8,r3
mov #0x19,r4                // 25 u32 words
mov #0x0,r0
mov r3,r5
tc_em_nez:
mov.l r0,@r5
add #0x4,r5
dt r4
bf tc_em_nez
mov.l r2,@(0x00,r3)
mov #0x3,r0
mov.l r0,@(0x0c,r3)         // default slot_flags = 3 (Big + Small) for newly added ext_slot
mov.l r2,@(0x34,r3)
mov #-0x1,r0
mov r3,r5
add #0x3c,r5
mov #0x0a,r4                // 10 u32 words: res[2..11]
tc_em_neff:
mov.l r0,@r5
add #0x4,r5
dt r4
bf tc_em_neff
// Set default scale[0] = f32(cid), scale[1,3,5,7] = 0.0f, scale[2,4,6,8] = 100.0f (prevents 0..0 div-by-0!)
mov r2,r4
shll16 r4
mov.l r3,@-r15
mov.l tc_em_fn_qf,r0
jsr @r0
nop
mov.l @r15+,r3
mov.l r0,@(0x10,r3)
mov.l tc_em_f32_100,r0      // 100.0f (0x42C80000)
mov.l r0,@(0x18,r3)         // scale[2] = max
mov.l r0,@(0x20,r3)         // scale[4] = warn_hi
mov.l r0,@(0x28,r3)         // scale[6] = warn_hi2
mov.l r0,@(0x30,r3)         // scale[8] = clip_max
add #0x64,r8
add #0x1,r9
tc_em_ne_nxt:
add #0x60,r11
bra tc_em_ne_lp
add #-0x1,r10

tc_em_ovf_near3:
bra tc_em_ovf
nop

tc_em_ne_done:
mov.l r9,@(0x3c,r14)        // out_ext_cnt

// Copy base view_meta + append blank 32-byte records for any new cid not in base view_meta
mov.l tc_em_st_off,r1
add r14,r1
mov.l r8,@(0x14,r1)         // out_vm_off
mov r12,r1
add #0x78,r1                // r1 = base_mfdc + 0x78 (safe <= 0x3C disps!)
mov.l @(0x00,r1),r5         // base view_meta_off
mov.w @(0x04,r1),r0         // base view_meta_count (+0x7C)
extu.w r0,r9                // r9 = out_vm_cnt
add r12,r5
mov r13,r4
add r8,r4
mov r9,r6
shll2 r6
shll2 r6
shll r6                     // *32
bsr tc_memcpy
nop
add r6,r8

mov.l @(0x0c,r14),r10
mov.l tc_em_off_sl2,r11
add r14,r11
tc_em_nvm_lp:
tst r10,r10
bt tc_em_nvm_done
mov.b @(0x0a,r11),r0
extu.b r0,r2                // cid
mov.l tc_em_st_off,r3
add r14,r3
mov.l @(0x14,r3),r3
add r13,r3
mov r9,r4
tc_em_nvm_chk:
tst r4,r4
bt tc_em_nvm_add
mov.b @r3,r0
extu.b r0,r0
cmp/eq r2,r0
bt tc_em_nvm_nxt
add #0x20,r3
bra tc_em_nvm_chk
add #-0x1,r4
tc_em_nvm_add:
mov #0x40,r0                // MAX 64 view_metas
cmp/hs r0,r9
bt tc_em_ovf_near3
mov r13,r3
add r8,r3
mov #0x8,r4
mov #0x0,r0
mov r3,r5
tc_em_nvmz:
mov.l r0,@r5
add #0x4,r5
dt r4
bf tc_em_nvmz
mov r2,r0
mov.b r0,@(0x00,r3)         // content_id
mov #0x1,r0                 // default DIAL_FMT_INT (1)
mov.b r0,@(0x01,r3)
// Ensure header.dial_fmt[cid] is also non-zero (DIAL_FMT_INT=1) for new slots so analog dial prints digits!
mov r13,r1
add #0x38,r1
add r2,r1
mov.b @r1,r4
tst r4,r4
bf tc_em_nvm_dfok
mov.b r0,@r1
tc_em_nvm_dfok:
mov #0x2f,r0                // CAP_DIAL|CAP_NUMERIC|CAP_ECO_BAR|CAP_GRAPH|CAP_TORQUE_BAR (0x2F)
mov.b r0,@(0x02,r3)
mov #0x64,r0                // default max_val = 100 (min_val = 0 -> never 0..0 div-by-0!)
mov.l r0,@(0x0c,r3)
mov.l tc_em_i32min,r0
mov.l r0,@(0x10,r3)         // warn_low = INT32_MIN (disabled)
mov.l tc_em_i32max,r0
mov.l r0,@(0x14,r3)         // warn_high = INT32_MAX (disabled)
add #0x20,r8
add #0x1,r9
tc_em_nvm_nxt:
add #0x60,r11
bra tc_em_nvm_lp
add #-0x1,r10

tc_em_nvm_done:
mov.l tc_em_st_off,r1
add r14,r1
mov.l r9,@(0x28,r1)         // out_vm_cnt

// Copy base page_defs (11 x 16 B = 176 B)
mov.l r8,@(0x18,r1)         // out_pd_off
mov r12,r1
add #0x78,r1
mov.l @(0x08,r1),r5         // base page_defs_off (+0x80)
add r12,r5
mov r13,r4
add r8,r4
mov.l tc_em_pd_sz,r6        // 176
bsr tc_memcpy
nop
add r6,r8

// Copy base ui_sids (ui_sids_count x 2 B, 4-byte aligned)
mov.l tc_em_st_off,r1
add r14,r1
mov.l r8,@(0x1c,r1)         // out_ui_off
mov r12,r1
add #0x78,r1
mov.w @(0x06,r1),r0         // base ui_sids_count (+0x7E)
extu.w r0,r6
shll r6
mov.l @(0x0c,r1),r5         // base ui_sids_off (+0x84)
add r12,r5
mov r13,r4
add r8,r4
bsr tc_memcpy
nop
add r6,r8
add #0x3,r8
mov #-0x4,r0
and r0,r8

// Copy base str_pool at out_mfdc + r8 (with strict 16 KB buffer bounds check!)
mov.l tc_em_st_off,r1
add r14,r1
mov.l r8,@(0x20,r1)         // out_sp_off
mov.l @(0x08,r12),r6        // base.total_size
mov.l @(0x2c,r12),r5        // base.str_pool_off
sub r5,r6                   // base_sp_len
mov r8,r0
add r6,r0
mov.l tc_em_cap16k,r2
cmp/hi r2,r0                // out_sp_off + base_sp_len > 16384?
bt tc_em_ovf_sp
mov.l r6,@(0x24,r1)         // out_sp_cur = base_sp_len
add r12,r5
mov r13,r4
add r8,r4
bsr tc_memcpy
nop

bra tc_em_patch_slots
nop
tc_em_ovf_sp:
bra tc_em_ovf
nop

.align 4
tc_em_cap16k:
.long 0x00004000
tc_em_off_sl2:
.long 0x00000440
tc_em_off_str2:
.long 0x00000C00
tc_em_st_off:
.long 0x00000BA0
tc_em_bit9:
.long 0x00000200
tc_em_max_sb:
.long 0x00000180
tc_em_pd_sz:
.long 0x000000B0
tc_em_i32min:
.long 0x80000000
tc_em_i32max:
.long 0x7FFFFFFF
tc_em_f32_100:
.long 0x42C80000            // 100.0f
tc_em_fn_seq:
.long tc_streq_ci
tc_em_fn_qf:
.long tc_q16_to_f32

// ---------------------------------------------------------------------------
// 6. Populate / override ext_slots[], view_meta[], dial_fmt[], and str_binds+str_pool
//    for every parsed TOML slot[0..slot_cnt-1]!
// ---------------------------------------------------------------------------
tc_em_patch_slots:
mov.l @(0x0c,r14),r10       // slot_cnt
mov.l tc_ps_off_sl,r11
add r14,r11
tc_ps_lp:
tst r10,r10
bt tc_ps_done_near
mov.b @(0x0a,r11),r0
extu.b r0,r8                // r8 = cid

// Locate matching view_meta record -> r9 (always exists!)
mov.l tc_ps_st_off1,r1
add r14,r1
mov.l @(0x14,r1),r9         // out_vm_off
add r13,r9
mov.l @(0x28,r1),r2         // out_vm_cnt
tc_ps_fvm:
tst r2,r2
bt tc_ps_ovf_near
mov.b @r9,r0
extu.b r0,r0
cmp/eq r8,r0
bt tc_ps_vmok
add #0x20,r9
bra tc_ps_fvm
add #-0x1,r2
tc_ps_vmok:

// Locate matching ext_slot record (including cid=8 Speed!) -> r7 (else 0)
mov.l tc_ps_st_off1,r1
add r14,r1
mov.l @(0x10,r1),r7         // out_ext_off
add r13,r7
mov.l @(0x3c,r14),r2        // out_ext_cnt
tc_ps_fext:
tst r2,r2
bt tc_ps_ext0
mov.l @r7,r0
cmp/eq r8,r0
bt tc_ps_extok
add #0x64,r7
bra tc_ps_fext
add #-0x1,r2
tc_ps_ext0:
mov #0x0,r7
tc_ps_extok:

// Update digital_format (bit10) -> dial_fmt[cid] (@r13 + 0x38 + cid) & vm.fmt
// Reject silently changing an existing base slot's digital_format WITHOUT re-binding `signal`
// (would desync the base descriptor's 1x/10x/100x scaling from the display format!).
mov.l @(0x10,r11),r1
mov.l tc_ps_bit10,r0
tst r0,r1
bt tc_ps_chk_ttl
mov.b @(0x0b,r11),r0
extu.b r0,r3                // new digital_fmt
mov r1,r0
tst #0x02,r0                // slot has `signal = "..."`?
bf tc_ps_dfmt_set
mov r12,r2
add #0x38,r2
add r8,r2
mov.b @r2,r0                // base_mfdc.dial_fmt[cid]
extu.b r0,r0
tst r0,r0                   // brand-new slot (base dial_fmt == 0)?
bt tc_ps_dfmt_set
cmp/eq r3,r0                // unchanged format?
bf tc_ps_syn_near
tc_ps_dfmt_set:
mov r3,r0
mov.b r0,@(0x01,r9)         // vm.fmt
mov r13,r2
add #0x38,r2
add r8,r2
mov.b r0,@r2                // header.dial_fmt[cid]

tc_ps_chk_ttl:
// title (bit2) -> allocate SID & bind string
mov.l @(0x10,r11),r0
tst #0x04,r0
bt tc_ps_chk_pkr
mov.w @(0x04,r11),r0        // title_off
extu.w r0,r4
bsr tc_bind_out_str
nop
tst r0,r0
bt tc_ps_ovf_near
mov r0,r3                   // r3 = title_sid
mov.w r0,@(0x04,r9)         // vm.title_sid
// Default picker_sid = title_sid if picker not explicitly set yet
mov.w @(0x18,r9),r0
extu.w r0,r0
tst r0,r0
bf tc_ps_ttl_ext
mov r3,r0
mov.w r0,@(0x18,r9)
tc_ps_ttl_ext:
tst r7,r7
bt tc_ps_chk_pkr
mov r7,r2
add #0x58,r2                // ext.res[9] = title_sid (0x34 + 9*4 = 0x58)
mov.l r3,@r2
mov.l @(0x04,r7),r1
tst r1,r1
bf tc_ps_chk_pkr
mov.l r3,@(0x04,r7)         // default picker_str_id
mov.l r3,@(0x08,r7)         // default short_str_id

tc_ps_chk_pkr:
mov.l @(0x10,r11),r0
tst #0x08,r0
bt tc_ps_chk_unit
mov.w @(0x06,r11),r0        // picker_off
extu.w r0,r4
bsr tc_bind_out_str
nop
tst r0,r0
bt tc_ps_ovf_near
mov.w r0,@(0x18,r9)         // vm.picker_sid
tst r7,r7
bt tc_ps_chk_unit
mov.l r0,@(0x04,r7)         // ext.picker_str_id
mov.l r0,@(0x08,r7)         // ext.short_str_id

tc_ps_chk_unit:
mov.l @(0x10,r11),r0
tst #0x10,r0
bt tc_ps_chk_scale
mov.w @(0x08,r11),r0        // unit_off
extu.w r0,r4
bsr tc_bind_out_str
nop
tst r0,r0
bt tc_ps_ovf_near
mov.w r0,@(0x06,r9)         // vm.unit_sid
tst r7,r7
bt tc_ps_chk_scale
mov r7,r2
add #0x5c,r2                // ext.res[10] = unit_sid (0x34 + 10*4 = 0x5C)
mov.l r0,@r2

bra tc_ps_chk_scale
nop
tc_ps_done_near:
bra tc_ps_done
nop
tc_ps_syn_near:
bra tc_em_syn
nop
tc_ps_ovf_near:
bra tc_em_ovf
nop
.align 4
tc_ps_off_sl:
.long 0x00000440
tc_ps_st_off1:
.long 0x00000BA0
tc_ps_bit10:
.long 0x00000400

tc_ps_chk_scale:
// Display multiplier from vm.fmt (DIAL_FMT_*): dec1 (2)->10, dec2 (3)->100, else 1
mov.b @(0x01,r9),r0
mov #0x1,r6
cmp/eq #0x2,r0
bt tc_ps_m10
cmp/eq #0x3,r0
bf tc_ps_mok
mov #0x64,r6
bra tc_ps_mok
nop
tc_ps_m10:
mov #0x0a,r6
tc_ps_mok:

// scale_min (bit5)
mov.l @(0x10,r11),r0
tst #0x20,r0
bt tc_ps_smax
mov.l @(0x14,r11),r4        // q16
bsr tc_q16_mul_round
nop
mov.l r0,@(0x08,r9)         // vm.min_val (display-scaled int)
tst r7,r7
bt tc_ps_smax
mov.l r6,@-r15
mov.l r7,@-r15
mov.l tc_ps_fn_qmf,r0       // 64-bit tc_q16_mul_to_f32(r4=q16, r6=mult)
jsr @r0
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l r0,@(0x14,r7)         // scale[1] = min
mov.l r0,@(0x2c,r7)         // scale[7] = clip_min
// Only default scale[3]/scale[5] = min if warn_low is NOT set in TOML AND NOT already active in base vm.flags!
mov r0,r3
mov.b @(0x03,r9),r0
tst #0x01,r0                // base VM_FLAG_WARN_LOW?
bf tc_ps_smax
mov.l @(0x10,r11),r0
tst #0x80,r0
bf tc_ps_smax
mov.l r3,@(0x1c,r7)         // scale[3] = min
mov.l r3,@(0x24,r7)         // scale[5] = min

tc_ps_smax:
mov.l @(0x10,r11),r0
tst #0x40,r0
bt tc_ps_wlo
mov.l @(0x18,r11),r4
bsr tc_q16_mul_round
nop
mov.l r0,@(0x0c,r9)         // vm.max_val
tst r7,r7
bt tc_ps_wlo
mov.l r6,@-r15
mov.l r7,@-r15
mov.l tc_ps_fn_qmf,r0
jsr @r0
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l r0,@(0x18,r7)         // scale[2] = max
mov.l r0,@(0x30,r7)         // scale[8] = clip_max
// Only default scale[4]/scale[6] = max if warn_high is NOT set in TOML AND NOT already active in base vm.flags!
mov r0,r3
mov.b @(0x03,r9),r0
tst #0x02,r0                // base VM_FLAG_WARN_HIGH?
bf tc_ps_wlo
mov.l @(0x10,r11),r1
mov.l tc_ps_bit8,r0
tst r0,r1
bf tc_ps_wlo
mov.l r3,@(0x20,r7)         // scale[4] = max
mov.l r3,@(0x28,r7)         // scale[6] = max

tc_ps_wlo:
// Guard against scale_max <= scale_min (prevents div-by-0 / NaN in dial/bar/graph renderers!)
mov.l @(0x08,r9),r0         // vm.min_val
mov.l @(0x0c,r9),r1         // vm.max_val
cmp/gt r0,r1                // max_val > min_val?
bt tc_ps_wlo_ok
bra tc_em_syn
nop
tc_ps_wlo_ok:
mov.l @(0x10,r11),r0
tst #0x80,r0
bt tc_ps_whi
mov.l @(0x1c,r11),r4
bsr tc_q16_mul_round
nop
mov.l r0,@(0x10,r9)         // vm.warn_low
mov.b @(0x03,r9),r0         // vm.flags |= VM_FLAG_WARN_LOW (0x01)
or #0x01,r0
mov.b r0,@(0x03,r9)
tst r7,r7
bt tc_ps_whi
mov.l r6,@-r15
mov.l r7,@-r15
mov.l tc_ps_fn_qmf,r0
jsr @r0
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l r0,@(0x1c,r7)         // scale[3] = warn_lo
mov.l r0,@(0x24,r7)         // scale[5] = warn_lo

tc_ps_whi:
mov.l @(0x10,r11),r1
mov.l tc_ps_bit8,r0
tst r0,r1
bt tc_ps_ticks
mov.l @(0x20,r11),r4
bsr tc_q16_mul_round
nop
mov.l r0,@(0x14,r9)         // vm.warn_high
mov.b @(0x03,r9),r0         // vm.flags |= VM_FLAG_WARN_HIGH (0x02)
or #0x02,r0
mov.b r0,@(0x03,r9)
tst r7,r7
bt tc_ps_ticks
mov.l r6,@-r15
mov.l r7,@-r15
mov.l tc_ps_fn_qmf,r0
jsr @r0
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l r0,@(0x20,r7)         // scale[4] = warn_hi
mov.l r0,@(0x28,r7)         // scale[6] = warn_hi

tc_ps_ticks:
mov.l @(0x10,r11),r1
mov.l tc_ps_bit9,r0
tst r0,r1
bt tc_ps_ext_flgs
mov.b @(0x0e,r11),r0        // tick_cnt (1..7)
extu.b r0,r2
// Clear ext.res[2..8] to 0xFFFFFFFF before filling tick pattern
tst r7,r7
bt tc_ps_tstart
mov #-0x1,r0
mov r7,r1
add #0x3c,r1
mov #0x7,r4
tc_ps_tclr:
mov.l r0,@r1
add #0x4,r1
dt r4
bf tc_ps_tclr
tc_ps_tstart:
mov #0x0,r3                 // i
tc_ps_tlp:
cmp/hs r2,r3
bt tc_ps_tdone
mov r3,r0
shll r0
add #0x24,r0
add r11,r0
mov.w @r0,r0
extu.w r0,r4
mov.l r2,@-r15
mov.l r3,@-r15
mov.l r7,@-r15
bsr tc_bind_out_str
nop
mov.l @r15+,r7
mov.l @r15+,r3
mov.l @r15+,r2
tst r0,r0
bt tc_ps_ovf_near2
// Write to ext.res[2 + pat[tick_cnt][i]] (0x3C + pos*4) if ext slot
tst r7,r7
bt tc_ps_t_vm
mov r0,r5                   // save sid
mov r2,r1
add #-0x2,r1
cmp/pz r1
bt tc_ps_tpat
mov #0x0,r1
tc_ps_tpat:
shll2 r1
shll r1                     // (tick_cnt - 2) * 8
add r3,r1
mova tc_tick_pat,r0
mov.b @(r0,r1),r1
extu.b r1,r1
shll2 r1
add #0x3c,r1
add r7,r1
mov.l r5,@r1
mov r5,r0
tc_ps_t_vm:
// Also set vm.min_sid (i==0), mid_sid (i==tick_cnt/2), max_sid (i==tick_cnt-1)
tst r3,r3
bf tc_ps_t_mid
mov.w r0,@(0x1a,r9)         // vm.min_sid
tc_ps_t_mid:
mov r2,r1
shlr r1                     // tick_cnt / 2
cmp/eq r1,r3
bf tc_ps_t_max
mov.w r0,@(0x1c,r9)         // vm.mid_sid
tc_ps_t_max:
mov r2,r1
add #-0x1,r1
cmp/eq r1,r3
bf tc_ps_tnxt
mov.w r0,@(0x1e,r9)         // vm.max_sid
tc_ps_tnxt:
bra tc_ps_tlp
add #0x1,r3

tc_ps_ovf_near2:
bra tc_em_ovf
nop

tc_ps_tdone:
// If tick_cnt == 7 and layout_subtype not set, default layout_subtype = 2
mov #0x7,r0
cmp/eq r0,r2
bf tc_ps_ext_flgs
tst r7,r7
bt tc_ps_ext_flgs
mov #0x2,r0
mov.l r0,@(0x38,r7)         // ext.res[1] = layout_subtype = 2

tc_ps_ext_flgs:
tst r7,r7
bt tc_ps_nxt
mov.l @(0x10,r11),r1
mov.l tc_ps_bit11,r0
tst r0,r1
bt tc_ps_nxt
mov.b @(0x0c,r11),r0
extu.b r0,r0
mov.l r0,@(0x38,r7)         // ext.res[1] = layout_subtype

tc_ps_nxt:
add #0x60,r11
bra tc_ps_lp
add #-0x1,r10

tc_ps_done:
// ---------------------------------------------------------------------------
// 7. Apply [page.<1..4|A..G>] overrides into out page_defs[0..10]
// ---------------------------------------------------------------------------
mov #0x0,r8                 // scene_idx 0..10
mov.l tc_ps_off_pg,r11
add r14,r11
tc_pg_lp:
mov #0x0b,r0
cmp/hs r0,r8
bt tc_pg_done
mov.b @(0x00,r11),r0        // present?
tst r0,r0
bt tc_pg_nxt
// r9 = &out page_defs[scene_idx] (stride 16)
mov r8,r9
shll2 r9
shll2 r9
mov.l tc_ps_st_off,r1
add r14,r1
mov.l @(0x18,r1),r0         // out_pd_off
add r0,r9
add r13,r9
mov.b @(0x01,r11),r0        // has_layout?
tst r0,r0
bt tc_pg_sl
mov.b @(0x02,r11),r0
mov.b r0,@(0x0e,r9)         // layout_kind
tc_pg_sl:
mov.b @(0x03,r11),r0        // slot_count (0..7)
extu.b r0,r10
tst r10,r10
bt tc_pg_nxt
// Zero cid[0..6] and view[0..6] first
mov #0x0,r0
mov #0x0e,r1
mov r9,r2
tc_pg_clr:
mov.b r0,@r2
add #0x1,r2
dt r1
bf tc_pg_clr
// Map TOML slot list onto palette indices:
//   If layout_kind == 1 (6small): indices 1,2,3,4,5,6 (pal0=0)
//   If layout_kind == 0 (1+2):    indices 0,3,6
mov.b @(0x0e,r9),r0
tst r0,r0
bf tc_pg_m6
mova tc_pg_map12,r0
bra tc_pg_fill
mov r0,r7
tc_pg_m6:
mova tc_pg_map6,r0
mov r0,r7
tc_pg_fill:
mov #0x0,r6                 // i
tc_pg_flp:
cmp/hs r10,r6
bt tc_pg_nxt
mov r6,r0
mov.b @(r0,r7),r2           // pal_idx (0..6)
extu.b r2,r2
mov #-0x01,r0
extu.b r0,r0
cmp/eq r0,r2
bt tc_pg_nxt
// Resolve slot_name_offs[i] -> cid
mov r6,r0
shll r0
add #0x04,r0
add r11,r0
mov.w @r0,r0
extu.w r0,r0
mov.l tc_ps_off_str,r4
add r14,r4
add r0,r4
mov.l r2,@-r15
mov.l r6,@-r15
mov.l r7,@-r15
mov.l tc_ps_fn_rcid,r0
jsr @r0
nop
mov.l @r15+,r7
mov.l @r15+,r6
mov.l @r15+,r2
mov r2,r3
add r9,r3
mov.b r0,@r3                // page_def.cid[pal_idx]
mov r0,r4                   // save resolved cid
mov r6,r0
add #0x12,r0
add r11,r0
mov.b @r0,r0                // view
mov #0x2,r1
cmp/hs r1,r4                // cid < 2 (0=hidden, 1=empty/none) -> force VIEW_AUTO (0)!
bt tc_pg_vset
mov #0x0,r0
tc_pg_vset:
mov r2,r3
add #0x07,r3
add r9,r3
mov.b r0,@r3                // page_def.view[pal_idx]
bra tc_pg_flp
add #0x1,r6

tc_pg_nxt:
add #0x20,r11
bra tc_pg_lp
add #0x1,r8

// ---------------------------------------------------------------------------
// 8. Finalize MFDC v3 header + 4-byte padding + CRC-32!
// ---------------------------------------------------------------------------
tc_pg_done:
mov.l tc_ps_st_off,r2
add r14,r2                  // r2 = emit state ptr
mov.l @(0x20,r2),r8         // out_sp_off
mov.l @(0x24,r2),r0         // out_sp_cur
add r0,r8                   // total raw bytes
// Pad to 4-byte boundary with zero bytes
tc_fin_pad:
mov r8,r0
tst #0x3,r0
bt tc_fin_hdr
mov #0x0,r0
mov r13,r1
add r8,r1
mov.b r0,@r1
bra tc_fin_pad
add #0x1,r8

tc_fin_hdr:
mov.l tc_fin_max,r0         // 16384
cmp/hi r0,r8
bt tc_em_ovf

// Write header fields
mov.l r8,@(0x08,r13)        // total_size
mov r13,r1
add #0x14,r1
mov.l @(0x30,r14),r0
mov.w r0,@r1                // can_id_count
add #0x2,r1
mov.l @(0x34,r14),r0
mov.w r0,@r1                // desc_count
add #0x2,r1
mov.l @(0x38,r14),r0
mov.w r0,@r1                // str_bind_count
// ram_run_count at +0x1A unchanged from base header!
mov.l @(0x00,r2),r0
mov.l r0,@(0x1c,r13)        // can_ids_off
mov.l @(0x04,r2),r0
mov.l r0,@(0x20,r13)        // descs_off
mov.l @(0x08,r2),r0
mov.l r0,@(0x24,r13)        // str_binds_off
mov.l @(0x0c,r2),r0
mov.l r0,@(0x28,r13)        // ram_patches_off
mov.l @(0x20,r2),r0
mov.l r0,@(0x2c,r13)        // str_pool_off
mov r13,r1
add #0x30,r1
mov.l @(0x3c,r14),r0
mov.w r0,@r1                // ext_slot_count
mov.l @(0x10,r2),r0
mov.l r0,@(0x34,r13)        // ext_slots_off
// High header fields at +0x78..+0x84 via r1 = r13 + 0x78!
mov r13,r1
add #0x78,r1
mov.l @(0x14,r2),r0
mov.l r0,@(0x00,r1)         // view_meta_off (+0x78)
mov.l @(0x28,r2),r0
mov.w r0,@(0x04,r1)         // view_meta_count (+0x7C)
mov.l @(0x18,r2),r0
mov.l r0,@(0x08,r1)         // page_defs_off (+0x80)
mov.l @(0x1c,r2),r0
mov.l r0,@(0x0c,r1)         // ui_sids_off (+0x84)

// Compute CRC-32 over [0x10 .. total_size)
mov #0x0,r4
mov r13,r5
add #0x10,r5
mov r8,r6
add #-0x10,r6
mov.l @(0x28,r14),r1        // crc32_fn
jsr @r1
nop
mov.l r0,@(0x0c,r13)        // header.crc32

mov r8,r0                   // return total_size!
bra tc_em_ret
nop

tc_em_syn:
mov #-0x2,r0
bra tc_em_ret
nop
tc_em_ovf:
mov #-0x3,r0
tc_em_ret:
mov.l @r15+,r13
mov.l @r15+,r12
mov.l @r15+,r11
mov.l @r15+,r10
mov.l @r15+,r9
mov.l @r15+,r8
lds.l @r15+,PR
rts
nop

// Helper: tc_bind_out_str(r4 = off_in_scratch_str) -> r0 = allocated u16 SID (or 0 on overflow)
// Reads emit state directly from r14 + 0x0BA0 (zero stack offset coupling!).
// Preserves r7..r14!
tc_bind_out_str:
sts.l PR,@-r15
mov r4,r5                   // save scratch_str off
mov.l tc_ps_fn_asid,r0
jsr @r0
nop
tst r0,r0
bt tc_bos_ret
mov r0,r6                   // r6 = sid
// Append string from scratch + 0x0C00 + r5 into out_mfdc + out_sp_off + out_sp_cur
mov.l tc_ps_st_off,r0
add r14,r0
mov.l @(0x20,r0),r2         // out_sp_off
mov.l @(0x24,r0),r3         // out_sp_cur
mov r3,r1                   // save str_off in r1
mov r13,r4
add r2,r4
add r3,r4                   // dst = out_mfdc + out_sp_off + out_sp_cur
mov.l tc_ps_off_str,r0
add r14,r0
add r5,r0                   // src
mov r0,r5
mov.l tc_bos_max,r0         // 16300
cmp/hs r0,r2                // out_sp_off >= 16300 -> guard against unsigned underflow!
bt tc_bos_ovf
mov r0,r4
sub r2,r4                   // r4 = max_sp_cur = 16300 - out_sp_off
mov r4,r2                   // r2 = max_sp_cur!
mov r13,r4
mov.l tc_ps_st_off,r0
add r14,r0
mov.l @(0x20,r0),r0
add r0,r4
add r3,r4                   // dst = out_mfdc + out_sp_off + out_sp_cur
tc_bos_cp:
cmp/hs r2,r3
bt tc_bos_ovf
mov.b @r5+,r0
mov.b r0,@r4
add #0x1,r4
add #0x1,r3
tst r0,r0
bf tc_bos_cp
mov.l tc_ps_st_off,r2
add r14,r2
mov.l r3,@(0x24,r2)         // updated out_sp_cur
// Append {u16 sid, u16 str_off} at out_sb_off + out_sb_cnt * 4
mov.l @(0x38,r14),r0        // out_sb_cnt
mov r0,r3
add #0x1,r3
mov.l r3,@(0x38,r14)
shll2 r0
mov.l @(0x08,r2),r3         // out_sb_off
add r3,r0
add r13,r0
mov r0,r2
mov r6,r0
mov.w r0,@r2                // sid
mov r1,r0
mov.w r0,@(0x02,r2)         // str_off
mov r6,r0                   // return sid
bra tc_bos_ret
nop
tc_bos_ovf:
mov #0x0,r0
tc_bos_ret:
lds.l @r15+,PR
rts
nop

// Helper: tc_q16_mul_round(r4=s32 q16, r6=s32 mult) -> r0=round((q16 * mult) / 65536)
// Preserves r4, r6, r7..r14!
tc_q16_mul_round:
dmuls.l r6,r4
sts MACH,r1
sts MACL,r0
mov #0x1,r2
shll8 r2
shll2 r2
shll2 r2
shll2 r2
shll r2                     // r2 = 0x00008000 (half-LSB rounding bias)
clrt
addc r2,r0                  // MACL + 0x8000, carry -> T
mov #0x0,r2
addc r2,r1                  // MACH += carry
shlr16 r0
shll16 r1
rts
or r1,r0

.align 4
tc_ps_off_pg:
.long 0x00000A40
tc_ps_off_str:
.long 0x00000C00
tc_ps_st_off:
.long 0x00000BA0
tc_ps_bit8:
.long 0x00000100
tc_ps_bit9:
.long 0x00000200
tc_ps_bit11:
.long 0x00000800
tc_fin_max:
.long 0x00004000
tc_bos_max:
.long 0x00003FAC
tc_ps_fn_qmf:
.long tc_q16_mul_to_f32
tc_ps_fn_rcid:
.long tc_resolve_slot_cid
tc_ps_fn_asid:
.long tc_alloc_sid
tc_pg_map12:
.byte 0, 3, 6, 0xff
tc_pg_map6:
.byte 1, 2, 3, 4, 5, 6, 0xff, 0xff
tc_tick_pat:
.byte 0, 5, 0, 0, 0, 0, 0, 0    // 2 ticks
.byte 0, 2, 4, 0, 0, 0, 0, 0    // 3 ticks
.byte 0, 1, 3, 4, 0, 0, 0, 0    // 4 ticks
.byte 0, 1, 2, 3, 4, 0, 0, 0    // 5 ticks
.byte 0, 1, 2, 3, 4, 5, 0, 0    // 6 ticks
.byte 0, 1, 2, 3, 4, 5, 6, 0    // 7 ticks
