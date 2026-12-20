#!/usr/bin/env python3
"""SH-4 assembly symbol and family-path preprocessor for multi-target 08IT patches.

Rewrites an X2J92044-referenced SH-4 ``.s`` assembly file (or a template using
explicit ``@SYM`` placeholders) for any target firmware described in
``defs/targets/<RELEASE>.toml``.

Capabilities:
  1. Explicit ``@SYM`` substitution (functions, globals, layout values, caves,
     and ``@FAMILY``).
  2. Reference X2J92044 ``.long 0x08..0x0E`` literal address rewriting using
     ``defs/targets/X2J92044.toml`` -> ``defs/targets/<target>.toml``, plus
     automatic relocation of the 4 KiB ``fixed_ram_va`` reservation window.
  3. Multi-line ``.byte`` stream rewriting for family-bound HDD/USB paths such
     as ``/dev1/X2J/APP/APP.{BIN,BAK,TMP}`` and ``/x/ZZPROG/X2J/APP/APP0001``.
  4. Byte-for-byte identity no-op when targeting ``X2J92044`` on an X2J92044
     reference ``.s`` source.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TARGETS_DIR = ROOT / "defs" / "targets"
DEFAULT_REF_RELEASE = "X2J92044"

FIXED_RAM_RESERVE_SIZE = 0x1000

# Path prefixes containing a 3-byte firmware family code (e.g. X2J -> X2E/X1E/X3E)
_PATH_PREFIXES: tuple[tuple[bytes, int], ...] = (
    (b"/dev1/", 6),
    (b"/x/ZZPROG/", 10),
)

_HEX32_RE = re.compile(r"\b0x([0-9a-fA-F]{8})\b")
_AT_SYM_RE = re.compile(r"@([A-Za-z_][A-Za-z0-9_]*)")
_BYTE_LINE_RE = re.compile(r"^(\s*\.byte\s+)(.*?)(\s*(?://.*)?)$")
_BYTE_TOKEN_RE = re.compile(r"0[xX]([0-9a-fA-F]{1,2})\b")
_LONG_LINE_RE = re.compile(r"^(\s*\.long\s+)(.*?)(\s*(?://.*)?)$")
_ORG_LINE_RE = re.compile(r"^(\s*\.org\s+)(0x[0-9a-fA-F]{8})(.*)$")


class PatchTemplateError(ValueError):
    """Raised when target loading or strict template rewriting fails."""


@dataclass
class RewriteReport:
    source_release: str
    target_release: str
    source_family: str
    target_family: str
    rewritten_source: str
    replaced_symbols: list[dict[str, Any]] = field(default_factory=list)
    replaced_paths: list[dict[str, Any]] = field(default_factory=list)
    unresolved_symbols: list[dict[str, Any]] = field(default_factory=list)
    unresolved_addresses: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return not self.unresolved_symbols and not self.unresolved_addresses

    def summary_dict(self) -> dict[str, Any]:
        return {
            "source_release": self.source_release,
            "target_release": self.target_release,
            "source_family": self.source_family,
            "target_family": self.target_family,
            "replaced_symbol_count": len(self.replaced_symbols),
            "unique_replaced_symbols": len({r["symbol"] for r in self.replaced_symbols}),
            "replaced_path_count": len(self.replaced_paths),
            "unresolved_symbols": self.unresolved_symbols,
            "unresolved_addresses": self.unresolved_addresses,
            "clean": self.is_clean,
        }


def resolve_target_path(
    target: str | Path, targets_dir: Path = TARGETS_DIR
) -> Path:
    """Resolve a target release name (e.g. X2ED2001) or explicit .toml path."""
    candidate = Path(target)
    if candidate.is_file():
        return candidate
    by_name = targets_dir / (
        target if str(target).endswith(".toml") else f"{target}.toml"
    )
    if by_name.is_file():
        return by_name
    raise PatchTemplateError(
        f"target map not found for {target!r} (checked {candidate} and {by_name})"
    )


def load_target_map(
    target: str | Path, targets_dir: Path = TARGETS_DIR
) -> dict[str, Any]:
    """Load and parse a target TOML document."""
    path = resolve_target_path(target, targets_dir=targets_dir)
    with path.open("rb") as stream:
        return tomllib.load(stream)


def _flatten_symbols(doc: dict[str, Any]) -> dict[str, int]:
    """Return unified name -> VA mapping across primitives, functions, globals, caves, layout."""
    syms: dict[str, int] = {}
    for section in ("sfl1_primitives", "functions", "globals"):
        for name, va in doc.get(section, {}).items():
            syms[name] = int(va)
    for cname, cave in doc.get("caves", {}).items():
        if isinstance(cave, dict) and "start_va" in cave:
            syms[cname] = int(cave["start_va"])
    layout = doc.get("layout", {})
    if "fixed_ram_va" in layout:
        syms["fixed_ram_va"] = int(layout["fixed_ram_va"])
    for k in (
        "input_value_slots",
        "scene_count",
        "mtrinfo_size_bytes",
        "hdlmfd_curr_gps_offset",
    ):
        if k in layout:
            syms[k] = int(layout[k])
    return syms


def _format_hex32_like(value: int, template_hex: str) -> str:
    """Format a 32-bit integer preserving uppercase/lowercase hex digit style."""
    has_lower = any("a" <= c <= "f" for c in template_hex)
    has_upper = any("A" <= c <= "F" for c in template_hex)
    if has_lower and not has_upper:
        return f"0x{value:08x}"
    return f"0x{value:08X}"


def _format_byte_like(value: int, original_token: str) -> str:
    """Format a byte literal preserving original 0x/0X prefix and hex case."""
    prefix = original_token[:2]
    digits = original_token[2:]
    has_upper = any("A" <= c <= "F" for c in digits)
    fmt = f"{value:02X}" if has_upper else f"{value:02x}"
    return f"{prefix}{fmt}"


def _rewrite_byte_blocks(
    source: str,
    source_family: str,
    target_family: str,
) -> tuple[str, list[dict[str, Any]]]:
    """Rewrite 3-byte family codes inside multi-line .byte path sequences."""
    if source_family == target_family:
        return source, []
    if len(source_family) != 3 or len(target_family) != 3:
        raise PatchTemplateError(
            f"family codes must be 3 ASCII bytes: {source_family!r} -> {target_family!r}"
        )

    src_fam_bytes = source_family.encode("ascii")
    dst_fam_bytes = target_family.encode("ascii")

    # Split preserving exact line endings
    raw_lines = source.splitlines(keepends=True)
    # Compute global character offset of each line
    line_offsets: list[int] = []
    pos = 0
    for ln in raw_lines:
        line_offsets.append(pos)
        pos += len(ln)

    # Identify contiguous runs of `.byte` lines and collect byte tokens
    # Token: (byte_val, abs_start, abs_end, orig_token, line_no)
    edits: list[tuple[int, int, str]] = []
    replaced_paths: list[dict[str, Any]] = []

    def process_run(tokens: list[tuple[int, int, int, str, int]]) -> None:
        if not tokens:
            return
        raw = bytes(t[0] for t in tokens)
        for prefix, fam_off in _PATH_PREFIXES:
            needle = prefix + src_fam_bytes + b"/"
            search_from = 0
            while True:
                idx = raw.find(needle, search_from)
                if idx < 0:
                    break
                # Extract full NUL-terminated path for reporting
                nul = raw.find(b"\x00", idx)
                orig_path = raw[idx : nul if nul >= 0 else len(raw)].decode(
                    "ascii", errors="replace"
                )
                new_path = (
                    orig_path[:fam_off]
                    + target_family
                    + orig_path[fam_off + 3 :]
                )
                for k in range(3):
                    tok = tokens[idx + fam_off + k]
                    new_tok = _format_byte_like(dst_fam_bytes[k], tok[3])
                    edits.append((tok[1], tok[2], new_tok))
                replaced_paths.append(
                    {
                        "line": tokens[idx][4],
                        "kind": "byte_stream",
                        "original": orig_path,
                        "rewritten": new_path,
                    }
                )
                search_from = idx + len(needle)

    cur_tokens: list[tuple[int, int, int, str, int]] = []
    for line_idx, raw_line in enumerate(raw_lines):
        stripped = raw_line.rstrip("\r\n")
        m = _BYTE_LINE_RE.match(stripped)
        if not m:
            process_run(cur_tokens)
            cur_tokens = []
            continue
        body_start = line_offsets[line_idx] + len(m.group(1))
        body = m.group(2)
        for tm in _BYTE_TOKEN_RE.finditer(body):
            bval = int(tm.group(1), 16)
            cur_tokens.append(
                (
                    bval,
                    body_start + tm.start(),
                    body_start + tm.end(),
                    tm.group(0),
                    line_idx + 1,
                )
            )
    process_run(cur_tokens)

    if not edits:
        return source, replaced_paths

    # Apply non-overlapping edits from back to front
    out = source
    for start, end, repl in sorted(edits, key=lambda e: e[0], reverse=True):
        out = out[:start] + repl + out[end:]
    return out, replaced_paths


def rewrite_assembly(
    source: str,
    target_doc: dict[str, Any],
    ref_doc: dict[str, Any] | None = None,
    *,
    targets_dir: Path = TARGETS_DIR,
    rewrite_org: bool = False,
) -> RewriteReport:
    """Rewrite SH-4 assembly source for ``target_doc`` using ``ref_doc`` (X2J92044)."""
    if ref_doc is None:
        ref_doc = load_target_map(DEFAULT_REF_RELEASE, targets_dir=targets_dir)

    src_release = str(ref_doc["image"]["release"])
    dst_release = str(target_doc["image"]["release"])
    src_family = str(ref_doc["image"]["family"])
    dst_family = str(target_doc["image"]["family"])

    ref_syms = _flatten_symbols(ref_doc)
    dst_syms = _flatten_symbols(target_doc)
    dst_unresolved = set(target_doc.get("unresolved", {}).keys())

    # Reverse lookup: reference X2J VA -> symbol name (code + globals + caves)
    ref_va_to_sym: dict[int, str] = {}
    for sec in ("sfl1_primitives", "functions", "globals"):
        for name, va in ref_doc.get(sec, {}).items():
            ref_va_to_sym[int(va)] = name
    for cname, cave in ref_doc.get("caves", {}).items():
        if isinstance(cave, dict) and "start_va" in cave:
            ref_va_to_sym.setdefault(int(cave["start_va"]), cname)

    ref_text_start = int(ref_doc["image"]["text_start"])
    ref_bss_end = int(ref_doc["image"]["bss_end"])
    ref_fixed_ram = int(ref_doc["layout"]["fixed_ram_va"])
    dst_fixed_ram = int(target_doc["layout"]["fixed_ram_va"])
    fixed_ram_delta = dst_fixed_ram - ref_fixed_ram

    report = RewriteReport(
        source_release=src_release,
        target_release=dst_release,
        source_family=src_family,
        target_family=dst_family,
        rewritten_source=source,
    )

    # Step 1: Multi-line `.byte` family path rewriting (no-op when families match)
    working, byte_paths = _rewrite_byte_blocks(source, src_family, dst_family)
    report.replaced_paths.extend(byte_paths)

    # Step 2: Line-by-line `@SYM`, `.long`, optional `.org`, and path-comment rewriting
    out_lines: list[str] = []
    for line_no, raw_line in enumerate(working.splitlines(keepends=True), start=1):
        line_ending = ""
        if raw_line.endswith("\r\n"):
            line_ending = "\r\n"
            line = raw_line[:-2]
        elif raw_line.endswith("\n"):
            line_ending = "\n"
            line = raw_line[:-1]
        else:
            line = raw_line

        # 2a. Explicit @SYM placeholders (only outside SH-4 register indirect syntax @r0..@r15/@-r15)
        def _subst_at_sym(match: re.Match[str]) -> str:
            sym = match.group(1)
            # Never touch SH-4 indirect register operands like @r1, @r14, @r15+
            if re.fullmatch(r"r(?:1[0-5]|[0-9])", sym):
                return match.group(0)
            if sym == "FAMILY":
                return dst_family
            if sym in dst_syms:
                new_va = dst_syms[sym]
                report.replaced_symbols.append(
                    {
                        "line": line_no,
                        "symbol": sym,
                        "kind": "placeholder",
                        "original_va": None,
                        "target_va": f"0x{new_va:08X}",
                    }
                )
                return f"0x{new_va:08X}"
            if sym in dst_unresolved or sym in ref_syms:
                report.unresolved_symbols.append(
                    {"line": line_no, "symbol": sym, "kind": "placeholder"}
                )
            return match.group(0)

        # Split code vs // comment so we only apply @SYM / .long to code portion
        cmt_idx = line.find("//")
        code_part = line if cmt_idx < 0 else line[:cmt_idx]
        cmt_part = "" if cmt_idx < 0 else line[cmt_idx:]

        if "@" in code_part:
            code_part = _AT_SYM_RE.sub(_subst_at_sym, code_part)

        # 2b. `.long` literal address rewriting
        lm = _LONG_LINE_RE.match(code_part)
        if lm:
            prefix, body, suffix = lm.group(1), lm.group(2), lm.group(3)

            def _subst_long(match: re.Match[str]) -> str:
                hex_digits = match.group(1)
                va = int(hex_digits, 16)
                # Only consider addresses in the 08IT APP image/BSS/fixed-RAM space
                if not (ref_text_start <= va < ref_bss_end + FIXED_RAM_RESERVE_SIZE):
                    return match.group(0)

                if va in ref_va_to_sym:
                    sym = ref_va_to_sym[va]
                    if sym in dst_syms:
                        new_va = dst_syms[sym]
                        if new_va != va or src_release != dst_release:
                            report.replaced_symbols.append(
                                {
                                    "line": line_no,
                                    "symbol": sym,
                                    "kind": "long_literal",
                                    "original_va": f"0x{va:08X}",
                                    "target_va": f"0x{new_va:08X}",
                                }
                            )
                        if new_va == va:
                            return match.group(0)
                        return _format_hex32_like(new_va, hex_digits)
                    report.unresolved_symbols.append(
                        {
                            "line": line_no,
                            "symbol": sym,
                            "kind": "long_literal",
                            "original_va": f"0x{va:08X}",
                        }
                    )
                    return match.group(0)

                if ref_fixed_ram <= va < ref_fixed_ram + FIXED_RAM_RESERVE_SIZE:
                    new_va = va + fixed_ram_delta
                    if new_va != va:
                        report.replaced_symbols.append(
                            {
                                "line": line_no,
                                "symbol": f"fixed_ram+0x{va - ref_fixed_ram:X}",
                                "kind": "fixed_ram_reloc",
                                "original_va": f"0x{va:08X}",
                                "target_va": f"0x{new_va:08X}",
                            }
                        )
                        return _format_hex32_like(new_va, hex_digits)
                    return match.group(0)

                report.unresolved_addresses.append(
                    {
                        "line": line_no,
                        "address": f"0x{va:08X}",
                        "context": line.strip(),
                    }
                )
                return match.group(0)

            code_part = prefix + _HEX32_RE.sub(_subst_long, body) + suffix

        # 2c. Optional `.org` relocation (e.g. stage0_nop_cave or fixed_ram)
        if rewrite_org:
            om = _ORG_LINE_RE.match(code_part)
            if om:
                orig_hex = om.group(2)
                va = int(orig_hex, 16)
                if va in ref_va_to_sym and ref_va_to_sym[va] in dst_syms:
                    new_va = dst_syms[ref_va_to_sym[va]]
                    if new_va != va:
                        code_part = (
                            om.group(1)
                            + _format_hex32_like(new_va, orig_hex[2:])
                            + om.group(3)
                        )
                        report.replaced_symbols.append(
                            {
                                "line": line_no,
                                "symbol": ref_va_to_sym[va],
                                "kind": "org",
                                "original_va": f"0x{va:08X}",
                                "target_va": f"0x{new_va:08X}",
                            }
                        )
                elif ref_fixed_ram <= va < ref_fixed_ram + FIXED_RAM_RESERVE_SIZE:
                    new_va = va + fixed_ram_delta
                    if new_va != va:
                        code_part = (
                            om.group(1)
                            + _format_hex32_like(new_va, orig_hex[2:])
                            + om.group(3)
                        )
                        report.replaced_symbols.append(
                            {
                                "line": line_no,
                                "symbol": f"fixed_ram+0x{va - ref_fixed_ram:X}",
                                "kind": "org_fixed_ram",
                                "original_va": f"0x{va:08X}",
                                "target_va": f"0x{new_va:08X}",
                            }
                        )

        # 2d. Update family paths in inline comments when target_family differs
        if cmt_part and src_family != dst_family:
            for pfx in ("/dev1/", "/x/ZZPROG/"):
                old_seg = f"{pfx}{src_family}/"
                new_seg = f"{pfx}{dst_family}/"
                if old_seg in cmt_part:
                    cmt_part = cmt_part.replace(old_seg, new_seg)

        out_lines.append(code_part + cmt_part + line_ending)

    report.rewritten_source = "".join(out_lines)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        required=True,
        help="target release name (e.g. X2ED2001) or path to target .toml",
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="input SH-4 .s assembly source (X2J92044 reference or @SYM template)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="output .s file path (prints to stdout when omitted)",
    )
    parser.add_argument(
        "--ref",
        default=DEFAULT_REF_RELEASE,
        help="reference release name or .toml path (default: X2J92044)",
    )
    parser.add_argument(
        "--rewrite-org",
        action="store_true",
        help="also relocate .org directives matching mapped caves or fixed_ram",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit nonzero if any APP-range address or @SYM placeholder is unresolved",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="emit JSON rewrite summary to stderr",
    )
    args = parser.parse_args(argv)

    target_doc = load_target_map(args.target)
    ref_doc = load_target_map(args.ref)
    source = args.input.read_text(encoding="utf-8")

    report = rewrite_assembly(
        source,
        target_doc,
        ref_doc,
        rewrite_org=args.rewrite_org,
    )

    if args.report:
        print(json.dumps(report.summary_dict(), indent=2), file=sys.stderr)

    if args.strict and not report.is_clean:
        print(
            f"ERROR: strict rewrite failed for {args.input} -> {report.target_release}: "
            f"{len(report.unresolved_symbols)} unresolved symbol(s), "
            f"{len(report.unresolved_addresses)} unresolved address(es)",
            file=sys.stderr,
        )
        return 1

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report.rewritten_source, encoding="utf-8")
    else:
        sys.stdout.write(report.rewritten_source)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
