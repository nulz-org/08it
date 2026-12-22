"""Verify the byte mapping, header observations, and entry path of APP.BIN."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_MANIFEST_PATH = "X2J/APP/APP.BIN"
HEADER_WORD_OFFSETS = (*range(0x00, 0x28, 4), 0x84)
ENTRY_OPCODES = (
    (0xD103, "mov.l @(disp,pc),r1"),
    (0x6012, "mov.l @r1,r0"),
    (0x400E, "ldc r0,sr"),
    (0xDF03, "mov.l @(disp,pc),r15"),
    (0xD003, "mov.l @(disp,pc),r0"),
    (0x211A, "xor r1,r1"),
    (0x400B, "jsr @r0"),
    (0x411E, "ldc r1,gbr"),
)
INITIALIZER_CODE = bytes.fromhex(
    "862f2ad32ad12bd72bd6962fa62f2bd9"
    "b62f2bdac62f2bdbd62f2bdce62f224f"
    "3262436829dd0da0f36e090009000900"
    "09000900090009000900090009000900"
    "1bd132621032fb8b21d172621032f78b"
    "0b4683641fd50b4a01e41fd40b4d822b"
    "0b4c09001dd10b4109001dd10b410900"
    "0b4900e40b4901e41ad10b4109001ad1"
    "1266f87f10950de1111f18d118d40367"
    "0b41522fe36f264ff66ef66df66cf66b"
    "f66af6690b00f668"
)
INITIALIZER_PREFIX = INITIALIZER_CODE[:32]
CODE_POINTER_PREFIX = bytes.fromhex("862f70d1962fa62fb62fc62fd62fe62f224f")
INITIALIZER_OPERATIONS = (
    "mov.l r8,@-r15",
    "mov.l @(disp,pc),r3",
    "mov.l @(disp,pc),r1",
    "mov.l @(disp,pc),r7",
    "mov.l @(disp,pc),r6",
    "mov.l r9,@-r15",
    "mov.l r10,@-r15",
    "mov.l @(disp,pc),r9",
    "mov.l r11,@-r15",
    "mov.l @(disp,pc),r10",
    "mov.l r12,@-r15",
    "mov.l @(disp,pc),r11",
    "mov.l r13,@-r15",
    "mov.l @(disp,pc),r12",
    "mov.l r14,@-r15",
    "sts.l pr,@-r15",
)
INITIALIZER_LONG_LOADS = (
    (0x02, "r3"),
    (0x04, "r1"),
    (0x06, "r7"),
    (0x08, "r6"),
    (0x0E, "r9"),
    (0x12, "r10"),
    (0x16, "r11"),
    (0x1A, "r12"),
    (0x24, "r13"),
    (0x40, "r1"),
    (0x48, "r1"),
    (0x54, "r5"),
    (0x5A, "r4"),
    (0x64, "r1"),
    (0x6A, "r1"),
    (0x78, "r1"),
    (0x7E, "r1"),
    (0x8A, "r1"),
    (0x8C, "r4"),
)
INITIALIZER_CALLS = (
    (0x50, "r6", 0x08),
    (0x56, "r10", 0x12),
    (0x5C, "r13", 0x24),
    (0x60, "r12", 0x1A),
    (0x66, "r1", 0x64),
    (0x6C, "r1", 0x6A),
    (0x70, "r9", 0x0E),
    (0x74, "r9", 0x0E),
    (0x7A, "r1", 0x78),
    (0x90, "r1", 0x8A),
)
OBSERVED_C_STRINGS = (
    ("internal_name", 0x90, 0x0C, "si_x2j9"),
    ("source_path", 0x9C, 0x24, "/SI/08/X2J9/si"),
    ("build_timestamp", 0xC4, 0x18, "2016/02/23-16:54:52"),
    ("image_identifier_1", 0xDC, 0x14, "X2J92044"),
    ("firmware_identifier", 0x120, 0x20, "X2JF004400"),
    ("image_identifier_2", 0x160, 0x20, "X2J92044"),
    ("build_date", 0x1A0, 0x10, "2016/02/23"),
    ("vendor_text", 0x1C0, 0x10, "Clarion\n"),
    ("composite_identifier", 0x2E4, 0x18, "00000000X2J92044"),
    ("variant_text", 0x2FC, 0x10, "X1_F"),
)


class AppImageError(ValueError):
    """Raised when APP.BIN does not satisfy the declared evidence contract."""


def hex32(value: int) -> str:
    return f"0x{value:08x}"


def hex_offset(value: int) -> str:
    return f"0x{value:08x}"


@dataclass(frozen=True)
class AddressMap:
    base_address: int
    size_bytes: int

    def __post_init__(self) -> None:
        if self.base_address < 0:
            raise AppImageError("base address must not be negative")
        if self.size_bytes <= 0:
            raise AppImageError("mapped size must be positive")

    @property
    def end_address_exclusive(self) -> int:
        return self.base_address + self.size_bytes

    @property
    def last_address(self) -> int:
        return self.end_address_exclusive - 1

    def address_to_offset(self, address: int, width: int = 1) -> int:
        if width <= 0:
            raise AppImageError("mapping width must be positive")
        offset = address - self.base_address
        if offset < 0 or offset + width > self.size_bytes:
            raise AppImageError(
                f"address range {hex32(address)}..{hex32(address + width)} "
                "is outside the file-backed mapping"
            )
        return offset

    def offset_to_address(self, offset: int, width: int = 1) -> int:
        if width <= 0:
            raise AppImageError("mapping width must be positive")
        if offset < 0 or offset + width > self.size_bytes:
            raise AppImageError(
                f"file range {hex_offset(offset)}..{hex_offset(offset + width)} "
                "is outside APP.BIN"
            )
        return self.base_address + offset

    def relation(self, value: int) -> str:
        if value == 0xFFFFFFFF:
            return "sentinel"
        if self.base_address <= value < self.end_address_exclusive:
            return "inside_file_mapping"
        if value == self.end_address_exclusive:
            return "file_mapping_end_exclusive"
        return "outside_file_mapping"


def read_u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise AppImageError(f"cannot read uint16 at {hex_offset(offset)}")
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise AppImageError(f"cannot read uint32 at {hex_offset(offset)}")
    return struct.unpack_from("<I", data, offset)[0]


def read_c_string(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or limit <= 0 or offset + limit > len(data):
        raise AppImageError(f"invalid string range at {hex_offset(offset)}")
    terminator = data.find(b"\x00", offset, offset + limit)
    if terminator < 0:
        raise AppImageError(f"unterminated string at {hex_offset(offset)}")
    try:
        return data[offset:terminator].decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError(f"non-ASCII string at {hex_offset(offset)}") from error


def pc_relative_long_literal_address(instruction_address: int, opcode: int) -> int:
    if opcode & 0xF000 != 0xD000:
        raise AppImageError(f"opcode 0x{opcode:04x} is not SH-4 mov.l @(disp,pc)")
    displacement = opcode & 0xFF
    return ((instruction_address + 4) & ~3) + displacement * 4


def pc_relative_word_literal_address(instruction_address: int, opcode: int) -> int:
    if opcode & 0xF000 != 0x9000:
        raise AppImageError(f"opcode 0x{opcode:04x} is not SH-4 mov.w @(disp,pc)")
    displacement = opcode & 0xFF
    return instruction_address + 4 + displacement * 2


def sh_conditional_branch_target(instruction_address: int, opcode: int) -> int:
    if opcode & 0xFF00 not in (0x8900, 0x8B00, 0x8D00, 0x8F00):
        raise AppImageError(f"opcode 0x{opcode:04x} is not an SH-4 conditional branch")
    displacement = opcode & 0xFF
    if displacement & 0x80:
        displacement -= 0x100
    return instruction_address + 4 + displacement * 2


def load_manifest_record(manifest_path: Path, logical_path: str) -> dict[str, Any]:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise AppImageError(f"cannot read manifest {manifest_path}: {error}") from error

    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise AppImageError("unsupported HDD1 manifest schema_version")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise AppImageError("HDD1 manifest is missing files")
    matches = [record for record in files if record.get("path") == logical_path]
    if len(matches) != 1:
        raise AppImageError(
            f"manifest must contain exactly one record for {logical_path!r}"
        )

    record = matches[0]
    size_bytes = record.get("size_bytes")
    sha256 = record.get("sha256")
    if not isinstance(size_bytes, int) or size_bytes <= 0:
        raise AppImageError("APP.BIN manifest size_bytes must be positive")
    if not isinstance(sha256, str) or len(sha256) != 64:
        raise AppImageError("APP.BIN manifest sha256 must contain 64 characters")
    try:
        bytes.fromhex(sha256)
    except ValueError as error:
        raise AppImageError("APP.BIN manifest sha256 is not hexadecimal") from error
    return record


def verify_input(path: Path, record: dict[str, Any]) -> tuple[bytes, str]:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise AppImageError(f"cannot read APP.BIN {path}: {error}") from error

    if len(data) != record["size_bytes"]:
        raise AppImageError(
            f"APP.BIN size mismatch: expected {record['size_bytes']}, got {len(data)}"
        )
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != record["sha256"]:
        raise AppImageError(
            f"APP.BIN sha256 mismatch: expected {record['sha256']}, got {actual_sha256}"
        )
    return data, actual_sha256


def entry_sequence(
    data: bytes,
    mapping: AddressMap,
    entry_address: int,
) -> dict[str, Any]:
    entry_offset = mapping.address_to_offset(entry_address, len(ENTRY_OPCODES) * 2)
    instructions: list[dict[str, Any]] = []
    for index, (expected_opcode, operation) in enumerate(ENTRY_OPCODES):
        offset = entry_offset + index * 2
        opcode = read_u16(data, offset)
        if opcode != expected_opcode:
            raise AppImageError(
                f"unexpected entry opcode at {hex_offset(offset)}: "
                f"expected 0x{expected_opcode:04x}, got 0x{opcode:04x}"
            )
        instructions.append(
            {
                "address": hex32(mapping.offset_to_address(offset, 2)),
                "file_offset": hex_offset(offset),
                "bytes": data[offset : offset + 2].hex(),
                "operation": operation,
            }
        )

    literal_loads: list[dict[str, Any]] = []
    for index, register in ((0, "r1"), (3, "r15"), (4, "r0")):
        instruction_address = entry_address + index * 2
        opcode = ENTRY_OPCODES[index][0]
        literal_address = pc_relative_long_literal_address(instruction_address, opcode)
        literal_offset = mapping.address_to_offset(literal_address, 4)
        literal_loads.append(
            {
                "instruction_address": hex32(instruction_address),
                "destination_register": register,
                "literal_address": hex32(literal_address),
                "literal_file_offset": hex_offset(literal_offset),
                "value": hex32(read_u32(data, literal_offset)),
            }
        )

    sr_source_address = int(literal_loads[0]["value"], 16)
    stack_pointer = int(literal_loads[1]["value"], 16)
    call_target = int(literal_loads[2]["value"], 16)
    sr_source_offset = mapping.address_to_offset(sr_source_address, 4)
    mapping.address_to_offset(call_target, len(INITIALIZER_PREFIX))

    if stack_pointer != mapping.base_address:
        raise AppImageError("entry stack-pointer literal does not equal mapping base")

    return {
        "address": hex32(entry_address),
        "file_offset": hex_offset(entry_offset),
        "instructions": instructions,
        "pc_relative_literals": literal_loads,
        "resolved_effects": {
            "sr_source_address": hex32(sr_source_address),
            "sr_source_file_offset": hex_offset(sr_source_offset),
            "sr_initial_value": hex32(read_u32(data, sr_source_offset)),
            "stack_pointer": hex32(stack_pointer),
            "gbr_before_call": hex32(0),
            "call_target": hex32(call_target),
        },
    }


def _decode_initializer_literals(
    data: bytes,
    mapping: AddressMap,
    offset: int,
    address: int,
) -> tuple[dict[int, int], list[dict[str, str]]]:
    literal_values: dict[int, int] = {}
    literal_loads: list[dict[str, str]] = []
    for relative_offset, destination_register in INITIALIZER_LONG_LOADS:
        instruction_offset = offset + relative_offset
        instruction_address = address + relative_offset
        opcode = read_u16(data, instruction_offset)
        expected_register = int(destination_register[1:])
        if (opcode >> 8) & 0x0F != expected_register:
            raise AppImageError(
                f"initializer literal destination mismatch at "
                f"{hex_offset(instruction_offset)}"
            )
        literal_address = pc_relative_long_literal_address(instruction_address, opcode)
        literal_offset = mapping.address_to_offset(literal_address, 4)
        value = read_u32(data, literal_offset)
        literal_values[relative_offset] = value
        literal_loads.append(
            {
                "instruction_address": hex32(instruction_address),
                "instruction_file_offset": hex_offset(instruction_offset),
                "destination_register": destination_register,
                "literal_address": hex32(literal_address),
                "literal_file_offset": hex_offset(literal_offset),
                "value": hex32(value),
            }
        )
    if literal_values[0x04] != literal_values[0x40]:
        raise AppImageError("initializer first wait-loop sentinel reload mismatch")
    return literal_values, literal_loads


def _decode_initializer_wait_loops(
    data: bytes,
    mapping: AddressMap,
    offset: int,
    address: int,
    literal_values: dict[int, int],
) -> list[dict[str, str]]:
    wait_loops: list[dict[str, str]] = []
    for flag_load, sentinel_load, branch_relative, loop_relative in (
        (0x02, 0x04, 0x46, 0x40),
        (0x06, 0x48, 0x4E, 0x40),
    ):
        branch_offset = offset + branch_relative
        branch_address = address + branch_relative
        branch_target = sh_conditional_branch_target(
            branch_address, read_u16(data, branch_offset)
        )
        expected_target = address + loop_relative
        if branch_target != expected_target:
            raise AppImageError(
                f"initializer wait-loop branch mismatch at {hex_offset(branch_offset)}"
            )
        flag_address = literal_values[flag_load]
        flag_offset = mapping.address_to_offset(flag_address, 4)
        wait_loops.append(
            {
                "flag_address": hex32(flag_address),
                "flag_file_offset": hex_offset(flag_offset),
                "expected_value": hex32(literal_values[sentinel_load]),
                "file_initial_value": hex32(read_u32(data, flag_offset)),
                "loop_address": hex32(expected_target),
                "branch_address": hex32(branch_address),
            }
        )
    return wait_loops


def _decode_initializer_calls(
    data: bytes,
    mapping: AddressMap,
    offset: int,
    address: int,
    literal_values: dict[int, int],
) -> list[dict[str, str]]:
    calls: list[dict[str, str]] = []
    for call_relative, source_register, source_load_relative in INITIALIZER_CALLS:
        call_offset = offset + call_relative
        call_address = address + call_relative
        register_number = int(source_register[1:])
        expected_opcode = 0x400B | (register_number << 8)
        if read_u16(data, call_offset) != expected_opcode:
            raise AppImageError(
                f"initializer call opcode mismatch at {hex_offset(call_offset)}"
            )
        target_address = literal_values[source_load_relative]
        target_offset = mapping.address_to_offset(target_address, 2)
        calls.append(
            {
                "instruction_address": hex32(call_address),
                "instruction_file_offset": hex_offset(call_offset),
                "source_register": source_register,
                "target_address": hex32(target_address),
                "target_file_offset": hex_offset(target_offset),
            }
        )
    return calls


def _decode_initializer_final_call(
    data: bytes,
    mapping: AddressMap,
    offset: int,
    address: int,
    literal_values: dict[int, int],
) -> dict[str, Any]:
    second_argument_instruction_offset = offset + 0x84
    second_argument_instruction_address = address + 0x84
    second_argument_opcode = read_u16(data, second_argument_instruction_offset)
    if (second_argument_opcode >> 8) & 0x0F != 5:
        raise AppImageError("initializer final-call word destination is not r5")
    second_argument_literal_address = pc_relative_word_literal_address(
        second_argument_instruction_address, second_argument_opcode
    )
    second_argument_literal_offset = mapping.address_to_offset(
        second_argument_literal_address, 2
    )
    second_argument = read_u16(data, second_argument_literal_offset)

    shared_value_address = literal_values[0x7E]
    shared_value_offset = mapping.address_to_offset(shared_value_address, 4)
    shared_value = read_u32(data, shared_value_offset)

    code_pointer_address = literal_values[0x8C]
    code_pointer_offset = mapping.address_to_offset(
        code_pointer_address, len(CODE_POINTER_PREFIX)
    )
    code_pointer_prefix = data[
        code_pointer_offset : code_pointer_offset + len(CODE_POINTER_PREFIX)
    ]
    if code_pointer_prefix != CODE_POINTER_PREFIX:
        raise AppImageError(
            "initializer final-call code pointer mismatch at "
            f"{hex_offset(code_pointer_offset)}"
        )

    stack_argument_opcode = read_u16(data, offset + 0x86)
    if stack_argument_opcode & 0xFF00 != 0xE100:
        raise AppImageError(
            "initializer sixth final-call argument is not loaded into r1"
        )
    sixth_argument = stack_argument_opcode & 0xFF

    return {
        "call_instruction_address": hex32(address + 0x90),
        "callee_address": hex32(literal_values[0x8A]),
        "callee_file_offset": hex_offset(
            mapping.address_to_offset(literal_values[0x8A], 2)
        ),
        "code_pointer_address": hex32(code_pointer_address),
        "code_pointer_file_offset": hex_offset(code_pointer_offset),
        "code_pointer_prologue_size_bytes": len(code_pointer_prefix),
        "code_pointer_prologue_sha256": hashlib.sha256(code_pointer_prefix).hexdigest(),
        "arguments": [
            {
                "position": 1,
                "location": "r4",
                "value": hex32(code_pointer_address),
            },
            {
                "position": 2,
                "location": "r5",
                "value": hex32(second_argument),
                "literal_address": hex32(second_argument_literal_address),
                "literal_file_offset": hex_offset(second_argument_literal_offset),
            },
            {
                "position": 3,
                "location": "r6",
                "value": hex32(shared_value),
                "source_address": hex32(shared_value_address),
                "source_file_offset": hex_offset(shared_value_offset),
            },
            {
                "position": 4,
                "location": "r7",
                "source": ("return value from call at " + hex32(address + 0x7A)),
            },
            {
                "position": 5,
                "location": "stack+0x00",
                "value": hex32(second_argument),
            },
            {
                "position": 6,
                "location": "stack+0x04",
                "value": hex32(sixth_argument),
            },
        ],
        "return_path_address": hex32(address + 0x94),
    }


def initializer_record(
    data: bytes,
    mapping: AddressMap,
    address: int,
) -> dict[str, Any]:
    offset = mapping.address_to_offset(address, len(INITIALIZER_CODE))
    code = data[offset : offset + len(INITIALIZER_CODE)]
    if code != INITIALIZER_CODE:
        mismatch = next(
            index
            for index, (actual, expected) in enumerate(
                zip(code, INITIALIZER_CODE, strict=True)
            )
            if actual != expected
        )
        raise AppImageError(
            f"initializer code mismatch at {hex_offset(offset + mismatch)}"
        )

    prefix = code[: len(INITIALIZER_PREFIX)]
    decoded = [
        {
            "address": hex32(mapping.offset_to_address(offset + index * 2, 2)),
            "bytes": data[offset + index * 2 : offset + index * 2 + 2].hex(),
            "operation": operation,
        }
        for index, operation in enumerate(INITIALIZER_OPERATIONS)
    ]
    literal_values, literal_loads = _decode_initializer_literals(
        data, mapping, offset, address
    )
    wait_loops = _decode_initializer_wait_loops(
        data, mapping, offset, address, literal_values
    )
    calls = _decode_initializer_calls(data, mapping, offset, address, literal_values)
    final_call = _decode_initializer_final_call(
        data, mapping, offset, address, literal_values
    )

    return {
        "address": hex32(address),
        "file_offset": hex_offset(offset),
        "code_end_address_exclusive": hex32(address + len(code)),
        "code_size_bytes": len(code),
        "code_sha256": hashlib.sha256(code).hexdigest(),
        "prefix_size_bytes": len(prefix),
        "prefix_hex": prefix.hex(),
        "prefix_sha256": hashlib.sha256(prefix).hexdigest(),
        "instructions": decoded,
        "pc_relative_long_literals": literal_loads,
        "wait_loops": wait_loops,
        "calls": calls,
        "final_call": final_call,
    }


def analyze_app(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    data, actual_sha256 = verify_input(path, record)
    if len(data) < 0x520:
        raise AppImageError("APP.BIN is too small for the observed header and entry")

    base_address = read_u32(data, 0x10)
    mapping = AddressMap(base_address, len(data))
    entry_address = read_u32(data, 0x04)
    header_initializer = read_u32(data, 0x84)
    entry = entry_sequence(data, mapping, entry_address)
    resolved_call_target = int(entry["resolved_effects"]["call_target"], 16)
    if resolved_call_target != header_initializer:
        raise AppImageError(
            "entry call target does not match the observed header word at 0x84"
        )

    identifiers = []
    for name, offset, limit, expected in OBSERVED_C_STRINGS:
        value = read_c_string(data, offset, limit)
        if value != expected:
            raise AppImageError(f"unexpected {name} at {hex_offset(offset)}: {value!r}")
        identifiers.append(
            {"name": name, "file_offset": hex_offset(offset), "value": value}
        )

    header_words = []
    for offset in HEADER_WORD_OFFSETS:
        value = read_u32(data, offset)
        header_words.append(
            {
                "file_offset": hex_offset(offset),
                "value": hex32(value),
                "mapping_relation": mapping.relation(value),
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping": {
            "byte_order": "little-endian",
            "base_address": hex32(mapping.base_address),
            "end_address_exclusive": hex32(mapping.end_address_exclusive),
            "last_address": hex32(mapping.last_address),
            "address_to_offset": "file_offset = address - base_address",
        },
        "header": {
            "observed_words": header_words,
            "observed_strings": identifiers,
        },
        "entry_sequence": entry,
        "initializer": initializer_record(data, mapping, resolved_call_target),
        "interpretation_limits": [
            "Field names beyond the directly exercised entry and base values are unknown.",
            "The loader that consumes the header has not been identified.",
            "Static initializer targets do not establish successful runtime calls.",
            "The six final-call argument roles and callee subsystem are not identified.",
        ],
    }


def write_report(path: Path, report: dict[str, Any]) -> None:
    output = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as stream:
        temporary_path = Path(stream.name)
        stream.write(output)
    temporary_path.replace(path)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN size and SHA-256",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_app(args.app, record, args.manifest_path)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
