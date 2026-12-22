"""Verify the X2J92044 CNFTBL validation/transform contract and decode CONF08_*.BIN.

Recovers and checks:
1. Exact two-step checksum contract (0x08d7ee04 -> 0x082c5a74 -> 0x082bccf8 ->
   0x082bcd14 -> 0x082bcdec): 32-bit little-endian end-around-carry word sum
   over the first 494 words (file offsets 0x10..0x7c7), plus plain mod-2^32
   addition of word 495 (0x7c8..0x7cb), compared against u32_le at 0x7cc.
2. Exact 0x07d0 -> 0x07b6 transformation contract (0x08d7ee30): 38 bcopy transfers
   mapping every packed CONF08_*.BIN field (with a 10-byte file gap at 0x2d..0x36
   and struct alignment pads at table offsets 0x01, 0x1b, and 0x1d) into the
   exact 38-item SYS_CNF metadata layout at 0x09624fb0, plus the 7-field copy
   to *0x0e7462b8 when *0x09f7480c != 0x18.
3. Embedded Xanavi DataId 0..37 and BlockId 0..4 names from APP.BIN (0x09625b60).
4. Complete decoded values for all five manifest-verified HDD1 CONF08_*.BIN files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_update_path import end_around_word_sum  # noqa: E402
from tools.memgraph.model import read_registry, verify_image  # noqa: E402

SCHEMA_VERSION = 1
BASE_ADDRESS = 0x08002000
CONF08_FILE_SIZE = 0x07D0  # 2000 bytes
CONF08_PAYLOAD_START = 0x10
CONF08_PAYLOAD_SIZE = 0x07BC  # 1980 bytes (495 u32 words)
CONF08_CHECKSUM_OFFSET = 0x07CC
SYS_CNF_BUFFER_SIZE = 0x07B6
SYS_CNF_METADATA_VA = 0x09624FB0

# Exact 38-item file-to-SYS_CNF mapping recovered from FUN_08d7ee30.
# Each entry holds data_id, file_offset, syscnf_offset, and size_bytes.
CNFTBL_TRANSFORM_MAP: tuple[tuple[int, int, int, int], ...] = (
    (0, 0x010, 0x000, 1),
    (1, 0x011, 0x002, 2),
    (2, 0x013, 0x004, 1),
    (3, 0x014, 0x005, 1),
    (4, 0x015, 0x006, 1),
    (5, 0x016, 0x007, 1),
    (6, 0x017, 0x008, 1),
    (7, 0x018, 0x009, 1),
    (8, 0x019, 0x00A, 1),
    (9, 0x01A, 0x00B, 1),
    (10, 0x01B, 0x00C, 1),
    (11, 0x01C, 0x00D, 1),
    (12, 0x01D, 0x00E, 1),
    (13, 0x01E, 0x00F, 1),
    (14, 0x01F, 0x010, 1),
    (15, 0x020, 0x011, 1),
    (16, 0x021, 0x012, 1),
    (17, 0x022, 0x013, 1),
    (18, 0x023, 0x014, 1),
    (19, 0x024, 0x015, 1),
    (20, 0x025, 0x016, 1),
    (21, 0x026, 0x017, 1),
    (22, 0x027, 0x018, 1),
    (23, 0x028, 0x019, 1),
    (24, 0x029, 0x01A, 1),
    (25, 0x02A, 0x01C, 1),
    (26, 0x02B, 0x01E, 2),
    # 10-byte reserved file gap at [0x02d, 0x037).
    (27, 0x037, 0x020, 1),
    (28, 0x038, 0x021, 1),
    (29, 0x039, 0x022, 84),
    (30, 0x08D, 0x076, 400),
    (31, 0x21D, 0x206, 1),
    (32, 0x21E, 0x207, 1),
    (33, 0x21F, 0x208, 1),
    (34, 0x220, 0x209, 1),
    (35, 0x221, 0x20A, 896),
    (36, 0x5A1, 0x58A, 550),
    (37, 0x7C7, 0x7B0, 5),
)

# Seven SYS_CNF items mirrored into *0x0e7462b8 when FUN_082c031c() != 1 (*0x09f7480c != 0x18).
NON_FACTORY_CONFIG_MIRROR_IDS: tuple[int, ...] = (35, 3, 31, 4, 5, 32, 33)

CONF08_MANIFEST_FILES: tuple[tuple[str, str], ...] = (
    ("CONF08_M3H.BIN", "X2J/CNFTBL/CONF08_M3H.BIN"),
    ("CONF08_N2DIN.BIN", "X2J/CNFTBL/CONF08_N2DIN.BIN"),
    ("CONF08_PREMIUM.BIN", "X2J/CNFTBL/CONF08_PREMIUM.BIN"),
    ("CONF08_W2DIND.BIN", "X2J/CNFTBL/CONF08_W2DIND.BIN"),
    ("CONF08_W2DINM.BIN", "X2J/CNFTBL/CONF08_W2DINM.BIN"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cnftbl_checksum(data: bytes) -> int:
    """Exact FUN_08d7ee04 -> FUN_082bcd14 -> FUN_082bcdec checksum."""
    if len(data) != CONF08_FILE_SIZE:
        raise ValueError(
            f"Expected {CONF08_FILE_SIZE}-byte CONF08 file, got {len(data)}"
        )
    # FUN_082bcdec sums the first (0x07bc - 4) = 0x07b8 bytes (494 u32 words) with end-around carry.
    ea_prefix = end_around_word_sum(
        data[CONF08_PAYLOAD_START : CONF08_CHECKSUM_OFFSET - 4]
    )
    # FUN_082bcd14 adds the 495th u32 word (0x07c8..0x07cb) modulo 2^32 without final carry.
    last_word = struct.unpack_from("<I", data, CONF08_CHECKSUM_OFFSET - 4)[0]
    return (ea_prefix + last_word) & 0xFFFFFFFF


def validate_conf08(data: bytes) -> dict[str, Any]:
    if len(data) != CONF08_FILE_SIZE:
        raise ValueError(
            f"Expected {CONF08_FILE_SIZE}-byte CONF08 file, got {len(data)}"
        )
    computed = cnftbl_checksum(data)
    stored = struct.unpack_from("<I", data, CONF08_CHECKSUM_OFFSET)[0]
    return {
        "computed_checksum": f"0x{computed:08x}",
        "stored_checksum": f"0x{stored:08x}",
        "valid": computed == stored,
    }


def transform_conf08_to_syscnf(data: bytes) -> bytes:
    """Exact FUN_08d7ee30 file-to-SYS_CNF 0x07d0 -> 0x07b6 transformation."""
    if len(data) != CONF08_FILE_SIZE:
        raise ValueError(
            f"Expected {CONF08_FILE_SIZE}-byte CONF08 file, got {len(data)}"
        )
    out = bytearray(SYS_CNF_BUFFER_SIZE)
    for _did, file_off, syscnf_off, size in CNFTBL_TRANSFORM_MAP:
        out[syscnf_off : syscnf_off + size] = data[file_off : file_off + size]
    return bytes(out)


def extract_syscnf_names_from_app(
    app_blob: bytes, base: int = BASE_ADDRESS
) -> tuple[dict[int, str], dict[int, str]]:
    chunk = app_blob[0x09625B50 - base : 0x09626180 - base]
    text = "\n".join(
        s.decode("ascii", errors="replace") for s in chunk.split(b"\x00") if s
    )
    data_ids: dict[int, str] = {}
    block_ids: dict[int, str] = {}
    section = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "DataId":
            section = "data"
            continue
        if line == "BlockId":
            section = "block"
            continue
        if line in ("DataSize", "WriteData"):
            section = None
            continue
        m = re.match(r"^(\d+)\s*=\s*(.+)$", line)
        if m:
            idx = int(m.group(1))
            label = m.group(2).strip()
            if section == "data":
                data_ids[idx] = label
            elif section == "block":
                block_ids[idx] = label
    if len(data_ids) != 38 or len(block_ids) != 5:
        raise ValueError(
            f"Unexpected embedded SYS_CNF dictionary counts: data={len(data_ids)} block={len(block_ids)}"
        )
    return data_ids, block_ids


def verify_app_cnftbl_contract(
    app_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    # 1. Verify code regions & exact constants.
    regions_spec = [
        ("cnftbl_selector", 0x08D7E99E, 160),
        ("cnftbl_validator", 0x08D7EE04, 44),
        ("cnftbl_transformer", 0x08D7EE30, 646),
        ("sys_cnf_checksum_wrapper", 0x082C5A74, 24),
        ("sys_cnf_checksum_dispatch", 0x082BCCF8, 28),
        ("sys_cnf_verify_checksum", 0x082BCD14, 144),
        ("sys_cnf_accumulate_word_sum", 0x082BCDEC, 46),
        ("sys_cnf_factory_mode_0x18_check", 0x082C031C, 28),
    ]
    verified_regions = []
    for rid, va, sz in regions_spec:
        raw = app_blob[va - base : va - base + sz]
        verified_regions.append(
            {
                "id": rid,
                "address": f"0x{va:08x}",
                "file_offset": f"0x{va - base:08x}",
                "size_bytes": sz,
                "sha256": sha256_bytes(raw),
            }
        )

    # Check exact validator constants at 0x08d7ee2a / 0x08d7ee2c.
    val_payload_len = struct.unpack_from("<H", app_blob, 0x08D7EE2A - base)[0]
    val_helper_va = struct.unpack_from("<I", app_blob, 0x08D7EE2C - base)[0]
    if val_payload_len != CONF08_PAYLOAD_SIZE or val_helper_va != 0x082C5A74:
        raise ValueError("CNFTBL validator constants mismatch")

    # Check exact transformer literal pool constants (0x08d7f0b6..0x08d7f0d4).
    xform_u16 = [
        struct.unpack_from("<H", app_blob, va - base)[0]
        for va in range(0x08D7F0B6, 0x08D7F0CA, 2)
    ]
    expected_u16 = [
        0x0190,
        0x0206,
        0x0207,
        0x0208,
        0x0209,
        0x020A,
        0x0380,
        0x058A,
        0x0226,
        0x07B0,
    ]
    if xform_u16 != expected_u16:
        raise ValueError(
            f"CNFTBL transformer u16 literals mismatch: {xform_u16} != {expected_u16}"
        )
    bcopy_va = struct.unpack_from("<I", app_blob, 0x08D7F0CC - base)[0]
    pred_va = struct.unpack_from("<I", app_blob, 0x08D7F0D0 - base)[0]
    mirror_ptr_va = struct.unpack_from("<I", app_blob, 0x08D7F0D4 - base)[0]
    if (bcopy_va, pred_va, mirror_ptr_va) != (0x092E16C0, 0x082C031C, 0x0E7462B8):
        raise ValueError("CNFTBL transformer function/buffer pointers mismatch")

    # 2. Cross-check CNFTBL_TRANSFORM_MAP against the 38-record SYS_CNF metadata table at 0x09624fb0.
    _, default_base, config_base = struct.unpack_from(
        "<III", app_blob, SYS_CNF_METADATA_VA - base
    )
    for did, _foff, doff, sz in CNFTBL_TRANSFORM_MAP:
        m_sz, m_def, m_cfg = struct.unpack_from(
            "<III", app_blob, SYS_CNF_METADATA_VA - base + did * 12
        )
        if (
            m_sz != sz
            or (m_def - default_base) != doff
            or (m_cfg - config_base) != doff
        ):
            raise ValueError(
                f"Transform map entry {did} disagrees with SYS_CNF metadata at 0x{SYS_CNF_METADATA_VA:08x}"
            )

    data_id_names, block_id_names = extract_syscnf_names_from_app(app_blob, base)
    return {
        "verified_regions": verified_regions,
        "validator_contract": {
            "validator_va": "0x08d7ee04",
            "payload_start_offset": f"0x{CONF08_PAYLOAD_START:02x}",
            "payload_size_bytes": CONF08_PAYLOAD_SIZE,
            "checksum_offset": f"0x{CONF08_CHECKSUM_OFFSET:04x}",
            "call_chain": [
                "0x08d7ee04",
                "0x082c5a74",
                "0x082bccf8",
                "0x082bcd14",
                "0x082bcdec",
            ],
            "algorithm": "32-bit little-endian end-around-carry word sum over 494 words [0x10..0x7c8) plus plain mod-2^32 addition of word 495 [0x7c8..0x7cc), compared against stored u32_le at 0x7cc",
        },
        "transform_contract": {
            "transformer_va": "0x08d7ee30",
            "bcopy_va": f"0x{bcopy_va:08x}",
            "input_size_bytes": CONF08_FILE_SIZE,
            "output_size_bytes": SYS_CNF_BUFFER_SIZE,
            "item_count": len(CNFTBL_TRANSFORM_MAP),
            "reserved_file_gap_range": ["0x02d", "0x037"],
            "reserved_file_gap_bytes": 10,
            "output_alignment_pad_offsets": ["0x001", "0x01b", "0x01d"],
            "matches_sys_cnf_metadata_38_records": True,
            "non_factory_mirror_predicate_va": f"0x{pred_va:08x}",
            "non_factory_mirror_mode_byte_va": "0x09f7480c",
            "non_factory_mirror_skip_value": "0x18",
            "non_factory_mirror_buffer_ptr_va": f"0x{mirror_ptr_va:08x}",
            "non_factory_mirrored_data_ids": [
                {"data_id": did, "name": data_id_names[did]}
                for did in NON_FACTORY_CONFIG_MIRROR_IDS
            ],
            "field_map": [
                {
                    "data_id": did,
                    "name": data_id_names[did],
                    "file_offset": f"0x{foff:03x}",
                    "syscnf_offset": f"0x{doff:03x}",
                    "size_bytes": sz,
                }
                for did, foff, doff, sz in CNFTBL_TRANSFORM_MAP
            ],
        },
        "block_id_names": {str(k): v for k, v in sorted(block_id_names.items())},
    }


def decode_conf08_file(data: bytes, data_id_names: dict[int, str]) -> dict[str, Any]:
    ck = validate_conf08(data)
    syscnf = transform_conf08_to_syscnf(data)
    header_raw = data[:CONF08_PAYLOAD_START]
    gap_raw = data[0x2D:0x37]

    items: dict[str, Any] = {}
    for did, _foff, doff, sz in CNFTBL_TRANSFORM_MAP:
        chunk = syscnf[doff : doff + sz]
        entry: dict[str, Any] = {
            "data_id": did,
            "name": data_id_names[did],
            "syscnf_offset": f"0x{doff:03x}",
            "size_bytes": sz,
        }
        if sz == 1:
            entry["value_hex"] = f"0x{chunk[0]:02x}"
            entry["value_int"] = chunk[0]
        elif sz == 2:
            val = struct.unpack("<H", chunk)[0]
            entry["value_hex"] = f"0x{val:04x}"
            entry["value_int"] = val
        elif sz <= 8:
            entry["value_hex"] = chunk.hex()
        else:
            entry["sha256"] = sha256_bytes(chunk)
            entry["non_zero_bytes"] = sum(1 for b in chunk if b != 0)
            # Detect length-prefixed zlib payload in DataId 36 (Parameter of hands free).
            if sz >= 4 and chunk[2:4] == b"\x78\x9c":
                zlen = struct.unpack_from("<H", chunk, 0)[0]
                if 0 < zlen <= sz - 2:
                    try:
                        decompressed = zlib.decompress(chunk[2 : 2 + zlen])
                        entry["zlib_embedded"] = {
                            "declared_compressed_bytes": zlen,
                            "decompressed_bytes": len(decompressed),
                            "decompressed_sha256": sha256_bytes(decompressed),
                            "trailing_padding_all_zero": all(
                                b == 0 for b in chunk[2 + zlen :]
                            ),
                        }
                    except zlib.error:
                        pass
        items[str(did)] = entry

    return {
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
        "header_ascii": header_raw.rstrip(b"\x00").decode("ascii", errors="replace"),
        "header_hex": header_raw.hex(),
        "checksum": ck,
        "reserved_gap_all_zero": all(b == 0 for b in gap_raw),
        "transformed_syscnf_sha256": sha256_bytes(syscnf),
        "items": items,
    }


def build_report(root: Path = ROOT) -> dict[str, Any]:
    registry = read_registry(root / "defs" / "firmware-images.toml", root=root)
    app_img = registry["x2j-app-x2j92044"]
    app_path = verify_image(app_img, root=root)
    app_blob = app_path.read_bytes()

    manifest = json.loads(
        (root / "refs" / "mk4050gac-hdd1-manifest.json").read_text(encoding="utf-8")
    )
    manifest_by_path = {entry["path"]: entry for entry in manifest["files"]}

    contract = verify_app_cnftbl_contract(app_blob)
    data_id_names = {
        int(f["data_id"]): f["name"]
        for f in contract["transform_contract"]["field_map"]
    }

    decoded_files: dict[str, Any] = {}
    raw_by_name: dict[str, bytes] = {}
    for name, rel_path in CONF08_MANIFEST_FILES:
        file_path = root / "work" / "hdd1-root" / rel_path
        raw = file_path.read_bytes()
        expected_sha = manifest_by_path[rel_path]["sha256"]
        actual_sha = sha256_bytes(raw)
        if actual_sha != expected_sha:
            raise ValueError(
                f"Manifest SHA-256 mismatch for {rel_path}: {actual_sha} != {expected_sha}"
            )
        raw_by_name[name] = raw
        decoded_files[name] = decode_conf08_file(raw, data_id_names)

    m3h = raw_by_name["CONF08_M3H.BIN"]
    prem = raw_by_name["CONF08_PREMIUM.BIN"]
    m3h_prem_payload_diffs = [
        {
            "file_offset": f"0x{i:03x}",
            "m3h": f"0x{m3h[i]:02x}",
            "premium": f"0x{prem[i]:02x}",
        }
        for i in range(CONF08_PAYLOAD_START, CONF08_CHECKSUM_OFFSET)
        if m3h[i] != prem[i]
    ]

    differing_data_ids = [
        did
        for did, _foff, _doff, _sz in CNFTBL_TRANSFORM_MAP
        if len(
            {
                f["items"][str(did)].get("value_hex") or f["items"][str(did)]["sha256"]
                for f in decoded_files.values()
            }
        )
        > 1
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "app_input": {
            "id": app_img.id,
            "release": app_img.release,
            "size_bytes": app_img.size_bytes,
            "sha256": app_img.sha256,
        },
        "contract": contract,
        "decoded_conf08_files": decoded_files,
        "cross_file_findings": {
            "all_five_checksums_valid": all(
                f["checksum"]["valid"] for f in decoded_files.values()
            ),
            "all_five_reserved_gaps_zero": all(
                f["reserved_gap_all_zero"] for f in decoded_files.values()
            ),
            "all_five_vehicle_type_unset_0xffff": all(
                f["items"]["1"]["value_hex"] == "0xffff" for f in decoded_files.values()
            ),
            "all_five_destination_jp_0x00": all(
                f["items"]["3"]["value_hex"] == "0x00" for f in decoded_files.values()
            ),
            "all_five_hev_type_0x00": all(
                f["items"]["20"]["value_hex"] == "0x00" for f in decoded_files.values()
            ),
            "n2din_and_w2dind_payload_byte_identical": (
                raw_by_name["CONF08_N2DIN.BIN"][CONF08_PAYLOAD_START:]
                == raw_by_name["CONF08_W2DIND.BIN"][CONF08_PAYLOAD_START:]
            ),
            "m3h_vs_premium_payload_diffs": m3h_prem_payload_diffs,
            "all_five_lens_param_identical": (
                len({f["items"]["30"]["sha256"] for f in decoded_files.values()}) == 1
            ),
            "all_five_handsfree_zlib_decompressed_556_bytes": all(
                f["items"]["36"].get("zlib_embedded", {}).get("decompressed_bytes")
                == 556
                and f["items"]["36"]
                .get("zlib_embedded", {})
                .get("trailing_padding_all_zero")
                is True
                for f in decoded_files.values()
            ),
            "differing_data_ids": differing_data_ids,
        },
        "safety": {
            "source_images_modified": False,
            "configuration_written": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify CNFTBL validation/transform contract and decode HDD1 CONF08_*.BIN files."
    )
    parser.add_argument(
        "--output", type=Path, help="Write deterministic JSON evidence report."
    )
    parser.add_argument(
        "--check", type=Path, help="Check an existing JSON report matches exactly."
    )
    args = parser.parse_args(argv)

    report = build_report(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        if args.check.read_text(encoding="utf-8") != rendered:
            sys.stderr.write(f"Report mismatch against {args.check}\n")
            return 1
        print(f"OK: {args.check} matches exact CNFTBL transform evidence")
        return 0

    if not args.output:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
