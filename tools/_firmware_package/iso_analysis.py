"""ISO set analysis, transport ZIP verification, and cross-ISO comparison."""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING, Any
import zipfile

from tools._firmware_package.app_identity import project_app_family_rebase
from tools._firmware_package.app_startup import parse_app
from tools._firmware_package.bot_recovery import parse_bot
from tools._firmware_package.constants import (
    EXPECTED_FAMILIES,
    EXPECTED_FAMILY_ENTRIES,
    EXPECTED_TOP_LEVEL,
)
from tools._firmware_package.iso import (
    FirmwarePackageError,
    IsoAnalysis,
    IsoImage,
    component_counts,
    find_single_file,
    hash_file,
    hash_stream,
    immediate_children,
    parse_mmain,
)
from tools._firmware_package.peripherals import analyze_peripheral_payloads, parse_dsp

if TYPE_CHECKING:
    from pathlib import Path


def family_invariants(files_by_path: dict[str, dict[str, Any]]) -> dict[str, Any]:
    by_family: dict[str, dict[str, str]] = {}
    for family in EXPECTED_FAMILIES:
        prefix = f"ZZPROG/{family}/"
        by_family[family] = {
            path[len(prefix) :]: record["sha256"]
            for path, record in files_by_path.items()
            if path.startswith(prefix)
        }
    component_prefixes = {
        "dsp": ("DSP/",),
        "ecu": ("ECU_UP/",),
        "language": ("LANG/",),
        "skin": ("SKIN/",),
        "package_metadata": ("ZZATTRIB.DAT",),
    }
    results: dict[str, bool] = {}
    for name, prefixes in component_prefixes.items():
        selected = [
            {
                path: digest
                for path, digest in by_family[family].items()
                if path.startswith(prefixes)
            }
            for family in EXPECTED_FAMILIES
        ]
        results[f"{name}_identical_across_families"] = (
            selected[0] == selected[1] == selected[2]
        )
    peripheral_suffixes = (
        "ECU_UP/SUB_CPU/VCAN_SUB.BIN",
        "ECU_UP/DVD_MEC/DVDMEC00.BIN",
        "ECU_UP/BTFW/BT_E0450",
    )
    results["peripheral_payloads_identical_across_families"] = all(
        len(
            {
                files_by_path[f"ZZPROG/{family}/{suffix}"]["sha256"]
                for family in EXPECTED_FAMILIES
            }
        )
        == 1
        for suffix in peripheral_suffixes
    )
    return results


def _analyze_iso_family(
    iso: IsoImage,
    family: str,
    file_records: list[dict[str, Any]],
    files_by_path: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    app_entry = find_single_file(iso.entries, f"ZZPROG/{family}/APP/")
    bot_entry = find_single_file(iso.entries, f"ZZPROG/{family}/BOT/")
    dsp_entry = find_single_file(iso.entries, f"ZZPROG/{family}/DSP/")
    attrib_entry = next(
        entry for entry in iso.entries if entry.path == f"ZZPROG/{family}/ZZATTRIB.DAT"
    )
    lang_entry = next(
        entry
        for entry in iso.entries
        if entry.path == f"ZZPROG/{family}/LANG/LANGVER.DAT"
    )
    app_data = iso.read_file(app_entry)
    bot_data = iso.read_file(bot_entry)
    dsp_data = iso.read_file(dsp_entry)
    attrib = iso.read_file(attrib_entry)
    langver = iso.read_file(lang_entry)
    if len(attrib) != 8:
        raise FirmwarePackageError(f"unexpected {family} ZZATTRIB.DAT size")
    if len(langver) != 8:
        raise FirmwarePackageError(f"unexpected {family} LANGVER.DAT size")
    try:
        langver_text = langver.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"non-ASCII {family} LANGVER.DAT") from error
    voice_prefix = f"ZZPROG/{family}/LANG/VOICE/"
    voice_directories = sorted(
        {
            entry.path[len(voice_prefix) :].split("/", 1)[0]
            for entry in iso.entries
            if entry.is_directory and entry.path.startswith(voice_prefix)
        }
    )
    app_report = parse_app(
        app_data,
        family,
        app_entry.path.rsplit("/", 1)[-1],
    )
    if family == "X2E":
        app_report["x2j_family_rebase_projection"] = project_app_family_rebase(
            app_data,
            source_family=family,
            target_family="X2J",
        )
    app_report["loader_directory_record"] = {
        "fpass": {
            "record_offset": "0x00",
            "value": app_entry.path,
        },
        **app_report["loader_directory_record"],
    }
    configuration_prefix = f"ZZPROG/{family}/CNFTBL/"
    configuration_files = sorted(
        record["path"]
        for record in file_records
        if record["path"].startswith(configuration_prefix)
    )
    peripheral_payloads = analyze_peripheral_payloads(
        iso,
        family,
        files_by_path,
    )
    return {
        "family": family,
        "app": {
            "path": app_entry.path,
            "size_bytes": app_entry.size_bytes,
            "sha256": files_by_path[app_entry.path]["sha256"],
            **app_report,
        },
        "bot": {
            "path": bot_entry.path,
            "size_bytes": bot_entry.size_bytes,
            "sha256": files_by_path[bot_entry.path]["sha256"],
            **parse_bot(bot_data, family, bot_entry.path.rsplit("/", 1)[-1]),
        },
        "dsp": {
            "path": dsp_entry.path,
            "size_bytes": dsp_entry.size_bytes,
            "sha256": files_by_path[dsp_entry.path]["sha256"],
            **parse_dsp(dsp_data),
        },
        "zzattrib": {
            "path": attrib_entry.path,
            "size_bytes": len(attrib),
            "raw_hex": attrib.hex(),
            "little_endian_u16_words": list(struct.unpack("<4H", attrib)),
        },
        "language": {
            "version": langver_text,
            "voice_directories": voice_directories,
        },
        "configuration": {
            "package_path": f"ZZPROG/{family}/CNFTBL",
            "payload_file_count": len(configuration_files),
            "payload_files": configuration_files,
            "package_directory_empty": not configuration_files,
        },
        "peripheral_update": peripheral_payloads,
    }


def analyze_iso(image_id: str, path: Path) -> IsoAnalysis:
    image_identity = hash_file(path)
    with IsoImage(path) as iso:
        top_level = immediate_children(iso.entries, "")
        if top_level != EXPECTED_TOP_LEVEL:
            raise FirmwarePackageError(
                f"unexpected ISO top-level entries: {sorted(top_level)}"
            )
        families = tuple(sorted(immediate_children(iso.entries, "ZZPROG")))
        if families != EXPECTED_FAMILIES:
            raise FirmwarePackageError(f"unexpected package families: {families}")
        for family in families:
            children = immediate_children(iso.entries, f"ZZPROG/{family}")
            if children != EXPECTED_FAMILY_ENTRIES:
                raise FirmwarePackageError(
                    f"unexpected {family} component set: {sorted(children)}"
                )

        file_records = [
            iso.hash_entry(entry) for entry in iso.entries if not entry.is_directory
        ]
        files_by_path = {record["path"]: record for record in file_records}
        if len(files_by_path) != len(file_records):
            raise FirmwarePackageError("duplicate file path in ISO manifest")

        mmain_entry = next(
            entry for entry in iso.entries if entry.path == "MMAIN001.DAT"
        )
        mmain = parse_mmain(iso.read_file(mmain_entry))
        family_reports = [
            _analyze_iso_family(iso, family, file_records, files_by_path)
            for family in families
        ]
        empty_directories = [
            entry.path
            for entry in iso.entries
            if entry.is_directory
            and not any(
                not candidate.is_directory
                and candidate.path.startswith(f"{entry.path}/")
                for candidate in iso.entries
            )
        ]

        report = {
            "id": image_id,
            "image": image_identity,
            "filesystem": {
                "format": "ISO 9660",
                "system_id": iso.system_id,
                "volume_id": iso.volume_id,
                "application_id": iso.application_id,
                "logical_block_size": iso.logical_block_size,
                "volume_space_blocks": iso.volume_space_blocks,
                "declared_size_bytes": iso.declared_size_bytes,
                "trailing_bytes": {
                    "size_bytes": iso.trailing_size_bytes,
                    "sha256": iso.trailing_sha256,
                    "all_zero": iso.trailing_all_zero,
                },
                "descriptor_types": iso.descriptor_types,
                "supplementary_escape_sequences": iso.supplementary_escape_sequences,
                "el_torito_boot_record_present": 0 in iso.descriptor_types,
            },
            "inventory": {
                "directory_count": sum(entry.is_directory for entry in iso.entries),
                "file_count": len(file_records),
                "payload_size_bytes": sum(
                    record["size_bytes"] for record in file_records
                ),
                "component_counts": component_counts(file_records),
                "empty_directories": empty_directories,
                "files": file_records,
            },
            "mmain001": {
                "path": "MMAIN001.DAT",
                "sha256": files_by_path["MMAIN001.DAT"]["sha256"],
                "fields": mmain,
            },
            "families": family_reports,
            "family_invariants": family_invariants(files_by_path),
        }
        return IsoAnalysis(report, files_by_path)


def hash_zip_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict[str, Any]:
    try:
        with archive.open(info, "r") as stream:
            sha256, md5, size = hash_stream(stream, info.file_size)
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise FirmwarePackageError(
            f"cannot verify ZIP member {info.filename}: {error}"
        ) from error
    return {
        "path": info.filename,
        "size_bytes": size,
        "compressed_size_bytes": info.compress_size,
        "crc32": f"{info.CRC:08x}",
        "sha256": sha256,
        "md5": md5,
    }


def analyze_transport_zip(path: Path, nested_iso: Path) -> dict[str, Any]:
    identity = hash_file(path)
    try:
        with zipfile.ZipFile(path) as archive:
            infos = sorted(
                (info for info in archive.infolist() if not info.is_dir()),
                key=lambda item: item.filename.casefold(),
            )
            records = [hash_zip_member(archive, info) for info in infos]
            iso_records = [
                record for record in records if record["path"].lower().endswith(".iso")
            ]
            pdf_records = [
                record for record in records if record["path"].lower().endswith(".pdf")
            ]
            digest_infos = [
                info for info in infos if info.filename.lower().endswith(".md5")
            ]
            if len(iso_records) != 1 or len(pdf_records) != 1 or len(digest_infos) != 1:
                raise FirmwarePackageError(
                    "ZIP must contain one ISO, one PDF, and one MD5 file"
                )
            digest_data = archive.read(digest_infos[0])
    except (OSError, zipfile.BadZipFile) as error:
        raise FirmwarePackageError(f"cannot inspect ZIP {path}: {error}") from error
    match = re.fullmatch(rb"\s*([0-9A-Fa-f]{32})\s+([^\r\n]+)\s*", digest_data)
    if match is None:
        raise FirmwarePackageError("unrecognized embedded MD5 file")
    reported_md5 = match.group(1).decode("ascii").lower()
    reported_name = match.group(2).decode("ascii")
    nested_identity = hash_file(nested_iso)
    iso_record = iso_records[0]
    if iso_record["sha256"] != nested_identity["sha256"]:
        raise FirmwarePackageError("extracted nested ISO does not match the ZIP member")
    if reported_md5 != iso_record["md5"]:
        raise FirmwarePackageError("embedded MD5 does not match the nested ISO")
    return {
        "archive": identity,
        "members": records,
        "embedded_digest": {
            "algorithm": "MD5",
            "reported_filename": reported_name,
            "reported_digest": reported_md5,
            "matches_iso_member": True,
        },
        "nested_iso_local_copy": nested_identity,
        "nested_iso_matches_zip_member": True,
        "accompanying_pdf": pdf_records[0],
    }


def compare_iso_sets(left: IsoAnalysis, right: IsoAnalysis) -> dict[str, Any]:
    left_paths = set(left.files_by_path)
    right_paths = set(right.files_by_path)
    common = sorted(left_paths & right_paths, key=str.casefold)
    identical = [
        path
        for path in common
        if left.files_by_path[path]["sha256"] == right.files_by_path[path]["sha256"]
    ]
    identical_set = set(identical)
    differing = [path for path in common if path not in identical_set]

    def subtree_identical(fragment: str) -> bool:
        selected_left = {
            path: left.files_by_path[path]["sha256"]
            for path in left_paths
            if fragment in path
        }
        selected_right = {
            path: right.files_by_path[path]["sha256"]
            for path in right_paths
            if fragment in path
        }
        return selected_left == selected_right

    return {
        "left_id": left.report["id"],
        "right_id": right.report["id"],
        "common_file_count": len(common),
        "byte_identical_common_file_count": len(identical),
        "differing_common_paths": differing,
        "only_in_left": sorted(left_paths - right_paths, key=str.casefold),
        "only_in_right": sorted(right_paths - left_paths, key=str.casefold),
        "component_relations": {
            "mmain001_identical": (
                left.files_by_path["MMAIN001.DAT"]["sha256"]
                == right.files_by_path["MMAIN001.DAT"]["sha256"]
            ),
            "dsp_trees_identical": subtree_identical("/DSP/"),
            "ecu_trees_identical": subtree_identical("/ECU_UP/"),
            "peripheral_payloads_identical": all(
                left.files_by_path[path]["sha256"]
                == right.files_by_path[path]["sha256"]
                for family in EXPECTED_FAMILIES
                for path in (
                    f"ZZPROG/{family}/ECU_UP/SUB_CPU/VCAN_SUB.BIN",
                    f"ZZPROG/{family}/ECU_UP/DVD_MEC/DVDMEC00.BIN",
                    f"ZZPROG/{family}/ECU_UP/BTFW/BT_E0450",
                )
            ),
            "language_trees_identical": subtree_identical("/LANG/"),
            "splash_trees_identical": subtree_identical("/SKIN/SPLASH/"),
            "skin_image_trees_identical": subtree_identical("/SKIN/IMAGE/"),
        },
    }
