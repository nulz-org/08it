"""APP family-path inventory, identity-consumer verification, and rebase projection."""

from __future__ import annotations

import hashlib
import json
import re
import struct
from typing import Any

from tools._firmware_package.constants import (
    APP_FAMILY_PATH_CATEGORY_PREFIXES,
    APP_FAMILY_PATH_MAXIMUM_SUFFIX_BYTES,
    APP_RUNTIME_BASE,
    OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES,
    OWNED_X2J_IDENTITY_CONSUMER_REFERENCE,
    X2E_IDENTITY_CONSUMER_CODE_HASHES,
    X2E_IDENTITY_REBASE_PROFILES,
    X2eRuntimeConsumerSpec,
)
from tools._firmware_package.iso import FirmwarePackageError, read_u32_at
from tools.app_update_path import end_around_word_sum, trailing_checksum_observation


def normalize_family_path(value: str, family: str) -> str:
    for _category, template in APP_FAMILY_PATH_CATEGORY_PREFIXES:
        prefix = template.format(family=family)
        if value == prefix or value.startswith(f"{prefix}/"):
            normalized_prefix = template.format(family="{family}")
            return f"{normalized_prefix}{value[len(prefix) :]}"
    raise FirmwarePackageError(f"path does not belong to family {family}: {value}")


def app_family_path_inventory(data: bytes, family: str) -> dict[str, Any]:
    if re.fullmatch(r"[A-Z0-9]{3}", family) is None:
        raise FirmwarePackageError(f"invalid APP family for path inventory: {family}")
    encoded_family = re.escape(family.encode("ascii"))
    pattern = re.compile(
        rb"/(?:(?:dev1|ZZPROG)/)?"
        + encoded_family
        + rb"(?:/[ -~]{0,"
        + str(APP_FAMILY_PATH_MAXIMUM_SUFFIX_BYTES).encode("ascii")
        + rb"})?\x00"
    )
    grouped: dict[str, list[int]] = {}
    for match in pattern.finditer(data):
        value = match.group()[:-1].decode("ascii")
        grouped.setdefault(value, []).append(match.start())

    records = []
    occurrence_category_counts: dict[str, int] = {}
    unique_category_counts: dict[str, int] = {}
    component_roots: set[str] = set()
    normalized_values: list[str] = []
    for value, offsets in sorted(grouped.items()):
        category = next(
            category
            for category, template in APP_FAMILY_PATH_CATEGORY_PREFIXES
            if value == template.format(family=family)
            or value.startswith(f"{template.format(family=family)}/")
        )
        prefix = next(
            template.format(family=family)
            for candidate, template in APP_FAMILY_PATH_CATEGORY_PREFIXES
            if candidate == category
        )
        remainder = value[len(prefix) :].lstrip("/")
        if remainder:
            component_roots.add(remainder.split("/", 1)[0])
        normalized = normalize_family_path(value, family)
        normalized_values.append(normalized)
        occurrence_category_counts[category] = occurrence_category_counts.get(
            category, 0
        ) + len(offsets)
        unique_category_counts[category] = unique_category_counts.get(category, 0) + 1
        records.append(
            {
                "value": value,
                "normalized_value": normalized,
                "category": category,
                "occurrence_count": len(offsets),
                "file_offsets": [f"0x{offset:08x}" for offset in offsets],
            }
        )

    normalized_serialization = "\n".join(sorted(normalized_values)).encode("ascii")
    return {
        "family": family,
        "occurrence_count": sum(len(offsets) for offsets in grouped.values()),
        "unique_path_count": len(grouped),
        "occurrence_category_counts": dict(sorted(occurrence_category_counts.items())),
        "unique_category_counts": dict(sorted(unique_category_counts.items())),
        "component_roots": sorted(component_roots),
        "normalized_unique_path_set_sha256": hashlib.sha256(
            normalized_serialization
        ).hexdigest(),
        "unique_paths": records,
    }


def printable_token_context(data: bytes, offset: int, size: int) -> str | None:
    if offset < 0 or offset + size > len(data):
        raise FirmwarePackageError("family token offset is outside APP input")
    left = offset
    while left > 0 and offset - left < 512 and 0x20 <= data[left - 1] <= 0x7E:
        left -= 1
    right = offset + size
    while (
        right < len(data)
        and right - (offset + size) < 512
        and 0x20 <= data[right] <= 0x7E
    ):
        right += 1
    if left == offset and right == offset + size:
        return None
    try:
        return data[left:right].decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError("family token context is not ASCII") from error


def _classify_family_token(
    data: bytes,
    offset: int,
    family: str,
    context: str | None,
    path_token_offsets: set[int],
) -> str:
    token = family.encode("ascii")
    if offset == 0x110:
        category = "header_family"
    elif offset in path_token_offsets:
        category = "family_bound_posix_path"
    elif context is not None and context.startswith(f"{family}\\"):
        category = "family_bound_backslash_path"
    elif context == family or (
        context is None and data[offset : offset + 4] == token + b"\x00"
    ):
        category = "bare_family"
    elif context is None:
        category = "binary_or_unresolved"
    elif "/SI/08/" in context:
        category = "source_or_diagnostic_path"
    elif len(context) <= 64 and re.fullmatch(
        rf"[0-9A-Z._-]*{re.escape(family)}[0-9A-Z._-]*",
        context,
    ):
        category = "identifier"
    else:
        category = "unresolved_printable"
    return category


def app_family_token_inventory(data: bytes, family: str) -> dict[str, Any]:
    if re.fullmatch(r"[A-Z0-9]{3}", family) is None:
        raise FirmwarePackageError(f"invalid APP family for token inventory: {family}")
    token = family.encode("ascii")
    path_inventory = app_family_path_inventory(data, family)
    path_token_offsets = {
        int(file_offset, 16) + record["value"].index(family)
        for record in path_inventory["unique_paths"]
        for file_offset in record["file_offsets"]
    }
    offsets = []
    cursor = 0
    while True:
        offset = data.find(token, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1

    records = []
    category_counts: dict[str, int] = {}
    for offset in offsets:
        context = printable_token_context(data, offset, len(token))
        category = _classify_family_token(
            data, offset, family, context, path_token_offsets
        )
        category_counts[category] = category_counts.get(category, 0) + 1
        records.append(
            {
                "file_offset": f"0x{offset:08x}",
                "category": category,
                "context": context,
            }
        )
    return {
        "family": family,
        "occurrence_count": len(records),
        "category_counts": dict(sorted(category_counts.items())),
        "records": records,
    }


def _verify_x2e_identity_consumer(
    data: bytes,
    spec: X2eRuntimeConsumerSpec,
    identifier_records: list[dict[str, Any]],
) -> dict[str, Any]:
    (
        identifier,
        code_offset,
        code_size,
        string_offset,
        pointer_offsets,
        copy_size,
    ) = spec
    code = data[code_offset : code_offset + code_size]
    expected_code_sha256 = X2E_IDENTITY_CONSUMER_CODE_HASHES[identifier]
    actual_code_sha256 = hashlib.sha256(code).hexdigest()
    if len(code) != code_size or actual_code_sha256 != expected_code_sha256:
        raise FirmwarePackageError(
            f"exact X2E APP identity consumer mismatch: {identifier}"
        )
    expected_pointer = APP_RUNTIME_BASE + string_offset
    pointer_records = []
    for pointer_offset in pointer_offsets:
        if pointer_offset + 4 > len(data):
            raise FirmwarePackageError("X2E APP identity pointer is outside input")
        actual_pointer = struct.unpack_from("<I", data, pointer_offset)[0]
        if actual_pointer != expected_pointer:
            raise FirmwarePackageError(
                f"X2E APP identity pointer mismatch: {identifier}"
            )
        pointer_records.append(
            {
                "file_offset": f"0x{pointer_offset:08x}",
                "value": f"0x{actual_pointer:08x}",
            }
        )
    matching_record = next(
        (
            record
            for record in identifier_records
            if int(record["file_offset"], 16) == string_offset
        ),
        None,
    )
    if matching_record is None:
        raise FirmwarePackageError(
            f"X2E APP identity consumer lacks identifier: {identifier}"
        )
    owned_reference = OWNED_X2J_IDENTITY_CONSUMER_REFERENCE["consumers"][identifier]
    return {
        "id": identifier,
        "operation": (
            "copy_full_eight_byte_version"
            if copy_size == 8
            else "copy_first_four_version_bytes_for_iap_accessory_info"
        ),
        "copy_size_bytes": copy_size,
        "code_file_offset": f"0x{code_offset:08x}",
        "code_size_bytes": code_size,
        "code_sha256": actual_code_sha256,
        "code_matches_owned_x2j_consumer": True,
        "owned_x2j_code_file_offset": f"0x{owned_reference['code_file_offset']:08x}",
        "identifier": matching_record,
        "pointer_literals": pointer_records,
    }


def verify_x2e_identity_rebase_contract(
    data: bytes,
    inventory: dict[str, Any],
) -> dict[str, Any] | None:
    digest = hashlib.sha256(data).hexdigest()
    profile = X2E_IDENTITY_REBASE_PROFILES.get(digest)
    if profile is None:
        return None
    identifier_records = [
        record for record in inventory["records"] if record["category"] == "identifier"
    ]
    identifier_offsets = tuple(
        int(record["file_offset"], 16) for record in identifier_records
    )
    if identifier_offsets != profile["identifier_offsets"]:
        raise FirmwarePackageError(
            "exact X2E APP identity offsets do not match profile"
        )
    if identifier_records[0]["context"] != profile["version"]:
        raise FirmwarePackageError(
            "exact X2E APP identity version does not match profile"
        )

    header_roles = {
        0x000000DC: "header_version_a_and_self_version_publisher",
        0x00000120: "header_build_identifier",
        0x00000160: "header_version_b_and_loader_release",
        0x000002EC: "header_composite_identifier",
    }
    header_records = []
    for record in identifier_records[:4]:
        offset = int(record["file_offset"], 16)
        if offset not in header_roles:
            raise FirmwarePackageError(
                "unexpected exact X2E APP header identity offset"
            )
        header_records.append({"role": header_roles[offset], **record})

    consumer_records = [
        _verify_x2e_identity_consumer(data, spec, identifier_records)
        for spec in profile["runtime_consumers"]
    ]
    return {
        "profiled_exact_input": True,
        "input_sha256": digest,
        "version": profile["version"],
        "identifier_count": len(identifier_records),
        "header_identifiers": header_records,
        "runtime_consumers": consumer_records,
        "owned_x2j_reference_app_sha256": OWNED_X2J_IDENTITY_CONSUMER_REFERENCE[
            "app_sha256"
        ],
        "shared_consumer_code_observation": (
            "Both exact X2E APP revisions and the owned X2J APP have byte-identical "
            "code for the two eight-byte subsystem version copies and the four-byte "
            "iAP accessory-information prefix copy. These consumers publish identity; "
            "they do not compare family or select hardware behavior."
        ),
    }


def verify_owned_x2j_additional_identity_semantics(
    data: bytes,
    identifier_records: list[dict[str, Any]],
) -> dict[str, Any]:
    digest = hashlib.sha256(data).hexdigest()
    expected_digest = OWNED_X2J_IDENTITY_CONSUMER_REFERENCE["app_sha256"]
    if digest != expected_digest:
        raise FirmwarePackageError("owned X2J identity semantics require the exact APP")

    records_by_offset = {
        int(record["file_offset"], 16): record for record in identifier_records
    }
    semantic_records: list[dict[str, Any]] = []
    for profile in OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES:
        identifier_offset = profile["identifier_file_offset"]
        identifier_record = records_by_offset.get(identifier_offset)
        if identifier_record is None:
            raise FirmwarePackageError(
                f"owned X2J APP lacks additional identity {profile['id']}"
            )
        if identifier_record["context"] != profile["identifier_value"]:
            raise FirmwarePackageError(
                f"owned X2J APP identity value mismatch: {profile['id']}"
            )

        code_offset = profile["code_file_offset"]
        code_size = profile["code_size_bytes"]
        code = data[code_offset : code_offset + code_size]
        code_digest = hashlib.sha256(code).hexdigest()
        if len(code) != code_size or code_digest != profile["code_sha256"]:
            raise FirmwarePackageError(
                f"owned X2J APP identity consumer mismatch: {profile['id']}"
            )

        expected_pointer = APP_RUNTIME_BASE + identifier_offset
        pointer_records = []
        for pointer_offset in profile["pointer_literal_offsets"]:
            actual_pointer = read_u32_at(
                data,
                pointer_offset,
                f"owned X2J identity pointer at 0x{pointer_offset:08x}",
            )
            if actual_pointer != expected_pointer:
                raise FirmwarePackageError(
                    f"owned X2J APP identity pointer mismatch: {profile['id']}"
                )
            pointer_records.append(
                {
                    "file_offset": f"0x{pointer_offset:08x}",
                    "value": f"0x{actual_pointer:08x}",
                }
            )

        semantic_records.append(
            {
                "id": profile["id"],
                "semantic_class": profile["semantic_class"],
                "identifier": identifier_record,
                "consumed_size_bytes": profile["consumed_size_bytes"],
                "consumer": {
                    "code_file_offset": f"0x{code_offset:08x}",
                    "runtime_address": f"0x{APP_RUNTIME_BASE + code_offset:08x}",
                    "code_size_bytes": code_size,
                    "code_sha256": code_digest,
                    "pointer_literals": pointer_records,
                },
                "direct_observation": profile["direct_observation"],
                "compatibility_boundary": profile["compatibility_boundary"],
            }
        )

    expected_offsets = {
        profile["identifier_file_offset"]
        for profile in OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES
    }
    classified_offsets = {
        int(record["identifier"]["file_offset"], 16) for record in semantic_records
    }
    if classified_offsets != expected_offsets:
        raise FirmwarePackageError(
            "owned X2J additional identity classification is incomplete"
        )
    return {
        "input_sha256": digest,
        "classified_identifier_count": len(semantic_records),
        "records": semantic_records,
        "summary": (
            "The five X2J identifiers without X2E counterparts resolve to one SRAM "
            "layout migration tag, one SRAM directory diagnostic label, one MUM release "
            "metadata copy, and two Bluetooth persistent-state schema tags. None of the "
            "five reviewed consumers selects APP family, vehicle hardware, or executable "
            "ABI. The SRAM and Bluetooth tags still define persistent-data migration "
            "contracts that must be preserved or deliberately reset."
        ),
    }


def project_app_family_rebase(
    data: bytes,
    source_family: str,
    target_family: str,
) -> dict[str, Any]:
    if source_family == target_family:
        raise FirmwarePackageError("APP family rebase requires distinct families")
    if len(source_family) != len(target_family):
        raise FirmwarePackageError(
            "APP family rebase requires equal-width family tokens"
        )
    source_token = source_family.encode("ascii")
    target_token = target_family.encode("ascii")
    inventory = app_family_token_inventory(data, source_family)
    replacement_categories = {
        "header_family",
        "family_bound_posix_path",
        "family_bound_backslash_path",
        "bare_family",
        "identifier",
    }
    unsupported_categories = {"binary_or_unresolved", "unresolved_printable"}
    unsupported = [
        record
        for record in inventory["records"]
        if record["category"] in unsupported_categories
    ]
    if unsupported:
        raise FirmwarePackageError(
            f"unresolved {source_family} family tokens prevent projected rebase"
        )
    replacements = [
        record
        for record in inventory["records"]
        if record["category"] in replacement_categories
    ]
    if not any(record["file_offset"] == "0x00000110" for record in replacements):
        raise FirmwarePackageError(
            "APP family projection lacks header family replacement"
        )

    identity_contract = verify_x2e_identity_rebase_contract(data, inventory)

    patched = bytearray(data)
    replacement_records = []
    for record in replacements:
        offset = int(record["file_offset"], 16)
        actual = bytes(patched[offset : offset + len(source_token)])
        if actual != source_token:
            raise FirmwarePackageError(
                f"APP family token mismatch at 0x{offset:08x}: {actual.hex()}"
            )
        patched[offset : offset + len(source_token)] = target_token
        replacement_records.append(
            {
                "file_offset": record["file_offset"],
                "category": record["category"],
                "context": record["context"],
                "expected_bytes": source_token.hex(),
                "modified_bytes": target_token.hex(),
            }
        )

    checksum_offset = len(patched) - 4
    original_checksum = bytes(patched[checksum_offset:])
    replacement_checksum = (-end_around_word_sum(bytes(patched[:-4]))) & 0xFFFFFFFF
    replacement_checksum_bytes = struct.pack("<I", replacement_checksum)
    patched[checksum_offset:] = replacement_checksum_bytes
    patched_bytes = bytes(patched)
    checksum = trailing_checksum_observation(patched_bytes)
    if not checksum["valid_as_complete_descriptor_region"]:
        raise FirmwarePackageError("projected APP family rebase checksum is invalid")

    residual = app_family_token_inventory(patched_bytes, source_family)
    residual_runtime = [
        record
        for record in residual["records"]
        if record["category"] in replacement_categories
    ]
    if residual_runtime:
        raise FirmwarePackageError("projected APP retains source-family runtime tokens")
    target_paths = app_family_path_inventory(patched_bytes, target_family)
    source_paths = app_family_path_inventory(data, source_family)
    if (
        target_paths["occurrence_count"] != source_paths["occurrence_count"]
        or target_paths["unique_path_count"] != source_paths["unique_path_count"]
    ):
        raise FirmwarePackageError("projected APP family path inventory changed shape")

    excluded_records = [
        record
        for record in inventory["records"]
        if record["category"] not in replacement_categories
    ]
    excluded_serialization = json.dumps(
        excluded_records,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "source_family": source_family,
        "target_family": target_family,
        "input_size_bytes": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "source_token_inventory": {
            "occurrence_count": inventory["occurrence_count"],
            "category_counts": inventory["category_counts"],
        },
        "family_token_replacement_count": len(replacement_records),
        "family_token_replacements": replacement_records,
        "identity_rebase_contract": identity_contract,
        "excluded_token_count": len(excluded_records),
        "excluded_token_categories": dict(
            sorted(
                {
                    category: sum(
                        record["category"] == category for record in excluded_records
                    )
                    for category in {record["category"] for record in excluded_records}
                }.items()
            )
        ),
        "excluded_token_records_sha256": hashlib.sha256(
            excluded_serialization
        ).hexdigest(),
        "checksum_patch": {
            "file_offset": f"0x{checksum_offset:08x}",
            "expected_bytes": original_checksum.hex(),
            "modified_bytes": replacement_checksum_bytes.hex(),
            "result": checksum,
        },
        "output_sha256": hashlib.sha256(patched_bytes).hexdigest(),
        "verification": {
            "source_runtime_token_count_after_rebase": len(residual_runtime),
            "source_diagnostic_token_count_after_rebase": residual[
                "category_counts"
            ].get("source_or_diagnostic_path", 0),
            "target_family_path_occurrence_count": target_paths["occurrence_count"],
            "target_family_unique_path_count": target_paths["unique_path_count"],
            "checksum_valid": True,
        },
        "boundary": (
            "This is an in-memory, same-width data-string and checksum projection. It "
            "does not modify executable instructions, emit a patched image, establish "
            "configuration or resource compatibility, or authorize hardware use. Header, "
            "version, build, runtime identity, and filesystem tokens use the target family; "
            "source and diagnostic paths retain the European build provenance."
        ),
    }
