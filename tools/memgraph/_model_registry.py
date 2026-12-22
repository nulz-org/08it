"""Firmware registry and Ghidra CSV export validation for the Memgraph model."""

from __future__ import annotations

import tomllib
from typing import TYPE_CHECKING, Any

from tools.memgraph._model_schema import (
    BOOL_VALUES,
    CALL_EXPORT_FIELDS,
    DEFAULT_REGISTRY,
    FUNCTION_EXPORT_FIELDS,
    PROGRAM_EXPORT_FIELDS,
    PROGRAM_ID_RE,
    ROOT,
    SCHEMA_VERSION,
    SHA256_RE,
    XREF_EXPORT_FIELDS,
    XREF_KINDS,
    ExportSummary,
    FirmwareImage,
    GraphModelError,
    check_address,
    iter_csv,
    safe_local_image_path,
    safe_repo_path,
    sha256_file,
)

if TYPE_CHECKING:
    from pathlib import Path

_REQUIRED_IMAGE_FIELDS = frozenset(
    {
        "id",
        "family",
        "component",
        "release",
        "role",
        "local_path",
        "size_bytes",
        "sha256",
        "byte_order",
    }
)
_OPTIONAL_IMAGE_FIELDS = frozenset(
    {
        "compiler_spec",
        "definitions",
        "ghidra_export",
        "ghidra_program",
        "ghidra_project",
        "processor",
        "runtime_base",
    }
)


def _validate_image_row(
    row: object,
    *,
    context: str,
    root: Path,
    seen_ids: set[str],
) -> FirmwareImage:
    if not isinstance(row, dict):
        raise GraphModelError(f"{context}: value must be a table")
    unknown = sorted(set(row) - _REQUIRED_IMAGE_FIELDS - _OPTIONAL_IMAGE_FIELDS)
    missing = sorted(_REQUIRED_IMAGE_FIELDS - set(row))
    if unknown or missing:
        raise GraphModelError(f"{context}: unknown={unknown}, missing={missing}")
    image_id = row["id"]
    if not isinstance(image_id, str) or not PROGRAM_ID_RE.fullmatch(image_id):
        raise GraphModelError(f"{context}: invalid id {image_id!r}")
    if image_id in seen_ids:
        raise GraphModelError(f"{context}: duplicate id {image_id}")
    _validate_core_image_fields(row, context=context, root=root)
    return _build_firmware_image(row, image_id=image_id, context=context, root=root)


def _validate_core_image_fields(
    row: dict[str, Any], *, context: str, root: Path
) -> None:
    for field in ("family", "component", "release"):
        if not isinstance(row[field], str) or not row[field].strip():
            raise GraphModelError(f"{context}: {field} must be nonempty text")
    if row["role"] not in ("data", "executable"):
        raise GraphModelError(f"{context}: role must be data or executable")
    if row["byte_order"] not in ("big-endian", "little-endian", "opaque"):
        raise GraphModelError(f"{context}: invalid byte_order")
    if not isinstance(row["size_bytes"], int) or row["size_bytes"] <= 0:
        raise GraphModelError(f"{context}: size_bytes must be positive")
    if not isinstance(row["sha256"], str) or not SHA256_RE.fullmatch(row["sha256"]):
        raise GraphModelError(f"{context}: invalid sha256")
    safe_local_image_path(root, row["local_path"], context)


def _build_firmware_image(
    row: dict[str, Any],
    *,
    image_id: str,
    context: str,
    root: Path,
) -> FirmwareImage:
    runtime_base = row.get("runtime_base")
    if runtime_base is not None and (
        not isinstance(runtime_base, int)
        or runtime_base < 0
        or runtime_base > 0xFFFFFFFF
    ):
        raise GraphModelError(f"{context}: runtime_base is not a 32-bit integer")
    image = FirmwareImage(
        id=image_id,
        family=row["family"],
        component=row["component"],
        release=row["release"],
        role=row["role"],
        local_path=row["local_path"],
        size_bytes=row["size_bytes"],
        sha256=row["sha256"],
        byte_order=row["byte_order"],
        runtime_base=runtime_base,
        processor=row.get("processor", ""),
        compiler_spec=row.get("compiler_spec", ""),
        ghidra_project=row.get("ghidra_project", ""),
        ghidra_program=row.get("ghidra_program", ""),
        ghidra_export=row.get("ghidra_export", ""),
        definitions=row.get("definitions", ""),
    )
    if image.role == "executable":
        required_executable = {
            "runtime_base": image.runtime_base,
            "processor": image.processor,
            "compiler_spec": image.compiler_spec,
            "ghidra_project": image.ghidra_project,
            "ghidra_program": image.ghidra_program,
            "ghidra_export": image.ghidra_export,
            "definitions": image.definitions,
        }
        absent = sorted(
            key for key, value in required_executable.items() if value in (None, "")
        )
        if absent:
            raise GraphModelError(f"{context}: executable image lacks {absent}")
        safe_repo_path(root, image.ghidra_export, context)
        safe_repo_path(root, image.definitions, context)
    return image


def read_registry(
    path: Path = DEFAULT_REGISTRY, *, root: Path = ROOT
) -> dict[str, FirmwareImage]:
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GraphModelError(
            f"cannot read firmware registry {path}: {error}"
        ) from error
    if set(document) != {"schema_version", "image"}:
        raise GraphModelError(
            f"{path}: top-level keys must be schema_version and image"
        )
    if document["schema_version"] != SCHEMA_VERSION:
        raise GraphModelError(f"{path}: schema_version must be {SCHEMA_VERSION}")
    rows = document["image"]
    if not isinstance(rows, list) or not rows:
        raise GraphModelError(f"{path}: image must be a nonempty table array")

    images: dict[str, FirmwareImage] = {}
    seen_ids: set[str] = set()
    for index, row in enumerate(rows, 1):
        image = _validate_image_row(
            row, context=f"{path}: image[{index}]", root=root, seen_ids=seen_ids
        )
        seen_ids.add(image.id)
        images[image.id] = image
    return images


def verify_image(image: FirmwareImage, *, root: Path = ROOT) -> Path:
    path = safe_local_image_path(root, image.local_path, f"image {image.id}")
    try:
        size = path.stat().st_size
    except OSError as error:
        raise GraphModelError(f"cannot stat image {path}: {error}") from error
    if size != image.size_bytes:
        raise GraphModelError(
            f"image {image.id} size is {size}, expected {image.size_bytes}"
        )
    digest = sha256_file(path)
    if digest != image.sha256:
        raise GraphModelError(
            f"image {image.id} SHA-256 is {digest}, expected {image.sha256}"
        )
    return path


def _read_program_identity(path: Path, image: FirmwareImage) -> dict[str, str]:
    identity_rows = list(iter_csv(path, PROGRAM_EXPORT_FIELDS))
    if len(identity_rows) != 1:
        raise GraphModelError(f"{path}: expected exactly one row")
    identity = identity_rows[0][1]
    expected_identity = {
        "program_name": image.ghidra_program,
        "language_id": image.processor,
        "compiler_spec_id": image.compiler_spec,
        "executable_sha256": image.sha256,
    }
    mismatches = {
        key: (identity[key], expected)
        for key, expected in expected_identity.items()
        if identity[key] != expected
    }
    check_address(identity["image_base"], f"{path}:2")
    if mismatches:
        raise GraphModelError(f"{path}: identity mismatch {mismatches}")
    return identity


def _read_export_functions(
    path: Path, image: FirmwareImage
) -> dict[str, dict[str, str]]:
    functions: dict[str, dict[str, str]] = {}
    for row_number, row in iter_csv(path, FUNCTION_EXPORT_FIELDS):
        context = f"{path}:{row_number}"
        check_address(row["addr"], context)
        if row["addr"] in functions:
            raise GraphModelError(f"{context}: duplicate function {row['addr']}")
        if not row["size"].isdecimal() or int(row["size"]) <= 0:
            raise GraphModelError(f"{context}: size must be positive decimal")
        for field in ("is_thunk", "is_external"):
            if row[field] not in BOOL_VALUES:
                raise GraphModelError(f"{context}: invalid {field} {row[field]!r}")
        if not image.contains_address(int(row["addr"], 16)):
            raise GraphModelError(
                f"{context}: function lies outside exact image mapping"
            )
        functions[row["addr"]] = row
    return functions


def _count_export_calls(path: Path, functions: dict[str, dict[str, str]]) -> int:
    call_count = 0
    seen_calls: set[tuple[str, str]] = set()
    for row_number, row in iter_csv(path, CALL_EXPORT_FIELDS):
        context = f"{path}:{row_number}"
        for field in CALL_EXPORT_FIELDS:
            check_address(row[field], context)
            if row[field] not in functions:
                raise GraphModelError(
                    f"{context}: {field}={row[field]} is absent from funcs.csv"
                )
        key = (row["src"], row["dst"])
        if key in seen_calls:
            raise GraphModelError(f"{context}: duplicate call {key}")
        seen_calls.add(key)
        call_count += 1
    return call_count


def _count_export_xrefs(
    path: Path, image: FirmwareImage, functions: dict[str, dict[str, str]]
) -> int:
    xref_count = 0
    previous_xref: tuple[str, ...] | None = None
    for row_number, row in iter_csv(path, XREF_EXPORT_FIELDS):
        context = f"{path}:{row_number}"
        for field in ("func_addr", "site_addr", "target_addr"):
            check_address(row[field], context)
        if row["func_addr"] not in functions:
            raise GraphModelError(
                f"{context}: func_addr={row['func_addr']} is absent from funcs.csv"
            )
        if not image.contains_address(int(row["site_addr"], 16)):
            raise GraphModelError(f"{context}: site lies outside exact image mapping")
        if row["kind"] not in XREF_KINDS:
            raise GraphModelError(f"{context}: invalid xref kind {row['kind']!r}")
        if row["kind"] == "P":
            check_address(row["via_addr"], context)
        elif row["via_addr"]:
            raise GraphModelError(f"{context}: direct xref has via_addr")
        key = tuple(row[field] for field in XREF_EXPORT_FIELDS)
        if previous_xref is not None and key <= previous_xref:
            raise GraphModelError(
                f"{context}: xrefs must be strictly ordered and unique"
            )
        previous_xref = key
        xref_count += 1
    return xref_count


def read_export(image: FirmwareImage, *, root: Path = ROOT) -> ExportSummary:
    directory = safe_repo_path(root, image.ghidra_export, f"image {image.id}")
    paths = {
        name: directory / name
        for name in ("program.csv", "funcs.csv", "calls.csv", "xrefs.csv")
    }
    identity = _read_program_identity(paths["program.csv"], image)
    functions = _read_export_functions(paths["funcs.csv"], image)
    call_count = _count_export_calls(paths["calls.csv"], functions)
    xref_count = _count_export_xrefs(paths["xrefs.csv"], image, functions)
    file_sha256 = {name: sha256_file(path) for name, path in paths.items()}
    return ExportSummary(
        directory=directory,
        identity=identity,
        functions=functions,
        function_count=len(functions),
        call_count=call_count,
        xref_count=xref_count,
        file_sha256=file_sha256,
    )
