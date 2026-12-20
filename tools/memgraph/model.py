#!/usr/bin/env python3
"""Pure source, export, and provenance model for the 08IT graph projection."""

from __future__ import annotations

import csv
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import tomllib
from typing import Any, Iterable, Iterator


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTRY = ROOT / "defs" / "firmware-images.toml"
DEFAULT_PROJECTION_LOCKS = ROOT / "defs" / "projection-locks.toml"
SCHEMA_VERSION = 1

PROGRAM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]*$")
ADDR_RE = re.compile(r"^[0-9a-f]{8}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REGION_RE = re.compile(r"^([0-9a-f]{8})\+([1-9][0-9]*)@([0-9a-f]{64})$")
IMAGE_EVIDENCE_RE = re.compile(
    r"^([a-z0-9][a-z0-9._-]*)@([0-9a-f]{64})$"
)
REPORT_EVIDENCE_RE = re.compile(
    r"^([^#@]+)@([0-9a-f]{64})#(.*)$"
)

CONFIDENCE_LEVELS = ("pattern", "candidate", "code", "silicon")
CONFIDENCE_RANK = {
    value: index for index, value in enumerate(CONFIDENCE_LEVELS)
}

ENTITY_KINDS = frozenset(
    {
        "CanFrame",
        "CanSignal",
        "ConfigValue",
        "Feature",
        "MfdMetric",
        "MfdScreen",
        "PackagePath",
        "State",
        "StoragePath",
        "UpdateComponent",
        "UpdateStage",
        "UpdateTask",
    }
)
RELATIONSHIP_TYPES = frozenset(
    {
        "CREATES",
        "DECODES",
        "DISPATCHES",
        "ENABLES",
        "GATES",
        "INITIALIZES",
        "PERSISTS",
        "PROCESSES",
        "READS",
        "REGISTERS",
        "RENDERS",
        "SELECTS",
        "STORES",
        "SUPPLIES",
        "UPDATES",
        "USES",
    }
)
EVIDENCE_KINDS = frozenset(
    {"claim", "hardware", "image", "region", "report", "site", "spec"}
)

PROGRAM_EXPORT_FIELDS = [
    "program_name",
    "language_id",
    "compiler_spec_id",
    "image_base",
    "executable_sha256",
]
FUNCTION_EXPORT_FIELDS = ["addr", "name", "size", "is_thunk", "is_external"]
CALL_EXPORT_FIELDS = ["src", "dst"]
XREF_EXPORT_FIELDS = [
    "func_addr",
    "site_addr",
    "target_addr",
    "kind",
    "via_addr",
]
FUNCTION_SOURCE_FIELDS = [
    "addr",
    "name",
    "semantics",
    "contract",
    "confidence",
    "contract_confidence",
    "evidence",
    "contract_evidence",
]
ENTITY_SOURCE_FIELDS = [
    "kind",
    "key",
    "name",
    "numeric_value",
    "path",
    "semantics",
    "confidence",
    "evidence",
]
RELATIONSHIP_SOURCE_FIELDS = [
    "id",
    "src_kind",
    "src_key",
    "type",
    "dst_kind",
    "dst_key",
    "semantics",
    "confidence",
    "evidence",
]
BOOL_VALUES = frozenset({"true", "false"})
XREF_KINDS = frozenset({"D", "P", "R", "W"})


class GraphModelError(ValueError):
    """A source, export, identity, or provenance contract is invalid."""


@dataclass(frozen=True)
class FirmwareImage:
    id: str
    family: str
    component: str
    release: str
    role: str
    local_path: str
    size_bytes: int
    sha256: str
    byte_order: str
    runtime_base: int | None = None
    processor: str = ""
    compiler_spec: str = ""
    ghidra_project: str = ""
    ghidra_program: str = ""
    ghidra_export: str = ""
    definitions: str = ""

    @property
    def runtime_end(self) -> int | None:
        if self.runtime_base is None:
            return None
        return self.runtime_base + self.size_bytes

    def contains_address(self, address: int) -> bool:
        return (
            self.runtime_base is not None
            and self.runtime_base <= address < self.runtime_base + self.size_bytes
        )


@dataclass(frozen=True)
class EvidenceToken:
    kind: str
    value: str


@dataclass(frozen=True)
class Claim:
    id: str
    subject_kind: str
    subject_key: str
    property_name: str
    value: str
    confidence: str
    evidence: tuple[EvidenceToken, ...]
    source_path: str
    source_row: int
    object_kind: str = ""
    object_key: str = ""


@dataclass(frozen=True)
class ExportSummary:
    directory: Path
    identity: dict[str, str]
    functions: dict[str, dict[str, str]]
    function_count: int
    call_count: int
    xref_count: int
    file_sha256: dict[str, str]


@dataclass(frozen=True)
class Projection:
    image: FirmwareImage
    export: ExportSummary
    reviewed_functions: tuple[dict[str, str], ...]
    entities: tuple[dict[str, str], ...]
    relationships: tuple[dict[str, str], ...]
    claims: tuple[Claim, ...]
    effective_confidence: dict[str, str]
    projection_sha256: str


LOCAL_IMAGE_ROOTS = frozenset({"work", "artifacts"})


def _safe_repo_path(root: Path, value: str, context: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GraphModelError(f"{context}: path must be repository-relative: {value!r}")
    resolved_root = root.resolve()
    resolved = (root / candidate).resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise GraphModelError(f"{context}: path escapes repository: {value!r}")
    return resolved


def _safe_local_image_path(root: Path, value: str, context: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GraphModelError(f"{context}: path must be repository-relative: {value!r}")
    if not candidate.parts or candidate.parts[0] not in LOCAL_IMAGE_ROOTS:
        raise GraphModelError(
            f"{context}: local image path must live under work/ or artifacts/: {value!r}"
        )
    return (root / candidate).resolve()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise GraphModelError(f"cannot hash {path}: {error}") from error
    return digest.hexdigest()


def read_registry(
    path: Path = DEFAULT_REGISTRY, *, root: Path = ROOT
) -> dict[str, FirmwareImage]:
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GraphModelError(f"cannot read firmware registry {path}: {error}") from error
    if set(document) != {"schema_version", "image"}:
        raise GraphModelError(
            f"{path}: top-level keys must be schema_version and image"
        )
    if document["schema_version"] != SCHEMA_VERSION:
        raise GraphModelError(
            f"{path}: schema_version must be {SCHEMA_VERSION}"
        )
    rows = document["image"]
    if not isinstance(rows, list) or not rows:
        raise GraphModelError(f"{path}: image must be a nonempty table array")

    required = {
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
    optional = {
        "compiler_spec",
        "definitions",
        "ghidra_export",
        "ghidra_program",
        "ghidra_project",
        "processor",
        "runtime_base",
    }
    images: dict[str, FirmwareImage] = {}
    for index, row in enumerate(rows, 1):
        context = f"{path}: image[{index}]"
        if not isinstance(row, dict):
            raise GraphModelError(f"{context}: value must be a table")
        unknown = sorted(set(row) - required - optional)
        missing = sorted(required - set(row))
        if unknown or missing:
            raise GraphModelError(
                f"{context}: unknown={unknown}, missing={missing}"
            )
        image_id = row["id"]
        if not isinstance(image_id, str) or not PROGRAM_ID_RE.fullmatch(image_id):
            raise GraphModelError(f"{context}: invalid id {image_id!r}")
        if image_id in images:
            raise GraphModelError(f"{context}: duplicate id {image_id}")
        for field in ("family", "component", "release"):
            if not isinstance(row[field], str) or not row[field].strip():
                raise GraphModelError(f"{context}: {field} must be nonempty text")
        if row["role"] not in ("data", "executable"):
            raise GraphModelError(f"{context}: role must be data or executable")
        if row["byte_order"] not in ("big-endian", "little-endian", "opaque"):
            raise GraphModelError(f"{context}: invalid byte_order")
        if not isinstance(row["size_bytes"], int) or row["size_bytes"] <= 0:
            raise GraphModelError(f"{context}: size_bytes must be positive")
        if not isinstance(row["sha256"], str) or not SHA256_RE.fullmatch(
            row["sha256"]
        ):
            raise GraphModelError(f"{context}: invalid sha256")
        _safe_local_image_path(root, row["local_path"], context)

        kwargs = {field: row.get(field, "") for field in optional}
        runtime_base = row.get("runtime_base")
        if runtime_base is not None and (
            not isinstance(runtime_base, int)
            or runtime_base < 0
            or runtime_base > 0xFFFFFFFF
        ):
            raise GraphModelError(f"{context}: runtime_base is not a 32-bit integer")
        kwargs["runtime_base"] = runtime_base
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
            **kwargs,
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
                raise GraphModelError(
                    f"{context}: executable image lacks {absent}"
                )
            _safe_repo_path(root, image.ghidra_export, context)
            _safe_repo_path(root, image.definitions, context)
        images[image_id] = image
    return images


def verify_image(image: FirmwareImage, *, root: Path = ROOT) -> Path:
    path = _safe_local_image_path(root, image.local_path, f"image {image.id}")
    try:
        size = path.stat().st_size
    except OSError as error:
        raise GraphModelError(f"cannot stat image {path}: {error}") from error
    if size != image.size_bytes:
        raise GraphModelError(
            f"image {image.id} size is {size}, expected {image.size_bytes}"
        )
    digest = _sha256_file(path)
    if digest != image.sha256:
        raise GraphModelError(
            f"image {image.id} SHA-256 is {digest}, expected {image.sha256}"
        )
    return path


def _iter_csv(path: Path, fields: list[str]) -> Iterator[tuple[int, dict[str, str]]]:
    try:
        stream = path.open(newline="", encoding="utf-8")
    except OSError as error:
        raise GraphModelError(f"cannot read CSV {path}: {error}") from error
    with stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != fields:
            raise GraphModelError(
                f"{path}: header {reader.fieldnames}; expected {fields}"
            )
        for row_number, row in enumerate(reader, 2):
            if None in row or any(value is None for value in row.values()):
                raise GraphModelError(
                    f"{path}:{row_number}: field count differs from the header"
                )
            yield row_number, row


def _check_address(value: str, context: str) -> None:
    if not ADDR_RE.fullmatch(value):
        raise GraphModelError(
            f"{context}: address must be eight lowercase hexadecimal digits: {value!r}"
        )


def read_export(image: FirmwareImage, *, root: Path = ROOT) -> ExportSummary:
    directory = _safe_repo_path(root, image.ghidra_export, f"image {image.id}")
    paths = {
        name: directory / name
        for name in ("program.csv", "funcs.csv", "calls.csv", "xrefs.csv")
    }
    identity_rows = list(_iter_csv(paths["program.csv"], PROGRAM_EXPORT_FIELDS))
    if len(identity_rows) != 1:
        raise GraphModelError(f"{paths['program.csv']}: expected exactly one row")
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
    _check_address(identity["image_base"], f"{paths['program.csv']}:2")
    if mismatches:
        raise GraphModelError(
            f"{paths['program.csv']}: identity mismatch {mismatches}"
        )

    functions: dict[str, dict[str, str]] = {}
    for row_number, row in _iter_csv(paths["funcs.csv"], FUNCTION_EXPORT_FIELDS):
        context = f"{paths['funcs.csv']}:{row_number}"
        _check_address(row["addr"], context)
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

    call_count = 0
    seen_calls: set[tuple[str, str]] = set()
    for row_number, row in _iter_csv(paths["calls.csv"], CALL_EXPORT_FIELDS):
        context = f"{paths['calls.csv']}:{row_number}"
        for field in CALL_EXPORT_FIELDS:
            _check_address(row[field], context)
            if row[field] not in functions:
                raise GraphModelError(
                    f"{context}: {field}={row[field]} is absent from funcs.csv"
                )
        key = (row["src"], row["dst"])
        if key in seen_calls:
            raise GraphModelError(f"{context}: duplicate call {key}")
        seen_calls.add(key)
        call_count += 1

    xref_count = 0
    previous_xref: tuple[str, ...] | None = None
    for row_number, row in _iter_csv(paths["xrefs.csv"], XREF_EXPORT_FIELDS):
        context = f"{paths['xrefs.csv']}:{row_number}"
        for field in ("func_addr", "site_addr", "target_addr"):
            _check_address(row[field], context)
        if row["func_addr"] not in functions:
            raise GraphModelError(
                f"{context}: func_addr={row['func_addr']} is absent from funcs.csv"
            )
        if not image.contains_address(int(row["site_addr"], 16)):
            raise GraphModelError(f"{context}: site lies outside exact image mapping")
        if row["kind"] not in XREF_KINDS:
            raise GraphModelError(f"{context}: invalid xref kind {row['kind']!r}")
        if row["kind"] == "P":
            _check_address(row["via_addr"], context)
        elif row["via_addr"]:
            raise GraphModelError(f"{context}: direct xref has via_addr")
        key = tuple(row[field] for field in XREF_EXPORT_FIELDS)
        if previous_xref is not None and key <= previous_xref:
            raise GraphModelError(
                f"{context}: xrefs must be strictly ordered and unique"
            )
        previous_xref = key
        xref_count += 1

    file_sha256 = {name: _sha256_file(path) for name, path in paths.items()}
    return ExportSummary(
        directory=directory,
        identity=identity,
        functions=functions,
        function_count=len(functions),
        call_count=call_count,
        xref_count=xref_count,
        file_sha256=file_sha256,
    )


def parse_evidence(text: str, context: str) -> tuple[EvidenceToken, ...]:
    tokens: list[EvidenceToken] = []
    seen: set[EvidenceToken] = set()
    for raw in text.split(";"):
        raw = raw.strip()
        if not raw:
            continue
        if ":" not in raw:
            raise GraphModelError(f"{context}: evidence token has no kind: {raw!r}")
        kind, value = raw.split(":", 1)
        token = EvidenceToken(kind=kind, value=value.strip())
        if token.kind not in EVIDENCE_KINDS:
            raise GraphModelError(
                f"{context}: evidence kind {token.kind!r} is not supported"
            )
        if not token.value:
            raise GraphModelError(f"{context}: empty {token.kind} evidence")
        if token in seen:
            raise GraphModelError(f"{context}: duplicate evidence token {raw!r}")
        seen.add(token)
        tokens.append(token)
    if not tokens:
        raise GraphModelError(f"{context}: evidence is empty")
    return tuple(tokens)


def _json_pointer(document: Any, pointer: str, context: str) -> Any:
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise GraphModelError(f"{context}: JSON pointer must start with /")
    value = document
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        try:
            if isinstance(value, list):
                value = value[int(part)]
            elif isinstance(value, dict):
                value = value[part]
            else:
                raise KeyError(part)
        except (KeyError, IndexError, ValueError) as error:
            raise GraphModelError(
                f"{context}: JSON pointer component does not exist: {part!r}"
            ) from error
    return value


def _validate_evidence(
    claim: Claim,
    image: FirmwareImage,
    image_path: Path,
    *,
    root: Path,
    images: dict[str, FirmwareImage],
    report_cache: dict[Path, tuple[str, Any]],
    verified_images: set[str],
) -> tuple[int, tuple[str, ...]]:
    grounding_rank = -1
    dependencies: list[str] = []
    for token in claim.evidence:
        context = f"{claim.source_path}:{claim.source_row} {claim.id}"
        if token.kind == "site":
            _check_address(token.value, context)
            if not image.contains_address(int(token.value, 16)):
                raise GraphModelError(f"{context}: site lies outside image mapping")
            grounding_rank = max(grounding_rank, CONFIDENCE_RANK["code"])
        elif token.kind == "region":
            match = REGION_RE.fullmatch(token.value)
            if match is None:
                raise GraphModelError(f"{context}: invalid region evidence")
            address = int(match.group(1), 16)
            size = int(match.group(2))
            expected = match.group(3)
            if (
                not image.contains_address(address)
                or not image.contains_address(address + size - 1)
            ):
                raise GraphModelError(f"{context}: region lies outside image mapping")
            assert image.runtime_base is not None
            try:
                with image_path.open("rb") as stream:
                    stream.seek(address - image.runtime_base)
                    data = stream.read(size)
            except OSError as error:
                raise GraphModelError(f"{context}: cannot read region: {error}") from error
            actual = hashlib.sha256(data).hexdigest()
            if len(data) != size or actual != expected:
                raise GraphModelError(
                    f"{context}: region SHA-256 is {actual}, expected {expected}"
                )
            grounding_rank = max(grounding_rank, CONFIDENCE_RANK["code"])
        elif token.kind == "image":
            match = IMAGE_EVIDENCE_RE.fullmatch(token.value)
            if match is None:
                raise GraphModelError(f"{context}: invalid image evidence")
            image_id, expected = match.groups()
            try:
                evidence_image = images[image_id]
            except KeyError as error:
                raise GraphModelError(
                    f"{context}: unknown evidence image {image_id!r}"
                ) from error
            if evidence_image.sha256 != expected:
                raise GraphModelError(
                    f"{context}: image evidence SHA-256 is {expected}, "
                    f"registry has {evidence_image.sha256}"
                )
            if image_id not in verified_images:
                verify_image(evidence_image, root=root)
                verified_images.add(image_id)
            grounding_rank = max(
                grounding_rank, CONFIDENCE_RANK["candidate"]
            )
        elif token.kind == "report":
            match = REPORT_EVIDENCE_RE.fullmatch(token.value)
            if match is None:
                raise GraphModelError(
                    f"{context}: report evidence must bind path, SHA-256, "
                    "and JSON pointer"
                )
            relative, expected, pointer = match.groups()
            report_path = _safe_repo_path(root, relative, context)
            if report_path.suffix != ".json":
                raise GraphModelError(f"{context}: report must reference JSON")
            if report_path not in report_cache:
                try:
                    data = report_path.read_bytes()
                    actual = hashlib.sha256(data).hexdigest()
                    document = json.loads(data.decode("utf-8"))
                    report_cache[report_path] = (actual, document)
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise GraphModelError(
                        f"{context}: cannot read report {relative}: {error}"
                    ) from error
            actual, document = report_cache[report_path]
            if actual != expected:
                raise GraphModelError(
                    f"{context}: report SHA-256 is {actual}, expected {expected}"
                )
            _json_pointer(document, pointer, context)
        elif token.kind == "spec":
            relative, separator, heading = token.value.partition("#")
            spec_path = _safe_repo_path(root, relative, context)
            try:
                content = spec_path.read_text(encoding="utf-8")
            except OSError as error:
                raise GraphModelError(f"{context}: cannot read specification: {error}") from error
            if separator and not any(
                line.lstrip("#").strip() == heading
                for line in content.splitlines()
                if line.startswith("#")
            ):
                raise GraphModelError(
                    f"{context}: specification heading does not exist: {heading!r}"
                )
        elif token.kind == "hardware":
            grounding_rank = max(grounding_rank, CONFIDENCE_RANK["silicon"])
        elif token.kind == "claim":
            dependencies.append(token.value)
    return grounding_rank, tuple(dependencies)


def _confidence(value: str, context: str) -> str:
    if value not in CONFIDENCE_RANK:
        raise GraphModelError(
            f"{context}: confidence must be one of {CONFIDENCE_LEVELS}"
        )
    return value


def _read_reviewed_sources(
    image: FirmwareImage,
    export: ExportSummary,
    image_path: Path,
    *,
    root: Path,
    images: dict[str, FirmwareImage],
) -> tuple[
    tuple[dict[str, str], ...],
    tuple[dict[str, str], ...],
    tuple[dict[str, str], ...],
    tuple[Claim, ...],
    dict[str, str],
]:
    prefix = _safe_repo_path(root, image.definitions, f"image {image.id}")
    paths = {
        "functions": Path(f"{prefix}.functions.csv"),
        "entities": Path(f"{prefix}.entities.csv"),
        "relationships": Path(f"{prefix}.relationships.csv"),
    }
    claims: list[Claim] = []
    reviewed_functions: list[dict[str, str]] = []
    seen_function_addresses: set[str] = set()
    for row_number, row in _iter_csv(paths["functions"], FUNCTION_SOURCE_FIELDS):
        context = f"{paths['functions']}:{row_number}"
        _check_address(row["addr"], context)
        if row["addr"] in seen_function_addresses:
            raise GraphModelError(f"{context}: duplicate function {row['addr']}")
        seen_function_addresses.add(row["addr"])
        if row["addr"] not in export.functions:
            raise GraphModelError(
                f"{context}: reviewed function is absent from Ghidra export"
            )
        if not row["name"] or not row["semantics"]:
            raise GraphModelError(f"{context}: name and semantics are required")
        confidence = _confidence(row["confidence"], context)
        claims.append(
            Claim(
                id=f"func/{row['addr']}/semantics",
                subject_kind="Function",
                subject_key=row["addr"],
                property_name="semantics",
                value=row["semantics"],
                confidence=confidence,
                evidence=parse_evidence(row["evidence"], context),
                source_path=str(paths["functions"].relative_to(root.resolve())),
                source_row=row_number,
            )
        )
        if row["contract"]:
            contract_confidence = _confidence(row["contract_confidence"], context)
            claims.append(
                Claim(
                    id=f"func/{row['addr']}/contract",
                    subject_kind="Function",
                    subject_key=row["addr"],
                    property_name="contract",
                    value=row["contract"],
                    confidence=contract_confidence,
                    evidence=parse_evidence(row["contract_evidence"], context),
                    source_path=str(paths["functions"].relative_to(root.resolve())),
                    source_row=row_number,
                )
            )
        elif row["contract_confidence"] or row["contract_evidence"]:
            raise GraphModelError(
                f"{context}: empty contract has contract metadata"
            )
        reviewed_functions.append(row)

    entities: list[dict[str, str]] = []
    entity_keys: set[tuple[str, str]] = set()
    for row_number, row in _iter_csv(paths["entities"], ENTITY_SOURCE_FIELDS):
        context = f"{paths['entities']}:{row_number}"
        if row["kind"] not in ENTITY_KINDS:
            raise GraphModelError(f"{context}: unsupported entity kind {row['kind']!r}")
        if not KEY_RE.fullmatch(row["key"]):
            raise GraphModelError(f"{context}: invalid entity key {row['key']!r}")
        key = (row["kind"], row["key"])
        if key in entity_keys:
            raise GraphModelError(f"{context}: duplicate entity {key}")
        entity_keys.add(key)
        if not row["name"] or not row["semantics"]:
            raise GraphModelError(f"{context}: name and semantics are required")
        confidence = _confidence(row["confidence"], context)
        claims.append(
            Claim(
                id=f"entity/{row['kind']}/{row['key']}/semantics",
                subject_kind=row["kind"],
                subject_key=row["key"],
                property_name="semantics",
                value=row["semantics"],
                confidence=confidence,
                evidence=parse_evidence(row["evidence"], context),
                source_path=str(paths["entities"].relative_to(root.resolve())),
                source_row=row_number,
            )
        )
        entities.append(row)

    def endpoint_exists(kind: str, key: str) -> bool:
        if kind == "Function":
            return key in export.functions
        return (kind, key) in entity_keys

    relationships: list[dict[str, str]] = []
    relationship_ids: set[str] = set()
    for row_number, row in _iter_csv(
        paths["relationships"], RELATIONSHIP_SOURCE_FIELDS
    ):
        context = f"{paths['relationships']}:{row_number}"
        if not KEY_RE.fullmatch(row["id"]):
            raise GraphModelError(f"{context}: invalid relationship id")
        if row["id"] in relationship_ids:
            raise GraphModelError(f"{context}: duplicate relationship id")
        relationship_ids.add(row["id"])
        for side in ("src", "dst"):
            kind = row[f"{side}_kind"]
            key = row[f"{side}_key"]
            if kind != "Function" and kind not in ENTITY_KINDS:
                raise GraphModelError(f"{context}: invalid {side}_kind {kind!r}")
            if kind == "Function":
                _check_address(key, context)
            elif not KEY_RE.fullmatch(key):
                raise GraphModelError(f"{context}: invalid {side}_key {key!r}")
            if not endpoint_exists(kind, key):
                raise GraphModelError(
                    f"{context}: unresolved {side} endpoint {kind}:{key}"
                )
        if row["type"] not in RELATIONSHIP_TYPES:
            raise GraphModelError(
                f"{context}: unsupported relationship type {row['type']!r}"
            )
        if not row["semantics"]:
            raise GraphModelError(f"{context}: relationship semantics are required")
        confidence = _confidence(row["confidence"], context)
        claims.append(
            Claim(
                id=f"rel/{row['id']}/semantics",
                subject_kind=row["src_kind"],
                subject_key=row["src_key"],
                object_kind=row["dst_kind"],
                object_key=row["dst_key"],
                property_name=row["type"],
                value=row["semantics"],
                confidence=confidence,
                evidence=parse_evidence(row["evidence"], context),
                source_path=str(paths["relationships"].relative_to(root.resolve())),
                source_row=row_number,
            )
        )
        relationships.append(row)

    by_id: dict[str, Claim] = {}
    direct_ground: dict[str, int] = {}
    dependencies: dict[str, tuple[str, ...]] = {}
    report_cache: dict[Path, tuple[str, Any]] = {}
    verified_images = {image.id}
    for claim in claims:
        if claim.id in by_id:
            raise GraphModelError(f"duplicate claim id {claim.id}")
        by_id[claim.id] = claim
        ground, refs = _validate_evidence(
            claim,
            image,
            image_path,
            root=root,
            images=images,
            report_cache=report_cache,
            verified_images=verified_images,
        )
        direct_ground[claim.id] = ground
        dependencies[claim.id] = refs
    for claim_id, refs in dependencies.items():
        missing = sorted(ref for ref in refs if ref not in by_id)
        if missing:
            raise GraphModelError(f"{claim_id}: unresolved claim dependencies {missing}")

    effective: dict[str, int] = {}
    grounded: dict[str, int] = {}
    active: list[str] = []

    def resolve(claim_id: str) -> tuple[int, int]:
        if claim_id in effective:
            return effective[claim_id], grounded[claim_id]
        if claim_id in active:
            cycle = active[active.index(claim_id) :] + [claim_id]
            raise GraphModelError(
                "claim dependency cycle: " + " -> ".join(cycle)
            )
        active.append(claim_id)
        claim = by_id[claim_id]
        rank = CONFIDENCE_RANK[claim.confidence]
        ground = direct_ground[claim_id]
        for dependency in dependencies[claim_id]:
            dependency_rank, dependency_ground = resolve(dependency)
            rank = min(rank, dependency_rank)
            ground = max(ground, dependency_ground)
        active.pop()
        effective[claim_id] = rank
        grounded[claim_id] = ground
        return rank, ground

    for claim_id, claim in by_id.items():
        rank, ground = resolve(claim_id)
        declared = CONFIDENCE_RANK[claim.confidence]
        if rank < declared:
            raise GraphModelError(
                f"{claim_id}: effective confidence is "
                f"{CONFIDENCE_LEVELS[rank]}, below declared {claim.confidence}"
            )
        if declared >= CONFIDENCE_RANK["code"] and ground < CONFIDENCE_RANK["code"]:
            raise GraphModelError(f"{claim_id}: code claim has no machine grounding")
        if declared >= CONFIDENCE_RANK["silicon"] and ground < CONFIDENCE_RANK["silicon"]:
            raise GraphModelError(f"{claim_id}: silicon claim has no hardware grounding")

    return (
        tuple(reviewed_functions),
        tuple(entities),
        tuple(relationships),
        tuple(claims),
        {claim_id: CONFIDENCE_LEVELS[rank] for claim_id, rank in effective.items()},
    )


def _projection_digest(
    image: FirmwareImage,
    export: ExportSummary,
    functions: Iterable[dict[str, str]],
    entities: Iterable[dict[str, str]],
    relationships: Iterable[dict[str, str]],
    claims: Iterable[Claim],
    effective: dict[str, str],
) -> str:
    document = {
        "schema_version": SCHEMA_VERSION,
        "image": {
            key: value
            for key, value in image.__dict__.items()
            if key != "local_path"
        },
        "export": {
            "identity": export.identity,
            "counts": {
                "functions": export.function_count,
                "calls": export.call_count,
                "xrefs": export.xref_count,
            },
            "file_sha256": export.file_sha256,
        },
        "reviewed_functions": list(functions),
        "entities": list(entities),
        "relationships": list(relationships),
        "claims": [
            {
                **{
                    key: value
                    for key, value in claim.__dict__.items()
                    if key != "evidence"
                },
                "evidence": [token.__dict__ for token in claim.evidence],
                "effective_confidence": effective[claim.id],
            }
            for claim in claims
        ],
    }
    encoded = json.dumps(
        document, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def preflight(
    image_id: str,
    *,
    registry_path: Path = DEFAULT_REGISTRY,
    root: Path = ROOT,
) -> Projection:
    images = read_registry(registry_path, root=root)
    try:
        image = images[image_id]
    except KeyError as error:
        raise GraphModelError(f"unknown firmware image {image_id!r}") from error
    if image.role != "executable":
        raise GraphModelError(f"firmware image {image_id} is not executable")
    image_path = verify_image(image, root=root)
    export = read_export(image, root=root)
    functions, entities, relationships, claims, effective = _read_reviewed_sources(
        image, export, image_path, root=root, images=images
    )
    digest = _projection_digest(
        image,
        export,
        functions,
        entities,
        relationships,
        claims,
        effective,
    )
    return Projection(
        image=image,
        export=export,
        reviewed_functions=functions,
        entities=entities,
        relationships=relationships,
        claims=claims,
        effective_confidence=effective,
        projection_sha256=digest,
    )


def projection_lock_values(projection: Projection) -> dict[str, Any]:
    return {
        "program_id": projection.image.id,
        "program_sha256": projection.image.sha256,
        "function_count": projection.export.function_count,
        "call_count": projection.export.call_count,
        "xref_count": projection.export.xref_count,
        "reviewed_function_count": len(projection.reviewed_functions),
        "entity_count": len(projection.entities),
        "semantic_relationship_count": len(projection.relationships),
        "claim_count": len(projection.claims),
        "program_export_sha256": projection.export.file_sha256["program.csv"],
        "function_export_sha256": projection.export.file_sha256["funcs.csv"],
        "call_export_sha256": projection.export.file_sha256["calls.csv"],
        "xref_export_sha256": projection.export.file_sha256["xrefs.csv"],
        "projection_sha256": projection.projection_sha256,
    }


def validate_projection_lock(
    projection: Projection,
    path: Path = DEFAULT_PROJECTION_LOCKS,
) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GraphModelError(f"cannot read projection lock {path}: {error}") from error
    if set(document) != {"schema_version", "projection"}:
        raise GraphModelError(
            f"{path}: top-level keys must be schema_version and projection"
        )
    if document["schema_version"] != SCHEMA_VERSION:
        raise GraphModelError(
            f"{path}: schema_version must be {SCHEMA_VERSION}"
        )
    rows = document["projection"]
    if not isinstance(rows, list):
        raise GraphModelError(f"{path}: projection must be a table array")
    matches = [row for row in rows if row.get("program_id") == projection.image.id]
    if len(matches) != 1:
        raise GraphModelError(
            f"{path}: expected one lock for {projection.image.id}, found {len(matches)}"
        )
    row = matches[0]
    expected = projection_lock_values(projection)
    differences = {
        key: {"locked": row.get(key), "actual": value}
        for key, value in expected.items()
        if row.get(key) != value
    }
    if differences:
        raise GraphModelError(
            f"{path}: projection lock differs for {projection.image.id}: {differences}"
        )
    if not isinstance(row.get("ghidra_version"), str) or not row["ghidra_version"]:
        raise GraphModelError(f"{path}: ghidra_version must be nonempty")
    return row
