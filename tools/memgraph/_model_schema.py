"""Schema constants, data structures, and CSV/path helpers for the Memgraph model."""

from __future__ import annotations

import csv
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTRY = ROOT / "defs" / "firmware-images.toml"
DEFAULT_PROJECTION_LOCKS = ROOT / "defs" / "projection-locks.toml"
SCHEMA_VERSION = 1

PROGRAM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]*$")
ADDR_RE = re.compile(r"^[0-9a-f]{8}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REGION_RE = re.compile(r"^([0-9a-f]{8})\+([1-9][0-9]*)@([0-9a-f]{64})$")
IMAGE_EVIDENCE_RE = re.compile(r"^([a-z0-9][a-z0-9._-]*)@([0-9a-f]{64})$")
REPORT_EVIDENCE_RE = re.compile(r"^([^#@]+)@([0-9a-f]{64})#(.*)$")

CONFIDENCE_LEVELS = ("pattern", "candidate", "code", "silicon")
CONFIDENCE_RANK = {value: index for index, value in enumerate(CONFIDENCE_LEVELS)}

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
LOCAL_IMAGE_ROOTS = frozenset({"work", "artifacts"})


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


def safe_repo_path(root: Path, value: str, context: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GraphModelError(f"{context}: path must be repository-relative: {value!r}")
    resolved_root = root.resolve()
    resolved = (root / candidate).resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise GraphModelError(f"{context}: path escapes repository: {value!r}")
    return resolved


def safe_local_image_path(root: Path, value: str, context: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GraphModelError(f"{context}: path must be repository-relative: {value!r}")
    if not candidate.parts or candidate.parts[0] not in LOCAL_IMAGE_ROOTS:
        raise GraphModelError(
            f"{context}: local image path must live under work/ or artifacts/: {value!r}"
        )
    return (root / candidate).resolve()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise GraphModelError(f"cannot hash {path}: {error}") from error
    return digest.hexdigest()


def iter_csv(path: Path, fields: list[str]) -> Iterator[tuple[int, dict[str, str]]]:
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
            typed_row = {str(key): str(val) for key, val in row.items()}
            yield row_number, typed_row


def check_address(value: str, context: str) -> None:
    if not ADDR_RE.fullmatch(value):
        raise GraphModelError(
            f"{context}: address must be eight lowercase hexadecimal digits: {value!r}"
        )


def check_confidence(value: str, context: str) -> str:
    if value not in CONFIDENCE_RANK:
        raise GraphModelError(
            f"{context}: confidence must be one of {CONFIDENCE_LEVELS}"
        )
    return value
