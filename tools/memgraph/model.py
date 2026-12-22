"""Pure source, export, and provenance model for the 08IT graph projection."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.memgraph._model_evidence import parse_evidence  # noqa: E402
from tools.memgraph._model_projection import (  # noqa: E402
    preflight,
    projection_lock_values,
    validate_projection_lock,
)
from tools.memgraph._model_registry import (  # noqa: E402
    read_export,
    read_registry,
    verify_image,
)
from tools.memgraph._model_schema import (  # noqa: E402
    ADDR_RE,
    BOOL_VALUES,
    CALL_EXPORT_FIELDS,
    CONFIDENCE_LEVELS,
    CONFIDENCE_RANK,
    DEFAULT_PROJECTION_LOCKS,
    DEFAULT_REGISTRY,
    ENTITY_KINDS,
    ENTITY_SOURCE_FIELDS,
    EVIDENCE_KINDS,
    FUNCTION_EXPORT_FIELDS,
    FUNCTION_SOURCE_FIELDS,
    IMAGE_EVIDENCE_RE,
    KEY_RE,
    LOCAL_IMAGE_ROOTS,
    PROGRAM_EXPORT_FIELDS,
    PROGRAM_ID_RE,
    REGION_RE,
    RELATIONSHIP_SOURCE_FIELDS,
    RELATIONSHIP_TYPES,
    REPORT_EVIDENCE_RE,
    SCHEMA_VERSION,
    SHA256_RE,
    XREF_EXPORT_FIELDS,
    XREF_KINDS,
    Claim,
    EvidenceToken,
    ExportSummary,
    FirmwareImage,
    GraphModelError,
    Projection,
)

__all__ = [
    "ADDR_RE",
    "BOOL_VALUES",
    "CALL_EXPORT_FIELDS",
    "CONFIDENCE_LEVELS",
    "CONFIDENCE_RANK",
    "DEFAULT_PROJECTION_LOCKS",
    "DEFAULT_REGISTRY",
    "ENTITY_KINDS",
    "ENTITY_SOURCE_FIELDS",
    "EVIDENCE_KINDS",
    "FUNCTION_EXPORT_FIELDS",
    "FUNCTION_SOURCE_FIELDS",
    "IMAGE_EVIDENCE_RE",
    "KEY_RE",
    "LOCAL_IMAGE_ROOTS",
    "PROGRAM_EXPORT_FIELDS",
    "PROGRAM_ID_RE",
    "REGION_RE",
    "RELATIONSHIP_SOURCE_FIELDS",
    "RELATIONSHIP_TYPES",
    "REPORT_EVIDENCE_RE",
    "ROOT",
    "SCHEMA_VERSION",
    "SHA256_RE",
    "XREF_EXPORT_FIELDS",
    "XREF_KINDS",
    "Claim",
    "EvidenceToken",
    "ExportSummary",
    "FirmwareImage",
    "GraphModelError",
    "Projection",
    "parse_evidence",
    "preflight",
    "projection_lock_values",
    "read_export",
    "read_registry",
    "validate_projection_lock",
    "verify_image",
]
