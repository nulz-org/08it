"""Projection digest, preflight assembly, and lock validation."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import tomllib
from typing import TYPE_CHECKING, Any

from tools.memgraph._model_evidence import read_reviewed_sources
from tools.memgraph._model_registry import read_export, read_registry, verify_image
from tools.memgraph._model_schema import (
    DEFAULT_PROJECTION_LOCKS,
    DEFAULT_REGISTRY,
    ROOT,
    SCHEMA_VERSION,
    Claim,
    ExportSummary,
    FirmwareImage,
    GraphModelError,
    Projection,
)

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path


@dataclass(frozen=True)
class _DigestInput:
    image: FirmwareImage
    export: ExportSummary
    functions: Iterable[dict[str, str]]
    entities: Iterable[dict[str, str]]
    relationships: Iterable[dict[str, str]]
    claims: Iterable[Claim]
    effective: dict[str, str]


def _projection_digest(data: _DigestInput) -> str:
    document = {
        "schema_version": SCHEMA_VERSION,
        "image": {
            key: value
            for key, value in data.image.__dict__.items()
            if key != "local_path"
        },
        "export": {
            "identity": data.export.identity,
            "counts": {
                "functions": data.export.function_count,
                "calls": data.export.call_count,
                "xrefs": data.export.xref_count,
            },
            "file_sha256": data.export.file_sha256,
        },
        "reviewed_functions": list(data.functions),
        "entities": list(data.entities),
        "relationships": list(data.relationships),
        "claims": [
            {
                **{
                    key: value
                    for key, value in claim.__dict__.items()
                    if key != "evidence"
                },
                "evidence": [token.__dict__ for token in claim.evidence],
                "effective_confidence": data.effective[claim.id],
            }
            for claim in data.claims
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
    functions, entities, relationships, claims, effective = read_reviewed_sources(
        image, export, image_path, root=root, images=images
    )
    digest = _projection_digest(
        _DigestInput(
            image=image,
            export=export,
            functions=functions,
            entities=entities,
            relationships=relationships,
            claims=claims,
            effective=effective,
        )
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
        raise GraphModelError(f"{path}: schema_version must be {SCHEMA_VERSION}")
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
