"""Evidence parsing, provenance verification, and reviewed CSV loading."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path

from tools.memgraph._model_registry import verify_image
from tools.memgraph._model_schema import (
    CONFIDENCE_LEVELS,
    CONFIDENCE_RANK,
    ENTITY_KINDS,
    ENTITY_SOURCE_FIELDS,
    EVIDENCE_KINDS,
    FUNCTION_SOURCE_FIELDS,
    IMAGE_EVIDENCE_RE,
    KEY_RE,
    REGION_RE,
    RELATIONSHIP_SOURCE_FIELDS,
    RELATIONSHIP_TYPES,
    REPORT_EVIDENCE_RE,
    Claim,
    EvidenceToken,
    ExportSummary,
    FirmwareImage,
    GraphModelError,
    check_address,
    check_confidence,
    iter_csv,
    safe_repo_path,
)


def parse_evidence(text: str, context: str) -> tuple[EvidenceToken, ...]:
    tokens: list[EvidenceToken] = []
    seen: set[EvidenceToken] = set()
    for part in text.split(";"):
        raw = part.strip()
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


def _json_pointer(document: object, pointer: str, context: str) -> object:
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise GraphModelError(f"{context}: JSON pointer must start with /")
    value: object = document
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            try:
                value = value[int(part)]
            except (IndexError, ValueError) as error:
                raise GraphModelError(
                    f"{context}: JSON pointer component does not exist: {part!r}"
                ) from error
        elif isinstance(value, dict):
            if part not in value:
                raise GraphModelError(
                    f"{context}: JSON pointer component does not exist: {part!r}"
                )
            value = value[part]
        else:
            raise GraphModelError(
                f"{context}: JSON pointer component does not exist: {part!r}"
            )
    return value


@dataclass
class _EvidenceState:
    image: FirmwareImage
    image_path: Path
    root: Path
    images: dict[str, FirmwareImage]
    report_cache: dict[Path, tuple[str, object]] = field(default_factory=dict)
    verified_images: set[str] = field(default_factory=set)


def _validate_region_token(value: str, context: str, state: _EvidenceState) -> int:
    match = REGION_RE.fullmatch(value)
    if match is None:
        raise GraphModelError(f"{context}: invalid region evidence")
    address = int(match.group(1), 16)
    size = int(match.group(2))
    expected = match.group(3)
    if not state.image.contains_address(address) or not state.image.contains_address(
        address + size - 1
    ):
        raise GraphModelError(f"{context}: region lies outside image mapping")
    assert state.image.runtime_base is not None
    try:
        with state.image_path.open("rb") as stream:
            stream.seek(address - state.image.runtime_base)
            data = stream.read(size)
    except OSError as error:
        raise GraphModelError(f"{context}: cannot read region: {error}") from error
    actual = hashlib.sha256(data).hexdigest()
    if len(data) != size or actual != expected:
        raise GraphModelError(
            f"{context}: region SHA-256 is {actual}, expected {expected}"
        )
    return CONFIDENCE_RANK["code"]


def _validate_image_token(value: str, context: str, state: _EvidenceState) -> int:
    match = IMAGE_EVIDENCE_RE.fullmatch(value)
    if match is None:
        raise GraphModelError(f"{context}: invalid image evidence")
    image_id, expected = match.groups()
    try:
        evidence_image = state.images[image_id]
    except KeyError as error:
        raise GraphModelError(
            f"{context}: unknown evidence image {image_id!r}"
        ) from error
    if evidence_image.sha256 != expected:
        raise GraphModelError(
            f"{context}: image evidence SHA-256 is {expected}, "
            f"registry has {evidence_image.sha256}"
        )
    if image_id not in state.verified_images:
        verify_image(evidence_image, root=state.root)
        state.verified_images.add(image_id)
    return CONFIDENCE_RANK["candidate"]


def _validate_report_token(value: str, context: str, state: _EvidenceState) -> None:
    match = REPORT_EVIDENCE_RE.fullmatch(value)
    if match is None:
        raise GraphModelError(
            f"{context}: report evidence must bind path, SHA-256, and JSON pointer"
        )
    relative, expected, pointer = match.groups()
    report_path = safe_repo_path(state.root, relative, context)
    if report_path.suffix != ".json":
        raise GraphModelError(f"{context}: report must reference JSON")
    if report_path not in state.report_cache:
        try:
            data = report_path.read_bytes()
            actual = hashlib.sha256(data).hexdigest()
            document: object = json.loads(data.decode("utf-8"))
            state.report_cache[report_path] = (actual, document)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise GraphModelError(
                f"{context}: cannot read report {relative}: {error}"
            ) from error
    actual, document = state.report_cache[report_path]
    if actual != expected:
        raise GraphModelError(
            f"{context}: report SHA-256 is {actual}, expected {expected}"
        )
    _json_pointer(document, pointer, context)


def _validate_spec_token(value: str, context: str, state: _EvidenceState) -> None:
    relative, separator, heading = value.partition("#")
    spec_path = safe_repo_path(state.root, relative, context)
    try:
        content = spec_path.read_text(encoding="utf-8")
    except OSError as error:
        raise GraphModelError(
            f"{context}: cannot read specification: {error}"
        ) from error
    if separator and not any(
        line.lstrip("#").strip() == heading
        for line in content.splitlines()
        if line.startswith("#")
    ):
        raise GraphModelError(
            f"{context}: specification heading does not exist: {heading!r}"
        )


def _validate_evidence(
    claim: Claim,
    state: _EvidenceState,
) -> tuple[int, tuple[str, ...]]:
    grounding_rank = -1
    dependencies: list[str] = []
    context = f"{claim.source_path}:{claim.source_row} {claim.id}"
    for token in claim.evidence:
        if token.kind == "site":
            check_address(token.value, context)
            if not state.image.contains_address(int(token.value, 16)):
                raise GraphModelError(f"{context}: site lies outside image mapping")
            grounding_rank = max(grounding_rank, CONFIDENCE_RANK["code"])
        elif token.kind == "region":
            rank = _validate_region_token(token.value, context, state)
            grounding_rank = max(grounding_rank, rank)
        elif token.kind == "image":
            rank = _validate_image_token(token.value, context, state)
            grounding_rank = max(grounding_rank, rank)
        elif token.kind == "report":
            _validate_report_token(token.value, context, state)
        elif token.kind == "spec":
            _validate_spec_token(token.value, context, state)
        elif token.kind == "hardware":
            grounding_rank = max(grounding_rank, CONFIDENCE_RANK["silicon"])
        elif token.kind == "claim":
            dependencies.append(token.value)
    return grounding_rank, tuple(dependencies)


def _load_reviewed_functions(
    path: Path,
    export: ExportSummary,
    root: Path,
) -> tuple[list[dict[str, str]], list[Claim]]:
    reviewed_functions: list[dict[str, str]] = []
    claims: list[Claim] = []
    seen_addresses: set[str] = set()
    rel_source = str(path.relative_to(root.resolve()))
    for row_number, row in iter_csv(path, FUNCTION_SOURCE_FIELDS):
        context = f"{path}:{row_number}"
        check_address(row["addr"], context)
        if row["addr"] in seen_addresses:
            raise GraphModelError(f"{context}: duplicate function {row['addr']}")
        seen_addresses.add(row["addr"])
        if row["addr"] not in export.functions:
            raise GraphModelError(
                f"{context}: reviewed function is absent from Ghidra export"
            )
        if not row["name"] or not row["semantics"]:
            raise GraphModelError(f"{context}: name and semantics are required")
        claims.append(
            Claim(
                id=f"func/{row['addr']}/semantics",
                subject_kind="Function",
                subject_key=row["addr"],
                property_name="semantics",
                value=row["semantics"],
                confidence=check_confidence(row["confidence"], context),
                evidence=parse_evidence(row["evidence"], context),
                source_path=rel_source,
                source_row=row_number,
            )
        )
        if row["contract"]:
            claims.append(
                Claim(
                    id=f"func/{row['addr']}/contract",
                    subject_kind="Function",
                    subject_key=row["addr"],
                    property_name="contract",
                    value=row["contract"],
                    confidence=check_confidence(row["contract_confidence"], context),
                    evidence=parse_evidence(row["contract_evidence"], context),
                    source_path=rel_source,
                    source_row=row_number,
                )
            )
        elif row["contract_confidence"] or row["contract_evidence"]:
            raise GraphModelError(f"{context}: empty contract has contract metadata")
        reviewed_functions.append(row)
    return reviewed_functions, claims


def _load_reviewed_entities(
    path: Path,
    root: Path,
) -> tuple[list[dict[str, str]], set[tuple[str, str]], list[Claim]]:
    entities: list[dict[str, str]] = []
    entity_keys: set[tuple[str, str]] = set()
    claims: list[Claim] = []
    rel_source = str(path.relative_to(root.resolve()))
    for row_number, row in iter_csv(path, ENTITY_SOURCE_FIELDS):
        context = f"{path}:{row_number}"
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
        claims.append(
            Claim(
                id=f"entity/{row['kind']}/{row['key']}/semantics",
                subject_kind=row["kind"],
                subject_key=row["key"],
                property_name="semantics",
                value=row["semantics"],
                confidence=check_confidence(row["confidence"], context),
                evidence=parse_evidence(row["evidence"], context),
                source_path=rel_source,
                source_row=row_number,
            )
        )
        entities.append(row)
    return entities, entity_keys, claims


def _validate_relationship_endpoint(
    row: dict[str, str],
    side: str,
    *,
    context: str,
    export: ExportSummary,
    entity_keys: set[tuple[str, str]],
) -> None:
    kind = row[f"{side}_kind"]
    key = row[f"{side}_key"]
    if kind != "Function" and kind not in ENTITY_KINDS:
        raise GraphModelError(f"{context}: invalid {side}_kind {kind!r}")
    if kind == "Function":
        check_address(key, context)
        exists = key in export.functions
    else:
        if not KEY_RE.fullmatch(key):
            raise GraphModelError(f"{context}: invalid {side}_key {key!r}")
        exists = (kind, key) in entity_keys
    if not exists:
        raise GraphModelError(f"{context}: unresolved {side} endpoint {kind}:{key}")


def _load_reviewed_relationships(
    path: Path,
    export: ExportSummary,
    entity_keys: set[tuple[str, str]],
    root: Path,
) -> tuple[list[dict[str, str]], list[Claim]]:
    relationships: list[dict[str, str]] = []
    relationship_ids: set[str] = set()
    claims: list[Claim] = []
    rel_source = str(path.relative_to(root.resolve()))
    for row_number, row in iter_csv(path, RELATIONSHIP_SOURCE_FIELDS):
        context = f"{path}:{row_number}"
        if not KEY_RE.fullmatch(row["id"]):
            raise GraphModelError(f"{context}: invalid relationship id")
        if row["id"] in relationship_ids:
            raise GraphModelError(f"{context}: duplicate relationship id")
        relationship_ids.add(row["id"])
        for side in ("src", "dst"):
            _validate_relationship_endpoint(
                row, side, context=context, export=export, entity_keys=entity_keys
            )
        if row["type"] not in RELATIONSHIP_TYPES:
            raise GraphModelError(
                f"{context}: unsupported relationship type {row['type']!r}"
            )
        if not row["semantics"]:
            raise GraphModelError(f"{context}: relationship semantics are required")
        claims.append(
            Claim(
                id=f"rel/{row['id']}/semantics",
                subject_kind=row["src_kind"],
                subject_key=row["src_key"],
                object_kind=row["dst_kind"],
                object_key=row["dst_key"],
                property_name=row["type"],
                value=row["semantics"],
                confidence=check_confidence(row["confidence"], context),
                evidence=parse_evidence(row["evidence"], context),
                source_path=rel_source,
                source_row=row_number,
            )
        )
        relationships.append(row)
    return relationships, claims


def _index_claim_dependencies(
    claims: list[Claim],
    state: _EvidenceState,
) -> tuple[dict[str, Claim], dict[str, int], dict[str, tuple[str, ...]]]:
    by_id: dict[str, Claim] = {}
    direct_ground: dict[str, int] = {}
    dependencies: dict[str, tuple[str, ...]] = {}
    for claim in claims:
        if claim.id in by_id:
            raise GraphModelError(f"duplicate claim id {claim.id}")
        by_id[claim.id] = claim
        ground, refs = _validate_evidence(claim, state)
        direct_ground[claim.id] = ground
        dependencies[claim.id] = refs

    for claim_id, refs in dependencies.items():
        missing = sorted(ref for ref in refs if ref not in by_id)
        if missing:
            raise GraphModelError(
                f"{claim_id}: unresolved claim dependencies {missing}"
            )
    return by_id, direct_ground, dependencies


def _resolve_claim_confidence(
    claims: list[Claim],
    state: _EvidenceState,
) -> dict[str, str]:
    by_id, direct_ground, dependencies = _index_claim_dependencies(claims, state)
    effective: dict[str, int] = {}
    grounded: dict[str, int] = {}
    active: list[str] = []

    def resolve(claim_id: str) -> tuple[int, int]:
        if claim_id in effective:
            return effective[claim_id], grounded[claim_id]
        if claim_id in active:
            cycle = [*active[active.index(claim_id) :], claim_id]
            raise GraphModelError("claim dependency cycle: " + " -> ".join(cycle))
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
        if (
            declared >= CONFIDENCE_RANK["silicon"]
            and ground < CONFIDENCE_RANK["silicon"]
        ):
            raise GraphModelError(
                f"{claim_id}: silicon claim has no hardware grounding"
            )

    return {claim_id: CONFIDENCE_LEVELS[rank] for claim_id, rank in effective.items()}


def read_reviewed_sources(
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
    prefix = safe_repo_path(root, image.definitions, f"image {image.id}")
    reviewed_functions, func_claims = _load_reviewed_functions(
        Path(f"{prefix}.functions.csv"), export, root
    )
    entities, entity_keys, entity_claims = _load_reviewed_entities(
        Path(f"{prefix}.entities.csv"), root
    )
    relationships, rel_claims = _load_reviewed_relationships(
        Path(f"{prefix}.relationships.csv"), export, entity_keys, root
    )
    claims = [*func_claims, *entity_claims, *rel_claims]
    state = _EvidenceState(
        image=image,
        image_path=image_path,
        root=root,
        images=images,
        verified_images={image.id},
    )
    effective = _resolve_claim_confidence(claims, state)
    return (
        tuple(reviewed_functions),
        tuple(entities),
        tuple(relationships),
        tuple(claims),
        effective,
    )
