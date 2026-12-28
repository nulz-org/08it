"""Load one preflighted 08IT projection into a project-scoped Memgraph."""

from __future__ import annotations

import contextlib
import csv
import hashlib
from pathlib import Path
import sys
import time
from typing import TYPE_CHECKING, Any, LiteralString, cast

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.memgraph.lifecycle import (
    DEFAULT_BOLT,
    LifecycleConfig,
    LifecycleError,
    activity_lease,
    auto_start_enabled,
    ensure_running,
    is_managed_local_bolt,
    touch_last_used,
)
from tools.memgraph.model import (
    CALL_EXPORT_FIELDS,
    RELATIONSHIP_TYPES,
    XREF_EXPORT_FIELDS,
    Claim,
    GraphModelError,
    Projection,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from neo4j import Driver, Session

    Heartbeat = Callable[[], None]

_LOADER_HEARTBEAT_INTERVAL_SEC = 30.0


class GraphLoadError(RuntimeError):
    """A live graph write or post-load audit failed."""


def _batches(
    rows: Iterable[dict[str, Any]], size: int
) -> Iterator[list[dict[str, Any]]]:
    batch: list[dict[str, Any]] = []
    for row in rows:
        batch.append(row)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def _csv_rows(path: Path, fields: list[str]) -> Iterator[dict[str, str]]:
    try:
        stream = path.open(newline="", encoding="utf-8")
    except OSError as error:
        raise GraphLoadError(
            f"cannot read preflighted export {path}: {error}"
        ) from error
    with stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != fields:
            raise GraphLoadError(f"{path}: export header changed after preflight")
        for row in reader:
            if None in row or any(value is None for value in row.values()):
                raise GraphLoadError(f"{path}: export row changed after preflight")
            yield {str(key): str(value) for key, value in row.items()}


def _anchor_id(program_id: str, kind: str, value: str) -> str:
    digest = hashlib.sha256(f"{program_id}\0{kind}\0{value}".encode()).hexdigest()
    return f"anchor/{digest}"


def _node_key(kind: str, key: str) -> str:
    return f"{kind}:{key}"


def _claim_row(claim: Claim, projection: Projection) -> dict[str, Any]:
    return {
        "program_id": projection.image.id,
        "id": claim.id,
        "property_name": claim.property_name,
        "value": claim.value,
        "confidence": claim.confidence,
        "effective_confidence": projection.effective_confidence[claim.id],
        "source_path": claim.source_path,
        "source_row": claim.source_row,
        "subject_node_key": _node_key(claim.subject_kind, claim.subject_key),
        "object_node_key": (
            _node_key(claim.object_kind, claim.object_key) if claim.object_kind else ""
        ),
        "evidence": ";".join(f"{token.kind}:{token.value}" for token in claim.evidence),
    }


def _run_indexes(session: Session) -> None:
    statements: tuple[LiteralString, ...] = (
        "CREATE INDEX ON :Program(id)",
        "CREATE INDEX ON :SemanticNode(program_id)",
        "CREATE INDEX ON :SemanticNode(node_key)",
        "CREATE INDEX ON :SemanticNode(program_id, node_key)",
        "CREATE INDEX ON :Func(program_id, addr)",
        "CREATE INDEX ON :Address(program_id)",
        "CREATE INDEX ON :Address(addr)",
        "CREATE INDEX ON :Address(program_id, addr)",
        "CREATE INDEX ON :Claim(program_id)",
        "CREATE INDEX ON :Claim(id)",
        "CREATE INDEX ON :Claim(program_id, id)",
        "CREATE INDEX ON :EvidenceAnchor(program_id)",
        "CREATE INDEX ON :EvidenceAnchor(id)",
        "CREATE INDEX ON :EvidenceAnchor(program_id, id)",
    )
    for statement in statements:
        # Memgraph raises a database error when an identical index already exists.
        with contextlib.suppress(Exception):
            session.run(statement).consume()


def _load_structure(
    session: Session,
    projection: Projection,
    batch_size: int,
    *,
    heartbeat: Heartbeat | None = None,
) -> None:
    image = projection.image
    print("[1/6] Replace the program-owned graph scope", flush=True)
    session.run(
        """
        MATCH (n)
        WHERE n.program_id = $program_id AND
              (n:SemanticNode OR n:Address OR n:Claim OR n:EvidenceAnchor)
        DETACH DELETE n
        """,
        program_id=image.id,
    ).consume()
    session.run(
        """
        MERGE (p:Program {id:$id})
        SET p.family = $family,
            p.component = $component,
            p.release = $release,
            p.role = $role,
            p.size_bytes = $size_bytes,
            p.sha256 = $sha256,
            p.byte_order = $byte_order,
            p.runtime_base = $runtime_base,
            p.processor = $processor,
            p.compiler_spec = $compiler_spec,
            p.ghidra_program = $ghidra_program,
            p.projection_sha256 = $projection_sha256,
            p.export_program_sha256 = $export_program_sha256,
            p.export_funcs_sha256 = $export_funcs_sha256,
            p.export_calls_sha256 = $export_calls_sha256,
            p.export_xrefs_sha256 = $export_xrefs_sha256
        """,
        id=image.id,
        family=image.family,
        component=image.component,
        release=image.release,
        role=image.role,
        size_bytes=image.size_bytes,
        sha256=image.sha256,
        byte_order=image.byte_order,
        runtime_base=f"{image.runtime_base:08x}",
        processor=image.processor,
        compiler_spec=image.compiler_spec,
        ghidra_program=image.ghidra_program,
        projection_sha256=projection.projection_sha256,
        export_program_sha256=projection.export.file_sha256["program.csv"],
        export_funcs_sha256=projection.export.file_sha256["funcs.csv"],
        export_calls_sha256=projection.export.file_sha256["calls.csv"],
        export_xrefs_sha256=projection.export.file_sha256["xrefs.csv"],
    ).consume()

    reviewed = {row["addr"]: row for row in projection.reviewed_functions}
    function_rows = []
    for row in projection.export.functions.values():
        annotation = reviewed.get(row["addr"], {})
        function_rows.append(
            {
                "program_id": image.id,
                "addr": row["addr"],
                "node_key": _node_key("Function", row["addr"]),
                "ghidra_name": row["name"],
                "name": annotation.get("name", row["name"]),
                "size": int(row["size"]),
                "is_thunk": row["is_thunk"] == "true",
                "is_external": row["is_external"] == "true",
                "semantics": annotation.get("semantics", ""),
                "contract": annotation.get("contract", ""),
                "confidence": annotation.get("confidence", ""),
                "contract_confidence": annotation.get("contract_confidence", ""),
            }
        )
    print(
        f"[2/6] Load {projection.export.function_count} functions",
        flush=True,
    )
    for batch in _batches(function_rows, batch_size):
        session.run(
            """
            UNWIND $rows AS r
            CREATE (f:Func:SemanticNode {
                program_id:r.program_id,
                addr:r.addr,
                node_key:r.node_key,
                ghidra_name:r.ghidra_name,
                name:r.name,
                size:r.size,
                is_thunk:r.is_thunk,
                is_external:r.is_external,
                semantics:r.semantics,
                contract:r.contract,
                confidence:r.confidence,
                contract_confidence:r.contract_confidence
            })
            WITH f
            MATCH (p:Program {id:f.program_id})
            CREATE (p)-[:CONTAINS]->(f)
            """,
            rows=batch,
        ).consume()
        if heartbeat is not None:
            heartbeat()

    calls_path = projection.export.directory / "calls.csv"
    print(f"[3/6] Load {projection.export.call_count} call edges", flush=True)
    loaded_calls = 0
    for batch in _batches(_csv_rows(calls_path, CALL_EXPORT_FIELDS), batch_size):
        session.run(
            """
            UNWIND $rows AS r
            MATCH (a:Func {program_id:$program_id, addr:r.src})
            MATCH (b:Func {program_id:$program_id, addr:r.dst})
            CREATE (a)-[:CALLS]->(b)
            """,
            rows=batch,
            program_id=image.id,
        ).consume()
        if heartbeat is not None:
            heartbeat()
        loaded_calls += len(batch)
        if (
            loaded_calls % 100000 < len(batch)
            or loaded_calls == projection.export.call_count
        ):
            print(
                f"      calls {loaded_calls}/{projection.export.call_count}",
                flush=True,
            )

    assert image.runtime_base is not None
    runtime_end = image.runtime_base + image.size_bytes
    xrefs_path = projection.export.directory / "xrefs.csv"
    normalized_xrefs = (
        {
            **row,
            "program_id": image.id,
            "target_mapped": (
                image.runtime_base <= int(row["target_addr"], 16) < runtime_end
            ),
        }
        for row in _csv_rows(xrefs_path, XREF_EXPORT_FIELDS)
    )
    print(f"[4/6] Load {projection.export.xref_count} xref edges", flush=True)
    loaded_xrefs = 0
    for batch in _batches(normalized_xrefs, batch_size):
        session.run(
            """
            UNWIND $rows AS r
            MERGE (a:Address {program_id:r.program_id, addr:r.target_addr})
            ON CREATE SET a.mapped = r.target_mapped
            WITH r, a
            MATCH (f:Func {program_id:r.program_id, addr:r.func_addr})
            CREATE (f)-[:REFERENCES {
                site:r.site_addr,
                kind:r.kind,
                via_addr:r.via_addr
            }]->(a)
            """,
            rows=batch,
        ).consume()
        if heartbeat is not None:
            heartbeat()
        loaded_xrefs += len(batch)
        if (
            loaded_xrefs % 200000 < len(batch)
            or loaded_xrefs == projection.export.xref_count
        ):
            print(
                f"      xrefs {loaded_xrefs}/{projection.export.xref_count}",
                flush=True,
            )


def _load_entities_and_relationships(
    session: Session,
    projection: Projection,
    batch_size: int,
    *,
    heartbeat: Heartbeat | None = None,
) -> None:
    program_id = projection.image.id
    entity_rows = [
        {
            **row,
            "program_id": program_id,
            "node_key": _node_key(row["kind"], row["key"]),
        }
        for row in projection.entities
    ]
    for batch in _batches(entity_rows, batch_size):
        session.run(
            """
            UNWIND $rows AS r
            CREATE (e:Entity:SemanticNode {
                program_id:r.program_id,
                kind:r.kind,
                key:r.key,
                node_key:r.node_key,
                name:r.name,
                numeric_value:r.numeric_value,
                path:r.path,
                semantics:r.semantics,
                confidence:r.confidence
            })
            WITH e
            MATCH (p:Program {id:e.program_id})
            CREATE (p)-[:DECLARES]->(e)
            """,
            rows=batch,
        ).consume()
        if heartbeat is not None:
            heartbeat()

    by_type: dict[str, list[dict[str, str]]] = {}
    for row in projection.relationships:
        if row["type"] not in RELATIONSHIP_TYPES:
            raise GraphModelError(f"unvalidated relationship type {row['type']}")
        by_type.setdefault(row["type"], []).append(
            {
                **row,
                "program_id": program_id,
                "src_node_key": _node_key(row["src_kind"], row["src_key"]),
                "dst_node_key": _node_key(row["dst_kind"], row["dst_key"]),
                "claim_id": f"rel/{row['id']}/semantics",
            }
        )
    for relationship_type, rows in sorted(by_type.items()):
        rel_query = cast(
            "LiteralString",
            f"""
            UNWIND $rows AS r
            MATCH (a:SemanticNode {{program_id:r.program_id, node_key:r.src_node_key}})
            MATCH (b:SemanticNode {{program_id:r.program_id, node_key:r.dst_node_key}})
            CREATE (a)-[:{relationship_type} {{
                claim_id:r.claim_id,
                semantics:r.semantics,
                confidence:r.confidence
            }}]->(b)
            """,
        )
        for batch in _batches(rows, batch_size):
            session.run(rel_query, rows=batch).consume()
            if heartbeat is not None:
                heartbeat()


def _load_claims_and_anchors(
    session: Session,
    projection: Projection,
    batch_size: int,
    *,
    heartbeat: Heartbeat | None = None,
) -> None:
    beat: Heartbeat = (lambda: None) if heartbeat is None else heartbeat
    program_id = projection.image.id
    claim_rows = [_claim_row(claim, projection) for claim in projection.claims]
    for batch in _batches(claim_rows, batch_size):
        session.run(
            """
            UNWIND $rows AS r
            CREATE (c:Claim {
                program_id:r.program_id,
                id:r.id,
                property_name:r.property_name,
                value:r.value,
                confidence:r.confidence,
                effective_confidence:r.effective_confidence,
                source_path:r.source_path,
                source_row:r.source_row,
                evidence:r.evidence
            })
            WITH c, r
            MATCH (s:SemanticNode {
                program_id:r.program_id,
                node_key:r.subject_node_key
            })
            CREATE (c)-[:ASSERTS]->(s)
            """,
            rows=batch,
        ).consume()
        object_rows = [row for row in batch if row["object_node_key"]]
        if object_rows:
            session.run(
                """
                UNWIND $rows AS r
                MATCH (c:Claim {program_id:r.program_id, id:r.id})
                MATCH (o:SemanticNode {
                    program_id:r.program_id,
                    node_key:r.object_node_key
                })
                CREATE (c)-[:OBJECT]->(o)
                """,
                rows=object_rows,
            ).consume()
        beat()

    anchors: dict[str, dict[str, str]] = {}
    claim_anchors: list[dict[str, str]] = []
    claim_dependencies: list[dict[str, str]] = []
    for claim in projection.claims:
        for token in claim.evidence:
            if token.kind == "claim":
                claim_dependencies.append(
                    {
                        "program_id": program_id,
                        "source": claim.id,
                        "target": token.value,
                    }
                )
                continue
            anchor_id = _anchor_id(program_id, token.kind, token.value)
            anchors[anchor_id] = {
                "program_id": program_id,
                "id": anchor_id,
                "kind": token.kind,
                "value": token.value,
            }
            claim_anchors.append(
                {
                    "program_id": program_id,
                    "claim": claim.id,
                    "anchor": anchor_id,
                }
            )
    for batch in _batches(anchors.values(), batch_size):
        session.run(
            """
            UNWIND $rows AS r
            CREATE (:EvidenceAnchor {
                program_id:r.program_id,
                id:r.id,
                kind:r.kind,
                value:r.value
            })
            """,
            rows=batch,
        ).consume()
        beat()
    for batch in _batches(claim_anchors, batch_size):
        session.run(
            """
            UNWIND $rows AS r
            MATCH (c:Claim {program_id:r.program_id, id:r.claim})
            MATCH (a:EvidenceAnchor {program_id:r.program_id, id:r.anchor})
            CREATE (c)-[:RESTS_ON]->(a)
            """,
            rows=batch,
        ).consume()
        beat()
    for batch in _batches(claim_dependencies, batch_size):
        session.run(
            """
            UNWIND $rows AS r
            MATCH (a:Claim {program_id:r.program_id, id:r.source})
            MATCH (b:Claim {program_id:r.program_id, id:r.target})
            CREATE (a)-[:RESTS_ON]->(b)
            """,
            rows=batch,
        ).consume()
        beat()


def _load_semantics(
    session: Session,
    projection: Projection,
    batch_size: int,
    *,
    heartbeat: Heartbeat | None = None,
) -> None:
    print(
        f"[5/6] Load {len(projection.entities)} entities, "
        f"{len(projection.relationships)} relationships, and "
        f"{len(projection.claims)} claims",
        flush=True,
    )
    _load_entities_and_relationships(
        session, projection, batch_size, heartbeat=heartbeat
    )
    _load_claims_and_anchors(session, projection, batch_size, heartbeat=heartbeat)


def _single_count(session: Session, query: LiteralString, program_id: str) -> int:
    record = session.run(query, program_id=program_id).single()
    if record is None:
        raise GraphLoadError("Memgraph count query returned no row")
    return int(record["count"])


def audit_live_projection(session: Session, projection: Projection) -> dict[str, int]:
    program_id = projection.image.id
    print("[6/6] Audit live counts and projection identity", flush=True)
    expected = {
        "functions": projection.export.function_count,
        "calls": projection.export.call_count,
        "xrefs": projection.export.xref_count,
        "entities": len(projection.entities),
        "semantic_relationships": len(projection.relationships),
        "claims": len(projection.claims),
    }
    actual = {
        "functions": _single_count(
            session,
            "MATCH (n:Func {program_id:$program_id}) RETURN count(n) AS count",
            program_id,
        ),
        "calls": _single_count(
            session,
            "MATCH (:Func {program_id:$program_id})-[r:CALLS]->(:Func) "
            "RETURN count(r) AS count",
            program_id,
        ),
        "xrefs": _single_count(
            session,
            "MATCH (:Func {program_id:$program_id})-[r:REFERENCES]->(:Address) "
            "RETURN count(r) AS count",
            program_id,
        ),
        "entities": _single_count(
            session,
            "MATCH (n:Entity {program_id:$program_id}) RETURN count(n) AS count",
            program_id,
        ),
        "semantic_relationships": _single_count(
            session,
            "MATCH (:SemanticNode {program_id:$program_id})-[r]->(:SemanticNode) "
            "WHERE r.claim_id IS NOT NULL RETURN count(r) AS count",
            program_id,
        ),
        "claims": _single_count(
            session,
            "MATCH (n:Claim {program_id:$program_id}) RETURN count(n) AS count",
            program_id,
        ),
    }
    if actual != expected:
        raise GraphLoadError(
            f"live projection inventory differs: actual={actual}, expected={expected}"
        )
    record = session.run(
        "MATCH (p:Program {id:$program_id}) RETURN p.projection_sha256 AS digest",
        program_id=program_id,
    ).single()
    if record is None or record["digest"] != projection.projection_sha256:
        raise GraphLoadError("live Program projection digest differs from preflight")
    return actual


def _prepare_lifecycle(
    bolt: str,
    *,
    auto_start: bool | None,
    idle_timeout_sec: int | None,
) -> LifecycleConfig | None:
    if not is_managed_local_bolt(bolt):
        return None
    should_auto_start = auto_start_enabled() if auto_start is None else auto_start
    try:
        cfg = LifecycleConfig.from_env(bolt=bolt, idle_timeout_sec=idle_timeout_sec)
        if should_auto_start:
            ensure_running(cfg, source="loader")
    except LifecycleError as error:
        raise GraphLoadError(f"Memgraph auto-start failed: {error}") from error
    return cfg


def _make_heartbeat(
    lifecycle_cfg: LifecycleConfig | None,
) -> tuple[Heartbeat, Heartbeat]:
    last_heartbeat = [0.0]

    def _force_touch() -> None:
        if lifecycle_cfg is None:
            return
        last_heartbeat[0] = time.monotonic()
        with contextlib.suppress(LifecycleError, OSError):
            touch_last_used(lifecycle_cfg.state_dir, source="loader")

    def _throttled_touch() -> None:
        if lifecycle_cfg is None:
            return
        if time.monotonic() - last_heartbeat[0] < _LOADER_HEARTBEAT_INTERVAL_SEC:
            return
        _force_touch()

    return _force_touch, _throttled_touch


def load_projection(
    projection: Projection,
    *,
    bolt: str = DEFAULT_BOLT,
    batch_size: int = 10000,
    auto_start: bool | None = None,
    idle_timeout_sec: int | None = None,
) -> dict[str, int]:
    if batch_size <= 0:
        raise GraphLoadError("batch_size must be positive")
    try:
        from neo4j import GraphDatabase  # noqa: PLC0415
    except ImportError as error:
        raise GraphLoadError(
            "the neo4j Python driver is required for live ingestion"
        ) from error

    lifecycle_cfg = _prepare_lifecycle(
        bolt, auto_start=auto_start, idle_timeout_sec=idle_timeout_sec
    )
    force_touch, throttled_touch = _make_heartbeat(lifecycle_cfg)

    driver: Driver | None = None
    with contextlib.ExitStack() as stack:
        if lifecycle_cfg is not None:
            stack.enter_context(activity_lease(lifecycle_cfg.state_dir))
            force_touch()
        try:
            driver = GraphDatabase.driver(bolt, auth=("", ""))
            driver.verify_connectivity()
            with driver.session() as session:
                _run_indexes(session)
                _load_structure(
                    session, projection, batch_size, heartbeat=throttled_touch
                )
                _load_semantics(
                    session, projection, batch_size, heartbeat=throttled_touch
                )
                return audit_live_projection(session, projection)
        except Exception as error:
            if isinstance(error, (GraphLoadError, GraphModelError)):
                raise
            raise GraphLoadError(f"Memgraph ingestion failed: {error}") from error
        finally:
            if driver is not None:
                driver.close()
            force_touch()
