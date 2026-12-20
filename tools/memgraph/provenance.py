#!/usr/bin/env python3
"""Read-only provenance summary, weakest-link, and reverse-impact CLI.

Operates directly on preflighted canonical sources without mutating Memgraph.

Usage:
  uv run python tools/memgraph/provenance.py summary x2j-app-x2j92044
  uv run python tools/memgraph/provenance.py weakest x2j-app-x2j92044 rel/register-can-0x59a/semantics
  uv run python tools/memgraph/provenance.py impact x2j-app-x2j92044 func/09208148/semantics
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.memgraph.model import (
    CONFIDENCE_RANK,
    DEFAULT_REGISTRY,
    Claim,
    GraphModelError,
    Projection,
    preflight,
)


def claim_index(projection: Projection) -> dict[str, Claim]:
    return {claim.id: claim for claim in projection.claims}


def claim_dependencies(claim: Claim) -> tuple[str, ...]:
    return tuple(token.value for token in claim.evidence if token.kind == "claim")


def summary_report(projection: Projection) -> dict[str, Any]:
    declared = Counter(claim.confidence for claim in projection.claims)
    effective = Counter(projection.effective_confidence.values())
    anchors = Counter(
        token.kind for claim in projection.claims for token in claim.evidence
    )
    return {
        "program_id": projection.image.id,
        "projection_sha256": projection.projection_sha256,
        "claims": len(projection.claims),
        "declared_confidence": dict(sorted(declared.items())),
        "effective_confidence": dict(sorted(effective.items())),
        "evidence_anchors": dict(sorted(anchors.items())),
    }


def weakest_path(projection: Projection, claim_id: str) -> dict[str, Any]:
    by_id = claim_index(projection)
    if claim_id not in by_id:
        raise GraphModelError(f"unknown claim id {claim_id!r}")

    def trace(current: str) -> tuple[int, list[str]]:
        claim = by_id[current]
        own_rank = CONFIDENCE_RANK[claim.confidence]
        best_rank = own_rank
        best_chain = [current]
        for dep in claim_dependencies(claim):
            dep_rank, dep_chain = trace(dep)
            if dep_rank < best_rank:
                best_rank = dep_rank
                best_chain = [current, *dep_chain]
        return best_rank, best_chain

    _rank, chain = trace(claim_id)
    leaf = by_id[chain[-1]]
    return {
        "program_id": projection.image.id,
        "claim_id": claim_id,
        "declared_confidence": by_id[claim_id].confidence,
        "effective_confidence": projection.effective_confidence[claim_id],
        "weakest_chain": chain,
        "weakest_claim": leaf.id,
        "weakest_evidence": [
            f"{token.kind}:{token.value}" for token in leaf.evidence
        ],
    }


def reverse_impact(projection: Projection, claim_id: str) -> dict[str, Any]:
    by_id = claim_index(projection)
    if claim_id not in by_id:
        raise GraphModelError(f"unknown claim id {claim_id!r}")
    dependents: dict[str, set[str]] = defaultdict(set)
    for claim in projection.claims:
        for dep in claim_dependencies(claim):
            dependents[dep].add(claim.id)

    visited: set[str] = set()
    stack = list(dependents.get(claim_id, ()))
    while stack:
        current = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        stack.extend(dependents.get(current, ()))

    direct = sorted(dependents.get(claim_id, ()))
    transitive = sorted(visited)
    return {
        "program_id": projection.image.id,
        "claim_id": claim_id,
        "direct_dependents": direct,
        "transitive_dependents": transitive,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY,
        help="tracked firmware-image registry",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("summary", help="summarize claim confidence and anchors")
    p_sum.add_argument("image_id")

    p_weak = sub.add_parser("weakest", help="trace the weakest dependency chain")
    p_weak.add_argument("image_id")
    p_weak.add_argument("claim_id")

    p_imp = sub.add_parser("impact", help="list direct and transitive dependents")
    p_imp.add_argument("image_id")
    p_imp.add_argument("claim_id")

    args = parser.parse_args(argv)
    try:
        projection = preflight(args.image_id, registry_path=args.registry)
        if args.command == "summary":
            result = summary_report(projection)
        elif args.command == "weakest":
            result = weakest_path(projection, args.claim_id)
        else:
            result = reverse_impact(projection, args.claim_id)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (GraphModelError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
