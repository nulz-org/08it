"""Preflight and reproducibly ingest one exact 08IT firmware image."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.memgraph.loader import DEFAULT_BOLT, GraphLoadError, load_projection
from tools.memgraph.model import (
    DEFAULT_PROJECTION_LOCKS,
    DEFAULT_REGISTRY,
    GraphModelError,
    preflight,
    validate_projection_lock,
)

if TYPE_CHECKING:
    from tools.memgraph.model import Projection


def summary(projection: Projection) -> dict[str, object]:
    image = projection.image
    export = projection.export
    return {
        "schema_version": 1,
        "program_id": image.id,
        "program_sha256": image.sha256,
        "projection_sha256": projection.projection_sha256,
        "inventory": {
            "functions": export.function_count,
            "calls": export.call_count,
            "xrefs": export.xref_count,
            "reviewed_functions": len(projection.reviewed_functions),
            "entities": len(projection.entities),
            "semantic_relationships": len(projection.relationships),
            "claims": len(projection.claims),
        },
        "export_sha256": export.file_sha256,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_id")
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY,
        help="tracked firmware-image registry",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="validate all inputs and print the projection summary without graph writes",
    )
    parser.add_argument(
        "--projection-locks",
        type=Path,
        default=DEFAULT_PROJECTION_LOCKS,
        help="tracked complete-projection lock registry",
    )
    parser.add_argument(
        "--candidate",
        action="store_true",
        help="allow an unlocked dry-run while preparing an intentional lock update",
    )
    parser.add_argument("--bolt", default=DEFAULT_BOLT)
    parser.add_argument("--batch-size", type=int, default=10000)
    parser.add_argument(
        "--no-auto-start",
        action="store_true",
        help="do not auto-start local Memgraph via Docker Compose before live ingestion",
    )
    parser.add_argument(
        "--idle-timeout",
        type=int,
        default=None,
        help="idle auto-stop timeout in seconds (0 disables the background watchdog)",
    )
    parser.add_argument(
        "--summary-output",
        type=Path,
        help="optional generated summary path; must not replace tracked sources",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.candidate and not args.dry_run:
        print("--candidate is allowed only with --dry-run", file=sys.stderr)
        return 1
    try:
        projection = preflight(args.image_id, registry_path=args.registry)
        if not args.candidate:
            validate_projection_lock(projection, args.projection_locks)
        report = summary(projection)
        encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
        print(encoded, end="")
        if args.summary_output:
            args.summary_output.parent.mkdir(parents=True, exist_ok=True)
            args.summary_output.write_text(encoded, encoding="utf-8")
        if not args.dry_run:
            counts = load_projection(
                projection,
                bolt=args.bolt,
                batch_size=args.batch_size,
                auto_start=False if args.no_auto_start else None,
                idle_timeout_sec=args.idle_timeout,
            )
            print("Live Memgraph audit: " + json.dumps(counts, sort_keys=True))
    except (GraphModelError, GraphLoadError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    else:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
