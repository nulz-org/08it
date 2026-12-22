"""Verify the 08IT loader service console in exact registered BOT images."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._bot_console_evidence.specs import (
    BAUD_RECORD_BYTES,
    BAUD_ROW_STATUS,
    BAUD_TABLE_ROWS,
    BAUD_TOLERANCE,
    CODE_REGIONS,
    COMMAND_NAME_MAX_BYTES,
    COMMAND_NAMES,
    COMMAND_RECORD_BYTES,
    COMMAND_TABLE_POINTER_SITE,
    COMMAND_TABLE_TERMINATOR,
    IMAGE_SECTIONS,
    INTERPRETATION_LIMITS,
    INVARIANT_COMMAND_HANDLERS,
    INVARIANT_LITERALS,
    INVARIANT_SECTIONS,
    LAYOUT_VARIANTS,
    LOADER_BUILD_STAMP_OFFSET,
    LOADER_BUILD_STAMP_SIZE,
    LOADER_RELEASE_OFFSET,
    LOADER_RELEASE_SIZE,
    LOADER_SOURCE_ID_OFFSET,
    LOADER_SOURCE_ID_SIZE,
    POINTER_TEXTS,
    PROM_BLOCK_RECORD_BYTES,
    PROM_BLOCK_ROWS,
    PROM_BLOCKS,
    SCHEMA_VERSION,
    SCIF_PERIPHERAL_CLOCK_HZ,
    VERSION_LOCAL_LITERAL_SITES,
    BotConsoleError,
    CodeRegionSpec,
    LayoutVariant,
    LiteralSpec,
    PointerTextSpec,
)
from tools._bot_console_evidence.verifiers import (
    baud_from_divider,
    closest_divider,
    hex32,
    read_command_table,
    read_fixed_text,
    read_text,
    read_u16,
    read_u32,
    select_variant,
    verify_baud_table,
    verify_code_regions,
    verify_command_registry,
    verify_console_binding,
    verify_invariant_literals,
    verify_loader_identity,
    verify_memory_commands,
    verify_pointer_texts,
    verify_prom_blocks,
    verify_scif_controller,
    verify_version_local_literals,
)
from tools.app_image import write_report
from tools.memgraph.model import (
    DEFAULT_REGISTRY,
    ROOT,
    FirmwareImage,
    GraphModelError,
    read_registry,
    verify_image,
)

__all__ = [
    "BAUD_RECORD_BYTES",
    "BAUD_ROW_STATUS",
    "BAUD_TABLE_ROWS",
    "BAUD_TOLERANCE",
    "CODE_REGIONS",
    "COMMAND_NAMES",
    "COMMAND_NAME_MAX_BYTES",
    "COMMAND_RECORD_BYTES",
    "COMMAND_TABLE_POINTER_SITE",
    "COMMAND_TABLE_TERMINATOR",
    "DEFAULT_REGISTRY",
    "IMAGE_SECTIONS",
    "INTERPRETATION_LIMITS",
    "INVARIANT_COMMAND_HANDLERS",
    "INVARIANT_LITERALS",
    "INVARIANT_SECTIONS",
    "LAYOUT_VARIANTS",
    "LOADER_BUILD_STAMP_OFFSET",
    "LOADER_BUILD_STAMP_SIZE",
    "LOADER_RELEASE_OFFSET",
    "LOADER_RELEASE_SIZE",
    "LOADER_SOURCE_ID_OFFSET",
    "LOADER_SOURCE_ID_SIZE",
    "POINTER_TEXTS",
    "PROM_BLOCKS",
    "PROM_BLOCK_RECORD_BYTES",
    "PROM_BLOCK_ROWS",
    "ROOT",
    "SCHEMA_VERSION",
    "SCIF_PERIPHERAL_CLOCK_HZ",
    "VERSION_LOCAL_LITERAL_SITES",
    "BotConsoleError",
    "CodeRegionSpec",
    "LayoutVariant",
    "LiteralSpec",
    "PointerTextSpec",
    "analyze_console_evidence",
    "analyze_image",
    "baud_from_divider",
    "closest_divider",
    "hex32",
    "main",
    "parse_args",
    "read_command_table",
    "read_fixed_text",
    "read_text",
    "read_u16",
    "read_u32",
    "select_images",
    "select_variant",
    "split_sections",
    "verify_baud_table",
    "verify_code_regions",
    "verify_command_registry",
    "verify_console_binding",
    "verify_invariant_literals",
    "verify_loader_identity",
    "verify_memory_commands",
    "verify_pointer_texts",
    "verify_prom_blocks",
    "verify_scif_controller",
    "verify_version_local_literals",
]


def analyze_image(image: FirmwareImage, *, root: Path = ROOT) -> dict[str, Any]:
    if image.component != "BOT":
        raise BotConsoleError(f"{image.id} is not a loader image")
    data = verify_image(image, root=root).read_bytes()
    identity = verify_loader_identity(data)
    if identity["release"] != image.release:
        raise BotConsoleError(
            f"{image.id} carries release {identity['release']}, "
            f"registered as {image.release}"
        )
    variant = select_variant(identity["release"])
    return {
        "input": {
            "image_id": image.id,
            "family": image.family,
            "component": image.component,
            "release": image.release,
            "path": image.local_path,
            "size_bytes": image.size_bytes,
            "sha256": image.sha256,
        },
        "loader_identity": identity,
        "layout_variant": {
            "id": variant.identifier,
            "releases": list(variant.releases),
        },
        "version_local_literals": verify_version_local_literals(data, variant),
        "referenced_texts": verify_pointer_texts(data),
        "command_registry": verify_command_registry(data, variant),
        "code_regions": verify_code_regions(data),
        "invariant_literals": verify_invariant_literals(data),
        "console_binding": verify_console_binding(data),
        "scif_controller": verify_scif_controller(data),
        "baud_table": verify_baud_table(data, variant),
        "memory_commands": verify_memory_commands(data),
        "prom_blocks": verify_prom_blocks(data, variant),
    }


def select_images(
    images: dict[str, FirmwareImage], image_ids: list[str]
) -> list[FirmwareImage]:
    if not image_ids:
        selected = [image for image in images.values() if image.component == "BOT"]
        if not selected:
            raise BotConsoleError("the registry holds no loader image")
        return selected
    selected = []
    for image_id in image_ids:
        if image_id not in images:
            raise BotConsoleError(f"{image_id} is not a registered firmware image")
        selected.append(images[image_id])
    return selected


def split_sections(
    analyses: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Separate the release-invariant sections from the per-image sections."""
    produced = {name for analysis in analyses for name in analysis}
    expected = set(INVARIANT_SECTIONS) | set(IMAGE_SECTIONS)
    if produced != expected:
        raise BotConsoleError(
            f"analysis sections {sorted(produced)} differ from {sorted(expected)}"
        )
    reference = analyses[0]
    for analysis in analyses[1:]:
        for name in INVARIANT_SECTIONS:
            if analysis[name] != reference[name]:
                raise BotConsoleError(
                    f"section {name} differs between "
                    f"{reference['input']['image_id']} and "
                    f"{analysis['input']['image_id']}"
                )
    invariants = {name: reference[name] for name in INVARIANT_SECTIONS}
    per_image = [
        {name: analysis[name] for name in IMAGE_SECTIONS} for analysis in analyses
    ]
    return invariants, per_image


def analyze_console_evidence(
    image_ids: list[str] | None = None,
    *,
    registry_path: Path = DEFAULT_REGISTRY,
    root: Path = ROOT,
) -> dict[str, Any]:
    images = read_registry(registry_path, root=root)
    selected = select_images(images, list(image_ids or ()))
    analyses = [analyze_image(image, root=root) for image in selected]
    invariants, per_image = split_sections(analyses)
    return {
        "schema_version": SCHEMA_VERSION,
        "images": per_image,
        "invariants": invariants,
        "interpretation_limits": list(INTERPRETATION_LIMITS),
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image_id",
        nargs="*",
        help="registered loader image identifiers (default: every BOT image)",
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY,
        help=f"firmware image registry (default: {DEFAULT_REGISTRY})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_console_evidence(args.image_id, registry_path=args.registry)
    except (BotConsoleError, GraphModelError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.output:
        write_report(args.output, report)
    else:
        json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
