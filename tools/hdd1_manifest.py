"""Build a deterministic manifest for an extracted 08IT HDD1 filesystem."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = 1
HASH_CHUNK_SIZE = 1024 * 1024
EXCLUDED_COMPONENTS = frozenset(
    {
        ".DS_STORE",
        ".SPOTLIGHT-V100",
        ".TRASHES",
        ".FSEVENTSD",
        "SYSTEM VOLUME INFORMATION",
    }
)
EXCLUSION_RULES = (
    (
        "any path component named .DS_Store, .Spotlight-V100, .Trashes, "
        ".fseventsd, or System Volume Information"
    ),
    "any path component whose name starts with ~ENTR~",
)


class ManifestError(ValueError):
    """Raised when an input cannot produce a trustworthy manifest."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(HASH_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_excluded(relative_path: Path) -> bool:
    return any(
        component.upper() in EXCLUDED_COMPONENTS
        or component.upper().startswith("~ENTR~")
        for component in relative_path.parts
    )


def classify_path(relative_path: Path) -> str:
    path = relative_path.as_posix().upper()

    if path.startswith(("X2J/APP/", "X2J/DSP/")):
        return "code"
    if path.startswith("X2J/CNFTBL/"):
        return "config"
    if path.startswith("X2J/SKIN/"):
        return "resource"
    if path.startswith("X2J/LANG/VOICE/"):
        return "resource"
    if path == "X2J/LANG/LANGVER.DAT" or path in {
        "HDDHIST.TXT",
        "X2J/HDDHIST.TXT",
    }:
        return "metadata"

    raise ManifestError(f"unclassified in-scope path: {relative_path.as_posix()}")


def load_source_descriptor(path: Path) -> dict[str, Any]:
    try:
        descriptor = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ManifestError(f"cannot read source descriptor {path}: {error}") from error

    if descriptor.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError("unsupported source descriptor schema_version")

    image = descriptor.get("image")
    if not isinstance(image, dict):
        raise ManifestError("source descriptor is missing image metadata")

    image_hash = image.get("sha256")
    if not isinstance(image_hash, str) or len(image_hash) != 64:
        raise ManifestError(
            "source image sha256 must contain 64 hexadecimal characters"
        )
    try:
        bytes.fromhex(image_hash)
    except ValueError as error:
        raise ManifestError("source image sha256 is not hexadecimal") from error

    if not isinstance(image.get("size_bytes"), int) or image["size_bytes"] <= 0:
        raise ManifestError("source image size_bytes must be a positive integer")

    partitions = descriptor.get("partitions")
    if not isinstance(partitions, list) or not partitions:
        raise ManifestError("source descriptor is missing partition metadata")

    return descriptor


def select_partition(descriptor: dict[str, Any], partition_id: str) -> dict[str, Any]:
    matches = [
        partition
        for partition in descriptor["partitions"]
        if isinstance(partition, dict) and partition.get("id") == partition_id
    ]
    if len(matches) != 1:
        raise ManifestError(
            f"source descriptor must contain exactly one partition with id {partition_id!r}"
        )

    partition = matches[0]
    required_positive_integers = ("start_sector", "sector_count", "size_bytes")
    for field in required_positive_integers:
        if not isinstance(partition.get(field), int) or partition[field] <= 0:
            raise ManifestError(f"partition {partition_id!r} has invalid {field}")

    sector_size = descriptor["image"].get("sector_size_bytes")
    if not isinstance(sector_size, int) or sector_size <= 0:
        raise ManifestError("source image sector_size_bytes must be a positive integer")
    if partition["sector_count"] * sector_size != partition["size_bytes"]:
        raise ManifestError(
            f"partition {partition_id!r} size does not match its sectors"
        )

    partition_hash = partition.get("sha256")
    if not isinstance(partition_hash, str) or len(partition_hash) != 64:
        raise ManifestError(
            f"partition {partition_id!r} sha256 must contain 64 characters"
        )
    try:
        bytes.fromhex(partition_hash)
    except ValueError as error:
        raise ManifestError(
            f"partition {partition_id!r} sha256 is not hexadecimal"
        ) from error

    return partition


def iter_manifest_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current_root, directory_names, file_names in os.walk(root):
        current = Path(current_root)

        directory_names[:] = sorted(
            (
                name
                for name in directory_names
                if not is_excluded((current / name).relative_to(root))
            ),
            key=str.casefold,
        )

        for name in sorted(file_names, key=str.casefold):
            path = current / name
            relative_path = path.relative_to(root)
            if is_excluded(relative_path):
                continue
            if path.is_symlink():
                raise ManifestError(
                    f"symbolic links are not supported: {relative_path}"
                )
            if not path.is_file():
                raise ManifestError(f"unsupported filesystem entry: {relative_path}")
            files.append(relative_path)

    return sorted(files, key=lambda path: path.as_posix().casefold())


def build_manifest(
    root: Path,
    descriptor: dict[str, Any],
    partition_id: str = "hdd1",
) -> dict[str, Any]:
    if not root.is_dir():
        raise ManifestError(f"extraction root is not a directory: {root}")

    partition = select_partition(descriptor, partition_id)
    records: list[dict[str, Any]] = []
    for relative_path in iter_manifest_files(root):
        path = root / relative_path
        stat = path.stat()
        records.append(
            {
                "path": relative_path.as_posix(),
                "class": classify_path(relative_path),
                "size_bytes": stat.st_size,
                "modified_local": datetime.fromtimestamp(stat.st_mtime, tz=UTC)
                .astimezone()
                .replace(tzinfo=None)
                .isoformat(timespec="seconds"),
                "sha256": sha256_file(path),
            }
        )

    if not records:
        raise ManifestError("no in-scope files found")

    return {
        "schema_version": SCHEMA_VERSION,
        "source": {
            "image": {
                "sha256": descriptor["image"]["sha256"],
                "size_bytes": descriptor["image"]["size_bytes"],
            },
            "partition": partition,
        },
        "scope": {
            "filesystem": "FAT32",
            "timestamp_semantics": "local FAT timestamp without a timezone",
            "excluded": list(EXCLUSION_RULES),
        },
        "files": records,
    }


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    output = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as stream:
        temporary_path = Path(stream.name)
        stream.write(output)
    temporary_path.replace(path)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="extracted HDD1 filesystem root")
    parser.add_argument(
        "--source",
        type=Path,
        required=True,
        help="JSON source descriptor containing the verified image and partition",
    )
    parser.add_argument(
        "--partition",
        default="hdd1",
        help="partition id in the source descriptor (default: hdd1)",
    )
    parser.add_argument("--output", type=Path, help="manifest path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        descriptor = load_source_descriptor(args.source)
        manifest = build_manifest(args.root, descriptor, args.partition)
        if args.output:
            write_manifest(args.output, manifest)
        else:
            json.dump(manifest, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except ManifestError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
