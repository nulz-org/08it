"""Extract CRC-verified embedded PNG resources from a verified HDD1 tree."""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import hashlib
import html
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from typing import TYPE_CHECKING, Any
import zlib

if TYPE_CHECKING:
    from collections.abc import Iterable

SCHEMA_VERSION = 1
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
DEFAULT_GALLERY_PAGE_SIZE = 500
PNG_COLOR_TYPES = {
    0: "grayscale",
    2: "truecolor",
    3: "indexed",
    4: "grayscale-alpha",
    6: "truecolor-alpha",
}
VALID_BIT_DEPTHS = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}


class GraphicsExtractionError(ValueError):
    """Raised when graphics cannot be extracted without losing provenance."""


@dataclass(frozen=True)
class PngResource:
    offset: int
    size_bytes: int
    width: int
    height: int
    bit_depth: int
    color_type: int
    chunk_count: int
    data: bytes


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_hdd1_manifest(path: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise GraphicsExtractionError(
            f"cannot read HDD1 manifest {path}: {error}"
        ) from error

    if manifest.get("schema_version") != 1:
        raise GraphicsExtractionError("unsupported HDD1 manifest schema_version")
    if not isinstance(manifest.get("source"), dict):
        raise GraphicsExtractionError("HDD1 manifest is missing source metadata")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise GraphicsExtractionError("HDD1 manifest contains no file records")
    return manifest


def manifest_relative_path(value: object) -> Path:
    if not isinstance(value, str) or not value:
        raise GraphicsExtractionError("manifest file path must be a non-empty string")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise GraphicsExtractionError(f"unsafe manifest file path: {value!r}")
    return path


def verified_file_data(root: Path, record: dict[str, Any]) -> tuple[Path, bytes]:
    relative_path = manifest_relative_path(record.get("path"))
    expected_size = record.get("size_bytes")
    expected_hash = record.get("sha256")
    if not isinstance(expected_size, int) or expected_size < 0:
        raise GraphicsExtractionError(
            f"manifest has invalid size for {relative_path.as_posix()}"
        )
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        raise GraphicsExtractionError(
            f"manifest has invalid sha256 for {relative_path.as_posix()}"
        )
    try:
        bytes.fromhex(expected_hash)
    except ValueError as error:
        raise GraphicsExtractionError(
            f"manifest has non-hexadecimal sha256 for {relative_path.as_posix()}"
        ) from error

    root_resolved = root.resolve(strict=True)
    path = root / relative_path
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root_resolved)
    except (OSError, ValueError) as error:
        raise GraphicsExtractionError(
            f"manifest path is missing or escapes the input root: {relative_path.as_posix()}"
        ) from error
    if not resolved.is_file():
        raise GraphicsExtractionError(
            f"manifest path is not a regular file: {relative_path.as_posix()}"
        )

    data = resolved.read_bytes()
    if len(data) != expected_size:
        raise GraphicsExtractionError(
            f"size mismatch for {relative_path.as_posix()}: "
            f"expected {expected_size}, got {len(data)}"
        )
    actual_hash = sha256_bytes(data)
    if actual_hash != expected_hash:
        raise GraphicsExtractionError(
            f"sha256 mismatch for {relative_path.as_posix()}: "
            f"expected {expected_hash}, got {actual_hash}"
        )
    return relative_path, data


def _parse_ihdr_chunk(
    data: bytes,
    offset: int,
    chunk_type: bytes,
    chunk_length: int,
    chunk_data_start: int,
) -> tuple[int, int, int, int]:
    if chunk_type != b"IHDR" or chunk_length != 13:
        raise GraphicsExtractionError(
            f"PNG at offset 0x{offset:x} does not start with a valid IHDR"
        )
    width, height, bit_depth, color_type = struct.unpack_from(
        ">IIBB", data, chunk_data_start
    )
    compression, filtering, interlace = struct.unpack_from(
        ">BBB", data, chunk_data_start + 10
    )
    if width == 0 or height == 0:
        raise GraphicsExtractionError(
            f"PNG at offset 0x{offset:x} has a zero dimension"
        )
    if (
        color_type not in VALID_BIT_DEPTHS
        or bit_depth not in VALID_BIT_DEPTHS[color_type]
    ):
        raise GraphicsExtractionError(
            f"PNG at offset 0x{offset:x} has invalid bit depth/color type"
        )
    if compression != 0 or filtering != 0 or interlace not in {0, 1}:
        raise GraphicsExtractionError(
            f"PNG at offset 0x{offset:x} has unsupported IHDR methods"
        )
    return width, height, bit_depth, color_type


def _read_verified_chunk(data: bytes, cursor: int) -> tuple[bytes, int, int, int]:
    chunk_length = struct.unpack_from(">I", data, cursor)[0]
    chunk_type = data[cursor + 4 : cursor + 8]
    chunk_data_start = cursor + 8
    chunk_data_end = chunk_data_start + chunk_length
    chunk_end = chunk_data_end + 4
    if chunk_end > len(data):
        raise GraphicsExtractionError(
            f"truncated PNG chunk at source offset 0x{cursor:x}"
        )

    expected_crc = struct.unpack_from(">I", data, chunk_data_end)[0]
    actual_crc = zlib.crc32(data[cursor + 4 : chunk_data_end]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        chunk_name = chunk_type.decode("ascii", errors="replace")
        raise GraphicsExtractionError(
            f"PNG chunk CRC mismatch for {chunk_name} at source offset 0x{cursor:x}"
        )
    return chunk_type, chunk_length, chunk_data_start, chunk_end


def parse_png(data: bytes, offset: int) -> PngResource:
    if data[offset : offset + len(PNG_SIGNATURE)] != PNG_SIGNATURE:
        raise GraphicsExtractionError(f"missing PNG signature at offset 0x{offset:x}")

    cursor = offset + len(PNG_SIGNATURE)
    ihdr: tuple[int, int, int, int] | None = None
    chunk_count = 0
    saw_idat = False

    while cursor + 12 <= len(data):
        chunk_type, chunk_length, chunk_data_start, chunk_end = _read_verified_chunk(
            data, cursor
        )

        if chunk_count == 0:
            ihdr = _parse_ihdr_chunk(
                data, offset, chunk_type, chunk_length, chunk_data_start
            )
        elif chunk_type == b"IHDR":
            raise GraphicsExtractionError(
                f"PNG at offset 0x{offset:x} contains multiple IHDR chunks"
            )

        if chunk_type == b"IDAT":
            saw_idat = True
        chunk_count += 1
        cursor = chunk_end

        if chunk_type == b"IEND":
            if chunk_length != 0:
                raise GraphicsExtractionError(
                    f"PNG at offset 0x{offset:x} has a non-empty IEND chunk"
                )
            if not saw_idat:
                raise GraphicsExtractionError(
                    f"PNG at offset 0x{offset:x} contains no IDAT chunk"
                )
            assert ihdr is not None
            width, height, bit_depth, color_type = ihdr
            return PngResource(
                offset=offset,
                size_bytes=cursor - offset,
                width=width,
                height=height,
                bit_depth=bit_depth,
                color_type=color_type,
                chunk_count=chunk_count,
                data=data[offset:cursor],
            )

    raise GraphicsExtractionError(
        f"PNG at offset 0x{offset:x} has no complete IEND chunk"
    )


def find_png_resources(data: bytes) -> list[PngResource]:
    offsets: list[int] = []
    cursor = 0
    while True:
        offset = data.find(PNG_SIGNATURE, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1

    resources = [parse_png(data, offset) for offset in offsets]
    previous_end = 0
    for resource in resources:
        if resource.offset < previous_end:
            raise GraphicsExtractionError(
                f"overlapping PNG resources at source offset 0x{resource.offset:x}"
            )
        previous_end = resource.offset + resource.size_bytes
    return resources


def write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def relative_href(from_directory: Path, target: Path) -> str:
    return os.path.relpath(target, from_directory).replace(os.sep, "/")


def page_chunks(values: list[dict[str, Any]], size: int) -> list[list[dict[str, Any]]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


def gallery_page_name(index: int) -> str:
    return "index.html" if index == 0 else f"page-{index + 1:03d}.html"


def gallery_navigation(page_index: int, page_count: int) -> str:
    links: list[str] = []
    if page_index > 0:
        links.append(f'<a href="{gallery_page_name(page_index - 1)}">Previous</a>')
    links.append(f"Page {page_index + 1} of {page_count}")
    if page_index + 1 < page_count:
        links.append(f'<a href="{gallery_page_name(page_index + 1)}">Next</a>')
    return '<nav class="pager">' + "<span>|</span>".join(links) + "</nav>"


def render_gallery_card(
    page_directory: Path,
    output_root: Path,
    image: dict[str, Any],
) -> str:
    target = output_root / image["output_path"]
    href = html.escape(relative_href(page_directory, target), quote=True)
    source = html.escape(image["source_path"])
    label = (
        f"#{image['source_index']:05d} | {image['width']}x{image['height']} | "
        f"0x{image['source_offset']:08x}"
    )
    details = (
        f"{PNG_COLOR_TYPES[image['color_type']]}, {image['bit_depth']}-bit | "
        f"{image['sha256'][:12]}"
    )
    return (
        '<article class="card">'
        f'<a class="preview" href="{href}"><img loading="lazy" src="{href}" '
        f'width="{image["width"]}" height="{image["height"]}" alt="{source} {label}"></a>'
        f'<div class="label">{html.escape(label)}</div>'
        f'<div class="details">{html.escape(details)}</div>'
        "</article>"
    )


@dataclass(frozen=True)
class GallerySpec:
    title: str
    subtitle: str
    images: list[dict[str, Any]]
    page_size: int


def write_gallery(
    output_root: Path,
    gallery_directory: Path,
    spec: GallerySpec,
) -> None:
    gallery_directory.mkdir(parents=True, exist_ok=True)
    chunks = page_chunks(spec.images, spec.page_size)
    if not chunks:
        return
    css_href = html.escape(
        relative_href(gallery_directory, output_root / "gallery.css"), quote=True
    )
    home_href = html.escape(
        relative_href(gallery_directory, output_root / "index.html"), quote=True
    )
    for page_index, page_images in enumerate(chunks):
        navigation = gallery_navigation(page_index, len(chunks))
        cards = "\n".join(
            render_gallery_card(gallery_directory, output_root, image)
            for image in page_images
        )
        document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(spec.title)}</title>
<link rel="stylesheet" href="{css_href}">
</head>
<body>
<header>
<p><a href="{home_href}">All sources</a></p>
<h1>{html.escape(spec.title)}</h1>
<p>{html.escape(spec.subtitle)}</p>
{navigation}
</header>
<main class="grid">
{cards}
</main>
<footer>{navigation}</footer>
</body>
</html>
"""
        (gallery_directory / gallery_page_name(page_index)).write_text(
            document, encoding="utf-8"
        )


def write_stylesheet(path: Path) -> None:
    path.write_text(
        """html { color-scheme: dark; font-family: system-ui, sans-serif; }
body { margin: 0; background: #111; color: #eee; }
header, footer { padding: 1rem 1.25rem; }
h1 { margin: 0.25rem 0; font-size: 1.5rem; }
a { color: #8ecbff; }
.pager { display: flex; gap: 0.75rem; align-items: center; flex-wrap: wrap; }
.pager span { color: #666; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 0.75rem; padding: 0 1rem 1rem; }
.card { min-width: 0; border: 1px solid #333; border-radius: 0.5rem; overflow: hidden; background: #1b1b1b; }
.preview { height: 150px; display: flex; align-items: center; justify-content: center; background-color: #aaa; background-image: linear-gradient(45deg, #888 25%, transparent 25%), linear-gradient(-45deg, #888 25%, transparent 25%), linear-gradient(45deg, transparent 75%, #888 75%), linear-gradient(-45deg, transparent 75%, #888 75%); background-size: 20px 20px; background-position: 0 0, 0 10px, 10px -10px, -10px 0; }
.preview img { display: block; max-width: 100%; max-height: 100%; width: auto; height: auto; object-fit: contain; }
.label, .details { overflow: hidden; padding: 0.4rem 0.55rem 0; font: 12px ui-monospace, monospace; white-space: nowrap; text-overflow: ellipsis; }
.details { padding-bottom: 0.5rem; color: #aaa; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 0.45rem 0.6rem; border-bottom: 1px solid #333; text-align: left; vertical-align: top; }
th.numeric, td.numeric { text-align: right; }
code { font-family: ui-monospace, monospace; }
""",
        encoding="utf-8",
    )


def write_root_index(
    output_root: Path,
    sources: list[dict[str, Any]],
    summary: dict[str, int],
) -> None:
    rows: list[str] = []
    for source in sources:
        source_path = html.escape(source["path"])
        count = source["image_count"]
        if count:
            href = html.escape(f"sources/{source['path']}/index.html", quote=True)
            source_cell = f'<a href="{href}"><code>{source_path}</code></a>'
        else:
            source_cell = f"<code>{source_path}</code>"
        rows.append(
            "<tr>"
            f"<td>{source_cell}</td>"
            f'<td class="numeric">{source["size_bytes"]:,}</td>'
            f'<td class="numeric">{count:,}</td>'
            f'<td class="numeric">{source["unique_image_count"]:,}</td>'
            f"<td><code>{html.escape(source['sha256'][:16])}</code></td>"
            "</tr>"
        )

    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>08IT extracted graphics</title>
<link rel="stylesheet" href="gallery.css">
</head>
<body>
<header>
<h1>08IT extracted graphics</h1>
<p>{summary["image_occurrences"]:,} PNG occurrences, {summary["unique_images"]:,} unique PNG files, {summary["files_scanned"]:,} verified source files.</p>
<p><a href="unique/index.html">Browse unique images</a> | <a href="manifest.json">JSON manifest</a> | <a href="manifest.csv">CSV manifest</a></p>
</header>
<main>
<table>
<thead><tr><th>Source</th><th class="numeric">Bytes</th><th class="numeric">Images</th><th class="numeric">Unique</th><th>Source SHA-256</th></tr></thead>
<tbody>
{"".join(rows)}
</tbody>
</table>
</main>
</body>
</html>
"""
    (output_root / "index.html").write_text(document, encoding="utf-8")


def write_csv(path: Path, images: Iterable[dict[str, Any]]) -> None:
    fields = (
        "source_path",
        "source_sha256",
        "source_index",
        "source_offset",
        "size_bytes",
        "width",
        "height",
        "bit_depth",
        "color_type",
        "color_type_name",
        "chunk_count",
        "sha256",
        "output_path",
    )
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for image in images:
            row = {field: image[field] for field in fields if field in image}
            row["color_type_name"] = PNG_COLOR_TYPES[image["color_type"]]
            writer.writerow(row)


def build_output(
    root: Path,
    hdd1_manifest: dict[str, Any],
    output_root: Path,
    gallery_page_size: int,
) -> dict[str, Any]:
    if gallery_page_size <= 0:
        raise GraphicsExtractionError("gallery page size must be positive")

    output_root.mkdir(parents=True)
    all_images: list[dict[str, Any]] = []
    source_summaries: list[dict[str, Any]] = []

    file_records = hdd1_manifest["files"]
    for record in file_records:
        if not isinstance(record, dict):
            raise GraphicsExtractionError(
                "HDD1 manifest contains a non-object file record"
            )
        relative_path, data = verified_file_data(root, record)
        resources = find_png_resources(data)
        source_images: list[dict[str, Any]] = []
        source_output = output_root / "sources" / relative_path
        if resources:
            source_output.mkdir(parents=True, exist_ok=True)

        for source_index, resource in enumerate(resources):
            file_name = (
                f"{source_index:05d}_{resource.offset:08x}_"
                f"{resource.width}x{resource.height}.png"
            )
            output_path = source_output / file_name
            output_path.write_bytes(resource.data)
            relative_output = output_path.relative_to(output_root).as_posix()
            image_hash = sha256_bytes(resource.data)
            image_record = {
                "source_path": relative_path.as_posix(),
                "source_sha256": record["sha256"],
                "source_index": source_index,
                "source_offset": resource.offset,
                "size_bytes": resource.size_bytes,
                "width": resource.width,
                "height": resource.height,
                "bit_depth": resource.bit_depth,
                "color_type": resource.color_type,
                "chunk_count": resource.chunk_count,
                "sha256": image_hash,
                "output_path": relative_output,
            }
            source_images.append(image_record)
            all_images.append(image_record)

        source_summaries.append(
            {
                "path": relative_path.as_posix(),
                "class": record.get("class"),
                "size_bytes": record["size_bytes"],
                "sha256": record["sha256"],
                "png_signatures": len(resources),
                "image_count": len(resources),
                "unique_image_count": len({image["sha256"] for image in source_images}),
            }
        )
        if source_images:
            write_gallery(
                output_root,
                source_output,
                GallerySpec(
                    relative_path.as_posix(),
                    f"{len(source_images):,} CRC-verified embedded PNG resources",
                    source_images,
                    gallery_page_size,
                ),
            )

    if not all_images:
        raise GraphicsExtractionError(
            "no complete PNG resources found in manifest files"
        )

    unique_images: dict[str, dict[str, Any]] = {}
    for image in all_images:
        unique_images.setdefault(image["sha256"], image)
    unique_list = list(unique_images.values())
    write_gallery(
        output_root,
        output_root / "unique",
        GallerySpec(
            "Unique PNG resources",
            f"{len(unique_list):,} byte-unique images from {len(all_images):,} source occurrences",
            unique_list,
            gallery_page_size,
        ),
    )

    summary = {
        "files_scanned": len(source_summaries),
        "files_with_png": sum(source["image_count"] > 0 for source in source_summaries),
        "image_occurrences": len(all_images),
        "unique_images": len(unique_list),
        "duplicate_occurrences": len(all_images) - len(unique_list),
    }
    result = {
        "schema_version": SCHEMA_VERSION,
        "tool": "tools/graphics_extract.py",
        "source": hdd1_manifest["source"],
        "scope": {
            "input": "all files declared by the verified HDD1 manifest",
            "format": "complete embedded PNG datastreams with verified chunk CRCs",
            "output_bytes": "byte-identical slices of the source files",
        },
        "summary": summary,
        "sources": source_summaries,
        "images": all_images,
    }

    write_stylesheet(output_root / "gallery.css")
    write_root_index(output_root, source_summaries, summary)
    write_csv(output_root / "manifest.csv", all_images)
    write_json(output_root / "manifest.json", result)
    (output_root / "README.md").write_text(
        "# 08IT extracted graphics\n\n"
        f"This directory contains {summary['image_occurrences']:,} embedded PNG "
        f"occurrences ({summary['unique_images']:,} byte-unique images) extracted "
        f"from {summary['files_scanned']:,} hash-verified HDD1 system files.\n\n"
        "Open `index.html` to browse by source or as a deduplicated gallery. "
        "Each PNG is a byte-identical slice of its source file. `manifest.json` "
        "and `manifest.csv` record the source path, source hash, byte offset, "
        "dimensions, PNG properties, extracted hash, and output path.\n",
        encoding="utf-8",
    )
    return result


def extract_graphics(
    root: Path,
    hdd1_manifest: dict[str, Any],
    output: Path,
    gallery_page_size: int = DEFAULT_GALLERY_PAGE_SIZE,
) -> dict[str, Any]:
    if not root.is_dir():
        raise GraphicsExtractionError(
            f"HDD1 extraction root is not a directory: {root}"
        )
    if output.exists():
        raise GraphicsExtractionError(f"output path already exists: {output}")

    output_parent = output.parent
    output_parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{output.name}.", suffix=".tmp", dir=output_parent)
    )
    try:
        temporary.rmdir()
        result = build_output(root, hdd1_manifest, temporary, gallery_page_size)
        temporary.replace(output)
    except Exception:
        if temporary.exists():
            shutil.rmtree(temporary)
        raise
    else:
        return result


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="extracted HDD1 filesystem root")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="verified HDD1 system-file manifest",
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="new output directory"
    )
    parser.add_argument(
        "--gallery-page-size",
        type=int,
        default=DEFAULT_GALLERY_PAGE_SIZE,
        help=f"images per HTML page (default: {DEFAULT_GALLERY_PAGE_SIZE})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        manifest = load_hdd1_manifest(args.manifest)
        result = extract_graphics(
            args.root,
            manifest,
            args.output,
            args.gallery_page_size,
        )
    except (GraphicsExtractionError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    summary = result["summary"]
    print(
        f"extracted {summary['image_occurrences']} PNG occurrences "
        f"({summary['unique_images']} unique) from "
        f"{summary['files_scanned']} verified files into {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
