"""ISO 9660 reader, hashing, MMAIN parser, and primitive binary readers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
from typing import IO, TYPE_CHECKING, Any, Self

from tools._firmware_package.constants import (
    HASH_CHUNK_SIZE,
    ISO_BLOCK_SIZE,
    MMAIN_FIELDS,
)

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

_ISO_COMPONENT_CLASSES = {
    "APP": "application",
    "BOT": "boot_program",
    "DSP": "dsp_program",
    "ECU_UP": "ecu_program",
    "SKIN": "display_resource",
    "ZZATTRIB.DAT": "package_metadata",
    "CNFTBL": "configuration",
}


class FirmwarePackageError(ValueError):
    """Raised when an artifact does not satisfy the reviewed package contract."""


@dataclass(frozen=True)
class IsoEntry:
    path: str
    is_directory: bool
    extent_lba: int
    size_bytes: int
    flags: int

    @property
    def byte_offset(self) -> int:
        return self.extent_lba * ISO_BLOCK_SIZE


@dataclass(frozen=True)
class IsoAnalysis:
    report: dict[str, Any]
    files_by_path: dict[str, dict[str, Any]]


def hash_stream(stream: IO[bytes], size: int | None = None) -> tuple[str, str, int]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    total = 0
    while size is None or total < size:
        request = (
            HASH_CHUNK_SIZE if size is None else min(HASH_CHUNK_SIZE, size - total)
        )
        if request == 0:
            break
        chunk = stream.read(request)
        if not chunk:
            break
        sha256.update(chunk)
        md5.update(chunk)
        total += len(chunk)
    if size is not None and total != size:
        raise FirmwarePackageError(
            f"short read: expected {size} bytes, received {total}"
        )
    return sha256.hexdigest(), md5.hexdigest(), total


def hash_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            sha256, md5, size = hash_stream(stream)
    except OSError as error:
        raise FirmwarePackageError(f"cannot hash {path}: {error}") from error
    return {
        "path": path.name,
        "size_bytes": size,
        "sha256": sha256,
        "md5": md5,
    }


def read_both_endian_u16(data: bytes, offset: int, field: str) -> int:
    little = struct.unpack_from("<H", data, offset)[0]
    big = struct.unpack_from(">H", data, offset + 2)[0]
    if little != big:
        raise FirmwarePackageError(f"ISO both-endian mismatch for {field}")
    return little


def read_both_endian_u32(data: bytes, offset: int, field: str) -> int:
    little = struct.unpack_from("<I", data, offset)[0]
    big = struct.unpack_from(">I", data, offset + 4)[0]
    if little != big:
        raise FirmwarePackageError(f"ISO both-endian mismatch for {field}")
    return little


def fixed_ascii(data: bytes) -> str:
    return data.rstrip(b" \x00").decode("ascii")


class IsoImage:
    """Narrow read-only ISO 9660 reader for the byte-identifying inventory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            self._size = path.stat().st_size
            self._stream = path.open("rb")
        except OSError as error:
            raise FirmwarePackageError(f"cannot open ISO {path}: {error}") from error
        self.descriptor_types: list[int] = []
        self.supplementary_escape_sequences: list[str] = []
        self.primary = self._read_descriptors()
        self.logical_block_size = read_both_endian_u16(
            self.primary, 128, "logical block size"
        )
        if self.logical_block_size != ISO_BLOCK_SIZE:
            raise FirmwarePackageError(
                f"unsupported ISO logical block size: {self.logical_block_size}"
            )
        self.volume_space_blocks = read_both_endian_u32(
            self.primary, 80, "volume space size"
        )
        self.declared_size_bytes = self.volume_space_blocks * self.logical_block_size
        if self.declared_size_bytes > self._size:
            raise FirmwarePackageError("ISO declared size exceeds the image size")
        self.trailing_size_bytes = self._size - self.declared_size_bytes
        self._stream.seek(self.declared_size_bytes)
        trailing = self._stream.read(self.trailing_size_bytes)
        if len(trailing) != self.trailing_size_bytes:
            raise FirmwarePackageError("cannot read ISO trailing bytes")
        self.trailing_sha256 = hashlib.sha256(trailing).hexdigest()
        self.trailing_all_zero = not any(trailing)
        self.system_id = fixed_ascii(self.primary[8:40])
        self.volume_id = fixed_ascii(self.primary[40:72])
        self.application_id = fixed_ascii(self.primary[574:702])
        self.entries = self._read_tree()

    def close(self) -> None:
        self._stream.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _read_block(self, lba: int) -> bytes:
        self._stream.seek(lba * ISO_BLOCK_SIZE)
        data = self._stream.read(ISO_BLOCK_SIZE)
        if len(data) != ISO_BLOCK_SIZE:
            raise FirmwarePackageError(f"short ISO block at LBA {lba}")
        return data

    def _read_descriptors(self) -> bytes:
        primary: bytes | None = None
        for lba in range(16, 80):
            descriptor = self._read_block(lba)
            if descriptor[1:6] != b"CD001" or descriptor[6] != 1:
                raise FirmwarePackageError(f"invalid ISO descriptor at LBA {lba}")
            descriptor_type = descriptor[0]
            self.descriptor_types.append(descriptor_type)
            if descriptor_type == 1:
                if primary is not None:
                    raise FirmwarePackageError(
                        "multiple ISO primary volume descriptors"
                    )
                primary = descriptor
            elif descriptor_type == 2:
                escape = descriptor[88:91]
                self.supplementary_escape_sequences.append(
                    escape.decode("ascii", "replace")
                )
            elif descriptor_type == 255:
                break
        else:
            raise FirmwarePackageError("ISO descriptor terminator not found")
        if primary is None:
            raise FirmwarePackageError("ISO primary volume descriptor not found")
        return primary

    def _parse_record(self, record: bytes, parent: str) -> IsoEntry | None:
        if len(record) < 34 or record[0] != len(record):
            raise FirmwarePackageError(
                f"invalid ISO directory record under {parent or '/'}"
            )
        extent_lba = read_both_endian_u32(record, 2, "directory extent")
        size_bytes = read_both_endian_u32(record, 10, "directory data length")
        flags = record[25]
        if flags & 0x80:
            raise FirmwarePackageError("multi-extent ISO files are not supported")
        name_size = record[32]
        if 33 + name_size > len(record):
            raise FirmwarePackageError("truncated ISO directory identifier")
        raw_name = record[33 : 33 + name_size]
        if raw_name in (b"\x00", b"\x01"):
            return None
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError as error:
            raise FirmwarePackageError("non-ASCII primary ISO identifier") from error
        name = re.sub(r";[0-9]+$", "", name).rstrip(".")
        path = f"{parent}/{name}" if parent else name
        end = extent_lba * self.logical_block_size + size_bytes
        if end > self._size:
            raise FirmwarePackageError(f"ISO entry extends beyond image: {path}")
        return IsoEntry(path, bool(flags & 0x02), extent_lba, size_bytes, flags)

    def _read_extent(self, entry: IsoEntry) -> bytes:
        self._stream.seek(entry.extent_lba * self.logical_block_size)
        data = self._stream.read(entry.size_bytes)
        if len(data) != entry.size_bytes:
            raise FirmwarePackageError(f"short ISO extent for {entry.path}")
        return data

    def _read_tree(self) -> list[IsoEntry]:
        root_length = self.primary[156]
        root = self._parse_record(self.primary[156 : 156 + root_length], "")
        if root is not None:
            raise FirmwarePackageError("unexpected named ISO root record")
        root_record = self.primary[156 : 156 + root_length]
        root_entry = IsoEntry(
            path="",
            is_directory=True,
            extent_lba=read_both_endian_u32(root_record, 2, "root extent"),
            size_bytes=read_both_endian_u32(root_record, 10, "root data length"),
            flags=root_record[25],
        )
        entries: dict[str, IsoEntry] = {}
        visited_directories: set[tuple[int, int]] = set()

        def walk(directory: IsoEntry) -> None:
            key = (directory.extent_lba, directory.size_bytes)
            if key in visited_directories:
                return
            visited_directories.add(key)
            data = self._read_extent(directory)
            offset = 0
            while offset < len(data):
                record_size = data[offset]
                if record_size == 0:
                    offset = (
                        (offset // self.logical_block_size) + 1
                    ) * self.logical_block_size
                    continue
                end = offset + record_size
                if end > len(data):
                    raise FirmwarePackageError(
                        f"directory record crosses extent boundary under {directory.path or '/'}"
                    )
                entry = self._parse_record(data[offset:end], directory.path)
                offset = end
                if entry is None:
                    continue
                key_path = entry.path.casefold()
                if key_path in entries:
                    raise FirmwarePackageError(f"duplicate ISO path: {entry.path}")
                entries[key_path] = entry
                if entry.is_directory:
                    walk(entry)

        walk(root_entry)
        return sorted(entries.values(), key=lambda item: item.path.casefold())

    def read_file(self, entry: IsoEntry) -> bytes:
        if entry.is_directory:
            raise FirmwarePackageError(f"cannot read directory as a file: {entry.path}")
        return self._read_extent(entry)

    def hash_entry(self, entry: IsoEntry) -> dict[str, Any]:
        if entry.is_directory:
            raise FirmwarePackageError(f"cannot hash directory as a file: {entry.path}")
        self._stream.seek(entry.extent_lba * self.logical_block_size)
        sha256, _md5, size = hash_stream(self._stream, entry.size_bytes)
        return {
            "path": entry.path,
            "class": classify_iso_file(entry.path),
            "extent_lba": entry.extent_lba,
            "byte_offset": entry.byte_offset,
            "size_bytes": size,
            "sha256": sha256,
        }


def classify_iso_file(path: str) -> str:
    if path == "MMAIN001.DAT":
        return "disc_metadata"
    parts = path.split("/")
    if len(parts) < 3 or parts[0] != "ZZPROG":
        raise FirmwarePackageError(f"unclassified ISO path: {path}")
    component = parts[2]
    if component == "LANG":
        return (
            "language_metadata" if parts[-1] == "LANGVER.DAT" else "language_resource"
        )
    classification = _ISO_COMPONENT_CLASSES.get(component)
    if classification is None:
        raise FirmwarePackageError(f"unclassified ISO component: {path}")
    return classification


def decode_utf16be_field(data: bytes, offset: int, size: int) -> str:
    if offset + size > len(data) or size % 2:
        raise FirmwarePackageError("invalid MMAIN fixed-field boundary")
    output = bytearray()
    for index in range(offset, offset + size, 2):
        pair = data[index : index + 2]
        if pair in (b"\x00\x00", b"\xff\xff"):
            break
        if pair[0] != 0:
            raise FirmwarePackageError(f"unexpected MMAIN high byte at 0x{index:03x}")
        output.append(pair[1])
    try:
        return output.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError("non-ASCII MMAIN field") from error


def parse_mmain(data: bytes) -> dict[str, Any]:
    if len(data) != 4096:
        raise FirmwarePackageError(f"unexpected MMAIN001.DAT size: {len(data)}")
    fields: dict[str, Any] = {
        name: decode_utf16be_field(data, offset, size)
        for name, offset, size in MMAIN_FIELDS
    }
    flags = struct.unpack_from("<H", data, 0x160)[0]
    fields.update(
        {
            "disc_mode": (flags & 0xE000) >> 13,
            "address_type": (flags >> 10) & 0x7,
            "disc_version": decode_utf16be_field(data, 0x162, 0x20),
            "raw_volume_data_address": data[0x180:0x18A].hex(),
        }
    )
    fields["compiled_user_validator_accepts"] = fields["user"] == "XANAVI"
    return fields


def read_ascii_at(data: bytes, offset: int, size: int, field: str) -> str:
    if offset + size > len(data):
        raise FirmwarePackageError(f"{field} is outside its input")
    raw = data[offset : offset + size].split(b"\x00", 1)[0]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"{field} is not ASCII") from error


def read_u32_at(data: bytes, offset: int, field: str) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise FirmwarePackageError(f"{field} is outside its input")
    return struct.unpack_from("<I", data, offset)[0]


def read_u16_at(data: bytes, offset: int, field: str) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise FirmwarePackageError(f"{field} is outside its input")
    return struct.unpack_from("<H", data, offset)[0]


def read_c_string_at(data: bytes, offset: int, field: str, limit: int = 96) -> str:
    if offset < 0 or offset >= len(data):
        raise FirmwarePackageError(f"{field} pointer is outside its input")
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        raise FirmwarePackageError(
            f"{field} is not NUL terminated within {limit} bytes"
        )
    try:
        return data[offset:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"{field} is not ASCII") from error


def immediate_children(entries: Iterable[IsoEntry], parent: str) -> set[str]:
    prefix = f"{parent}/" if parent else ""
    children: set[str] = set()
    for entry in entries:
        if not entry.path.startswith(prefix):
            continue
        remainder = entry.path[len(prefix) :]
        if remainder and "/" not in remainder:
            children.add(remainder)
    return children


def find_single_file(entries: Iterable[IsoEntry], prefix: str) -> IsoEntry:
    matches = [
        entry
        for entry in entries
        if not entry.is_directory and entry.path.startswith(prefix)
    ]
    if len(matches) != 1:
        raise FirmwarePackageError(
            f"expected exactly one file below {prefix}, found {len(matches)}"
        )
    return matches[0]


def component_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        counts[record["class"]] = counts.get(record["class"], 0) + 1
    return dict(sorted(counts.items()))
