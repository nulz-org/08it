from __future__ import annotations

import hashlib
from itertools import pairwise
from pathlib import Path
import struct
import tempfile
from typing import Any
import unittest

from tools.bot_console_evidence import (
    BAUD_RECORD_BYTES,
    BAUD_ROW_STATUS,
    BAUD_TABLE_ROWS,
    CODE_REGIONS,
    COMMAND_NAMES,
    COMMAND_RECORD_BYTES,
    COMMAND_TABLE_TERMINATOR,
    IMAGE_SECTIONS,
    INVARIANT_COMMAND_HANDLERS,
    INVARIANT_LITERALS,
    INVARIANT_SECTIONS,
    LAYOUT_VARIANTS,
    PROM_BLOCK_RECORD_BYTES,
    PROM_BLOCK_ROWS,
    PROM_BLOCKS,
    SCIF_PERIPHERAL_CLOCK_HZ,
    VERSION_LOCAL_LITERAL_SITES,
    BotConsoleError,
    CodeRegionSpec,
    LayoutVariant,
    LiteralSpec,
    PointerTextSpec,
    analyze_console_evidence,
    baud_from_divider,
    closest_divider,
    read_command_table,
    read_text,
    read_u32,
    select_images,
    select_variant,
    split_sections,
    verify_baud_table,
    verify_code_regions,
    verify_command_registry,
    verify_invariant_literals,
    verify_pointer_texts,
    verify_prom_blocks,
    verify_version_local_literals,
)
from tools.memgraph.model import FirmwareImage

PROM_FLASH_BASE_SITE = 0x00018CC8
PROM_SIZE_FIELD_SITE = 0x00018E84
SYNTHETIC_IMAGE_BYTES = 0x00019000


def poke_u32(image: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", image, offset, value)


def poke_text(image: bytearray, offset: int, text: str) -> None:
    encoded = text.encode("ascii") + b"\x00"
    image[offset : offset + len(encoded)] = encoded


def build_command_table(
    image: bytearray, base: int, names: tuple[str, ...], handlers: dict[str, int]
) -> None:
    name_offset = base + len(names) * COMMAND_RECORD_BYTES
    for index, name in enumerate(names):
        record = base + index * COMMAND_RECORD_BYTES
        poke_text(image, name_offset, name)
        poke_u32(image, record, name_offset)
        poke_u32(image, record + 4, handlers[name])
        name_offset += len(name) + 1


def build_baud_table(
    image: bytearray, base: int, rows: tuple[tuple[int, int], ...]
) -> None:
    for index, (baud, divider) in enumerate(rows):
        offset = base + index * BAUD_RECORD_BYTES
        poke_u32(image, offset, baud)
        struct.pack_into("<HH", image, offset + 4, divider, 0)


def build_prom_table(
    image: bytearray, base: int, blocks: tuple[tuple[int, int, int, int], ...]
) -> None:
    for index, block in enumerate(blocks):
        struct.pack_into("<4I", image, base + index * PROM_BLOCK_RECORD_BYTES, *block)


class BotConsoleDefinitionTests(unittest.TestCase):
    def test_command_list_is_unique_and_terminated(self) -> None:
        self.assertEqual(len(COMMAND_NAMES), 101)
        self.assertEqual(len(set(COMMAND_NAMES)), len(COMMAND_NAMES))
        self.assertEqual(COMMAND_NAMES[-1], COMMAND_TABLE_TERMINATOR)
        self.assertNotIn(COMMAND_TABLE_TERMINATOR, COMMAND_NAMES[:-1])

    def test_invariant_handlers_name_reviewed_commands(self) -> None:
        for name in INVARIANT_COMMAND_HANDLERS:
            self.assertIn(name, COMMAND_NAMES)
        self.assertEqual(INVARIANT_COMMAND_HANDLERS[COMMAND_TABLE_TERMINATOR], 0)

    def test_every_layout_variant_covers_the_version_local_sites(self) -> None:
        identifiers = {identifier for identifier, _ in VERSION_LOCAL_LITERAL_SITES}
        self.assertEqual(
            len(identifiers), len(VERSION_LOCAL_LITERAL_SITES), "repeated site"
        )
        releases: set[str] = set()
        for variant in LAYOUT_VARIANTS:
            self.assertEqual(set(variant.literals), identifiers)
            self.assertTrue(releases.isdisjoint(variant.releases))
            releases.update(variant.releases)

    def test_code_regions_are_hash_bound_and_disjoint(self) -> None:
        spans = []
        for spec in CODE_REGIONS:
            self.assertEqual(len(spec.sha256), 64)
            self.assertEqual(spec.sha256, spec.sha256.lower().strip())
            int(spec.sha256, 16)
            self.assertGreater(spec.size, 0)
            spans.append((spec.offset, spec.offset + spec.size))
        spans.sort()
        for (_, end), (start, _) in pairwise(spans):
            self.assertLessEqual(end, start)

    def test_literal_widths_are_readable_element_sizes(self) -> None:
        for spec in INVARIANT_LITERALS:
            self.assertIn(spec.width, (2, 4))
            self.assertLess(spec.value, 1 << (spec.width * 8))

    def test_prom_block_identifiers_match_their_index(self) -> None:
        self.assertEqual(len(PROM_BLOCKS), PROM_BLOCK_ROWS)
        for index, (identifier, _, _, size) in enumerate(PROM_BLOCKS):
            self.assertEqual(identifier, index)
            self.assertGreater(size, 0)

    def test_report_sections_are_disjoint(self) -> None:
        self.assertTrue(set(INVARIANT_SECTIONS).isdisjoint(IMAGE_SECTIONS))


class BotConsoleReaderTests(unittest.TestCase):
    def test_rejects_reads_outside_the_image(self) -> None:
        with self.assertRaisesRegex(BotConsoleError, "outside the image"):
            read_u32(b"\x00\x00\x00", 0)
        with self.assertRaisesRegex(BotConsoleError, "outside the image"):
            read_u32(b"\x00" * 8, -4)

    def test_reads_only_terminated_ascii(self) -> None:
        self.assertEqual(read_text(b"tyCo\x00rest", 0, 8), "tyCo")
        with self.assertRaisesRegex(BotConsoleError, "not terminated"):
            read_text(b"tyCo", 0, 4)
        with self.assertRaisesRegex(BotConsoleError, "not ASCII"):
            read_text(b"\xff\x00", 0, 2)

    def test_selects_the_layout_variant_by_release(self) -> None:
        self.assertEqual(select_variant("X2ED0001").identifier, "loader-data-13a8e4")
        self.assertEqual(select_variant("X2EC0001").identifier, "loader-data-13a7e4")
        with self.assertRaisesRegex(BotConsoleError, "no reviewed data layout"):
            select_variant("X2EB0001")


class BotConsoleDividerTests(unittest.TestCase):
    def test_divider_follows_the_scif_bit_rate_expression(self) -> None:
        self.assertEqual(
            baud_from_divider(SCIF_PERIPHERAL_CLOCK_HZ, 0, 155), 9615.384615384615
        )
        self.assertEqual(baud_from_divider(SCIF_PERIPHERAL_CLOCK_HZ, 0, 2), 500000.0)
        self.assertEqual(baud_from_divider(SCIF_PERIPHERAL_CLOCK_HZ, 3, 0), 23437.5)

    def test_reports_the_closest_expressible_divider(self) -> None:
        self.assertEqual(closest_divider(SCIF_PERIPHERAL_CLOCK_HZ, 9600), (0, 155))
        self.assertEqual(closest_divider(SCIF_PERIPHERAL_CLOCK_HZ, 7200), (0, 207))
        self.assertIsNone(closest_divider(SCIF_PERIPHERAL_CLOCK_HZ, 75))


class BotConsoleRegionTests(unittest.TestCase):
    def test_verifies_hash_bound_code_region(self) -> None:
        data = bytes(range(64))
        region = data[8:24]
        spec = CodeRegionSpec(
            "probe", 8, len(region), hashlib.sha256(region).hexdigest()
        )

        records = verify_code_regions(data, (spec,))

        self.assertEqual(records[0]["offset"], "0x00000008")
        self.assertEqual(records[0]["size_bytes"], 16)
        with self.assertRaisesRegex(BotConsoleError, "region probe"):
            verify_code_regions(
                data, (CodeRegionSpec("probe", 8, len(region), "0" * 64),)
            )
        with self.assertRaisesRegex(BotConsoleError, "exceeds the image"):
            verify_code_regions(
                data, (CodeRegionSpec("probe", 8, len(data), "0" * 64),)
            )

    def test_verifies_exact_literal_values(self) -> None:
        image = bytearray(16)
        poke_u32(image, 4, 0xA0380000)
        struct.pack_into("<H", image, 12, 0x2580)
        specs = (
            LiteralSpec("flash", 4, 4, 0xA0380000),
            LiteralSpec("baud", 12, 2, 0x2580),
        )

        records = verify_invariant_literals(bytes(image), specs)

        self.assertEqual(records[0]["value"], "0xa0380000")
        self.assertEqual(records[1]["value"], "0x2580")
        with self.assertRaisesRegex(BotConsoleError, "literal flash"):
            verify_invariant_literals(
                bytes(image), (LiteralSpec("flash", 4, 4, 0xA0000000),)
            )

    def test_verifies_text_behind_a_pool_pointer(self) -> None:
        image = bytearray(64)
        poke_u32(image, 0, 32)
        poke_text(image, 32, "/tyCo/")
        spec = PointerTextSpec("prefix", 0, "/tyCo/")

        records = verify_pointer_texts(bytes(image), (spec,))

        self.assertEqual(records[0]["address"], "0x00000020")
        self.assertEqual(records[0]["text"], "/tyCo/")
        with self.assertRaisesRegex(BotConsoleError, "text prefix"):
            verify_pointer_texts(
                bytes(image), (PointerTextSpec("prefix", 0, "/tyCi/"),)
            )

    def test_verifies_version_local_literal_sites(self) -> None:
        image = bytearray(32)
        poke_u32(image, 8, 0x0013A8E4)
        variant = LayoutVariant(
            "probe", ("X2ED0001",), {"table": 0x0013A8E4, "derived": 1}
        )
        sites = (("table", 8), ("derived", None))

        records = verify_version_local_literals(bytes(image), variant, sites)

        self.assertEqual(records[0]["site"], "0x00000008")
        self.assertIsNone(records[1]["site"])
        with self.assertRaisesRegex(BotConsoleError, "literal table"):
            verify_version_local_literals(
                bytes(image),
                LayoutVariant("probe", ("X2ED0001",), {"table": 1, "derived": 1}),
                sites,
            )


class BotConsoleTableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.names = ("d", "call", COMMAND_TABLE_TERMINATOR)
        self.handlers = {
            "d": 0x000175B4,
            "call": 0x0001EFA0,
            COMMAND_TABLE_TERMINATOR: 0,
        }
        self.variant = LayoutVariant(
            "probe",
            ("X2ED0001",),
            {
                "command_table": 0x1000,
                "baud_table": 0x2000,
                "prom_block_table": 0x3000,
                "prom_status_block_table": 0x3000,
            },
        )
        self.image = bytearray(SYNTHETIC_IMAGE_BYTES)
        build_command_table(self.image, 0x1000, self.names, self.handlers)
        build_baud_table(self.image, 0x2000, ((9600, 0x9B00), (75, 0x0003), (0, 0)))
        build_prom_table(self.image, 0x3000, PROM_BLOCKS)
        poke_u32(self.image, PROM_FLASH_BASE_SITE, 0xA0380000)
        poke_u32(self.image, PROM_SIZE_FIELD_SITE, 0x3000 + 12)

    def test_reads_records_until_the_terminator(self) -> None:
        self.assertEqual(
            read_command_table(bytes(self.image), 0x1000, len(self.names)),
            (("d", 0x000175B4), ("call", 0x0001EFA0), (COMMAND_TABLE_TERMINATOR, 0)),
        )

    def test_rejects_a_table_without_a_terminator(self) -> None:
        names = ("d", "call", "ver", "m")
        build_command_table(
            self.image, 0x1000, names, {**self.handlers, "ver": 1, "m": 2}
        )

        with self.assertRaisesRegex(BotConsoleError, "no terminator record"):
            read_command_table(bytes(self.image), 0x1000, len(names) - 1)

    def test_verifies_the_command_registry(self) -> None:
        record = verify_command_registry(
            bytes(self.image), self.variant, self.names, self.handlers
        )

        self.assertEqual(record["record_count"], 3)
        self.assertEqual(record["executable_command_count"], 2)
        self.assertEqual(record["commands"][0], {"name": "d", "handler": "0x000175b4"})
        self.assertEqual(
            record["sha256"],
            hashlib.sha256(bytes(self.image[0x1000 : 0x1000 + 24])).hexdigest(),
        )

    def test_rejects_a_renamed_command(self) -> None:
        with self.assertRaisesRegex(BotConsoleError, "names differ"):
            verify_command_registry(
                bytes(self.image),
                self.variant,
                ("d", "dump", COMMAND_TABLE_TERMINATOR),
                self.handlers,
            )

    def test_rejects_a_moved_handler(self) -> None:
        with self.assertRaisesRegex(BotConsoleError, "command d resolves"):
            verify_command_registry(
                bytes(self.image),
                self.variant,
                self.names,
                {**self.handlers, "d": 0x00017424},
            )

    def test_rejects_a_command_without_a_handler(self) -> None:
        poke_u32(self.image, 0x1004, 0)

        with self.assertRaisesRegex(BotConsoleError, "command d has no handler"):
            verify_command_registry(
                bytes(self.image),
                self.variant,
                self.names,
                {COMMAND_TABLE_TERMINATOR: 0},
            )

    def test_verifies_the_baud_table(self) -> None:
        record = verify_baud_table(bytes(self.image), self.variant, 2)

        self.assertEqual(record["row_count"], 2)
        self.assertEqual(record["rows"][0]["status"], "matched")
        self.assertEqual(record["rows"][0]["produced_bps"], 9615.38)
        self.assertEqual(record["rows"][1]["status"], "unreachable")

    def test_reports_the_closest_divider_for_a_mismatched_row(self) -> None:
        build_baud_table(self.image, 0x2000, ((7200, 0x9B00), (0, 0)))

        record = verify_baud_table(bytes(self.image), self.variant, 1)

        self.assertEqual(record["rows"][0]["status"], "mismatched")
        self.assertEqual(
            record["rows"][0]["closest_divider"],
            {"clock_select": 0, "bit_rate_register": 207, "produced_bps": 7211.54},
        )

    def test_rejects_an_undeclared_divider_change(self) -> None:
        build_baud_table(self.image, 0x2000, ((9600, 0x4D00), (0, 0)))

        with self.assertRaisesRegex(BotConsoleError, "baud row 9600 is mismatched"):
            verify_baud_table(bytes(self.image), self.variant, 1)

    def test_rejects_an_unterminated_baud_table(self) -> None:
        build_baud_table(self.image, 0x2000, ((9600, 0x9B00), (19200, 0x4D00)))

        with self.assertRaisesRegex(BotConsoleError, "not terminated"):
            verify_baud_table(bytes(self.image), self.variant, 1)

    def test_declared_anomalies_stay_inside_the_reviewed_table(self) -> None:
        self.assertLessEqual(len(BAUD_ROW_STATUS), BAUD_TABLE_ROWS)
        for status in BAUD_ROW_STATUS.values():
            self.assertIn(status, ("unreachable", "mismatched"))

    def test_verifies_the_prom_block_table(self) -> None:
        record = verify_prom_blocks(bytes(self.image), self.variant)

        self.assertEqual(record["flash_base"], "0xa0380000")
        self.assertEqual(len(record["blocks"]), PROM_BLOCK_ROWS)
        self.assertEqual(record["blocks"][1]["true_prom_address"], "0xa03a0000")

    def test_rejects_a_changed_prom_block(self) -> None:
        build_prom_table(self.image, 0x3000, ((0, 0, 0x10, 0x20), *PROM_BLOCKS[1:]))

        with self.assertRaisesRegex(BotConsoleError, "PROM block 0"):
            verify_prom_blocks(bytes(self.image), self.variant)

    def test_rejects_a_status_command_reading_another_table(self) -> None:
        poke_u32(self.image, PROM_SIZE_FIELD_SITE, 0x4000)

        with self.assertRaisesRegex(BotConsoleError, "size field points to"):
            verify_prom_blocks(bytes(self.image), self.variant)

    def test_rejects_split_dump_and_status_tables(self) -> None:
        variant = LayoutVariant(
            "probe",
            ("X2ED0001",),
            {**self.variant.literals, "prom_status_block_table": 0x4000},
        )

        with self.assertRaisesRegex(BotConsoleError, "different tables"):
            verify_prom_blocks(bytes(self.image), variant)


class BotConsoleReportTests(unittest.TestCase):
    def analysis(self, image_id: str, release: str) -> dict[str, dict[str, Any]]:
        analysis = {name: {"id": name} for name in INVARIANT_SECTIONS}
        analysis.update({name: {"id": name} for name in IMAGE_SECTIONS})
        analysis["input"] = {"image_id": image_id}
        analysis["loader_identity"] = {"release": release}
        return analysis

    def test_splits_invariant_and_per_image_sections(self) -> None:
        invariants, per_image = split_sections(
            [self.analysis("first", "X2ED0001"), self.analysis("second", "X1EH0001")]
        )

        self.assertEqual(set(invariants), set(INVARIANT_SECTIONS))
        self.assertEqual(set(per_image[0]), set(IMAGE_SECTIONS))
        self.assertEqual(per_image[1]["input"]["image_id"], "second")

    def test_rejects_a_section_that_differs_between_images(self) -> None:
        first = self.analysis("first", "X2ED0001")
        second = self.analysis("second", "X1EH0001")
        second["baud_table"] = {"id": "changed"}

        with self.assertRaisesRegex(BotConsoleError, "section baud_table differs"):
            split_sections([first, second])

    def test_rejects_an_unexpected_section_set(self) -> None:
        analysis = self.analysis("first", "X2ED0001")
        analysis.pop("prom_blocks")

        with self.assertRaisesRegex(BotConsoleError, "analysis sections"):
            split_sections([analysis])


class BotConsoleRegistryTests(unittest.TestCase):
    def registry(self, root: Path, component: str) -> Path:
        payload = b"loader"
        (root / "work").mkdir(parents=True, exist_ok=True)
        (root / "work" / "image.bin").write_bytes(payload)
        registry = root / "images.toml"
        registry.write_text(
            "\n".join(
                (
                    "schema_version = 1",
                    "",
                    "[[image]]",
                    'id = "probe"',
                    'family = "X2E"',
                    f'component = "{component}"',
                    'release = "X2ED0001"',
                    'role = "data"',
                    'local_path = "work/image.bin"',
                    f"size_bytes = {len(payload)}",
                    f'sha256 = "{hashlib.sha256(payload).hexdigest()}"',
                    'byte_order = "little-endian"',
                    "",
                )
            ),
            encoding="utf-8",
        )
        return registry

    def test_rejects_an_unregistered_image(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = self.registry(root, "BOT")

            with self.assertRaisesRegex(BotConsoleError, "not a registered"):
                analyze_console_evidence(["absent"], registry_path=registry, root=root)

    def test_rejects_an_image_that_is_not_a_loader(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = self.registry(root, "APP")

            with self.assertRaisesRegex(BotConsoleError, "not a loader image"):
                analyze_console_evidence(["probe"], registry_path=registry, root=root)

    def test_requires_at_least_one_loader_image(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = self.registry(root, "APP")

            with self.assertRaisesRegex(BotConsoleError, "no loader image"):
                analyze_console_evidence(registry_path=registry, root=root)

    def test_selects_every_loader_image_by_default(self) -> None:
        def _image(identifier: str, component: str) -> FirmwareImage:
            return FirmwareImage(
                id=identifier,
                family="X2J",
                component=component,
                release="test",
                role="executable",
                local_path=f"work/{identifier}.bin",
                size_bytes=4,
                sha256="0" * 64,
                byte_order="little",
            )

        images = {
            "app": _image("app", "APP"),
            "loader": _image("loader", "BOT"),
        }

        self.assertEqual(
            [image.id for image in select_images(images, [])],
            ["loader"],
        )
        self.assertEqual(
            [image.id for image in select_images(images, ["app"])],
            ["app"],
        )


if __name__ == "__main__":
    unittest.main()
