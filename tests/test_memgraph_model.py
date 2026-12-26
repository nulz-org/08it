from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import tempfile
import tomllib
import unittest

from tools.memgraph.model import (
    GraphModelError,
    preflight,
    projection_lock_values,
    read_registry,
    validate_projection_lock,
)
from tools.single_source import ghidra_version

ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "defs" / "projection-locks.toml"


class MemgraphModelTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "defs").mkdir()
        (self.root / "refs").mkdir()
        (self.root / "work" / "export").mkdir(parents=True)
        self.image = bytes(range(64))
        self.image_path = self.root / "work" / "app.bin"
        self.image_path.write_bytes(self.image)
        self.image_sha256 = hashlib.sha256(self.image).hexdigest()
        self.region_sha256 = hashlib.sha256(self.image[:8]).hexdigest()
        self.report_path = self.root / "refs" / "evidence.json"
        self.report_path.write_text(
            json.dumps({"verified": {"function": "00001000", "feature": True}}),
            encoding="utf-8",
        )
        self.report_sha256 = hashlib.sha256(self.report_path.read_bytes()).hexdigest()
        self.registry_path = self.root / "defs" / "firmware-images.toml"
        self._write_registry()
        self._write_exports()
        self._write_sources()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_registry(self, *, executable_sha256: str | None = None) -> None:
        digest = executable_sha256 or self.image_sha256
        self.registry_path.write_text(
            "\n".join(
                (
                    "schema_version = 1",
                    "",
                    "[[image]]",
                    'id = "fixture-app"',
                    'family = "FIX"',
                    'component = "APP"',
                    'release = "FIX0001"',
                    'role = "executable"',
                    'local_path = "work/app.bin"',
                    "size_bytes = 64",
                    f'sha256 = "{digest}"',
                    'byte_order = "little-endian"',
                    "runtime_base = 0x00001000",
                    'processor = "Fixture:LE:32:default"',
                    'compiler_spec = "default"',
                    'ghidra_project = "fixture"',
                    'ghidra_program = "app.bin"',
                    'ghidra_export = "work/export"',
                    'definitions = "defs/fixture-app"',
                    "",
                    "[[image]]",
                    'id = "fixture-data"',
                    'family = "FIX"',
                    'component = "DSP"',
                    'release = "FIX0001"',
                    'role = "data"',
                    'local_path = "work/app.bin"',
                    "size_bytes = 64",
                    f'sha256 = "{self.image_sha256}"',
                    'byte_order = "opaque"',
                    "",
                )
            ),
            encoding="utf-8",
        )

    def _write_csv(self, name: str, fields: list[str], rows: list[list[str]]) -> None:
        with (self.root / "work" / "export" / name).open(
            "w", newline="", encoding="utf-8"
        ) as stream:
            writer = csv.writer(stream)
            writer.writerow(fields)
            writer.writerows(rows)

    def _write_exports(self, *, export_sha256: str | None = None) -> None:
        self._write_csv(
            "program.csv",
            [
                "program_name",
                "language_id",
                "compiler_spec_id",
                "image_base",
                "executable_sha256",
            ],
            [
                [
                    "app.bin",
                    "Fixture:LE:32:default",
                    "default",
                    "00000000",
                    export_sha256 or self.image_sha256,
                ]
            ],
        )
        self._write_csv(
            "funcs.csv",
            ["addr", "name", "size", "is_thunk", "is_external"],
            [
                ["00001000", "FUN_00001000", "8", "false", "false"],
                ["00001008", "FUN_00001008", "8", "false", "false"],
            ],
        )
        self._write_csv(
            "calls.csv",
            ["src", "dst"],
            [["00001000", "00001008"]],
        )
        self._write_csv(
            "xrefs.csv",
            ["func_addr", "site_addr", "target_addr", "kind", "via_addr"],
            [
                ["00001000", "00001002", "00001020", "R", ""],
                ["00001008", "00001008", "00001030", "P", "00001010"],
            ],
        )

    def _write_source_csv(
        self, suffix: str, fields: list[str], rows: list[list[str]]
    ) -> None:
        with (self.root / "defs" / f"fixture-app.{suffix}.csv").open(
            "w", newline="", encoding="utf-8"
        ) as stream:
            writer = csv.writer(stream)
            writer.writerow(fields)
            writer.writerows(rows)

    def _write_sources(
        self,
        *,
        region_sha256: str | None = None,
        image_sha256: str | None = None,
        report_pointer: str = "/verified/function",
        relationship_destination: str = "demo-feature",
        relationship_evidence: str | None = None,
    ) -> None:
        region = region_sha256 or self.region_sha256
        report = self.report_sha256
        image = image_sha256 or self.image_sha256
        self._write_source_csv(
            "functions",
            [
                "addr",
                "name",
                "semantics",
                "contract",
                "confidence",
                "contract_confidence",
                "evidence",
                "contract_evidence",
            ],
            [
                [
                    "00001000",
                    "fixture_entry",
                    "Initializes the fixture feature.",
                    "Returns after one resolved call.",
                    "code",
                    "code",
                    (
                        f"region:00001000+8@{region};"
                        f"report:refs/evidence.json@{report}#{report_pointer}"
                    ),
                    f"site:00001000;report:refs/evidence.json@{report}#{report_pointer}",
                ]
            ],
        )
        self._write_source_csv(
            "entities",
            [
                "kind",
                "key",
                "name",
                "numeric_value",
                "path",
                "semantics",
                "confidence",
                "evidence",
            ],
            [
                [
                    "Feature",
                    "demo-feature",
                    "Demo feature",
                    "",
                    "",
                    "Synthetic feature for loader verification.",
                    "code",
                    (
                        f"site:00001020;image:fixture-data@{image};"
                        f"report:refs/evidence.json@{report}#/verified/feature"
                    ),
                ]
            ],
        )
        evidence = relationship_evidence or (
            "claim:func/00001000/semantics;claim:entity/Feature/demo-feature/semantics"
        )
        self._write_source_csv(
            "relationships",
            [
                "id",
                "src_kind",
                "src_key",
                "type",
                "dst_kind",
                "dst_key",
                "semantics",
                "confidence",
                "evidence",
            ],
            [
                [
                    "fixture-initializes-feature",
                    "Function",
                    "00001000",
                    "INITIALIZES",
                    "Feature",
                    relationship_destination,
                    "Initializes the synthetic feature.",
                    "code",
                    evidence,
                ]
            ],
        )

    def test_preflight_binds_exact_image_exports_and_claims(self) -> None:
        projection = preflight(
            "fixture-app", registry_path=self.registry_path, root=self.root
        )

        self.assertEqual(projection.export.function_count, 2)
        self.assertEqual(projection.export.call_count, 1)
        self.assertEqual(projection.export.xref_count, 2)
        self.assertEqual(len(projection.reviewed_functions), 1)
        self.assertEqual(len(projection.entities), 1)
        self.assertEqual(len(projection.relationships), 1)
        self.assertEqual(len(projection.claims), 4)
        self.assertEqual(
            projection.effective_confidence[
                "rel/fixture-initializes-feature/semantics"
            ],
            "code",
        )
        self.assertRegex(projection.projection_sha256, r"^[0-9a-f]{64}$")
        self.assertEqual(
            projection.projection_sha256,
            preflight(
                "fixture-app", registry_path=self.registry_path, root=self.root
            ).projection_sha256,
        )

    def test_registry_supports_executable_and_data_images(self) -> None:
        images = read_registry(self.registry_path, root=self.root)

        self.assertEqual(set(images), {"fixture-app", "fixture-data"})
        self.assertEqual(images["fixture-app"].runtime_base, 0x1000)
        self.assertEqual(images["fixture-data"].role, "data")

    def test_checked_registry_contains_exact_peripheral_images(self) -> None:
        images = read_registry()
        expected = {
            "x2e-subcpu-vcan-v19": (
                61_556,
                "c4f105c2e428750828ebd595579782102a112fe06745b58f37df87fc746edc04",
            ),
            "x2e-dvd-mec-v000243": (
                4_196_468,
                "f3dd7b62f97963a3258857538763263e69468bb31a2cfd90e8764f83fd6f0288",
            ),
            "x2e-btfw-e0450": (
                949_076,
                "4d04ef4d1cade1a618a99de4de619b949c880b05f584c56b53a4f58387822096",
            ),
        }

        for image_id, (size_bytes, sha256) in expected.items():
            self.assertEqual(images[image_id].role, "data")
            self.assertEqual(images[image_id].size_bytes, size_bytes)
            self.assertEqual(images[image_id].sha256, sha256)

    def test_checked_registry_contains_exact_european_app_images(self) -> None:
        images = read_registry()
        expected = {
            "x1e-app-x1eh2001": (
                "X1E",
                "X1EH2001",
                33_309_140,
                "abb78f6bf7bb682c69bc56a05e8a6b78aea352881f1ccd9c9050b8a94e1ae42d",
            ),
            "x2e-app-x2ed2001": (
                "X2E",
                "X2ED2001",
                33_309_140,
                "ec63f4eabb68559b68b0427edcd23f6100df901c5c0e74adeb37d48af63d7757",
            ),
            "x3e-app-x3e82004": (
                "X3E",
                "X3E82004",
                33_309_140,
                "2828ed787b4c4d0cf6e6039fa6227a8b766e264a031645ebea0a095a26a6d3a1",
            ),
            "x1e-app-x1eg2001": (
                "X1E",
                "X1EG2001",
                33_385_700,
                "cad37644193ffdf53f682820a7335b4fdca212b8bd65d405265f55f6f71a687b",
            ),
            "x2e-app-x2ec2001": (
                "X2E",
                "X2EC2001",
                33_385_700,
                "2caa3c1aedd3edafada004691e8563aaa5988dda7bdb0e56cfefd3bf75c289e5",
            ),
            "x3e-app-x3e52005": (
                "X3E",
                "X3E52005",
                33_385_700,
                "2e7331bd7ee678f434c5fedf3da6af3061a89a4f34cacdb0083f0662c6786548",
            ),
        }
        for image_id, (family, release, size_bytes, sha256) in expected.items():
            image = images[image_id]
            self.assertEqual(image.role, "executable")
            self.assertEqual(image.family, family)
            self.assertEqual(image.release, release)
            self.assertEqual(image.runtime_base, 0x08002000)
            self.assertEqual(image.size_bytes, size_bytes)
            self.assertEqual(image.sha256, sha256)

    def test_checked_registry_contains_exact_european_loader_images(self) -> None:
        images = read_registry()
        expected = {
            "x1e-bot-x1eh0001": (
                "X1E",
                "X1EH0001",
                4_127_476,
                "978f445cd5e3109484e58ebab682c410454be8c79d9e80206d45fd4be5c76116",
            ),
            "x2e-bot-x2ed0001": (
                "X2E",
                "X2ED0001",
                4_127_476,
                "3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b",
            ),
            "x3e-bot-x3e80002": (
                "X3E",
                "X3E80002",
                4_127_476,
                "151b3713cc40fbca010e9e6c03c1b539f1e0bf6e95dfccb0ca0fca36a8cc4fdb",
            ),
            "x1e-bot-x1eg0001": (
                "X1E",
                "X1EG0001",
                4_127_188,
                "e6df0d772b4939ba8c6f957caf0b3a1f3acbdc038ae16b4a6142840d4d071883",
            ),
            "x2e-bot-x2ec0001": (
                "X2E",
                "X2EC0001",
                4_127_188,
                "d63964f9c1a4b52664c43c812260530cc1b5df3d2b71b07a0f15b2fa35e2aa9f",
            ),
            "x3e-bot-x3e50002": (
                "X3E",
                "X3E50002",
                4_127_188,
                "7f680e98463d9b10fc7d68c7dc1472d3146fdf50cc58906e57ee4925055d6aa9",
            ),
        }
        for image_id, (family, release, size_bytes, sha256) in expected.items():
            image = images[image_id]
            self.assertEqual(image.component, "BOT")
            self.assertEqual(image.family, family)
            self.assertEqual(image.release, release)
            self.assertEqual(image.runtime_base, 0x00000000)
            self.assertEqual(image.size_bytes, size_bytes)
            self.assertEqual(image.sha256, sha256)

        projected = images["x2e-bot-x2ed0001"]
        self.assertEqual(projected.role, "executable")
        self.assertEqual(projected.processor, "SuperH4:LE:32:default")
        self.assertEqual(projected.ghidra_program, "BOT0001")
        self.assertEqual(projected.definitions, "defs/x2e-bot-x2ed0001")
        for image_id in set(expected) - {"x2e-bot-x2ed0001"}:
            self.assertEqual(images[image_id].role, "data")

    def test_preflight_rejects_export_for_another_binary(self) -> None:
        self._write_exports(export_sha256="0" * 64)

        with self.assertRaisesRegex(GraphModelError, "identity mismatch"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_changed_exact_image(self) -> None:
        self.image_path.write_bytes(self.image[:-1] + b"x")

        with self.assertRaisesRegex(GraphModelError, "SHA-256"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_region_hash_mismatch(self) -> None:
        self._write_sources(region_sha256="f" * 64)

        with self.assertRaisesRegex(GraphModelError, "region SHA-256"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_missing_report_pointer(self) -> None:
        self._write_sources(report_pointer="/verified/missing")

        with self.assertRaisesRegex(GraphModelError, "JSON pointer component"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_changed_exact_report(self) -> None:
        self.report_path.write_text(
            json.dumps({"verified": {"function": "changed", "feature": True}}),
            encoding="utf-8",
        )

        with self.assertRaisesRegex(GraphModelError, "report SHA-256"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_report_without_exact_hash(self) -> None:
        source_path = self.root / "defs" / "fixture-app.functions.csv"
        content = source_path.read_text(encoding="utf-8").replace(
            f"@{self.report_sha256}#", "#"
        )
        source_path.write_text(content, encoding="utf-8")

        with self.assertRaisesRegex(GraphModelError, "must bind path, SHA-256"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_image_evidence_hash_mismatch(self) -> None:
        self._write_sources(image_sha256="f" * 64)

        with self.assertRaisesRegex(GraphModelError, "image evidence SHA-256"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_unresolved_semantic_endpoint(self) -> None:
        self._write_sources(relationship_destination="missing-feature")

        with self.assertRaisesRegex(GraphModelError, "unresolved dst endpoint"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_preflight_rejects_claim_dependency_cycle(self) -> None:
        self._write_sources(
            relationship_evidence="claim:rel/fixture-initializes-feature/semantics"
        )

        with self.assertRaisesRegex(GraphModelError, "dependency cycle"):
            preflight("fixture-app", registry_path=self.registry_path, root=self.root)

    def test_checked_full_projection_lock_is_compact_and_exact(self) -> None:
        with LOCK_PATH.open("rb") as stream:
            lock = tomllib.load(stream)

        self.assertEqual(lock["schema_version"], 1)
        self.assertEqual(len(lock["projection"]), 2)
        rows = {row["program_id"]: row for row in lock["projection"]}
        expected = {
            "x2j-app-x2j92044": {
                "function_count": 51917,
                "call_count": 161982,
                "xref_count": 1282042,
                "reviewed_function_count": 324,
                "entity_count": 173,
                "semantic_relationship_count": 528,
                "claim_count": 1346,
                "projection_sha256": (
                    "2e79a85e4cc995ffce9edd317e0c7d17de0058a677e93901f8766eb45d12fb39"
                ),
            },
            "x2e-bot-x2ed0001": {
                "function_count": 5975,
                "call_count": 12481,
                "xref_count": 85486,
                "reviewed_function_count": 31,
                "entity_count": 15,
                "semantic_relationship_count": 47,
                "claim_count": 122,
                "projection_sha256": (
                    "fb285ca7f1fbbae503fa0e12d510ec3fbe022df93db15b55bba1f7e69c01bd10"
                ),
            },
        }

        expected_ghidra = ghidra_version(ROOT)
        self.assertEqual(set(rows), set(expected))
        for program_id, values in expected.items():
            row = rows[program_id]
            self.assertEqual(row["ghidra_version"], expected_ghidra)
            for key, value in values.items():
                self.assertEqual(row[key], value)
            for field in (
                "program_sha256",
                "program_export_sha256",
                "function_export_sha256",
                "call_export_sha256",
                "xref_export_sha256",
                "projection_sha256",
            ):
                self.assertRegex(row[field], r"^[0-9a-f]{64}$")

    def test_checked_projection_contains_cross_family_loading_slice(self) -> None:
        source_prefix = ROOT / "defs" / "x2j-app-x2j92044"
        with source_prefix.with_suffix(".functions.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            functions = {row["addr"]: row for row in csv.DictReader(stream)}
        with source_prefix.with_suffix(".entities.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            entities = {
                (row["kind"], row["key"]): row for row in csv.DictReader(stream)
            }
        with source_prefix.with_suffix(".relationships.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            relationships = {row["id"]: row for row in csv.DictReader(stream)}

        self.assertEqual(functions["082ddf5c"]["name"], "PLD_selectLoadingMode")
        self.assertEqual(
            functions["082dba04"]["name"],
            "PLD_prepareCrossFamilyDirectories",
        )
        self.assertEqual(functions["082e13a0"]["name"], "PLD_createDirectory")
        self.assertEqual(
            functions["082dc948"]["name"],
            "PLD_outer_source_path_builder",
        )
        self.assertEqual(
            functions["082de528"]["name"],
            "PLD_standard_component_entry",
        )
        self.assertEqual(
            functions["082e0028"]["name"],
            "PLD_copyCandidateToTemporary",
        )
        self.assertEqual(
            functions["082d5d04"]["name"],
            "PUD_earlyBootStageDispatch",
        )
        self.assertEqual(
            functions["082d6b7e"]["name"],
            "PUD_loadBootPayload",
        )
        self.assertEqual(
            functions["082d6d04"]["name"],
            "PUD_scanBootStagingDirectory",
        )
        self.assertEqual(
            functions["082d70d8"]["name"],
            "PUD_loadSplashStage",
        )
        self.assertEqual(
            functions["082d71b0"]["name"],
            "PUD_PromUSBLoader",
        )
        self.assertEqual(
            entities[("StoragePath", "candidate-family-system-tree")]["path"],
            "/{candidate_bot_family}",
        )
        self.assertEqual(
            entities[("StoragePath", "installed-family-splash-tree")]["path"],
            "/{installed_bot_family}/SKIN/SPLASH/TYPE<n>",
        )
        self.assertEqual(
            entities[("StoragePath", "running-family-boot-flash-stage")]["path"],
            "/dev1/{running_app_family}/BOT/",
        )
        self.assertEqual(
            entities[("StoragePath", "running-family-splash-flash-stage")]["path"],
            "/dev1/{running_app_family}/SKIN/SPLASH/",
        )
        self.assertIn(
            "all six acquired European APP images",
            entities[("UpdateStage", "startup-boot-splash-flash")]["semantics"],
        )
        self.assertEqual(
            relationships["path-builder-reads-candidate-family"]["type"],
            "READS",
        )
        self.assertEqual(
            relationships["path-builder-reads-installed-family"]["type"],
            "READS",
        )
        self.assertEqual(
            relationships["cross-family-preparation-creates-system-tree"]["type"],
            "CREATES",
        )
        self.assertEqual(
            entities[("UpdateComponent", "app-image")]["path"],
            "/{candidate_bot_family}/APP/APP.TMP",
        )
        self.assertEqual(
            entities[("UpdateComponent", "dsp-image")]["numeric_value"],
            "7",
        )
        self.assertEqual(
            entities[("UpdateComponent", "xtp-image")]["numeric_value"],
            "8",
        )
        self.assertEqual(
            entities[("UpdateComponent", "skin-tree")]["numeric_value"],
            "2",
        )
        self.assertEqual(
            entities[("UpdateComponent", "boot-image")]["path"],
            "/{candidate_bot_family}/BOT/BOT.BIN",
        )
        self.assertEqual(
            entities[("UpdateComponent", "splash-image")]["numeric_value"],
            "4",
        )
        self.assertEqual(
            relationships["outer-source-selects-app-image"]["type"],
            "SELECTS",
        )
        self.assertEqual(
            relationships["component-entry-dispatches-pld-exe"]["type"],
            "DISPATCHES",
        )
        self.assertEqual(
            relationships["candidate-copy-updates-system-tree"]["type"],
            "UPDATES",
        )
        self.assertEqual(
            relationships["skin-copy-updates-system-tree"]["type"],
            "UPDATES",
        )
        self.assertEqual(
            relationships["boot-preparation-updates-system-tree"]["type"],
            "UPDATES",
        )
        self.assertEqual(
            relationships["splash-reader-reads-installed-tree"]["type"],
            "READS",
        )
        self.assertEqual(
            relationships["pud-dispatch-enters-startup-flash"]["type"],
            "DISPATCHES",
        )
        self.assertEqual(
            relationships["pud-stage-reads-boot-staging"]["type"],
            "READS",
        )
        self.assertEqual(
            relationships["pud-stage-reads-splash-staging"]["type"],
            "READS",
        )
        self.assertEqual(
            relationships["pud-stage-processes-boot-image"]["type"],
            "PROCESSES",
        )
        self.assertEqual(
            relationships["pud-stage-processes-splash-image"]["type"],
            "PROCESSES",
        )

    def _assert_checked_can_restart_and_cnftbl_slice(
        self,
        functions: dict[str, dict[str, str]],
        entities: dict[tuple[str, str], dict[str, str]],
        relationships: dict[str, dict[str, str]],
    ) -> None:
        self.assertEqual(functions["0920493c"]["name"], "VcanInfoGet_TrqCtrl_RN1")
        self.assertEqual(functions["09205aac"]["name"], "VcanInfoGet_METER_MFData1")
        self.assertEqual(functions["0920619c"]["name"], "VcanInfoGet_CLST_MFFastData1")
        self.assertEqual(functions["09201db8"]["name"], "HDLMFD_Update20ms")
        self.assertEqual(functions["091e44b8"]["name"], "MFD_HMI_retrieveMetric")
        self.assertEqual(functions["091e5be0"]["name"], "MFD_HMI_packSpeedAndGear")
        self.assertEqual(functions["091e5e34"]["name"], "MFD_HMI_packFuelRemainder")
        self.assertEqual(functions["091e8de8"]["name"], "MFD_HMI_convertPressure")
        self.assertEqual(
            entities[("CanSignal", "can-0x59a-engine-oil-temp")]["numeric_value"],
            "0x59a",
        )
        self.assertEqual(
            entities[("MfdMetric", "metric-fuel-remainder")]["numeric_value"],
            "12",
        )
        self.assertEqual(
            relationships["can-0x2d5-fuel-gauge-mfd-supplies-metric-fuel-remainder"][
                "type"
            ],
            "SUPPLIES",
        )
        self.assertEqual(
            relationships["can-0x2de-distance-to-empty-supplies-metric-fuel-remainder"][
                "type"
            ],
            "SUPPLIES",
        )
        self.assertEqual(
            relationships["can-0x5c5-fuel-low-84-supplies-metric-fuel-remainder"][
                "type"
            ],
            "SUPPLIES",
        )
        self.assertEqual(
            relationships["gear-packer-processes-gear-metric"]["dst_key"],
            "metric-gear-position",
        )

        # Restart chain from PLD completion through SYS_Load, BOOT marker, SYS_ctrl, and 0xa0000030.
        self.assertEqual(
            functions["082d3788"]["name"], "SYS_Load_handleCompletionMediaEvent"
        )
        self.assertEqual(functions["0848b1fc"]["name"], "IOM_Dsp_ejectDisc")
        self.assertEqual(functions["082be0e4"]["name"], "SYS_requestSystemReboot")
        self.assertEqual(functions["082cc124"]["name"], "SYS_ctrl_handleRebootRequest")
        self.assertEqual(functions["082ca880"]["name"], "SYS_powerFinalizer")
        self.assertEqual(functions["0820bd1c"]["name"], "SYS_resetWrapper")
        self.assertEqual(functions["080037a0"]["name"], "SYS_lowLevelReset")
        self.assertEqual(
            entities[("State", "reboot-boot-marker")]["path"], "0xb5ffff84"
        )
        self.assertEqual(
            entities[("UpdateStage", "app-to-bot-p2-restart")]["path"], "0xa0000030"
        )
        self.assertEqual(
            relationships["reboot-request-persists-boot-marker"]["type"], "PERSISTS"
        )
        self.assertEqual(
            relationships["low-level-reset-dispatches-p2-restart"]["dst_key"],
            "app-to-bot-p2-restart",
        )

        # UI language runtime and CNFTBL -> SYS_CNF configuration loading slices.
        self.assertEqual(functions["08aea774"]["name"], "HMI_LANG_selectLanguage")
        self.assertEqual(functions["08aead84"]["name"], "HMI_LANG_getStringEncoding")
        self.assertEqual(functions["08aeaf0c"]["name"], "HMI_LANG_getStringById")
        self.assertEqual(functions["08ae8b5c"]["name"], "HMI_encodingToCodecId")
        self.assertEqual(functions["08d7e99e"]["name"], "CNFTBL_selectFile")
        self.assertEqual(functions["08d7ee04"]["name"], "CNFTBL_validateChecksum")
        self.assertEqual(functions["08d7ee30"]["name"], "CNFTBL_transformToSysCnf")
        self.assertEqual(functions["082bcd14"]["name"], "SYS_CNF_verifyChecksum")
        self.assertEqual(functions["082bcdec"]["name"], "SYS_CNF_accumulateWordSum")
        self.assertEqual(functions["082c5824"]["name"], "SYS_CNF_loadTable")
        self.assertEqual(functions["082c5330"]["name"], "SYS_CNF_autoSelRead")
        self.assertEqual(
            entities[("Feature", "ui-string-localization")]["name"],
            "UI string localization",
        )
        self.assertEqual(
            entities[("StoragePath", "cnftbl-default-files")]["path"],
            "/dev1/X2J/CNFTBL/CONF08_*.BIN",
        )
        self.assertEqual(
            entities[("State", "sys-cnf-default-table")]["path"], "0x0a680168"
        )
        self.assertEqual(
            entities[("State", "sys-cnf-config-table")]["path"], "0x0a680944"
        )
        self.assertEqual(
            relationships["cnftbl-transformer-decodes-default-files"]["type"],
            "DECODES",
        )
        self.assertEqual(
            relationships["syscnf-autosel-supplies-vehicle-type"]["dst_key"],
            "vehicle-type",
        )
        self.assertEqual(
            relationships["config-table-supplies-vehicle-type"]["type"], "SUPPLIES"
        )

    def _assert_checked_sram_hmi_and_scpu_slice(
        self,
        functions: dict[str, dict[str, str]],
        entities: dict[tuple[str, str], dict[str, str]],
        relationships: dict[str, dict[str, str]],
    ) -> None:
        # SRAM reset boundaries, HVAC VehicleType 0x6141/0x6142, TLOG USB /x, and MGR_BT/DVD init.
        self.assertEqual(functions["0820b190"]["name"], "SRAM_validateAndResetLayout")
        self.assertEqual(functions["0820b53c"]["name"], "SRAM_clearFlexRegion")
        self.assertEqual(functions["0820b5a0"]["name"], "SRAM_clearFullRegion")
        self.assertEqual(functions["08c7db70"]["name"], "HVAC_adjustDriverTemp")
        self.assertEqual(functions["08c7e1b8"]["name"], "HVAC_adjustPassengerTemp")
        self.assertEqual(
            functions["091d6ce8"]["name"], "MGR_BT_isModulePresentByNaviType"
        )
        self.assertEqual(functions["082dc7f4"]["name"], "PLD_initBackgroundState")
        self.assertEqual(functions["089daf2c"]["name"], "USB_MgrFile_initAndRegistStg")
        self.assertEqual(functions["0921a6f4"]["name"], "MFD_File_rotateTraceLog")
        self.assertEqual(
            entities[("State", "sram-layout-schema")]["path"], "0xb5fe0000"
        )
        self.assertEqual(
            entities[("StoragePath", "tlog-usb-storage")]["path"], "/x/MFD/TLOG"
        )
        self.assertEqual(
            entities[("StoragePath", "lap-time-hdd-storage")]["path"],
            "/dev4/USER/MFD/TIME",
        )
        self.assertEqual(
            relationships["pld-bg-init-registers-dvd-mechanism"]["type"], "REGISTERS"
        )
        self.assertEqual(
            relationships["mfd-file-rotate-updates-tlog-usb"]["dst_key"],
            "tlog-usb-storage",
        )

        # Complete 31-slot HMI contracts, gauge scale/unit tables, gear RCL icons, and SCPU 0x64 CAN loss.
        self.assertEqual(functions["0885b62c"]["name"], "SCPU_handleDiagErrorNotify")
        self.assertEqual(functions["0885b764"]["name"], "SCPU_translateDiagStatusCode")
        self.assertEqual(functions["09207548"]["name"], "HDLMFD_VcanCallback")
        self.assertEqual(functions["0920c378"]["name"], "HDLMFD_OBJ_CarInfoSet")
        self.assertEqual(functions["091e6824"]["name"], "MFD_HMI_getWidgetFlags")
        self.assertEqual(functions["091f3e20"]["name"], "MFD_HMI_copyResourceVariant")
        self.assertEqual(functions["091f574c"]["name"], "MFD_HMI_drawGear")
        self.assertEqual(functions["091f6e04"]["name"], "MFD_HMI_drawAbsG")
        self.assertEqual(
            entities[("State", "scpu-diag-status-protocol")]["numeric_value"], "0x33"
        )
        self.assertEqual(
            entities[("State", "mfd-gauge-scale-unit-tables")]["path"], "0x0a172dd0"
        )
        self.assertEqual(
            entities[("State", "mfd-gforce-pointer-slots")]["numeric_value"], "5"
        )
        self.assertEqual(
            entities[("StoragePath", "mfd-gear-rcl-icons")]["path"],
            "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
        )
        self.assertEqual(
            relationships["hdlmfd-callback-processes-scpu-diag"]["type"], "PROCESSES"
        )
        self.assertEqual(
            relationships["draw-abs-g-reads-pointer-slots"]["dst_key"],
            "mfd-gforce-pointer-slots",
        )

    def _assert_checked_localization_and_subcpu_slice(
        self,
        functions: dict[str, dict[str, str]],
        entities: dict[tuple[str, str], dict[str, str]],
        relationships: dict[str, dict[str, str]],
    ) -> None:
        # Embedded FDL fonts, word-wrap codec gate, tuner band limits, BOT0001 dual-bank flasher,
        # /LOADING.DAT lifecycle, and PLD component 9 ECU_PROG staging.
        self.assertEqual(functions["080cbbd4"]["name"], "FONT_selectTable")
        self.assertEqual(functions["081ee970"]["name"], "DCW_GetCharWidth")
        self.assertEqual(functions["08adce70"]["name"], "HMI_isWordWrapCodec")
        self.assertEqual(functions["08ade16c"]["name"], "HMI_wrapTextCore")
        self.assertEqual(functions["08808ae0"]["name"], "ACL_Radio_isValidAmFreq")
        self.assertEqual(functions["08808b06"]["name"], "ACL_Radio_isValidFmFreq")
        self.assertEqual(functions["082da2d8"]["name"], "PLD_BootProg_dispatch")
        self.assertEqual(
            functions["082df2b8"]["name"], "PLD_Boot_verify3RegionChecksum"
        )
        self.assertEqual(functions["082c8cb4"]["name"], "SYS_probeLoadingDatOnBoot")
        self.assertEqual(functions["082db310"]["name"], "PLD_LoadingDat_delete")
        self.assertEqual(functions["082da438"]["name"], "PLD_EcuProg_dispatch")
        self.assertEqual(functions["082e2794"]["name"], "PLD_EcuProg_copyTree")
        self.assertEqual(
            entities[("State", "fdl-font-proportional-latin")]["path"], "0x081e023d"
        )
        self.assertEqual(
            entities[("State", "word-wrap-codec-gate")]["numeric_value"], "0x80ff0003"
        )
        self.assertEqual(
            entities[("State", "acl-radio-band-limits")]["path"], "0x08808ae0"
        )
        self.assertEqual(
            entities[("State", "bot-flash-region-table")]["path"], "0x0962d724"
        )
        self.assertEqual(
            entities[("StoragePath", "loading-dat-lifecycle")]["path"], "/LOADING.DAT"
        )
        self.assertEqual(
            entities[("UpdateComponent", "ecu-prog-staging")]["numeric_value"], "9"
        )
        self.assertEqual(
            relationships["word-wrap-predicate-gates-boundary"]["type"], "GATES"
        )
        self.assertEqual(
            relationships["bot-prog-dispatch-processes-regions"]["dst_key"],
            "bot-flash-region-table",
        )
        self.assertEqual(
            relationships["boot-probe-dispatches-sys-load"]["dst_key"], "082d2534"
        )
        self.assertEqual(
            relationships["ecu-prog-copy-updates-staging"]["dst_key"],
            "ecu-prog-staging",
        )

        # V-CAN Sub-CPU (VCAN_SUB.BIN v19) 31-slot AFCAN0 hardware RX ceiling and HVAC sharing.
        self.assertEqual(functions["088563f4"]["name"], "GDIC_SCPU_registHvacRx")
        self.assertEqual(functions["08857018"]["name"], "GDIC_SCPU_close")
        self.assertEqual(functions["0885b342"]["name"], "GDIC_SCPU_rxSelfTest")
        self.assertEqual(functions["0885b588"]["name"], "GDIC_SCPU_rxBusOff")
        self.assertEqual(functions["083453f8"]["name"], "IOM_AC_registHvacRx")
        self.assertEqual(functions["08346dfc"]["name"], "IOM_AC_onAllConnected")
        self.assertEqual(
            entities[("State", "subcpu-afcan0-rx-capacity")]["numeric_value"], "31"
        )
        self.assertEqual(
            entities[("State", "subcpu-busoff-protocol")]["numeric_value"], "0x63"
        )
        self.assertEqual(
            relationships["scpu-hvac-rx-updates-afcan0-capacity"]["dst_key"],
            "subcpu-afcan0-rx-capacity",
        )
        self.assertEqual(
            relationships["scpu-busoff-updates-busoff"]["dst_key"],
            "subcpu-busoff-protocol",
        )

    def test_checked_projection_contains_can_signals_metrics_and_restart_slice(
        self,
    ) -> None:
        source_prefix = ROOT / "defs" / "x2j-app-x2j92044"
        with source_prefix.with_suffix(".functions.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            functions = {row["addr"]: row for row in csv.DictReader(stream)}
        with source_prefix.with_suffix(".entities.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            entity_rows = list(csv.DictReader(stream))
            entities = {(row["kind"], row["key"]): row for row in entity_rows}
        with source_prefix.with_suffix(".relationships.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            relationships = {row["id"]: row for row in csv.DictReader(stream)}

        can_signals = [row for row in entity_rows if row["kind"] == "CanSignal"]
        mfd_metrics = [row for row in entity_rows if row["kind"] == "MfdMetric"]
        self.assertEqual(len(can_signals), 44)
        self.assertEqual(len(mfd_metrics), 22)
        self._assert_checked_can_restart_and_cnftbl_slice(
            functions, entities, relationships
        )
        self._assert_checked_sram_hmi_and_scpu_slice(functions, entities, relationships)
        self._assert_checked_localization_and_subcpu_slice(
            functions, entities, relationships
        )

    def test_checked_projection_contains_loader_console_slice(self) -> None:
        source_prefix = ROOT / "defs" / "x2e-bot-x2ed0001"
        with source_prefix.with_suffix(".functions.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            functions = {row["addr"]: row for row in csv.DictReader(stream)}
        with source_prefix.with_suffix(".entities.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            entities = {
                (row["kind"], row["key"]): row for row in csv.DictReader(stream)
            }
        with source_prefix.with_suffix(".relationships.csv").open(
            newline="", encoding="utf-8"
        ) as stream:
            relationships = {row["id"]: row for row in csv.DictReader(stream)}

        self.assertEqual(functions["000116c0"]["name"], "loader_console_device_setup")
        self.assertEqual(functions["000175b4"]["name"], "loader_console_dump_memory")
        self.assertEqual(functions["00017424"]["name"], "loader_console_read_memory")
        self.assertEqual(functions["0001efa0"]["name"], "loader_console_call_function")
        self.assertEqual(functions["00018c04"]["name"], "loader_console_dump_prom")
        self.assertEqual(
            functions["00018dbc"]["name"], "loader_console_report_prom_status"
        )
        self.assertEqual(functions["00040dc4"]["name"], "loader_console_scif_settings")
        self.assertEqual(
            entities[("StoragePath", "loader-console-device")]["path"], "/tyCo/0"
        )
        self.assertEqual(
            entities[("ConfigValue", "loader-console-bit-rate")]["numeric_value"],
            "9600",
        )
        self.assertEqual(
            entities[("ConfigValue", "scif-peripheral-clock")]["numeric_value"],
            "48000000",
        )
        self.assertEqual(
            entities[("StoragePath", "prom-parameter-area")]["path"], "0xa0380000"
        )
        self.assertEqual(relationships["console-device-binding"]["type"], "INITIALIZES")
        self.assertEqual(relationships["console-bit-rate-selection"]["type"], "SELECTS")
        self.assertEqual(
            relationships["prom-dump-reads-parameter-area"]["type"], "READS"
        )
        self.assertEqual(
            relationships["prom-dump-uses-dump-handler"]["dst_key"], "000175b4"
        )
        self.assertEqual(relationships["registry-binds-promd"]["dst_key"], "00018c04")
        self.assertEqual(
            relationships["registry-binds-d"]["src_key"], "loader-service-console"
        )

    def test_projection_lock_accepts_exact_preflight(self) -> None:
        projection = preflight(
            "fixture-app", registry_path=self.registry_path, root=self.root
        )
        values = projection_lock_values(projection)
        lock_path = self.root / "defs" / "projection-locks.toml"
        lines = ["schema_version = 1", "", "[[projection]]"]
        for key, value in values.items():
            if isinstance(value, int):
                lines.append(f"{key} = {value}")
            else:
                lines.append(f'{key} = "{value}"')
        lines.append('ghidra_version = "fixture"')
        lock_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        row = validate_projection_lock(projection, lock_path)

        self.assertEqual(row["projection_sha256"], projection.projection_sha256)

    def test_projection_lock_rejects_changed_digest(self) -> None:
        projection = preflight(
            "fixture-app", registry_path=self.registry_path, root=self.root
        )
        values = projection_lock_values(projection)
        values["projection_sha256"] = "0" * 64
        lock_path = self.root / "defs" / "projection-locks.toml"
        lines = ["schema_version = 1", "", "[[projection]]"]
        for key, value in values.items():
            if isinstance(value, int):
                lines.append(f"{key} = {value}")
            else:
                lines.append(f'{key} = "{value}"')
        lines.append('ghidra_version = "fixture"')
        lock_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        with self.assertRaisesRegex(GraphModelError, "projection lock differs"):
            validate_projection_lock(projection, lock_path)

    def test_local_image_allows_symlinked_work_storage_when_hash_matches(self) -> None:
        with tempfile.TemporaryDirectory() as external_dir:
            external_file = Path(external_dir) / "app.bin"
            external_file.write_bytes(self.image)
            self.image_path.unlink()
            self.image_path.symlink_to(external_file)

            projection = preflight(
                "fixture-app", registry_path=self.registry_path, root=self.root
            )
            self.assertEqual(projection.image.sha256, self.image_sha256)

    def test_local_image_rejects_paths_outside_work_or_artifacts(self) -> None:
        text = self.registry_path.read_text(encoding="utf-8").replace(
            'local_path = "work/app.bin"', 'local_path = "defs/app.bin"', 1
        )
        self.registry_path.write_text(text, encoding="utf-8")

        with self.assertRaisesRegex(GraphModelError, "work/ or artifacts/"):
            read_registry(self.registry_path, root=self.root)

    def test_tracked_report_still_rejects_external_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as external_dir:
            external_report = Path(external_dir) / "evidence.json"
            external_report.write_bytes(self.report_path.read_bytes())
            self.report_path.unlink()
            self.report_path.symlink_to(external_report)

            with self.assertRaisesRegex(GraphModelError, "escapes repository"):
                preflight(
                    "fixture-app", registry_path=self.registry_path, root=self.root
                )


if __name__ == "__main__":
    unittest.main()
