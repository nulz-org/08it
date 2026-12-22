from __future__ import annotations

import json
from pathlib import Path
import unittest

SOURCE_PATH = Path(__file__).parents[1] / "refs" / "firmware-update-sources.json"
EVIDENCE_CLASSES = {"owned_exact", "official_primary", "secondary_report"}


@unittest.skipUnless(
    SOURCE_PATH.is_file(),
    "local gitignored refs/firmware-update-sources.json not present",
)
class FirmwareUpdateSourcesTests(unittest.TestCase):
    def test_source_register_has_stable_minimum_contract(self) -> None:
        report = json.loads(SOURCE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], 1)
        self.assertRegex(report["reviewed_on"], r"^\d{4}-\d{2}-\d{2}$")

        entries = report["entries"]
        identifiers = [entry["id"] for entry in entries]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertIn("owned-x2j92044", identifiers)
        self.assertIn("official-itb12-054b", identifiers)
        self.assertIn("local-s0047-0229-010-booklet", identifiers)

        for entry in entries:
            self.assertIn(entry["evidence_class"], EVIDENCE_CLASSES)
            self.assertIsInstance(entry["versions"], list)
            self.assertTrue(entry["acquisition_status"])
            self.assertTrue(entry["claims"])
            if entry["source_url"] is not None:
                self.assertTrue(entry["source_url"].startswith("https://"))

    def test_verified_sha256_is_limited_to_acquired_local_bytes(self) -> None:
        report = json.loads(SOURCE_PATH.read_text(encoding="utf-8"))
        entries = report["entries"]
        owned = next(entry for entry in entries if entry["id"] == "owned-x2j92044")
        self.assertEqual(len(owned["binary_identity"]["sha256"]), 64)

        european = next(
            entry for entry in entries if entry["id"] == "secondary-european-set"
        )
        artifacts = european["binary_identity"]["artifacts"]
        self.assertEqual(len(artifacts), 3)
        self.assertTrue(all(len(item["sha256"]) == 64 for item in artifacts))
        self.assertIn("local_exact", european["acquisition_status"])

        unacquired = [
            entry
            for entry in entries
            if "payload_not_acquired" in entry["acquisition_status"]
        ]
        self.assertTrue(
            all(
                not (entry.get("binary_identity") or {}).get("sha256")
                for entry in unacquired
            )
        )

    def test_source_links_and_provenance_boundary_are_preserved(self) -> None:
        report = json.loads(SOURCE_PATH.read_text(encoding="utf-8"))
        european = next(
            entry
            for entry in report["entries"]
            if entry["id"] == "secondary-european-set"
        )
        self.assertEqual(
            european["acquisition_status"],
            "two_multifamily_isos_available_local_exact",
        )
        self.assertEqual(len(european["payload_links"]), 2)
        self.assertIn(
            "not independently verified",
            european["binary_identity"]["provenance_boundary"],
        )


if __name__ == "__main__":
    unittest.main()
