import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools.qemu_sh4_execution import (
    EXPECTED_MFDP_SHA256,
    EXPECTED_MODULE_CODE_SHA256,
    EXPECTED_MODULE_LISTING_SHA256,
    EXPECTED_MODULE_SHA256,
    EXPECTED_STAGE0_LISTING_SHA256,
    EXPECTED_STAGE0_SHA256,
    EXPECTED_STAGE1_LISTING_SHA256,
    EXPECTED_STAGE1_SHA256,
    MFM1_CALLBACK_SCENARIOS,
    MFM1_CONSOLE_MODULE_SCENARIOS,
    MFM1_EVENT_SCENARIOS,
    MFM1_PREPARE_TRANSPORT_SCENARIOS,
    MFM1_PREPARE_VALIDATION_SCENARIOS,
    MFM1_QEMU_SCENARIOS,
    MFM1_WORKER_SCENARIOS,
    STAGE0_GHIDRA_SCENARIOS,
    STAGE1_CALLBACK_SCENARIOS,
    STAGE1_INITIAL_TRANSPORT_SCENARIOS,
    STAGE1_QEMU_SCENARIOS,
    STAGE1_USB_COMMIT_SCENARIOS,
    STAGE1_VALIDATION_SCENARIOS,
    STAGE1_WORKER_SCENARIOS,
    CoverageTarget,
    GdbRemote,
    InstructionCoverageTrace,
    QemuExecutionError,
    build_mfd1,
    build_mfm1_callback_cases,
    build_mfm1_cases,
    build_mfm1_console_module_cases,
    build_mfm1_event_cases,
    build_mfm1_prepare_transport_cases,
    build_mfm1_validation_cases,
    build_mfm1_worker_cases,
    build_stage0_cases,
    build_stage1_callback_cases,
    build_stage1_fixture_module,
    build_stage1_initial_cases,
    build_stage1_usb_commit_cases,
    build_stage1_validation_cases,
    build_stage1_worker_cases,
    decode_u32_words,
    require_artifact,
    require_listing_target,
)

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "qemu_sh4_execution.py"
REPORT = ROOT / "refs" / "app-mfd-qemu-execution-evidence.json"
EXPECTED_REPORT_RUNNER_SHA256 = (
    "782c4193c32634d57b073aa7173f85a486b08614cfdb30d438222714a5b80801"
)


class QemuSh4ExecutionTests(unittest.TestCase):
    def test_gdb_packet_and_escape_contract(self) -> None:
        self.assertEqual(GdbRemote.frame(b"?"), b"$?#3f")
        self.assertEqual(
            GdbRemote.unescape(bytes([0x41, 0x7D, 0x04, 0x42])),
            b"A$B",
        )
        with self.assertRaises(QemuExecutionError):
            GdbRemote.unescape(b"truncated}")

    def test_word_decoder_rejects_partial_input(self) -> None:
        self.assertEqual(decode_u32_words(bytes.fromhex("78563412")), [0x12345678])
        with self.assertRaises(QemuExecutionError):
            decode_u32_words(b"\x00\x01")

    def _assert_trace_and_parity(
        self, report: dict[str, object], scenarios: list[dict[str, object]]
    ) -> None:
        coverage = report["coverage"]
        assert isinstance(coverage, dict)
        trace = coverage["instruction_trace"]
        trace_targets = trace["targets"]
        expected_trace = {
            "stage0": {
                "instructions": 158,
                "branches": 17,
                "listing": EXPECTED_STAGE0_LISTING_SHA256,
                "address_hash": (
                    "b3453f90d488f8876ef911f155a4faf470c371b0cfcc4940be0d122b2912bd86"
                ),
            },
            "stage1": {
                "instructions": 601,
                "branches": 79,
                "listing": EXPECTED_STAGE1_LISTING_SHA256,
                "address_hash": (
                    "9b8b493536d342357de9dcd7d3a7176bb7d9aa8575805cf401af80da821f2906"
                ),
            },
            "mfm1": {
                "instructions": 2056,
                "branches": 258,
                "listing": EXPECTED_MODULE_LISTING_SHA256,
                "address_hash": (
                    "2d15ae9cc21a043caffd6381a35861c595bafdb7af239af9e41db9318ba38ff3"
                ),
            },
        }
        self.assertEqual(set(trace_targets), set(expected_trace))
        for name, expected in expected_trace.items():
            target = trace_targets[name]
            self.assertEqual(target["status"], "PASS")
            self.assertEqual(
                target["instruction_addresses_expected"],
                expected["instructions"],
            )
            self.assertEqual(
                target["instruction_addresses_visited"],
                expected["instructions"],
            )
            self.assertEqual(
                len(target["instruction_addresses"]), expected["instructions"]
            )
            self.assertEqual(
                target["instruction_address_set_sha256"],
                expected["address_hash"],
            )
            self.assertEqual(
                target["conditional_branches_expected"], expected["branches"]
            )
            self.assertEqual(
                target["conditional_branches_visited"], expected["branches"]
            )
            self.assertEqual(
                target["conditional_outcomes_expected"], expected["branches"] * 2
            )
            self.assertEqual(
                target["conditional_outcomes_visited"], expected["branches"] * 2
            )
            self.assertEqual(len(target["conditional_branches"]), expected["branches"])
            self.assertTrue(
                all(
                    branch["outcomes"] == ["not-taken", "taken"]
                    for branch in target["conditional_branches"]
                )
            )
            self.assertEqual(target["listing"]["sha256"], expected["listing"])
            self.assertTrue(target["listing"]["instruction_bytes_match_exact_code"])
        stage0_parity = coverage["stage0_ghidra_scenario_parity"]
        self.assertTrue(stage0_parity["complete"])
        self.assertEqual(stage0_parity["expected"], 19)
        self.assertEqual(stage0_parity["executed"], 19)
        self.assertEqual(stage0_parity["scenario_ids"], list(STAGE0_GHIDRA_SCENARIOS))
        stage1_parity = coverage["stage1_ghidra_scenario_parity"]
        self.assertTrue(stage1_parity["complete"])
        self.assertEqual(stage1_parity["expected"], 68)
        self.assertEqual(stage1_parity["executed"], 68)
        self.assertEqual(stage1_parity["remaining"], 0)
        self.assertEqual(
            stage1_parity["scenario_ids"],
            list(STAGE1_QEMU_SCENARIOS),
        )
        mfm1_parity = coverage["mfm1_ghidra_scenario_parity"]
        self.assertTrue(mfm1_parity["complete"])
        self.assertEqual(mfm1_parity["expected"], 230)
        self.assertEqual(mfm1_parity["executed"], 230)
        self.assertEqual(mfm1_parity["remaining"], 0)
        self.assertEqual(
            mfm1_parity["scenario_ids"],
            list(MFM1_QEMU_SCENARIOS),
        )
        boundary = report["implementation_boundary"]
        assert isinstance(boundary, dict)
        self.assertFalse(boundary["deployable"])
        self._assert_checked_scenario_details(scenarios)

    def _assert_checked_scenario_details(
        self, scenarios: list[dict[str, object]]
    ) -> None:
        by_id: dict[str, dict[str, object]] = {
            str(scenario["id"]): scenario for scenario in scenarios
        }
        self.assertEqual(
            by_id["stage0:descriptor-init-publishes-ready-last"]["stock_init_control"],
            ["0x3144464d", "0x00000000", "0x00000001", "0x00000000"],
        )
        self.assertEqual(
            by_id["stage0:usb-negative-read"]["call_sequence"],
            ["stock_warning", "open", "read", "close"],
        )
        control_words = by_id["stage0:usb-cache-failure"]["control_words"]
        assert isinstance(control_words, list)
        self.assertEqual(control_words[3], "0x00000000")
        self.assertEqual(
            by_id["stage0:usb-success-partial-reads"]["stage1_observation"],
            {
                "control": "0x0eccd510",
                "entry_before_call": "0x00000000",
                "event": "0x00000001",
            },
        )
        init_ctrl = by_id["stage1:initialize-winner-and-invalid-event"]["control"]
        busy_ret = by_id["stage1:initialize-observer-busy"]["return"]
        assert isinstance(init_ctrl, dict)
        assert isinstance(busy_ret, dict)
        self.assertEqual(init_ctrl["abi"], "0x00010000")
        self.assertEqual(busy_ret["r0"], "0xffffffff")
        self.assertEqual(
            by_id["stage1:usb-ineligible-after-read"]["call_sequence"],
            [
                "usb_eligible",
                "malloc",
                "open",
                "read",
                "read",
                "close",
                "usb_eligible",
                "free",
            ],
        )
        self.assertEqual(
            by_id["stage1:validate-short"]["call_sequence"],
            [
                "usb_eligible",
                "malloc",
                "open",
                "read",
                "read",
                "close",
                "usb_eligible",
                "free",
            ],
        )
        self.assertEqual(by_id["stage1:validate-payload-crc"]["crc_call_count"], 1)
        self.assertEqual(by_id["stage1:validate-can-crc"]["crc_call_count"], 2)
        self.assertEqual(
            by_id["stage1:validate-locked-id"]["control"],
            {
                "active_base": "0x00000000",
                "pending_base": "0x00000000",
                "registered_count": 2,
                "registered_ids": ["0x123", "0x555"],
                "registration_locked": 1,
            },
        )
        self.assertEqual(
            by_id["stage1:usb-publish-candidate"]["dynamic_events"],
            ["candidate:0"],
        )
        self.assertEqual(
            by_id["stage1:worker-start-failure-retains-handle"]["handles"],
            ["0x00000015"],
        )
        self.assertEqual(
            by_id["stage1:worker-replacement-success"]["call_sequence"],
            ["candidate:1", "old:3", "free", "candidate:2"],
        )
        self.assertEqual(
            by_id["stage1:callback-block-race-drain"]["mutations"],
            ["0x0ecce4a2"],
        )
        self.assertEqual(
            by_id["stage1:callback-dynamic-dispatch"]["dynamic_events"],
            ["old:callback"],
        )
        self.assertEqual(
            by_id["mfm1:prepare-success-partial"]["call_sequence"],
            [
                "usb_eligible",
                "open",
                "read",
                "read",
                "read",
                "read",
                "read",
                "close",
                "usb_eligible",
                "crc32",
            ],
        )
        num_ret = by_id["mfm1:validate-numeric-equal-upper-bound"]["return"]
        adopt_ret = by_id["mfm1:console-module-adopt-callback-blocked-race"]["return"]
        assert isinstance(num_ret, dict)
        assert isinstance(adopt_ret, dict)
        self.assertEqual(num_ret["r0"], "0xffffffff")
        self.assertEqual(
            by_id["mfm1:callback-publishes-alternate-slot"]["mailbox"],
            {
                "generation": 2,
                "slot": 0,
                "payload": "0046640000000000",
                "dlc": 8,
                "tick": "0x00000064",
            },
        )
        self.assertEqual(
            by_id["mfm1:worker-valid-scalars"]["hmi"],
            {
                "target_3_offset_0x4": "0x00000014",
                "target_3_offset_0x0": "0x00000002",
                "target_11_offset_0x4": "0x00000064",
            },
        )
        self.assertEqual(
            by_id["mfm1:worker-mailbox-generation-race"]["mutations"],
            ["0x10000aa6"],
        )
        self.assertEqual(adopt_ret["r0"], "0xffffffff")
        for gforce_target in range(16, 21):
            g_ret = by_id[f"mfm1:validate-target-excluded-{gforce_target}"]["return"]
            assert isinstance(g_ret, dict)
            self.assertEqual(g_ret["r0"], "0xffffffff")

    def test_checked_report_binds_exact_runner_inputs_and_scenarios(self) -> None:
        report = json.loads(REPORT.read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], 8)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(TOOL.is_file())
        self.assertEqual(report["runner"]["path"], "tools/qemu_sh4_execution.py")
        self.assertEqual(report["runner"]["sha256"], EXPECTED_REPORT_RUNNER_SHA256)
        self.assertEqual(report["engine"]["name"], "qemu-system-sh4")
        self.assertEqual(report["engine"]["cpu"], "sh7751r")
        self.assertEqual(report["engine"]["machine"], "none")
        self.assertEqual(report["engine"]["gdb_register_packet_bytes"], 236)

        self.assertEqual(report["inputs"]["stage0"]["sha256"], EXPECTED_STAGE0_SHA256)
        self.assertEqual(report["inputs"]["stage1"]["sha256"], EXPECTED_STAGE1_SHA256)
        self.assertEqual(report["inputs"]["module"]["sha256"], EXPECTED_MODULE_SHA256)
        self.assertEqual(
            report["inputs"]["module"]["code_sha256"],
            EXPECTED_MODULE_CODE_SHA256,
        )
        self.assertEqual(report["inputs"]["mfdp"]["sha256"], EXPECTED_MFDP_SHA256)

        expected_scenarios = [
            "core_smoke",
            *(f"stage0:{name}" for name in STAGE0_GHIDRA_SCENARIOS),
            *(f"stage1:{name}" for name in STAGE1_QEMU_SCENARIOS),
            *(f"mfm1:{name}" for name in MFM1_QEMU_SCENARIOS),
            "stage1_prepare_exact_module",
            "stage1_activate_exact_module",
            "parameter_frame_pipeline",
            "module_unknown_event",
            "module_callback_generation_filter",
            "module_activate_prepared",
        ]
        scenarios = report["scenarios"]
        self.assertEqual([scenario["id"] for scenario in scenarios], expected_scenarios)
        self.assertTrue(all(scenario["status"] == "PASS" for scenario in scenarios))
        self.assertEqual(report["coverage"]["scenario_count"], len(expected_scenarios))
        self.assertTrue(report["coverage"]["complete_instruction_coverage"])
        self.assertTrue(report["coverage"]["complete_conditional_outcome_coverage"])
        self.assertTrue(report["coverage"]["end_to_end_parameter_pipeline"])
        self._assert_trace_and_parity(report, scenarios)
        by_id = {scenario["id"]: scenario for scenario in scenarios}
        self.assertEqual(
            by_id["mfm1:console-query-slot-one"]["return"]["r0"],
            "0x0eccd8d8",
        )
        self.assertEqual(
            by_id["mfm1:console-adopt-slot-one"]["state_words"][8],
            "0x0eccd8d8",
        )
        self.assertEqual(
            by_id["mfm1:console-module-allocate"]["return"]["r0"],
            "0x10020000",
        )
        self.assertEqual(
            by_id["mfm1:console-module-allocate"]["state_words"][14],
            "0x10020000",
        )
        self.assertEqual(
            by_id["mfm1:console-module-adopt-success"]["call_sequence"],
            ["crc32", "crc32", "cache_sync", "candidate:9"],
        )
        self.assertEqual(
            by_id["mfm1:console-module-adopt-success"]["dynamic_events"],
            ["candidate:9"],
        )
        self.assertEqual(
            by_id["mfm1:console-module-cancel"]["freed_addresses"],
            ["0x10020000"],
        )
        self.assertEqual(
            by_id["mfm1:worker-adopts-pending-descriptor"]["state_words"][13],
            "0x00000008",
        )
        self.assertEqual(
            by_id["stage1_prepare_exact_module"]["pending"]["pending_base"],
            "0x10000000",
        )
        self.assertEqual(
            by_id["stage1_activate_exact_module"]["registration_request"][2],
            "0x00000666",
        )
        self.assertEqual(
            by_id["parameter_frame_pipeline"]["hmi"]["content_3"][:2],
            ["0x00000002", "0x00000032"],
        )
        self.assertEqual(
            by_id["parameter_frame_pipeline"]["hmi"]["content_11"][:2],
            ["0x00000002", "0x0000003c"],
        )
        self.assertEqual(by_id["module_unknown_event"]["return"]["r0"], "0xffffffff")
        activation_state = by_id["module_activate_prepared"]["state_words"]
        self.assertEqual(
            activation_state[6:8],
            ["0x00000001", "0x00000000"],
        )
        self.assertEqual(activation_state[8:], ["0x00000000"] * 7)

    def test_stage0_case_inventory_matches_ghidra_matrix(self) -> None:
        cases = build_stage0_cases(build_mfd1(bytes.fromhex("00e00b000900")))
        self.assertEqual(
            [case.scenario_id for case in cases], list(STAGE0_GHIDRA_SCENARIOS)
        )
        self.assertEqual(len(cases), 19)
        self.assertEqual(
            next(
                case.read_results
                for case in cases
                if case.scenario_id == "usb-success-partial-reads"
            ),
            (5, 7, 6, 0),
        )

    def test_stage1_initial_inventory_and_fixture_match_ghidra_matrix(self) -> None:
        cases = build_stage1_initial_cases()
        self.assertEqual(
            [case.scenario_id for case in cases],
            list(STAGE1_INITIAL_TRANSPORT_SCENARIOS),
        )
        self.assertEqual(len(cases), 14)
        module = build_stage1_fixture_module(2)
        self.assertEqual(len(module), 76)
        self.assertEqual(module[0:4], b"MFM1")
        self.assertEqual(int.from_bytes(module[0x2C:0x2E], "little"), 2)
        self.assertEqual(module[0x40:0x44], bytes.fromhex("23015604"))

    def test_stage1_validation_inventory_matches_ghidra_matrix(self) -> None:
        cases = build_stage1_validation_cases()
        self.assertEqual(
            [case.scenario_id for case in cases],
            list(STAGE1_VALIDATION_SCENARIOS),
        )
        self.assertEqual(len(cases), 27)
        by_id = {case.scenario_id: case for case in cases}
        self.assertEqual(len(by_id["validate-short"].file_data), 65)
        self.assertEqual(
            [case.expected_crc_calls for case in cases[:12]],
            [0] * 12,
        )
        self.assertEqual(by_id["validate-payload-crc"].expected_crc_calls, 1)
        self.assertTrue(all(case.expected_crc_calls == 2 for case in cases[13:]))
        self.assertEqual(
            int.from_bytes(
                by_id["validate-standard-id"].file_data[0x40:0x42],
                "little",
            ),
            0x800,
        )
        self.assertEqual(
            by_id["validate-locked-id"].registered_ids,
            (0x123, 0x555),
        )
        self.assertEqual(len(by_id["validate-no-id-callback"].file_data), 72)

    def test_remaining_stage1_inventories_match_ghidra_matrix(self) -> None:
        usb_cases = build_stage1_usb_commit_cases()
        worker_cases = build_stage1_worker_cases()
        callback_cases = build_stage1_callback_cases()
        self.assertEqual(
            [case.scenario_id for case in usb_cases],
            list(STAGE1_USB_COMMIT_SCENARIOS),
        )
        self.assertEqual(
            [case.scenario_id for case in worker_cases],
            list(STAGE1_WORKER_SCENARIOS),
        )
        self.assertEqual(
            [case.scenario_id for case in callback_cases],
            list(STAGE1_CALLBACK_SCENARIOS),
        )
        self.assertEqual(len(STAGE1_QEMU_SCENARIOS), 68)
        self.assertEqual(
            next(
                case.expected_start_handles
                for case in worker_cases
                if case.scenario_id == "worker-start-retry-with-retained-handle"
            ),
            (21,),
        )
        self.assertTrue(
            next(
                case.expected_drain
                for case in callback_cases
                if case.scenario_id == "callback-entry-disappears"
            )
        )

    def test_mfm1_inventories_match_complete_ghidra_matrix(self) -> None:
        groups = (
            (build_mfm1_event_cases(), MFM1_EVENT_SCENARIOS),
            (
                build_mfm1_console_module_cases(bytes(5120)),
                MFM1_CONSOLE_MODULE_SCENARIOS,
            ),
            (
                build_mfm1_prepare_transport_cases(),
                MFM1_PREPARE_TRANSPORT_SCENARIOS,
            ),
            (build_mfm1_validation_cases(), MFM1_PREPARE_VALIDATION_SCENARIOS),
            (build_mfm1_callback_cases(), MFM1_CALLBACK_SCENARIOS),
            (build_mfm1_worker_cases(), MFM1_WORKER_SCENARIOS),
        )
        for cases, expected in groups:
            self.assertEqual(
                [case.scenario_id for case in cases],
                list(expected),
            )
        cases = build_mfm1_cases()
        self.assertEqual(
            [case.scenario_id for case in cases],
            list(MFM1_QEMU_SCENARIOS),
        )
        self.assertEqual(len(cases), 230)
        by_id = {case.scenario_id: case for case in cases}
        self.assertEqual(
            by_id["validate-two-frames"].module_can_ids,
            (0x100, 0x200),
        )
        self.assertTrue(by_id["callback-publishes-alternate-slot"].seed_mailbox)
        self.assertEqual(
            by_id["callback-publishes-alternate-slot"].expected_mailbox_generation,
            2,
        )
        self.assertTrue(
            by_id["worker-mailbox-generation-race"].mutate_mailbox_during_copy
        )
        self.assertEqual(
            by_id["console-adopt-slot-one"].event_arg5,
            len(by_id["console-adopt-slot-one"].replacement_descriptor or b""),
        )
        self.assertEqual(
            by_id["worker-adopts-pending-descriptor"].pending_address,
            by_id["worker-adopts-pending-descriptor"].replacement_address,
        )
        self.assertEqual(
            by_id["console-module-allocate"].expected_state,
            ((0x38, 0x10020000),),
        )
        self.assertEqual(
            by_id["console-module-adopt-success"].expected_candidate_prepare_calls,
            1,
        )
        self.assertEqual(
            by_id["console-module-cancel"].expected_free_addresses,
            (0x10020000,),
        )

    def test_artifact_guard_rejects_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact.bin"
            path.write_bytes(b"ABCD")
            with self.assertRaises(QemuExecutionError):
                require_artifact(path, 4, "0" * 64, "fixture")

    def test_listing_parser_binds_instruction_bytes_and_excludes_data(self) -> None:
        listing = (
            "00001000  00e0  mov #0x0,r0\n"
            "00001002  0189  bt 0x00001008\n"
            "00001004  00000000  .long 0x00000000\n"
        ).encode("ascii")
        code = bytes.fromhex("00e0018900000000")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.lst"
            path.write_bytes(listing)
            target = require_listing_target(
                path,
                name="fixture",
                code=code,
                base_address=0x1000,
                nominal_base_address=0x1000,
                expected_size=len(listing),
                expected_lines=3,
                expected_sha256=hashlib.sha256(listing).hexdigest(),
                expected_instructions=2,
                expected_branches=1,
            )
        self.assertEqual(target.instructions, frozenset((0x1000, 0x1002)))
        self.assertEqual(target.branches, frozenset((0x1002,)))

    def test_trace_resolves_delayed_and_nondelayed_branch_outcomes(self) -> None:
        base = 0x2000
        target = CoverageTarget(
            name="fixture",
            base_address=base,
            code=bytes.fromhex("0189018d09000000"),
            instructions=frozenset((base, base + 2, base + 4)),
            branches=frozenset((base, base + 2)),
            listing_path="fixture.lst",
            listing_size_bytes=0,
            listing_lines=0,
            listing_sha256="0" * 64,
        )
        trace = InstructionCoverageTrace([target])
        trace.activate("fixture")
        trace.record_step(base, base + 2)
        trace.record_step(base, base + 6)
        trace.record_step(base + 2, base + 4)
        trace.record_step(base + 4, base + 6)
        trace.record_step(base + 2, base + 4)
        trace.record_step(base + 4, base + 8)
        trace.verify_complete()
        report = trace.report()["targets"]["fixture"]
        self.assertEqual(report["conditional_outcomes_visited"], 4)
        self.assertTrue(report["conditional_branches"][1]["delay_slot"])


if __name__ == "__main__":
    unittest.main()
