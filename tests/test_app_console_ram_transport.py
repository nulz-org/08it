from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tools.app_console_ram_transport import (
    CACHE_SYNC_FUNCTION_ADDRESS,
    CRC32_FUNCTION_ADDRESS,
    ConsoleRamTransportError,
    build_memory_write_sessions,
    generate_transport,
    main,
    replay_transcript,
    verify_generated_transport,
)


class AppConsoleRamTransportTests(unittest.TestCase):
    def test_aligned_words_are_encoded_in_target_little_endian_order(self) -> None:
        payload = bytes(range(1, 9))

        generated = generate_transport(
            payload,
            0x10000000,
            0x10000000,
            0x10000100,
        )

        self.assertEqual(
            generated.transcript,
            "\n".join(
                (
                    "m 0x10000000,4",
                    "04030201",
                    "08070605",
                    "q",
                    "call 0x0905d4e0,0,0x10000000,0x00000008",
                    "",
                )
            ),
        )
        replayed = replay_transcript(generated.transcript)
        self.assertEqual(
            bytes(replayed.memory[address] for address in sorted(replayed.memory)),
            payload,
        )

    def test_unaligned_start_uses_byte_edges_and_aligned_words(self) -> None:
        payload = bytes(range(10))

        sessions = build_memory_write_sessions(payload, 0x10000001)

        self.assertEqual(
            [
                (
                    session.payload_offset,
                    session.destination_address,
                    session.access_width_bytes,
                    session.size_bytes,
                )
                for session in sessions
            ],
            [
                (0, 0x10000001, 1, 3),
                (3, 0x10000004, 4, 4),
                (7, 0x10000008, 1, 3),
            ],
        )
        generated = generate_transport(
            payload,
            0x10000001,
            0x10000000,
            0x10000100,
        )
        verify_generated_transport(
            payload,
            0x10000001,
            generated.transcript,
            executable=False,
        )

    def test_all_word_tail_lengths_replay_exactly(self) -> None:
        for tail_size in (1, 2, 3):
            with self.subTest(tail_size=tail_size):
                payload = bytes(range(4 + tail_size))
                generated = generate_transport(
                    payload,
                    0x10000000,
                    0x10000000,
                    0x10000100,
                )
                replayed = replay_transcript(generated.transcript)
                self.assertEqual(len(replayed.memory), len(payload))
                self.assertEqual(
                    bytes(
                        replayed.memory[0x10000000 + index]
                        for index in range(len(payload))
                    ),
                    payload,
                )

    def test_interval_validation_rejects_empty_and_out_of_range_payloads(self) -> None:
        cases = (
            (b"", 0x1000, 0x1000, 0x1100, "must not be empty"),
            (b"x", 0x0FFF, 0x1000, 0x1100, "precedes allowed"),
            (b"xy", 0x10FF, 0x1000, 0x1100, "exceeds allowed"),
            (b"xy", 0xFFFFFFFF, 0, 0x100000000, "wraps"),
        )
        for payload, destination, start, end, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ConsoleRamTransportError, expected):
                    generate_transport(payload, destination, start, end)

    def test_last_address_byte_uses_full_address_space_boundary(self) -> None:
        generated = generate_transport(
            b"x",
            0xFFFFFFFF,
            0xFFFFFFFF,
            0x100000000,
        )

        self.assertIn("m 0xffffffff,1\n78\nq\n", generated.transcript)
        self.assertEqual(
            generated.manifest["destination"]["end_address_exclusive"],
            "0x100000000",
        )

    def test_executable_payload_adds_cache_sync_after_crc(self) -> None:
        payload = b"MFM1-test"

        generated = generate_transport(
            payload,
            0x10000000,
            0x10000000,
            0x10000100,
            executable=True,
        )

        calls = replay_transcript(generated.transcript).calls
        self.assertEqual(
            calls,
            (
                "call 0x0905d4e0,0,0x10000000,0x00000009",
                "call 0x092e2e40,0x10000000,0x00000009",
            ),
        )
        self.assertEqual(
            generated.manifest["target"]["crc32_function_address"],
            f"0x{CRC32_FUNCTION_ADDRESS:08x}",
        )
        self.assertEqual(
            generated.manifest["target"]["cache_sync_function_address"],
            f"0x{CACHE_SYNC_FUNCTION_ADDRESS:08x}",
        )
        self.assertTrue(generated.manifest["payload"]["executable"])

    def test_manifest_records_hash_crc_signed_result_and_safety_gates(self) -> None:
        payload = b"descriptor transport"

        generated = generate_transport(
            payload,
            0x20000000,
            0x20000000,
            0x20000100,
        )
        manifest = generated.manifest

        crc32 = zlib.crc32(payload) & 0xFFFFFFFF
        signed_crc32 = crc32 if crc32 < 0x80000000 else crc32 - (1 << 32)
        self.assertEqual(
            manifest["payload"]["sha256"], hashlib.sha256(payload).hexdigest()
        )
        self.assertEqual(manifest["payload"]["crc32"], f"0x{crc32:08x}")
        self.assertEqual(
            manifest["verification"]["expected_crc32_signed"], signed_crc32
        )
        self.assertEqual(
            manifest["verification"]["expected_crc32_console_output"],
            f"\nvalue = {signed_crc32}, = 0x{crc32:x}\n",
        )
        self.assertFalse(manifest["safety"]["automatic_serial_io"])
        self.assertFalse(manifest["safety"]["adoption_call_included"])
        self.assertFalse(
            manifest["safety"]["direct_publication_writes_included"]
        )

    def test_generation_is_deterministic(self) -> None:
        arguments = (b"same payload", 0x30000000, 0x30000000, 0x30000100)

        first = generate_transport(*arguments, executable=True)
        second = generate_transport(*arguments, executable=True)

        self.assertEqual(first.transcript, second.transcript)
        self.assertEqual(first.manifest, second.manifest)
        self.assertEqual(
            json.dumps(first.manifest, sort_keys=True),
            json.dumps(second.manifest, sort_keys=True),
        )

    def test_replay_rejects_mutation_and_invalid_write_sequences(self) -> None:
        payload = bytes(range(8))
        generated = generate_transport(
            payload,
            0x10000000,
            0x10000000,
            0x10000100,
        )

        mutated = generated.transcript.replace("03020100", "03020101", 1)
        with self.assertRaisesRegex(ConsoleRamTransportError, "does not match"):
            verify_generated_transport(
                payload,
                0x10000000,
                mutated,
                executable=False,
            )
        duplicate = "m 0x10000000,1\n00\nq\nm 0x10000000,1\n00\nq\n"
        with self.assertRaisesRegex(ConsoleRamTransportError, "duplicate"):
            replay_transcript(duplicate)
        with self.assertRaisesRegex(ConsoleRamTransportError, "unterminated"):
            replay_transcript("m 0x10000000,1\n00\n")

    def test_cli_writes_both_outputs_and_refuses_implicit_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload_path = root / "payload.bin"
            transcript_path = root / "payload.xanavi.txt"
            manifest_path = root / "payload.xanavi.json"
            payload_path.write_bytes(b"exact payload")
            arguments = (
                str(payload_path),
                "--destination",
                "0x10000000",
                "--allowed-start",
                "0x10000000",
                "--allowed-end",
                "0x10000100",
                "--transcript",
                str(transcript_path),
                "--manifest",
                str(manifest_path),
            )

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main(arguments), 0)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(
                manifest["payload"]["sha256"],
                hashlib.sha256(b"exact payload").hexdigest(),
            )
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main(arguments)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main((*arguments, "--force")), 0)


if __name__ == "__main__":
    unittest.main()
