"""MFM1 MFDP header, frame, descriptor, and numeric validation scenario cases."""

from __future__ import annotations

import struct

from tools._qemu_sh4_execution.mfm1_models import (
    MfdDescriptor,
    MfdFrame,
    Mfm1Case,
    build_mfdp,
    changed_mfdp_u32,
    default_mfdp,
    float32_bits,
    prepare_mfm1_case,
    refresh_mfdp_crc,
    write_u16,
    write_u32,
)


def _validation_case(
    scenario_id: str,
    data: bytes,
    contract: str,
    *,
    success: bool = False,
    crc_calls: int = 0,
) -> Mfm1Case:
    return prepare_mfm1_case(
        scenario_id,
        data,
        contract,
        success=success,
        expected_crc_calls=crc_calls,
    )


def _build_header_and_frame_cases(valid: bytes) -> list[Mfm1Case]:
    cases: list[Mfm1Case] = [
        _validation_case(
            "validate-short", valid[:131], "an MFDP shorter than 132 bytes is rejected"
        ),
        _validation_case(
            "validate-too-large",
            bytes(709),
            "an MFDP reaching the loader sentinel is rejected",
        ),
        _validation_case(
            "validate-magic", changed_mfdp_u32(valid, 0x00, 0), "MFDP magic is exact"
        ),
        _validation_case(
            "validate-version-header",
            changed_mfdp_u32(valid, 0x04, 0),
            "format version and fixed header size are exact",
        ),
        _validation_case(
            "validate-total-size",
            changed_mfdp_u32(valid, 0x08, len(valid) + 1),
            "the declared MFDP size must match the bounded read",
        ),
    ]

    no_frames = bytearray(valid)
    write_u16(no_frames, 0x0C, 0)
    cases.append(
        _validation_case(
            "validate-no-frames", bytes(no_frames), "at least one frame is required"
        )
    )
    no_descriptors = bytearray(valid)
    write_u16(no_descriptors, 0x0E, 0)
    cases.append(
        _validation_case(
            "validate-no-descriptors",
            bytes(no_descriptors),
            "at least one scalar descriptor is required",
        )
    )
    too_many_frames = bytearray(valid)
    write_u16(too_many_frames, 0x0C, 18)
    cases.append(
        _validation_case(
            "validate-frame-count",
            bytes(too_many_frames),
            "the frame count cannot exceed 17",
        )
    )
    too_many_descriptors = bytearray(valid)
    write_u16(too_many_descriptors, 0x0E, 18)
    cases.append(
        _validation_case(
            "validate-descriptor-count",
            bytes(too_many_descriptors),
            "the descriptor count cannot exceed 17",
        )
    )
    cases.extend(
        [
            _validation_case(
                "validate-frame-offset",
                changed_mfdp_u32(valid, 0x10, 0),
                "the frame table starts at fixed offset 0x60",
            ),
            _validation_case(
                "validate-descriptor-offset",
                changed_mfdp_u32(valid, 0x14, 0),
                "the descriptor table follows the complete frame table",
            ),
        ]
    )
    inconsistent_size = bytearray(valid)
    write_u16(inconsistent_size, 0x0E, 1)
    cases.extend(
        [
            _validation_case(
                "validate-record-size",
                bytes(inconsistent_size),
                "frame and descriptor record counts must account for the total size",
            ),
            _validation_case(
                "validate-reserved-flags",
                changed_mfdp_u32(valid, 0x1C, 1),
                "reserved MFDP header flags must be zero",
            ),
            _validation_case(
                "validate-table-crc",
                changed_mfdp_u32(valid, 0x18, 0),
                "the complete frame and descriptor table CRC must match",
                crc_calls=1,
            ),
        ]
    )

    target_hash = bytearray(valid)
    target_hash[0x40] ^= 1
    cases.append(
        _validation_case(
            "validate-target-hash",
            bytes(target_hash),
            "the descriptor target APP hash must match the exact X2J92044 APP",
            crc_calls=1,
        )
    )

    count_first = MfdDescriptor(3, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    count_second = MfdDescriptor(11, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    two_counts = build_mfdp(
        MfdFrame(0x100, (count_first,)),
        MfdFrame(0x200, (count_second,)),
    )
    cases.append(
        _validation_case(
            "validate-mfm1-can-count",
            two_counts,
            "the MFDP frame count must equal the immutable MFM1 CAN count",
            crc_calls=1,
        )
    )

    can_id = bytearray(valid)
    write_u16(can_id, 0x60, 0x667)
    refresh_mfdp_crc(can_id)
    cases.append(
        _validation_case(
            "validate-mfm1-can-id",
            bytes(can_id),
            "each MFDP frame ID must equal its immutable MFM1 CAN ID",
            crc_calls=1,
        )
    )

    first_descriptor = bytearray(valid)
    write_u16(first_descriptor, 0x62, 1)
    refresh_mfdp_crc(first_descriptor)
    cases.append(
        _validation_case(
            "validate-frame-first-descriptor",
            bytes(first_descriptor),
            "frame descriptor spans begin at the accumulated descriptor count",
            crc_calls=1,
        )
    )
    empty_span = bytearray(valid)
    write_u16(empty_span, 0x64, 0)
    refresh_mfdp_crc(empty_span)
    cases.append(
        _validation_case(
            "validate-frame-empty-span",
            bytes(empty_span),
            "every frame owns at least one descriptor",
            crc_calls=1,
        )
    )
    span_too_long = bytearray(valid)
    write_u16(span_too_long, 0x64, 3)
    refresh_mfdp_crc(span_too_long)
    cases.append(
        _validation_case(
            "validate-frame-span-limit",
            bytes(span_too_long),
            "a frame span cannot exceed the descriptor table",
            crc_calls=1,
        )
    )
    return cases


def _build_target_cases(valid: bytes) -> list[Mfm1Case]:
    cases: list[Mfm1Case] = []
    target_low = bytearray(valid)
    target_low[0x68] = 2
    refresh_mfdp_crc(target_low)
    cases.append(
        _validation_case(
            "validate-target-low",
            bytes(target_low),
            "scalar target IDs start at content slot 3",
            crc_calls=1,
        )
    )
    target_high = bytearray(valid)
    target_high[0x68] = 24
    refresh_mfdp_crc(target_high)
    cases.append(
        _validation_case(
            "validate-target-high",
            bytes(target_high),
            "scalar target IDs end at content slot 23",
            crc_calls=1,
        )
    )
    for excluded in (9, 13, 15, 16, 17, 18, 19, 20, 21):
        target_excluded = bytearray(valid)
        target_excluded[0x68] = excluded
        refresh_mfdp_crc(target_excluded)
        cases.append(
            _validation_case(
                f"validate-target-excluded-{excluded}",
                bytes(target_excluded),
                f"content slot {excluded} is not a safe single-word Input Value target",
                crc_calls=1,
            )
        )

    target_order = bytearray(valid)
    target_order[0x84] = 3
    refresh_mfdp_crc(target_order)
    cases.append(
        _validation_case(
            "validate-target-order",
            bytes(target_order),
            "targets within a frame must be strictly increasing",
            crc_calls=1,
        )
    )
    target_duplicate = bytearray(valid)
    target_duplicate[0x84] = 3
    refresh_mfdp_crc(target_duplicate)
    cases.append(
        _validation_case(
            "validate-target-duplicate",
            bytes(target_duplicate),
            "a scalar target can be owned only once",
            crc_calls=1,
        )
    )

    frame_minimum = bytearray(valid)
    frame_minimum[0x66] = 1
    refresh_mfdp_crc(frame_minimum)
    cases.append(
        _validation_case(
            "validate-frame-minimum-dlc",
            bytes(frame_minimum),
            "the frame minimum DLC summarizes its descriptors",
            crc_calls=1,
        )
    )
    frame_maximum = bytearray(valid)
    frame_maximum[0x67] = 2
    refresh_mfdp_crc(frame_maximum)
    cases.append(
        _validation_case(
            "validate-frame-maximum-dlc",
            bytes(frame_maximum),
            "the frame maximum DLC summarizes its descriptors",
            crc_calls=1,
        )
    )
    return cases


def _build_layout_cases(valid: bytes) -> list[Mfm1Case]:
    cases: list[Mfm1Case] = []
    descriptor_offset = 0x68
    for scenario_id, relative, value, contract in (
        (
            "validate-start-byte",
            1,
            8,
            "a descriptor byte offset must be within the CAN payload",
        ),
        ("validate-start-bit", 2, 8, "a descriptor bit offset must be within one byte"),
        ("validate-zero-length", 3, 0, "a scalar bit length cannot be zero"),
        ("validate-long-length", 3, 33, "a scalar bit length cannot exceed 32"),
    ):
        changed = bytearray(valid)
        changed[descriptor_offset + relative] = value
        refresh_mfdp_crc(changed)
        cases.append(
            _validation_case(scenario_id, bytes(changed), contract, crc_calls=1)
        )

    crossing = bytearray(valid)
    crossing[descriptor_offset + 2] = 7
    crossing[descriptor_offset + 3] = 2
    crossing[descriptor_offset + 6] = 2
    refresh_mfdp_crc(crossing)
    cases.append(
        _validation_case(
            "validate-subbyte-crossing",
            bytes(crossing),
            "a sub-byte scalar cannot cross a byte boundary",
            crc_calls=1,
        )
    )
    unaligned_multi = bytearray(valid)
    unaligned_multi[descriptor_offset + 2] = 1
    unaligned_multi[descriptor_offset + 3] = 16
    unaligned_multi[descriptor_offset + 6] = 3
    refresh_mfdp_crc(unaligned_multi)
    cases.append(
        _validation_case(
            "validate-multibyte-start-bit",
            bytes(unaligned_multi),
            "a multi-byte scalar must start at bit zero",
            crc_calls=1,
        )
    )
    unsupported_multi = bytearray(valid)
    unsupported_multi[descriptor_offset + 3] = 24
    unsupported_multi[descriptor_offset + 6] = 4
    refresh_mfdp_crc(unsupported_multi)
    cases.append(
        _validation_case(
            "validate-multibyte-width",
            bytes(unsupported_multi),
            "multi-byte scalars are limited to 16 or 32 bits",
            crc_calls=1,
        )
    )
    multi_past_end = bytearray(valid)
    multi_past_end[descriptor_offset + 1] = 7
    multi_past_end[descriptor_offset + 3] = 16
    multi_past_end[descriptor_offset + 6] = 9
    refresh_mfdp_crc(multi_past_end)
    cases.append(
        _validation_case(
            "validate-multibyte-end",
            bytes(multi_past_end),
            "a multi-byte scalar cannot extend beyond eight CAN bytes",
            crc_calls=1,
        )
    )
    return cases


def _build_target_and_layout_cases(valid: bytes) -> list[Mfm1Case]:
    return [*_build_target_cases(valid), *_build_layout_cases(valid)]


def _build_policy_and_float_cases(valid: bytes) -> list[Mfm1Case]:
    cases: list[Mfm1Case] = []
    descriptor_offset = 0x68

    for scenario_id, relative, value, contract in (
        (
            "validate-descriptor-dlc",
            6,
            1,
            "descriptor minimum DLC must cover its complete scalar",
        ),
        (
            "validate-reserved-descriptor-flags",
            4,
            0x100,
            "descriptor flags are limited to the defined low byte",
        ),
        (
            "validate-invalid-policy",
            4,
            0x30,
            "invalid-value policy value three is reserved",
        ),
        (
            "validate-timeout-policy",
            4,
            0xC0,
            "timeout policy value three is reserved",
        ),
    ):
        changed = bytearray(valid)
        write_u16(changed, descriptor_offset + relative, value)
        refresh_mfdp_crc(changed)
        cases.append(
            _validation_case(scenario_id, bytes(changed), contract, crc_calls=1)
        )

    for scenario_id, value, contract in (
        ("validate-timeout-zero", 0, "a descriptor timeout must be nonzero"),
        (
            "validate-timeout-high",
            600001,
            "a descriptor timeout cannot exceed 600000 milliseconds",
        ),
    ):
        changed = bytearray(valid)
        write_u32(changed, descriptor_offset + 8, value)
        refresh_mfdp_crc(changed)
        cases.append(
            _validation_case(scenario_id, bytes(changed), contract, crc_calls=1)
        )

    for relative in (0x0C, 0x10, 0x14, 0x18):
        non_finite = bytearray(valid)
        write_u32(non_finite, descriptor_offset + relative, 0x7F800000)
        refresh_mfdp_crc(non_finite)
        cases.append(
            _validation_case(
                f"validate-non-finite-{relative}",
                bytes(non_finite),
                "scale, offset, and validity limits must be finite binary32 values",
                crc_calls=1,
            )
        )

    absent_minimum = bytearray(valid)
    write_u16(absent_minimum, descriptor_offset + 4, 0x88)
    write_u32(absent_minimum, descriptor_offset + 0x14, 1)
    refresh_mfdp_crc(absent_minimum)
    cases.append(
        _validation_case(
            "validate-absent-minimum",
            bytes(absent_minimum),
            "an absent validity minimum must have zero storage",
            crc_calls=1,
        )
    )
    absent_maximum = bytearray(valid)
    write_u16(absent_maximum, descriptor_offset + 4, 0x84)
    write_u32(absent_maximum, descriptor_offset + 0x18, 1)
    refresh_mfdp_crc(absent_maximum)
    cases.append(
        _validation_case(
            "validate-absent-maximum",
            bytes(absent_maximum),
            "an absent validity maximum must have zero storage",
            crc_calls=1,
        )
    )
    reversed_range = bytearray(valid)
    write_u32(reversed_range, descriptor_offset + 0x14, float32_bits(100.0))
    write_u32(reversed_range, descriptor_offset + 0x18, float32_bits(10.0))
    refresh_mfdp_crc(reversed_range)
    cases.append(
        _validation_case(
            "validate-reversed-range",
            bytes(reversed_range),
            "the validity minimum cannot exceed the maximum",
            crc_calls=1,
        )
    )
    return cases


def _build_numeric_and_multiframe_cases(valid: bytes) -> list[Mfm1Case]:
    float_max = struct.unpack("<f", bytes.fromhex("ffff7f7f"))[0]
    numeric_specs = (
        (
            "validate-signed-32-domain",
            MfdDescriptor(3, 0, 0, 32, 0x01, 4, 500, 1.0, 0.0, 0.0, 0.0),
            "the complete signed 32-bit unit-scale domain is representable",
            True,
        ),
        (
            "validate-unsigned-32-domain",
            MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, 0.5, 0.0, 0.0, 0.0),
            "a scaled unsigned 32-bit domain within signed publication bounds is valid",
            True,
        ),
        (
            "validate-negative-scale-domain",
            MfdDescriptor(3, 0, 0, 8, 0x01, 1, 500, -1.0, 0.0, 0.0, 0.0),
            "negative scale validates both reversed raw-domain endpoints",
            True,
        ),
        (
            "validate-clipped-domain",
            MfdDescriptor(3, 0, 0, 8, 0x0C, 1, 500, 1.0, 0.0, 10.0, 20.0),
            "a nonempty validity intersection is accepted",
            True,
        ),
        (
            "validate-empty-numeric-domain",
            MfdDescriptor(3, 0, 0, 8, 0x0C, 1, 500, 1.0, 0.0, 300.0, 400.0),
            "an empty validity intersection is rejected",
            False,
        ),
        (
            "validate-numeric-low-bound",
            MfdDescriptor(3, 0, 0, 32, 0x01, 4, 500, 2.0, 0.0, 0.0, 0.0),
            "the converted signed-domain lower endpoint must fit int32",
            False,
        ),
        (
            "validate-numeric-high-bound",
            MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, 2.0, 0.0, 0.0, 0.0),
            "the converted unsigned-domain upper endpoint must fit int32",
            False,
        ),
        (
            "validate-numeric-overflow",
            MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, float_max, float_max, 0.0, 0.0),
            "nonfinite converted endpoints are rejected",
            False,
        ),
        (
            "validate-numeric-first-endpoint-overflow",
            MfdDescriptor(3, 0, 0, 32, 0x01, 4, 500, float_max, 0.0, 0.0, 0.0),
            "nonfinite first-domain endpoint conversion is rejected",
            False,
        ),
        (
            "validate-numeric-equal-upper-bound",
            MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, 1.0, 0.0, 0.0, 0.0),
            "the exclusive binary32 upper publication threshold is rejected",
            False,
        ),
    )
    cases = [
        _validation_case(
            scenario_id,
            build_mfdp(MfdFrame(0x666, (descriptor,))),
            contract,
            success=success,
            crc_calls=1,
        )
        for scenario_id, descriptor, contract, success in numeric_specs
    ]

    first = MfdDescriptor(3, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    second = MfdDescriptor(11, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    two_frames = build_mfdp(
        MfdFrame(0x100, (first,)),
        MfdFrame(0x200, (second,)),
    )
    two_frames_case = _validation_case(
        "validate-two-frames",
        two_frames,
        "two ordered frame spans with distinct targets validate",
        success=True,
        crc_calls=1,
    )
    two_frames_case.module_can_ids = (0x100, 0x200)
    cases.append(two_frames_case)

    frame_order = bytearray(two_frames)
    write_u16(frame_order, 0x68, 0x080)
    refresh_mfdp_crc(frame_order)
    frame_order_case = _validation_case(
        "validate-frame-id-order",
        bytes(frame_order),
        "frame IDs must be strictly increasing",
        crc_calls=1,
    )
    frame_order_case.module_can_ids = (0x100, 0x200)
    cases.append(frame_order_case)

    span_contiguity = bytearray(two_frames)
    write_u16(span_contiguity, 0x6A, 0)
    refresh_mfdp_crc(span_contiguity)
    span_contiguity_case = _validation_case(
        "validate-frame-span-contiguity",
        bytes(span_contiguity),
        "successive frame descriptor spans must be contiguous",
        crc_calls=1,
    )
    span_contiguity_case.module_can_ids = (0x100, 0x200)
    cases.append(span_contiguity_case)

    final_coverage = bytearray(valid)
    write_u16(final_coverage, 0x64, 1)
    final_coverage[0x67] = 2
    refresh_mfdp_crc(final_coverage)
    cases.append(
        _validation_case(
            "validate-final-descriptor-coverage",
            bytes(final_coverage),
            "frame spans must cover the final descriptor",
            crc_calls=1,
        )
    )

    duplicate_across = build_mfdp(
        MfdFrame(0x100, (first,)),
        MfdFrame(
            0x200,
            (MfdDescriptor(3, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0),),
        ),
    )
    duplicate_across_case = _validation_case(
        "validate-target-duplicate-across-frames",
        duplicate_across,
        "target ownership remains unique across all frame spans",
        crc_calls=1,
    )
    duplicate_across_case.module_can_ids = (0x100, 0x200)
    cases.append(duplicate_across_case)

    high_dlc = MfdDescriptor(3, 2, 0, 8, 0, 3, 500, 1.0, 0.0, 0.0, 0.0)
    low_dlc = MfdDescriptor(11, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    cases.append(
        _validation_case(
            "validate-later-lower-dlc",
            build_mfdp(MfdFrame(0x666, (high_dlc, low_dlc))),
            "frame DLC summaries accept a later descriptor with a lower requirement",
            success=True,
            crc_calls=1,
        )
    )
    return cases


def build_mfm1_validation_cases() -> list[Mfm1Case]:
    valid = default_mfdp()
    return [
        *_build_header_and_frame_cases(valid),
        *_build_target_and_layout_cases(valid),
        *_build_policy_and_float_cases(valid),
        *_build_numeric_and_multiframe_cases(valid),
    ]
