"""MFDC v3 binary validator and parser."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
import zlib

from tools._mfd_config.constants import (
    COMP_OP_FALLBACK_OR,
    DESC_FLAG_COMPUTED,
    EXT_SLOT_MAX_ID,
    EXT_SLOT_MIN_ID,
    MAX_CAN_IDS,
    MAX_DESCS,
    MAX_EXT_SLOTS,
    MAX_RAM_PATCH_WORDS,
    MAX_RAM_RUNS,
    MAX_STR_BINDS,
    MAX_UI_SIDS,
    MFDC_DESC_SIZE,
    MFDC_DESC_STRUCT,
    MFDC_EXT_SLOT_SIZE,
    MFDC_EXT_SLOT_STRUCT,
    MFDC_HEADER_SIZE,
    MFDC_HEADER_STRUCT,
    MFDC_MAGIC,
    MFDC_MAX_SIZE,
    MFDC_PAGE_DEF_SIZE,
    MFDC_PAGE_DEF_STRUCT,
    MFDC_RAM_RUN_HEADER_STRUCT,
    MFDC_STR_BIND_STRUCT,
    MFDC_VERSION,
    MFDC_VIEW_META_SIZE,
    MFDC_VIEW_META_STRUCT,
)
from tools._mfd_config.types import (
    CompiledDescriptor,
    CompiledExtSlot,
    CompiledPageDef,
    CompiledViewMeta,
    MfdConfigError,
    is_whitelisted_ram_va,
)


@dataclass(frozen=True)
class _MfdcHeader:
    flags: int
    can_id_count: int
    desc_count: int
    str_bind_count: int
    ram_patch_count: int
    can_ids_off: int
    descs_off: int
    str_binds_off: int
    ram_patches_off: int
    str_pool_off: int
    ext_slot_count: int
    ext_slots_off: int
    dial_fmt: bytes
    view_meta_off: int
    view_meta_count: int
    ui_sids_count: int
    page_defs_off: int
    ui_sids_off: int
    crc_actual: int


def _validate_section_offsets(
    total_size: int,
    ext_slot_count: int,
    view_meta_count: int,
    ui_sids_count: int,
    offsets: tuple[tuple[str, int], ...],
) -> None:
    for sec_name, sec_off in offsets:
        if sec_off < MFDC_HEADER_SIZE or sec_off > total_size or (sec_off & 3):
            raise MfdConfigError(f"Invalid MFDC section offset {sec_name}={sec_off}")
    off_map = dict(offsets)
    if (
        off_map["ram_patches_off"] > off_map["ext_slots_off"]
        or off_map["ext_slots_off"] + ext_slot_count * MFDC_EXT_SLOT_SIZE
        > off_map["view_meta_off"]
        or off_map["view_meta_off"] + view_meta_count * MFDC_VIEW_META_SIZE
        > off_map["page_defs_off"]
        or off_map["page_defs_off"] + 11 * MFDC_PAGE_DEF_SIZE > off_map["ui_sids_off"]
        or off_map["ui_sids_off"] + ui_sids_count * 2 > off_map["str_pool_off"]
        or off_map["str_pool_off"] >= total_size
    ):
        raise MfdConfigError("Invalid MFDC section layout")


def _validate_header(blob: bytes) -> _MfdcHeader:
    if len(blob) < MFDC_HEADER_SIZE or len(blob) > MFDC_MAX_SIZE or (len(blob) & 3):
        raise MfdConfigError(f"Invalid MFDC size: {len(blob)}")
    (
        magic,
        version,
        total_size,
        crc_expected,
        flags,
        can_id_count,
        desc_count,
        str_bind_count,
        ram_patch_count,
        can_ids_off,
        descs_off,
        str_binds_off,
        ram_patches_off,
        str_pool_off,
        ext_slot_count,
        _reserved_u16,
        ext_slots_off,
        dial_fmt,
        view_meta_off,
        view_meta_count,
        ui_sids_count,
        page_defs_off,
        ui_sids_off,
    ) = MFDC_HEADER_STRUCT.unpack_from(blob, 0)
    if magic != MFDC_MAGIC:
        raise MfdConfigError(f"Invalid MFDC magic: {magic!r}")
    if version != MFDC_VERSION:
        raise MfdConfigError(f"Unsupported MFDC version: {version}")
    if total_size != len(blob):
        raise MfdConfigError(
            f"MFDC total_size mismatch: header={total_size}, actual={len(blob)}"
        )
    crc_actual = zlib.crc32(blob[0x10:]) & 0xFFFFFFFF
    if crc_actual != crc_expected:
        raise MfdConfigError(
            f"MFDC CRC-32 mismatch: expected={crc_expected:#010x}, actual={crc_actual:#010x}"
        )
    if (
        can_id_count > MAX_CAN_IDS
        or desc_count > MAX_DESCS
        or str_bind_count > MAX_STR_BINDS
        or ram_patch_count > MAX_RAM_RUNS
        or ext_slot_count > MAX_EXT_SLOTS
        or view_meta_count > 64
        or ui_sids_count > MAX_UI_SIDS
    ):
        raise MfdConfigError("MFDC counts exceed runtime ceilings")
    _validate_section_offsets(
        total_size,
        ext_slot_count,
        view_meta_count,
        ui_sids_count,
        (
            ("can_ids_off", can_ids_off),
            ("descs_off", descs_off),
            ("str_binds_off", str_binds_off),
            ("ram_patches_off", ram_patches_off),
            ("ext_slots_off", ext_slots_off),
            ("view_meta_off", view_meta_off),
            ("page_defs_off", page_defs_off),
            ("ui_sids_off", ui_sids_off),
            ("str_pool_off", str_pool_off),
        ),
    )
    if blob[-1] != 0:
        raise MfdConfigError("MFDC str_pool is not NUL-terminated")
    return _MfdcHeader(
        flags=flags,
        can_id_count=can_id_count,
        desc_count=desc_count,
        str_bind_count=str_bind_count,
        ram_patch_count=ram_patch_count,
        can_ids_off=can_ids_off,
        descs_off=descs_off,
        str_binds_off=str_binds_off,
        ram_patches_off=ram_patches_off,
        str_pool_off=str_pool_off,
        ext_slot_count=ext_slot_count,
        ext_slots_off=ext_slots_off,
        dial_fmt=dial_fmt,
        view_meta_off=view_meta_off,
        view_meta_count=view_meta_count,
        ui_sids_count=ui_sids_count,
        page_defs_off=page_defs_off,
        ui_sids_off=ui_sids_off,
        crc_actual=crc_actual,
    )


def _parse_descriptors(
    blob: bytes, hdr: _MfdcHeader, can_ids: tuple[int, ...]
) -> tuple[CompiledDescriptor, ...]:
    descs: list[CompiledDescriptor] = []
    for i in range(hdr.desc_count):
        (
            can_id_idx,
            start_byte,
            start_bit,
            bit_length,
            dflags,
            target_ext_id,
            slot_kind,
            rshift,
            ring_idx,
            timeout_ticks,
            scale_fp,
            offset_out,
            valid_min,
            valid_max,
            clamp_min,
            clamp_max,
            res_u32,
        ) = MFDC_DESC_STRUCT.unpack_from(blob, hdr.descs_off + i * MFDC_DESC_SIZE)
        if dflags & DESC_FLAG_COMPUTED:
            if can_id_idx > COMP_OP_FALLBACK_OR:
                raise MfdConfigError(
                    f"Computed descriptor {i} op_code {can_id_idx} out of range"
                )
            desc_cid = 0
        else:
            if can_id_idx >= hdr.can_id_count:
                raise MfdConfigError(
                    f"Descriptor {i} can_id_idx {can_id_idx} out of range"
                )
            desc_cid = can_ids[can_id_idx]
        descs.append(
            CompiledDescriptor(
                can_id=desc_cid,
                can_id_idx=can_id_idx,
                start_byte=start_byte,
                start_bit=start_bit,
                bit_length=bit_length,
                flags=dflags,
                target_ext_id=target_ext_id,
                slot_kind=slot_kind,
                rshift=rshift,
                ring_idx=ring_idx,
                timeout_ticks=timeout_ticks,
                scale_fp=scale_fp,
                offset_out=offset_out,
                valid_min=valid_min,
                valid_max=valid_max,
                clamp_min=clamp_min,
                clamp_max=clamp_max,
                reserved=res_u32,
            )
        )
    return tuple(descs)


def _parse_ram_runs(
    blob: bytes, hdr: _MfdcHeader
) -> tuple[tuple[tuple[int, tuple[int, ...]], ...], tuple[tuple[int, int], ...]]:
    ram_runs: list[tuple[int, tuple[int, ...]]] = []
    ram_patches: list[tuple[int, int]] = []
    pos = hdr.ram_patches_off
    for _ in range(hdr.ram_patch_count):
        if pos + 8 > hdr.ext_slots_off:
            raise MfdConfigError("Truncated MFDC RAM patch run header")
        hdr_va = struct.unpack_from("<I", blob, pos)[0]
        if hdr_va & 1:
            run_va = hdr_va & ~1
            word_cnt = 1
            pos += 4
        else:
            run_va, word_cnt = MFDC_RAM_RUN_HEADER_STRUCT.unpack_from(blob, pos)
            pos += 8
        if (
            word_cnt == 0
            or word_cnt > MAX_RAM_PATCH_WORDS
            or pos + word_cnt * 4 > hdr.ext_slots_off
        ):
            raise MfdConfigError("Invalid MFDC RAM patch run length")
        words: list[int] = []
        for wi in range(word_cnt):
            va = run_va + wi * 4
            if not is_whitelisted_ram_va(va):
                raise MfdConfigError(f"MFDC RAM patch VA {va:#010x} outside whitelist")
            val = struct.unpack_from("<I", blob, pos + wi * 4)[0]
            words.append(val)
            ram_patches.append((va, val))
        pos += word_cnt * 4
        ram_runs.append((run_va, tuple(words)))
    return tuple(ram_runs), tuple(ram_patches)


def _parse_ext_slots(blob: bytes, hdr: _MfdcHeader) -> tuple[CompiledExtSlot, ...]:
    parsed: list[CompiledExtSlot] = []
    for ei in range(hdr.ext_slot_count):
        ef = MFDC_EXT_SLOT_STRUCT.unpack_from(
            blob, hdr.ext_slots_off + ei * MFDC_EXT_SLOT_SIZE
        )
        cid, picker_sid, short_sid, sflags = ef[0], ef[1], ef[2], ef[3]
        scale_t = tuple(ef[4:13])
        res_t = tuple(ef[13:25])
        if not (
            (EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID)
            or (cid in (8, 10) and sflags == 0)
        ):
            raise MfdConfigError(f"MFDC ext_slot[{ei}] invalid content_id {cid}")
        if res_t[0] != cid or res_t[1] > 5:
            raise MfdConfigError(f"MFDC ext_slot[{ei}] invalid resource header")
        if picker_sid > 0xC52A or short_sid > 0xC52A:
            raise MfdConfigError(f"MFDC ext_slot[{ei}] picker/short SID out of bounds")
        for r_idx in range(2, 12):
            rv = res_t[r_idx]
            if rv != 0xFFFFFFFF and rv > 0xC52A:
                raise MfdConfigError(
                    f"MFDC ext_slot[{ei}].res[{r_idx}] SID {rv:#x} out of bounds"
                )
        parsed.append(
            CompiledExtSlot(
                name=f"ext_slot_{cid}",
                content_id=cid,
                picker_str_id=picker_sid,
                short_str_id=short_sid,
                slot_flags=sflags,
                scale=scale_t,
                res=res_t,
            )
        )
    return tuple(parsed)


def parse_mfdc(blob: bytes) -> dict[str, object]:
    """Validate and decode a `MFDC` v3 binary image."""
    hdr = _validate_header(blob)
    can_ids = tuple(
        struct.unpack_from("<H", blob, hdr.can_ids_off + i * 2)[0]
        for i in range(hdr.can_id_count)
    )
    if list(can_ids) != sorted(set(can_ids)):
        raise MfdConfigError("MFDC CAN IDs must be strictly sorted and unique")

    descs = _parse_descriptors(blob, hdr, can_ids)
    str_binds = tuple(
        MFDC_STR_BIND_STRUCT.unpack_from(blob, hdr.str_binds_off + i * 4)
        for i in range(hdr.str_bind_count)
    )
    ram_runs, ram_patches = _parse_ram_runs(blob, hdr)
    parsed_ext_slots = _parse_ext_slots(blob, hdr)

    parsed_view_metas = tuple(
        CompiledViewMeta(
            name=f"vm_{vf[0]}",
            content_id=vf[0],
            fmt=vf[1],
            capabilities=vf[2],
            flags=vf[3],
            title_sid=vf[4],
            unit_sid=vf[5],
            min_val=vf[6],
            max_val=vf[7],
            warn_low=vf[8],
            warn_high=vf[9],
            picker_sid=vf[10],
            min_sid=vf[11],
            mid_sid=vf[12],
            max_sid=vf[13],
        )
        for vi in range(hdr.view_meta_count)
        for vf in (
            MFDC_VIEW_META_STRUCT.unpack_from(
                blob, hdr.view_meta_off + vi * MFDC_VIEW_META_SIZE
            ),
        )
    )
    parsed_page_defs = tuple(
        CompiledPageDef(
            scene_id=pi + 1,
            cids=tuple(pf[:7]),
            views=tuple(pf[7:14]),
            layout_kind=pf[14],
        )
        for pi in range(11)
        for pf in (
            MFDC_PAGE_DEF_STRUCT.unpack_from(
                blob, hdr.page_defs_off + pi * MFDC_PAGE_DEF_SIZE
            ),
        )
    )
    parsed_ui_sids = tuple(
        struct.unpack_from("<H", blob, hdr.ui_sids_off + i * 2)[0]
        for i in range(hdr.ui_sids_count)
    )

    return {
        "flags": hdr.flags,
        "can_ids": can_ids,
        "descriptors": descs,
        "str_binds": str_binds,
        "ram_runs": ram_runs,
        "ram_patches": ram_patches,
        "ext_slots": parsed_ext_slots,
        "view_metas": parsed_view_metas,
        "page_defs": parsed_page_defs,
        "ui_sids": parsed_ui_sids,
        "str_pool": blob[hdr.str_pool_off :],
        "dial_fmt": hdr.dial_fmt,
        "crc32": hdr.crc_actual,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size_bytes": len(blob),
    }
