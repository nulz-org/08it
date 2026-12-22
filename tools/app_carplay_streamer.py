"""Build, QEMU-verify, and generate xanavi> RAM-staging scripts for the
position-independent SH-4 CarPlay USB 2.0 HS Bulk client (CP08 v1).

Verifies `patches/app-carplay-streamer.s` against `X2J92044 APP.BIN`:
  1. Position independence (byte-identical blob at 0x10000000 and 0x11000000).
  2. Independent QEMU SH7751R execution of every entry point, error/rollback
     path, 32-byte aligned buffer allocation, hardware active-buffer double
     buffering, DMA cache coherence, USB transfer abort/req_id matching,
     mutex/taskLock synchronization, touch/switch/encoder hooks, Impose OSD
     window sync, worker loop, and clean synchronized uninstall.
  3. 100% instruction-address coverage and 100% conditional-branch outcome
     coverage with caller-saved register poisoning (r1..r7) and strict
     callee-saved register (r8..r14, sp, pr) preservation checks.
  4. Optional xanavi> RAM staging transcript generator (`--stage-ram`) for
     non-persistent live bench testing without touching HDD APP.BIN.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_carplay_streamer.constants import (
    ADDR_CACHE_CLEAR,
    ADDR_CACHE_FLUSH,
    ADDR_CACHE_INVAL,
    ADDR_CHAIN_SW,
    ADDR_CHAIN_TOUCH,
    ADDR_DSP_BUF0,
    ADDR_DSP_BUF1,
    ADDR_DSP_REPLY_TID,
    ADDR_DSP_START,
    ADDR_DSP_STOP,
    ADDR_DSP_WRITE,
    ADDR_DU_GET_ACTIVE_BUF,
    ADDR_DU_IS_VIS,
    ADDR_DU_SET_BUFS,
    ADDR_DU_SET_CMODE,
    ADDR_DU_SET_POS,
    ADDR_DU_SET_STRIDE,
    ADDR_DU_SET_WIN,
    ADDR_DU_SWAP,
    ADDR_IMPOSE_MGR_PTR,
    ADDR_MEMCPY,
    ADDR_MEMSET,
    ADDR_MSGQ_CREATE,
    ADDR_MSGQ_DELETE,
    ADDR_MSGQ_RECV,
    ADDR_MSGQ_SEND,
    ADDR_OSM_FREE,
    ADDR_OSM_MALLOC,
    ADDR_OSM_SLEEP,
    ADDR_SEM_DELETE,
    ADDR_SEM_GIVE,
    ADDR_SEM_M_CREATE,
    ADDR_SEM_TAKE,
    ADDR_STOCK_SW,
    ADDR_STOCK_TOUCH,
    ADDR_SW_LITERAL,
    ADDR_TASK_LOCK,
    ADDR_TASK_SPAWN,
    ADDR_TASK_UNLOCK,
    ADDR_TEXT_UPDATE,
    ADDR_TICK_GET,
    ADDR_TOUCH_LITERAL,
    ADDR_USB_DRV_INSTALL,
    ADDR_USB_DRV_UNINSTALL,
    ADDR_USBD_ABORT_REQ,
    ADDR_USBD_CREATE_PIPE,
    ADDR_USBD_XFER,
    ADDR_XGL_DISP_LAYER,
    ADDR_XGL_SWAP_LAYER,
    CARPLAY_ABI_VERSION,
    CARPLAY_CODE_MAX_SIZE,
    CARPLAY_MAGIC,
    CARPLAY_STATE_SIZE,
    CARPLAY_STATE_VA,
    CARPLAY_VA,
    COND_BRANCH_PREFIXES,
    CTX_PTR_SLOT_OFF,
    CTX_SIZE,
    DEFAULT_BIN_10,
    DEFAULT_BIN_11,
    DEFAULT_CARPLAY_BIN,
    DEFAULT_EVIDENCE_PATH,
    DEFAULT_LST_10,
    ENTRY_APPLY_PACKET,
    ENTRY_INSTALL,
    ENTRY_NOOP,
    ENTRY_SET_VISIBLE,
    ENTRY_SW_HOOK,
    ENTRY_SYNC_IMPOSE,
    ENTRY_TOUCH_HOOK,
    ENTRY_UNINSTALL,
    ENTRY_USB_CB,
    ENTRY_USB_INIT,
    ENTRY_USB_INSERT,
    ENTRY_USB_REMOVE,
    ENTRY_WORKER_LOOP,
    ENTRY_WORKER_STEP,
    EXPECTED_BLOB_SHA256,
    EXPECTED_BLOB_SIZE,
    LOAD_BASE,
    ROOT,
    SCHEMA_VERSION,
    SCRATCH_CTX,
    SCRATCH_EP0_PIPE,
    SCRATCH_HEAP_BASE,
    SCRATCH_IFACE,
    SCRATCH_IMPOSE_MGR,
    SCRATCH_OUT_EVT,
    SCRATCH_PKT,
    SCRATCH_RAW_MSG,
    SOURCE_PATH,
    find_conditional_branches,
    generate_xanavi_ram_staging_lines,
    load_carplay_blob,
    parse_carplay_header,
    parse_instruction_map_from_source,
)
from tools._app_carplay_streamer.hooks import CarplayQemuHooks
from tools._app_carplay_streamer.scenarios_usb import (
    build_report,
    run_qemu_verification,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

__all__ = [
    "ADDR_CACHE_CLEAR",
    "ADDR_CACHE_FLUSH",
    "ADDR_CACHE_INVAL",
    "ADDR_CHAIN_SW",
    "ADDR_CHAIN_TOUCH",
    "ADDR_DSP_BUF0",
    "ADDR_DSP_BUF1",
    "ADDR_DSP_REPLY_TID",
    "ADDR_DSP_START",
    "ADDR_DSP_STOP",
    "ADDR_DSP_WRITE",
    "ADDR_DU_GET_ACTIVE_BUF",
    "ADDR_DU_IS_VIS",
    "ADDR_DU_SET_BUFS",
    "ADDR_DU_SET_CMODE",
    "ADDR_DU_SET_POS",
    "ADDR_DU_SET_STRIDE",
    "ADDR_DU_SET_WIN",
    "ADDR_DU_SWAP",
    "ADDR_IMPOSE_MGR_PTR",
    "ADDR_MEMCPY",
    "ADDR_MEMSET",
    "ADDR_MSGQ_CREATE",
    "ADDR_MSGQ_DELETE",
    "ADDR_MSGQ_RECV",
    "ADDR_MSGQ_SEND",
    "ADDR_OSM_FREE",
    "ADDR_OSM_MALLOC",
    "ADDR_OSM_SLEEP",
    "ADDR_SEM_DELETE",
    "ADDR_SEM_GIVE",
    "ADDR_SEM_M_CREATE",
    "ADDR_SEM_TAKE",
    "ADDR_STOCK_SW",
    "ADDR_STOCK_TOUCH",
    "ADDR_SW_LITERAL",
    "ADDR_TASK_LOCK",
    "ADDR_TASK_SPAWN",
    "ADDR_TASK_UNLOCK",
    "ADDR_TEXT_UPDATE",
    "ADDR_TICK_GET",
    "ADDR_TOUCH_LITERAL",
    "ADDR_USBD_ABORT_REQ",
    "ADDR_USBD_CREATE_PIPE",
    "ADDR_USBD_XFER",
    "ADDR_USB_DRV_INSTALL",
    "ADDR_USB_DRV_UNINSTALL",
    "ADDR_XGL_DISP_LAYER",
    "ADDR_XGL_SWAP_LAYER",
    "CARPLAY_ABI_VERSION",
    "CARPLAY_CODE_MAX_SIZE",
    "CARPLAY_MAGIC",
    "CARPLAY_STATE_SIZE",
    "CARPLAY_STATE_VA",
    "CARPLAY_VA",
    "COND_BRANCH_PREFIXES",
    "CTX_PTR_SLOT_OFF",
    "CTX_SIZE",
    "DEFAULT_BIN_10",
    "DEFAULT_BIN_11",
    "DEFAULT_CARPLAY_BIN",
    "DEFAULT_EVIDENCE_PATH",
    "DEFAULT_LST_10",
    "ENTRY_APPLY_PACKET",
    "ENTRY_INSTALL",
    "ENTRY_NOOP",
    "ENTRY_SET_VISIBLE",
    "ENTRY_SW_HOOK",
    "ENTRY_SYNC_IMPOSE",
    "ENTRY_TOUCH_HOOK",
    "ENTRY_UNINSTALL",
    "ENTRY_USB_CB",
    "ENTRY_USB_INIT",
    "ENTRY_USB_INSERT",
    "ENTRY_USB_REMOVE",
    "ENTRY_WORKER_LOOP",
    "ENTRY_WORKER_STEP",
    "EXPECTED_BLOB_SHA256",
    "EXPECTED_BLOB_SIZE",
    "LOAD_BASE",
    "ROOT",
    "SCHEMA_VERSION",
    "SCRATCH_CTX",
    "SCRATCH_EP0_PIPE",
    "SCRATCH_HEAP_BASE",
    "SCRATCH_IFACE",
    "SCRATCH_IMPOSE_MGR",
    "SCRATCH_OUT_EVT",
    "SCRATCH_PKT",
    "SCRATCH_RAW_MSG",
    "SOURCE_PATH",
    "CarplayQemuHooks",
    "build_report",
    "find_conditional_branches",
    "generate_xanavi_ram_staging_lines",
    "load_carplay_blob",
    "main",
    "parse_carplay_header",
    "parse_instruction_map_from_source",
    "run_qemu_verification",
]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify CP08 v1 SH-4 client in QEMU and generate RAM staging script."
    )
    parser.add_argument("--qemu", default="qemu-system-sh4")
    parser.add_argument("--output", type=Path, help="Write JSON evidence file")
    parser.add_argument(
        "--check", type=Path, help="Compare against existing JSON evidence"
    )
    parser.add_argument(
        "--stage-ram", action="store_true", help="Print xanavi> RAM staging lines"
    )
    parser.add_argument("--code-addr", type=lambda s: int(s, 0), default=0x0EFF0000)
    parser.add_argument("--ctx-addr", type=lambda s: int(s, 0), default=0x0EFF2000)
    args = parser.parse_args(argv)

    if args.stage_ram:
        bin_l2 = DEFAULT_CARPLAY_BIN
        if bin_l2.is_file():
            blob = bin_l2.read_bytes()
        else:
            existing = json.loads(
                (ROOT / DEFAULT_EVIDENCE_PATH).read_text(encoding="utf-8")
            )
            blob = bytes.fromhex(existing["assembled_blob"]["hex"])
        print(
            "\n".join(
                generate_xanavi_ram_staging_lines(blob, args.code_addr, args.ctx_addr)
            )
        )
        return 0

    report = build_report(ROOT, qemu_executable=args.qemu)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"ERROR: evidence differs from {args.check}", file=sys.stderr)
            return 1
        print(f"OK: evidence matches {args.check}")
        return 0
    if args.output is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
