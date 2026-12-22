"""Constants, header parser, source instruction mapper, and RAM staging script generator."""

from __future__ import annotations

from pathlib import Path
import struct
import zlib

from tools.mfd_abi import ABI

ROOT = Path(__file__).resolve().parents[2]

SCHEMA_VERSION = 2
SOURCE_PATH = Path("patches/app-carplay-streamer.s")
DEFAULT_CARPLAY_BIN = ROOT / "work" / "carplay-streamer" / "app-carplay-streamer.bin"
DEFAULT_BIN_10 = Path("work/carplay-streamer/cp08-10000000.bin")
DEFAULT_BIN_11 = Path("work/carplay-streamer/cp08-11000000.bin")
DEFAULT_LST_10 = Path("work/carplay-streamer/app-carplay-streamer.lst")
DEFAULT_EVIDENCE_PATH = Path("refs/app-carplay-streamer-evidence.json")

CARPLAY_MAGIC = int(ABI["plugins"]["carplay"]["magic"])  # "CP08"
CARPLAY_ABI_VERSION = int(ABI["abi_version"])
CARPLAY_VA = int(ABI["slots"]["carplay_code"]["start_va"])
CARPLAY_CODE_MAX_SIZE = int(ABI["slots"]["carplay_code"]["size"])
CARPLAY_STATE_VA = int(ABI["slots"]["carplay_state"]["start_va"])
CARPLAY_STATE_SIZE = int(ABI["slots"]["carplay_state"]["size"])

EXPECTED_BLOB_SIZE = 4512
EXPECTED_BLOB_SHA256 = (
    "68d7da32d7a8cbc3b0baf2701496b986e18e56689a574697975ac905cc17fa83"
)

LOAD_BASE = CARPLAY_VA
CTX_SIZE = 0x0300

# Fixed entry offsets from module_base (+0x00..+0x1F is Layer 2 ABI v2.0 header)
ENTRY_APPLY_PACKET = 0x20
ENTRY_TOUCH_HOOK = 0x24
ENTRY_SW_HOOK = 0x28
ENTRY_SET_VISIBLE = 0x2C
ENTRY_USB_INIT = 0x30
ENTRY_USB_INSERT = 0x34
ENTRY_USB_REMOVE = 0x38
ENTRY_SYNC_IMPOSE = 0x3C
ENTRY_USB_CB = 0x40
ENTRY_WORKER_STEP = 0x44
ENTRY_WORKER_LOOP = 0x48
ENTRY_INSTALL = 0x4C
ENTRY_UNINSTALL = 0x50
ENTRY_NOOP = 0x54
CTX_PTR_SLOT_OFF = 0x68

# Mock chained hook targets (simulating ECU_CTRL -> MFD_UI -> stock)
ADDR_CHAIN_TOUCH = 0x0A0CEC04
ADDR_CHAIN_SW = 0x0A0CEC08

# X2J92044 APP.BIN verified addresses
ADDR_XGL_DISP_LAYER = 0x08022308
ADDR_XGL_SWAP_LAYER = 0x080223AC
ADDR_DU_IS_VIS = 0x080B6808
ADDR_DU_SET_POS = 0x080B6950
ADDR_DU_SET_WIN = 0x080B6A4C
ADDR_DU_SWAP = 0x080B70D4
ADDR_DU_SET_CMODE = 0x080B72C0
ADDR_DU_SET_BUFS = 0x080B72E0
ADDR_DU_GET_ACTIVE_BUF = 0x080B7340
ADDR_DU_SET_STRIDE = 0x080B735C
ADDR_OSM_MALLOC = 0x08209608
ADDR_OSM_FREE = 0x082096BC
ADDR_OSM_SLEEP = 0x08209D50
ADDR_STOCK_TOUCH = 0x08338134
ADDR_TOUCH_LITERAL = 0x08338C30
ADDR_DSP_START = 0x08460418
ADDR_DSP_STOP = 0x0846089C
ADDR_DSP_WRITE = 0x08460FF0
ADDR_USB_DRV_INSTALL = 0x084C1B08
ADDR_USB_DRV_UNINSTALL = 0x084C1F64
ADDR_USBD_CREATE_PIPE = 0x084C4234
ADDR_USBD_XFER = 0x084C4D70
ADDR_USBD_ABORT_REQ = 0x084C51EC
ADDR_SW_LITERAL = 0x0914C664
ADDR_STOCK_SW = 0x0914C684
ADDR_CACHE_FLUSH = 0x092E2560
ADDR_CACHE_CLEAR = 0x092E2780
ADDR_CACHE_INVAL = 0x092E2AC0
ADDR_TEXT_UPDATE = 0x092E2E40
ADDR_SEM_GIVE = 0x092E65E0
ADDR_SEM_TAKE = 0x092E6800
ADDR_MEMCPY = 0x093381E0
ADDR_MEMSET = 0x09338280
ADDR_MSGQ_CREATE = 0x0936A360
ADDR_MSGQ_DELETE = 0x0936A6A0
ADDR_MSGQ_SEND = 0x0936AA60
ADDR_MSGQ_RECV = 0x0936ADE0
ADDR_SEM_DELETE = 0x0936C1E0
ADDR_SEM_M_CREATE = 0x0936C960
ADDR_TASK_SPAWN = 0x0936DBC0
ADDR_TASK_LOCK = 0x0936F160
ADDR_TASK_UNLOCK = 0x0936F1E0
ADDR_TICK_GET = 0x09370340
ADDR_IMPOSE_MGR_PTR = 0x09FE670C
ADDR_DSP_BUF0 = 0x0D31A09C
ADDR_DSP_BUF1 = 0x0D32209C
ADDR_DSP_REPLY_TID = 0x0D32A0B8

# QEMU scratch regions (disjoint from APP literals and stack)
SCRATCH_CTX = 0x0C600000
SCRATCH_PKT = 0x0C610000
SCRATCH_IMPOSE_MGR = 0x0C620000
SCRATCH_RAW_MSG = 0x0C621000
SCRATCH_OUT_EVT = 0x0C621100
SCRATCH_EP0_PIPE = 0x0C622000
SCRATCH_IFACE = 0x0C622100
# Intentionally 8-byte (not 16/32-byte) aligned heap start to verify alignment logic.
SCRATCH_HEAP_BASE = 0x0E000008

COND_BRANCH_PREFIXES = (0x89, 0x8B, 0x8D, 0x8F)


def hex32(val: int) -> str:
    return f"0x{val & 0xFFFFFFFF:08x}"


def parse_carplay_header(blob: bytes) -> dict[str, int]:
    if len(blob) < 32:
        raise ValueError(f"CARPLAY blob too short: {len(blob)}")
    magic, abi_ver, install_va, restore_va, tick_va, ctrl_va, state_va, flags = (
        struct.unpack_from("<8I", blob, 0)
    )
    if magic != CARPLAY_MAGIC or abi_ver != CARPLAY_ABI_VERSION:
        raise ValueError(f"Invalid CARPLAY header: magic={magic:#x}, abi={abi_ver:#x}")
    return {
        "magic": magic,
        "abi_ver": abi_ver,
        "install_va": install_va,
        "restore_va": restore_va,
        "tick_va": tick_va,
        "ctrl_va": ctrl_va,
        "state_va": state_va,
        "flags": flags,
    }


def load_carplay_blob(path: Path = DEFAULT_CARPLAY_BIN) -> bytes:
    blob = path.read_bytes()
    if len(blob) < 32 or len(blob) > CARPLAY_CODE_MAX_SIZE:
        raise ValueError(f"Invalid CARPLAY blob size: {len(blob)}")
    parse_carplay_header(blob)
    return blob


def parse_instruction_map_from_source(
    source_path: Path, base: int = LOAD_BASE
) -> set[int]:
    """Deterministically collect every SH-4 instruction PC from the assembly source
    (excluding .long literal pool words and alignment padding)."""
    insns: set[int] = set()
    pc = base
    for raw in source_path.read_text(encoding="utf-8").splitlines():
        s = raw.split("//", 1)[0].strip()
        if not s or s.endswith(":"):
            continue
        if s.startswith(".align"):
            align = int(s.split()[1], 0)
            pc = (pc + align - 1) & ~(align - 1)
        elif s.startswith(".long"):
            pc += 4 * len(s[5:].split(","))
        elif s.startswith(".word"):
            pc += 2 * len(s[5:].split(","))
        elif s.startswith(".byte"):
            pc += len(s[5:].split(","))
        else:
            insns.add(pc)
            pc += 2
    return insns


def find_conditional_branches(
    blob: bytes, insn_pcs: set[int], base: int = LOAD_BASE
) -> dict[int, tuple[int, int]]:
    branches: dict[int, tuple[int, int]] = {}
    for pc in sorted(insn_pcs):
        off = pc - base
        word = struct.unpack_from("<H", blob, off)[0]
        hi = (word >> 8) & 0xFF
        if hi in COND_BRANCH_PREFIXES:
            disp = word & 0xFF
            if disp >= 0x80:
                disp -= 0x100
            taken = pc + 4 + (disp * 2)
            fallthrough = pc + (4 if hi in (0x8D, 0x8F) else 2)
            branches[pc] = (taken, fallthrough)
    return branches


def generate_xanavi_ram_staging_lines(
    blob: bytes, code_addr: int, ctx_addr: int
) -> list[str]:
    """Generate a bounded xanavi> console script to stage the PIC client in RAM
    (non-persistent: a reboot restores stock APP.BIN cleanly)."""
    if len(blob) % 4 != 0:
        raise ValueError("blob length must be 4-byte aligned")
    crc32 = zlib.crc32(blob) & 0xFFFFFFFF
    lines = [
        f"# CP08 v1 SH-4 CarPlay client RAM staging ({len(blob)} B, CRC32=0x{crc32:08x})",
        f"# Allocate code & ctx first if not fixed: call 0x08209608,{len(blob)} ; call 0x08209608,{CTX_SIZE}",
        f"m 0x{code_addr:08x},4",
    ]
    for off in range(0, len(blob), 4):
        word = struct.unpack_from("<I", blob, off)[0]
        lines.append(f"{word:08x}")
    lines.extend(
        [
            "q",
            f"call 0x0905d4e0,0,0x{code_addr:08x},{len(blob)}  # APP_crc32Update -> expect 0x{crc32:08x}",
            f"call 0x092e2e40,0x{code_addr:08x},{len(blob)}    # cacheSh7750TextUpdate",
            f"call 0x{code_addr + ENTRY_INSTALL:08x},0x{ctx_addr:08x}  # cp08_install(ctx)",
            f"# Clean uninstall: call 0x{code_addr + ENTRY_UNINSTALL:08x},0x{ctx_addr:08x}",
        ]
    )
    return lines
