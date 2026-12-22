"""Byte-locked specifications and task descriptors for MFD activation gates."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 2
SECONDARY_ENTRY_ADDRESS = 0x08211638
VEHICLE_TYPE_VALUE = 0x5245

VEHICLE_TYPE_READER_CODE = bytes.fromhex(
    "e62f224ffc7ff36e0ad101e4e3650b4102e60820078de1610b91112e06d1"
    "07d40b410900e1611d60047ee36f264f0b00f66e"
)
NAVI_TYPE_READER_CODE = bytes.fromhex(
    "862fe62f224fec7ff36e0bd13ee40b41e3650820038fe15007e805a00928"
    "0a9806d107d40b4109008360147ee36f264ff66e0b00f668"
)
HEV_TYPE_READER_CODE = bytes.fromhex(
    "e62f224ffc7ff36e0ad114e4e3650b4101e60820078de061ffe1102e06d1"
    "07d40b410900e0611c60047ee36f264f0b00f66e"
)
DOP_TYPE_READER_CODE = bytes.fromhex(
    "e62f224ffc7ff36e0ad116e4e3650b4101e60820078de061ffe1102e06d1"
    "07d40b410900e0611c60047ee36f264f0b00f66e"
)
CONFIG_READ_SEQUENCE = bytes.fromhex(
    "89d10b41090089d10b41011e88d10b41022e88d10b41021e0b48031e"
)
GATE_AND_MFD_TASK_CODE = bytes.fromhex(
    "9691e2601030258b51da0b4a00e8e47f8f9756d1122f811f821f831f841f"
    "851f40e9961f4cdb52d433e50b4b00e651d10b4a02217e9750d1122f811f"
    "821f831f841f851f961f4dd493650b4b00e64cd102211c7f"
)
EMS_TASK_GATE_CODE = bytes.fromhex(
    "e251182129023791e2601030ffe11a6119222822148d1c7f1fd10b410900"
    "e47f2f9734d1122f811f821f831f841f851fa61f31d474e50b4900e630d1"
    "02211c7f"
)
MFD_ROOT_INIT_GATE_CODE = bytes.fromhex("4291e2601030058b58d10b4109005ed10b410900")
EMS_ROOT_INIT_GATE_CODE = bytes.fromhex(
    "e251182129022f91e2601030ffe11a611922282204890b48090055d10b410900"
)
CONFIG_HANDLER_PREFIX = bytes.fromhex(
    "862f962fa62fb62fc62fd62fe62f224fd593383ff36e536a6369d19062e1"
    "ff741634028f760e67a5090002c7"
)
CONFIG_WRITE_CASE_PREFIX = bytes.fromhex(
    "61d167d40b41090008e19362e3721632018b98a0090002c7"
)
CONFIG_WRITE_DEFAULT_CODE = bytes.fromhex(
    "1b91e3661c3615d20ce117091a002e0715d1a3640b4193650820068b0d90"
    "08d112d40b41ee058ea1090005d110d40b41090088a10900"
)


@dataclass(frozen=True)
class MfdTaskSpec:
    identifier: str
    name: str
    entry_pointer_slot: int
    entry_address: int
    name_pointer_slot: int
    stack_size_slot: int
    stack_size: int
    priority: int
    result_pointer_slot: int
    result_address: int
    final_argument: int
    code_size_bytes: int


MFD_TASK_SPECS = (
    MfdTaskSpec(
        identifier="mfd_runtime_task",
        name="HDLMFD_Task",
        entry_pointer_slot=0x08212C64,
        entry_address=0x09200C1C,
        name_pointer_slot=0x08212C68,
        stack_size_slot=0x08212C28,
        stack_size=0x2710,
        priority=0x33,
        result_pointer_slot=0x08212C6C,
        result_address=0x0CBFED44,
        final_argument=0x40,
        code_size_bytes=58,
    ),
    MfdTaskSpec(
        identifier="mfd_file_task",
        name="HDLMFD_File",
        entry_pointer_slot=0x08212C70,
        entry_address=0x09216510,
        name_pointer_slot=0x08212C74,
        stack_size_slot=0x08212C2A,
        stack_size=0x1F40,
        priority=0x40,
        result_pointer_slot=0x08212C78,
        result_address=0x0CBFEB08,
        final_argument=0x40,
        code_size_bytes=58,
    ),
)

EMS_TASK_SPEC = MfdTaskSpec(
    identifier="ems_manager_task",
    name="EMS_mgr",
    entry_pointer_slot=0x08212CA4,
    entry_address=0x0928904C,
    name_pointer_slot=0x08212CA8,
    stack_size_slot=0x08212C30,
    stack_size=0x2EE0,
    priority=0x74,
    result_pointer_slot=0x08212CAC,
    result_address=0x0CBFEB7C,
    final_argument=0x20,
    code_size_bytes=64,
)
