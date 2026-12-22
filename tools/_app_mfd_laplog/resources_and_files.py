"""Property copy, resource bindings, file paths, and top-level laplog analyzer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools._app_mfd_laplog.primitives import (
    catalog_index,
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_catalog,
    verify_pc_long_load,
    verify_region,
)
from tools._app_mfd_laplog.protocol import (
    verify_hmi_protocol,
    verify_lap_start_handler,
    verify_message_dispatch,
    verify_sender_contract,
)
from tools._app_mfd_laplog.specs import (
    ACTIVITY_SETTER_ADDRESS,
    AUTO_SLEEP_SETTER_ADDRESS,
    CATALOGS,
    FOOTER_MENU_BUTTON_GLOBAL,
    FOOTER_MENU_GLOBAL,
    FOOTER_MENU_SHEET_GLOBAL,
    LAPLOG_SWITCH_GETTER_ADDRESS,
    MULTI_METER_SHEET_GLOBAL,
    NISMO_BUTTON_GLOBAL,
    NISMO_GETTER_ADDRESS,
    NISMO_SHEET_GLOBAL,
    REGIONS,
    SCHEMA_VERSION,
    PcLoadSpec,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    hex32,
    read_u32,
    verify_input,
)

if TYPE_CHECKING:
    from pathlib import Path


def verify_property_copy_contract(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    property_names = (
        "Layer",
        "Activity",
        "AutoSleepMode",
        "Visibility",
        "Transparency",
    )
    cursor = 0x0998C3A1
    property_strings = []
    for name in property_names:
        property_strings.append(
            expect_c_string(
                data,
                mapping,
                cursor,
                name,
                f"control property {name}",
            )
        )
        cursor += len(name) + 1

    pairs = (
        (
            "Layer",
            0x08A959D4,
            0x08A95CC0,
            0x08ACCCC0,
            0x08A959DA,
            0x08A95CC4,
            0x08A995B0,
        ),
        (
            "Activity",
            0x08A959E2,
            0x08A95CC8,
            0x08ACEC38,
            0x08A959E8,
            0x08A95CCC,
            ACTIVITY_SETTER_ADDRESS,
        ),
        (
            "AutoSleepMode",
            0x08A959F0,
            0x08A95CD0,
            0x08ACE71C,
            0x08A959F6,
            0x08A95CD4,
            AUTO_SLEEP_SETTER_ADDRESS,
        ),
        (
            "Visibility",
            0x08A959FE,
            0x08A95CD8,
            0x08ACE7B8,
            0x08A95A04,
            0x08A95CDC,
            0x08A9D080,
        ),
        (
            "Transparency",
            0x08A95A0C,
            0x08A95CE0,
            0x08ACEA30,
            0x08A95A12,
            0x08A95CE4,
            0x08A9C760,
        ),
    )
    records = []
    for (
        name,
        getter_at,
        getter_literal,
        getter,
        setter_at,
        setter_literal,
        setter,
    ) in pairs:
        records.append(
            {
                "property": name,
                "getter": verify_pc_long_load(
                    data,
                    mapping,
                    PcLoadSpec(
                        getter_at,
                        1,
                        getter_literal,
                        getter,
                        f"{name} property-copy getter",
                    ),
                ),
                "setter": verify_pc_long_load(
                    data,
                    mapping,
                    PcLoadSpec(
                        setter_at,
                        1,
                        setter_literal,
                        setter,
                        f"{name} property-copy setter",
                    ),
                ),
            }
        )
    return {
        "property_strings": property_strings,
        "copy_sequence": records,
        "identified_operations": {
            hex32(ACTIVITY_SETTER_ADDRESS): "Activity setter",
            hex32(AUTO_SLEEP_SETTER_ADDRESS): "AutoSleepMode setter",
        },
    }


def verify_resource_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    catalogs = {spec.name: verify_catalog(data, mapping, spec) for spec in CATALOGS}
    selected = {
        "footer_menu_button": catalog_index(
            catalogs["button"], "MFD_ID_BUTTON_FOOTER_MENU_BTN"
        ),
        "nismo_button": catalog_index(
            catalogs["button"], "MFD_ID_BUTTON_MFD_NISMO_BUTTON1"
        ),
        "footer_menu": catalog_index(catalogs["menu"], "MFD_ID_MENU_FOOTER_MENU"),
        "multi_meter_sheet": catalog_index(
            catalogs["sheet"], "MFD_ID_SHEET_MULTI_METER"
        ),
        "footer_menu_sheet": catalog_index(
            catalogs["sheet"], "MFD_ID_SHEET_MULTI_METER_FOOTER_MENU"
        ),
        "nismo_sheet": catalog_index(catalogs["sheet"], "MFD_ID_SHEET_MFD_NISMO_MODE"),
    }
    expected_globals = {
        FOOTER_MENU_BUTTON_GLOBAL: int(
            selected["footer_menu_button"]["resource_id"], 16
        ),
        NISMO_BUTTON_GLOBAL: int(selected["nismo_button"]["resource_id"], 16),
        FOOTER_MENU_GLOBAL: int(selected["footer_menu"]["resource_id"], 16),
        MULTI_METER_SHEET_GLOBAL: int(selected["multi_meter_sheet"]["resource_id"], 16),
        FOOTER_MENU_SHEET_GLOBAL: int(selected["footer_menu_sheet"]["resource_id"], 16),
        NISMO_SHEET_GLOBAL: int(selected["nismo_sheet"]["resource_id"], 16),
    }
    globals_report = []
    for address, expected in expected_globals.items():
        expect_u32(data, mapping, address, expected, "selected MFD resource global")
        globals_report.append(
            {"address": hex32(address), "resource_id": hex32(expected)}
        )

    property_contract = verify_property_copy_contract(data, mapping)
    runtime = {
        "nismo_getter": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091E22F8,
                1,
                0x091E237C,
                NISMO_GETTER_ADDRESS,
                "Nismo footer runtime getter",
            ),
        ),
        "required_current_sheet": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091E2304,
                8,
                0x091E2380,
                MULTI_METER_SHEET_GLOBAL,
                "Nismo base Multi Meter sheet global",
            ),
        ),
        "activity_setter": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091E2320,
                1,
                0x091E238C,
                ACTIVITY_SETTER_ADDRESS,
                "Nismo footer button Activity setter",
            ),
        ),
        "auto_sleep_setter_first": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091E2332,
                1,
                0x091E2394,
                AUTO_SLEEP_SETTER_ADDRESS,
                "Nismo footer button AutoSleepMode setter",
            ),
        ),
        "auto_sleep_setter_second": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091E233C,
                1,
                0x091E2394,
                AUTO_SLEEP_SETTER_ADDRESS,
                "Nismo footer button alternate AutoSleepMode setter",
            ),
        ),
    }
    expect_u16(data, mapping, 0x091E231A, 0x880A, "Nismo Time Logger scene")

    footer_initializer = {
        "footer_button_global": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091EF132,
                1,
                0x091EF1C8,
                FOOTER_MENU_BUTTON_GLOBAL,
                "footer-menu button global",
            ),
        ),
        "activity_setter": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091EF13E,
                1,
                0x091EF1D0,
                ACTIVITY_SETTER_ADDRESS,
                "footer-menu initial Activity setter",
            ),
        ),
        "footer_menu_global": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091EF15A,
                1,
                0x091EF1E0,
                FOOTER_MENU_GLOBAL,
                "footer menu resource global",
            ),
        ),
        "laplog_switch_getter": verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x091EF180,
                1,
                0x091EF1F4,
                LAPLOG_SWITCH_GETTER_ADDRESS,
                "footer-menu LapLogSw getter",
            ),
        ),
    }
    expect_u16(data, mapping, 0x091EF144, 0xE500, "footer button initially inactive")

    callback_records = []
    callback_specs = (
        (0x09EFC824, FOOTER_MENU_BUTTON_GLOBAL, 0x00000004, 0x091E22C4),
        (0x09EFC830, FOOTER_MENU_BUTTON_GLOBAL, 0x00000400, 0x091E22C4),
        (0x09EFC83C, FOOTER_MENU_BUTTON_GLOBAL, 0x00008000, 0x091E22C4),
        (0x09F01220, FOOTER_MENU_SHEET_GLOBAL, 0x00000004, 0x091EF11C),
        (0x09F0122C, FOOTER_MENU_SHEET_GLOBAL, 0x80000003, 0x091E8144),
        (0x09F01238, FOOTER_MENU_GLOBAL, 0x00000080, 0x091EF20C),
    )
    for address, object_global, event, handler in callback_specs:
        expect_u32(data, mapping, address, object_global, "MFD callback object")
        expect_u32(data, mapping, address + 4, event, "MFD callback event")
        expect_u32(data, mapping, address + 8, handler, "MFD callback handler")
        callback_records.append(
            {
                "address": hex32(address),
                "object_global": hex32(object_global),
                "event": hex32(event),
                "handler": hex32(handler),
            }
        )

    ui_strings = [
        expect_c_string(data, mapping, 0x098C2C20, "USB LOGGING", "USB logging label"),
        expect_c_string(data, mapping, 0x098C2C2C, "NO USB", "USB absent label"),
        expect_c_string(data, mapping, 0x098C2C34, "USB FULL", "USB full label"),
        expect_c_string(data, mapping, 0x098C2C40, "MARK", "lap mark label"),
        expect_c_string(
            data, mapping, 0x098C2CE4, "GEAR POSITION", "Gear Position label"
        ),
        expect_c_string(
            data, mapping, 0x098C2CF4, "DRIVERS NOTES", "Drivers Notes label"
        ),
        expect_c_string(data, mapping, 0x098C2D10, "TIME LOGGER", "Time Logger label"),
    ]
    return {
        "catalogs": catalogs,
        "selected_resources": selected,
        "selected_globals": globals_report,
        "callbacks": callback_records,
        "property_identification": property_contract,
        "footer_menu_initialization": footer_initializer,
        "nismo_runtime": {
            **runtime,
            "required_nismo_value": 1,
            "required_translated_scene": 10,
            "effect": (
                "sets Activity on MFD_ID_BUTTON_FOOTER_MENU_BTN and adjusts "
                "that button's AutoSleepMode according to the secondary scene state"
            ),
        },
        "visible_strings": ui_strings,
        "conclusion": (
            "Nismo mode enables the compiled footer-menu button on translated "
            "scene 10. The footer-menu sheet and menu are bound to the LapLogSw "
            "toggle, and the same UI resource set contains USB LOGGING status text."
        ),
        "interpretation_limit": (
            "The static chain strongly identifies the user-facing feature as "
            "USB logging for Time Logger. The resource package does not expose "
            "a recovered symbol that directly binds the USB LOGGING string to "
            "the LapLogSw setter, so that final label-to-action relationship "
            "remains an inference pending runtime observation."
        ),
    }


def verify_file_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    strings = {
        "lap_time_list": expect_c_string(
            data,
            mapping,
            0x09F0CFBC,
            "/USER/MFD/CTL/TIMELIST.dat",
            "lap time-list path",
        ),
        "time_prefix": expect_c_string(
            data, mapping, 0x09F0D104, "TIME", "time prefix"
        ),
        "time_temp": expect_c_string(
            data,
            mapping,
            0x09F0D10C,
            "/USER/MFD/TIME/TIMETEMP.dat",
            "lap time temporary path",
        ),
        "time_root": expect_c_string(
            data, mapping, 0x09F0D138, "/USER/MFD/TIME", "lap time root"
        ),
        "tlog_prefix": expect_c_string(
            data, mapping, 0x09F0D148, "TLOG", "TLOG prefix"
        ),
        "tlog_temp": expect_c_string(
            data,
            mapping,
            0x09F0D150,
            "/MFD/TLOG/TLOGTEMP.dat",
            "detailed LapLog temporary path",
        ),
        "tlog_root": expect_c_string(
            data, mapping, 0x09F0D178, "/MFD/TLOG", "detailed LapLog root"
        ),
        "csv_header": expect_c_string(
            data,
            mapping,
            0x09F0D5B8,
            "Date,Clock,Button,Sect,Section Time,Total Time \n",
            "detailed LapLog header",
        ),
        "start": expect_c_string(data, mapping, 0x09F0D60C, "START ,", "start row"),
        "stop": expect_c_string(data, mapping, 0x09F0D614, "STOP  ,", "stop row"),
        "marker": expect_c_string(data, mapping, 0x09F0D61C, "MARKER,", "marker row"),
        "end": expect_c_string(data, mapping, 0x09F0D624, "END   ,", "end row"),
        "cf_copy": expect_c_string(
            data,
            mapping,
            0x09F0E318,
            "  mode : 26       CF -> HDD COPY \n",
            "CF to HDD debug operation",
        ),
        "laplog_cf_counter": expect_c_string(
            data,
            mapping,
            0x09F04B94,
            " - file_num_laplog_cf   : %d\n",
            "LapLog CF counter diagnostic",
        ),
    }

    descriptor_pointers: dict[str, list[dict[str, str]]] = {
        "tlog_records": [],
        "time_record": [],
        "time_list_record": [],
    }
    for record_address in (0x09F0CD20, 0x09F0CD44, 0x09F0CD68):
        fields = (
            (record_address + 0x0C, 0x09F0D178, "root"),
            (record_address + 0x10, 0x09F0D168, "temporary filename"),
            (record_address + 0x14, 0x09F0D150, "temporary path"),
            (record_address + 0x18, 0x09F0D148, "prefix"),
        )
        descriptor_pointers["tlog_records"].append(
            {
                name: hex32(
                    expect_u32(
                        data,
                        mapping,
                        address,
                        target,
                        f"TLOG descriptor {name}",
                    )
                )
                for address, target, name in fields
            }
        )
    for address, target, name in (
        (0x09F0CD98, 0x09F0D138, "root"),
        (0x09F0CD9C, 0x09F0D128, "temporary filename"),
        (0x09F0CDA0, 0x09F0D10C, "temporary path"),
        (0x09F0CDA4, 0x09F0D104, "prefix"),
    ):
        descriptor_pointers["time_record"].append(
            {
                "field": name,
                "pointer_address": hex32(address),
                "value": hex32(
                    expect_u32(
                        data, mapping, address, target, f"TIME descriptor {name}"
                    )
                ),
            }
        )
    for address, target, name in (
        (0x09F0CF04, 0x09F0CFD8, "filename"),
        (0x09F0CF08, 0x09F0CFBC, "path"),
    ):
        descriptor_pointers["time_list_record"].append(
            {
                "field": name,
                "pointer_address": hex32(address),
                "value": hex32(
                    expect_u32(
                        data, mapping, address, target, f"time-list descriptor {name}"
                    )
                ),
            }
        )

    serializer_loads = [
        verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x09219F88, 5, 0x0921A128, 0x09F0D5B8, "LapLog serializer header"
            ),
        ),
        verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x0921A01E, 5, 0x0921A134, 0x09F0D60C, "LapLog serializer START row"
            ),
        ),
        verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x0921A024, 5, 0x0921A138, 0x09F0D614, "LapLog serializer STOP row"
            ),
        ),
        verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x0921A02A, 5, 0x0921A13C, 0x09F0D61C, "LapLog serializer MARKER row"
            ),
        ),
        verify_pc_long_load(
            data,
            mapping,
            PcLoadSpec(
                0x0921A030, 5, 0x0921A140, 0x09F0D624, "LapLog serializer END row"
            ),
        ),
    ]
    return {
        "strings": strings,
        "descriptor_pointers": descriptor_pointers,
        "serializer": {
            "entry": "0x09219f68",
            "record_size_bytes": 32,
            "loads": serializer_loads,
        },
        "storage_roles": {
            "/USER/MFD/TIME": "ordinary lap-time records",
            "/MFD/TLOG": "optional detailed LapLog records",
        },
        "medium_boundary": (
            "The visible UI says USB while internal diagnostics and counters use "
            "CF. Static analysis proves the paths and labels but not the physical "
            "mount implementation on the target unit."
        ),
    }


def analyze_mfd_laplog(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "verified_regions": [verify_region(data, mapping, spec) for spec in REGIONS],
        "message_sender": verify_sender_contract(data, mapping),
        "message_dispatch": verify_message_dispatch(data, mapping),
        "hmi_protocol": verify_hmi_protocol(data, mapping),
        "lap_start_handler": verify_lap_start_handler(data, mapping),
        "nismo_footer_and_resources": verify_resource_contract(data, mapping),
        "file_contract": verify_file_contract(data, mapping),
        "findings": [
            (
                "Requests 0x1195 through 0x119a are LAP_START, LAP_MARK, "
                "LAP_STOP, TRAVEL_START, TRAVEL_MARK, and TRAVEL_STOP. Each "
                "request has an exact HDLMFD handler and matching answer code."
            ),
            (
                "Translated scene 10 emits the complete LAP request family. "
                "Scene 11 emits the TRAVEL family and is directly named as "
                "Drivers Notes, making scene 10 the inferred Time Logger page."
            ),
            (
                "LAP_START data[1] is a detailed-log request. A value of 1 "
                "enters the extra LapLog initializer when status mask 0x05f0 "
                "is clear; ordinary lap timing is initialized independently."
            ),
            (
                "The compiled MFD resource catalog identifies the Nismo runtime "
                "object as MFD_ID_BUTTON_FOOTER_MENU_BTN, not an unnamed object."
            ),
            (
                "Nismo mode activates the Time Logger footer-menu button. The "
                "footer menu is wired to LapLogSw and the UI contains USB "
                "LOGGING, NO USB, and USB FULL states."
            ),
            (
                "Ordinary lap-time files use /USER/MFD/TIME, while detailed "
                "LapLog files use /MFD/TLOG and a comma-separated text format."
            ),
        ],
        "engineering_consequences": {
            "nismo_scope": (
                "The recovered Nismo effect is a logging feature on the Time "
                "Logger page. No new gauge scale, CAN subscription, or numeric "
                "metric is introduced by this path."
            ),
            "activation_dependency": (
                "LapLogSw alone does not force detailed logging. The HMI sends "
                "the request bit only when its reduced status is zero, and the "
                "HDLMFD task applies a second readiness mask before enabling it."
            ),
            "verification_next": (
                "A software harness should exercise data[1] values 0 and 1, all "
                "0x05f0 readiness bits, file-open and full-media failures, and "
                "START, MARKER, STOP, and END serialization before hardware use."
            ),
        },
        "interpretation_limits": [
            "This report proves static relationships for one exact APP.BIN hash.",
            (
                "Scene 10 is identified as Time Logger by converging static "
                "evidence rather than a recovered direct scene-name symbol."
            ),
            (
                "The final USB LOGGING label-to-LapLogSw binding is a strong "
                "resource and control-flow inference pending runtime observation."
            ),
            (
                "The UI term USB and internal term CF are not assumed to name "
                "different physical media without target-system validation."
            ),
            (
                "No console command was executed, no CAN frame was read or sent, "
                "and no firmware, configuration, storage, or hardware was changed."
            ),
        ],
    }
