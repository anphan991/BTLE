"""Official MCP Server exposing Laptop-Only BTLE scanning, dissection, and GATT audit tools."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from typing import Any, Literal

from mcp.server import MCPServer

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ble_core.capture_forensics import verify_capture_file  # noqa: E402
from ble_core.exporters import format_enum_markdown  # noqa: E402
from ble_core.hex_inspector import inspect_hex_payload  # noqa: E402
from ble_core.security_intel import compare_gatt_snapshots, load_gatt_snapshot  # noqa: E402
from ble_core.validation import bounded_duration, validate_filename  # noqa: E402
from ble_core.windows_bonded import audit_windows_bonded_devices  # noqa: E402
from blue_team_wids.real_air_wids import SESSIONS_DIR, RealAirWidsMonitor  # noqa: E402
from red_team.real_ble_auditor import (  # noqa: E402
    inspect_and_audit_real_device,
    parse_write_payload,
    read_gatt_characteristic_once,
    scan_real_ble_devices,
    write_gatt_characteristic_once,
)

mcp = MCPServer(
    name="btle-security-auditor",
    title="BTLE Security Auditor & Packet Dissector",
    description=(
        "Laptop-only Bluetooth Low Energy scanner, advertisement packet dissector, "
        "GATT enumerator, read/write authorization verifier, and security reporter."
    ),
    instructions=(
        "Use these tools to scan nearby BLE peripherals using the host laptop Bluetooth adapter, "
        "inspect GATT services/characteristics, check unauthenticated read/write exposure "
        "(e.g., Battery Service 0x2A19 or custom writable characteristics), and produce security reports. "
        "Only perform write checks against devices the user explicitly owns or is authorized to test. "
        "Write checks additionally require authorized=true and BTLE_ALLOWED_TARGETS to include the target."
    ),
)


@mcp.tool()
async def ble_scan_devices(
    duration_s: float = 4.0,
    name_filter: str = "",
    only_connectable: bool = False,
) -> dict[str, Any]:
    """Scan nearby BLE advertisements via the laptop Bluetooth adapter and classify privacy/connectability."""
    devices = await scan_real_ble_devices(
        duration_s=bounded_duration(duration_s, minimum=1.0, maximum=15.0)
    )
    q = name_filter.strip().lower()
    filtered: list[dict[str, Any]] = []
    for dev in devices:
        is_conn = (dev.get("raw_adv") or {}).get("is_connectable") is True
        if only_connectable and not is_conn:
            continue
        if q:
            hay = f"{dev.get('name', '')} {dev.get('address', '')} {dev.get('vendor', '')}".lower()
            if q not in hay:
                continue
        filtered.append(
            {
                "address": dev["address"],
                "name": dev["name"],
                "rssi": dev["rssi"],
                "vendor": dev["vendor"],
                "connectable": is_conn,
                "address_type": (dev.get("address_info") or {}).get("address_type"),
                "category": (dev.get("ecosystem") or {}).get("category"),
                "frames": (dev.get("ecosystem") or {}).get("frames"),
                "privacy_score": (dev.get("privacy") or {}).get("score"),
                "service_uuids": dev.get("service_uuids", []),
            }
        )
    return {"count": len(filtered), "devices": filtered}


@mcp.tool()
async def ble_dissect_device(address: str, duration_s: float = 4.0) -> dict[str, Any]:
    """Scan briefly and return full Advertisement Packet dissection (Flags, Raw AD, TX Power, Privacy) for a target MAC."""
    devices = await scan_real_ble_devices(
        duration_s=bounded_duration(duration_s, minimum=1.0, maximum=12.0)
    )
    target = address.strip().upper()
    for dev in devices:
        if str(dev.get("address", "")).upper() == target:
            return dev
    return {
        "error": f"Device {address} was not observed during the {duration_s}s scan window.",
        "observed_count": len(devices),
    }


@mcp.tool()
async def ble_enumerate_gatt(
    address: str,
    read_values: bool = True,
) -> dict[str, Any]:
    """Connect to a connectable BLE device, enumerate GATT Services/Characteristics, and audit unauthenticated exposure."""
    return await inspect_and_audit_real_device(
        address=address,
        read_chars=read_values,
    )


@mcp.tool()
async def ble_read_characteristic(
    address: str,
    characteristic_uuid: str,
) -> dict[str, Any]:
    """Read a specific GATT Characteristic (e.g., 00002a19-0000-1000-8000-00805f9b34fb for Battery Level) without pairing."""
    return await read_gatt_characteristic_once(address, characteristic_uuid)


@mcp.tool()
async def ble_write_characteristic(
    address: str,
    characteristic_uuid: str,
    data: str,
    encoding: Literal["utf8", "hex"] = "utf8",
    with_response: bool = True,
    authorized: bool = False,
) -> dict[str, Any]:
    """Test whether an authorized target Characteristic allows unauthenticated GATT writes."""
    payload = parse_write_payload(data, encoding=encoding)
    return await write_gatt_characteristic_once(
        address,
        characteristic_uuid,
        payload,
        response=with_response,
        authorized=authorized,
    )


@mcp.tool()
async def ble_audit_markdown_report(address: str) -> str:
    """Enumerate GATT and return a complete Markdown security & privacy assessment report."""
    report = await inspect_and_audit_real_device(address=address, read_chars=True)
    return format_enum_markdown(report)


@mcp.tool()
async def ble_air_wids_sweep(duration_s: float = 8.0) -> dict[str, Any]:
    """Passively monitor 2.4 GHz BLE advertisements to detect trackers, BadBLE HID, Evil Twin, and RPA rotation."""
    monitor = RealAirWidsMonitor()
    await monitor.start()
    try:
        await asyncio.sleep(bounded_duration(duration_s, minimum=2.0, maximum=20.0))
        snap = monitor.get_snapshot()
        return {
            "adv_pps": snap["adv_pps"],
            "total_devices_seen": snap["total_devices_seen"],
            "alert_count": snap["alert_count"],
            "alerts": snap["alerts"][:15],
            "privacy_groups": snap["privacy_groups"][:10],
            "presence_events": snap["presence_events"][:15],
        }
    finally:
        await monitor.stop()


@mcp.tool()
async def ble_compare_snapshots(before_id: str, after_id: str) -> dict[str, Any]:
    """Compare two saved GATT security snapshots (Before vs After hardening) and summarize score delta."""
    before = load_gatt_snapshot(before_id)["report"]
    after = load_gatt_snapshot(after_id)["report"]
    return compare_gatt_snapshots(before, after)


@mcp.tool()
async def ble_windows_bonded_audit() -> dict[str, Any]:
    """List paired/bonded Bluetooth devices in Windows OS and check their pairing protection levels."""
    return await audit_windows_bonded_devices()


@mcp.tool()
async def ble_verify_capture(filename: str) -> dict[str, Any]:
    """Verify the SHA-256 hash chain and sequence of a recorded WIDS .jsonl capture offline."""
    safe_name = validate_filename(filename)
    path = SESSIONS_DIR / safe_name
    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy file capture '{safe_name}'.")
    return verify_capture_file(path)


@mcp.tool()
async def ble_hex_inspect(payload_hex: str) -> dict[str, Any]:
    """Decode raw hex bytes into ASCII, integers, floats, checksums and per-byte bitfields."""
    return inspect_hex_payload(payload_hex)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
