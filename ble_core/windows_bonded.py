"""Windows OS Paired/Bonded Bluetooth device auditor and air cross-check."""

from __future__ import annotations

import re
import sys
from typing import Any

try:
    import winrt.windows.devices.bluetooth as wdb
    import winrt.windows.devices.enumeration as wde

    WINDOWS_WINRT_AVAILABLE = True
except ImportError:
    wdb = None  # type: ignore[assignment]
    wde = None  # type: ignore[assignment]
    WINDOWS_WINRT_AVAILABLE = False

MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")

PROTECTION_LABELS = {
    0: "DEFAULT",
    1: "NONE (Không mã hóa)",
    2: "ENCRYPTION (Mã hóa)",
    3: "ENCRYPTION_AND_AUTHENTICATION (Mã hóa + Xác thực)",
}


def _extract_mac_from_id(device_id: str) -> str:
    matches = MAC_RE.findall(device_id or "")
    if matches:
        return matches[-1].upper()
    return "-"


def _extract_protection(pairing_obj: Any) -> str:
    try:
        lvl = int(pairing_obj.protection_level)
        return PROTECTION_LABELS.get(lvl, str(pairing_obj.protection_level))
    except Exception:
        return "UNKNOWN"


async def audit_windows_bonded_devices(
    observed_air_devices: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Query Windows OS paired/bonded Bluetooth devices and cross-check against live air scan."""
    if not WINDOWS_WINRT_AVAILABLE or sys.platform != "win32":
        return {
            "available": False,
            "platform": sys.platform,
            "count": 0,
            "ble_count": 0,
            "classic_count": 0,
            "active_in_air_count": 0,
            "devices": [],
            "message": "Windows Bonded Devices chỉ hỗ trợ trên Windows có WinRT.",
        }

    air_by_mac = {
        str(d.get("address", "")).upper(): d
        for d in (observed_air_devices or [])
        if d.get("address")
    }

    bonded: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    selectors = [
        ("BLE", wdb.BluetoothLEDevice.get_device_selector_from_pairing_state(True)),
        ("Classic / Dual-Mode", wdb.BluetoothDevice.get_device_selector_from_pairing_state(True)),
    ]

    for proto_label, selector in selectors:
        try:
            infos = await wde.DeviceInformation.find_all_async_aqs_filter(selector)
        except Exception:
            continue
        for info in infos:
            dev_id = str(getattr(info, "id", ""))
            if dev_id in seen_ids:
                continue
            seen_ids.add(dev_id)
            mac = _extract_mac_from_id(dev_id)
            air_match = air_by_mac.get(mac)
            prot = _extract_protection(info.pairing)
            risk = (
                "HIGH"
                if "NONE" in prot
                else "LOW"
                if "AUTHENTICATION" in prot
                else "MEDIUM"
            )
            bonded.append(
                {
                    "name": info.name or "<Unnamed Paired Device>",
                    "address": mac,
                    "protocol": proto_label,
                    "is_paired": bool(info.pairing.is_paired),
                    "protection_level": prot,
                    "risk_level": risk,
                    "seen_in_air_now": air_match is not None,
                    "air_rssi": air_match.get("rssi") if air_match else None,
                    "device_id": dev_id,
                }
            )

    return {
        "available": True,
        "platform": sys.platform,
        "count": len(bonded),
        "ble_count": sum(1 for d in bonded if d["protocol"] == "BLE"),
        "classic_count": sum(1 for d in bonded if d["protocol"] != "BLE"),
        "active_in_air_count": sum(1 for d in bonded if d["seen_in_air_now"]),
        "devices": bonded,
    }
