"""Synthetic BLE Advertisement packets for a local, non-transmitting lab demo."""

from __future__ import annotations

from typing import Any, Literal

from ble_core.validation import MAX_CAPTURE_SECTION_BYTES, validate_hex_input, validate_label, validate_target


SimulationScenario = Literal["flood", "hid", "ota", "tracker", "dos", "custom"]
MAX_SIMULATION_PAYLOAD_BYTES = 31

_SCENARIO_DEFAULTS: dict[str, dict[str, Any]] = {
    "flood": {
        "name": "Lab Flood Beacon",
        "vendor": "Lab Simulator",
        "category": "Generic BLE",
        "risk_tags": [],
    },
    "hid": {
        "name": "Lab Keyboard Simulator",
        "vendor": "Lab Simulator",
        "category": "HID",
        "risk_tags": ["HID_SURFACE"],
    },
    "ota": {
        "name": "Lab OTA Sensor",
        "vendor": "Lab Simulator",
        "category": "IoT Sensor",
        "risk_tags": ["OTA_EXPOSED"],
    },
    "tracker": {
        "name": "Lab Tracker Simulator",
        "vendor": "Lab Simulator",
        "category": "Tracker",
        "risk_tags": ["TRACKER_CANDIDATE"],
    },
    "dos": {
        "name": "Lab DoS Target Simulator",
        "vendor": "Lab Simulator",
        "category": "Availability / IDS Test",
        "risk_tags": ["DOS_FLOOD_TEST"],
    },
    "custom": {
        "name": "Lab Injection Beacon",
        "vendor": "Lab Simulator",
        "category": "Generic BLE",
        "risk_tags": [],
    },
}


def normalize_simulation_payload(value: str) -> str:
    """Normalize a small legacy Advertisement payload for local simulation only."""
    if not value or not value.strip():
        return ""
    cleaned = (
        validate_hex_input(value)
        .lower()
        .replace("0x", "")
        .replace(" ", "")
        .replace(":", "")
        .replace("-", "")
    )
    if len(cleaned) % 2:
        raise ValueError("Payload mô phỏng phải có số ký tự Hex chẵn.")
    raw = bytes.fromhex(cleaned)
    if len(raw) > MAX_SIMULATION_PAYLOAD_BYTES:
        raise ValueError("Payload mô phỏng vượt quá 31 bytes của Advertisement Legacy.")
    return raw.hex()


def _section(*, type_code: int, type_name: str, payload: bytes) -> dict[str, Any]:
    bounded = payload[:MAX_CAPTURE_SECTION_BYTES]
    return {
        "source": "SIMULATED_ADV",
        "type_code": type_code,
        "type_hex": f"0x{type_code:02X}",
        "type_name": type_name,
        "length": len(bounded),
        "hex": bounded.hex(),
    }


def build_simulated_advertisement(
    *,
    scenario: SimulationScenario,
    address: str,
    name: str,
    vendor: str,
    rssi: int,
    payload_hex: str = "",
    sequence: int = 1,
) -> dict[str, Any]:
    """Build one synthetic dissected Advertisement without touching Bluetooth hardware."""
    if scenario not in _SCENARIO_DEFAULTS:
        raise ValueError("Scenario mô phỏng không được hỗ trợ.")
    normalized_address = validate_target(address, field="simulation_address")
    normalized_name = validate_label(name, field="simulation_name")
    normalized_vendor = validate_label(vendor, field="simulation_vendor")
    if not -100 <= int(rssi) <= 0:
        raise ValueError("RSSI mô phỏng phải nằm trong khoảng -100 đến 0 dBm.")
    raw_payload = bytes.fromhex(normalize_simulation_payload(payload_hex)) if payload_hex else b""
    defaults = _SCENARIO_DEFAULTS[scenario]
    risk_tags = list(defaults["risk_tags"])
    is_tracker = "TRACKER_CANDIDATE" in risk_tags
    has_hid = "HID_SURFACE" in risk_tags
    has_ota = "OTA_EXPOSED" in risk_tags

    sections = [_section(type_code=0x01, type_name="Flags", payload=b"\x06")]
    name_bytes = normalized_name.encode("utf-8", errors="replace")[:20]
    if name_bytes:
        sections.append(_section(type_code=0x09, type_name="Complete Local Name", payload=name_bytes))
    if raw_payload:
        sections.append(_section(type_code=0xFF, type_name="Manufacturer Specific Data", payload=raw_payload))
    raw_payload_bytes = sum(2 + int(section["length"]) for section in sections)

    return {
        "address": normalized_address,
        "name": normalized_name,
        "rssi": int(rssi),
        "vendor": normalized_vendor,
        "company_ids": [],
        "manufacturer_hex": raw_payload.hex() if raw_payload else "",
        "service_uuids_raw": [],
        "service_uuids": [],
        "service_data": [],
        "tx_power": None,
        "address_info": {"address_type": "SIMULATED_STATIC", "rotates": False},
        "raw_adv": {
            "adv_type": "SIMULATED_CONNECTABLE_UNDIRECTED",
            "is_connectable": True,
            "winrt_address_type": "SIMULATED",
            "flags_byte": 0x06,
            "flags_hex": "0x06",
            "flags_decoded": ["LE General Discoverable", "BR/EDR Not Supported (BLE-Only)"],
            "raw_sections": sections,
            "raw_payload_bytes": raw_payload_bytes,
        },
        "ecosystem": {
            "is_tracker": is_tracker,
            "has_hid": has_hid,
            "has_ota": has_ota,
            "has_matter": False,
            "category": defaults["category"],
            "frames": [f"LAB_SIMULATION_{scenario.upper()}"],
            "risk_tags": risk_tags,
        },
        "proximity": {
            "proximity_zone": "Near (1 - 3m)" if rssi >= -67 else "Far (> 8m)",
            "estimated_distance_m": None,
        },
        "privacy": {"score": 0, "level": "LAB_SIMULATION"},
        "fingerprint_key": f"LAB_SIMULATOR|{scenario}|{normalized_name}",
        "capture_source": "lab_injection_simulator",
        "simulation_only": True,
        "transmitted": False,
        "injection_simulation": {
            "scenario": scenario,
            "sequence": sequence,
            "hardware_transmit": False,
        },
    }
