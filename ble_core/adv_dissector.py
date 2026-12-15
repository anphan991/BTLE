"""Deep BLE Advertisement Packet Dissector, Ecosystem Decoder, and Privacy Analyzer."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from bleak.backends.scanner import AdvertisementData
from bleak.uuids import uuidstr_to_str

COMPANY_NAMES: dict[int, str] = {
    0x0002: "Intel Corp.",
    0x0006: "Microsoft",
    0x000A: "Qualcomm",
    0x000D: "Texas Instruments",
    0x000F: "Broadcom",
    0x0046: "MediaTek",
    0x004C: "Apple, Inc.",
    0x0057: "Harman / JBL",
    0x0059: "Nordic Semiconductor",
    0x005D: "Realtek Semiconductor",
    0x0075: "Samsung Electronics",
    0x0087: "Garmin International",
    0x009E: "Bose Corporation",
    0x00D2: "Dialog Semiconductor",
    0x00E0: "Google",
    0x012D: "Sony Corporation",
    0x0157: "Anhui Huami / Amazfit",
    0x01DA: "Logitech",
    0x026C: "Fitbit",
    0x027D: "Huawei Technologies",
    0x02E5: "Espressif Systems",
    0x038F: "Xiaomi Inc.",
    0x0499: "Ruuvi Innovations",
    0x060F: "Telink Semiconductor",
    0x067C: "Tile, Inc.",
    0x079A: "OPPO",
    0x07D0: "Tuya Smart",
    0x0822: "Shenzhen Goodix",
}

AD_TYPE_NAMES: dict[int, str] = {
    0x01: "Flags",
    0x02: "Incomplete 16-bit Service UUIDs",
    0x03: "Complete 16-bit Service UUIDs",
    0x04: "Incomplete 32-bit Service UUIDs",
    0x05: "Complete 32-bit Service UUIDs",
    0x06: "Incomplete 128-bit Service UUIDs",
    0x07: "Complete 128-bit Service UUIDs",
    0x08: "Shortened Local Name",
    0x09: "Complete Local Name",
    0x0A: "TX Power Level",
    0x0D: "Class of Device",
    0x12: "Peripheral Connection Interval Range",
    0x14: "Service Solicitation 16-bit UUIDs",
    0x16: "Service Data (16-bit UUID)",
    0x17: "Public Target Address",
    0x18: "Random Target Address",
    0x19: "Appearance",
    0x1A: "Advertising Interval",
    0x20: "Service Data (32-bit UUID)",
    0x21: "Service Data (128-bit UUID)",
    0x24: "URI",
    0x2B: "Broadcast Name",
    0xFF: "Manufacturer Specific Data",
}

KNOWN_SERVICE_SIGNATURES: dict[str, dict[str, Any]] = {
    "00001812-0000-1000-8000-00805f9b34fb": {
        "name": "HID over GATT (Keyboard/Mouse)",
        "category": "HID",
        "risk_tag": "HID_SURFACE",
    },
    "0000fe59-0000-1000-8000-00805f9b34fb": {
        "name": "Nordic Secure DFU (OTA)",
        "category": "OTA",
        "risk_tag": "OTA_EXPOSED",
    },
    "0000feaa-0000-1000-8000-00805f9b34fb": {
        "name": "Google Eddystone Beacon",
        "category": "Beacon",
        "risk_tag": None,
    },
    "0000fe2c-0000-1000-8000-00805f9b34fb": {
        "name": "Google Fast Pair",
        "category": "Audio/Accessory",
        "risk_tag": None,
    },
    "0000feed-0000-1000-8000-00805f9b34fb": {
        "name": "Tile Tracker",
        "category": "Tracker",
        "risk_tag": "TRACKER_CANDIDATE",
    },
    "0000fd5a-0000-1000-8000-00805f9b34fb": {
        "name": "Samsung SmartTag",
        "category": "Tracker",
        "risk_tag": "TRACKER_CANDIDATE",
    },
    "0000fd59-0000-1000-8000-00805f9b34fb": {
        "name": "Samsung SmartTag Offline",
        "category": "Tracker",
        "risk_tag": "TRACKER_CANDIDATE",
    },
    "0000fd6f-0000-1000-8000-00805f9b34fb": {
        "name": "Exposure Notification",
        "category": "Beacon",
        "risk_tag": None,
    },
    "6e400001-b5a3-f393-e0a9-e50e24dcca9e": {
        "name": "Nordic UART Service (NUS)",
        "category": "IoT Serial",
        "risk_tag": "UART_CONTROL",
    },
    "0000fe95-0000-1000-8000-00805f9b34fb": {
        "name": "Xiaomi MiBeacon / MiHome",
        "category": "IoT Smart Home",
        "risk_tag": "XIAOMI_MIBEACON",
    },
    "0000fd50-0000-1000-8000-00805f9b34fb": {
        "name": "Tuya Smart BLE Service",
        "category": "IoT Smart Home",
        "risk_tag": "TUYA_BLE",
    },
    "0000a201-0000-1000-8000-00805f9b34fb": {
        "name": "Tuya Smart Custom Control",
        "category": "IoT Smart Home",
        "risk_tag": "TUYA_BLE",
    },
    "00001910-0000-1000-8000-00805f9b34fb": {
        "name": "Tuya BLE GATT Profile",
        "category": "IoT Smart Home",
        "risk_tag": "TUYA_BLE",
    },
    "0000fff6-0000-1000-8000-00805f9b34fb": {
        "name": "Matter Commissioning (CSA)",
        "category": "Matter IoT",
        "risk_tag": "MATTER_COMMISSIONING",
    },
    "0000ffff-0000-1000-8000-00805f9b34fb": {
        "name": "Espressif BluFi / Custom OTA",
        "category": "IoT Wi-Fi/OTA",
        "risk_tag": "OTA_EXPOSED",
    },
    "00010203-0405-0607-0809-0a0b0c0d1912": {
        "name": "Telink BLE OTA Service",
        "category": "OTA",
        "risk_tag": "OTA_EXPOSED",
    },
    "0000d0ff-3c17-d293-8e48-14fe2e4da212": {
        "name": "Realtek BLE OTA Service",
        "category": "OTA",
        "risk_tag": "OTA_EXPOSED",
    },
    "0000fff0-0000-1000-8000-00805f9b34fb": {
        "name": "Vendor Default Config / Control (0xFFF0)",
        "category": "IoT Config",
        "risk_tag": "DEFAULT_CONFIG_SURFACE",
    },
    "0000ffe0-0000-1000-8000-00805f9b34fb": {
        "name": "HM-10 / Serial Default UART (0xFFE0)",
        "category": "IoT Serial",
        "risk_tag": "DEFAULT_CONFIG_SURFACE",
    },
    "adabfb00-6e7d-4601-bda2-bffaa68956ba": {
        "name": "Fitbit Wearable Service",
        "category": "Audio/Accessory",
        "risk_tag": None,
    },
}

BLE_APPEARANCE_NAMES: dict[int, str] = {
    0: "Unknown",
    64: "Generic Phone",
    128: "Generic Computer",
    192: "Generic Watch",
    193: "Sports Watch",
    256: "Generic Clock",
    320: "Generic Display",
    384: "Generic Remote Control",
    448: "Generic Eye-glasses",
    512: "Generic Tag",
    576: "Generic Keyring",
    640: "Generic Media Player",
    704: "Generic Barcode Scanner",
    768: "Generic Thermometer",
    832: "Generic Heart Rate Sensor",
    896: "Generic Blood Pressure",
    960: "Generic HID",
    961: "Keyboard",
    962: "Mouse",
    963: "Joystick",
    964: "Gamepad",
    1024: "Generic Glucose Meter",
    1088: "Generic Running Walking Sensor",
    1152: "Generic Cycling",
    1280: "Generic Control Device",
    1281: "Switch",
    1344: "Generic Light Fixture",
    1408: "Generic Fan",
    1472: "Generic HVAC",
    1536: "Generic Air Conditioning",
    1600: "Generic Humidifier",
    1664: "Generic Access Control",
    1665: "Door Lock",
}


def resolve_uuid_label(uuid_str: str) -> str:
    """Map standard Bluetooth SIG or well-known vendor UUIDs to readable labels."""
    text = str(uuid_str)
    norm = text.lower()
    if norm in KNOWN_SERVICE_SIGNATURES:
        return KNOWN_SERVICE_SIGNATURES[norm]["name"]
    try:
        label = uuidstr_to_str(text)
    except (TypeError, ValueError):
        return text
    if label != "Unknown":
        return label
    return text


def decode_vendor(adv: AdvertisementData) -> tuple[str, list[str], str]:
    """Decode Bluetooth SIG Company Identifiers from manufacturer_data."""
    if not adv.manufacturer_data:
        return "Unknown", [], ""
    names: list[str] = []
    ids: list[str] = []
    hex_parts: list[str] = []
    for cid, payload in adv.manufacturer_data.items():
        try:
            cid_int = int(cid)
        except (TypeError, ValueError):
            cid_int = None
        if cid_int is None:
            cid_text = str(cid)
            names.append(f"Company {cid_text}")
        else:
            cid_text = f"0x{cid_int:04X}"
            names.append(COMPANY_NAMES.get(cid_int, f"Company {cid_text}"))
        ids.append(cid_text)
        try:
            payload_hex = bytes(payload).hex()
        except (TypeError, ValueError):
            payload_hex = ""
        hex_parts.append(f"{cid_text}:{payload_hex}")
    return ", ".join(names), ids, " | ".join(hex_parts)


def decode_flags_byte(flags_val: int) -> list[str]:
    """Decode Bluetooth GAP AD Type 0x01 Flags bitfield."""
    meanings: list[str] = []
    if flags_val & 0x01:
        meanings.append("LE Limited Discoverable")
    if flags_val & 0x02:
        meanings.append("LE General Discoverable")
    if flags_val & 0x04:
        meanings.append("BR/EDR Not Supported (BLE-Only)")
    if flags_val & 0x08:
        meanings.append("Simultaneous LE & BR/EDR (Controller)")
    if flags_val & 0x10:
        meanings.append("Simultaneous LE & BR/EDR (Host)")
    return meanings


def classify_ble_address(address: str, winrt_addr_type: str | None = None) -> dict[str, Any]:
    """Classify BLE MAC address type and privacy rotation behavior."""
    parts = address.replace("-", ":").split(":")
    first_octet: int | None = None
    msb_bits: int | None = None
    if len(parts) == 6:
        try:
            first_octet = int(parts[0], 16)
            msb_bits = (first_octet >> 6) & 0b11
        except ValueError:
            first_octet = None

    msb_label = {
        0b11: "Static Random bits (11)",
        0b01: "Resolvable Private bits (01)",
        0b00: "Non-Resolvable Private bits (00)",
        0b10: "Reserved Random bits (10)",
    }.get(msb_bits, "Unknown")

    if winrt_addr_type == "PUBLIC":
        return {
            "address_type": "Public (IEEE OUI Fixed)",
            "winrt_type": "PUBLIC",
            "msb_hint": msb_label,
            "is_static_identity": True,
            "rotates": False,
            "privacy_note": "Hardware-fixed IEEE MAC address; permanently trackable.",
        }

    if winrt_addr_type == "RANDOM":
        if msb_bits == 0b11:
            return {
                "address_type": "Random Static",
                "winrt_type": "RANDOM",
                "msb_hint": msb_label,
                "is_static_identity": True,
                "rotates": False,
                "privacy_note": "Random static address (2 MSB = 11); usually persists across sessions.",
            }
        if msb_bits == 0b01:
            return {
                "address_type": "Resolvable Private (RPA)",
                "winrt_type": "RANDOM",
                "msb_hint": msb_label,
                "is_static_identity": False,
                "rotates": True,
                "privacy_note": "Rotating BLE privacy address (2 MSB = 01); changes periodically via IRK.",
            }
        if msb_bits == 0b00:
            return {
                "address_type": "Non-Resolvable Private (NRPA)",
                "winrt_type": "RANDOM",
                "msb_hint": msb_label,
                "is_static_identity": False,
                "rotates": True,
                "privacy_note": "Ephemeral non-connectable beacon address (2 MSB = 00).",
            }
        return {
            "address_type": "Random (Reserved Bits)",
            "winrt_type": "RANDOM",
            "msb_hint": msb_label,
            "is_static_identity": False,
            "rotates": True,
            "privacy_note": "Random BLE address with non-standard top bits.",
        }

    return {
        "address_type": f"Unverified ({msb_label})",
        "winrt_type": winrt_addr_type or "UNSPECIFIED",
        "msb_hint": msb_label,
        "is_static_identity": msb_bits == 0b11,
        "rotates": msb_bits in (0b00, 0b01),
        "privacy_note": "OS did not expose Public vs Random flag; showing top-2-bit BLE hint.",
    }


def _enum_name(val: Any) -> str:
    if val is None:
        return ""
    name = getattr(val, "name", None)
    if name:
        return str(name)
    return str(val).split(".")[-1]


def extract_winrt_raw_adv(adv: AdvertisementData) -> dict[str, Any]:
    """Extract raw WinRT advertisement metadata, flags, and AD data sections safely."""
    out: dict[str, Any] = {
        "adv_type": "UNKNOWN",
        "is_connectable": None,
        "winrt_address_type": None,
        "flags_byte": None,
        "flags_hex": None,
        "flags_decoded": [],
        "raw_sections": [],
        "raw_payload_bytes": 0,
    }
    platform_data = getattr(adv, "platform_data", None)
    if not platform_data or len(platform_data) < 2:
        return out

    raw_pair = platform_data[1]
    adv_args = getattr(raw_pair, "adv", None)
    scan_args = getattr(raw_pair, "scan", None)
    primary = adv_args or scan_args
    if primary is None:
        return out

    try:
        adv_type_name = _enum_name(getattr(primary, "advertisement_type", None))
        if adv_type_name:
            out["adv_type"] = adv_type_name
            if "NON_CONNECTABLE" in adv_type_name or "SCANNABLE" in adv_type_name:
                out["is_connectable"] = False
            elif "CONNECTABLE" in adv_type_name:
                out["is_connectable"] = True
    except Exception:
        pass

    try:
        addr_type_name = _enum_name(getattr(primary, "bluetooth_address_type", None))
        if addr_type_name:
            out["winrt_address_type"] = addr_type_name
    except Exception:
        pass

    sections_out: list[dict[str, Any]] = []
    total_bytes = 0
    flags_val: int | None = None

    for source_label, args in (("ADV", adv_args), ("SCAN_RSP", scan_args)):
        if args is None:
            continue
        advertisement = getattr(args, "advertisement", None)
        if advertisement is None:
            continue
        try:
            raw_flags = getattr(advertisement, "flags", None)
            if raw_flags is not None and flags_val is None:
                flags_val = int(raw_flags)
        except Exception:
            pass

        try:
            data_sections = getattr(advertisement, "data_sections", None) or []
            for sec in data_sections:
                dtype = int(sec.data_type)
                payload = bytes(sec.data)
                total_bytes += 2 + len(payload)
                if dtype == 0x01 and payload and flags_val is None:
                    flags_val = payload[0]
                sections_out.append(
                    {
                        "source": source_label,
                        "type_code": dtype,
                        "type_hex": f"0x{dtype:02X}",
                        "type_name": AD_TYPE_NAMES.get(dtype, f"AD Type 0x{dtype:02X}"),
                        "length": len(payload),
                        "hex": payload.hex(),
                    }
                )
        except Exception:
            pass

    if flags_val is not None:
        out["flags_byte"] = flags_val
        out["flags_hex"] = f"0x{flags_val:02X}"
        out["flags_decoded"] = decode_flags_byte(flags_val)

    out["raw_sections"] = sections_out
    out["raw_payload_bytes"] = total_bytes
    return out


def _decode_apple_continuity(payload: bytes) -> dict[str, Any]:
    """Decode Apple 0x004C Continuity / iBeacon / FindMy payloads safely."""
    frames: list[str] = []
    ibeacon: dict[str, Any] | None = None
    is_tracker = False
    category = "Apple Device"

    idx = 0
    while idx + 2 <= len(payload):
        msg_type = payload[idx]
        msg_len = payload[idx + 1]
        data_start = idx + 2
        data_end = data_start + msg_len
        if data_end > len(payload):
            break
        sub = payload[data_start:data_end]

        if msg_type == 0x02 and msg_len == 0x15 and len(sub) == 21:
            beacon_uuid = str(UUID(bytes=sub[0:16]))
            major = int.from_bytes(sub[16:18], "big")
            minor = int.from_bytes(sub[18:20], "big")
            measured_pwr = int.from_bytes(sub[20:21], "big", signed=True)
            ibeacon = {
                "uuid": beacon_uuid,
                "major": major,
                "minor": minor,
                "measured_power_1m": measured_pwr,
            }
            frames.append(f"iBeacon (Major={major}, Minor={minor}, Tx1m={measured_pwr} dBm)")
            category = "Beacon"
        elif msg_type == 0x05:
            frames.append("Apple AirDrop")
        elif msg_type == 0x07:
            frames.append("Apple Proximity Pairing (AirPods/Beats)")
            category = "Audio/Accessory"
        elif msg_type == 0x09:
            frames.append("Apple AirPlay Target")
        elif msg_type == 0x0C:
            frames.append("Apple Handoff")
        elif msg_type == 0x10:
            frames.append("Apple Nearby Info")
        elif msg_type == 0x12:
            frames.append("Apple FindMy / AirTag Network")
            is_tracker = True
            category = "Tracker"
        else:
            frames.append(f"Apple Continuity 0x{msg_type:02X}")

        idx = data_end

    return {
        "frames": frames,
        "ibeacon": ibeacon,
        "is_tracker": is_tracker,
        "category": category,
    }


def _decode_eddystone(payload: bytes) -> str | None:
    if not payload:
        return None
    ftype = payload[0]
    if ftype == 0x00 and len(payload) >= 18:
        return f"Eddystone-UID (Tx={int.from_bytes(payload[1:2], 'big', signed=True)} dBm)"
    if ftype == 0x10 and len(payload) >= 3:
        schemes = {0: "http://www.", 1: "https://www.", 2: "http://", 3: "https://"}
        prefix = schemes.get(payload[2], "")
        body = payload[3:].decode("ascii", errors="ignore")
        return f"Eddystone-URL ({prefix}{body})"
    if ftype == 0x20 and len(payload) >= 14:
        vbatt = int.from_bytes(payload[2:4], "big")
        return f"Eddystone-TLM (Batt={vbatt} mV)"
    return f"Eddystone Frame 0x{ftype:02X}"


def decode_ecosystem_signatures(adv: AdvertisementData) -> dict[str, Any]:
    """Identify vendor ecosystems, beacons, trackers, and exposed protocol tags."""
    frames: list[str] = []
    risk_tags: list[str] = []
    is_tracker = False
    has_ota = False
    has_hid = False
    category = "Generic BLE"
    measured_power_1m: int | None = None
    ibeacon_info: dict[str, Any] | None = None

    for cid, payload in adv.manufacturer_data.items():
        try:
            payload = bytes(payload)
        except (TypeError, ValueError):
            continue
        if cid == 0x004C:
            apple = _decode_apple_continuity(payload)
            frames.extend(apple["frames"])
            if apple["ibeacon"]:
                ibeacon_info = apple["ibeacon"]
                measured_power_1m = apple["ibeacon"]["measured_power_1m"]
            if apple["is_tracker"]:
                is_tracker = True
                risk_tags.append("TRACKER_CANDIDATE")
            if apple["category"] != "Generic BLE":
                category = apple["category"]
        elif cid == 0x0006:
            if payload.startswith(b"\x03\x00\x80"):
                frames.append("Microsoft Swift Pair")
                category = "Computer/Accessory"
            elif payload.startswith(b"\x01"):
                frames.append("Microsoft CDP (Nearby Share)")
                category = "Computer/Phone"
        elif cid == 0x00E0:
            frames.append("Google BLE Broadcast")
        elif cid == 0x067C:
            frames.append("Tile Tracker Manufacturer Frame")
            is_tracker = True
            category = "Tracker"
            risk_tags.append("TRACKER_CANDIDATE")

    all_uuids = {str(u).lower() for u in adv.service_uuids} | {
        str(u).lower() for u in adv.service_data.keys()
    }
    for uuid_str in sorted(all_uuids):
        sig = KNOWN_SERVICE_SIGNATURES.get(uuid_str)
        if sig:
            frames.append(sig["name"])
            if category == "Generic BLE":
                category = sig["category"]
            tag = sig.get("risk_tag")
            if tag:
                risk_tags.append(tag)
                if tag == "TRACKER_CANDIDATE":
                    is_tracker = True
                elif tag == "OTA_EXPOSED":
                    has_ota = True
                elif tag == "HID_SURFACE":
                    has_hid = True

    eddy = adv.service_data.get("0000feaa-0000-1000-8000-00805f9b34fb")
    if eddy:
        decoded_eddy = _decode_eddystone(eddy)
        if decoded_eddy:
            frames.append(decoded_eddy)

    dedup_frames = list(dict.fromkeys(frames))
    dedup_tags = list(dict.fromkeys(risk_tags))
    return {
        "frames": dedup_frames,
        "ibeacon": ibeacon_info,
        "measured_power_1m": measured_power_1m,
        "is_tracker": is_tracker,
        "has_ota": has_ota,
        "has_hid": has_hid,
        "category": category,
        "risk_tags": dedup_tags,
    }


def estimate_proximity(
    rssi: int,
    tx_power: int | None,
    measured_power_1m: int | None = None,
) -> dict[str, Any]:
    """Estimate path loss and approximate proximity zone from RSSI and TX power."""
    path_loss_db = (tx_power - rssi) if tx_power is not None else None
    if measured_power_1m is not None:
        ref_1m = measured_power_1m
        calibrated = True
    elif tx_power is not None:
        # Free-space 2.4 GHz reference attenuation at 1 m is ~41 dB from 0 m TX power.
        ref_1m = tx_power - 41
        calibrated = True
    else:
        ref_1m = -59
        calibrated = False

    est_m = round(max(0.1, min(50.0, 10 ** ((ref_1m - rssi) / (10 * 2.4)))), 2)
    if est_m < 1.0:
        zone = "Immediate (< 1m)"
    elif est_m < 3.0:
        zone = "Near (1 - 3m)"
    elif est_m < 8.0:
        zone = "Medium (3 - 8m)"
    else:
        zone = "Far (> 8m)"

    return {
        "rssi_dbm": rssi,
        "tx_power_dbm": tx_power,
        "path_loss_db": path_loss_db,
        "estimated_distance_m": est_m,
        "distance_calibrated": calibrated,
        "proximity_zone": zone,
    }


def compute_privacy_exposure(
    *,
    name: str,
    addr_info: dict[str, Any],
    raw_info: dict[str, Any],
    eco_info: dict[str, Any],
    has_mfg_data: bool,
    has_service_data: bool,
    service_uuid_count: int,
) -> dict[str, Any]:
    """Score passive privacy & attack-surface exposure (0-100) from advertising alone."""
    score = 0
    reasons: list[str] = []

    if addr_info.get("is_static_identity"):
        score += 30
        reasons.append(f"Static address ({addr_info['address_type']}) enables persistent tracking")
    elif addr_info.get("rotates"):
        reasons.append(f"Uses {addr_info['address_type']} MAC rotation")

    if name and name != "<Unnamed BLE Device>" and name != "<Unnamed>":
        score += 20
        reasons.append(f"Explicit local name '{name}' broadcast in cleartext")

    if raw_info.get("is_connectable") is True:
        score += 15
        reasons.append("Connectable advertisement accepts incoming GATT connections")

    if has_mfg_data or has_service_data:
        score += 15
        reasons.append("Manufacturer/Service payload data may assist cross-MAC fingerprinting")

    if service_uuid_count > 0:
        score += 10
        reasons.append(f"Publishes {service_uuid_count} service UUID(s) pre-connection")

    if eco_info.get("has_ota"):
        score += 10
        reasons.append("Exposes OTA/DFU firmware update service UUID")
    if eco_info.get("has_hid"):
        score += 10
        reasons.append("Exposes HID over GATT profile")

    score = min(100, score)
    level = "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW"
    return {"score": score, "level": level, "reasons": reasons}


def build_privacy_fingerprint_key(
    *,
    vendor: str,
    company_ids: list[str],
    service_uuids: list[str],
    manufacturer_data: dict[int, bytes],
) -> str | None:
    """Create a structural payload key to link rotating MACs sharing static features."""
    if not company_ids and not service_uuids:
        return None
    mfg_sigs: list[str] = []
    for cid in sorted(manufacturer_data.keys(), key=str):
        payload = manufacturer_data[cid]
        try:
            payload_bytes = bytes(payload)
        except (TypeError, ValueError):
            payload_bytes = b""
        # Keep stable framing bytes (first 2 bytes + total length) to avoid dynamic counters.
        prefix = payload_bytes[:2].hex()
        try:
            cid_text = f"0x{int(cid):04X}"
        except (TypeError, ValueError):
            cid_text = str(cid)
        mfg_sigs.append(f"{cid_text}:{prefix}:L{len(payload_bytes)}")
    svc_sig = ",".join(sorted(str(u).lower() for u in service_uuids))
    return f"{vendor}|{'/'.join(mfg_sigs)}|{svc_sig}"


def dissect_advertisement(
    address: str,
    local_name: str | None,
    adv: AdvertisementData,
) -> dict[str, Any]:
    """Build a complete structured dissection of a received BLE Advertisement."""
    try:
        rssi = int(adv.rssi)
    except (TypeError, ValueError):
        rssi = -127
    tx_power = adv.tx_power
    if tx_power is not None:
        try:
            tx_power = int(tx_power)
        except (TypeError, ValueError):
            tx_power = None

    vendor, company_ids, mfg_hex = decode_vendor(adv)
    raw_info = extract_winrt_raw_adv(adv)
    addr_info = classify_ble_address(address, raw_info.get("winrt_address_type"))
    eco_info = decode_ecosystem_signatures(adv)
    proximity = estimate_proximity(
        rssi,
        tx_power,
        measured_power_1m=eco_info.get("measured_power_1m"),
    )

    name = str(adv.local_name or local_name or "").strip() or "<Unnamed BLE Device>"
    service_labels = [resolve_uuid_label(u) for u in adv.service_uuids]
    service_data_items = []
    for uuid_str, payload in adv.service_data.items():
        try:
            payload_bytes = bytes(payload)
        except (TypeError, ValueError):
            payload_bytes = b""
        service_data_items.append(
            {
                "uuid": uuid_str,
                "label": resolve_uuid_label(uuid_str),
                "length": len(payload_bytes),
                "hex": payload_bytes.hex(),
            }
        )

    privacy = compute_privacy_exposure(
        name=name,
        addr_info=addr_info,
        raw_info=raw_info,
        eco_info=eco_info,
        has_mfg_data=bool(adv.manufacturer_data),
        has_service_data=bool(adv.service_data),
        service_uuid_count=len(adv.service_uuids),
    )

    fingerprint_key = build_privacy_fingerprint_key(
        vendor=vendor,
        company_ids=company_ids,
        service_uuids=list(adv.service_uuids),
        manufacturer_data=dict(adv.manufacturer_data),
    )

    return {
        "address": address,
        "name": name,
        "rssi": rssi,
        "vendor": vendor,
        "company_ids": company_ids,
        "manufacturer_hex": mfg_hex,
        "service_uuids_raw": [str(u) for u in adv.service_uuids],
        "service_uuids": service_labels,
        "service_data": service_data_items,
        "tx_power": tx_power,
        "address_info": addr_info,
        "raw_adv": raw_info,
        "ecosystem": eco_info,
        "proximity": proximity,
        "privacy": privacy,
        "fingerprint_key": fingerprint_key,
    }
