"""Real-world Windows BLE device scanner, deep dissector, and safe GATT security auditor."""

from __future__ import annotations

import asyncio
import os
from typing import Any, Literal

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.exc import (
    BleakBluetoothNotAvailableError,
    BleakDeviceNotFoundError,
    BleakError,
    BleakGATTProtocolError,
)

from ble_core.adv_dissector import (
    BLE_APPEARANCE_NAMES,
    COMPANY_NAMES,
    decode_vendor,
    dissect_advertisement,
    resolve_uuid_label,
)
from ble_core.security_intel import (
    compute_security_grade,
    get_vendor_remediation,
)
from ble_core.schema import normalize_findings, summarize_confidence, summarize_findings
from ble_core.validation import (
    validate_payload_size,
    validate_payload_text,
    validate_target,
    validate_uuid,
)

SENSITIVE_KEYWORDS = (
    "pin",
    "pass",
    "key",
    "token",
    "secret",
    "wifi",
    "admin",
    "pwd",
    "auth",
    "cred",
)
FINGERPRINT_UUIDS = {
    "00002a24-0000-1000-8000-00805f9b34fb",  # Model Number String
    "00002a25-0000-1000-8000-00805f9b34fb",  # Serial Number String
    "00002a26-0000-1000-8000-00805f9b34fb",  # Firmware Revision String
    "00002a27-0000-1000-8000-00805f9b34fb",  # Hardware Revision String
    "00002a28-0000-1000-8000-00805f9b34fb",  # Software Revision String
    "00002a29-0000-1000-8000-00805f9b34fb",  # Manufacturer Name String
}
STANDARD_SYSTEM_UUIDS = {
    "00001800-0000-1000-8000-00805f9b34fb",
    "00001801-0000-1000-8000-00805f9b34fb",
}
OTA_SERVICE_UUIDS = {
    "0000fe59-0000-1000-8000-00805f9b34fb",  # Nordic Secure DFU
    "8ec90001-f315-4f60-9fb8-838830daea50",  # Nordic Buttonless DFU
    "0000ffff-0000-1000-8000-00805f9b34fb",  # Espressif BluFi / Custom OTA
    "00010203-0405-0607-0809-0a0b0c0d1912",  # Telink BLE OTA
    "0000d0ff-3c17-d293-8e48-14fe2e4da212",  # Realtek BLE OTA
}
DEFAULT_CONFIG_SERVICE_UUIDS = OTA_SERVICE_UUIDS | {
    "6e400001-b5a3-f393-e0a9-e50e24dcca9e",  # Nordic UART Service (NUS)
    "0000fff0-0000-1000-8000-00805f9b34fb",  # Vendor Default Config (0xFFF0)
    "0000ffe0-0000-1000-8000-00805f9b34fb",  # HM-10 / Serial Default UART (0xFFE0)
    "00001815-0000-1000-8000-00805f9b34fb",  # Automation IO
    "0000fff6-0000-1000-8000-00805f9b34fb",  # Matter Commissioning
}
DEFAULT_DEVICE_NAME_MARKERS = (
    "nordic",
    "nrf5",
    "esp32",
    "esp_ble",
    "hmsoft",
    "hm-10",
    "hc-08",
    "jdy-",
    "at-09",
    "cc254",
    "bt-05",
    "arduino",
    "adafruit",
    "lightblue",
    "ble_peripheral",
    "my_ble",
    "smartlock_demo",
    "test_ble",
    "default",
    "blank",
)
DEFAULT_SECRET_VALUES = frozenset(
    {
        "0000",
        "1234",
        "12345",
        "123456",
        "000000",
        "111111",
        "888888",
        "admin",
        "password",
        "default",
        "root",
        "guest",
        "test",
        "pass",
        "pass123",
        "12345678",
    }
)
HID_SERVICE_UUID = "00001812-0000-1000-8000-00805f9b34fb"


def detect_default_device_name(name: str, address: str = "") -> str | None:
    """Return matched factory/module default name marker if device keeps an unchanged lab/module name."""
    cleaned = (name or "").strip()
    if not cleaned or (address and cleaned.upper() == address.strip().upper()):
        return None
    low = cleaned.lower()
    if low in {"<unnamed>", "<unnamed ble device>", "unknown"}:
        return cleaned
    for marker in DEFAULT_DEVICE_NAME_MARKERS:
        if low == marker or low.startswith(marker) or f" {marker}" in low or f"_{marker}" in low:
            return marker
    return None


def is_default_credential_value(text: str) -> bool:
    """Detect common factory/weak default PINs, passwords, or key=default strings."""
    cleaned = (text or "").strip().lower()
    if not cleaned:
        return False
    if cleaned in DEFAULT_SECRET_VALUES:
        return True
    for sep in (":", "="):
        if sep in cleaned:
            key, _, val = cleaned.partition(sep)
            if any(kw in key for kw in SENSITIVE_KEYWORDS) and val.strip() in DEFAULT_SECRET_VALUES:
                return True
    return False


class BluetoothUnavailableError(RuntimeError):
    """Raised when the Windows Bluetooth adapter is disabled or unavailable."""


def format_bleak_error(exc: Exception) -> str:
    """Format Bleak GATT protocol or transport errors cleanly."""
    if isinstance(exc, BleakGATTProtocolError):
        return f"{exc.code.name} (0x{exc.code.value:02X})"
    return str(exc) or type(exc).__name__


def decode_gatt_value(raw: bytes, uuid_str: str = "") -> dict[str, Any]:
    """Decode raw GATT characteristic/descriptor bytes into multiple useful views."""
    norm = uuid_str.lower()
    raw_hex = f"0x{raw.hex()}" if raw else "<empty>"

    text = raw.decode("utf-8", errors="ignore").strip("\x00").strip()
    is_printable = bool(text) and all(32 <= ord(ch) <= 126 for ch in text)

    ints: dict[str, int] = {}
    if len(raw) == 1:
        ints["uint8"] = raw[0]
    elif len(raw) == 2:
        ints["uint16_le"] = int.from_bytes(raw, "little", signed=False)
        ints["int16_le"] = int.from_bytes(raw, "little", signed=True)
    elif len(raw) == 4:
        ints["uint32_le"] = int.from_bytes(raw, "little", signed=False)

    smart_decoded: str | None = None
    if norm == "00002a19-0000-1000-8000-00805f9b34fb" and len(raw) >= 1:
        smart_decoded = f"Battery Level: {raw[0]}%"
    elif norm == "00002a01-0000-1000-8000-00805f9b34fb" and len(raw) >= 2:
        code = int.from_bytes(raw[:2], "little")
        smart_decoded = BLE_APPEARANCE_NAMES.get(code, f"Appearance 0x{code:04X}")
    elif norm == "00002902-0000-1000-8000-00805f9b34fb" and len(raw) >= 2:
        val = int.from_bytes(raw[:2], "little")
        states = []
        if val & 0x01:
            states.append("Notify=ON")
        if val & 0x02:
            states.append("Indicate=ON")
        smart_decoded = ", ".join(states) if states else "Notify/Indicate=OFF"
    elif norm == "00002a37-0000-1000-8000-00805f9b34fb" and len(raw) >= 2:
        flags = raw[0]
        if (flags & 0x01) and len(raw) >= 3:
            bpm = int.from_bytes(raw[1:3], "little")
        else:
            bpm = raw[1]
        smart_decoded = f"Heart Rate: {bpm} BPM"
    elif norm == "00002a6e-0000-1000-8000-00805f9b34fb" and len(raw) == 2:
        temp_c = int.from_bytes(raw, "little", signed=True) / 100.0
        smart_decoded = f"Temperature: {temp_c:.2f} C"
    elif norm == "00002a6f-0000-1000-8000-00805f9b34fb" and len(raw) == 2:
        rh = int.from_bytes(raw, "little", signed=False) / 100.0
        smart_decoded = f"Humidity: {rh:.2f} %"

    preview = smart_decoded or (text if is_printable else raw_hex)
    return {
        "preview": preview,
        "smart_decoded": smart_decoded,
        "utf8": text if is_printable else "",
        "is_ascii": is_printable,
        "hex": raw_hex,
        "length": len(raw),
        "ints": ints,
    }


def build_winrt_client_kwargs(
    adv_info: dict[str, Any] | None = None,
    *,
    uncached: bool = False,
) -> dict[str, Any]:
    """Build WinRT BleakClient options using known address_type and optional uncached refresh."""
    winrt_args: dict[str, Any] = {}
    if uncached:
        winrt_args["use_cached_services"] = False
    if adv_info:
        winrt_type = str((adv_info.get("address_info") or {}).get("winrt_type") or "").upper()
        if winrt_type == "PUBLIC":
            winrt_args["address_type"] = "public"
        elif winrt_type == "RANDOM":
            winrt_args["address_type"] = "random"
    return winrt_args


def get_link_security_context(client: Any) -> dict[str, bool | None]:
    """Read security flags only when the backend exposes them; unknown is not false."""
    return {
        "paired": getattr(client, "is_paired", None),
        "encrypted": getattr(client, "is_encrypted", None),
        "mitm": getattr(client, "is_authenticated", None),
    }


def require_configured_write_scope(address: str) -> None:
    """Require a local explicit target allowlist for CLI and MCP write checks."""
    raw_targets = os.environ.get("BTLE_ALLOWED_TARGETS", "")
    allowed = {item.strip().upper() for item in raw_targets.split(",") if item.strip()}
    if not allowed or address.upper() not in allowed:
        raise PermissionError(
            "GATT Write bị chặn. Hãy đặt BTLE_ALLOWED_TARGETS với đúng target lab "
            "và truyền xác nhận authorized."
        )


def parse_write_payload(
    raw_data: str, encoding: Literal["utf8", "hex"] = "utf8"
) -> bytes:
    """Parse user-supplied UTF-8 text or hex string into raw BLE payload bytes."""
    raw_data = validate_payload_text(raw_data)
    if encoding == "hex":
        cleaned = raw_data.strip().lower().replace("0x", "").replace(" ", "").replace(":", "")
        if not cleaned:
            return b""
        try:
            return validate_payload_size(bytes.fromhex(cleaned))
        except ValueError as exc:
            raise ValueError(
                "Chuỗi hex không hợp lệ. Ví dụ hợp lệ: '01 ff 00' hoặc '0x01ff'."
            ) from exc
    return validate_payload_size(raw_data.encode("utf-8"))


async def read_gatt_characteristic_once(
    address: str,
    char_uuid: str,
    *,
    timeout_s: float = 12.0,
) -> dict[str, Any]:
    """Connect to a real BLE device, read a single characteristic, and disconnect."""
    address = validate_target(address)
    char_uuid = validate_uuid(char_uuid)
    try:
        async with BleakClient(address, timeout=timeout_s) as client:
            raw = await asyncio.wait_for(
                client.read_gatt_char(char_uuid), timeout=4.0
            )
            decoded = decode_gatt_value(bytes(raw), char_uuid)
            return {
                "address": address,
                "name": client.name or address,
                "characteristic_uuid": char_uuid,
                "label": resolve_uuid_label(char_uuid),
                "status": "ALLOWED",
                "decoded": decoded,
            }
    except BleakBluetoothNotAvailableError as exc:
        raise BluetoothUnavailableError(
            "Bluetooth trên Windows đang tắt hoặc chưa sẵn sàng."
        ) from exc
    except BleakDeviceNotFoundError as exc:
        raise RuntimeError(
            f"Không tìm thấy thiết bị {address} hoặc thiết bị không mở kết nối GATT."
        ) from exc
    except (BleakError, TimeoutError) as exc:
        raise RuntimeError(
            f"Không đọc được Characteristic {char_uuid} trên {address}: {format_bleak_error(exc)}"
        ) from exc


async def write_gatt_characteristic_once(
    address: str,
    char_uuid: str,
    payload: bytes,
    *,
    response: bool = True,
    authorized: bool = False,
    timeout_s: float = 12.0,
) -> dict[str, Any]:
    """Connect to an authorized BLE target, test writing a characteristic, and report auth status."""
    address = validate_target(address)
    char_uuid = validate_uuid(char_uuid)
    if not authorized:
        raise PermissionError(
            "GATT Write bị chặn. Cần xác nhận target thuộc scope kiểm tra trước khi gửi payload."
        )
    require_configured_write_scope(address)
    payload = validate_payload_size(payload)
    try:
        async with BleakClient(address, timeout=timeout_s) as client:
            try:
                await asyncio.wait_for(
                    client.write_gatt_char(char_uuid, payload, response=response),
                    timeout=4.0,
                )
                security_context = get_link_security_context(client)
                verified_unauthenticated = (
                    security_context["paired"] is False
                    and security_context["encrypted"] is False
                )
                return {
                    "address": address,
                    "name": client.name or address,
                    "characteristic_uuid": char_uuid,
                    "label": resolve_uuid_label(char_uuid),
                    "status": (
                        "VERIFIED_UNAUTHENTICATED_WRITE"
                        if verified_unauthenticated
                        else "ALLOWED_WRITE_OBSERVED"
                    ),
                    "payload_hex": payload.hex(),
                    "payload_len": len(payload),
                    "response_mode": "with-response" if response else "without-response",
                    "warning": (
                        None
                        if verified_unauthenticated
                        else "Write thành công nhưng backend chưa cung cấp đủ trạng thái pairing, encryption và MITM."
                    ),
                    "verification": "VERIFIED" if verified_unauthenticated else "OBSERVED",
                    "security_context": security_context,
                }
            except Exception as exc:
                err_text = format_bleak_error(exc)
                return {
                    "address": address,
                    "name": client.name or address,
                    "characteristic_uuid": char_uuid,
                    "label": resolve_uuid_label(char_uuid),
                    "status": f"PROTECTED ({err_text})",
                    "payload_hex": payload.hex(),
                    "payload_len": len(payload),
                    "response_mode": "with-response" if response else "without-response",
                    "warning": None,
                }
    except BleakBluetoothNotAvailableError as exc:
        raise BluetoothUnavailableError(
            "Bluetooth trên Windows đang tắt hoặc chưa sẵn sàng."
        ) from exc
    except BleakDeviceNotFoundError as exc:
        raise RuntimeError(
            f"Không tìm thấy thiết bị {address} hoặc thiết bị không mở kết nối GATT."
        ) from exc
    except (BleakError, TimeoutError) as exc:
        raise RuntimeError(
            f"Lỗi kết nối tới {address}: {format_bleak_error(exc)}"
        ) from exc


async def scan_real_ble_devices_with_cache(
    duration_s: float = 4.0,
    *,
    scanning_mode: str = "active",
) -> tuple[list[dict[str, Any]], dict[str, BLEDevice]]:
    """Scan nearby BLE advertisements and return both dissected info and BLEDevice cache."""
    try:
        discovered = await BleakScanner.discover(
            timeout=duration_s,
            return_adv=True,
            scanning_mode=scanning_mode,  # type: ignore[arg-type]
        )
    except (BleakBluetoothNotAvailableError, BleakError) as exc:
        raise BluetoothUnavailableError(
            "Bluetooth trên Windows đang tắt hoặc chưa sẵn sàng. "
            "Hãy bật Bluetooth trong Windows Settings rồi thử lại."
        ) from exc

    results: list[dict[str, Any]] = []
    cache: dict[str, BLEDevice] = {}
    for address, (ble_dev, adv) in discovered.items():
        cache[address.upper()] = ble_dev
        results.append(dissect_advertisement(address, ble_dev.name, adv))

    results.sort(key=lambda item: item["rssi"], reverse=True)
    return results, cache


async def scan_real_ble_devices(
    duration_s: float = 4.0,
    *,
    scanning_mode: str = "active",
) -> list[dict[str, Any]]:
    """Scan and deeply dissect real nearby BLE advertisements."""
    results, _ = await scan_real_ble_devices_with_cache(
        duration_s=duration_s,
        scanning_mode=scanning_mode,
    )
    return results


async def enumerate_and_audit_client(
    client: BleakClient,
    address: str,
    *,
    read_chars: bool = True,
    vendor_hint: str = "",
) -> dict[str, Any]:
    """Enumerate GATT tree and run non-destructive security checks on an open BleakClient."""
    gatt_tree: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    read_samples: list[dict[str, Any]] = []

    counts = {
        "services": 0,
        "characteristics": 0,
        "readable_allowed": 0,
        "read_protected": 0,
        "writable": 0,
        "notifiable": 0,
    }

    device_name = client.name or address
    mtu_size = getattr(client, "mtu_size", None)
    security_context = get_link_security_context(client)
    link_encrypted = security_context["encrypted"] is True
    link_unprotected = (
        security_context["paired"] is False
        and security_context["encrypted"] is False
    )

    default_name_marker = detect_default_device_name(device_name, address)
    default_name_char_writable = False
    default_writable_configs: list[dict[str, str]] = []
    default_secret_chars: list[dict[str, str]] = []

    for service in client.services:
        counts["services"] += 1
        svc_uuid = str(service.uuid)
        svc_label = resolve_uuid_label(svc_uuid)
        svc_lower = svc_uuid.lower()
        chars_out: list[dict[str, Any]] = []

        if svc_lower in OTA_SERVICE_UUIDS or "dfu" in svc_label.lower() or "ota" in svc_label.lower():
            findings.append(
                {
                    "finding_id": "REAL-GATT-OTA-SURFACE",
                    "title": f"Firmware OTA/DFU Service Exposed ({svc_label})",
                    "severity": "HIGH",
                    "characteristic_uuid": svc_uuid,
                    "evidence": f"Service '{svc_label}' ({svc_uuid}) is reachable over unauthenticated GATT discovery.",
                    "impact": "Exposed OTA/DFU endpoints can allow unauthorized firmware checks, downgrade attempts, or DoS if not cryptographically signed & authenticated.",
                    "remediation": "Require physical button confirmation, signed firmware images, and authenticated pairing before entering DFU mode.",
                }
            )
        elif svc_lower == HID_SERVICE_UUID:
            findings.append(
                {
                    "finding_id": "REAL-GATT-HID-SURFACE",
                    "title": "HID over GATT Profile Exposed",
                    "severity": "MEDIUM",
                    "characteristic_uuid": svc_uuid,
                    "evidence": "Device exposes HID Service (0x1812) acting as a wireless input peripheral.",
                    "impact": "Verify pairing/bonding is enforced to avoid unauthorized HID input injection or eavesdropping.",
                    "remediation": "Enforce LE Secure Connections with MITM protection on all HID report characteristics.",
                }
            )

        for char in service.characteristics:
            counts["characteristics"] += 1
            char_uuid = str(char.uuid)
            char_label = resolve_uuid_label(char_uuid)
            props = list(char.properties)

            if "write" in props or "write-without-response" in props:
                counts["writable"] += 1
            if "notify" in props or "indicate" in props:
                counts["notifiable"] += 1

            descriptors_out: list[dict[str, Any]] = []
            for desc in char.descriptors:
                desc_uuid = str(desc.uuid)
                desc_label = resolve_uuid_label(desc_uuid)
                desc_preview = ""
                if read_chars and desc_uuid.lower() in {
                    "00002901-0000-1000-8000-00805f9b34fb",
                    "00002902-0000-1000-8000-00805f9b34fb",
                }:
                    try:
                        raw_d = await asyncio.wait_for(
                            client.read_gatt_descriptor(desc.handle), timeout=2.0
                        )
                        desc_preview = decode_gatt_value(raw_d, desc_uuid)["preview"]
                    except Exception:
                        desc_preview = ""
                descriptors_out.append(
                    {
                        "uuid": desc_uuid,
                        "label": desc_label,
                        "handle": hex(desc.handle),
                        "preview": desc_preview,
                    }
                )

            read_status = "NOT_READABLE"
            decoded: dict[str, Any] = {
                "preview": "",
                "smart_decoded": None,
                "utf8": "",
                "is_ascii": False,
                "hex": "",
                "length": 0,
                "ints": {},
            }

            if read_chars and "read" in props:
                try:
                    raw = await asyncio.wait_for(client.read_gatt_char(char), timeout=2.0)
                    decoded = decode_gatt_value(raw, char_uuid)
                    read_status = "ALLOWED"
                    counts["readable_allowed"] += 1
                    read_samples.append(
                        {
                            "uuid": char_uuid,
                            "label": char_label,
                            "status": "ALLOWED",
                            "preview": decoded["preview"],
                            "hex": decoded["hex"],
                            "length": decoded["length"],
                        }
                    )

                    lower_preview = decoded["preview"].lower()
                    if char_uuid.lower() == "00002a00-0000-1000-8000-00805f9b34fb":
                        char_default_marker = detect_default_device_name(decoded["preview"], address)
                        if char_default_marker and not default_name_marker:
                            default_name_marker = char_default_marker
                    if (
                        not link_encrypted
                        and svc_lower not in STANDARD_SYSTEM_UUIDS
                        and decoded["is_ascii"]
                        and is_default_credential_value(decoded["preview"])
                    ):
                        default_secret_chars.append(
                            {
                                "uuid": char_uuid,
                                "label": char_label,
                                "service": svc_label,
                                "value_len": str(decoded["length"]),
                            }
                        )
                    if (
                        not link_encrypted
                        and
                        svc_lower not in STANDARD_SYSTEM_UUIDS
                        and decoded["is_ascii"]
                        and any(kw in lower_preview for kw in SENSITIVE_KEYWORDS)
                    ):
                        findings.append(
                            {
                                "finding_id": "REAL-GATT-SENSITIVE-READ",
                                "title": f"Sensitive Cleartext Read Observed ({char_label})",
                                "severity": "HIGH" if link_unprotected else "MEDIUM",
                                "characteristic_uuid": char_uuid,
                                "evidence": (
                                    f"Read returned cleartext '{decoded['preview']}' "
                                    f"({decoded['length']} bytes); link security context={security_context}."
                                ),
                                "impact": "Nearby BLE clients can extract sensitive configuration, tokens, or credentials.",
                                "remediation": "Require authenticated & encrypted pairing before permitting GATT reads.",
                                "confidence": "HIGH" if link_unprotected else "MEDIUM",
                                "verification": "VERIFIED" if link_unprotected else "OBSERVED",
                            }
                        )
                    elif not link_encrypted and char_uuid.lower() in FINGERPRINT_UUIDS:
                        findings.append(
                            {
                                "finding_id": "REAL-GATT-DEVICE-FINGERPRINT",
                                "title": f"Device Metadata Readable ({char_label})",
                                "severity": "LOW",
                                "characteristic_uuid": char_uuid,
                                "evidence": f"Device Information '{char_label}' readable; link security context={security_context}.",
                                "impact": "Exposes hardware/model/firmware identifiers useful for device & CVE fingerprinting.",
                                "remediation": "Restrict sensitive serial/firmware revision characteristics if privacy is required.",
                                "confidence": "MEDIUM",
                                "verification": "OBSERVED",
                            }
                        )
                    elif (
                        not link_encrypted
                        and
                        svc_lower not in STANDARD_SYSTEM_UUIDS
                        and len(raw) > 0
                        and char_uuid.lower() != "00002a19-0000-1000-8000-00805f9b34fb"
                    ):
                        findings.append(
                            {
                                "finding_id": "REAL-GATT-CUSTOM-READABLE",
                                "title": f"Custom Characteristic Readable ({char_label})",
                                "severity": "LOW",
                                "characteristic_uuid": char_uuid,
                                "evidence": f"Readable value observed ({decoded['length']} bytes); link security context={security_context}.",
                                "impact": "Custom vendor endpoint exposes internal state or telemetry to any nearby scanner.",
                                "remediation": "Confirm whether this endpoint needs pairing/encryption protection.",
                                "confidence": "MEDIUM",
                                "verification": "OBSERVED",
                            }
                        )
                except Exception as exc:
                    read_status = f"PROTECTED ({format_bleak_error(exc)})"
                    counts["read_protected"] += 1
                    read_samples.append(
                        {
                            "uuid": char_uuid,
                            "label": char_label,
                            "status": read_status,
                            "preview": "",
                            "hex": "",
                            "length": 0,
                        }
                    )

            if (
                char_uuid.lower() == "00002a00-0000-1000-8000-00805f9b34fb"
                and ("write" in props or "write-without-response" in props)
                and not link_encrypted
            ):
                default_name_char_writable = True

            if (
                not link_encrypted
                and svc_lower in DEFAULT_CONFIG_SERVICE_UUIDS
                and ("write" in props or "write-without-response" in props)
            ):
                default_writable_configs.append(
                    {
                        "uuid": char_uuid,
                        "label": char_label,
                        "service": svc_label,
                        "service_uuid": svc_uuid,
                        "props": ", ".join(props),
                    }
                )

            if svc_lower not in STANDARD_SYSTEM_UUIDS and (
                "write" in props or "write-without-response" in props
            ):
                findings.append(
                    {
                        "finding_id": "REAL-GATT-WRITABLE-SURFACE",
                        "title": f"Custom Writable Characteristic Present ({char_label})",
                        "severity": "MEDIUM",
                        "characteristic_uuid": char_uuid,
                        "evidence": (
                            f"Properties={', '.join(props)} on service '{svc_label}'. "
                            "Not written during safe non-destructive audit."
                        ),
                        "impact": "Writable custom endpoints must enforce pairing/encryption and strict input length validation.",
                        "remediation": "Verify link encryption/authentication requirement and strict payload bounds in firmware.",
                    }
                )

            if (
                not link_encrypted
                and svc_lower not in STANDARD_SYSTEM_UUIDS
                and "write-without-response" in props
            ):
                findings.append(
                    {
                        "finding_id": "REAL-GATT-WRITE-WITHOUT-RESPONSE",
                        "title": f"Unacknowledged Write Surface ({char_label})",
                        "severity": "MEDIUM",
                        "characteristic_uuid": char_uuid,
                        "evidence": (
                            f"Properties={', '.join(props)} and link security context="
                            f"{security_context}; commands can be sent without an ATT response."
                        ),
                        "impact": "Write Without Response gives no per-command acknowledgement, making replay and blind state changes harder to detect.",
                        "remediation": "Require authenticated encryption and application-level acknowledgement for state-changing commands.",
                        "confidence": "MEDIUM",
                        "verification": "INFERRED_FROM_PROPERTIES",
                    }
                )

            if (
                not link_encrypted
                and svc_lower not in STANDARD_SYSTEM_UUIDS
                and ("notify" in props or "indicate" in props)
            ):
                findings.append(
                    {
                        "finding_id": "REAL-GATT-UNAUTHENTICATED-NOTIFY",
                        "title": f"Unencrypted Notification Channel ({char_label})",
                        "severity": "LOW",
                        "characteristic_uuid": char_uuid,
                        "evidence": (
                            f"Properties={', '.join(props)} on service '{svc_label}' "
                            f"while link security context={security_context}."
                        ),
                        "impact": "Notifications may expose telemetry or state changes to any client that can subscribe.",
                        "remediation": "Require an encrypted, authenticated link before enabling notifications on custom services.",
                        "confidence": "MEDIUM",
                        "verification": "INFERRED_FROM_PROPERTIES",
                    }
                )

            chars_out.append(
                {
                    "uuid": char_uuid,
                    "label": char_label,
                    "handle": hex(char.handle),
                    "properties": props,
                    "descriptors": descriptors_out,
                    "read_status": read_status,
                    "preview": decoded["preview"],
                    "decoded": decoded,
                }
            )

        gatt_tree.append(
            {
                "uuid": svc_uuid,
                "label": svc_label,
                "handle": hex(service.handle),
                "characteristics": chars_out,
            }
        )

    if (
        default_secret_chars
        or default_writable_configs
        or default_name_char_writable
        or (default_name_marker and counts["writable"] > 0)
    ):
        evidence_parts: list[str] = []
        primary_uuid = ""
        if default_secret_chars:
            first_secret = default_secret_chars[0]
            primary_uuid = first_secret["uuid"]
            evidence_parts.append(
                f"Đọc được giá trị mật khẩu/PIN mặc định trên {first_secret['label']} ({first_secret['service']})"
            )
        if default_writable_configs:
            first_cfg = default_writable_configs[0]
            primary_uuid = primary_uuid or first_cfg["uuid"]
            evidence_parts.append(
                f"Dịch vụ cấu hình/OTA mặc định '{first_cfg['service']}' mở quyền {first_cfg['props']} khi chưa mã hóa"
            )
        if default_name_char_writable:
            primary_uuid = primary_uuid or "00002a00-0000-1000-8000-00805f9b34fb"
            evidence_parts.append("Device Name (0x2A00) mở quyền Write không mã hóa")
        if default_name_marker:
            primary_uuid = primary_uuid or "00001800-0000-1000-8000-00805f9b34fb"
            evidence_parts.append(
                f"Tên quảng bá còn giữ mẫu mặc định '{device_name}' (marker '{default_name_marker}')"
            )

        has_ota_write = any(
            item["service_uuid"].lower() in OTA_SERVICE_UUIDS
            for item in default_writable_configs
        )
        is_high = bool(default_secret_chars or has_ota_write or (default_writable_configs and default_name_marker))
        verification = (
            "VERIFIED"
            if (default_secret_chars and link_unprotected)
            else ("OBSERVED" if (default_secret_chars or (default_name_marker and not default_writable_configs)) else "INFERRED_FROM_PROPERTIES")
        )
        confidence = "HIGH" if (default_secret_chars and link_unprotected) else "MEDIUM"
        findings.append(
            {
                "finding_id": "REAL-GATT-DEFAULT-SETTINGS",
                "title": "Default Settings / Factory Configuration Exposed",
                "severity": "HIGH" if is_high else "MEDIUM",
                "characteristic_uuid": primary_uuid,
                "evidence": "; ".join(evidence_parts) + f"; link security context={security_context}.",
                "impact": "Thiết bị giữ nguyên tên/PIN mặc định hoặc mở quyền Write trên dịch vụ DFU/OTA/Config chuẩn dễ bị chiếm quyền cấu hình.",
                "remediation": "Đổi tên và thông số bí mật mặc định trước khi phát hành, khóa hoặc gỡ bỏ dịch vụ DFU/OTA/UART khi không sử dụng, và bật ghép đôi mã hóa có xác thực MITM.",
                "confidence": confidence,
                "verification": verification,
            }
        )

    findings = normalize_findings(findings)
    severity_counts = summarize_findings(findings)
    confidence_counts = summarize_confidence(findings)
    remediation_target = vendor_hint or device_name
    for item in findings:
        item["vendor_remediation"] = get_vendor_remediation(
            remediation_target, item["finding_id"]
        )

    report = {
        "address": address,
        "name": device_name,
        "mtu_size": mtu_size,
        "summary": counts,
        "gatt_tree": gatt_tree,
        "read_samples": read_samples,
        "findings": findings,
        "severity_counts": severity_counts,
        "finding_confidence_counts": confidence_counts,
        "security_context": security_context,
    }
    report["security_grade"] = compute_security_grade(report)
    return report


async def inspect_and_audit_real_device(
    address: str,
    *,
    timeout_s: float = 12.0,
    read_chars: bool = True,
) -> dict[str, Any]:
    """Connect to a real BLE device, enumerate GATT, run safe checks, and disconnect."""
    address = validate_target(address)
    try:
        async with BleakClient(address, timeout=timeout_s) as client:
            return await enumerate_and_audit_client(
                client, address, read_chars=read_chars
            )
    except BleakBluetoothNotAvailableError as exc:
        raise BluetoothUnavailableError(
            "Bluetooth trên Windows đang tắt hoặc chưa sẵn sàng."
        ) from exc
    except BleakDeviceNotFoundError as exc:
        raise RuntimeError(
            f"Không tìm thấy thiết bị {address}. Hãy quét lại để chắc chắn thiết bị đang bật quảng bá."
        ) from exc
    except (BleakError, TimeoutError) as exc:
        raise RuntimeError(
            f"Không kết nối hoặc đọc GATT được từ {address}: {format_bleak_error(exc)}"
        ) from exc
