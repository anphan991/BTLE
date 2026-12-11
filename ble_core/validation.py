"""Shared input and privacy boundaries for the BTLE auditor."""

from __future__ import annotations

import json
import hashlib
import math
from pathlib import Path
import re
from typing import Any


MAX_GATT_WRITE_BYTES = 512
MAX_GATT_INPUT_CHARS = 2048
MAX_HEX_INSPECT_BYTES = 1024
MAX_IMPORT_JSON_BYTES = 2_000_000
MAX_LABEL_LENGTH = 80
MAX_TARGET_LENGTH = 128
MAX_AUDIT_EVENTS = 5000
MAX_AUDIT_BYTES = 5_000_000
MAX_RECORDING_EVENTS = 10_000
MAX_RECORDING_BYTES = 25_000_000
MAX_CAPTURE_SECTIONS = 64
MAX_CAPTURE_SECTION_BYTES = 512
MAX_PACKET_HISTORY = 250
MAX_EVIDENCE_BYTES = 15_000_000
MAX_WIDS_DEVICES = 2000
MAX_WIDS_FINGERPRINTS = 2000
MAX_WIDS_ALERTS = 2000
MAX_REPLAY_EVENTS = 10000
MAX_RECORDED_SESSIONS = 100

_HEX_SEPARATORS = re.compile(r"^[0-9a-fA-FxX: ,\-]*$")
_UUID_PATTERN = re.compile(
    r"^(?:[0-9a-fA-F]{4}|[0-9a-fA-F]{8}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")
_REDACTED_KEYS = frozenset(
    {
        "payload",
        "payload_hex",
        "payload_raw",
        "raw_payload",
        "raw_data",
        "raw_sections",
        "manufacturer_data",
        "service_data",
        "hex",
        "utf8",
        "preview",
        "smart_decoded",
        "decoded",
        "message",
        "evidence",
        "error",
        "warning",
        "ints",
        "manufacturer_hex",
        "fingerprint_key",
    }
)
_IDENTIFIER_KEYS = frozenset(
    {
        "address",
        "target",
        "target_address",
        "mac",
        "macs",
        "name",
        "names",
        "device_name",
        "watched_address",
    }
)


def _validate_text(value: str, *, field: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} phải là chuỗi.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field} không được để trống.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field} vượt quá giới hạn {max_length} ký tự.")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError(f"{field} chứa ký tự điều khiển không hợp lệ.")
    return cleaned


def validate_target(value: str, *, field: str = "address") -> str:
    """Validate a BLE target token without assuming MAC-only addressing on Windows."""
    cleaned = _validate_text(value, field=field, max_length=MAX_TARGET_LENGTH)
    if "/" in cleaned or "\\" in cleaned or cleaned in {".", ".."}:
        raise ValueError(f"{field} chứa đường dẫn không hợp lệ.")
    return cleaned


def validate_uuid(value: str, *, field: str = "uuid") -> str:
    """Accept Bluetooth short UUIDs and canonical 128-bit UUIDs only."""
    cleaned = _validate_text(value, field=field, max_length=64)
    if not _UUID_PATTERN.fullmatch(cleaned):
        raise ValueError(f"{field} không phải UUID Bluetooth hợp lệ.")
    return cleaned.lower()


def validate_label(value: str, *, field: str = "label") -> str:
    if value is None or not value.strip():
        return ""
    return _validate_text(value, field=field, max_length=MAX_LABEL_LENGTH)


def validate_filename(value: str, *, suffix: str = ".jsonl") -> str:
    """Allow only a basename in the application-owned recording directory."""
    cleaned = _validate_text(value, field="filename", max_length=255)
    if (
        Path(cleaned).name != cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or cleaned in {".", ".."}
    ):
        raise ValueError("filename chỉ được chứa tên file, không chứa đường dẫn.")
    if suffix and not cleaned.lower().endswith(suffix.lower()):
        raise ValueError(f"filename phải có phần mở rộng {suffix}.")
    return cleaned


def validate_import_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Bound imported JSON before normalization to prevent oversized local uploads."""
    if not isinstance(payload, dict):
        raise ValueError("JSON import phải là một object.")
    try:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("JSON import chứa kiểu dữ liệu không hỗ trợ.") from exc
    if len(encoded) > MAX_IMPORT_JSON_BYTES:
        raise ValueError("JSON import vượt quá giới hạn 2 MB.")
    return payload


def validate_payload_size(payload: bytes, *, field: str = "payload") -> bytes:
    if not isinstance(payload, bytes):
        raise ValueError(f"{field} phải là bytes.")
    if not payload:
        raise ValueError(f"{field} không được để trống.")
    if len(payload) > MAX_GATT_WRITE_BYTES:
        raise ValueError(f"{field} vượt quá giới hạn {MAX_GATT_WRITE_BYTES} bytes.")
    return payload


def validate_payload_text(value: str) -> str:
    """Bound CLI or MCP text before parsing or allocating a BLE payload."""
    if not isinstance(value, str):
        raise ValueError("Payload phải là chuỗi.")
    if len(value) > MAX_GATT_INPUT_CHARS:
        raise ValueError(f"Payload vượt quá giới hạn {MAX_GATT_INPUT_CHARS} ký tự đầu vào.")
    return value


def bounded_duration(value: float, *, minimum: float = 1.0, maximum: float = 20.0) -> float:
    if not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ValueError("duration phải là số hữu hạn.")
    return max(minimum, min(float(value), maximum))


def validate_hex_input(value: str) -> str:
    cleaned = _validate_text(value, field="hex", max_length=MAX_HEX_INSPECT_BYTES * 3)
    if not _HEX_SEPARATORS.fullmatch(cleaned):
        raise ValueError("Chuỗi Hex chứa ký tự không hợp lệ.")
    return cleaned


def csv_safe_text(value: Any) -> Any:
    """Prevent spreadsheet formula execution while preserving numeric CSV cells."""
    if not isinstance(value, str):
        return value
    return f"'{value}" if value.startswith(_CSV_FORMULA_PREFIXES) else value


def redact_identifier(value: Any) -> str:
    """Create a stable non-reversible label for exported device identifiers."""
    digest = hashlib.sha256(str(value).encode("utf-8", errors="replace")).hexdigest()[:10]
    return f"redacted-{digest}"


def redact_evidence(value: Any, *, key: str | None = None) -> Any:
    """Remove raw payloads and replace device identifiers in shareable evidence."""
    normalized_key = key.lower() if key else ""
    if normalized_key in _REDACTED_KEYS:
        return "[redacted]"
    if normalized_key in _IDENTIFIER_KEYS:
        if isinstance(value, list):
            return [redact_identifier(item) for item in value]
        return redact_identifier(value)
    if isinstance(value, dict):
        return {
            str(item_key): redact_evidence(item, key=str(item_key))
            for item_key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_evidence(item) for item in value]
    return value
