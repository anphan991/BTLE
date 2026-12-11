"""Bounded, host-layer BLE Advertisement capture records.

This module deliberately models the data exposed by the Windows BLE host
scanner. It is not a raw radio or link-layer PCAP format.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any
from uuid import UUID

from ble_core.validation import MAX_CAPTURE_SECTION_BYTES, MAX_CAPTURE_SECTIONS


CAPTURE_FORMAT = "btle_advertisement_jsonl"
CAPTURE_SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _utc_timestamp(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _bounded_raw_sections(raw_adv: Any) -> dict[str, Any]:
    """Keep raw AD sections useful while preventing an oversized record."""
    if not isinstance(raw_adv, dict):
        return {}
    bounded = dict(raw_adv)
    sections = raw_adv.get("raw_sections")
    if isinstance(sections, list):
        safe_sections: list[dict[str, Any]] = []
        for item in sections[:MAX_CAPTURE_SECTIONS]:
            if not isinstance(item, dict):
                continue
            section = dict(item)
            hex_value = section.get("hex")
            if isinstance(hex_value, str):
                section["hex"] = hex_value[: MAX_CAPTURE_SECTION_BYTES * 2]
                section["truncated"] = len(hex_value) > MAX_CAPTURE_SECTION_BYTES * 2
            safe_sections.append(section)
        bounded["raw_sections"] = safe_sections
        bounded["section_count"] = len(safe_sections)
    return bounded


def _bounded_dissected(dissected: dict[str, Any]) -> dict[str, Any]:
    """Create a JSON-safe copy with the raw advertisement sections retained."""
    # Advertisement dissections are already JSON-compatible. Round-tripping
    # gives the recorder a clear boundary if a backend object leaks into it.
    compact = json.loads(json.dumps(dissected, ensure_ascii=False, default=str))
    if isinstance(compact, dict) and "raw_adv" in compact:
        compact["raw_adv"] = _bounded_raw_sections(compact.get("raw_adv"))
    return compact


def bound_dissected(dissected: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded JSON-safe dissection for UI packet details."""
    return _bounded_dissected(dissected)


def build_capture_header(*, session_id: str, started_at: float) -> dict[str, Any]:
    """Build the first line of a capture file."""
    UUID(session_id)
    return {
        "record_type": "capture_header",
        "capture_format": CAPTURE_FORMAT,
        "schema_version": CAPTURE_SCHEMA_VERSION,
        "session_id": session_id,
        "started_at": started_at,
        "started_at_utc": _utc_timestamp(started_at),
        "layer": "host_ble_advertisement",
        "source": "Bleak Windows BLE scanner",
        "integrity": "sha256_chain",
        "raw_rf": False,
        "packet_injection": False,
    }


def build_capture_packet(
    *,
    session_id: str,
    sequence: int,
    timestamp: float,
    dissected: dict[str, Any],
    previous_hash: str,
) -> dict[str, Any]:
    """Build one chained packet record from a dissected BLE advertisement."""
    if sequence < 1:
        raise ValueError("Capture sequence phải bắt đầu từ 1.")
    UUID(session_id)
    if len(previous_hash) != 64:
        raise ValueError("Capture previous_hash không hợp lệ.")
    record: dict[str, Any] = {
        "record_type": "packet",
        "capture_format": CAPTURE_FORMAT,
        "session_id": session_id,
        "sequence": sequence,
        "ts": timestamp,
        "timestamp_utc": _utc_timestamp(timestamp),
        "packet_type": "ble_advertisement",
        "source": dissected.get("capture_source", "live_adapter"),
        "simulation_only": bool(dissected.get("simulation_only", False)),
        "previous_hash": previous_hash,
        "dissected": bound_dissected(dissected),
    }
    record["packet_hash"] = hashlib.sha256(_canonical_bytes(record)).hexdigest()
    return record


def verify_capture_packet(
    record: dict[str, Any],
    *,
    expected_sequence: int,
    previous_hash: str,
) -> str:
    """Validate a packet record and return its hash for the next record."""
    if record.get("record_type") != "packet":
        raise ValueError("Capture chứa record không phải packet.")
    if record.get("capture_format") != CAPTURE_FORMAT:
        raise ValueError("Capture có format không được hỗ trợ.")
    if record.get("sequence") != expected_sequence:
        raise ValueError("Capture bị sai thứ tự packet.")
    if record.get("previous_hash") != previous_hash:
        raise ValueError("Capture bị đứt hash chain.")
    supplied_hash = record.get("packet_hash")
    if not isinstance(supplied_hash, str) or len(supplied_hash) != 64:
        raise ValueError("Capture thiếu packet hash hợp lệ.")
    unsigned = dict(record)
    unsigned.pop("packet_hash", None)
    calculated_hash = hashlib.sha256(_canonical_bytes(unsigned)).hexdigest()
    if not hmac.compare_digest(calculated_hash, supplied_hash):
        raise ValueError("Capture packet hash không khớp.")
    return supplied_hash


def json_line(value: dict[str, Any]) -> str:
    """Serialize one capture record deterministically for storage."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
