"""Offline integrity verification and bounded summary for BLE capture files.

The capture format stores host-layer BLE advertisements as JSON Lines with a
SHA-256 hash chain. This module verifies that chain without replaying the
packets into WIDS, so an evidence file can be checked before it is trusted,
replayed, or attached to a report.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from ble_core.packet_capture import (
    CAPTURE_FORMAT,
    CAPTURE_SCHEMA_VERSION,
    GENESIS_HASH,
    verify_capture_packet,
)
from ble_core.validation import MAX_RECORDING_BYTES, MAX_REPLAY_EVENTS

MAX_REPORTED_ERRORS = 20
MAX_SUMMARY_DEVICES = 20


def _utc_text(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    try:
        return (
            datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _new_device(address: str, name: str, vendor: str, timestamp: float) -> dict[str, Any]:
    return {
        "address": address,
        "name": name,
        "vendor": vendor,
        "packets": 0,
        "first_seen": timestamp,
        "last_seen": timestamp,
    }


def verify_capture_file(
    path: str | Path,
    *,
    max_bytes: int = MAX_RECORDING_BYTES,
    max_events: int = MAX_REPLAY_EVENTS,
) -> dict[str, Any]:
    """Verify a ``.jsonl`` capture and return a forensic summary.

    The function is read-only. It reports ``VERIFIED`` only when a capture
    header is present and every packet matches the expected sequence and
    SHA-256 chain. Legacy recordings without a chain are reported as
    ``LEGACY_UNVERIFIED`` rather than silently trusted.
    """
    target = Path(path)
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"Không tìm thấy file capture '{target.name}'.")
    size_bytes = target.stat().st_size
    if size_bytes > max_bytes:
        raise ValueError(
            f"File capture vượt quá giới hạn {max_bytes // 1_000_000} MB an toàn."
        )

    header: dict[str, Any] | None = None
    previous_hash = GENESIS_HASH
    expected_sequence = 1
    packet_count = 0
    legacy_count = 0
    errors: list[dict[str, Any]] = []
    source_counts: dict[str, int] = {}
    simulation_packets = 0
    addresses: set[str] = set()
    devices: dict[str, dict[str, Any]] = {}
    timestamps: list[float] = []
    truncated = False
    failed = False
    legacy = False

    def add_error(line_number: int, message: str) -> None:
        if len(errors) < MAX_REPORTED_ERRORS:
            errors.append({"line": line_number, "error": message})

    def collect(dissected: dict[str, Any], timestamp: float, source: str, sim: bool) -> None:
        nonlocal simulation_packets
        address = str(dissected.get("address") or "<Unknown>")
        name = str(dissected.get("name") or "<Unnamed BLE Device>")
        vendor = str(dissected.get("vendor") or "Unknown")
        addresses.add(address.upper())
        source_counts[source] = source_counts.get(source, 0) + 1
        if sim:
            simulation_packets += 1
        entry = devices.get(address)
        if entry is None:
            if len(devices) < MAX_SUMMARY_DEVICES * 5:
                devices[address] = _new_device(address, name, vendor, timestamp)
                entry = devices[address]
        if entry is not None:
            entry["packets"] += 1
            entry["last_seen"] = timestamp
            if name != "<Unnamed BLE Device>":
                entry["name"] = name
            if vendor != "Unknown":
                entry["vendor"] = vendor
        timestamps.append(timestamp)

    with target.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            if packet_count + legacy_count >= max_events:
                truncated = True
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                add_error(line_number, "JSON không hợp lệ.")
                failed = True
                break
            if not isinstance(row, dict):
                add_error(line_number, "Record phải là một object JSON.")
                failed = True
                break

            record_type = row.get("record_type")
            if record_type == "capture_header":
                if header is not None:
                    add_error(line_number, "File capture chứa nhiều header.")
                    failed = True
                    break
                if legacy:
                    add_error(line_number, "Capture header xuất hiện sau event legacy.")
                    failed = True
                    break
                if row.get("capture_format") != CAPTURE_FORMAT:
                    add_error(line_number, "Header có capture_format không được hỗ trợ.")
                    failed = True
                if row.get("schema_version") != CAPTURE_SCHEMA_VERSION:
                    add_error(line_number, "Header có schema_version không được hỗ trợ.")
                    failed = True
                header = row
                continue

            if record_type == "packet":
                if header is None:
                    add_error(line_number, "Packet xuất hiện trước capture header.")
                    failed = True
                    break
                if row.get("session_id") != header.get("session_id"):
                    add_error(line_number, "session_id của packet không khớp header.")
                    failed = True
                    break
                try:
                    previous_hash = verify_capture_packet(
                        row,
                        expected_sequence=expected_sequence,
                        previous_hash=previous_hash,
                    )
                except ValueError as exc:
                    add_error(line_number, f"Không toàn vẹn: {exc}")
                    failed = True
                    break
                try:
                    timestamp = float(row["ts"])
                    dissected = row["dissected"]
                    if not isinstance(dissected, dict):
                        raise TypeError
                except (KeyError, TypeError, ValueError):
                    add_error(line_number, "Packet thiếu 'ts' hoặc 'dissected' hợp lệ.")
                    failed = True
                    break
                expected_sequence += 1
                packet_count += 1
                collect(
                    dissected,
                    timestamp,
                    str(row.get("source") or "live_adapter"),
                    bool(row.get("simulation_only", False)),
                )
                continue

            # Backward compatibility: recordings created before the hash chain
            # existed contain bare events.
            if header is not None:
                add_error(line_number, "Record legacy xuất hiện sau capture header.")
                failed = True
                break
            legacy = True
            try:
                timestamp = float(row["ts"])
                dissected = row["dissected"]
                if not isinstance(dissected, dict):
                    raise TypeError
            except (KeyError, TypeError, ValueError):
                add_error(line_number, "Event legacy thiếu 'ts' hoặc 'dissected' hợp lệ.")
                failed = True
                break
            legacy_count += 1
            collect(dissected, timestamp, "legacy", False)

    if failed:
        integrity_status = "FAILED"
    elif header is not None and packet_count == 0:
        integrity_status = "EMPTY"
    elif header is not None:
        integrity_status = "VERIFIED"
    elif legacy_count > 0:
        integrity_status = "LEGACY_UNVERIFIED"
    else:
        integrity_status = "EMPTY"

    if header is not None:
        capture_format = str(header.get("capture_format") or CAPTURE_FORMAT)
        session_id = header.get("session_id")
        started_at = header.get("started_at")
    elif legacy:
        capture_format = "legacy_wids_jsonl"
        session_id = None
        started_at = timestamps[0] if timestamps else None
    else:
        capture_format = "unknown"
        session_id = None
        started_at = None

    started_timestamp: float | None
    try:
        started_timestamp = float(started_at) if started_at is not None else None
    except (TypeError, ValueError):
        started_timestamp = None
    duration_s = round(max(timestamps) - min(timestamps), 3) if timestamps else 0.0

    device_rows = sorted(
        devices.values(), key=lambda item: item["packets"], reverse=True
    )[:MAX_SUMMARY_DEVICES]
    for item in device_rows:
        item["first_seen_utc"] = _utc_text(item["first_seen"])
        item["last_seen_utc"] = _utc_text(item["last_seen"])

    return {
        "filename": target.name,
        "size_bytes": size_bytes,
        "capture_format": capture_format,
        "schema_version": header.get("schema_version") if header else None,
        "session_id": session_id,
        "integrity_status": integrity_status,
        "integrity_detail": {
            "VERIFIED": "Đã xác minh SHA-256 hash chain và thứ tự packet.",
            "LEGACY_UNVERIFIED": "Định dạng cũ không có hash chain; chỉ dùng để tham khảo.",
            "FAILED": "Phát hiện lỗi toàn vẹn; không nên tin cậy file này.",
            "EMPTY": "Không có packet nào trong file capture.",
        }[integrity_status],
        "header_present": header is not None,
        "packet_count": packet_count if header is not None else legacy_count,
        "verified_packets": packet_count if integrity_status == "VERIFIED" else 0,
        "legacy_events": legacy_count,
        "truncated": truncated,
        "errors": errors,
        "hash_chain_head": previous_hash if integrity_status == "VERIFIED" else None,
        "started_at": started_timestamp,
        "started_at_utc": _utc_text(started_timestamp),
        "first_packet_at_utc": _utc_text(min(timestamps)) if timestamps else None,
        "last_packet_at_utc": _utc_text(max(timestamps)) if timestamps else None,
        "duration_s": duration_s,
        "unique_addresses": len(addresses),
        "source_counts": dict(sorted(source_counts.items())),
        "simulation_packets": simulation_packets,
        "devices": device_rows,
    }
