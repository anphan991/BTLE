"""Stable JSON document metadata and compatibility helpers for BTLE artifacts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


SCHEMA_VERSION = "1.0"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
CONFIDENCE_LEVELS = ("HIGH", "MEDIUM", "LOW")


def utc_now_iso() -> str:
    """Return a portable UTC timestamp suitable for exported artifacts."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def with_document_metadata(
    payload: dict[str, Any],
    *,
    document_type: str,
    source: str = "live",
) -> dict[str, Any]:
    """Add stable metadata without changing the existing payload shape."""
    if not isinstance(payload, dict):
        raise TypeError("BTLE document payload must be a dictionary")
    result = dict(payload)
    result.setdefault("schema_version", SCHEMA_VERSION)
    result.setdefault("document_type", document_type)
    result.setdefault("source", source)
    result.setdefault("generated_at", utc_now_iso())
    return result


def normalize_scan_payload(
    payload: dict[str, Any],
    *,
    source: str = "import",
) -> dict[str, Any]:
    """Normalize current and legacy scan exports to the canonical scan shape."""
    if not isinstance(payload, dict):
        raise ValueError("Scan JSON phải là một object.")

    devices = payload.get("devices")
    if not isinstance(devices, list):
        devices = payload.get("scanned_devices")
    if not isinstance(devices, list):
        raise ValueError("Scan JSON phải chứa mảng 'devices'.")

    normalized = dict(payload)
    normalized["devices"] = devices
    normalized["count"] = len(devices)
    return with_document_metadata(normalized, document_type="ble_scan", source=source)


def normalize_gatt_payload(
    payload: dict[str, Any],
    *,
    source: str = "import",
) -> dict[str, Any]:
    """Normalize current and legacy GATT exports to the canonical audit shape."""
    if not isinstance(payload, dict):
        raise ValueError("GATT JSON phải là một object.")

    if isinstance(payload.get("gatt_tree"), list):
        report = dict(payload)
    elif isinstance(payload.get("inspected_gatt"), dict):
        report = dict(payload["inspected_gatt"])
    else:
        raise ValueError("GATT JSON phải chứa mảng 'gatt_tree'.")

    report["findings"] = normalize_findings(report.get("findings") or [], source=source)
    report["severity_counts"] = summarize_findings(report["findings"])
    report["finding_confidence_counts"] = summarize_confidence(report["findings"])
    return with_document_metadata(report, document_type="gatt_audit", source=source)


def normalize_finding(finding: dict[str, Any], *, source: str = "live") -> dict[str, Any]:
    """Return one finding with explicit evidence, verification and confidence."""
    if not isinstance(finding, dict):
        raise ValueError("Finding phải là một object.")

    result = dict(finding)
    finding_id = str(result.get("finding_id") or "UNKNOWN-FINDING")
    result["finding_id"] = finding_id
    result["severity"] = str(result.get("severity") or "LOW").upper()
    if result["severity"] not in SEVERITIES:
        result["severity"] = "LOW"
    result.setdefault("title", finding_id)
    result.setdefault("evidence", "Không có bằng chứng chi tiết.")
    result.setdefault("impact", "Cần đánh giá thêm tác động trong bối cảnh thiết bị.")
    result.setdefault("remediation", "Xác minh quyền truy cập và yêu cầu xác thực phù hợp.")

    if "confidence" not in result:
        if finding_id in {
            "REAL-GATT-SENSITIVE-READ",
            "REAL-GATT-CUSTOM-READABLE",
            "REAL-GATT-DEVICE-FINGERPRINT",
        }:
            result["confidence"] = "HIGH"
        elif finding_id in {
            "REAL-GATT-WRITABLE-SURFACE",
            "REAL-GATT-WRITE-WITHOUT-RESPONSE",
            "REAL-GATT-UNAUTHENTICATED-NOTIFY",
            "REAL-GATT-DEFAULT-SETTINGS",
        }:
            result["confidence"] = "MEDIUM"
        else:
            result["confidence"] = "MEDIUM"
    result["confidence"] = str(result["confidence"]).upper()
    if result["confidence"] not in CONFIDENCE_LEVELS:
        result["confidence"] = "MEDIUM"

    if "verification" not in result:
        result["verification"] = (
            "OBSERVED"
            if finding_id
            not in {
                "REAL-GATT-WRITABLE-SURFACE",
                "REAL-GATT-WRITE-WITHOUT-RESPONSE",
                "REAL-GATT-UNAUTHENTICATED-NOTIFY",
                "REAL-GATT-DEFAULT-SETTINGS",
            }
            else "INFERRED_FROM_PROPERTIES"
        )
    result.setdefault(
        "evidence_type",
        "runtime_observation"
        if result["verification"] == "OBSERVED"
        else "configuration_indicator",
    )
    if source == "import":
        result["verification"] = "IMPORTED_UNVERIFIED"
        result["evidence_type"] = "imported_data"
        result["confidence"] = "LOW"
    return result


def normalize_findings(
    findings: list[dict[str, Any]], *, source: str = "live"
) -> list[dict[str, Any]]:
    """Normalize all findings while preserving project-specific extension fields."""
    return [normalize_finding(item, source=source) for item in findings]


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings by severity for reports and UI KPIs."""
    counts = {severity: 0 for severity in SEVERITIES}
    for item in findings:
        severity = str(item.get("severity", "LOW")).upper()
        if severity in counts:
            counts[severity] += 1
    return counts


def summarize_confidence(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings by confidence so inferred indicators are not overstated."""
    counts = {level: 0 for level in CONFIDENCE_LEVELS}
    for item in findings:
        level = str(item.get("confidence", "MEDIUM")).upper()
        if level in counts:
            counts[level] += 1
    return counts


def validate_document(
    payload: dict[str, Any],
    *,
    expected_type: str | None = None,
) -> list[str]:
    """Return validation errors instead of raising, for CLI/UI diagnostics."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["document must be an object"]
    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    if not payload.get("document_type"):
        errors.append("document_type is required")
    if expected_type and payload.get("document_type") != expected_type:
        errors.append(f"document_type must be {expected_type}")
    if not payload.get("source"):
        errors.append("source is required")
    if not payload.get("generated_at"):
        errors.append("generated_at is required")
    return errors
