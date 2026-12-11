"""Standalone HTML and JSON security assessment report generator using Jinja2."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

REPORTS_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = REPORTS_DIR / "output"


def render_security_report(
    *,
    target_name: str,
    target_address: str,
    target_mode: str,
    gatt_tree: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    wids_alerts: list[dict[str, Any]],
    adv_dissection: dict[str, Any] | None = None,
    mtu_size: int | None = None,
    privacy_groups: list[dict[str, Any]] | None = None,
    security_grade: dict[str, Any] | None = None,
) -> str:
    """Render a standalone HTML BLE security, privacy, and WIDS report."""
    env = Environment(
        loader=FileSystemLoader(str(REPORTS_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("template.html")

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in findings:
        sev = str(item.get("severity", "")).upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    formatted_alerts = []
    for alert in wids_alerts:
        copy = dict(alert)
        ts = float(copy.get("timestamp", 0.0))
        copy["formatted_time"] = (
            datetime.fromtimestamp(ts).strftime("%H:%M:%S") if ts > 0 else "-"
        )
        formatted_alerts.append(copy)

    return template.render(
        target_name=target_name,
        target_address=target_address,
        target_mode=target_mode,
        mtu_size=mtu_size,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        adv_dissection=adv_dissection or {},
        gatt_tree=gatt_tree,
        findings=findings,
        severity_counts=severity_counts,
        wids_alerts=formatted_alerts,
        privacy_groups=privacy_groups or [],
        security_grade=security_grade or {},
    )


def save_security_report(html_content: str, filename: str | None = None) -> Path:
    """Persist rendered HTML report under reports/output/ and return its path."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    target_name = filename or f"ble_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    output_path = OUTPUT_DIR / target_name
    output_path.write_text(html_content, encoding="utf-8")
    return output_path
