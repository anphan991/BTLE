"""Direct Web UI application smoke test; no TCP socket or BLE hardware."""

from __future__ import annotations

import asyncio
import json
import io
from pathlib import Path
import sys
import tempfile
from typing import Any
from zipfile import ZipFile


ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ble_core.audit import AuditTrail  # noqa: E402
from web_ui.app import (  # noqa: E402
    HexInspectRequest,
    ImportJsonRequest,
    InspectRequest,
    RealBleOrchestrator,
    RecordStartRequest,
    app,
    api_export_devices_csv,
    api_export_evidence,
    api_export_json,
    api_export_markdown,
    api_export_report,
    api_gatt_inspect,
    api_hex_inspect,
    api_import_json,
    api_demo_load,
    api_session_reset,
    api_status,
    api_wids_record_start,
    api_wids_record_stop,
    api_wids_session_verify,
)


def response_content(response: object) -> str:
    content = getattr(response, "body", None)
    if content is None:
        content = getattr(response, "content", b"")
    if isinstance(content, bytes):
        return content.decode("utf-8")
    return str(content)


def response_bytes(response: object) -> bytes:
    content = getattr(response, "body", None)
    if content is None:
        content = getattr(response, "content", b"")
    return content if isinstance(content, bytes) else bytes(content)


def run() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        orchestrator = RealBleOrchestrator(
            audit_dir=tmp_path / "audit",
            whitelist_path=tmp_path / "whitelist.json",
            sessions_dir=tmp_path / "sessions",
        )
        app.state.orch = orchestrator
        return _run_smoke(orchestrator)


def _run_smoke(orchestrator: RealBleOrchestrator) -> int:
    try:
        html = (ROOT_DIR / "web_ui" / "static" / "index.html").read_text(encoding="utf-8")
        js = (ROOT_DIR / "web_ui" / "static" / "app.js").read_text(encoding="utf-8")
        css = (ROOT_DIR / "web_ui" / "static" / "style.css").read_text(encoding="utf-8")
        report_template = (ROOT_DIR / "reports" / "template.html").read_text(encoding="utf-8")
        assert "BTLE Security Auditor" in html
        assert "btn-load-demo" in html and "modal-write-confirm" in html and "badge-session" in html
        assert "btn-new-session" in html and "/api/session/reset" in js
        assert "btn-gatt-refresh" in html and "chk-uncached-services" in html
        assert "gatt-event-box" in html
        assert "Giám sát Advertisement BLE (WIDS-Lite)" in html
        assert "Bắt đầu ghi" in html
        assert "btn-download-capture" in html
        assert "btn-simulate-injection" in html
        assert "btn-run-dos" in html and "findings-filter" in html
        assert "wids-packet-list" in html and "modal-packet-detail" in html
        assert "&" not in html and "·" not in html and "—" not in html
        assert "/api/hex/inspect" in js
        assert "/api/wids/injection/simulate" in js
        assert "/api/gatt/dos" in js and "openDosConfirm" in js
        assert "/api/wids/alerts/" in js and "Xem bằng chứng gói" in js
        assert "formatErrorDetail" in js and "label: _displayLabel" in js
        assert "/api/demo/load" in js and "btn-write-confirm" in js
        assert "/api/gatt/scope/authorize" in js and "scope_token" in js
        assert "/api/export/evidence" in html
        assert "&bull;" not in js and "&rarr;" not in js and "·" not in js and "—" not in js
        assert "Nạp Demo MVP" not in html and "Nạp Demo MVP" not in js
        assert "thời gian thực" not in html and "thời gian thực" not in js
        assert "&" not in report_template and "·" not in report_template and "—" not in report_template
        assert ".modal-backdrop" in css
        assert ".workflow-bar" in css and ".btn.is-loading" in css

        hex_result = call_without_event_loop(
            api_hex_inspect(HexInspectRequest(hex="0x50494e3a31323334"))
        )
        assert hex_result["ascii"] == "PIN:1234"

        fixture = json.loads(
            (ROOT_DIR / "fixtures" / "scan" / "scan_sample.json").read_text(encoding="utf-8")
        )
        imported = call_without_event_loop(api_import_json(ImportJsonRequest(payload=fixture)))
        assert "scan (2 devices)" in imported["imported"]

        gatt_fixture = json.loads(
            (ROOT_DIR / "fixtures" / "gatt" / "gatt_sample.json").read_text(encoding="utf-8")
        )
        imported_gatt = call_without_event_loop(
            api_import_json(ImportJsonRequest(payload=gatt_fixture))
        )
        assert "gatt_enum" in imported_gatt["imported"]

        demo = call_without_event_loop(api_demo_load())
        assert demo["demo"] is True and demo["status"]["session_source"] == "demo"
        assert demo["status"]["session"]["source"] == "demo"
        assert demo["status"]["session"]["audit_event_count"] >= 1
        assert demo["status"]["wids"]["total_devices_seen"] >= 2
        assert any(
            f["finding_id"] == "REAL-GATT-DEFAULT-SETTINGS"
            for f in demo["status"]["inspected"]["findings"]
        )
        assert any(
            a["rule_id"] == "GATT_CONNECTION_FLOOD_DOS"
            for a in demo["status"]["wids"]["alerts"]
        )
        demo_inspect = call_without_event_loop(
            api_gatt_inspect(InspectRequest(address="C0:11:22:33:44:55"))
        )
        assert demo_inspect["address"] == "C0:11:22:33:44:55"
        assert demo_inspect["summary"]["services"] == 2

        current = call_without_event_loop(api_status())
        assert len(current["devices"]) == 2
        assert current["hardware"]["mode"] == "LAPTOP_BUILTIN_BLUETOOTH"

        recording = call_without_event_loop(
            api_wids_record_start(RecordStartRequest(label="smoke"))
        )
        orchestrator.air_wids.ingest_advertisement(
            address="F0:00:00:00:00:99",
            name="Smoke Capture Device",
            rssi=-60,
            vendor="Lab",
        )
        stopped = call_without_event_loop(api_wids_record_stop())
        capture_name = recording["recording"]["file"]
        assert stopped["recording"]["packet_count"] == 1
        verification = call_without_event_loop(api_wids_session_verify(capture_name))
        assert verification["integrity_status"] == "VERIFIED"
        assert verification["packet_count"] == 1
        assert verification["unique_addresses"] == 1
        assert verification["verified_packets"] == 1

        report = call_without_event_loop(api_export_report())
        assert "Báo cáo Kiểm toán Bảo mật BTLE" in response_content(report)
        markdown = call_without_event_loop(api_export_markdown())
        assert "#" in response_content(markdown)
        exported = json.loads(response_content(call_without_event_loop(api_export_json())))
        assert "wids" in exported and "session" in exported and "audit_events" in exported
        csv_text = response_content(call_without_event_loop(api_export_devices_csv()))
        assert csv_text.startswith("address,name,vendor")
        assert any(getattr(route, "path", "") == "/ws/live" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/export/evidence" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/wids/sessions/{filename}" for route in app.routes)
        assert any(
            getattr(route, "path", "") == "/api/wids/sessions/{filename}/verify"
            for route in app.routes
        )
        assert any(getattr(route, "path", "") == "/api/wids/injection/simulate" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/gatt/dos" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/session/reset" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/wids/packets" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/wids/packets/{packet_id}" for route in app.routes)
        assert any(getattr(route, "path", "") == "/api/wids/alerts/{alert_id}/triage" for route in app.routes)
        evidence = response_bytes(call_without_event_loop(api_export_evidence()))
        with ZipFile(io.BytesIO(evidence)) as bundle:
            names = set(bundle.namelist())
            assert {
                "manifest.json",
                "btle_session.json",
                "report.html",
                "devices.csv",
                "audit.jsonl",
                "gatt_events.jsonl",
                "packet_capture.jsonl",
                "wids_session_index.json",
                "privacy_notice.json",
                "capture_verification.json",
            }.issubset(names)
            manifest = json.loads(bundle.read("manifest.json").decode("utf-8"))
            assert manifest["privacy_safe"] is True
            assert manifest["capture_verification"] == "VERIFIED"
            assert set(manifest["file_hashes"]) == set(manifest["files"]) - {"manifest.json"}

        old_session_id = orchestrator.audit.session_id
        reset_payload = asyncio.run(api_session_reset())
        assert reset_payload["reset"] is True
        assert reset_payload["status"]["session_source"] == "empty"
        assert reset_payload["status"]["devices"] == []
        assert reset_payload["status"]["session"]["session_id"] != old_session_id

        print("WEB_UI_SMOKE_PASS")
        print("  transport       = direct application calls")
        print("  fixture_import  = 2 devices")
        print("  live_hardware   = SKIPPED (use verify_hardware.py separately)")
        return 0
    except Exception as exc:
        print(f"WEB_UI_SMOKE_FAILED: {type(exc).__name__}: {exc}")
        return 1


def call_without_event_loop(coroutine: object) -> Any:
    """Run an endpoint that does not await external I/O without creating a loop."""
    try:
        coroutine.send(None)  # type: ignore[attr-defined]
    except StopIteration as completed:
        return completed.value
    raise RuntimeError("Web UI smoke endpoint unexpectedly awaited external I/O")


if __name__ == "__main__":
    raise SystemExit(run())
