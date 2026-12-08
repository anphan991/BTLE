"""Full verification suite for all 12 BTLE security, forensics, WIDS, Web UI, and MCP features."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from uuid import UUID

from bleak.backends.scanner import AdvertisementData
import websockets

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ble_core.adv_dissector import dissect_advertisement  # noqa: E402
from ble_core.exporters import format_enum_markdown, format_scan_table  # noqa: E402
from ble_core.hex_inspector import inspect_hex_payload  # noqa: E402
from ble_core.security_intel import (  # noqa: E402
    compare_gatt_snapshots,
    compute_security_grade,
    get_protocol_explanation,
    get_vendor_remediation,
)
from ble_core.windows_bonded import audit_windows_bonded_devices  # noqa: E402
from blue_team_wids.real_air_wids import RealAirWidsConfig, RealAirWidsMonitor  # noqa: E402
from mcp_server.ble_mcp_server import mcp as ble_mcp_server  # noqa: E402
from red_team.gatt_session import GattSessionManager  # noqa: E402
from red_team.real_ble_auditor import (  # noqa: E402
    build_winrt_client_kwargs,
    decode_gatt_value,
    parse_write_payload,
)

BASE_URL = "http://127.0.0.1:8765"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(path: str) -> tuple[int, str]:
    with OPENER.open(f"{BASE_URL}{path}", timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8")


def http_post(path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with OPENER.open(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def wait_for_server(timeout_s: float = 15.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            code, _ = http_get("/api/status")
            if code == 200:
                return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("uvicorn server did not become ready in time")


async def check_websocket() -> dict:
    async with websockets.connect("ws://127.0.0.1:8765/ws/live", proxy=None) as ws:
        raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
        return json.loads(raw)


def verify_core_engines() -> dict[str, str]:
    # 1. Extended Vendor UUIDs + Dissector
    adv_iot = AdvertisementData(
        local_name="SmartSensor",
        manufacturer_data={0x02E5: b"\x01\x02\x03\x04"},
        service_data={},
        service_uuids=[
            "0000fe95-0000-1000-8000-00805f9b34fb",  # Xiaomi MiBeacon
            "0000fff6-0000-1000-8000-00805f9b34fb",  # Matter Commissioning
        ],
        tx_power=4,
        rssi=-55,
        platform_data=(),
    )
    d1 = dissect_advertisement("C0:11:22:33:44:55", "SmartSensor", adv_iot)
    assert d1["vendor"] == "Espressif Systems"
    assert "MATTER_COMMISSIONING" in d1["ecosystem"]["risk_tags"]
    assert "Xiaomi MiBeacon / MiHome" in d1["ecosystem"]["frames"]
    assert "SmartSensor" in format_scan_table([d1])

    # 2. Hex Bit-Field Inspector + Protocol Explainer + Vendor Remediation
    hex_res = inspect_hex_payload("0xffff0000f0f0f0f0")
    assert hex_res["length"] == 8 and len(hex_res["bytes"]) == 8
    assert "uint32_le" in hex_res["scalars"] and "float32_le" in hex_res["scalars"]

    exp = get_protocol_explanation("att_0x05")
    assert "0x05" in exp["title"]

    rem = get_vendor_remediation("Espressif Systems", "REAL-GATT-SENSITIVE-READ")
    assert "ESP_GATT_PERM" in rem["snippet"]

    # 3. Grade A-F & Before vs After Diff
    before_rep = {
        "name": "TestAP",
        "address": "AA:BB:CC:DD:EE:01",
        "summary": {"services": 1, "characteristics": 2, "readable_allowed": 2, "read_protected": 0, "writable": 1},
        "findings": [
            {"finding_id": "REAL-GATT-SENSITIVE-READ", "severity": "HIGH", "characteristic_uuid": "uuid-1"},
            {"finding_id": "REAL-GATT-WRITABLE-SURFACE", "severity": "MEDIUM", "characteristic_uuid": "uuid-2"},
        ],
        "gatt_tree": [
            {
                "label": "Custom",
                "uuid": "svc-1",
                "characteristics": [
                    {"uuid": "uuid-1", "label": "PIN", "properties": ["read"], "read_status": "ALLOWED", "preview": "PIN:1234"},
                    {"uuid": "uuid-2", "label": "Cmd", "properties": ["write"], "read_status": "NOT_READABLE", "preview": ""},
                ],
            }
        ],
    }
    after_rep = {
        "name": "TestAP",
        "address": "AA:BB:CC:DD:EE:01",
        "summary": {"services": 1, "characteristics": 2, "readable_allowed": 0, "read_protected": 1, "writable": 1},
        "findings": [],
        "gatt_tree": [
            {
                "label": "Custom",
                "uuid": "svc-1",
                "characteristics": [
                    {"uuid": "uuid-1", "label": "PIN", "properties": ["read"], "read_status": "PROTECTED (INSUFFICIENT_AUTHENTICATION (0x05))", "preview": ""},
                    {"uuid": "uuid-2", "label": "Cmd", "properties": ["write"], "read_status": "NOT_READABLE", "preview": ""},
                ],
            }
        ],
    }
    b_grade = compute_security_grade(before_rep, verified_unauth_writes={"uuid-2"})
    a_grade = compute_security_grade(after_rep)
    assert b_grade["score"] < a_grade["score"] and a_grade["grade"] == "A"
    diff = compare_gatt_snapshots(before_rep, after_rep)
    assert diff["summary_counts"]["hardened"] == 1 and diff["score_delta"] > 0

    # 4. GATT helpers + Windows Bonded Audit
    assert decode_gatt_value(b"\x5a", "00002a19-0000-1000-8000-00805f9b34fb")["smart_decoded"] == "Battery Level: 90%"
    assert parse_write_payload("0x01 ff", "hex") == b"\x01\xff"
    assert build_winrt_client_kwargs({"address_info": {"winrt_type": "RANDOM"}})["address_type"] == "random"
    bonded = asyncio.run(audit_windows_bonded_devices([d1]))
    assert "count" in bonded and "devices" in bonded

    # 5. Air WIDS: BadBLE HID, Open-OTA, Jitter, Dwell Time, Smart RPA, Recorder & Replay
    with tempfile.TemporaryDirectory() as tmp:
        wl_path = Path(tmp) / "whitelist.json"
        sess_dir = Path(tmp) / "sessions"
        wids = RealAirWidsMonitor(
            config=RealAirWidsConfig(
                ota_min_packets=3,
                ota_min_duration_s=2.0,
                presence_gap_s=5.0,
                alert_cooldown_s=0.0,
            ),
            whitelist_path=wl_path,
            sessions_dir=sess_dir,
        )
        rec = wids.start_recording("unit")
        assert rec["recording"] is True

        # BadBLE HID at close range
        a_hid = wids.ingest_advertisement(
            address="12:34:56:78:9A:BC",
            name="SuspiciousKbd",
            rssi=-50,
            vendor="Unknown",
            has_hid=True,
            timestamp=1000.0,
        )
        assert any(a.rule_id == "BADBLE_HID_WATCHDOG" for a in a_hid)

        # Open OTA + Jitter + Presence reappearance
        for idx, ts in enumerate((1000.0, 1000.2, 1000.4, 1002.6, 1009.0)):
            fired = wids.ingest_advertisement(
                address="DE:AD:00:00:00:01",
                name="OtaBulb",
                rssi=-62,
                vendor="Nordic Semiconductor",
                has_ota=True,
                timestamp=ts,
            )
            if idx == 3:
                assert any(a.rule_id == "OPEN_OTA_OR_COMMISSIONING_EXPOSURE" for a in fired)

        # Smart RPA handover (non-overlapping, close RSSI)
        fp = "Apple, Inc.|0x004C:1005:L7|"
        wids.ingest_advertisement(
            address="41:00:00:00:00:01",
            name="PhoneA",
            rssi=-60,
            vendor="Apple, Inc.",
            address_type="Resolvable Private (RPA)",
            rotates=True,
            fingerprint_key=fp,
            timestamp=1000.0,
        )
        wids.ingest_advertisement(
            address="52:00:00:00:00:02",
            name="PhoneA",
            rssi=-63,
            vendor="Apple, Inc.",
            address_type="Resolvable Private (RPA)",
            rotates=True,
            fingerprint_key=fp,
            timestamp=1005.0,
        )
        snap = wids.get_snapshot(now=1009.0)
        ota_dev = [d for d in snap["devices"] if d["address"] == "DE:AD:00:00:00:01"][0]
        assert ota_dev["sessions_count"] == 2
        assert ota_dev["avg_interval_ms"] is not None
        assert snap["privacy_groups"][0]["correlation_type"] == "LIKELY_SAME_PHYSICAL_DEVICE"
        assert "dwell_seconds" in wids.export_devices_csv()

        stopped = wids.stop_recording()
        assert stopped["recording"] is False
        sessions = wids.list_recorded_sessions()
        assert len(sessions) == 1
        replay = asyncio.run(wids.replay_session_file(sessions[0]["filename"]))
        assert replay["events_loaded"] > 0 and replay["snapshot"]["replay_mode"] is True

    # 6. MCP Server registered tools (9 tools)
    tools = asyncio.run(ble_mcp_server.list_tools())
    tool_names = sorted(t.name for t in tools)
    expected_tools = sorted(
        [
            "ble_scan_devices",
            "ble_dissect_device",
            "ble_enumerate_gatt",
            "ble_read_characteristic",
            "ble_write_characteristic",
            "ble_audit_markdown_report",
            "ble_air_wids_sweep",
            "ble_compare_snapshots",
            "ble_windows_bonded_audit",
        ]
    )
    assert tool_names == expected_tools, f"Unexpected MCP tools: {tool_names}"
    return {"mcp_tools": str(tool_names)}


def verify_web_server() -> None:
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "web_ui.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8765",
        ],
        cwd=str(ROOT_DIR),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_for_server()

        code, html = http_get("/")
        assert code == 200 and "Công cụ Kiểm toán Bảo mật BTLE" in html
        assert "modal-hex" in html and "modal-explain" in html and "modal-bonded" in html

        code, js = http_get("/static/app.js")
        assert code == 200 and "/api/hex/inspect" in js and "/api/gatt/diff" in js and "/api/wids/replay" in js

        code, css = http_get("/static/style.css")
        assert code == 200 and ".modal-backdrop" in css

        code, hex_out = http_post("/api/hex/inspect", {"hex": "0x50494e3a31323334"})
        assert code == 200 and hex_out["ascii"] == "PIN:1234"

        code, exp_txt = http_get("/api/explain/rpa")
        assert code == 200 and "Resolvable Private Address" in json.loads(exp_txt)["title"]

        code, bonded_txt = http_get("/api/windows/bonded")
        assert code == 200 and "devices" in json.loads(bonded_txt)

        code, snaps_txt = http_get("/api/gatt/snapshots")
        assert code == 200 and "snapshots" in json.loads(snaps_txt)

        code, sess_txt = http_get("/api/wids/sessions")
        assert code == 200 and "sessions" in json.loads(sess_txt)

        try:
            _, scan_res = http_post("/api/scan", {"duration": 1.0, "scanning_mode": "active"})
            scan_status = f"200 ({scan_res['count']} devices)"
        except urllib.error.HTTPError as err:
            assert err.code == 503
            scan_status = "503 (Bluetooth off/sandboxed)"

        ws_frame = asyncio.run(check_websocket())
        assert "wids" in ws_frame and "gatt_session" in ws_frame and "hardware" in ws_frame

        code, report_html = http_get("/api/report/export")
        assert code == 200 and "Báo cáo Kiểm toán Bảo mật BTLE" in report_html

        code, md_txt = http_get("/api/export/markdown")
        assert code == 200 and "#" in md_txt

        code, json_txt = http_get("/api/export/json")
        assert code == 200 and "wids" in json.loads(json_txt)

        code, csv_txt = http_get("/api/export/devices.csv")
        assert code == 200 and csv_txt.startswith("address,name,vendor")

        print("REAL_BTLE_TOOL_VERIFY_OK:")
        print("  core_engines    = PASS (12 features + Vietnamese UI)")
        print(f"  real_scan_api   = {scan_status}")
        print("  new_apis        = PASS (hex, explain, bonded, snapshots, sessions)")
        print(f"  ws_live         = PASS (keys={sorted(ws_frame.keys())})")
        print("  exports         = PASS (HTML + Markdown + JSON + CSV)")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> None:
    core_meta = verify_core_engines()
    print("MCP_TOOLS_VERIFIED:", core_meta["mcp_tools"])
    verify_web_server()


if __name__ == "__main__":
    main()
