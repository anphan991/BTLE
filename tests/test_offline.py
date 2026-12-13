from __future__ import annotations

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from pydantic import ValidationError

from bleak.backends.scanner import AdvertisementData

from ble_core.adv_dissector import dissect_advertisement
from ble_core.audit import AuditTrail
from ble_core.capture_forensics import verify_capture_file
from ble_core.exporters import format_enum_markdown, format_scan_markdown, format_scan_table
from ble_core.hex_inspector import inspect_hex_payload
from ble_core.injection_simulator import build_simulated_advertisement, normalize_simulation_payload
from ble_core.packet_capture import GENESIS_HASH, verify_capture_packet
from ble_core import windows_bonded
from ble_core.schema import (
    SCHEMA_VERSION,
    normalize_gatt_payload,
    normalize_scan_payload,
    validate_document,
)
from ble_core.security_intel import compare_gatt_snapshots, compute_security_grade
from ble_core.validation import (
    MAX_GATT_WRITE_BYTES,
    MAX_HEX_INSPECT_BYTES,
    redact_evidence,
)
from blue_team_wids.real_air_wids import RealAirWidsConfig, RealAirWidsMonitor
from mcp_server.ble_mcp_server import ble_write_characteristic, mcp
from red_team.gatt_session import GattSessionManager  # noqa: E402
from red_team.real_ble_auditor import (  # noqa: E402
    build_winrt_client_kwargs,
    detect_default_device_name,
    enumerate_and_audit_client,
    is_default_credential_value,
    parse_write_payload,
    write_gatt_characteristic_once,
)
from reports.generator import render_security_report
from web_ui.app import (
    CharWriteRequest,
    ImportJsonRequest,
    RealBleOrchestrator,
    ReplayRequest,
    _loopback_origin_allowed,
    _session_export_payload,
    is_allowed_ws_request,
)


ROOT_DIR = Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT_DIR / "fixtures"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class OfflineRegressionTests(unittest.TestCase):
    def test_audit_trail_is_append_only_and_payload_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trail = AuditTrail(Path(tmp) / "audit")
            trail.set_source("live")
            event = trail.log(
                "gatt_write",
                target="AA:BB:CC:DD:EE:FF",
                details={
                    "payload": b"TEST",
                    "payload_len": 4,
                    "payload_sha256": "abc123",
                    "nested": {"payload_hex": "54455354"},
                },
            )
            self.assertEqual(event["source"], "live")
            self.assertEqual(trail.snapshot()["audit_event_count"], 1)
            log_path = Path(tmp) / "audit" / f"session_{trail.session_id}.jsonl"
            self.assertTrue(log_path.exists())
            line = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(line["action"], "gatt_write")
            self.assertNotIn("payload", line["details"])
            self.assertEqual(line["details"]["nested"], {})

    def test_gatt_event_capture_keeps_hash_without_raw_payload(self) -> None:
        manager = GattSessionManager()
        manager.address = "AA:BB:CC:DD:EE:FF"
        manager._record_event(
            "write",
            status="ALLOWED",
            char_uuid="00002a19-0000-1000-8000-00805f9b34fb",
            payload=b"TEST",
        )
        event = manager.get_state()["gatt_events"][0]
        self.assertEqual(event["event_type"], "write")
        self.assertEqual(event["payload_len"], 4)
        self.assertTrue(event["payload_sha256"])
        self.assertNotIn("payload_hex", event)

    def test_fixtures_are_valid_and_backward_compatible(self) -> None:
        scan = load_json(FIXTURES_DIR / "scan" / "scan_sample.json")
        gatt = load_json(FIXTURES_DIR / "gatt" / "gatt_sample.json")

        normalized_scan = normalize_scan_payload(scan, source="fixture")
        normalized_gatt = normalize_gatt_payload(gatt, source="fixture")
        self.assertEqual(normalized_scan["schema_version"], SCHEMA_VERSION)
        self.assertEqual(normalized_scan["count"], 2)
        self.assertEqual(normalized_gatt["document_type"], "gatt_audit")
        self.assertEqual(normalized_gatt["findings"][0]["confidence"], "MEDIUM")
        self.assertEqual(normalized_gatt["findings"][0]["verification"], "INFERRED_FROM_PROPERTIES")
        self.assertEqual(normalized_gatt["finding_confidence_counts"]["MEDIUM"], 1)
        self.assertIn("INFERRED_FROM_PROPERTIES", format_enum_markdown(normalized_gatt))
        self.assertEqual(validate_document(normalized_scan, expected_type="ble_scan"), [])
        self.assertEqual(validate_document(normalized_gatt, expected_type="gatt_audit"), [])

        legacy_scan = normalize_scan_payload({"scanned_devices": scan["devices"]})
        legacy_gatt = normalize_gatt_payload({"inspected_gatt": gatt})
        self.assertEqual(legacy_scan["devices"], scan["devices"])
        self.assertEqual(legacy_gatt["gatt_tree"], gatt["gatt_tree"])

        imported = normalize_gatt_payload(
            {"gatt_tree": gatt["gatt_tree"], "findings": [{
                "finding_id": "IMPORTED",
                "severity": "HIGH",
                "verification": "VERIFIED",
                "confidence": "HIGH",
            }]},
            source="import",
        )
        self.assertEqual(imported["findings"][0]["verification"], "IMPORTED_UNVERIFIED")
        self.assertEqual(imported["findings"][0]["confidence"], "LOW")

    def test_audit_capacity_and_evidence_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trail = AuditTrail(Path(tmp) / "audit", max_events=1)
            trail.log("first")
            dropped = trail.log("second")
            self.assertEqual(dropped["action"], "audit_event_dropped")
            self.assertEqual(trail.snapshot()["audit_event_count"], 1)
            self.assertEqual(trail.snapshot()["audit_dropped_event_count"], 1)

        redacted = redact_evidence({
            "address": "AA:BB:CC:DD:EE:FF",
            "name": "=SUM(A1:A2)",
            "notify_events": [{"hex": "54455354", "preview": "TEST"}],
        })
        self.assertTrue(redacted["address"].startswith("redacted-"))
        self.assertTrue(redacted["name"].startswith("redacted-"))
        self.assertEqual(redacted["notify_events"][0]["hex"], "[redacted]")

    def test_web_scope_token_is_one_time_and_not_exported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            orchestrator = RealBleOrchestrator(
                audit_dir=tmp_path / "audit",
                whitelist_path=tmp_path / "whitelist.json",
                sessions_dir=tmp_path / "sessions",
            )
            orchestrator.gatt_session.connected = True
            orchestrator.gatt_session.address = "AA:BB:CC:DD:EE:FF"
            scope = orchestrator.authorize_gatt_write_scope("AA:BB:CC:DD:EE:FF")
            self.assertTrue(
                orchestrator.consume_gatt_write_scope(
                    "AA:BB:CC:DD:EE:FF", scope["scope_token"]
                )
            )
            self.assertFalse(
                orchestrator.consume_gatt_write_scope(
                    "AA:BB:CC:DD:EE:FF", scope["scope_token"]
                )
            )
            exported = _session_export_payload(orchestrator)
            self.assertNotIn(orchestrator.websocket_token, json.dumps(exported))

    def test_golden_scan_and_gatt_summaries_are_reproducible(self) -> None:
        scan = load_json(FIXTURES_DIR / "scan" / "scan_sample.json")
        gatt = load_json(FIXTURES_DIR / "gatt" / "gatt_sample.json")
        expected_scan = load_json(FIXTURES_DIR / "golden" / "scan_expected.json")
        expected_gatt = load_json(FIXTURES_DIR / "golden" / "gatt_expected.json")

        normalized_scan = normalize_scan_payload(scan, source="fixture")
        normalized_gatt = normalize_gatt_payload(gatt, source="fixture")
        actual_scan = {
            "count": normalized_scan["count"],
            "connectable_count": sum(
                1 for device in normalized_scan["devices"]
                if (device.get("raw_adv") or {}).get("is_connectable") is True
            ),
            "addresses": [device["address"] for device in normalized_scan["devices"]],
            "vendors": [device["vendor"] for device in normalized_scan["devices"]],
            "privacy_scores": [device["privacy"]["score"] for device in normalized_scan["devices"]],
        }
        actual_gatt = {
            "document_type": normalized_gatt["document_type"],
            **normalized_gatt["summary"],
            "finding_ids": [item["finding_id"] for item in normalized_gatt["findings"]],
            "severity_counts": normalized_gatt["severity_counts"],
            "finding_confidence_counts": normalized_gatt["finding_confidence_counts"],
        }
        self.assertEqual(actual_scan, expected_scan)
        self.assertEqual(actual_gatt, expected_gatt)

    def test_input_boundaries_and_write_authorization(self) -> None:
        self.assertEqual(parse_write_payload("01 ff", encoding="hex"), b"\x01\xff")
        with self.assertRaises(ValueError):
            parse_write_payload("aa" * (MAX_GATT_WRITE_BYTES + 1), encoding="hex")
        with self.assertRaises(ValueError):
            inspect_hex_payload("aa" * (MAX_HEX_INSPECT_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "không hợp lệ") as hex_error:
            inspect_hex_payload("zz" * 20)
        self.assertNotIn("zz", str(hex_error.exception))
        with self.assertRaises(ValidationError):
            CharWriteRequest(uuid="not-a-uuid", data="TEST")
        for invalid_filename in ("../outside.jsonl", "..\\outside.jsonl"):
            with self.assertRaises(ValidationError):
                ReplayRequest(filename=invalid_filename)
        with self.assertRaises(ValidationError):
            ImportJsonRequest(payload={"x": "y", "extra": object()})
        with self.assertRaises(PermissionError):
            coroutine = write_gatt_characteristic_once(
                "AA:BB:CC:DD:EE:FF",
                "00002a19-0000-1000-8000-00805f9b34fb",
                b"TEST",
            )
            try:
                coroutine.send(None)
            finally:
                coroutine.close()

    def test_scan_exporters_work_with_fixture(self) -> None:
        scan = load_json(FIXTURES_DIR / "scan" / "scan_sample.json")
        devices = scan["devices"]
        self.assertIn("Lab Sensor", format_scan_table(devices))
        markdown = format_scan_markdown(devices)
        self.assertIn("C0:11:22:33:44:55", markdown)
        self.assertIn("Battery Service", markdown)

    def test_dissector_and_hex_inspector_are_deterministic(self) -> None:
        adv = AdvertisementData(
            local_name="Lab Sensor",
            manufacturer_data={0x02E5: b"\x01\x02\x03\x04"},
            service_data={},
            service_uuids=["0000180F-0000-1000-8000-00805F9B34FB"],
            tx_power=4,
            rssi=-52,
            platform_data=(),
        )
        dissected = dissect_advertisement("C0:11:22:33:44:55", "Lab Sensor", adv)
        self.assertEqual(dissected["vendor"], "Espressif Systems")
        self.assertEqual(dissected["rssi"], -52)
        self.assertIn("Battery Service", dissected["service_uuids"])

        inspected = inspect_hex_payload("0x50494e3a31323334")
        self.assertEqual(inspected["ascii"], "PIN:1234")
        self.assertEqual(inspected["length"], 8)

    def test_gatt_grade_diff_and_report(self) -> None:
        before = normalize_gatt_payload(
            load_json(FIXTURES_DIR / "gatt" / "gatt_sample.json"), source="fixture"
        )
        before["gatt_tree"][0]["characteristics"][1]["properties"] = ["read", "write"]
        before["gatt_tree"][0]["characteristics"][1]["read_status"] = "ALLOWED"
        before["summary"]["readable_allowed"] = 2
        before["summary"]["read_protected"] = 0
        after = json.loads(json.dumps(before))
        after["findings"] = []
        after["summary"]["writable"] = 0
        after["summary"]["readable_allowed"] = 0
        after["summary"]["read_protected"] = 2
        after["gatt_tree"][0]["characteristics"][1]["properties"] = ["read"]
        after["gatt_tree"][0]["characteristics"][1]["read_status"] = "PROTECTED (INSUFFICIENT_AUTHENTICATION (0x05))"
        before["security_grade"] = compute_security_grade(before, verified_unauth_writes={
            "d0611e78-bbb4-4591-a5f8-487910ae4366"
        })
        after["security_grade"] = compute_security_grade(after)
        diff = compare_gatt_snapshots(before, after)
        self.assertLess(before["security_grade"]["score"], after["security_grade"]["score"])
        self.assertGreater(diff["score_delta"], 0)
        self.assertEqual(diff["summary_counts"]["hardened"], 1)
        self.assertIn("Battery Service", format_enum_markdown(before))

        html = render_security_report(
            target_name=before["name"],
            target_address=before["address"],
            target_mode="FIXTURE",
            gatt_tree=before["gatt_tree"],
            findings=before["findings"],
            wids_alerts=[],
            mtu_size=before["mtu_size"],
            security_grade=before["security_grade"],
        )
        self.assertIn("Báo cáo Kiểm toán Bảo mật BTLE", html)
        self.assertIn("INFERRED_FROM_PROPERTIES", html)

    def test_wids_rules_run_without_bluetooth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            monitor = RealAirWidsMonitor(
                config=RealAirWidsConfig(
                    ota_min_packets=2,
                    ota_min_duration_s=1.0,
                    alert_cooldown_s=0.0,
                ),
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=Path(tmp) / "sessions",
            )
            monitor.start_recording("offline-test")
            alerts = monitor.ingest_advertisement(
                address="12:34:56:78:9A:BC",
                name="Lab Keyboard",
                rssi=-50,
                vendor="Unknown",
                has_hid=True,
                timestamp=1000.0,
            )
            self.assertTrue(any(item.rule_id == "BADBLE_HID_WATCHDOG" for item in alerts))
            monitor.stop_recording()
            self.assertEqual(len(monitor.list_recorded_sessions()), 1)
            self.assertIn("address,name,vendor", monitor.export_devices_csv(privacy_safe=True))

    def test_packet_capture_preserves_raw_sections_and_verifies_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            monitor = RealAirWidsMonitor(
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=Path(tmp) / "sessions",
            )
            monitor.start_recording("packet-capture")
            monitor.ingest_dissected(
                {
                    "address": "AA:BB:CC:DD:EE:FF",
                    "name": "Lab Beacon",
                    "rssi": -48,
                    "vendor": "Unknown",
                    "tx_power": -4,
                    "raw_adv": {
                        "adv_type": "CONNECTABLE_UNDIRECTED",
                        "raw_sections": [
                            {
                                "source": "ADV",
                                "type_code": 1,
                                "type_hex": "0x01",
                                "type_name": "Flags",
                                "length": 1,
                                "hex": "06",
                            }
                        ],
                    },
                },
                timestamp=1000.0,
            )
            status = monitor.stop_recording()
            self.assertEqual(status["integrity_status"], "CHAINED")
            self.assertEqual(status["packet_count"], 1)

            capture_path = next((Path(tmp) / "sessions").glob("*.jsonl"))
            rows = [json.loads(line) for line in capture_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(rows[0]["record_type"], "capture_header")
            packet = rows[1]
            self.assertEqual(packet["sequence"], 1)
            self.assertEqual(packet["previous_hash"], GENESIS_HASH)
            self.assertEqual(packet["dissected"]["raw_adv"]["raw_sections"][0]["hex"], "06")
            verify_capture_packet(packet, expected_sequence=1, previous_hash=GENESIS_HASH)

            replay_coroutine = monitor.replay_session_file(capture_path.name)
            try:
                replay_coroutine.send(None)
            except StopIteration as completed:
                replay = completed.value
            finally:
                replay_coroutine.close()
            self.assertTrue(replay["integrity_verified"])
            self.assertEqual(replay["events_loaded"], 1)

    def test_packet_injection_is_local_simulation_only(self) -> None:
        packet = build_simulated_advertisement(
            scenario="hid",
            address="F0:00:00:00:00:01",
            name="Lab Keyboard Simulator",
            vendor="Lab Simulator",
            rssi=-48,
            payload_hex="01 02 03",
        )
        self.assertTrue(packet["simulation_only"])
        self.assertFalse(packet["transmitted"])
        self.assertEqual(packet["capture_source"], "lab_injection_simulator")
        self.assertEqual(normalize_simulation_payload("0x010203"), "010203")

        with tempfile.TemporaryDirectory() as tmp:
            monitor = RealAirWidsMonitor(
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=Path(tmp) / "sessions",
            )
            result = monitor.simulate_packet_injection(
                scenario="hid",
                address="F0:00:00:00:00:01",
                name="Lab Keyboard Simulator",
                vendor="Lab Simulator",
                rssi=-48,
                count=1,
            )
            self.assertTrue(result["simulation_only"])
            self.assertFalse(result["transmitted"])
            self.assertEqual(result["packets_generated"], 1)
            self.assertTrue(any(item["rule_id"] == "BADBLE_HID_WATCHDOG" for item in result["alerts"]))
            self.assertEqual(result["wids"]["source_counts"]["simulation"], 1)
            self.assertEqual(result["wids"]["capture_quality"]["raw_sections_packets"], 1)
            self.assertEqual(result["wids"]["packet_history"][0]["source"], "simulation")
            alert_id = result["alerts"][0]["alert_id"]
            triaged = monitor.triage_alert(alert_id, "REVIEWED")
            self.assertEqual(triaged["triage_status"], "REVIEWED")
            self.assertEqual(
                next(item for item in monitor.get_snapshot()["alerts"] if item["alert_id"] == alert_id)["triage_status"],
                "REVIEWED",
            )

    def test_capture_forensics_verifies_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sessions_dir = Path(tmp) / "sessions"
            monitor = RealAirWidsMonitor(
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=sessions_dir,
            )
            monitor.start_recording("forensics")
            monitor.ingest_advertisement(
                address="F0:00:00:00:00:11",
                name="Forensic Beacon",
                rssi=-55,
                vendor="Lab",
            )
            monitor.stop_recording()
            capture_path = next(sessions_dir.glob("*.jsonl"))

            result = verify_capture_file(capture_path)
            self.assertEqual(result["integrity_status"], "VERIFIED")
            self.assertEqual(result["packet_count"], 1)
            self.assertEqual(result["verified_packets"], 1)
            self.assertEqual(result["unique_addresses"], 1)
            self.assertEqual(result["source_counts"], {"live_adapter": 1})
            self.assertEqual(result["errors"], [])
            self.assertEqual(len(result["hash_chain_head"]), 64)

            rows = [
                json.loads(line)
                for line in capture_path.read_text(encoding="utf-8").splitlines()
            ]
            rows[1]["dissected"]["rssi"] = -80
            capture_path.write_text(
                "\n".join(
                    json.dumps(row, ensure_ascii=False, separators=(",", ":"))
                    for row in rows
                )
                + "\n",
                encoding="utf-8",
            )
            tampered = verify_capture_file(capture_path)
            self.assertEqual(tampered["integrity_status"], "FAILED")
            self.assertTrue(tampered["errors"])

            legacy_path = Path(tmp) / "legacy.jsonl"
            legacy_path.write_text(
                json.dumps(
                    {"ts": 1000.0, "dissected": {"address": "AA:BB:CC:DD:EE:FF"}}
                )
                + "\n",
                encoding="utf-8",
            )
            legacy = verify_capture_file(legacy_path)
            self.assertEqual(legacy["integrity_status"], "LEGACY_UNVERIFIED")
            self.assertEqual(legacy["packet_count"], 1)
            self.assertIsNone(legacy["hash_chain_head"])

            with self.assertRaises(FileNotFoundError):
                verify_capture_file(Path(tmp) / "missing.jsonl")

    def test_wids_whitelist_name_impersonation_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            monitor = RealAirWidsMonitor(
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=Path(tmp) / "sessions",
            )
            monitor.add_to_whitelist(
                "AA:BB:CC:DD:EE:01",
                label="Trusted Keyboard",
                expected_vendor="Logitech",
            )
            alerts = monitor.ingest_advertisement(
                address="AA:BB:CC:DD:EE:99",
                name="Trusted Keyboard",
                rssi=-50,
                vendor="Unknown",
            )
            impersonation = [
                alert
                for alert in alerts
                if alert.rule_id == "WHITELIST_NAME_IMPERSONATION"
            ]
            self.assertEqual(len(impersonation), 1)
            self.assertEqual(
                impersonation[0].details["expected_address"], "AA:BB:CC:DD:EE:01"
            )
            self.assertEqual(impersonation[0].severity, "HIGH")

            trusted_alerts = monitor.ingest_advertisement(
                address="AA:BB:CC:DD:EE:01",
                name="Trusted Keyboard",
                rssi=-50,
                vendor="Logitech",
            )
            self.assertFalse(
                any(
                    alert.rule_id == "WHITELIST_NAME_IMPERSONATION"
                    for alert in trusted_alerts
                )
            )
            stats = monitor.get_alert_statistics()
            self.assertGreaterEqual(stats["by_rule"]["WHITELIST_NAME_IMPERSONATION"], 1)
            self.assertEqual(stats["total"], len(monitor.get_snapshot()["alerts"]))

    def test_rpa_handover_requires_bounded_time_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            monitor = RealAirWidsMonitor(
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=Path(tmp) / "sessions",
            )
            monitor.ingest_advertisement(
                address="C1:00:00:00:00:01",
                name="Rotator A",
                rssi=-50,
                vendor="Lab",
                rotates=True,
                fingerprint_key="shared-profile",
                timestamp=1000.0,
            )
            monitor.ingest_advertisement(
                address="C2:00:00:00:00:02",
                name="Rotator B",
                rssi=-50,
                vendor="Lab",
                rotates=True,
                fingerprint_key="shared-profile",
                timestamp=1002.0,
            )
            group = monitor.get_privacy_groups()[0]
            self.assertEqual(group["correlation_type"], "LIKELY_SAME_PHYSICAL_DEVICE")

            monitor.reset()
            monitor.ingest_advertisement(
                address="C1:00:00:00:00:01",
                name="Rotator A",
                rssi=-50,
                vendor="Lab",
                rotates=True,
                fingerprint_key="shared-profile",
                timestamp=1000.0,
            )
            monitor.ingest_advertisement(
                address="C2:00:00:00:00:02",
                name="Rotator B",
                rssi=-50,
                vendor="Lab",
                rotates=True,
                fingerprint_key="shared-profile",
                timestamp=5000.0,
            )
            stale_group = monitor.get_privacy_groups()[0]
            self.assertEqual(
                stale_group["correlation_type"], "SAME_ECOSYSTEM_PROFILE"
            )

    def test_websocket_origin_matches_request_port(self) -> None:
        self.assertTrue(
            _loopback_origin_allowed("http://127.0.0.1:8123", "127.0.0.1:8123")
        )
        self.assertTrue(
            _loopback_origin_allowed("http://localhost:8123", "[::1]:8123")
        )
        self.assertTrue(
            _loopback_origin_allowed("http://[::1]:8123", "[::1]:8123")
        )
        self.assertFalse(
            _loopback_origin_allowed("http://127.0.0.1:9999", "127.0.0.1:8123")
        )
        self.assertFalse(
            _loopback_origin_allowed("https://attacker.example", "127.0.0.1:8123")
        )
        self.assertFalse(_loopback_origin_allowed(None, "127.0.0.1:8123"))

    def test_hex_inspector_reports_checksums_and_encoding(self) -> None:
        result = inspect_hex_payload("313233343536373839")
        self.assertEqual(result["ascii"], "123456789")
        self.assertEqual(result["base64"], "MTIzNDU2Nzg5")
        self.assertEqual(result["checksums"]["crc32"], "0xCBF43926")
        self.assertEqual(result["checksums"]["crc16_ccitt_false"], "0x29B1")

    def test_windows_bonded_fallback_is_import_safe(self) -> None:
        original = windows_bonded.WINDOWS_WINRT_AVAILABLE
        windows_bonded.WINDOWS_WINRT_AVAILABLE = False
        coroutine = windows_bonded.audit_windows_bonded_devices([])
        try:
            coroutine.send(None)
        except StopIteration as completed:
            result = completed.value
        finally:
            coroutine.close()
            windows_bonded.WINDOWS_WINRT_AVAILABLE = original
        self.assertFalse(result["available"])
        self.assertEqual(result["devices"], [])
        self.assertEqual(build_winrt_client_kwargs(None), {})
        self.assertEqual(
            build_winrt_client_kwargs({"address_info": {"winrt_type": "RANDOM"}}),
            {"address_type": "random"},
        )
        self.assertEqual(
            build_winrt_client_kwargs({"address_info": {"winrt_type": "RANDOM"}}, uncached=True),
            {"use_cached_services": False, "address_type": "random"},
        )

    def test_default_settings_detection_and_grade_impact(self) -> None:
        self.assertEqual(detect_default_device_name("Nordic_UART_Lab", "AA:BB:CC:DD:EE:01"), "nordic")
        self.assertIsNone(detect_default_device_name("Living Room Lamp", "AA:BB:CC:DD:EE:01"))
        self.assertTrue(is_default_credential_value("1234"))
        self.assertTrue(is_default_credential_value("PIN:0000"))
        self.assertFalse(is_default_credential_value("x9K!mQ72"))

        class _FakeChar:
            def __init__(self, uuid: str, handle: int, properties: list[str], value: bytes) -> None:
                self.uuid = uuid
                self.handle = handle
                self.properties = properties
                self.descriptors = []
                self._value = value

        class _FakeService:
            def __init__(self, uuid: str, handle: int, characteristics: list[_FakeChar]) -> None:
                self.uuid = uuid
                self.handle = handle
                self.characteristics = characteristics

        class _FakeClient:
            def __init__(self) -> None:
                self.name = "Nordic_UART_Lab"
                self.mtu_size = 247
                self.is_paired = False
                self.is_encrypted = False
                self.is_authenticated = False
                self._char_pin = _FakeChar(
                    "0000fff1-0000-1000-8000-00805f9b34fb",
                    0x0021,
                    ["read", "write"],
                    b"1234",
                )
                self.services = [
                    _FakeService(
                        "0000fff0-0000-1000-8000-00805f9b34fb",
                        0x0020,
                        [self._char_pin],
                    )
                ]

            async def read_gatt_char(self, char: _FakeChar) -> bytes:
                return char._value

        report = asyncio.run(
            enumerate_and_audit_client(
                _FakeClient(),
                "F0:11:22:33:44:55",
                read_chars=True,
            )
        )

        default_findings = [
            item
            for item in report["findings"]
            if item["finding_id"] == "REAL-GATT-DEFAULT-SETTINGS"
        ]
        self.assertEqual(len(default_findings), 1)
        self.assertEqual(default_findings[0]["severity"], "HIGH")
        self.assertEqual(default_findings[0]["verification"], "VERIFIED")
        self.assertLess(report["security_grade"]["score"], 90)
        self.assertTrue(
            any("Cấu hình mặc định" in row["reason"] for row in report["security_grade"]["breakdown"])
        )

    def test_dos_probes_require_auth_and_trigger_ids_alerts(self) -> None:
        manager = GattSessionManager()
        with self.assertRaises(PermissionError):
            asyncio.run(
                manager.probe_connection_flood("AA:BB:CC:DD:EE:FF", authorized=False)
            )

        with self.assertRaises(PermissionError):
            asyncio.run(
                manager.probe_write_burst(
                    "0000fff1-0000-1000-8000-00805f9b34fb",
                    b"\x01",
                    authorized=False,
                )
            )

        class _DroppingClient:
            def __init__(self) -> None:
                self.is_connected = True
                self.writes = 0

            async def write_gatt_char(self, _uuid: str, _payload: bytes, response: bool = False) -> None:
                self.writes += 1
                if self.writes >= 3:
                    self.is_connected = False
                    raise RuntimeError("Disconnected by peripheral under write burst")

        manager.address = "F0:00:00:00:00:77"
        manager.name = "Lab Lock"
        manager._client = _DroppingClient()
        manager.connected = True
        burst_result = asyncio.run(
            manager.probe_write_burst(
                "0000fff1-0000-1000-8000-00805f9b34fb",
                b"\x01",
                count=6,
                response=False,
                authorized=True,
            )
        )
        self.assertTrue(burst_result["dropped"])
        self.assertEqual(burst_result["succeeded"], 2)
        self.assertEqual(burst_result["failed"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            monitor = RealAirWidsMonitor(
                whitelist_path=Path(tmp) / "whitelist.json",
                sessions_dir=Path(tmp) / "sessions",
            )
            alerts = monitor.ingest_host_dos_telemetry(
                event_type="connection_flood",
                address="F0:00:00:00:00:77",
                name="Lab Lock",
                attempts=10,
                succeeded=3,
                failed=7,
                dropped=True,
                window_duration_s=1.5,
            )
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].rule_id, "GATT_CONNECTION_FLOOD_DOS")
            self.assertEqual(alerts[0].severity, "CRITICAL")
            snap = monitor.get_snapshot()
            self.assertGreater(snap["att_pps"], 0.0)

            sim_dos = monitor.simulate_packet_injection(
                scenario="dos",
                address="F0:00:00:00:00:88",
                name="Lab DoS Target",
                vendor="Lab Simulator",
                rssi=-48,
                count=5,
                interval_ms=50,
            )
            self.assertTrue(sim_dos["simulation_only"])
            self.assertFalse(sim_dos["transmitted"])
            self.assertTrue(
                any(item["rule_id"] == "GATT_CONNECTION_FLOOD_DOS" for item in sim_dos["alerts"])
            )

    def test_demo_inspect_returns_preloaded_report_without_bluetooth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            orch = RealBleOrchestrator()
            orch.audit = AuditTrail(Path(tmp))
            orch.air_wids.sessions_dir = Path(tmp) / "sessions"
            demo = orch.load_demo_fixtures()
            self.assertEqual(demo["status"]["inspected"]["summary"]["services"], 2)
            self.assertEqual(demo["status"]["inspected"]["summary"]["characteristics"], 3)

            inspected = asyncio.run(orch.run_inspect("C0:11:22:33:44:55", True, True))
            self.assertEqual(inspected["address"], "C0:11:22:33:44:55")
            self.assertTrue(
                any(f["finding_id"] == "REAL-GATT-DEFAULT-SETTINGS" for f in inspected["findings"])
            )

            with self.assertRaises(RuntimeError):
                asyncio.run(orch.run_inspect("52:00:00:00:00:02", True, True))

            old_session_id = orch.audit.session_id
            reset_res = asyncio.run(orch.reset_session())
            self.assertTrue(reset_res["reset"])
            self.assertEqual(orch.session_source, "empty")
            self.assertEqual(orch.scanned_devices, [])
            self.assertEqual(orch.gatt_session.last_report, {})
            self.assertFalse(orch.air_wids.replay_mode)
            self.assertNotEqual(orch.audit.session_id, old_session_id)

            orch.session_source = "live"
            orch.scanned_devices = [{"address": "6B:60:09:DC:BB:77", "name": "Test"}]
            orch.gatt_session.connected = False
            with self.assertRaises(PermissionError):
                orch.authorize_gatt_write_scope("6B:60:09:DC:BB:77", mode="write")
            flood_scope = orch.authorize_gatt_write_scope(
                "6B:60:09:DC:BB:77", mode="connection_flood"
            )
            self.assertFalse(
                orch.consume_gatt_write_scope(
                    "6B:60:09:DC:BB:77", flood_scope["scope_token"], mode="write"
                )
            )
            flood_scope2 = orch.authorize_gatt_write_scope(
                "6B:60:09:DC:BB:77", mode="connection_flood"
            )
            self.assertTrue(
                orch.consume_gatt_write_scope(
                    "6B:60:09:DC:BB:77",
                    flood_scope2["scope_token"],
                    mode="connection_flood",
                )
            )
            orch.gatt_session.last_report = {"address": "6B:60:09:DC:BB:77"}
            orch.gatt_session.address = "6B:60:09:DC:BB:77"
            burst_scope = orch.authorize_gatt_write_scope(
                "6B:60:09:DC:BB:77", mode="write_flood"
            )
            self.assertTrue(
                orch.consume_gatt_write_scope(
                    "6B:60:09:DC:BB:77", burst_scope["scope_token"], mode="write_flood"
                )
            )

    def test_websocket_origin_validation_allows_any_loopback_port(self) -> None:
        token = "ws-secret-token"
        self.assertTrue(
            is_allowed_ws_request(
                host="127.0.0.1:8000",
                origin="http://127.0.0.1:8000",
                token=token,
                expected_token=token,
            )
        )
        self.assertTrue(
            is_allowed_ws_request(
                host="localhost:8001",
                origin="http://localhost:8001",
                token=token,
                expected_token=token,
            )
        )
        self.assertFalse(
            is_allowed_ws_request(
                host="127.0.0.1:8001",
                origin="http://127.0.0.1:8000",
                token=token,
                expected_token=token,
            )
        )
        self.assertFalse(
            is_allowed_ws_request(
                host="192.168.1.10:8000",
                origin="http://192.168.1.10:8000",
                token=token,
                expected_token=token,
            )
        )
        self.assertFalse(
            is_allowed_ws_request(
                host="127.0.0.1:8000",
                origin="http://127.0.0.1:8000",
                token="wrong",
                expected_token=token,
            )
        )

    def test_mcp_server_registers_eleven_tools_and_enforces_write_gate(self) -> None:
        tools = {tool.name for tool in asyncio.run(mcp.list_tools())}
        self.assertEqual(
            tools,
            {
                "ble_scan_devices",
                "ble_dissect_device",
                "ble_enumerate_gatt",
                "ble_read_characteristic",
                "ble_write_characteristic",
                "ble_audit_markdown_report",
                "ble_air_wids_sweep",
                "ble_compare_snapshots",
                "ble_windows_bonded_audit",
                "ble_verify_capture",
                "ble_hex_inspect",
            },
        )
        with self.assertRaises(PermissionError):
            asyncio.run(
                ble_write_characteristic(
                    address="AA:BB:CC:DD:EE:FF",
                    characteristic_uuid="00002a00-0000-1000-8000-00805f9b34fb",
                    data="TEST",
                    authorized=False,
                )
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
