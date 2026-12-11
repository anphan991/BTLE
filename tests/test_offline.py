from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from bleak.backends.scanner import AdvertisementData

from ble_core.adv_dissector import dissect_advertisement
from ble_core.audit import AuditTrail
from ble_core.exporters import format_enum_markdown, format_scan_markdown, format_scan_table
from ble_core.hex_inspector import inspect_hex_payload
from ble_core.schema import (
    SCHEMA_VERSION,
    normalize_gatt_payload,
    normalize_scan_payload,
    validate_document,
)
from ble_core.security_intel import compare_gatt_snapshots, compute_security_grade
from blue_team_wids.real_air_wids import RealAirWidsConfig, RealAirWidsMonitor
from red_team.gatt_session import GattSessionManager
from reports.generator import render_security_report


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
                details={"payload_len": 4, "payload_sha256": "abc123"},
            )
            self.assertEqual(event["source"], "live")
            self.assertEqual(trail.snapshot()["audit_event_count"], 1)
            log_path = Path(tmp) / "audit" / f"session_{trail.session_id}.jsonl"
            self.assertTrue(log_path.exists())
            line = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(line["action"], "gatt_write")
            self.assertNotIn("payload", line["details"])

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
