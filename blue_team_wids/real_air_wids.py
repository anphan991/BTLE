"""Real-time 2.4 GHz BLE Air WIDS with BadBLE/OTA Watchdog, Jitter, Dwell Time, Smart RPA & Replay."""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
import csv
from dataclasses import asdict, dataclass
from datetime import datetime
import io
import json
import math
from pathlib import Path
import time
from typing import Any
from uuid import uuid4

from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from bleak.exc import BleakBluetoothNotAvailableError

from ble_core.adv_dissector import dissect_advertisement
from ble_core.injection_simulator import SimulationScenario, build_simulated_advertisement
from ble_core.packet_capture import (
    CAPTURE_FORMAT,
    GENESIS_HASH,
    bound_dissected,
    build_capture_header,
    build_capture_packet,
    json_line,
    verify_capture_packet,
)
from ble_core.validation import (
    MAX_RECORDING_BYTES,
    MAX_RECORDING_EVENTS,
    MAX_REPLAY_EVENTS,
    MAX_RECORDED_SESSIONS,
    MAX_PACKET_HISTORY,
    MAX_WIDS_ALERTS,
    MAX_WIDS_DEVICES,
    MAX_WIDS_FINGERPRINTS,
    csv_safe_text,
    redact_evidence,
    redact_identifier,
    validate_filename,
)
from red_team.real_ble_auditor import BluetoothUnavailableError

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_WHITELIST_PATH = ROOT_DIR / "data" / "whitelist.json"
SESSIONS_DIR = ROOT_DIR / "captures" / "sessions"


@dataclass
class RealAirAlert:
    """Alert generated from live 2.4 GHz BLE air advertisements."""

    timestamp: float
    rule_id: str
    severity: str
    message: str
    details: dict[str, Any]
    alert_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RealAirWidsConfig:
    """Thresholds tuned for real-world ambient BLE environments."""

    window_seconds: float = 3.0
    total_adv_flood_threshold: int = 90
    per_mac_burst_threshold: int = 20
    proximity_rssi_threshold: int = -42
    baseline_unknown_rssi_threshold: int = -65
    badble_hid_rssi_threshold: int = -65
    ota_min_packets: int = 3
    ota_min_duration_s: float = 5.0
    tracker_min_packets: int = 5
    tracker_min_duration_s: float = 8.0
    tracker_rssi_threshold: int = -78
    name_collision_window_s: float = 15.0
    presence_gap_s: float = 15.0
    alert_cooldown_s: float = 4.0


class RealAirWidsMonitor:
    """Passive real-air BLE WIDS, behavioral profiler, privacy correlator, and .jsonl recorder."""

    def __init__(
        self,
        config: RealAirWidsConfig | None = None,
        whitelist_path: Path | None = None,
        sessions_dir: Path | None = None,
    ) -> None:
        self.config = config or RealAirWidsConfig()
        self.whitelist_path = whitelist_path or DEFAULT_WHITELIST_PATH
        self.sessions_dir = sessions_dir or SESSIONS_DIR
        self._scanner: BleakScanner | None = None
        self.running = False
        self.replay_mode = False
        self.last_error: str | None = None
        self.enforce_baseline = False

        self._adv_timestamps: deque[tuple[float, str]] = deque(maxlen=MAX_REPLAY_EVENTS)
        self._gatt_dos_timestamps: deque[tuple[float, str]] = deque(maxlen=MAX_REPLAY_EVENTS)
        self._per_mac_window: dict[str, deque[float]] = defaultdict(
            lambda: deque(maxlen=MAX_REPLAY_EVENTS)
        )
        self._name_macs: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self._devices: dict[str, dict[str, Any]] = {}
        self._rssi_history: dict[str, deque[dict[str, Any]]] = defaultdict(
            lambda: deque(maxlen=40)
        )
        self._interval_samples: dict[str, deque[float]] = defaultdict(
            lambda: deque(maxlen=25)
        )
        self._last_pkt_ts: dict[str, float] = {}
        self._presence_events: deque[dict[str, Any]] = deque(maxlen=150)

        self._tracker_first_seen: dict[str, float] = {}
        self._ota_first_seen: dict[str, float] = {}
        self._fingerprint_macs: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self._alerts: list[RealAirAlert] = []
        self._alert_sequence = 0
        self._alert_triage: dict[str, str] = {}
        self._last_fired: dict[str, float] = {}
        self._total_packets = 0
        self._packet_history: deque[dict[str, Any]] = deque(maxlen=MAX_PACKET_HISTORY)
        self._source_counts: dict[str, int] = {"live": 0, "simulation": 0, "replay": 0}
        self._raw_sections_packets = 0
        self._raw_sections_missing = 0
        self._capture_dropped_count = 0

        self._recording_path: Path | None = None
        self._recording_fh: io.TextIOWrapper | None = None
        self._recording_session_id: str | None = None
        self._recording_sequence = 0
        self._recording_last_hash = GENESIS_HASH
        self._recording_first_ts: float | None = None
        self._recording_last_ts: float | None = None
        self._recording_bytes = 0
        self._recording_limit_reached = False
        self._recorded_count = 0

        self._whitelist: dict[str, dict[str, Any]] = {}
        self._calibration: dict[str, Any] = {
            "calibrated": False,
            "baseline_pps": None,
            "peak_3s_window": None,
            "flood_threshold": self.config.total_adv_flood_threshold,
            "mac_burst_threshold": self.config.per_mac_burst_threshold,
        }
        self._load_whitelist()

    def _load_whitelist(self) -> None:
        if not self.whitelist_path.exists():
            self._whitelist = {}
            return
        try:
            data = json.loads(self.whitelist_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._whitelist = {
                    k.upper(): v for k, v in data.items() if isinstance(v, dict)
                }
        except Exception:
            self._whitelist = {}

    def _save_whitelist(self) -> None:
        self.whitelist_path.parent.mkdir(parents=True, exist_ok=True)
        self.whitelist_path.write_text(
            json.dumps(self._whitelist, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def add_to_whitelist(
        self,
        address: str,
        *,
        label: str = "",
        expected_vendor: str = "",
    ) -> dict[str, Any]:
        norm = address.strip().upper()
        seen = self._devices.get(norm) or self._devices.get(address)
        resolved_label = label.strip() or (seen["name"] if seen else norm)
        resolved_vendor = expected_vendor.strip() or (
            seen["vendor"] if seen and seen.get("vendor") != "Unknown" else ""
        )
        self._whitelist[norm] = {
            "address": norm,
            "label": resolved_label,
            "expected_vendor": resolved_vendor,
            "added_at": time.time(),
        }
        self._save_whitelist()
        for dev in self._devices.values():
            if dev["address"].upper() == norm:
                dev["whitelisted"] = True
        return self.get_whitelist_summary()

    def remove_from_whitelist(self, address: str) -> dict[str, Any]:
        norm = address.strip().upper()
        self._whitelist.pop(norm, None)
        self._save_whitelist()
        for dev in self._devices.values():
            if dev["address"].upper() == norm:
                dev["whitelisted"] = False
        return self.get_whitelist_summary()

    def set_enforce_baseline(self, enabled: bool) -> dict[str, Any]:
        self.enforce_baseline = bool(enabled)
        return self.get_whitelist_summary()

    def get_whitelist_summary(self) -> dict[str, Any]:
        return {
            "enforce_baseline": self.enforce_baseline,
            "entries": list(self._whitelist.values()),
        }

    def reset(self) -> None:
        """Clear collected metrics, devices, presence history, and alerts (keeps whitelist)."""
        self._adv_timestamps.clear()
        self._gatt_dos_timestamps.clear()
        self._per_mac_window.clear()
        self._name_macs.clear()
        self._devices.clear()
        self._rssi_history.clear()
        self._interval_samples.clear()
        self._last_pkt_ts.clear()
        self._presence_events.clear()
        self._tracker_first_seen.clear()
        self._ota_first_seen.clear()
        self._fingerprint_macs.clear()
        self._alerts.clear()
        self._alert_sequence = 0
        self._alert_triage.clear()
        self._last_fired.clear()
        self._total_packets = 0
        self._packet_history.clear()
        self._source_counts = {"live": 0, "simulation": 0, "replay": 0}
        self._raw_sections_packets = 0
        self._raw_sections_missing = 0
        self._capture_dropped_count = 0
        self.replay_mode = False
        self.last_error = None

    def set_thresholds(
        self,
        *,
        flood_threshold: int | None = None,
        mac_burst_threshold: int | None = None,
    ) -> dict[str, Any]:
        if flood_threshold is not None:
            self.config.total_adv_flood_threshold = max(10, int(flood_threshold))
        if mac_burst_threshold is not None:
            self.config.per_mac_burst_threshold = max(5, int(mac_burst_threshold))
        self._calibration["flood_threshold"] = self.config.total_adv_flood_threshold
        self._calibration["mac_burst_threshold"] = self.config.per_mac_burst_threshold
        return self._calibration

    async def calibrate_baseline(self, duration_s: float = 8.0) -> dict[str, Any]:
        """Sample ambient BLE air traffic to auto-tune flood thresholds and avoid false alerts."""
        if not self.running:
            await self.start()

        clamped = max(3.0, min(duration_s, 20.0))
        steps = max(2, int(clamped / 0.5))
        peak_window = 0
        peak_mac_window = 0
        pps_samples: list[float] = []

        for _ in range(steps):
            await asyncio.sleep(0.5)
            now = time.time()
            self._prune(now)
            win_len = len(self._adv_timestamps)
            peak_window = max(peak_window, win_len)
            pps_samples.append(win_len / max(self.config.window_seconds, 0.1))
            for dq in self._per_mac_window.values():
                peak_mac_window = max(peak_mac_window, len(dq))

        avg_pps = round(sum(pps_samples) / len(pps_samples), 2) if pps_samples else 0.0
        new_flood = max(90, int(round(peak_window * 2.2)))
        new_mac_burst = max(20, int(round(peak_mac_window * 2.5)))

        self.config.total_adv_flood_threshold = new_flood
        self.config.per_mac_burst_threshold = new_mac_burst
        self._alerts.clear()
        self._last_fired.clear()

        self._calibration = {
            "calibrated": True,
            "baseline_pps": avg_pps,
            "peak_3s_window": peak_window,
            "flood_threshold": new_flood,
            "mac_burst_threshold": new_mac_burst,
        }
        return self._calibration

    def start_recording(self, label: str = "") -> dict[str, Any]:
        """Start bounded host-layer BLE Advertisement packet capture."""
        self.stop_recording()
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        started_at = time.time()
        ts_str = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        slug = "".join(c if c.isalnum() or c in "-_" else "_" for c in label)[:24].strip("_")
        fname = f"air_{ts_str}_{slug}.jsonl" if slug else f"air_{ts_str}.jsonl"
        path = self.sessions_dir / fname
        self._recording_fh = path.open("w", encoding="utf-8")
        self._recording_path = path
        self._recording_session_id = str(uuid4())
        self._recording_sequence = 0
        self._recording_last_hash = GENESIS_HASH
        self._recording_first_ts = None
        self._recording_last_ts = None
        self._recording_bytes = 0
        self._recording_limit_reached = False
        self._recorded_count = 0
        header_line = json_line(
            build_capture_header(
                session_id=self._recording_session_id,
                started_at=started_at,
            )
        )
        self._recording_fh.write(header_line)
        self._recording_fh.flush()
        self._recording_bytes = len(header_line.encode("utf-8"))
        return self.get_recording_status()

    def stop_recording(self) -> dict[str, Any]:
        """Close the active .jsonl recording file cleanly."""
        if self._recording_fh is not None:
            try:
                self._recording_fh.flush()
                self._recording_fh.close()
            except Exception:
                pass
            self._recording_fh = None
        return self.get_recording_status()

    def get_recording_status(self) -> dict[str, Any]:
        return {
            "recording": self._recording_fh is not None,
            "file": self._recording_path.name if self._recording_path else None,
            "recorded_events": self._recorded_count,
            "packet_count": self._recorded_count,
            "capture_format": CAPTURE_FORMAT if self._recording_session_id else None,
            "session_id": self._recording_session_id,
            "bytes_written": self._recording_bytes,
            "first_packet_ts": self._recording_first_ts,
            "last_packet_ts": self._recording_last_ts,
            "last_packet_hash": (
                None if self._recording_last_hash == GENESIS_HASH else self._recording_last_hash
            ),
            "integrity_status": (
                "LIMIT_REACHED"
                if self._recording_limit_reached
                else ("CHAINED" if self._recording_session_id else "NONE")
            ),
        }

    def list_recorded_sessions(self) -> list[dict[str, Any]]:
        if not self.sessions_dir.exists():
            return []
        sessions: list[dict[str, Any]] = []
        for path in sorted(self.sessions_dir.glob("*.jsonl"), reverse=True)[:MAX_RECORDED_SESSIONS]:
            try:
                stat = path.stat()
                capture_format = "legacy_wids_jsonl"
                integrity_status = "LEGACY_UNVERIFIED"
                try:
                    with path.open("r", encoding="utf-8") as handle:
                        first_line = handle.readline().strip()
                    first_row = json.loads(first_line) if first_line else {}
                    if isinstance(first_row, dict) and first_row.get("record_type") == "capture_header":
                        capture_format = str(first_row.get("capture_format") or CAPTURE_FORMAT)
                        integrity_status = "CHAINED"
                except (OSError, json.JSONDecodeError, TypeError, ValueError):
                    integrity_status = "UNKNOWN"
                sessions.append(
                    {
                        "filename": path.name,
                        "size_bytes": stat.st_size,
                        "modified_at": datetime.fromtimestamp(stat.st_mtime).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        "capture_format": capture_format,
                        "integrity_status": integrity_status,
                    }
                )
            except Exception:
                continue
        return sessions

    async def replay_session_file(self, filename: str) -> dict[str, Any]:
        """Load a recorded .jsonl air session into WIDS for forensic analysis/replay."""
        safe_name = validate_filename(filename)
        target = self.sessions_dir / safe_name
        if not target.exists():
            raise FileNotFoundError(f"Không tìm thấy file phiên '{safe_name}'.")
        if target.stat().st_size > MAX_RECORDING_BYTES:
            raise ValueError("File replay vượt quá giới hạn 25 MB.")

        await self.stop()
        self.stop_recording()
        self.reset()
        self.replay_mode = True

        events_loaded = 0
        last_ts: float | None = None
        header: dict[str, Any] | None = None
        previous_hash = GENESIS_HASH
        integrity_verified = False
        with target.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if events_loaded >= MAX_REPLAY_EVENTS:
                    raise ValueError("File replay vượt quá giới hạn số event an toàn.")
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"File capture có JSON không hợp lệ ở dòng {line_number}.") from exc
                if not isinstance(row, dict):
                    raise ValueError(f"File capture phải chứa object ở dòng {line_number}.")
                if row.get("record_type") == "capture_header":
                    if header is not None:
                        raise ValueError("File capture chứa nhiều header.")
                    if row.get("capture_format") != CAPTURE_FORMAT:
                        raise ValueError("File capture có format không được hỗ trợ.")
                    if row.get("schema_version") != 1:
                        raise ValueError("File capture có schema version không được hỗ trợ.")
                    header = row
                    continue

                if row.get("record_type") == "packet":
                    if header is None:
                        raise ValueError("File capture thiếu header phiên.")
                    if row.get("session_id") != header.get("session_id"):
                        raise ValueError("File capture có session_id không khớp.")
                    try:
                        previous_hash = verify_capture_packet(
                            row,
                            expected_sequence=events_loaded + 1,
                            previous_hash=previous_hash,
                        )
                    except ValueError as exc:
                        raise ValueError(f"File capture không toàn vẹn tại dòng {line_number}.") from exc
                    integrity_verified = True
                else:
                    # Backward compatibility for recordings created before the
                    # packet-capture schema was introduced.
                    if header is not None:
                        raise ValueError("File capture có record legacy sau header.")
                try:
                    ts = float(row["ts"])
                    dissected = row["dissected"]
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError(f"File capture thiếu dữ liệu packet ở dòng {line_number}.") from exc
                self.ingest_dissected(dissected, timestamp=ts)
                last_ts = ts
                events_loaded += 1

        return {
            "filename": safe_name,
            "events_loaded": events_loaded,
            "capture_format": CAPTURE_FORMAT if header else "legacy_wids_jsonl",
            "integrity_verified": integrity_verified,
            "snapshot": self.get_snapshot(now=last_ts),
        }

    async def start(self) -> None:
        """Start background BleakScanner listening to real BLE advertisements."""
        if self.running:
            return
        self.replay_mode = False
        self.last_error = None
        scanner = BleakScanner(
            detection_callback=self._on_detection,
            scanning_mode="active",
        )
        try:
            await scanner.start()
        except BleakBluetoothNotAvailableError as exc:
            self.last_error = (
                "Bluetooth trên Windows đang tắt hoặc chưa sẵn sàng. Bật Bluetooth trong Windows Settings rồi thử lại."
            )
            raise BluetoothUnavailableError(self.last_error) from exc
        self._scanner = scanner
        self.running = True

    async def stop(self) -> None:
        """Stop background real-air scanning cleanly."""
        if self._scanner is not None:
            try:
                await self._scanner.stop()
            except Exception:
                pass
            self._scanner = None
        self.running = False

    def _on_detection(self, ble_dev: BLEDevice, adv: AdvertisementData) -> None:
        try:
            dissected = dissect_advertisement(ble_dev.address, ble_dev.name, adv)
        except Exception:
            return
        self.ingest_dissected(dissected)

    def _prune(self, now: float) -> None:
        cutoff = now - self.config.window_seconds
        while self._adv_timestamps and self._adv_timestamps[0][0] < cutoff:
            self._adv_timestamps.popleft()
        while self._gatt_dos_timestamps and self._gatt_dos_timestamps[0][0] < cutoff:
            self._gatt_dos_timestamps.popleft()

        stale_macs: list[str] = []
        for mac, dq in self._per_mac_window.items():
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                stale_macs.append(mac)
        for mac in stale_macs:
            del self._per_mac_window[mac]

        name_cutoff = now - self.config.name_collision_window_s
        for name in list(self._name_macs.keys()):
            mac_map = self._name_macs[name]
            for mac in [m for m, info in mac_map.items() if info["ts"] < name_cutoff]:
                del mac_map[mac]
            if not mac_map:
                del self._name_macs[name]

    def _fire_alert(
        self,
        now: float,
        dedup_key: str,
        rule_id: str,
        severity: str,
        message: str,
        details: dict[str, Any],
    ) -> RealAirAlert | None:
        prev = self._last_fired.get(dedup_key)
        if prev is not None and (now - prev) < self.config.alert_cooldown_s:
            return None
        self._last_fired[dedup_key] = now
        self._alert_sequence += 1
        alert = RealAirAlert(
            timestamp=now,
            rule_id=rule_id,
            severity=severity,
            message=message,
            details=details,
            alert_id=f"alert-{self._alert_sequence:06d}",
        )
        self._alerts.append(alert)
        if len(self._alerts) > MAX_WIDS_ALERTS:
            del self._alerts[:-MAX_WIDS_ALERTS]
            active_ids = {item.alert_id for item in self._alerts}
            self._alert_triage = {
                key: value for key, value in self._alert_triage.items() if key in active_ids
            }
        self._alert_triage.setdefault(alert.alert_id, "NEW")
        return alert

    def _compute_jitter_stats(self, address: str) -> dict[str, Any]:
        samples = list(self._interval_samples.get(address, []))
        if len(samples) < 3:
            return {
                "avg_interval_ms": None,
                "jitter_ms": None,
                "stability": "Đang thu thập",
            }
        avg = sum(samples) / len(samples)
        var = sum((x - avg) ** 2 for x in samples) / len(samples)
        std = math.sqrt(var)
        label = (
            "Ổn định (IoT cố định)"
            if std < 45.0
            else "Dao động / Burst"
        )
        return {
            "avg_interval_ms": round(avg, 1),
            "jitter_ms": round(std, 1),
            "stability": label,
        }

    def ingest_advertisement(
        self,
        *,
        address: str,
        name: str,
        rssi: int,
        vendor: str,
        is_tracker: bool = False,
        has_hid: bool = False,
        has_ota: bool = False,
        has_matter: bool = False,
        category: str = "Generic BLE",
        address_type: str = "Unknown",
        rotates: bool = False,
        fingerprint_key: str | None = None,
        privacy_score: int = 0,
        timestamp: float | None = None,
    ) -> list[RealAirAlert]:
        """Simplified ingestion entrypoint for direct ingestion or unit tests."""
        risk_tags: list[str] = []
        if is_tracker:
            risk_tags.append("TRACKER_CANDIDATE")
        if has_hid:
            risk_tags.append("HID_SURFACE")
        if has_ota:
            risk_tags.append("OTA_EXPOSED")
        if has_matter:
            risk_tags.append("MATTER_COMMISSIONING")

        dissected = {
            "address": address,
            "name": name or "<Unnamed BLE Device>",
            "rssi": rssi,
            "vendor": vendor or "Unknown",
            "tx_power": None,
            "address_info": {"address_type": address_type, "rotates": rotates},
            "ecosystem": {
                "is_tracker": is_tracker,
                "has_hid": has_hid,
                "has_ota": has_ota,
                "category": category,
                "frames": [],
                "risk_tags": risk_tags,
            },
            "proximity": {
                "proximity_zone": "Near (1 - 3m)" if rssi >= -67 else "Far (> 8m)",
                "estimated_distance_m": None,
            },
            "privacy": {
                "score": privacy_score,
                "level": "MEDIUM" if privacy_score >= 35 else "LOW",
            },
            "fingerprint_key": fingerprint_key,
        }
        return self.ingest_dissected(dissected, timestamp=timestamp)

    def simulate_packet_injection(
        self,
        *,
        scenario: SimulationScenario,
        address: str,
        name: str,
        vendor: str,
        rssi: int,
        count: int = 1,
        interval_ms: float = 100.0,
        payload_hex: str = "",
    ) -> dict[str, Any]:
        """Feed synthetic Advertisement packets into WIDS without RF transmission."""
        if not 1 <= int(count) <= 100:
            raise ValueError("Số packet mô phỏng phải nằm trong khoảng 1 đến 100.")
        if not 0.0 <= float(interval_ms) <= 1000.0:
            raise ValueError("Khoảng thời gian mô phỏng phải nằm trong khoảng 0 đến 1000 ms.")

        start_ts = time.time() - (
            (int(count) - 1) * float(interval_ms) / 1000.0
        )
        all_alerts: list[RealAirAlert] = []
        for index in range(int(count)):
            dissected = build_simulated_advertisement(
                scenario=scenario,
                address=address,
                name=name,
                vendor=vendor,
                rssi=rssi,
                payload_hex=payload_hex,
                sequence=index + 1,
            )
            packet_ts = start_ts + (index * float(interval_ms) / 1000.0)
            all_alerts.extend(self.ingest_dissected(dissected, timestamp=packet_ts))

        if scenario == "dos":
            attempts = max(int(count), 10)
            succeeded = max(1, attempts // 2)
            failed = max(2, attempts - succeeded)
            all_alerts.extend(
                self.ingest_host_dos_telemetry(
                    event_type="connection_flood",
                    address=address,
                    name=name,
                    attempts=attempts,
                    succeeded=succeeded,
                    failed=failed,
                    dropped=True,
                    window_duration_s=max(0.5, attempts * max(float(interval_ms), 20.0) / 1000.0),
                    simulation_only=True,
                    timestamp=time.time(),
                )
            )

        return {
            "mode": "LAB_SIMULATION",
            "simulation_only": True,
            "transmitted": False,
            "hardware_transmit": False,
            "scenario": scenario,
            "packets_generated": int(count),
            "interval_ms": float(interval_ms),
            "alerts": [alert.to_dict() for alert in all_alerts[-MAX_WIDS_ALERTS:]],
            "wids": self.get_snapshot(),
        }

    def ingest_host_dos_telemetry(
        self,
        *,
        event_type: str,
        address: str,
        name: str = "",
        attempts: int,
        succeeded: int,
        failed: int,
        dropped: bool = False,
        window_duration_s: float = 1.0,
        char_uuid: str | None = None,
        simulation_only: bool = False,
        timestamp: float | None = None,
    ) -> list[RealAirAlert]:
        """Record active host-side connection or GATT burst activity and raise IDS alerts."""
        now = time.time() if timestamp is None else float(timestamp)
        self._prune(now)
        display_name = (name or "").strip() or address
        bounded_attempts = max(1, min(int(attempts), 100))
        spread_s = min(max(0.05, float(window_duration_s)), max(self.config.window_seconds - 0.1, 0.5))
        step_s = spread_s / max(1, bounded_attempts)
        for i in range(bounded_attempts):
            self._gatt_dos_timestamps.append((now - spread_s + ((i + 1) * step_s), address))

        if event_type == "connection_flood":
            rule_id = "GATT_CONNECTION_FLOOD_DOS"
            severity = "CRITICAL" if (dropped or failed >= max(2, bounded_attempts // 2)) else "HIGH"
            drop_note = " - thiết bị ngắt kết nối/ngừng phản hồi" if dropped else ""
            msg = (
                f"Cảnh báo IDS Connection Flooding tới {display_name} ({address}): "
                f"{bounded_attempts} yêu cầu kết nối dồn dập (thành công {succeeded}, lỗi {failed}){drop_note}"
            )
        elif event_type == "write_flood":
            rule_id = "GATT_WRITE_FLOOD_DOS"
            severity = "CRITICAL" if dropped else "HIGH"
            drop_note = " - thiết bị bị rớt kết nối" if dropped else ""
            msg = (
                f"Cảnh báo IDS Write Burst DoS trên {display_name} ({address}): "
                f"{bounded_attempts} lệnh Write dồn dập (thành công {succeeded}, lỗi {failed}){drop_note}"
            )
        else:
            if not dropped and bounded_attempts < 15:
                return []
            rule_id = "GATT_READ_FLOOD_DOS"
            severity = "HIGH" if dropped else "MEDIUM"
            drop_note = " - thiết bị bị rớt kết nối" if dropped else ""
            msg = (
                f"Cảnh báo IDS Read Rate Spike trên {display_name} ({address}): "
                f"{bounded_attempts} lệnh Read liên tiếp{drop_note}"
            )

        self._total_packets += 1
        packet_id = self._total_packets
        synthetic_dissected = {
            "address": address,
            "name": display_name,
            "rssi": -45,
            "vendor": "Lab Simulator" if simulation_only else "Host GATT Probe",
            "tx_power": None,
            "address_info": {"address_type": "HOST_PROBE", "rotates": False},
            "raw_adv": {"adv_type": f"DOS_TELEMETRY_{event_type.upper()}", "raw_sections": []},
            "ecosystem": {
                "is_tracker": False,
                "has_hid": False,
                "has_ota": False,
                "category": "DoS / IDS Telemetry",
                "frames": [rule_id],
                "risk_tags": ["DOS_FLOOD_TEST"],
            },
            "capture_source": "lab_dos_simulator" if simulation_only else "host_gatt_probe",
            "simulation_only": simulation_only,
        }
        self._packet_history.append(
            {
                "packet_id": packet_id,
                "timestamp": now,
                "source": "simulation" if simulation_only else "live",
                "capture_source": synthetic_dissected["capture_source"],
                "simulation_only": simulation_only,
                "alert_rule_ids": [rule_id],
                "dissected": bound_dissected(synthetic_dissected),
            }
        )

        # Trigger immediate IDS feedback for distinct DoS test runs while updating alert stats.
        alert = self._fire_alert(
            now,
            f"DOS:{rule_id}:{address}:{packet_id}",
            rule_id,
            severity,
            msg,
            {
                "address": address,
                "name": display_name,
                "event_type": event_type,
                "attempts": bounded_attempts,
                "succeeded": succeeded,
                "failed": failed,
                "dropped": dropped,
                "characteristic_uuid": char_uuid,
                "packet_id": packet_id,
                "simulation_only": simulation_only,
            },
        )
        return [alert] if alert else []

    def ingest_dissected(
        self,
        dissected: dict[str, Any],
        *,
        timestamp: float | None = None,
    ) -> list[RealAirAlert]:
        """Process a dissected BLE advertisement and evaluate WIDS, Behavioral & Privacy rules."""
        now = time.time() if timestamp is None else timestamp
        self._capture_packet(dissected, now)

        runtime_source = (
            "replay"
            if self.replay_mode
            else ("simulation" if dissected.get("simulation_only") else "live")
        )
        self._source_counts[runtime_source] = self._source_counts.get(runtime_source, 0) + 1
        raw_adv = dissected.get("raw_adv") or {}
        raw_sections = raw_adv.get("raw_sections") if isinstance(raw_adv, dict) else None
        if isinstance(raw_sections, list) and raw_sections:
            self._raw_sections_packets += 1
        else:
            self._raw_sections_missing += 1

        address = str(dissected["address"])
        norm_addr = address.upper()
        raw_name = str(dissected.get("name", "")).strip()
        is_unnamed = raw_name in ("", "<Unnamed>", "<Unnamed BLE Device>")
        rssi = int(dissected["rssi"])
        vendor = str(dissected.get("vendor", "Unknown"))
        eco = dissected.get("ecosystem") or {}
        risk_tags = set(eco.get("risk_tags") or [])
        is_tracker = bool(eco.get("is_tracker", False))
        has_hid = bool(eco.get("has_hid", False)) or ("HID_SURFACE" in risk_tags)
        has_ota_or_matter = (
            bool(eco.get("has_ota", False))
            or ("OTA_EXPOSED" in risk_tags)
            or ("MATTER_COMMISSIONING" in risk_tags)
        )
        addr_info = dissected.get("address_info") or {}
        wl_entry = self._whitelist.get(norm_addr)
        is_whitelisted = wl_entry is not None

        self._total_packets += 1
        packet_id = self._total_packets
        self._prune(now)

        # Interval & Jitter calculation
        prev_pkt = self._last_pkt_ts.get(address)
        if prev_pkt is not None:
            dt_ms = (now - prev_pkt) * 1000.0
            if 15.0 <= dt_ms <= 10000.0:
                self._interval_samples[address].append(dt_ms)
        self._last_pkt_ts[address] = now
        jitter_info = self._compute_jitter_stats(address)

        self._adv_timestamps.append((now, address))
        self._per_mac_window[address].append(now)
        self._rssi_history[address].append({"t": round(now, 2), "rssi": rssi})

        entry = self._devices.get(address)
        if entry is None and len(self._devices) >= MAX_WIDS_DEVICES:
            oldest_address = min(
                self._devices,
                key=lambda item: self._devices[item].get("last_seen", 0),
            )
            self._devices.pop(oldest_address, None)
            self._rssi_history.pop(oldest_address, None)
            self._interval_samples.pop(oldest_address, None)
            self._last_pkt_ts.pop(oldest_address, None)
            self._per_mac_window.pop(oldest_address, None)
            self._tracker_first_seen.pop(oldest_address, None)
            self._ota_first_seen.pop(oldest_address, None)
            self._last_fired.pop(oldest_address, None)
        display_name = (
            raw_name
            if not is_unnamed
            else (entry["name"] if entry else "<Unnamed BLE Device>")
        )
        merged_vendor = (
            vendor if vendor != "Unknown" or not entry else entry["vendor"]
        )
        adv_count = (entry["adv_count"] + 1) if entry else 1

        # Dwell Time & Presence Session Tracking
        if entry is None:
            first_seen = now
            active_start = now
            accumulated_dwell = 0.0
            sessions_count = 1
            if not is_unnamed or rssi >= -65:
                self._presence_events.appendleft(
                    {
                        "timestamp": now,
                        "event": "APPEARED",
                        "address": address,
                        "name": display_name,
                        "vendor": merged_vendor,
                        "rssi": rssi,
                    }
                )
        else:
            first_seen = entry["first_seen"]
            gap = now - entry["last_seen"]
            if gap > self.config.presence_gap_s:
                accumulated_dwell = entry["accumulated_dwell_s"] + max(
                    0.0, entry["last_seen"] - entry["active_session_start"]
                )
                active_start = now
                sessions_count = entry["sessions_count"] + 1
                self._presence_events.appendleft(
                    {
                        "timestamp": now,
                        "event": "REAPPEARED",
                        "address": address,
                        "name": display_name,
                        "vendor": merged_vendor,
                        "rssi": rssi,
                        "gap_s": round(gap, 1),
                    }
                )
            else:
                accumulated_dwell = entry["accumulated_dwell_s"]
                active_start = entry["active_session_start"]
                sessions_count = entry["sessions_count"]

        dwell_seconds = round(accumulated_dwell + max(0.0, now - active_start), 1)
        merged_hid = has_hid or (entry.get("has_hid", False) if entry else False)
        merged_ota = has_ota_or_matter or (entry.get("has_ota", False) if entry else False)
        merged_tracker = is_tracker or (entry.get("is_tracker", False) if entry else False)

        self._devices[address] = {
            "address": address,
            "name": display_name,
            "vendor": merged_vendor,
            "rssi": rssi,
            "tx_power": dissected.get("tx_power"),
            "adv_count": adv_count,
            "first_seen": first_seen,
            "last_seen": now,
            "active_session_start": active_start,
            "accumulated_dwell_s": accumulated_dwell,
            "dwell_seconds": dwell_seconds,
            "sessions_count": sessions_count,
            "whitelisted": is_whitelisted,
            "category": eco.get("category", "Generic BLE"),
            "is_tracker": merged_tracker,
            "has_hid": merged_hid,
            "has_ota": merged_ota,
            "frames": eco.get("frames", []) or (entry.get("frames", []) if entry else []),
            "risk_tags": list(risk_tags),
            "address_type": addr_info.get("address_type", "Unknown"),
            "rotates": bool(addr_info.get("rotates", False)),
            "proximity_zone": (dissected.get("proximity") or {}).get("proximity_zone", "-"),
            "estimated_distance_m": (dissected.get("proximity") or {}).get("estimated_distance_m"),
            "privacy_score": (dissected.get("privacy") or {}).get("score", 0),
            "privacy_level": (dissected.get("privacy") or {}).get("level", "LOW"),
            "source": runtime_source,
            "simulation_only": bool(dissected.get("simulation_only", False)),
            **jitter_info,
        }

        fp_key = dissected.get("fingerprint_key")
        if fp_key:
            if fp_key not in self._fingerprint_macs and len(self._fingerprint_macs) >= MAX_WIDS_FINGERPRINTS:
                fp_key = None
        if fp_key:
            prev_fp = self._fingerprint_macs[fp_key].get(address)
            if prev_fp is not None or len(self._fingerprint_macs[fp_key]) < MAX_WIDS_DEVICES:
                self._fingerprint_macs[fp_key][address] = {
                    "address": address,
                    "name": display_name,
                    "vendor": merged_vendor,
                    "address_type": addr_info.get("address_type", "Unknown"),
                    "rotates": bool(addr_info.get("rotates", False)),
                    "first_seen": prev_fp["first_seen"] if prev_fp else now,
                    "last_seen": now,
                    "last_rssi": rssi,
                }

        fired: list[RealAirAlert] = []

        # Rule 1: Excessive total ambient BLE advertisement flood.
        if len(self._adv_timestamps) > self.config.total_adv_flood_threshold:
            alert = self._fire_alert(
                now,
                "REAL_ADV_FLOOD",
                "REAL_ADV_FLOOD_BURST",
                "HIGH",
                f"Lưu lượng quảng bá BLE tăng đột biến: {len(self._adv_timestamps)} gói / {self.config.window_seconds:.0f}s",
                {"adv_count_window": len(self._adv_timestamps)},
            )
            if alert:
                fired.append(alert)

        # Rule 2: Single MAC transmitting advertisements at abnormally high burst rate.
        mac_rate = len(self._per_mac_window[address])
        if mac_rate > self.config.per_mac_burst_threshold:
            alert = self._fire_alert(
                now,
                f"MAC_BURST:{address}",
                "DEVICE_BEACON_RATE_SPIKE",
                "MEDIUM",
                f"Thiết bị {display_name} ({address}) bắn dồn dập {mac_rate} gói trong {self.config.window_seconds:.0f}s",
                {"address": address, "name": display_name, "vendor": merged_vendor, "count_window": mac_rate},
            )
            if alert:
                fired.append(alert)

        # Rule 3: Same explicit Local Name advertised by multiple distinct MAC addresses.
        if not is_unnamed:
            if raw_name in self._name_macs or len(self._name_macs) < MAX_WIDS_DEVICES:
                self._name_macs[raw_name][address] = {"ts": now, "vendor": merged_vendor}
            if raw_name in self._name_macs and len(self._name_macs[raw_name]) >= 2:
                distinct_macs = sorted(self._name_macs[raw_name].keys())
                distinct_vendors = sorted(
                    {
                        v["vendor"]
                        for v in self._name_macs[raw_name].values()
                        if v["vendor"] != "Unknown"
                    }
                )
                vendor_mismatch = len(distinct_vendors) >= 2
                severity = "CRITICAL" if vendor_mismatch else "HIGH"
                msg = (
                    f"Cảnh báo Evil Twin lệch hãng: Tên '{raw_name}' phát từ {len(distinct_macs)} MAC thuộc {distinct_vendors}"
                    if vendor_mismatch
                    else f"Trùng tên thiết bị (Name Collision): '{raw_name}' phát từ {len(distinct_macs)} MAC khác nhau"
                )
                alert = self._fire_alert(
                    now,
                    f"DUP_NAME:{raw_name}",
                    "DUPLICATE_NAME_COLLISION",
                    severity,
                    msg,
                    {
                        "address": address,
                        "name": raw_name,
                        "macs": distinct_macs,
                        "vendors": distinct_vendors,
                        "vendor_mismatch": vendor_mismatch,
                    },
                )
                if alert:
                    fired.append(alert)

        # Rule 4: Whitelisted device vendor mismatch or unknown baseline violation.
        if is_whitelisted and wl_entry:
            expected_v = str(wl_entry.get("expected_vendor", "")).strip()
            if expected_v and merged_vendor != "Unknown" and expected_v != merged_vendor:
                alert = self._fire_alert(
                    now,
                    f"WL_VENDOR:{norm_addr}",
                    "WHITELIST_VENDOR_MISMATCH",
                    "HIGH",
                    f"MAC trong Whitelist {address} bị đổi Vendor từ '{expected_v}' sang '{merged_vendor}'",
                    {"address": address, "expected_vendor": expected_v, "observed_vendor": merged_vendor},
                )
                if alert:
                    fired.append(alert)
        elif (
            self.enforce_baseline
            and rssi >= self.config.baseline_unknown_rssi_threshold
        ):
            sev = "HIGH" if rssi >= -50 else "MEDIUM"
            alert = self._fire_alert(
                now,
                f"BASELINE_UNKNOWN:{norm_addr}",
                "BASELINE_UNAUTHORIZED_DEVICE",
                sev,
                f"Thiết bị lạ ngoài Whitelist ở gần: {display_name} ({address}) tại {rssi} dBm",
                {"address": address, "name": display_name, "vendor": merged_vendor, "rssi": rssi},
            )
            if alert:
                fired.append(alert)

        # Rule 4b: A non-whitelisted MAC advertises the trusted label of a
        # different whitelisted device. This is a stronger spoofing indicator
        # than a generic duplicate name because the attacker is targeting one
        # specific device the analyst already marked as trusted.
        if not is_whitelisted and not is_unnamed:
            trusted_labels = {
                str(item.get("label", "")).strip().lower(): str(
                    item.get("address", "")
                ).upper()
                for item in self._whitelist.values()
                if str(item.get("label", "")).strip()
            }
            expected_address = trusted_labels.get(raw_name.lower())
            if expected_address and expected_address != norm_addr:
                alert = self._fire_alert(
                    now,
                    f"WL_NAME:{raw_name.lower()}:{norm_addr}",
                    "WHITELIST_NAME_IMPERSONATION",
                    "HIGH",
                    f"MAC lạ {address} đang mạo danh tên thiết bị tin cậy '{raw_name}' của {expected_address}",
                    {
                        "address": address,
                        "name": raw_name,
                        "vendor": merged_vendor,
                        "expected_address": expected_address,
                        "rssi": rssi,
                    },
                )
                if alert:
                    fired.append(alert)

        # Rule 5: Non-whitelisted Tracker persistence (Anti-Stalking detection).
        if merged_tracker and not is_whitelisted:
            t_first = self._tracker_first_seen.setdefault(address, now)
            duration_s = now - t_first
            if (
                adv_count >= self.config.tracker_min_packets
                and duration_s >= self.config.tracker_min_duration_s
                and rssi >= self.config.tracker_rssi_threshold
            ):
                alert = self._fire_alert(
                    now,
                    f"TRACKER:{address}",
                    "ROGUE_TRACKER_PERSISTENCE",
                    "HIGH",
                    f"Tracker lạ ({merged_vendor}) {address} bám liên tục {duration_s:.0f}s tại {rssi} dBm",
                    {
                        "address": address,
                        "name": display_name,
                        "vendor": merged_vendor,
                        "frames": self._devices[address]["frames"],
                        "duration_s": round(duration_s, 1),
                        "rssi": rssi,
                    },
                )
                if alert:
                    fired.append(alert)

        # Rule 6: BadBLE HID over GATT Watchdog (close unknown HID keyboard/mouse).
        if merged_hid and not is_whitelisted and rssi >= self.config.badble_hid_rssi_threshold:
            alert = self._fire_alert(
                now,
                f"BADBLE_HID:{address}",
                "BADBLE_HID_WATCHDOG",
                "HIGH",
                f"Cảnh báo BadBLE HID: Thiết bị {display_name} ({address}) phát dịch vụ Bàn phím/Chuột (0x1812) ở gần ({rssi} dBm)",
                {"address": address, "name": display_name, "vendor": merged_vendor, "rssi": rssi},
            )
            if alert:
                fired.append(alert)

        # Rule 7: Persistent Open-OTA / Matter Commissioning Watchdog.
        if merged_ota and not is_whitelisted:
            o_first = self._ota_first_seen.setdefault(address, now)
            o_dur = now - o_first
            if adv_count >= self.config.ota_min_packets and o_dur >= self.config.ota_min_duration_s:
                alert = self._fire_alert(
                    now,
                    f"OPEN_OTA:{address}",
                    "OPEN_OTA_OR_COMMISSIONING_EXPOSURE",
                    "MEDIUM",
                    f"Cổng OTA/Commissioning đang mở công khai: {display_name} ({address}) trong {o_dur:.0f}s ({rssi} dBm)",
                    {"address": address, "name": display_name, "vendor": merged_vendor, "rssi": rssi},
                )
                if alert:
                    fired.append(alert)

        # Rule 8: Very strong close-proximity BLE signal from non-whitelisted device.
        if not is_whitelisted and rssi >= self.config.proximity_rssi_threshold:
            alert = self._fire_alert(
                now,
                f"PROX:{address}",
                "PROXIMITY_HIGH_RSSI_ALERT",
                "LOW",
                f"Bộ phát BLE ở rất sát laptop: {display_name} ({address}) tại {rssi} dBm",
                {"address": address, "name": display_name, "vendor": merged_vendor, "rssi": rssi},
            )
            if alert:
                fired.append(alert)

        self._packet_history.append(
            {
                "packet_id": packet_id,
                "timestamp": now,
                "source": runtime_source,
                "capture_source": dissected.get("capture_source", "live_adapter"),
                "simulation_only": bool(dissected.get("simulation_only", False)),
                "alert_rule_ids": [alert.rule_id for alert in fired],
                "dissected": bound_dissected(dissected),
            }
        )
        for alert in fired:
            alert.details.setdefault("packet_id", packet_id)
        return fired

    def _capture_packet(self, dissected: dict[str, Any], timestamp: float) -> None:
        """Append one chained packet record without interrupting live WIDS processing."""
        if self._recording_fh is None or self._recording_session_id is None:
            return
        try:
            record = build_capture_packet(
                session_id=self._recording_session_id,
                sequence=self._recording_sequence + 1,
                timestamp=timestamp,
                dissected=dissected,
                previous_hash=self._recording_last_hash,
            )
            line = json_line(record)
            line_size = len(line.encode("utf-8"))
            if (
                self._recorded_count >= MAX_RECORDING_EVENTS
                or self._recording_bytes + line_size > MAX_RECORDING_BYTES
            ):
                self.last_error = "Packet capture đạt giới hạn an toàn và đã tự dừng."
                self._recording_limit_reached = True
                self._capture_dropped_count += 1
                self.stop_recording()
                return
            self._recording_fh.write(line)
            self._recording_fh.flush()
            self._recording_bytes += line_size
            self._recorded_count += 1
            self._recording_sequence += 1
            self._recording_last_hash = record["packet_hash"]
            if self._recording_first_ts is None:
                self._recording_first_ts = timestamp
            self._recording_last_ts = timestamp
        except Exception:
            self.last_error = "Không thể ghi packet capture; WIDS vẫn tiếp tục giám sát."
            self._capture_dropped_count += 1

    def get_packet_history(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return compact recent packet rows for the WIDS UI."""
        bounded_limit = max(1, min(int(limit), MAX_PACKET_HISTORY))
        rows: list[dict[str, Any]] = []
        for item in list(self._packet_history)[-bounded_limit:][::-1]:
            dissected = item["dissected"]
            raw_adv = dissected.get("raw_adv") or {}
            rows.append(
                {
                    "packet_id": item["packet_id"],
                    "timestamp": item["timestamp"],
                    "source": item["source"],
                    "capture_source": item["capture_source"],
                    "simulation_only": item["simulation_only"],
                    "address": dissected.get("address"),
                    "name": dissected.get("name"),
                    "vendor": dissected.get("vendor"),
                    "rssi": dissected.get("rssi"),
                    "raw_sections_available": bool(raw_adv.get("raw_sections")),
                    "raw_section_count": len(raw_adv.get("raw_sections") or []),
                    "alert_rule_ids": item["alert_rule_ids"],
                }
            )
        return rows

    def get_packet_detail(self, packet_id: int) -> dict[str, Any]:
        """Return one bounded packet dissection for the local inspector."""
        for item in self._packet_history:
            if item["packet_id"] == int(packet_id):
                return dict(item)
        raise KeyError(packet_id)

    def triage_alert(self, alert_id: str, status: str) -> dict[str, Any]:
        """Update a local analyst triage state for one WIDS alert."""
        allowed = {"NEW", "REVIEWED", "SUPPRESSED", "TRUSTED"}
        if status not in allowed:
            raise ValueError("Trạng thái triage không được hỗ trợ.")
        for alert in self._alerts:
            if alert.alert_id == alert_id:
                self._alert_triage[alert_id] = status
                result = alert.to_dict()
                result["triage_status"] = status
                return result
        raise KeyError(alert_id)

    def get_alert_statistics(self) -> dict[str, Any]:
        """Summarize alerts by severity, rule and analyst triage state."""
        by_severity = {severity: 0 for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        by_rule: dict[str, int] = {}
        by_triage = {status: 0 for status in ("NEW", "REVIEWED", "SUPPRESSED", "TRUSTED")}
        for alert in self._alerts:
            by_severity[alert.severity] = by_severity.get(alert.severity, 0) + 1
            by_rule[alert.rule_id] = by_rule.get(alert.rule_id, 0) + 1
            status = self._alert_triage.get(alert.alert_id, "NEW")
            by_triage[status] = by_triage.get(status, 0) + 1
        return {
            "total": len(self._alerts),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items(), key=lambda item: item[1], reverse=True)),
            "by_triage": by_triage,
        }

    def export_recording_text(self, *, privacy_safe: bool = True) -> str:
        """Return the latest capture as bounded JSONL, optionally redacted for sharing."""
        if self._recording_fh is not None:
            try:
                self._recording_fh.flush()
            except Exception:
                pass
        if self._recording_path is None or not self._recording_path.exists():
            return ""
        output: list[str] = []
        total_bytes = 0
        try:
            with self._recording_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if privacy_safe:
                        row = redact_evidence(row)
                    rendered = json_line(row)
                    rendered_size = len(rendered.encode("utf-8"))
                    if total_bytes + rendered_size > MAX_RECORDING_BYTES:
                        break
                    output.append(rendered)
                    total_bytes += rendered_size
        except OSError:
            return ""
        return "".join(output)

    def get_privacy_groups(self) -> list[dict[str, Any]]:
        """Return correlated MAC groups distinguishing handover rotation vs shared profile."""
        groups: list[dict[str, Any]] = []
        for fp_key, mac_map in self._fingerprint_macs.items():
            if len(mac_map) < 2:
                continue
            members = sorted(mac_map.values(), key=lambda m: m["first_seen"])
            handover_match = False
            for idx in range(len(members) - 1):
                prev_m = members[idx]
                next_m = members[idx + 1]
                gap_s = next_m["first_seen"] - prev_m["last_seen"]
                rssi_diff = abs(prev_m["last_rssi"] - next_m["last_rssi"])
                # A handover needs the two MACs to appear close in time. A
                # negative overlap larger than the scan granularity means the
                # previous MAC was still advertising long after the next one
                # appeared, which is simultaneous presence, not a handover.
                if -3.0 <= gap_s <= 120.0 and rssi_diff <= 10:
                    handover_match = True
                    break

            corr_type = (
                "LIKELY_SAME_PHYSICAL_DEVICE"
                if handover_match
                else "SAME_ECOSYSTEM_PROFILE"
            )
            corr_label = (
                "Khả năng cao cùng thiết bị xoay MAC"
                if handover_match
                else "Cùng loại dịch vụ/hãng"
            )
            groups.append(
                {
                    "fingerprint_key": fp_key,
                    "vendor": members[0]["vendor"],
                    "mac_count": len(members),
                    "macs": [m["address"] for m in members],
                    "names": sorted({m["name"] for m in members}),
                    "has_rotating_mac": any(m["rotates"] for m in members),
                    "correlation_type": corr_type,
                    "correlation_label": corr_label,
                }
            )
        groups.sort(
            key=lambda g: (
                1 if g["correlation_type"] == "LIKELY_SAME_PHYSICAL_DEVICE" else 0,
                g["mac_count"],
            ),
            reverse=True,
        )
        return groups

    def get_snapshot(
        self,
        now: float | None = None,
        watch_address: str | None = None,
    ) -> dict[str, Any]:
        """Return live real-air metrics, radar devices, presence timeline, privacy groups, and alerts."""
        ts = time.time() if now is None else now
        self._prune(ts)
        win = max(self.config.window_seconds, 0.1)
        adv_pps = round(len(self._adv_timestamps) / win, 2)
        att_pps = round(len(self._gatt_dos_timestamps) / win, 2)
        recent_devices = sorted(
            self._devices.values(),
            key=lambda d: (d["last_seen"], d["rssi"]),
            reverse=True,
        )[:120]

        watched_history: list[dict[str, Any]] = []
        if watch_address:
            dq = self._rssi_history.get(watch_address)
            if dq is None:
                for addr, hist in self._rssi_history.items():
                    if addr.upper() == watch_address.upper():
                        dq = hist
                        break
            if dq is not None:
                watched_history = list(dq)

        return {
            "running": self.running,
            "replay_mode": self.replay_mode,
            "last_error": self.last_error,
            "adv_pps": adv_pps,
            "att_pps": att_pps,
            "unique_macs_window": len(self._per_mac_window),
            "total_devices_seen": len(self._devices),
            "total_packets": self._total_packets,
            "source_counts": dict(self._source_counts),
            "capture_quality": {
                "total_packets": self._total_packets,
                "raw_sections_packets": self._raw_sections_packets,
                "raw_sections_missing": self._raw_sections_missing,
                "raw_sections_coverage_pct": round(
                    (self._raw_sections_packets / self._total_packets) * 100, 1
                )
                if self._total_packets
                else 0.0,
                "capture_dropped_count": self._capture_dropped_count,
                "packet_history_limit": MAX_PACKET_HISTORY,
            },
            "alert_count": len(self._alerts),
            "alert_stats": self.get_alert_statistics(),
            "calibration": dict(self._calibration),
            "recording": self.get_recording_status(),
            "whitelist": self.get_whitelist_summary(),
            "privacy_groups": self.get_privacy_groups(),
            "presence_events": list(self._presence_events)[:40],
            "watched_address": watch_address,
            "watched_rssi_history": watched_history,
            "devices": recent_devices,
            "alerts": [
                {
                    **a.to_dict(),
                    "triage_status": self._alert_triage.get(a.alert_id, "NEW"),
                }
                for a in reversed(self._alerts[-50:])
            ],
            "packet_history": self.get_packet_history(),
        }

    def export_devices_csv(self, *, privacy_safe: bool = False) -> str:
        """Export observed real-air devices including dwell time and jitter stats as CSV."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "address",
                "name",
                "vendor",
                "address_type",
                "category",
                "rssi_dbm",
                "tx_power_dbm",
                "estimated_distance_m",
                "privacy_score",
                "whitelisted",
                "adv_count",
                "avg_interval_ms",
                "jitter_ms",
                "dwell_seconds",
                "sessions_count",
                "frames",
            ]
        )
        for dev in sorted(self._devices.values(), key=lambda d: d["rssi"], reverse=True):
            writer.writerow(
                [
                    csv_safe_text(redact_identifier(dev["address"]) if privacy_safe else dev["address"]),
                    csv_safe_text(redact_identifier(dev["name"]) if privacy_safe else dev["name"]),
                    csv_safe_text(redact_identifier(dev["vendor"]) if privacy_safe else dev["vendor"]),
                    csv_safe_text(dev["address_type"]),
                    csv_safe_text(dev["category"]),
                    dev["rssi"],
                    dev["tx_power"] if dev["tx_power"] is not None else "",
                    dev["estimated_distance_m"] if dev["estimated_distance_m"] is not None else "",
                    dev["privacy_score"],
                    dev["whitelisted"],
                    dev["adv_count"],
                    dev.get("avg_interval_ms") if dev.get("avg_interval_ms") is not None else "",
                    dev.get("jitter_ms") if dev.get("jitter_ms") is not None else "",
                    dev.get("dwell_seconds", 0),
                    dev.get("sessions_count", 1),
                    csv_safe_text("; ".join(dev.get("frames", []))),
                ]
            )
        return buf.getvalue()
