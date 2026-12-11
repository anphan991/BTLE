"""FastAPI backend for the Vietnamese Laptop-Only BTLE Auditor, Dissector, Air WIDS - Forensics."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import csv
import hashlib
import io
import json
from pathlib import Path
import time
from typing import Any, Literal
from zipfile import ZIP_DEFLATED, ZipFile

from bleak.backends.device import BLEDevice
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ble_core.audit import AuditTrail
from ble_core.exporters import format_enum_markdown, format_scan_markdown
from ble_core.hex_inspector import inspect_hex_payload
from ble_core.security_intel import (
    compare_gatt_snapshots,
    get_protocol_explanation,
    list_gatt_snapshots,
    load_gatt_snapshot,
    save_gatt_snapshot,
)
from ble_core.schema import (
    normalize_gatt_payload,
    normalize_scan_payload,
    with_document_metadata,
)
from ble_core.windows_bonded import audit_windows_bonded_devices
from blue_team_wids.real_air_wids import RealAirWidsMonitor
from red_team.gatt_session import GattSessionManager
from red_team.real_ble_auditor import (
    BluetoothUnavailableError,
    parse_write_payload,
    scan_real_ble_devices_with_cache,
)
from reports.generator import render_security_report, save_security_report

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
FIXTURES_DIR = BASE_DIR.parent / "fixtures"


class ScanRequest(BaseModel):
    duration: float = 4.0
    scanning_mode: Literal["active", "passive"] = "active"


class InspectRequest(BaseModel):
    address: str
    read_chars: bool = True
    keep_connected: bool = True


class CharActionRequest(BaseModel):
    uuid: str


class CharWriteRequest(BaseModel):
    uuid: str
    data: str
    encoding: Literal["utf8", "hex"] = "utf8"
    response: bool = True
    authorized: bool = False


class RateLimitRequest(BaseModel):
    uuid: str
    count: int = 15


class SnapshotSaveRequest(BaseModel):
    label: str = ""


class SnapshotDiffRequest(BaseModel):
    before_id: str
    after_id: str


class HexInspectRequest(BaseModel):
    hex: str


class WatchRequest(BaseModel):
    address: str | None = None


class WhitelistAddRequest(BaseModel):
    address: str
    label: str = ""
    expected_vendor: str = ""


class WhitelistRemoveRequest(BaseModel):
    address: str


class BaselineModeRequest(BaseModel):
    enforce_baseline: bool


class CalibrateRequest(BaseModel):
    duration: float = 8.0


class ThresholdsRequest(BaseModel):
    flood_threshold: int | None = None
    mac_burst_threshold: int | None = None


class RecordStartRequest(BaseModel):
    label: str = ""


class ReplayRequest(BaseModel):
    filename: str


class ImportJsonRequest(BaseModel):
    payload: dict[str, Any]


class RealBleOrchestrator:
    """Coordinates built-in Laptop BLE scanning, interactive GATT sessions, and Air WIDS."""

    def __init__(self) -> None:
        self.gatt_session = GattSessionManager()
        self.air_wids = RealAirWidsMonitor()

        self._scan_lock = asyncio.Lock()
        self.scanned_devices: list[dict[str, Any]] = []
        self._ble_device_cache: dict[str, BLEDevice] = {}
        self.watched_address: str | None = None
        self.session_source = "empty"
        self.audit = AuditTrail()
        self.last_scan: dict[str, Any] = {
            "status": "never",
            "duration_s": None,
            "device_count": 0,
            "connectable_count": 0,
            "started_at": None,
            "completed_at": None,
            "error": None,
        }

    async def stop(self) -> None:
        self.air_wids.stop_recording()
        await self.air_wids.stop()
        await self.gatt_session.disconnect()

    async def run_scan(
        self, duration: float, scanning_mode: Literal["active", "passive"]
    ) -> dict[str, Any]:
        async with self._scan_lock:
            started = time.perf_counter()
            started_at = time.time()
            bounded_duration = max(1.0, min(duration, 15.0))
            self.last_scan = {
                **self.last_scan,
                "status": "scanning",
                "duration_s": bounded_duration,
                "started_at": started_at,
                "completed_at": None,
                "error": None,
            }
            try:
                devices, cache = await asyncio.wait_for(
                    scan_real_ble_devices_with_cache(
                        duration_s=bounded_duration,
                        scanning_mode=scanning_mode,
                    ),
                    timeout=bounded_duration + 8.0,
                )
            except asyncio.TimeoutError as exc:
                message = "BLE scan vượt quá thời gian chờ. Hãy kiểm tra adapter và thử lại."
                self.last_scan = {
                    **self.last_scan,
                    "status": "timeout",
                    "completed_at": time.time(),
                    "error": message,
                }
                raise BluetoothUnavailableError(message) from exc
            except Exception as exc:
                self.last_scan = {
                    **self.last_scan,
                    "status": "error",
                    "completed_at": time.time(),
                    "error": str(exc),
                }
                raise
            self.scanned_devices = devices
            self._ble_device_cache = cache
            self.session_source = "live"
            self.audit.set_source(self.session_source)
            connectable_count = sum(
                1 for d in devices if (d.get("raw_adv") or {}).get("is_connectable") is True
            )
            self.last_scan = {
                **self.last_scan,
                "status": "success",
                "duration_s": round(time.perf_counter() - started, 3),
                "completed_at": time.time(),
                "device_count": len(devices),
                "connectable_count": connectable_count,
            }
            return {
                "devices": devices,
                "count": len(devices),
                "connectable_count": connectable_count,
            }

    def find_scanned_device(self, address: str) -> dict[str, Any] | None:
        norm = address.upper()
        for dev in self.scanned_devices:
            if str(dev.get("address", "")).upper() == norm:
                return dev
        return None

    async def run_inspect(
        self, address: str, read_chars: bool, keep_connected: bool
    ) -> dict[str, Any]:
        adv_info = self.find_scanned_device(address)
        cached_dev = self._ble_device_cache.get(address.upper())
        report = await self.gatt_session.connect_and_inspect(
            address,
            read_chars=read_chars,
            keep_connected=keep_connected,
            ble_device=cached_dev,
            adv_info=adv_info,
        )
        report["gatt_session"] = self.gatt_session.get_state()
        return report

    def import_cli_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Import scan or enum JSON exported by scripts/real_ble_cli.py into Web UI state."""
        imported_kind: list[str] = []
        if isinstance(payload.get("devices"), list) or isinstance(payload.get("scanned_devices"), list):
            scan_document = normalize_scan_payload(payload, source="import")
            self.scanned_devices = scan_document["devices"]
            self.session_source = "import"
            self.audit.set_source(self.session_source)
            imported_kind.append(f"scan ({len(self.scanned_devices)} devices)")

        if isinstance(payload.get("gatt_tree"), list) or isinstance(payload.get("inspected_gatt"), dict):
            self.gatt_session.last_report = normalize_gatt_payload(payload, source="import")
            imported_kind.append("gatt_enum")

        if not imported_kind:
            raise ValueError(
                "File JSON không chứa 'devices' (scan) hoặc 'gatt_tree' (enum) hợp lệ."
            )
        return {"imported": imported_kind, "status": self.get_status()}

    def load_demo_fixtures(self) -> dict[str, Any]:
        """Load a deterministic end-to-end demo without touching the Bluetooth adapter."""
        scan_path = FIXTURES_DIR / "scan" / "scan_sample.json"
        gatt_path = FIXTURES_DIR / "gatt" / "gatt_sample.json"
        if not scan_path.exists() or not gatt_path.exists():
            raise FileNotFoundError("Không tìm thấy fixture demo trong thư mục fixtures.")

        self.air_wids.reset()
        self.import_cli_json(json.loads(scan_path.read_text(encoding="utf-8")))
        self.import_cli_json(json.loads(gatt_path.read_text(encoding="utf-8")))
        self.session_source = "demo"
        self.audit.set_source(self.session_source)

        # Synthetic events make the WIDS tab useful in a presentation without live radio.
        for timestamp in (1000.0, 1000.2, 1000.4):
            self.air_wids.ingest_advertisement(
                address="12:34:56:78:9A:BC",
                name="Demo Keyboard",
                rssi=-50,
                vendor="Unknown",
                has_hid=True,
                timestamp=timestamp,
            )
        for timestamp in (1001.0, 1003.5, 1006.5):
            self.air_wids.ingest_advertisement(
                address="DE:AD:00:00:00:01",
                name="Demo OTA Sensor",
                rssi=-58,
                vendor="Nordic Semiconductor",
                has_ota=True,
                timestamp=timestamp,
            )
        return {"demo": True, "status": self.get_status()}

    def get_status(self) -> dict[str, Any]:
        return {
            "hardware": {
                "mode": "LAPTOP_BUILTIN_BLUETOOTH",
                "backend": "Windows WinRT / Bleak",
                "adapter_state": "WIDS_RUNNING" if self.air_wids.running else "IDLE",
                "last_scan": dict(self.last_scan),
                "gatt_connected": self.gatt_session.get_state()["connected"],
                "wids_error": self.air_wids.last_error,
            },
            "devices": self.scanned_devices,
            "inspected": self.gatt_session.last_report,
            "gatt_session": self.gatt_session.get_state(),
            "snapshots": list_gatt_snapshots(),
            "recorded_sessions": self.air_wids.list_recorded_sessions(),
            "wids": self.air_wids.get_snapshot(watch_address=self.watched_address),
            "session_source": self.session_source,
            "session": self.audit.snapshot(),
        }

    def export_devices_csv(self) -> str:
        """Export WIDS radar devices if present, else fall back to latest scan results."""
        if self.air_wids._devices:
            return self.air_wids.export_devices_csv()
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
                "frames",
            ]
        )
        for dev in self.scanned_devices:
            writer.writerow(
                [
                    dev["address"],
                    dev["name"],
                    dev["vendor"],
                    (dev.get("address_info") or {}).get("address_type", "Unknown"),
                    (dev.get("ecosystem") or {}).get("category", "Generic BLE"),
                    dev["rssi"],
                    dev["tx_power"] if dev.get("tx_power") is not None else "",
                    (dev.get("proximity") or {}).get("estimated_distance_m", ""),
                    (dev.get("privacy") or {}).get("score", 0),
                    "; ".join((dev.get("ecosystem") or {}).get("frames", [])),
                ]
            )
        return buf.getvalue()


@asynccontextmanager
async def lifespan(app: FastAPI):
    orch = RealBleOrchestrator()
    app.state.orch = orch
    try:
        yield
    finally:
        await orch.stop()


app = FastAPI(
    title="BTLE Security Auditor, Packet Dissector - BLE ADV WIDS-Lite",
    version="2.2.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def disable_static_cache(request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _orch(req_or_ws: Any) -> RealBleOrchestrator:
    return req_or_ws.app.state.orch


def _hardware_status(orch: RealBleOrchestrator) -> dict[str, Any]:
    return {
        "mode": "LAPTOP_BUILTIN_BLUETOOTH",
        "backend": "Windows WinRT / Bleak",
        "adapter_state": "WIDS_RUNNING" if orch.air_wids.running else "IDLE",
        "last_scan": dict(orch.last_scan),
        "gatt_connected": orch.gatt_session.get_state()["connected"],
        "wids_error": orch.air_wids.last_error,
    }


def _session_export_payload(orch: RealBleOrchestrator) -> dict[str, Any]:
    return with_document_metadata(
        {
            "hardware": _hardware_status(orch),
            "scanned_devices": orch.scanned_devices,
            "inspected_gatt": orch.gatt_session.last_report,
            "gatt_session": orch.gatt_session.get_state(),
            "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
            "session_source": orch.session_source,
            "session": orch.audit.snapshot(),
            "audit_events": orch.audit.events(),
        },
        document_type="btle_session",
        source=orch.session_source,
    )


def _render_current_report(orch: RealBleOrchestrator) -> str:
    inspected = orch.gatt_session.last_report
    wids_snap = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    return render_security_report(
        target_name=inspected.get("name", "Môi trường BLE"),
        target_address=inspected.get("address", "Adapter Bluetooth Laptop"),
        target_mode="LAPTOP_BLEAK_WINRT",
        gatt_tree=inspected.get("gatt_tree", []),
        findings=inspected.get("findings", []),
        wids_alerts=wids_snap.get("alerts", []),
        adv_dissection=inspected.get("adv_dissection"),
        mtu_size=inspected.get("mtu_size"),
        privacy_groups=wids_snap.get("privacy_groups", []),
        security_grade=inspected.get("security_grade"),
    )


@app.get("/", response_class=FileResponse)
async def index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/status")
async def api_status() -> dict[str, Any]:
    return app.state.orch.get_status()


@app.post("/api/scan")
async def api_scan(payload: ScanRequest | None = None) -> dict[str, Any]:
    req = payload or ScanRequest()
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.run_scan(req.duration, req.scanning_mode)
        orch.audit.log(
            "scan",
            target="ble_adapter",
            details={
                "duration_s": req.duration,
                "scanning_mode": req.scanning_mode,
                "device_count": result["count"],
                "connectable_count": result["connectable_count"],
            },
        )
        return result
    except BluetoothUnavailableError as exc:
        orch.audit.log("scan", success=False, target="ble_adapter", details={"error": str(exc)})
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        orch.audit.log("scan", success=False, target="ble_adapter", details={"error": str(exc)})
        raise HTTPException(status_code=502, detail="BLE scan failed. Kiểm tra adapter và thử lại.") from exc


@app.post("/api/import/json")
async def api_import_json(payload: ImportJsonRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = orch.import_cli_json(payload.payload)
        orch.audit.log("import_json", target="evidence", details={"imported": result["imported"]})
        return result
    except ValueError as exc:
        orch.audit.log("import_json", success=False, target="evidence", details={"error": str(exc)})
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/demo/load")
async def api_demo_load() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = orch.load_demo_fixtures()
        orch.audit.log("demo_load", target="fixtures", details={"device_count": len(result["status"]["devices"])})
        return result
    except (FileNotFoundError, ValueError) as exc:
        orch.audit.log("demo_load", success=False, target="fixtures", details={"error": str(exc)})
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/hex/inspect")
async def api_hex_inspect(payload: HexInspectRequest) -> dict[str, Any]:
    try:
        return inspect_hex_payload(payload.hex)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/explain/{topic}")
async def api_explain_topic(topic: str) -> dict[str, str]:
    return get_protocol_explanation(topic)


@app.get("/api/windows/bonded")
async def api_windows_bonded() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    air_devs = orch.scanned_devices or list(orch.air_wids._devices.values())
    return await audit_windows_bonded_devices(air_devs)


@app.post("/api/gatt/inspect")
async def api_gatt_inspect(payload: InspectRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.run_inspect(
            payload.address, payload.read_chars, payload.keep_connected
        )
        orch.audit.log(
            "gatt_inspect",
            target=payload.address,
            details={
                "read_chars": payload.read_chars,
                "keep_connected": payload.keep_connected,
                "services": result.get("summary", {}).get("services", 0),
                "characteristics": result.get("summary", {}).get("characteristics", 0),
            },
        )
        return result
    except BluetoothUnavailableError as exc:
        orch.audit.log("gatt_inspect", success=False, target=payload.address, details={"error": str(exc)})
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except RuntimeError as exc:
        orch.audit.log("gatt_inspect", success=False, target=payload.address, details={"error": str(exc)})
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/gatt/disconnect")
async def api_gatt_disconnect() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    target = orch.gatt_session.address or None
    result = await orch.gatt_session.disconnect()
    orch.audit.log("gatt_disconnect", target=target)
    return result


@app.post("/api/gatt/read")
async def api_gatt_read(payload: CharActionRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.gatt_session.read_characteristic(payload.uuid)
        orch.audit.log("gatt_read", target=orch.gatt_session.address or None, details={"uuid": payload.uuid})
        return result
    except RuntimeError as exc:
        orch.audit.log(
            "gatt_read",
            success=False,
            target=orch.gatt_session.address or None,
            details={"uuid": payload.uuid, "error": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/write")
async def api_gatt_write(payload: CharWriteRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    target = orch.gatt_session.address or None
    if not payload.authorized:
        orch.audit.log(
            "gatt_write_blocked",
            success=False,
            target=target,
            details={"uuid": payload.uuid, "reason": "scope_confirmation_required"},
        )
        raise HTTPException(
            status_code=403,
            detail="GATT Write bị chặn. Hãy xác nhận thiết bị thuộc scope kiểm tra trước khi gửi payload.",
        )
    try:
        raw_bytes = parse_write_payload(payload.data, encoding=payload.encoding)
        if not raw_bytes:
            raise ValueError("Payload không được để trống.")
        result = await orch.gatt_session.write_characteristic(
            payload.uuid, raw_bytes, response=payload.response
        )
        orch.audit.log(
            "gatt_write",
            target=target,
            details={
                "uuid": payload.uuid,
                "encoding": payload.encoding,
                "payload_len": len(raw_bytes),
                "payload_sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "response": payload.response,
                "status": result.get("status"),
            },
        )
        return result
    except (ValueError, RuntimeError) as exc:
        orch.audit.log(
            "gatt_write",
            success=False,
            target=target,
            details={"uuid": payload.uuid, "encoding": payload.encoding, "error": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/pair")
async def api_gatt_pair() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.gatt_session.test_pairing()
        orch.audit.log(
            "gatt_pair",
            target=orch.gatt_session.address or None,
            details={"pairing_ok": result.get("pairing_ok", False)},
        )
        return result
    except RuntimeError as exc:
        orch.audit.log("gatt_pair", success=False, target=orch.gatt_session.address or None, details={"error": str(exc)})
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/rate-limit")
async def api_gatt_rate_limit(payload: RateLimitRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.gatt_session.probe_read_rate_limit(
            payload.uuid, payload.count
        )
        orch.audit.log(
            "gatt_rate_limit",
            target=orch.gatt_session.address or None,
            details={"uuid": payload.uuid, "attempts": result.get("attempts", 0), "posture": result.get("posture")},
        )
        return result
    except RuntimeError as exc:
        orch.audit.log(
            "gatt_rate_limit",
            success=False,
            target=orch.gatt_session.address or None,
            details={"uuid": payload.uuid, "error": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/snapshot/save")
async def api_gatt_snapshot_save(payload: SnapshotSaveRequest | None = None) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    if not orch.gatt_session.last_report:
        raise HTTPException(status_code=400, detail="Chưa có kết quả Inspect GATT để lưu snapshot.")
    saved = save_gatt_snapshot(
        orch.gatt_session.last_report,
        label=payload.label if payload else "",
    )
    orch.audit.log(
        "gatt_snapshot_save",
        target=orch.gatt_session.address or None,
        details={"label": payload.label if payload else "", "snapshot_id": saved.get("snapshot_id")},
    )
    return {"saved": saved, "snapshots": list_gatt_snapshots()}


@app.get("/api/gatt/snapshots")
async def api_gatt_snapshots() -> dict[str, Any]:
    return {"snapshots": list_gatt_snapshots()}


@app.post("/api/gatt/diff")
async def api_gatt_diff(payload: SnapshotDiffRequest) -> dict[str, Any]:
    try:
        before = load_gatt_snapshot(payload.before_id)["report"]
        after = load_gatt_snapshot(payload.after_id)["report"]
        result = compare_gatt_snapshots(before, after)
        app.state.orch.audit.log(
            "gatt_snapshot_diff",
            target=before.get("address") or None,
            details={"before_id": payload.before_id, "after_id": payload.after_id},
        )
        return result
    except FileNotFoundError as exc:
        app.state.orch.audit.log(
            "gatt_snapshot_diff",
            success=False,
            details={"before_id": payload.before_id, "after_id": payload.after_id, "error": str(exc)},
        )
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/gatt/subscribe")
async def api_gatt_subscribe(payload: CharActionRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.gatt_session.subscribe_characteristic(payload.uuid)
        orch.audit.log("gatt_subscribe", target=orch.gatt_session.address or None, details={"uuid": payload.uuid})
        return result
    except RuntimeError as exc:
        orch.audit.log("gatt_subscribe", success=False, target=orch.gatt_session.address or None, details={"uuid": payload.uuid, "error": str(exc)})
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/unsubscribe")
async def api_gatt_unsubscribe(payload: CharActionRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.gatt_session.unsubscribe_characteristic(payload.uuid)
        orch.audit.log("gatt_unsubscribe", target=orch.gatt_session.address or None, details={"uuid": payload.uuid})
        return result
    except RuntimeError as exc:
        orch.audit.log("gatt_unsubscribe", success=False, target=orch.gatt_session.address or None, details={"uuid": payload.uuid, "error": str(exc)})
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/notifications/clear")
async def api_gatt_clear_notifications() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    result = orch.gatt_session.clear_notifications()
    orch.audit.log("gatt_notifications_clear", target=orch.gatt_session.address or None)
    return result


@app.post("/api/wids/start")
async def api_wids_start() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        await asyncio.wait_for(orch.air_wids.start(), timeout=8.0)
        result = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
        orch.audit.log("wids_start", target="ble_air", details={"running": result["running"]})
        return result
    except BluetoothUnavailableError as exc:
        orch.audit.log("wids_start", success=False, target="ble_air", details={"error": str(exc)})
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        message = "Khởi động BLE WIDS vượt quá thời gian chờ. Hãy kiểm tra adapter rồi thử lại."
        orch.audit.log("wids_start", success=False, target="ble_air", details={"error": message})
        raise HTTPException(status_code=504, detail=message) from exc


@app.post("/api/wids/stop")
async def api_wids_stop() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    await orch.air_wids.stop()
    result = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    orch.audit.log("wids_stop", target="ble_air", details={"running": result["running"]})
    return result


@app.post("/api/wids/reset")
async def api_wids_reset() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    orch.air_wids.reset()
    result = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    orch.audit.log("wids_reset", target="ble_air")
    return result


@app.post("/api/wids/calibrate")
async def api_wids_calibrate(payload: CalibrateRequest | None = None) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    dur = payload.duration if payload else 8.0
    try:
        cal = await asyncio.wait_for(
            orch.air_wids.calibrate_baseline(duration_s=dur),
            timeout=max(15.0, min(dur, 20.0) + 10.0),
        )
        orch.audit.log("wids_calibrate", target="ble_air", details=cal)
        return {
            "calibration": cal,
            "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
        }
    except BluetoothUnavailableError as exc:
        orch.audit.log("wids_calibrate", success=False, target="ble_air", details={"error": str(exc)})
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        message = "Calibrate Baseline vượt quá thời gian chờ. Hãy kiểm tra adapter rồi thử lại."
        orch.audit.log("wids_calibrate", success=False, target="ble_air", details={"error": message})
        raise HTTPException(status_code=504, detail=message) from exc


@app.post("/api/wids/thresholds")
async def api_wids_thresholds(payload: ThresholdsRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    cal = orch.air_wids.set_thresholds(
        flood_threshold=payload.flood_threshold,
        mac_burst_threshold=payload.mac_burst_threshold,
    )
    return {
        "calibration": cal,
        "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
    }


@app.post("/api/wids/record/start")
async def api_wids_record_start(payload: RecordStartRequest | None = None) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    status = orch.air_wids.start_recording(label=payload.label if payload else "")
    orch.audit.log("wids_record_start", target="ble_air", details={"file": status.get("file")})
    return {"recording": status, "sessions": orch.air_wids.list_recorded_sessions()}


@app.post("/api/wids/record/stop")
async def api_wids_record_stop() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    status = orch.air_wids.stop_recording()
    orch.audit.log(
        "wids_record_stop",
        target="ble_air",
        details={"file": status.get("file"), "recorded_events": status.get("recorded_events", 0)},
    )
    return {"recording": status, "sessions": orch.air_wids.list_recorded_sessions()}


@app.get("/api/wids/sessions")
async def api_wids_sessions() -> dict[str, Any]:
    return {"sessions": app.state.orch.air_wids.list_recorded_sessions()}


@app.post("/api/wids/replay")
async def api_wids_replay(payload: ReplayRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = await orch.air_wids.replay_session_file(payload.filename)
        orch.audit.log(
            "wids_replay",
            target=payload.filename,
            details={"events_loaded": result.get("events_loaded", 0)},
        )
        return result
    except FileNotFoundError as exc:
        orch.audit.log("wids_replay", success=False, target=payload.filename, details={"error": str(exc)})
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/wids/watch")
async def api_wids_watch(payload: WatchRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    orch.watched_address = payload.address
    orch.audit.log("wids_watch", target=payload.address)
    return orch.air_wids.get_snapshot(watch_address=orch.watched_address)


@app.post("/api/wids/whitelist/add")
async def api_wids_whitelist_add(payload: WhitelistAddRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    result = orch.air_wids.add_to_whitelist(
        payload.address,
        label=payload.label,
        expected_vendor=payload.expected_vendor,
    )
    orch.audit.log(
        "wids_whitelist_add",
        target=payload.address,
        details={"label": payload.label, "expected_vendor": payload.expected_vendor},
    )
    return result


@app.post("/api/wids/whitelist/remove")
async def api_wids_whitelist_remove(payload: WhitelistRemoveRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    result = orch.air_wids.remove_from_whitelist(payload.address)
    orch.audit.log("wids_whitelist_remove", target=payload.address)
    return result


@app.post("/api/wids/baseline")
async def api_wids_baseline(payload: BaselineModeRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    result = orch.air_wids.set_enforce_baseline(payload.enforce_baseline)
    orch.audit.log(
        "wids_baseline_mode",
        target="ble_air",
        details={"enforce_baseline": payload.enforce_baseline},
    )
    return result


@app.get("/api/report/export", response_class=HTMLResponse)
async def api_export_report() -> HTMLResponse:
    orch: RealBleOrchestrator = app.state.orch
    orch.audit.log("export_report", target="html")
    html = _render_current_report(orch)
    save_security_report(html, filename="latest_real_ble_report.html")
    return HTMLResponse(
        content=html,
        headers={
            "Content-Disposition": 'attachment; filename="btle_security_report.html"'
        },
    )


@app.get("/api/export/markdown")
async def api_export_markdown() -> Response:
    orch: RealBleOrchestrator = app.state.orch
    orch.audit.log("export_report", target="markdown")
    sections: list[str] = []
    if orch.gatt_session.last_report:
        sections.append(format_enum_markdown(orch.gatt_session.last_report))
    if orch.scanned_devices:
        sections.append(format_scan_markdown(orch.scanned_devices))
    md_text = "\n\n---\n\n".join(sections) if sections else "# BTLE Audit\n\nChưa có dữ liệu quét hoặc GATT.\n"
    return PlainTextResponse(
        content=md_text,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="btle_security_report.md"'
        },
    )


@app.get("/api/export/json")
async def api_export_json() -> Response:
    orch: RealBleOrchestrator = app.state.orch
    orch.audit.log("export_session", target="json")
    payload = _session_export_payload(orch)
    return JSONResponse(
        content=payload,
        headers={
            "Content-Disposition": 'attachment; filename="btle_session_export.json"'
        },
    )


@app.get("/api/export/devices.csv")
async def api_export_devices_csv() -> Response:
    app.state.orch.audit.log("export_devices", target="csv")
    csv_text = app.state.orch.export_devices_csv()
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="btle_discovered_devices.csv"'
        },
    )


@app.get("/api/export/evidence")
async def api_export_evidence() -> Response:
    """Export a self-contained evidence package for one local session."""
    orch: RealBleOrchestrator = app.state.orch
    orch.audit.log("export_evidence", target="zip")
    session_payload = _session_export_payload(orch)
    report_html = _render_current_report(orch)
    audit_lines = "\n".join(
        json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        for item in orch.audit.events()
    )
    gatt_lines = "\n".join(
        json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        for item in orch.gatt_session.get_state().get("gatt_events", [])
    )
    files = [
        "manifest.json",
        "btle_session.json",
        "report.html",
        "devices.csv",
        "audit.jsonl",
        "gatt_events.jsonl",
        "wids_session_index.json",
    ]
    recording_name = orch.air_wids.get_recording_status().get("file")
    recording_path: Path | None = None
    if recording_name:
        safe_name = Path(recording_name).name
        candidate = orch.air_wids.sessions_dir / safe_name
        if candidate.exists() and candidate.is_file():
            recording_path = candidate
            files.append(f"wids/{safe_name}")

    manifest = {
        "schema_version": session_payload["schema_version"],
        "document_type": "btle_evidence_package",
        "session": session_payload["session"],
        "files": files,
    }
    archive = io.BytesIO()
    with ZipFile(archive, "w", compression=ZIP_DEFLATED) as bundle:
        bundle.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        bundle.writestr("btle_session.json", json.dumps(session_payload, ensure_ascii=False, indent=2))
        bundle.writestr("report.html", report_html)
        bundle.writestr("devices.csv", orch.export_devices_csv())
        bundle.writestr("audit.jsonl", audit_lines + ("\n" if audit_lines else ""))
        bundle.writestr("gatt_events.jsonl", gatt_lines + ("\n" if gatt_lines else ""))
        bundle.writestr(
            "wids_session_index.json",
            json.dumps(orch.air_wids.list_recorded_sessions(), ensure_ascii=False, indent=2),
        )
        if recording_path is not None:
            bundle.writestr(f"wids/{recording_path.name}", recording_path.read_bytes())
    return Response(
        content=archive.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="btle_evidence_package.zip"'
        },
    )


@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket) -> None:
    await websocket.accept()
    orch = _orch(websocket)
    try:
        while True:
            await websocket.send_json(
                {
                    "hardware": _hardware_status(orch),
                    "gatt_session": orch.gatt_session.get_state(),
                    "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
                    "session_source": orch.session_source,
                    "session": orch.audit.snapshot(),
                }
            )
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        return
