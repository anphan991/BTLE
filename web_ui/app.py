"""FastAPI backend for the Vietnamese Laptop-Only BTLE Auditor, Dissector, Air WIDS & Forensics."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import csv
import io
from pathlib import Path
from typing import Any, Literal

from bleak.backends.device import BLEDevice
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ble_core.exporters import format_enum_markdown, format_scan_markdown
from ble_core.hex_inspector import inspect_hex_payload
from ble_core.security_intel import (
    compare_gatt_snapshots,
    get_protocol_explanation,
    list_gatt_snapshots,
    load_gatt_snapshot,
    save_gatt_snapshot,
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

    async def stop(self) -> None:
        self.air_wids.stop_recording()
        await self.air_wids.stop()
        await self.gatt_session.disconnect()

    async def run_scan(
        self, duration: float, scanning_mode: Literal["active", "passive"]
    ) -> dict[str, Any]:
        async with self._scan_lock:
            devices, cache = await scan_real_ble_devices_with_cache(
                duration_s=max(1.0, min(duration, 15.0)),
                scanning_mode=scanning_mode,
            )
            self.scanned_devices = devices
            self._ble_device_cache = cache
            connectable_count = sum(
                1 for d in devices if (d.get("raw_adv") or {}).get("is_connectable") is True
            )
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
        if isinstance(payload.get("devices"), list):
            self.scanned_devices = payload["devices"]
            imported_kind.append(f"scan ({len(self.scanned_devices)} devices)")
        elif isinstance(payload.get("scanned_devices"), list):
            self.scanned_devices = payload["scanned_devices"]
            imported_kind.append(f"scan ({len(self.scanned_devices)} devices)")

        if isinstance(payload.get("gatt_tree"), list):
            self.gatt_session.last_report = payload
            imported_kind.append("gatt_enum")
        elif isinstance(payload.get("inspected_gatt"), dict) and payload["inspected_gatt"].get("gatt_tree"):
            self.gatt_session.last_report = payload["inspected_gatt"]
            imported_kind.append("gatt_enum")

        if not imported_kind:
            raise ValueError(
                "File JSON không chứa 'devices' (scan) hoặc 'gatt_tree' (enum) hợp lệ."
            )
        return {"imported": imported_kind, "status": self.get_status()}

    def get_status(self) -> dict[str, Any]:
        return {
            "hardware": {
                "mode": "LAPTOP_BUILTIN_BLUETOOTH",
                "backend": "Windows WinRT / Bleak",
            },
            "devices": self.scanned_devices,
            "inspected": self.gatt_session.last_report,
            "gatt_session": self.gatt_session.get_state(),
            "snapshots": list_gatt_snapshots(),
            "recorded_sessions": self.air_wids.list_recorded_sessions(),
            "wids": self.air_wids.get_snapshot(watch_address=self.watched_address),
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
    title="BTLE Security Auditor, Packet Dissector & Air WIDS",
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


@app.get("/", response_class=FileResponse)
async def index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/status")
async def api_status() -> dict[str, Any]:
    return app.state.orch.get_status()


@app.post("/api/scan")
async def api_scan(payload: ScanRequest | None = None) -> dict[str, Any]:
    req = payload or ScanRequest()
    try:
        return await app.state.orch.run_scan(req.duration, req.scanning_mode)
    except BluetoothUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/import/json")
async def api_import_json(payload: ImportJsonRequest) -> dict[str, Any]:
    try:
        return app.state.orch.import_cli_json(payload.payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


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
    try:
        return await app.state.orch.run_inspect(
            payload.address, payload.read_chars, payload.keep_connected
        )
    except BluetoothUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/gatt/disconnect")
async def api_gatt_disconnect() -> dict[str, Any]:
    return await app.state.orch.gatt_session.disconnect()


@app.post("/api/gatt/read")
async def api_gatt_read(payload: CharActionRequest) -> dict[str, Any]:
    try:
        return await app.state.orch.gatt_session.read_characteristic(payload.uuid)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/write")
async def api_gatt_write(payload: CharWriteRequest) -> dict[str, Any]:
    try:
        raw_bytes = parse_write_payload(payload.data, encoding=payload.encoding)
        return await app.state.orch.gatt_session.write_characteristic(
            payload.uuid, raw_bytes, response=payload.response
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/pair")
async def api_gatt_pair() -> dict[str, Any]:
    try:
        return await app.state.orch.gatt_session.test_pairing()
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/rate-limit")
async def api_gatt_rate_limit(payload: RateLimitRequest) -> dict[str, Any]:
    try:
        return await app.state.orch.gatt_session.probe_read_rate_limit(
            payload.uuid, payload.count
        )
    except RuntimeError as exc:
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
    return {"saved": saved, "snapshots": list_gatt_snapshots()}


@app.get("/api/gatt/snapshots")
async def api_gatt_snapshots() -> dict[str, Any]:
    return {"snapshots": list_gatt_snapshots()}


@app.post("/api/gatt/diff")
async def api_gatt_diff(payload: SnapshotDiffRequest) -> dict[str, Any]:
    try:
        before = load_gatt_snapshot(payload.before_id)["report"]
        after = load_gatt_snapshot(payload.after_id)["report"]
        return compare_gatt_snapshots(before, after)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/gatt/subscribe")
async def api_gatt_subscribe(payload: CharActionRequest) -> dict[str, Any]:
    try:
        return await app.state.orch.gatt_session.subscribe_characteristic(payload.uuid)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/unsubscribe")
async def api_gatt_unsubscribe(payload: CharActionRequest) -> dict[str, Any]:
    try:
        return await app.state.orch.gatt_session.unsubscribe_characteristic(payload.uuid)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/gatt/notifications/clear")
async def api_gatt_clear_notifications() -> dict[str, Any]:
    return app.state.orch.gatt_session.clear_notifications()


@app.post("/api/wids/start")
async def api_wids_start() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        await orch.air_wids.start()
        return orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    except BluetoothUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/wids/stop")
async def api_wids_stop() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    await orch.air_wids.stop()
    return orch.air_wids.get_snapshot(watch_address=orch.watched_address)


@app.post("/api/wids/reset")
async def api_wids_reset() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    orch.air_wids.reset()
    return orch.air_wids.get_snapshot(watch_address=orch.watched_address)


@app.post("/api/wids/calibrate")
async def api_wids_calibrate(payload: CalibrateRequest | None = None) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    dur = payload.duration if payload else 8.0
    try:
        cal = await orch.air_wids.calibrate_baseline(duration_s=dur)
        return {
            "calibration": cal,
            "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
        }
    except BluetoothUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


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
    return {"recording": status, "sessions": orch.air_wids.list_recorded_sessions()}


@app.post("/api/wids/record/stop")
async def api_wids_record_stop() -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    status = orch.air_wids.stop_recording()
    return {"recording": status, "sessions": orch.air_wids.list_recorded_sessions()}


@app.get("/api/wids/sessions")
async def api_wids_sessions() -> dict[str, Any]:
    return {"sessions": app.state.orch.air_wids.list_recorded_sessions()}


@app.post("/api/wids/replay")
async def api_wids_replay(payload: ReplayRequest) -> dict[str, Any]:
    try:
        return await app.state.orch.air_wids.replay_session_file(payload.filename)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/wids/watch")
async def api_wids_watch(payload: WatchRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    orch.watched_address = payload.address
    return orch.air_wids.get_snapshot(watch_address=orch.watched_address)


@app.post("/api/wids/whitelist/add")
async def api_wids_whitelist_add(payload: WhitelistAddRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    return orch.air_wids.add_to_whitelist(
        payload.address,
        label=payload.label,
        expected_vendor=payload.expected_vendor,
    )


@app.post("/api/wids/whitelist/remove")
async def api_wids_whitelist_remove(payload: WhitelistRemoveRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    return orch.air_wids.remove_from_whitelist(payload.address)


@app.post("/api/wids/baseline")
async def api_wids_baseline(payload: BaselineModeRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    return orch.air_wids.set_enforce_baseline(payload.enforce_baseline)


@app.get("/api/report/export", response_class=HTMLResponse)
async def api_export_report() -> HTMLResponse:
    orch: RealBleOrchestrator = app.state.orch
    inspected = orch.gatt_session.last_report
    wids_snap = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    html = render_security_report(
        target_name=inspected.get("name", "Môi trường BLE 2.4 GHz"),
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
    payload = {
        "hardware": {"mode": "LAPTOP_BUILTIN_BLUETOOTH", "backend": "Windows WinRT / Bleak"},
        "scanned_devices": orch.scanned_devices,
        "inspected_gatt": orch.gatt_session.last_report,
        "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
    }
    return JSONResponse(
        content=payload,
        headers={
            "Content-Disposition": 'attachment; filename="btle_session_export.json"'
        },
    )


@app.get("/api/export/devices.csv")
async def api_export_devices_csv() -> Response:
    csv_text = app.state.orch.export_devices_csv()
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="btle_discovered_devices.csv"'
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
                    "hardware": {"mode": "LAPTOP_BUILTIN_BLUETOOTH", "backend": "Windows WinRT / Bleak"},
                    "gatt_session": orch.gatt_session.get_state(),
                    "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
                }
            )
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        return
