from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import csv
import hashlib
import io
import json
import secrets
from pathlib import Path
import time
from typing import Any, Literal
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from bleak.backends.device import BLEDevice
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ble_core.audit import AuditTrail
from ble_core.capture_forensics import verify_capture_file
from ble_core.exporters import format_enum_markdown, format_scan_markdown
from ble_core.hex_inspector import inspect_hex_payload
from ble_core.injection_simulator import normalize_simulation_payload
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
from ble_core.validation import (
    validate_filename,
    validate_import_payload,
    validate_label,
    redact_evidence,
    redact_identifier,
    MAX_EVIDENCE_BYTES,
    MAX_IMPORT_JSON_BYTES,
    MAX_RECORDING_BYTES,
    csv_safe_text,
    validate_target,
    validate_uuid,
)
from ble_core.windows_bonded import audit_windows_bonded_devices
from ble_core.version import __version__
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


class _RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ScanRequest(_RequestModel):
    duration: float = Field(4.0, ge=1.0, le=15.0)
    scanning_mode: Literal["active", "passive"] = "active"


class InspectRequest(_RequestModel):
    address: str = Field(..., min_length=1, max_length=128)
    read_chars: bool = True
    keep_connected: bool = True

    @field_validator("address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return validate_target(value)


class CharActionRequest(_RequestModel):
    uuid: str = Field(..., min_length=4, max_length=64)

    @field_validator("uuid")
    @classmethod
    def validate_char_uuid(cls, value: str) -> str:
        return validate_uuid(value)


class CharWriteRequest(CharActionRequest):
    data: str = Field(..., min_length=1, max_length=2048)
    encoding: Literal["utf8", "hex"] = "utf8"
    response: bool = True
    authorized: bool = False
    scope_token: str | None = Field(default=None, min_length=20, max_length=128)


class ScopeAuthorizeRequest(_RequestModel):
    address: str = Field(..., min_length=1, max_length=128)

    @field_validator("address")
    @classmethod
    def validate_scope_address(cls, value: str) -> str:
        return validate_target(value)


class RateLimitRequest(CharActionRequest):
    count: int = Field(15, ge=1, le=100)


class SnapshotSaveRequest(_RequestModel):
    label: str = Field("", max_length=80)

    @field_validator("label")
    @classmethod
    def validate_snapshot_label(cls, value: str) -> str:
        return validate_label(value)


class SnapshotDiffRequest(_RequestModel):
    before_id: str = Field(..., min_length=1, max_length=128)
    after_id: str = Field(..., min_length=1, max_length=128)

    @field_validator("before_id", "after_id")
    @classmethod
    def validate_snapshot_id(cls, value: str) -> str:
        return validate_target(value, field="snapshot_id")


class HexInspectRequest(_RequestModel):
    hex: str = Field(..., min_length=1, max_length=3072)


class WatchRequest(_RequestModel):
    address: str | None = Field(default=None, max_length=128)

    @field_validator("address")
    @classmethod
    def validate_watch_address(cls, value: str | None) -> str | None:
        return validate_target(value) if value else None


class WhitelistAddRequest(_RequestModel):
    address: str = Field(..., min_length=1, max_length=128)
    label: str = Field("", max_length=80)
    expected_vendor: str = Field("", max_length=80)

    @field_validator("address")
    @classmethod
    def validate_whitelist_address(cls, value: str) -> str:
        return validate_target(value)

    @field_validator("label", "expected_vendor")
    @classmethod
    def validate_whitelist_text(cls, value: str) -> str:
        return validate_label(value)


class WhitelistRemoveRequest(_RequestModel):
    address: str = Field(..., min_length=1, max_length=128)

    @field_validator("address")
    @classmethod
    def validate_remove_address(cls, value: str) -> str:
        return validate_target(value)


class BaselineModeRequest(_RequestModel):
    enforce_baseline: bool


class CalibrateRequest(_RequestModel):
    duration: float = Field(8.0, ge=3.0, le=20.0)


class ThresholdsRequest(_RequestModel):
    flood_threshold: int | None = Field(default=None, ge=10, le=100000)
    mac_burst_threshold: int | None = Field(default=None, ge=5, le=100000)


class InjectionSimulationRequest(_RequestModel):
    scenario: Literal["flood", "hid", "ota", "tracker", "custom"] = "custom"
    address: str = Field("F0:00:00:00:00:01", min_length=1, max_length=128)
    name: str = Field("Lab Injection Beacon", min_length=1, max_length=80)
    vendor: str = Field("Lab Simulator", min_length=1, max_length=80)
    rssi: int = Field(-48, ge=-100, le=0)
    count: int = Field(1, ge=1, le=100)
    interval_ms: float = Field(100.0, ge=0.0, le=1000.0)
    payload_hex: str = Field("", max_length=3072)

    @field_validator("address")
    @classmethod
    def validate_simulation_address(cls, value: str) -> str:
        return validate_target(value, field="simulation_address")

    @field_validator("name", "vendor")
    @classmethod
    def validate_simulation_labels(cls, value: str) -> str:
        return validate_label(value, field="simulation_label")

    @field_validator("payload_hex")
    @classmethod
    def validate_simulation_hex(cls, value: str) -> str:
        return normalize_simulation_payload(value)


class AlertTriageRequest(_RequestModel):
    status: Literal["NEW", "REVIEWED", "SUPPRESSED", "TRUSTED"]


class RecordStartRequest(_RequestModel):
    label: str = Field("", max_length=80)

    @field_validator("label")
    @classmethod
    def validate_record_label(cls, value: str) -> str:
        return validate_label(value)


class ReplayRequest(_RequestModel):
    filename: str = Field(..., min_length=1, max_length=255)

    @field_validator("filename")
    @classmethod
    def validate_replay_filename(cls, value: str) -> str:
        return validate_filename(value)


class ImportJsonRequest(_RequestModel):
    payload: dict[str, Any]

    @model_validator(mode="before")
    @classmethod
    def validate_import_request(cls, value: Any) -> Any:
        """Validate the raw JSON object before Pydantic accepts arbitrary values."""
        if isinstance(value, dict) and "payload" in value:
            validate_import_payload(value["payload"])
        return value


class RealBleOrchestrator:
    """Coordinates built-in Laptop BLE scanning, interactive GATT sessions, and Air WIDS."""

    def __init__(
        self,
        *,
        audit_dir: Path | None = None,
        whitelist_path: Path | None = None,
        sessions_dir: Path | None = None,
    ) -> None:
        self.gatt_session = GattSessionManager()
        self.air_wids = RealAirWidsMonitor(
            whitelist_path=whitelist_path,
            sessions_dir=sessions_dir,
        )

        self._scan_lock = asyncio.Lock()
        self.scanned_devices: list[dict[str, Any]] = []
        self._ble_device_cache: dict[str, BLEDevice] = {}
        self.watched_address: str | None = None
        self.session_source = "empty"
        self.audit = AuditTrail(root_dir=audit_dir)
        self.websocket_token = secrets.token_urlsafe(32)
        self._scope_tokens: dict[str, tuple[str, float]] = {}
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
        self._scope_tokens.clear()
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
        self._scope_tokens.clear()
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
        now = time.time()
        for timestamp in (now - 0.4, now - 0.2, now):
            self.air_wids.ingest_advertisement(
                address="12:34:56:78:9A:BC",
                name="Demo Keyboard",
                rssi=-50,
                vendor="Unknown",
                has_hid=True,
                timestamp=timestamp,
            )
        for timestamp in (now - 5.5, now - 3.0, now):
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
            "websocket_token": self.websocket_token,
        }

    def authorize_gatt_write_scope(self, address: str) -> dict[str, Any]:
        normalized = validate_target(address).upper()
        if not self.gatt_session.connected or self.gatt_session.address.upper() != normalized:
            raise PermissionError("Chỉ cấp scope Write cho phiên GATT đang kết nối đúng target.")
        token = secrets.token_urlsafe(24)
        expires_at = time.time() + 300.0
        self._scope_tokens[normalized] = (token, expires_at)
        self.audit.log(
            "gatt_scope_authorized",
            target=normalized,
            details={"expires_in_s": 300, "one_write": True},
        )
        return {"scope_token": token, "target": normalized, "expires_at": expires_at}

    def consume_gatt_write_scope(self, address: str, token: str | None) -> bool:
        if not address:
            return False
        normalized = validate_target(address).upper()
        stored = self._scope_tokens.pop(normalized, None)
        if not stored or not token:
            return False
        expected, expires_at = stored
        return time.time() < expires_at and secrets.compare_digest(expected, token)

    def export_devices_csv(self, *, privacy_safe: bool = False) -> str:
        """Export WIDS radar devices if present, else fall back to latest scan results."""
        if self.air_wids._devices:
            return self.air_wids.export_devices_csv(privacy_safe=privacy_safe)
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
                    csv_safe_text(redact_identifier(dev["address"]) if privacy_safe else dev["address"]),
                    csv_safe_text(redact_identifier(dev["name"]) if privacy_safe else dev["name"]),
                    csv_safe_text(redact_identifier(dev["vendor"]) if privacy_safe else dev["vendor"]),
                    csv_safe_text((dev.get("address_info") or {}).get("address_type", "Unknown")),
                    csv_safe_text((dev.get("ecosystem") or {}).get("category", "Generic BLE")),
                    dev["rssi"],
                    dev["tx_power"] if dev.get("tx_power") is not None else "",
                    (dev.get("proximity") or {}).get("estimated_distance_m", ""),
                    (dev.get("privacy") or {}).get("score", 0),
                    csv_safe_text("; ".join((dev.get("ecosystem") or {}).get("frames", []))),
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
    version=__version__,
    lifespan=lifespan,
)


@app.middleware("http")
async def disable_static_cache(request, call_next):
    host = request.headers.get("host", "127.0.0.1:8000")
    host_name = _host_without_port(host)
    if host_name not in {"localhost", "127.0.0.1", "::1"}:
        return JSONResponse(
            status_code=403,
            content={"detail": "BTLE Web UI chỉ hỗ trợ truy cập local loopback."},
        )
    if request.url.path == "/api/import/json":
        content_length = request.headers.get("content-length")
        declared_bytes = 0
        if content_length:
            try:
                declared_bytes = int(content_length)
            except ValueError:
                declared_bytes = 0
        if declared_bytes > MAX_IMPORT_JSON_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": "JSON import vượt quá giới hạn 2 MB."},
            )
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


def _session_export_payload(
    orch: RealBleOrchestrator, *, privacy_safe: bool = False
) -> dict[str, Any]:
    payload = {
        "hardware": _hardware_status(orch),
        "scanned_devices": orch.scanned_devices,
        "inspected_gatt": orch.gatt_session.last_report,
        "gatt_session": orch.gatt_session.get_state(),
        "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address),
        "session_source": orch.session_source,
        "session": orch.audit.snapshot(),
        "audit_events": orch.audit.events(),
    }
    if privacy_safe:
        payload = redact_evidence(payload)
    return with_document_metadata(
        payload,
        document_type="btle_session",
        source=orch.session_source,
    )


def _render_current_report(
    orch: RealBleOrchestrator, *, privacy_safe: bool = False
) -> str:
    inspected = orch.gatt_session.last_report
    wids_snap = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    if privacy_safe:
        inspected = redact_evidence(inspected)
        wids_snap = redact_evidence(wids_snap)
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
    orch._scope_tokens.clear()
    target = orch.gatt_session.address or None
    result = await orch.gatt_session.disconnect()
    orch.audit.log("gatt_disconnect", target=target)
    return result


@app.post("/api/gatt/scope/authorize")
async def api_gatt_scope_authorize(payload: ScopeAuthorizeRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        return orch.authorize_gatt_write_scope(payload.address)
    except PermissionError as exc:
        orch.audit.log(
            "gatt_scope_authorize",
            success=False,
            target=payload.address,
            details={"error": str(exc)},
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc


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
    if (
        not payload.authorized
        or not orch.consume_gatt_write_scope(target or "", payload.scope_token)
    ):
        orch.audit.log(
            "gatt_write_blocked",
            success=False,
            target=target,
            details={"uuid": payload.uuid, "reason": "server_scope_token_required"},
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
    orch._scope_tokens.clear()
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


@app.get("/api/wids/packets")
async def api_wids_packets(limit: int = 50) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    bounded_limit = max(1, min(int(limit), 100))
    snapshot = orch.air_wids.get_snapshot(watch_address=orch.watched_address)
    return {
        "packets": orch.air_wids.get_packet_history(limit=bounded_limit),
        "source_counts": snapshot["source_counts"],
        "capture_quality": snapshot["capture_quality"],
    }


@app.get("/api/wids/packets/{packet_id}")
async def api_wids_packet_detail(packet_id: int) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        packet = orch.air_wids.get_packet_detail(packet_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Không tìm thấy packet trong bộ nhớ WIDS.") from exc
    orch.audit.log("wids_packet_detail", target=str(packet_id))
    return {"packet": packet}


@app.post("/api/wids/alerts/{alert_id}/triage")
async def api_wids_alert_triage(alert_id: str, payload: AlertTriageRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        alert = orch.air_wids.triage_alert(alert_id, payload.status)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Không tìm thấy alert trong bộ nhớ WIDS.") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    orch.audit.log(
        "wids_alert_triage",
        target=alert_id,
        details={"status": payload.status, "rule_id": alert.get("rule_id")},
    )
    return {"alert": alert, "wids": orch.air_wids.get_snapshot(watch_address=orch.watched_address)}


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


@app.post("/api/wids/injection/simulate")
async def api_wids_injection_simulate(payload: InjectionSimulationRequest) -> dict[str, Any]:
    orch: RealBleOrchestrator = app.state.orch
    try:
        result = orch.air_wids.simulate_packet_injection(
            scenario=payload.scenario,
            address=payload.address,
            name=payload.name,
            vendor=payload.vendor,
            rssi=payload.rssi,
            count=payload.count,
            interval_ms=payload.interval_ms,
            payload_hex=payload.payload_hex,
        )
    except ValueError as exc:
        orch.audit.log(
            "wids_injection_simulation",
            success=False,
            target=payload.address,
            details={"scenario": payload.scenario, "error": str(exc), "transmitted": False},
        )
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    orch.audit.log(
        "wids_injection_simulation",
        target=payload.address,
        details={
            "scenario": payload.scenario,
            "packets_generated": result["packets_generated"],
            "payload_len": len(bytes.fromhex(payload.payload_hex)) if payload.payload_hex else 0,
            "transmitted": False,
        },
    )
    return result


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


@app.get("/api/wids/sessions/{filename}/verify")
async def api_wids_session_verify(filename: str) -> dict[str, Any]:
    """Verify one recorded capture offline without replaying it into WIDS."""
    orch: RealBleOrchestrator = app.state.orch
    try:
        safe_name = validate_filename(filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    path = orch.air_wids.sessions_dir / safe_name
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="Không tìm thấy file packet capture.")
    try:
        result = verify_capture_file(path)
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    orch.audit.log(
        "wids_capture_verify",
        target=safe_name,
        details={
            "integrity_status": result["integrity_status"],
            "packet_count": result["packet_count"],
        },
    )
    return result


@app.get("/api/wids/sessions/{filename}")
async def api_wids_session_download(filename: str) -> Response:
    try:
        safe_name = validate_filename(filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    path = app.state.orch.air_wids.sessions_dir / safe_name
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="Không tìm thấy file packet capture.")
    if path.stat().st_size > MAX_RECORDING_BYTES:
        raise HTTPException(status_code=413, detail="File packet capture vượt quá giới hạn an toàn.")
    return Response(
        content=path.read_bytes(),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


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
    except ValueError as exc:
        orch.audit.log("wids_replay", success=False, target=payload.filename, details={"error": str(exc)})
        raise HTTPException(status_code=400, detail=str(exc)) from exc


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
    payload = _session_export_payload(orch, privacy_safe=True)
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
    """Export a privacy-safe evidence package for one local session."""
    orch: RealBleOrchestrator = app.state.orch
    orch.audit.log("export_evidence", target="zip")
    session_payload = _session_export_payload(orch, privacy_safe=True)
    report_html = _render_current_report(orch, privacy_safe=True)
    audit_lines = "\n".join(
        json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        for item in redact_evidence(orch.audit.events())
    )
    gatt_lines = "\n".join(
        json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        for item in redact_evidence(orch.gatt_session.get_state().get("gatt_events", []))
    )
    packet_capture_lines = orch.air_wids.export_recording_text(privacy_safe=True)
    capture_verification: dict[str, Any] = {
        "integrity_status": "NO_CAPTURE",
        "integrity_detail": "Phiên hiện tại chưa có packet capture.",
    }
    recording_name = orch.air_wids.get_recording_status().get("file")
    if recording_name:
        try:
            capture_verification = verify_capture_file(
                orch.air_wids.sessions_dir / str(recording_name)
            )
        except (FileNotFoundError, ValueError) as exc:
            capture_verification = {
                "filename": recording_name,
                "integrity_status": "FAILED",
                "error": str(exc),
            }

    entries: dict[str, str] = {
        "btle_session.json": json.dumps(session_payload, ensure_ascii=False, indent=2),
        "report.html": report_html,
        "devices.csv": orch.export_devices_csv(privacy_safe=True),
        "audit.jsonl": audit_lines + ("\n" if audit_lines else ""),
        "gatt_events.jsonl": gatt_lines + ("\n" if gatt_lines else ""),
        "packet_capture.jsonl": packet_capture_lines,
        "wids_session_index.json": json.dumps(
            orch.air_wids.list_recorded_sessions(), ensure_ascii=False, indent=2
        ),
        "capture_verification.json": json.dumps(
            redact_evidence(capture_verification), ensure_ascii=False, indent=2
        ),
        "privacy_notice.json": json.dumps(
            {
                "privacy_safe": True,
                "redacted": [
                    "device identifiers",
                    "raw GATT payloads",
                    "notification values",
                    "raw Advertisement sections",
                ],
                "included": ["redacted packet_capture.jsonl", "capture verification summary"],
                "note": "Review the local capture separately when raw Advertisement bytes are required.",
            },
            ensure_ascii=False,
            indent=2,
        ),
    }
    file_hashes = {
        name: hashlib.sha256(content.encode("utf-8")).hexdigest()
        for name, content in entries.items()
    }
    files = sorted([*entries, "manifest.json"])
    manifest = {
        "schema_version": session_payload["schema_version"],
        "document_type": "btle_evidence_package",
        "privacy_safe": True,
        "session": session_payload["session"],
        "files": files,
        "file_hashes": file_hashes,
        "capture_verification": capture_verification.get("integrity_status"),
    }
    entries["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2)

    archive = io.BytesIO()
    with ZipFile(archive, "w", compression=ZIP_DEFLATED) as bundle:
        for name in files:
            bundle.writestr(name, entries[name])
    archive_bytes = archive.getvalue()
    if len(archive_bytes) > MAX_EVIDENCE_BYTES:
        raise HTTPException(status_code=413, detail="Evidence ZIP vượt quá giới hạn an toàn.")
    return Response(
        content=archive_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="btle_evidence_package.zip"'
        },
    )


LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _host_without_port(host_header: str) -> str:
    host = (host_header or "").strip()
    if host.startswith("["):
        end = host.find("]")
        return host[1:end].lower() if end != -1 else ""
    return host.partition(":")[0].strip().lower()


def _host_port(host_header: str) -> int | None:
    host = (host_header or "").strip()
    if host.startswith("["):
        end = host.find("]")
        rest = host[end + 1 :] if end != -1 else ""
        return int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
    _, _, port_text = host.partition(":")
    return int(port_text) if port_text.isdigit() else None


def _loopback_origin_allowed(origin: str | None, host_header: str) -> bool:
    """Accept same-port loopback Origins so the UI works on non-8000 ports."""
    if not origin:
        return False
    try:
        parsed = urlsplit(origin)
        origin_port = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    if (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
        return False
    request_port = _host_port(host_header)
    if origin_port is not None and request_port is not None and origin_port != request_port:
        return False
    return True


def is_allowed_ws_request(
    *,
    host: str | None,
    origin: str | None,
    token: str | None,
    expected_token: str,
) -> bool:
    """Validate loopback host, same-port origin, and session token."""
    if not host or not origin or not token:
        return False
    if not secrets.compare_digest(token, expected_token):
        return False
    if _host_without_port(host) not in LOOPBACK_HOSTS:
        return False
    return _loopback_origin_allowed(origin, host)


@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket) -> None:
    orch = _orch(websocket)
    token = websocket.query_params.get("token")
    origin = websocket.headers.get("origin")
    host = websocket.headers.get("host")
    if not is_allowed_ws_request(
        host=host,
        origin=origin,
        token=token,
        expected_token=orch.websocket_token,
    ):
        await websocket.close(code=1008)
        return
    await websocket.accept()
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
