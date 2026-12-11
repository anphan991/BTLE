"""Interactive persistent BLE GATT session manager for live reads & Notify/Indicate streaming."""

from __future__ import annotations

import asyncio
from collections import deque
import hashlib
import time
from typing import Any

from bleak import BleakClient
from bleak.backends.device import BLEDevice
from bleak.exc import (
    BleakBluetoothNotAvailableError,
    BleakDeviceNotFoundError,
    BleakError,
)

from ble_core.adv_dissector import resolve_uuid_label
from ble_core.security_intel import (
    compare_gatt_snapshots,
    compute_security_grade,
)
from ble_core.validation import validate_payload_size, validate_uuid
from red_team.real_ble_auditor import (
    BluetoothUnavailableError,
    build_winrt_client_kwargs,
    decode_gatt_value,
    enumerate_and_audit_client,
    format_bleak_error,
    get_link_security_context,
)


class GattSessionManager:
    """Manages an interactive BLE GATT connection for live characteristic reads and notifications."""

    def __init__(self, max_events: int = 200) -> None:
        self._client: BleakClient | None = None
        self._lock = asyncio.Lock()
        self.address: str = ""
        self.name: str = ""
        self.mtu_size: int | None = None
        self.connected: bool = False
        self.last_error: str | None = None
        self.last_report: dict[str, Any] = {}
        self.subscriptions: dict[str, str] = {}
        self.verified_unauth_writes: set[str] = set()
        self._last_adv_info: dict[str, Any] | None = None
        self.notify_events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self.gatt_events: deque[dict[str, Any]] = deque(maxlen=max_events)

    def _record_event(
        self,
        event_type: str,
        *,
        status: str = "OBSERVED",
        char_uuid: str | None = None,
        payload: bytes | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Record host-level GATT activity without storing raw payload bytes."""
        event: dict[str, Any] = {
            "timestamp": time.time(),
            "event_type": event_type,
            "status": status,
            "address": self.address or None,
            "uuid": char_uuid,
            "label": resolve_uuid_label(char_uuid) if char_uuid else None,
            "payload_len": len(payload) if payload is not None else None,
            "payload_sha256": hashlib.sha256(payload).hexdigest() if payload is not None else None,
            "details": details or {},
        }
        self.gatt_events.appendleft(event)

    def _on_disconnect(self, _client: BleakClient) -> None:
        self.connected = False
        self.subscriptions.clear()
        self._record_event("disconnect", status="CALLBACK")

    async def disconnect(self) -> dict[str, Any]:
        """Unsubscribe all notifications and disconnect the active BleakClient cleanly."""
        async with self._lock:
            target = self.address or None
            await self._disconnect_unlocked()
            self._record_event("disconnect", status="REQUESTED", details={"target": target})
            return self.get_state()

    async def _disconnect_unlocked(self) -> None:
        client = self._client
        self._client = None
        self.connected = False
        active_uuids = list(self.subscriptions.keys())
        self.subscriptions.clear()

        if client is not None:
            for char_uuid in active_uuids:
                try:
                    await asyncio.wait_for(client.stop_notify(char_uuid), timeout=1.5)
                except Exception:
                    pass
            try:
                if client.is_connected:
                    await asyncio.wait_for(client.disconnect(), timeout=3.0)
            except Exception:
                pass

    async def connect_and_inspect(
        self,
        address: str,
        *,
        read_chars: bool = True,
        keep_connected: bool = True,
        timeout_s: float = 8.0,
        ble_device: BLEDevice | None = None,
        adv_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Connect to a real BLE device, enumerate/audit GATT, and optionally stay connected."""
        if adv_info:
            raw_adv = adv_info.get("raw_adv") or {}
            if raw_adv.get("is_connectable") is False:
                adv_type = raw_adv.get("adv_type", "NON_CONNECTABLE")
                self._record_event(
                    "connect_blocked",
                    status="NON_CONNECTABLE",
                    details={"target": address, "adv_type": adv_type},
                )
                raise RuntimeError(
                    f"Thiết bị {address} đang phát gói {adv_type} (Beacon/FindMy/Nearby — chỉ phát quảng bá, "
                    "KHÔNG mở cổng GATT để kết nối). Hãy chọn bộ lọc 'Connectable (GATT Ready)' hoặc mở app "
                    "nRF Connect / LightBlue (Advertiser + GATT Server) trên điện thoại để kiểm thử."
                )

        async with self._lock:
            await self._disconnect_unlocked()
            self.last_error = None
            self.notify_events.clear()
            self.gatt_events.clear()
            self.verified_unauth_writes.clear()
            self._last_adv_info = adv_info
            self.address = address
            self._record_event(
                "connect_attempt",
                status="STARTED",
                details={"read_chars": read_chars, "keep_connected": keep_connected},
            )

            target: BLEDevice | str = ble_device if ble_device is not None else address
            winrt_opts = build_winrt_client_kwargs(adv_info)
            client = BleakClient(
                target,
                timeout=timeout_s,
                disconnected_callback=self._on_disconnect,
                winrt=winrt_opts,
            )
            try:
                await client.connect()
                self._client = client
                self.connected = bool(client.is_connected)
                self.address = address
                self.name = client.name or (adv_info.get("name") if adv_info else None) or address
                self.mtu_size = getattr(client, "mtu_size", None)
                self._record_event(
                    "connect",
                    status="CONNECTED",
                    details={"name": self.name, "mtu_size": self.mtu_size},
                )

                vendor_hint = str((adv_info or {}).get("vendor") or "")
                report = await enumerate_and_audit_client(
                    client,
                    address,
                    read_chars=read_chars,
                    vendor_hint=vendor_hint,
                )
                if adv_info:
                    report["adv_dissection"] = adv_info
                    report["security_grade"] = compute_security_grade(report)
                report["connected"] = self.connected and keep_connected
                self.last_report = report
                self._record_event(
                    "gatt_discovery",
                    status="COMPLETED",
                    details={
                        "services": report.get("summary", {}).get("services", 0),
                        "characteristics": report.get("summary", {}).get("characteristics", 0),
                        "findings": len(report.get("findings", [])),
                    },
                )

                if not keep_connected:
                    await self._disconnect_unlocked()

                return report
            except BleakBluetoothNotAvailableError as exc:
                self.last_error = "Bluetooth unavailable"
                self._record_event("connect", status="BLUETOOTH_UNAVAILABLE", details={"error": str(exc)})
                await self._disconnect_unlocked()
                raise BluetoothUnavailableError(
                    "Bluetooth trên Windows đang tắt hoặc chưa sẵn sàng."
                ) from exc
            except BleakDeviceNotFoundError as exc:
                self.last_error = "Device not found"
                self._record_event("connect", status="DEVICE_NOT_FOUND", details={"error": str(exc)})
                await self._disconnect_unlocked()
                raise RuntimeError(
                    f"Không kết nối được tới {address}. Nguyên nhân thường gặp: thiết bị đã đổi MAC ngẫu nhiên (RPA), "
                    "ngừng phát quảng bá kết nối, hoặc chỉ là beacon không hỗ trợ GATT."
                ) from exc
            except (BleakError, TimeoutError) as exc:
                self.last_error = format_bleak_error(exc)
                self._record_event("connect", status="FAILED", details={"error": self.last_error})
                await self._disconnect_unlocked()
                err_str = format_bleak_error(exc)
                if isinstance(exc, TimeoutError) or "timeout" in err_str.lower():
                    rssi_note = ""
                    if adv_info and adv_info.get("rssi") is not None:
                        rssi_note = f" (RSSI={adv_info['rssi']} dBm)"
                    raise RuntimeError(
                        f"Hết thời gian kết nối tới {address}{rssi_note}. "
                        "Nguyên nhân thường gặp: tín hiệu yếu/ở xa (< -70 dBm), thiết bị vừa đổi MAC ngẫu nhiên (RPA), "
                        "hoặc từ chối bắt tay GATT. Hãy đặt thiết bị sát laptop (RSSI >= -65 dBm) và quét lại."
                    ) from exc
                raise RuntimeError(
                    f"Không kết nối hoặc đọc GATT được từ {address}: {err_str}"
                ) from exc

    def _require_connected_client(self) -> BleakClient:
        if self._client is None or not self._client.is_connected:
            self.connected = False
            raise RuntimeError(
                "Chưa có kết nối GATT đang mở hoặc thiết bị đã tự ngắt kết nối. Hãy bấm Inspect lại."
            )
        return self._client

    def _update_cached_char(
        self, char_uuid: str, *, read_status: str, decoded: dict[str, Any] | None = None
    ) -> None:
        if not self.last_report:
            return
        target_norm = char_uuid.lower()
        for svc in self.last_report.get("gatt_tree", []):
            for ch in svc.get("characteristics", []):
                if str(ch.get("uuid", "")).lower() == target_norm:
                    ch["read_status"] = read_status
                    if decoded is not None:
                        ch["preview"] = decoded["preview"]
                        ch["decoded"] = decoded

    async def read_characteristic(self, char_uuid: str) -> dict[str, Any]:
        """Re-read a single characteristic on the live connected BLE device."""
        char_uuid = validate_uuid(char_uuid)
        async with self._lock:
            client = self._require_connected_client()
            try:
                raw = await asyncio.wait_for(
                    client.read_gatt_char(char_uuid), timeout=3.0
                )
                decoded = decode_gatt_value(bytes(raw), char_uuid)
                self._update_cached_char(char_uuid, read_status="ALLOWED", decoded=decoded)
                self._record_event(
                    "read",
                    status="ALLOWED",
                    char_uuid=char_uuid,
                    payload=bytes(raw),
                    details={"decoded_length": decoded["length"]},
                )
                return {
                    "address": self.address,
                    "uuid": char_uuid,
                    "label": resolve_uuid_label(char_uuid),
                    "status": "ALLOWED",
                    "decoded": decoded,
                    "timestamp": time.time(),
                }
            except Exception as exc:
                status = f"PROTECTED ({format_bleak_error(exc)})"
                self._update_cached_char(char_uuid, read_status=status)
                self._record_event("read", status=status, char_uuid=char_uuid, details={"error": str(exc)})
                raise RuntimeError(f"Không đọc được {char_uuid}: {status}") from exc

    async def write_characteristic(
        self,
        char_uuid: str,
        payload: bytes,
        *,
        response: bool = True,
    ) -> dict[str, Any]:
        """Write explicit payload bytes to a characteristic on the active connected target."""
        char_uuid = validate_uuid(char_uuid)
        payload = validate_payload_size(payload)
        async with self._lock:
            client = self._require_connected_client()
            try:
                await asyncio.wait_for(
                    client.write_gatt_char(char_uuid, payload, response=response),
                    timeout=4.0,
                )
                security_context = get_link_security_context(client)
                verified_unauthenticated = (
                    security_context["paired"] is False
                    and security_context["encrypted"] is False
                )
                if verified_unauthenticated:
                    self.verified_unauth_writes.add(char_uuid.lower())
                if self.last_report:
                    self.last_report["security_grade"] = compute_security_grade(
                        self.last_report,
                        verified_unauth_writes=self.verified_unauth_writes,
                    )
                self._record_event("write", status="ALLOWED", char_uuid=char_uuid, payload=payload, details={"response": response})
                return {
                    "address": self.address,
                    "uuid": char_uuid,
                    "label": resolve_uuid_label(char_uuid),
                    "status": (
                        "VERIFIED_UNAUTHENTICATED_WRITE"
                        if verified_unauthenticated
                        else "ALLOWED_WRITE_OBSERVED"
                    ),
                    "payload_hex": payload.hex(),
                    "payload_len": len(payload),
                    "response_mode": "with-response" if response else "without-response",
                    "security_grade": self.last_report.get("security_grade") if self.last_report else None,
                    "timestamp": time.time(),
                    "verification": "VERIFIED" if verified_unauthenticated else "OBSERVED",
                    "security_context": security_context,
                }
            except Exception as exc:
                status = f"PROTECTED ({format_bleak_error(exc)})"
                self._record_event("write", status=status, char_uuid=char_uuid, payload=payload, details={"response": response, "error": str(exc)})
                return {
                    "address": self.address,
                    "uuid": char_uuid,
                    "label": resolve_uuid_label(char_uuid),
                    "status": status,
                    "payload_hex": payload.hex(),
                    "payload_len": len(payload),
                    "response_mode": "with-response" if response else "without-response",
                    "timestamp": time.time(),
                }

    async def subscribe_characteristic(self, char_uuid: str) -> dict[str, Any]:
        """Subscribe to real-time Notify/Indicate frames from a characteristic."""
        char_uuid = validate_uuid(char_uuid)
        async with self._lock:
            client = self._require_connected_client()
            norm = char_uuid.lower()
            if norm in self.subscriptions:
                return self.get_state()

            label = resolve_uuid_label(char_uuid)

            def on_notify(_sender: Any, data: bytearray) -> None:
                raw = bytes(data)
                decoded = decode_gatt_value(raw, char_uuid)
                self._record_event("notify", status="RECEIVED", char_uuid=char_uuid, payload=raw)
                self.notify_events.appendleft(
                    {
                        "timestamp": time.time(),
                        "address": self.address,
                        "uuid": char_uuid,
                        "label": label,
                        "preview": decoded["preview"],
                        "hex": decoded["hex"],
                        "utf8": decoded["utf8"],
                        "ints": decoded["ints"],
                        "length": decoded["length"],
                    }
                )

            try:
                await asyncio.wait_for(
                    client.start_notify(char_uuid, on_notify), timeout=4.0
                )
                self.subscriptions[norm] = label
                self._record_event("subscribe", status="ENABLED", char_uuid=char_uuid)
                return self.get_state()
            except Exception as exc:
                self._record_event("subscribe", status="FAILED", char_uuid=char_uuid, details={"error": str(exc)})
                raise RuntimeError(
                    f"Không bật Notify trên {char_uuid}: {format_bleak_error(exc)}"
                ) from exc

    async def unsubscribe_characteristic(self, char_uuid: str) -> dict[str, Any]:
        """Stop listening for notifications on a characteristic."""
        char_uuid = validate_uuid(char_uuid)
        async with self._lock:
            client = self._require_connected_client()
            norm = char_uuid.lower()
            try:
                await asyncio.wait_for(client.stop_notify(char_uuid), timeout=2.0)
            except Exception:
                pass
            self.subscriptions.pop(norm, None)
            self._record_event("unsubscribe", status="DISABLED", char_uuid=char_uuid)
            return self.get_state()

    def clear_notifications(self) -> dict[str, Any]:
        self.notify_events.clear()
        return self.get_state()

    async def test_pairing(self) -> dict[str, Any]:
        """Attempt OS pairing on the active connection and compare pre/post GATT accessibility."""
        async with self._lock:
            client = self._require_connected_client()
            before_report = dict(self.last_report) if self.last_report else {}
            pairing_status = "PAIRED_OR_ALREADY_PAIRED"
            pairing_note = "Ghép đôi thành công (hoặc thiết bị đã được ghép đôi trước đó trên Windows)."
            pairing_ok = True

            try:
                await asyncio.wait_for(client.pair(), timeout=15.0)
            except Exception as exc:
                pairing_ok = False
                err_msg = format_bleak_error(exc)
                pairing_status = f"PAIRING_REJECTED_OR_FAILED ({err_msg})"
                pairing_note = (
                    "Không ghép đôi tự động được (thiết bị từ chối Just Works, yêu cầu nhập Passkey trên màn hình, "
                    f"hoặc không hỗ trợ pairing: {err_msg})."
                )

            vendor_hint = str((self._last_adv_info or {}).get("vendor") or "")
            after_report = await enumerate_and_audit_client(
                client,
                self.address,
                read_chars=True,
                vendor_hint=vendor_hint,
            )
            if self._last_adv_info:
                after_report["adv_dissection"] = self._last_adv_info
                after_report["security_grade"] = compute_security_grade(
                    after_report,
                    verified_unauth_writes=self.verified_unauth_writes,
                )
            after_report["connected"] = bool(client.is_connected)
            self.last_report = after_report

            diff = (
                compare_gatt_snapshots(before_report, after_report)
                if before_report
                else None
            )
            self._record_event(
                "pairing",
                status="SUCCESS" if pairing_ok else "FAILED",
                details={"pairing_status": pairing_status},
            )
            return {
                "pairing_ok": pairing_ok,
                "pairing_status": pairing_status,
                "pairing_note": pairing_note,
                "diff": diff,
                "report": after_report,
                "gatt_session": self.get_state(),
            }

    async def probe_read_rate_limit(
        self, char_uuid: str, count: int = 15
    ) -> dict[str, Any]:
        """Send controlled consecutive GATT reads to measure device latency and rate-limit posture."""
        char_uuid = validate_uuid(char_uuid)
        async with self._lock:
            client = self._require_connected_client()
            total = max(5, min(int(count), 25))
            latencies_ms: list[float] = []
            succeeded = 0
            failed = 0
            errors: list[str] = []
            dropped = False

            for _ in range(total):
                if not client.is_connected:
                    dropped = True
                    break
                t0 = time.perf_counter()
                try:
                    await asyncio.wait_for(
                        client.read_gatt_char(char_uuid), timeout=2.0
                    )
                    succeeded += 1
                    latencies_ms.append(round((time.perf_counter() - t0) * 1000.0, 2))
                except Exception as exc:
                    failed += 1
                    errors.append(format_bleak_error(exc))
                    if not client.is_connected:
                        dropped = True
                        break

            avg_ms = (
                round(sum(latencies_ms) / len(latencies_ms), 2)
                if latencies_ms
                else 0.0
            )
            if dropped:
                posture = "CONNECTION_DROPPED (Thiết bị ngắt kết nối khi đọc dồn dập)"
            elif failed > 0:
                posture = f"THROTTLED_OR_ERRORS ({failed}/{total} lần bị từ chối)"
            else:
                posture = "NO_RATE_LIMIT_OBSERVED (Chấp nhận 100% lệnh đọc liên tiếp)"

            result = {
                "address": self.address,
                "uuid": char_uuid,
                "label": resolve_uuid_label(char_uuid),
                "attempts": succeeded + failed,
                "succeeded": succeeded,
                "failed": failed,
                "dropped": dropped,
                "min_ms": min(latencies_ms) if latencies_ms else None,
                "avg_ms": avg_ms,
                "max_ms": max(latencies_ms) if latencies_ms else None,
                "posture": posture,
                "errors": list(dict.fromkeys(errors))[:5],
            }
            self._record_event(
                "rate_limit_probe",
                status=posture.split(" ", 1)[0],
                char_uuid=char_uuid,
                details={
                    "attempts": result["attempts"],
                    "succeeded": succeeded,
                    "failed": failed,
                    "dropped": dropped,
                },
            )
            return result

    def get_state(self) -> dict[str, Any]:
        is_conn = bool(self._client and self._client.is_connected)
        if not is_conn:
            self.connected = False
        return {
            "connected": is_conn,
            "address": self.address,
            "name": self.name,
            "mtu_size": self.mtu_size,
            "subscriptions": [
                {"uuid": u, "label": lbl} for u, lbl in self.subscriptions.items()
            ],
            "notify_events": list(self.notify_events)[:50],
            "gatt_events": list(self.gatt_events)[:100],
            "last_error": self.last_error,
        }
