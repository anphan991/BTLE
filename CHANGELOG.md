# Changelog

## Unreleased (3.0.0 Updates - 2026-12-13)

### Added

- Default Settings exposure check (`REAL-GATT-DEFAULT-SETTINGS`) in `red_team/real_ble_auditor.py`, deducting `-14` per finding (capped at `-28`) in `compute_security_grade`, with vendor hardening guidance and Web UI Tab 2 filter (`Cấu hình mặc định`).
- Known service signatures `0xFFF0` (`Vendor Default Config / Control`) and `0xFFE0` (`HM-10 / Serial Default UART`) in `ble_core/adv_dissector.py`.
- Controlled DoS resilience probes (`connection_flood`, `write_flood`, `read_flood`) via `GattSessionManager`, CLI `dos` (`--authorized` + `BTLE_ALLOWED_TARGETS`), and Web API `POST /api/gatt/dos` with synchronized Tab 2 controls.
- Host DoS IDS telemetry (`RealAirWidsMonitor.ingest_host_dos_telemetry`), raising `GATT_CONNECTION_FLOOD_DOS`, `GATT_WRITE_FLOOD_DOS`, and `GATT_READ_FLOOD_DOS`, tracking `att_pps` (`ATT DoS/s` chart series), and adding a 6th `dos` scenario to the Lab Simulator.
- Web API `POST /api/session/reset` and header button `Phiên mới`, plus Tab 2 `Làm mới GATT` and `Làm mới dịch vụ` (`uncached`) toggle.
- Preloaded `0xFFF0` Default Settings sample and synthetic DoS IDS telemetry in `Nạp Demo` (`POST /api/demo/load`).
- Five additional offline regression tests (`24` total in `tests/test_offline.py`).

### Changed

- Mode-bound one-time scope tokens (`write`, `connection_flood`, `write_flood`, `read_flood`) in `RealBleOrchestrator`, clamping `connection_flood` to `3..25` cycles and `read_flood`/`write_flood` to `5..50` attempts.
- WinRT connection handling defaults to `uncached=False` in `build_winrt_client_kwargs` (with explicit opt-in refresh), auto-reconnects after audit when `keep_connected=True`, and reconnects on demand (`_ensure_connected_unlocked`) for repeated live reads/writes/bursts.

## 3.0.0 - 2026-12-12

### Added

- Offline capture forensics (`ble_core.capture_forensics.verify_capture_file`):
  validates header, schema, packet sequence and SHA-256 chain without replaying
  packets into WIDS; reports per-line errors, sources, devices and chain head.
- CLI commands `dissect` and `capture-verify`, plus `--version`.
- Web API `GET /api/wids/sessions/{filename}/verify`, UI button
  `Xác minh toàn vẹn`, and a `Verify capture` MCP tool.
- Evidence ZIP now includes `capture_verification.json` and SHA-256 hashes for
  every other file in `manifest.json`.
- WIDS rule `WHITELIST_NAME_IMPERSONATION` for a non-whitelisted MAC advertising
  the trusted label of a different whitelisted device.
- WIDS `alert_stats` in snapshots (by severity, rule and triage status), shown
  in the Web UI alert panel.
- Hex Inspector output for CRC32, CRC-16/CCITT-FALSE, SUM8, XOR8, Base64 and
  UTF-16LE.
- GATT findings `REAL-GATT-WRITE-WITHOUT-RESPONSE` and
  `REAL-GATT-UNAUTHENTICATED-NOTIFY` when the link is not encrypted.
- MCP `ble_hex_inspect` tool.
- Four additional offline regression tests (18 total) and capture verification
  coverage in the Web UI smoke test.

### Changed

- `inspect_and_audit_real_device` validates the target address before connecting.
- WebSocket Origin validation derives the allowed port from the request Host
  instead of hardcoding 8000; the UI reconnects with exponential backoff.
- Demo WIDS events use the current time instead of 1970 timestamps.
- Lab simulation packets are anchored so the final packet is generated at the
  current time.
- Snapshot IDs include microseconds and retry with a UUID suffix on collision.

### Fixed

- Malformed `Content-Length` no longer raises an unhandled 500.
- RPA correlation no longer labels two simultaneously present MACs as a
  handover; the gap window is bounded to -3..120 seconds.
- Evidence export no longer builds the manifest before its file contents.

### Compatibility

- Capture schema remains version 1 and legacy `legacy_wids_jsonl` files are
  reported as `LEGACY_UNVERIFIED`.
- Evidence manifest keeps `files` as a list of names; hashes live in the new
  `file_hashes` object, so existing consumers keep working.
- Hex Inspector keeps existing keys and only adds new ones.
