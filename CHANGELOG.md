# Changelog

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
