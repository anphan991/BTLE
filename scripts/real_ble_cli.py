"""CLI Core for real-world Laptop BLE Scan, Enumeration, Read/Write Audit, and Air WIDS."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import sys
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ble_core.capture_forensics import verify_capture_file  # noqa: E402
from ble_core.exporters import (  # noqa: E402
    format_enum_markdown,
    format_enum_table,
    format_json_pretty,
    format_scan_markdown,
    format_scan_table,
    save_text_output,
)
from ble_core.schema import normalize_scan_payload, with_document_metadata  # noqa: E402
from ble_core.validation import bounded_duration  # noqa: E402
from ble_core.version import __version__  # noqa: E402
from blue_team_wids.real_air_wids import RealAirWidsMonitor  # noqa: E402
from red_team.gatt_session import GattSessionManager  # noqa: E402
from red_team.real_ble_auditor import (  # noqa: E402
    BluetoothUnavailableError,
    inspect_and_audit_real_device,
    parse_write_payload,
    read_gatt_characteristic_once,
    require_configured_write_scope,
    scan_real_ble_devices,
    write_gatt_characteristic_once,
)
from reports.generator import render_security_report, save_security_report  # noqa: E402


def _emit_formatted(
    data: Any,
    *,
    fmt: str,
    table_text: str,
    markdown_text: str,
    output_path: str | None,
) -> None:
    if fmt == "json":
        rendered = format_json_pretty(data)
    elif fmt == "markdown":
        rendered = markdown_text
    else:
        rendered = table_text

    print(rendered)
    if output_path:
        saved = save_text_output(rendered, output_path)
        print(f"\n[SAVED] Exported {fmt} output to {saved}")


def cmd_dissect(input_path: str, fmt: str, output_path: str | None) -> None:
    """Re-dissect an offline scan JSON file without touching Bluetooth hardware."""
    path = Path(input_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file scan '{input_path}'.")
    if path.stat().st_size > 2_000_000:
        raise ValueError("File scan vượt quá giới hạn 2 MB.")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("File scan phải chứa một object JSON.")
    normalized = normalize_scan_payload(payload, source="import")
    devices = normalized["devices"]
    _emit_formatted(
        normalized,
        fmt=fmt,
        table_text=format_scan_table(devices),
        markdown_text=format_scan_markdown(devices),
        output_path=output_path,
    )


def cmd_capture_verify(input_path: str, fmt: str, output_path: str | None) -> bool:
    """Verify hash-chain integrity of an offline .jsonl capture."""
    result = verify_capture_file(input_path)
    table_text = (
        f"Capture      : {result['filename']} ({result['size_bytes']} bytes)\n"
        f"Format       : {result['capture_format']}\n"
        f"Integrity    : {result['integrity_status']}\n"
        f"Packets      : {result['packet_count']} ({result['verified_packets']} verified)\n"
        f"Unique MACs  : {result['unique_addresses']}\n"
        f"Sources      : {result['source_counts'] or '-'}\n"
        f"SHA-256 head : {result['hash_chain_head'] or '-'}\n"
        f"Errors       : {len(result['errors'])}"
    )
    md_text = (
        f"# BLE Capture Verification\n\n"
        f"- **File:** `{result['filename']}`\n"
        f"- **Format:** `{result['capture_format']}`\n"
        f"- **Integrity:** `{result['integrity_status']}`\n"
        f"- **Packets:** {result['packet_count']} ({result['verified_packets']} verified)\n"
        f"- **Unique MACs:** {result['unique_addresses']}\n"
        f"- **SHA-256 chain head:** `{result['hash_chain_head'] or '-'}`\n"
    )
    _emit_formatted(
        with_document_metadata(
            result, document_type="capture_verification", source="offline"
        ),
        fmt=fmt,
        table_text=table_text,
        markdown_text=md_text,
        output_path=output_path,
    )
    return result["integrity_status"] in {"VERIFIED", "EMPTY"}


async def cmd_scan(
    duration: float,
    verbose: bool,
    scanning_mode: str,
    fmt: str,
    output_path: str | None,
) -> None:
    devices = await scan_real_ble_devices(
        duration_s=bounded_duration(duration, minimum=1.0, maximum=15.0),
        scanning_mode=scanning_mode,
    )
    table_text = format_scan_table(devices)
    if verbose and fmt == "table":
        extra_lines = [table_text, ""]
        for dev in devices:
            frames = ", ".join(dev["ecosystem"]["frames"]) or "-"
            flags = ", ".join(dev["raw_adv"]["flags_decoded"]) or "-"
            svcs = ", ".join(dev["service_uuids"]) or "-"
            extra_lines.append(
                f"[{dev['address']}] {dev['name']} | Flags={dev['raw_adv']['flags_hex'] or '-'} ({flags}) | Frames={frames} | Services={svcs}"
            )
        table_text = "\n".join(extra_lines)

    _emit_formatted(
        with_document_metadata(
            {"count": len(devices), "devices": devices},
            document_type="ble_scan",
            source="live",
        ),
        fmt=fmt,
        table_text=table_text,
        markdown_text=format_scan_markdown(devices),
        output_path=output_path,
    )


async def cmd_enum(
    address: str,
    read_chars: bool,
    fmt: str,
    output_path: str | None,
    export_html: bool,
) -> None:
    report = with_document_metadata(
        await inspect_and_audit_real_device(address, read_chars=read_chars),
        document_type="gatt_audit",
        source="live",
    )
    _emit_formatted(
        report,
        fmt=fmt,
        table_text=format_enum_table(report),
        markdown_text=format_enum_markdown(report),
        output_path=output_path,
    )

    if export_html:
        html = render_security_report(
            target_name=report["name"],
            target_address=report["address"],
            target_mode="REAL_HARDWARE",
            gatt_tree=report["gatt_tree"],
            findings=report["findings"],
            wids_alerts=[],
            mtu_size=report.get("mtu_size"),
        )
        out = save_security_report(html)
        print(f"[SAVED] HTML report: {out}")


async def cmd_read(
    address: str,
    char_uuid: str,
    fmt: str,
    output_path: str | None,
) -> None:
    res = await read_gatt_characteristic_once(address, char_uuid)
    decoded = res["decoded"]
    table_text = (
        f"Target      : {res['name']} ({res['address']})\n"
        f"Char UUID   : {res['characteristic_uuid']} ({res['label']})\n"
        f"Status      : {res['status']}\n"
        f"Preview     : {decoded['preview']}\n"
        f"Hex ({decoded['length']}B) : {decoded['hex']}\n"
        f"Integers    : {decoded['ints'] or '-'}"
    )
    md_text = (
        f"# GATT Characteristic Read\n\n"
        f"- **Target:** {res['name']} (`{res['address']}`)\n"
        f"- **Characteristic:** {res['label']} (`{res['characteristic_uuid']}`)\n"
        f"- **Status:** `{res['status']}`\n"
        f"- **Decoded Preview:** `{decoded['preview']}`\n"
        f"- **Raw Hex ({decoded['length']} bytes):** `{decoded['hex']}`\n"
    )
    _emit_formatted(
        with_document_metadata(res, document_type="gatt_read", source="live"),
        fmt=fmt,
        table_text=table_text,
        markdown_text=md_text,
        output_path=output_path,
    )


async def cmd_write(
    address: str,
    char_uuid: str,
    raw_data: str,
    encoding: str,
    with_response: bool,
    fmt: str,
    output_path: str | None,
    authorized: bool,
) -> None:
    payload = parse_write_payload(raw_data, encoding=encoding)  # type: ignore[arg-type]
    res = await write_gatt_characteristic_once(
        address, char_uuid, payload, response=with_response, authorized=authorized
    )
    table_text = (
        f"Target        : {res['name']} ({res['address']})\n"
        f"Char UUID     : {res['characteristic_uuid']} ({res['label']})\n"
        f"Response Mode : {res['response_mode']}\n"
        f"Payload ({res['payload_len']}B) : 0x{res['payload_hex']}\n"
        f"Auth Result   : {res['status']}"
    )
    if res.get("warning"):
        table_text += f"\nWarning       : {res['warning']}"
    md_text = (
        f"# GATT Characteristic Write Verification\n\n"
        f"- **Target:** {res['name']} (`{res['address']}`)\n"
        f"- **Characteristic:** {res['label']} (`{res['characteristic_uuid']}`)\n"
        f"- **Response Mode:** `{res['response_mode']}`\n"
        f"- **Payload ({res['payload_len']} bytes):** `0x{res['payload_hex']}`\n"
        f"- **Auth Result:** `{res['status']}`\n"
    )
    _emit_formatted(
        with_document_metadata(res, document_type="gatt_write", source="live"),
        fmt=fmt,
        table_text=table_text,
        markdown_text=md_text,
        output_path=output_path,
    )


async def cmd_dos(
    address: str,
    mode: str,
    char_uuid: str | None,
    count: int,
    raw_data: str,
    encoding: str,
    with_response: bool,
    fmt: str,
    output_path: str | None,
    authorized: bool,
) -> None:
    if not authorized:
        raise PermissionError("DoS probe bị chặn. Cần truyền --authorized và đặt BTLE_ALLOWED_TARGETS.")
    require_configured_write_scope(address)
    session = GattSessionManager()
    wids = RealAirWidsMonitor()
    try:
        if mode == "connection_flood":
            res = await session.probe_connection_flood(address, cycles=count, authorized=True)
        else:
            if not char_uuid:
                raise ValueError(f"Chế độ {mode} yêu cầu truyền --uuid.")
            await session.connect_and_inspect(address, read_chars=False, keep_connected=True)
            if mode == "write_flood":
                payload = parse_write_payload(raw_data, encoding=encoding)  # type: ignore[arg-type]
                res = await session.probe_write_burst(
                    char_uuid, payload, count=count, response=with_response, authorized=True
                )
            else:
                res = await session.probe_read_rate_limit(char_uuid, count=count)

        alerts = wids.ingest_host_dos_telemetry(
            event_type=mode,
            address=res.get("address") or address,
            name=res.get("name") or address,
            attempts=int(res.get("attempts", 0)),
            succeeded=int(res.get("succeeded", 0)),
            failed=int(res.get("failed", 0)),
            dropped=bool(res.get("dropped", False)),
            window_duration_s=float(res.get("elapsed_s", 1.0)),
            char_uuid=char_uuid,
        )
        output_doc = {**res, "ids_alerts": [a.to_dict() for a in alerts]}
        table_text = (
            f"Target   : {res.get('name', address)} ({res.get('address', address)})\n"
            f"Mode     : {mode}\n"
            f"Attempts : {res.get('attempts')} (OK={res.get('succeeded')}, Fail={res.get('failed')}, Dropped={res.get('dropped')})\n"
            f"Latency  : avg={res.get('avg_ms')}ms (min={res.get('min_ms')}ms, max={res.get('max_ms')}ms)\n"
            f"Posture  : {res.get('posture')}\n"
            f"IDS Alert: {alerts[0].rule_id + ' - ' + alerts[0].message if alerts else 'None'}"
        )
        md_text = (
            f"# BLE DoS Resilience Probe ({mode})\n\n"
            f"- **Target:** {res.get('name', address)} (`{res.get('address', address)}`)\n"
            f"- **Attempts:** `{res.get('attempts')}` (Succeeded=`{res.get('succeeded')}`, Failed=`{res.get('failed')}`, Dropped=`{res.get('dropped')}`)\n"
            f"- **Posture:** `{res.get('posture')}`\n"
            f"- **IDS Alerts Triggered:** `{len(alerts)}`\n"
        )
        _emit_formatted(
            with_document_metadata(output_doc, document_type="gatt_dos_probe", source="live"),
            fmt=fmt,
            table_text=table_text,
            markdown_text=md_text,
            output_path=output_path,
        )
    finally:
        await session.disconnect()


async def cmd_monitor(duration: float, csv_out: str | None) -> None:
    duration = bounded_duration(duration, minimum=2.0, maximum=300.0)
    monitor = RealAirWidsMonitor()
    await monitor.start()
    print(f"Monitoring real 2.4 GHz BLE air traffic for {duration}s...")
    try:
        for _ in range(int(duration)):
            await asyncio.sleep(1.0)
            snap = monitor.get_snapshot()
            print(
                f"  ADV_PPS={snap['adv_pps']:5.1f} | UniqueMACs(3s)={snap['unique_macs_window']:>2} "
                f"| TotalDevices={snap['total_devices_seen']:>2} | PrivacyGroups={len(snap['privacy_groups'])} "
                f"| Alerts={snap['alert_count']}"
            )
            for alert in snap["alerts"][:3]:
                print(f"    -> [{alert['severity']}] {alert['rule_id']}: {alert['message']}")
    finally:
        if csv_out:
            out_path = save_text_output(monitor.export_devices_csv(), csv_out)
            print(f"Saved CSV device table: {out_path}")
        await monitor.stop()


def _add_format_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "-f",
        "--format",
        choices=["table", "json", "markdown"],
        default="table",
        help="Output format (table, json, markdown)",
    )
    p.add_argument("-o", "--output", default=None, help="Optional output file path")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="BTLE Security Auditor CLI (Scan, Dissect, Enum, Read, Write, Air WIDS)"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"BTLE Security Auditor {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_dissect = sub.add_parser(
        "dissect", help="Offline - re-dissect a saved scan JSON file"
    )
    p_dissect.add_argument("-i", "--input", required=True, help="Path to scan JSON file")
    _add_format_args(p_dissect)

    p_verify = sub.add_parser(
        "capture-verify", help="Offline - verify a .jsonl capture hash chain"
    )
    p_verify.add_argument("-i", "--input", required=True, help="Path to .jsonl capture")
    _add_format_args(p_verify)

    p_scan = sub.add_parser("scan", help="Scan - dissect nearby BLE advertisements")
    p_scan.add_argument("--duration", type=float, default=4.0)
    p_scan.add_argument("-v", "--verbose", action="store_true", help="Include raw flags - frames")
    p_scan.add_argument("--mode", choices=["active", "passive"], default="active")
    _add_format_args(p_scan)

    p_enum = sub.add_parser("enum", help="Enumerate GATT Services - Characteristics")
    p_enum.add_argument("-m", "--mac", required=True, help="Target BLE MAC address")
    p_enum.add_argument("--no-read", action="store_true", help="Skip reading values")
    p_enum.add_argument("--export-html", action="store_true", help="Also save standalone HTML report")
    _add_format_args(p_enum)

    p_insp = sub.add_parser("inspect", help="Alias for enum (positional MAC)")
    p_insp.add_argument("address", help="Target BLE MAC address")
    p_insp.add_argument("--no-read", action="store_true")
    p_insp.add_argument("--export", action="store_true", help="Save standalone HTML report")
    _add_format_args(p_insp)

    p_read = sub.add_parser("read", help="Read a specific GATT Characteristic")
    p_read.add_argument("-m", "--mac", required=True, help="Target BLE MAC address")
    p_read.add_argument("-u", "--uuid", required=True, help="Characteristic UUID")
    _add_format_args(p_read)

    p_write = sub.add_parser("write", help="Write data to a Characteristic to test auth protection")
    p_write.add_argument("-m", "--mac", required=True, help="Target BLE MAC address")
    p_write.add_argument("-u", "--uuid", required=True, help="Characteristic UUID")
    p_write.add_argument("-d", "--data", required=True, help="Payload text or hex bytes")
    p_write.add_argument("--encoding", choices=["utf8", "hex"], default="utf8")
    p_write.add_argument("--no-response", action="store_true", help="Use Write Without Response")
    p_write.add_argument(
        "--authorized",
        action="store_true",
        help="Xác nhận target thuộc scope kiểm tra được phép",
    )
    _add_format_args(p_write)

    p_mon = sub.add_parser("monitor", help="Run passive BLE Air WIDS monitor")
    p_mon.add_argument("--duration", type=float, default=15.0)
    p_mon.add_argument("--csv", default=None, help="Export observed devices to CSV path")

    p_dos = sub.add_parser(
        "dos",
        help="Authorized DoS resilience probe (connection_flood, write_flood, read_flood)",
    )
    p_dos.add_argument("-m", "--mac", required=True, help="Target BLE MAC address")
    p_dos.add_argument(
        "--mode",
        choices=["connection_flood", "write_flood", "read_flood"],
        default="connection_flood",
    )
    p_dos.add_argument("-u", "--uuid", default=None, help="Characteristic UUID (for write_flood/read_flood)")
    p_dos.add_argument("--count", type=int, default=8, help="Number of bursts/cycles")
    p_dos.add_argument("-d", "--data", default="01", help="Payload for write_flood")
    p_dos.add_argument("--encoding", choices=["utf8", "hex"], default="hex")
    p_dos.add_argument("--with-response", action="store_true", help="Use Write With Response in write_flood")
    p_dos.add_argument(
        "--authorized",
        action="store_true",
        help="Xác nhận target thuộc scope kiểm tra được phép",
    )
    _add_format_args(p_dos)

    args = parser.parse_args()
    try:
        if args.command == "dissect":
            cmd_dissect(args.input, args.format, args.output)
        elif args.command == "capture-verify":
            if not cmd_capture_verify(args.input, args.format, args.output):
                sys.exit(4)
        elif args.command == "scan":
            asyncio.run(
                cmd_scan(args.duration, args.verbose, args.mode, args.format, args.output)
            )
        elif args.command == "enum":
            asyncio.run(
                cmd_enum(args.mac, not args.no_read, args.format, args.output, args.export_html)
            )
        elif args.command == "inspect":
            asyncio.run(
                cmd_enum(args.address, not args.no_read, args.format, args.output, args.export)
            )
        elif args.command == "read":
            asyncio.run(cmd_read(args.mac, args.uuid, args.format, args.output))
        elif args.command == "write":
            asyncio.run(
                cmd_write(
                    args.mac,
                    args.uuid,
                    args.data,
                    args.encoding,
                    not args.no_response,
                    args.format,
                    args.output,
                    args.authorized,
                )
            )
        elif args.command == "monitor":
            asyncio.run(cmd_monitor(args.duration, args.csv))
        elif args.command == "dos":
            asyncio.run(
                cmd_dos(
                    args.mac,
                    args.mode,
                    args.uuid,
                    args.count,
                    args.data,
                    args.encoding,
                    args.with_response,
                    args.format,
                    args.output,
                    args.authorized,
                )
            )
    except BluetoothUnavailableError as exc:
        print(f"[BLUETOOTH OFF] {exc}", file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
