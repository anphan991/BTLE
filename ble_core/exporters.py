"""Shared Table, JSON, and Markdown exporters for BLE scans and GATT security audits."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def format_scan_table(devices: list[dict[str, Any]]) -> str:
    """Format dissected BLE scan results as an aligned ASCII table."""
    if not devices:
        return "No BLE devices discovered."
    header = (
        f"{'MAC Address':17s} | {'RSSI':>5s} | {'Conn':4s} | {'Priv':4s} | "
        f"{'Vendor':20s} | {'Category':15s} | {'Name'}"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for dev in devices:
        is_conn = (dev.get("raw_adv") or {}).get("is_connectable")
        conn_flag = "YES" if is_conn is True else "NO" if is_conn is False else "?"
        priv_score = (dev.get("privacy") or {}).get("score", 0)
        cat = (dev.get("ecosystem") or {}).get("category", "Generic BLE")
        lines.append(
            f"{str(dev.get('address', '-')):17s} | "
            f"{int(dev.get('rssi', -127)):>5d} | "
            f"{conn_flag:4s} | "
            f"{int(priv_score):>4d} | "
            f"{str(dev.get('vendor', 'Unknown'))[:20]:20s} | "
            f"{str(cat)[:15]:15s} | "
            f"{dev.get('name', '<Unnamed>')}"
        )
    return "\n".join(lines)


def format_scan_markdown(devices: list[dict[str, Any]]) -> str:
    """Format dissected BLE scan results as a GitHub-Flavored Markdown report."""
    lines = [
        "# BTLE Scan Report",
        "",
        f"Total devices discovered: **{len(devices)}**",
        "",
        "| MAC Address | Name | RSSI (dBm) | Connectable | Address Type | Vendor | Category | Privacy Score | Ecosystem Frames |",
        "| :--- | :--- | ---: | :---: | :--- | :--- | :--- | ---: | :--- |",
    ]
    for dev in devices:
        is_conn = (dev.get("raw_adv") or {}).get("is_connectable")
        conn_str = "Yes" if is_conn is True else "No" if is_conn is False else "Unknown"
        addr_type = (dev.get("address_info") or {}).get("address_type", "Unknown")
        cat = (dev.get("ecosystem") or {}).get("category", "Generic BLE")
        priv = (dev.get("privacy") or {}).get("score", 0)
        frames = ", ".join((dev.get("ecosystem") or {}).get("frames", [])) or "-"
        name = str(dev.get("name", "<Unnamed>")).replace("|", "\\|")
        vendor = str(dev.get("vendor", "Unknown")).replace("|", "\\|")
        lines.append(
            f"| `{dev.get('address', '-')}` | {name} | {dev.get('rssi', '-')} | {conn_str} | "
            f"{addr_type} | {vendor} | {cat} | {priv}/100 | {frames} |"
        )
    return "\n".join(lines) + "\n"


def format_enum_table(report: dict[str, Any]) -> str:
    """Format GATT enumeration and security findings as readable console text."""
    lines = [
        f"=== GATT ENUMERATION & SECURITY AUDIT: {report.get('name')} ({report.get('address')}) ===",
        f"ATT MTU        : {report.get('mtu_size')}",
        f"Summary        : {report.get('summary')}",
        f"Findings Count : {len(report.get('findings', []))} -> {report.get('severity_counts')}",
        "",
    ]
    for svc in report.get("gatt_tree", []):
        lines.append(f"[Service] {svc.get('label')} ({svc.get('uuid')}) [{svc.get('handle')}]")
        for ch in svc.get("characteristics", []):
            props = ", ".join(ch.get("properties", []))
            extra = f" | READ={ch.get('read_status')}"
            if ch.get("preview"):
                hex_val = (ch.get("decoded") or {}).get("hex", "")
                extra += f" ('{ch['preview']}', {hex_val})"
            lines.append(f"  - {ch.get('label')} ({ch.get('uuid')}) [{ch.get('handle')}] ({props}){extra}")
            for desc in ch.get("descriptors", []):
                d_prev = f" -> '{desc['preview']}'" if desc.get("preview") else ""
                lines.append(f"      * Desc: {desc.get('label')} [{desc.get('handle')}]{d_prev}")

    findings = report.get("findings", [])
    if findings:
        lines.append("\nSecurity & Privacy Findings:")
        for item in findings:
            lines.append(
                f"  [{item.get('severity')}] {item.get('finding_id')}: {item.get('title')} -> {item.get('evidence')}"
            )
    else:
        lines.append("\nNo unauthenticated security exposures found.")
    return "\n".join(lines)


def format_enum_markdown(report: dict[str, Any]) -> str:
    """Format GATT enumeration & audit report as Vietnamese Markdown with Grade & Vendor Remediation."""
    summary = report.get("summary") or {}
    sev = report.get("severity_counts") or {}
    grade = report.get("security_grade") or {}
    grade_str = f"{grade.get('grade', '-')} ({grade.get('score', '-')}/100 - {grade.get('label_vi', '')})" if grade else "-"
    lines = [
        f"# Báo cáo Kiểm toán Bảo mật BTLE GATT: {report.get('name', 'Unknown')}",
        "",
        f"- **Địa chỉ MAC:** `{report.get('address', '-')}`",
        f"- **ATT MTU:** `{report.get('mtu_size', '-')}`",
        f"- **Xếp hạng An toàn (Security Grade):** **{grade_str}**",
        f"- **Services / Characteristics:** {summary.get('services', 0)} / {summary.get('characteristics', 0)}",
        f"- **Đọc không xác thực / Cổng ghi (Write):** {summary.get('readable_allowed', 0)} / {summary.get('writable', 0)}",
        f"- **Phân bổ mức độ:** CRITICAL={sev.get('CRITICAL', 0)}, HIGH={sev.get('HIGH', 0)}, MEDIUM={sev.get('MEDIUM', 0)}, LOW={sev.get('LOW', 0)}",
        "",
        "## Cây dịch vụ GATT (Services & Characteristics)",
        "",
        "| Service | Characteristic | Handle | Properties | Trạng thái đọc | Giá trị giải mã |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for svc in report.get("gatt_tree", []):
        svc_name = str(svc.get("label", "-")).replace("|", "\\|")
        for ch in svc.get("characteristics", []):
            ch_name = str(ch.get("label", "-")).replace("|", "\\|")
            props = ", ".join(ch.get("properties", []))
            preview = str(ch.get("preview", "") or "-").replace("|", "\\|")
            lines.append(
                f"| {svc_name} (`{svc.get('uuid')}`) | {ch_name} (`{ch.get('uuid')}`) | "
                f"`{ch.get('handle')}` | `{props}` | {ch.get('read_status')} | `{preview}` |"
            )

    findings = report.get("findings", [])
    lines.extend(["", "## Chi tiết Phát hiện Bảo mật & Khuyến nghị theo Hãng", ""])
    if findings:
        for item in findings:
            vr = item.get("vendor_remediation") or {}
            lines.extend(
                [
                    f"### [{item.get('severity')}] {item.get('title')}",
                    f"- **Mã phát hiện:** `{item.get('finding_id')}`",
                    f"- **UUID mục tiêu:** `{item.get('characteristic_uuid')}`",
                    f"- **Bằng chứng:** {item.get('evidence')}",
                    f"- **Xác minh / Độ tin cậy:** `{item.get('verification', '-')}` / `{item.get('confidence', '-')}`",
                    f"- **Tác động:** {item.get('impact')}",
                    f"- **Khắc phục chung:** {item.get('remediation')}",
                ]
            )
            if vr:
                lines.append(f"- **Gợi ý vá theo nền tảng ({vr.get('platform')}):** {vr.get('advice_vi')} (`{vr.get('snippet')}`)")
            lines.append("")
    else:
        lines.append("Không phát hiện lỗ hổng đọc/ghi trái phép trong phạm vi đã kiểm tra.\n")

    return "\n".join(lines)


def format_json_pretty(data: Any) -> str:
    """Serialize payload to UTF-8 formatted JSON."""
    return json.dumps(data, indent=2, ensure_ascii=False)


def save_text_output(content: str, output_path: str | Path) -> Path:
    """Write exported text/JSON/Markdown to disk, creating parent folders if needed."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
