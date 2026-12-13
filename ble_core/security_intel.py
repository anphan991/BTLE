"""Security grading, GATT snapshot diffing, vendor remediation, and Vietnamese protocol explainer."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

SNAPSHOTS_DIR = Path(__file__).resolve().parent.parent / "data" / "snapshots"

EXPLAINER_TOPICS: dict[str, dict[str, str]] = {
    "rpa": {
        "title": "Resolvable Private Address (RPA - 2 bit MSB = 01)",
        "summary": (
            "Địa chỉ MAC ngẫu nhiên có thể phân giải lại bằng khóa IRK (Identity Resolving Key). "
            "Thiết bị iOS/Android/Windows thường tự động đổi địa chỉ RPA mỗi ~15 phút để tránh bị theo dõi vị trí cố định."
        ),
        "security_note": (
            "Dù đổi MAC, nếu phần payload Manufacturer Data hoặc Service UUIDs vẫn giữ nguyên cấu trúc, "
            "hệ thống giám sát thụ động vẫn có thể gom cụm để truy vết xuyên suốt quá trình xoay MAC."
        ),
    },
    "nrpa": {
        "title": "Non-Resolvable Private Address (NRPA - 2 bit MSB = 00)",
        "summary": (
            "Địa chỉ ngẫu nhiên tạm thời dùng cho các gói quảng bá không kết nối (Beacon/Nearby Share). "
            "Không thể dùng địa chỉ này để kết nối GATT hoặc phân giải ngược danh tính gốc."
        ),
        "security_note": "Mức ẩn danh cao nhất ở tầng MAC; tuy nhiên cần chú ý dữ liệu bên trong payload.",
    },
    "random_static": {
        "title": "Random Static Address (2 bit MSB = 11)",
        "summary": (
            "Địa chỉ ngẫu nhiên tĩnh được giữ cố định trong suốt một chu kỳ cấp nguồn hoặc vĩnh viễn của thiết bị IoT "
            "(VD: Apple FindMy/AirTag khi tách chủ, cảm biến ESP32/Nordic)."
        ),
        "security_note": "Vì không xoay vòng liên tục nên dễ bị đánh dấu nhận diện và theo dõi sự hiện diện theo thời gian.",
    },
    "public_mac": {
        "title": "Public IEEE OUI Address",
        "summary": "Địa chỉ MAC phần cứng cố định do IEEE cấp theo từng nhà sản xuất, gắn chết với chip Bluetooth.",
        "security_note": "Rủi ro quyền riêng tư cao vì bất kỳ máy quét nào cũng nhận diện và theo dõi cố định được thiết bị.",
    },
    "flags": {
        "title": "GAP Flags (AD Type 0x01)",
        "summary": (
            "Cờ trạng thái quảng bá quy định chế độ tìm kiếm (Limited/General Discoverable) và việc thiết bị có hỗ trợ "
            "Bluetooth Classic (BR/EDR) song song hay chỉ chạy BLE (BR/EDR Not Supported)."
        ),
        "security_note": "Nếu thiết bị hỗ trợ cả BR/EDR thì bề mặt tấn công mở rộng sang cả Bluetooth Classic.",
    },
    "tx_power": {
        "title": "TX Power và Path Loss",
        "summary": (
            "TX Power là công suất phát tham chiếu của thiết bị. Lấy (TX Power - RSSI) ra độ suy hao đường truyền (Path Loss dB), "
            "từ đó ước lượng khoảng cách vật lý."
        ),
        "security_note": "Độ bất thường đột ngột về RSSI hoặc TX Power giả mạo có thể là dấu hiệu tấn công đặt thiết bị gần (Evil Twin / Relay).",
    },
    "mtu": {
        "title": "ATT MTU (Maximum Transmission Unit)",
        "summary": (
            "Kích thước gói tin lớn nhất tầng ATT mà Central và Peripheral đàm phán sau khi kết nối (mặc định tối thiểu 23 bytes, "
            "thiết bị hiện đại thường thương lượng tới 247–527 bytes)."
        ),
        "security_note": "MTU lớn cho phép gửi payload dài chỉ trong một gói Write; firmware IoT phải kiểm tra chặt chẽ giới hạn độ dài để tránh tràn bộ đệm.",
    },
    "att_0x05": {
        "title": "Được bảo vệ - ATT Error 0x05 (INSUFFICIENT_AUTHENTICATION)",
        "summary": (
            "Mã lỗi chuẩn của giao thức ATT do thiết bị trả về khi bạn gửi lệnh Read hoặc Write mà liên kết chưa được ghép đôi/xác thực."
        ),
        "security_note": (
            "Đây là DẤU HIỆU AN TOÀN CHUẨN MỰC (Best Practice): chứng minh Characteristic đã được khóa bằng cơ chế bảo mật tầng liên kết."
        ),
    },
    "cccd_0x2902": {
        "title": "CCCD (Client Characteristic Configuration Descriptor - 0x2902)",
        "summary": (
            "Descriptor 2-byte điều khiển việc bật/tắt thông báo tự động (Bit 0 = Notify, Bit 1 = Indicate) từ thiết bị gửi về máy khách."
        ),
        "security_note": "Khi bật Notify hoặc Indicate, mọi thay đổi dữ liệu trên Characteristic được đẩy về liên tục qua WebSocket.",
    },
    "grade": {
        "title": "Hệ thống Chấm điểm Bảo mật (Grade A-F)",
        "summary": (
            "Chấm từ 100 điểm trừ dần theo mức độ nghiêm trọng: đọc cleartext nhạy cảm (-28), cổng OTA/DFU mở (-22), "
            "ghi không xác thực (-18), cấu hình mặc định (-14), dịch vụ HID (-12), lộ metadata phần cứng (-4), dùng MAC tĩnh (-8)."
        ),
        "security_note": "A (>=90): Rất tốt | B (75-89): Khá | C (60-74): Trung bình | D (40-59): Yếu | F (<40): Nguy hiểm.",
    },
    "default_settings": {
        "title": "Rà soát Cấu hình mặc định (Default Settings)",
        "summary": (
            "Kiểm tra xem thiết bị có giữ nguyên tên mặc định của chip/module, để mật khẩu/PIN yếu (1234, 0000, admin) "
            "hoặc mở quyền Write tự do trên các dịch vụ cấu hình chuẩn (DFU/OTA, UART NUS, 0xFFF0, 0xFFE0)."
        ),
        "security_note": "Cấu hình gốc chưa thay đổi cho phép kẻ tấn công dò nhanh mật khẩu hoặc gửi lệnh ghi cấu hình khi chưa ghép đôi.",
    },
    "dos_flood": {
        "title": "Kiểm thử từ chối dịch vụ (Connection Flooding và GATT Burst)",
        "summary": (
            "Gửi liên tiếp các yêu cầu kết nối (Connection Request) hoặc chùm lệnh GATT Write/Read tần suất cao "
            "trong phạm vi cho phép để đo độ ổn định, tình trạng treo hoặc ngắt kết nối và kích hoạt cảnh báo IDS."
        ),
        "security_note": "Thiết bị IoT giới hạn 1 kết nối đồng thời dễ bị chiếm dụng khe kết nối hoặc treo ngăn xếp BLE nếu thiếu cơ chế giới hạn tần suất.",
    },
    "badble_hid": {
        "title": "Watchdog BadBLE (HID over GATT 0x1812) và Open OTA",
        "summary": (
            "Cảnh báo ngay ở tầng quảng bá khi xuất hiện bàn phím/chuột BLE lạ ở khoảng cách rất gần (< 2m) "
            "hoặc thiết bị IoT đang mở cổng cập nhật Firmware OTA/DFU."
        ),
        "security_note": "Kẻ tấn công có thể dùng thiết bị giả lập HID tiêm lệnh bàn phím tự động nếu nạn nhân vô tình ghép đôi.",
    },
    "smart_rpa_handover": {
        "title": "Smart RPA Handover Correlation",
        "summary": (
            "Thuật toán phân biệt 2 trường hợp khi thấy nhiều MAC dùng chung payload tĩnh: "
            "(1) Cùng loại thiết bị/hãng trong phòng nếu phát song song lệch RSSI; "
            "(2) Khả năng cao cùng 1 thiết bị vừa xoay MAC nếu MAC cũ tắt trước khi MAC mới bật và chênh RSSI <= 10 dB."
        ),
        "security_note": "Chứng minh việc xoay MAC ngẫu nhiên vẫn có thể bị liên kết nếu payload quảng bá không đổi.",
    },
    "jitter": {
        "title": "Advertising Interval và Jitter (độ ổn định chu kỳ)",
        "summary": (
            "Đo khoảng thời gian trung bình (ms) và độ lệch giữa các gói quảng bá liên tiếp của một MAC."
        ),
        "security_note": "Thiết bị IoT cố định phát rất đều (jitter nhỏ < 45ms); thiết bị di động thay đổi trạng thái hoặc phát spam/burst có jitter lớn.",
    },
}


def get_protocol_explanation(topic: str) -> dict[str, str]:
    """Return Vietnamese explanation for a BLE protocol or security metric topic."""
    key = topic.strip().lower()
    if key in EXPLAINER_TOPICS:
        return {"topic": key, **EXPLAINER_TOPICS[key]}
    return {
        "topic": key,
        "title": f"Thông số BLE: {topic}",
        "summary": "Thông số kỹ thuật thu thập trực tiếp từ giao thức GAP/GATT thực tế trên Windows Bleak.",
        "security_note": "Đối chiếu quyền truy cập và cấu trúc payload để đánh giá mức độ phơi nhiễm.",
    }


def get_vendor_remediation(vendor_or_name: str, finding_id: str) -> dict[str, str]:
    """Return platform-specific remediation advice and code snippet based on vendor/target."""
    if "DEFAULT-SETTINGS" in finding_id:
        return {
            "platform": "Firmware Release Hardening (Cấu hình mặc định)",
            "snippet": "Disable DFU/UART in Prod + Rotate Default PIN/Name + LE Secure Connections",
            "advice_vi": "Đổi tên thiết bị và PIN/mật khẩu gốc, tắt hoặc yêu cầu ghép đôi MITM cho DFU/OTA/UART (0xFFE0/0xFFF0) trước khi xuất xưởng.",
        }
    low = (vendor_or_name or "").lower()
    if "espressif" in low or "esp32" in low:
        return {
            "platform": "Espressif ESP-IDF / NimBLE",
            "snippet": "ESP_GATT_PERM_READ_ENC_MITM | ESP_GATT_PERM_WRITE_ENC_MITM",
            "advice_vi": "Gán cờ quyền ESP_GATT_PERM_*_ENC_MITM khi tạo bảng thuộc tính GATT và bật ESP_LE_AUTH_REQ_SC_MITM_BOND.",
        }
    if "nordic" in low or "zephyr" in low or "nrf" in low:
        return {
            "platform": "Nordic nRF Connect SDK / Zephyr",
            "snippet": "BT_GATT_PERM_READ_AUTHEN | BT_GATT_PERM_WRITE_AUTHEN",
            "advice_vi": "Thay BT_GATT_PERM_READ/WRITE bằng BT_GATT_PERM_*_AUTHEN trong BT_GATT_CHARACTERISTIC và cấu hình Passkey/Numeric Comparison.",
        }
    if "apple" in low or "iphone" in low or "mac" in low:
        return {
            "platform": "Apple CoreBluetooth (iOS / macOS)",
            "snippet": "CBAttributePermissions.readEncryptionRequired / writeEncryptionRequired",
            "advice_vi": "Khi dùng CBMutableCharacteristic, bắt buộc đặt quyền .readEncryptionRequired và .writeEncryptionRequired.",
        }
    if "realtek" in low or "telink" in low or "xiaomi" in low or "tuya" in low:
        return {
            "platform": "Embedded BLE SoC / IoT SDK",
            "snippet": "GATT_PERM_READ_AUTHEN | GATT_PERM_WRITE_AUTHEN + App HMAC/Nonce",
            "advice_vi": "Yêu cầu ghép đôi có xác thực MITM ở tầng SMP và ký xác thực (HMAC + Nonce) cho các lệnh điều khiển/OTA.",
        }

    return {
        "platform": "Bluetooth SIG / Android và Generic BLE",
        "snippet": (
            "PERMISSION_READ_ENCRYPTED_MITM / PERMISSION_WRITE_ENCRYPTED_MITM"
            if "WRITE" in finding_id or "READ" in finding_id
            else "Security Mode 1 Level 3/4 (LE Secure Connections + MITM)"
        ),
        "advice_vi": "Bật Security Mode 1 Level 3/4 (mã hóa liên kết + xác thực MITM) cho các Characteristic nhạy cảm hoặc cho phép ghi.",
    }


def compute_security_grade(
    report: dict[str, Any],
    *,
    verified_unauth_writes: set[str] | None = None,
) -> dict[str, Any]:
    """Compute overall 0-100 Security and Privacy score and A-F letter grade."""
    score = 100
    breakdown: list[dict[str, Any]] = []
    findings = report.get("findings") or []
    adv = report.get("adv_dissection") or {}
    verified_writes = {u.lower() for u in (verified_unauth_writes or set())}

    sensitive_reads = sum(1 for f in findings if f.get("finding_id") == "REAL-GATT-SENSITIVE-READ")
    ota_exposures = sum(1 for f in findings if f.get("finding_id") == "REAL-GATT-OTA-SURFACE")
    default_settings = sum(1 for f in findings if f.get("finding_id") == "REAL-GATT-DEFAULT-SETTINGS")
    hid_exposures = sum(1 for f in findings if f.get("finding_id") == "REAL-GATT-HID-SURFACE")
    writable_surfaces = [f for f in findings if f.get("finding_id") == "REAL-GATT-WRITABLE-SURFACE"]
    fingerprint_reads = sum(1 for f in findings if f.get("finding_id") == "REAL-GATT-DEVICE-FINGERPRINT")
    custom_reads = sum(1 for f in findings if f.get("finding_id") == "REAL-GATT-CUSTOM-READABLE")

    if sensitive_reads:
        pen = min(56, sensitive_reads * 28)
        score -= pen
        breakdown.append({"reason": f"Đọc cleartext nhạy cảm không xác thực ({sensitive_reads})", "delta": -pen})

    if ota_exposures:
        pen = min(44, ota_exposures * 22)
        score -= pen
        breakdown.append({"reason": f"Mở cổng dịch vụ cập nhật Firmware OTA/DFU ({ota_exposures})", "delta": -pen})

    if default_settings:
        pen = min(28, default_settings * 14)
        score -= pen
        breakdown.append({"reason": f"Cấu hình mặc định hoặc dịch vụ gốc mở Write ({default_settings})", "delta": -pen})

    confirmed_writes = sum(
        1 for f in writable_surfaces if str(f.get("characteristic_uuid", "")).lower() in verified_writes
    )
    untested_writes = max(0, len(writable_surfaces) - confirmed_writes)
    if confirmed_writes:
        pen = min(36, confirmed_writes * 18)
        score -= pen
        breakdown.append({"reason": f"Đã xác minh cho phép GHI không xác thực ({confirmed_writes})", "delta": -pen})
    if untested_writes:
        pen = min(20, untested_writes * 8)
        score -= pen
        breakdown.append({"reason": f"Tồn tại Characteristic có cờ Write cần kiểm chứng ({untested_writes})", "delta": -pen})

    if hid_exposures:
        pen = 12
        score -= pen
        breakdown.append({"reason": "Phơi bày dịch vụ HID over GATT (0x1812)", "delta": -pen})

    if fingerprint_reads:
        pen = min(12, fingerprint_reads * 4)
        score -= pen
        breakdown.append({"reason": f"Lộ metadata định danh phần cứng ({fingerprint_reads})", "delta": -pen})

    if custom_reads:
        pen = min(12, custom_reads * 4)
        score -= pen
        breakdown.append({"reason": f"Characteristic tùy chỉnh đọc tự do ({custom_reads})", "delta": -pen})

    if (adv.get("address_info") or {}).get("is_static_identity"):
        score -= 8
        breakdown.append({"reason": "Dùng địa chỉ MAC tĩnh (Static/Public), dễ bị truy vết", "delta": -8})

    summary = report.get("summary") or {}
    if summary.get("read_protected", 0) > 0:
        breakdown.append(
            {"reason": f"Có {summary['read_protected']} Characteristic khóa bảo vệ ATT (tốt)", "delta": 0}
        )

    score = max(0, min(100, score))
    if score >= 90:
        grade, label_vi = "A", "An toàn cao"
    elif score >= 75:
        grade, label_vi = "B", "Khá an toàn"
    elif score >= 60:
        grade, label_vi = "C", "Trung bình (cần rà soát)"
    elif score >= 40:
        grade, label_vi = "D", "Rủi ro cao"
    else:
        grade, label_vi = "F", "Nguy hiểm / Lộ lọt nghiêm trọng"

    return {
        "score": score,
        "grade": grade,
        "label_vi": label_vi,
        "breakdown": breakdown,
    }


def save_gatt_snapshot(report: dict[str, Any], label: str = "") -> dict[str, Any]:
    """Persist an inspected GATT report snapshot to disk for Before-vs-After diffing."""
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now()
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in (label or report.get("name", "target")))[:32]
    base_id = f"{ts.strftime('%Y%m%d_%H%M%S_%f')}_{safe_name}".strip("_")
    snap_id = base_id
    for _ in range(5):
        if not (SNAPSHOTS_DIR / f"{snap_id}.json").exists():
            break
        snap_id = f"{base_id}_{uuid4().hex[:6]}"
    payload = {
        "snapshot_id": snap_id,
        "label": label or f"{report.get('name', 'Target')} ({ts.strftime('%H:%M:%S')})",
        "saved_at": ts.strftime("%Y-%m-%d %H:%M:%S"),
        "report": report,
    }
    (SNAPSHOTS_DIR / f"{snap_id}.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return {
        "snapshot_id": snap_id,
        "label": payload["label"],
        "saved_at": payload["saved_at"],
        "grade": (report.get("security_grade") or {}).get("grade", "-"),
        "score": (report.get("security_grade") or {}).get("score", "-"),
    }


def list_gatt_snapshots() -> list[dict[str, Any]]:
    """List saved GATT audit snapshots sorted newest first."""
    if not SNAPSHOTS_DIR.exists():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(SNAPSHOTS_DIR.glob("*.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            rep = data.get("report") or {}
            grade = rep.get("security_grade") or {}
            out.append(
                {
                    "snapshot_id": data.get("snapshot_id", path.stem),
                    "label": data.get("label", path.stem),
                    "saved_at": data.get("saved_at", ""),
                    "target_name": rep.get("name", "-"),
                    "target_address": rep.get("address", "-"),
                    "grade": grade.get("grade", "-"),
                    "score": grade.get("score", "-"),
                    "findings_count": len(rep.get("findings") or []),
                }
            )
        except Exception:
            continue
    return out


def load_gatt_snapshot(snapshot_id: str) -> dict[str, Any]:
    """Load a saved GATT snapshot by ID safely."""
    safe_id = Path(snapshot_id).name
    path = SNAPSHOTS_DIR / f"{safe_id}.json"
    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy snapshot '{snapshot_id}'.")
    return json.loads(path.read_text(encoding="utf-8"))


def _flatten_chars(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    flat: dict[str, dict[str, Any]] = {}
    for svc in report.get("gatt_tree", []):
        for ch in svc.get("characteristics", []):
            uid = str(ch.get("uuid", "")).lower()
            flat[uid] = {
                "service": svc.get("label", svc.get("uuid")),
                "label": ch.get("label", uid),
                "uuid": ch.get("uuid", uid),
                "properties": ch.get("properties", []),
                "read_status": ch.get("read_status", "NOT_READABLE"),
                "preview": ch.get("preview", ""),
            }
    return flat


def compare_gatt_snapshots(before_report: dict[str, Any], after_report: dict[str, Any]) -> dict[str, Any]:
    """Compare two GATT audit reports by characteristic and grade."""
    b_chars = _flatten_chars(before_report)
    a_chars = _flatten_chars(after_report)
    all_uuids = sorted(set(b_chars.keys()) | set(a_chars.keys()))

    changes: list[dict[str, Any]] = []
    counts = {"hardened": 0, "weakened": 0, "added": 0, "removed": 0, "unchanged": 0}

    for uid in all_uuids:
        b = b_chars.get(uid)
        a = a_chars.get(uid)
        if b and not a:
            status = "REMOVED"
            counts["removed"] += 1
        elif a and not b:
            status = "ADDED"
            counts["added"] += 1
        else:
            assert a is not None and b is not None
            b_st = str(b["read_status"])
            a_st = str(a["read_status"])
            if b_st == "ALLOWED" and a_st.startswith("PROTECTED"):
                status = "HARDENED"
                counts["hardened"] += 1
            elif b_st.startswith("PROTECTED") and a_st == "ALLOWED":
                status = "WEAKENED"
                counts["weakened"] += 1
            elif b_st != a_st or b["properties"] != a["properties"]:
                status = "MODIFIED"
            else:
                status = "UNCHANGED"
                counts["unchanged"] += 1

        changes.append(
            {
                "uuid": (a or b)["uuid"],  # type: ignore[index]
                "label": (a or b)["label"],  # type: ignore[index]
                "service": (a or b)["service"],  # type: ignore[index]
                "change_type": status,
                "before_status": b["read_status"] if b else "-",
                "after_status": a["read_status"] if a else "-",
                "before_preview": b["preview"] if b else "",
                "after_preview": a["preview"] if a else "",
            }
        )

    b_grade = before_report.get("security_grade") or compute_security_grade(before_report)
    a_grade = after_report.get("security_grade") or compute_security_grade(after_report)

    return {
        "before_target": f"{before_report.get('name', '-')} ({before_report.get('address', '-')})",
        "after_target": f"{after_report.get('name', '-')} ({after_report.get('address', '-')})",
        "before_grade": b_grade,
        "after_grade": a_grade,
        "score_delta": a_grade["score"] - b_grade["score"],
        "before_findings_count": len(before_report.get("findings") or []),
        "after_findings_count": len(after_report.get("findings") or []),
        "summary_counts": counts,
        "changes": changes,
    }
