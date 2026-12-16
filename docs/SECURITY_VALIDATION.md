# Security Validation - Phase 5 và Phase 6

## Các lớp kiểm tra

| Lớp | Phạm vi | Trạng thái |
| :--- | :--- | :--- |
| Unit và regression | 24 offline tests: schema, normalization, dissector, exporters, WIDS, Default Settings, DoS/IDS, session reset, GATT event log | Đã triển khai |
| Golden fixture | scan và GATT summary từ fixture cố định | Đã triển khai |
| API boundary | request size, UUID, target, filename, threshold và write authorization | Đã triển khai |
| Capture forensics | schema, sequence, SHA-256 chain, file hash trong Evidence ZIP | Đã triển khai |
| Reproducibility | import fixture, render report, export JSON và Evidence ZIP | Đã triển khai |
| Security review | rà soát thay đổi cục bộ theo diff | Chạy ở bước chốt |
| Live adapter | Windows Bluetooth và LightBlue | Cần chạy riêng theo máy |

## Cách chạy

```powershell
.\.venv\Scripts\Activate.ps1
python scripts\verify_offline.py
python scripts\verify_web_ui.py
python -m compileall -q ble_core red_team web_ui scripts tests
node --check web_ui\static\app.js
```

Hardware smoke test không chạy trong CI vì phụ thuộc adapter Windows:

```powershell
python scripts\verify_hardware.py --duration 4
```

Kiểm tra toàn vẹn capture offline, không cần Bluetooth:

```powershell
python scripts\real_ble_cli.py capture-verify -i captures\sessions\air_<timestamp>.jsonl
```

Kết quả `VERIFIED` xác nhận header, thứ tự packet và SHA-256 chain. File legacy
không có chain được báo `LEGACY_UNVERIFIED`; file bị sửa được báo `FAILED` kèm
dòng lỗi. Evidence ZIP chứa `capture_verification.json` và `file_hashes` để
người nhận kiểm tra lại từng file.

## Phân loại finding

- `OBSERVED`: kết quả đọc, lỗi ATT, event GATT hoặc dữ liệu Advertisement quan sát
  trực tiếp trong phiên.
- `INFERRED_FROM_PROPERTIES`: suy luận từ cờ GATT như `write`, `notify` hoặc
  cấu trúc Advertisement, chưa thực hiện thao tác có tác động.
- `VERIFIED`: kết quả đã được kiểm chứng bằng thao tác được phép trong lab, ví dụ
  GATT Write trả về thành công hoặc Read trả về dữ liệu cụ thể.

Mỗi finding quan trọng phải có `evidence`, `confidence`, `verification`, `impact`
và `remediation`. Việc có quyền `write` trên characteristic không tự động được
trình bày là unauthenticated write nếu chưa có thao tác kiểm chứng. Riêng
`REAL-GATT-DEFAULT-SETTINGS` chỉ gán `VERIFIED` nếu đọc được giá trị PIN/mật
khẩu mặc định trên liên kết chưa ghép đôi hoặc chưa mã hóa; trường hợp chỉ thấy
tên thiết bị mặc định gắn `OBSERVED`, còn trường hợp thấy dịch vụ cấu hình/OTA
mở `Write` (`0xFFF0`, `0xFFE0`, UART/DFU, `0x2A00`) trên liên kết chưa mã hóa
gắn `INFERRED_FROM_PROPERTIES`.

## Permission boundary

- Read, Subscribe, Pairing, Write, Read Burst và Write Burst hỗ trợ tự động kết
  nối lại theo yêu cầu (`_ensure_connected_unlocked`) nếu target đã được kiểm
  toán trong phiên `live` và kết nối trước đó vừa ngắt; Subscribe và Pairing vẫn
  yêu cầu phiên GATT đang kết nối.
- Write và kiểm thử DoS bị khóa mặc định nếu thiếu xác nhận scope:
  - Web UI cấp scope token dùng một lần (hiệu lực 300 giây, đối chiếu bằng
    `secrets.compare_digest` và gắn đúng `mode`: `write` dùng cho một lần `write`,
    `write_flood` hoặc `read_flood`; `connection_flood` cấp riêng cho target
    đang quét hoặc đã audit ở phiên `live`).
  - CLI (`write`, `dos`) và MCP (`ble_write_characteristic`) yêu cầu biến môi
    trường `BTLE_ALLOWED_TARGETS` kèm xác nhận phạm vi; MCP Server giữ nguyên
    11 tools và không mở công cụ DoS.
- Nút `Phiên mới` (`POST /api/session/reset`) hủy toàn bộ scope token, ngắt kết
  nối GATT, dừng ghi/dừng WIDS và xóa dữ liệu phiên cũ.
- Tùy chọn `Làm mới dịch vụ` (`uncached=True`) tách riêng khỏi kết nối mặc định
  để tránh lỗi treo bộ nhớ đệm WinRT trên thiết bị thật.
- Write payload bị giới hạn 512 bytes và không chấp nhận payload rỗng.
- Giới hạn kiểm thử chịu tải/DoS: `probe_connection_flood` kẹp `3..25` chu kỳ
  (API `/api/gatt/dos` nhận `3..50`), `probe_read_rate_limit` và
  `probe_write_burst` kẹp `5..50` lần trong `GattSessionManager`, và endpoint
  `/api/gatt/rate-limit` nhận tham số `count` trong khoảng `1..100` trước khi
  kẹp xuống ngưỡng an toàn của session manager.
- Replay chỉ nhận basename `.jsonl` trong thư mục sessions của monitor.
- Recording bị giới hạn theo số event và kích thước file; audit trail và Evidence
  ZIP cũng có giới hạn để tránh phình bộ nhớ hoặc ổ đĩa.
- Hex Inspector giới hạn 1024 bytes.

## Privacy review

Audit Trail và GATT Event Capture không ghi payload thô, chỉ ghi độ dài và
SHA-256. Packet Capture Advertisement giữ raw AD sections trong file local để
phục vụ forensic nhưng bản đưa vào Evidence ZIP được redaction. Report, read
sample, notify stream và capture local vẫn có thể chứa dữ liệu thiết bị thật.
Trước khi chia sẻ Evidence ZIP cần kiểm tra và xóa hoặc thay thế thông tin nhận
dạng nếu không cần thiết cho báo cáo. Evidence ZIP mặc định đã redaction device
identifier, raw GATT value và raw Advertisement sections.

## Kết luận

Phase 5 và Phase 6 được xem là đạt cho môi trường offline, fixture và local lab.
Live hardware vẫn là một kiểm tra phụ thuộc máy, adapter, Windows và LightBlue;
không được coi là đã xác minh chỉ bằng test offline.
