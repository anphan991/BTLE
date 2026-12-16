# Threat Model - BTLE Security Auditor

## Phạm vi

Công cụ chạy cục bộ trên laptop Windows, dùng Bluetooth tích hợp để scan BLE,
kiểm toán GATT, giám sát Advertisement WIDS-Lite và xuất evidence. Web UI mặc
định bind vào `127.0.0.1`; công cụ không phải dịch vụ Internet và không có lớp
đăng nhập.

## Tài sản cần bảo vệ

- Payload đọc hoặc ghi GATT, dữ liệu Notify và raw Advertisement.
- MAC hoặc RPA, tên thiết bị, vendor và thông tin fingerprint.
- File audit JSONL, packet capture Advertisement, snapshot GATT và Evidence ZIP.
- Quyền thực hiện GATT Write trên thiết bị thuộc phòng lab.
- Tính trung thực của finding, confidence, verification và report.

## Ranh giới tin cậy

1. Người dùng và máy Windows.
2. Web UI, WebSocket và API local.
3. Bluetooth adapter, thiết bị BLE lân cận và dữ liệu do thiết bị phát.
4. File fixture, file import, snapshot và recording trên local filesystem.
5. CLI và MCP server, có thể nhận input từ tiến trình hoặc agent khác.

## Mối đe dọa và kiểm soát

| ID | Mối đe dọa | Kiểm soát hiện tại | Rủi ro còn lại |
| :--- | :--- | :--- | :--- |
| T1 | Tiến trình local gọi API Write hoặc DoS Probe ngoài ý muốn | Web UI cấp scope token dùng một lần (300 giây, gắn đúng `mode` `write` hoặc `connection_flood`) cho target hợp lệ trong phiên; CLI `write`/`dos` và MCP `write` yêu cầu allowlist `BTLE_ALLOWED_TARGETS` và xác nhận phạm vi; MCP Server giữ 11 tools và không mở DoS Probe | Người có toàn quyền trên máy vẫn có thể thay đổi cấu hình local |
| T2 | JSON import quá lớn hoặc sai cấu trúc | Giới hạn 2 MB, schema normalization, extra field bị từ chối ở request model | Dữ liệu thiết bị vẫn do người dùng chịu trách nhiệm |
| T3 | Hex hoặc GATT payload quá lớn | Giới hạn Hex Inspector 1024 bytes, GATT Write 512 bytes | Không thay thế validation trong firmware thiết bị |
| T4 | Path traversal khi replay hoặc snapshot diff | Chỉ nhận basename, chặn separator, snapshot dùng `Path.name` | Người có quyền ghi thư mục local vẫn có thể thay đổi file |
| T5 | Evidence làm lộ dữ liệu nhạy cảm | Evidence ZIP redaction identifier và raw GATT value; recording thô bị loại khỏi ZIP | Report và recording local vẫn có thể chứa dữ liệu thật |
| T6 | Thiết bị BLE giả mạo hoặc dữ liệu malformed | normalize, timeout, error boundary, phân loại confidence | Không xác thực được danh tính thiết bị chỉ bằng Advertisement |
| T7 | Finding bị trình bày quá mức | `OBSERVED`, `INFERRED_FROM_PROPERTIES`, confidence và evidence bắt buộc | Cần người đánh giá đối chiếu firmware và threat model thật |
| T8 | Adapter bị treo hoặc scan kéo dài | timeout cho scan, WIDS, calibration và hardware smoke test | WinRT vẫn phụ thuộc trạng thái Bluetooth của Windows |
| T9 | WebSocket bị truy cập từ mạng khác | Query token theo session, Origin allowlist theo Host/port, Quickstart bind loopback | Nếu người dùng bind `0.0.0.0`, cần reverse proxy hoặc auth bên ngoài |
| T10 | Capture hoặc Evidence ZIP bị sửa sau khi ghi | SHA-256 hash chain, `capture-verify`, `capture_verification.json` và `file_hashes` trong manifest | File legacy không có chain chỉ được đánh dấu `LEGACY_UNVERIFIED` |

## Quy tắc vận hành

- Chỉ scan, connect, read, write, pair, notify và chạy kiểm thử DoS (`connection_flood`, `write_flood`, `read_flood`) trên thiết bị thuộc quyền kiểm tra.
- Dùng Virtual Device của LightBlue hoặc development board trong lab; giữ giới hạn vòng lặp kiểm thử an toàn (`3..25` chu kỳ cho `connection_flood`, `5..50` lần cho `write_flood`/`read_flood`).
- Không coi finding `INFERRED_FROM_PROPERTIES` (gồm cả một số chỉ báo `REAL-GATT-DEFAULT-SETTINGS` khi chưa đọc được thông số bí mật mặc định) là bằng chứng đã khai thác.
- Không đưa raw RF capture, Active MITM, RF packet injection hoặc firmware
  flashing vào release gate hiện tại. Lab Simulator (6 kịch bản gồm `flood`, `hid`, `ota`, `tracker`, `dos`, `custom`) chỉ tạo dữ liệu synthetic.
- Khi cần chia sẻ Evidence ZIP, kiểm tra MAC, tên thiết bị, payload và capture
  trước khi gửi ra ngoài.

## Giới hạn kỹ thuật

Công cụ không thay thế BLE sniffer chuyên dụng, không quan sát toàn bộ Link Layer,
không chứng minh được mọi lỗi firmware và không tự động xác nhận danh tính vật lý
của thiết bị. Mọi kết luận quan trọng cần kết hợp evidence, cấu hình firmware,
pairing state và kiểm thử lặp lại.
