# ĐỀ CƯƠNG BÁO CÁO ĐỒ ÁN: TÌM HIỂU, CÀI ĐẶT VÀ MINH HỌA CÔNG CỤ BTLE TRONG AN TOÀN MẠNG KHÔNG DÂY

Tài liệu này tóm tắt cấu trúc báo cáo 7 chương và đặc tả kỹ thuật đồng bộ theo mã nguồn hiện tại của hệ thống, vận hành trực tiếp trên Windows với bộ thu phát Bluetooth tích hợp của máy tính xách tay qua ngăn xếp WinRT và thư viện Bleak.

## Mục lục đề cương 7 chương

### Chương 1: Tổng quan đề tài
- **1.1. Đặt vấn đề:** Nhu cầu minh họa cơ chế giao thức BLE và đánh giá an toàn mạng không dây ngay trên Windows phổ thông mà không phụ thuộc phần cứng thu phát chuyên dụng.
- **1.2. Tình hình nghiên cứu:** Tổng hợp các hướng nghiên cứu trong nước và quốc tế về định vị BLE, dấu vân tay thiết bị, lỗ hổng ngăn xếp giao thức (BlueDoor, BLESA, SweynTooth, Ble-Guuide) và hệ thống phát hiện xâm nhập BLE.
- **1.3. Lý do chọn đề tài:** Tận dụng phần cứng sẵn có trên Windows, tự chủ kiến trúc xử lý kết hợp FastAPI/WebSocket/MCP và gắn kết chặt chẽ giữa minh họa kiểm thử với giám sát phòng thủ.
- **1.4. Mục tiêu và phạm vi đề tài:**
  - **1.4.1. Mục tiêu đề tài:** Thu thập, giải mã gói quảng bá; kiểm toán dịch vụ GATT gồm phát hiện lộ lọt, quyền ghi thiếu xác thực và cấu hình mặc định; chạy kiểm thử chịu tải DoS có kiểm soát gắn cảnh báo IDS; vận hành BLE ADV WIDS-Lite, mô phỏng ngoại tuyến và kiểm chứng toàn vẹn nhật ký số qua CLI, Web UI và MCP Server.
  - **1.4.2. Phạm vi đề tài:** Thực nghiệm trên Windows 10/11 qua WinRT/Bleak và thiết bị thử nghiệm (như LightBlue Virtual Device); phạm vi dừng ở tầng Host trở lên, chưa bao gồm thu gói PHY/Link Layer thô hay tiêm sóng vô tuyến.

### Chương 2: Cơ sở lý thuyết
- **2.1. Tổng quan về công nghệ Bluetooth Low Energy (BTLE / BLE):**
  - **2.1.1.** Kiến trúc ngăn xếp giao thức BLE (PHY, Link Layer, HCI, L2CAP, ATT, GATT, GAP, SMP).
  - **2.1.2.** Cấu trúc gói quảng bá (Advertising PDU, kênh 37/38/39, AD Structures) và các loại địa chỉ MAC (Public, Static Random, RPA, NRPA, MAC Randomization).
  - **2.1.3.** Mô hình dịch vụ GATT (Profile, Service, Characteristic, Descriptor, CCCD `0x2902`, các thuộc tính Read, Write, Write Without Response, Notify, Indicate).
- **2.2. An toàn mạng không dây BLE và các kỹ thuật tấn công, phòng thủ:**
  - **2.2.1.** Các lỗ hổng và rủi ro phổ biến trên BLE: Unauthenticated GATT Read/Write, Write Without Response, Unauthenticated Notify trên liên kết chưa mã hóa, Just Works Pairing, Impersonation/Spoofing, Default Settings (`0xFFF0`, `0xFFE0`, DFU/OTA, PIN/tên mặc định), ADV Flood và GATT DoS (`Connection Flooding`, `Write/Read Burst`).
  - **2.2.2.** Hệ thống phát hiện xâm nhập không dây cho BLE (BLE ADV WIDS-Lite): cửa sổ trượt, lưu lượng quảng bá và mật độ ATT DoS (`att_pps`), Auto-Calibrate Baseline, luật `WHITELIST_NAME_IMPERSONATION`, các luật DoS (`GATT_CONNECTION_FLOOD_DOS`, `GATT_WRITE_FLOOD_DOS`, `GATT_READ_FLOOD_DOS`), và kỹ thuật RPA Handover Correlation (cửa sổ `-3..120` giây, chênh RSSI tối đa `10 dB`).
  - **2.2.3.** Mô hình hóa mối đe dọa (T1 đến T10) và chuẩn phân loại bằng chứng (`OBSERVED`, `INFERRED_FROM_PROPERTIES`, `VERIFIED`, `IMPORTED_UNVERIFIED`).
- **2.3. Công nghệ phần mềm và giao thức tích hợp hệ thống:**
  - **2.3.1.** Giao tiếp phần cứng Bluetooth trên Windows qua WinRT và Bleak (AsyncIO).
  - **2.3.2.** Kiến trúc Backend FastAPI, RESTful API, WebSocket và chuẩn MCP (`11` công cụ).
  - **2.3.3.** Tính toàn vẹn nhật ký `.jsonl` với chuỗi băm SHA-256, Manifest File Hashes và đồng bộ hóa truy cập phần cứng bằng khóa bất đồng bộ.

### Chương 3: Thiết kế hệ thống
- **3.1. Phân tích yêu cầu và sơ đồ khối kiến trúc hệ thống:**
  - **3.1.1.** Phân tích yêu cầu chức năng (CLI Core, Web SOC Dashboard 3 tab, kiểm toán Default Settings, kiểm thử DoS có kiểm soát, 6 kịch bản Lab Simulator, `Phiên mới`, `Làm mới GATT`, kiểm chứng `.jsonl`, Evidence ZIP ẩn danh, 11 công cụ MCP) và phi chức năng.
  - **3.1.2.** Sơ đồ khối kiến trúc bốn tầng: Hardware/WinRT và Lab Simulator -> Core Engine (`ble_core`, `red_team`, `blue_team_wids`) -> API/WebSocket/MCP (`RealBleOrchestrator`) -> Web Frontend và CLI.
  - **3.1.3.** Kiến trúc an toàn và ranh giới tin cậy: 5 vùng tin cậy, `validate_target`, One-time Scope Token (`300s`, phân tách theo `mode` `write` và `connection_flood`), allowlist `BTLE_ALLOWED_TARGETS` kèm `--authorized`, kiểm soát Host loopback, `Origin` theo cổng thực tế trên `/ws/live` và đọc an toàn `Content-Length`.
- **3.2. Thiết kế cấu trúc dữ liệu và định dạng lưu vết:**
  - **3.2.1.** Chuẩn hóa dữ liệu (`SCHEMA_VERSION = "1.0"`, Device Profile, GATT Tree, Findings, `REAL-GATT-DEFAULT-SETTINGS`, Snapshot Diff, kết quả DoS Probe và `att_pps` trong WIDS snapshot).
  - **3.2.2.** Định dạng `.jsonl` (`CAPTURE_SCHEMA_VERSION = 1`), `GENESIS_HASH`, chuỗi băm SHA-256, kiểm chứng `VERIFIED` / `FAILED` / `EMPTY` / `LEGACY_UNVERIFIED` và Evidence ZIP (`10` tệp kèm `file_hashes` và `capture_verification.json`).
- **3.3. Thiết kế các thành phần xử lý lõi:**
  - **3.3.1.** Bộ giải mã Advertising Dissector (`0xFFF0`, `0xFFE0`, Apple/Google/Microsoft frames, Privacy Score) và Hex Inspector (CRC32, CRC-16/CCITT-FALSE, SUM8, XOR8, Base64, UTF-16LE).
  - **3.3.2.** Bộ kiểm toán GATT, Default Settings, tính điểm A-F (`compute_security_grade`) và phiên `GattSessionManager` (kết nối lại theo yêu cầu `_ensure_connected_unlocked`, `uncached` refresh, kẹp vòng lặp `connection_flood` `3..25` và `write_flood`/`read_flood` `5..50`).
  - **3.3.3.** Động cơ WIDS-Lite (`RealAirWidsMonitor`), hiệu chỉnh nền 8 giây, tương quan RPA, Alert Triage và cập nhật `att_pps`.
- **3.4. Thiết kế giao diện API, WebSocket và máy chủ MCP** (`POST /api/session/reset`, `POST /api/gatt/dos`, `POST /api/gatt/scope/authorize`, `/ws/live`, `11` công cụ MCP).
- **3.5. Thiết kế giao diện Web Dashboard (`web_ui/static/`):** Header với `Phiên mới`, Tab 1 Quét và phân tích (`Nạp Demo`, `Nạp JSON`), Tab 2 GATT audit (`Làm mới GATT`, `Làm mới dịch vụ`, lọc `Cấu hình mặc định`, bảng kiểm thử DoS, Snapshot Diff), Tab 3 Giám sát BLE (chuỗi `ADV/s` và `ATT DoS/s`, Lab Simulator 6 kịch bản, `Xác minh toàn vẹn`).

### Chương 4: Xây dựng và thiết lập mô phỏng
- Môi trường phát triển Python `.venv` trên Windows, kiến trúc mã nguồn, bộ nạp `Nạp Demo` (`0xFFF0` và DoS telemetry giả lập), trình Lab Simulator 6 kịch bản (`flood`, `hid`, `ota`, `tracker`, `dos`, `custom`) với `simulation_only=true`, `transmitted=false`, và định nghĩa `24` bài kiểm thử hồi quy ngoại tuyến cùng Web UI smoke test.

### Chương 5: Triển khai thực nghiệm và tích hợp phần cứng thực tế
- Thiết lập Lab với LightBlue Virtual Device trên điện thoại và Bluetooth tích hợp trên laptop Windows; quy trình quét, ghép đôi, làm mới dịch vụ khi bỏ cache WinRT, kiểm chứng ghi không xác thực, chạy DoS Probe có xác nhận, ghi phiên `.jsonl`, xuất báo cáo đa định dạng và xử lý các lỗi vận hành (`use_cached_services`, RPA đổi địa chỉ, ngắt kết nối khi đọc/ghi burst, lỗi `Origin` khi đổi cổng).

### Chương 6: Kết quả và đánh giá
- **6.1. Kết quả kiểm thử ngoại tuyến và mô phỏng:** Kết quả `24/24` bài kiểm thử hồi quy (`scripts/verify_offline.py`), kiểm tra smoke Web UI (`scripts/verify_web_ui.py`), kết quả 6 kịch bản Lab Simulator, phát hiện Default Settings và xác minh chuỗi băm `.jsonl` / Evidence ZIP.
- **6.2. Kết quả thực nghiệm trên thiết bị thật:** Thực nghiệm giải mã gói quảng bá, kiểm toán GATT trước và sau khi bật bảo vệ, kích hoạt cảnh báo DoS trên Tab 3 đồng bộ từ Tab 2 hoặc CLI, vận hành Auto-Calibrate Baseline và truy vấn qua 11 công cụ MCP.

### Chương 7: Kết luận và hướng phát triển
- Tổng kết kết quả đạt được trên nền tảng Windows không cần phần cứng rời và định hướng mở rộng sang sniffer chuyên dụng ở tầng Link Layer khi cần quan sát luồng kết nối giữa hai thiết bị thứ ba.

## Sơ đồ kiến trúc bốn tầng (tham chiếu nhanh)

```text
Tầng 4: Web Frontend (3 Tab, Nạp Demo, Phiên mới, Làm mới GATT) | CLI Core (real_ble_cli.py)
Tầng 3: FastAPI REST + WebSocket (/ws/live) + RealBleOrchestrator | MCP Server (11 tools, stdio)
Tầng 2: Core Engine (ble_core: Dissector, Hex, Schema, Forensics) | red_team (GattSession) | blue_team_wids (WIDS-Lite)
Tầng 1: Windows WinRT / Bleak (Bluetooth Adapter tích hợp) | Lab Injection Simulator (6 kịch bản offline)
```
