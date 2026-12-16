## Tính năng 

### 1. Web SOC Dashboard (`web_ui/` - FastAPI + WebSocket)
* **Thanh điều khiển & Xuất dữ liệu:** Quản lý phiên (`Phiên mới`), công cụ `Phân tích Hex` (ASCII, Base64, UTF-16LE, Int/Float, CRC32, CRC-16/CCITT-FALSE, SUM8, XOR8), kiểm tra `Thiết bị ghép đôi`, xuất báo cáo **HTML**, **Markdown**, **JSON**, **CSV** và **Gói bằng chứng** (`Evidence ZIP` đã ẩn danh kèm `manifest.json`, `file_hashes` và `capture_verification.json`).
* **Tab 1 - Quét và phân tích:** Quét Advertisement BLE (`Active`/`Passive`), lọc `GATT Ready`, giải mã `AD Structure`, nhận diện địa chỉ (Public, Static Random, RPA, NRPA), chấm điểm quyền riêng tư, hỗ trợ `Nạp JSON` từ CLI và `Nạp Demo` không cần phần cứng.
* **Tab 2 - GATT audit:** Duyệt cây Service/Characteristic/Descriptor, tự động đánh giá lỗ hổng (`Unauthenticated Write`, `Write Without Response`, `Unauthenticated Notify`, **Default Settings** `0xFFF0`/`0xFFE0`/OTA/PIN mặc định), lọc phát hiện, `Làm mới GATT` / `Làm mới dịch vụ`, kiểm thử Read/Write có xác nhận `scope_token`, theo dõi `Notify/Indicate`, đối chiếu `Snapshot Diff` và thử tải **DoS** 3 chế độ (`connection_flood`, `write_flood`, `read_flood`) đồng bộ cảnh báo sang IDS.
* **Tab 3 - Giám sát BLE (WIDS-Lite):** Giám sát lưu lượng `ADV/s`, `ATT DoS/s` và RSSI qua WebSocket (tự kết nối lại); **Auto-Calibrate Baseline (8s)**; phát hiện `HID`, `OTA`, `Tracker`, `ADV Flood`, `WHITELIST_NAME_IMPERSONATION`, `GATT_*_DOS`; gom cụm xoay vòng `RPA`; **Lab Simulator** 6 kịch bản (`flood`, `hid`, `ota`, `tracker`, `dos`, `custom`, không phát RF); ghi và phát lại `.jsonl` với chuỗi băm SHA-256 kèm nút `Xác minh toàn vẹn`.

### 2. Công cụ dòng lệnh CLI (`scripts/real_ble_cli.py`)
* Hỗ trợ đầy đủ tác vụ: `scan`, `enum` / `inspect`, `read`, `write`, `dos`, `monitor`, `dissect`, `capture-verify` và `--version`.
* Xuất kết quả đa định dạng qua `-f / --format` (`table`, `json`, `markdown`) và `-o / --output`.

### 3. MCP Server (`mcp_server/ble_mcp_server.py`)
* Giao tiếp qua `stdio` (xem mẫu cấu hình tại [claude_desktop_config.json.example](claude_desktop_config.json.example)), cung cấp **11 công cụ** cho trợ lý AI: `ble_scan_devices`, `ble_dissect_device`, `ble_enumerate_gatt`, `ble_read_characteristic`, `ble_write_characteristic`, `ble_audit_markdown_report`, `ble_air_wids_sweep`, `ble_compare_snapshots`, `ble_windows_bonded_audit`, `ble_verify_capture` và `ble_hex_inspect`.

### 4. Kiểm soát an toàn
* Thao tác ghi GATT và thử tải DoS mặc định bị khóa: Web UI yêu cầu `one-time scope_token` tách riêng theo từng chế độ; CLI và MCP yêu cầu khai báo `BTLE_ALLOWED_TARGETS` kèm cờ xác nhận `--authorized`.

---

## Hướng dẫn sử dụng

### 1. Cài đặt môi trường
```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Chạy Web Dashboard
```powershell
uvicorn web_ui.app:app --host 127.0.0.1 --port 8000
```
Mở trình duyệt tại `http://127.0.0.1:8000`:
* **Dùng thử không cần Bluetooth:** Bấm `Nạp Demo` ở Tab 1, `Nạp JSON` từ file có sẵn, hoặc chạy 6 kịch bản tại `Ghi & Giả lập Lab` ở Tab 3 (`simulation_only=true`, không phát sóng vô tuyến).
* **Thực hành với thiết bị thật (ví dụ LightBlue Virtual Peripheral trên điện thoại):**
  1. Bật Bluetooth trên laptop và mở Virtual Peripheral ở foreground trên điện thoại.
  2. Vào **Tab 1** bấm quét, chọn thiết bị mục tiêu rồi chuyển sang **Tab 2** để kiểm toán GATT, lọc `Cấu hình mặc định`, lưu `Snapshot` hoặc thử `DoS` trong phạm vi cho phép (nếu vừa sửa service trên điện thoại, tích `Làm mới dịch vụ` rồi bấm `Làm mới GATT`).
  3. Chuyển sang **Tab 3** bấm `Bắt đầu giám sát`, có thể chạy `Chuẩn hóa nền (8s)`, `Bắt đầu ghi` để lưu `.jsonl` và dùng `Xác minh toàn vẹn` hoặc xuất **Báo cáo HTML / Gói bằng chứng** trên thanh công cụ.

### 3. Chạy qua CLI
```powershell
# Quét, kiểm toán GATT và đọc dữ liệu
python scripts\real_ble_cli.py scan --duration 5 -f json -o data\scan_result.json
python scripts\real_ble_cli.py enum -m AA:BB:CC:DD:EE:FF -f markdown -o data\enum_result.md
python scripts\real_ble_cli.py read -m AA:BB:CC:DD:EE:FF -u 00002a19-0000-1000-8000-00805f9b34fb

# Thao tác ghi hoặc DoS (yêu cầu cấu hình allowlist và --authorized)
$env:BTLE_ALLOWED_TARGETS = "AA:BB:CC:DD:EE:FF"
python scripts\real_ble_cli.py write -m AA:BB:CC:DD:EE:FF -u <UUID> -d "TEST" --encoding utf8 --authorized
python scripts\real_ble_cli.py dos -m AA:BB:CC:DD:EE:FF --mode connection_flood --count 8 --authorized

# Giám sát WIDS, giải mã file đã lưu và kiểm chứng hash chain
python scripts\real_ble_cli.py monitor --duration 15 --csv captures\air_devices.csv
python scripts\real_ble_cli.py dissect -i data\scan_result.json -f markdown
python scripts\real_ble_cli.py capture-verify -i captures\sessions\air_<timestamp>.jsonl -f table
python scripts\real_ble_cli.py --version
```

### 4. Kết nối MCP Server
Sao chép nội dung từ [claude_desktop_config.json.example](claude_desktop_config.json.example) vào cấu hình MCP Client (điều chỉnh đúng đường dẫn `.venv\Scripts\python.exe` và thư mục dự án).

### 5. Kiểm tra hệ thống
```powershell
# Kiểm thử hồi quy Offline (24 tests) và Smoke Test Web UI (không cần Bluetooth)
python scripts\verify_offline.py
python scripts\verify_web_ui.py
node --check web_ui\static\app.js

# Kiểm tra adapter Bluetooth thật trên Windows
python scripts\verify_hardware.py --duration 4
```
