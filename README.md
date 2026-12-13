# BTLE Security Auditor, Packet Dissector, BLE ADV WIDS-Lite - MCP Server

## Changelog v3.0.0

- Thêm kiểm tra toàn vẹn capture offline ở CLI, Web API, Web UI và MCP; kết quả
  được đưa vào Evidence ZIP kèm hash của từng file.
- Thêm rule WIDS `WHITELIST_NAME_IMPERSONATION`, thống kê alert theo triage và
  sửa cửa sổ tương quan RPA để không nhận nhầm thiết bị hiện diện đồng thời.
- Hex Inspector bổ sung CRC32, CRC-16/CCITT-FALSE, SUM8, XOR8, Base64 và UTF-16LE.
- GATT audit bổ sung finding cho Write Without Response và notification không mã hóa.
- Sửa WebSocket dùng được trên port khác 8000, tự kết nối lại và xử lý
  `Content-Length` sai; snapshot ID không còn trùng; demo dùng thời gian hiện tại.


- Bổ sung kiểm toán **Default Settings** (`REAL-GATT-DEFAULT-SETTINGS`, phát hiện tên mặc định, `0x2A00` mở ghi, dịch vụ `0xFFF0`/`0xFFE0`/OTA/DFU mở `Write` khi chưa mã hóa và PIN/mật khẩu mặc định) cùng bộ lọc `Cấu hình mặc định` ở Tab 2.
- Bổ sung kiểm thử chịu tải **DoS** có kiểm soát (`connection_flood`, `write_flood`, `read_flood` ở CLI `dos`, API `POST /api/gatt/dos`, Tab 2 và kịch bản `dos` trong Lab Simulator) tự động kích hoạt cảnh báo IDS (`GATT_CONNECTION_FLOOD_DOS`, `GATT_WRITE_FLOOD_DOS`, `GATT_READ_FLOOD_DOS`) và chuỗi `ATT DoS/s` trên Tab 3.
- Thêm nút **`Phiên mới`** (`/api/session/reset`), nút **`Làm mới GATT`** và tùy chọn **`Làm mới dịch vụ`** (`uncached`), tự nối lại GATT theo yêu cầu khi kiểm thử nhiều lần và tối ưu kết nối WinRT với thiết bị iOS/BLE thực tế.

## Tính năng chính
1. **CLI Core (`scripts/real_ble_cli.py`)**
   * `scan`: Quét, phân loại `CONNECTABLE` vs `BEACON ONLY`, bóc tách Vendor/Flags/Address Type/Privacy Score.
   * `enum` / `inspect`: Kết nối, liệt kê cây GATT Services/Characteristics/Descriptors, kiểm toán lỗ hổng không phá hủy (gồm Default Settings).
   * `read` / `write`: Đọc và kiểm chứng quyền ghi (`Unauthenticated Write` vs `Insufficient Authentication`) theo UTF-8 hoặc Hex.
   * `dos`: Chạy kiểm thử chịu tải/DoS có kiểm soát (`connection_flood`, `write_flood`, `read_flood`) với allowlist `BTLE_ALLOWED_TARGETS` và `--authorized`.
   * `monitor`: Giám sát Advertisement BLE WIDS-Lite và xuất CSV.
   * `dissect`: Bóc tách lại file scan JSON đã lưu mà không cần Bluetooth.
   * `capture-verify`: Kiểm tra offline schema, thứ tự packet và SHA-256 hash chain của file `.jsonl`.
   * Hỗ trợ xuất kết quả qua `-f / --format` (`table`, `json`, `markdown`) và `-o / --output`; `--version` in phiên bản hiện tại.

2. **Web UI SOC Dashboard (`web_ui/` - FastAPI + WebSocket)**
   * **Header điều khiển nhanh:** **`Phiên mới`**, `Phân tích Hex`, `Thiết bị đã ghép đôi`, xuất **Báo cáo HTML**, **Markdown**, **JSON**, **CSV** và **Gói bằng chứng** (Evidence ZIP đã redaction).
   * **Tab 1 - `1. Quét và phân tích`:** Quét BLE thật, bóc tách gói quảng bá, nhập trực tiếp file `.json` xuất từ CLI (`Nạp JSON`) hoặc chạy phiên mẫu không cần Bluetooth (`Nạp Demo`).
   * **Tab 2 - `2. GATT audit`:** Cây GATT tương tác, lọc phát hiện (`Cấu hình mặc định`, `Đọc hoặc Ghi trái phép`, `OTA / DFU / HID`), **`Làm mới GATT`**, tùy chọn **`Làm mới dịch vụ`**, Re-Read, Write Test với one-time scope token, kiểm thử chịu tải DoS 3 chế độ (`connection_flood`, `write_flood`, `read_flood`) và Live Notify/Indicate Stream.
   * **Tab 3 - `3. Giám sát BLE` (WIDS-Lite):** Giám sát Advertisement do adapter cung cấp, **Auto-Calibrate Baseline (8s)**, Whitelist Baseline, phát hiện HID/OTA/Tracker, `WHITELIST_NAME_IMPERSONATION`, cảnh báo `GATT_*_DOS` + chuỗi `ATT DoS/s`, gom cụm MAC xoay vòng (`RPA`), Packet Capture (`.jsonl`), Packet Timeline, Packet Detail Inspector, Alert Triage, thống kê triage và **Xác minh toàn vẹn** offline.

3. **Official MCP Server (`mcp_server/ble_mcp_server.py`)**
   * Kết nối trực tiếp với Claude Desktop / AI Agents qua `stdio` dùng cấu hình mẫu [claude_desktop_config.json.example](claude_desktop_config.json.example), cung cấp **11 tools**: `ble_scan_devices`, `ble_dissect_device`, `ble_enumerate_gatt`, `ble_read_characteristic`, `ble_write_characteristic`, `ble_audit_markdown_report`, `ble_air_wids_sweep`, `ble_compare_snapshots`, `ble_windows_bonded_audit`, `ble_verify_capture`, và `ble_hex_inspect`.

4. **Tài liệu báo cáo đồ án (`docs/REPORT_DRAFT.md`)**
   * Tổng hợp đầy đủ 4 chương lý thuyết, khảo sát công cụ, kiến trúc hệ thống và kịch bản thực nghiệm chi tiết.

---

## Cài đặt - Sử dụng nhanh

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Chạy Web Dashboard
```powershell
uvicorn web_ui.app:app --host 127.0.0.1 --port 8000
```

### Chạy CLI Core
```powershell
python scripts\real_ble_cli.py scan --duration 5 -f json -o data\scan_result.json
python scripts\real_ble_cli.py enum -m AA:BB:CC:DD:EE:FF -f markdown -o data\enum_result.md
python scripts\real_ble_cli.py read -m AA:BB:CC:DD:EE:FF -u 00002a19-0000-1000-8000-00805f9b34fb
$env:BTLE_ALLOWED_TARGETS = "AA:BB:CC:DD:EE:FF"
python scripts\real_ble_cli.py write -m AA:BB:CC:DD:EE:FF -u <UUID> -d "TEST" --encoding utf8 --authorized
python scripts\real_ble_cli.py dos -m AA:BB:CC:DD:EE:FF --mode connection_flood --count 8 --authorized
python scripts\real_ble_cli.py monitor --duration 15 --csv captures\air_devices.csv
python scripts\real_ble_cli.py dissect -i data\scan_result.json -f markdown
python scripts\real_ble_cli.py capture-verify -i captures\sessions\air_<timestamp>.jsonl
python scripts\real_ble_cli.py --version
```

### Kiểm tra tự động

Kiểm tra offline là mặc định và không cần bật Bluetooth:

```powershell
python scripts\verify_offline.py
```

Offline suite hiện kiểm tra **24 regression tests**, gồm schema, GATT Event
Capture, Packet Capture hash chain, capture forensics, Default Settings, DoS
probe & IDS telemetry, `Phiên mới` (`reset_session`), Lab Simulator (6 kịch bản),
WIDS source filter, quy tắc mạo danh whitelist, tương quan RPA, Alert Triage,
WebSocket loopback origin validation và MCP Server 11 tools/write-gate.

Kiểm tra Web UI:

```powershell
python scripts\verify_web_ui.py
node --check web_ui\static\app.js
```

Kết quả mong đợi là `WEB_UI_SMOKE_PASS` và không có lỗi syntax JavaScript.

Kiểm tra adapter Bluetooth thật là bước riêng, chỉ chạy khi muốn kiểm tra
môi trường Windows/laptop:

```powershell
python scripts\verify_hardware.py --duration 4
```

Smoke test Web UI vẫn có thể chạy độc lập. Các bước scan và Windows bonded
được bỏ qua theo mặc định; bật lại bằng:

```powershell
$env:BTLE_LIVE_HARDWARE = "1"
python scripts\verify_web_ui.py
```

Các JSON export mới có metadata ổn định: `schema_version`, `document_type`,
`source` và `generated_at`. Web UI vẫn đọc được JSON cũ có `devices`,
`scanned_devices`, `gatt_tree` hoặc `inspected_gatt`.

### Demo không cần Bluetooth

Trong Web UI (Tab `1. Quét và phân tích`), bấm **Nạp Demo** để nạp một phiên trình diễn cố định gồm:

- 2 thiết bị BLE mẫu và dữ liệu Advertisement;
- GATT audit có finding writable surface;
- WIDS synthetic với cảnh báo HID/OTA;
- report và export JSON/Markdown/CSV.

Demo này không gửi gói tin, không kết nối và không ghi vào thiết bị thật. API
tương ứng là `POST /api/demo/load`.

Finding trong report hiện phân biệt `OBSERVED` với `INFERRED_FROM_PROPERTIES`
và có mức `confidence` (`HIGH`, `MEDIUM`, `LOW`) để tránh trình bày một chỉ báo
cấu hình như một lỗ hổng đã được xác minh.

## Flow test và thực hành

### Flow A - Live Lab với LightBlue

Đây là flow kiểm thử chính khi có laptop Bluetooth và điện thoại thuộc quyền
kiểm tra.

Vai trò của từng thiết bị:

- Laptop là BLE Central và GATT Client.
- Điện thoại chạy LightBlue là BLE Peripheral và GATT Server.
- Virtual Device trong LightBlue cung cấp Advertisement, Service và
  Characteristic để kiểm thử.

Chuẩn bị trên điện thoại:

1. Mở LightBlue và tạo một Virtual Peripheral.
2. Tạo một Service riêng cho lab.
3. Tạo các Characteristic có quyền `read`, `write` và `notify`.
4. Thêm một Characteristic có permission bảo vệ để so sánh kết quả.
5. Chỉ dùng payload thử nghiệm vô hại, ví dụ `TEST` hoặc `01 ff`.

Thực hành trên Web UI:

1. Bật Bluetooth trên laptop và giữ Virtual Device ở trạng thái quảng bá.
2. Mở Tab `1. Quét và phân tích` rồi bấm `Quét Advertisement BLE`.
3. Chọn điện thoại trong danh sách thiết bị quét được.
4. Bấm `GATT audit` để chuyển sang Tab `2. GATT audit`.
5. Kiểm tra Service, Characteristic, Read, Write Confirmation và Notify.
6. Lưu `Snapshot` trước và sau khi thay đổi cấu hình trên Virtual Device.
7. Chuyển sang Tab `3. Giám sát BLE`, bấm bắt đầu giám sát Advertisement.
8. Bấm `Bắt đầu ghi` để ghi phiên capture thụ động `.jsonl`.
9. Quan sát `Recent Packet Timeline`, chọn source `Live Adapter` và bấm một
   packet để mở `Packet Detail Inspector`.
10. Nếu có alert, bấm `Xem bằng chứng gói` để mở packet liên quan. Đổi trạng thái
    Triage sang `REVIEWED` sau khi kiểm tra evidence.
11. Dừng phiên, chọn file rồi bấm tải capture nếu cần giữ bản raw local.
12. Chọn `Replay Session` để kiểm tra hash chain và phân tích offline.
13. Xuất `Báo cáo HTML`, `Markdown`, `JSON`, `CSV` hoặc `Gói bằng chứng` (Evidence ZIP) làm evidence cho báo cáo.

Lưu ý: điện thoại nên để LightBlue ở foreground trong lúc test vì một số hệ
điều hành có thể tạm dừng Advertisement khi ứng dụng chạy nền.

### Flow B - Demo không cần Bluetooth

Flow này dùng khi không có adapter hoặc chỉ muốn kiểm thử UI và report:

1. Bấm `Nạp Demo`.
2. Kiểm tra danh sách Advertisement, GATT finding và WIDS alert giả lập.
3. Xem `Security Findings`, `Snapshot Diff` và `Live Notify`.
4. Xuất report và kiểm tra metadata của session.

Demo không kết nối, không gửi payload và không tác động tới thiết bị thật.

### Flow C - Lab Simulator không cần Bluetooth

Flow này dùng để minh họa các tình huống WIDS mà không cần adapter Bluetooth:

1. Mở Tab `3. Giám sát BLE`.
2. Mở `Packet Injection Lab Simulator`.
3. Chọn scenario `HID Surface`, giữ Packet count là `1` rồi bấm
   `Run Lab Simulation`.
4. Kiểm tra banner kết quả, `Recent Packet Timeline` và source `SIM`.
5. Bấm packet vừa tạo để xem Raw AD Sections và dissection JSON.
6. Trong `Safety Alerts`, kiểm tra alert `BADBLE_HID_WATCHDOG`.
7. Bấm `Xem bằng chứng gói`, sau đó chuyển Triage sang `REVIEWED`.
8. Lặp lại với các preset:
   - `Advertisement Flood`: 100 packet, interval 0 ms.
   - `OTA Exposure`: 6 packet, interval 1000 ms.
   - `Tracker Persistence`: 10 packet, interval 1000 ms.
9. Dùng source filter để chỉ xem packet `Lab Simulation`.
10. Bấm `Reset` để xoá state trước khi chạy scenario khác.

Kết quả của Simulator luôn có `simulation_only=true`, `transmitted=false` và
`hardware_transmit=false`. Simulator không phát RF và không gửi packet qua
adapter Bluetooth.

### Flow D - Import dữ liệu đã lưu

1. Bấm `Nạp JSON` ở Tab `1. Quét và phân tích`.
2. Chọn file JSON từ CLI hoặc evidence package.
3. Kiểm tra `source`, `schema_version`, `generated_at` và `document_type`.
4. Phân tích lại Advertisement hoặc GATT mà không cần bật Bluetooth.
5. Xuất report từ dữ liệu đã import.

### Checklist nghiệm thu sản phẩm

- [ ] `python scripts\verify_offline.py` chạy pass.
- [ ] `python scripts\verify_web_ui.py` trả về `WEB_UI_SMOKE_PASS`.
- [ ] Web UI mở được trên `127.0.0.1:8000` và tải đúng CSS, JavaScript mới.
- [ ] LightBlue Virtual Device xuất hiện trong Live Scan.
- [ ] GATT Audit phân biệt được Read, Write, Notify và characteristic cần
      authentication.
- [ ] Packet Capture tạo file `.jsonl`, giữ Raw AD Sections và replay kiểm tra
      được hash chain.
- [ ] Packet Timeline mở được Packet Detail Inspector và liên kết được alert
      với packet evidence.
- [ ] Lab Simulator tạo được alert HID, OTA, Flood hoặc Tracker mà không cần
      Bluetooth.
- [ ] Evidence ZIP có manifest, report, audit, GATT events và packet capture
      đã redaction.
- [ ] Không có thao tác nào phát RF hoặc truyền packet thật trong release.

## BLE Packet Capture

Packet Capture trong phạm vi đề tài được chia thành hai lớp.

### Advertisement Capture

Thông qua Laptop BLE Adapter, công cụ ghi nhận:

- Timestamp, MAC hoặc RPA, Address Type và RSSI.
- Advertisement type, Scan Response và Raw AD Sections.
- Manufacturer Data, Service Data, Service UUID và TX Power.
- Device classification, Privacy Score, tracker indicator và WIDS alert.

`Bắt đầu ghi` (Packet Capture `.jsonl`) trong tab `3. Giám sát BLE` là host-layer Advertisement
capture. Mỗi file có một header phiên và các packet record gồm `sequence`,
`timestamp_utc`, `RSSI`, dữ liệu đã dissect, `raw_adv.raw_sections`,
`previous_hash` và `packet_hash`. Hash chain giúp phát hiện file bị sửa sau khi
ghi. File bị giới hạn 10.000 packet hoặc 25 MB.

Nút `Replay Session (Forensics)` đọc file offline, kiểm tra schema, thứ tự
packet và hash chain trước khi nạp lại vào WIDS. Các file cũ chỉ có `ts` và
`dissected` vẫn được replay để tương thích nhưng được đánh dấu
`legacy_wids_jsonl` và không có xác minh toàn vẹn.

Nút `Xác minh toàn vẹn` (hoặc `capture-verify` ở CLI) kiểm tra một file capture
mà không nạp packet vào WIDS. Kết quả gồm `VERIFIED`, `EMPTY`,
`LEGACY_UNVERIFIED` hoặc `FAILED`, số packet đã xác minh, SHA-256 chain head,
danh sách MAC, nguồn packet và lỗi theo dòng. Evidence ZIP có thêm
`capture_verification.json` và `file_hashes` trong `manifest.json` để người nhận
kiểm tra lại từng file trước khi sử dụng.

Capture này không phải raw link-layer PCAP, không thu toàn bộ traffic 2.4 GHz
và không thay thế BLE sniffer chuyên dụng. Evidence ZIP chỉ chứa bản
`packet_capture.jsonl` đã redaction raw AD sections và device identifiers.

### Packet Injection Lab Simulator 

Đồ án có một luồng mô phỏng Packet Injection để kiểm thử WIDS mà không phát
tín hiệu vô tuyến:

- Tạo Advertisement giả lập trong bộ nhớ.
- Đưa packet qua cùng pipeline WIDS, alert, recorder và replay.
- Có scenario `Flood`, `HID`, `OTA`, `Tracker` và `Custom Advertisement`.
- Gắn rõ `simulation_only=true`, `transmitted=false` và
  `hardware_transmit=false` vào kết quả.
- Payload mô phỏng bị giới hạn 31 bytes theo Legacy Advertisement.

Trong UI, mở tab `3. Giám sát BLE`, chọn scenario tại `Packet Injection Lab
Simulator` rồi bấm `Run Lab Simulation`. Đây là dữ liệu synthetic để minh họa
phát hiện bất thường và không phải packet injection qua adapter Bluetooth.

### WIDS analysis views 

Trong tab `3. Giám sát BLE` có các view hỗ trợ phân tích và trình bày evidence:

- `Recent Packet Timeline`: danh sách packet gần nhất trong bộ nhớ WIDS.
- Source filter: `Live Adapter`, `Lab Simulation`, `Replay Session`.
- `Packet Detail Inspector`: xem metadata, Raw AD Sections và dissection JSON.
- Capture Quality Metrics: tổng packet, độ phủ Raw AD và packet bị bỏ qua.
- Alert filter theo `Critical`, `High`, `Medium`, `Low`.
- Alert Triage: `NEW`, `REVIEWED`, `SUPPRESSED`, `TRUSTED`.
- Alert statistics: số cảnh báo theo mức độ, rule và trạng thái triage.
- `Xem bằng chứng gói`: mở packet liên quan trực tiếp từ alert.
- `Xác minh toàn vẹn`: kiểm tra SHA-256 hash chain trước khi replay hoặc chia sẻ.

WIDS còn có rule `WHITELIST_NAME_IMPERSONATION`: một MAC ngoài whitelist phát
đúng tên hiển thị của thiết bị đã được đánh dấu tin cậy. Đây là chỉ báo mạo danh
mạnh hơn trùng tên thông thường, vì kẻ tấn công đang nhắm vào một thiết bị cụ thể.
Tương quan RPA chỉ gắn nhãn `LIKELY_SAME_PHYSICAL_DEVICE` khi hai MAC xuất hiện
cách nhau tối đa 120 giây, tránh nhầm hai thiết bị cùng profile đang hiện diện
đồng thời thành một lần chuyển MAC.

Packet Timeline giữ tối đa 250 packet gần nhất trong bộ nhớ ứng dụng. File
Packet Capture `.jsonl` vẫn là nguồn lưu trữ dài hạn và có thể replay sau khi
khởi động lại Web UI.

### GATT Event Capture 

Web UI hiện ghi event log cho các sự kiện:

- Connect và Disconnect.
- Service Discovery và Characteristic Discovery.
- Read, Write, Notify, Indicate, Pairing và Error.
- UUID, handle, timestamp, payload length, encoding và verification status.

Event log này phù hợp để liên kết trực tiếp giữa thao tác kiểm thử và finding
trong report. Event log được đưa vào `gatt_session.gatt_events` và file
`gatt_events.jsonl` trong Evidence ZIP. Đây là transaction log ở tầng host,
không phải raw radio capture.
