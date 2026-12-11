# BTLE Security Auditor, Packet Dissector, BLE ADV WIDS-Lite - MCP Server


## Tính năng chính
1. **CLI Core (`scripts/real_ble_cli.py`)**
   * `scan`: Quét, phân loại `CONNECTABLE` vs `BEACON ONLY`, bóc tách Vendor/Flags/Address Type/Privacy Score.
   * `enum` / `inspect`: Kết nối, liệt kê cây GATT Services/Characteristics/Descriptors, kiểm toán lỗ hổng không phá hủy.
   * `read` / `write`: Đọc và kiểm chứng quyền ghi (`Unauthenticated Write` vs `Insufficient Authentication`) theo UTF-8 hoặc Hex.
   * `monitor`: Giám sát Advertisement BLE WIDS-Lite thời gian thực và xuất CSV.
   * Hỗ trợ xuất kết quả qua `-f / --format` (`table`, `json`, `markdown`) và `-o / --output`.

2. **Web UI SOC Dashboard (`web_ui/` - FastAPI + WebSocket)**
   * **Tab 1 - Scanner - Packet Dissector:** Quét BLE thật, bóc tách gói quảng bá, nhập trực tiếp file `.json` xuất từ CLI (`Import CLI JSON`).
   * **Tab 2 - Interactive GATT - Audit:** Cây GATT tương tác, lọc theo quyền (`ALLOWED Reads`, `Writable`, `Notify`), Re-Read, Write Test kiểm tra phân quyền, và Live Notify/Indicate Stream.
   * **Tab 3 - BLE Advertisement WIDS-Lite - Privacy Radar:** Giám sát Advertisement do adapter cung cấp, **Auto-Calibrate Baseline (8s)** chống cảnh báo giả, Whitelist Baseline, phát hiện chỉ báo HID/OTA, tracker và gom cụm MAC xoay vòng (`RPA`) theo dấu vân tay payload.
   * Xuất báo cáo: **HTML**, **Markdown**, **JSON**, **CSV**.

3. **Official MCP Server (`mcp_server/ble_mcp_server.py`)**
   * Kết nối trực tiếp với Claude Desktop / AI Agents qua `stdio` dùng cấu hình mẫu [claude_desktop_config.json.example]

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
python scripts\real_ble_cli.py write -m AA:BB:CC:DD:EE:FF -u <UUID> -d "TEST" --encoding utf8
python scripts\real_ble_cli.py monitor --duration 15 --csv captures\air_devices.csv
```

### Kiểm tra tự động

Kiểm tra offline là mặc định và không cần bật Bluetooth:

```powershell
python scripts\verify_offline.py
```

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

### Demo MVP không cần Bluetooth

Trong Web UI, bấm **Nạp Demo MVP** để nạp một phiên trình diễn cố định gồm:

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
2. Chọn `Live Scan` rồi bấm `Quét Advertisement BLE`.
3. Chọn điện thoại trong danh sách `Nearby BLE Devices`.
4. Mở `Inspect GATT` hoặc `GATT Audit`.
5. Kiểm tra Service, Characteristic, Read, Write Confirmation và Notify.
6. Lưu `Snapshot` trước và sau khi thay đổi cấu hình trên Virtual Device.
7. Chuyển sang `BLE ADV WIDS`, bấm `Start BLE Monitor` để theo dõi Advertisement.
8. Bấm `Record Session (.jsonl)` để ghi phiên capture.
9. Dừng phiên, chọn `Replay Session (Forensics)` để phân tích lại dữ liệu offline.
10. Xuất HTML, Markdown, JSON hoặc CSV làm evidence cho báo cáo.

Lưu ý: điện thoại nên để LightBlue ở foreground trong lúc test vì một số hệ
điều hành có thể tạm dừng Advertisement khi ứng dụng chạy nền.

### Flow B - Demo không cần Bluetooth

Flow này dùng khi không có adapter hoặc chỉ muốn kiểm thử UI và report:

1. Bấm `Nạp Demo MVP`.
2. Kiểm tra danh sách Advertisement, GATT finding và WIDS alert giả lập.
3. Xem `Security Findings`, `Snapshot Diff` và `Live Notify`.
4. Xuất report và kiểm tra metadata của session.

Demo không kết nối, không gửi payload và không tác động tới thiết bị thật.

### Flow C - Import dữ liệu đã lưu

1. Chọn `Nạp JSON CLI`.
2. Chọn file JSON từ CLI hoặc evidence package.
3. Kiểm tra `source`, `schema_version`, `generated_at` và `document_type`.
4. Phân tích lại Advertisement hoặc GATT mà không cần bật Bluetooth.
5. Xuất report từ dữ liệu đã import.

## BLE Packet Capture

Packet Capture trong phạm vi đề tài được chia thành hai lớp.

### Advertisement Capture - đã phù hợp với kiến trúc hiện tại

Thông qua Laptop BLE Adapter, công cụ ghi nhận:

- Timestamp, MAC hoặc RPA, Address Type và RSSI.
- Advertisement type, Scan Response và Raw AD Sections.
- Manufacturer Data, Service Data, Service UUID và TX Power.
- Device classification, Privacy Score, tracker indicator và WIDS alert.

`Record Session (.jsonl)` trong tab `BLE ADV WIDS` là capture event-level. Dữ
liệu có thể replay offline và xuất thành CSV, JSON, Markdown hoặc HTML. Đây
không phải raw link-layer PCAP và không đại diện cho toàn bộ traffic 2.4 GHz.

### GATT Event Capture - đã triển khai

Web UI hiện ghi event log cho các sự kiện:

- Connect và Disconnect.
- Service Discovery và Characteristic Discovery.
- Read, Write, Notify, Indicate, Pairing và Error.
- UUID, handle, timestamp, payload length, encoding và verification status.

Event log này phù hợp để liên kết trực tiếp giữa thao tác kiểm thử và finding
trong report. Event log được đưa vào `gatt_session.gatt_events` và file
`gatt_events.jsonl` trong Evidence ZIP. Đây là transaction log ở tầng host,
không phải raw radio capture.

### Raw BLE Link-Layer Capture - tùy chọn nghiên cứu

Nếu sau này cần dữ liệu gần với Wireshark hoặc PCAPNG, hãy dùng một BLE sniffer
được phép trong lab và hỗ trợ import read-only. Không nên coi adapter Bluetooth
tích hợp của laptop là raw RF sniffer.

## Packet Injection - chỉ dành cho Lab Mode trong tương lai

Packet Injection chưa được bật trong core hiện tại. Nếu triển khai, chỉ thực
hiện trên thiết bị tự sở hữu hoặc development board trong lab cô lập, với các
kiểm soát bắt buộc:

- Target allowlist và session timeout.
- Dry-run trước khi transmit.
- Payload test cố định, có review.
- Confirmation riêng cho từng test case.
- Emergency stop và audit log bất biến.
- Không inject tùy ý vào thiết bị xung quanh.

Bước đầu nên là Offline Packet Builder và Packet Validator chạy trên fixture.
Chỉ sau khi có test harness an toàn mới xem xét transmit trong lab. Không đưa
Packet Injection vào tiêu chí release của phiên bản Auditor hiện tại.

### Luồng UI chuẩn hóa

Web UI hiện đi theo ba bước:

1. Chọn nguồn dữ liệu: Live Scan, Import JSON hoặc Demo.
2. Chọn mục tiêu và xem Advertisement/GATT.
3. Đọc finding, lưu snapshot và xuất báo cáo.

Thao tác GATT Write luôn mở hộp thoại xác nhận phạm vi trước khi gửi payload.
Tab giám sát được gọi là **BLE Advertisement WIDS-Lite** để phản ánh đúng giới
hạn của adapter laptop; đây không phải bộ sniffing toàn bộ traffic 2.4 GHz.

### Phase 4 - Safety và Evidence đã triển khai

- Mỗi lần mở Web UI tạo một `session_id` và hiển thị rút gọn trên header.
- Các thao tác scan, import, Demo, GATT Audit, GATT Read, GATT Write, WIDS,
  whitelist, replay và export được ghi vào `captures/audit/session_<id>.jsonl`.
- GATT Event Capture ghi connect, discovery, read, write, notify, pairing,
  rate-limit và disconnect với timestamp, status và hash payload.
- Audit log chỉ lưu metadata của payload Write như độ dài và SHA-256, không lưu
  payload thô.
- GATT Write bị backend chặn nếu request không gửi xác nhận scope kiểm tra.
- JSON session export chứa `session`, `audit_events`, `gatt_session`, `source`
  và metadata schema.
- Nút **Evidence ZIP** tạo package gồm manifest, session JSON, HTML report, CSV,
  audit JSONL và GATT events JSONL.
- Scan và WIDS có timeout, trạng thái health cơ bản và thông tin lỗi gần nhất.

GATT Write chỉ nên dùng với Virtual Device trên LightBlue hoặc thiết bị thuộc
lab. Confirmation trên UI là lớp an toàn đầu tiên và backend authorization là
lớp kiểm tra bắt buộc thứ hai.

---

## Lộ trình hoàn thiện sau Phase 4

Sau Phase 4, dự án nên chuyển từ trạng thái **chạy được** sang trạng thái
**có thể kiểm chứng, tái hiện và bàn giao**. Không nên mở rộng thêm nhiều tính
năng radio trước khi hoàn thành các phase dưới đây.

### Phase 5 - Quality and Reproducibility

Mục tiêu là bảo đảm cùng một input luôn tạo ra kết quả có thể đối chiếu.

- Bổ sung unit test cho `schema`, `normalization`, `findings`, `exporters`.
- Tạo golden fixtures cho scan, Advertisement, GATT, WIDS và report.
- Kiểm thử các trường hợp lỗi: JSON sai schema, thiếu field, thiết bị biến mất,
  timeout, pairing required và GATT protected.
- Kiểm thử import rồi export lại để bảo đảm không mất metadata hoặc evidence.
- Thêm CI chạy `compileall`, JavaScript syntax check, offline tests và Web UI
  smoke test.
- Tạo compatibility matrix cho Windows version, Python version và Bleak version.

Definition of Done:

- Test suite chạy ổn định trên fixture, không phụ thuộc Bluetooth thật.
- Kết quả report có thể tái tạo từ cùng một evidence package.
- Mỗi thay đổi schema có test migration hoặc ghi rõ breaking change.

### Phase 6 - Security Validation

Mục tiêu là chứng minh công cụ an toàn trong phạm vi kiểm thử và các finding có
cơ sở rõ ràng.

- Viết threat model cho Laptop BLE, Web UI, CLI, WebSocket và evidence package.
- Phân loại rõ `OBSERVED`, `INFERRED` và `VERIFIED` trong finding.
- Kiểm thử permission boundary cho Read, Write, Notify, Pairing và Disconnect.
- Kiểm tra privacy của raw Advertisement, MAC, device name và report export.
- Kiểm tra input validation cho JSON import, Hex Inspector và GATT Write.
- Thực hiện security review cho log, temporary file, report và dữ liệu nhạy cảm.
- Ghi rõ giới hạn: không thay thế BLE sniffer chuyên dụng, không xác nhận được
  mọi lỗi link-layer và không tự động kết luận khi thiếu bằng chứng.

Definition of Done:

- Không còn lỗi Critical hoặc High chưa có quyết định xử lý.
- Mỗi finding quan trọng có evidence, confidence, verification và remediation.
- Có tài liệu mô tả chính xác những gì công cụ không thể kiểm tra.

### Phase 7 - Release and Academic Handoff

Mục tiêu là biến kết quả kỹ thuật thành sản phẩm có thể demo và đưa vào báo cáo.

- Hoàn thiện Quickstart và script kiểm tra môi trường trước khi chạy.
- Viết Runbook Demo 5 phút không cần Bluetooth và Runbook Live 10 phút.
- Bổ sung architecture diagram, data flow, state flow và threat model diagram.
- Đo các chỉ số: thời gian scan, số thiết bị xử lý, thời gian import, thời gian
  export, tỷ lệ timeout và độ ổn định của WebSocket.
- Hoàn thiện phần đánh giá: mục tiêu, phương pháp, fixture, kết quả, limitations
  và hướng phát triển.
- Thêm changelog, version schema, release checklist và sample report.
- Chạy thử toàn bộ quy trình trên một máy khác với tài khoản người dùng mới.

Definition of Done:

- Người khác có thể đọc README và chạy Demo từ đầu đến cuối.
- Có thể trình bày một flow hoàn chỉnh: Scan hoặc Import, Dissector, GATT Audit,
  Findings, WIDS và Export.
- Báo cáo đồ án có số liệu, ảnh giao diện, evidence và giới hạn rõ ràng.
- Có bản release được đánh version, kèm hướng dẫn rollback hoặc khôi phục.

### Release gate tối thiểu

Chỉ nên xem dự án là hoàn thiện khi đạt đủ các điều kiện sau:

1. Demo chạy hoàn chỉnh không cần Bluetooth.
2. Live scan có timeout, recovery và thông báo lỗi rõ ràng.
3. GATT Write bị khóa mặc định và luôn yêu cầu xác nhận scope.
4. Findings quan trọng có evidence và verification.
5. Test suite và CI chạy xanh trên fixture.
6. Report HTML, Markdown, JSON và CSV được tạo đúng từ cùng một session.
7. README, Runbook và phần limitations đã được kiểm tra bởi người khác.

### Chưa nên làm trước release

Active MITM, packet injection, raw RF capture, firmware flashing, cloud backend,
mobile app, auto-remediation và hỗ trợ nhiều nền tảng chỉ nên làm sau khi release
gate đạt. Đây là hướng mở rộng sản phẩm, không phải điều kiện bắt buộc để hoàn
thiện đồ án hiện tại.
