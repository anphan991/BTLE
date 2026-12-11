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
   * **Tab 3 - BLE Advertisement WIDS-Lite - Privacy Radar:** Giám sát Advertisement do adapter cung cấp, **Auto-Calibrate Baseline (8s)** chống cảnh báo giả, Whitelist Baseline, phát hiện chỉ báo HID/OTA, tracker, gom cụm MAC xoay vòng (`RPA`) theo dấu vân tay payload, Packet Capture, Packet Timeline, Packet Detail Inspector và Alert Triage.
   * Xuất báo cáo: **HTML**, **Markdown**, **JSON**, **CSV** và **Evidence ZIP**.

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
$env:BTLE_ALLOWED_TARGETS = "AA:BB:CC:DD:EE:FF"
python scripts\real_ble_cli.py write -m AA:BB:CC:DD:EE:FF -u <UUID> -d "TEST" --encoding utf8 --authorized
python scripts\real_ble_cli.py monitor --duration 15 --csv captures\air_devices.csv
```

### Kiểm tra tự động

Kiểm tra offline là mặc định và không cần bật Bluetooth:

```powershell
python scripts\verify_offline.py
```

Offline suite hiện kiểm tra 13 nhóm regression, gồm schema, GATT Event
Capture, Packet Capture hash chain, Lab Simulator, WIDS source filter và
Alert Triage.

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
8. Bấm `Packet Capture (.jsonl)` để ghi phiên capture thụ động.
9. Quan sát `Recent Packet Timeline`, chọn source `Live Adapter` và bấm một
   packet để mở `Packet Detail Inspector`.
10. Nếu có alert, bấm `Packet evidence` để mở packet liên quan. Đổi trạng thái
    Triage sang `REVIEWED` sau khi kiểm tra evidence.
11. Dừng phiên, chọn file rồi bấm `Download Capture` nếu cần giữ bản raw local.
12. Chọn `Replay Session` để kiểm tra hash chain và phân tích offline.
13. Xuất HTML, Markdown, JSON, CSV hoặc Evidence ZIP làm evidence cho báo cáo.

Lưu ý: điện thoại nên để LightBlue ở foreground trong lúc test vì một số hệ
điều hành có thể tạm dừng Advertisement khi ứng dụng chạy nền.

### Flow B - Demo không cần Bluetooth

Flow này dùng khi không có adapter hoặc chỉ muốn kiểm thử UI và report:

1. Bấm `Nạp Demo MVP`.
2. Kiểm tra danh sách Advertisement, GATT finding và WIDS alert giả lập.
3. Xem `Security Findings`, `Snapshot Diff` và `Live Notify`.
4. Xuất report và kiểm tra metadata của session.

Demo không kết nối, không gửi payload và không tác động tới thiết bị thật.

### Flow C - Lab Simulator không cần Bluetooth

Flow này dùng để minh họa các tình huống WIDS mà không cần adapter Bluetooth:

1. Mở tab `BLE ADV WIDS`.
2. Mở `Packet Injection Lab Simulator`.
3. Chọn scenario `HID Surface`, giữ Packet count là `1` rồi bấm
   `Run Lab Simulation`.
4. Kiểm tra banner kết quả, `Recent Packet Timeline` và source `SIM`.
5. Bấm packet vừa tạo để xem Raw AD Sections và dissection JSON.
6. Trong `Safety Alerts`, kiểm tra alert `BADBLE_HID_WATCHDOG`.
7. Bấm `Packet evidence`, sau đó chuyển Triage sang `REVIEWED`.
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

1. Chọn `Nạp JSON CLI`.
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

### Advertisement Capture - đã phù hợp với kiến trúc hiện tại

Thông qua Laptop BLE Adapter, công cụ ghi nhận:

- Timestamp, MAC hoặc RPA, Address Type và RSSI.
- Advertisement type, Scan Response và Raw AD Sections.
- Manufacturer Data, Service Data, Service UUID và TX Power.
- Device classification, Privacy Score, tracker indicator và WIDS alert.

`Packet Capture (.jsonl)` trong tab `BLE ADV WIDS` là host-layer Advertisement
capture. Mỗi file có một header phiên và các packet record gồm `sequence`,
`timestamp_utc`, `RSSI`, dữ liệu đã dissect, `raw_adv.raw_sections`,
`previous_hash` và `packet_hash`. Hash chain giúp phát hiện file bị sửa sau khi
ghi. File bị giới hạn 10.000 packet hoặc 25 MB.

Nút `Replay Session (Forensics)` đọc file offline, kiểm tra schema, thứ tự
packet và hash chain trước khi nạp lại vào WIDS. Các file cũ chỉ có `ts` và
`dissected` vẫn được replay để tương thích nhưng được đánh dấu
`legacy_wids_jsonl` và không có xác minh toàn vẹn.

Capture này không phải raw link-layer PCAP, không thu toàn bộ traffic 2.4 GHz
và không thay thế BLE sniffer chuyên dụng. Evidence ZIP chỉ chứa bản
`packet_capture.jsonl` đã redaction raw AD sections và device identifiers.

### Packet Injection Lab Simulator - đã triển khai

Đồ án có một luồng mô phỏng Packet Injection để kiểm thử WIDS mà không phát
tín hiệu vô tuyến:

- Tạo Advertisement giả lập trong bộ nhớ.
- Đưa packet qua cùng pipeline WIDS, alert, recorder và replay.
- Có scenario `Flood`, `HID`, `OTA`, `Tracker` và `Custom Advertisement`.
- Gắn rõ `simulation_only=true`, `transmitted=false` và
  `hardware_transmit=false` vào kết quả.
- Payload mô phỏng bị giới hạn 31 bytes theo Legacy Advertisement.

Trong UI, mở `BLE ADV WIDS`, chọn scenario tại `Packet Injection Lab
Simulator` rồi bấm `Run Lab Simulation`. Đây là dữ liệu synthetic để minh họa
phát hiện bất thường và không phải packet injection qua adapter Bluetooth.

### WIDS analysis views - đã triển khai

Trong tab `BLE ADV WIDS` có các view hỗ trợ phân tích và trình bày evidence:

- `Recent Packet Timeline`: danh sách packet gần nhất trong bộ nhớ WIDS.
- Source filter: `Live Adapter`, `Lab Simulation`, `Replay Session`.
- `Packet Detail Inspector`: xem metadata, Raw AD Sections và dissection JSON.
- Capture Quality Metrics: tổng packet, độ phủ Raw AD và packet bị bỏ qua.
- Alert filter theo `Critical`, `High`, `Medium`, `Low`.
- Alert Triage: `NEW`, `REVIEWED`, `SUPPRESSED`, `TRUSTED`.
- `Packet evidence`: mở packet liên quan trực tiếp từ alert.

Packet Timeline giữ tối đa 250 packet gần nhất trong bộ nhớ ứng dụng. File
Packet Capture `.jsonl` vẫn là nguồn lưu trữ dài hạn và có thể replay sau khi
khởi động lại Web UI.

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

## Active RF Packet Injection - ngoài scope release

Phiên bản hiện tại chỉ hỗ trợ `Packet Injection Lab Simulator` để tạo dữ liệu
synthetic trong WIDS local. Active RF Packet Injection qua adapter Bluetooth
không được bật và không phải tiêu chí hoàn thiện của Auditor.

Raw RF capture, Active MITM, firmware flashing và transmit packet thật cần một
thiết bị chuyên dụng, test harness riêng và quy trình kiểm soát khác. Các phần
này không nên đưa vào bản release của đồ án hiện tại.

### Luồng UI chuẩn hóa

Web UI hiện đi theo bốn bước:

1. Chọn nguồn dữ liệu: Live Scan, Import JSON hoặc Demo.
2. Chọn mục tiêu và xem Advertisement/GATT.
3. Theo dõi WIDS, mở Packet Detail, xử lý Alert Triage và kiểm tra evidence.
4. Lưu snapshot và xuất báo cáo.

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
  audit JSONL, GATT events JSONL, packet capture JSONL đã redaction và privacy
  notice. Raw Advertisement capture vẫn nằm trong thư mục local để phục vụ
  phân tích forensic, không tự động chia sẻ nguyên bản.
- Scan và WIDS có timeout, trạng thái health cơ bản và thông tin lỗi gần nhất.

GATT Write chỉ nên dùng với Virtual Device trên LightBlue hoặc thiết bị thuộc
lab. Confirmation trên UI là lớp an toàn đầu tiên và backend authorization là
lớp kiểm tra bắt buộc thứ hai. Web UI cấp scope token dùng một lần cho đúng
target GATT đang kết nối. CLI và MCP cần thêm allowlist local:

```powershell
$env:BTLE_ALLOWED_TARGETS = "AA:BB:CC:DD:EE:FF"
```

---

## Lộ trình hoàn thiện sau Phase 4

Sau Phase 4, dự án nên chuyển từ trạng thái **chạy được** sang trạng thái
**có thể kiểm chứng, tái hiện và bàn giao**. Không nên mở rộng thêm nhiều tính
năng radio trước khi hoàn thành các phase dưới đây.

### Phase 5 - Quality và Reproducibility đã triển khai

Mục tiêu là bảo đảm cùng một input luôn tạo ra kết quả có thể đối chiếu.

- Có regression test cho `schema`, `normalization`, `findings`, `exporters`,
  GATT Event Capture, Packet Capture, Lab Simulator, WIDS và Hex Inspector.
- Có golden fixtures cho scan và GATT summary để kiểm tra kết quả ổn định.
- Có input boundary test cho JSON, UUID, filename, Hex và GATT payload.
- Có test cho Packet Timeline, Packet Detail Inspector, source filter và Alert
  Triage.
- WebSocket live yêu cầu session token và Origin hợp lệ.
- Evidence ZIP có redaction, giới hạn kích thước và chỉ chứa packet capture đã
  redaction, không chứa raw capture nguyên bản.
- Có kiểm thử permission boundary cho GATT Write và các thao tác session không
  có kết nối.
- Có CI chạy `compileall`, JavaScript syntax check, offline tests và Web UI
  smoke test tại `.github/workflows/quality.yml`.
- Có compatibility matrix tại `docs/COMPATIBILITY_MATRIX.md`.

Definition of Done:

- Test suite chạy ổn định trên fixture, không phụ thuộc Bluetooth thật.
- Kết quả report có thể tái tạo từ cùng một evidence package.
- Mỗi thay đổi schema có test migration hoặc ghi rõ breaking change.
- Packet Capture có thể replay offline và kiểm tra hash chain.
- Lab Simulator chạy được không cần Bluetooth và không phát RF.

### Phase 6 - Security Validation đã triển khai

Mục tiêu là chứng minh công cụ an toàn trong phạm vi kiểm thử và các finding có
cơ sở rõ ràng.

- Viết threat model cho Laptop BLE, Web UI, CLI, WebSocket và Evidence ZIP tại
  `docs/THREAT_MODEL.md`.
- Phân loại rõ `OBSERVED`, `INFERRED` và `VERIFIED` trong finding.
- Kiểm thử permission boundary cho Read, Write, Notify, Pairing và Disconnect.
- Kiểm tra privacy của raw Advertisement, MAC, device name và report export.
- Kiểm tra input validation cho JSON import, Hex Inspector, replay filename và
  GATT Write.
- Bổ sung authorization gate cho GATT Write ở Web UI, CLI và MCP.
- Có tài liệu security validation tại `docs/SECURITY_VALIDATION.md`.
- Ghi rõ giới hạn: không thay thế BLE sniffer chuyên dụng, không xác nhận được
  mọi lỗi link-layer và không tự động kết luận khi thiếu bằng chứng.

Definition of Done:

- Không tạo thêm finding Critical hoặc High trong các fixture hiện tại; finding
  High từ dữ liệu live vẫn phải được xác minh trên thiết bị thuộc lab.
- Mỗi finding quan trọng có evidence, confidence, verification và remediation.
- Có tài liệu mô tả chính xác những gì công cụ không thể kiểm tra và dữ liệu nào
  cần rà soát trước khi chia sẻ Evidence ZIP.

### Phase 7 - Release and Academic Handoff

Mục tiêu là biến kết quả kỹ thuật thành sản phẩm có thể demo và đưa vào báo cáo.

- Đã hoàn thiện các luồng sản phẩm chính: Live Scan, GATT Audit, WIDS,
  Packet Capture, Replay, Lab Simulator, Packet Inspector và Alert Triage.
- Đã có offline test, Web UI smoke test, JavaScript syntax check và Python
  compile check.
- Còn cần nghiệm thu trên Windows với adapter Bluetooth thật và LightBlue.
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

Active MITM, RF packet injection, raw RF capture, firmware flashing, cloud backend,
mobile app, auto-remediation và hỗ trợ nhiều nền tảng chỉ nên làm sau khi release
gate đạt. Đây là hướng mở rộng sản phẩm, không phải điều kiện bắt buộc để hoàn
thiện đồ án hiện tại.
