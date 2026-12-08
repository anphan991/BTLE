# ĐỀ TÀI: NGHIÊN CỨU VÀ PHÁT TRIỂN CÔNG CỤ KIỂM THỬ BẢO MẬT BTLE TÍCH HỢP CLI, WEB UI, AIR WIDS VÀ MCP SERVER

> Tài liệu này tổng hợp đầy đủ 4 phần nội dung báo cáo theo đặc tả dự án, bám sát kiến trúc mã nguồn thực tế chạy trực tiếp trên Laptop (không sử dụng phần cứng ngoại vi như Ubertooth, nRF52840 hay HackRF).

---

## CHƯƠNG 1: CƠ SỞ LÝ THUYẾT GIAO THỨC BTLE VÀ AN TOÀN MẠNG KHÔNG DÂY

### 1.1. Tổng quan giao thức Bluetooth Low Energy (BTLE / BLE)
Bluetooth Low Energy (từ chuẩn Bluetooth 4.0 trở lên) được thiết kế tối ưu năng lượng cho thiết bị IoT, thiết bị đeo, smartphone và cảm biến. Khác với Bluetooth Classic (`BR/EDR`) truyền luồng liên tục, BLE hoạt động theo mô hình gói ngắn, chu kỳ ngủ sâu và truyền thông hướng sự kiện trên dải tần `2.4 GHz` (40 kênh, gồm 3 kênh quảng bá `37, 38, 39` và 37 kênh dữ liệu `0..36`).

### 1.2. Kiến trúc GAP và GATT
1. **GAP (Generic Access Profile):**
   * Quản lý trạng thái quảng bá (**Advertising**), dò tìm (**Scanning**) và thiết lập kết nối.
   * Phân vai trò: **Peripheral** (thiết bị phát quảng bá như đồng hồ, khóa cửa, cảm biến) và **Central** (máy quét/kết nối như Laptop, Smartphone).
   * Cấu trúc gói **Advertisement Packet** gồm các trường AD Type chuẩn hóa:
     * `0x01` **Flags:** Cho biết chế độ phát hiện (`LE Limited/General Discoverable`) và hỗ trợ song song `BR/EDR` hay chỉ BLE.
     * `0x08/0x09` **Local Name:** Tên hiển thị của thiết bị.
     * `0x0A` **TX Power Level:** Công suất phát tham chiếu để ước lượng suy hao/khoảng cách theo `RSSI`.
     * `0x02..0x07` **Service UUIDs:** Danh sách dịch vụ chính công bố trước khi kết nối.
     * `0xFF` **Manufacturer Specific Data:** Chứa **Vendor ID** 16-bit (như `0x004C` Apple, `0x0006` Microsoft, `0x0059` Nordic, `0x02E5` Espressif) và payload riêng của hãng.
   * **Cơ chế địa chỉ BLE & MAC Randomization:** Gồm `Public Address` (cố định theo IEEE OUI), `Random Static` (2 bit MSB = `11`), `Resolvable Private Address - RPA` (`01`, xoay vòng chu kỳ ~15 phút bằng khóa `IRK`), và `Non-Resolvable Private Address - NRPA` (`00`).

2. **GATT (Generic Attribute Profile):**
   * Định nghĩa mô hình dữ liệu phân cấp sau khi thiết lập kết nối:
     * **Profile $\rightarrow$ Service $\rightarrow$ Characteristic $\rightarrow$ Descriptor.**
   * **Service:** Nhóm chức năng logic (VD: `0x180F` Battery Service, `0x180A` Device Information, `0x1812` HID over GATT).
   * **Characteristic:** Đơn vị dữ liệu cốt lõi kèm tập thuộc tính (**Properties**: `read`, `write`, `write-without-response`, `notify`, `indicate`).
   * **UUID:** Định danh 16-bit (chuẩn Bluetooth SIG, mở rộng theo base UUID `0000xxxx-0000-1000-8000-00805f9b34fb`) hoặc 128-bit (dịch vụ riêng của nhà sản xuất).
   * **Handle:** Địa chỉ số nguyên (16-bit hex) đánh chỉ mục trong bảng thuộc tính ATT (`Attribute Table`) trên Peripheral.

### 1.3. Các lỗ hổng bảo mật BTLE phổ biến ở tầng phần mềm
1. **Unauthenticated Read / Write (Đọc/Ghi không cần xác thực):**
   * Nhà sản xuất quên gắn cờ yêu cầu ghép đôi (`Encryption`/`Authentication`) lên Characteristic nhạy cảm. Bất kỳ thiết bị lân cận nào trong tầm phủ sóng BLE đều có thể kết nối trực tiếp để đọc thông tin (PIN, token, serial, metadata) hoặc gửi lệnh `Write` điều khiển thiết bị trái phép.
2. **Missing Encryption / Plaintext Data (Thiếu mã hóa dữ liệu):**
   * Dữ liệu trao đổi ở tầng ATT truyền dạng rõ (UTF-8/ASCII cleartext hoặc byte lệnh thô) mà không có lớp mã hóa liên kết hoặc mã hóa tầng ứng dụng, dễ bị đọc trực tiếp hoặc phân tích ngược giao thức.
3. **Just Works Pairing (Ghép đôi yếu, thiếu bảo vệ MITM):**
   * Cơ chế ghép đôi không yêu cầu xác nhận mã Passkey/Numeric Comparison (`IO Capability = NoInputNoOutput`), khiến kết nối không xác thực được danh tính đối tác và dễ bị đánh lừa bởi thiết bị giả mạo.
4. **Rò rỉ quyền riêng tư thụ động (Passive Privacy Leakage):**
   * Thiết bị bật xoay vòng MAC (`RPA`) nhưng giữ nguyên cấu trúc `Manufacturer Specific Data` hoặc `Service UUIDs`, dẫn đến vẫn có thể bị gom cụm và truy vết xuyên suốt quá trình đổi MAC.

---

## CHƯƠNG 2: KHẢO SÁT CÁC CÔNG CỤ HIỆN CÓ VÀ ĐỀ XUẤT GIẢI PHÁP

### 2.1. Khảo sát & So sánh các công cụ hiện có

| Nhóm công cụ | Đại diện tiêu biểu | Ưu điểm | Nhược điểm so với yêu cầu đề tài |
| :--- | :--- | :--- | :--- |
| **CLI truyền thống (Linux/BlueZ)** | `gatttool`, `bleah`, `bluetoothctl` | Nhẹ, phổ biến trong tài liệu pentest cũ. | Phụ thuộc ngăn xếp `BlueZ` trên Linux, nhiều công cụ cũ đã ngừng bảo trì (`gatttool`/`bleah`), khó dùng trên Windows, thiếu giao diện trực quan & xuất báo cáo đa định dạng. |
| **Ứng dụng di động** | `nRF Connect`, `LightBlue` | Trực quan, dễ đọc/ghi GATT từng bước. | Thao tác thủ công trên điện thoại, khó tự động hóa audit hàng loạt, không có WIDS giám sát 2.4 GHz hoặc tích hợp AI Agent. |
| **Phần cứng chuyên dụng** | `Ubertooth One`, `nRF52840 Sniffer`, `HackRF` | Bắt gói Link Layer/PHY thô giữa 2 thiết bị thứ ba. | Chi phí cao, cần cấu hình driver/firmware phức tạp (**không phù hợp ràng buộc chạy thuần phần mềm trên Laptop**). |
| **MCP Server mã nguồn mở** | `es617/ble-mcp-server`, `Nitmi/blea` | Cho phép AI Agent (Claude/Cursor) gọi quét & tương tác BLE. | Chủ yếu dừng ở các lệnh cơ bản; thiếu bóc tách sâu Advertisement, chấm điểm Privacy, Web SOC Dashboard và Air WIDS giám sát thời gian thực. |

### 2.2. Giải pháp đề xuất
Xây dựng hệ thống phần mềm hợp nhất chạy **100% trên card Bluetooth tích hợp của Laptop** (Python + `bleak` qua Windows WinRT):
1. **Tầng Core & Dissector (`ble_core/`):** Bóc tách sâu Advertisement Packet, phân loại MAC Randomization, chấm điểm Privacy và chuẩn hóa xuất dữ liệu (`table`, `json`, `markdown`).
2. **Tầng CLI Core (`scripts/real_ble_cli.py`):** Đầy đủ lệnh `scan`, `enum`, `read`, `write`, `monitor` cho tự động hóa kiểm thử và xuất file `.json`/`.md`/`.html`.
3. **Tầng Web UI & Air WIDS (`web_ui/`, `blue_team_wids/`):** Server **FastAPI + WebSocket** cung cấp Dashboard 3 tab trực quan (Dissector, Interactive GATT Read/Write/Notify, và 2.4 GHz Air WIDS có Auto-Calibrate Baseline & Whitelist), hỗ trợ nạp file JSON từ CLI.
4. **Tầng MCP Server (`mcp_server/ble_mcp_server.py`):** Đóng gói trực tiếp bằng SDK `mcp` chính thức để Claude Desktop / AI Agent tự động quét, kiểm tra dịch vụ (như Battery Service) và đánh giá rò rỉ dữ liệu bằng ngôn ngữ tự nhiên.

---

## CHƯƠNG 3: KIẾN TRÚC VÀ THIẾT KẾ HỆ THỐNG

### 3.1. Sơ đồ kiến trúc tổng thể

```text
+-------------------------------------------------------------------+
|                   LAPTOP BUILT-IN BLUETOOTH (WinRT)               |
+---------------------------------+---------------------------------+
                                  | (Bleak 3.1.0 Async API)
        +-------------------------+-------------------------+
        v                         v                         v
+---------------+       +-------------------+       +---------------+
|   CLI Core    |       |  FastAPI Web UI   |       |  MCP Server   |
| real_ble_cli  | ----> |  + WebSocket SOC  |       | (stdio JSON-  |
| scan/enum/    | .json |  3 Tabs + Reports |       |  RPC Tools)   |
| read/write    | .md   |  + Air WIDS Live  |       | Claude/Cursor |
+---------------+       +-------------------+       +---------------+
```

### 3.2. Mô tả các Module chính
* `ble_core/adv_dissector.py`: Bóc tách Vendor ID, Flags, Raw WinRT AD Sections, giải mã chữ ký Apple Continuity/FindMy/iBeacon, Google Eddystone/Fast Pair, Microsoft Swift Pair/CDP, ước lượng suy hao đường truyền (`TX Power - RSSI`) và tính `Privacy Exposure Score (0-100)`.
* `ble_core/exporters.py`: Xuất kết quả Scan/Enum sang `table`, `json`, `markdown`.
* `red_team/real_ble_auditor.py` & `red_team/gatt_session.py`: Kết nối an toàn tới thiết bị `CONNECTABLE`, giữ phiên `GattSessionManager`, đọc đa định dạng (`decode_gatt_value`), kiểm tra quyền `Read`/`Write`, đăng ký `Notify/Indicate` thời gian thực và đánh giá lỗ hổng GATT.
* `blue_team_wids/real_air_wids.py`: Giám sát thụ động 2.4 GHz qua `RealAirWidsMonitor` với 6 luật phát hiện (`REAL_ADV_FLOOD_BURST`, `DEVICE_BEACON_RATE_SPIKE`, `DUPLICATE_NAME_COLLISION`, `WHITELIST_VENDOR_MISMATCH`, `BASELINE_UNAUTHORIZED_DEVICE`, `ROGUE_TRACKER_PERSISTENCE`), tính năng **Auto-Calibrate Baseline** và **Privacy Fingerprint Correlation**.
* `web_ui/app.py`: Cung cấp REST API, WebSocket `/ws/live`, import JSON từ CLI (`/api/import/json`), và xuất báo cáo HTML/Markdown/JSON/CSV.
* `mcp_server/ble_mcp_server.py`: Cung cấp 6 MCP tools (`ble_scan_devices`, `ble_dissect_device`, `ble_enumerate_gatt`, `ble_read_characteristic`, `ble_write_characteristic`, `ble_audit_markdown_report`) kèm cấu hình mẫu `claude_desktop_config.json.example`.

---

## CHƯƠNG 4: KỊCH BẢN THỰC NGHIỆM VÀ ĐÁNH GIÁ

> **Lưu ý an toàn:** Mọi kịch bản `read`/`write` chủ động chỉ thực hiện trên thiết bị do sinh viên sở hữu hoặc thiết bị lab ảo hóa trên điện thoại (như app **nRF Connect**).

### Kịch bản 1: Trinh sát (Recon), Bóc tách gói tin và Đồng bộ CLI $\rightarrow$ Web UI
1. Chạy CLI quét thiết bị xung quanh và xuất ra JSON:
   ```powershell
   .\.venv\Scripts\python.exe scripts\real_ble_cli.py scan --duration 5 -f json -o data\scan_result.json
   ```
2. Khởi động Web UI (`uvicorn web_ui.app:app --host 127.0.0.1 --port 8000`), mở `http://127.0.0.1:8000`.
3. Ở Tab **1. Scanner & Packet Dissector**, bấm **Import CLI JSON** chọn `data\scan_result.json` (hoặc bấm trực tiếp **Scan 2.4 GHz Air**).
4. Quan sát: Tool phân biệt rõ thiết bị **`CONNECTABLE`** (mở cổng GATT) với **`BEACON ONLY`** (`NON_CONNECTABLE_UNDIRECTED`), hiển thị Address Type (`Public`/`Random Static`/`RPA`), Vendor ID, TX Power/RSSI và Raw AD Sections.

### Kịch bản 2: Liệt kê GATT (Enumeration) & Kiểm tra rò rỉ thông tin
1. Mở app **nRF Connect for Mobile** trên điện thoại (hoặc chọn thiết bị IoT/Mac/đồng hồ có nhãn `CONNECTABLE`), bật **Advertiser + GATT Server** có sẵn `Battery Service (0x180F)` và `Device Information (0x180A)`.
2. Trên CLI:
   ```powershell
   .\.venv\Scripts\python.exe scripts\real_ble_cli.py enum -m <MAC_THIET_BI> -f markdown -o data\enum_result.md
   ```
   Hoặc bấm **Inspect GATT** trực tiếp trên Web UI để chuyển sang Tab **2. Interactive GATT & Audit**.
3. Kết quả: Hệ thống liệt kê toàn bộ Services, Characteristics, Handles, Properties, giá trị `Battery Level (%)` đọc được mà không cần ghép đôi, và gắn cảnh báo tương ứng trong mục **Security & Privacy Findings**.

### Kịch bản 3: Kiểm chứng lỗ hổng Unauthenticated Write (Ghi không xác thực)
1. Trên thiết bị IoT thử nghiệm (hoặc GATT Server giả lập bóng đèn BLE trên nRF Connect), tạo Characteristic cho phép `Write` không bật yêu cầu ghép đôi.
2. Trên Web UI Tab 2, lọc **`Writable (Auth Probe)`**, nhập giá trị thử (VD: `ON` chế độ UTF-8 hoặc `01 ff` chế độ Hex) và bấm **Write Test**; hoặc chạy qua CLI:
   ```powershell
   .\.venv\Scripts\python.exe scripts\real_ble_cli.py write -m <MAC_THIET_BI> -u <CHAR_UUID> -d "ON" --encoding utf8
   ```
3. Kết quả đối chứng:
   * Nếu thiết bị thiếu bảo vệ: trả về `ALLOWED_UNAUTHENTICATED_WRITE` $\rightarrow$ chứng minh kẻ tấn công trong vùng phủ sóng có thể gửi lệnh điều khiển không cần xác thực.
   * Nếu thiết bị có bảo vệ đúng chuẩn: hệ điều hành trả về `PROTECTED (Insufficient Authentication / Encryption)`.

### Kịch bản 4: Tích hợp AI Agent qua MCP Server & Hiệu chỉnh Baseline Air WIDS
1. Sao chép nội dung `claude_desktop_config.json.example` vào cấu hình Claude Desktop và khởi động lại Claude Desktop.
2. Nhập câu lệnh tự nhiên cho AI Agent:
   > *"Hãy dùng tool `ble_scan_devices` quét thiết bị BLE gần tôi (lọc thiết bị connectable), sau đó dùng `ble_enumerate_gatt` kiểm tra dịch vụ Pin và cho tôi biết thiết bị có bị lộ dữ liệu hay mở quyền ghi không cần xác thực không."*
3. Song song đó, mở Tab **3. 2.4 GHz Air WIDS & Privacy Radar**: bấm **Start Air WIDS**, sau đó bấm **Auto-Calibrate (8s)** để công cụ đo lưu lượng nền thực tế của phòng (tránh báo giả `REAL_ADV_FLOOD_BURST` ở môi trường đông thiết bị), quan sát nhóm **`MAC Rotation / Privacy Fingerprint Correlation`** và xuất báo cáo tổng hợp qua nút **HTML / Markdown / JSON / CSV**.
