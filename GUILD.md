# ĐỀ TÀI: NGHIÊN CỨU VÀ PHÁT TRIỂN CÔNG CỤ KIỂM THỬ BẢO MẬT BTLE TÍCH HỢP CLI, WEB UI VÀ MCP SERVER

## BỐI CẢNH VÀ MỤC TIÊU DỰ ÁN (DÀNH CHO AI AGENT)
- **Vai trò của bạn:** Bạn là một chuyên gia An toàn thông tin (Pentester) và Kỹ sư phần mềm.
- **Nhiệm vụ:** Dựa trên bản đặc tả này, hãy giúp tôi viết báo cáo chi tiết và sinh mã nguồn (Python) từng bước để hoàn thiện dự án.
- **Ràng buộc cốt lõi:** Dự án tuyệt đối **KHÔNG SỬ DỤNG PHẦN CỨNG NGOẠI VI** (như USB nRF52840, HackRF, Ubertooth). Công cụ phải chạy trực tiếp trên Laptop sử dụng Adapter Bluetooth tích hợp sẵn.

---

## CẤU TRÚC DỰ ÁN VÀ YÊU CẦU CHI TIẾT

### PHẦN 1: CƠ SỞ LÝ THUYẾT (LÝ THUYẾT BTLE)
**Yêu cầu cho AI:** Viết nội dung chi tiết cho phần này để đưa vào Chương 1 của báo cáo.
- Trình bày kiến trúc giao thức Bluetooth Low Energy (BLE): GAP (Generic Access Profile), GATT (Generic Attribute Profile).
- Phân tích cấu trúc dữ liệu: Services, Characteristics, UUIDs, Handles.
- Các lỗ hổng bảo mật phổ biến trong BTLE (Tập trung vào các lỗi có thể khai thác bằng phần mềm):
  - Lỗ hổng Unauthenticated Read/Write (Đọc/ghi dữ liệu không cần xác thực).
  - Lỗ hổng thiếu mã hóa (Missing Encryption/Plaintext data).
  - Lỗi Just Works Pairing (Bắt cặp không bảo mật).

### PHẦN 2: KHẢO SÁT CÁC CÔNG CỤ HIỆN CÓ VÀ ĐỀ XUẤT
**Yêu cầu cho AI:** Viết phần so sánh và lập luận để đưa vào Chương 2.
- **Khảo sát công cụ truyền thống:** `bleah`, `gatttool` (BlueZ), `nRF Connect`. Nhược điểm: Giao diện CLI khó dùng, yêu cầu gõ lệnh phức tạp, hoặc cần cài đặt Linux.
- **Khảo sát công cụ phần cứng:** `Ubertooth`, `nRF52840` (Sniffing). Nhược điểm: Đắt tiền, yêu cầu phần cứng chuyên dụng (Vi phạm ràng buộc dự án).
- **Khảo sát MCP Servers hiện có:** `es617/ble-mcp-server`, `Nitmi/blea`. Ưu điểm: Tích hợp được với AI (Claude/Cursor).
- **ĐỀ XUẤT GIẢI PHÁP:** 
  - Tự xây dựng công cụ dùng Python + thư viện `bleak` (giao tiếp trực tiếp với Bluetooth của Laptop).
  - Thiết kế hệ thống đa nền tảng: CLI (Core) -> Xuất dữ liệu ra `.json`/`.md` -> Web UI (Flask) -> MCP Server (cho AI Agent).

### PHẦN 3: KIẾN TRÚC VÀ XÂY DỰNG CÔNG CỤ (THIẾT KẾ CODE)
**Yêu cầu cho AI:** Sinh mã nguồn Python cho các module sau đây.

#### 3.1. Module CLI Core (Sử dụng `bleak` và `argparse`/`click`)
- Chức năng 1: Quét thiết bị (`scan`). Trả về MAC, Tên, RSSI.
- Chức năng 2: Liệt kê (Enumeration) (`enum -m <MAC>`). Kết nối và liệt kê toàn bộ Services/Characteristics.
- Chức năng 3: Tương tác (`read` / `write`). Đọc/Ghi dữ liệu vào một Characteristic cụ thể (Dùng để minh họa lỗ hổng Unauthenticated).
- **ĐẶC BIỆT - Chức năng xuất dữ liệu (Export):** Thêm cờ `--format` (hoặc `-f`) để xuất kết quả ra các định dạng:
  - `table` (mặc định, in ra màn hình).
  - `json` (xuất file `.json`).
  - `markdown` (xuất file `.md`).

#### 3.2. Module Web UI (Sử dụng Python Flask)
- Xây dựng một web server local (chạy `localhost:5000`).
- Đọc dữ liệu từ file `.json` hoặc `.md` do CLI xuất ra.
- Hiển thị giao diện trực quan: Danh sách thiết bị quét được, cây thư mục Services/Characteristics, và form nhập liệu để đọc/ghi Characteristic từ xa (thay vì dùng CLI).
- **Lưu ý cho AI:** Cung cấp mã HTML/JS cơ bản (dùng Bootstrap hoặc Tailwind CSS qua CDN) để giao diện trông chuyên nghiệp.

#### 3.3. Module MCP Server (Nâng cao)
- Chuyển đổi các hàm của CLI Core thành các tool của MCP Server (sử dụng SDK MCP chính thức của Anthropic).
- Viết file cấu hình `claude_desktop_config.json` mẫu để kết nối Web UI/CLI này với Claude Desktop.

### PHẦN 4: KỊCH BẢN MINH HỌA (DEMO SCENARIOS)
**Yêu cầu cho AI:** Viết kịch bản chi tiết từng bước (Step-by-step) để tôi đưa vào Chương 4 (Thực nghiệm).
- **Kịch bản 1 (Recon):** Sử dụng CLI quét và tìm ra một Smartphone/Đồng hồ thông minh. Xuất kết quả ra file `scan_result.json` và hiển thị lên Web UI.
- **Kịch bản 2 (Enumeration):** Dùng Web UI kết nối tới thiết bị, liệt kê các UUID. Phát hiện dịch vụ "Battery Service" không yêu cầu xác thực.
- **Kịch bản 3 (Exploitation - Tấn công):** Dùng lệnh CLI `write` hoặc Web UI để ghi đè dữ liệu vào một Characteristic (ví dụ: điều khiển một bóng đèn BLE giả lập hoặc thiết bị IoT có lỗi bảo mật) mà không cần Pairing.
- **Kịch bản 4 (Tích hợp AI Agent):** Mở Claude Desktop, yêu cầu: *"Hãy dùng tool quét BLE tìm thiết bị của tôi, sau đó đọc thông số Pin và cho tôi biết nó có bị lộ lọt dữ liệu không"*.

---

## HƯỚNG DẪN THỰC THI CHO AI AGENT (BẮT ĐẦU TỪ ĐÂY)
*Nếu bạn là AI Agent đọc file này, hãy phản hồi lại người dùng bằng cách:*
1. Xác nhận đã hiểu cấu trúc dự án.
2. Đề xuất cấu trúc thư mục (Directory Tree) cho dự án này.
3. Bắt đầu viết mã nguồn cho **Module 3.1 (CLI Core)** trước tiên, bao gồm đầy đủ các thư viện cần thiết (`bleak`, `argparse`) và logic xuất file JSON/Markdown.
4. Hỏi người dùng xem họ muốn đi tiếp sang phần Flask (Web UI) hay phần MCP Server.