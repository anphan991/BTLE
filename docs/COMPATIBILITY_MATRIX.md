# Compatibility Matrix

| Thành phần | Mức hỗ trợ | Ghi chú |
| :--- | :--- | :--- |
| Windows 10 hoặc 11 | Mục tiêu chính | Cần Bluetooth adapter hoạt động và quyền hệ thống phù hợp |
| Python 3.11 | Đã dùng để kiểm thử CI (`ubuntu-latest`) | Dùng `.venv` và `requirements.txt` |
| Python 3.12 - 3.14 | Đã kiểm thử local trên Windows 3.14.7 | Chạy lại offline suite trước khi demo |
| Bleak 0.22 trở lên | Mức tối thiểu | Backend WinRT phụ thuộc phiên bản Windows và adapter |
| FastAPI 0.110 trở lên | Mức tối thiểu | Request models dùng Pydantic 2 |
| MCP SDK (`mcp>=2.0.0`) | Mức tối thiểu | Giao tiếp stdio với Claude Desktop / MCP clients |
| Node.js có `node --check` | Chỉ cần cho kiểm tra UI | Không cần khi chỉ chạy backend |
| LightBlue Virtual Device | Lab test | Dùng để kiểm tra GATT Read, Write, Notify và pairing |

## Không nằm trong compatibility promise

Raw RF capture, PCAP link-layer, Active MITM, RF packet injection, firmware flashing,
macOS, Linux hardware backend và thiết bị BLE không thuộc quyền kiểm tra không
được xem là mục tiêu hỗ trợ của release hiện tại. Packet Injection Lab Simulator
(6 kịch bản: `flood`, `hid`, `ota`, `tracker`, `dos`, `custom`) chỉ tạo dữ liệu
synthetic trong WIDS local.
