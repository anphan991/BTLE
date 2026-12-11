# Compatibility Matrix

| Thành phần | Mức hỗ trợ | Ghi chú |
| :--- | :--- | :--- |
| Windows 10 hoặc 11 | Mục tiêu chính | Cần Bluetooth adapter hoạt động và quyền hệ thống phù hợp |
| Python 3.11 | Đã dùng để kiểm thử local | Dùng `.venv` và `requirements.txt` |
| Python 3.12 hoặc mới hơn | Kỳ vọng hỗ trợ | Chạy lại offline suite trước khi demo |
| Bleak 0.22 trở lên | Mức tối thiểu | Backend WinRT phụ thuộc phiên bản Windows và adapter |
| FastAPI 0.110 trở lên | Mức tối thiểu | Request models dùng Pydantic 2 |
| Node.js có `node --check` | Chỉ cần cho kiểm tra UI | Không cần khi chỉ chạy backend |
| LightBlue Virtual Device | Lab test | Dùng để kiểm tra GATT Read, Write, Notify và pairing |

## Không nằm trong compatibility promise

Raw RF capture, PCAP link-layer, Active MITM, RF packet injection, firmware flashing,
macOS, Linux hardware backend và thiết bị BLE không thuộc quyền kiểm tra không
được xem là mục tiêu hỗ trợ của release hiện tại. Packet Injection Lab Simulator
chỉ tạo dữ liệu synthetic trong WIDS local.
