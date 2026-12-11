# BTLE offline fixtures

Các fixture trong thư mục này là dữ liệu mô phỏng đã được làm nhỏ để kiểm tra
dissector, GATT audit, report và Web UI mà không cần bật Bluetooth.

- `scan/scan_sample.json`: một phiên quét BLE tối giản.
- `gatt/gatt_sample.json`: một báo cáo GATT tối giản có một finding.

Fixture không đại diện cho một thiết bị cụ thể ngoài đời. Khi trình diễn, dùng
fixture để kiểm tra luồng UI trước, sau đó mới chuyển sang nguồn `live`.
