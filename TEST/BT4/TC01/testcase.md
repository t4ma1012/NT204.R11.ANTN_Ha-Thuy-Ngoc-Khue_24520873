# TC01 - Detection Event hợp lệ

## Mục tiêu

Kiểm tra Alert Manager nhận Detection Event hợp lệ (định dạng output của Bài tập 3) và tạo Alert Object có đủ trường bắt buộc, `alert_id` duy nhất.

## Dữ liệu đầu vào

`input.json` gồm 2 Detection Event:

- Event TCP/HTTP sid `1000050`, priority `1`, timestamp UTC dạng `Z`.
- Event UDP/DNS sid `"1000060"` (chuỗi), priority `2`, timestamp có múi giờ `+07:00`, protocol viết thường `udp`.

Cấu hình đọc từ `config/alert_report.json`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc01
```

## Kết quả mong đợi

- Mỗi event tạo một alert với trạng thái `created`.
- Alert có đủ: `alert_id`, `timestamp`, `sid`, `msg`, `severity`, `src_ip/src_port`, `dst_ip/dst_port`, `protocol`, `application_protocol`, `flow_id`, `first_seen`, `last_seen`, `count`.
- Hai `alert_id` khác nhau.
- Chuẩn hóa: SID thành số nguyên, timestamp về UTC `YYYY-MM-DDTHH:MM:SSZ`, protocol viết hoa.

## Kết quả thực tế

Đạt. Hai alert được tạo với `alert_id` khác nhau; event thứ hai được chuẩn hóa thành sid `1000060`, timestamp `2026-11-02T09:05:30Z`, protocol `UDP`. Severity: priority 1 → `CRITICAL`, priority 2 → `HIGH`. Kết quả lưu trong `output.json`.

- TC01: `1 passed`.
- Toàn bộ pytest: `45 passed`, 6 cảnh báo deprecation từ Scapy.

![TC01 - chạy riêng](image-1.png)
![TC01 - toàn bộ pytest](image-2.png)
