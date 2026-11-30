# TC13 - Protocol/time statistics

## Mục tiêu

Kiểm tra Report Module thống kê đúng theo transport protocol, application protocol và số alert theo thời gian (alerts per hour).

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật (60 giây), lưu vào `TEST/BT4/TC13/alerts.jsonl`.
- `period`: ngày `2026-11-07`.
- 10 Detection Event:
  - TCP/HTTP, UDP/DNS, TCP/SMTP và một event TCP không có application protocol (SSH scan).
  - 2 event HTTP từ `10.0.0.6` lúc `08:20:00` và `08:20:30` được aggregate thành 1 alert `count = 2`.
  - Event `09:59:59` và `10:00:00` nằm sát ranh giới giờ.
  - 1 event lúc `2026-11-06T23:59:59Z`, ngoài period.
- `expected`: kết quả mong đợi, mỗi dòng `[khóa, số alert, số event]`.

Quy tắc: alert không có application protocol được gom vào `unknown`; alert được tính vào giờ của `first_seen`; chỉ liệt kê giờ có alert, theo thứ tự thời gian.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc13
```

## Kết quả mong đợi

- Tổng: `8` alert, `9` event.
- Transport protocol: `TCP (5, 6)`, `UDP (3, 3)`.
- Application protocol: `HTTP (3, 4)`, `DNS (3, 3)`, `SMTP (1, 1)`, `unknown (1, 1)`.
- Alerts per hour: `08:00 (3, 4)`, `09:00 (3, 3)`, `10:00 (1, 1)`, `12:00 (1, 1)` — event `09:59:59` thuộc giờ 09, event `10:00:00` thuộc giờ 10.
- Tổng alert của mỗi bảng thống kê bằng `total_alerts`.

## Kết quả thực tế

Đạt. Các bảng `by_protocol`, `by_application_protocol`, `alerts_per_hour` khớp hoàn toàn với `expected`; event ngoài period không được tính; tổng mỗi bảng bằng `8`. Kết quả lưu trong `output.json`, dữ liệu lưu trữ trong `alerts.jsonl`.

- TC13: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `57 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)