# TC11 - Severity statistics

## Mục tiêu

Kiểm tra Report Module đọc dữ liệu từ Alert Repository và tính đúng số liệu tổng quan (total alerts, tổng count sau aggregation) cùng phân bố severity cho khoảng thời gian chỉ định; khoảng không có dữ liệu trả báo cáo rỗng hợp lệ.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật (60 giây), lưu vào `TEST/BT4/TC11/alerts.jsonl`.
- `period`: `2026-11-05T00:00:00Z → 2026-11-05T23:59:59Z`.
- 10 Detection Event, được Alert Manager lưu thành 7 alert:
  - SID `11001` (priority 1): 3 event trong 50 giây → 1 alert `count = 3`.
  - SID `11002` (priority 2): 2 event khác source IP → 2 alert.
  - SID `11003` (priority 3): 2 event trong 10 giây → 1 alert `count = 2`.
  - SID `11004` (priority 4): 1 alert.
  - SID `11005` không có priority → severity mặc định `LOW`.
  - SID `11001` ngày `2026-11-04` → nằm ngoài period.
- `expected`: số liệu mong đợi.

Report: `src/report/report_generator.py` (`ReportGenerator.generate(from_time, to_time)`), chỉ dùng `AlertRepository.query()`, không đọc lại packet.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc11
```

## Kết quả mong đợi

- `total_alerts = 6` (alert ngày 2026-11-04 bị loại khỏi period).
- `total_events = 9` (= 3 + 1 + 1 + 2 + 1 + 1, tổng `count` sau aggregation).
- `severity_distribution`: `CRITICAL 1`, `HIGH 2`, `MEDIUM 1`, `LOW 2`; tổng phân bố bằng `total_alerts`.
- Khoảng `2026-12-01` không có dữ liệu: báo cáo rỗng hợp lệ (`0` alert, `0` event, mọi mức severity bằng `0`), không crash.

## Kết quả thực tế

Đạt. Báo cáo cho `2026-11-05`: `total_alerts = 6`, `total_events = 9`, phân bố `CRITICAL 1 | HIGH 2 | MEDIUM 1 | LOW 2`. Báo cáo cho khoảng không có dữ liệu trả toàn số `0`. Kết quả lưu trong `output.json`, dữ liệu lưu trữ trong `alerts.jsonl`.

- TC11: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `55 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)