# TC14 - Report output

## Mục tiêu

Kiểm tra Report Module sinh được báo cáo human-readable (text) và machine-readable (JSON), ghi rõ khoảng thời gian, số liệu tổng quan và các nhóm thống kê bắt buộc; số liệu giữa text, JSON và Alert Repository nhất quán.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật (60 giây), lưu vào `TEST/BT4/TC14/alerts.jsonl`, `report.top_n = 3`.
- `period`: ngày `2026-11-08`.
- 11 Detection Event → 9 alert lưu trong repository (3 event SID `14001` trong 40 giây gom thành 1 alert `count = 3`; 1 alert ngày `2026-11-09` nằm ngoài period).
- `expected_text_lines`: 5 dòng đầu mong đợi của báo cáo text.

Thành phần:

- `ReportGenerator.generate()` → báo cáo JSON (dict).
- `to_text()` → báo cáo text, dựng hoàn toàn từ báo cáo JSON nên hai bản luôn khớp nhau.
- `write_report()` → ghi `report.txt` và `report.json`.
- `format_alert()` (Alert Module) → một dòng ngắn gọn cho mỗi alert, dùng trong mục `Latest alerts`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc14
```

Tạo báo cáo trực tiếp từ dữ liệu đã lưu (Report Module chỉ đọc repository):

```cmd
python -m src.report.report_generator --storage TEST/BT4/TC14/alerts.jsonl --from 2026-11-08T00:00:00Z --to 2026-11-08T23:59:59Z
```

## Kết quả mong đợi

- `report.txt` bắt đầu bằng:

```text
IDS SECURITY REPORT
Period: 2026-11-08T00:00:00Z -> 2026-11-08T23:59:59Z
Total alerts: 8 | Total events: 10
Critical: 2 | High: 3 | Medium: 2 | Low: 1
Top SID: 14001 (2) | Top source: 10.0.0.5 (4) | Top destination: 192.168.1.20 (3)
```

- Có đủ các mục: Top 3 SIDs, Top 3 classtypes, Top 3 source IPs, Top 3 destination IPs, Transport protocols, Application protocols, Alerts per hour, Latest alerts.
- `report.json` đọc lại bằng đúng báo cáo đã sinh; dựng lại text từ JSON cho kết quả giống hệt `report.txt`.
- `total_alerts = 8`, `total_events = 10` khớp với dữ liệu truy vấn từ repository cho cùng period (repository có 9 alert).
- Period không có dữ liệu: báo cáo text hợp lệ với `Total alerts: 0 | Total events: 0` và `(no data)`.

## Kết quả thực tế

Đạt. `report.txt` và `report.json` được sinh trong thư mục TC14; 5 dòng đầu khớp `expected_text_lines`, đủ 8 mục thống kê, JSON đọc lại và text dựng lại trùng khớp; số liệu khớp repository. Alert mới nhất hiển thị dạng ngắn:
`[HIGH] 2026-11-08T11:30:00Z sid=14005 10.0.0.5:40010 -> 192.168.1.20:22 TCP count=1 Admin panel access`.

- TC14: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `58 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)
- Báo cáo sinh bằng lệnh `python -m src.report.report_generator` (đọc từ `alerts.jsonl`):
![alt text](image-4.png)
![alt text](image-5.png)
![alt text](image-6.png)