# TC12 - Top SID/IP

## Mục tiêu

Kiểm tra Report Module thống kê theo SID/classtype và xếp hạng đúng Top-N SID, loại tấn công (classtype), source IP, destination IP; `top_n` lấy từ cấu hình.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật (60 giây), lưu vào `TEST/BT4/TC12/alerts.jsonl`, `report.top_n = 3`.
- `period`: ngày `2026-11-06`.
- 14 Detection Event → 12 alert (3 event SID `12003` từ `10.0.0.5 → 192.168.1.20` trong 40 giây được aggregate thành 1 alert `count = 3`).
- 5 SID: `12001`, `12002`, `12003`, `12004`, `12005` (SID `12005` không có classtype).
- `expected`: kết quả xếp hạng mong đợi, mỗi dòng `[khóa, số alert, số event]`.

Quy tắc xếp hạng: số alert giảm dần → nếu bằng nhau thì tổng event (`count`) giảm dần → nếu vẫn bằng thì theo khóa tăng dần. Alert không có classtype được gom vào `unknown`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc12
```

## Kết quả mong đợi

| Thống kê | Top 3 `[khóa, alerts, events]` |
|---|---|
| SID | `12001 (4, 4)`, `12003 (3, 5)`, `12002 (3, 3)` — `12003` đứng trên `12002` vì nhiều event hơn |
| Classtype | `web-application-attack (5, 5)`, `trojan-activity (3, 5)`, `attempted-admin (3, 3)` |
| Source IP | `10.0.0.5 (5, 7)`, `10.0.0.6 (3, 3)`, `10.0.0.8 (2, 2)` |
| Destination IP | `192.168.1.20 (7, 9)`, `192.168.1.40 (3, 3)`, `192.168.1.30 (2, 2)` |

- `by_sid` có đủ 5 SID kèm `msg`; `by_classtype` có nhóm `unknown`.
- Tổng: `12` alert, `14` event.

## Kết quả thực tế

Đạt. Báo cáo có `top_n = 3`; các bảng Top SID, Top classtype, Top source IP, Top destination IP khớp hoàn toàn với `expected`. Top SID là `12001 - Web shell upload`. Kết quả lưu trong `output.json`, dữ liệu lưu trữ trong `alerts.jsonl`.

- TC12: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `56 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)