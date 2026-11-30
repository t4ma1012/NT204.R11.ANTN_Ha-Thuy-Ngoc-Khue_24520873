# TC10 - Query

## Mục tiêu

Kiểm tra Alert Repository truy vấn đúng theo khoảng thời gian (`from_time`, `to_time`) kết hợp ít nhất một tiêu chí khác: severity, SID, source IP, destination IP, protocol.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật (60 giây), lưu vào `TEST/BT4/TC10/alerts.jsonl`.
- 7 Detection Event ngày `2026-11-03` (08:10 → 10:30 UTC) được Alert Manager xử lý và lưu thành 6 alert (hai event SID `10004` lúc `08:59:30` và `09:00:20` được aggregate thành một nhóm).
- 8 truy vấn, mỗi truy vấn có `expected_sids`.

Quy tắc thời gian: alert được tính vào khoảng `[from, to]` nếu khoảng `[first_seen, last_seen]` của nó giao với khoảng truy vấn (hai đầu đều tính). Kết quả sắp xếp theo `first_seen`. Severity/protocol không phân biệt hoa thường; SID nhận cả số hoặc chuỗi; thời gian có múi giờ được đổi về UTC.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc10
```

## Kết quả mong đợi

| Truy vấn | SID mong đợi |
|---|---|
| Chỉ thời gian 09:00–10:00 (nhóm aggregate 08:59:30–09:00:20 giao khoảng nên được tính) | `10004, 10001, 10003` |
| Thời gian + severity `critical` | `10001, 10001` |
| Thời gian + SID `"10002"` | `10002, 10002` |
| Thời gian + src_ip `10.0.0.5` | `10001, 10003, 10002` |
| Thời gian + dst_ip `192.168.1.20` + severity `HIGH` | `10002` |
| Thời gian + protocol `udp` | `10003` |
| Giờ địa phương `17:00–17:30 +07:00` (= 10:00–10:30 UTC, alert 10:30 nằm đúng biên) | `10002` |
| Ngày không có alert | rỗng |

## Kết quả thực tế

Đạt. Cả 8 truy vấn trả đúng danh sách SID mong đợi; repository chứa 6 alert. Chi tiết (SID và `alert_id` từng truy vấn) lưu trong `output.json`, dữ liệu lưu trữ trong `alerts.jsonl`.

- TC10: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `54 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)