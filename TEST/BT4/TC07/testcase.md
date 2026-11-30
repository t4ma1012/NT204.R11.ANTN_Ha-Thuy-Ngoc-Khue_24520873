# TC07 - Event lặp trong cửa sổ

## Mục tiêu

Kiểm tra các Detection Event lặp lại cùng khóa `SID + src_ip + dst_ip` trong aggregation window được gom vào một alert, với `count`, `first_seen`, `last_seen` chính xác.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật, `window_seconds = 60` (cửa sổ tính từ `first_seen` của nhóm).
- 5 Detection Event:
  1. `15:00:10` SID `7000001`, `10.0.0.7 → 192.168.1.25:22` (SSH brute force, `application_protocol = null`).
  2. `15:00:30` cùng khóa.
  3. `15:00:05` cùng khóa, đến trễ (sớm hơn event đầu).
  4. `15:00:40` SID `7000099` khác khóa, xen giữa.
  5. `15:01:00` cùng khóa (cách `first_seen` 55 giây, vẫn trong cửa sổ).

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc07
```

## Kết quả mong đợi

- Trạng thái: `partial` (event 1 tạo nhóm, thiếu `application_protocol` nên là partial), `aggregated`, `aggregated`, `created` (khóa khác), `aggregated`.
- Chỉ có 2 nhóm alert.
- Nhóm SID `7000001`: `count = 4`, `first_seen = 2026-11-02T15:00:05Z` (event đến trễ kéo first_seen lùi lại), `last_seen = 2026-11-02T15:01:00Z`, các event aggregated dùng chung `alert_id` của nhóm.
- Nhóm SID `7000099`: `count = 1`, không bị ảnh hưởng.

## Kết quả thực tế

Đạt. 4 event cùng khóa gom thành một alert với `count = 4`, `first_seen = 15:00:05Z`, `last_seen = 15:01:00Z`; event khác khóa tạo nhóm riêng với `count = 1`. Kết quả lưu trong `output.json`.

- TC07: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `51 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)