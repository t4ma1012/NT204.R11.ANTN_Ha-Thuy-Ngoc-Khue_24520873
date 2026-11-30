# TC08 - Event ngoài cửa sổ

## Mục tiêu

Kiểm tra event cùng khóa `SID + src_ip + dst_ip` nhưng nằm ngoài aggregation window tạo alert/nhóm mới, không gộp vào nhóm cũ.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật, `window_seconds = 60` (tính từ `first_seen` của nhóm).
- 4 Detection Event cùng khóa SID `8000001`, `10.0.0.9 → 192.168.1.40`:
  1. `16:00:00` → mở nhóm 1.
  2. `16:01:00` → cách `first_seen` đúng 60 giây (biên, vẫn trong cửa sổ).
  3. `16:01:01` → cách 61 giây, ngoài cửa sổ → mở nhóm 2.
  4. `16:01:30` → cách `first_seen` nhóm 2 là 29 giây → gộp vào nhóm 2.

Ngoài ra chạy lại cùng dữ liệu với `aggregation.enabled = false`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc08
```

## Kết quả mong đợi

- Trạng thái: `created`, `aggregated`, `created`, `aggregated`.
- Nhóm 1: `first_seen = 16:00:00Z`, `last_seen = 16:01:00Z`, `count = 2`.
- Nhóm 2: `first_seen = 16:01:01Z`, `last_seen = 16:01:30Z`, `count = 2`, `alert_id` khác nhóm 1.
- Khi tắt aggregation: cả 4 event đều `created`.

## Kết quả thực tế

Đạt. Event `16:01:01` vượt cửa sổ 60 giây nên mở nhóm mới; hai nhóm có `first_seen/last_seen/count` đúng như mong đợi và `alert_id` khác nhau. Tắt aggregation thì mỗi event là một alert riêng. Kết quả lưu trong `output.json`.

- TC08: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `52 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)