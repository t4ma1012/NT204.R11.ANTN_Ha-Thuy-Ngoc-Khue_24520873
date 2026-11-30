# TC06 - Hai event khác nhau

## Mục tiêu

Kiểm tra các Detection Event khác khóa gom nhóm (`SID + src_ip + dst_ip`) tạo ra các alert/nhóm độc lập, kể cả khi xảy ra trong cùng aggregation window.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật, `window_seconds = 60`.
- 4 Detection Event trong 30 giây (cùng một cửa sổ), mỗi event sau khác event đầu đúng một thành phần của khóa:
  1. SID `6000001`, `10.0.0.5 → 192.168.1.20` (gốc).
  2. Khác `src_ip` (`10.0.0.6`).
  3. Khác `SID` (`6000002`).
  4. Khác `dst_ip` (`192.168.1.30`).

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc06
```

## Kết quả mong đợi

- Cả 4 event đều `created`, không có event nào bị `aggregated`.
- 4 `alert_id` khác nhau, mỗi alert có `count = 1`.
- Alert Manager giữ 4 nhóm độc lập.

## Kết quả thực tế

Đạt. 4 event tạo 4 alert riêng biệt với `count = 1`; Alert Manager có 4 nhóm theo 4 khóa khác nhau. Kết quả lưu trong `output.json`.

- TC06: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `50 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)