# TC05 - Filter theo SID

## Mục tiêu

Kiểm tra SID nằm trong danh sách suppression (`suppressed_sids` trong cấu hình) không được giữ như alert thông thường. Kiểm tra thêm bộ lọc theo source IP (`ignored_src_ips`).

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: `suppressed_sids = [5000002, "5000003"]`, `ignored_src_ips = ["10.0.0.99"]`.
- 4 Detection Event:
  1. SID `5000001` bình thường.
  2. SID `5000002` bị suppression (priority 1, severity CRITICAL vẫn bị chặn).
  3. SID `"5000003"` dạng chuỗi, bị suppression.
  4. SID `5000004` từ source IP `10.0.0.99` bị bỏ qua.

Cấu hình còn hỗ trợ `ignored_dst_ips` và `ignored_protocols`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc05
```

## Kết quả mong đợi

- Event 1: `created`.
- Event 2, 3: `filtered`, lý do `sid ... is suppressed`, không có alert.
- Event 4: `filtered`, lý do `src_ip 10.0.0.99 is ignored`.

## Kết quả thực tế

Đạt. Chỉ SID `5000001` tạo alert. Lý do lọc:

- `sid 5000002 is suppressed`
- `sid 5000003 is suppressed`
- `src_ip 10.0.0.99 is ignored`

Kết quả lưu trong `output.json`.

- TC05: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `49 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)