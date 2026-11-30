# TC04 - Filter theo severity

## Mục tiêu

Kiểm tra alert có severity dưới ngưỡng `min_severity` trong cấu hình bị loại (trạng thái `filtered`, có lý do) và không được giữ như alert thông thường.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: `min_severity = HIGH`.
- 4 Detection Event với priority 1, 2, 3, 4 → severity `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` (theo mapping mặc định).

Thứ tự mức độ: `LOW < MEDIUM < HIGH < CRITICAL`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc04
```

## Kết quả mong đợi

- `CRITICAL`, `HIGH`: `created`, có alert.
- `MEDIUM`, `LOW`: `filtered`, không có alert, `reason` ghi rõ severity và ngưỡng.
- Với cấu hình mặc định (`min_severity = LOW`) cả 4 event đều được tạo alert → ngưỡng lấy từ cấu hình, không hard-code.

## Kết quả thực tế

Đạt. Hai event `CRITICAL`, `HIGH` tạo alert; hai event còn lại bị lọc với lý do:

- `severity MEDIUM is below minimum HIGH`
- `severity LOW is below minimum HIGH`

Với cấu hình mặc định cả 4 event đều `created`. Kết quả lưu trong `output.json`.

- TC04: `1 passed`.
![alt text](image.png)
- Toàn bộ pytest: `48 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image-1.png)