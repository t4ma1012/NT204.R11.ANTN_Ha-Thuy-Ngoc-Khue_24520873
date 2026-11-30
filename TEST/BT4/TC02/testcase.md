# TC02 - Priority → severity

## Mục tiêu

Kiểm tra priority của rule được ánh xạ sang severity thống nhất (CRITICAL/HIGH/MEDIUM/LOW) theo cấu hình. Mapping chỉ nằm ở một chỗ: `severity_mapping` trong cấu hình, được dùng duy nhất qua `AlertManager.map_severity()`.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: mapping tùy chỉnh `1,2 → CRITICAL`, `3 → MEDIUM`, `4 → LOW`, `default_severity = MEDIUM`.
- 5 Detection Event với priority 1, 2, 3, 4 và một event không có priority.
- `expected_severity`: kết quả mong đợi theo cấu hình trên.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc02
```

## Kết quả mong đợi

- Severity lần lượt: `CRITICAL, CRITICAL, MEDIUM, LOW, MEDIUM`.
- Event không có priority nhận `default_severity` của cấu hình.
- Cùng priority 2 nhưng dùng cấu hình mặc định (`config/alert_report.json`) cho `HIGH` → chứng minh mapping không hard-code.

## Kết quả thực tế

Đạt. Severity của 5 alert đúng theo mapping tùy chỉnh; event thiếu priority nhận `MEDIUM`; cấu hình mặc định ánh xạ priority 2 thành `HIGH`. Kết quả lưu trong `output.json`.

- TC02: `1 passed`.
- Toàn bộ pytest: `46 passed`, 6 cảnh báo deprecation từ Scapy.

![TC02 - chạy riêng](image.png)
![TC02 - toàn bộ pytest](image-1.png)
