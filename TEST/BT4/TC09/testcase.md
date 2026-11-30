# TC09 - Repository

## Mục tiêu

Kiểm tra Alert Repository lưu alert bền vững dạng JSON Lines và đọc lại không mất trường bắt buộc; alert đã aggregate được cập nhật (không ghi trùng), event bị lọc/reject không được lưu.

## Dữ liệu đầu vào

`input.json` gồm:

- `config_overrides`: aggregation bật (60 giây), `suppressed_sids = [9000003]`, `storage = {type: jsonl, path: TEST/BT4/TC09/alerts.jsonl}`.
- 5 Detection Event:
  1. `17:00:00` SID `9000001` SQL injection (HTTP).
  2. `17:00:20` lặp lại event 1 → aggregate.
  3. `17:00:30` SID `9000002` DNS tunneling (UDP).
  4. `17:00:40` SID `9000003` bị suppression.
  5. `17:00:50` thiếu SID → reject.

Repository: `src/alert/repository.py` (`AlertRepository`, `create_repository`). Lưu bằng cách ghi file tạm rồi thay thế nguyên tử (`os.replace`) để không bị hỏng file khi đang ghi.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc09
```

## Kết quả mong đợi

- Trạng thái: `created`, `aggregated`, `created`, `filtered`, `rejected`.
- File `alerts.jsonl` có đúng 2 dòng (2 alert); alert SID `9000001` được cập nhật `count = 2`, `last_seen = 17:00:20Z`, không bị ghi thành 2 dòng.
- Một repository mới đọc lại từ file cho kết quả giống hệt alert trong bộ nhớ, đủ trường bắt buộc (kể cả `classtype`, `flow_id`, `first_seen`, `last_seen`, `count` cho Report Module).
- Dòng hỏng trong file bị bỏ qua, không crash.
- Kiểu storage không hỗ trợ (`mysql`) báo lỗi `ValueError` rõ ràng.

## Kết quả thực tế

Đạt. `alerts.jsonl` chứa 2 alert; dữ liệu đọc lại trùng khớp với alert trong Alert Manager và đủ trường bắt buộc. Alert SID `9000001` có `count = 2`. Dòng JSON hỏng được bỏ qua; storage type `mysql` bị từ chối. Kết quả lưu trong `output.json` và `alerts.jsonl`.

- TC09: `1 passed`.
![alt text](image-1.png)
- Toàn bộ pytest: `53 passed`, 6 cảnh báo deprecation từ Scapy.
![alt text](image.png)