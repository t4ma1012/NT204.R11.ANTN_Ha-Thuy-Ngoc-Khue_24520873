# TC03 - Event thiếu trường

## Mục tiêu

Kiểm tra Alert Manager không crash khi Detection Event thiếu hoặc sai trường, và trả về trạng thái kèm lý do rõ ràng (`rejected` hoặc `partial`).

## Dữ liệu đầu vào

`input.json` gồm 7 event:

1. Thiếu `sid`.
2. Thiếu `timestamp` và `dst_ip`.
3. `timestamp` sai định dạng (`not-a-time`).
4. `sid` không phải số (`abc`).
5. Không phải JSON object (chuỗi).
6. Đủ trường bắt buộc nhưng thiếu `msg`, port, `application_protocol`, `flow_id`.
7. Event đầy đủ (đối chứng).

Trường bắt buộc: `timestamp`, `sid`, `src_ip`, `dst_ip`, `protocol`.

## Cách chạy

```cmd
python -m pytest -q tests\test_alert_report.py -k tc03
```

## Kết quả mong đợi

- Event 1–5: `rejected`, không tạo alert, `reason` nêu rõ trường thiếu/sai.
- Event 6: `partial`, vẫn tạo alert, `missing_fields` liệt kê các trường tùy chọn bị thiếu (giá trị `None`, không tự đoán).
- Event 7: `created`.
- Chương trình không crash.

## Kết quả thực tế

Đạt. Lý do trả về:

- `missing required fields: sid`
- `missing required fields: timestamp, dst_ip`
- `invalid field value: Invalid isoformat string: 'not-a-time'`
- `invalid field value: invalid literal for int() with base 10: 'abc'`
- `event is not a JSON object`

Event 6 trả `partial` với `missing_fields = [msg, src_port, dst_port, application_protocol, flow_id]`; event 7 trả `created`. Kết quả lưu trong `output.json`.

- TC03: `1 passed`.
- Toàn bộ pytest: `47 passed`, 6 cảnh báo deprecation từ Scapy.

![TC03 - chạy riêng](image.png)
![TC03 - toàn bộ pytest](image-1.png)
