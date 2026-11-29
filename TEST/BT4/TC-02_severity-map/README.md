# TC-02 — Ánh xạ priority sang severity

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 4.2, 4.3, 4.4 |
| Task | 6.3 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` (6 dòng viết tay), `config.json` có `severity_map` tuỳ biến |

## 1. Kịch bản

6 Detection Event cách nhau 1 giây từ `2026-11-15T08:00:00Z`, mỗi event một `sid` khác nhau (1000001…1000006, nên không
gom được) với `priority` lần lượt 1, 2, 3, 4, 7 và `null`. Bảng tuỳ biến trong `config.json`:
`{"1":"CRITICAL","2":"CRITICAL","3":"HIGH","4":"MEDIUM"}`, `default_severity=LOW`.

Lệnh tái lập: `sh TEST/BT4/TC-02_severity-map/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

`severity = severity_map.get(priority, default_severity)`: 1 và 2 có trong bảng tuỳ biến → CRITICAL, CRITICAL; 3 → HIGH;
4 → MEDIUM; 7 không có trong bảng → mặc định LOW; `null` không có khoá → mặc định LOW (4.3, 4.4). Mỗi event một alert,
id theo thứ tự đến.

- `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'CRITICAL', 1), ('A000003', 1000003, 'HIGH', 1), ('A000004', 1000004, 'MEDIUM', 1), ('A000005', 1000005, 'LOW', 1), ('A000006', 1000006, 'LOW', 1)]`.
- `alert_in=6 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=6 alerts_created=6 alerts_stored=6 alert_write_errors=0`, `exit=0`.
- Sáu dòng ngắn `[A00000N] <severity> sid=100000N "ALERT TEST" …`, dòng 5 và 6 mang chữ `LOW`.
- Bảng **mặc định** (1 → CRITICAL, 2 → HIGH, 3 → MEDIUM, 4 → LOW, thiếu → `default_severity=MEDIUM`) trên cùng 6 event
  sẽ cho CRITICAL, HIGH, MEDIUM, LOW, MEDIUM, MEDIUM — khác hẳn ở event 2, 3, 4, 5, 6; đây là bằng chứng bảng tuỳ biến
  thật sự được dùng (chỉ so, không chạy trong `run.sh`).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Dòng 2 ra `HIGH` và dòng 5, 6 ra `MEDIUM` → chương trình dùng bảng mặc định, bỏ qua `severity_map` của `config.json`.
- Dòng 5 hoặc 6 báo `alert reject:` hoặc `alert error:` → `priority` 7/`null` bị coi là lỗi thay vì rơi về mặc định.
- Dòng 5 ra `CRITICAL`/`HIGH` → priority ngoài bảng bị làm tròn về mức gần nhất.

## 3. Thực tế

`ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'CRITICAL', 1), ('A000003', 1000003, 'HIGH', 1), ('A000004', 1000004, 'MEDIUM', 1), ('A000005', 1000005, 'LOW', 1), ('A000006', 1000006, 'LOW', 1)]`,
đúng mục 2. Sáu dòng ngắn đúng thứ tự, dòng 5, 6 là `LOW`. Dòng cuối `run.log`:

```
alert_in=6 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=6 alerts_created=6 alerts_stored=6 alert_write_errors=0
exit=0
```

Phép so với bảng mặc định: chạy tạm cùng `detections.jsonl` với `--set alert.severity_map=1:CRITICAL,2:HIGH,3:MEDIUM,4:LOW
--set alert.default_severity=MEDIUM` (kho tạm trong `tmp/`, đã xoá) cho `CRITICAL HIGH MEDIUM LOW MEDIUM MEDIUM`, đúng
dự đoán ở mục 2.

## 4. Nhận xét

- `severity` chỉ phụ thuộc `priority` và cấu hình: đổi `config.json` là đổi kết quả mà không đụng mã (4.2).
- `priority` 7 và `null` không phải lỗi: hai event đều thành alert và rơi vào `default_severity` (4.3, 4.4); nhờ vậy
  rule thiếu `priority` (như sid 1000002 ở TC-01) vẫn có alert.
