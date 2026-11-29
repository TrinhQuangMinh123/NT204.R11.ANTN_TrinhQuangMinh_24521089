# TC-06 — Khoá gom nhóm có chiều

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 6.3 |
| Task | 7.1 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` (5 dòng viết tay), `config.json` mặc định (chỉ đặt `storage_path`) |

## 1. Kịch bản

Năm event cùng giây `2026-11-15T08:00:00Z`, `priority=3`, cửa sổ gom W = 60 giây (mặc định). Khoá gom nhóm là bộ ba
`(sid, src_ip, dst_ip)`. Gọi A = 1000001, B = 1000002, C = 1000003, `s` = 192.0.2.1, `d1` = 198.51.100.1,
`d2` = 198.51.100.2:

| # | sid | src_ip -> dst_ip | Khác event 1 ở |
|---|---|---|---|
| 1 | A | s -> d1 | (chuẩn) |
| 2 | A | s -> d2 | `dst_ip` |
| 3 | B | s -> d1 | `sid` |
| 4 | C | s -> d1 | `sid` |
| 5 | A | d1 -> s | đảo chiều (`src_ip` và `dst_ip` đổi chỗ) |

Lệnh tái lập: `sh TEST/BT4/TC-06_distinct-keys/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Cả năm event nằm trong cùng một cửa sổ 60 giây, nên nếu khoá thiếu một thành phần hay không có chiều thì sẽ bị gom.
Ở đây mỗi event khác event 1 đúng một thành phần của khoá (event 5 khác cả hai thành phần vì đảo chiều) → không event nào
vào alert đang mở (6.3) → mỗi event mở một alert mới, `alert_id` theo thứ tự đến.

- `ALERTS` = `[('A000001', 1000001, 'MEDIUM', 1), ('A000002', 1000001, 'MEDIUM', 1), ('A000003', 1000002, 'MEDIUM', 1), ('A000004', 1000003, 'MEDIUM', 1), ('A000005', 1000001, 'MEDIUM', 1)]` (priority 3 → MEDIUM).
- `alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=5 alerts_created=5 alerts_stored=5 alert_write_errors=0`, `exit=0`.
- Năm dòng ngắn `count=1`; dòng 5 là `198.51.100.1:80 -> 192.0.2.1:40000`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `alerts_created=1`, một dòng ngắn `count=5` → khoá thiếu thành phần hoặc không dùng khoá nào (gom theo `sid` thôi).
- `alerts_created=4`, một alert `count=2` → khoá không có chiều: event 5 (đảo chiều) bị gom vào event 1.
- `alerts_created=2` hoặc `3` → thiếu `dst_ip` (event 2 gom vào 1) hoặc thiếu `sid` (3, 4 gom vào 1).

## 3. Thực tế

`ALERTS` đúng như mục 2; năm dòng ngắn đều `count=1`, dòng 5 đảo chiều đúng. Hai dòng cuối `run.log`:

```
alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=5 alerts_created=5 alerts_stored=5 alert_write_errors=0
exit=0
```

## 4. Nhận xét

- Khoá phải gồm cả ba thành phần và có thứ tự: `(A, s, d1)` và `(A, d1, s)` là hai luồng tấn công khác nhau (chiều đi và
  chiều về) nên không được gộp.
- Tổng `count` của mọi alert = 5 = `alert_accepted` (6.8): không event nào mất khi không gom.
