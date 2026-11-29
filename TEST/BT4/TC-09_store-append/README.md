# TC-09 — Kho alert ghi nối tiếp qua nhiều lần chạy

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 3.3, 7.1, 7.2, 7.3 |
| Task | 7.4 (bài 4) |
| Chế độ | `--alerts-from` hai lần, rồi `--query-alerts` |
| Đầu vào | `detections.jsonl` (3 dòng viết tay), `config.json` mặc định (chỉ đặt `storage_path`) |

## 1. Kịch bản

Ba event khác khoá (`sid` 1000001, 1000002, 1000003; `priority` 1, 2, 3), cách nhau 1 giây từ
`2026-11-15T08:00:00Z`. `run.sh` chạy `--alerts-from detections.jsonl` **hai lần** vào cùng kho `alerts.jsonl`, rồi
`--query-alerts --query-output query.jsonl` không có tiêu chí nào.

Lệnh tái lập: `sh TEST/BT4/TC-09_store-append/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

- Kho bị xoá một lần ở đầu `run.sh`, hai lần chạy sau đó mở kho ở chế độ nối (7.1, 7.3). Lần 1 tạo `A000001`…`A000003`.
  Lần 2 đọc kho, lấy `max(số) + 1 = 4` làm số khởi đầu (3.3) → `A000004`…`A000006`; không gom với alert của lần 1 vì
  Aggregator mỗi lần chạy bắt đầu rỗng.
- `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'HIGH', 1), ('A000003', 1000003, 'MEDIUM', 1), ('A000004', 1000001, 'CRITICAL', 1), ('A000005', 1000002, 'HIGH', 1), ('A000006', 1000003, 'MEDIUM', 1)]`.
- Mỗi lần chạy `--alerts-from` in ba dòng ngắn rồi `alert_in=3 ... alert_accepted=3 alerts_created=3 alerts_stored=3 alert_write_errors=0`; `--query-alerts` không in gì ngoài `exit=0`.
- `query.jsonl` giống hệt `alerts.jsonl` (`cmp` rỗng): không tiêu chí → trả mọi alert, theo `alert_id` tăng dần (8.1, 8.4).
- `grep -c '^exit=0' run.log` → 3.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Lần 2 in lại `[A000001]`…`[A000003]` hoặc `ALERTS` chỉ có 3 dòng → kho bị mở `"w"` (ghi đè) hoặc không đọc `next_seq`.
- `ALERTS` có 6 dòng nhưng trùng `A000001` ở lần 2 → ghi nối nhưng `next_seq` không lấy từ kho (3.3).
- `cmp` báo khác biệt / `query.jsonl` thiếu dòng → đọc kho bỏ sót bản ghi hoặc `--query-alerts` ghi định dạng khác.

## 3. Thực tế

`ALERTS` đúng như mục 2 (`A000001`…`A000006`). `cmp TEST/BT4/TC-09_store-append/query.jsonl TEST/BT4/TC-09_store-append/alerts.jsonl`
rỗng; `grep -c '^exit=0'` ra 3. Lần 2 in `[A000004]`, `[A000005]`, `[A000006]`; ba dòng cuối `run.log`:

```
alert_in=3 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=3 alerts_created=3 alerts_stored=3 alert_write_errors=0
exit=0
exit=0
```

## 4. Nhận xét

- `alert_id` là duy nhất trong cả kho chứ không chỉ trong một lần chạy, nên mới nối tiếp được qua các lần chạy.
- `query.jsonl` giống từng byte `alerts.jsonl` chứng tỏ đọc lại kho và ghi truy vấn dùng cùng định dạng JSONL.
