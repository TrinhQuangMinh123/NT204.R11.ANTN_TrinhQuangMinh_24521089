# TC-07 — Gom nhóm trong cửa sổ, event đến không theo thứ tự

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 6.1, 6.2, 6.6, 6.8 |
| Task | 7.2 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` (5 dòng viết tay), `config.json` với `aggregation_window=60` |

## 1. Kịch bản

Năm event cùng khoá `(1000001, 192.0.2.1, 198.51.100.1)`, `priority=1`, `packet_id` 11…15. Gọi `t0` =
`2026-11-15T08:00:00Z`; thứ tự trong tệp (cũng là thứ tự đến) và thời điểm:

| # | packet_id | timestamp |
|---|---|---|
| 1 | 11 | t0 |
| 2 | 12 | t0 + 10 s |
| 3 | 13 | t0 + 30 s |
| 4 | 14 | t0 + 20 s (lùi so với event 3) |
| 5 | 15 | t0 + 50 s |

Lệnh tái lập: `sh TEST/BT4/TC-07_aggregation-window/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Cửa sổ mở từ `first_seen = t0` đến `t0 + 60`. Watermark (timestamp lớn nhất đã thấy) lần lượt t0, +10, +30, +30, +50,
không lúc nào ≥ `t0 + 60` nên alert không bị đóng giữa chừng. Cả năm event có `first_seen ≤ t < first_seen + 60` →
gom vào alert đã mở (6.1). Event 4 (+20) lùi so với `last_seen = +30` nên chỉ tăng `count`, không kéo `last_seen`
lùi (6.2); event 5 (+50) mới nhất nên cập nhật `last_seen` và `last_packet_id`.

- Đúng 1 alert: `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 5)]` (priority 1 → CRITICAL).
- `first_seen=2026-11-15T08:00:00.000000Z`, `last_seen=2026-11-15T08:00:50.000000Z`, `first_packet_id=11`,
  `last_packet_id=15`.
- Alert còn mở đến hết tệp nên được lưu lúc kết thúc (6.6): dòng ngắn `[A000001] CRITICAL sid=1000001 "ALERT TEST" 192.0.2.1:40000 -> 198.51.100.1:80 TCP/HTTP count=5` in ngay trước dòng `alert_in=`.
- `alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=5 alerts_created=1 alerts_stored=1 alert_write_errors=0`, `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `alerts_created=2` (hai dòng ngắn) → cửa sổ tính nhầm (vd tính từ `last_seen` hay đóng khi event lùi), event 4 hoặc 5 mở alert mới.
- `last_seen=2026-11-15T08:00:20.000000Z` hoặc `last_packet_id=14` → event 5 không cập nhật, hoặc event lùi ghi đè `last_seen`.
- `count=4` với `alert_accepted=5` → một event bị bỏ khỏi `count` (vi phạm 6.8).

## 3. Thực tế

`ALERTS` = `[('A000001', 1000001, 'CRITICAL', 5)]`. Đọc từ `alerts.jsonl`: `first_seen=2026-11-15T08:00:00.000000Z`,
`last_seen=2026-11-15T08:00:50.000000Z`, `first_packet_id=11`, `last_packet_id=15`, `count=5`. Hai dòng cuối `run.log`:

```
alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=5 alerts_created=1 alerts_stored=1 alert_write_errors=0
exit=0
```

Dòng ngắn `count=5` nằm ngay trước dòng `alert_in=`, đúng mục 2.

## 4. Nhận xét

- `last_seen` là timestamp lớn nhất của nhóm chứ không phải của event đến sau cùng; event +20 đến sau +30 chỉ làm `count`
  tăng.
- Một khoá chỉ có tối đa một alert mở nên 5 event → `count=5` và tổng `count` = `alert_accepted` (6.8).
