# TC-05 — Loại trừ theo SID và IP nguồn

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 5.3, 5.4, 5.5, 5.7 |
| Task | 6.6 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` (5 dòng viết tay), `config.json` có `suppress_sids`, `suppress_src_ips`, `min_severity` |

## 1. Kịch bản

Cấu hình: `suppress_sids=[1000001]` (gọi X), `suppress_src_ips=["192.0.2.9"]` (gọi S), `min_severity=MEDIUM`, bảng
severity mặc định (1 → CRITICAL, 4 → LOW). Năm event cách nhau 1 giây từ `2026-11-15T08:00:00Z`:

| # | sid | priority | src_ip | Ý đồ |
|---|---|---|---|---|
| 1 | 1000001 (X) | 1 | 192.0.2.1 | SID bị loại trừ |
| 2 | 1000001 (X) | 4 | 192.0.2.1 | vừa bị loại trừ vừa dưới ngưỡng (LOW < MEDIUM) |
| 3 | 1000002 (Y) | 1 | 192.0.2.9 (S) | IP nguồn bị loại trừ |
| 4 | 1000002 (Y) | 1 | 192.0.2.2 | không bị loại trừ, CRITICAL |
| 5 | 1000003 (Z) | 4 | 192.0.2.3 | chỉ dưới ngưỡng (LOW) |

Lệnh tái lập: `sh TEST/BT4/TC-05_suppress-sid/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Thứ tự xét: SID bị loại trừ → IP nguồn bị loại trừ → ngưỡng severity; event dừng ở bước đầu tiên loại nó nên chỉ vào
một bộ đếm (5.5, 5.7). Event 1, 2 dừng ở SID (event 2 không vào `below_severity` dù LOW); event 3 dừng ở IP nguồn;
event 4 qua cả ba; event 5 bị ngưỡng loại.

- `alert_suppressed=3` (event 1, 2, 3), `alert_below_severity=1` (event 5), `alert_accepted=1` (event 4).
- `ALERTS` = `[('A000001', 1000002, 'CRITICAL', 1)]`; không alert nào có `sid=1000001` hay `src_ip=192.0.2.9`.
- `alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=3 alert_below_severity=1 alert_errors=0 alert_accepted=1 alerts_created=1 alerts_stored=1 alert_write_errors=0`, `exit=0`.
- Một dòng ngắn duy nhất: `[A000001] CRITICAL sid=1000002 "ALERT TEST" 192.0.2.2:40000 -> 198.51.100.1:80 TCP/HTTP count=1`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `alert_suppressed=2 alert_below_severity=2` → event 2 bị tính ở ngưỡng trước khi xét SID (sai thứ tự xét, 5.7).
- `alert_suppressed=1` hoặc có alert `src_ip=192.0.2.9` → `suppress_src_ips` không đọc được hoặc không so IP.
- `alert_accepted=2` và alert `A000001` là sid 1000001 → `suppress_sids` bị bỏ qua.

## 3. Thực tế

`ALERTS` = `[('A000001', 1000002, 'CRITICAL', 1)]`, `src_ip` của alert là `192.0.2.2`; không có alert của sid 1000001
hay IP `192.0.2.9`. Một dòng ngắn đúng như mục 2. Hai dòng cuối `run.log`:

```
alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=3 alert_below_severity=1 alert_errors=0 alert_accepted=1 alerts_created=1 alerts_stored=1 alert_write_errors=0
exit=0
```

## 4. Nhận xét

- Loại trừ là lệnh tường minh của người dùng nên đứng trước ngưỡng severity: event 2 vừa bị loại trừ vừa dưới ngưỡng
  nhưng chỉ vào `alert_suppressed`, nhờ vậy `5 = 3 + 1 + 1` và mỗi event có đúng một lý do bị loại.
- Cùng sid 1000002 mà event 3 (IP S) bị loại còn event 4 (IP khác) được nhận: loại trừ theo IP không kéo theo cả SID.
