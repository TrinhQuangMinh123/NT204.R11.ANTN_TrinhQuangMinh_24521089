# TC-11 — Báo cáo tổng hợp: số alert, số event, bốn mức severity

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 11.1, 11.2, 11.9, 12.4 |
| Task | 8.1 (bài 4) |
| Chế độ | `--alerts-from`, rồi `--report` |
| Đầu vào | `detections.jsonl` (8 dòng viết tay), `config.json` mặc định (chỉ đặt `storage_path`) |

## 1. Kịch bản

Tám event ngày 2026-11-15, `priority` 1…4 ứng với CRITICAL, HIGH, MEDIUM, LOW (bảng mặc định), cửa sổ gom 60 giây:

| Event | timestamp | sid | priority | src_ip | dst_ip |
|---|---|---|---|---|---|
| 1, 2, 3 | 08:00:00, 08:00:10, 08:00:20 | 1000001 | 1 | 192.0.2.1 | 198.51.100.1 |
| 4, 5 | 08:01:00, 08:01:30 | 1000002 | 2 | 192.0.2.2 | 198.51.100.2 |
| 6 | 08:03:00 | 1000003 | 3 | 192.0.2.3 | 198.51.100.3 |
| 7 | 08:04:00 | 1000004 | 4 | 192.0.2.4 | 198.51.100.4 |
| 8 | 08:05:00 | 1000003 | 3 | 192.0.2.3 | 198.51.100.5 (khác `dst_ip` → khoá khác) |

Sau `--alerts-from` chạy `--report` không tiêu chí (cả kho), ghi `report.json` và `report.txt`.

Lệnh tái lập: `sh TEST/BT4/TC-11_report-summary/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Khoá gom là `(sid, src_ip, dst_ip)`. Event 1–3 cùng khoá, cách nhau dưới 60 s → một alert `count=3`; event 4–5 → một alert
`count=2` (event 5 đến lúc 08:01:30, alert mở từ 08:01:00 nên còn trong cửa sổ); event 6, 7, 8 mỗi cái một alert `count=1`.

- `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 3), ('A000002', 1000002, 'HIGH', 2), ('A000003', 1000003, 'MEDIUM', 1), ('A000004', 1000004, 'LOW', 1), ('A000005', 1000003, 'MEDIUM', 1)]`.
- Bước 1 in `alert_in=8 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=8 alerts_created=5 alerts_stored=5 alert_write_errors=0`; bước 2 không in gì; hai lần `exit=0`.
- `report.json`: `summary` = `{"total_alerts":5,"total_events":8}` (11.1), cũng bằng `len(alerts)` = 5 và tổng `count` = 8 của `alerts.jsonl` (11.9).
- `severity` luôn đủ bốn mức theo thứ tự CRITICAL, HIGH, MEDIUM, LOW (11.2): `alerts/events` = 1/3, 1/2, 2/2, 1/1. Tổng `alerts` bốn mức = 5 = `total_alerts`.
- `period` = `{"from":null,"to":null}`, `top_n` = 10, `time_bucket` = `hour`, `timeline` = một khung `2026-11-15T08:00Z` với 5 alert, 8 event.
- `report.txt` dòng 4: `Total alerts: 5 | Events: 8 | Critical: 1 | High: 1 | Medium: 2 | Low: 1`; dòng 5: `Top SID: 1000003 (2) | Top source: 192.0.2.3 (2)` (SID 1000003 và nguồn 192.0.2.3 đều có 2 alert).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `total_events` = 5 (hay `alerts_created=5` nhưng `Events: 5`) → `build_report` đếm alert thay vì cộng `count`, 11.1 sai.
- `report.json` thiếu một mức khi mức đó bằng 0, hoặc `Low` đứng đầu → 11.2 sai (ở TC này đủ mức nên chỉ lộ ở thứ tự).
- `Total alerts: 5` nhưng `Medium: 1` → `Medium` chỉ đếm nhóm đầu hay gộp nhầm theo `sid`; tổng bốn mức ≠ `total_alerts` (11.9).

## 3. Thực tế

`ALERTS` = `[('A000001', 1000001, 'CRITICAL', 3), ('A000002', 1000002, 'HIGH', 2), ('A000003', 1000003, 'MEDIUM', 1), ('A000004', 1000004, 'LOW', 1), ('A000005', 1000003, 'MEDIUM', 1)]`. Lệnh Python của task trên `alerts.jsonl` in `5 8`.
`report.json`: `summary` = `{"total_alerts":5,"total_events":8}`; `severity` = CRITICAL 1/3, HIGH 1/2, MEDIUM 2/2, LOW 1/1 (tổng `alerts` = 5);
`timeline` một khung `2026-11-15T08:00Z` 5/8. `report.txt` dòng 4: `Total alerts: 5 | Events: 8 | Critical: 1 | High: 1 | Medium: 2 | Low: 1`, dòng 5:
`Top SID: 1000003 (2) | Top source: 192.0.2.3 (2)`. `run.log` có `alert_in=8 ... alerts_created=5 alerts_stored=5 alert_write_errors=0` rồi `exit=0` hai lần. Đúng mục 2.

## 4. Nhận xét

- `total_alerts` đếm alert đã gom, `total_events` cộng `count`: 8 event ra 5 alert nên hai số khác nhau; chỗ này dễ nhầm nhất.
- Bốn mức luôn có mặt trong `severity` theo thứ tự từ nặng đến nhẹ, và tổng `alerts` của chúng bằng `total_alerts` nên văn bản và JSON khớp nhau.
