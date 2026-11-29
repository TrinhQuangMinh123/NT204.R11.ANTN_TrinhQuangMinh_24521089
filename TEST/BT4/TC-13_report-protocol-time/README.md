# TC-13 — Thống kê theo giao thức và theo thời gian (giờ, phút)

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 11.7, 11.8, 11.9 |
| Task | 8.3 (bài 4) |
| Chế độ | `--alerts-from`, rồi `--report` hai lần (`hour`, rồi `--set report.time_bucket=minute`) |
| Đầu vào | `detections.jsonl` (10 dòng viết tay), `config.json` mặc định (chỉ đặt `storage_path`) |

## 1. Kịch bản

Mười event ngày 2026-11-15 trải trên ba giờ 08, 09, 10, cửa sổ gom 60 giây. Alert 4 có hai event vắt qua biên giờ
(08:59:30 và 09:00:10); alert 5 cùng khoá với alert 1 nhưng cách hơn 60 s nên là alert mới.

| alert | event (timestamp) | sid | protocol | application_protocol | count |
|---|---|---|---|---|---|
| A000001 | 08:05:00 | 1000001 | TCP | HTTP | 1 |
| A000002 | 08:05:30 | 1000002 | UDP | DNS | 1 |
| A000003 | 08:05:50 | 1000003 | TCP | null | 1 |
| A000004 | 08:59:30, 09:00:10 | 1000004 | UDP | DNS | 2 |
| A000005 | 09:10:00, 09:10:20 | 1000001 | TCP | HTTP | 2 |
| A000006 | 09:30:00 | 1000005 | UDP | null | 1 |
| A000007 | 10:00:00 | 1000006 | TCP | HTTP | 1 |
| A000008 | 10:01:00 | 1000007 | TCP | HTTP | 1 |

Lệnh tái lập: `sh TEST/BT4/TC-13_report-protocol-time/run.sh` (ra `report-hour.*` và `report-minute.*`).

## 2. Mong đợi (tính tay trước khi chạy)

Khung thời gian lấy theo `first_seen` của alert (A000004 thuộc giờ 08, phút 08:59, dù `last_seen` đã sang 09). Tổng mọi nhóm
đầy đủ = `total_alerts` = 8 và `total_events` = 10 (11.9).

- `ALERTS` = 8 alert, `count` = 1, 1, 1, 2, 2, 1, 1, 1; `alert_in=10 … alert_accepted=10 alerts_created=8 alerts_stored=8 alert_write_errors=0`; ba lần `exit=0`.
- `by_protocol`: `TCP` 5/6 (A1, A3, A5, A7, A8), rồi `UDP` 3/4 (A2, A4, A6) — định dạng `alerts/events` (11.7).
- `by_application_protocol`: `HTTP` 4/5, rồi `DNS` 2/3, rồi null 2/2. DNS và null cùng 2 alert, DNS nhiều event hơn nên đứng trước;
  nhóm null có mặt, hiện `-` trong `report.txt` (11.7).
- `report-hour.json` có `"time_bucket":"hour"`; `timeline` (11.8): `2026-11-15T08:00Z` 4/5, `2026-11-15T09:00Z` 2/3, `2026-11-15T10:00Z` 2/2.
  Tiêu đề trong `report-hour.txt` là `[Alerts per hour]`.
- `report-minute.json` có `"time_bucket":"minute"`; `timeline` tăng dần: `2026-11-15T08:05Z` 3/3, `T08:59Z` 1/2, `T09:10Z` 1/2,
  `T09:30Z` 1/1, `T10:00Z` 1/1, `T10:01Z` 1/1 (tổng 8/10). Tiêu đề `[Alerts per minute]`.
- `by_protocol`, `by_application_protocol` ở hai báo cáo giống nhau từng giá trị; chỉ `time_bucket` và `timeline` khác.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `timeline` giờ có `09:00Z` 3/4 và `08:00Z` 3/3 → xếp theo khoảng `[first_seen, last_seen]` hay `last_seen` thay vì `first_seen` (A000004 sang giờ 09).
- `report-minute.json` vẫn có khoá `T08:00Z` hay `time_bucket` vẫn `hour` → `--set report.time_bucket=minute` không tới được `build_report` (11.8).
- `by_application_protocol` chỉ có hai nhóm (HTTP, DNS) hoặc nhóm null ghi `"None"` → bỏ nhóm null; tổng alert các nhóm = 6 ≠ 8 (11.9).

## 3. Thực tế

`ALERTS`: 8 alert, `count` = 1, 1, 1, 2, 2, 1, 1, 1; `run.log` có `alert_in=10 ... alert_accepted=10 alerts_created=8 alerts_stored=8 alert_write_errors=0` và ba dòng `exit=0`.
Cả hai báo cáo: `summary` = 8/10; `by_protocol` = TCP 5/6, UDP 3/4; `by_application_protocol` = HTTP 4/5, DNS 2/3, null 2/2 (tổng 8 alert, 10 event).
`report-hour.json` (`time_bucket` = `hour`): `timeline` = `2026-11-15T08:00Z` 4/5, `09:00Z` 2/3, `10:00Z` 2/2; `report-hour.txt` có `[Alerts per hour]`.
`report-minute.json` (`time_bucket` = `minute`): `2026-11-15T08:05Z` 3/3, `T08:59Z` 1/2, `T09:10Z` 1/2, `T09:30Z` 1/1, `T10:00Z` 1/1, `T10:01Z` 1/1 (tổng 8/10); `report-minute.txt` có `[Alerts per minute]`. Đúng mục 2.

## 4. Nhận xét

- A000004 (08:59:30 → 09:00:10) nằm ở giờ 08 và phút 08:59 vì khung lấy theo `first_seen`, đúng quyết định R24: alert vắt qua biên không bị cắt đôi.
- Một lệnh `--set report.time_bucket=minute` đổi cả khoá `timeline` lẫn tiêu đề văn bản mà không đụng tới các nhóm khác; nhóm null vẫn được đếm đủ nên tổng bằng `total_alerts`.
