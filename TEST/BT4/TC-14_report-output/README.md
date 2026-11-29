# TC-14 — Báo cáo văn bản khớp JSON, và báo cáo kỳ rỗng

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 10.3, 12.1, 12.2, 12.3, 12.4 |
| Task | 8.4 (bài 4) |
| Chế độ | `--alerts-from`, rồi `--report` hai lần (cả kho, rồi `--from 2030-01-01`) |
| Đầu vào | `detections.jsonl` (5 dòng viết tay), `config.json` mặc định (chỉ đặt `storage_path`) |

## 1. Kịch bản

Năm event ngày 2026-11-15, bốn alert, cả bảy mục thống kê đều có dữ liệu, trong đó có nhóm null ở `classtype` và
`application_protocol`:

| alert | event | sid | priority | classtype | src | dst | protocol/app | count |
|---|---|---|---|---|---|---|---|---|
| A000001 | 08:00:00, 08:00:30 | 1000001 | 1 | web-attack | 192.0.2.1 | 198.51.100.1 | TCP/HTTP | 2 |
| A000002 | 08:10:00 | 1000002 | 2 | dns-abuse | 192.0.2.2 | 198.51.100.2 | UDP/DNS | 1 |
| A000003 | 08:20:00 | 1000001 | 3 | web-attack | 192.0.2.1 | 198.51.100.3 | TCP/HTTP | 1 |
| A000004 | 09:00:00 | 1000003 | 4 | null | 192.0.2.4 | 198.51.100.1 | TCP/null | 1 |

Báo cáo 1: cả kho → `report.json`, `report.txt`. Báo cáo 2: `--from 2030-01-01` (không alert nào) → `report-empty.json`, `report-empty.txt`.

Lệnh tái lập: `sh TEST/BT4/TC-14_report-output/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Ranking `(-alerts, -events, khoá)`, null so như chuỗi rỗng nên đứng trước mọi khoá thật khi hoà; `top_n` mặc định 10 nên tiêu đề `[Top 10 …]`.

- `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 2), ('A000002', 1000002, 'HIGH', 1), ('A000003', 1000001, 'MEDIUM', 1), ('A000004', 1000003, 'LOW', 1)]`; `alert_in=5 … alerts_created=4 alerts_stored=4`; ba lần `exit=0`.
- `report.txt`, dòng 1–5 (12.1): `IDS SECURITY REPORT`; `Source: TEST/BT4/TC-14_report-output/alerts.jsonl (skipped records: 0)`; `Period: * -> *`;
  `Total alerts: 4 | Events: 5 | Critical: 1 | High: 1 | Medium: 1 | Low: 1`; `Top SID: 1000001 (2) | Top source: 192.0.2.1 (2)`.
  Số trong dòng 4 bằng `summary` (4, 5) và `severity` (1, 1, 1, 1) của `report.json` (12.3, 12.4).
- Bảy mục còn lại có dữ liệu: `[Top 10 SID]` 1000001 2/3, 1000002 1/1, 1000003 1/1; `[Top 10 classtype]` web-attack 2/3, rồi `-` 1/1, rồi dns-abuse 1/1
  (null đứng trước dns-abuse khi hoà); `[Top 10 source IP]` 192.0.2.1 2/3, 192.0.2.2, 192.0.2.4; `[Top 10 destination IP]` 198.51.100.1 2/3, .2, .3;
  `[Protocol]` TCP 3/4, UDP 1/1; `[Application protocol]` HTTP 2/3, rồi `-` 1/1, rồi DNS 1/1; `[Alerts per hour]` 08:00Z 3/4, 09:00Z 1/1. Không mục nào ghi `(none)`.
- Báo cáo kỳ rỗng (10.3, 12.4): `report-empty.json` có `period.from` = `2030-01-01T00:00:00.000000Z`, `total_alerts` 0, `total_events` 0, bốn mức đều `alerts` 0 và `events` 0, mọi
  nhóm là `[]`; `report-empty.txt` có `Period: 2030-01-01T00:00:00.000000Z -> *`, `Total alerts: 0 | Events: 0 | Critical: 0 | High: 0 | Medium: 0 | Low: 0`,
  `Top SID: - | Top source: -`, `[Severity]` đủ 4 dòng `alerts=0  events=0`, và `grep -c '(none)'` = 7 (bảy mục ngoài Severity). Exit 0 (không lỗi vì rỗng).
- Cả hai báo cáo không in gì ra stdout (đã chuyển vào tệp). Báo cáo không có giờ máy nên chạy lại ra đúng từng byte (12.5).
- R24: alert vắt qua biên `--to` được tính trọn vào kỳ của `first_seen` (không bị cắt đôi). TC này không đặt `--to` nên không kiểm R24; chỗ kiểm
  gián tiếp là TC-13 (A000004 vắt qua 09:00 nhưng nằm trọn ở giờ 08).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Dòng `Total alerts:` khác `summary`/`severity` của `report.json` (vd `Events: 4`) → `render_text` tự tính lại từ kho thay vì đọc dict (12.3).
- `[Severity]` của `report-empty.txt` chỉ có 0 dòng hoặc ghi `(none)` → báo cáo rỗng bỏ bốn mức (12.4, 11.2); `grep -c '(none)'` ra 8.
- `report-empty.json` lỗi hay exit ≠ 0 / dòng `report warning` → kỳ rỗng bị coi là lỗi (10.3).

## 3. Thực tế

`ALERTS` = `[('A000001', 1000001, 'CRITICAL', 2), ('A000002', 1000002, 'HIGH', 1), ('A000003', 1000001, 'MEDIUM', 1), ('A000004', 1000003, 'LOW', 1)]`; `run.log`: `alert_in=5 ... alerts_created=4 alerts_stored=4 alert_write_errors=0`, ba dòng `exit=0`.
`report.txt` dòng 1–5: `IDS SECURITY REPORT`, `Source: TEST/BT4/TC-14_report-output/alerts.jsonl (skipped records: 0)`, `Period: * -> *`,
`Total alerts: 4 | Events: 5 | Critical: 1 | High: 1 | Medium: 1 | Low: 1`, `Top SID: 1000001 (2) | Top source: 192.0.2.1 (2)` — khớp `summary` 4/5 và `severity` 1/1/1/1 của `report.json`.
Bảy mục đều có dữ liệu, không `(none)`; `[Top 10 classtype]` = web-attack, `-`, dns-abuse; `[Application protocol]` = HTTP, `-`, DNS; `[Alerts per hour]` = 08:00Z 3/4, 09:00Z 1/1.
`report-empty.json`: `period.from` = `2030-01-01T00:00:00.000000Z`, `total_alerts` 0, `total_events` 0, bốn mức 0/0, các nhóm `[]`; `report-empty.txt`: `Total alerts: 0 | Events: 0 | Critical: 0 | High: 0 | Medium: 0 | Low: 0`,
`Top SID: - | Top source: -`, `[Severity]` đủ 4 dòng 0, `grep -c '(none)' report-empty.txt` = 7. Cả hai lần `--report` `exit=0`, không in gì. Đúng mục 2.

## 4. Nhận xét

- Văn bản chỉ đọc lại dict của JSON nên hai tệp không thể lệch; kỳ rỗng vẫn ra báo cáo hợp lệ (bốn mức bằng 0, bảy mục `(none)`) chứ không phải lỗi.
- Khoá null xếp như chuỗi rỗng nên đứng trước khoá thật khi hoà (`-` trước `dns-abuse`, `-` trước `DNS`).
