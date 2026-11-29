# TC-01 — Alert nối thẳng vào pipeline (chế độ `--pcap`)

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 1.1, 1.4, 2.1, 3.1, 3.2, 3.4, 3.6, 3.7, 9.1, 13.3 |
| Task | 6.2 (bài 4) |
| Chế độ | `--pcap` + `--detection-output`, `alert.enabled=true` |
| Đầu vào | `input.pcap`, `local.rules` chép nguyên từ `TEST/BT3/TC-14_detection-event/`; `config.json` |

## 1. Kịch bản

Chạy pipeline bài 1–3 trên đúng PCAP và 2 rule của BT3 TC-14, nhưng bật Alert. Detection Event đi thẳng từ engine vào
AlertManager trong cùng tiến trình (đường 1.1), không qua tệp. Hai Detection Event của BT3 TC-14: sid 1000002 (gói 1,
rule không `priority`) và sid 1000001 (gói 4, `priority:1`).

Lệnh tái lập: `sh TEST/BT4/TC-01_live-pipeline/run.sh` (một bước `run4 --pcap …`, `alert.storage_path` nằm trong
`config.json`).

## 2. Mong đợi (tính tay trước khi chạy)

Mỗi event khác khoá `(sid, src_ip, dst_ip)` nên không gom được; cả hai event đều qua lọc mặc định (`min_severity=LOW`).
Severity: sid 1000002 không có `priority` (null) → không có trong bảng → `default_severity` = `MEDIUM`; sid 1000001
`priority:1` → `CRITICAL`. `alert_id` cấp theo thứ tự alert được tạo (event đến trước → id nhỏ), nên:

- `ALERTS` = `[('A000001', 1000002, 'MEDIUM', 1), ('A000002', 1000001, 'CRITICAL', 1)]`.
- `detections.jsonl` giống từng byte `TEST/BT3/TC-14_detection-event/detections.jsonl` (Alert chỉ đọc, 1.4).
- Mỗi alert đủ 23 khoá theo thứ tự `alert_id, schema_version, status, issues, timestamp, first_seen, last_seen, count,
  first_packet_id, last_packet_id, sid, rev, message, priority, severity, classtype, src_ip, src_port, dst_ip,
  dst_port, protocol, application_protocol, flow_id`. `A000001`: `status` `complete`, `issues` `[]`,
  `timestamp = first_seen = last_seen = 2026-09-28T00:00:00.000000Z`, packet 1, `rev/message/priority/classtype` `null`,
  `application_protocol` `null`, `flow_id` 1. `A000002`: `…00.003000Z`, packet 4, `rev` 1,
  `message` `Directory traversal detected`, `priority` 1, `classtype` `web-application-attack`, `HTTP`.
- Dòng ngắn trên stdout (alert lưu lúc kết thúc, theo `alert_id`):
  `[A000001] MEDIUM sid=1000002 - 10.10.0.10:40000 -> 10.20.0.10:80 TCP/- count=1` rồi
  `[A000002] CRITICAL sid=1000001 "Directory traversal detected" 10.10.0.10:40000 -> 10.20.0.10:80 TCP/HTTP count=1`.
- `run.log`: `alert_config=` nằm sau `rules_valid=` và trước `config=`; `config=` bằng đúng dòng `config=` của BT3 TC-14
  (khoá `alert.*` không lọt vào `config=`); dòng ngắn nằm trước `processed=`.
- Dòng `alert_*` (sau `detect_events=`):
  `alert_in=2 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=2 alerts_created=2 alerts_stored=2 alert_write_errors=0`.
  `alert_partial=0` vì khoá `null` của rule (không `msg`, `priority`…) là giá trị hợp lệ, không phải khoá vắng (2.4).
- `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Không có dòng `alert_config=` / `alert_in=0` → `alert.enabled` không đến được chương trình (đọc sai `config.json`).
- `A000001` là sid 1000001 hoặc `severity` `HIGH`/`MEDIUM` đảo → cấp id sai thứ tự hoặc `severity_map` mặc định lệch
  bảng design (1 → CRITICAL, thiếu → MEDIUM).
- `alerts_stored=0` kèm `alert write error:` trên stderr → kho `alerts.jsonl` không ghi được.

## 3. Thực tế

`ALERTS $TC/alerts.jsonl` → `[('A000001', 1000002, 'MEDIUM', 1), ('A000002', 1000001, 'CRITICAL', 1)]`; hai alert đều đủ
23 khoá đúng thứ tự. `cmp $TC/detections.jsonl TEST/BT3/TC-14_detection-event/detections.jsonl` rỗng; `config=` bằng
của BT3 TC-14. `run.log` theo thứ tự `rules_config=`, `rules_valid=`, `alert_config=`, `config=`, hai dòng ngắn,
`processed=`, …, `detect_events=`, rồi:

```
alert_in=2 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=2 alerts_created=2 alerts_stored=2 alert_write_errors=0
exit=0
```

Khớp mục 2 từng chỗ. Đầy đủ: `ket-qua.txt`.

## 4. Nhận xét

- Bật Alert không đổi đầu ra bài 3: `detections.jsonl` y hệt BT3 (1.4) và `config=` không có khoá `alert.*`.
- Cùng một event đi hai đường (đường 1.1 ở đây, đường 1.2 ở TC-02 trở đi) cho cùng dạng Alert Object; sid 1000002 không
  có `priority` nên rơi vào `default_severity`, đúng quy tắc 4.3.
- Alert chưa đóng được lưu lúc kết thúc, nên hai dòng ngắn hiện ra trước `processed=` (lúc `close`), không phải lúc
  event đến.
