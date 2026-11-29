# TC-12 — Top-N và luật hoà hạng

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 11.3, 11.4, 11.5, 11.6 |
| Task | 8.2 (bài 4) |
| Chế độ | `--alerts-from`, rồi `--report` với `report.top_n=3` |
| Đầu vào | `detections.jsonl` (18 dòng viết tay), `config.json` (`storage_path` và `report.top_n=3`) |

## 1. Kịch bản

Mười alert, mỗi alert một khoá `(sid, src_ip, dst_ip)` khác nhau, cách nhau 2 phút (08:00, 08:02, … 08:18); alert nhiều event
có các event cách nhau 10 giây (alert 10: 08:18:00, :10, :20). Viết tắt `P`=192.0.2.1, `Q`=192.0.2.9, `R`=192.0.2.10,
`S`=192.0.2.11, `U`=192.0.2.12 và `X`, `Y`, `Z`, `W` = 198.51.100.1…4:

| alert | sid | src | dst | count | classtype |
|---|---|---|---|---|---|
| A000001 | 1000001 | P | X | 1 | web-attack |
| A000002 | 1000001 | P | Y | 1 | web-attack |
| A000003 | 1000001 | Q | X | 2 | web-attack |
| A000004 | 1000002 | P | X | 2 | web-attack |
| A000005 | 1000002 | Q | Y | 2 | web-attack |
| A000006 | 1000003 | R | X | 2 | web-attack |
| A000007 | 1000003 | R | Z | 2 | null |
| A000008 | 1000004 | S | Y | 2 | null |
| A000009 | 1000004 | S | Z | 1 | null |
| A000010 | 1000005 | U | W | 3 | null |

Tổng 10 alert, 18 event. Chỉ có hai nhóm `classtype`: `web-attack` và null.

Lệnh tái lập: `sh TEST/BT4/TC-12_report-top-n/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Xếp hạng theo `(-alerts, -events, khoá)`, null so như chuỗi rỗng (11.5); khoá IP so như chuỗi nên `192.0.2.10` đứng trước
`192.0.2.9`. `top_*` là 3 phần tử đầu (11.4).

- `ALERTS` = 10 alert `A000001`…`A000010`, severity cùng `HIGH` (priority 2), `count` = 1, 1, 2, 2, 2, 2, 2, 2, 1, 3.
- `summary` = `{"total_alerts":10,"total_events":18}`.
- SID, `alerts/events`: 1000001 = 3/4; 1000002 = 2/4; 1000003 = 2/4; 1000004 = 2/3; 1000005 = 1/3. `top_sid` = `1000001`, `1000002`, `1000003`
  — 1000002 và 1000003 hoà cả hai, tách bằng khoá tăng dần (11.5); 1000004 hoà số alert nhưng ít event hơn nên rớt ra ngoài (11.3).
- Nguồn: P = 3/4; Q = 2/4; R = 2/4; S = 2/3; U = 1/3. `top_src_ip` = `192.0.2.1`, `192.0.2.10`, `192.0.2.9` (R trước Q vì so chuỗi).
- Đích: X = 4/7; Y = 3/5; Z = 2/3; W = 1/3. `top_dst_ip` = `198.51.100.1`, `198.51.100.2`, `198.51.100.3` (W ít alert nhất nên bị cắt).
- `top_classtype` có đúng 2 phần tử, không đệm: `web-attack` 6/10, rồi `null` 4/8 (11.6). `by_classtype` giống `top_classtype`.
- `report.txt`: tiêu đề `[Top 3 SID]`, `[Top 3 classtype]`…; dòng `Top SID: 1000001 (3) | Top source: 192.0.2.1 (3)`; `[Top 3 classtype]` có `1. web-attack  alerts=6  events=10` và `2. -  alerts=4  events=8`.
- `alert_in=18 … alert_accepted=18 alerts_created=10 alerts_stored=10 alert_write_errors=0`, hai lần `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `top_sid` có 1000003 trước 1000002, hoặc có 1000004 → khoá xếp giảm dần, hay bỏ qua `events` khi hoà số alert (11.3, 11.5).
- `top_src_ip` là `192.0.2.1`, `192.0.2.9`, `192.0.2.10` → khoá IP bị so theo số thay vì chuỗi (khác thiết kế).
- `top_classtype` có 3 phần tử, hoặc mất nhóm null, hoặc `report.txt` ghi `None` thay vì `-` → đệm/bỏ nhóm null (11.6, 11.5).
- `top_sid` dài 5 phần tử → `report.top_n=3` không được đọc từ `config.json` (11.4).

## 3. Thực tế

`ALERTS` = 10 alert `A000001`…`A000010`, cùng `HIGH`, `count` = 1, 1, 2, 2, 2, 2, 2, 2, 1, 3. `summary` = `{"total_alerts":10,"total_events":18}`, `top_n` = 3.
Đọc từ `report.json` (khoá, alerts/events): `top_sid` = 1000001 3/4, 1000002 2/4, 1000003 2/4; `top_src_ip` = 192.0.2.1 3/4, 192.0.2.10 2/4, 192.0.2.9 2/4;
`top_dst_ip` = 198.51.100.1 4/7, 198.51.100.2 3/5, 198.51.100.3 2/3; `top_classtype` = web-attack 6/10, null 4/8 (đúng 2 phần tử, `by_classtype` giống hệt).
`report.txt`: `Top SID: 1000001 (3) | Top source: 192.0.2.1 (3)`, tiêu đề `[Top 3 classtype]` có `2. -  alerts=4  events=8`. `run.log`: `alert_in=18 ... alerts_created=10 alerts_stored=10 alert_write_errors=0`,
`exit=0` hai lần. Đúng mục 2.

## 4. Nhận xét

- Hoà số alert thì xét `events` (1000004 và nguồn 192.0.2.11 bị loại vì 3 event < 4), hoà cả hai mới xét khoá; khoá IP so như chuỗi nên `192.0.2.10` đứng trước `192.0.2.9`.
- Nhóm null được xếp hạng như một nhóm thật (hạng 2 của classtype, in `-`), và `top_*` không đệm khi ít nhóm hơn `top_n`.
