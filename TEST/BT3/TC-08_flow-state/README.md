# TC-08 — `flow:to_server,established` theo Flow Tracker

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #8 "flow:to_server,established" → "Match đúng theo Flow Tracker." |
| Yêu cầu kiểm chứng | 8.1, 8.2, 8.3, 8.4, 8.7 |
| Task | 9.4 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc08` của `make_bt3_pcaps.py`), `local.rules` (6 rule) |

## 1. Kịch bản

PCAP 10 gói: một phiên HTTP đủ bắt tay + GET/200 + đóng (gói 1–8, `tcp_session`) và một cặp DNS query/response
(gói 9, 10; query `10.10.0.10:40001 → 10.20.0.10:53`, response chiều ngược). Trạng thái / hướng / bộ đếm do Flow
Tracker gán **sau khi tính gói hiện tại** (`flow.state`, `forward_packet_count`, `backward_packet_count`):

| # | Gói | Hướng | Payload | `state` sau gói | UDP (fwd, bwd) |
|---|---|---|---|---|---|
| 1 | SYN | forward | rỗng | `HANDSHAKE` | |
| 2 | SYN-ACK | backward | rỗng | `HANDSHAKE` | |
| 3 | ACK | forward | rỗng | `ESTABLISHED` | |
| 4 | request | forward | `GET / HTTP/1.1` | `ESTABLISHED` | |
| 5 | response | backward | `HTTP/1.1 200 OK` | `ESTABLISHED` | |
| 6 | FIN-ACK | forward | rỗng | `CLOSING` | |
| 7 | FIN-ACK | backward | rỗng | `CLOSING` | |
| 8 | ACK | forward | rỗng | `CLOSED` | |
| 9 | DNS query | forward | DNS | | (1, 0) |
| 10 | DNS response | backward | DNS | | (1, 1) |

`established` của TCP gồm `ESTABLISHED` và `CLOSING`; của UDP là cả hai chiều đã có gói.

| sid | Rule |
|---|---|
| 1000001 | `tcp any any -> any 80 (flow:to_server,established; content:"GET")` |
| 1000002 | `tcp any 80 -> any any (flow:to_client,established; content:"HTTP/1.1 200")` |
| 1000003 | `tcp any any -> any any (flow:to_client; content:"GET")` |
| 1000004 | `tcp any any -> any 80 (flow:not_established; flags:S)` |
| 1000005 | `udp any any <> any 53 (flow:established)` |
| 1000006 | `udp any any <> any 53 (flow:not_established)` |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-08
```

`input.pcap`: 10 gói, 809 byte, sha256 `821cd8fde813a05ff2677d1fd0d71953a9b3a9efa651a69e73345935e7d67d75`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-08_flow-state
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

| sid | Gói khớp | Giải thích |
|---|---|---|
| 1000001 | 4 | gói forward tới :80 chỉ có GET ở gói 4 (gói 3 và 6 qua flow nhưng rỗng; gói 1, 8 không `established`) |
| 1000002 | 5 | gói backward từ :80 có `HTTP/1.1 200` ở gói 5 |
| 1000003 | không có | `to_client` chỉ gồm gói 2, 5, 7 và không gói nào chứa `GET` |
| 1000004 | 1 | gói SYN, `HANDSHAKE` là không-established; gói 8 (`CLOSED`) cũng không-established nhưng cờ là ACK nên `flags:S` loại |
| 1000005 | 10 | DNS response, bộ đếm (1,1) |
| 1000006 | 9 | DNS query, bộ đếm (1,0) |

- `SIDS detections.jsonl` = `[(1000001, 1), (1000002, 1), (1000004, 1), (1000005, 1), (1000006, 1)]`.
- Bộ đếm: `detect_events=10`. `candidates=36` (mọi gói TCP có cổng 80 nên nhận 1000001, 1000002, 1000003, 1000004 =
  4 × 8 = 32; hai gói UDP nhận 1000005, 1000006 = 4). `header_rejects=11` (1000001 loại gói backward 2, 5, 7; 1000004
  loại 2, 5, 7; 1000002 loại gói forward 1, 3, 4, 6, 8). `content_checks=8` (1000001: gói 3, 4, 6 = 3; 1000002: gói 5, 7 = 2;
  1000003: gói 2, 5, 7 = 3). `matches=5`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Có dòng 1000003 hoặc 1000001 ở gói 5 → `to_server`/`to_client` bị đảo hoặc bị bỏ qua.
- Không có dòng 1000005 / 1000006 hoặc cả hai cùng ở một gói → `established` của UDP đọc sai bộ đếm (đúng: cần cả hai chiều > 0).
- 1000004 ở gói 8 (`CLOSED`), hoặc `content_checks` lệch 8 → ánh xạ `CLOSING`/`CLOSED` sang established/not_established sai.

## 4. Kết quả thực tế

`run.log`:

```
detect_events=10 detect_skipped=0 candidates=36 header_rejects=11 content_checks=8 matches=5 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 1), (1000002, 1), (1000004, 1), (1000005, 1), (1000006, 1)]`.
Cặp `(sid, packet_id)`: `(1000004, 1)`, `(1000001, 4)`, `(1000002, 5)`, `(1000006, 9)`, `(1000005, 10)`; không có dòng nào cho
sid 1000003. Trường `match.options[0].event` ghi lại đúng giá trị Flow Tracker: gói 1 `{"direction":"forward","state":"HANDSHAKE"}`,
gói 4 `forward/ESTABLISHED`, gói 5 `backward/ESTABLISHED`; hai gói DNS đều `state":"ACTIVE"` (UDP không có
trạng thái TCP nên `established` do bộ đếm hai chiều quyết định).

## 5. Nhận xét

- Rule `to_server` chỉ khớp gói forward và `to_client` chỉ khớp gói backward; rule `to_client` + `GET` không ra dòng nào
  dù có 3 lượt qua tới bước content (`content_checks=8` = 3 + 2 + 3 như tính tay).
- `established` TCP đọc trạng thái do Flow Tracker gán sau gói: SYN (`HANDSHAKE`) chỉ khớp `not_established`, request
  (`ESTABLISHED`) khớp `established`.
- UDP: query (1,0) chỉ khớp `not_established` (1000006), response (1,1) chỉ khớp `established` (1000005) — đúng 8.3.
