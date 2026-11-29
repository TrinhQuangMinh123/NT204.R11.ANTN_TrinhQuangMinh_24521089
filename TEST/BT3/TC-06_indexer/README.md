# TC-06 — Indexer với IP, TCP, UDP và any

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #6 "Indexer với IP, TCP, UDP và any" → "Trả đúng tập candidate rules." |
| Yêu cầu kiểm chứng | 6.1, 6.2, 6.3, 6.4, 6.5, 7.7 |
| Task | 9.2 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc06` của `make_bt3_pcaps.py`), `local.rules` (8 rule, không có `content`) |

## 1. Kịch bản

PCAP có **ba gói**, mỗi họ giao thức một gói, cùng đi `10.10.0.10` → `10.20.0.10`: gói 1 TCP tới cổng 80 có payload,
gói 2 DNS query UDP tới cổng 53, gói 3 ICMP echo. Cả tám rule **không có `content`** nên mỗi candidate qua được header
là một Detection Event; nhờ vậy `detections.jsonl` chính là tập candidate (trừ rule bị loại ở header).

| sid | Rule | Nhóm trong Indexer |
|---|---|---|
| 1000001 | `ip any any -> any any` | `ip_rules` |
| 1000002 | `tcp any any -> any 80` | `by_port[tcp][80]` |
| 1000003 | `tcp any any -> any 443` | `by_port[tcp][443]` |
| 1000004 | `tcp any any -> any any` | `any_port[tcp]` |
| 1000005 | `udp any any -> any 53` | `by_port[udp][53]` |
| 1000006 | `udp any any -> any 123` | `by_port[udp][123]` |
| 1000007 | `tcp 10.10.0.10 any -> any any` | `any_port[tcp]` (IP không vào chỉ mục) |
| 1000008 | `udp 192.168.0.0/16 any -> any any` | `any_port[udp]` |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-06
```

`input.pcap`: 3 gói, 264 byte, sha256 `18e2f066825ddac23981390b9713798d0620ba0c206c4d3960712995c47a6ffa`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-06_indexer
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

Tập candidate theo từng gói:

| Gói | Candidate (theo sid) | Số | Loại ở header | Khớp |
|---|---|---|---|---|
| 1 TCP → :80 | 1000001, 1000002, 1000004, 1000007 (không có 1000003: cổng 443) | 4 | không | 1000001, 1000002, 1000004, 1000007 |
| 2 UDP → :53 | 1000001, 1000005, 1000008 (không có 1000006: cổng 123) | 3 | 1000008 (nguồn `10.10.0.10` ngoài `192.168.0.0/16`) | 1000001, 1000005 |
| 3 ICMP | 1000001 (rule `ip`; ICMP không có cổng nên chỉ rule `ip` được xét, 6.5) | 1 | không | 1000001 |

- `candidates=8` (4 + 3 + 1), `header_rejects=1`, `content_checks=0`, `matches=7`, `detect_events=3`.
- `SIDS detections.jsonl` = `[(1000001, 3), (1000002, 1), (1000004, 1), (1000005, 1), (1000007, 1)]`; không có
  sid 1000003 (`tcp → 443`), 1000006 (`udp → 123`), 1000008 (bị loại ở header).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Có dòng sid 1000003 hoặc 1000006 → Indexer không phân biệt cổng, trả cả nhóm cổng khác (`candidates` lớn hơn 8).
- Gói ICMP có thêm sid 1000002/1000004/1000005... (`candidates` lớn hơn 8) → rule `tcp`/`udp` bị đưa sang gói không có cổng.
- Không có dòng 1000001 cho gói ICMP hoặc `candidates` nhỏ hơn 8 → rule `ip` bị bỏ khỏi tập candidate.

## 4. Kết quả thực tế

`run.log`:

```
processed=3 unknown=1 malformed=0
detect_events=3 detect_skipped=0 candidates=8 header_rejects=1 content_checks=0 matches=7 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 3), (1000002, 1), (1000004, 1), (1000005, 1), (1000007, 1)]`.
Cặp `(packet_id, sid)`: `(1, 1000001)`, `(1, 1000002)`, `(1, 1000004)`, `(1, 1000007)`, `(2, 1000001)`, `(2, 1000005)`,
`(3, 1000001)` — đúng bảng mong đợi.

## 5. Nhận xét

- Tập candidate đúng từng gói: TCP :80 nhận 4 rule (không có `tcp → 443`), UDP :53 nhận 3 (không có `udp → 123`),
  ICMP chỉ nhận rule `ip`; tổng `candidates=8`.
- `header_rejects=1` là rule `udp 192.168.0.0/16` — Indexer không lập chỉ mục theo IP nên rule này vẫn là
  candidate của gói UDP và chỉ bị loại ở bước so khớp header (ADR-34), đúng như TC-07 cần.
- `unknown=1` trong `run.log` là bộ đếm của bài 2 cho gói ICMP (không có parser tầng 4); event vẫn được đưa sang
  engine nên rule `ip` khớp được (`detect_events=3`, 7.7).
