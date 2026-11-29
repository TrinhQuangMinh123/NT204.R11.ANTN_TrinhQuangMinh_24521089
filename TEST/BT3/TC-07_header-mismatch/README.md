# TC-07 — Header không match thì loại trước content matching

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #7 "Header không match" → "Rule bị loại trước content matching." |
| Yêu cầu kiểm chứng | 7.5, 7.6 |
| Task | 9.3 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc07` của `make_bt3_pcaps.py`), `local.rules` (4 rule) |

## 1. Kịch bản

Một gói TCP `10.10.0.10:40000 → 10.20.0.10:80` có payload `POST /login HTTP/1.1\r\n\r\nsecret=1` (chứa `secret`).
Bốn rule đều có `content:"secret"` — payload nào cũng thoả — và đều có cổng 80 ở một đầu để Indexer (chỉ nhìn
protocol + cổng, ADR-34) vẫn trả cả bốn; ba rule đầu lệch ở phần IP/chiều nên phải bị loại **trước** khi chạm content:

| sid | Header | Vì sao lệch |
|---|---|---|
| 1000001 | `tcp any any -> 10.99.0.0/16 80` | đích `10.20.0.10` ngoài `10.99.0.0/16` |
| 1000002 | `tcp 10.99.0.1 any -> any 80` | nguồn `10.10.0.10` khác `10.99.0.1` |
| 1000003 | `tcp 10.20.0.10 80 -> 10.10.0.10 any` | chiều ngược, rule `->` không hoán đổi |
| 1000004 | `tcp 10.10.0.10 any -> 10.20.0.10 80` | khớp (đối chứng) |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-07
```

`input.pcap`: 1 gói, 126 byte, sha256 `f4956f4c03f92399372673f27c60459d2c9803c0a8a4013c14565ee65cf81f75`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-07_header-mismatch
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

- Cả 4 rule vào tập candidate (1000001, 1000002, 1000004 theo cổng đích 80; 1000003 theo cổng nguồn 80): `candidates=4`.
- Ba rule lệch bị loại ở header: `header_rejects=3`. Chỉ rule 1000004 qua header nên chỉ nó chạm content:
  `content_checks=1`, `matches=1`.
- `SIDS detections.jsonl` = `[(1000004, 1)]`, `packet_id` = 1; `detect_events=1`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `content_checks=4` (hoặc lớn hơn 1) và `header_rejects=0` → engine so content trước header, hoặc không loại rule lệch.
- Có dòng sid 1000001/1000002/1000003 trong `detections.jsonl` → so khớp header bỏ qua IP hoặc coi `->` là `<>`.
- `candidates` nhỏ hơn 4 → Indexer loại sớm rule 1000003 (cổng nguồn 80) hoặc rule lệch IP, khiến `header_rejects` không còn
  là bằng chứng của bước header.

## 4. Kết quả thực tế

`run.log`:

```
detect_events=1 detect_skipped=0 candidates=4 header_rejects=3 content_checks=1 matches=1 detect_errors=0
exit=0
```

`detections.jsonl` có đúng một dòng: `(packet_id, sid)` = `(1, 1000004)`; `SIDS` → `[(1000004, 1)]`.

## 5. Nhận xét

- `header_rejects=3` và `content_checks=1`: ba rule lệch IP/chiều bị loại trước content, chỉ rule đối chứng
  được kiểm content — dù cả bốn đều có `content:"secret"` khớp payload, nên nếu content chạy trước thì sẽ ra 4 dòng.
- `candidates=4` cho thấy Indexer không loại rule theo IP (chỉ nhìn protocol + cổng); việc loại thuộc bước header của
  Matching Engine, đúng 7.5/ADR-34.
