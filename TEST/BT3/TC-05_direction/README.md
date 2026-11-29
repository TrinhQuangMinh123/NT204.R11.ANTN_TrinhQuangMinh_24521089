# TC-05 — Direction `->` và `<>`

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #5 "Direction -> và <>" → "So khớp đúng chiều/bidirectional." |
| Yêu cầu kiểm chứng | 7.1, 7.2, 7.3 |
| Task | 9.1 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (dựng bằng `tests/tools/make_bt3_pcaps.py`, hàm `tc05`), `local.rules` (3 rule) |

## 1. Kịch bản

Một phiên HTTP 8 gói (`tcp_session`), client `10.10.0.10:40000`, server `10.20.0.10:80`. Chỉ hai gói chứa chuỗi
`HTTP/1.1`: gói 4 là request `GET / HTTP/1.1` (client → server) và gói 5 là response `HTTP/1.1 200 OK`
(server → client). Ba rule có cùng `content:"HTTP/1.1"`, chỉ khác phần header:

| sid | Header | Ý nghĩa |
|---|---|---|
| 1000001 (A) | `tcp 10.10.0.10 any -> 10.20.0.10 80` | một chiều client → server |
| 1000002 (B) | `tcp 10.10.0.10 any <> 10.20.0.10 80` | hai chiều |
| 1000003 (C) | `tcp 10.20.0.10 80 -> 10.10.0.10 any` | một chiều server → client |

| # | Gói | Hướng | Payload |
|---|---|---|---|
| 1 | SYN | c→s | rỗng |
| 2 | SYN-ACK | s→c | rỗng |
| 3 | ACK | c→s | rỗng |
| 4 | request | c→s | `GET / HTTP/1.1\r\n\r\n` |
| 5 | response | s→c | `HTTP/1.1 200 OK\r\n\r\n` |
| 6 | FIN-ACK | c→s | rỗng |
| 7 | FIN-ACK | s→c | rỗng |
| 8 | ACK | c→s | rỗng |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-05
```

`input.pcap`: 8 gói, 621 byte, sha256 `3a0b77733eba03d7ff8f741c82956e7da6e31c07b602993d0fc8c28b35421af9`
(`python3 tests/tools/make_bt3_pcaps.py --check TC-05` in lại đúng giá trị này).

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-05_direction
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

- Rule A chỉ khớp gói c→s có `HTTP/1.1`: gói 4. Rule C chỉ khớp gói s→c có `HTTP/1.1`: gói 5.
  Rule B khớp cả hai chiều: gói 4 và gói 5.
- `SIDS detections.jsonl` = `[(1000001, 1), (1000002, 2), (1000003, 1)]`; `packet_id`: 1000001 → {4},
  1000002 → {4, 5}, 1000003 → {5}.
- Cả ba rule có cổng `80` ở một đầu nên cả ba là candidate của mọi gói (8 gói): `candidates=24`. Gói c→s (5 gói:
  1, 3, 4, 6, 8) bị C loại ở header; gói s→c (3 gói: 2, 5, 7) bị A loại: `header_rejects=8`. Còn 16 lượt qua header
  (A 5 + B 8 + C 3) nên `content_checks=16`; `matches=4`; `detect_events=8 detect_skipped=0 detect_errors=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- B chỉ có 1 dòng (chỉ gói 4) → `<>` không được thử chiều hoán đổi, rule trở thành `->`.
- A có 2 dòng hoặc C có 2 dòng → rule `->` bị khớp cả chiều ngược (`header_rejects` nhỏ hơn 8).
- Không có dòng nào ở C (`1000003`) hoặc `candidates` nhỏ hơn 24 → Indexer không chọn rule có cổng *nguồn* cụ thể.

## 4. Kết quả thực tế

`run.log` (dòng cuối của engine):

```
detect_events=8 detect_skipped=0 candidates=24 header_rejects=8 content_checks=16 matches=4 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 1), (1000002, 2), (1000003, 1)]`. Cặp `(sid, packet_id)` trong
`detections.jsonl`: `(1000001, 4)`, `(1000002, 4)`, `(1000002, 5)`, `(1000003, 5)` — đúng bảng mong đợi.

## 5. Nhận xét

- Rule `->` chỉ khớp đúng một chiều: A chỉ có gói 4 (request), C chỉ có gói 5 (response); không rule nào khớp chiều ngược.
- Rule `<>` (B) khớp cả hai gói 4 và 5 nhờ thử thêm chiều hoán đổi, đúng 7.2/7.3.
- Số đo khớp tính tay từng con số: `candidates=24`, `header_rejects=8`, `content_checks=16`, `matches=4` — tức mỗi
  lần loại ở header đều là rule một chiều gặp gói ngược hướng, không có lần loại nào khác.
