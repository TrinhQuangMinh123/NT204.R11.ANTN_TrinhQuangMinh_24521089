# TC-12 — `flags` và `dsize`

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #12 "flags và dsize" → "Match/không match đúng theo event." |
| Yêu cầu kiểm chứng | 12.1, 12.2, 12.3, 12.6, 12.7 |
| Task | 10.3 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc12` của `make_bt3_pcaps.py`), `local.rules` (7 rule) |

## 1. Kịch bản

PCAP 7 gói. Gói 1–6 là TCP `10.10.0.10:40000 ↔ 10.20.0.10:80` (gói 2 đi chiều ngược), gói 7 là UDP
`10.10.0.10:40001 → 10.20.0.10:53`.

| # | Gói | Cờ TCP | `dsize` (payload) |
|---|---|---|---|
| 1 | SYN | `SYN` | 0 |
| 2 | SYN-ACK (server → client) | `SYN`, `ACK` | 0 |
| 3 | ACK | `ACK` | 0 |
| 4 | PSH-ACK | `PSH`, `ACK` | 10 |
| 5 | PSH-ACK | `PSH`, `ACK` | 20 |
| 6 | FIN-ACK | `FIN`, `ACK` | 0 |
| 7 | UDP | (không có cờ TCP) | 5 |

Cờ không kèm tiền tố (`flags:S`, `flags:SA`) là **đúng bằng** tập cờ đó; `+A` là phải có `ACK`, thừa cờ khác không sao.
`dsize` đo payload của lớp TCP/UDP; biên của `N<>M` bao gồm cả hai đầu.

| sid | Rule | Gói khớp (tính tay) |
|---|---|---|
| 1000001 | `tcp any any -> any any (flags:S; dsize:0)` | 1 (gói 2 có thêm `ACK` nên `flags:S` đúng-bằng loại) |
| 1000002 | `tcp … (flags:+A)` | 2, 3, 4, 5, 6 (mọi gói có `ACK`, trừ SYN thuần) |
| 1000003 | `tcp … (flags:SA)` | 2 (đúng `SYN`+`ACK`, gói 1 thiếu `ACK`) |
| 1000004 | `tcp … (dsize:<10)` | 1, 2, 3, 6 (4 gói rỗng; gói 4 có đúng 10 nên `<10` loại) |
| 1000005 | `tcp … (dsize:>15)` | 5 (20 > 15; 10 không) |
| 1000006 | `tcp … (dsize:10<>20)` | 4, 5 (hai biên 10 và 20 đều khớp) |
| 1000007 | `udp any any -> any any (flags:S)` | không có: gói UDP không có cờ TCP (12.3) |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-12
```

`input.pcap`: 7 gói, 537 byte, sha256 `46c4e3c8b27c2b3f7e07c1082b650be5ea4baf138fd08056bb9d44cd98aaab1c`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-12_flags-dsize
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

- `SIDS detections.jsonl` = `[(1000001, 1), (1000002, 5), (1000003, 1), (1000004, 4), (1000005, 1), (1000006, 2)]`,
  không có sid 1000007.
- Cặp `(sid, packet_id)`: 1000001 → {1}; 1000002 → {2, 3, 4, 5, 6}; 1000003 → {2}; 1000004 → {1, 2, 3, 6};
  1000005 → {5}; 1000006 → {4, 5}. Tổng 14 dòng.
- Bộ đếm: `detect_events=7 candidates=37 header_rejects=0 content_checks=0 matches=14 detect_errors=0`
  (6 gói TCP × 6 rule `tcp` = 36, cộng 1 gói UDP × 1 rule `udp` = 37; không rule nào có content nên không có
  `content_checks`; cả 7 rule đều `any any`).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- 1000001 xuất hiện ở gói 2, hoặc 1000003 ở gói 1 → `flags` không có tiền tố bị hiểu là "có chứa" thay vì "đúng bằng".
- 1000004 có thêm gói 4, hoặc 1000006 thiếu gói 4/5 → biên `<10` hay `10<>20` tính sai (so `<=`, hoặc loại biên).
- Có dòng 1000007 (gói 7) → rule UDP có `flags` khớp nhầm gói không có cờ TCP.

## 4. Kết quả thực tế

`run.log` (dòng nạp rule và dòng engine):

```
rules_valid=7 rules_invalid=0 rules_unsupported=0 rules_disabled=0 rules_duplicate=0
detect_events=7 detect_skipped=0 candidates=37 header_rejects=0 content_checks=0 matches=14 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 1), (1000002, 5), (1000003, 1), (1000004, 4), (1000005, 1), (1000006, 2)]` = mong đợi.
Cặp `(sid, packet_id)` đọc từ `detections.jsonl`: 1000001 → {1}; 1000002 → {2, 3, 4, 5, 6}; 1000003 → {2};
1000004 → {1, 2, 3, 6}; 1000005 → {5}; 1000006 → {4, 5}. Không có dòng nào cho sid 1000007.

## 5. Nhận xét

- `flags:S` chỉ khớp SYN thuần (gói 1), `flags:SA` chỉ khớp SYN-ACK (gói 2), còn `flags:+A` khớp cả năm gói mang `ACK`:
  ba cách viết cờ cho ba tập gói khác nhau, đúng 12.1.
- Biên `dsize` đọc đúng: gói 10 byte bị `<10` loại nhưng nằm trong `10<>20`, gói 20 byte nằm trong `10<>20` (biên bao gồm, 12.6)
  và trong `>15`.
- Rule UDP có `flags:S` vẫn được nạp (`rules_valid=7`) và là candidate của gói UDP (`candidates` có tính gói 7) nhưng không
  ra dòng nào: gói UDP không có cờ TCP nên bước flags không thoả (12.3), không phát sinh lỗi (`detect_errors=0`).
