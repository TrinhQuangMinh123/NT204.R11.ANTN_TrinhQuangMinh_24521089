# TC-10 — `offset` / `depth` chỉ khớp trong vùng được chỉ định

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #10 "offset/depth" → "Chỉ match trong vùng được chỉ định." |
| Yêu cầu kiểm chứng | 9.3, 9.4, 9.6 |
| Task | 10.1 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc10` của `make_bt3_pcaps.py`), `local.rules` (5 rule) |

## 1. Kịch bản

PCAP 1 gói TCP `10.10.0.10:40000 → 10.20.0.10:80`, payload 42 byte `GET /index.html HTTP/1.1\r\nHost: victim\r\n\r\n`.
Vị trí cần nhớ (đếm từ 0): `GET` ở byte 0–2, `HTTP` ở byte 16–19 (`GET ` = 0–3, `/index.html` = 4–14, dấu cách = 15).
Chữ `x` cũng có trong payload (byte 9, trong `index`) — rule R4 phải trượt vì **vùng** chứ không phải vì thiếu chữ.

Cửa sổ tìm của content tuyệt đối là `[offset, offset + depth)`; không có `offset` thì từ 0, không có `depth` thì tới hết payload.

| sid | Rule (phần content) | Cửa sổ | Kết quả tính tay |
|---|---|---|---|
| 1000001 | `"GET"; offset:0; depth:3` | `[0, 3)` | khớp, `GET` ở 0 |
| 1000002 | `"GET"; offset:1` | `[1, 42)` | không: `GET` duy nhất ở byte 0, ngoài cửa sổ |
| 1000003 | `"HTTP"; depth:10` | `[0, 10)` | không: `HTTP` bắt đầu ở 16 |
| 1000004 | `"x"; offset:500` | `[500, 42)` | không: `offset` vượt độ dài payload (9.6) |
| 1000005 | `"HTTP"; offset:10; depth:12` | `[10, 22)` | khớp, `HTTP` ở 16–20 nằm trọn trong cửa sổ |

Cả năm rule là `alert tcp any any -> any 80`.

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-10
```

`input.pcap`: 1 gói, 136 byte, sha256 `4a4aa011240239d24501f550083428dbb88a8d7df54e73d7eb4bc05e235fd2fe`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-10_offset-depth
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

| sid | Gói khớp | `match.contents[0]` |
|---|---|---|
| 1000001 | 1 | `data` `GET`, `offset` 0, `end` 3 |
| 1000002 | không có | |
| 1000003 | không có | |
| 1000004 | không có | |
| 1000005 | 1 | `data` `HTTP`, `offset` 16, `end` 20 |

- `SIDS detections.jsonl` = `[(1000001, 1), (1000005, 1)]`.
- Bộ đếm: `detect_events=1 candidates=5 header_rejects=0 content_checks=5 matches=2 detect_errors=0` (cả 5 rule
  đều qua header; cả 5 đều vào bước content; 2 khớp).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Có thêm dòng 1000003 (`HTTP; depth:10`) → `depth` bị hiểu là "tìm từ 0 tới hết payload" hoặc tính từ cuối `offset`
  sai chỗ; dòng 1000005 sẽ mang `offset` 16 giống nhau nên không phân biệt được, phải nhìn sid.
- Có thêm dòng 1000002 → `offset:1` bị bỏ qua (tìm từ 0).
- Có dòng 1000004 hoặc `detect_errors` > 0 → `offset` quá độ dài payload làm `find` ném hoặc bị kẹp ngược về cuối.

## 4. Kết quả thực tế

`run.log` (dòng engine):

```
detect_events=1 detect_skipped=0 candidates=5 header_rejects=0 content_checks=5 matches=2 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 1), (1000005, 1)]` = mong đợi. `match.contents[0]` thật:

```
1000001  {"pattern":"GET","data":"GET","offset":0,"end":3,"nocase":false}
1000005  {"pattern":"HTTP","data":"HTTP","offset":16,"end":20,"nocase":false}
```

Offset 16 của rule `HTTP` đúng với con số đếm tay ở mục 1; bộ đếm bằng đúng giá trị tính tay.

## 5. Nhận xét

- Hai rule khớp (1000001, 1000005) đều có cửa sổ chứa trọn chuỗi; ba rule trượt đều đã vào bước content
  (`content_checks=5`) và bị loại ở đó, không phải ở header — đúng 9.3/9.4.
- `offset` được báo là vị trí tuyệt đối trong payload (16), không phải khoảng cách tính từ `offset:10` của rule.
- `x` có trong payload nhưng 1000004 vẫn trượt: `offset:500` vượt độ dài payload thì không khớp và không ném
  (`detect_errors=0`, 9.6).
