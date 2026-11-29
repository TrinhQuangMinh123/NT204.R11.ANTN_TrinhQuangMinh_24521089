# TC-09 — `content` có và không có `nocase`

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #9 "content có/không có nocase" → "Phân biệt/không phân biệt hoa thường đúng." |
| Yêu cầu kiểm chứng | 9.1, 9.2 |
| Task | 9.5 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc09` của `make_bt3_pcaps.py`), `local.rules` (4 rule) |

## 1. Kịch bản

Một gói TCP `10.10.0.10:40000 → 10.20.0.10:80` có payload `GET /Admin HTTP/1.1\r\nHost: victim\r\n\r\n` — chuỗi
`Admin` viết hoa chữ đầu. Bốn rule chỉ khác `content`:

| sid | Rule | Khớp `Admin` trong payload? |
|---|---|---|
| 1000001 | `content:"admin"` | không (phân biệt hoa thường) |
| 1000002 | `content:"admin"; nocase` | có |
| 1000003 | `content:"Admin"` | có (đúng chữ hoa) |
| 1000004 | `content:"ADMIN"; nocase` | có |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-09
```

`input.pcap`: 1 gói, 131 byte, sha256 `938f99fb2372c8fe172a89423296d9dc01d7a7285f3821a11af081b490eaf0fc`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-09_nocase
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

- 1000002, 1000003, 1000004 khớp gói 1; 1000001 không khớp (`admin` ≠ `Admin` byte theo byte).
- `SIDS detections.jsonl` = `[(1000002, 1), (1000003, 1), (1000004, 1)]` — thiếu đúng sid 1000001.
- `detect_events=1 candidates=4 header_rejects=0 content_checks=4 matches=3` (cả bốn rule qua header nên cả bốn chạm content).
- Với rule `nocase`, trường `match.contents[0].data` là byte thật trong payload (`Admin`), khác `pattern` (`admin` / `ADMIN`).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Có dòng sid 1000001 → so khớp luôn bỏ qua hoa thường dù không có `nocase`.
- Thiếu sid 1000003 → `nocase` bị áp cho mọi rule theo kiểu hạ chữ pattern mà không hạ payload (hoặc ngược lại).
- Thiếu 1000002 hoặc 1000004 → `nocase` không hạ chữ cả hai phía (`ADMIN` hạ thành `admin` nhưng payload còn `Admin`).

## 4. Kết quả thực tế

`run.log`:

```
detect_events=1 detect_skipped=0 candidates=4 header_rejects=0 content_checks=4 matches=3 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000002, 1), (1000003, 1), (1000004, 1)]`; sid 1000001 không có dòng.
`match.contents[0]` của ba dòng: 1000002 `pattern":"admin","data":"Admin","nocase":true`; 1000003
`pattern":"Admin","data":"Admin","nocase":false`; 1000004 `pattern":"ADMIN","data":"Admin","nocase":true`, cả ba
`offset":5,"end":10`.

## 5. Nhận xét

- Chỉ rule không `nocase` mà sai chữ hoa (`admin`) bị loại; `Admin` đúng chữ hoa vẫn khớp khi không `nocase`, còn
  `admin`/`ADMIN` khớp khi có `nocase`, đúng 9.1/9.2.
- `data` luôn là byte thật trong payload (`Admin`), không phải `pattern` — nên Detection Event ghi lại đúng thứ mạng đã gửi.
- `content_checks=4` = `candidates=4`: không rule nào bị loại ở header, nên khác biệt giữa 3 và 4 hoàn toàn do bước content.
