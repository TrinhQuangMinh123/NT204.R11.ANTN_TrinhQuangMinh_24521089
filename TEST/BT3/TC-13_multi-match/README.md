# TC-13 — một event khớp đồng thời nhiều rule

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #13 "Một event match đồng thời ≥2 rule" → "Sinh đầy đủ các kết quả match." |
| Yêu cầu kiểm chứng | 13.1, 13.2, 14.2 |
| Task | 10.4 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc13` của `make_bt3_pcaps.py`), `local.rules` (4 rule) |

## 1. Kịch bản

PCAP 1 gói TCP `10.10.0.10:40000 → 10.20.0.10:80`, payload 45 byte
`GET /../etc/passwd HTTP/1.1\r\nHost: victim\r\n\r\n`: `GET` ở byte 0–2, `../` ở byte 5–7, payload > 0 byte, không có `POST`.

Bốn rule `alert tcp any any -> any 80`, **sắp theo thứ tự nạp khác thứ tự `sid`** để phân biệt "theo thứ tự nạp" với
"theo `sid` tăng dần":

| Thứ tự nạp | sid | Rule | Tính tay |
|---|---|---|---|
| 1 | 1000003 | `content:"../"` | khớp, `../` ở 5–8 |
| 2 | 1000001 | `content:"GET"` | khớp, `GET` ở 0–3 |
| 3 | 1000002 | `dsize:>0` | khớp, không có content |
| 4 | 1000004 | `content:"POST"` | không khớp |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-13
```

`input.pcap`: 1 gói, 139 byte, sha256 `d69182d2a25a145798c6f3750ea3fe0c73eee7eb200aba6d6bed0830754382e6`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-13_multi-match
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

- `detections.jsonl` đúng **3 dòng**, cùng `packet_id` = 1, theo thứ tự sid **1000003, 1000001, 1000002** (thứ tự nạp).
- `SIDS detections.jsonl` = `[(1000001, 1), (1000002, 1), (1000003, 1)]` (đã sắp theo sid nên không thấy thứ tự — thứ tự
  đọc từ chính tệp); không có sid 1000004.
- Dòng 1000003: `contents` = `../` offset 5; dòng 1000001: `GET` offset 0; dòng 1000002: `contents` rỗng, `options` có `dsize`.
- Bộ đếm: `detect_events=1 candidates=4 header_rejects=0 content_checks=3 matches=3 detect_errors=0`
  (rule dsize không có content nên không tính `content_checks`; ba rule còn lại có).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Chỉ 1 dòng (1000003) → engine dừng ở match đầu tiên (đề §4.5 cấm).
- 3 dòng nhưng thứ tự 1000001, 1000002, 1000003 → Indexer/engine sắp theo sid thay vì thứ tự nạp.
- 4 dòng (có 1000004) hoặc `content_checks` ≠ 3 → `POST` khớp nhầm, hoặc rule dsize bị đếm vào bước content.

## 4. Kết quả thực tế

`run.log` (dòng engine):

```
detect_events=1 detect_skipped=0 candidates=4 header_rejects=0 content_checks=3 matches=3 detect_errors=0
exit=0
```

`wc -l detections.jsonl` → 3. Thứ tự dòng trong tệp, `(packet_id, sid)`: `(1, 1000003)`, `(1, 1000001)`, `(1, 1000002)`;
không có sid 1000004. `SIDS` → `[(1000001, 1), (1000002, 1), (1000003, 1)]`. Phần `match` của từng dòng:

```
1000003  contents [../ offset 5 end 8]            options []
1000001  contents [GET offset 0 end 3]            options []
1000002  contents []                              options [dsize rule ">0" event 45]
```

## 5. Nhận xét

- Một event cho ra ba Detection Event, mỗi rule khớp một dòng riêng, `packet_id` giống nhau (13.2, 14.2); engine không dừng
  ở match đầu tiên.
- Thứ tự dòng theo thứ tự nạp rule (1000003 → 1000001 → 1000002), không theo `sid` — vì file cố tình đặt sid không tăng dần.
- `matches=3` bằng số dòng; `content_checks=3` chứng tỏ rule `dsize:>0` không vào bước content, rule `POST` vào rồi bị loại.
