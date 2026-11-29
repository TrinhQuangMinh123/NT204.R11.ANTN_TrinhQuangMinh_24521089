# TC-11 — hai `content` với `distance` / `within` (quay lui)

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #11 "Hai content với distance/within" → "Relative matching đúng." |
| Yêu cầu kiểm chứng | 10.1, 10.2, 10.3, 10.4, 10.5, 10.6 |
| Task | 10.2 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc11` của `make_bt3_pcaps.py`), `local.rules` (3 rule) |

## 1. Kịch bản

PCAP 1 gói TCP `10.10.0.10:40000 → 10.20.0.10:80`, payload 31 byte `GET /aaaaaaaaaaaa?r=GET /../etc`.
Đếm từ 0: `GET /` = byte 0–4, 12 chữ `a` = 5–16, `?r=` = 17–19, `GET` thứ hai = 20–22, dấu cách = 23, `/` = 24,
`../` = 25–27, `etc` = 28–30. Vậy `GET` ở byte **0 và 20**, `../` duy nhất ở byte **25** (khớp đúng con số trong Do của task).

Lần `GET` ở byte 0 là "mồi": nếu engine chốt luôn vị trí trái nhất của content đầu rồi mới xét content sau thì rule A sẽ hỏng.
Content tương đối bắt đầu tìm từ `end` của content trước cộng `distance`, và `within` giới hạn độ dài cửa sổ tính từ đó.

| sid | Rule (phần content) | Tính tay |
|---|---|---|
| 1000001 | `"GET"; content:"../"; distance:1; within:6` | `GET`@0 → end 3, cửa sổ `[4, 10)`: không có `../`. Quay lui: `GET`@20 → end 23, cửa sổ `[24, 30)`: `../`@25 (25–28 nằm trong) → **khớp**, offset `[20, 25]` |
| 1000002 | `"../"; content:"GET"; distance:0` | `../`@25 → end 28, cửa sổ `[28, 31)` = `etc`: không có `GET` (`GET`@20 nằm trước end) → **không** |
| 1000003 | `content:"../"; content:"GET"` | không có `distance`/`within` nên mỗi content tìm trên cả payload: `../`@25, `GET`@0 → **khớp**, offset `[25, 0]` |

Cả ba rule là `alert tcp any any -> any 80`.

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-11
```

`input.pcap`: 1 gói, 125 byte, sha256 `6ef77c424c89e1f41a4ca87286af045756258d4bd4549cfa8cdb1ffa8dafa949`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-11_distance-within
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

| sid | Gói khớp | `match.contents` (`offset`) |
|---|---|---|
| 1000001 | 1 | `GET` 20, `../` 25 (`end` 23 và 28) |
| 1000002 | không có | |
| 1000003 | 1 | `../` 25, `GET` 0 (theo thứ tự content trong rule) |

- `SIDS detections.jsonl` = `[(1000001, 1), (1000003, 1)]`.
- Bộ đếm: `detect_events=1 candidates=3 header_rejects=0 content_checks=3 matches=2 detect_errors=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Thiếu dòng 1000001 → engine không quay lui, chốt `GET`@0 rồi thất bại. Đây là lỗi chính TC này bắt.
- Dòng 1000001 có `GET` offset 0 → `within` không được áp (hoặc cửa sổ trượt theo vị trí tìm), `../`@25 bị nhận nhầm.
- Có dòng 1000002 → `distance:0` bị tính từ đầu payload thay vì từ `end` của content trước, nên `GET`@20 bị nhận.

## 4. Kết quả thực tế

`run.log` (dòng engine):

```
detect_events=1 detect_skipped=0 candidates=3 header_rejects=0 content_checks=3 matches=2 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 1), (1000003, 1)]` = mong đợi. `match.contents` thật:

```
1000001  GET offset 20 end 23 ; ../ offset 25 end 28
1000003  ../ offset 25 end 28 ; GET offset 0  end 3
```

Không có dòng nào cho sid 1000002.

## 5. Nhận xét

- Rule A khớp ở `GET`@20, không phải `GET`@0: engine đã thử `GET`@0, thấy cửa sổ `[4, 10)` không có `../`, quay lui sang
  `GET`@20 (10.3). Offset 20 và 25 đúng bằng số đếm tay.
- Rule B không khớp dù cả `GET` lẫn `../` đều có trong payload: `distance:0` ép `GET` phải nằm sau `end` của `../`.
- Rule C (không `distance`/`within`) khớp và `contents` giữ thứ tự khai báo trong rule (`../` trước, `GET` sau) chứ không
  theo thứ tự xuất hiện trong payload.
