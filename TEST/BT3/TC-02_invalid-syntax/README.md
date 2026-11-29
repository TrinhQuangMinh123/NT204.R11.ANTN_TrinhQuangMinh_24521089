# TC-02 — Rule sai cú pháp

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #2 "Rule sai cú pháp" → "Đánh dấu invalid, có lý do; engine tiếp tục chạy." |
| Yêu cầu kiểm chứng | 1.3, 1.9, 3.5, 4.3, 4.4, 5.3, 5.4, 5.5, 5.7, 5.8, 5.11, 5.12, 5.13, 12.4, 12.8, 16.4 |
| Task | 8.2 (bài 3) |
| Chế độ | `--check-rules`, không PCAP, không `--rule-report` |
| Đầu vào | `local.rules` (16 dòng, 15 dòng lỗi + 1 rule hợp lệ ở dòng 15) |

## 1. Kịch bản

Mỗi dòng của `local.rules` chứa **đúng một** lỗi, đặt `msg` là `L<số dòng> <lỗi>` để đối chiếu với cảnh báo:
thiếu `)`, thiếu `;`, nháy không đóng, header 6 token, port 70000, khoảng port ngược `90:80`, direction `<-`, thiếu
`sid`, `nocase` mồ côi, `depth` nhỏ hơn độ dài content, `offset` trộn `distance`, hex lẻ `|4|`, `flow:to_server,to_client`,
`dsize:5<>3`. Dòng 15 là rule hợp lệ nằm **sau** 14 dòng lỗi, dòng 16 kết thúc bằng `\` khi hết file.

Mục đích: mỗi lỗi bị báo riêng với dòng và lý do, và một dòng hỏng không chặn việc nạp dòng sau
(engine "tiếp tục chạy", đề §7 #2).

## 2. Lệnh tái hiện (`RUN3`, dạng `--check-rules`)

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-02_invalid-syntax
docker compose run --rm -T idps-offline sh -c "python main.py --check-rules --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi

- 15 dòng `rule warning: …local.rules:<dòng>: invalid: <lý do>`, mỗi dòng lỗi (1–14 và 16) đúng một dòng, không có
  cảnh báo nào cho dòng 15.
- Thứ tự cảnh báo tăng dần theo số dòng và đứng **trước** hai dòng `rules_config=` / `rules_valid=`.
- `rules_valid=1 rules_invalid=15 rules_unsupported=0 rules_disabled=0 rules_duplicate=0`, `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `rules_valid=0` và có dòng `rule warning: 0 valid rules` → một lỗi ở dòng trước làm dừng việc nạp, hoặc dòng 15
  bị kéo vào dòng lỗi (ví dụ thiếu `)` ở dòng 1 nuốt dòng kế tiếp).
- Có dòng báo `unsupported` thay vì `invalid` cho một dòng ở bảng dưới → lỗi bị xếp nhầm loại (3.5).
- Thiếu cảnh báo cho dòng 16, `rules_invalid=14` → `\` cuối file bị bỏ qua, rule dở dang bị nạp như rule thường (1.9).
- `exit=1` hoặc có traceback → engine dừng vì rule hỏng (12.4).

## 4. Kết quả thực tế

`run.log`:

```
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:1: invalid: thiếu ')' đóng danh sách option
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:2: invalid: option 'sid:1000002' thiếu ';'
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:3: invalid: dấu nháy kép không đóng
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:4: invalid: header cần 7 thành phần, nhận 6
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:5: invalid: port 70000 ngoài 0-65535
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:6: invalid: khoảng port ngược 90:80
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:7: invalid: direction '<-' (chỉ nhận '->' hoặc '<>')
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:8: invalid: thiếu sid
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:9: invalid: nocase đứng trước mọi content (option mồ côi)
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:10: invalid: depth 2 < độ dài content 4
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:11: invalid: trộn offset/depth với distance/within
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:12: invalid: content '|4|': đoạn hex |4| có số chữ số lẻ
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:13: invalid: flow có hai tham số mâu thuẫn to_server và to_client
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:14: invalid: dsize 5<>3: biên dưới 5 lớn hơn biên trên 3
rule warning: TEST/BT3/TC-02_invalid-syntax/local.rules:16: invalid: rule chưa kết thúc
rules_config={"disabled_files":[],"disabled_sids":[],"files":["TEST/BT3/TC-02_invalid-syntax/local.rules"]}
rules_valid=1 rules_invalid=15 rules_unsupported=0 rules_disabled=0 rules_duplicate=0
exit=0
```

Tóm tắt (số dòng, `msg` trong rule, lý do in ra):

| Dòng | `msg` | Lý do |
|---|---|---|
| 1 | L1 thieu ngoac dong | thiếu ')' đóng danh sách option |
| 2 | L2 thieu cham phay | option 'sid:1000002' thiếu ';' |
| 3 | L3 nhay khong dong | dấu nháy kép không đóng |
| 4 | L4 header 6 token | header cần 7 thành phần, nhận 6 |
| 5 | L5 port 70000 | port 70000 ngoài 0-65535 |
| 6 | L6 khoang port nguoc | khoảng port ngược 90:80 |
| 7 | L7 direction | direction '<-' (chỉ nhận '->' hoặc '<>') |
| 8 | L8 thieu sid | thiếu sid |
| 9 | L9 nocase mo coi | nocase đứng trước mọi content (option mồ côi) |
| 10 | L10 depth ngan | depth 2 < độ dài content 4 |
| 11 | L11 offset va distance | trộn offset/depth với distance/within |
| 12 | L12 hex le | content '\|4\|': đoạn hex \|4\| có số chữ số lẻ |
| 13 | L13 flow mau thuan | flow có hai tham số mâu thuẫn to_server và to_client |
| 14 | L14 dsize nguoc | dsize 5<>3: biên dưới 5 lớn hơn biên trên 3 |
| 16 | L16 nho ket thuc bang gach cheo | rule chưa kết thúc |

## 5. Nhận xét

- 15 cảnh báo cho 15 dòng lỗi, không dòng nào bị gộp hay bỏ sót; `rules_invalid=15` bằng số cảnh báo, và
  `rules_valid=1` là rule ở dòng 15 — rule nằm sau 14 dòng hỏng vẫn được nạp, `exit=0` (đề §7 #2).
- Cảnh báo nào cũng có số dòng và lý do bằng chữ, nên người đọc sửa được mà không phải mở parser.
- Dòng 16 có `msg`/`sid` đúng cú pháp nhưng bị `invalid` chỉ vì file hết khi đang nối `\`; lý do in ra là
  `rule chưa kết thúc`.
- Ca này không có PCAP nên chưa chứng minh engine **đọc packet** bình thường sau khi gặp rule hỏng; phần đó thuộc
  các TC5–TC14, ca này chỉ chứng minh bước nạp đi hết file và thoát `exit=0`.
