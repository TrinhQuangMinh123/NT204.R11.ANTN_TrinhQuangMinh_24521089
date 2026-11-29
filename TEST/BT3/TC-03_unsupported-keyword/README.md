# TC-03 — Rule dùng keyword ngoài phạm vi

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #3 "Rule dùng keyword ngoài phạm vi" → "Đánh dấu unsupported; không crash." |
| Yêu cầu kiểm chứng | 3.3, 3.4, 3.6, 4.5, 5.6, 5.14, 12.9, 16.4 |
| Task | 8.3 (bài 3) |
| Chế độ | `--check-rules`, không PCAP |
| Đầu vào | `local.rules` (13 dòng: 11 rule ngoài phạm vi, 1 rule vừa ngoài phạm vi vừa lỗi, 1 rule hợp lệ) |

## 1. Kịch bản

Mỗi dòng 1–11 là một rule **cú pháp đúng** nhưng dùng thứ engine không hỗ trợ: keyword `pcre`, `byte_test`, action
`drop`, protocol `icmp`, biến `$HOME_NET`, danh sách port `[80,443]`, địa chỉ phủ định `!10.0.0.1`, địa chỉ IPv6,
`flow:from_client`, `content:!"x"`, `flags:!S`. Dòng 12 vừa dùng `pcre` vừa **thiếu `sid`**: khi một rule có cả lỗi lẫn
phần ngoài phạm vi thì lỗi thắng (3.6). Dòng 13 là rule hợp lệ để chắc rằng việc gặp rule ngoài phạm vi không làm
engine dừng.

## 2. Lệnh tái hiện (`RUN3`, dạng `--check-rules`)

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-03_unsupported-keyword
docker compose run --rm -T idps-offline sh -c "python main.py --check-rules --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi

- 11 dòng `rule warning: …local.rules:<dòng>: unsupported: <tên thứ không hỗ trợ>` cho dòng 1–11, mỗi dòng nêu
  đúng thành phần (keyword/action/protocol/địa chỉ/port/tham số flow/content/flags).
- Dòng 12: `invalid: thiếu sid` (không phải `unsupported`); dòng 13 không có cảnh báo.
- `rules_valid=1 rules_invalid=1 rules_unsupported=11 rules_disabled=0 rules_duplicate=0`, dòng cuối `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `exit=1` hoặc có traceback ở một dòng nào đó → parser ném ngoại lệ thay vì trả `unsupported` (đề: "không crash").
- Dòng 12 báo `unsupported: keyword 'pcre'` và `rules_invalid=0` → thứ tự ưu tiên 3.6 bị đảo, `invalid` bị che.
- `rules_valid` > 1 → một rule ngoài phạm vi bị nhận là hợp lệ (ví dụ `drop` bị đổi thành `alert`, hoặc
  `content:!"x"` bị nạp như `content:"x"`) và sẽ cho kết quả sai khi so khớp.

## 4. Kết quả thực tế

`run.log`:

```
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:1: unsupported: keyword 'pcre'
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:2: unsupported: keyword 'byte_test'
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:3: unsupported: action 'drop'
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:4: unsupported: protocol 'icmp'
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:5: unsupported: địa chỉ '$HOME_NET': biến
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:6: unsupported: port '[80,443]': danh sách
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:7: unsupported: địa chỉ '!10.0.0.1': phủ định
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:8: unsupported: địa chỉ '2001:db8::1': IPv6
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:9: unsupported: flow tham số 'from_client'
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:10: unsupported: content phủ định
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:11: unsupported: flags phủ định
rule warning: TEST/BT3/TC-03_unsupported-keyword/local.rules:12: invalid: thiếu sid
rules_config={"disabled_files":[],"disabled_sids":[],"files":["TEST/BT3/TC-03_unsupported-keyword/local.rules"]}
rules_valid=1 rules_invalid=1 rules_unsupported=11 rules_disabled=0 rules_duplicate=0
exit=0
```

Tóm tắt:

| Dòng | `msg` | Loại | Lý do in ra |
|---|---|---|---|
| 1 | pcre | `unsupported` | keyword 'pcre' |
| 2 | byte_test | `unsupported` | keyword 'byte_test' |
| 3 | action drop | `unsupported` | action 'drop' |
| 4 | protocol icmp | `unsupported` | protocol 'icmp' |
| 5 | bien HOME_NET | `unsupported` | địa chỉ '$HOME_NET': biến |
| 6 | danh sach port | `unsupported` | port '[80,443]': danh sách |
| 7 | phu dinh dia chi | `unsupported` | địa chỉ '!10.0.0.1': phủ định |
| 8 | dia chi IPv6 | `unsupported` | địa chỉ '2001:db8::1': IPv6 |
| 9 | flow from_client | `unsupported` | flow tham số 'from_client' |
| 10 | content phu dinh | `unsupported` | content phủ định |
| 11 | flags phu dinh | `unsupported` | flags phủ định |
| 12 | pcre va thieu sid | `invalid` | thiếu sid |

## 5. Nhận xét

- 11 dòng đầu đều ra `unsupported`, mỗi dòng nêu đúng thành phần không hỗ trợ; không dòng nào bị hiểu nhầm
  thành rule hợp lệ (`rules_valid=1` chỉ là dòng 13).
- Dòng 12 ra `invalid: thiếu sid` dù cũng có `pcre`: lỗi thắng phần ngoài phạm vi, đúng 3.6. Bộ đếm
  `rules_invalid=1`, `rules_unsupported=11` cộng với `rules_valid=1` bằng 13 dòng logic.
- Engine đọc hết 13 dòng, in bộ đếm và `exit=0` — không crash. Ca này không có PCAP nên chưa chứng minh việc
  so khớp packet sau khi bỏ qua các rule này; phần đó thuộc các TC5–TC14.
