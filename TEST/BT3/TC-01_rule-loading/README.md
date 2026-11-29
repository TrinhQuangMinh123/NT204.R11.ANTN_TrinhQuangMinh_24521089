# TC-01 — Nạp file rule có rule hợp lệ, comment và dòng trống

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #1 "Nạp file có rule hợp lệ, comment và dòng trống" → "Chỉ rule hợp lệ được đưa sang parser" |
| Yêu cầu kiểm chứng | 1.1, 1.2, 1.5, 1.8, 2.1, 2.2, 2.5, 16.1 |
| Task | 8.1 (bài 3) |
| Chế độ | `--check-rules` (chỉ nạp rule, không đọc packet), có `--rule-report` |
| Đầu vào | `a.rules`, `b.rules`, `off.rules`; không có PCAP |

## 1. Kịch bản

Ba file rule, nạp theo thứ tự tên `a` → `b` → `off`:

- `a.rules` (8 dòng thô): dòng 1 là comment, dòng 2 trống, dòng 3 là comment **kết thúc bằng `\`**, dòng 4–6 là
  một rule nối bằng `\` qua 3 dòng (`sid:1000001`), dòng 7 trống, dòng 8 là rule UDP (`sid:1000002`).
- `b.rules`: một rule (`sid:1000003`).
- `off.rules`: một rule (`sid:1000004`), bị tắt cả file bằng `rules.disabled_files`.

Thêm `rules.disabled_sids=1000002` để tắt rule ở `a.rules:8`. Có ba điểm cần xem:

1. Comment và dòng trống không thành dòng logic nào: chúng không được đưa sang parser.
2. Comment kết thúc bằng `\` không được nuốt dòng sau nó (nếu nuốt thì rule `sid:1000001` mất).
3. Rule nối 3 dòng mang **số dòng đầu** (4), không phải dòng cuối (6).

## 2. Lệnh tái hiện (`RUN3`, dạng `--check-rules`)

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-01_rule-loading
docker compose run --rm -T idps-offline sh -c "python main.py --check-rules --rule-report $TC/rule-report.jsonl --set rules.files=$TC/a.rules,$TC/b.rules,$TC/off.rules --set rules.disabled_files=$TC/off.rules --set rules.disabled_sids=1000002 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

`2>&1` nằm trong container để thứ tự dòng stdout/stderr cố định; `$?` lấy trước `grep` (lý do như README của T01
bài 2). Hai `--set` ngoài `rules.files` là phần `CASE_EXTRA_ARGS` trong `tests/tools/make_evidence.py`.

## 3. Kết quả mong đợi

- `rule-report.jsonl` có đúng **4** dòng (4 dòng logic), thứ tự `a.rules:4`, `a.rules:8`, `b.rules:1`, `off.rules:1`;
  không dòng nào ứng với comment hay dòng trống.
- Trạng thái theo thứ tự đó: `valid`, `disabled` (sid), `valid`, `disabled` (file). `a.rules:4` mang `line` = 4.
- `run.log` có `rules_valid=2 rules_invalid=0 rules_unsupported=0 rules_disabled=2 rules_duplicate=0`, không có
  dòng `rule warning`, kết thúc `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `rule-report.jsonl` có dòng ứng với comment, hoặc `rules_invalid` > 0 → loader đưa dòng comment/trống sang parser.
- Chỉ còn `a.rules:8` (không có `a.rules:4`) hoặc `a.rules:4` báo `line` = 6 → comment `\` nuốt dòng sau, hoặc số
  dòng lấy theo dòng cuối của khối nối.
- `rules_disabled=1` hoặc `off.rules` có `status` = `valid` → `rules.disabled_files` / `rules.disabled_sids` không
  được áp dụng (so sánh đường dẫn không chuẩn hoá).

## 4. Kết quả thực tế

`run.log`:

```
rules_config={"disabled_files":["TEST/BT3/TC-01_rule-loading/off.rules"],"disabled_sids":[1000002],"files":["TEST/BT3/TC-01_rule-loading/a.rules","TEST/BT3/TC-01_rule-loading/b.rules","TEST/BT3/TC-01_rule-loading/off.rules"]}
rules_valid=2 rules_invalid=0 rules_unsupported=0 rules_disabled=2 rules_duplicate=0
exit=0
```

`rule-report.jsonl` (4 dòng; cột đọc từ các khoá `file`, `line`, `status`, `reason`, `rule.order`, `rule.sid`):

| # | `file` | `line` | `status` | `reason` | `rule.sid` | `rule.order` |
|---|---|---|---|---|---|---|
| 1 | `a.rules` | 4 | `valid` | `null` | 1000001 | 0 |
| 2 | `a.rules` | 8 | `disabled` | `sid bị tắt` | 1000002 | 0 |
| 3 | `b.rules` | 1 | `valid` | `null` | 1000003 | 1 |
| 4 | `off.rules` | 1 | `disabled` | `file bị tắt` | 1000004 | 0 |

## 5. Nhận xét

- Đúng đề #1: dòng 1, 2, 3, 7 của `a.rules` không có mặt trong report; chỉ 4 dòng logic được phân loại, và hai rule
  `valid` là hai rule duy nhất có `order` (0 và 1) để sang Repository.
- Rule nối 3 dòng ở `a.rules` được báo ở `line` = 4, và comment `\` ở dòng 3 không làm mất nó — hai điểm này chỉ
  khẳng định được vì `rule-report.jsonl` ghi số dòng.
- Hai rule `disabled` vẫn đi qua parser (report có `rule` đầy đủ) rồi mới bị gạt; `order` của chúng ghi 0 nhưng
  chỉ rule `valid` mới được giữ `order` thật, nên giá trị này không có nghĩa với `disabled`. Chưa xem
  `detections.jsonl` vì ca này không đọc packet.
- `rules_valid + rules_disabled` = 4 = số dòng logic (cộng bốn bộ đếm còn lại bằng 0).
