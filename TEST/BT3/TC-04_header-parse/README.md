# TC-04 — Parse header TCP + any / IP đơn / CIDR + port / khoảng port

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #4 "Parse header TCP + any/single IP/CIDR + port/range" → "Internal Rule Object đúng." |
| Yêu cầu kiểm chứng | 3.1, 4.1, 4.2, 4.6, 5.1, 5.9 |
| Task | 8.4 (bài 3) |
| Chế độ | `--check-rules --rule-report`, không PCAP |
| Đầu vào | `local.rules` (11 rule, `sid` 1000001–1000011, dòng n có `sid` 1000000+n) |

## 1. Kịch bản

Mỗi rule chỉ khác nhau ở phần header; không có `content` nên ca này chỉ kiểm bước parse header thành Internal Rule
Object, không kiểm so khớp:

- H1 `any any`; H2 IP đơn + port đơn; H3 `10.0.0.77/24` (**có bit host**, phải bị che về `10.0.0.0`) và
  `192.168.1.0/24`; H4 `0.0.0.0/0`; H5 `/32`; H6 UDP với port nguồn đơn; H7 `1024:2048`; H8 `:1023`; H9 `1024:`;
  H10 direction `<>`.
- Dòng 11 chỉ có `sid`, **không `rev`, không `msg`**: hai trường đó phải là `null`.

## 2. Lệnh tái hiện (`RUN3`, dạng `--check-rules`)

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-04_header-parse
docker compose run --rm -T idps-offline sh -c "python main.py --check-rules --rule-report $TC/rule-report.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi

`run.log`: `rules_valid=11` và bốn bộ đếm còn lại bằng 0, không có dòng `rule warning`, `exit=0`.

Bảng Internal Rule Object mong đợi, viết tay từ ý nghĩa từng rule (IPv4 dạng số 32 bit: `10.0.0.5` = 167772165,
`10.0.0.0` = 167772160, `192.168.1.20` = 3232235796, `192.168.1.0` = 3232235776; `any` = net 0, prefix 0;
port `any` = 0–65535). Các cột `rule.src_addr.net/prefix`, `rule.src_ports.low/high/kind`, `rule.direction`,
`rule.dst_addr`, `rule.dst_ports`, `rule.rev`, `rule.msg`:

| Dòng | `protocol` | src `net`/`prefix` | src port | `direction` | dst `net`/`prefix` | dst port | `rev` | `msg` |
|---|---|---|---|---|---|---|---|---|
| 1 | `tcp` | `0`/0 | 0–65535 `any` | `->` | `0`/0 | 0–65535 `any` | 1 | H1 any any |
| 2 | `tcp` | `167772165`/32 | 0–65535 `any` | `->` | `3232235796`/32 | 80–80 `single` | 1 | H2 ip don va port don |
| 3 | `tcp` | `167772160`/24 | 0–65535 `any` | `->` | `3232235776`/24 | 80–80 `single` | 1 | H3 CIDR /24 co bit host |
| 4 | `tcp` | `0`/0 | 0–65535 `any` | `->` | `0`/0 | 80–80 `single` | 1 | H4 CIDR /0 |
| 5 | `tcp` | `167772165`/32 | 0–65535 `any` | `->` | `3232235796`/32 | 80–80 `single` | 1 | H5 CIDR /32 |
| 6 | `udp` | `0`/0 | 53–53 `single` | `->` | `0`/0 | 0–65535 `any` | 1 | H6 UDP port nguon don |
| 7 | `tcp` | `0`/0 | 1024–2048 `range` | `->` | `0`/0 | 80–80 `single` | 1 | H7 khoang port |
| 8 | `tcp` | `0`/0 | 0–1023 `range` | `->` | `0`/0 | 80–80 `single` | 1 | H8 khoang port mo dau |
| 9 | `tcp` | `0`/0 | 1024–65535 `range` | `->` | `0`/0 | 80–80 `single` | 1 | H9 khoang port mo cuoi |
| 10 | `tcp` | `0`/0 | 0–65535 `any` | `<>` | `0`/0 | 80–80 `single` | 1 | H10 direction hai chieu |
| 11 | `tcp` | `0`/0 | 0–65535 `any` | `->` | `0`/0 | 80–80 `single` | `null` | `null` |

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Dòng 3 có `src_addr.net` = 167772237 (`10.0.0.77`) thay vì 167772160 → parser không che bit host theo prefix.
- Dòng 8 có `low` = 1024 hoặc dòng 9 có `high` = 1024 → khoảng mở đầu/mở cuối bị điền sai biên (phải là 0 và 65535).
- Dòng 11 có `rev` = 0 hoặc `msg` = `""` thay vì `null` → trường vắng mặt bị gán giá trị mặc định, phân biệt không
  được với "rule ghi rõ giá trị đó".

## 4. Kết quả thực tế

`run.log`:

```
rules_config={"disabled_files":[],"disabled_sids":[],"files":["TEST/BT3/TC-04_header-parse/local.rules"]}
rules_valid=11 rules_invalid=0 rules_unsupported=0 rules_disabled=0 rules_duplicate=0
exit=0
```

`rule-report.jsonl` có 11 dòng, cả 11 `status` = `valid`, `reason` = `null`. Bảng ở §3 được đối chiếu bằng
script với các trường trên của từng dòng report: **11/11 dòng khớp** (tên trường như bảng, `sid` dòng n = 1000000+n).
Không thấy dòng nào lệch; xem từng trường tại `rule-report.jsonl` hoặc mục KẾT QUẢ của `ket-qua.txt`.

## 5. Nhận xét

- Đúng đề #4: phần header của cả 11 rule được đọc ra đúng Internal Rule Object, gồm `any`, IP đơn (prefix 32),
  CIDR `/24`, `/0`, `/32`, port đơn, và ba dạng khoảng port.
- H3 chứng minh phép che theo prefix: nguồn viết `10.0.0.77/24` nhưng report ghi `net` = 167772160 (`10.0.0.0`).
- H8 và H9 cho thấy `:1023` là 0–1023 và `1024:` là 1024–65535 (kind `range`), khác `any` (kind `any`).
- H11 cho thấy `rev`/`msg` là `null` khi rule không khai báo, không phải 0 hay chuỗi rỗng.
- Ca này chưa kiểm so khớp địa chỉ/port với packet (TC5–TC7).
