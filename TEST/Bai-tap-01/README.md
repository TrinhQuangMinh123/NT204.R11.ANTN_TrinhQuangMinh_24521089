# Bài tập 01 — Packet Capture & Parser: bằng chứng test

14 test case: 13 ca chức năng (`TC-01`…`TC-13`, mã do đề bài đặt) và 1 ca đầu-cuối so chế độ bắt gói
trực tiếp với chế độ đọc PCAP (`E2E-01`). Mỗi test case là một thư mục gồm:

| Tệp | Nội dung |
|---|---|
| `README.md` | kịch bản, yêu cầu được kiểm chứng, lệnh tái hiện, kết quả mong đợi + nhánh hỏng hay gặp, nhận xét |
| `input*.pcap` | dữ liệu đầu vào đã commit (traffic sinh trong lab, hoặc PCAP dựng tay bằng script) |
| `output*.jsonl` | kết quả: một dòng JSON cho mỗi packet |
| `flows*.jsonl` | flow record của lần chạy, một dòng cho mỗi flow đã đóng (thêm ở bài 2) |
| `run.log` | đúng những gì chương trình in ra stdout/stderr, kèm dòng `exit=` |
| `ket-qua.txt` | bản ghi kết quả dạng văn bản: lệnh, checksum đầu vào, stdout, và mọi event in nhiều dòng |

`ket-qua.txt` là tệp để đọc trực tiếp, không phải chạy lại mới thấy; `output*.jsonl` là bản gốc
một-dòng-một-event mà chương trình ghi ra.

**Toàn bộ 14 ca đã được sinh lại ngày 2026-10-18 theo schema v2 của bài 2** (REQ-39.6): event có
`schema_version` = `2` và ba khoá mới `decode`, `preprocess`, `flow`, thư mục có thêm `flows*.jsonl`,
`run.log` có thêm dòng `config=` và dòng thống kê flow. Con số `processed=…` của bài 1 không đổi ở ca
nào — bảng dưới vẫn là bảng của bài 1. Bản schema v1 tra lại bằng
`git show b41663b:TEST/Bai-tap-01/<ca>/output.jsonl`; mục cuối trong `README.md` của mỗi ca nói rõ
từng thứ đã đổi.

## Danh sách test case

| Mã | Kịch bản | Kết quả đã ghi |
|---|---|---|
| TC-01 | TCP handshake | 10 packet, `processed=10 unknown=0 malformed=0` |
| TC-02 | TCP có dữ liệu | 10 packet, `processed=10 unknown=0 malformed=0` |
| TC-03 | UDP | 3 packet, `processed=3 unknown=0 malformed=0` |
| TC-04 | HTTP GET | 10 packet, `processed=10 unknown=0 malformed=0` |
| TC-05 | HTTP POST | 10 packet, `processed=10 unknown=0 malformed=0` |
| TC-06 | HTTP response | 20 packet, `processed=20 unknown=0 malformed=0` |
| TC-07 | DNS query | 4 packet, `processed=4 unknown=0 malformed=0` |
| TC-08 | DNS response | 4 packet, `processed=4 unknown=0 malformed=0` |
| TC-09 | SMTP command | 6 packet, `processed=6 unknown=0 malformed=0` |
| TC-10 | SMTP response (thêm ca reply nhiều dòng) | 9 packet và 1 packet, `unknown=0 malformed=0` cả hai |
| TC-11 | Giao thức chưa hỗ trợ (thêm ca linktype lạ) | 5 packet `unknown=4`, exit 0 · 1 packet `unknown=1`, exit 0 |
| TC-12 | Packet hỏng — 10 loại lỗi trong một tệp | `processed=10 malformed=10`, exit 0, **0** lỗi `internal` |
| TC-13 | HTTP trên port không chuẩn (điểm thưởng) | 20 packet, `processed=20 unknown=0 malformed=0` |
| E2E-01 | Bắt trực tiếp trên interface vs đọc PCAP, cùng một chuỗi packet | 42 packet mỗi đường, **0 dòng khác biệt** |

## Chạy lại

Chạy lại một test case rồi so với bản đã commit — phải giống **từng byte**:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/Bai-tap-01/TC-04_http-get
docker compose run --rm idps-offline python main.py \
    --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl
git status --short $TC        # không in gì  →  khớp bản đã commit
```

Lệnh của từng ca nằm ở mục `[1] LỆNH CHẠY LẠI` trong `ket-qua.txt` của ca đó, hoặc mục "Lệnh tái hiện"
trong `README.md` của ca đó (chỗ duy nhất ghi cả cách sinh lại `input.pcap`). Sinh lại `ket-qua.txt`
sau khi chạy lại:

```sh
python3 tests/tools/make_evidence.py TEST/Bai-tap-01/TC-04_http-get
python3 tests/tools/make_evidence.py --check TEST/Bai-tap-01   # so, không ghi; lệch -> exit 1
```

`live.jsonl` của `E2E-01` là tệp duy nhất không sinh lại được bằng `--pcap`: nó đến từ một lần bắt gói
trực tiếp nên nhãn thời gian và cổng nguồn của lần chạy sau sẽ khác. Cách kiểm chứng nó nằm trong
`TEST/Bai-tap-01/E2E-01_live-vs-pcap/README.md`.
