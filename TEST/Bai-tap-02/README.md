# Bài tập 02 — Decoder, Preprocessor, Flow Tracker: bằng chứng test

14 test case `T01`…`T14` (mã của Phụ lục K trong đề bài): T01–T06 kiểm tầng giải mã và chuẩn hoá,
T07–T13 kiểm bộ theo dõi flow, T14 kiểm event hỏng. Mỗi test case là một thư mục gồm:

| Tệp | Nội dung |
|---|---|
| `README.md` | kịch bản, yêu cầu được kiểm chứng, lệnh tái hiện, kết quả mong đợi + nhánh hỏng hay gặp, nhận xét |
| `input*.pcap` | dữ liệu đầu vào đã commit (traffic sinh trong lab, hoặc PCAP dựng tay bằng script) |
| `output*.jsonl` | kết quả theo packet: một dòng JSON cho mỗi event, có thêm phần `decode`, `preprocess`, `flow` |
| `flows*.jsonl` | kết quả theo flow: một dòng JSON cho mỗi flow đã đóng |
| `run.log` | đúng những gì chương trình in ra, gồm dòng `config={…}`, hai dòng thống kê và `exit=` |
| `ket-qua.txt` | bản ghi kết quả dạng văn bản: lệnh, checksum đầu vào, stdout, mọi event và flow record in nhiều dòng |

`ket-qua.txt` là tệp để đọc trực tiếp, không phải chạy lại mới thấy; `output*.jsonl` và `flows*.jsonl`
là bản gốc một-dòng-một-bản-ghi mà chương trình ghi ra.

## Danh sách test case

| Mã | Kịch bản | Kết quả đã ghi |
|---|---|---|
| T01 | Giải mã URL trong request HTTP | 20 packet, 2 flow, exit 0 |
| T02 | Giải mã HTML entity | 30 packet, 3 flow, exit 0 |
| T03 | SMTP Base64 / Quoted-Printable (hai ca: `single`, `multi`) | 26 packet và 39 packet, `malformed=0` cả hai, exit 0 |
| T04 | Byte không hợp lệ UTF-8 | 10 packet, **0** lỗi ở mọi tầng, exit 0 |
| T05 | Chuẩn hoá tên header, giao thức, IP, host viết lẫn kiểu chữ | 10 packet, 1 flow, exit 0 |
| T06 | Thiếu field không bắt buộc | 10 packet, `malformed=10`, 3 flow, exit 0 |
| T07 | Flow mở bằng TCP handshake | 10 packet, 1 flow, exit 0 |
| T08 | Flow hai chiều, phân biệt chiều gói | 10 packet, 1 flow, exit 0 |
| T09 | Flow đóng bằng FIN và bằng RST | 12 packet, 2 flow, exit 0 |
| T10 | Flow UDP (DNS query/response) | 2 packet, 1 flow UDP, exit 0 |
| T11 | Nhiều flow đồng thời trong cùng một lần chạy | 32 packet, 3 flow, exit 0 |
| T12 | Flow hết hạn vì im lặng quá ngưỡng (`--set tcp.new=1`) | 2 packet, 2 flow (`idle_new` + `end_of_run`), exit 0 |
| T13 | Thống kê flow, đối chiếu số đo với `tshark` | 14 packet, 1 flow, exit 0 |
| T14 | Event hỏng: thiếu 5-tuple (PCAP) và sai kiểu dữ liệu (gọi module) | 2 packet, `malformed=1`, 1 flow, **0** lỗi `internal`, exit 0 |

## Chạy lại

Chạy lại một test case rồi so với bản đã commit — phải giống **từng byte**:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/Bai-tap-02/T07_tcp-handshake
docker compose run --rm idps-offline python main.py --pcap $TC/input.pcap \
    -o $TC/output.jsonl --flow-output $TC/flows.jsonl
git status --short $TC        # không in gì  →  khớp bản đã commit
```

T12 là ca duy nhất phải truyền thêm tham số: `--set tcp.new=1`. Nó đo chính ngưỡng hết hạn, chạy bằng
ngưỡng mặc định 60 giây thì không flow nào rời bảng và test case mất ý nghĩa. Lệnh của từng ca nằm ở
mục `[1] LỆNH CHẠY LẠI` trong `ket-qua.txt` của ca đó, hoặc mục "Lệnh tái hiện" trong `README.md` của ca
đó (chỗ duy nhất ghi cả cách sinh lại `input.pcap`). Sinh lại `ket-qua.txt` sau khi chạy lại:

```sh
python3 tests/tools/make_evidence.py TEST/Bai-tap-02/T07_tcp-handshake
python3 tests/tools/make_evidence.py --check TEST/Bai-tap-02   # so, không ghi; lệch -> exit 1
```

Hai ca có bằng chứng nằm ngoài bốn tệp kể trên, lý do ghi trong `README.md` của chính ca đó:
ca sai kiểu dữ liệu của T14 không sinh được từ bất kỳ PCAP nào nên được kiểm bằng test gọi trực tiếp
module (`tests/test_preprocessor.py -k wrong_type`), và ca bảng active đầy của T11 là một lần chạy thêm
cùng `input.pcap` với `--set max_active_flows=2`, kết quả ghi vào `tmp/` và đọc trong T11 §5.
