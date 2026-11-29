# IDS/IPS — Hệ thống phát hiện và ngăn chặn xâm nhập

> **Repo:** https://github.com/TrinhQuangMinh123/NT204.R11.ANTN_TrinhQuangMinh_24521089
> **Lớp:** NT204.R11.ANTN · **Sinh viên:** Trịnh Quang Minh — 24521089

Đồ án tự xây dựng một IDS/IPS cơ bản, trong đó **từng chức năng được tự viết** thay vì dùng một engine
có sẵn (Snort/Suricata).

## 1. Mục tiêu

Nhu cầu cần đáp ứng: **học và hiểu IDS/IPS bằng cách tự lập trình từng thành phần** — bắt gói tin, bóc
tách giao thức, trích xuất đặc trưng, phát hiện tấn công và cảnh báo. Mục tiêu là hiểu cơ chế hoạt động,
không phải tạo ra một sản phẩm thương mại.

Ngoài phạm vi: machine learning, giao diện web, hiệu năng mức production, chống né tránh nâng cao.

## 2. Kiến trúc tổng quan

Toàn bộ hệ thống chạy bằng **Docker Compose**: bốn service trên hai mạng ảo, trong đó cảm biến
(`idps`) nằm **giữa** hai mạng và là đường đi duy nhất giữa chúng. Nhờ vậy mọi gói attacker ↔ victim
đều buộc phải đi qua cảm biến, và từng kịch bản test tái hiện lại được trong môi trường cô lập.

```
        net_ext 10.10.0.0/24                       net_int 10.20.0.0/24
   ┌──────────────┐                 ┌───────────┐                 ┌──────────────┐
   │   attacker   │ eth0       ext0 │   idps    │ int0       eth0 │    victim    │
   │  10.10.0.10  │────────────────►│ .254/.254 │────────────────►│  10.20.0.10  │
   │ curl dig nc  │                 │  sensor   │                 │ nginx dnsmasq│
   │   tcpdump    │                 │  (router) │                 │   aiosmtpd   │
   └──────────────┘                 └─────┬─────┘                 └──────────────┘
                                          │ main.py --interface int0
                                          ▼
                                   events JSON Lines
   ┌──────────────┐
   │ idps-offline │  main.py --pcap TEST/<bài>/<tc>/input.pcap  (không mạng, không capability)
   └──────────────┘
```

### 2.1 Các service

| Service | Image | Vai trò | Quyền |
|---|---|---|---|
| `idps` | `idps` | Cảm biến: kernel của nó chuyển tiếp gói giữa hai mạng (`net.ipv4.ip_forward=1`), Python chỉ **nghe** trên `int0` | root, `cap_drop: ALL` + `cap_add: NET_RAW` (mở AF_PACKET) |
| `idps-offline` | `idps` (**cùng image** với `idps`) | Chế độ `--pcap`: chạy mọi test case trong `TEST/`, chạy `pytest` | UID/GID của user host, `cap_drop: ALL`, `network_mode: none` |
| `attacker` | `idps-attacker` | Sinh traffic (`curl`, `dig`, `nc`), ghi PCAP tham chiếu (`tcpdump`) | `cap_drop: ALL` + `NET_ADMIN`, `NET_RAW`, `SETUID`, `SETGID` |
| `victim` | `idps-victim` | Dịch vụ đích: nginx (`:80`, `:8081`), dnsmasq (`:53`, zone `victim.lab`), aiosmtpd (`:25`) | `cap_drop: ALL` + `NET_ADMIN`, `NET_BIND_SERVICE`, `CHOWN`, `SETUID`, `SETGID` |

`idps` và `idps-offline` build từ **một image duy nhất**, tức chế độ live và chế độ PCAP chạy **cùng một
mã nguồn** — điều kiện để test E2E ở `TEST/Bai-tap-01/E2E-01_live-vs-pcap/` có nghĩa.

### 2.2 Mạng và địa chỉ

| Mạng | Subnet | Thành viên |
|---|---|---|
| `net_ext` | `10.10.0.0/24` | `attacker` `10.10.0.10` · `idps` `ext0` `10.10.0.254` |
| `net_int` | `10.20.0.0/24` | `idps` `int0` `10.20.0.254` · `victim` `10.20.0.10` |

IP khai cố định trong `compose.yaml` (không dùng IP động của Docker) để bằng chứng test lặp lại được.
Tính chất "chỉ có một đường giữa hai mạng" **không** dựa vào `internal: true` — nó dựa vào việc
`attacker` và `victim` mỗi bên chỉ có đúng một route sang mạng kia, trỏ vào cảm biến, và default route bị
xoá lúc khởi động. Kiểm chứng: tắt `idps` thì `curl` từ attacker thất bại.

### 2.3 Công nghệ và phiên bản

| Thành phần | Chốt ở |
|---|---|
| `python:3.12.14-slim` (image cảm biến) | `Dockerfile` |
| `scapy==2.7.0` — **chỉ** dùng để lấy bytes thô + nhãn thời gian (`recv_raw`, `RawPcapReader`); không dùng bộ bóc tách của nó | `requirements.txt` |
| `pytest==9.1.1` | `requirements.txt` |
| `idps-config.json` — ngưỡng hết hạn flow theo trạng thái + bốn giới hạn bộ nhớ của bài 2 | giá trị mặc định ở `idps/process/config.py`, bản ghi đè ở `idps-config.json` |
| `debian:13-slim` (image `attacker`, `victim`) | `lab/attacker/Dockerfile`, `lab/victim/Dockerfile` |

Mọi parser (Ethernet, IPv4, TCP, UDP, HTTP, DNS, SMTP) đều tự viết bằng `struct` và phép so sánh biên,
không dùng thư viện bóc tách nào. Bài 3 cũng vậy: bộ đọc rule Snort (`idps/detect/parser.py`) tự viết, một lượt,
không regex, không thêm dependency nào vào `requirements.txt`.

### 2.4 Bố cục mã nguồn

```
main.py                 CLI: chọn nguồn, nối các tầng, in thống kê
idps/capture/           live.py (AF_PACKET), pcap.py (đọc file PCAP)  ← nơi DUY NHẤT import Scapy
idps/core/              frame.py, event.py, runner.py, sink.py, stats.py
idps/decode/            ethernet.py → ipv4.py → tcp.py / udp.py → detector.py → http.py / dns.py / smtp.py
                        pipeline.py (process_frame: một frame → một event), common.py (ParseResult, need)
idps/process/           decoder.py → preprocessor.py → flow.py: ba module bài 2, nối vào pipeline
                        qua ProcessingChain (chain.py). codecs.py (bốn phép giải mã), config.py,
                        reassembly.py (gom byte pha DATA của SMTP). KHÔNG import capture/decode
idps/output/jsonl.py    ghi JSON Lines, flush từng dòng — dùng cho cả event và flow record
idps-config.json        ngưỡng và giới hạn của bài 2; ghi đè bằng `--config` / `--set`
idps/detect/            tầng phát hiện bài 3, chỉ import `idps.core` + thư viện chuẩn:
  rule.py               Rule Object bất biến (frozen dataclass)
  parser.py             một dòng rule Snort → Rule hoặc lỗi có phân loại (không ném)
  loader.py             đọc `*.rules`: bỏ comment, nối dòng `\`, áp `disabled_files`/`disabled_sids`
  repository.py         Indexer: chọn rule ứng viên theo giao thức + cổng, khỏi duyệt cả bộ
  view.py               EventView: phần event v2 mà tầng phát hiện cần, trường hỏng → None
  matcher.py            một rule × một event: header → flow → flags → dsize → content
  detection.py          một lần khớp → một Detection Event (16 khoá)
  engine.py             DetectionEngine (EventSink): nối các bước trên cho mỗi event
idps/alert/             tầng cảnh báo bài 4, chỉ import `idps.core` + thư viện chuẩn, KHÔNG import `idps.detect`
                        (nhận Detection Event qua JSON Lines): lọc, gộp, gán mức độ, ghi kho `alerts.jsonl`
idps/report/            thống kê từ kho cảnh báo; chỉ đọc kho, KHÔNG import `idps.alert.manager`
tests/                  1378 test; tests/tools/ sinh PCAP lỗi (`make_bad_pcaps.py`), PCAP bài 3
                        (`make_bt3_pcaps.py`) và `ket-qua.txt` (`make_evidence.py`)
TEST/Bai-tap-01/        bằng chứng test bài 1: 13 TC + 1 E2E, mỗi test case một thư mục
TEST/Bai-tap-02/        bằng chứng test bài 2: T01…T14, mỗi test case một thư mục
TEST/BT3/               bằng chứng test bài 3: TC-01…TC-14 (tên `BT3` chứ không phải `Bai-tap-03`
                        vì PDF đề §10 đặt đúng tên thư mục này)
TEST/BT4/               bằng chứng test bài 4: TC-01…TC-14 (chữ `BT` theo cùng quy ước với `BT3`)
```

Một frame vào, **đúng một** dòng JSON ra — kể cả khi packet hỏng hay không nhận ra giao thức; lúc đó
event mang `status` = `malformed`/`unknown` và danh sách `errors` chỉ rõ tầng nào phát hiện.

### 2.5 Cách chạy

```sh
# UID/GID của host phải được export để file do idps-offline ghi ra thuộc về user host
export HOST_UID=$(id -u) HOST_GID=$(id -g)

docker compose build                          # dựng cả ba image
docker compose up -d idps attacker victim     # chỉ cần khi muốn sinh traffic mới
```

Chế độ PCAP (không cần mạng, không cần quyền gì):

```sh
docker compose run --rm idps-offline python main.py --pcap <file.pcap> \
    -o <out.jsonl> --flow-output <flows.jsonl>
```

Một lần chạy ghi **hai** tệp, hai schema khác nhau: `-o` nhận event (một dòng cho mỗi packet),
`--flow-output` nhận flow record (một dòng cho mỗi flow đã đóng). Không truyền thì mặc định là
`events.jsonl` và `flows.jsonl` **trong thư mục làm việc**.

Cấu hình (bài 2): không có `--config` thì chương trình đọc `idps-config.json` ở thư mục làm việc nếu
tệp đó tồn tại, không thì dùng mặc định trong mã. `--set` ghi đè từng tham số và lặp lại được; cấu
hình thực sự đã dùng được in ra một dòng `config={…}` ngay trước packet đầu tiên, nên đọc `run.log`
là biết lần chạy đó dùng ngưỡng nào:

```sh
docker compose run --rm idps-offline python main.py --pcap <file.pcap> \
    -o <out.jsonl> --flow-output <flows.jsonl> \
    --config idps-config.json --set tcp.new=5 --set max_active_flows=64
```

Chế độ live trên cảm biến (`docker compose exec -T` **không** truyền tín hiệu vào container, nên PID
được ghi ra file rồi gửi `SIGTERM` bằng một lệnh thứ hai — SIGTERM là đường dừng êm: đóng file, in thống
kê, exit 0):

```sh
docker compose exec -T idps sh -c \
    'python main.py --interface int0 -o /tmp/live.jsonl \
         --flow-output /tmp/live-flows.jsonl & echo $! > /tmp/live.pid; wait'
# ... sinh traffic ở cửa sổ khác, rồi:
docker compose exec -T idps sh -c 'kill -TERM $(cat /tmp/live.pid)'
docker compose exec -T idps cat /tmp/live.jsonl > live.jsonl
```

`--flow-output` ở đây là **bắt buộc chứ không phải tuỳ chọn**: thư mục làm việc của container `idps`
là `/app`, tức gốc repo qua bind mount, nên bỏ cờ này thì lần chạy live ghi `flows.jsonl` thẳng vào
repo.

Phát hiện theo rule Snort (bài 3): không có `rules.files` thì không dựng engine và đầu ra y hệt bài 2.
Có rule thì thêm `--detection-output` (mặc định `detections.jsonl` trong thư mục làm việc, nên **luôn
truyền cờ này**) — mỗi lần khớp ghi một Detection Event. Ba khoá cấu hình mới, đều là danh sách
(`--set` lặp lại được, giá trị cách nhau bằng dấu phẩy): `rules.files`, `rules.disabled_files`,
`rules.disabled_sids`; giá trị sai kiểu (ví dụ `rules.disabled_sids=abc`) → exit 1.

```sh
docker compose run --rm idps-offline python main.py --pcap TEST/BT3/TC-09_nocase/input.pcap \
    -o <out.jsonl> --flow-output <flows.jsonl> --detection-output <detections.jsonl> \
    --set rules.files=TEST/BT3/TC-09_nocase/local.rules
```

`--check-rules` chỉ nạp và kiểm rule, không đọc packet (không cần `--pcap`); luôn exit 0 kể cả khi có
rule hỏng, rule hỏng được báo ở stderr. `--rule-report <file>` ghi mỗi rule một dòng JSON (hợp lệ hay
không, lý do):

```sh
docker compose run --rm idps-offline python main.py --check-rules \
    --rule-report <rule-report.jsonl> --set rules.files=TEST/BT3/TC-02_invalid-syntax/local.rules
```

Cảnh báo và báo cáo (bài 4): Alert **tắt** mặc định (`alert.enabled=false`), tắt thì đầu ra y hệt bài 3.
Mười bốn khoá cấu hình mới, ghi đè bằng `--config` / `--set`: `alert.enabled`, `alert.severity_map`,
`alert.default_severity`, `alert.min_severity`, `alert.suppress_sids`, `alert.suppress_src_ips`,
`alert.suppress_dst_ips`, `alert.aggregation_enabled`, `alert.aggregation_window` (giây, mặc định 60),
`alert.storage_type` (chỉ `jsonl`), `alert.storage_path` (mặc định `alerts.jsonl`), `alert.brief_path`,
`report.top_n` (mặc định 10), `report.time_bucket` (`hour`/`minute`). Giá trị sai (ví dụ
`alert.storage_type=sqlite`) → exit 1, stderr nêu khoá và giá trị.

Ba chế độ mới, loại trừ nhau với `--pcap`/`--interface`; hai chế độ truy vấn chỉ đọc kho:

```sh
docker compose run --rm idps-offline python main.py --alerts-from TEST/BT3/TC-14_detection-event/detections.jsonl \
    --set alert.enabled=true --set alert.storage_path=<alerts.jsonl>
docker compose run --rm idps-offline python main.py --query-alerts --config <config.json> \
    --from 2026-11-15 --severity HIGH --sid 1000001 --query-output <out.jsonl>
docker compose run --rm idps-offline python main.py --report --config <config.json> \
    --report-json <report.json> --report-text <report.txt>
```

`--query-alerts` nhận `--from`, `--to`, `--severity`, `--sid`, `--src-ip`, `--dst-ip` (không đặt tiêu chí
nào thì in cả kho); tiêu chí sai dạng → exit 2. Chế độ packet (`--pcap` + `alert.enabled=true`) cũng ghi kho.

Bộ test:

```sh
docker compose run --rm idps-offline python -m pytest -q      # 1378 passed
```

### 2.6 Chạy lại một test case

Mỗi test case là một thư mục con của `TEST/Bai-tap-01/` (bài 1) `TEST/Bai-tap-02/` (bài 2) `TEST/BT3/` (bài 3) hoặc `TEST/BT4/` (bài 4), gồm
`input*.pcap` (đầu vào đã commit), `output*.jsonl`, `flows*.jsonl`, `run.log`, `ket-qua.txt`
(bản ghi kết quả dạng văn bản để đọc trực tiếp) và `README.md` mô tả kịch bản + cách tái hiện. Chạy lại
một test case là chạy lại đúng file PCAP đó và so sánh — kết quả phải giống **từng byte**:

```sh
TC=TEST/Bai-tap-01/TC-04_http-get
docker compose run --rm idps-offline python main.py --pcap $TC/input.pcap \
    -o $TC/output.jsonl --flow-output $TC/flows.jsonl
git status --short $TC        # không in gì  →  output khớp từng byte với bản đã commit
```

Chạy lại **toàn bộ** bằng chứng bài 1 (16 tệp event + 16 tệp flow của 14 test case — bằng chứng bài 1
đã được sinh lại theo schema v2, xem `TEST/Bai-tap-01/README.md`):

```sh
for f in TEST/Bai-tap-01/*/input*.pcap; do
    d=$(dirname "$f"); b=$(basename "$f" .pcap)
    case "$d" in *E2E-01*) out="$d/pcap.jsonl";; *) out="$d/${b/input/output}.jsonl";; esac
    docker compose run --rm idps-offline python main.py --pcap "$f" \
        -o "$out" --flow-output "$d/${b/input/flows}.jsonl" > /dev/null
done
git status --short TEST/Bai-tap-01/     # rỗng  →  cả 32 tệp khớp từng byte
```

Bài 2 cũng chạy như vậy, chỉ thêm `--set tcp.new=1` cho T12 (test case đó đo chính ngưỡng hết hạn —
chạy bằng ngưỡng mặc định 60 giây thì không flow nào rời bảng):

```sh
for f in TEST/Bai-tap-02/*/input*.pcap; do
    d=$(dirname "$f"); b=$(basename "$f" .pcap)
    case "$d" in *T12_*) extra="--set tcp.new=1";; *) extra="";; esac
    docker compose run --rm idps-offline python main.py --pcap "$f" \
        -o "$d/${b/input/output}.jsonl" --flow-output "$d/${b/input/flows}.jsonl" $extra > /dev/null
done
git status --short TEST/Bai-tap-02/     # rỗng  →  cả 30 tệp khớp từng byte
```

Bài 3: mỗi TC có `*.rules`; TC-05…TC-14 có thêm `input.pcap` (chạy engine), TC-01…TC-04 không có (chạy
`--check-rules`). Stdout và stderr gộp `2>&1` **trong** container rồi mới ra `run.log`, dòng cuối là `exit=<mã>`.
Chạy riêng một TC thì xem mục LỆNH CHẠY LẠI trong `ket-qua.txt` của nó; chạy cả 14:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
for TC in TEST/BT3/TC-*; do
    rules=$(ls $TC/*.rules | paste -sd,)
    if [ -f $TC/input.pcap ]; then
        args="--pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl"
    else
        args="--check-rules"; [ -f $TC/rule-report.jsonl ] && args="$args --rule-report $TC/rule-report.jsonl"
    fi
    extra=""; case $TC in *TC-01_*) extra="--set rules.disabled_files=$TC/off.rules --set rules.disabled_sids=1000002";; esac
    docker compose run --rm -T idps-offline sh -c "python main.py $args --set rules.files=$rules $extra 2>&1" > /tmp/raw.log 2>&1; code=$?
    grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
done
git status --short TEST/BT3/            # rỗng  →  mọi tệp khớp từng byte
```

`input.pcap` của TC-05…TC-14 do `tests/tools/make_bt3_pcaps.py` dựng (tất định, không cần Docker):

```sh
python3 tests/tools/make_bt3_pcaps.py --check          # chỉ in sha256 từng TC, không ghi
python3 tests/tools/make_bt3_pcaps.py --out-dir tmp/bt3 TC-05   # dựng một TC ra thư mục khác để so
python3 tests/tools/make_bt3_pcaps.py                  # ghi đè input.pcap của mọi TC trong TEST/BT3/
```

Bài 4: mỗi TC có `run.sh` (chạy từ gốc repo) gọi `main.py` qua `idps-offline`, ghi `run.log` (dòng cuối
mỗi lần chạy là `exit=<mã>`) và kho `alerts.jsonl`; TC-11…TC-14 còn ghi `report*.json`/`report*.txt`.
Chạy cả 14, kết quả phải giống từng byte:

```sh
for f in TEST/BT4/*/run.sh; do sh $f; done
git status --short TEST/BT4/            # rỗng  →  mọi tệp khớp từng byte
grep -h '^exit=' TEST/BT4/*/run.log | sort -u     # exit=0
python3 tests/tools/make_evidence.py --check TEST/BT4    # mỗi TC một dòng `khớp`
```

Sinh lại `ket-qua.txt` sau khi chạy lại (chỉ đọc các tệp đã có, không cần Docker):

```sh
python3 tests/tools/make_evidence.py        # ghi lại ket-qua.txt của cả 56 test case
python3 tests/tools/make_evidence.py --check TEST/Bai-tap-01 TEST/Bai-tap-02 TEST/BT3 TEST/BT4   # mỗi TC một dòng `khớp`
```

`live.jsonl` của `E2E-01` là ngoại lệ duy nhất không tái sinh được bằng lệnh trên: nó đến từ một lần bắt
gói trực tiếp, nên nhãn thời gian và số hiệu cổng của lần chạy sau sẽ khác. Cách kiểm chứng nó nằm trong
`TEST/Bai-tap-01/E2E-01_live-vs-pcap/README.md`.

## 3. Chức năng dự kiến

| # | Task | Trạng thái | Bằng chứng / ghi chú |
|---|------|-----------|---|
| 1 | Thu thập packet | ☑ | `idps/capture/live.py` (AF_PACKET), `idps/capture/pcap.py`; live và PCAP cho cùng kết quả — `TEST/Bai-tap-01/E2E-01_live-vs-pcap/` |
| 2 | Parser TCP, UDP | ☑ | `idps/decode/tcp.py`, `udp.py` (và `ethernet.py`, `ipv4.py` bên dưới); TC-01, TC-02, TC-03 |
| 3 | Parser DNS, HTTP | ☑ | `idps/decode/http.py`, `dns.py`, thêm `smtp.py` ngoài yêu cầu; TC-04…TC-08, TC-09, TC-10, TC-13 |
| 4 | Trích xuất feature | ☑ | bài 2: `idps/process/decoder.py` (giải mã), `preprocessor.py` (kiểm tra + chuẩn hoá), `flow.py` (gom flow, thống kê packet/byte/cờ theo chiều); 14 test case trong `TEST/Bai-tap-02/`. Đặc trưng riêng của từng luật phát hiện thì bài sau thêm |
| 5 | Phát hiện theo rule (signature) | ☑ | bài 3: engine rule Snort `idps/detect/` (header, `flow`, `flags`, `dsize`, `content` + `nocase`/`offset`/`depth`/`distance`/`within`); 14 test case trong `TEST/BT3/` |
| 5b | Phát hiện port scan | ☐ | chưa làm: engine bài 3 so từng packet với rule, chưa có bộ đếm theo thời gian |
| 6 | Cảnh báo và ghi log | ☑ | bài 4: `idps/alert/` (mức độ, lọc, gộp theo cửa sổ, kho `alerts.jsonl`), `idps/report/` (thống kê); chế độ `--alerts-from`, `--query-alerts`, `--report`; 14 test case trong `TEST/BT4/` |
| 7 | Chức năng chặn (IPS) | ☐ | chưa làm (bài 3 chỉ phát hiện, không chặn); sẽ cần thêm capability `NET_ADMIN` cho cảm biến |
| 8 | Test cases | ☑ | bài 1: 14 test case trong `TEST/Bai-tap-01/` (13 TC + 1 E2E) · bài 2: 14 test case trong `TEST/Bai-tap-02/` (T01…T14) · bài 3: 14 test case trong `TEST/BT3/` (TC-01…TC-14) · bài 4: 14 test case trong `TEST/BT4/` (TC-01…TC-14) |

Packet lạ và packet hỏng cũng có bằng chứng riêng: TC-11 (`UNKNOWN` ở cả bốn tầng), TC-12 (10 loại lỗi,
0 lỗi `internal`, exit 0), và ở bài 2 là T04/T06/T14 (byte không hợp lệ UTF-8, thiếu field, event hỏng —
cả ba vẫn exit 0 và **0** lỗi của bốn tầng `decoder`/`preprocessor`/`flow`/`internal`).

Bài 2 giữ nguyên hành vi bài 1 và chỉ nối thêm ba module vào điểm gắn đã có: `idps/capture/` và
`idps/decode/` **không đổi một dòng** (có test quét mã nguồn giữ điều đó — `tests/test_layering.py`),
event lên `schema_version` = 2 với ba khoá mới `decode`, `preprocess`, `flow`.

## 4. Quy trình phát triển

- Mỗi task nhỏ, độc lập → **một commit riêng**, commit ngay khi xong.
- Mỗi test case → một commit riêng, kết quả lưu trong `TEST/`.
- Không gộp nhiều task/test case vào một commit; không sửa hay xoá lịch sử commit.
- Commit message ngắn, mô tả đúng việc đã làm: `Implement packet capture`, `Add port scan detection`,
  `Test port scan - case 01`.

## 5. Kiểm thử

Mỗi test case là một thư mục con trong `TEST/Bai-tap-01/`, `TEST/Bai-tap-02/`, `TEST/BT3/` hoặc `TEST/BT4/`, gồm mô tả kịch bản,
cách tái hiện, dữ liệu đầu vào, log/cảnh báo thu được và nhận xét kết quả. `ket-qua.txt` trong mỗi thư
mục là bản ghi kết quả đọc được ngay, không phải chạy lại mới thấy.

## 6. Sử dụng công cụ AI

Công cụ: **Claude Opus 5**. Mục đích sử dụng:

- **Viết tài liệu** — soạn và chuẩn hoá `README.md`, ghi chú thiết kế, mô tả test case.
- **Lập kế hoạch** — chia đồ án thành các task nhỏ, độc lập và sắp xếp thứ tự thực hiện.
- **Thảo luận quan điểm và ý tưởng** — so sánh các hướng thiết kế để tự chọn hướng phù hợp.
- **Hỗ trợ debug** — giải thích traceback, chỉ ra nguyên nhân khi parser đọc sai byte hoặc luật phát
  hiện báo nhầm.
- **Giải thích kiến thức nền** — cấu trúc header, TCP handshake, hành vi của các kiểu quét cổng, để
  hiểu *tại sao* code cần viết như vậy.

