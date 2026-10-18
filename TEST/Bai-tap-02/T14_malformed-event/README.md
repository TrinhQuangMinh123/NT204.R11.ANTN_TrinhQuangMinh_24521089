# T14 — Event malformed

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | REQ-26.4/26.5 (field bắt buộc sai kiểu → `invalid`, nêu tên field và kiểu thực tế), REQ-28.5 + REQ-30.7 (thiếu 5-tuple → `flow_id` = `null`, không ngoại lệ), REQ-37.1 (không để ngoại lệ lọt ra), REQ-38.6 (dữ liệu vào là PCAP), REQ-38.7 (ca sai kiểu kiểm bằng test gọi module), Phụ lục G.1/G.2, Phụ lục K T14 |
| Task | T7.4 · Phase 7 (bài 2) |
| Ngày ghi | 2026-10-13 |
| Input | PCAP **dựng tay**: `ipv4-truncated-header` (dùng lại packet 1 của TC-12) + một `GET /` hợp lệ |
| Kết quả | 2 packet, `processed=2 malformed=1`, 1 flow, 0 lỗi `internal`, exit 0 |
| `md5sum input.pcap` | `5c5aad2a0dbc751c6b22532151b58c50` |
| `sha256 input.pcap` | `b17c2456f21241f8271869389c16ff797d2ec2d177949b0bdea4233c8e98bc59` |

## 1. Hai hình dạng, hai cách kiểm

T14 là ca "event hỏng", mà "hỏng" ở đây có **hai** hình dạng khác nhau về bản chất, và Phụ lục G xử
lý chúng khác nhau:

| Hình dạng | Field thiếu/sai | Luật | Kết quả |
|---|---|---|---|
| (a) packet có header hỏng | `transport_proto`, `src_port`, `dst_port` (nhóm **G.2**) | REQ-28.5, REQ-30.7 | **không** `invalid` — event vẫn xuống tracker, `flow_id` = `null` |
| (b) bản ghi sai kiểu dữ liệu | `src_port` là chuỗi, `timestamp` là số (nhóm **G.1**/G.4) | REQ-26.4, REQ-26.5 | `invalid` — **không** xuống tracker, nêu tên field + kiểu thực tế |

Vì sao G.2 thiếu mà **không** phải `invalid`: một packet không đọc được transport vẫn là bằng chứng
có traffic giữa hai IP. Gán `invalid` rồi chặn nó lại là xoá mất bằng chứng đó, trong khi đúng thứ
cần làm chỉ là "không gom nó vào flow nào" (`flow_id` = `null`). Đây là lý do Phụ lục G tách G.1 và
G.2 thành hai nhóm thay vì một danh sách "field bắt buộc" duy nhất.

**Vì sao hai hình dạng phải kiểm bằng hai cách (REQ-38.7).** Hình dạng (a) sinh được từ PCAP: cắt
header IPv4 là đủ. Hình dạng (b) **không** sinh được từ bất kỳ PCAP nào — bài 1 đọc port bằng
`struct.unpack` nên port luôn là `int`, và `timestamp` do `format_timestamp` sinh nên luôn là `str`.
Muốn có `src_port` = `"80"` thì phải dựng bản ghi trong Python. Vì vậy:

- (a) → PCAP, bằng chứng là bốn tệp trong thư mục này.
- (b) → `tests/test_preprocessor.py`, chạy bằng `-k wrong_type` (§5).

## 2. Lệnh tái hiện

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/Bai-tap-02/T14_malformed-event
docker compose run --rm idps-offline python main.py --pcap $TC/input.pcap \
    -o $TC/output.jsonl --flow-output $TC/flows.jsonl > /tmp/raw.log 2>&1
code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log
echo "exit=$code" >> $TC/run.log
```

Sinh lại `input.pcap` (tất định — `sha256` ở bảng trên):

```sh
python tests/tools/make_t14_pcap.py
```

Script dựng lại packet 1 từ **cùng** bộ ghép header của bài 1 (`make_bad_pcaps.py`), nên nó giống
packet 1 của `TEST/Bai-tap-01/TC-12_malformed-packet/input.pcap` **từng byte**:

```sh
python3 -c "
import struct
def first(p):
    b = open(p, 'rb').read()
    n, = struct.unpack_from('<I', b, 32)
    return b[40:40 + n]
print(first('TEST/Bai-tap-01/TC-12_malformed-packet/input.pcap')
      == first('TEST/Bai-tap-02/T14_malformed-event/input.pcap'))
"
```

```
True
```

Không dùng `editcap -r … 1-1` để cắt packet ra: `editcap` ghi **pcapng** và nhúng chuỗi phiên bản của
chính nó vào tệp, nên (a) bài 1 chỉ đọc PCAP cổ điển (Phụ lục D) và (b) `md5sum` đổi theo phiên bản
`editcap` của từng máy — bằng chứng không còn tái lập được.

**Vì sao PCAP có packet thứ hai hợp lệ.** REQ-26.4 đòi "ghi lý do rồi **tiếp tục với event kế tiếp**".
Một PCAP chỉ có packet hỏng không chứng minh được nửa sau của câu đó — không có event kế tiếp nào để
xem. Packet 2 là `GET / HTTP/1.1` đủ ba tầng: nó nhận `flow_id` = 1 thì chuỗi xử lý đã không bị
packet 1 làm hỏng trạng thái.

## 3. Kết quả mong đợi

Điều kiện dừng T7.4: exit `0`; chạy lại khớp **từng byte**; event của packet hỏng **vẫn có mặt** trong
`output.jsonl` kèm lý do nêu tên field, `flow.flow_id` = `null`; `-k wrong_type` → `passed`; số lỗi
`layer` = `internal` bằng `0`.

Nhánh hỏng hay gặp:

- exit code ≠ 0, hoặc `output.jsonl` chỉ có **một** dòng → một ngoại lệ đã lọt ra khỏi module và làm
  dừng lần chạy (REQ-37.1).
- `output.jsonl` có 2 dòng nhưng dòng 1 không có lý do nào → packet bị bỏ **im lặng**; đọc bằng chứng
  không biết vì sao nó không thuộc flow nào (REQ-29.3).
- `flow.flow_id` của dòng 1 là một **số** → tracker đã dựng khoá từ `None`, tức là có một flow mang
  khoá `(None, None, None)` gom mọi packet hỏng vào chung một ô.
- `preprocess.status` của dòng 1 là `invalid` → đang áp luật G.1 cho một field thuộc nhóm G.2; event
  bị chặn và `flows.jsonl`/thống kê mất dấu packet đó (xem §6).
- `decode_errors`/`preprocess_errors`/`flow_errors` ≠ 0 → lỗi **dự kiến** đang được xử lý bằng cách
  ném ngoại lệ rồi để lưới `except` của `ProcessingChain` bắt. Ba con số này phải là `0`: chúng đếm
  bug của chính mình, không đếm dữ liệu hỏng (NFR-10).

## 4. Kết quả thực tế — hình dạng (a), từ PCAP

```
$ cat run.log
config={"max_active_flows":10000,...,"missing_data_policy":"mark",...}
processed=2 unknown=0 malformed=1
flows_created=1 flows_closed=1 close.end_of_run=1 decode_errors=0 preprocess_errors=0 flow_errors=0
exit=0
```

Packet 1 — `ipv4-truncated-header`:

| Khoá | Giá trị |
|---|---|
| `status` | `malformed` |
| `errors` | `[{"layer": "ipv4", "reason": "ipv4 header needs 20 bytes, got 12"}]` |
| `transport_proto`, `src_port`, `dst_port` | `null`, `null`, `null` |
| `decode.status` | `not_applicable` |
| `preprocess.status` / `.action` | `partial` / `marked` |
| `preprocess.reasons` | `["upstream_status=malformed"]` |
| `flow.flow_id` / `.direction` / `.state` | `null` / `null` / `null` |
| `flow.reasons` | `["no_five_tuple: transport_proto=None"]` |

Packet 2 — `GET / HTTP/1.1`:

| Khoá | Giá trị |
|---|---|
| `status` / `errors` | `ok` / `[]` |
| `preprocess.status` / `.action` / `.reasons` | `valid` / `forwarded` / `[]` |
| `flow.flow_id` / `.direction` / `.state` | `1` / `forward` / `ESTABLISHED` |

`flows.jsonl` có **một** dòng (`flow_id` = 1, `packet_count` = 1, `midstream` = `true` — packet đầu
nó thấy là `PSH+ACK`, không phải SYN). Packet 1 không góp vào flow nào, nhưng **vẫn có một dòng**
trong `output.jsonl`: `1 + 1 = 2` = `processed`, và `1` = tổng `packet_count` của `flows.jsonl`. Hai
con số lệch nhau đúng bằng số packet không có 5-tuple — đó là cách đối chiếu nhanh.

Số lỗi `layer` = `internal`:

```sh
python3 -c "
import json
print(sum(len([x for x in json.loads(l)['errors'] if x['layer'] == 'internal'])
          for l in open('TEST/Bai-tap-02/T14_malformed-event/output.jsonl')))
"
```

```
0
```

## 5. Kết quả thực tế — hình dạng (b), gọi trực tiếp ba module

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
docker compose run --rm idps-offline python -m pytest tests/test_preprocessor.py -q -k wrong_type
```

```
.....                                                                    [100%]
5 passed, 28 deselected in 0.06s
```

Bộ chọn `-k wrong_type` lấy năm test: một ca `src_port` = `"80"` có từ T2.1, và bốn test thêm ở
T7.4 chạy **bảy** bản ghi sai kiểu qua `ProcessingChain([Decoder, Preprocessor, FlowTracker])`:

| Ca | Giá trị đặt sai | Nhóm | Lý do mong đợi chứa |
|---|---|---|---|
| `src_port_str` | `src_port` = `"80"` | G.2 nhưng **sai kiểu** | `src_port`, `type str` |
| `dst_port_str` | `dst_port` = `"443"` | G.2 nhưng **sai kiểu** | `dst_port`, `type str` |
| `timestamp_int` | `timestamp` = `1790486523` | G.1 | `timestamp`, `type int` |
| `timestamp_float` | `timestamp` = `1790486523.5` | G.1 | `timestamp`, `type float` |
| `packet_id_str` | `packet_id` = `"7"` | G.1 | `packet_id`, `type str` |
| `schema_version_str` | `schema_version` = `"2"` | G.1 | `schema_version`, `type str` |
| `status_int` | `status` = `0` | G.1 | `status`, `type int` |

Bốn điều mỗi ca phải thoả:

1. `preprocess.status` = `invalid`, `reasons` nêu **tên field** và **kiểu thực tế** (REQ-26.5).
2. `flow.flow_id`, `.direction`, `.state` còn `null` — tracker **không** chạy. Nếu nó chạy thì
   `flow_id` thành `1`, và đó là bằng chứng cổng chặn của Preprocessor đã hở.
3. `chain.error_counts` rỗng và event không có lỗi `layer` = `internal` — lỗi dự kiến là **dữ liệu**,
   không phải ngoại lệ (NFR-10).
4. `json.dumps(event)` chạy được, không chứa `\n`, và đọc lại vẫn thấy `invalid` (REQ-28.3: bản ghi
   bị chặn vẫn ghi ra được, không mất im lặng).

**Hai ca `src_port`/`dst_port` sai kiểu cho ra `invalid` dù port thuộc nhóm G.2.** Không mâu thuẫn
với §1: G.2 nói port **thiếu** (`null`) thì không `invalid`; G.4 nói port **có mặt** thì phải là số
nguyên trong `[0, 65535]`. `"80"` là có mặt và sai, nên nó rơi vào REQ-26.4, không rơi vào REQ-30.7.
Ranh giới là "thiếu" vs "có mà sai", không phải tên field.

## 6. Nhận xét

- **`partial` + `flow_id` = `null` là kết quả **đúng** cho packet 1, không phải `invalid`** (Phụ lục
  G.2 ghi thẳng: "thiếu → `flow_id` = `null`, REQ-30.7 — **không phải** `invalid`"). Kế hoạch T7.4
  trong `docs/task2/tasks.md` viết điều kiện dừng là `preprocess.status` = `invalid`, đó là chỗ kế
  hoạch nói gộp hai hình dạng (a) và (b); `invalid` thuộc hình dạng (b) ở §5. Đã sửa lại điều kiện
  dừng trong `tasks.md` theo G.2 (ghi chú ngày 2026-10-13).
- **Lý do của Preprocessor và lý do của FlowTracker nói hai chuyện khác nhau.**
  `upstream_status=malformed` là "bài 1 đã đánh dấu packet này không đọc trọn" (REQ-26.3);
  `no_five_tuple: transport_proto=None` là "tôi không có đủ khoá để gom flow" (REQ-30.7, REQ-29.4 đòi
  nêu tên field). Giữ cả hai vì chúng dẫn tới hai chỗ sửa khác nhau — một là parser bài 1, một là
  khoá flow.
- **`missing_data_policy` = `mark` quyết định packet 1 có xuống tracker hay không.** Với `mark`
  (mặc định) event được giữ và `action` = `marked`; với `skip` thì `action` = `skipped`, event
  **vẫn** ra `output.jsonl` nhưng không xuống tracker (REQ-28.2 vs 28.3). Hai chính sách khác nhau ở
  chỗ *có gom vào flow không*, không ở chỗ *có ghi ra không* — "bỏ qua" không bao giờ có nghĩa là
  "biến mất".
- **Packet 1 không làm `flow_id` của packet 2 nhảy số.** `flow_id` cấp khi **tạo flow**, mà packet 1
  không tạo flow nào, nên packet 2 nhận số `1`. Nếu cấp số theo thứ tự event thì packet 2 thành `2`
  và mọi `flow_id` trong output lệch đúng bằng số packet hỏng — một nhánh sai lặng lẽ, chỉ hiện ra
  khi đối chiếu `flows_created` với `flow_id` lớn nhất.
- **Test ở §5 chạy cả ba module, không chỉ Preprocessor.** Gọi riêng Preprocessor chứng minh được
  "chấm `invalid` và trả `False`", nhưng không chứng minh được "tracker **không** chạy". Hai mệnh đề
  đó chỉ trùng nhau khi `ProcessingChain` thật sự dừng chuỗi ở stage trả `False` (I-11) — mà đó là
  thứ cổng chặn dựa vào, nên phải kiểm cùng nhau.
