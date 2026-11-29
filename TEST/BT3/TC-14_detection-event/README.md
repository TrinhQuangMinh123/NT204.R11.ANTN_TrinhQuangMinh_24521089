# TC-14 — Detection Event đầy đủ trường

| Mục | Giá trị |
|---|---|
| Dòng đề §7 | #14 "Detection Event" → "Có đủ sid/msg/flow/5-tuple/protocol/match info." |
| Yêu cầu kiểm chứng | 14.1, 14.4, 14.5, 14.6, 14.11 |
| Task | 10.5 (bài 3) |
| Chế độ | `--pcap` + `--detection-output` |
| Đầu vào | `input.pcap` (hàm `tc14` của `make_bt3_pcaps.py`), `local.rules` (2 rule) |

## 1. Kịch bản

PCAP 8 gói (`tcp_session`): SYN, SYN-ACK, ACK, request `GET /../../etc/passwd HTTP/1.1\r\nHost: victim\r\n\r\n`,
response `HTTP/1.1 404 Not Found`, FIN-ACK ×2, ACK; `10.10.0.10:40000 ↔ 10.20.0.10:80`. Trong request, `../` đầu tiên ở
byte 5–7 (`GET /` = 0–4).

| sid | Rule |
|---|---|
| 1000001 | `alert tcp any any -> any 80 (msg:"Directory traversal detected"; flow:to_server,established; content:"../"; classtype:web-application-attack; priority:1; sid:1000001; rev:1;)` |
| 1000002 | `alert tcp any any -> any any (flags:S; dsize:0; sid:1000002;)` — cố ý không có `msg`, `rev`, `priority`, `classtype` |

## 2. Tạo PCAP và lệnh tái hiện

```sh
python3 tests/tools/make_bt3_pcaps.py TC-14
```

`input.pcap`: 8 gói, 658 byte, sha256 `6e1430ad51d1976d1ea7fcfd99ce2532b94fd17c1705322c755994d36e0e9a69`.

`RUN3`:

```sh
export HOST_UID=$(id -u) HOST_GID=$(id -g)
TC=TEST/BT3/TC-14_detection-event
docker compose run --rm -T idps-offline sh -c "python main.py --pcap $TC/input.pcap -o $TC/output.jsonl --flow-output $TC/flows.jsonl --detection-output $TC/detections.jsonl --set rules.files=$TC/local.rules 2>&1" > /tmp/raw.log 2>&1; code=$?
grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; echo "exit=$code" >> $TC/run.log
python3 tests/tools/make_evidence.py $TC
```

## 3. Kết quả mong đợi (tính tay trước khi chạy)

Chọn gói khớp. Sid 1000001 (`-> any 80`, `to_server,established`, có `../`): gói forward có payload là gói 4; gói 1
(HANDSHAKE) và 8 (CLOSED) không `established`; gói 3, 6 qua flow nhưng payload rỗng; gói 2, 5, 7 sai chiều → loại ở header.
Sid 1000002 (`flags:S; dsize:0`): gói 1 (gói 2 là SYN+ACK nên `flags:S` đúng-bằng loại).

- `detections.jsonl` 2 dòng theo thứ tự gói: dòng 1 = sid 1000002 (gói 1), dòng 2 = sid 1000001 (gói 4).
- `SIDS` = `[(1000001, 1), (1000002, 1)]`.
- Bộ đếm: `detect_events=8 candidates=16 header_rejects=3 content_checks=3 matches=2 detect_errors=0`
  (8 gói × 2 rule = 16; 1000001 loại 3 gói ngược chiều ở header; content chỉ chạy cho 1000001 ở gói 3, 4, 6).
- Dòng sid 1000001 (gói 4, `timestamp` bằng `timestamp` của event `packet_id` 4 trong `output.jsonl`, `flow_id` bằng
  `flow_id` trong `flows.jsonl`):

```json
{"schema_version":1,"timestamp":"2026-09-28T00:00:00.003000Z","packet_id":4,"sid":1000001,"rev":1,
 "msg":"Directory traversal detected","priority":1,"classtype":"web-application-attack",
 "src_ip":"10.10.0.10","src_port":40000,"dst_ip":"10.20.0.10","dst_port":80,
 "protocol":"TCP","application_protocol":"HTTP","flow_id":1,
 "match":{"contents":[{"pattern":"../","data":"../","offset":5,"end":8,"nocase":false}],
          "options":[{"name":"flow","rule":"to_server,established","event":{"direction":"forward","state":"ESTABLISHED"}}]}}
```

- Dòng sid 1000002 (gói 1): `rev`, `msg`, `priority`, `classtype` = `null`; `application_protocol` = `null` (gói SYN không có
  payload nên chưa có giao thức ứng dụng); `match.contents` = `[]`; `match.options` =
  `[{"name":"flags","rule":"S","event":["SYN"]},{"name":"dsize","rule":"0","event":0}]`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Dòng 1000001 thiếu một khoá hoặc đếm khoá ≠ 16, hoặc `flow_id` là chuỗi `"F1"` → Generator lệch design (ADR-37).
- `msg`/`rev` của 1000002 là chuỗi rỗng hoặc `0` thay vì `null` → Generator tự điền giá trị mặc định (14.6).
- `timestamp` của dòng detection khác `timestamp` của event cùng `packet_id` (ví dụ giờ máy) → vi phạm 14.11.

## 4. Kết quả thực tế

`run.log` (dòng engine):

```
detect_events=8 detect_skipped=0 candidates=16 header_rejects=3 content_checks=3 matches=2 detect_errors=0
exit=0
```

`SIDS $TC/detections.jsonl` → `[(1000001, 1), (1000002, 1)]`. Thứ tự dòng: sid 1000002 (`packet_id` 1) rồi sid 1000001
(`packet_id` 4). Hai dòng đúng từng ký tự với bản tính tay ở mục 3. Dòng sid 1000001 nguyên văn:

```
{"schema_version":1,"timestamp":"2026-09-28T00:00:00.003000Z","packet_id":4,"sid":1000001,"rev":1,"msg":"Directory traversal detected","priority":1,"classtype":"web-application-attack","src_ip":"10.10.0.10","src_port":40000,"dst_ip":"10.20.0.10","dst_port":80,"protocol":"TCP","application_protocol":"HTTP","flow_id":1,"match":{"contents":[{"pattern":"../","data":"../","offset":5,"end":8,"nocase":false}],"options":[{"name":"flow","rule":"to_server,established","event":{"direction":"forward","state":"ESTABLISHED"}}]}}
```

Dòng sid 1000002 nguyên văn:

```
{"schema_version":1,"timestamp":"2026-09-28T00:00:00.000000Z","packet_id":1,"sid":1000002,"rev":null,"msg":null,"priority":null,"classtype":null,"src_ip":"10.10.0.10","src_port":40000,"dst_ip":"10.20.0.10","dst_port":80,"protocol":"TCP","application_protocol":null,"flow_id":1,"match":{"contents":[],"options":[{"name":"flags","rule":"S","event":["SYN"]},{"name":"dsize","rule":"0","event":0}]}}
```

Kiểm bằng script (đọc `detections.jsonl`, `output.jsonl`, `flows.jsonl` cùng thư mục): cả hai dòng có đúng 16 khoá theo
thứ tự `schema_version, timestamp, packet_id, sid, rev, msg, priority, classtype, src_ip, src_port, dst_ip, dst_port,
protocol, application_protocol, flow_id, match`; `flow_id` kiểu `int` và bằng `flow_id` của `flows.jsonl`; `timestamp`
của mỗi dòng bằng `timestamp` của event cùng `packet_id` trong `output.jsonl` (gói 1: `…00.000000Z`, gói 4: `…00.003000Z`).

### So từng khoá với đề §5 (bảng "Field tối thiểu" và §4.6)

| Đề §5 / §4.6 | Ví dụ của đề | Khoá trong event của bài (dòng sid 1000001) | Giá trị thật | Kết luận |
|---|---|---|---|---|
| timestamp (§4.6) | — | `timestamp` | `2026-09-28T00:00:00.003000Z` (của event gói 4) | đủ |
| sid / rev | `100001 / 1` | `sid`, `rev` | `1000001`, `1` | đủ, hai khoá riêng; sid khác ví dụ vì sid tự đặt ≥ 1000001 |
| msg / priority | `Directory traversal detected / 1` | `msg`, `priority` | `"Directory traversal detected"`, `1` | đủ, khớp ví dụ |
| classtype (§4.6, nếu có) | — | `classtype` | `"web-application-attack"` | đủ; rule không có thì `null` (dòng sid 1000002) |
| 5-tuple + protocol | `10.0.0.5:52133 → 192.168.1.20:80 / TCP` | `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` | `10.10.0.10`, `40000`, `10.20.0.10`, `80`, `"TCP"` | đủ; đề viết một chuỗi, bài tách thành năm khoá; `protocol` là `TCP` như ví dụ |
| application_protocol | `HTTP` | `application_protocol` | `"HTTP"` | đủ, khớp ví dụ |
| flow_id | `F123` | `flow_id` | `1` (số nguyên, bằng `flow_id` trong `flows.jsonl`) | đủ về nghĩa, **khác dạng**: đề ghi chuỗi `F123`, bài dùng số nguyên (ADR-37, `F123` là minh hoạ) |
| matched information | `content="../"` hoặc field tương ứng | `match.contents[0]` và `match.options` | `pattern` `../`, `data` `../`, `offset` 5, `end` 8; option `flow` `to_server,established` ↔ `forward/ESTABLISHED` | đủ, có thêm vị trí và giá trị của event |

Khoá thêm ngoài đề: `schema_version` (phiên bản riêng của Detection Event) và `packet_id` (nối về `output.jsonl`) — đề
chỉ nêu "tối thiểu" nên thêm khoá không vi phạm.

## 5. Nhận xét

- Mọi field tối thiểu của đề §5 đều có mặt ở cả hai dòng; chỗ duy nhất khác ví dụ về dạng là `flow_id` (số nguyên thay
  vì `F123`), đã ghi ở bảng trên.
- Rule thiếu `msg`/`rev`/`priority`/`classtype` thì khoá vẫn có, giá trị `null` (14.6), nên mọi dòng đều đủ 16 khoá.
- `application_protocol` của gói SYN (gói 1) là `null` còn của gói 4 là `HTTP`: giá trị lấy từ event của chính gói gây
  khớp; SYN chưa có payload nên chưa có giao thức ứng dụng. `flow_id` thì vẫn có vì gói SYN thuộc flow.
- `match.options` giữ thứ tự khai báo trong rule (`flags` rồi `dsize`) và ghi cả giá trị thô của rule lẫn giá trị của event.
