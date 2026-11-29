# TC-10 — Truy vấn kho theo thời gian, SID và IP nguồn

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 8.1, 8.2, 8.3, 8.4 |
| Task | 7.5 (bài 4) |
| Chế độ | `--alerts-from`, rồi ba lần `--query-alerts` |
| Đầu vào | `detections.jsonl` (8 dòng viết tay), `config.json` mặc định (chỉ đặt `storage_path`) |

## 1. Kịch bản

Tám event khác khoá (mỗi event một `dst_ip` 198.51.100.1…8) ngày 2026-11-15, tạo `A000001`…`A000008` theo thứ tự.
Gọi S = 1000001, I = 192.0.2.1:

| alert | first_seen | sid | src_ip | Ý đồ |
|---|---|---|---|---|
| A000001 | 07:30:00.000000 | S | I | trước kỳ |
| A000002 | 07:59:59.999999 | S | 192.0.2.2 | 1 µs trước biên dưới |
| A000003 | 08:00:00.000000 | S | I | đúng biên dưới |
| A000004 | 08:20:00.000000 | 1000002 | I | trong kỳ, khác SID |
| A000005 | 08:40:00.000000 | S | 192.0.2.3 | trong kỳ, khác IP |
| A000006 | 09:00:00.000000 | S | I | đúng biên trên |
| A000007 | 09:00:00.000001 | S | 192.0.2.4 | 1 µs sau biên trên |
| A000008 | 09:30:00.000000 | 1000002 | I | sau kỳ |

Sau `--alerts-from` có ba truy vấn, đều với `--from 2026-11-15T08:00` (UTC) và `--to 2026-11-15T09:00` (trừ truy vấn 3):
(1) `--sid 1000001` → `query-sid.jsonl`; (2) `--src-ip 192.0.2.1` → `query-src.jsonl`; (3) `--from 2030-01-01` → `query-empty.jsonl`.

Lệnh tái lập: `sh TEST/BT4/TC-10_query-filter/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Vị từ thời gian là `from ≤ first_seen ≤ to`, hai đầu đóng (8.1); các tiêu chí khác ghép bằng AND (8.2). Trong kỳ
[08:00:00, 09:00:00] có A000003, A000004, A000005, A000006 (A000002 trước biên 1 µs, A000007 sau biên 1 µs bị loại).

- Truy vấn 1 (thêm sid = S): trong 4 alert trên, bỏ A000004 (sid 1000002) → `query-sid.jsonl` = `A000003`, `A000005`, `A000006`.
- Truy vấn 2 (thêm src = I): bỏ A000005 (src 192.0.2.3) → `query-src.jsonl` = `A000003`, `A000004`, `A000006`.
- Truy vấn 3: không alert nào có `first_seen ≥ 2030-01-01` → `query-empty.jsonl` 0 byte, exit 0 (8.3).
- Mỗi tệp sắp theo `alert_id` tăng dần (8.4). Bản ghi giống từng byte dòng tương ứng trong `alerts.jsonl`.
- Chạy `--alerts-from` in `alert_in=8 ... alert_accepted=8 alerts_created=8 alerts_stored=8`; các truy vấn không in gì ngoài `exit=0`; `exit=0` cả 4 lần.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Thiếu `A000003` (hoặc `A000006`) trong `query-sid.jsonl` → biên dưới (hoặc trên) bị loại, so `<` thay vì `≤` (8.1).
- Có thêm `A000002` hoặc `A000007` → so sai độ chính xác thời gian (cắt về giây) làm 1 µs lọt qua biên.
- `query-sid.jsonl` có `A000004` hoặc `query-src.jsonl` có `A000005` → tiêu chí sid/src bị bỏ qua hoặc ghép OR thay vì AND (8.2).
- `query-empty.jsonl` có nội dung hoặc exit khác 0 → truy vấn rỗng bị coi là lỗi (8.3).

## 3. Thực tế

`alert_id` theo từng tệp: `query-sid.jsonl` = `['A000003', 'A000005', 'A000006']`, `query-src.jsonl` =
`['A000003', 'A000004', 'A000006']`, `query-empty.jsonl` = 0 byte; cả bốn lần chạy `exit=0`. Đúng mục 2, gồm cả hai alert
đúng biên (A000003 và A000006) và loại hai alert lệch 1 µs.

## 4. Nhận xét

- Biên đóng hai đầu và so ở độ chính xác micro giây là chỗ dễ sai nhất; hai alert lệch 1 µs (A000002, A000007) là phép thử.
- Truy vấn không khớp là kết quả hợp lệ (tệp rỗng, exit 0), không phải lỗi.
