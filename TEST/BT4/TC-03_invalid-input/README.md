# TC-03 — Đầu vào hỏng: từ chối từng dòng, không dừng chương trình

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 2.2, 2.3, 2.5, 2.6, 2.8, 3.5 |
| Task | 6.4 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` 9 dòng viết tay (dòng 9 là hai byte `\xff\xfe`, thêm bằng `printf '\377\376\n'`) |

## 1. Kịch bản

| Dòng | Nội dung | Ý đồ |
|---|---|---|
| 1 | event đủ 15 khoá, sid 1000001, priority 1 | hợp lệ |
| 2 | `this is not json` | không phải JSON |
| 3 | `[1,2]` | JSON nhưng không phải object |
| 4 | event bỏ khoá `sid` | thiếu trường bắt buộc |
| 5 | `timestamp` = `"not-a-time"` | timestamp hỏng |
| 6 | `schema_version` = 2 | phiên bản lạ |
| 7 | event sid 1000002, priority 2, bỏ khoá `msg` | trường tuỳ chọn vắng |
| 8 | event sid 1000003, priority 3, `src_port` = `"x"` | trường tuỳ chọn sai kiểu |
| 9 | hai byte `\xff\xfe` | không giải mã được UTF-8 |

Lệnh tái lập: `sh TEST/BT4/TC-03_invalid-input/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Dòng hỏng ở trường bắt buộc, hỏng JSON hay sai `schema_version` bị từ chối (6 dòng: 2, 3, 4, 5, 6, 9); dòng thiếu/sai
kiểu ở trường tuỳ chọn vẫn được nhận nhưng đánh dấu `partial` (dòng 7, 8). Các dòng hỏng không chặn dòng sau (2.8).

- stderr, đúng 6 dòng, theo thứ tự dòng đầu vào:
  `alert reject: line=2: not a JSON object`, `line=3: not a JSON object`, `line=4: missing field: sid`,
  `line=5: invalid timestamp: 'not-a-time'`, `line=6: unsupported schema_version: 2`, `line=9: not a JSON object`
  (dòng 9 không giải mã được UTF-8 → cùng lý do với dòng rác, không vá bằng `U+FFFD`).
- 3 alert, theo thứ tự đến, severity theo bảng mặc định:
  `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'HIGH', 1), ('A000003', 1000003, 'MEDIUM', 1)]`.
- 2 alert `partial`: `A000002` có `status` `partial`, `issues` = `["missing:msg"]`, `message` = `null`; `A000003` có
  `status` `partial`, `issues` = `["invalid:src_port"]`, `src_port` = `null`. `A000001` `complete`, `issues` `[]`.
- `alert_in=9 alert_rejected=6 alert_partial=2 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=3 alerts_created=3 alerts_stored=3 alert_write_errors=0`.
- `exit=0` (hết đầu vào mà vẫn có dòng hỏng thì không phải lỗi, 2.8).

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- Chương trình dừng ở dòng 2 hoặc có `Traceback` → một dòng hỏng làm sập cả lượt, `exit=1` thay vì `exit=0`.
- `alert_rejected=5` và có alert của dòng 9 với `message` chứa `�` → byte rác bị thay ký tự thay thế thay vì từ chối.
- `alert_rejected=4` và `alert_partial=0` → `msg` vắng / `src_port` sai kiểu bị từ chối như trường bắt buộc.

## 3. Thực tế

Sáu dòng `alert reject:` đúng chữ và đúng thứ tự mục 2 (`line=2, 3, 4, 5, 6, 9`), nằm trước ba dòng ngắn vì alert chỉ
được lưu lúc kết thúc. `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'HIGH', 1), ('A000003', 1000003, 'MEDIUM', 1)]`.
`status`/`issues`: `A000001` `complete`/`[]`, `A000002` `partial`/`["missing:msg"]` (`message` `null`), `A000003`
`partial`/`["invalid:src_port"]` (`src_port` `null`). Hai dòng cuối `run.log`:

```
alert_in=9 alert_rejected=6 alert_partial=2 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=3 alerts_created=3 alerts_stored=3 alert_write_errors=0
exit=0
```

## 4. Nhận xét

- Phân biệt hai loại lỗi: trường bắt buộc / cấu trúc hỏng → từ chối nguyên dòng; trường tuỳ chọn hỏng → vẫn tạo alert
  nhưng ghi lý do vào `issues` để người đọc kho biết alert thiếu gì (2.3).
- Dòng 9 (`\xff\xfe`) được từ chối cùng lý do `not a JSON object` với dòng rác: đầu vào đọc ở dạng byte và giải mã
  nghiêm ngặt, nên không có alert mang ký tự `U+FFFD`. Trong `ket-qua.txt` dòng này hiện là chữ `\xff\xfe`.
- Số `alert_rejected` + `alert_accepted` = 9 = `alert_in`: mỗi dòng đầu vào rơi vào đúng một bộ đếm.
