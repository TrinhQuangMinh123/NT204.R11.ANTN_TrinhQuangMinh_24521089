# TC-04 — Ngưỡng severity tối thiểu

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 5.1, 5.2, 5.5 |
| Task | 6.5 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` (5 dòng viết tay), `config.json` với `min_severity=HIGH` |

## 1. Kịch bản

5 Detection Event cách nhau 1 giây từ `2026-11-15T08:00:00Z`, mỗi event một `sid` (1000001…1000005), `priority` 1, 2, 3,
4 và `null`. Bảng severity là bảng mặc định; chỉ khác `alert.min_severity=HIGH` (mặc định `LOW` = không loại gì).

Lệnh tái lập: `sh TEST/BT4/TC-04_min-severity/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Bảng mặc định: 1 → CRITICAL, 2 → HIGH, 3 → MEDIUM, 4 → LOW, `null` → `default_severity` MEDIUM. Thứ hạng
LOW < MEDIUM < HIGH < CRITICAL; event có severity thấp hơn HIGH bị loại (5.2), HIGH được giữ (5.1: ngưỡng là "từ HIGH trở
lên"). Event 3 (MEDIUM), 4 (LOW), 5 (MEDIUM) bị loại; event 1 và 2 được nhận.

- `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'HIGH', 1)]` (id cấp cho alert tạo ra, event bị
  loại không tiêu thụ id).
- `alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=3 alert_errors=0 alert_accepted=2 alerts_created=2 alerts_stored=2 alert_write_errors=0`, `exit=0`.
- Hai dòng ngắn `[A000001] CRITICAL …` và `[A000002] HIGH …`; không dòng nào cho sid 1000003, 1000004, 1000005.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `alert_below_severity=2` và có alert `A000003` `MEDIUM` → ngưỡng so sai hướng hoặc event `null` được tha (không tính
  severity mặc định).
- `alert_below_severity=3` nhưng không có alert `HIGH` (`A000001` là CRITICAL duy nhất) → so `>` thay vì `>=`, loại luôn
  mức đúng bằng ngưỡng.
- `alert_below_severity=0` → `min_severity` của `config.json` không được áp dụng.

## 3. Thực tế

`ALERTS` = `[('A000001', 1000001, 'CRITICAL', 1), ('A000002', 1000002, 'HIGH', 1)]`, đúng mục 2. Hai dòng ngắn là CRITICAL
và HIGH, không có dòng cho sid 1000003–1000005. Hai dòng cuối `run.log`:

```
alert_in=5 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=3 alert_errors=0 alert_accepted=2 alerts_created=2 alerts_stored=2 alert_write_errors=0
exit=0
```

## 4. Nhận xét

- Ngưỡng là "từ `min_severity` trở lên": HIGH nằm đúng ngưỡng nên được giữ, MEDIUM và LOW bị loại (5.1, 5.2).
- Event `null` priority tính theo `default_severity` (MEDIUM) rồi mới so ngưỡng, nên cũng bị loại và vào
  `alert_below_severity`; mỗi event bị loại chỉ vào đúng một bộ đếm (5.5): `5 = 3 + 2`.
