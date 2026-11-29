# TC-08 — Biên cửa sổ gom nhóm và timestamp không đơn điệu

| Mục | Giá trị |
|---|---|
| Yêu cầu kiểm chứng | 6.4, 6.5 |
| Task | 7.3 (bài 4) |
| Chế độ | `--alerts-from` |
| Đầu vào | `detections.jsonl` (4 dòng viết tay), `config.json` với `aggregation_window=60` |

## 1. Kịch bản

Bốn event cùng khoá `(1000001, 192.0.2.1, 198.51.100.1)`, `priority=1`, W = 60 giây, `t0` = `2026-11-15T08:00:00Z`.
Thứ tự đến:

| # | timestamp | Ý đồ |
|---|---|---|
| 1 | t0 | mở cửa sổ |
| 2 | t0 + 59.999999 | 1 µs trước biên |
| 3 | t0 + 60 | đúng biên |
| 4 | t0 + 30 | lùi: timestamp nhỏ hơn event 3 (rủi ro R22, timestamp PCAP không đơn điệu) |

Lệnh tái lập: `sh TEST/BT4/TC-08_window-boundary/run.sh`.

## 2. Mong đợi (tính tay trước khi chạy)

Luật: alert mở nhận event khi `first_seen ≤ t < first_seen + W`; alert đóng khi `first_seen + W ≤ watermark` (6.5).

1. Event 1: mở `A000001`, `first_seen = t0`.
2. Event 2: `t0+59.999999 < t0+60` → gom, `count=2`, `last_seen = t0+59.999999`.
3. Event 3: watermark = `t0+60` ≥ `t0 + W` → đóng `A000001` (count 2) trước khi xét; `t0+60` không còn alert mở → mở `A000002`, `first_seen = t0+60`.
4. Event 4 (R22): watermark vẫn `t0+60`; `t0+30 < first_seen(A000002) = t0+60` nên không thuộc cửa sổ của nó → đóng `A000002` (count 1), mở `A000003` với `first_seen = t0+30` (6.4). Luật này xác định theo dữ liệu, không phụ thuộc may rủi: timestamp lùi không bao giờ làm `count` hay `first_seen` của alert cũ bị sửa.

- `ALERTS` = `[('A000001', 1000001, 'CRITICAL', 2), ('A000002', 1000001, 'CRITICAL', 1), ('A000003', 1000001, 'CRITICAL', 1)]`, thứ tự lưu = thứ tự đóng.
- `A000001`: `first_seen=...08:00:00.000000Z`, `last_seen=...08:00:59.999999Z`; `A000002`: `08:01:00.000000Z`; `A000003`: `first_seen = last_seen = 2026-11-15T08:00:30.000000Z`.
- `alert_in=4 ... alert_accepted=4 alerts_created=3 alerts_stored=3 alert_write_errors=0`, `exit=0`.

Nhánh hỏng hay gặp, phân biệt được trên màn hình:

- `alerts_created=1`, `count=4` → biên đóng (`t ≤ first_seen + W`) hoặc không đóng theo watermark: event 3 bị gom.
- `alerts_created=2` với `count` 2 và 2 (hoặc `A000002` có `first_seen=...08:00:30`) → event lùi bị gom vào alert mới hơn, `first_seen` bị kéo lùi.
- `A000001` `count=1` (event 2 mở alert riêng) → tính cửa sổ bằng float làm tròn mất 1 µs.

## 3. Thực tế

`ALERTS` đúng như mục 2. Từ `alerts.jsonl`: `A000001` `08:00:00.000000Z` → `08:00:59.999999Z` count 2; `A000002`
`08:01:00.000000Z` count 1; `A000003` `first_seen=08:00:30.000000Z` count 1. Hai dòng cuối `run.log`:

```
alert_in=4 alert_rejected=0 alert_partial=0 alert_suppressed=0 alert_below_severity=0 alert_errors=0 alert_accepted=4 alerts_created=3 alerts_stored=3 alert_write_errors=0
exit=0
```

## 4. Nhận xét

- Biên là nửa mở `[first_seen, first_seen + W)`: 1 µs trước biên vẫn gom, đúng biên thì không.
- Event lùi (R22) không được "nhét ngược" vào alert đã đóng; nó mở alert mới, và tổng `count` vẫn 4 = `alert_accepted` (6.8).
