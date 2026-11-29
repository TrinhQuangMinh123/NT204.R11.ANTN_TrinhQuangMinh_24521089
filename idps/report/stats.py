"""Thống kê của Report (design §Report, ADR-47; req 10.1, 10.3, 10.5, 11.x, 12.4, 12.5).

Hàm thuần: nhận danh sách alert đã đọc từ kho, trả về một dict. Không I/O, không giờ máy,
nên cùng đầu vào luôn ra cùng một dict (12.5).
"""
from collections import Counter

from idps.alert.severity import LEVELS
from idps.alert.store import query
from idps.alert.timefmt import format_ts, parse_ts

# Số ký tự đầu của `first_seen` giữ lại cho từng khung: `2026-11-15T08` / `2026-11-15T08:07`.
_BUCKET_WIDTH = {"hour": 13, "minute": 16}


def _bucket_of(first_seen, bucket):
    """`first_seen` -> `YYYY-MM-DDTHH:00Z` (hour) hoặc `YYYY-MM-DDTHH:MMZ` (minute).
    Đi qua parse_ts + format_ts để offset `+07:00` được đổi về UTC trước khi cắt."""
    text = format_ts(parse_ts(first_seen))[:_BUCKET_WIDTH[bucket]]
    return text + (":00Z" if bucket == "hour" else "Z")


def _rank_key(entry, name):
    """`(-alerts, -events, key)`; null so như chuỗi rỗng (11.5)."""
    key = entry[name]
    return (-entry["alerts"], -entry["events"], "" if key is None else key)


def _groups(table, name, extra=None):
    """{khoá: (alerts, events)} -> danh sách object đã xếp hạng, mỗi nhóm một object để giữ
    được khoá null và thứ tự hạng. `extra(khoá)` thêm các khoá phụ ngay sau khoá chính."""
    rows = [{name: key, **(extra(key) if extra else {}), "alerts": a, "events": e}
            for key, (a, e) in table.items()]
    return sorted(rows, key=lambda row: _rank_key(row, name))


class _Tally:
    """Hai bộ đếm song song cho một chiều thống kê: số alert và tổng `count`."""

    def __init__(self):
        self.alerts = Counter()
        self.events = Counter()

    def add(self, key, count):
        self.alerts[key] += 1
        self.events[key] += count

    def table(self):
        return {key: (self.alerts[key], self.events[key]) for key in self.alerts}


def build_report(alerts, skipped, source, frm, to, top_n, bucket):
    """Báo cáo của kỳ `[frm, to]` (hai biên đóng như `query`, None = không giới hạn).

    `top_*` là `top_n` phần tử đầu của danh sách đã xếp hạng; `by_*` là toàn bộ nhóm,
    nên tổng mỗi nhóm đầy đủ bằng `total_*` (11.9).
    """
    chosen = query(alerts, frm, to)                      # đã sắp theo alert_id (10.1)
    dims = {name: _Tally() for name in
            ("severity", "sid", "classtype", "src_ip", "dst_ip", "protocol",
             "application_protocol", "bucket")}
    messages = {}
    total_events = 0
    for alert in chosen:
        count = alert["count"]
        total_events += count
        for name in dims:
            if name == "bucket":
                key = _bucket_of(alert["first_seen"], bucket)
            else:
                key = alert[name]
            dims[name].add(key, count)
        messages.setdefault(alert["sid"], alert["message"])   # alert_id nhỏ nhất đến trước

    by_sid = _groups(dims["sid"].table(), "sid", lambda sid: {"message": messages[sid]})
    by_classtype = _groups(dims["classtype"].table(), "classtype")
    by_src = _groups(dims["src_ip"].table(), "ip")
    by_dst = _groups(dims["dst_ip"].table(), "ip")
    sev = dims["severity"].table()
    timeline = [{"bucket": key, "alerts": a, "events": e}
                for key, (a, e) in sorted(dims["bucket"].table().items())]

    return {
        "schema_version": 1,
        "source": {"path": source, "skipped_records": skipped},
        "period": {"from": None if frm is None else format_ts(frm),
                   "to": None if to is None else format_ts(to)},
        "top_n": top_n,
        "time_bucket": bucket,
        "summary": {"total_alerts": len(chosen), "total_events": total_events},
        "severity": [{"severity": level, "alerts": sev.get(level, (0, 0))[0],
                      "events": sev.get(level, (0, 0))[1]} for level in reversed(LEVELS)],
        "by_sid": by_sid,
        "by_classtype": by_classtype,
        "top_sid": by_sid[:top_n],
        "top_classtype": by_classtype[:top_n],
        "top_src_ip": by_src[:top_n],
        "top_dst_ip": by_dst[:top_n],
        "by_protocol": _groups(dims["protocol"].table(), "protocol"),
        "by_application_protocol": _groups(dims["application_protocol"].table(),
                                           "application_protocol"),
        "timeline": timeline,
    }
