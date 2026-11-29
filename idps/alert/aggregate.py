"""Gom nhóm Detection Event thành Alert Object (design §Aggregator, ADR-43, ADR-46).

Hàm thuần theo nghĩa không I/O: `add` trả danh sách alert vừa đóng, việc lưu và in
là của AlertManager. Đồng hồ là thời gian trong event (watermark), không phải giờ
máy, nên PCAP phát lại nhanh hay chậm đều ra cùng một kết quả (D28).
"""
from datetime import timedelta

from idps.alert.timefmt import format_ts

# Thứ tự khoá của Alert Object (design §Data Models, req 3).
ALERT_KEYS = (
    "alert_id", "schema_version", "status", "issues", "timestamp", "first_seen",
    "last_seen", "count", "first_packet_id", "last_packet_id", "sid", "rev",
    "message", "priority", "severity", "classtype", "src_ip", "src_port", "dst_ip",
    "dst_port", "protocol", "application_protocol", "flow_id",
)


def _upper(value):
    return value.upper() if isinstance(value, str) else value     # 3.6: giữ null


class _Open:
    """Một alert đang mở + hai mốc datetime để so sánh (chuỗi chỉ để ghi)."""

    def __init__(self, alert, first, last):
        self.alert = alert
        self.first = first
        self.last = last


class Aggregator:
    def __init__(self, enabled, window, next_seq):
        self._enabled = enabled
        self._window = timedelta(seconds=window)
        self._seq = next_seq
        self._open = {}                 # (sid, src_ip, dst_ip) -> _Open
        self._watermark = None          # timestamp lớn nhất đã thấy

    def _new(self, fields, severity, issues):
        moment = fields["timestamp"]
        stamp = format_ts(moment)
        alert = {
            "alert_id": "A%06d" % self._seq,
            "schema_version": 1,
            "status": "partial" if issues else "complete",
            "issues": list(issues),
            "timestamp": stamp,
            "first_seen": stamp,
            "last_seen": stamp,
            "count": 1,
            "first_packet_id": fields["packet_id"],
            "last_packet_id": fields["packet_id"],
            "sid": fields["sid"],
            "rev": fields["rev"],
            "message": fields["msg"],
            "priority": fields["priority"],
            "severity": severity,
            "classtype": fields["classtype"],
            "src_ip": fields["src_ip"],
            "src_port": fields["src_port"],
            "dst_ip": fields["dst_ip"],
            "dst_port": fields["dst_port"],
            "protocol": _upper(fields["protocol"]),
            "application_protocol": _upper(fields["application_protocol"]),
            "flow_id": fields["flow_id"],
        }
        self._seq += 1
        return _Open(alert, moment, moment)

    def add(self, fields, severity, issues):
        """Nhận một event đã qua validate/severity/filter; trả các alert vừa đóng,
        theo `alert_id`. Bốn bước đúng như design."""
        moment = fields["timestamp"]
        if not self._enabled:                                    # 6.7
            return [self._new(fields, severity, issues).alert]

        if self._watermark is None or moment > self._watermark:
            self._watermark = moment
        closed = []
        for key in list(self._open):                             # 6.5
            if self._open[key].first + self._window <= self._watermark:
                closed.append(self._open.pop(key))

        key = (fields["sid"], fields["src_ip"], fields["dst_ip"])
        cur = self._open.get(key)
        if cur is not None and cur.first <= moment < cur.first + self._window:
            alert = cur.alert                                    # 6.1, 6.2
            alert["count"] += 1
            if moment >= cur.last:
                cur.last = moment
                alert["last_seen"] = format_ts(moment)
                alert["last_packet_id"] = fields["packet_id"]
            for issue in issues:
                if issue not in alert["issues"]:
                    alert["issues"].append(issue)
            if alert["issues"]:
                alert["status"] = "partial"
        else:
            if cur is not None:                                  # 6.4
                closed.append(self._open.pop(key))
            self._open[key] = self._new(fields, severity, issues)
        return self._by_id(closed)

    def flush_all(self):
        """Đóng mọi alert còn mở (hết đầu vào, Ctrl+C, SIGTERM — 6.6)."""
        closed = list(self._open.values())
        self._open.clear()
        return self._by_id(closed)

    @staticmethod
    def _by_id(items):
        return [o.alert for o in sorted(items, key=lambda o: int(o.alert["alert_id"][1:]))]
