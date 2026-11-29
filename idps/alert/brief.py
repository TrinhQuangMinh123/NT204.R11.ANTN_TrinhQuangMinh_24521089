"""Dòng ngắn cho một alert (design §brief_line; req 9.1, 9.3, 9.4)."""
import json


def _quoted(text):
    """json.dumps(ensure_ascii=True) escape ký tự điều khiển và non-ASCII, nhưng để
    nguyên DEL (0x7f); nó vẫn là ký tự điều khiển nên escape nốt (9.4)."""
    return json.dumps(text, ensure_ascii=True).replace("\x7f", "\\u007f")


def _port(value):
    return "-" if value is None else str(value)


def _proto(value):
    """Không nháy như mẫu, nhưng vẫn escape: protocol cũng là dữ liệu đến từ event."""
    return "-" if value is None else _quoted(str(value))[1:-1]


def brief_line(alert):
    message = "-" if alert["message"] is None else _quoted(str(alert["message"]))
    return "[%s] %s sid=%s %s %s:%s -> %s:%s %s/%s count=%s" % (
        alert["alert_id"], alert["severity"], alert["sid"], message,
        alert["src_ip"], _port(alert["src_port"]), alert["dst_ip"], _port(alert["dst_port"]),
        _proto(alert["protocol"]), _proto(alert["application_protocol"]), alert["count"])
