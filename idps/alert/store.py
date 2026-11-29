"""Kho alert dạng JSONL và truy vấn (design §AlertStore và query; req 7.x, 8.x, 10.4).

Ghi và đọc tách đôi có chủ ý: AlertManager chỉ cần `AlertAppender`, Report/query chỉ
cần `read_alerts` + `query`; không bên nào phải biết bên kia.
"""
import json
import os
import re

from idps.alert.aggregate import ALERT_KEYS
from idps.alert.timefmt import parse_ts

_ID = re.compile(r"A(\d+)", re.ASCII)
_STORAGE_TYPES = ("jsonl",)


class AlertAppender:
    """Mở kho ở chế độ nối; `next_seq` tính ngay lúc mở từ những gì đã có trong kho."""

    def __init__(self, path, warn=None):
        self.path = str(path)
        alerts, _ = read_alerts(self.path, warn or (lambda message: None))
        self.next_seq = 1 + max((int(_ID.fullmatch(a["alert_id"]).group(1)) for a in alerts),
                                default=0)
        # Mở "a" ném OSError nếu thư mục cha không có: main.py bắt và exit 1 (7.4).
        # ascii + newline="\n" như JsonlWriter: ensure_ascii=True nên mọi byte là ASCII,
        # và hai máy ghi ra cùng từng byte.
        self._file = open(self.path, "a", encoding="ascii", newline="\n")
        if self._ends_mid_line():
            # Tiến trình trước bị kill giữa dòng: không xuống dòng thì alert đầu của
            # lần này dính vào mảnh cũ và hỏng theo. Dòng cũ giữ nguyên từng byte.
            self._file.write("\n")
            self._file.flush()

    def _ends_mid_line(self):
        with open(self.path, "rb") as f:
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                return False
            f.seek(-1, os.SEEK_END)
            return f.read(1) != b"\n"

    def append(self, alert):
        """Một dòng JSON + flush (7.7); lỗi ghi là OSError, để AlertManager đếm (7.5)."""
        self._file.write(json.dumps(alert, ensure_ascii=True, separators=(",", ":")))
        self._file.write("\n")
        self._file.flush()

    def close(self):
        self._file.close()


def open_store(path, storage_type, warn=None):
    """`storage_type` đã được Config kiểm miền (7.8); kiểm lại ở đây để không im lặng
    ghi sai loại nếu có ai gọi thẳng."""
    if storage_type not in _STORAGE_TYPES:
        raise ValueError("unsupported storage_type: %r" % (storage_type,))
    return AlertAppender(path, warn)


def _problem(record):
    """Lý do một bản ghi không phải Alert Object hợp lệ, hoặc None."""
    if not isinstance(record, dict):
        return "not a JSON object"
    version = record.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        return "unsupported schema_version"
    for key in ALERT_KEYS:
        if key not in record:
            return "missing field: " + key
    alert_id = record["alert_id"]
    if not isinstance(alert_id, str) or _ID.fullmatch(alert_id) is None:
        return "invalid alert_id"
    if parse_ts(record["first_seen"]) is None:
        return "invalid first_seen"
    return None


def read_alerts(path, warn):
    """-> (alerts theo thứ tự trong tệp, số dòng bỏ). Không ném với dữ liệu lạ.
    `warn(message)` nhận `alert store: <path>:<dòng>: <lý do>` (7.6)."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:                                   # 10.4: Report tự cảnh báo
        return [], 0
    alerts, skipped = [], 0
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":                              # "\n" cuối không phải dòng
        lines.pop()
    for number, data in enumerate(lines, 1):
        try:
            record = json.loads(data.decode("utf-8"))
            reason = _problem(record)
        except (UnicodeDecodeError, ValueError):
            reason = "not a JSON object"
        if reason is None:
            alerts.append(record)
        else:
            skipped += 1
            warn("alert store: %s:%d: %s" % (path, number, reason))
    return alerts, skipped


def query(alerts, frm=None, to=None, severity=None, sid=None, src_ip=None, dst_ip=None):
    """`frm <= first_seen <= to` (hai biên đóng, None = không giới hạn) và mọi tiêu chí
    còn lại bằng nhau; sắp theo phần số của alert_id để id bảy chữ số đứng sau id sáu chữ số."""
    wanted = (("severity", severity), ("sid", sid), ("src_ip", src_ip), ("dst_ip", dst_ip))
    out = []
    for alert in alerts:
        if any(value is not None and alert[key] != value for key, value in wanted):
            continue
        first = parse_ts(alert["first_seen"])
        if (frm is not None and first < frm) or (to is not None and first > to):
            continue
        out.append(alert)
    return sorted(out, key=lambda a: int(a["alert_id"][1:]))
