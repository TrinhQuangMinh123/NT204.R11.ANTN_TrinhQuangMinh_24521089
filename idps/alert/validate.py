"""Kiểm một Detection Event đầu vào (design §validate, ADR-45; req 2.1-2.7, 3.5).

Hàm thuần, không I/O, không ném: với dữ liệu lạ chỉ có hai kết cục là Accepted
hoặc Rejected (D27). `raw` chỉ được đọc; kết quả là dict dựng mới (1.4).
"""
import ipaddress
from dataclasses import dataclass, field

from idps.alert.timefmt import parse_ts

_REPR_MAX = 60


@dataclass(frozen=True)
class Accepted:
    """`fields`: 14 khoá của event (không có schema_version, match); `timestamp`
    đã đổi thành datetime UTC, trường tuỳ chọn vắng/sai kiểu đã thành None.
    `issues`: "missing:<f>" / "invalid:<f>" theo thứ tự `_OPTIONAL`."""
    fields: dict
    issues: list = field(default_factory=list)


@dataclass(frozen=True)
class Rejected:
    reason: str


def _is_int(value):
    # bool là lớp con của int: `True` không được coi là số (design §validate)
    return isinstance(value, int) and not isinstance(value, bool)


def _positive_int(value):
    return _is_int(value) and value > 0


def _port(value):
    return _is_int(value) and 0 <= value <= 65535


def _text(value):
    return isinstance(value, str)


# Tuỳ chọn, theo thứ tự đề §2.1; kiểm tra trả True nếu đúng kiểu/miền.
_OPTIONAL = (
    ("packet_id", _is_int),
    ("rev", _is_int),
    ("priority", _positive_int),
    ("msg", _text),
    ("classtype", _text),
    ("src_port", _port),
    ("dst_port", _port),
    ("protocol", _text),
    ("application_protocol", _text),
    ("flow_id", _is_int),
)


def _show(value):
    """repr ASCII, cắt 60 ký tự: dữ liệu gốc từ packet nên không in thẳng."""
    return ascii(value)[:_REPR_MAX]


def _ipv4(value):
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:                  # gồm cả "10.0.0.01" (số 0 đầu)
        return False
    return True


def validate(raw, where):
    """raw (giá trị JSON bất kỳ) -> Accepted | Rejected. `where` do AlertManager
    ghép vào thông báo (`line=N` / `packet_id=N`), không nằm trong lý do."""
    if not isinstance(raw, dict):
        return Rejected("not a JSON object")
    version = raw.get("schema_version")
    if not _is_int(version) or version != 1:
        return Rejected("unsupported schema_version: " + _show(version))

    fields = {}
    if raw.get("timestamp") is None:
        return Rejected("missing field: timestamp")
    moment = parse_ts(raw["timestamp"])
    if moment is None:
        return Rejected("invalid timestamp: " + _show(raw["timestamp"]))
    fields["timestamp"] = moment
    for name, ok in (("sid", _positive_int), ("src_ip", _ipv4), ("dst_ip", _ipv4)):
        value = raw.get(name)
        if value is None:
            return Rejected("missing field: " + name)
        if not ok(value):
            return Rejected("invalid field: %s=%s" % (name, _show(value)))
        fields[name] = value

    issues = []
    for name, ok in _OPTIONAL:
        value = raw.get(name)
        if name not in raw:
            issues.append("missing:" + name)
            value = None
        elif value is not None and not ok(value):
            issues.append("invalid:" + name)
            value = None
        fields[name] = value
    return Accepted(fields, issues)
