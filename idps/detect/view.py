"""EventView: phần của event chuẩn hoá (schema v2) mà tầng phát hiện cần (design §EventView).

`make_view` là lớp đệm duy nhất giữa dict của bài 1–2 và engine: mọi trường được đọc
trong `try`/kiểm kiểu riêng, trường hỏng thành `None` chứ không ném (Requirement 15.4, 15.5),
nên matcher chỉ cần hỏi "trường này có không". Event gốc không bị sửa.
"""
import base64
import binascii
import ipaddress
from dataclasses import dataclass

SCHEMA_VERSION = 2


@dataclass(frozen=True)
class EventView:
    proto: str                  # "tcp" | "udp" | None (kể cả ICMP, UNKNOWN, event hỏng)
    network_proto: str          # vd "IPv4"; None nếu thiếu
    src_ip: int                 # 32 bit, None nếu thiếu hoặc không phải IPv4
    dst_ip: int
    src_port: int               # 0..65535, None nếu thiếu
    dst_port: int
    flags: frozenset            # tên cờ TCP ("SYN", "ACK"...); None nếu không phải TCP/thiếu
    payload: bytes              # byte transport đã bắt được; None nếu thiếu/hỏng
    payload_len: int
    flow: dict                  # flow context (bản sao); None nếu không có


def _as_ip(value):
    """Chuỗi IPv4 -> số 32 bit; sai kiểu hay sai dạng -> None."""
    if not isinstance(value, str):
        return None
    try:
        return int(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def _as_port(value):
    if type(value) is int and 0 <= value <= 65535:
        return value
    return None


def _as_flags(value):
    if isinstance(value, list) and all(isinstance(name, str) for name in value):
        return frozenset(value)
    return None


def _as_payload(value):
    """base64 -> bytes; hỏng -> None (khác với "" là payload rỗng hợp lệ)."""
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _as_length(value):
    if type(value) is int and value >= 0:
        return value
    return None


def _proto(event):
    transport = event.get("transport_proto")
    if transport == "TCP":
        return "tcp"
    if transport == "UDP":
        return "udp"
    return None


def make_view(event, flow_ctx):
    """event (dict) + flow context -> EventView; `None` nếu không phải schema v2. Không ném."""
    try:
        if not isinstance(event, dict) or type(event.get("schema_version")) is not int \
                or event["schema_version"] != SCHEMA_VERSION:
            return None
        proto = _proto(event)
        layer = event.get(proto) if proto else None       # dict "tcp" hoặc "udp"
        if not isinstance(layer, dict):
            layer = {}
        network = event.get("network_proto")
        return EventView(
            proto=proto,
            network_proto=network if isinstance(network, str) else None,
            src_ip=_as_ip(event.get("src_ip")),
            dst_ip=_as_ip(event.get("dst_ip")),
            src_port=_as_port(event.get("src_port")),
            dst_port=_as_port(event.get("dst_port")),
            flags=_as_flags(layer.get("flags")) if proto == "tcp" else None,
            payload=_as_payload(layer.get("payload_b64")),
            payload_len=_as_length(layer.get("payload_len")),
            flow=dict(flow_ctx) if isinstance(flow_ctx, dict) else None,
        )
    except Exception:           # lưới cuối: event lạ đến đâu cũng không làm sập engine
        return None
