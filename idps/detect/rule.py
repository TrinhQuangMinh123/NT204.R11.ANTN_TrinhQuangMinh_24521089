"""Internal Rule Object — dạng rule sau khi Parser kiểm xong (design §Data Models).

Mọi dataclass đều `frozen`: Repository giữ cùng một đối tượng Rule suốt lần chạy,
nên không module nào được sửa nó (đề §3). Trường dạng danh sách dùng `tuple`
để bất biến thật sự (frozen chỉ chặn gán trường, không chặn `list.append`).
Module này chỉ chứa dữ liệu và hai hàm định dạng, không import gì ngoài thư viện chuẩn.
"""
from dataclasses import dataclass


def render_bytes(data):
    """bytes -> ký pháp `content` của Snort: byte in được giữ nguyên, còn lại gom `|0D 0A|`.

    Byte `0x20-0x7E` trừ `"` `;` `\\` `|` là "an toàn" (giữ nguyên); một dãy byte
    không an toàn liền nhau thành MỘT khối hex. Kết quả luôn là ASCII in được nên
    payload do kẻ tấn công điều khiển không chèn được ký tự điều khiển vào file log.
    """
    out = []
    hex_run = []                       # các byte chưa an toàn đang chờ gom khối
    for byte in data:
        if 0x20 <= byte <= 0x7E and byte not in b'";\\|':
            if hex_run:
                out.append("|" + " ".join(hex_run) + "|")
                hex_run = []
            out.append(chr(byte))
        else:
            hex_run.append(f"{byte:02X}")
    if hex_run:
        out.append("|" + " ".join(hex_run) + "|")
    return "".join(out)


@dataclass(frozen=True)
class AddrSpec:
    """Địa chỉ IPv4 dạng CIDR: `any` = net 0, prefix 0."""
    net: int            # 32 bit, đã che bằng prefix
    prefix: int         # 0..32


@dataclass(frozen=True)
class PortSpec:
    """Khoảng port, biên bao gồm; `any` = 0..65535."""
    low: int
    high: int
    kind: str           # "any" | "single" | "range"


@dataclass(frozen=True)
class ContentSpec:
    """Một `content` cùng modifier gắn vào nó; modifier chưa đặt = None."""
    pattern: bytes
    nocase: bool = False
    offset: int = None
    depth: int = None
    distance: int = None
    within: int = None
    relative: bool = False      # True nếu có distance/within (xét từ cuối lần khớp trước)


@dataclass(frozen=True)
class FlowSpec:
    direction: str = None       # "to_server" | "to_client" | None
    state: str = None           # "established" | "not_established" | None


@dataclass(frozen=True)
class FlagsSpec:
    mode: str                   # "exact" | "all" (`+`) | "any" (`*`)
    flags: frozenset            # chữ cái cờ cần xét, vd {"S", "A"}
    mask: frozenset             # cờ được bỏ qua (sau dấu phẩy)


@dataclass(frozen=True)
class DsizeSpec:
    op: str                     # "eq" | "lt" | "gt" | "range"
    a: int
    b: int = None               # chỉ dùng với "range"


@dataclass(frozen=True)
class Rule:
    order: int                  # thứ tự nạp, quyết định thứ tự Detection Event
    file: str
    line: int                   # dòng đầu của rule logic
    action: str
    protocol: str               # "tcp" | "udp" | "ip"
    src_addr: AddrSpec
    src_ports: PortSpec
    direction: str              # "->" | "<>"
    dst_addr: AddrSpec
    dst_ports: PortSpec
    options: tuple              # ((tên, raw), ...) đúng thứ tự trong rule
    sid: int
    rev: int = None
    priority: int = None
    msg: str = None
    classtype: str = None
    contents: tuple = ()
    flow: FlowSpec = None
    flags: FlagsSpec = None
    dsize: DsizeSpec = None

    def to_dict(self):
        """Dạng thuần JSON (rule report, TC4). Khoá giữ đúng thứ tự khai báo ở trên."""
        return {
            "order": self.order,
            "file": self.file,
            "line": self.line,
            "action": self.action,
            "protocol": self.protocol,
            "src_addr": {"net": self.src_addr.net, "prefix": self.src_addr.prefix},
            "src_ports": _ports(self.src_ports),
            "direction": self.direction,
            "dst_addr": {"net": self.dst_addr.net, "prefix": self.dst_addr.prefix},
            "dst_ports": _ports(self.dst_ports),
            "options": [[name, raw] for name, raw in self.options],
            "sid": self.sid,
            "rev": self.rev,
            "priority": self.priority,
            "msg": self.msg,
            "classtype": self.classtype,
            "contents": [
                {
                    "pattern": render_bytes(c.pattern),
                    "nocase": c.nocase,
                    "offset": c.offset,
                    "depth": c.depth,
                    "distance": c.distance,
                    "within": c.within,
                    "relative": c.relative,
                }
                for c in self.contents
            ],
            "flow": None if self.flow is None else
                    {"direction": self.flow.direction, "state": self.flow.state},
            "flags": None if self.flags is None else
                     {"mode": self.flags.mode,
                      "flags": sorted(self.flags.flags),
                      "mask": sorted(self.flags.mask)},
            "dsize": None if self.dsize is None else
                     {"op": self.dsize.op, "a": self.dsize.a, "b": self.dsize.b},
        }


def _ports(spec):
    return {"low": spec.low, "high": spec.high, "kind": spec.kind}


@dataclass(frozen=True)
class ParseOutcome:
    """Kết quả `parse_rule`: đúng một trong ba trạng thái (không ném ngoại lệ)."""
    status: str                 # "valid" | "invalid" | "unsupported"
    reason: str = None          # None khi valid
    rule: Rule = None           # chỉ có khi valid
