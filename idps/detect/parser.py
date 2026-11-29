"""Rule Parser: một dòng rule Snort -> `ParseOutcome` (design §RuleParser, ADR-33).

Tự viết, chạy một lượt, không dùng thư viện parse rule và không dùng regex.
Hàm vào duy nhất là `parse_rule`; nó là hàm tổng (không bao giờ ném, Requirement 3.2).

Cách phân loại (Requirement 3.6): mỗi thành phần được kiểm riêng, lỗi cú pháp ghi vào
danh sách `invalid`, thứ ngoài phạm vi ghi vào `unsupported`, rồi duyệt tiếp để còn bắt
lỗi khác. Cuối cùng có `invalid` -> invalid, không thì có `unsupported` -> unsupported.
"""
from idps.detect.rule import AddrSpec, ParseOutcome, PortSpec, Rule

_MAX_DIGITS = 18          # số dài hơn thế coi là sai, tránh int() trên chuỗi khổng lồ


class _Rejected(Exception):
    """Một thành phần bị loại; `kind` là "invalid" hoặc "unsupported"."""

    def __init__(self, kind, reason):
        super().__init__(reason)
        self.kind = kind
        self.reason = reason


def _invalid(reason):
    return _Rejected("invalid", reason)


def _unsupported(reason):
    return _Rejected("unsupported", reason)


class _Findings:
    """Gom lỗi của từng thành phần để duyệt hết rule rồi mới kết luận."""

    def __init__(self):
        self.invalid = []
        self.unsupported = []

    def run(self, fn, *args):
        """Gọi `fn`; bị loại thì ghi lại và trả None để bước sau bỏ qua."""
        try:
            return fn(*args)
        except _Rejected as rej:
            (self.invalid if rej.kind == "invalid" else self.unsupported).append(rej.reason)
            return None

    def outcome(self):
        """Kết luận 3.6: invalid thắng unsupported; None nếu rule valid."""
        if self.invalid:
            return ParseOutcome("invalid", self.invalid[0])
        if self.unsupported:
            return ParseOutcome("unsupported", self.unsupported[0])
        return None


def _show(value):
    """Trích giá trị vào lý do: ASCII thuần (không ký tự điều khiển trong log), cắt ngắn."""
    text = ascii(value)
    return text if len(text) <= 60 else text[:57] + "..."


def _is_uint(text):
    return text.isascii() and text.isdigit()


def _to_int(text, what):
    """Chuỗi số thập phân -> int; quá dài thì invalid thay vì để int() xử lý."""
    if len(text) > _MAX_DIGITS:
        raise _invalid(f"{what} {_show(text)} quá lớn")
    return int(text)


# ---------------------------------------------------------------- bước 1: tách khung

def _frame(body):
    """Cắt phần sau `(` đầu tiên thành danh sách option thô (chưa bỏ khoảng trắng).

    Quét một lượt với trạng thái "trong nháy" và "sau dấu \\": `;` và `)` chỉ có nghĩa
    khi nằm ngoài nháy. Trước `)` cuối phải không còn option dở, sau nó chỉ được là
    khoảng trắng (Requirement 3.5).
    """
    options = []
    begin = 0                      # đầu option đang đọc
    in_quote = False
    i = 0
    while i < len(body):
        ch = body[i]
        if in_quote:
            if ch == "\\":
                i += 1             # bỏ qua ký tự bị thoát, kể cả `"`
            elif ch == '"':
                in_quote = False
        elif ch == '"':
            in_quote = True
        elif ch == ";":
            options.append(body[begin:i])
            begin = i + 1
        elif ch == ")":
            pending = body[begin:i].strip()
            if pending:
                raise _invalid(f"option {_show(pending)} thiếu ';'")
            if body[i + 1:].strip():
                raise _invalid("còn ký tự sau ')' cuối")
            return options
        i += 1
    if in_quote:
        raise _invalid("dấu nháy kép không đóng")
    raise _invalid("thiếu ')' đóng danh sách option")


def _split_option(text):
    """`name:raw` -> (name, raw); option không có `:` thì raw = None."""
    name, colon, raw = text.partition(":")
    name = name.strip()
    if not name:
        raise _invalid(f"option không có tên: {_show(text.strip())}")
    return name, (raw.strip() if colon else None)


# ---------------------------------------------------------------- bước 2: header

def _parse_action(token):
    if token != "alert":
        raise _unsupported(f"action {_show(token)}")
    return token


def _parse_protocol(token):
    if token not in ("tcp", "udp", "ip"):
        raise _unsupported(f"protocol {_show(token)}")
    return token


def _parse_addr(token):
    """`any` | `a.b.c.d` | `a.b.c.d/p` -> AddrSpec (Requirement 4.1, 4.3, 4.5)."""
    if token == "any":
        return AddrSpec(0, 0)
    if token[0] == "[":
        raise _unsupported(f"địa chỉ {_show(token)}: danh sách")
    if token[0] == "!":
        raise _unsupported(f"địa chỉ {_show(token)}: phủ định")
    if token[0] == "$":
        raise _unsupported(f"địa chỉ {_show(token)}: biến")
    if ":" in token:
        raise _unsupported(f"địa chỉ {_show(token)}: IPv6")
    host, slash, length = token.partition("/")
    parts = host.split(".")
    if len(parts) != 4 or not all(_is_uint(p) for p in parts):
        raise _invalid(f"địa chỉ IPv4 sai dạng: {_show(token)}")
    value = 0
    for part in parts:
        octet = _to_int(part, "octet")
        if octet > 255:
            raise _invalid(f"octet {octet} ngoài 0-255 trong {_show(token)}")
        value = (value << 8) | octet
    prefix = 32
    if slash:
        if not _is_uint(length):
            raise _invalid(f"prefix CIDR sai dạng: {_show(token)}")
        prefix = _to_int(length, "prefix")
        if prefix > 32:
            raise _invalid(f"prefix /{prefix} ngoài 0-32")
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return AddrSpec(value & mask, prefix)


def _port_number(text, token):
    if not _is_uint(text):
        raise _invalid(f"port sai dạng: {_show(token)}")
    number = _to_int(text, "port")
    if number > 65535:
        raise _invalid(f"port {number} ngoài 0-65535")
    return number


def _parse_port(token):
    """`any` | `N` | `a:b` | `:N` | `N:` -> PortSpec, biên bao gồm (Requirement 4.2, 4.6)."""
    if token == "any":
        return PortSpec(0, 65535, "any")
    if token[0] == "[":
        raise _unsupported(f"port {_show(token)}: danh sách")
    if token[0] == "!":
        raise _unsupported(f"port {_show(token)}: phủ định")
    if token[0] == "$":
        raise _unsupported(f"port {_show(token)}: biến")
    if ":" not in token:
        number = _port_number(token, token)
        return PortSpec(number, number, "single")
    left, _, right = token.partition(":")
    if not left and not right:
        raise _invalid("port ':' thiếu cả hai đầu khoảng")
    low = _port_number(left, token) if left else 0
    high = _port_number(right, token) if right else 65535
    if low > high:
        raise _invalid(f"khoảng port ngược {low}:{high}")
    return PortSpec(low, high, "range")


def _parse_direction(token):
    if token not in ("->", "<>"):
        raise _invalid(f"direction {_show(token)} (chỉ nhận '->' hoặc '<>')")
    return token


# ---------------------------------------------------------------- hàm vào

def parse_rule(text, file, line):
    """Một dòng logic -> ParseOutcome. Không bao giờ ném (Requirement 3.2)."""
    try:
        return _parse(text, file, line)
    except Exception as exc:       # lưới cuối: lỗi lập trình không được làm sập việc nạp
        return ParseOutcome("invalid", f"lỗi nội bộ khi phân tích: {type(exc).__name__}")


def _parse(text, file, line):
    text = text.strip()
    if not text:
        return ParseOutcome("invalid", "rule rỗng")
    paren = text.find("(")
    if paren < 0:
        return ParseOutcome("invalid", "thiếu '(' mở danh sách option")
    tokens = text[:paren].split()
    if len(tokens) != 7:
        return ParseOutcome(
            "invalid", f"header cần 7 thành phần, nhận {len(tokens)}")
    try:
        raw_options = _frame(text[paren + 1:])
        options = [_split_option(o) for o in raw_options if o.strip()]
    except _Rejected as rej:
        return ParseOutcome(rej.kind, rej.reason)

    found = _Findings()
    action = found.run(_parse_action, tokens[0])
    protocol = found.run(_parse_protocol, tokens[1])
    src_addr = found.run(_parse_addr, tokens[2])
    src_ports = found.run(_parse_port, tokens[3])
    direction = found.run(_parse_direction, tokens[4])
    dst_addr = found.run(_parse_addr, tokens[5])
    dst_ports = found.run(_parse_port, tokens[6])

    verdict = found.outcome()
    if verdict is not None:
        return verdict
    return ParseOutcome("valid", None, Rule(
        order=0, file=file, line=line, action=action, protocol=protocol,
        src_addr=src_addr, src_ports=src_ports, direction=direction,
        dst_addr=dst_addr, dst_ports=dst_ports, options=tuple(options),
        sid=0))                    # tạm: task 2.2 đọc sid thật từ option
