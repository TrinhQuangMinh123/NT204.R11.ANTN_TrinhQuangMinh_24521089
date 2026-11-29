"""Rule Parser: một dòng rule Snort -> `ParseOutcome` (design §RuleParser, ADR-33).

Tự viết, chạy một lượt, không dùng thư viện parse rule và không dùng regex.
Hàm vào duy nhất là `parse_rule`; nó là hàm tổng (không bao giờ ném, Requirement 3.2).

Cách phân loại (Requirement 3.6): mỗi thành phần được kiểm riêng, lỗi cú pháp ghi vào
danh sách `invalid`, thứ ngoài phạm vi ghi vào `unsupported`, rồi duyệt tiếp để còn bắt
lỗi khác. Cuối cùng có `invalid` -> invalid, không thì có `unsupported` -> unsupported.
"""
from idps.detect.rule import (AddrSpec, ContentSpec, DsizeSpec, FlagsSpec, FlowSpec,
                              ParseOutcome, PortSpec, Rule)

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


# ---------------------------------------------------------------- bước 3: option

def _backslashes_before(text, index):
    """Số dấu `\\` liền ngay trước text[index]; lẻ nghĩa là ký tự đó bị thoát."""
    count = 0
    while index - count > 0 and text[index - count - 1] == "\\":
        count += 1
    return count


def _unquote(raw, what):
    """`"..."` -> phần giữa hai nháy (chưa giải mã thoát); thiếu nháy -> invalid."""
    closed = (raw is not None and len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"'
              and _backslashes_before(raw, len(raw) - 1) % 2 == 0)
    if not closed:
        raise _invalid(f"{what} phải nằm trong nháy kép, nhận {_show(raw)}")
    return raw[1:-1]


def _unescape_text(inner):
    """Bỏ dấu `\\` trước `"` `;` `\\` (đủ cho msg); `\\` trước ký tự khác giữ nguyên."""
    out = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner) and inner[i + 1] in '";\\':
            i += 1
        out.append(inner[i])
        i += 1
    return "".join(out)


def _positive_int(name, raw):
    """sid / rev / priority: số nguyên dương (Requirement 5.1, 3.1)."""
    if raw is None or not _is_uint(raw):
        raise _invalid(f"{name} phải là số nguyên dương, nhận {_show(raw)}")
    value = _to_int(raw, name)
    if value == 0:
        raise _invalid(f"{name} phải là số nguyên dương, nhận 0")
    return value


def _parse_sid(raw):
    return _positive_int("sid", raw)


def _parse_rev(raw):
    return _positive_int("rev", raw)


def _parse_priority(raw):
    return _positive_int("priority", raw)


def _parse_msg(raw):
    return _unescape_text(_unquote(raw, "msg"))


def _parse_classtype(raw):
    if not raw:
        raise _invalid("classtype rỗng")
    return raw


# ---- content và modifier (Requirement 5.2, 5.4, 5.5, 5.10-5.14)

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_ABSOLUTE = ("offset", "depth")          # tính từ đầu payload
_RELATIVE = ("distance", "within")       # tính từ cuối lần khớp trước
_MODIFIERS = ("nocase",) + _ABSOLUTE + _RELATIVE


def _decode_hex(segment):
    """Nội dung giữa hai dấu `|` -> bytes: chỉ chữ số hex và khoảng trắng, số chữ số chẵn."""
    digits = "".join(segment.split())
    if not digits:
        raise ValueError("đoạn hex rỗng")
    bad = [c for c in digits if c not in _HEX_DIGITS]
    if bad:
        raise ValueError(f"đoạn hex |{segment}| có ký tự {_show(bad[0])} ngoài 0-9 A-F")
    if len(digits) % 2:
        raise ValueError(f"đoạn hex |{segment}| có số chữ số lẻ")
    return bytes.fromhex(digits)


def decode_content(inner):
    """Chuỗi giữa hai nháy của `content` -> bytes (Requirement 5.10, 5.11).

    `\\"` `\\;` `\\\\` là một byte; `\\` trước ký tự khác là lỗi; `|41 42|` là hex;
    phần còn lại mã hoá UTF-8. Lỗi thì ném ValueError kèm lý do.
    """
    out = bytearray()
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\":
            if i + 1 >= len(inner):
                raise ValueError("dấu '\\' ở cuối chuỗi")
            nxt = inner[i + 1]
            if nxt not in '";\\':
                raise ValueError(f"'\\{nxt}' không phải ký tự thoát hợp lệ")
            out += nxt.encode("ascii")
            i += 2
        elif ch == "|":
            close = inner.find("|", i + 1)
            if close < 0:
                raise ValueError("thiếu '|' đóng đoạn hex")
            out += _decode_hex(inner[i + 1:close])
            i = close + 1
        elif ch == '"':
            raise ValueError("nháy kép chưa được thoát bằng '\\'")
        else:
            try:
                out += ch.encode("utf-8", "surrogateescape")   # byte lạ từ file giữ nguyên
            except UnicodeEncodeError:
                raise ValueError(f"ký tự {_show(ch)} không mã hoá được") from None
            i += 1
    return bytes(out)


def _new_content(found, raw):
    """Option `content` -> dict đang dựng; modifier sau đó ghi tiếp vào dict này.

    `pattern` là None khi content hỏng hoặc phủ định: modifier theo sau vẫn có chỗ bám
    nên không bị báo mồ côi oan (rule đã invalid/unsupported rồi).
    """
    cur = {"pattern": None, "seen": {}}
    negated = raw is not None and raw.startswith("!")
    inner = found.run(_unquote, raw[1:].lstrip() if negated else raw, "content")
    if inner is None:
        return cur
    try:
        pattern = decode_content(inner)
    except ValueError as err:
        found.invalid.append(f"content {_show(inner)}: {err}")
        return cur
    if not pattern:
        found.invalid.append("content rỗng")
    elif negated:
        found.unsupported.append("content phủ định")
    else:
        cur["pattern"] = pattern
    return cur


def _signed_int(name, raw):
    if raw is None:
        raise _invalid(f"{name} thiếu giá trị")
    digits = raw[1:] if raw[:1] in "+-" else raw
    if not _is_uint(digits):
        raise _invalid(f"{name} phải là số nguyên, nhận {_show(raw)}")
    value = _to_int(digits, name)
    return -value if raw[0] == "-" else value


def _apply_modifier(cur, name, raw):
    """Gắn một modifier vào content đứng ngay trước (Requirement 5.2, 5.5, 5.12, 5.13)."""
    if cur is None:
        raise _invalid(f"{name} đứng trước mọi content (option mồ côi)")
    if name in cur["seen"]:
        raise _invalid(f"{name} xuất hiện hai lần trong cùng một content")
    if name == "nocase":
        if raw:
            raise _invalid(f"nocase không nhận giá trị, nhận {_show(raw)}")
        value = True
    else:
        value = _signed_int(name, raw)
    cur["seen"][name] = value
    if (any(k in cur["seen"] for k in _ABSOLUTE)
            and any(k in cur["seen"] for k in _RELATIVE)):
        raise _invalid("trộn offset/depth với distance/within")
    if name in ("depth", "within") and cur["pattern"] is not None \
            and value < len(cur["pattern"]):
        raise _invalid(f"{name} {value} < độ dài content {len(cur['pattern'])}")


def _build_contents(contents):
    return tuple(
        ContentSpec(
            pattern=c["pattern"], nocase=c["seen"].get("nocase", False),
            offset=c["seen"].get("offset"), depth=c["seen"].get("depth"),
            distance=c["seen"].get("distance"), within=c["seen"].get("within"),
            relative="distance" in c["seen"] or "within" in c["seen"])
        for c in contents if c["pattern"] is not None)


# ---- flow, flags, dsize (Requirement 5.6, 5.7, 12.4, 12.8, 12.9)

_FLOW_DIRECTIONS = ("to_server", "to_client")
_FLOW_STATES = ("established", "not_established")
_FLAG_LETTERS = frozenset("FSRPAUCE")


def _parse_flow(raw):
    """`flow:to_server,established` -> FlowSpec; tham số lạ -> unsupported, mâu thuẫn -> invalid."""
    if not raw:
        raise _invalid("flow thiếu tham số")
    params = [p.strip() for p in raw.split(",")]
    if "" in params:
        raise _invalid(f"flow có tham số rỗng: {_show(raw)}")
    for pair in (_FLOW_DIRECTIONS, _FLOW_STATES):
        if pair[0] in params and pair[1] in params:
            raise _invalid(f"flow có hai tham số mâu thuẫn {pair[0]} và {pair[1]}")
    for param in params:
        if param not in _FLOW_DIRECTIONS + _FLOW_STATES:
            raise _unsupported(f"flow tham số {_show(param)}")
    return FlowSpec(
        direction=next((p for p in params if p in _FLOW_DIRECTIONS), None),
        state=next((p for p in params if p in _FLOW_STATES), None))


def _parse_flags(raw):
    """`flags:[!|*|+]<FSRPAUCE0>[,<mask>]` -> FlagsSpec (Snort 2.9 §3.6.8)."""
    if not raw:
        raise _invalid("flags thiếu giá trị")
    if raw[0] == "!":
        raise _unsupported("flags phủ định")
    mode = {"+": "all", "*": "any"}.get(raw[0], "exact")
    body = raw[1:] if raw[0] in "+*" else raw
    letters, comma, mask = body.partition(",")
    if "," in mask:
        raise _invalid(f"flags có quá một dấu ',': {_show(raw)}")
    if not letters:
        raise _invalid(f"flags thiếu cờ: {_show(raw)}")
    if letters == "0":
        flags = frozenset()
    else:
        for ch in letters:
            if ch not in _FLAG_LETTERS:
                raise _invalid(f"flags {_show(raw)}: ký tự {_show(ch)} ngoài FSRPAUCE0"
                               if ch != "0" else f"flags {_show(raw)}: '0' đi cùng cờ khác")
        flags = frozenset(letters)
    if comma and not mask:
        raise _invalid(f"flags thiếu mặt nạ sau ',': {_show(raw)}")
    for ch in mask:
        if ch not in _FLAG_LETTERS:
            raise _invalid(f"flags {_show(raw)}: mặt nạ có ký tự {_show(ch)} ngoài FSRPAUCE")
    return FlagsSpec(mode=mode, flags=flags, mask=frozenset(mask))


def _dsize_number(text, raw):
    if not _is_uint(text):
        raise _invalid(f"dsize sai cú pháp: {_show(raw)}")
    return _to_int(text, "dsize")


def _parse_dsize(raw):
    """`dsize:N` | `<N` | `>N` | `N<>M` -> DsizeSpec (Snort 2.9 §3.6.7, biên bao gồm)."""
    if not raw:
        raise _invalid("dsize thiếu giá trị")
    if "<>" in raw:
        low, _, high = raw.partition("<>")
        a, b = _dsize_number(low.strip(), raw), _dsize_number(high.strip(), raw)
        if a > b:
            raise _invalid(f"dsize {a}<>{b}: biên dưới {a} lớn hơn biên trên {b}")
        return DsizeSpec("range", a, b)
    if raw[0] == "<":
        return DsizeSpec("lt", _dsize_number(raw[1:].strip(), raw))
    if raw[0] == ">":
        return DsizeSpec("gt", _dsize_number(raw[1:].strip(), raw))
    return DsizeSpec("eq", _dsize_number(raw, raw))


# tên option -> hàm đọc giá trị; tên ngoài bảng này là keyword ngoài phạm vi (3.3)
_HANDLERS = {
    "sid": _parse_sid,
    "rev": _parse_rev,
    "priority": _parse_priority,
    "msg": _parse_msg,
    "classtype": _parse_classtype,
    "flow": _parse_flow,
    "flags": _parse_flags,
    "dsize": _parse_dsize,
}
# option chỉ được xuất hiện một lần (Requirement 5.8)
_UNIQUE = {"sid", "rev", "msg", "priority", "classtype", "flow", "flags", "dsize"}


def _read_options(found, options):
    """Duyệt option theo thứ tự rule, trả {tên: giá trị} của những option đọc được."""
    values = {}
    seen = set()
    contents = []                  # dict content đang dựng, theo thứ tự rule
    for name, raw in options:
        if name == "content":
            contents.append(_new_content(found, raw))
            continue
        if name in _MODIFIERS:
            found.run(_apply_modifier, contents[-1] if contents else None, name, raw)
            continue
        handler = _HANDLERS.get(name)
        if handler is None:
            found.unsupported.append(f"keyword {_show(name)}")   # ghi rồi duyệt tiếp (3.3)
            continue
        if name in _UNIQUE:
            if name in seen:
                found.invalid.append(f"option {name} xuất hiện hai lần")
                continue
            seen.add(name)
        value = found.run(handler, raw)
        if value is not None:
            values[name] = value
    if "sid" not in seen:
        found.invalid.append("thiếu sid")
    values["contents"] = _build_contents(contents)
    return values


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

    values = _read_options(found, options)

    verdict = found.outcome()
    if verdict is not None:
        return verdict
    return ParseOutcome("valid", None, Rule(
        order=0, file=file, line=line, action=action, protocol=protocol,
        src_addr=src_addr, src_ports=src_ports, direction=direction,
        dst_addr=dst_addr, dst_ports=dst_ports, options=tuple(options),
        sid=values["sid"], rev=values.get("rev"), priority=values.get("priority"),
        msg=values.get("msg"), classtype=values.get("classtype"),
        contents=values["contents"], flow=values.get("flow"),
        flags=values.get("flags"), dsize=values.get("dsize")))
