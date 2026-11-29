"""Matching Engine: đối chiếu MỘT rule với MỘT event (design §Matching Engine, ADR-35, ADR-36).

`match` chạy năm bước theo thứ tự cố định header -> flow -> flags -> dsize -> content và dừng ở bước
đầu tiên không thoả (Requirement 7.5). Thiếu dữ liệu ở bước nào thì bước đó không thoả, không ném.
Module không in, không ghi log (Requirement 14.3): số liệu đi qua dict `counters` do bên gọi đưa vào.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class ContentHit:
    pattern: bytes
    data: bytes                 # byte thật trong payload (khác pattern khi nocase)
    offset: int                 # vị trí byte đầu
    end: int                    # vị trí ngay sau byte cuối
    nocase: bool


@dataclass(frozen=True)
class OptionHit:
    name: str                   # "flow" | "flags" | "dsize"
    rule: str                   # giá trị thô trong rule
    event: object               # giá trị tương ứng của event (kiểu JSON)


@dataclass(frozen=True)
class MatchResult:
    contents: tuple             # ContentHit, theo thứ tự content trong rule
    options: tuple              # OptionHit, theo thứ tự option trong rule


def _bump(counters, name):
    counters[name] = counters.get(name, 0) + 1


# ---- bước 1: header (Requirement 7)

def _in_addr(spec, ip):
    """CIDR: `(ip & mask) == net`; /0 -> mask 0 khớp mọi IP, /32 -> mask toàn 1."""
    mask = (0xFFFFFFFF << (32 - spec.prefix)) & 0xFFFFFFFF
    return (ip & mask) == spec.net


def _in_ports(spec, port):
    return spec.low <= port <= spec.high


def _one_way(rule, src_ip, dst_ip, sp, dp):
    """Một chiều: nguồn event thuộc "nguồn" rule và đích event thuộc "đích" rule."""
    if not (_in_addr(rule.src_addr, src_ip) and _in_addr(rule.dst_addr, dst_ip)):
        return False
    if rule.protocol == "ip":                        # rule `ip` bỏ qua port (7.7)
        return True
    return _in_ports(rule.src_ports, sp) and _in_ports(rule.dst_ports, dp)


def header_matches(rule, view):
    if view.src_ip is None or view.dst_ip is None or view.network_proto != "IPv4":
        return False                                 # 7.6
    if rule.protocol != "ip":
        if view.proto != rule.protocol or view.src_port is None or view.dst_port is None:
            return False
    s, d, sp, dp = view.src_ip, view.dst_ip, view.src_port, view.dst_port
    if _one_way(rule, s, d, sp, dp):
        return True
    return rule.direction == "<>" and _one_way(rule, d, s, dp, sp)     # chiều hoán đổi chỉ với `<>`


# ---- bước 2: flow (Requirement 8, ADR-36)

_ESTABLISHED = ("ESTABLISHED", "CLOSING")                # TCP established
_NOT_ESTABLISHED = ("HANDSHAKE", "CLOSED", "RESET")


def _count(ctx, key):
    value = ctx.get(key)
    return value if type(value) is int else None


def _state_ok(spec, view):
    """`established` / `not_established` theo bảng ánh xạ; thiếu dữ liệu -> False."""
    want = spec.state == "established"
    if view.proto == "tcp":
        state = view.flow.get("state")
        if state in _ESTABLISHED:
            return want
        return state in _NOT_ESTABLISHED and not want
    if view.proto == "udp":
        fwd = _count(view.flow, "forward_packet_count")
        back = _count(view.flow, "backward_packet_count")
        if fwd is None or back is None:
            return False                             # 8.9
        return (fwd > 0 and back > 0) == want
    return False


def flow_matches(spec, view):
    if spec is None:
        return True                                  # 8.4
    if view.flow is None:
        return False                                 # 8.5
    if spec.direction is not None:
        wanted = "forward" if spec.direction == "to_server" else "backward"
        if view.flow.get("direction") != wanted:
            return False
    return spec.state is None or _state_ok(spec, view)


# ---- bước 3, 4: flags, dsize (Requirement 12)

# Chữ cái cờ của Snort (rule) -> tên cờ trong event bài 1 (idps/decode/tcp.py: TCP_FLAGS).
FLAG_NAMES = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
              "A": "ACK", "U": "URG", "C": "CWR", "E": "ECE"}


def flags_matches(spec, view):
    if spec is None:
        return True
    if view.proto != "tcp" or view.flags is None:
        return False                                 # 12.3, 12.5
    want = {FLAG_NAMES[ch] for ch in spec.flags}
    if spec.mode == "all":                           # `+`: có đủ, thừa cờ khác không sao
        return want <= view.flags
    if spec.mode == "any":                           # `*`: có ít nhất một
        return bool(want & view.flags)
    mask = {FLAG_NAMES[ch] for ch in spec.mask}
    return (view.flags - mask) == want               # đúng bằng; `0` thì want rỗng


def dsize_matches(spec, view):
    if spec is None:
        return True
    n = view.payload_len
    if n is None:
        return False                                 # 12.5
    if spec.op == "eq":
        return n == spec.a
    if spec.op == "lt":
        return n < spec.a
    if spec.op == "gt":
        return n > spec.a
    return spec.a <= n <= spec.b                     # `N<>M`, biên bao gồm


def _option_hits(rule, view):
    """Giá trị rule + giá trị event của flow/flags/dsize, theo thứ tự trong rule (Requirement 14.5)."""
    event_value = {
        "flow": lambda: None if view.flow is None else
                {"direction": view.flow.get("direction"), "state": view.flow.get("state")},
        "flags": lambda: sorted(view.flags or ()),
        "dsize": lambda: view.payload_len,
    }
    return tuple(OptionHit(name, raw, event_value[name]())
                 for name, raw in rule.options if name in event_value)


# ---- bước 5: content (Requirement 9, 10, 11; ADR-35)

def _window(spec, length, prev_end):
    """(start, end) của vùng tìm content `spec`; vị trí hợp lệ i thoả start <= i, i + n <= end.

    Mốc tính trước rồi mới kẹp về 0 (9.7): đầu cuối cửa sổ cố định ở base+depth/within, không trượt.
    Content đầu tiên có `distance`/`within` thì prev_end = 0 (10.6).
    """
    if spec.relative:
        base = prev_end + (spec.distance or 0)
        stop = base + spec.within if spec.within is not None else length
    else:
        base = spec.offset or 0
        stop = base + spec.depth if spec.depth is not None else length
    return max(0, base), min(stop, length)


def _positions(spec, pattern, hay, prev_end):
    """Mọi vị trí khớp hợp lệ của content, tăng dần (`pattern`/`hay` đã hạ chữ nếu nocase)."""
    start, end = _window(spec, len(hay), prev_end)
    if start >= len(hay) or end <= start:            # 9.6; `end <= start` cũng chặn `find` hiểu end âm
        return
    i = hay.find(pattern, start, end)
    while i != -1:
        yield i
        i = hay.find(pattern, i + 1, end)


def _solve(items, k, prev_end, failed, chosen):
    """Quay lui: chọn vị trí cho content k rồi k+1...; `chosen` giữ lời giải trái nhất khi trả True.

    `items[k]` = (spec, pattern, hay). `failed` nhớ trạng thái đã thử hết mà không ra lời giải (ADR-35):
    - content tuyệt đối không phụ thuộc prev_end -> nhớ theo k;
    - content tương đối có `within` -> nhớ theo (k, prev_end);
    - content tương đối không `within`: prev_end lớn hơn chỉ làm cửa sổ co lại (đầu cuối cố định ở hết payload)
      nên chỉ cần nhớ prev_end nhỏ nhất đã hỏng, mọi prev_end >= nó đều hỏng.
    """
    if k == len(items):
        return True
    spec, pattern, hay = items[k]
    shrinking = spec.relative and spec.within is None
    key = k if shrinking else (k, prev_end if spec.relative else None)
    if key in failed and (not shrinking or prev_end >= failed[key]):
        return False
    for i in _positions(spec, pattern, hay, prev_end):
        chosen.append(i)
        if _solve(items, k + 1, i + len(pattern), failed, chosen):
            return True
        chosen.pop()
    failed[key] = min(failed.get(key, prev_end), prev_end)
    return False


def content_hits(contents, payload):
    """Tuple ContentHit của lời giải trái nhất, hoặc None nếu không đặt được."""
    if not payload:
        return None                                  # 9.5, 11.3
    lowered = payload.lower()                        # bytes.lower chỉ đổi A-Z (9.2)
    items = [(c, c.pattern.lower(), lowered) if c.nocase else (c, c.pattern, payload)
             for c in contents]
    if any(pattern not in hay for _, pattern, hay in items):
        return None                                  # có content không xuất hiện đâu cả: khỏi quay lui
    chosen = []
    if not _solve(items, 0, 0, {}, chosen):
        return None
    return tuple(ContentHit(c.pattern, payload[i:i + len(c.pattern)], i, i + len(c.pattern), c.nocase)
                 for c, i in zip(contents, chosen))


# ---- khung match

def match(rule, view, counters):
    """MatchResult nếu rule khớp event, `None` nếu không. Không ném với event thiếu trường."""
    if not header_matches(rule, view):
        _bump(counters, "header_rejects")
        return None
    if not (flow_matches(rule.flow, view) and flags_matches(rule.flags, view)
            and dsize_matches(rule.dsize, view)):
        return None
    hits = ()
    if rule.contents:
        _bump(counters, "content_checks")
        hits = content_hits(rule.contents, view.payload)
        if hits is None:
            return None
    return MatchResult(contents=hits, options=_option_hits(rule, view))
