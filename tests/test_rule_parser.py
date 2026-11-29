"""Rule Parser: khung rule, header, option (Requirement 3, 4, 5, 12)."""
import pytest

from idps.detect.parser import parse_rule


def parse(text):
    return parse_rule(text, "t.rules", 1)


def hdr(header, options="sid:1;"):
    """Ghép header + option; header đủ 7 thành phần."""
    return parse(f"{header} ({options})")


GOOD = "alert tcp any any -> any 80"


# ---------------------------------------------------------------- 2.1 khung rule

@pytest.mark.parametrize("text, word", [
    ('alert tcp any any -> any 80 sid:1;)', "'('"),             # thiếu (
    ('alert tcp any any -> any 80 (sid:1;', "')'"),             # thiếu )
    ('alert tcp any any -> any 80 (sid:1)', "';'"),             # option cuối thiếu ;
    ('alert tcp any any -> any 80 (msg:"abc; sid:1;)', "nháy"),  # nháy không đóng
    ('alert tcp any any -> any 80 (sid:1;) x', "sau ')'"),      # rác sau )
    ('alert tcp any any -> 80 (sid:1;)', "6"),                  # 6 token
    ('', "rỗng"),
])
def test_frame_errors_are_invalid(text, word):
    out = parse(text)
    assert out.status == "invalid" and word in out.reason and out.rule is None


@pytest.mark.parametrize("header", [
    "alert tcp any any <- any 80",
    "alert tcp any 70000 -> any 80",
    "alert tcp any 90:80 -> any 80",
    "alert tcp 1.2.3.4/33 any -> any 80",
    "alert tcp 1.2.3.256 any -> any 80",
    "alert tcp 1.2.3 any -> any 80",
    "alert tcp any : -> any 80",
    "alert tcp any 1:2:3 -> any 80",
])
def test_header_invalid(header):
    out = hdr(header)
    assert out.status == "invalid"


def test_header_invalid_reasons_name_the_bad_value():
    assert "'<-'" in hdr("alert tcp any any <- any 80").reason
    assert "70000" in hdr("alert tcp any 70000 -> any 80").reason
    assert "90:80" in hdr("alert tcp any 90:80 -> any 80").reason
    assert "/33" in hdr("alert tcp 1.2.3.4/33 any -> any 80").reason
    assert "256" in hdr("alert tcp 1.2.3.256 any -> any 80").reason


@pytest.mark.parametrize("header, word", [
    ("drop tcp any any -> any 80", "drop"),
    ("alert icmp any any -> any 80", "icmp"),
    ("alert tcp any any -> any [80,443]", "danh sách"),
    ("alert tcp !1.2.3.4 any -> any 80", "phủ định"),
    ("alert tcp $HOME_NET any -> any 80", "biến"),
    ("alert tcp any $HTTP_PORTS -> any 80", "biến"),
    ("alert tcp any any -> ::1 80", "IPv6"),
    ("alert tcp any !80 -> any 80", "phủ định"),
])
def test_header_unsupported(header, word):
    out = hdr(header)
    assert out.status == "unsupported" and word in out.reason


def test_header_invalid_beats_unsupported():
    out = hdr("drop tcp any 70000 -> any 80")
    assert out.status == "invalid" and "70000" in out.reason


def test_header_valid_fields():
    out = hdr("alert tcp 10.1.2.3/24 :1023 <> 192.168.0.1 1024:")
    assert out.status == "valid" and out.reason is None
    rule = out.rule
    assert (rule.action, rule.protocol, rule.direction) == ("alert", "tcp", "<>")
    assert (rule.src_addr.net, rule.src_addr.prefix) == (0x0A010200, 24)   # đã che bằng prefix
    assert (rule.dst_addr.net, rule.dst_addr.prefix) == (0xC0A80001, 32)
    assert (rule.src_ports.low, rule.src_ports.high, rule.src_ports.kind) == (0, 1023, "range")
    assert (rule.dst_ports.low, rule.dst_ports.high, rule.dst_ports.kind) == (1024, 65535, "range")
    assert (rule.file, rule.line, rule.order) == ("t.rules", 1, 0)


def test_header_any_single_and_slash_edges():
    rule = hdr("alert ip any any -> 0.0.0.0/0 80").rule
    assert rule.protocol == "ip"
    assert (rule.src_addr.net, rule.src_addr.prefix) == (0, 0)
    assert (rule.src_ports.low, rule.src_ports.high, rule.src_ports.kind) == (0, 65535, "any")
    assert (rule.dst_ports.low, rule.dst_ports.high, rule.dst_ports.kind) == (80, 80, "single")
    assert hdr("alert udp 1.2.3.4/32 53:53 -> any 0").rule.src_ports.kind == "range"


def test_options_keep_order_and_raw_text():
    rule = parse('alert tcp any any -> any 80 (msg:"a;b"; rev:2; sid:1;)').rule
    assert rule.options == (("msg", '"a;b"'), ("rev", "2"), ("sid", "1"))
    assert isinstance(rule.options, tuple)


def test_semicolon_inside_quotes_does_not_split():
    out = parse(r'alert tcp any any -> any 80 (msg:"x\"; y"; sid:1;)')
    assert out.status == "valid" and len(out.rule.options) == 2


def test_spaces_and_empty_options_are_tolerated():
    out = parse("  alert   tcp any any -> any 80  (  sid:1 ;; )  ")
    assert out.status == "valid" and out.rule.options == (("sid", "1"),)


def test_huge_numbers_do_not_crash():
    out = hdr("alert tcp any 1" + "0" * 5000 + " -> any 80")
    assert out.status == "invalid"


# ---------------------------------------------------------------- 2.2 nhận dạng rule

def opts(options):
    return parse(f"{GOOD} ({options})")


def test_identification_options_are_read():
    rule = opts(r'msg:"Say \"hi\"\; ok"; sid:1000001; rev:3; priority:2; classtype:web-application-attack;').rule
    assert (rule.sid, rule.rev, rule.priority) == (1000001, 3, 2)
    assert rule.msg == 'Say "hi"; ok'
    assert rule.classtype == "web-application-attack"


def test_missing_rev_and_msg_are_none_but_valid():
    out = opts("sid:5;")
    assert out.status == "valid"
    rule = out.rule
    assert (rule.sid, rule.rev, rule.msg, rule.priority, rule.classtype) == (5, None, None, None, None)


def test_unknown_keyword_is_unsupported_and_named():
    out = opts('msg:"x"; pcre:"/a/"; sid:1;')
    assert out.status == "unsupported" and "pcre" in out.reason


def test_unsupported_plus_invalid_is_invalid():
    out = opts('pcre:"/a/";')                     # thiếu sid
    assert out.status == "invalid" and out.reason == "thiếu sid"


@pytest.mark.parametrize("options, word", [
    ("sid:0;", "sid"),
    ("sid:x;", "'x'"),
    ("sid:-1;", "'-1'"),
    ("sid;", "sid"),
    ("sid:1; sid:2;", "hai lần"),
    ("sid:1; rev:0;", "rev"),
    ("sid:1; rev:1; rev:2;", "hai lần"),
    ("sid:1; priority:abc;", "priority"),
    ("sid:1; msg:abc;", "nháy kép"),
    ("sid:1; msg:\"abc;", "nháy"),
    ("sid:1; msg:\"a\"; msg:\"b\";", "hai lần"),
    ("sid:1; classtype:;", "classtype"),
    ("sid:1; classtype:a; classtype:b;", "hai lần"),
    ("sid:" + "9" * 40 + ";", "quá lớn"),
])
def test_identification_invalid(options, word):
    out = opts(options)
    assert out.status == "invalid" and word in out.reason, out.reason


def test_option_names_in_reason_are_ascii_safe():
    out = opts("sid:1; bad\x00name:1;")
    assert out.status == "unsupported" and out.reason.isascii() and "\x00" not in out.reason


# ---------------------------------------------------------------- 2.3 content

def content(options):
    return opts(options + " sid:1;")


def test_decode_content_hex_and_escapes():
    from idps.detect.parser import decode_content
    assert decode_content("|0D 0A|") == b"\r\n"
    assert decode_content(r"a\;b") == b"a;b"
    assert decode_content(r'say \"hi\" \\') == b'say "hi" \\'
    assert decode_content("GET |20|/") == b"GET  /"
    assert decode_content("|41 42|C|4344|") == b"ABCCD"
    assert decode_content("|4a4B|") == b"JK"
    assert decode_content("é") == "é".encode()
    assert decode_content("") == b""


def test_content_in_rule_is_decoded():
    rule = content(r'content:"|0D 0A|"; content:"a\;b";').rule
    assert [c.pattern for c in rule.contents] == [b"\r\n", b"a;b"]
    assert isinstance(rule.contents, tuple)


def test_modifiers_attach_to_preceding_content():
    rule = content('content:"GET"; nocase; offset:1; depth:10; content:"../"; distance:-2; within:5;').rule
    first, second = rule.contents
    assert (first.nocase, first.offset, first.depth, first.relative) == (True, 1, 10, False)
    assert (first.distance, first.within) == (None, None)
    assert (second.nocase, second.distance, second.within, second.relative) == (False, -2, 5, True)
    assert (second.offset, second.depth) == (None, None)
    assert [n for n, _ in rule.options] == ["content", "nocase", "offset", "depth", "content",
                                            "distance", "within", "sid"]
    assert ("nocase", None) in rule.options


def test_rule_without_content_has_empty_tuple():
    assert content("").rule.contents == ()


@pytest.mark.parametrize("options, word", [
    ('content:"|4|";', "|4|"),                     # số chữ số lẻ
    ('content:"|ZZ|";', "ZZ"),
    ('content:"|41";', "'|' đóng"),
    ('content:"||";', "rỗng"),
    ('nocase; content:"a";', "nocase"),            # modifier trước content
    ('offset:1; content:"a";', "offset"),
    ('content:"a"; offset:1; distance:1;', "trộn offset/depth với distance/within"),
    ('content:"abc"; within:5; offset:0;', "trộn"),
    ('content:"";', "rỗng"),
    ('content:abc;', "nháy kép"),
    ('content;', "nháy kép"),
    ('content:"a" "b";', "nháy kép chưa"),
    (r'content:"a\qb";', r"\q"),
    ('content:"abc"; depth:2;', "depth 2 < độ dài content 3"),
    ('content:"abc"; content:"x"; within:0;', "within 0"),
    ('content:"a"; offset:x;', "'x'"),
    ('content:"a"; depth;', "depth"),
    ('content:"a"; nocase; nocase;', "hai lần"),
    ('content:"a"; offset:1; offset:2;', "hai lần"),
    ('content:"a"; nocase:1;', "nocase"),
])
def test_content_invalid(options, word):
    out = content(options)
    assert out.status == "invalid" and word in out.reason, out.reason


def test_depth_error_names_both_numbers():
    reason = content('content:"abc"; depth:2;').reason
    assert "2" in reason and "3" in reason


def test_negated_content_is_unsupported_and_modifiers_do_not_orphan():
    out = content('content:!"x"; nocase;')
    assert out.status == "unsupported" and out.reason == "content phủ định"


def test_negated_content_with_bad_syntax_is_invalid():
    assert content('content:!x;').status == "invalid"
    assert content('content:!"|4|";').status == "invalid"


def test_hex_pattern_length_counts_bytes_for_depth():
    assert content('content:"|41 42 43|"; depth:3;').status == "valid"
    assert content('content:"|41 42 43|"; depth:2;').status == "invalid"


def test_content_raw_bytes_survive_surrogateescape():
    text = b'alert tcp any any -> any 80 (content:"\xff\xfe"; sid:1;)'.decode("utf-8", "surrogateescape")
    assert parse(text).rule.contents[0].pattern == b"\xff\xfe"


# ---------------------------------------------------------------- 2.4 flow, flags, dsize

def test_flow_parsed():
    flow = content("flow:to_server,established;").rule.flow
    assert (flow.direction, flow.state) == ("to_server", "established")
    flow = content("flow: not_established ;").rule.flow
    assert (flow.direction, flow.state) == (None, "not_established")
    assert content("").rule.flow is None


@pytest.mark.parametrize("options, word", [
    ("flow:to_server,to_client;", "to_server và to_client"),
    ("flow:established,not_established;", "established và not_established"),
    ("flow;", "flow"),
    ("flow:to_server,;", "rỗng"),
    ("flow:to_server; flow:established;", "hai lần"),
])
def test_flow_invalid(options, word):
    out = content(options)
    assert out.status == "invalid" and word in out.reason, out.reason


@pytest.mark.parametrize("param", ["from_client", "from_server", "stateless", "no_stream"])
def test_flow_unsupported_param_is_named(param):
    out = content(f"flow:{param},established;")
    assert out.status == "unsupported" and param in out.reason


def test_flags_parsed():
    flags = content("flags:SA,CE;").rule.flags
    assert (flags.mode, flags.flags, flags.mask) == ("exact", frozenset("SA"), frozenset("CE"))
    assert content("flags:+S;").rule.flags.mode == "all"
    assert content("flags:*FR;").rule.flags.mode == "any"
    zero = content("flags:0;").rule.flags
    assert (zero.mode, zero.flags, zero.mask) == ("exact", frozenset(), frozenset())
    assert content("flags:S;").rule.flags.mask == frozenset()
    assert content("flags:+0;").status == "valid"       # tập rỗng, bộ chỉnh + (Snort cho phép)


@pytest.mark.parametrize("options, word", [
    ("flags:0S;", "'0'"),
    ("flags:SX;", "'X'"),
    ("flags:;", "flags"),
    ("flags:+;", "thiếu cờ"),
    ("flags:S,;", "mặt nạ"),
    ("flags:S,C,E;", "dấu ','"),
    ("flags:S,X;", "'X'"),
    ("flags:s;", "'s'"),
    ("flags:S; flags:A;", "hai lần"),
])
def test_flags_invalid(options, word):
    out = content(options)
    assert out.status == "invalid" and word in out.reason, out.reason


def test_flags_negation_is_unsupported():
    out = content("flags:!S;")
    assert out.status == "unsupported" and out.reason == "flags phủ định"


def test_dsize_parsed():
    d = content("dsize:>5;").rule.dsize
    assert (d.op, d.a, d.b) == ("gt", 5, None)
    d = content("dsize:<5;").rule.dsize
    assert (d.op, d.a) == ("lt", 5)
    d = content("dsize:5;").rule.dsize
    assert (d.op, d.a) == ("eq", 5)
    d = content("dsize:10<>20;").rule.dsize
    assert (d.op, d.a, d.b) == ("range", 10, 20)
    assert content("dsize:7<>7;").rule.dsize.op == "range"


@pytest.mark.parametrize("options, word", [
    ("dsize:10<>5;", "10"),
    ("dsize:abc;", "'abc'"),
    ("dsize:>;", "dsize"),
    ("dsize:<>5;", "dsize"),
    ("dsize:5<>;", "dsize"),
    ("dsize:-1;", "'-1'"),
    ("dsize:1<>2<>3;", "dsize"),
    ("dsize;", "dsize"),
    ("dsize:5; dsize:6;", "hai lần"),
])
def test_dsize_invalid(options, word):
    out = content(options)
    assert out.status == "invalid" and word in out.reason, out.reason


def test_dsize_range_error_names_both_bounds():
    reason = content("dsize:10<>5;").reason
    assert "10" in reason and "5" in reason


def test_invalid_beats_unsupported_across_options():
    out = content("flow:from_client; flags:0S;")
    assert out.status == "invalid" and "'0'" in out.reason


# ---------------------------------------------------------------- 2.5 property tests
# Không dùng hypothesis: mỗi property là vòng lặp random.Random(seed) cố định nên chạy
# lại ra đúng dãy ca cũ. "Tham chiếu" (ipaddress, bảng cờ) viết độc lập với parser.

import ipaddress
import random

from idps.detect.parser import decode_content
from idps.detect.rule import (AddrSpec, ContentSpec, DsizeSpec, FlagsSpec, FlowSpec,
                              PortSpec, Rule, render_bytes)

ROUNDS = 500
TEXT = "abcdefghijklmnopqrstuvwxyz0123456789 /._-:=,é"     # không có " ; \ |


def gen_addr(rng):
    kind = rng.choice(["any", "host", "cidr"])
    if kind == "any":
        return "any", AddrSpec(0, 0)
    octets = [rng.randrange(256) for _ in range(4)]
    ip = ".".join(map(str, octets))
    if kind == "host":
        return ip, AddrSpec(int(ipaddress.ip_address(ip)), 32)
    prefix = rng.randrange(33)
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return f"{ip}/{prefix}", AddrSpec(int(net.network_address), prefix)


def gen_port(rng):
    kind = rng.choice(["any", "single", "range", "upto", "from"])
    a, b = sorted((rng.randrange(65536), rng.randrange(65536)))
    if kind == "any":
        return "any", PortSpec(0, 65535, "any")
    if kind == "single":
        return str(a), PortSpec(a, a, "single")
    if kind == "range":
        return f"{a}:{b}", PortSpec(a, b, "range")
    if kind == "upto":
        return f":{b}", PortSpec(0, b, "range")
    return f"{a}:", PortSpec(a, 65535, "range")


def gen_content(rng):
    """-> (pattern, raw đã có nháy, [(tên, raw)] của content + modifier, ContentSpec)."""
    pattern, text = b"", ""
    for _ in range(rng.randint(1, 4)):
        piece = rng.choice(["text", "hex", "esc"])
        if piece == "text":
            chunk = "".join(rng.choice(TEXT) for _ in range(rng.randint(1, 6)))
            pattern += chunk.encode()
            text += chunk
        elif piece == "hex":
            data = bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
            pattern += data
            text += "|" + rng.choice([" ".join(f"{b:02X}" for b in data), data.hex()]) + "|"
        else:
            ch = rng.choice('";\\')
            pattern += ch.encode()
            text += "\\" + ch
    raw = f'"{text}"'
    n = len(pattern)
    mods = []
    nocase = rng.random() < 0.4
    if nocase:
        mods.append(("nocase", None))
    values = {}
    group = rng.choice(["none", "abs", "rel"])
    names = ("offset", "depth") if group == "abs" else ("distance", "within")
    if group != "none":
        for name in names:
            if rng.random() < 0.6 or name == names[0]:
                if name in ("offset", "distance"):
                    values[name] = rng.randint(-5, 20)
                else:
                    values[name] = n + rng.randint(0, 30)
                mods.append((name, str(values[name])))
    rng.shuffle(mods)
    spec = ContentSpec(pattern, nocase=nocase, offset=values.get("offset"),
                       depth=values.get("depth"), distance=values.get("distance"),
                       within=values.get("within"),
                       relative="distance" in values or "within" in values)
    return pattern, [("content", raw)] + mods, spec


def gen_flags(rng):
    mode = rng.choice(["", "+", "*"])
    if rng.random() < 0.15:
        letters, flags = "0", frozenset()
    else:
        picked = rng.sample("FSRPAUCE", rng.randint(1, 8))
        letters, flags = "".join(picked), frozenset(picked)
    mask = ""
    if rng.random() < 0.4:
        mask = "".join(rng.sample("FSRPAUCE", rng.randint(1, 3)))
    raw = mode + letters + ("," + mask if mask else "")
    kind = {"": "exact", "+": "all", "*": "any"}[mode]
    return raw, FlagsSpec(kind, flags, frozenset(mask))


def gen_dsize(rng):
    a, b = sorted((rng.randrange(70000), rng.randrange(70000)))
    kind = rng.choice(["eq", "lt", "gt", "range"])
    if kind == "range":
        return f"{a}<>{b}", DsizeSpec("range", a, b)
    prefix = {"eq": "", "lt": "<", "gt": ">"}[kind]
    return f"{prefix}{a}", DsizeSpec(kind, a)


def gen_msg(rng):
    value, raw = "", ""
    for _ in range(rng.randint(0, 12)):
        ch = rng.choice(TEXT + '";\\()')
        value += ch
        raw += "\\" + ch if ch in '";\\' else ch
    return value, f'"{raw}"'


def gen_rule(rng):
    """Sinh một rule trong phạm vi -> (tokens header, danh sách option, Rule mong đợi)."""
    proto = rng.choice(["tcp", "udp", "ip"])
    (sa, src_addr), (sp, src_ports) = gen_addr(rng), gen_port(rng)
    (da, dst_addr), (dp, dst_ports) = gen_addr(rng), gen_port(rng)
    direction = rng.choice(["->", "<>"])
    tokens = ["alert", proto, sa, sp, direction, da, dp]

    sid = rng.randint(1, 2 ** 32)
    units = [[("sid", str(sid))]]
    extra = {}
    if rng.random() < 0.6:
        extra["rev"] = rng.randint(1, 50)
        units.append([("rev", str(extra["rev"]))])
    if rng.random() < 0.6:
        extra["priority"] = rng.randint(1, 10)
        units.append([("priority", str(extra["priority"]))])
    if rng.random() < 0.6:
        extra["msg"], raw = gen_msg(rng)
        units.append([("msg", raw)])
    if rng.random() < 0.4:
        extra["classtype"] = rng.choice(["web-application-attack", "misc-activity", "x"])
        units.append([("classtype", extra["classtype"])])
    if rng.random() < 0.4:
        parts = [p for p in (rng.choice(["to_server", "to_client"]) if rng.random() < .7 else None,
                             rng.choice(["established", "not_established"]) if rng.random() < .7 else None)
                 if p] or ["established"]
        rng.shuffle(parts)
        direction_, state = None, None
        for p in parts:
            if p.startswith("to_"):
                direction_ = p
            else:
                state = p
        extra["flow"] = FlowSpec(direction_, state)
        units.append([("flow", ",".join(parts))])
    if rng.random() < 0.4:
        raw, extra["flags"] = gen_flags(rng)
        units.append([("flags", raw)])
    if rng.random() < 0.4:
        raw, extra["dsize"] = gen_dsize(rng)
        units.append([("dsize", raw)])
    specs = {}                    # chỉ số unit -> ContentSpec mong đợi
    for _ in range(rng.randint(0, 3)):
        _, group, spec = gen_content(rng)
        specs[len(units)] = spec
        units.append(group)
    order = list(range(len(units)))
    rng.shuffle(order)            # content giữ liền với modifier của nó vì chung một unit
    options = [opt for i in order for opt in units[i]]
    contents = [specs[i] for i in order if i in specs]
    rule = Rule(order=0, file="t.rules", line=7, action="alert", protocol=proto,
                src_addr=src_addr, src_ports=src_ports, direction=direction,
                dst_addr=dst_addr, dst_ports=dst_ports, options=tuple(options),
                sid=sid, rev=extra.get("rev"), priority=extra.get("priority"),
                msg=extra.get("msg"), classtype=extra.get("classtype"),
                contents=tuple(contents), flow=extra.get("flow"),
                flags=extra.get("flags"), dsize=extra.get("dsize"))
    return tokens, options, rule


def render(rng, tokens, options):
    """Ghép text rule; khoảng trắng quanh `;` thay đổi ngẫu nhiên."""
    sep = rng.choice(["; ", ";", " ; "])
    body = sep.join(n if r is None else f"{n}:{r}" for n, r in options) + ";"
    return " ".join(tokens) + " (" + body + ")"


def test_property_3_parser_is_total():
    """Property 3: mọi chuỗi vào -> đúng một trạng thái, có lý do khi không valid, không ném."""
    rng = random.Random(3)
    pool = list('abc ;:"\\|()->,<>$!/[]0123456789.') + ["alert tcp any any -> any 80 ",
                                                         "content:", "sid:", "\x00", "\xff", "\n", "é", "\udcff"]
    inputs = ["".join(rng.choice(pool) for _ in range(rng.randint(0, 80))) for _ in range(ROUNDS)]
    for _ in range(100):                                        # rule thật bị cắt ngang
        text = render(rng, *gen_rule(rng)[:2])
        inputs.append(text[:rng.randrange(len(text) + 1)])
    inputs += ["\x00\xff" * 500_000, "(" * 1_000_000, '"' * 1_000_000, "\\" * 1_000_000,
               ";" * 1_000_000, "alert tcp any any -> any 80 (" + "a;" * 300_000 + ")",
               'alert tcp any any -> any 80 (content:"' + "a" * 1_000_000 + '"; sid:1;)',
               "alert tcp any any -> any 80 (msg:\"" + "\\" * 1_000_001 + "\"; sid:1;)",
               "alert tcp any any -> any 80 (sid:" + "9" * 1_000_000 + ";)"]
    for text in inputs:
        out = parse_rule(text, "t.rules", 1)
        assert out.status in ("valid", "invalid", "unsupported")
        if out.status == "valid":
            assert out.reason is None and isinstance(out.rule, Rule)
        else:
            assert isinstance(out.reason, str) and out.reason and out.rule is None


def test_property_4_valid_rule_round_trip():
    """Property 4: rule sinh từ ngữ pháp phạm vi -> valid và đúng Internal Rule Object."""
    rng = random.Random(4)
    for _ in range(ROUNDS):
        tokens, options, expected = gen_rule(rng)
        text = render(rng, tokens, options)
        out = parse_rule(text, "t.rules", 7)
        assert out.status == "valid", (text, out.reason)
        assert out.rule == expected, text


# --- Property 5: đột biến. Mỗi hàm sửa `parts` tại chỗ và trả từ khoá phải có trong lý do.

def drop(parts, name):
    parts["options"] = [(n, r) for n, r in parts["options"] if n != name]


def add(parts, *items):
    parts["options"] = parts["options"] + list(items)


def m_missing_paren(parts, rng):
    parts["cut"] = lambda t: t[:-1]
    return "')'"


def m_missing_semicolon(parts, rng):
    parts["cut"] = lambda t: t[:-2] + ")"
    return "';'"


def m_open_quote(parts, rng):
    add(parts, ("msg", '"abc'))
    return "nháy"


def m_port_range(parts, rng):
    n = rng.randint(65536, 10 ** 6)
    parts["tokens"][rng.choice([3, 6])] = str(n)
    return str(n)


def m_reversed_ports(parts, rng):
    hi, lo = rng.randint(11, 65535), rng.randint(0, 10)
    parts["tokens"][rng.choice([3, 6])] = f"{hi}:{lo}"
    return f"{hi}:{lo}"


def m_bad_cidr(parts, rng):
    n = rng.randint(33, 99)
    parts["tokens"][rng.choice([2, 5])] = f"1.2.3.4/{n}"
    return f"/{n}"


def m_bad_octet(parts, rng):
    n = rng.randint(256, 999)
    parts["tokens"][rng.choice([2, 5])] = f"1.{n}.3.4"
    return str(n)


def m_direction(parts, rng):
    bad = rng.choice(["<-", "=>", "<", "->>", "--"])
    parts["tokens"][4] = bad
    return repr(bad)


def m_six_tokens(parts, rng):
    del parts["tokens"][rng.randrange(7)]
    return "nhận 6"


def m_missing_sid(parts, rng):
    drop(parts, "sid")
    return "thiếu sid"


def m_duplicate(parts, rng):
    name = rng.choice(["sid", "rev", "msg", "priority", "classtype", "flow", "flags", "dsize"])
    drop(parts, name)
    value = {"sid": "1", "rev": "1", "msg": '"m"', "priority": "1", "classtype": "x",
             "flow": "established", "flags": "S", "dsize": "1"}[name]
    add(parts, (name, value), (name, value))
    return "hai lần"


def m_orphan_modifier(parts, rng):
    name = rng.choice(["nocase", "offset", "depth", "distance", "within"])
    parts["options"] = [(name, None if name == "nocase" else "5")] + parts["options"]
    return name


def m_repeated_modifier(parts, rng):
    name = rng.choice(["nocase", "offset", "distance"])
    value = None if name == "nocase" else "1"
    add(parts, ("content", '"abc"'), (name, value), (name, value))
    return "hai lần"


def m_bad_hex(parts, rng):
    raw, word = rng.choice([('"|4|"', "lẻ"), ('"|ZZ|"', "ngoài"), ('"a|41"', "'|' đóng"),
                            ('"|4 1 2|"', "lẻ"), ('"||"', "rỗng")])
    add(parts, ("content", raw))
    return word


def m_empty_content(parts, rng):
    raw, word = rng.choice([('""', "rỗng"), (None, "nháy kép")])
    add(parts, ("content", raw))
    return word


def m_mixed_modifiers(parts, rng):
    first = rng.choice(["offset", "depth"])
    second = rng.choice(["distance", "within"])
    add(parts, ("content", '"abc"'), (first, "5"), (second, "5"))
    return "trộn offset/depth với distance/within"


def m_short_window(parts, rng):
    n = rng.randint(0, 4)
    name = rng.choice(["depth", "within"])
    add(parts, ("content", '"abcde"'), (name, str(n)))
    return f"{name} {n} < độ dài content 5"


def m_bad_flags(parts, rng):
    drop(parts, "flags")
    raw = rng.choice(["0S", "SX", "S,X", "s", "+", "S,"])
    add(parts, ("flags", raw))
    return "flags"


def m_bad_dsize(parts, rng):
    drop(parts, "dsize")
    hi, lo = rng.randint(2, 99), rng.randint(0, 1)
    raw, word = rng.choice([(f"{hi}<>{lo}", str(hi)), ("abc", "'abc'"), ("-1", "'-1'"), ("<>", "dsize")])
    add(parts, ("dsize", raw))
    return word


def m_flow_conflict(parts, rng):
    drop(parts, "flow")
    raw, word = rng.choice([("to_server,to_client", "to_server và to_client"),
                            ("established,not_established", "established và not_established")])
    add(parts, ("flow", raw))
    return word


INVALID = [m_missing_paren, m_missing_semicolon, m_open_quote, m_port_range, m_reversed_ports,
           m_bad_cidr, m_bad_octet, m_direction, m_six_tokens, m_missing_sid, m_duplicate,
           m_orphan_modifier, m_repeated_modifier, m_bad_hex, m_empty_content,
           m_mixed_modifiers, m_short_window, m_bad_flags, m_bad_dsize, m_flow_conflict]


def u_keyword(parts, rng):
    name = rng.choice(["pcre", "byte_test", "http_uri", "threshold", "reference", "metadata",
                       "isdataat", "fragbits", "ttl"])
    add(parts, (name, "1"))
    return name


def u_action(parts, rng):
    parts["tokens"][0] = rng.choice(["drop", "reject", "pass", "sdrop", "log"])
    return parts["tokens"][0]


def u_protocol(parts, rng):
    parts["tokens"][1] = rng.choice(["icmp", "http", "sctp", "gre"])
    return parts["tokens"][1]


def u_header_syntax(parts, rng):
    slot = rng.choice([2, 3, 5, 6])
    ip = slot in (2, 5)
    token, word = rng.choice([("[10.0.0.1,10.0.0.2]" if ip else "[80,443]", "danh sách"),
                              ("!10.0.0.1" if ip else "!80", "phủ định"),
                              ("$HOME_NET" if ip else "$HTTP_PORTS", "biến"),
                              ("fe80::1" if ip else "$X", "IPv6" if ip else "biến")])
    parts["tokens"][slot] = token
    return word


def u_flow_param(parts, rng):
    drop(parts, "flow")
    param = rng.choice(["from_client", "from_server", "stateless", "no_stream"])
    add(parts, ("flow", f"{param},established"))
    return param


def u_negated_content(parts, rng):
    add(parts, ("content", '!"x"'))
    return "phủ định"


def u_negated_flags(parts, rng):
    drop(parts, "flags")
    add(parts, ("flags", "!S"))
    return "phủ định"


UNSUPPORTED = [u_keyword, u_action, u_protocol, u_header_syntax, u_flow_param,
               u_negated_content, u_negated_flags]
# kết hợp "một invalid + một unsupported" chỉ lấy unsupported không đụng cùng chỗ với invalid
SAFE_TO_COMBINE = [u_keyword, u_action, u_protocol]


def mutated_text(rng, mutations):
    tokens, options, _ = gen_rule(rng)
    parts = {"tokens": list(tokens), "options": list(options), "cut": lambda t: t}
    words = [m(parts, rng) for m in mutations]
    return parts["cut"](render(rng, parts["tokens"], parts["options"])), words


def test_property_5_mutation_catalog_classification():
    """Property 5: đột biến lỗi -> invalid nêu đúng thành phần; ngoài phạm vi -> unsupported."""
    rng = random.Random(5)
    for i in range(ROUNDS):
        mutation = INVALID[i % len(INVALID)]
        text, (word,) = mutated_text(rng, [mutation])
        out = parse_rule(text, "t.rules", 1)
        assert out.status == "invalid", (mutation.__name__, text, out)
        assert word in out.reason, (mutation.__name__, word, out.reason)
    for i in range(ROUNDS):
        mutation = UNSUPPORTED[i % len(UNSUPPORTED)]
        text, (word,) = mutated_text(rng, [mutation])
        out = parse_rule(text, "t.rules", 1)
        assert out.status == "unsupported", (mutation.__name__, text, out)
        assert word in out.reason, (mutation.__name__, word, out.reason)
    for i in range(ROUNDS):                       # ghép một lỗi + một ngoài phạm vi -> invalid
        bad = INVALID[i % len(INVALID)]
        odd = SAFE_TO_COMBINE[i % len(SAFE_TO_COMBINE)]
        text, (_, word) = mutated_text(rng, [odd, bad])
        out = parse_rule(text, "t.rules", 1)
        assert out.status == "invalid", (bad.__name__, odd.__name__, text, out)
        assert word in out.reason, (bad.__name__, word, out.reason)


def test_property_6_byte_notation_round_trip():
    """Property 6: decode_content(render_bytes(b)) == b; chuỗi content hợp lệ giải mã đúng."""
    rng = random.Random(6)
    for _ in range(ROUNDS):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        text = render_bytes(data)
        assert text.isascii() and all(0x20 <= ord(c) <= 0x7E for c in text)
        assert decode_content(text) == data
    for _ in range(ROUNDS):                       # ghép tay: chữ, hex, thoát -> bytes tham chiếu
        text, expected = "", b""
        for _ in range(rng.randint(1, 8)):
            kind = rng.choice(["text", "hex", "esc"])
            if kind == "text":
                chunk = "".join(rng.choice(TEXT) for _ in range(rng.randint(1, 5)))
                text, expected = text + chunk, expected + chunk.encode()
            elif kind == "hex":
                data = bytes(rng.randrange(256) for _ in range(rng.randint(1, 5)))
                text += "|" + " ".join(f"{b:02x}" for b in data) + "|"
                expected += data
            else:
                ch = rng.choice('";\\')
                text, expected = text + "\\" + ch, expected + ch.encode()
        assert decode_content(text) == expected, text
        out = parse_rule(f'alert tcp any any -> any 80 (content:"{text}"; sid:1;)', "t", 1)
        assert out.status == "valid" and out.rule.contents[0].pattern == expected
