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
