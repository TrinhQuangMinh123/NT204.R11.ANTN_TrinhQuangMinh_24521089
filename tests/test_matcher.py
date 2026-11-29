"""Matching Engine (Requirement 7-12)."""
import base64

from idps.detect.matcher import match
from idps.detect.parser import parse_rule
from idps.detect.view import make_view


def mk(text):
    out = parse_rule(text, "t.rules", 1)
    assert out.status == "valid", out.reason
    return out.rule


def view(proto="TCP", src="10.0.0.1", dst="10.0.0.2", sp=1234, dp=80, flags=("ACK",),
         payload=b"", flow=None, network="IPv4"):
    layer = {"payload_len": len(payload), "payload_b64": base64.b64encode(payload).decode()}
    event = {"schema_version": 2, "network_proto": network, "transport_proto": proto,
             "src_ip": src, "dst_ip": dst, "src_port": sp, "dst_port": dp,
             "tcp": None, "udp": None}
    if proto == "TCP":
        event["tcp"] = dict(layer, flags=list(flags))
    elif proto == "UDP":
        event["udp"] = layer
    return make_view(event, flow)


def run(rule_text, v):
    counters = {}
    return match(mk(rule_text), v, counters), counters


# ---- 5.1 header

def test_forward_direction_matches():
    result, _ = run("alert tcp 10.0.0.1 any -> 10.0.0.2 80 (sid:1;)", view())
    assert result is not None


def test_arrow_does_not_match_reverse_direction():
    result, c = run("alert tcp 10.0.0.1 any -> 10.0.0.2 80 (sid:1;)",
                    view(src="10.0.0.2", dst="10.0.0.1", sp=80, dp=1234))
    assert result is None and c["header_rejects"] == 1


def test_bidirectional_matches_reverse_direction():
    result, _ = run("alert tcp 10.0.0.1 any <> 10.0.0.2 80 (sid:1;)",
                    view(src="10.0.0.2", dst="10.0.0.1", sp=80, dp=1234))
    assert result is not None


def test_cidr_zero_matches_every_ip():
    assert run("alert tcp 0.0.0.0/0 any -> any any (sid:1;)", view(src="203.0.113.9"))[0]


def test_cidr_32_matches_exactly_one_ip():
    rule = "alert tcp 10.0.0.1/32 any -> any any (sid:1;)"
    assert run(rule, view(src="10.0.0.1"))[0] is not None
    assert run(rule, view(src="10.0.0.2"))[0] is None


def test_cidr_24_includes_both_ends_and_excludes_neighbours():
    rule = "alert tcp 192.168.1.0/24 any -> any any (sid:1;)"
    for ip, ok in (("192.168.1.0", True), ("192.168.1.255", True),
                   ("192.168.0.255", False), ("192.168.2.0", False)):
        assert (run(rule, view(src=ip))[0] is not None) == ok, ip


def test_port_range_is_inclusive():
    rule = "alert tcp any any -> any 100:200 (sid:1;)"
    for port, ok in ((99, False), (100, True), (200, True), (201, False)):
        assert (run(rule, view(dp=port))[0] is not None) == ok, port


def test_protocol_mismatch_rejected():
    assert run("alert udp any any -> any any (sid:1;)", view("TCP"))[0] is None


def test_ip_rule_matches_udp_and_ignores_ports():
    rule = "alert ip any any -> any 9999 (sid:1;)"
    assert run(rule, view("UDP", dp=53))[0] is not None


def test_ip_rule_matches_event_without_ports():
    event = {"schema_version": 2, "network_proto": "IPv4", "transport_proto": "UNKNOWN",
             "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": None, "dst_port": None}
    assert match(mk("alert ip any any -> any any (sid:1;)"), make_view(event, None), {})


def test_missing_ip_or_port_is_no_match_without_raising():
    assert run("alert tcp any any -> any any (sid:1;)", view(src=None))[0] is None
    assert run("alert tcp any any -> any any (sid:1;)", view(dp=None))[0] is None


def test_header_reject_does_not_count_content_check():
    result, c = run('alert tcp any any -> any 81 (content:"x"; sid:1;)', view(payload=b"x"))
    assert result is None and c.get("content_checks", 0) == 0 and c["header_rejects"] == 1


# ---- 5.2 flow

def ctx(direction="forward", state="ESTABLISHED", fwd=1, back=1):
    return {"flow_id": 1, "direction": direction, "state": state,
            "forward_packet_count": fwd, "backward_packet_count": back}


FLOW_EST = "alert tcp any any -> any any (flow:to_server,established; sid:1;)"
FLOW_NOT = "alert tcp any any -> any any (flow:not_established; sid:1;)"


def test_tcp_handshake_is_not_established():
    assert run(FLOW_EST, view(flow=ctx(state="HANDSHAKE")))[0] is None
    assert run(FLOW_NOT, view(flow=ctx(state="HANDSHAKE")))[0] is not None


def test_tcp_closing_and_midstream_established_are_established():
    assert run(FLOW_EST, view(flow=ctx(state="CLOSING")))[0] is not None
    assert run(FLOW_EST, view(flow=ctx(state="ESTABLISHED", fwd=1, back=0)))[0] is not None


def test_tcp_closed_and_reset_are_not_established():
    for state in ("CLOSED", "RESET"):
        assert run(FLOW_NOT, view(flow=ctx(state=state)))[0] is not None
        assert run(FLOW_EST, view(flow=ctx(state=state)))[0] is None


def test_direction_to_client_needs_backward():
    rule = "alert tcp any any -> any any (flow:to_client; sid:1;)"
    assert run(rule, view(flow=ctx(direction="backward")))[0] is not None
    assert run(rule, view(flow=ctx(direction="forward")))[0] is None


def test_udp_established_by_packet_counts():
    est = "alert udp any any -> any any (flow:established; sid:1;)"
    not_est = "alert udp any any -> any any (flow:not_established; sid:1;)"
    one_way = view("UDP", flow=ctx(state=None, fwd=1, back=0))
    both = view("UDP", flow=ctx(state=None, fwd=1, back=1))
    assert run(not_est, one_way)[0] is not None and run(est, one_way)[0] is None
    assert run(est, both)[0] is not None and run(not_est, both)[0] is None


def test_udp_missing_counters_is_no_match():
    broken = ctx()
    del broken["backward_packet_count"]
    for rule in ("alert udp any any -> any any (flow:established; sid:1;)",
                 "alert udp any any -> any any (flow:not_established; sid:1;)"):
        assert run(rule, view("UDP", flow=broken))[0] is None


def test_flow_rule_without_flow_context_is_no_match():
    assert run(FLOW_EST, view(flow=None))[0] is None


def test_rule_without_flow_ignores_flow_context():
    rule = "alert tcp any any -> any any (sid:1;)"
    assert run(rule, view(flow=None))[0] is not None
    assert run(rule, view(flow=ctx(state="RESET")))[0] is not None


def test_flow_ignores_tcp_flags():
    assert run(FLOW_NOT, view(flags=("ACK",), flow=ctx(state="HANDSHAKE")))[0] is not None
    assert run(FLOW_EST, view(flags=("SYN",), flow=ctx(state="ESTABLISHED")))[0] is not None


# ---- 5.3 flags, dsize

def flags_rule(spec):
    return f"alert tcp any any -> any any (flags:{spec}; sid:1;)"


def test_flags_exact_rejects_extra_flag():
    assert run(flags_rule("S"), view(flags=("SYN", "ACK")))[0] is None
    assert run(flags_rule("S"), view(flags=("SYN",)))[0] is not None


def test_flags_plus_allows_extra_flags():
    assert run(flags_rule("+S"), view(flags=("SYN", "ACK")))[0] is not None
    assert run(flags_rule("+SA"), view(flags=("SYN",)))[0] is None


def test_flags_star_needs_at_least_one():
    assert run(flags_rule("*FR"), view(flags=("ACK",)))[0] is None
    assert run(flags_rule("*FR"), view(flags=("ACK", "RST")))[0] is not None


def test_flags_mask_ignores_listed_flags():
    assert run(flags_rule("SA,CE"), view(flags=("SYN", "ACK", "ECE")))[0] is not None
    assert run(flags_rule("SA,CE"), view(flags=("SYN", "ACK", "PSH")))[0] is None


def test_flags_zero_means_no_flags():
    assert run(flags_rule("0"), view(flags=()))[0] is not None
    assert run(flags_rule("0"), view(flags=("ACK",)))[0] is None


def test_flags_letters_map_to_event_names():
    from idps.detect.matcher import FLAG_NAMES
    assert FLAG_NAMES == {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
                          "A": "ACK", "U": "URG", "C": "CWR", "E": "ECE"}
    for letter, name in FLAG_NAMES.items():           # từng chữ cái khớp đúng một tên cờ
        assert run(flags_rule(letter), view(flags=(name,)))[0] is not None, letter


def test_flags_rule_on_udp_is_no_match():
    assert run(flags_rule("S"), view("UDP"))[0] is None


def test_dsize_operators():
    def hit(spec, n):
        rule = f"alert tcp any any -> any any (dsize:{spec}; sid:1;)"
        return run(rule, view(payload=b"x" * n))[0] is not None
    assert hit("5", 5) and not hit("5", 6)
    assert hit("<5", 4) and not hit("<5", 5)
    assert hit(">5", 6) and not hit(">5", 5)
    assert hit("10<>20", 10) and hit("10<>20", 20) and not hit("10<>20", 21) and not hit("10<>20", 9)


def test_dsize_missing_payload_len_is_no_match():
    event = {"schema_version": 2, "network_proto": "IPv4", "transport_proto": "TCP",
             "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1, "dst_port": 2,
             "tcp": {"flags": ["ACK"]}}
    assert match(mk("alert tcp any any -> any any (dsize:0; sid:1;)"), make_view(event, None), {}) is None


def test_option_hits_follow_rule_order_with_event_values():
    rule = "alert tcp any any -> any any (flags:+A; dsize:>0; flow:to_server; sid:1;)"
    result, _ = run(rule, view(flags=("PSH", "ACK"), payload=b"ab", flow=ctx()))
    assert [(o.name, o.rule, o.event) for o in result.options] == [
        ("flags", "+A", ["ACK", "PSH"]), ("dsize", ">0", 2),
        ("flow", "to_server", {"direction": "forward", "state": "ESTABLISHED"})]


# ---- 5.4 content

import time


def hits(rule_body, payload):
    """[(offset, end)] của các content, hoặc None nếu không khớp."""
    result, _ = run(f"alert tcp any any -> any any ({rule_body} sid:1;)", view(payload=payload))
    return None if result is None else [(h.offset, h.end) for h in result.contents]


def test_empty_payload_is_no_match_and_counts_check():
    result, c = run('alert tcp any any -> any any (content:"a"; sid:1;)', view(payload=b""))
    assert result is None and c["content_checks"] == 1


def test_case_sensitive_by_default_and_nocase_ascii_only():
    assert hits('content:"get";', b"GET /") is None
    assert hits('content:"get"; nocase;', b"GET /") == [(0, 3)]


def test_nocase_hit_keeps_real_payload_bytes():
    result, _ = run('alert tcp any any -> any any (content:"get"; nocase; sid:1;)', view(payload=b"xGeT"))
    h = result.contents[0]
    assert (h.pattern, h.data, h.offset, h.end) == (b"get", b"GeT", 1, 4)


def test_offset_at_or_beyond_payload_length_is_no_match():
    assert hits('content:"a"; offset:3;', b"aaa") is None
    assert hits('content:"a"; offset:2;', b"aaa") == [(2, 3)]


def test_depth_window_counts_from_offset():
    assert hits('content:"cd"; offset:1; depth:3;', b"abcdef") == [(2, 4)]
    assert hits('content:"de"; offset:1; depth:3;', b"abcdef") is None


def test_negative_offset_window_end_stays_fixed():
    # offset:-3; depth:5 -> cửa sổ [-3, 2) -> chỉ xét byte 0 và 1
    assert hits('content:"b"; offset:-3; depth:5;', b"abcdef") == [(1, 2)]
    assert hits('content:"c"; offset:-3; depth:5;', b"abcdef") is None


def test_two_plain_contents_match_in_any_order():
    assert hits('content:"cd"; content:"ab";', b"abcd") == [(2, 4), (0, 2)]


def test_first_content_distance_counts_from_payload_start():
    assert hits('content:"c"; distance:2;', b"abcd") == [(2, 3)]
    assert hits('content:"b"; distance:2;', b"abcd") is None


def test_within_retries_earlier_occurrence_of_first_content():
    payload = b"GET xxxxxxxx GET ../"
    assert hits('content:"GET"; content:"../"; within:6;', payload) == [(13, 16), (17, 20)]


def test_distance_negative_and_within():
    assert hits('content:"ab"; content:"b"; distance:-1; within:1;', b"abz") == [(0, 2), (1, 2)]
    assert hits('content:"ab"; content:"z"; distance:-1; within:1;', b"abz") is None


def test_leftmost_solution_is_reported():
    assert hits('content:"a"; content:"b"; distance:0;', b"ababab") == [(0, 1), (1, 2)]


def test_pathological_backtracking_is_fast():
    body = 'content:"a"; content:"a"; distance:0; content:"a"; distance:0; content:"b"; distance:0;'
    start = time.perf_counter()
    assert hits(body, b"a" * 4096) is None
    assert time.perf_counter() - start < 1.0


def test_pathological_with_within_is_fast():
    body = 'content:"a"; content:"a"; within:4000; content:"a"; within:4000; content:"a"; within:4000; content:"b"; within:4000;'
    start = time.perf_counter()
    assert hits(body, b"a" * 4096) is None
    assert time.perf_counter() - start < 1.0


# ---- 5.5 property tests (seed cố định, 500 vòng; design §Testing Strategy)

import copy
import ipaddress
import random

from idps.detect.matcher import header_matches

ROUNDS = 500
IP_POOL = ["10.0.0.0", "10.0.0.1", "10.0.0.255", "10.0.1.0", "10.0.1.7", "10.1.0.0",
           "192.168.1.0", "192.168.1.255", "192.168.2.0", "0.0.0.0", "255.255.255.255"]
PORT_POOL = [0, 1, 79, 80, 81, 99, 100, 150, 200, 201, 443, 65535]


def random_addr(rng):
    if rng.random() < 0.3:
        return "any"
    return f"{rng.choice(IP_POOL)}/{rng.choice([0, 8, 16, 24, 28, 32])}"


def random_ports(rng):
    kind = rng.choice(["any", "single", "range"])
    if kind == "any":
        return "any"
    if kind == "single":
        return str(rng.choice(PORT_POOL))
    low = rng.choice(PORT_POOL)
    return f"{low}:{rng.choice([p for p in PORT_POOL if p >= low])}"


def random_header(rng):
    proto = rng.choice(["tcp", "udp", "ip"])
    return (proto, random_addr(rng), random_ports(rng), rng.choice(["->", "<>"]),
            random_addr(rng), random_ports(rng))


def header_text(h):
    return f"alert {h[0]} {h[1]} {h[2]} {h[3]} {h[4]} {h[5]}"


def ref_addr(text, ip):
    return text == "any" or ipaddress.IPv4Address(ip) in ipaddress.ip_network(text, strict=False)


def ref_ports(text, port):
    if text == "any":
        return True
    low, _, high = text.partition(":")
    return port in range(int(low), int(high or low) + 1)


def ref_header(h, proto, src, dst, sp, dp):
    """Vị từ tham chiếu bằng phép thuộc tập (Property 11)."""
    if h[0] != "ip" and h[0] != proto:
        return False
    def way(a, b, x, y):
        return ref_addr(h[1], a) and ref_addr(h[4], b) and (
            h[0] == "ip" or (ref_ports(h[2], x) and ref_ports(h[5], y)))
    return way(src, dst, sp, dp) or (h[3] == "<>" and way(dst, src, dp, sp))


def random_pair(rng):
    proto = rng.choice(["TCP", "UDP"])
    h = random_header(rng)
    src, dst = rng.choice(IP_POOL), rng.choice(IP_POOL)
    sp, dp = rng.choice(PORT_POOL), rng.choice(PORT_POOL)
    return h, proto, src, dst, sp, dp


def test_property_11_header_equals_set_semantics():
    rng = random.Random(11)
    seen = set()
    for _ in range(ROUNDS):
        h, proto, src, dst, sp, dp = random_pair(rng)
        rule = mk(header_text(h) + " (sid:1;)")
        got = header_matches(rule, view(proto, src, dst, sp, dp))
        assert got == ref_header(h, proto.lower(), src, dst, sp, dp), (h, proto, src, dst, sp, dp)
        seen.add(got)
    assert seen == {True, False}                       # cả hai nhánh đều được thử


class ProbeView:
    """View mà trường ngoài header bị truy cập là lỗi: chứng minh bước sau header không chạy."""
    def __init__(self, real):
        self.__dict__.update(proto=real.proto, network_proto=real.network_proto, src_ip=real.src_ip,
                             dst_ip=real.dst_ip, src_port=real.src_port, dst_port=real.dst_port)

    def __getattr__(self, name):
        raise AssertionError(f"đọc {name} sau khi header đã hỏng")


def test_property_12_header_is_checked_first():
    rng = random.Random(12)
    rejected = 0
    for _ in range(ROUNDS):
        h, proto, src, dst, sp, dp = random_pair(rng)
        rule = mk(header_text(h) + ' (flow:established; flags:S; dsize:>0; content:"x"; sid:1;)')
        v = view(proto, src, dst, sp, dp, payload=b"x")
        if header_matches(rule, v):
            continue
        counters = {}
        assert match(rule, ProbeView(v), counters) is None
        assert counters == {"header_rejects": 1}       # không có content_checks
        rejected += 1
    assert rejected > 100


CORRUPT_VALUES = [None, 5, -1, 1.5, True, "x", "", [], {}, ["SYN", 3]]
RULES_13 = [
    "alert tcp any any -> any any (sid:1;)",
    'alert tcp any any -> any any (content:"GET"; content:"/"; distance:0; sid:2;)',
    "alert tcp any any -> any any (flow:to_server,established; flags:+A; dsize:>0; sid:3;)",
    "alert udp any any -> any any (flow:not_established; dsize:<10; sid:4;)",
    "alert ip any any <> any any (flags:S,CE; sid:5;)",
]
HEADER_ONLY = RULES_13[0]


def healthy_event(rng):
    payload = rng.choice([b"", b"GET /x", b"hello"])
    layer = {"payload_len": len(payload), "payload_b64": base64.b64encode(payload).decode()}
    event = {"schema_version": 2, "network_proto": "IPv4", "src_ip": "10.0.0.1",
             "dst_ip": "10.0.0.2", "src_port": 1234, "preprocess": {"status": "ok"}}
    if rng.random() < 0.5:
        return dict(event, transport_proto="TCP", dst_port=80,
                    tcp=dict(layer, flags=["PSH", "ACK"]), udp=None)
    return dict(event, transport_proto="UDP", dst_port=53, tcp=None, udp=layer)


def corrupt(event, rng, only_unused):
    """Xoá khoá hoặc đổi kiểu một khoá; `only_unused` = chỉ đụng khoá mà rule chỉ-header không đọc."""
    event = copy.deepcopy(event)
    layer = event["tcp"] or event["udp"]
    targets = [(layer, "payload_b64"), (layer, "payload_len"), (event, "preprocess")]
    if event["tcp"]:
        targets.append((layer, "flags"))
    if not only_unused:
        targets += [(event, k) for k in ("src_ip", "dst_ip", "src_port", "dst_port", "network_proto",
                                         "transport_proto", "tcp", "udp")]
    holder, key = rng.choice(targets)
    action = rng.choice(["delete", "retype", "base64"])
    if action == "delete":
        holder.pop(key, None)
    elif action == "base64" and key == "payload_b64":
        holder[key] = "!!not base64!!"
    else:
        holder[key] = rng.choice(CORRUPT_VALUES)
    if key == "preprocess" and rng.random() < 0.5:
        holder[key] = {"status": "invalid"}
    return event


def random_ctx(rng):
    if rng.random() < 0.2:
        return None
    ctx = {"flow_id": rng.choice([1, None]), "direction": rng.choice(["forward", "backward", None, 3]),
           "state": rng.choice(["ESTABLISHED", "HANDSHAKE", "CLOSED", None, ["x"], 7]),
           "forward_packet_count": rng.choice([0, 1, 2, None, "1", 1.5]),
           "backward_packet_count": rng.choice([0, 1, 2, None, "1", True])}
    for key in list(ctx):
        if rng.random() < 0.15:
            del ctx[key]
    return ctx


def test_property_13_matching_never_raises_on_broken_events():
    rng = random.Random(13)
    rules = [mk(text) for text in RULES_13]
    header_only = mk(HEADER_ONLY)
    for _ in range(ROUNDS):
        base = healthy_event(rng)
        ctx = random_ctx(rng)
        v = make_view(corrupt(base, rng, only_unused=False), ctx)
        if v is not None:
            for rule in rules:
                result = match(rule, v, {})
                assert result is None or isinstance(result.contents, tuple)
        # rule chỉ-header không cần trường nào bị hỏng -> kết quả như event lành
        sub = corrupt(base, rng, only_unused=True)
        healthy_result = match(header_only, make_view(base, ctx), {})
        assert (match(header_only, make_view(sub, ctx), {}) is None) == (healthy_result is None)


def ref_flow(direction, state, proto, ctx):
    """Bảng ánh xạ Requirement 8 viết lại độc lập (Property 14)."""
    if ctx is None:
        return False
    if direction and ctx.get("direction") != {"to_server": "forward", "to_client": "backward"}[direction]:
        return False
    if state is None:
        return True
    if proto == "TCP":
        if state == "established":
            return ctx.get("state") in ("ESTABLISHED", "CLOSING")
        return ctx.get("state") in ("HANDSHAKE", "CLOSED", "RESET")
    fwd, back = ctx.get("forward_packet_count"), ctx.get("backward_packet_count")
    if fwd is None or back is None:
        return False
    return (fwd > 0 and back > 0) == (state == "established")


def test_property_14_flow_follows_mapping_table():
    rng = random.Random(14)
    for _ in range(ROUNDS):
        direction = rng.choice([None, "to_server", "to_client"])
        state = rng.choice([None, "established", "not_established"])
        params = ",".join(p for p in (direction, state) if p)
        proto = rng.choice(["TCP", "UDP"])
        ctx = None if rng.random() < 0.1 else {
            "flow_id": 1, "direction": rng.choice(["forward", "backward"]),
            "state": rng.choice(["HANDSHAKE", "ESTABLISHED", "CLOSING", "CLOSED", "RESET"]),
            "forward_packet_count": rng.choice([0, 1, 5, None]),
            "backward_packet_count": rng.choice([0, 1, 5, None])}
        if not params:
            rule = mk(f"alert {proto.lower()} any any -> any any (sid:1;)")
            assert match(rule, view(proto, flow=ctx), {}) is not None   # không có flow: bỏ qua ctx
            continue
        rule = mk(f"alert {proto.lower()} any any -> any any (flow:{params}; sid:1;)")
        want = ref_flow(direction, state, proto, ctx)
        for flags in (("ACK",), ("SYN",), ()):         # đổi cờ/port không đổi kết quả
            for sp, dp in ((1, 2), (50000, 80)):
                got = match(rule, view(proto, sp=sp, dp=dp, flags=flags, flow=ctx), {}) is not None
                assert got == want, (params, proto, ctx)


BITS = {"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16, "URG": 32, "ECE": 64, "CWR": 128}
LETTER_BIT = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16, "U": 32, "E": 64, "C": 128}


def tcp_event(flag_names, payload_len):
    return make_view({"schema_version": 2, "network_proto": "IPv4", "transport_proto": "TCP",
                      "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1, "dst_port": 2,
                      "tcp": {"flags": flag_names, "payload_len": payload_len}}, None)


def test_property_16_flags_and_dsize_follow_formula():
    rng = random.Random(16)
    for _ in range(ROUNDS):
        names = [n for n in BITS if rng.random() < 0.4]
        event_bits = sum(BITS[n] for n in names)
        mode = rng.choice(["", "+", "*", "zero"])
        letters = "0" if mode == "zero" else "".join(rng.sample("FSRPAUCE", rng.randint(1, 4)))
        mask = "" if mode in ("zero", "+", "*") else "".join(rng.sample("FSRPAUCE", rng.randint(0, 3)))
        spec = ("" if mode == "zero" else mode) + letters + ("," + mask if mask else "")
        want_bits = 0 if mode == "zero" else sum(LETTER_BIT[c] for c in letters)
        mask_bits = sum(LETTER_BIT[c] for c in mask)
        if rng.random() < 0.5:        # ép event = đúng cờ rule + vài cờ bị mặt nạ, để nhánh mặt nạ thật sự bị thử
            event_bits = want_bits | (mask_bits & rng.getrandbits(8))
            names = [n for n, bit in BITS.items() if event_bits & bit]
        if mode == "+":
            want = event_bits & want_bits == want_bits
        elif mode == "*":
            want = event_bits & want_bits != 0
        else:
            want = event_bits & ~mask_bits == want_bits
        rule = mk(f"alert tcp any any -> any any (flags:{spec}; sid:1;)")
        assert (match(rule, tcp_event(names, 0), {}) is not None) == want, (spec, names)

        n = rng.choice([0, 1, 9, 10, 11, 19, 20, 21, 1460, 65535, rng.randint(0, 65535)])
        a, b = sorted((rng.choice([0, 9, 10, 20, 100, 65535]), rng.choice([0, 10, 20, 100, 65535])))
        op = rng.choice(["eq", "lt", "gt", "range"])
        text, want = {"eq": (f"{a}", n == a), "lt": (f"<{a}", n < a), "gt": (f">{a}", n > a),
                      "range": (f"{a}<>{b}", a <= n <= b)}[op]
        rule = mk(f"alert tcp any any -> any any (dsize:{text}; sid:1;)")
        assert (match(rule, tcp_event(["ACK"], n), {}) is not None) == want, (text, n)


# ---- 5.6 Property 15: content so với bộ tham chiếu vét cạn

def ref_window_ok(spec, prev_end, i, n, length):
    """Công thức cửa sổ của design viết thẳng thành bất đẳng thức trên một vị trí i."""
    if spec["rel"]:
        base = prev_end + (spec["distance"] or 0)
        stop = base + spec["within"] if spec["within"] is not None else length
    else:
        base = spec["offset"] or 0
        stop = base + spec["depth"] if spec["depth"] is not None else length
    return i >= max(0, base) and i + n <= min(stop, length) and i < length


def ref_all_solutions(specs, payload, k=0, prev_end=0):
    """Mọi bộ vị trí thoả; thử MỌI i trong 0..L-n, so từng byte, không dùng find/ghi nhớ."""
    if k == len(specs):
        yield ()
        return
    spec = specs[k]
    pat = spec["pattern"]
    for i in range(len(payload) - len(pat) + 1):
        piece = payload[i:i + len(pat)]
        same = piece.lower() == pat.lower() if spec["nocase"] else piece == pat
        if same and ref_window_ok(spec, prev_end, i, len(pat), len(payload)):
            for rest in ref_all_solutions(specs, payload, k + 1, i + len(pat)):
                yield (i,) + rest


def random_content(rng, payload, relative):
    if payload and rng.random() < 0.6:                 # lấy mẫu từ payload để có nhiều ca khớp
        a = rng.randrange(len(payload))
        pat = payload[a:a + rng.randint(1, 3)]
        if rng.random() < 0.3:
            pat = pat.swapcase()
    else:
        pat = bytes(rng.choice(b"abAB") for _ in range(rng.randint(1, 3)))
    spec = {"pattern": pat, "nocase": rng.random() < 0.4, "rel": relative, "offset": None,
            "depth": None, "distance": None, "within": None}
    if relative:
        if rng.random() < 0.7:
            spec["distance"] = rng.randint(-4, 8)
        if rng.random() < 0.6:
            spec["within"] = rng.randint(len(pat), 12)
        if spec["distance"] is None and spec["within"] is None:
            spec["distance"] = 0
    else:
        if rng.random() < 0.5:
            spec["offset"] = rng.randint(-6, len(payload) + 3)
        if rng.random() < 0.5:
            spec["depth"] = rng.randint(len(pat), 12)
    return spec


def content_text(spec):
    text = f'content:"{spec["pattern"].decode()}";' + (" nocase;" if spec["nocase"] else "")
    for key in ("offset", "depth", "distance", "within"):
        if spec[key] is not None:
            text += f" {key}:{spec[key]};"
    return text


def test_property_15_content_equals_brute_force():
    rng = random.Random(15)
    matched = 0
    for _ in range(2000):
        payload = bytes(rng.choice(b"abAB") for _ in range(rng.choice([0, 1, 2, 5, 10, 20, 30, 64])))
        relative = rng.random() < 0.5                  # parser cấm trộn offset/depth với distance/within
        specs = [random_content(rng, payload, relative) for _ in range(rng.randint(1, 4))]
        rule = mk("alert tcp any any -> any any (" + " ".join(content_text(s) for s in specs) + " sid:1;)")
        solutions = list(ref_all_solutions(specs, payload))
        result = match(rule, view(payload=payload), {})
        assert (result is not None) == bool(solutions), (payload, specs)
        if solutions:
            matched += 1
            got = tuple(h.offset for h in result.contents)
            assert got == min(solutions), (payload, specs)       # lời giải trái nhất
            for h, spec in zip(result.contents, specs):
                assert h.end == h.offset + len(spec["pattern"]) and h.data == payload[h.offset:h.end]
    assert 200 < matched < 1800                        # cả hai nhánh đều được thử
