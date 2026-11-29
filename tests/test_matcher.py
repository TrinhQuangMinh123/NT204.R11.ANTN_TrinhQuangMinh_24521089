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
