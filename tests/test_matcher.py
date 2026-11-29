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
