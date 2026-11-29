"""Detection Event Generator (Requirement 14)."""
import copy
import json

from idps.detect.detection import generate
from idps.detect.matcher import ContentHit, MatchResult, OptionHit
from idps.detect.parser import parse_rule

KEYS = ["schema_version", "timestamp", "packet_id", "sid", "rev", "msg", "priority", "classtype",
        "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "application_protocol",
        "flow_id", "match"]

EVENT = {"schema_version": 2, "packet_id": 12, "timestamp": "2026-11-20T08:00:01.000123Z",
         "src_ip": "10.10.0.10", "src_port": 52133, "dst_ip": "10.20.0.10", "dst_port": 80,
         "transport_proto": "TCP", "app_proto": "HTTP"}
EMPTY = MatchResult(contents=(), options=())


def mk(text):
    out = parse_rule(text, "t.rules", 1)
    assert out.status == "valid", out.reason
    return out.rule


def test_keys_and_order_match_design():
    rule = mk('alert tcp any any -> any 80 (msg:"M"; sid:1; rev:2; priority:1; classtype:web;)')
    d = generate(EVENT, {"flow_id": 3}, rule, EMPTY)
    assert list(d) == KEYS and len(d) == 16
    assert (d["sid"], d["rev"], d["msg"], d["priority"], d["classtype"]) == (1, 2, "M", 1, "web")
    assert (d["protocol"], d["application_protocol"], d["packet_id"]) == ("TCP", "HTTP", 12)


def test_missing_rule_fields_are_null():
    d = generate(EVENT, None, mk("alert tcp any any -> any 80 (sid:1;)"), EMPTY)
    assert (d["rev"], d["msg"], d["priority"], d["classtype"]) == (None, None, None, None)


def test_flow_id_null_without_context_and_taken_from_context():
    rule = mk("alert tcp any any -> any 80 (sid:1;)")
    assert generate(EVENT, None, rule, EMPTY)["flow_id"] is None
    assert generate(EVENT, {"flow_id": 7}, rule, EMPTY)["flow_id"] == 7


def test_timestamp_is_packets_and_missing_event_keys_are_null():
    rule = mk("alert tcp any any -> any 80 (sid:1;)")
    assert generate(EVENT, None, rule, EMPTY)["timestamp"] == EVENT["timestamp"]
    d = generate({}, None, rule, EMPTY)
    assert d["timestamp"] is None and d["src_ip"] is None and d["application_protocol"] is None


def test_content_bytes_use_snort_notation():
    rule = mk('alert tcp any any -> any 80 (content:"GET"; sid:1;)')
    hit = ContentHit(b"GET", b"GET", 0, 3, False)
    crlf = ContentHit(b"\r\n", b"\r\n", 10, 12, False)
    d = generate(EVENT, None, rule, MatchResult(contents=(hit, crlf), options=()))
    assert d["match"]["contents"][0] == {"pattern": "GET", "data": "GET", "offset": 0,
                                         "end": 3, "nocase": False}
    assert d["match"]["contents"][1]["data"] == "|0D 0A|"


def test_nocase_hit_keeps_pattern_and_real_data():
    rule = mk('alert tcp any any -> any 80 (content:"get"; nocase; sid:1;)')
    hit = ContentHit(b"get", b"GET", 4, 7, True)
    d = generate(EVENT, None, rule, MatchResult(contents=(hit,), options=()))
    assert d["match"]["contents"][0]["pattern"] == "get" and d["match"]["contents"][0]["data"] == "GET"


def test_options_listed_with_rule_and_event_values():
    rule = mk("alert tcp any any -> any 80 (flags:S; dsize:0; sid:1;)")
    opts = (OptionHit("flags", "S", ["SYN"]), OptionHit("dsize", "0", 0))
    d = generate(EVENT, None, rule, MatchResult(contents=(), options=opts))
    assert d["match"]["contents"] == []
    assert d["match"]["options"] == [{"name": "flags", "rule": "S", "event": ["SYN"]},
                                     {"name": "dsize", "rule": "0", "event": 0}]


def test_json_round_trip_and_event_untouched():
    rule = mk('alert tcp any any -> any 80 (msg:"M"; content:"|00 FF|"; sid:1;)')
    before = copy.deepcopy(EVENT)
    hit = ContentHit(b"\x00\xff", b"\x00\xff", 1, 3, False)
    d = generate(EVENT, {"flow_id": 1}, rule, MatchResult(contents=(hit,), options=()))
    assert json.loads(json.dumps(d)) == d
    assert EVENT == before


# ---- 6.3 property test (Property 18)

import base64
import random

from idps.detect.matcher import match
from idps.detect.view import make_view

RULES_18 = (
    'alert tcp any any -> any 80 (msg:"a"; content:"GET"; sid:1; rev:3;)',
    "alert tcp any any -> any 80 (flags:A; dsize:>0; sid:2; priority:2;)",
    "alert tcp any any -> any any (flow:to_server,established; sid:3; classtype:x;)",
    'alert tcp any any -> any any (dsize:<20; content:"/"; flags:+A; sid:4;)',
    "alert tcp any any -> any 80 (sid:5;)",
)


def test_property_18_detection_event_shape():
    rng = random.Random(18)
    rules = [mk(text) for text in RULES_18]
    shapes = set()
    for _ in range(300):
        payload = rng.choice([b"GET /a\r\n", b"xyz/", b"\x00\xff/"])
        event = {"schema_version": 2, "packet_id": rng.randint(1, 99), "app_proto": rng.choice([None, "HTTP"]),
                 "timestamp": f"2026-11-20T08:00:{rng.randint(0, 59):02d}.000001Z",
                 "network_proto": "IPv4", "transport_proto": "TCP", "src_ip": "10.0.0.1",
                 "dst_ip": "10.0.0.2", "src_port": 1234, "dst_port": 80, "udp": None,
                 "tcp": {"flags": ["ACK"], "payload_len": len(payload),
                         "payload_b64": base64.b64encode(payload).decode()}}
        ctx = rng.choice([None, {"flow_id": rng.randint(1, 9), "direction": "forward",
                                 "state": "ESTABLISHED", "forward_packet_count": 2,
                                 "backward_packet_count": 1}])
        rule = rng.choice(rules)
        result = match(rule, make_view(event, ctx), {})
        if result is None:
            continue
        d = generate(event, ctx, rule, result)
        assert list(d) == KEYS and json.loads(json.dumps(d)) == d
        assert d["timestamp"] == event["timestamp"]
        assert d["flow_id"] == (None if ctx is None else ctx["flow_id"])
        assert bool(d["match"]["contents"]) == bool(rule.contents)
        assert [o["name"] for o in d["match"]["options"]] == \
            [n for n, _ in rule.options if n in ("flow", "flags", "dsize")]
        assert (d["rev"], d["msg"]) == (rule.rev, rule.msg)
        shapes.add((bool(rule.contents), ctx is None))
    assert len(shapes) == 4                       # có/không content x có/không flow context
