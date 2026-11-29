"""Internal Rule Object: render_bytes, to_dict, bất biến (Requirement 3.1, 14.4)."""
import dataclasses
import json

import pytest

from idps.detect.rule import (AddrSpec, ContentSpec, DsizeSpec, FlagsSpec,
                              FlowSpec, ParseOutcome, PortSpec, Rule, render_bytes)


def make_rule(**extra):
    base = dict(
        order=0, file="a.rules", line=3, action="alert", protocol="tcp",
        src_addr=AddrSpec(0, 0), src_ports=PortSpec(0, 65535, "any"),
        direction="->",
        dst_addr=AddrSpec(0x0A140000, 16), dst_ports=PortSpec(80, 80, "single"),
        options=(("content", r'"GET\;"'), ("nocase", None), ("sid", "1000001")),
        sid=1000001,
    )
    base.update(extra)
    return Rule(**base)


def test_render_bytes_hex_group():
    assert render_bytes(b"GET\r\n") == "GET|0D 0A|"


def test_render_bytes_escapes_quote():
    assert render_bytes(b'a"b') == "a|22|b"


def test_render_bytes_special_chars_and_empty():
    assert render_bytes(b"") == ""
    assert render_bytes(b";\\|") == "|3B 5C 7C|"
    assert render_bytes(bytes([0x00, 0xFF, 0x41])) == "|00 FF|A"


def test_to_dict_round_trips_through_json():
    rule = make_rule(
        rev=2, msg="x", priority=1, classtype="web-application-attack",
        contents=(ContentSpec(b"GET\r\n", nocase=True, offset=0, depth=5),),
        flow=FlowSpec("to_server", "established"),
        flags=FlagsSpec("exact", frozenset("SA"), frozenset("CE")),
        dsize=DsizeSpec("range", 5, 10),
    )
    data = rule.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert data["dst_addr"] == {"net": 0x0A140000, "prefix": 16}
    assert data["dst_ports"] == {"low": 80, "high": 80, "kind": "single"}
    assert data["contents"][0]["pattern"] == "GET|0D 0A|"
    assert data["flags"] == {"mode": "exact", "flags": ["A", "S"], "mask": ["C", "E"]}
    assert data["rev"] == 2 and data["msg"] == "x"


def test_to_dict_missing_fields_are_null():
    data = make_rule().to_dict()
    for key in ("rev", "priority", "msg", "classtype", "flow", "flags", "dsize"):
        assert data[key] is None
    assert data["contents"] == []
    assert data["options"][0] == ["content", r'"GET\;"']


def test_rule_is_frozen():
    rule = make_rule()
    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.sid = 5
    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.dst_ports.low = 1


def test_parse_outcome_defaults():
    out = ParseOutcome("invalid", "thiếu sid")
    assert out.rule is None and out.status == "invalid"
