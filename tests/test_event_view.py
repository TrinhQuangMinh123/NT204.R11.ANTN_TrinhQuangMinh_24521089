"""EventView: đọc event chuẩn hoá schema v2 (Requirement 15, 11)."""
import copy
import glob
import json

from idps.detect.view import make_view

TCP = {
    "schema_version": 2, "network_proto": "IPv4", "transport_proto": "TCP",
    "src_ip": "10.10.0.10", "dst_ip": "10.20.0.10", "src_port": 58430, "dst_port": 80,
    "tcp": {"flags": ["PSH", "ACK"], "payload_len": 5, "payload_b64": "aGVsbG8="},
    "udp": None,
}
IP_10_10_0_10 = (10 << 24) + (10 << 16) + 10
CTX = {"flow_id": 1, "direction": "forward", "state": "ESTABLISHED",
       "forward_packet_count": 3, "backward_packet_count": 2}


def with_(**changes):
    event = copy.deepcopy(TCP)
    event.update(changes)
    return event


def test_normal_tcp_event():
    v = make_view(TCP, CTX)
    assert (v.proto, v.network_proto, v.src_port, v.dst_port) == ("tcp", "IPv4", 58430, 80)
    assert v.src_ip == IP_10_10_0_10 and v.dst_ip == (10 << 24) + (20 << 16) + 10
    assert v.flags == frozenset({"PSH", "ACK"})
    assert v.payload == b"hello" and v.payload_len == 5
    assert v.flow == CTX and v.flow is not CTX


def test_udp_event_has_no_flags():
    event = with_(transport_proto="UDP", tcp=None,
                  udp={"payload_len": 2, "payload_b64": "aGk="})
    v = make_view(event, None)
    assert v.proto == "udp" and v.flags is None and v.payload == b"hi" and v.flow is None


def test_schema_version_other_than_2_is_none():
    assert make_view(with_(schema_version=1), CTX) is None
    assert make_view(with_(schema_version="2"), CTX) is None
    assert make_view(with_(schema_version=2.0), CTX) is None
    assert make_view(with_(schema_version=True), CTX) is None
    event = copy.deepcopy(TCP)
    del event["schema_version"]
    assert make_view(event, CTX) is None


def test_non_dict_event_is_none():
    for bad in (None, [], "x", 5, b"x"):
        assert make_view(bad, CTX) is None


def test_broken_base64_keeps_other_fields():
    v = make_view(with_(tcp={"flags": ["SYN"], "payload_len": 3, "payload_b64": "!!!"}), CTX)
    assert v.payload is None and v.flags == frozenset({"SYN"}) and v.payload_len == 3
    assert v.src_port == 58430


def test_empty_payload_is_empty_bytes_not_none():
    v = make_view(with_(tcp={"flags": [], "payload_len": 0, "payload_b64": ""}), CTX)
    assert v.payload == b"" and v.flags == frozenset()


def test_wrong_types_become_none_without_raising():
    event = with_(src_ip=5, dst_ip="::1", src_port="80", dst_port=70000, network_proto=4,
                  tcp={"flags": "SYN", "payload_len": -1, "payload_b64": 7})
    v = make_view(event, "not a dict")
    assert (v.src_ip, v.dst_ip, v.src_port, v.dst_port, v.network_proto) == (None,) * 5
    assert (v.flags, v.payload, v.payload_len, v.flow) == (None,) * 4


def test_missing_tcp_layer_does_not_raise():
    v = make_view(with_(tcp=None), CTX)
    assert v.proto == "tcp" and v.payload is None and v.flags is None


def test_non_tcp_udp_event_has_no_proto():
    v = make_view(with_(transport_proto="UNKNOWN", tcp=None, src_port=None, dst_port=None), None)
    assert v.proto is None and v.src_ip is not None and v.src_port is None


def test_event_is_not_modified():
    event = copy.deepcopy(TCP)
    snapshot = copy.deepcopy(event)
    make_view(event, dict(CTX))
    assert event == snapshot


def test_view_is_immutable():
    import dataclasses
    import pytest
    with pytest.raises(dataclasses.FrozenInstanceError):
        make_view(TCP, CTX).src_port = 1


def test_flow_copy_is_isolated():
    ctx = dict(CTX)
    v = make_view(TCP, ctx)
    ctx["state"] = "X"
    assert v.flow["state"] == "ESTABLISHED"


def test_preprocess_invalid_event_is_still_viewed():
    event = with_(preprocess={"status": "invalid", "action": "marked"}, status="malformed")
    v = make_view(event, None)
    assert v is not None and v.src_ip == IP_10_10_0_10 and v.dst_port == 80


def test_real_events_from_lab2_never_raise():
    total = 0
    for path in sorted(glob.glob("TEST/Bai-tap-0[12]/*/output.jsonl")):
        for line in open(path):
            event = json.loads(line)
            before = copy.deepcopy(event)
            view = make_view(event, None)
            assert event == before
            total += 1
            assert view is not None, path
    assert total > 100


def test_t14_malformed_events_do_not_raise_and_keep_usable_fields():
    seen = 0
    for line in open("TEST/Bai-tap-02/T14_malformed-event/output.jsonl"):
        event = json.loads(line)
        view = make_view(event, None)
        assert view is not None
        if event.get("status") == "malformed":
            assert view.proto is None and view.src_ip is None and view.payload is None
        if event.get("transport_proto") == "TCP":
            assert view.src_ip == IP_10_10_0_10 and view.proto == "tcp"
            seen += 1
    assert seen >= 1
