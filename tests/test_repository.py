"""Repository + Indexer: chọn candidate (Requirement 6)."""
import dataclasses
import glob
import json

from idps.detect.parser import parse_rule
from idps.detect.repository import Repository
from idps.detect.view import make_view


def mk(header, sid=1):
    out = parse_rule(f"{header} (sid:{sid};)", "t.rules", 1)
    assert out.status == "valid", out.reason
    return out.rule


def repo_of(*headers):
    rules = [dataclasses.replace(mk(h, sid=i + 1), order=i) for i, h in enumerate(headers)]
    return Repository(rules)


def view(proto="TCP", sp=1234, dp=80):
    event = {"schema_version": 2, "network_proto": "IPv4", "transport_proto": proto,
             "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": sp, "dst_port": dp,
             "tcp": None, "udp": None}
    return make_view(event, None)


def sids(repo, v):
    return [r.sid for r in repo.candidates(v)]


def test_tcp_rule_is_not_candidate_of_udp_event():
    repo = repo_of("alert tcp any any -> any 80")
    assert sids(repo, view("UDP", 1234, 80)) == []
    assert sids(repo, view("TCP", 1234, 80)) == [1]


def test_bidirectional_rule_is_candidate_when_event_source_is_rule_port():
    repo = repo_of("alert tcp any any <> any 80")
    assert sids(repo, view("TCP", 80, 5555)) == [1]


def test_udp_53_rule_vs_tcp_443_event_is_filtered_out():
    repo = repo_of("alert udp any any -> any 53", "alert tcp any any -> any 80",
                   "alert tcp any any -> any 443")
    got = repo.candidates(view("TCP", 5000, 443))
    assert [r.sid for r in got] == [3] and len(got) < repo.size()


def test_icmp_like_event_gets_only_ip_rules():
    repo = repo_of("alert tcp any any -> any 80", "alert ip any any -> any any")
    v = make_view({"schema_version": 2, "network_proto": "IPv4", "transport_proto": "UNKNOWN",
                   "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": None,
                   "dst_port": None}, None)
    assert sids(repo, v) == [2]


def test_tcp_event_without_ports_gets_only_ip_rules():
    repo = repo_of("alert tcp any any -> any any", "alert ip any any -> any any")
    assert sids(repo, view("TCP", None, None)) == [2]
    assert sids(repo, view("TCP", 1, None)) == [2]


def test_empty_repository():
    repo = Repository([])
    assert repo.size() == 0
    assert repo.candidates(view()) == []
    assert repo.candidates(view("UDP", None, None)) == []


def test_ip_rule_is_candidate_for_tcp_and_udp_events():
    repo = repo_of("alert ip any any -> any any")
    assert sids(repo, view("TCP")) == [1] and sids(repo, view("UDP")) == [1]


def test_groups_any_range_single_all_found_in_load_order():
    repo = repo_of("alert tcp any any -> any 80",          # 1 by_port (dst)
                   "alert tcp any 1000:2000 -> any any",   # 2 ranges
                   "alert tcp any any -> any any",         # 3 any_port
                   "alert tcp any 1234 -> any 9999",       # 4 by_port (dst 9999)
                   "alert ip any any -> any any")          # 5 ip
    assert sids(repo, view("TCP", 1500, 80)) == [1, 2, 3, 5]
    assert sids(repo, view("TCP", 1234, 9999)) == [2, 3, 4, 5]


def test_source_single_port_is_used_when_dest_is_any():
    repo = repo_of("alert tcp any 4444 -> any any")
    assert sids(repo, view("TCP", 4444, 80)) == [1]
    assert sids(repo, view("TCP", 80, 4444)) == [1]     # tra cả sp lẫn dp (superset); header sẽ loại chiều ngược
    assert sids(repo, view("TCP", 80, 81)) == []


def test_equal_ports_do_not_duplicate_candidate():
    repo = repo_of("alert tcp any any <> any 80")
    assert sids(repo, view("TCP", 80, 80)) == [1]


def test_range_rule_excluded_when_no_port_inside():
    repo = repo_of("alert tcp any 1000:2000 -> any any", "alert tcp any any -> any 3000:4000")
    assert sids(repo, view("TCP", 5, 6)) == []
    assert sids(repo, view("TCP", 5, 3500)) == [2]


def test_rules_given_out_of_order_are_returned_by_order():
    rules = [dataclasses.replace(mk("alert tcp any any -> any 80", s), order=o)
             for s, o in ((1, 2), (2, 0), (3, 1))]
    assert [r.order for r in Repository(rules).candidates(view("TCP", 1, 80))] == [0, 1, 2]


def test_every_malformed_event_of_tc12_is_handled():
    repo = repo_of("alert tcp any any -> any 80", "alert udp any any -> any 53",
                   "alert ip any any -> any any")
    total = portless = 0
    for line in open("TEST/Bai-tap-01/TC-12_malformed-packet/output.jsonl"):
        v = make_view(json.loads(line), None)
        got = repo.candidates(v)
        total += 1
        if v.src_port is None or v.dst_port is None or v.proto is None:
            portless += 1
            assert [r.protocol for r in got] == ["ip"]
        assert [r.order for r in got] == sorted({r.order for r in got})
    assert total > 0 and portless > 0


# ---------------------------------------------------------------- 4.3 property tests (Property 9, 10)

import random

ROUNDS = 500
ADDRS = ["any", "10.0.0.1", "10.0.0.0/24", "10.0.1.0/24", "0.0.0.0/0", "10.0.0.2/32"]
PORTS = ["any", "80", "443", "53", "1000:2000", ":1023", "1024:", "70"]
EVENT_IPS = ["10.0.0.1", "10.0.0.2", "10.0.1.5", "192.168.1.1"]
EVENT_PORTS = [None, 53, 70, 80, 443, 1500, 5000, 65535]


def random_rule(rng, order):
    header = (f"alert {rng.choice(['tcp', 'udp', 'ip'])} {rng.choice(ADDRS)} {rng.choice(PORTS)} "
              f"{rng.choice(['->', '<>'])} {rng.choice(ADDRS)} {rng.choice(PORTS)}")
    return dataclasses.replace(mk(header, sid=order + 1), order=order)


def random_view(rng):
    kind = rng.choice(["TCP", "UDP", "UNKNOWN", None])
    return make_view({"schema_version": 2, "network_proto": "IPv4", "transport_proto": kind,
                      "src_ip": rng.choice(EVENT_IPS), "dst_ip": rng.choice(EVENT_IPS),
                      "src_port": rng.choice(EVENT_PORTS), "dst_port": rng.choice(EVENT_PORTS)},
                     None)


def in_addr(spec, ip):
    mask = (0xFFFFFFFF << (32 - spec.prefix)) & 0xFFFFFFFF if spec.prefix else 0
    return (ip & mask) == spec.net


def in_port(spec, port):
    return spec.low <= port <= spec.high


def header_matches(rule, v):
    """Mô hình tham chiếu của phép kiểm header (Requirement 7), viết riêng khỏi Indexer."""
    if rule.protocol != "ip" and rule.protocol != v.proto:
        return False
    orientations = [(rule.src_addr, rule.src_ports, rule.dst_addr, rule.dst_ports)]
    if rule.direction == "<>":
        orientations.append((rule.dst_addr, rule.dst_ports, rule.src_addr, rule.src_ports))
    for sa, sp_, da, dp_ in orientations:
        if not (in_addr(sa, v.src_ip) and in_addr(da, v.dst_ip)):
            continue
        if rule.protocol == "ip":
            return True
        if v.src_port is not None and v.dst_port is not None \
                and in_port(sp_, v.src_port) and in_port(dp_, v.dst_port):
            return True
    return False


def test_property_9_indexer_has_no_false_negatives_nor_wrong_protocol():
    rng = random.Random(9)
    assert Repository([]).candidates(random_view(rng)) == []
    matched = 0
    for _ in range(ROUNDS):
        rules = [random_rule(rng, i) for i in range(rng.randint(0, 12))]
        repo = Repository(rules)
        v = random_view(rng)
        got = repo.candidates(v)
        want = [r for r in rules if header_matches(r, v)]
        matched += len(want)
        assert all(r in got for r in want), (v, want, got)       # không sót
        assert all(r in rules for r in got)                       # ⊆ Repository
        assert [r.order for r in got] == sorted(set(r.order for r in got))   # tăng dần, không trùng
        for r in got:
            if v.proto in ("tcp", "udp") and v.src_port is not None and v.dst_port is not None:
                assert r.protocol in ("ip", v.proto)              # không sai protocol
            else:
                assert r.protocol == "ip"                         # Requirement 6.5
    assert matched > 100            # sinh dữ liệu đủ ca khớp thật, không phải kiểm trên tập rỗng


def test_property_10_indexer_really_filters():
    rng = random.Random(10)
    checked = 0
    for _ in range(ROUNDS):
        rules = [random_rule(rng, i) for i in range(rng.randint(1, 12))]
        repo = Repository(rules)
        v = random_view(rng)
        full = (v.proto in ("tcp", "udp") and v.src_port is not None and v.dst_port is not None)
        if full:
            def removable(r):
                if r.protocol == "ip":
                    return False
                if r.protocol != v.proto:
                    return True
                return not any(in_port(s, p) for s in (r.src_ports, r.dst_ports)
                               for p in (v.src_port, v.dst_port))
        else:
            def removable(r):
                return r.protocol != "ip"
        if any(removable(r) for r in rules):
            checked += 1
            assert len(repo.candidates(v)) < repo.size()
    assert checked > 100
