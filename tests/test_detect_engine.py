"""Evaluation Engine (Requirement 13-15)."""
import base64
import copy
from dataclasses import replace

from idps.core.sink import EventSink
from idps.detect import engine as engine_module
from idps.detect.engine import DetectionEngine
from idps.detect.parser import parse_rule
from idps.detect.repository import Repository


class Collect(EventSink):
    def __init__(self):
        self.items, self.closed = [], 0

    def handle(self, item):
        self.items.append(item)

    def close(self):
        self.closed += 1


def rules(*texts):
    out = []
    for order, text in enumerate(texts):
        parsed = parse_rule(text, "t.rules", order + 1)
        assert parsed.status == "valid", parsed.reason
        out.append(replace(parsed.rule, order=order))
    return out


def event(payload=b"GET /", pid=1, **extra):
    ev = {"schema_version": 2, "packet_id": pid, "timestamp": "2026-11-20T08:00:01.000123Z",
          "network_proto": "IPv4", "transport_proto": "TCP", "src_ip": "10.0.0.1",
          "dst_ip": "10.0.0.2", "src_port": 1234, "dst_port": 80, "app_proto": None,
          "tcp": {"flags": ["ACK"], "payload_len": len(payload),
                  "payload_b64": base64.b64encode(payload).decode()}, "udp": None}
    ev.update(extra)
    return ev


def make(rule_list, ctx=None):
    sink, errs = Collect(), []
    eng = DetectionEngine(Repository(rule_list), [sink], lambda ev: ctx, errs.append)
    return eng, sink, errs


THREE = ('alert tcp any any -> any 80 (msg:"a"; content:"GET"; sid:1;)',
         'alert tcp any any -> any 80 (msg:"b"; sid:2;)',
         'alert tcp any any -> any any (msg:"c"; content:"/"; sid:3;)')


def test_three_matches_in_rule_order():
    eng, sink, _ = make(rules(*THREE))
    eng.handle(event())
    assert [d["sid"] for d in sink.items] == [1, 2, 3]
    assert eng.counters["matches"] == 3 and eng.counters["candidates"] == 3


def test_non_matching_candidate_is_counted_not_emitted():
    eng, sink, _ = make(rules('alert tcp any any -> any 80 (content:"POST"; sid:1;)'))
    eng.handle(event())
    assert sink.items == [] and eng.counters["candidates"] == 1 and eng.counters["content_checks"] == 1


def test_failing_rule_does_not_stop_others(monkeypatch):
    real = engine_module.match

    def flaky(rule, view, counters):
        if rule.sid == 2:
            raise RuntimeError("boom")
        return real(rule, view, counters)
    monkeypatch.setattr(engine_module, "match", flaky)
    eng, sink, errs = make(rules(*THREE))
    eng.handle(event(pid=9))
    assert [d["sid"] for d in sink.items] == [1, 3]
    assert eng.counters["errors"] == 1
    assert len(errs) == 1 and "sid=2" in errs[0] and "packet_id=9" in errs[0]


def test_foreign_schema_skipped_without_touching_indexer():
    class Boom:
        def candidates(self, view):
            raise AssertionError("indexer must not be called")
    sink = Collect()
    eng = DetectionEngine(Boom(), [sink], lambda ev: None, lambda m: None)
    eng.handle(event(schema_version=1))
    eng.handle({"packet_id": 2})                        # thiếu schema_version
    assert eng.counters["skipped"] == 2 and eng.counters["events"] == 0 and sink.items == []


def test_event_after_skipped_one_is_still_evaluated():
    eng, sink, _ = make(rules(THREE[1]))
    eng.handle(event(schema_version=1))
    eng.handle(event(pid=2))
    assert eng.counters["skipped"] == 1 and [d["packet_id"] for d in sink.items] == [2]


def test_event_not_modified():
    eng, _, _ = make(rules(*THREE), ctx={"flow_id": 4, "direction": "forward", "state": "ESTABLISHED"})
    ev = event()
    before = copy.deepcopy(ev)
    eng.handle(ev)
    assert ev == before


def test_invalid_event_is_still_evaluated():
    eng, sink, _ = make(rules(THREE[1]))
    eng.handle(event(preprocess={"status": "invalid"}, status="malformed"))
    assert len(sink.items) == 1 and sink.items[0]["flow_id"] is None


def test_flow_context_error_means_no_context():
    def broken(ev):
        raise RuntimeError("x")
    sink = Collect()
    eng = DetectionEngine(Repository(rules(THREE[1])), [sink], broken, lambda m: None)
    eng.handle(event())
    assert len(sink.items) == 1


def test_close_closes_every_sink_even_if_one_raises():
    class Bad(Collect):
        def close(self):
            raise OSError
    a, b = Bad(), Collect()
    DetectionEngine(Repository([]), [a, b], lambda ev: None, lambda m: None).close()
    assert b.closed == 1


def test_line_format():
    eng, _, _ = make(rules(*THREE))
    eng.handle(event())
    assert eng.line() == ("detect_events=1 detect_skipped=0 candidates=3 header_rejects=0 "
                          "content_checks=2 matches=3 detect_errors=0")


# ---- 6.3 property tests (Property 17, 20, 21, 22)

import json
import random

from test_flow import CFG, udp_event
from idps.detect.matcher import match
from idps.detect.view import make_view
from idps.process.flow import FlowTracker

ROUNDS = 300
POOL = (
    'alert tcp any any -> any 80 (msg:"a"; content:"GET"; sid:1;)',
    "alert tcp any any -> any 80 (sid:2;)",
    'alert tcp any any -> any any (content:"/"; content:"x"; distance:0; sid:3;)',
    "alert tcp 10.0.0.9 any -> any any (sid:4;)",
    "alert tcp any any -> any 8080 (sid:5;)",
    "alert udp any any -> any 53 (sid:6;)",
    "alert ip any any <> any any (dsize:>3; sid:7;)",
    "alert tcp any any -> any 70:90 (flags:A; sid:8;)",
    'alert tcp any 1234 -> any any (content:"hello"; nocase; sid:9;)',
)


def random_repo(rng):
    chosen = rng.sample(POOL, rng.randint(1, len(POOL)))
    return rules(*chosen)


def random_event(rng, pid):
    payload = rng.choice([b"", b"GET /x", b"HELLO", b"abc"])
    ev = event(payload, pid=pid, src_ip=rng.choice(["10.0.0.1", "10.0.0.9"]),
               dst_port=rng.choice([80, 8080, 53, 22]))
    if rng.random() < 0.3:
        ev.update(transport_proto="UDP", udp=ev["tcp"], tcp=None)
    return ev


def test_property_17_one_detection_per_matching_candidate(capsys):
    rng = random.Random(17)
    emitted = candidates = 0
    for _ in range(ROUNDS):
        rule_list = random_repo(rng)
        repo = Repository(rule_list)
        eng, sink, errs = make(rule_list)
        ev = random_event(rng, 1)
        eng.handle(ev)
        view = make_view(ev, None)
        cands = repo.candidates(view)
        expected = [r.sid for r in cands if match(r, view, {}) is not None]
        assert [d["sid"] for d in sink.items] == expected
        assert eng.counters["candidates"] == len(cands) and eng.counters["matches"] == len(expected)
        assert errs == []
        emitted += len(expected)
        candidates += len(cands) - len(expected)
    assert emitted > 100 and candidates > 100              # cả khớp lẫn không khớp đều được thử
    assert capsys.readouterr() == ("", "")                 # engine/matcher không in gì


def test_property_20_engine_is_read_only_and_flow_context_counts():
    rng = random.Random(20)
    for _ in range(ROUNDS):
        eng, _, _ = make(random_repo(rng), ctx={"flow_id": 1})
        ev = random_event(rng, 1)
        before = copy.deepcopy(ev)
        eng.handle(ev)
        assert ev == before
    # flow_context: bộ đếm hai chiều = số packet mỗi chiều đã thấy, tính cả packet hiện tại
    tracker = FlowTracker(CFG)
    seen = {}
    for pid in range(1, 400):
        a, b = rng.choice([(("10.0.0.1", 4000), ("10.0.0.2", 53)), (("10.0.0.3", 5000), ("10.0.0.4", 53))])
        forward = rng.random() < 0.5
        (src, sport), (dst, dport) = (a, b) if forward else (b, a)
        ev = udp_event(src, sport, dst, dport)
        ev["packet_id"] = pid
        tracker.process(ev)
        first, counts = seen.setdefault(a, (src, {"forward": 0, "backward": 0}))   # chiều "forward" = chiều gói đầu
        counts["forward" if src == first else "backward"] += 1
        ctx = tracker.flow_context(ev)
        assert (ctx["forward_packet_count"], ctx["backward_packet_count"]) == \
            (counts["forward"], counts["backward"])


def test_property_21_failing_rule_is_isolated(monkeypatch):
    real = engine_module.match
    rng = random.Random(21)
    total_errors = 0
    for _ in range(ROUNDS):
        rule_list = random_repo(rng)
        ev = random_event(rng, 7)
        monkeypatch.setattr(engine_module, "match", real)
        base, base_sink, _ = make(rule_list)
        base.handle(ev)
        bad = {r.sid for r in rule_list if rng.random() < 0.4}

        def flaky(rule, view, counters):
            if rule.sid in bad:
                raise RuntimeError("boom")
            return real(rule, view, counters)
        monkeypatch.setattr(engine_module, "match", flaky)
        eng, sink, errs = make(rule_list)
        eng.handle(ev)
        hit_bad = [r for r in Repository(rule_list).candidates(make_view(ev, None)) if r.sid in bad]
        assert [d for d in sink.items] == [d for d in base_sink.items if d["sid"] not in bad]
        assert eng.counters["errors"] == len(hit_bad) == len(errs)
        assert all(f"sid={r.sid} packet_id=7" in e for r, e in zip(hit_bad, errs))
        total_errors += len(errs)
    assert total_errors > 50


def test_property_22_foreign_schema_is_skipped_and_counted():
    rng = random.Random(22)
    foreign = [None, 1, 3, 0, -1, "2", 2.0, True, [], {}]
    eng, sink, _ = make(rules(THREE[1]))
    skipped = 0
    for pid in range(1, ROUNDS):
        ev = event(pid=pid)
        if rng.random() < 0.5:
            ev["schema_version"] = rng.choice(foreign)
            skipped += 1
            before = len(sink.items)
            eng.handle(ev)
            assert len(sink.items) == before and eng.counters["skipped"] == skipped
        else:
            before = len(sink.items)
            eng.handle(ev)
            assert len(sink.items) == before + 1           # sid 2 khớp mọi event TCP port 80
