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
