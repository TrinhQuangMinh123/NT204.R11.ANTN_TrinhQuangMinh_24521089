"""Bài 4 — AlertManager (task 3.3): idps/alert/manager.py."""
import io
import json
import sys

from idps.alert.aggregate import Aggregator
from idps.alert.filter import AlertFilter
from idps.alert.manager import AlertManager
from idps.alert.severity import SeverityPolicy
from idps.alert.store import open_store, read_alerts

MAP = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}


def event(pid=1, ts="2026-11-15T08:00:00Z", **over):
    e = {"schema_version": 1, "timestamp": ts, "packet_id": pid, "sid": 1000001, "rev": 1,
         "msg": "m", "priority": 1, "classtype": "c", "src_ip": "10.0.0.1", "src_port": 4000,
         "dst_ip": "10.0.0.2", "dst_port": 80, "protocol": "tcp", "application_protocol": "http",
         "flow_id": 1, "match": {}}
    e.update(over)
    return e


class ListAppender:
    next_seq = 1

    def __init__(self):
        self.rows, self.closed = [], False

    def append(self, alert):
        self.rows.append(alert)

    def close(self):
        self.closed = True


class FailingAppender(ListAppender):
    def append(self, alert):
        raise OSError(28, "No space left on device")


class Brief:
    """Ghi lại các lần write; close() không xoá dữ liệu để test còn đọc được."""

    def __init__(self):
        self.written, self.closed = [], False

    def write(self, text):
        self.written.append(text)

    def flush(self):
        pass

    def close(self):
        self.closed = True


def build(policy=None, appender=None, window=60, brief=None, **filt):
    appender = appender if appender is not None else ListAppender()
    brief = brief if brief is not None else Brief()
    err = io.StringIO()
    flt = AlertFilter(filt.get("min", "LOW"), filt.get("sids", ()), filt.get("srcs", ()), filt.get("dsts", ()))
    m = AlertManager(policy or SeverityPolicy(MAP, "MEDIUM"), flt,
                     Aggregator(True, window, appender.next_seq), appender, brief, err)
    return m, appender, brief, err


class Exploding:
    """Policy ném RuntimeError ở lần gọi thứ `at`."""

    def __init__(self, at):
        self.at, self.calls = at, 0

    def severity_of(self, priority):
        self.calls += 1
        if self.calls == self.at:
            raise RuntimeError("boom")
        return "HIGH"


def test_injected_policy_error_is_counted_and_next_event_still_alerts():
    m, store, _, err = build(policy=Exploding(2))
    for pid in (1, 2, 3):
        m.handle(event(pid, sid=1000000 + pid))
    m.close()
    assert err.getvalue() == "alert error: sid=1000002 packet_id=2: RuntimeError: boom\n"
    assert m.counters["errors"] == 1 and m.counters["accepted"] == 2
    assert sorted(a["sid"] for a in store.rows) == [1000001, 1000003]


def test_handle_never_raises_on_garbage():
    m, _, _, _ = build()
    for junk in (None, 5, "x", [], {"schema_version": 1}, {"sid": {}}):
        m.handle(junk)
    assert m.counters["in"] == 6 and m.counters["rejected"] == 6


def test_write_error_counts_and_prints_no_brief_line():
    m, _, brief, err = build(appender=FailingAppender())
    m.handle(event())
    m.close()
    assert err.getvalue().splitlines()[0] == "alert write error: A000001: No space left on device"
    assert m.counters["created"] == 1 and m.counters["stored"] == 0
    assert m.counters["write_errors"] == 1 and brief.written == []


def test_handle_line_rejects_bad_json_and_bad_utf8():
    m, _, _, err = build()
    m.handle_line(7, b"{")
    m.handle_line(8, b'{"msg":"\xff"}')
    assert err.getvalue() == ("alert reject: line=7: not a JSON object\n"
                              "alert reject: line=8: not a JSON object\n")
    assert m.counters["in"] == 2 and m.counters["rejected"] == 2


def test_handle_line_valid_event_becomes_alert_and_reject_names_line():
    m, store, _, err = build()
    m.handle_line(1, json.dumps(event()).encode())
    m.handle_line(2, json.dumps(event(sid=None)).encode())
    m.close()
    assert len(store.rows) == 1
    assert err.getvalue() == "alert reject: line=2: missing field: sid\n"


def test_close_stores_open_alerts_before_closing_appender():
    order = []

    class Spy(ListAppender):
        def append(self, alert):
            order.append(("append", self.closed))

        def close(self):
            order.append("close")

    m, _, _, _ = build(appender=Spy())
    m.handle(event())
    assert order == []
    m.close()
    m.close()
    assert order == [("append", False), "close"]


def test_close_does_not_close_stdout_but_closes_other_brief(capsys):
    m, _, _, _ = build(brief=sys.stdout)
    m.handle(event())
    m.close()
    assert not sys.stdout.closed
    assert capsys.readouterr().out.startswith("[A000001] CRITICAL sid=1000001 ")
    m, _, brief, _ = build()
    m.close()
    assert brief.closed


def test_suppressed_and_below_severity_are_counted_once_each():
    m, store, _, _ = build(min="HIGH", sids=[1000009])
    m.handle(event(1, sid=1000009))
    m.handle(event(2, priority=3))
    m.handle(event(3))
    m.close()
    assert (m.counters["suppressed"], m.counters["below_severity"], m.counters["accepted"]) == (1, 1, 1)


def test_line_matches_design_sample():
    m, _, _, _ = build()
    m.counters.update({"in": 12, "rejected": 2, "partial": 1, "suppressed": 1, "below_severity": 2,
                       "errors": 0, "accepted": 7, "created": 3, "stored": 3, "write_errors": 0})
    assert m.line() == ("alert_in=12 alert_rejected=2 alert_partial=1 alert_suppressed=1 "
                        "alert_below_severity=2 alert_errors=0 alert_accepted=7 alerts_created=3 "
                        "alerts_stored=3 alert_write_errors=0")


def test_real_store_end_to_end(tmp_path):
    p = tmp_path / "a.jsonl"
    store = open_store(str(p), "jsonl")
    m, _, brief, _ = build(appender=store)
    m.handle(event(1))
    m.handle(event(2, ts="2026-11-15T08:00:10Z"))
    m.close()
    alerts, skipped = read_alerts(str(p), print)
    assert skipped == 0 and len(alerts) == 1 and alerts[0]["count"] == 2
    assert len(brief.written) == 1 and brief.written[0].endswith(" count=2\n")
