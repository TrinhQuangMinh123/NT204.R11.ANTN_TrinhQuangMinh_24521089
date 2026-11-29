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


# --- property tests -------------------------------------------------------
import copy
import random
from datetime import datetime, timedelta, timezone

from idps.alert.aggregate import ALERT_KEYS
from idps.alert.timefmt import format_ts

T0 = datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone.utc)
SIDS = (1000001, 1000002, 1000003)
SRCS = ("10.0.0.1", "10.0.0.2", "10.0.0.3")
DSTS = ("10.1.0.1", "10.1.0.2", "10.1.0.3")


def rand_event(rng, pid):
    e = event(pid, ts=format_ts(T0 + timedelta(seconds=rng.randint(0, 200))),
              sid=rng.choice(SIDS), src_ip=rng.choice(SRCS), dst_ip=rng.choice(DSTS),
              priority=rng.choice([1, 2, 3, 4, None, 9]), msg=rng.choice(["a", "é\n", None]),
              protocol=rng.choice(["tcp", "udp", None]), src_port=rng.choice([None, 80, 65535]),
              application_protocol=rng.choice(["http", "dns", None]), classtype=rng.choice(["c", None]))
    return e


def corrupt(rng, e):
    """Event hợp lệ -> hỏng/thiếu theo nhiều kiểu; vẫn là giá trị JSON."""
    kind = rng.randint(0, 5)
    if kind == 0:
        e.pop(rng.choice(list(e)), None)
    elif kind == 1:
        e[rng.choice(list(e))] = rng.choice([None, True, -1, "x", [], {}, 1.5])
    elif kind == 2:
        return rng.choice([None, 3, "s", [], [e]])
    elif kind == 3:
        e["timestamp"] = rng.choice(["2026-13-01T00:00:00Z", "x", 5, ""])
    return e


def stream(rng, n, bad=0.3):
    return [corrupt(rng, rand_event(rng, i + 1)) if rng.random() < bad else rand_event(rng, i + 1)
            for i in range(n)]


def make(tmp_path, name, policy=None, **filt):
    store = open_store(str(tmp_path / name), "jsonl")
    brief, err = Brief(), io.StringIO()
    flt = AlertFilter(filt.get("min", "LOW"), filt.get("sids", ()), filt.get("srcs", ()), filt.get("dsts", ()))
    m = AlertManager(policy or SeverityPolicy(MAP, "MEDIUM"), flt,
                     Aggregator(True, 60, store.next_seq), store, brief, err)
    return m, brief, err


def test_property_1_dict_and_line_paths_agree(tmp_path):
    rng = random.Random(1)
    for i in range(500):
        events = [json.loads(json.dumps(e)) for e in stream(rng, rng.randint(0, 8))]
        outs = []
        for name, feed in (("d", lambda m, k, e: m.handle(e)),
                           ("l", lambda m, k, e: m.handle_line(k, json.dumps(e).encode()))):
            m, brief, _ = make(tmp_path, "%s%d.jsonl" % (name, i))
            for k, e in enumerate(events, 1):
                feed(m, k, e)
            m.close()
            outs.append(((tmp_path / ("%s%d.jsonl" % (name, i))).read_bytes(), brief.written,
                         dict(m.counters)))
        assert outs[0] == outs[1]
        # chạy lại như lần đầu (kho mới, cùng đầu vào)
        m, brief, _ = make(tmp_path, "r%d.jsonl" % i)
        for e in events:
            m.handle(e)
        m.close()
        assert ((tmp_path / ("r%d.jsonl" % i)).read_bytes(), brief.written, dict(m.counters)) == outs[0]


def test_property_2_input_is_not_modified(tmp_path):
    rng = random.Random(2)
    for i in range(500):
        m, _, _ = make(tmp_path, "p%d.jsonl" % i)
        for e in stream(rng, rng.randint(1, 8)):
            before = copy.deepcopy(e)
            m.handle(e)
            assert e == before
        m.close()


def test_property_4_alert_object_shape(tmp_path):
    rng = random.Random(4)
    for i in range(500):
        events = [rand_event(rng, k + 1) for k in range(rng.randint(1, 10))]
        by_pid = {e["packet_id"]: e for e in events}
        m, _, _ = make(tmp_path, "s%d.jsonl" % i)
        for e in events:
            m.handle(e)
        m.close()
        alerts, skipped = read_alerts(str(tmp_path / ("s%d.jsonl" % i)), print)
        assert skipped == 0 and alerts
        for a in alerts:
            assert tuple(a) == ALERT_KEYS
            assert a["timestamp"] == a["first_seen"] <= a["last_seen"]
            for k in ("protocol", "application_protocol"):
                assert a[k] is None or a[k] == a[k].upper()
            first = by_pid[a["first_packet_id"]]
            for k in ("sid", "rev", "priority", "classtype", "src_ip", "src_port", "dst_ip",
                      "dst_port", "flow_id"):
                assert a[k] == first[k]
            assert a["message"] == first["msg"]


class Flaky:
    """Policy và appender hỏng ngẫu nhiên, ghi lại mọi lần gọi để đối chiếu."""

    def __init__(self, rng):
        self.rng, self.attempts = rng, []
        self.next_seq = 1

    def severity_of(self, priority):
        if self.rng.random() < 0.15:
            raise RuntimeError("inj")
        return MAP.get(priority, "MEDIUM")

    def append(self, alert):
        self.attempts.append(alert)
        if self.rng.random() < 0.3:
            raise OSError(5, "io")

    def close(self):
        pass


def test_property_8_counters_partition(tmp_path):
    rng = random.Random(8)
    for _ in range(500):
        flaky = Flaky(rng)
        m, _, _, _ = build(policy=flaky, appender=flaky, min=rng.choice(["LOW", "HIGH"]),
                           sids=rng.choice([[], [1000002]]))
        events = stream(rng, rng.randint(0, 12))
        for k, e in enumerate(events):
            if rng.random() < 0.3:
                m.handle_line(k, json.dumps(e).encode() if rng.random() < 0.8 else b"\xff{")
            else:
                m.handle(e)
        m.close()
        c = m.counters
        assert c["in"] == len(events)
        assert c["in"] == (c["rejected"] + c["suppressed"] + c["below_severity"]
                           + c["errors"] + c["accepted"])
        assert c["accepted"] == sum(a["count"] for a in flaky.attempts)
        assert c["created"] == c["stored"] + c["write_errors"] == len(flaky.attempts)


def test_property_19_renaming_sids_and_ips_renames_output(tmp_path):
    rng = random.Random(19)
    sid_map = {s: s + 5000 for s in SIDS}
    ip_map = {ip: "192.168.%s.%s" % tuple(ip.split(".")[1::2]) for ip in SRCS + DSTS}   # song ánh
    for i in range(500):
        events = [rand_event(rng, k + 1) for k in range(rng.randint(1, 10))]
        sup_sid, sup_src, sup_dst = rng.choice(SIDS), rng.choice(SRCS), rng.choice(DSTS)
        cfg = {"min": rng.choice(["LOW", "HIGH"]),
               "sids": [sup_sid] if rng.random() < 0.5 else [],
               "srcs": [sup_src] if rng.random() < 0.5 else [],
               "dsts": [sup_dst] if rng.random() < 0.5 else []}
        renamed = []
        for e in events:
            r = dict(e, sid=sid_map[e["sid"]], src_ip=ip_map[e["src_ip"]], dst_ip=ip_map[e["dst_ip"]])
            renamed.append(r)
        cfg2 = {"min": cfg["min"], "sids": [sid_map[s] for s in cfg["sids"]],
                "srcs": [ip_map[s] for s in cfg["srcs"]], "dsts": [ip_map[s] for s in cfg["dsts"]]}
        results = []
        for tag, evs, conf in (("a", events, cfg), ("b", renamed, cfg2)):
            store = ListAppender()
            m, _, _, _ = build(appender=store, **conf)
            for e in evs:
                m.handle(e)
            m.close()
            results.append(store.rows)
        back_sid = {v: k for k, v in sid_map.items()}
        back_ip = {v: k for k, v in ip_map.items()}
        mapped = [dict(a, sid=back_sid[a["sid"]], src_ip=back_ip[a["src_ip"]],
                       dst_ip=back_ip[a["dst_ip"]]) for a in results[1]]
        assert mapped == results[0]
