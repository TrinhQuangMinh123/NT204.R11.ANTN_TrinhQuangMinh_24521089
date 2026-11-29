"""Bài 4 — gom nhóm (task 2.3): idps/alert/aggregate.py."""
from datetime import datetime, timedelta, timezone

import pytest

from idps.alert.aggregate import ALERT_KEYS, Aggregator
from idps.alert.timefmt import format_ts

T0 = datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone.utc)
W = 60


def sec(n):
    return timedelta(seconds=n)


def ev(t=T0, sid=1, src="10.0.0.1", dst="10.0.0.2", pid=1, **over):
    f = {"timestamp": t, "packet_id": pid, "sid": sid, "rev": 1, "msg": "m", "priority": 1,
         "classtype": "c", "src_ip": src, "src_port": 40000, "dst_ip": dst, "dst_port": 80,
         "protocol": "tcp", "application_protocol": "http", "flow_id": 1}
    f.update(over)
    return f


def agg(enabled=True, window=W, seq=1):
    return Aggregator(enabled, window, seq)


def ids(alerts):
    return [a["alert_id"] for a in alerts]


def test_first_event_opens_nothing_closed_and_flush_returns_full_alert():
    a = agg()
    assert a.add(ev(), "CRITICAL", []) == []
    (alert,) = a.flush_all()
    assert tuple(alert) == ALERT_KEYS and len(ALERT_KEYS) == 23
    assert alert["alert_id"] == "A000001" and alert["status"] == "complete"
    assert alert["timestamp"] == alert["first_seen"] == alert["last_seen"] == "2026-11-15T08:00:00.000000Z"
    assert alert["count"] == 1 and alert["first_packet_id"] == alert["last_packet_id"] == 1
    assert alert["message"] == "m" and alert["severity"] == "CRITICAL" and alert["schema_version"] == 1
    assert alert["protocol"] == "TCP" and alert["application_protocol"] == "HTTP"   # chữ hoa (3.6)
    assert a.flush_all() == []


def test_null_protocols_stay_null():
    a = agg()
    a.add(ev(protocol=None, application_protocol=None), "LOW", [])
    (alert,) = a.flush_all()
    assert alert["protocol"] is None and alert["application_protocol"] is None


def test_same_key_inside_window_merges():
    a = agg()
    a.add(ev(T0, pid=1), "HIGH", [])
    assert a.add(ev(T0 + sec(10), pid=2), "HIGH", []) == []
    a.add(ev(T0 + sec(50), pid=3), "HIGH", [])
    (alert,) = a.flush_all()
    assert alert["count"] == 3 and alert["first_seen"] == format_ts(T0)
    assert alert["last_seen"] == format_ts(T0 + sec(50))
    assert alert["first_packet_id"] == 1 and alert["last_packet_id"] == 3


def test_late_event_inside_window_keeps_last_seen():
    a = agg()
    a.add(ev(T0, pid=1), "HIGH", [])
    a.add(ev(T0 + sec(30), pid=2), "HIGH", [])
    a.add(ev(T0 + sec(20), pid=3), "HIGH", [])              # lùi nhưng vẫn trong W
    (alert,) = a.flush_all()
    assert alert["count"] == 3
    assert alert["last_seen"] == format_ts(T0 + sec(30)) and alert["last_packet_id"] == 2


def test_equal_timestamp_to_last_seen_updates_packet_id():
    a = agg()
    a.add(ev(T0, pid=1), "HIGH", [])
    a.add(ev(T0, pid=2), "HIGH", [])
    (alert,) = a.flush_all()
    assert alert["count"] == 2 and alert["last_packet_id"] == 2


def test_one_microsecond_before_boundary_merges():
    a = agg()
    a.add(ev(T0), "HIGH", [])
    assert a.add(ev(T0 + sec(W) - timedelta(microseconds=1)), "HIGH", []) == []
    (alert,) = a.flush_all()
    assert alert["count"] == 2


def test_exactly_window_closes_old_and_opens_new():
    a = agg()
    a.add(ev(T0), "HIGH", [])
    closed = a.add(ev(T0 + sec(W)), "HIGH", [])
    assert ids(closed) == ["A000001"] and closed[0]["count"] == 1
    (alert,) = a.flush_all()
    assert alert["alert_id"] == "A000002" and alert["first_seen"] == format_ts(T0 + sec(W))


def test_event_before_first_seen_closes_old_and_opens_new():
    a = agg()
    a.add(ev(T0 + sec(30)), "HIGH", [])
    closed = a.add(ev(T0), "HIGH", [])
    assert ids(closed) == ["A000001"] and closed[0]["first_seen"] == format_ts(T0 + sec(30))
    (alert,) = a.flush_all()
    assert alert["alert_id"] == "A000002" and alert["first_seen"] == format_ts(T0)


def test_other_key_reaching_window_closes_first_key_alert():
    a = agg()
    a.add(ev(T0, sid=1), "HIGH", [])
    closed = a.add(ev(T0 + sec(W), sid=2), "HIGH", [])      # khoá B, watermark = +W
    assert ids(closed) == ["A000001"] and closed[0]["sid"] == 1
    (alert,) = a.flush_all()
    assert alert["sid"] == 2 and alert["alert_id"] == "A000002"


def test_watermark_never_goes_back():
    a = agg()
    a.add(ev(T0 + sec(100), sid=1), "HIGH", [])
    a.add(ev(T0, sid=2), "HIGH", [])                         # lùi: watermark vẫn là T0+100
    closed = a.add(ev(T0 + sec(130), sid=3), "HIGH", [])     # watermark = T0+130
    assert ids(closed) == ["A000002"]                        # first T0+60 <= 130; sid=1 hết hạn ở T0+160
    assert ids(a.flush_all()) == ["A000001", "A000003"]


@pytest.mark.parametrize("field,other", [
    ("sid", 2), ("src", "10.0.0.9"), ("dst", "10.0.0.9"),
])
def test_keys_differing_in_one_part_are_independent(field, other):
    a = agg()
    a.add(ev(), "HIGH", [])
    a.add(ev(**{field: other}), "HIGH", [])
    assert ids(a.flush_all()) == ["A000001", "A000002"]


def test_key_is_directional():
    a = agg()
    a.add(ev(src="10.0.0.1", dst="10.0.0.2"), "HIGH", [])
    a.add(ev(src="10.0.0.2", dst="10.0.0.1"), "HIGH", [])
    assert [x["count"] for x in a.flush_all()] == [1, 1]


def test_disabled_aggregation_one_alert_per_event():
    a = agg(enabled=False)
    out = []
    for i in range(4):
        got = a.add(ev(T0, pid=i), "HIGH", [])
        assert len(got) == 1
        out += got
    assert ids(out) == ["A00000%d" % n for n in (1, 2, 3, 4)]
    assert all(x["count"] == 1 and x["first_seen"] == x["last_seen"] for x in out)
    assert a.flush_all() == []


def test_next_seq_continues_numbering():
    a = agg(seq=8)
    a.add(ev(), "HIGH", [])
    assert ids(a.flush_all()) == ["A000008"]


def test_alert_id_longer_than_six_digits():
    a = agg(seq=1000000)
    a.add(ev(), "HIGH", [])
    assert ids(a.flush_all()) == ["A1000000"]


def test_issues_make_alert_partial():
    a = agg()
    a.add(ev(), "HIGH", ["missing:msg"])
    (alert,) = a.flush_all()
    assert alert["status"] == "partial" and alert["issues"] == ["missing:msg"]


def test_issues_are_unioned_across_merged_events():
    a = agg()
    a.add(ev(T0), "HIGH", [])
    a.add(ev(T0 + sec(1)), "HIGH", ["invalid:src_port"])
    a.add(ev(T0 + sec(2)), "HIGH", ["invalid:src_port", "missing:msg"])
    (alert,) = a.flush_all()
    assert alert["status"] == "partial" and alert["issues"] == ["invalid:src_port", "missing:msg"]


def test_alert_fields_come_from_first_event():
    a = agg()
    a.add(ev(T0, pid=1, msg="first", priority=1), "CRITICAL", [])
    a.add(ev(T0 + sec(1), pid=2, msg="second", priority=3, src_port=1), "LOW", [])
    (alert,) = a.flush_all()
    assert alert["message"] == "first" and alert["priority"] == 1
    assert alert["severity"] == "CRITICAL" and alert["src_port"] == 40000


def test_closed_lists_are_ordered_by_alert_id():
    a = agg()
    for sid in (3, 1, 2):
        a.add(ev(T0, sid=sid), "HIGH", [])
    closed = a.add(ev(T0 + sec(W), sid=9), "HIGH", [])
    assert ids(closed) == ["A000001", "A000002", "A000003"]
    assert [x["sid"] for x in closed] == [3, 1, 2]


def test_alert_keys_are_exactly_the_23_in_order():
    assert ALERT_KEYS == (
        "alert_id", "schema_version", "status", "issues", "timestamp", "first_seen",
        "last_seen", "count", "first_packet_id", "last_packet_id", "sid", "rev", "message",
        "priority", "severity", "classtype", "src_ip", "src_port", "dst_ip", "dst_port",
        "protocol", "application_protocol", "flow_id")


# --- property 9 ---------------------------------------------------------------

import random                                   # noqa: E402  (cụm property đặt cuối tệp)

SIDS = (1, 2, 3)
PAIRS = (("10.0.0.1", "10.0.0.2"), ("10.0.0.2", "10.0.0.3"), ("10.0.0.3", "10.0.0.1"))   # 3 SID x 3 cặp IP = 9 khoá
WIN_US = 10_000_000                              # W = 10 s tính bằng micro giây


def reference(events, window_us, enabled, seq=1):
    """Mô phỏng thẳng từ bốn bước của design, số nguyên micro giây, danh sách
    thay cho dict: trả (closed_after_each_event, flushed). Mỗi alert là
    [id, key, first, last, count]."""
    if not enabled:
        return [[[seq + i, key, t, t, 1]] for i, (key, t) in enumerate(events)], []
    live, mark, per_event = [], None, []
    for key, t in events:
        mark = t if mark is None else max(mark, t)
        out = [a for a in live if a[2] + window_us <= mark]
        live = [a for a in live if a not in out]
        same = [a for a in live if a[1] == key]
        if same and same[0][2] <= t < same[0][2] + window_us:
            same[0][4] += 1
            if t >= same[0][3]:
                same[0][3] = t
        else:
            if same:
                out.append(same[0])
                live.remove(same[0])
            live.append([seq, key, t, t, 1])
            seq += 1
        per_event.append(sorted(out))
    return per_event, sorted(live)


def shape(alert):
    n = int(alert["alert_id"][1:])
    t = lambda s: int((datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ") - datetime(2026, 11, 15)) / timedelta(microseconds=1))
    return [n, (alert["sid"], alert["src_ip"], alert["dst_ip"]), t(alert["first_seen"]),
            t(alert["last_seen"]), alert["count"]]


def test_property_9_aggregation_matches_reference_model():
    rng = random.Random(9)
    base = datetime(2026, 11, 15, tzinfo=timezone.utc)
    merged = split = 0
    for round_no in range(2000):
        enabled = round_no % 8 != 0
        n = rng.randint(1, 40)
        # lưới 5 s cộng lệch {-1, 0, +1} µs: nhiều ca đúng biên `+ W`, trùng, lùi thời gian
        events = [((rng.choice(SIDS),) + rng.choice(PAIRS),
                   rng.randint(0, 8) * 5_000_000 + rng.choice((-1, 0, 0, 1)) + 1)
                  for _ in range(n)]
        a = agg(enabled, WIN_US / 1_000_000, seq=1)
        got, expected = [], reference(events, WIN_US, enabled)
        for i, (key, t) in enumerate(events):
            fields = ev(base + timedelta(microseconds=t), sid=key[0], src=key[1], dst=key[2], pid=i)
            got.append([shape(x) for x in a.add(fields, "HIGH", [])])
        flushed = [shape(x) for x in a.flush_all()]
        assert got == expected[0] and flushed == expected[1]
        everything = [x for step in got for x in step] + flushed
        assert sum(x[4] for x in everything) == n                          # 6.8
        assert sorted(x[0] for x in everything) == list(range(1, len(everything) + 1))
        for _, _, first, last, count in everything:
            if enabled:
                assert first <= last < first + WIN_US                       # 6.1
            else:
                assert first == last and count == 1                         # 6.7
        if not enabled:
            assert len(everything) == n
        merged += any(x[4] > 1 for x in everything)
        split += len(everything) > len({k for k, _ in events})
    assert merged > 500 and split > 1000
