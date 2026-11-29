"""Bài 4 — kho alert và truy vấn (task 3.1): idps/alert/store.py."""
import json
import random
from datetime import datetime, timedelta, timezone

import pytest

from idps.alert.aggregate import ALERT_KEYS
from idps.alert.store import open_store, query, read_alerts
from idps.alert.timefmt import format_ts

T0 = datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone.utc)


def mk(n, when=T0, **over):
    a = dict.fromkeys(ALERT_KEYS)
    a.update(alert_id="A%06d" % n, schema_version=1, status="complete", issues=[],
             timestamp=format_ts(when), first_seen=format_ts(when), last_seen=format_ts(when),
             count=1, sid=1000001, severity="HIGH", src_ip="10.0.0.1", dst_ip="10.0.0.2",
             message="m")
    a.update(over)
    return a


def line(alert):
    return json.dumps(alert, ensure_ascii=True, separators=(",", ":")) + "\n"


def reader(path):
    msgs = []
    alerts, skipped = read_alerts(str(path), msgs.append)
    return alerts, skipped, msgs


def test_next_seq_from_max_id_ignoring_corrupt_line(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text(line(mk(7)) + "{broken\n" + line(mk(3)))
    store = open_store(str(p), "jsonl")
    assert store.next_seq == 8
    store.close()


def test_empty_or_missing_store_starts_at_one(tmp_path):
    p = tmp_path / "a.jsonl"
    store = open_store(str(p), "jsonl")
    assert store.next_seq == 1
    store.close()


def test_line_on_disk_right_after_append_before_close(tmp_path):
    p = tmp_path / "a.jsonl"
    store = open_store(str(p), "jsonl")
    store.append(mk(1))
    assert p.read_bytes() == line(mk(1)).encode()
    store.close()


def test_reopen_appends_and_keeps_old_bytes(tmp_path):
    p = tmp_path / "a.jsonl"
    s = open_store(str(p), "jsonl")
    s.append(mk(1, message="é\n"))
    s.close()
    before = p.read_bytes()
    s = open_store(str(p), "jsonl")
    assert s.next_seq == 2
    s.append(mk(2))
    s.close()
    assert p.read_bytes() == before + line(mk(2)).encode()


def test_truncated_last_line_does_not_swallow_next_alert(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(line(mk(1)).encode() + b'{"alert_id"')
    s = open_store(str(p), "jsonl")
    s.append(mk(2))
    s.close()
    alerts, skipped, _ = reader(p)
    assert [a["alert_id"] for a in alerts] == ["A000001", "A000002"] and skipped == 1


def test_missing_parent_directory_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        open_store(str(tmp_path / "nope" / "a.jsonl"), "jsonl")


def test_unknown_storage_type_rejected(tmp_path):
    with pytest.raises(ValueError):
        open_store(str(tmp_path / "a.jsonl"), "sqlite")


def test_bad_lines_skipped_with_path_and_line_number(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(line(mk(1)).encode() + line(mk(2, alert_id="X1")).encode()
                  + b"\xff\n" + line(mk(4, schema_version=2)).encode() + b"[]\n"
                  + line({k: v for k, v in mk(5).items() if k != "sid"}).encode()
                  + line(mk(6)).encode())
    alerts, skipped, msgs = reader(p)
    assert [a["alert_id"] for a in alerts] == ["A000001", "A000006"]
    assert skipped == 5
    assert [m.split(": ")[1].rsplit(":", 1)[1] for m in msgs] == ["2", "3", "4", "5", "6"]
    assert all(m.startswith("alert store: %s:" % p) for m in msgs)


def test_missing_file_gives_empty_result(tmp_path):
    assert reader(tmp_path / "none.jsonl") == ([], 0, [])


def test_query_closed_bounds_and_and():
    a = [mk(1, T0), mk(2, T0 + timedelta(seconds=10), sid=2), mk(3, T0 + timedelta(seconds=20))]
    got = query(a, frm=T0 + timedelta(seconds=10), to=T0 + timedelta(seconds=20))
    assert [x["alert_id"] for x in got] == ["A000002", "A000003"]
    assert [x["alert_id"] for x in query(a, sid=1000001, severity="HIGH")] == ["A000001", "A000003"]
    assert query(a, sid=2, src_ip="9.9.9.9") == []
    assert len(query(a)) == 3


def test_query_sorts_by_numeric_id():
    a = [mk(1000000), mk(999999), mk(2)]
    assert [x["alert_id"] for x in query(a)] == ["A000002", "A999999", "A1000000"]


# --- property tests -------------------------------------------------------

def rand_alert(rng, n):
    return mk(n, T0 + timedelta(seconds=rng.randint(0, 100)),
              sid=rng.choice([1, 2, 3]), severity=rng.choice(["LOW", "HIGH"]),
              src_ip=rng.choice(["10.0.0.1", "10.0.0.2"]), dst_ip=rng.choice(["10.0.0.3", "10.0.0.4"]),
              message=rng.choice(["x", "é\n\x1b", None, "☃"]), count=rng.randint(1, 9))


def test_property_5_alert_id_unique_across_runs(tmp_path):
    rng = random.Random(5)
    for i in range(500):
        p = tmp_path / ("s%d.jsonl" % i)
        seen = []
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.3 and p.exists():
                with open(p, "ab") as f:
                    f.write(rng.choice([b"junk\n", b"\xff\n", b"{}\n", b"[1]"]))
            s = open_store(str(p), "jsonl")
            first = s.next_seq
            assert first == (max((int(x[1:]) for x in seen), default=0) + 1)
            for k in range(rng.randint(0, 3)):
                s.append(mk(first + k))
                seen.append("A%06d" % (first + k))
            s.close()
        assert len(set(seen)) == len(seen)


def test_property_10_store_roundtrip(tmp_path):
    rng = random.Random(10)
    for i in range(500):
        p = tmp_path / ("r%d.jsonl" % i)
        alerts = [rand_alert(rng, n) for n in range(1, rng.randint(1, 6))]
        s = open_store(str(p), "jsonl")
        for a in alerts:
            s.append(a)
            assert p.read_bytes().endswith(line(a).encode())       # trước close
        s.close()
        assert reader(p)[:2] == (alerts, 0)
        before = p.read_bytes()
        s = open_store(str(p), "jsonl")
        s.append(mk(99))
        s.close()
        assert p.read_bytes().startswith(before)


def test_property_11_corrupt_records(tmp_path):
    rng = random.Random(11)
    junk = [b"{", b"\xff\xfe", b"[]", b"7", b'"s"', b"null", b"{}", b'{"schema_version":1}',
            line(mk(1, schema_version=9)).encode()[:-1],
            line(mk(1, alert_id="B1")).encode()[:-1],
            line(mk(1, first_seen="2026-13-01T00:00:00Z")).encode()[:-1]]
    for i in range(500):
        p = tmp_path / ("c%d.jsonl" % i)
        good, rows = [], []
        for n in range(rng.randint(0, 8)):
            if rng.random() < 0.5:
                a = rand_alert(rng, n + 1)
                good.append(a)
                rows.append(line(a).encode())
            else:
                rows.append(rng.choice(junk) + b"\n")
        p.write_bytes(b"".join(rows))
        alerts, skipped, msgs = reader(p)
        assert alerts == good
        assert skipped == len(rows) - len(good) == len(msgs)


def test_property_12_query_matches_predicate():
    rng = random.Random(12)
    for _ in range(500):
        alerts = [rand_alert(rng, n) for n in range(1, rng.randint(1, 9))]
        rng.shuffle(alerts)
        frm = T0 + timedelta(seconds=rng.randint(0, 100)) if rng.random() < 0.6 else None
        to = T0 + timedelta(seconds=rng.randint(0, 100)) if rng.random() < 0.6 else None
        crit = {"severity": rng.choice([None, "LOW"]), "sid": rng.choice([None, 1, 2]),
                "src_ip": rng.choice([None, "10.0.0.1"]), "dst_ip": rng.choice([None, "10.0.0.3"])}
        if rng.random() < 0.4 and alerts:                      # đúng biên
            frm = datetime.strptime(rng.choice(alerts)["first_seen"],
                                    "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        want = [a for a in alerts
                if (frm is None or format_ts(frm) <= a["first_seen"])
                and (to is None or a["first_seen"] <= format_ts(to))
                and all(v is None or a[k] == v for k, v in crit.items())]
        want.sort(key=lambda a: int(a["alert_id"][1:]))
        assert query(alerts, frm, to, **crit) == want
