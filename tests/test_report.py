"""Bài 4 — Report (tasks 5.1-5.4): idps/report/stats.py, idps/report/render.py."""
import json
import random
from collections import Counter
from datetime import datetime, timedelta, timezone

from idps.alert.aggregate import ALERT_KEYS
from idps.alert.store import read_alerts
from idps.alert.timefmt import format_ts, parse_ts
from idps.report.render import _SECTIONS as SECTIONS, render_text
from idps.report.stats import build_report


def mk(n, first_seen, sid=1000001, severity="HIGH", count=1, src="10.0.0.1", dst="10.0.1.1",
       classtype="web", protocol="TCP", app="HTTP", message=None):
    a = dict.fromkeys(ALERT_KEYS)
    a.update(alert_id="A%06d" % n, schema_version=1, status="complete", issues=[],
             timestamp=first_seen, first_seen=first_seen, last_seen=first_seen, count=count,
             sid=sid, severity=severity, src_ip=src, dst_ip=dst, classtype=classtype,
             protocol=protocol, application_protocol=app,
             message=message if message is not None else "msg %d" % sid)
    return a


def seven():
    """Bảy alert dựng tay; số mong đợi tính tay ở các test dưới."""
    return [
        mk(1, "2026-11-15T08:00:00.000000Z", severity="CRITICAL", count=5),
        mk(2, "2026-11-15T08:07:00.000000Z", severity="HIGH", count=3, dst="10.0.1.2"),
        mk(3, "2026-11-15T08:59:59.000000Z", severity="HIGH", count=2, src="10.0.0.2"),
        mk(4, "2026-11-15T09:00:00.000000Z", sid=1000002, severity="MEDIUM", count=4,
           src="10.0.0.2", classtype="scan", app=None),
        mk(5, "2026-11-15T09:30:00.000000Z", sid=1000002, severity="MEDIUM", count=1,
           src="10.0.0.3", classtype="scan", protocol="UDP", app=None),
        mk(6, "2026-11-15T09:31:00.000000Z", sid=1000003, severity="MEDIUM", count=1,
           src="10.0.0.3", dst="10.0.1.2", classtype=None, protocol="UDP", app="DNS"),
        mk(7, "2026-11-15T10:00:00.000000Z", sid=1000003, severity="MEDIUM", count=6,
           dst="10.0.1.3", classtype=None, app="DNS"),
    ]


def report(alerts=None, skipped=0, frm=None, to=None, top_n=10, bucket="hour"):
    return build_report(seven() if alerts is None else alerts, skipped, "alerts.jsonl",
                        frm, to, top_n, bucket)


def pairs(rows, name):
    return [(r[name], r["alerts"], r["events"]) for r in rows]


# --- 5.1 build_report ---------------------------------------------------------

def test_totals_and_severity_cover_four_levels():
    r = report()
    assert r["summary"] == {"total_alerts": 7, "total_events": 22}
    assert pairs(r["severity"], "severity") == [
        ("CRITICAL", 1, 5), ("HIGH", 2, 5), ("MEDIUM", 4, 12), ("LOW", 0, 0)]


def test_top_keys_and_shape():
    r = report()
    assert list(r) == ["schema_version", "source", "period", "top_n", "time_bucket", "summary",
                       "severity", "by_sid", "by_classtype", "top_sid", "top_classtype",
                       "top_src_ip", "top_dst_ip", "by_protocol", "by_application_protocol",
                       "timeline"]
    assert r["source"] == {"path": "alerts.jsonl", "skipped_records": 0}
    assert r["period"] == {"from": None, "to": None}
    assert list(r["by_sid"][0]) == ["sid", "message", "alerts", "events"]


def test_rank_ties_alerts_then_events_then_key():
    r = report()
    # 1000001 (3 alert) trước; 1000003 và 1000002 cùng 2 alert, hoà -> events 7 > 5
    assert pairs(r["by_sid"], "sid") == [(1000001, 3, 10), (1000003, 2, 7), (1000002, 2, 5)]
    # hoà cả alerts lẫn events -> khoá tăng dần
    tied = [mk(1, "2026-11-15T08:00:00.000000Z", src="10.0.0.9"),
            mk(2, "2026-11-15T08:00:00.000000Z", src="10.0.0.10"),
            mk(3, "2026-11-15T08:00:00.000000Z", src="10.0.0.2")]
    assert [x["ip"] for x in report(tied)["top_src_ip"]] == ["10.0.0.10", "10.0.0.2", "10.0.0.9"]


def test_top_n_larger_than_groups_lists_all_groups():
    r = report(top_n=3)
    assert len(r["by_sid"]) == 3 and len(r["top_sid"]) == 3
    two = report(seven()[:2] + [seven()[3]], top_n=3)
    assert len(two["top_sid"]) == 2                      # 2 nhóm sid, N = 3 -> 2 phần tử


def test_top_n_cuts_but_by_keeps_all():
    r = report(top_n=1)
    assert len(r["top_sid"]) == 1 and len(r["by_sid"]) == 3
    assert r["top_sid"][0]["sid"] == 1000001
    assert len(r["top_classtype"]) == 1 and len(r["top_src_ip"]) == 1


def test_null_is_one_group_ranked_as_empty_string():
    r = report()
    assert pairs(r["by_classtype"], "classtype") == [("web", 3, 10), (None, 2, 7), ("scan", 2, 5)]
    assert pairs(r["by_application_protocol"], "application_protocol") == [
        ("HTTP", 3, 10), ("DNS", 2, 7), (None, 2, 5)]
    tie = [mk(1, "2026-11-15T08:00:00.000000Z", classtype="a"),
           mk(2, "2026-11-15T08:00:00.000000Z", classtype=None)]
    assert [x["classtype"] for x in report(tie)["by_classtype"]] == [None, "a"]


def test_message_comes_from_smallest_alert_id():
    alerts = [mk(5, "2026-11-15T08:00:00.000000Z", message="later"),
              mk(2, "2026-11-15T08:00:00.000000Z", message="first")]
    assert report(alerts)["by_sid"][0]["message"] == "first"


def test_timeline_hour_and_minute():
    hour = report()["timeline"]
    assert [(b["bucket"], b["alerts"], b["events"]) for b in hour] == [
        ("2026-11-15T08:00Z", 3, 10), ("2026-11-15T09:00Z", 3, 6), ("2026-11-15T10:00Z", 1, 6)]
    minute = report(bucket="minute")["timeline"]
    assert [b["bucket"] for b in minute][:3] == [
        "2026-11-15T08:00Z", "2026-11-15T08:07Z", "2026-11-15T08:59Z"]
    assert len(minute) == 7


def test_both_period_bounds_are_closed():
    r = report(frm=parse_ts("2026-11-15T08:07:00Z"), to=parse_ts("2026-11-15T09:00:00Z"))
    assert r["summary"] == {"total_alerts": 3, "total_events": 9}
    assert r["period"] == {"from": "2026-11-15T08:07:00.000000Z",
                           "to": "2026-11-15T09:00:00.000000Z"}


def test_skipped_records_is_copied():
    assert report(skipped=3)["source"]["skipped_records"] == 3


def test_no_alerts_gives_valid_empty_report():
    for r in (report([]), report(frm=parse_ts("2030-01-01"))):
        assert r["summary"] == {"total_alerts": 0, "total_events": 0}
        assert pairs(r["severity"], "severity") == [
            ("CRITICAL", 0, 0), ("HIGH", 0, 0), ("MEDIUM", 0, 0), ("LOW", 0, 0)]
        for key in ("by_sid", "by_classtype", "top_sid", "top_classtype", "top_src_ip",
                    "top_dst_ip", "by_protocol", "by_application_protocol", "timeline"):
            assert r[key] == []


# --- 5.2 render_text ----------------------------------------------------------

SEVEN_TEXT = """\
IDS SECURITY REPORT
Source: alerts.jsonl (skipped records: 1)
Period: 2026-11-15T08:00:00.000000Z -> *
Total alerts: 7 | Events: 22 | Critical: 1 | High: 2 | Medium: 4 | Low: 0
Top SID: 1000001 (3) | Top source: 10.0.0.1 (3)

[Severity]
  1. CRITICAL  alerts=1  events=5
  2. HIGH  alerts=2  events=5
  3. MEDIUM  alerts=4  events=12
  4. LOW  alerts=0  events=0

[Top 2 SID]
  1. 1000001  alerts=3  events=10
  2. 1000003  alerts=2  events=7

[Top 2 classtype]
  1. web  alerts=3  events=10
  2. -  alerts=2  events=7

[Top 2 source IP]
  1. 10.0.0.1  alerts=3  events=14
  2. 10.0.0.2  alerts=2  events=6

[Top 2 destination IP]
  1. 10.0.1.1  alerts=4  events=12
  2. 10.0.1.2  alerts=2  events=4

[Protocol]
  1. TCP  alerts=5  events=20
  2. UDP  alerts=2  events=2

[Application protocol]
  1. HTTP  alerts=3  events=10
  2. DNS  alerts=2  events=7
  3. -  alerts=2  events=5

[Alerts per hour]
  1. 2026-11-15T08:00Z  alerts=3  events=10
  2. 2026-11-15T09:00Z  alerts=3  events=6
  3. 2026-11-15T10:00Z  alerts=1  events=6
"""


def test_render_matches_hand_written_text():
    r = report(skipped=1, frm=parse_ts("2026-11-15T08:00:00Z"), top_n=2)
    assert render_text(r) == SEVEN_TEXT


def test_render_every_number_comes_from_the_dict():
    r = report()
    text = render_text(r)
    for field, _title, name in SECTIONS:
        for row in r[field]:
            wanted = "%s  alerts=%d  events=%d" % (
                "-" if row[name] is None else row[name], row["alerts"], row["events"])
            assert wanted in text
    assert "Total alerts: 7 | Events: 22 |" in text


def test_render_minute_bucket_title():
    assert "[Alerts per minute]" in render_text(report(bucket="minute"))


def test_render_empty_report():
    lines = render_text(report([])).splitlines()
    assert lines[3] == "Total alerts: 0 | Events: 0 | Critical: 0 | High: 0 | Medium: 0 | Low: 0"
    assert lines[4] == "Top SID: - | Top source: -"
    sev = lines.index("[Severity]")
    assert lines[sev + 1:sev + 5] == [
        "  1. CRITICAL  alerts=0  events=0", "  2. HIGH  alerts=0  events=0",
        "  3. MEDIUM  alerts=0  events=0", "  4. LOW  alerts=0  events=0"]
    assert lines.count("  (none)") == 7


# --- 5.4 property tests (P14, P15, P16) -----------------------------------------

_BASE = datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone.utc)
_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def random_alerts(rng, n):
    """Alert ngẫu nhiên; ít giá trị mỗi trường để các nhóm trùng/hoà nhau thường xuyên."""
    alerts = []
    for i in range(1, n + 1):
        when = _BASE + timedelta(seconds=rng.randrange(0, 4 * 3600))
        alerts.append(mk(
            i, format_ts(when), sid=rng.choice((1000001, 1000002, 1000003, 1000004)),
            severity=rng.choice(_LEVELS), count=rng.randint(1, 5),
            src="10.0.0.%d" % rng.randint(1, 4), dst="10.0.1.%d" % rng.randint(1, 4),
            classtype=rng.choice((None, "a", "b", "c")),
            protocol=rng.choice((None, "TCP", "UDP")), app=rng.choice((None, "HTTP", "DNS"))))
    rng.shuffle(alerts)                       # thứ tự trong kho không được ảnh hưởng kết quả
    return alerts


def random_period(rng):
    def pick():
        if rng.random() < 0.3:
            return None
        return _BASE + timedelta(seconds=rng.randrange(-600, 4 * 3600 + 600))
    frm, to = pick(), pick()
    if frm is not None and to is not None and frm > to:
        frm, to = to, frm
    return frm, to


def tally(rows, key):
    """Tính lại bằng Counter, độc lập với stats.py: key -> (alerts, events)."""
    alerts, events = Counter(), Counter()
    for a in rows:
        alerts[key(a)] += 1
        events[key(a)] += a["count"]
    return {k: (alerts[k], events[k]) for k in alerts}


def ranked(table):
    return sorted(table.items(), key=lambda kv: (-kv[1][0], -kv[1][1], "" if kv[0] is None else kv[0]))


def test_property_14_stats_equal_recount_from_store():
    rng = random.Random(1414)
    for _ in range(200):
        alerts = random_alerts(rng, rng.randint(0, 40))
        frm, to = random_period(rng)
        top_n, bucket = rng.randint(1, 5), rng.choice(("hour", "minute"))
        r = build_report(alerts, 0, "s", frm, to, top_n, bucket)
        inside = [a for a in alerts
                  if (frm is None or parse_ts(a["first_seen"]) >= frm)
                  and (to is None or parse_ts(a["first_seen"]) <= to)]
        assert r["summary"] == {"total_alerts": len(inside),
                                "total_events": sum(a["count"] for a in inside)}
        by_sev = tally(inside, lambda a: a["severity"])
        assert pairs(r["severity"], "severity") == [(lv, *by_sev.get(lv, (0, 0))) for lv in _LEVELS]
        width = 13 if bucket == "hour" else 16
        suffix = ":00Z" if bucket == "hour" else "Z"
        by_time = tally(inside, lambda a: a["first_seen"][:width] + suffix)
        assert pairs(r["timeline"], "bucket") == [(k, *v) for k, v in sorted(by_time.items())]
        for field, top_field, name, attr in (
                ("by_sid", "top_sid", "sid", "sid"),
                ("by_classtype", "top_classtype", "classtype", "classtype"),
                (None, "top_src_ip", "ip", "src_ip"), (None, "top_dst_ip", "ip", "dst_ip"),
                ("by_protocol", None, "protocol", "protocol"),
                ("by_application_protocol", None, "application_protocol", "application_protocol")):
            expected = [(k, *v) for k, v in ranked(tally(inside, lambda a: a[attr]))]
            if field:
                assert pairs(r[field], name) == expected
                # tổng mỗi nhóm đầy đủ bằng total_* (11.9)
                assert sum(x[1] for x in expected) == len(inside)
                assert sum(x[2] for x in expected) == r["summary"]["total_events"]
            if top_field:
                assert pairs(r[top_field], name) == expected[:top_n]
        assert sum(b["alerts"] for b in r["timeline"]) == len(inside)
        assert sum(b["events"] for b in r["severity"]) == r["summary"]["total_events"]


def section_rows(text):
    """Văn bản -> {tiêu đề: [(khoá, alerts, events)]}, đọc ngược từ chính các dòng in ra."""
    out, current = {}, None
    for line in text.splitlines():
        if line.startswith("["):
            current = line[1:-1]
            out[current] = []
        elif current and line.startswith("  ") and "(none)" not in line:
            head, _, tail = line.strip().partition(". ")
            key, alerts, events = tail.rsplit("  ", 2)
            assert head == str(len(out[current]) + 1)
            out[current].append((key, int(alerts.split("=")[1]), int(events.split("=")[1])))
    return out


def test_property_15_text_numbers_equal_json_numbers():
    rng = random.Random(1515)
    titles = {"severity": "Severity", "top_sid": "Top %d SID", "top_classtype": "Top %d classtype",
              "top_src_ip": "Top %d source IP", "top_dst_ip": "Top %d destination IP",
              "by_protocol": "Protocol", "by_application_protocol": "Application protocol"}
    for _ in range(100):
        frm, to = random_period(rng)
        top_n, bucket = rng.randint(1, 4), rng.choice(("hour", "minute"))
        r = build_report(random_alerts(rng, rng.randint(0, 30)), rng.randint(0, 3), "dir/a.jsonl",
                         frm, to, top_n, bucket)
        text = render_text(r)
        rows = section_rows(text)
        names = {"severity": "severity", "top_sid": "sid", "top_classtype": "classtype",
                 "top_src_ip": "ip", "top_dst_ip": "ip", "by_protocol": "protocol",
                 "by_application_protocol": "application_protocol"}
        for field, title in titles.items():
            title = title % top_n if "%d" in title else title
            assert rows[title] == [("-" if x[names[field]] is None else str(x[names[field]]),
                                    x["alerts"], x["events"]) for x in r[field]]
        assert rows["Alerts per " + bucket] == [(b["bucket"], b["alerts"], b["events"])
                                                for b in r["timeline"]]
        sev = {x["severity"]: x["alerts"] for x in r["severity"]}
        total = r["summary"]
        assert ("Total alerts: %d | Events: %d | Critical: %d | High: %d | Medium: %d | Low: %d"
                % (total["total_alerts"], total["total_events"], sev["CRITICAL"], sev["HIGH"],
                   sev["MEDIUM"], sev["LOW"])) in text
        assert "Source: dir/a.jsonl (skipped records: %d)" % r["source"]["skipped_records"] in text
        assert "Period: %s -> %s" % (r["period"]["from"] or "*", r["period"]["to"] or "*") in text


def test_property_16_deterministic_and_empty_is_valid(tmp_path):
    rng = random.Random(1616)
    store = tmp_path / "alerts.jsonl"
    for _ in range(50):
        alerts = random_alerts(rng, rng.randint(0, 25))
        store.write_text("".join(json.dumps(a, separators=(",", ":")) + "\n" for a in alerts))
        before = store.read_bytes()
        frm, to = random_period(rng)
        outputs = []
        for _run in range(2):
            loaded, skipped = read_alerts(str(store), lambda message: None)
            r = build_report(loaded, skipped, str(store), frm, to, 10, "hour")
            outputs.append((json.dumps(r, ensure_ascii=True, separators=(",", ":")),
                            render_text(r)))
        assert outputs[0] == outputs[1]
        assert store.read_bytes() == before                       # chỉ đọc
    far = parse_ts("2030-01-01")
    for source in ([], random_alerts(rng, 10), read_alerts(str(tmp_path / "none.jsonl"),
                                                           lambda m: None)[0]):
        r = build_report(source, 0, "x", far if source else None, None, 10, "hour")
        assert r["summary"] == {"total_alerts": 0, "total_events": 0}
        assert [x["alerts"] for x in r["severity"]] == [0, 0, 0, 0]
        assert all(r[k] == [] for k in ("by_sid", "top_sid", "by_classtype", "top_classtype",
                                        "top_src_ip", "top_dst_ip", "by_protocol",
                                        "by_application_protocol", "timeline"))
        text = render_text(r)
        assert text.count("(none)") == 7 and "Top SID: - | Top source: -" in text
