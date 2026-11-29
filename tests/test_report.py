"""Bài 4 — Report (tasks 5.1-5.4): idps/report/stats.py, idps/report/render.py."""
from idps.alert.aggregate import ALERT_KEYS
from idps.alert.timefmt import parse_ts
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
