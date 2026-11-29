"""Bài 4 — kiểm đầu vào Alert: timefmt (task 1.3) và validate (task 2.1)."""
import json
import random
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

import pytest

from idps.alert.timefmt import format_ts, parse_ts
from idps.alert.validate import Accepted, Rejected, validate


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


# --- parse_ts: dạng hợp lệ ----------------------------------------------------

def test_parse_z_with_milliseconds():
    assert parse_ts("2026-11-15T08:00:00.003Z") == utc(2026, 11, 15, 8, 0, 0, 3000)


def test_parse_offset_converts_to_utc():
    assert parse_ts("2026-11-15T08:00:00+07:00") == utc(2026, 11, 15, 1, 0, 0)
    assert parse_ts("2026-11-15T01:00:00-02:30") == utc(2026, 11, 15, 3, 30, 0)


def test_parse_offset_crosses_midnight():
    assert parse_ts("2026-11-16T01:00:00+07:00") == utc(2026, 11, 15, 18, 0, 0)


def test_parse_without_timezone_is_utc():
    got = parse_ts("2026-11-15T08:00:00")
    assert got == utc(2026, 11, 15, 8, 0, 0)
    assert got.utcoffset().total_seconds() == 0


def test_parse_date_only_is_midnight():
    assert parse_ts("2026-11-16") == utc(2026, 11, 16, 0, 0, 0)


def test_parse_minute_precision():
    assert parse_ts("2026-11-15T08:30") == utc(2026, 11, 15, 8, 30, 0)


@pytest.mark.parametrize("text,micro", [
    ("2026-11-15T08:00:00.1Z", 100000),
    ("2026-11-15T08:00:00.12Z", 120000),
    ("2026-11-15T08:00:00.123456Z", 123456),
    ("2026-11-15T08:00:00.000001", 1),
])
def test_parse_fraction_one_to_six_digits(text, micro):
    # cùng kết quả ở 3.10 và 3.12 vì phần lẻ được đệm trước khi gọi fromisoformat
    assert parse_ts(text).microsecond == micro


# --- parse_ts: dạng bị từ chối -> None ----------------------------------------

@pytest.mark.parametrize("value", [
    "x", "", None, True, False, 0, 20261116, 1.5, [], b"2026-11-15",
    "2026-W47-1", "20261116", "20261116T080000Z",
    "2026-13-01", "2026-11-31", "2026-11-15T25:00:00Z", "2026-11-15T08:60:00Z",
    "2026-11-15T08:00:00+99:99",
    "2026-11-15 08:00:00", "2026-11-15T08", "2026-11-15T08:00:00.Z",
    "2026-11-15T08:00:00.1234567Z", " 2026-11-15", "2026-11-15\n",
    "2026-11-15T08:00:00z", "٢٠٢٦-١١-١٥",
])
def test_parse_rejects(value):
    assert parse_ts(value) is None


# --- format_ts -----------------------------------------------------------------

def test_format_always_six_digits_and_z():
    assert format_ts(utc(2026, 11, 15, 8, 0, 0)) == "2026-11-15T08:00:00.000000Z"
    assert format_ts(utc(2026, 11, 15, 8, 0, 0, 3000)) == "2026-11-15T08:00:00.003000Z"
    assert format_ts(utc(2026, 11, 15, 8, 0, 0, 123456)) == "2026-11-15T08:00:00.123456Z"


def test_format_converts_non_utc_and_accepts_naive():
    assert format_ts(parse_ts("2026-11-15T08:00:00+07:00")) == "2026-11-15T01:00:00.000000Z"
    assert format_ts(datetime(2026, 11, 15, 8, 0, 0)) == "2026-11-15T08:00:00.000000Z"


@pytest.mark.parametrize("text", [
    "2026-11-15T08:00:00.000000Z", "2026-11-15T23:59:59.999999Z", "2026-01-01T00:00:00.000001Z",
])
def test_roundtrip_canonical(text):
    assert format_ts(parse_ts(text)) == text


# --- validate -----------------------------------------------------------------

def good(**over):
    """Event hợp lệ đủ 15 khoá (cộng `match`, khoá phải bị bỏ qua)."""
    ev = {"schema_version": 1, "timestamp": "2026-11-15T08:00:00.000000Z", "packet_id": 4,
          "sid": 1000001, "rev": 1, "msg": "m", "priority": 1, "classtype": "c",
          "src_ip": "10.0.0.1", "src_port": 40000, "dst_ip": "10.0.0.2", "dst_port": 80,
          "protocol": "TCP", "application_protocol": "HTTP", "flow_id": 1,
          "match": {"contents": []}}
    ev.update(over)
    return ev


def without(*keys, **over):
    ev = good(**over)
    for key in keys:
        del ev[key]
    return ev


def reason(raw):
    got = validate(raw, "line=1")
    assert isinstance(got, Rejected), got
    return got.reason


def test_valid_event_is_accepted_without_issues():
    got = validate(good(), "line=1")
    assert isinstance(got, Accepted) and got.issues == []
    assert got.fields["timestamp"] == utc(2026, 11, 15, 8, 0, 0)
    assert got.fields["sid"] == 1000001 and got.fields["msg"] == "m"
    assert "match" not in got.fields and "schema_version" not in got.fields   # 2.7


def test_unknown_keys_are_ignored():
    got = validate(good(extra=[1, 2], match=5), "line=1")
    assert isinstance(got, Accepted) and "extra" not in got.fields


@pytest.mark.parametrize("raw", [[1, 2], "x", 5, None, True, 1.5, []])
def test_not_an_object_is_rejected(raw):
    assert reason(raw) == "not a JSON object"


@pytest.mark.parametrize("version,text", [
    (True, "True"), (2, "2"), ("1", "'1'"), (1.0, "1.0"), (None, "None"), ([1], "[1]"),
])
def test_schema_version_must_be_integer_one(version, text):
    assert reason(good(schema_version=version)) == "unsupported schema_version: " + text


def test_schema_version_absent_is_rejected():
    assert reason(without("schema_version")) == "unsupported schema_version: None"


def test_schema_version_is_checked_before_required_fields():
    assert reason({"schema_version": 2}).startswith("unsupported schema_version")


@pytest.mark.parametrize("name", ["timestamp", "sid", "src_ip", "dst_ip"])
def test_required_field_absent_or_null_is_rejected(name):
    assert reason(without(name)) == "missing field: " + name
    assert reason(good(**{name: None})) == "missing field: " + name


@pytest.mark.parametrize("name,value,text", [
    ("sid", "1", "'1'"), ("sid", 0, "0"), ("sid", -3, "-3"), ("sid", True, "True"),
    ("sid", 1.5, "1.5"),
    ("src_ip", "10.0.0.01", "'10.0.0.01'"), ("dst_ip", "10.0.0", "'10.0.0'"),
    ("src_ip", "::1", "'::1'"), ("dst_ip", 167772161, "167772161"),
    ("dst_ip", "256.0.0.1", "'256.0.0.1'"),
])
def test_required_field_wrong_type_is_rejected(name, value, text):
    assert reason(good(**{name: value})) == "invalid field: %s=%s" % (name, text)


@pytest.mark.parametrize("value", ["x", "2026-13-01", "20261116", 5, True, [], ""])
def test_bad_timestamp_is_rejected(value):
    assert reason(good(timestamp=value)) == "invalid timestamp: " + ascii(value)[:60]


def test_reason_is_ascii_and_cut_to_60_chars():
    got = reason(good(sid="\u00e9" + "z" * 200))
    assert got.isascii() and "\\xe9" in got
    assert got == "invalid field: sid=" + ascii("\u00e9" + "z" * 200)[:60]


def test_missing_optional_is_none_with_issue():
    got = validate(without("msg"), "line=1")
    assert isinstance(got, Accepted)
    assert got.fields["msg"] is None and got.issues == ["missing:msg"]


@pytest.mark.parametrize("name,value", [
    ("src_port", "x"), ("src_port", 65536), ("dst_port", -1), ("src_port", True),
    ("priority", 0), ("priority", "1"), ("msg", 5), ("classtype", ["a"]),
    ("protocol", 6), ("application_protocol", 1.5), ("flow_id", "1"), ("packet_id", True),
    ("rev", "1"),
])
def test_wrong_type_optional_is_none_with_issue(name, value):
    got = validate(good(**{name: value}), "line=1")
    assert isinstance(got, Accepted)
    assert got.fields[name] is None and got.issues == ["invalid:" + name]


def test_null_optional_is_valid_and_not_an_issue():       # 2.4: classtype null
    got = validate(good(classtype=None, priority=None, src_port=None, flow_id=None), "line=1")
    assert isinstance(got, Accepted) and got.issues == []
    assert got.fields["classtype"] is None


def test_port_bounds_are_inclusive():
    got = validate(good(src_port=0, dst_port=65535), "line=1")
    assert got.issues == [] and got.fields["src_port"] == 0 and got.fields["dst_port"] == 65535


def test_issues_follow_documented_field_order():
    got = validate(without("flow_id", "msg", src_port="x"), "line=1")
    assert got.issues == ["missing:msg", "invalid:src_port", "missing:flow_id"]


def test_validate_does_not_modify_input():
    for ev in (good(), without("msg", "flow_id", src_port="x"), good(sid="1")):
        before = deepcopy(ev)
        validate(ev, "line=1")
        assert ev == before


def test_second_event_of_bt3_tc14_is_accepted_clean():
    path = Path(__file__).resolve().parent.parent / "TEST/BT3/TC-14_detection-event/detections.jsonl"
    lines = path.read_text().splitlines()
    got = validate(json.loads(lines[1]), "line=2")
    assert isinstance(got, Accepted) and got.issues == []
    assert got.fields["sid"] == 1000001 and got.fields["msg"] == "Directory traversal detected"


def test_first_event_of_bt3_tc14_has_optional_nulls_only():   # rev, msg... là null, không phải vắng
    path = Path(__file__).resolve().parent.parent / "TEST/BT3/TC-14_detection-event/detections.jsonl"
    got = validate(json.loads(path.read_text().splitlines()[0]), "line=1")
    assert isinstance(got, Accepted) and got.issues == []


# --- property 3: validate là hàm tổng ----------------------------------------

# mỗi trường: (tốt, xấu) — kết quả mong đợi suy ra từ cách chọn, không từ validate
_REQ = {
    "timestamp": (["2026-11-15T08:00:00Z", "2026-11-15", "2026-11-15T08:00:00+07:00"],
                  ["x", 5, True, "2026-13-01", "20261116", [], {}]),
    "sid": ([1, 7, 1000001], [0, -1, "1", True, 1.5, [], {}]),
    "src_ip": (["10.0.0.1", "255.255.255.255"], ["10.0.0.01", "1.2.3", "x", 5, "256.1.1.1", True]),
    "dst_ip": (["192.168.1.9", "0.0.0.0"], ["10.0.0.01", "::1", "", 1.5, [], "1.2.3.4.5"]),
}
_OPT = {
    "packet_id": ([0, 5], ["5", True, 1.5, []]),
    "rev": ([1, 3], ["1", False, {}]),
    "priority": ([1, 4, 9], [0, -1, "1", True, 2.5]),
    "msg": (["", "hello", "\u00e9\n"], [5, True, ["a"]]),
    "classtype": (["web", ""], [5, [], {}]),
    "src_port": ([0, 80, 65535], [-1, 65536, "80", True, 1.5]),
    "dst_port": ([0, 443], [-1, 70000, "x", False]),
    "protocol": (["TCP", "udp"], [6, True, []]),
    "application_protocol": (["HTTP", ""], [1, {}, False]),
    "flow_id": ([1, 99], ["1", True, 0.5]),
}
_JSON_VALUES = [None, True, False, 0, 1, -1, 1.5, "", "x", [], [1], {}, {"a": 1}, "schema_version"]


def test_property_3_validate_is_total_and_exact():
    rng = random.Random(3)
    rejected = accepted = partial = 0
    for _ in range(2000):
        if rng.random() < 0.05:                                  # không phải object
            raw = rng.choice([v for v in _JSON_VALUES if not isinstance(v, dict)])
            before = deepcopy(raw)
            assert validate(raw, "line=1") == Rejected("not a JSON object")
            assert raw == before
            rejected += 1
            continue
        raw = {"schema_version": 1, "match": rng.choice(_JSON_VALUES), "zzz": rng.choice(_JSON_VALUES)}
        bad_version = rng.random() < 0.1
        if bad_version:
            raw["schema_version"] = rng.choice([2, 0, True, "1", 1.0, None, [1]])
        first_bad = None
        for name, (ok, bad) in _REQ.items():
            kind = rng.choices(["good", "bad", "null", "absent"], [8, 1, 1, 1])[0]
            if kind == "good":
                raw[name] = rng.choice(ok)
            elif kind == "bad":
                raw[name] = rng.choice(bad)
            elif kind == "null":
                raw[name] = None
            if kind != "good" and first_bad is None:
                first_bad = (name, kind)
        issues, expect = [], {}
        for name, (ok, bad) in _OPT.items():
            kind = rng.choices(["good", "bad", "null", "absent"], [6, 2, 1, 2])[0]
            expect[name] = None
            if kind == "good":
                raw[name] = expect[name] = rng.choice(ok)
            elif kind == "bad":
                raw[name] = rng.choice(bad)
                issues.append("invalid:" + name)
            elif kind == "null":
                raw[name] = None
            else:
                issues.append("missing:" + name)
        before = deepcopy(raw)
        got = validate(raw, "line=7")
        assert raw == before                                     # 1.4: chỉ đọc
        if bad_version:
            assert got == Rejected("unsupported schema_version: " + ascii(raw["schema_version"]))
            rejected += 1
        elif first_bad:
            name, kind = first_bad
            assert isinstance(got, Rejected) and name in got.reason
            if kind != "bad":
                assert got.reason == "missing field: " + name
            elif name == "timestamp":
                assert got.reason.startswith("invalid timestamp: ")
            else:
                assert got.reason.startswith("invalid field: " + name + "=")
            rejected += 1
        else:
            assert isinstance(got, Accepted)
            assert got.issues == issues
            for name, value in expect.items():
                assert got.fields[name] == value
            assert got.fields["sid"] == raw["sid"] and got.fields["src_ip"] == raw["src_ip"]
            assert not any(i.split(":")[1] in [n for n, v in raw.items() if v is None] for i in got.issues)
            accepted += 1
            partial += bool(issues)
    assert rejected > 300 and accepted > 300 and partial > 100     # cả hai nhánh đều được thử
