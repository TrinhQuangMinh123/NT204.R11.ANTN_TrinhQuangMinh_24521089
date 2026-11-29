"""Bài 4 — kiểm đầu vào Alert. Phần timefmt (task 1.3); validate thêm ở task 2.1."""
from datetime import datetime, timezone

import pytest

from idps.alert.timefmt import format_ts, parse_ts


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
