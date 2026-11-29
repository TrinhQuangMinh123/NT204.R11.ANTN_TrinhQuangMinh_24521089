"""Bài 4 — severity và bộ lọc (task 2.2): idps/alert/severity.py, idps/alert/filter.py."""
import ast
from pathlib import Path

import pytest

from idps.alert.filter import AlertFilter
from idps.alert.severity import LEVELS, SeverityPolicy, rank
from idps.process import config as process_config

DEFAULT_MAP = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
ALERT_DIR = Path(__file__).resolve().parent.parent / "idps" / "alert"


def policy(table=None, default="MEDIUM"):
    return SeverityPolicy(DEFAULT_MAP if table is None else table, default)


def flt(min_severity="LOW", sids=(), src=(), dst=()):
    return AlertFilter(min_severity, sids, src, dst)


def fields(sid=1, src="10.0.0.1", dst="10.0.0.2"):
    return {"sid": sid, "src_ip": src, "dst_ip": dst}


# --- SeverityPolicy -----------------------------------------------------------

def test_levels_are_ordered_low_to_critical():
    assert LEVELS == ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert [rank(x) for x in LEVELS] == [0, 1, 2, 3]


def test_default_table_maps_one_to_four():
    p = policy()
    assert [p.severity_of(n) for n in (1, 2, 3, 4)] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def test_unknown_or_null_priority_gets_default():
    p = policy()
    assert p.severity_of(7) == "MEDIUM" and p.severity_of(None) == "MEDIUM"
    assert policy(default="LOW").severity_of(None) == "LOW"
    assert policy(default="CRITICAL").severity_of(0) == "CRITICAL"


def test_custom_table_changes_result():
    p = policy({1: "LOW", 7: "CRITICAL"}, "HIGH")
    assert p.severity_of(1) == "LOW" and p.severity_of(7) == "CRITICAL"
    assert p.severity_of(2) == "HIGH"                      # 2 không còn trong bảng


def test_policy_copies_the_table():
    table = {1: "LOW"}
    p = policy(table)
    table[1] = "CRITICAL"
    assert p.severity_of(1) == "LOW"


def test_levels_match_config_copy():
    assert tuple(process_config._LEVELS) == LEVELS


def test_only_severity_module_mentions_severity_map():
    """4.6: quét AST mọi tệp trong idps/alert/ — tên, thuộc tính, tham số, từ khoá."""
    users = set()
    for path in sorted(ALERT_DIR.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Name):
                names.append(node.id)
            elif isinstance(node, ast.Attribute):
                names.append(node.attr)
            elif isinstance(node, ast.arg):
                names.append(node.arg)
            elif isinstance(node, ast.keyword) and node.arg:
                names.append(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                names.append(node.name)
            elif isinstance(node, ast.alias):
                names.append(node.name)
            if "severity_map" in names:
                users.add(path.name)
    assert users == {"severity.py"}


# --- AlertFilter --------------------------------------------------------------

def test_default_filter_lets_everything_through():
    for level in LEVELS:
        assert flt().verdict(fields(), level) is None


def test_suppressed_sid():
    assert flt(sids=[5]).verdict(fields(sid=5), "CRITICAL") == "suppressed"
    assert flt(sids=[5]).verdict(fields(sid=6), "CRITICAL") is None


def test_suppressed_src_and_dst_ip_are_independent():
    f = flt(src=["10.0.0.9"], dst=["10.0.0.8"])
    assert f.verdict(fields(src="10.0.0.9"), "LOW") == "suppressed"
    assert f.verdict(fields(dst="10.0.0.8"), "LOW") == "suppressed"
    assert f.verdict(fields(src="10.0.0.8", dst="10.0.0.9"), "LOW") is None   # không đổi vai


def test_suppress_wins_over_below_severity():
    # vừa suppress vừa dưới ngưỡng -> chỉ đếm là suppressed (5.7)
    assert flt("HIGH", sids=[1]).verdict(fields(sid=1), "LOW") == "suppressed"


def test_below_severity_threshold_is_exclusive_of_equal():
    f = flt("HIGH")
    assert f.verdict(fields(), "HIGH") is None               # bằng ngưỡng -> đi tiếp (5.2)
    assert f.verdict(fields(), "CRITICAL") is None
    assert f.verdict(fields(), "MEDIUM") == "below_severity"
    assert f.verdict(fields(), "LOW") == "below_severity"


def test_verdict_does_not_modify_fields():
    ev = fields()
    before = dict(ev)
    flt("HIGH", sids=[1]).verdict(ev, "LOW")
    assert ev == before
