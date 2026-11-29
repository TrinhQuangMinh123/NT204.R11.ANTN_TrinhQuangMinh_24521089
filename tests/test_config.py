"""T0.3 — Config: mặc định, tệp, --set, kiểm tra, in lại (REQ-36, ADR-24)."""
import json
from pathlib import Path

import pytest

from idps.process.config import Config, ConfigError

ROOT = Path(__file__).resolve().parent.parent

# Giá trị mặc định Phụ lục J — chép tay để test bắt được nếu ai đổi mặc định.
DEFAULTS = {
    "tcp.new": 60,
    "tcp.established": 3600,
    "tcp.closed": 120,
    "udp.new": 30,
    "udp.established": 300,
    "max_active_flows": 10000,
    "max_decode_bytes": 65536,
    "max_reassembly_bytes": 1048576,
    "max_reassembly_total_bytes": 16777216,
    "missing_data_policy": "mark",
}

# Nhóm rules.* của bài 3: mặc định rỗng, không nằm trong dòng `config=` (ADR-31).
RULES_DEFAULTS = {"rules.files": [], "rules.disabled_files": [], "rules.disabled_sids": []}

# Nhóm alert.* / report.* của bài 4 (design §Cấu hình): chép tay từ bảng design.
ALERT_DEFAULTS = {
    "alert.enabled": False,
    "alert.severity_map": {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"},
    "alert.default_severity": "MEDIUM",
    "alert.min_severity": "LOW",
    "alert.suppress_sids": [],
    "alert.suppress_src_ips": [],
    "alert.suppress_dst_ips": [],
    "alert.aggregation_enabled": True,
    "alert.aggregation_window": 60,
    "alert.storage_type": "jsonl",
    "alert.storage_path": "alerts.jsonl",
    "alert.brief_path": "",
    "report.top_n": 10,
    "report.time_bucket": "hour",
}
ALL_DEFAULTS = {**DEFAULTS, **RULES_DEFAULTS, **ALERT_DEFAULTS}


def write(tmp_path, obj):
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


# --- mặc định và tệp -------------------------------------------------------

def test_defaults_without_file():
    cfg = Config.load()
    assert cfg.values == ALL_DEFAULTS


def test_default_file_roundtrips_to_defaults():
    """idps-config.json trong repo đúng giá trị mặc định (_comment bị bỏ qua)."""
    cfg = Config.load(str(ROOT / "idps-config.json"))
    assert cfg.values == ALL_DEFAULTS


def test_file_merges_with_defaults(tmp_path):
    cfg = Config.load(write(tmp_path, {"tcp": {"new": 5}}))
    assert cfg["tcp.new"] == 5            # từ tệp
    assert cfg["tcp.established"] == 3600  # mặc định giữ nguyên
    assert cfg["max_active_flows"] == 10000


def test_set_overrides_file(tmp_path):
    cfg = Config.load(write(tmp_path, {"tcp": {"new": 5}}), [("tcp.new", "9")])
    assert cfg["tcp.new"] == 9
    assert isinstance(cfg["tcp.new"], int)  # chuỗi "9" đã ép thành số


def test_comment_keys_ignored(tmp_path):
    cfg = Config.load(write(tmp_path, {
        "_comment": "giải thích",
        "tcp": {"_note": "ghi chú", "new": 5},
    }))
    assert cfg["tcp.new"] == 5


# --- khoá lạ ---------------------------------------------------------------

def test_unknown_nested_key(tmp_path):
    with pytest.raises(ConfigError) as exc:
        Config.load(write(tmp_path, {"tcp": {"nwe": 5}}))
    assert "unknown config parameter: tcp.nwe" in str(exc.value)


def test_unknown_toplevel_key(tmp_path):
    with pytest.raises(ConfigError) as exc:
        Config.load(write(tmp_path, {"bogus": 1}))
    assert "unknown config parameter: bogus" in str(exc.value)


def test_unknown_key_in_set():
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("tcp.nwe", "5")])
    assert "unknown config parameter: tcp.nwe" in str(exc.value)


# --- sai kiểu --------------------------------------------------------------

def test_wrong_type_from_file(tmp_path):
    with pytest.raises(ConfigError) as exc:
        Config.load(write(tmp_path, {"tcp": {"new": "x"}}))
    msg = str(exc.value)
    assert "tcp.new" in msg and "'x'" in msg and "number > 0" in msg


def test_wrong_type_from_set():
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("tcp.new", "x")])
    msg = str(exc.value)
    assert "invalid value for tcp.new" in msg and "'x'" in msg


def test_bool_rejected_for_number(tmp_path):
    """JSON true không được âm thầm thành 1 cho một tham số số."""
    with pytest.raises(ConfigError):
        Config.load(write(tmp_path, {"tcp": {"new": True}}))


def test_float_rejected_for_int(tmp_path):
    with pytest.raises(ConfigError) as exc:
        Config.load(write(tmp_path, {"max_active_flows": 1.5}))
    assert "max_active_flows" in str(exc.value)


# --- ngoài khoảng ----------------------------------------------------------

def test_zero_out_of_range_for_gt0():
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("tcp.new", "0")])
    msg = str(exc.value)
    assert "tcp.new" in msg and "0" in msg and "number > 0" in msg


def test_tcp_closed_allows_zero():
    cfg = Config.load(None, [("tcp.closed", "0")])
    assert cfg["tcp.closed"] == 0


def test_policy_invalid_value():
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("missing_data_policy", "drop")])
    msg = str(exc.value)
    assert "missing_data_policy" in msg and "drop" in msg and "mark, skip" in msg


def test_policy_valid_value():
    cfg = Config.load(None, [("missing_data_policy", "skip")])
    assert cfg["missing_data_policy"] == "skip"


# --- lỗi tệp ---------------------------------------------------------------

def test_missing_file_errors():
    with pytest.raises(ConfigError) as exc:
        Config.load("/nonexistent/idps-config.json")
    assert "cannot read config" in str(exc.value)


def test_invalid_json_errors(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        Config.load(str(path))
    assert "invalid config" in str(exc.value)


def test_non_object_json_errors(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        Config.load(str(path))
    assert "invalid config" in str(exc.value) and "object" in str(exc.value)


# --- in lại cấu hình (REQ-36.4) --------------------------------------------

def test_line_is_one_sorted_dotted_line():
    cfg = Config.load(None, [("tcp.new", "5")])
    line = cfg.line()
    assert line.startswith("config=")
    assert "\n" not in line
    assert '"tcp.new":5' in line  # khoá dạng chấm, giá trị là số
    body = json.loads(line[len("config="):])
    assert list(body) == sorted(body)         # sort_keys=True
    assert body["tcp.new"] == 5
    assert set(body) == set(DEFAULTS)         # đủ mọi tham số, không thừa thiếu


# --- nhóm rules.* (bài 3, ADR-31) -------------------------------------------

def test_rules_defaults_are_empty_lists_not_shared():
    a, b = Config.load(), Config.load()
    assert a["rules.files"] == [] and a["rules.disabled_sids"] == []
    a["rules.files"].append("x")
    assert b["rules.files"] == []


def test_rules_set_splits_on_comma():
    cfg = Config.load(None, [
        ("rules.files", "a.rules, b.rules"),
        ("rules.disabled_files", "b.rules"),
        ("rules.disabled_sids", "1000001,1000005"),
    ])
    assert cfg["rules.files"] == ["a.rules", "b.rules"]
    assert cfg["rules.disabled_files"] == ["b.rules"]
    assert cfg["rules.disabled_sids"] == [1000001, 1000005]
    assert Config.load(None, [("rules.files", "")])["rules.files"] == []


def test_rules_from_json_file(tmp_path):
    cfg = Config.load(write(tmp_path, {"rules": {"files": ["a.rules"], "disabled_sids": [7]}}))
    assert cfg["rules.files"] == ["a.rules"] and cfg["rules.disabled_sids"] == [7]


@pytest.mark.parametrize("raw", ["abc", "0", "-3", "1,abc", "1.5"])
def test_rules_disabled_sids_bad_value_names_key_and_value(raw):
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("rules.disabled_sids", raw)])
    assert "rules.disabled_sids" in str(exc.value) and repr(raw) in str(exc.value)


def test_rules_bad_types_in_file(tmp_path):
    for obj in ({"rules": {"disabled_sids": [True]}}, {"rules": {"disabled_sids": 5}},
                {"rules": {"files": [""]}}, {"rules": {"files": [1]}},
                {"rules": "x"}, {"rules": {"nope": []}}):
        with pytest.raises(ConfigError):
            Config.load(write(tmp_path, obj))


def test_line_omits_rules_group():
    cfg = Config.load(None, [("rules.files", "a.rules")])
    assert "rules" not in cfg.line()
    assert cfg.line() == Config.load().line()


# --- nhóm alert.*, report.* (bài 4, ADR-50, P18) ------------------------------

def test_alert_defaults_match_design_table():
    assert len(ALERT_DEFAULTS) == 14
    cfg = Config.load()
    for key, value in ALERT_DEFAULTS.items():
        assert cfg[key] == value, key


def test_alert_defaults_are_not_shared():
    a, b = Config.load(), Config.load()
    a["alert.severity_map"][9] = "LOW"
    a["alert.suppress_sids"].append(1)
    assert b["alert.severity_map"] == ALERT_DEFAULTS["alert.severity_map"]
    assert b["alert.suppress_sids"] == []


def test_alert_from_json_file(tmp_path):
    cfg = Config.load(write(tmp_path, {
        "alert": {
            "enabled": True,
            "severity_map": {"1": "LOW", "7": "CRITICAL"},
            "suppress_sids": [1000001],
            "suppress_src_ips": ["10.0.0.5"],
            "aggregation_window": 2.5,
            "brief_path": "brief.txt",
        },
        "report": {"top_n": 3, "time_bucket": "minute"},
    }))
    assert cfg["alert.enabled"] is True
    assert cfg["alert.severity_map"] == {1: "LOW", 7: "CRITICAL"}   # thay cả bảng
    assert cfg["alert.suppress_sids"] == [1000001]
    assert cfg["alert.suppress_src_ips"] == ["10.0.0.5"]
    assert cfg["alert.aggregation_window"] == 2.5
    assert cfg["alert.brief_path"] == "brief.txt"
    assert cfg["report.top_n"] == 3 and cfg["report.time_bucket"] == "minute"


def test_alert_set_overrides():
    cfg = Config.load(None, [
        ("alert.enabled", "true"),
        ("alert.aggregation_enabled", "false"),
        ("alert.severity_map", "1:HIGH, 2:LOW"),
        ("alert.suppress_dst_ips", "10.0.0.1,10.0.0.2"),
        ("alert.min_severity", "HIGH"),
        ("alert.brief_path", ""),
        ("report.top_n", "5"),
    ])
    assert cfg["alert.enabled"] is True and cfg["alert.aggregation_enabled"] is False
    assert cfg["alert.severity_map"] == {1: "HIGH", 2: "LOW"}
    assert cfg["alert.suppress_dst_ips"] == ["10.0.0.1", "10.0.0.2"]
    assert cfg["alert.min_severity"] == "HIGH" and cfg["report.top_n"] == 5


def test_alert_storage_type_sqlite_exact_message():
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("alert.storage_type", "sqlite")])
    assert str(exc.value) == (
        "invalid value for alert.storage_type: 'sqlite' (expected one of: jsonl)")


# Mỗi khoá mới một giá trị sai (13.2): khoá + giá trị nhận được phải nằm trong thông báo.
BAD_VALUES = [
    ("alert.enabled", "yes"),
    ("alert.enabled", "True"),
    ("alert.severity_map", "1:URGENT"),
    ("alert.severity_map", "0:HIGH"),
    ("alert.severity_map", "x:HIGH"),
    ("alert.severity_map", "1:HIGH,1:LOW"),
    ("alert.severity_map", "1"),
    ("alert.default_severity", "URGENT"),
    ("alert.default_severity", "low"),
    ("alert.min_severity", "5"),
    ("alert.suppress_sids", "0"),
    ("alert.suppress_sids", "abc"),
    ("alert.suppress_src_ips", "10.0.0.256"),
    ("alert.suppress_src_ips", "10.0.0.01"),
    ("alert.suppress_dst_ips", "10.0.0"),
    ("alert.aggregation_enabled", "1"),
    ("alert.aggregation_window", "-1"),
    ("alert.aggregation_window", "0"),
    ("alert.aggregation_window", "abc"),
    ("alert.storage_type", "sqlite"),
    ("alert.storage_path", ""),
    ("report.top_n", "0"),
    ("report.top_n", "1.5"),
    ("report.time_bucket", "day"),
]


@pytest.mark.parametrize("key,raw", BAD_VALUES)
def test_alert_bad_value_names_key_and_value(key, raw):
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [(key, raw)])
    assert key in str(exc.value) and repr(raw) in str(exc.value)


def test_every_new_key_has_a_bad_value_case():
    assert {k for k, _ in BAD_VALUES} == set(ALERT_DEFAULTS) - {"alert.brief_path"}


def test_alert_bad_types_in_file(tmp_path):
    for obj in ({"alert": {"enabled": 1}}, {"alert": {"enabled": "yes"}},
                {"alert": {"severity_map": [1, 2]}}, {"alert": {"severity_map": {"1": 5}}},
                {"alert": {"severity_map": {"-1": "LOW"}}},
                {"alert": {"suppress_sids": [True]}}, {"alert": {"suppress_src_ips": [1]}},
                {"alert": {"aggregation_window": True}}, {"alert": {"storage_path": 5}},
                {"alert": {"brief_path": None}}, {"report": {"top_n": True}},
                {"alert": "x"}, {"report": 3}):
        with pytest.raises(ConfigError):
            Config.load(write(tmp_path, obj))


def test_unknown_alert_and_report_keys(tmp_path):
    with pytest.raises(ConfigError) as exc:
        Config.load(None, [("alert.foo", "1")])
    assert "alert.foo" in str(exc.value)
    with pytest.raises(ConfigError) as exc:
        Config.load(write(tmp_path, {"alert": {"foo": 1}}))
    assert "alert.foo" in str(exc.value)
    with pytest.raises(ConfigError) as exc:
        Config.load(write(tmp_path, {"report": {"bar": 1}}))
    assert "report.bar" in str(exc.value)


def test_line_omits_alert_and_report_groups():
    """13.4/D29: bật hay đổi alert.* không làm đổi dòng `config=` của bài 1-3."""
    cfg = Config.load(None, [("alert.enabled", "true"), ("report.top_n", "3")])
    assert "alert" not in cfg.line() and "report" not in cfg.line()
    assert cfg.line() == Config.load().line()


def test_default_config_line_equals_bt3_evidence():
    """Dòng `config=` từ idps-config.json = dòng đã commit trong run.log của BT3 TC-14."""
    log = ROOT / "TEST" / "BT3" / "TC-14_detection-event" / "run.log"
    expected = [l for l in log.read_text(encoding="utf-8").splitlines() if l.startswith("config=")]
    assert len(expected) == 1
    assert Config.load(str(ROOT / "idps-config.json")).line() == expected[0]
