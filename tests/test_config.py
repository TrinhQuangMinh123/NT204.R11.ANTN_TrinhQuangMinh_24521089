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


def write(tmp_path, obj):
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


# --- mặc định và tệp -------------------------------------------------------

def test_defaults_without_file():
    cfg = Config.load()
    assert cfg.values == {**DEFAULTS, **RULES_DEFAULTS}


def test_default_file_roundtrips_to_defaults():
    """idps-config.json trong repo đúng giá trị mặc định (_comment bị bỏ qua)."""
    cfg = Config.load(str(ROOT / "idps-config.json"))
    assert cfg.values == {**DEFAULTS, **RULES_DEFAULTS}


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
