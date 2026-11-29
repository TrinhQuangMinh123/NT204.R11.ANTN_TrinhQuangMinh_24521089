"""Rule Loader: đọc file, dòng logic (Requirement 1)."""
from idps.detect.loader import LogicalLine, read_files, read_logical_lines, split_logical_lines


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return str(path)


# ---------------------------------------------------------------- 3.1 dòng logic

def test_blank_and_comment_lines_are_dropped():
    lines = split_logical_lines(["", "   ", "# c", "  # c2", "rule1", "rule2"])
    assert [(x.line, x.text) for x in lines] == [(5, "rule1"), (6, "rule2")]


def test_comment_ending_with_backslash_does_not_join():
    lines = split_logical_lines(["# note \\", "rule1"])
    assert [(x.line, x.text) for x in lines] == [(2, "rule1")]


def test_three_line_rule_is_one_logical_line_with_first_line_number():
    lines = split_logical_lines(["alert tcp any any \\", "-> any 80 \\", "(sid:1;)", "next"])
    assert lines == [LogicalLine(1, "alert tcp any any -> any 80 (sid:1;)"),
                     LogicalLine(4, "next")]


def test_trailing_backslash_at_end_of_file_is_incomplete():
    lines = split_logical_lines(["ok", "alert tcp \\"])
    assert lines[0].complete is True
    assert lines[1] == LogicalLine(2, "alert tcp ", complete=False)


def test_trailing_spaces_after_backslash_still_join():
    assert split_logical_lines(["a \\  ", "b"]) == [LogicalLine(1, "a b")]


def test_empty_file_gives_no_lines(tmp_path):
    assert read_logical_lines(write(tmp_path, "e.rules", b"")) == []


def test_crlf_files_are_read_without_carriage_return(tmp_path):
    path = write(tmp_path, "w.rules", b"r1\r\nr2\r\n")
    assert [x.text for x in read_logical_lines(path)] == ["r1", "r2"]


def test_missing_file_in_middle_warns_once_and_next_file_loads(tmp_path):
    a = write(tmp_path, "a.rules", "ra\n")
    c = write(tmp_path, "c.rules", "rc\n")
    missing = str(tmp_path / "nope.rules")
    warns = []
    items = read_files([a, missing, c], warns.append)
    assert [(f, x.text) for f, x in items] == [(a, "ra"), (c, "rc")]
    assert len(warns) == 1 and warns[0].startswith(f"cannot read {missing}: ")


def test_directory_and_nul_path_warn_not_raise(tmp_path):
    warns = []
    assert read_files([str(tmp_path), "a\x00b"], warns.append) == []
    assert len(warns) == 2


def test_garbage_bytes_do_not_raise(tmp_path):
    path = write(tmp_path, "g.rules", b"\xff\xfe alert\n\x00\x80\n")
    lines = read_logical_lines(path)
    assert [x.line for x in lines] == [1, 2]
    assert all(isinstance(x.text, str) for x in lines)


def test_files_keep_order_file_then_line(tmp_path):
    a = write(tmp_path, "a.rules", "a1\na2\n")
    b = write(tmp_path, "b.rules", "b1\n")
    items = read_files([b, a], lambda m: None)
    assert [x.text for _, x in items] == ["b1", "a1", "a2"]


# ---------------------------------------------------------------- 3.2 phân loại, tắt, giải trùng

from idps.detect.loader import load_rules


def rule(sid, rev=None, port=80, extra=""):
    rev_opt = "" if rev is None else f"rev:{rev}; "
    return f"alert tcp any any -> any {port} (msg:\"m{sid}\"; {rev_opt}sid:{sid};{extra})\n"


def load(tmp_path, files, off_files=(), off_sids=()):
    """files: {tên: nội dung}; trả (report, danh sách cảnh báo, danh sách đường dẫn)."""
    paths = [write(tmp_path, name, body) for name, body in files.items()]
    warns = []
    off = [paths[i] for i in off_files]
    return load_rules(paths, off, list(off_sids), warns.append), warns, paths


def test_counts_are_a_partition_of_logical_lines(tmp_path):
    body = (rule(1) + rule(1, rev=2) + "garbage line\n"
            + 'alert tcp any any -> any 80 (sid:5; pcre:"/x/";)\n' + rule(7))
    other = rule(9) + rule(10)
    rep, warns, _ = load(tmp_path, {"a.rules": body, "b.rules": other}, off_files=[1], off_sids=[7])
    assert rep.counts == {"valid": 1, "invalid": 1, "unsupported": 1, "disabled": 3, "duplicate": 1}
    assert sum(rep.counts.values()) == len(rep.entries) == 7
    assert [r.sid for r in rep.rules] == [1]
    assert not any("0 valid" in w for w in warns)


def test_duplicate_keeps_higher_rev_even_if_loaded_first(tmp_path):
    rep, warns, (a, b) = load(tmp_path, {"a.rules": rule(5, rev=2), "b.rules": rule(5, rev=1)})
    assert [(r.file, r.rev) for r in rep.rules] == [(a, 2)]
    assert rep.counts["duplicate"] == 1 and rep.counts["valid"] == 1
    dup = [w for w in warns if w.startswith("duplicate sid 5")]
    assert len(dup) == 1 and f"{a}:1" in dup[0] and f"{b}:1" in dup[0]
    assert [e.status for e in rep.entries] == ["valid", "duplicate"]


def test_duplicate_later_wins_on_equal_or_missing_rev(tmp_path):
    rep, _, (a, b) = load(tmp_path, {"a.rules": rule(5), "b.rules": rule(5)})
    assert [r.file for r in rep.rules] == [b]
    assert [e.status for e in rep.entries] == ["duplicate", "valid"]


def test_later_higher_rev_replaces_and_orders_stay_contiguous(tmp_path):
    rep, _, _ = load(tmp_path, {"a.rules": rule(1) + rule(2) + rule(1, rev=3) + rule(3)})
    assert [(r.sid, r.order) for r in rep.rules] == [(2, 0), (1, 1), (3, 2)]


def test_garbage_in_disabled_file_is_invalid_not_disabled(tmp_path):
    rep, warns, _ = load(tmp_path, {"a.rules": "junk\n" + rule(1)}, off_files=[0])
    assert rep.counts["invalid"] == 1 and rep.counts["disabled"] == 1
    assert any(": invalid: " in w for w in warns)
    assert "0 valid rules" in warns


def test_disabled_rule_does_not_take_part_in_dedup(tmp_path):
    rep, warns, (a, b) = load(tmp_path, {"a.rules": rule(4, rev=9), "b.rules": rule(4, rev=1)},
                              off_files=[0])
    assert [r.rev for r in rep.rules] == [1]
    assert rep.counts["disabled"] == 1 and rep.counts["duplicate"] == 0
    assert not any("duplicate" in w for w in warns)


def test_unknown_disabled_sid_warns_once(tmp_path):
    rep, warns, _ = load(tmp_path, {"a.rules": rule(1)}, off_sids=[999, 999])
    assert warns == ["disabled sid 999 not found"]
    assert len(rep.rules) == 1


def test_disabled_sid_found_only_in_disabled_file_does_not_warn(tmp_path):
    _, warns, _ = load(tmp_path, {"a.rules": rule(8)}, off_files=[0], off_sids=[8])
    assert not any("not found" in w for w in warns)


def test_no_valid_rule_warns(tmp_path):
    rep, warns, _ = load(tmp_path, {"a.rules": "junk\n"})
    assert "0 valid rules" in warns and rep.rules == []


def test_no_files_configured_no_zero_valid_warning():
    warns = []
    rep = load_rules([], [], [], warns.append)
    assert warns == [] and rep.counts == dict.fromkeys(
        ["valid", "invalid", "unsupported", "disabled", "duplicate"], 0)


def test_missing_file_gives_cannot_read_and_zero_valid():
    warns = []
    rep = load_rules(["/nope.rules"], [], [], warns.append)
    assert warns[0].startswith("cannot read /nope.rules") and warns[1] == "0 valid rules"
    assert sum(rep.counts.values()) == 0


def test_unfinished_rule_is_invalid_with_reason(tmp_path):
    rep, warns, _ = load(tmp_path, {"a.rules": "alert tcp any any -> any 80 (sid:1; \\\n"})
    assert rep.entries[0].status == "invalid" and rep.entries[0].reason == "rule chưa kết thúc"
    assert any("rule chưa kết thúc" in w for w in warns)


def test_disabled_file_compared_by_normpath(tmp_path):
    path = write(tmp_path, "a.rules", rule(1))
    rep = load_rules([path], [str(tmp_path) + "/./a.rules"], [], lambda m: None)
    assert rep.counts["disabled"] == 1


def test_warning_text_has_file_line_kind_reason(tmp_path):
    rep, warns, (a,) = load(tmp_path, {"a.rules": "\n" + 'alert tcp any any -> any 80 (sid:1; pcre:"x";)\n'})
    assert warns[0].startswith(f"{a}:2: unsupported: ") and "pcre" in warns[0]


def test_entry_to_dict_is_json(tmp_path):
    import json
    rep, _, _ = load(tmp_path, {"a.rules": rule(1) + "junk\n"})
    json.dumps([e.to_dict() for e in rep.entries])
    assert rep.entries[1].to_dict()["rule"] is None
