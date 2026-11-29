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


# ---------------------------------------------------------------- 3.3 property tests (Property 1, 2, 7, 8)

import random

from idps.detect import loader as loader_module
from idps.detect.rule import ParseOutcome

ROUNDS = 500


def test_property_1_only_real_rules_reach_the_parser(tmp_path, monkeypatch):
    """Dựng file từ các rule logic đã biết (xen dòng trống/comment) -> Parser nhận đúng chúng."""
    seen = []

    def spy(text, file, line):
        seen.append((line, text))
        return ParseOutcome("invalid", "spy")

    monkeypatch.setattr(loader_module, "parse_rule", spy)
    rng = random.Random(1)
    for n in range(ROUNDS):
        physical, expected, unfinished = [], [], None
        for _ in range(rng.randint(0, 6)):
            segs = [rng.choice(["alert x", "a;b", " (sid:1;", "z"]) + rng.choice(["", " "])
                    for _ in range(rng.randint(1, 3))]
            segs[-1] = segs[-1].rstrip() + "q"           # mảnh cuối không kết thúc bằng khoảng trắng
            first = None
            for i, seg in enumerate(segs):
                for _ in range(rng.randint(0, 2)):        # rác xen giữa, kể cả trong lúc nối
                    physical.append(rng.choice(["", "   ", "# c", "  #x \\"]))
                if first is None:
                    first = len(physical) + 1
                tail = "\\" if i < len(segs) - 1 else ""
                physical.append(seg + tail + (" " if tail and rng.random() < .3 else ""))
            expected.append((first, "".join(segs)))
        if rng.random() < .3:                              # đuôi file kết thúc bằng `\`
            physical.append("tail\\")
            unfinished = len(physical)
        path = tmp_path / f"p1_{n}.rules"
        path.write_text("\n".join(physical) + "\n")
        seen.clear()
        rep = load_rules([str(path)], [], [], lambda m: None)
        assert seen == expected, physical
        assert len(rep.entries) == len(expected) + (unfinished is not None)
        if unfinished:
            last = rep.entries[-1]
            assert (last.line, last.status, last.reason) == (unfinished, "invalid", "rule chưa kết thúc")


def make_corpus(rng, tmp_path, tag):
    """Sinh vài file rule ngẫu nhiên. Trả (đường dẫn, mục từng file) với mục = (loại, sid, rev, dòng)."""
    paths, files = [], []
    for f in range(rng.randint(1, 4)):
        path = str(tmp_path / f"{tag}_{f}.rules")
        lines, items = [], []
        if rng.random() < .15:
            paths.append(path + ".missing")               # file không tồn tại
            files.append(None)
            continue
        for _ in range(rng.randint(0, 8)):
            while rng.random() < .3:
                lines.append(rng.choice(["", "# note"]))
            kind = rng.choice(["valid", "valid", "valid", "invalid", "unsupported"])
            sid, rev = rng.randint(1, 5), rng.choice([None, 1, 2, 3])
            if kind == "valid":
                text = rule(sid, rev).rstrip("\n")
            elif kind == "invalid":
                text = f"junk {rng.random()}"
            else:
                text = f'alert tcp any any -> any 80 (sid:{sid}; pcre:"x";)'
            lines.append(text)
            items.append((kind, sid, rev, len(lines)))
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
        paths.append(path)
        files.append(items)
    return paths, files


def expected_survivors(paths, files, off_files, off_sids):
    """Mô hình tham chiếu: (số disabled, số duplicate, [(file, dòng, sid, rev)] của rule giữ lại)."""
    disabled, groups = 0, {}
    for idx, items in enumerate(files):
        for kind, sid, rev, line in items or []:
            if kind != "valid":
                continue
            if idx in off_files or sid in off_sids:
                disabled += 1
            else:
                groups.setdefault(sid, []).append((paths[idx], line, sid, rev, idx))
    kept = []
    for members in groups.values():
        best = members[0]
        for m in members[1:]:
            if (m[3] or 0) >= (best[3] or 0):             # rev lớn hơn, hoà -> rule sau
                best = m
        kept.append(best)
    dup = sum(len(m) - 1 for m in groups.values())
    kept.sort(key=lambda m: (m[4], m[1]))
    return disabled, dup, kept


def run_corpus(rng, tmp_path, tag):
    paths, files = make_corpus(rng, tmp_path, tag)
    off_files = {i for i in range(len(paths)) if rng.random() < .25}
    off_sids = {s for s in range(1, 8) if rng.random() < .25}
    warns = []
    rep = load_rules(paths, [paths[i] for i in sorted(off_files)], sorted(off_sids), warns.append)
    return paths, files, off_files, off_sids, rep, warns


def test_property_2_counts_are_a_partition(tmp_path):
    rng = random.Random(2)
    for n in range(ROUNDS):
        paths, files, off_files, off_sids, rep, warns = run_corpus(rng, tmp_path, f"p2_{n}")
        items = [i for f in files for i in (f or [])]
        count = lambda k: sum(1 for i in items if i[0] == k)
        disabled, dup, kept = expected_survivors(paths, files, off_files, off_sids)
        assert sum(rep.counts.values()) == len(items) == len(rep.entries)
        assert rep.counts == {"valid": len(kept), "invalid": count("invalid"),
                              "unsupported": count("unsupported"),
                              "disabled": disabled, "duplicate": dup}
        assert rep.counts["valid"] == len(rep.rules)
        assert [(r.file, r.line) for r in rep.rules] == [(k[0], k[1]) for k in kept]
        assert [r.order for r in rep.rules] == list(range(len(kept)))
        assert sum(w.startswith("cannot read ") for w in warns) == files.count(None)
        bad = [w for w in warns if ": invalid: " in w or ": unsupported: " in w]
        assert len(bad) == count("invalid") + count("unsupported")


def test_property_7_disabled_rules_never_enter_repository(tmp_path):
    rng = random.Random(7)
    for n in range(ROUNDS):
        paths, files, off_files, off_sids, rep, warns = run_corpus(rng, tmp_path, f"p7_{n}")
        off_paths = {paths[i] for i in off_files}
        assert all(r.file not in off_paths and r.sid not in off_sids for r in rep.rules)
        valid_sids = {sid for f in files for kind, sid, _, _ in (f or []) if kind == "valid"}
        for sid in range(1, 8):
            got = warns.count(f"disabled sid {sid} not found")
            assert got == (1 if sid in off_sids and sid not in valid_sids else 0), (sid, warns)


def test_property_8_duplicate_sid_resolution(tmp_path):
    rng = random.Random(8)
    for n in range(ROUNDS):
        revs = [rng.choice([None, 1, 2, 3]) for _ in range(rng.randint(1, 7))]
        paths = []
        for i in range(0, len(revs), 3):                   # chia ra vài file
            path = tmp_path / f"p8_{n}_{i}.rules"
            path.write_text("".join(rule(42, r) for r in revs[i:i + 3]))
            paths.append(str(path))
        warns = []
        rep = load_rules(paths, [], [], warns.append)
        best = max(range(len(revs)), key=lambda i: ((revs[i] or 0), i))   # rev lớn nhất, hoà -> sau
        assert len(rep.rules) == 1 and rep.rules[0].rev == revs[best]
        assert rep.counts["duplicate"] == len(revs) - 1
        assert sum("duplicate sid 42" in w for w in warns) == len(revs) - 1
        kept_entry = [e for e in rep.entries if e.status == "valid"]
        assert len(kept_entry) == 1 and rep.entries.index(kept_entry[0]) == best
