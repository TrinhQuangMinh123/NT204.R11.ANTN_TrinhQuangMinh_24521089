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
