"""Rule Loader: file `.rules` -> các dòng logic -> Parser (design §RuleLoader).

Loader không hiểu cú pháp rule, chỉ lo chuyện file: bỏ dòng trống/comment, nối dòng
kết thúc bằng `\\`, và không bao giờ ném khi file thiếu hay chứa byte rác.
"""
import os
from dataclasses import dataclass, replace

from idps.detect.parser import parse_rule

_STATUSES = ("valid", "invalid", "unsupported", "disabled", "duplicate")


@dataclass(frozen=True)
class LogicalLine:
    """Một rule sau khi nối dòng, mang số dòng của dòng đầu (Requirement 1.8)."""
    line: int
    text: str
    complete: bool = True       # False: file hết khi đang nối `\` (Requirement 1.9)


def _is_skipped(raw):
    """Dòng trống hoặc comment (ký tự khác khoảng trắng đầu tiên là `#`)."""
    stripped = raw.strip()
    return not stripped or stripped.startswith("#")


def split_logical_lines(raw_lines):
    """Danh sách dòng thô -> list[LogicalLine].

    Bỏ dòng trống/comment TRƯỚC rồi mới nối `\\`, nên comment kết thúc bằng `\\`
    không nuốt dòng sau. Số dòng tính từ 1 trên dòng thô.
    """
    result = []
    start = None                # số dòng đầu của khối đang nối
    parts = []                  # các mảnh đã bỏ `\` cuối
    for number, raw in enumerate(raw_lines, start=1):
        if _is_skipped(raw):
            continue
        text = raw.rstrip()
        if start is None:
            start = number
        if text.endswith("\\"):
            parts.append(text[:-1])
            continue
        parts.append(text)
        result.append(LogicalLine(start, "".join(parts)))
        start, parts = None, []
    if start is not None:       # còn khối dở: `\` ở dòng cuối file
        result.append(LogicalLine(start, "".join(parts), complete=False))
    return result


def read_logical_lines(path):
    """Đọc một file rule. Byte rác không ném (surrogateescape); không mở được -> OSError."""
    with open(path, encoding="utf-8", errors="surrogateescape") as handle:
        raw_lines = [raw.rstrip("\r\n") for raw in handle]
    return split_logical_lines(raw_lines)


def read_files(files, warn):
    """Đọc lần lượt các file -> list[(file, LogicalLine)] theo thứ tự file rồi dòng.

    File không đọc được: gọi `warn` một lần rồi bỏ qua, file sau vẫn nạp (Requirement 1.4).
    """
    result = []
    for path in files:
        try:
            lines = read_logical_lines(path)
        except (OSError, ValueError) as exc:     # ValueError: đường dẫn chứa byte NUL
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            warn(f"cannot read {path}: {reason}")
            continue
        result.extend((path, logical) for logical in lines)
    return result


@dataclass(frozen=True)
class ReportEntry:
    """Kết quả phân loại của một dòng logic (rule report, design §Data Models)."""
    file: str
    line: int
    status: str                 # một trong _STATUSES
    reason: str = None
    rule: object = None         # Rule; None với invalid/unsupported (không có rule)

    def to_dict(self):
        return {"file": self.file, "line": self.line, "status": self.status,
                "reason": self.reason,
                "rule": None if self.rule is None else self.rule.to_dict()}


@dataclass(frozen=True)
class LoadReport:
    rules: list                 # Rule valid, order = 0, 1, 2... theo file rồi dòng
    entries: list               # ReportEntry cho MỌI dòng logic, cùng thứ tự đọc
    counts: dict                # đủ năm khoá của _STATUSES


def _rev_key(rule):
    """Thiếu `rev` xếp thấp nhất (rev hợp lệ luôn > 0)."""
    return rule.rev or 0


def _describe(entry):
    rev = "none" if entry.rule.rev is None else entry.rule.rev
    return f"{entry.file}:{entry.line} (rev {rev})"


def load_rules(files, disabled_files, disabled_sids, warn):
    """Nạp mọi file -> LoadReport. Không ném; cảnh báo qua `warn(msg)` (ADR-38).

    Mỗi dòng logic qua Parser, kể cả file bị tắt, rồi xếp đúng một loại theo thứ tự ưu tiên:
    invalid/unsupported -> disabled -> duplicate -> valid. Nhờ vậy năm bộ đếm cộng lại
    đúng bằng số dòng logic.
    """
    off_files = {os.path.normpath(f) for f in disabled_files}
    off_sids = set(disabled_sids)
    entries = []
    kept = {}                   # sid -> chỉ số entry của rule đang được giữ
    seen_sids = set()           # sid của mọi rule valid, kể cả rule bị tắt (cho cảnh báo 2.3)

    for path, logical in read_files(files, warn):
        if not logical.complete:
            entry = ReportEntry(path, logical.line, "invalid", "rule chưa kết thúc")
        else:
            outcome = parse_rule(logical.text, path, logical.line)
            entry = ReportEntry(path, logical.line, outcome.status, outcome.reason, outcome.rule)

        if entry.status in ("invalid", "unsupported"):
            warn(f"{path}:{logical.line}: {entry.status}: {entry.reason}")
            entries.append(entry)
            continue

        rule = entry.rule
        seen_sids.add(rule.sid)
        if os.path.normpath(path) in off_files:
            entry = replace(entry, status="disabled", reason="file bị tắt")
        elif rule.sid in off_sids:
            entry = replace(entry, status="disabled", reason="sid bị tắt")
        elif rule.sid in kept:
            entry = _resolve_duplicate(entries, kept, entry, warn)
        else:
            kept[rule.sid] = len(entries)
        entries.append(entry)

    for sid in dict.fromkeys(disabled_sids):        # bỏ trùng, giữ thứ tự
        if sid not in seen_sids:
            warn(f"disabled sid {sid} not found")

    rules = _assign_order(entries)
    counts = {status: 0 for status in _STATUSES}
    for entry in entries:
        counts[entry.status] += 1
    if files and not rules:
        warn("0 valid rules")
    return LoadReport(rules, entries, counts)


def _resolve_duplicate(entries, kept, new, warn):
    """`new` trùng sid với rule đang giữ: giữ rev lớn hơn, hoà thì giữ rule nạp sau.

    Trả entry của `new` (valid nếu thắng, duplicate nếu thua); nếu thắng thì
    entry cũ trong `entries` bị đổi thành duplicate.
    """
    sid = new.rule.sid
    old_index = kept[sid]
    old = entries[old_index]
    if _rev_key(new.rule) >= _rev_key(old.rule):
        winner, loser = new, old
        kept[sid] = len(entries)                    # `new` sắp được append ở vị trí này
    else:
        winner, loser = old, new
    warn(f"duplicate sid {sid}: kept {_describe(winner)}, dropped {_describe(loser)}")
    dropped = replace(loser, status="duplicate",
                      reason=f"trùng sid {sid} với {winner.file}:{winner.line}")
    if loser is old:
        entries[old_index] = dropped
        return new
    return dropped


def _assign_order(entries):
    """Đánh `order` 0,1,2... cho rule còn valid (theo thứ tự đọc) rồi trả danh sách Rule."""
    rules = []
    for index, entry in enumerate(entries):
        if entry.status == "valid":
            rule = replace(entry.rule, order=len(rules))
            entries[index] = replace(entry, rule=rule)
            rules.append(rule)
    return rules
