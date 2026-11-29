"""Rule Loader: file `.rules` -> các dòng logic -> Parser (design §RuleLoader).

Loader không hiểu cú pháp rule, chỉ lo chuyện file: bỏ dòng trống/comment, nối dòng
kết thúc bằng `\\`, và không bao giờ ném khi file thiếu hay chứa byte rác.
"""
from dataclasses import dataclass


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
