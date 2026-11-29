"""Đọc/ghi thời điểm cho Alert và Report (design §timefmt, 3.4, 3.5).

Chỉ chấp nhận đúng một họ dạng ISO 8601 — kiểm bằng regex TRƯỚC khi gọi
`datetime.fromisoformat`. Lý do: WSL chạy Python 3.10, image chạy 3.12; từ 3.11
`fromisoformat` nhận thêm `Z`, phần lẻ 1-6 số, `20261116`, `2026-W47-1`. Không có
regex thì cùng một dòng được nhận ở máy này và bị từ chối ở máy kia, tức hai lần
chạy cho hai kho khác nhau (trái 1.3, 14.2).
"""
import re
from datetime import datetime, timezone

# Dạng đầy đủ `2026-11-15T08:00:00.003Z`; `--from/--to` còn cho ngắn hơn:
# chỉ ngày, hoặc đến phút. re.ASCII để `\d` không nhận chữ số Unicode.
_TS = re.compile(
    r"\d{4}-\d{2}-\d{2}"
    r"(T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?)?",
    re.ASCII,
)
_FRACTION = re.compile(r"\.(\d{1,6})")


def parse_ts(value):
    """Chuỗi ISO 8601 -> datetime UTC có múi giờ; không hợp lệ -> None, không ném.

    Không múi giờ được coi là UTC; có offset thì đổi về UTC. Tháng 13, giờ 25,
    offset 99:99 qua được regex nhưng `fromisoformat` ném ValueError -> None.
    """
    if not isinstance(value, str) or _TS.fullmatch(value) is None:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    # Đệm phần lẻ đủ 6 số: 3.10 chỉ nhận đúng 3 hoặc 6 số.
    text = _FRACTION.sub(lambda m: "." + m.group(1).ljust(6, "0"), text, count=1)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def format_ts(moment):
    """datetime -> `YYYY-MM-DDTHH:MM:SS.ffffffZ`, luôn 6 số lẻ, luôn UTC.

    Cố định độ rộng để so sánh chuỗi cũng đúng thứ tự thời gian và hai lần chạy
    ghi giống từng byte (D28).
    """
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
