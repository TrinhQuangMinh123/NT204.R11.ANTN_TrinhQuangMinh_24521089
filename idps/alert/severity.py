"""Ánh xạ priority -> severity (design §SeverityPolicy, ADR-44; req 4.1-4.4, 4.6).

Đây là nơi DUY NHẤT trong `idps/alert/` được nhắc tới bảng `severity_map` (4.6);
tests/test_alert_policy.py quét AST để giữ điều đó. Phần còn lại của Alert chỉ
hỏi `severity_of`.
"""

# Thấp -> cao: rank = vị trí trong bộ này.
LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def rank(level):
    """Hạng của một mức; `filter` dùng để so với `min_severity`."""
    return LEVELS.index(level)


class SeverityPolicy:
    """Bảng priority -> mức; không có trong bảng (kể cả None) -> mức mặc định.
    Bảng đã được `Config` kiểm miền (4.5) nên ở đây không kiểm lại."""

    def __init__(self, severity_map, default):
        self._table = dict(severity_map)
        self._default = default

    def severity_of(self, priority):
        return self._table.get(priority, self._default)
