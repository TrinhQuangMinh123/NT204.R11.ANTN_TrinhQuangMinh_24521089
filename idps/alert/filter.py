"""Lọc alert theo suppression và ngưỡng severity (design §AlertFilter; req 5.1-5.4, 5.7)."""
from idps.alert.severity import rank


class AlertFilter:
    """Ba danh sách suppress độc lập + `min_severity`. `verdict` không có trạng thái."""

    def __init__(self, min_severity, suppress_sids, suppress_src_ips, suppress_dst_ips):
        self._min_rank = rank(min_severity)
        self._sids = frozenset(suppress_sids)
        self._src = frozenset(suppress_src_ips)
        self._dst = frozenset(suppress_dst_ips)

    def verdict(self, fields, severity):
        """None = cho đi tiếp; "suppressed" | "below_severity" = bỏ, mỗi event đúng một lý do.

        Thứ tự SID -> src_ip -> dst_ip -> ngưỡng: suppression là lệnh tường minh
        của người vận hành nên đứng trước, event vừa bị suppress vừa dưới ngưỡng
        được đếm là `suppressed` (5.7).
        """
        if (fields["sid"] in self._sids or fields["src_ip"] in self._src
                or fields["dst_ip"] in self._dst):
            return "suppressed"
        if rank(severity) < self._min_rank:
            return "below_severity"
        return None
