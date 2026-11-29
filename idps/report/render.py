"""Báo cáo văn bản (design §Report văn bản; req 12.1-12.3, 12.5).

`render_text` chỉ đọc dict của `build_report`, không tính lại gì từ kho, nên văn bản và
JSON không thể lệch nhau (12.3). Không có giờ máy (12.5).
"""

# (khoá dict, tiêu đề, tên khoá của nhóm). Tiêu đề có `{n}` / `{bucket}` điền từ dict.
_SECTIONS = (
    ("severity", "Severity", "severity"),
    ("top_sid", "Top {n} SID", "sid"),
    ("top_classtype", "Top {n} classtype", "classtype"),
    ("top_src_ip", "Top {n} source IP", "ip"),
    ("top_dst_ip", "Top {n} destination IP", "ip"),
    ("by_protocol", "Protocol", "protocol"),
    ("by_application_protocol", "Application protocol", "application_protocol"),
    ("timeline", "Alerts per {bucket}", "bucket"),
)


def _shown(key):
    """Khoá null -> `-`."""
    return "-" if key is None else str(key)


def _top(rows, name):
    """`<khoá> (<số alert>)` của nhóm hạng nhất, hoặc `-` khi không có nhóm nào."""
    return "-" if not rows else "%s (%d)" % (_shown(rows[0][name]), rows[0]["alerts"])


def render_text(report):
    """dict của `build_report` -> văn bản, mỗi dòng kết thúc bằng `\\n`."""
    source, period, summary = report["source"], report["period"], report["summary"]
    levels = {row["severity"]: row["alerts"] for row in report["severity"]}
    lines = [
        "IDS SECURITY REPORT",
        "Source: %s (skipped records: %d)" % (source["path"], source["skipped_records"]),
        "Period: %s -> %s" % (period["from"] or "*", period["to"] or "*"),
        "Total alerts: %d | Events: %d | Critical: %d | High: %d | Medium: %d | Low: %d" % (
            summary["total_alerts"], summary["total_events"], levels["CRITICAL"],
            levels["HIGH"], levels["MEDIUM"], levels["LOW"]),
        "Top SID: %s | Top source: %s" % (_top(report["top_sid"], "sid"),
                                          _top(report["top_src_ip"], "ip")),
    ]
    for field, title, name in _SECTIONS:
        lines += ["", "[%s]" % title.format(n=report["top_n"], bucket=report["time_bucket"])]
        rows = report[field]
        if not rows:
            lines.append("  (none)")
        for rank, row in enumerate(rows, 1):
            lines.append("  %d. %s  alerts=%d  events=%d"
                         % (rank, _shown(row[name]), row["alerts"], row["events"]))
    return "\n".join(lines) + "\n"
