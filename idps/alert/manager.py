"""AlertManager — nối validate → severity → filter → gom nhóm → kho + dòng ngắn
(design §AlertManager, §Error Handling; req 1.4, 1.5, 2.2, 2.5, 2.8, 5.5, 5.7, 6.6, 7.5, 9.1).

Là một EventSink để engine bài 3 gắn vào như JsonlWriter; engine gọi sink NGOÀI
try của từng rule nên `handle` không bao giờ được ném, kẻo một event lạ làm sập
cả lần chạy (1.5).
"""
import json
import sys

from idps.alert.brief import brief_line
from idps.alert.validate import Accepted, validate
from idps.core.sink import EventSink

_NAMES = (
    ("in", "alert_in"), ("rejected", "alert_rejected"), ("partial", "alert_partial"),
    ("suppressed", "alert_suppressed"), ("below_severity", "alert_below_severity"),
    ("errors", "alert_errors"), ("accepted", "alert_accepted"),
    ("created", "alerts_created"), ("stored", "alerts_stored"),
    ("write_errors", "alert_write_errors"),
)


def _ascii(value, limit=80):
    """Dữ liệu chèn vào thông báo đều từ packet/tệp ngoài: ASCII, một dòng, có giới hạn."""
    return ascii(value)[:limit]


class AlertManager(EventSink):
    def __init__(self, policy, alert_filter, aggregator, appender, brief_out, err):
        self._policy = policy
        self._filter = alert_filter
        self._aggregator = aggregator
        self._appender = appender
        self._brief = brief_out
        self._err = err
        # Không bao giờ đóng stdout của tiến trình (9.2: brief_path rỗng = stdout).
        self._owns_brief = brief_out is not sys.stdout
        self._closed = False
        self.counters = {key: 0 for key, _ in _NAMES}

    # --- đầu vào -----------------------------------------------------------

    def handle(self, detection):
        """Đường 1.1: event đã là dict trong bộ nhớ."""
        packet_id = detection.get("packet_id") if isinstance(detection, dict) else None
        self._process(detection, "packet_id=" + ("-" if packet_id is None else _ascii(packet_id)))

    def handle_line(self, line_no, data):
        """Đường 1.2: byte của một dòng JSONL. Giải mã strict: `errors="replace"` sẽ biến
        byte rác trong một chuỗi thành U+FFFD và event được nhận, trái 2.5."""
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self.counters["in"] += 1
            self._reject("line=%d" % line_no, "not a JSON object")
            return
        self._process(raw, "line=%d" % line_no)

    # --- lõi ---------------------------------------------------------------

    def _process(self, raw, where):
        try:
            self.counters["in"] += 1
            result = validate(raw, where)
            if not isinstance(result, Accepted):
                self._reject(where, result.reason)
                return
            fields = result.fields
            severity = self._policy.severity_of(fields["priority"])
            why = self._filter.verdict(fields, severity)
            if why is not None:                                  # 5.7: đúng một lý do
                self.counters[why] += 1
                return
            closed = self._aggregator.add(fields, severity, result.issues)
            self.counters["accepted"] += 1
            if result.issues:
                self.counters["partial"] += 1
            self._store_all(closed)
        except Exception as exc:                                 # 1.5
            self.counters["errors"] += 1
            sid = raw.get("sid") if isinstance(raw, dict) else None
            pid = raw.get("packet_id") if isinstance(raw, dict) else None
            self._say("alert error: sid=%s packet_id=%s: %s: %s"
                      % (_ascii(sid), _ascii(pid), type(exc).__name__, _ascii(str(exc))[1:-1]))

    def _reject(self, where, reason):
        self.counters["rejected"] += 1
        self._say("alert reject: %s: %s" % (where, reason))

    def _store_all(self, alerts):
        for alert in alerts:
            self.counters["created"] += 1
            try:                                                 # 7.5: lỗi ghi không dừng ai
                self._appender.append(alert)
            except Exception as exc:
                self.counters["write_errors"] += 1
                self._say("alert write error: %s: %s"
                          % (alert["alert_id"], getattr(exc, "strerror", None) or _ascii(str(exc))[1:-1]))
                continue
            self.counters["stored"] += 1
            try:                                                 # 9.1: in khi đã được lưu
                self._brief.write(brief_line(alert) + "\n")
                self._brief.flush()
            except Exception as exc:
                self._say("alert brief error: %s: %s: %s"
                          % (alert["alert_id"], type(exc).__name__, _ascii(str(exc))[1:-1]))

    def _say(self, message):
        try:
            self._err.write(message + "\n")
        except Exception:                                        # stderr hỏng cũng không được ném
            pass

    # --- kết thúc ----------------------------------------------------------

    def close(self):
        """Lưu alert còn mở TRƯỚC khi đóng kho (6.6), rồi đóng. Gọi lại là no-op."""
        if self._closed:
            return
        self._closed = True
        try:
            self._store_all(self._aggregator.flush_all())
        except Exception as exc:
            self.counters["errors"] += 1
            self._say("alert error: sid=- packet_id=-: %s: %s"
                      % (type(exc).__name__, _ascii(str(exc))[1:-1]))
        for target, owned in ((self._appender, True), (self._brief, self._owns_brief)):
            try:
                if owned:
                    target.close()
                else:
                    target.flush()
            except Exception:
                pass

    def line(self):
        """Dòng `alert_*` cuối lần chạy (mười bộ đếm, theo mẫu Report)."""
        return " ".join("%s=%d" % (name, self.counters[key]) for key, name in _NAMES)
