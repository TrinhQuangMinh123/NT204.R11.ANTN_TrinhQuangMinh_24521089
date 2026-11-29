"""Evaluation Engine: mỗi event -> candidate -> match -> Detection Event (design §Evaluation Engine).

Là một EventSink đứng SAU bộ ghi events (ADR-28): nhận mọi event Runner phát, kể cả event
Preprocessor đã đánh `invalid` (Requirement 15.4) vì chuỗi Stage chặn event ở bên trong
`ProcessingChain`, không chặn Runner. Chỉ đọc event; `handle` không bao giờ ném vì Runner
không bắt lỗi của sink.
"""
from idps.core.sink import EventSink
from idps.detect.detection import generate
from idps.detect.matcher import match
from idps.detect.view import make_view


class DetectionEngine(EventSink):
    def __init__(self, repository, detection_sinks, flow_context, err):
        self._repository = repository
        self._sinks = list(detection_sinks)
        self._flow_context = flow_context       # event -> dict | None, do main.py tiêm
        self._err = err                         # err(chuỗi): ghi một dòng lỗi ra stderr
        # `header_rejects`, `content_checks` do matcher tăng trong cùng dict này.
        self.counters = {"events": 0, "skipped": 0, "candidates": 0, "header_rejects": 0,
                         "content_checks": 0, "matches": 0, "errors": 0}

    def handle(self, event):
        try:
            self._evaluate(event)
        except Exception as exc:  # noqa: BLE001 - lưới cuối: lỗi của engine không được sập cả lần chạy
            self.counters["errors"] += 1
            self._err(f"detect error: packet_id={_packet_id(event)}: {type(exc).__name__}: {exc}")

    def _evaluate(self, event):
        try:
            flow_ctx = self._flow_context(event)
        except Exception:  # noqa: BLE001 - không lấy được flow context = không có (8.5)
            flow_ctx = None
        view = make_view(event, flow_ctx)
        if view is None:                        # schema lạ: bỏ qua, có đếm (15.3)
            self.counters["skipped"] += 1
            return
        self.counters["events"] += 1
        for rule in self._repository.candidates(view):
            self.counters["candidates"] += 1
            try:
                result = match(rule, view, self.counters)
                if result is None:
                    continue
                detection = generate(event, flow_ctx, rule, result)
            except Exception as exc:  # noqa: BLE001 - lỗi một rule không cản rule khác (13.4)
                self.counters["errors"] += 1
                self._err(f"detect error: sid={rule.sid} packet_id={_packet_id(event)}: "
                          f"{type(exc).__name__}: {exc}")
                continue
            self.counters["matches"] += 1
            for sink in self._sinks:
                sink.handle(detection)

    def close(self):
        """Đóng từng detection sink trong `try` riêng để sink sau vẫn được đóng."""
        for sink in self._sinks:
            try:
                sink.close()
            except Exception:  # noqa: BLE001
                pass

    def line(self):
        """Dòng thống kê `khoá=giá trị` in sau khi mọi sink đã đóng (Requirement 13.3)."""
        c = self.counters
        return (f"detect_events={c['events']} detect_skipped={c['skipped']} "
                f"candidates={c['candidates']} header_rejects={c['header_rejects']} "
                f"content_checks={c['content_checks']} matches={c['matches']} "
                f"detect_errors={c['errors']}")


def _packet_id(event):
    return event.get("packet_id") if isinstance(event, dict) else None
