"""Generator: một lần khớp -> một Detection Event (design §Detection Event, ADR-37).

Hàm thuần: chỉ đọc event, flow context, rule và kết quả match, trả dict mới chỉ chứa
giá trị kiểu JSON. Không sửa event, không in, không ghi file (Requirement 14.3).
"""
from idps.detect.rule import render_bytes

SCHEMA_VERSION = 1          # bộ đếm riêng của Detection Event, không liên quan schema event (14.8)


def generate(event, flow_ctx, rule, result):
    """Dựng Detection Event. Khoá thiếu -> `None`; thứ tự khoá cố định theo design."""
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": event.get("timestamp"),          # của packet gây match, không phải giờ máy (14.11)
        "packet_id": event.get("packet_id"),          # nối về events.jsonl
        "sid": rule.sid,
        "rev": rule.rev,
        "msg": rule.msg,
        "priority": rule.priority,
        "classtype": rule.classtype,
        "src_ip": event.get("src_ip"),
        "src_port": event.get("src_port"),
        "dst_ip": event.get("dst_ip"),
        "dst_port": event.get("dst_port"),
        "protocol": event.get("transport_proto"),
        "application_protocol": event.get("app_proto"),
        "flow_id": None if flow_ctx is None else flow_ctx.get("flow_id"),     # 14.7
        "match": {
            "contents": [
                {"pattern": render_bytes(hit.pattern), "data": render_bytes(hit.data),
                 "offset": hit.offset, "end": hit.end, "nocase": hit.nocase}
                for hit in result.contents
            ],
            "options": [{"name": hit.name, "rule": hit.rule, "event": hit.event}
                        for hit in result.options],
        },
    }
