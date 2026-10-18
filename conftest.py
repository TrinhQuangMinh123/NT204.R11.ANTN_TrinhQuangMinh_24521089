"""Cấu hình chung cho pytest.

Đặt ở gốc repo vì hai lý do:
  1. pytest thêm thư mục chứa conftest.py vào sys.path, nhờ vậy `pytest` trần
     cũng import được package `idps` chứ không chỉ `python -m pytest` (lệnh
     -m tự thêm thư mục làm việc vào sys.path, nên trước đó chỉ nó chạy được).
  2. Chỗ đặt fixture dùng chung, để test module này không phải import test
     module kia.
"""
import pytest

# Chép tay từ design §5.4 (bài 1) + §5.2 (bài 2) — CỐ TÌNH không import từ
# idps.core.event, để test còn phát hiện được khi ai đó đổi thứ tự hay thêm/bớt
# khoá trong mã nguồn. Ba khoá cuối là schema v2 của bài 2 (ADR-19).
EVENT_KEYS = (
    "schema_version", "packet_id", "timestamp", "source", "cap_len", "wire_len",
    "linktype", "link_proto", "network_proto", "src_ip", "dst_ip",
    "transport_proto", "src_port", "dst_port", "app_proto", "detect_method",
    "status", "errors", "ethernet", "ipv4", "tcp", "udp", "app",
    "decode", "preprocess", "flow",
)


@pytest.fixture
def event_keys():
    """Tập khoá cấp cao bắt buộc của mọi event, đúng thứ tự (I-2)."""
    return EVENT_KEYS


# Chép tay từ design §5.3 (flow record) — cùng lý do như EVENT_KEYS: test phải
# phát hiện được khi ai đó thêm/bớt/đổi thứ tự khoá trong `Flow.to_record`.
# `schema_version` của flow record là bộ đếm RIÊNG, bắt đầu từ 1 (REQ-35.3).
FLOW_KEYS = (
    "schema_version", "flow_id", "protocol", "application_protocol",
    "endpoint_a", "endpoint_b", "start_time", "last_seen", "close_time",
    "start_time_usec", "last_seen_usec", "duration_usec",
    "packet_count", "byte_count",
    "forward_packet_count", "forward_byte_count",
    "backward_packet_count", "backward_byte_count", "payload_byte_count",
    "syn_count", "ack_count", "fin_count", "rst_count",
    "state", "midstream", "close_reason", "mails", "reasons",
)


@pytest.fixture
def flow_keys():
    """Tập khoá bắt buộc của mọi flow record, đúng thứ tự (I-13)."""
    return FLOW_KEYS
