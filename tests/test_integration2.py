"""T8.1 — integration bài 2: NFR-10, NFR-11, NFR-12, NFR-16, I-21, I-22, REQ-39.

Khác `test_integration.py` của bài 1 ở hai chỗ: mỗi lần chạy sinh ra HAI tệp
(event + flow record) nên mọi tính chất phải đo trên cả hai, và các ca hỏng
không còn là "packet hỏng" mà là "event hỏng đi qua ba stage".

Mọi PCAP dùng ở đây đã commit trong repo (`tests/data/`, `TEST/`), nên bộ test
chạy được dù lab Docker có bật hay không.
"""
import copy
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from idps.core.sink import EventSink
from idps.process.config import Config
from idps.process.flow import FlowTracker

ROOT = Path(__file__).resolve().parent.parent
MAIN = ROOT / "main.py"
LAB_PCAP = Path(__file__).resolve().parent / "data" / "lab_mixed.pcap"
BAI1 = ROOT / "TEST" / "Bai-tap-01"
BAI2 = ROOT / "TEST" / "Bai-tap-02"

# Ba khoá schema v2 mà bài 2 thêm vào event (ADR-19, REQ-39.3).
NEW_EVENT_KEYS = ("decode", "preprocess", "flow")

# Lỗi của bốn tầng này = ngoại lệ BẤT NGỜ của một stage (ProcessingChain._note,
# pipeline "internal"). Lỗi dữ liệu dự kiến mang tên tầng parse (`ipv4`, `tcp`,
# `http`…) và vẫn được phép xuất hiện trên bộ dữ liệu hỏng — NFR-10 chỉ đòi bốn
# tên dưới đây bằng 0.
STAGE_LAYERS = {"decoder", "preprocessor", "flow", "internal"}

_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}


def count_records(path):
    """Đếm bản ghi PCAP bằng cách tự đi trong file, không dùng PcapSource.

    Giống lý do ở bài 1: đếm bằng chính module đang kiểm thì test chỉ nói "code
    đồng ý với chính nó".
    """
    raw = path.read_bytes()
    endian = _MAGICS[raw[:4]]
    offset, count = 24, 0
    while offset + 16 <= len(raw):
        incl_len = struct.unpack_from(endian + "I", raw, offset + 8)[0]
        offset += 16 + incl_len
        count += 1
    return count


def run_pcap(pcap, out, flows, *extra):
    """Một lần chạy chế độ PCAP, ghi cả hai tệp vào thư mục của test."""
    result = subprocess.run(
        [sys.executable, str(MAIN), "--pcap", str(pcap),
         "-o", str(out), "--flow-output", str(flows), *extra],
        cwd=str(out.parent), env=dict(os.environ, PYTHONPATH=str(ROOT)),
        capture_output=True, text=True,
    )
    return result


def jsonl(path):
    """Đọc một tệp JSON Lines. encoding="ascii": NFR-12 đòi output chỉ ASCII,
    nên đọc bằng ascii là một phép kiểm luôn, không chỉ là cách đọc."""
    text = path.read_text(encoding="ascii")
    return [json.loads(line) for line in text.splitlines()]


def assert_json_lines_safe(path):
    """I-22: một record đúng MỘT dòng, và dòng đó không mang ký tự điều khiển thô.

    Đây là phát biểu của design §8.3 chứ không phải "giá trị không chứa `\n`":
    một thân thư giải mã ra thì *có* dấu xuống dòng thật trong giá trị, và nó
    được phép có. Điều phải đúng là `json.dumps(ensure_ascii=True)` escape nó
    thành hai ký tự (gạch chéo ngược rồi `n`), nên `%0A{"packet_id":999}` vẫn
    nằm trong một chuỗi của một dòng, không tách được dòng JSON ra làm hai.

    Đo bằng hai phép độc lập: số ký tự xuống dòng trong tệp = số record (không
    record nào góp thêm một dòng), và mọi byte của mỗi dòng là ASCII in được.
    """
    text = path.read_text(encoding="ascii")
    lines = text.splitlines()
    records = [json.loads(line) for line in lines]
    assert text.count("\n") == len(records)
    for line in lines:
        assert all("\x20" <= ch <= "\x7e" for ch in line)
    return records


def strings_in(value):
    """Mọi giá trị chuỗi nằm trong một cấu trúc JSON, kể cả khoá của object."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)


class CollectingSink(EventSink):
    """Nhận flow record thay cho JsonlWriter, để test so trong bộ nhớ (ADR-25)."""

    def __init__(self):
        self.records = []
        self.closed = 0

    def handle(self, record):
        self.records.append(record)

    def close(self):
        self.closed += 1


@pytest.fixture
def run(tmp_path):
    """Chạy một PCAP, khẳng định exit 0, trả về (events, flow_records, stdout)."""
    def go(pcap, *extra):
        out, flows = tmp_path / "events.jsonl", tmp_path / "flows.jsonl"
        result = run_pcap(pcap, out, flows, *extra)
        assert result.returncode == 0, result.stderr
        return jsonl(out), jsonl(flows), result.stdout
    return go


# --- I-21 / NFR-11: tái lập tới từng byte, cả hai tệp ----------------------

def test_deterministic(tmp_path):
    """Hai lần chạy trên cùng input → hai tệp event VÀ hai tệp flow trùng byte.

    Tệp flow là phép kiểm nặng hơn tệp event: nó phụ thuộc thứ tự flow được
    tạo, thứ tự quét hết hạn và `close_time` — ba chỗ dễ lọt bất định nhất (R15).
    """
    first = (tmp_path / "e1.jsonl", tmp_path / "f1.jsonl")
    second = (tmp_path / "e2.jsonl", tmp_path / "f2.jsonl")
    for out, flows in (first, second):
        assert run_pcap(LAB_PCAP, out, flows).returncode == 0

    assert first[0].read_bytes() == second[0].read_bytes()
    assert first[1].read_bytes() == second[1].read_bytes()
    assert first[1].read_bytes() != b""          # có flow thật, không phải trùng vì rỗng


# --- I-22 / NFR-12: mọi dòng của cả hai tệp là JSON an toàn ---------------

@pytest.mark.parametrize("name", ["events.jsonl", "flows.jsonl"])
def test_json_safe(tmp_path, name):
    """Cả hai tệp của một lần chạy đều là JSON Lines an toàn (I-22, NFR-12)."""
    out, flows = tmp_path / "events.jsonl", tmp_path / "flows.jsonl"
    assert run_pcap(LAB_PCAP, out, flows).returncode == 0
    assert assert_json_lines_safe(tmp_path / name)


def test_decoded_newline_stays_inside_one_line(tmp_path):
    """Phép kiểm trên KHÔNG rỗng: có giá trị đã decode chứa dấu xuống dòng thật.

    Nếu một ngày nào đó không event nào còn giá trị như vậy thì test này đỏ, và
    `test_json_safe` mất ý nghĩa mà không ai biết — nên nó được đo riêng.
    """
    out, flows = tmp_path / "events.jsonl", tmp_path / "flows.jsonl"
    assert run_pcap(LAB_PCAP, out, flows).returncode == 0
    events = assert_json_lines_safe(out)
    with_newline = [text for event in events for text in strings_in(event) if "\n" in text]
    assert with_newline, "không còn giá trị đã decode nào chứa \\n"


def test_json_safe_on_hostile_bytes(tmp_path):
    """Cùng phép kiểm trên PCAP có byte không hợp lệ UTF-8 (T04) — ca thật của R16."""
    out, flows = tmp_path / "events.jsonl", tmp_path / "flows.jsonl"
    assert run_pcap(BAI2 / "T04_invalid-bytes" / "input.pcap", out, flows).returncode == 0
    assert assert_json_lines_safe(out)
    assert_json_lines_safe(flows)


# --- I-13: tệp flow chứa flow record, không chứa event --------------------

def test_flow_file_schema(run, flow_keys, event_keys):
    """Mọi dòng flow có ĐÚNG tập khoá §5.3, đúng thứ tự, và không phải event.

    Đây là chỗ nối dây ở `main.py` dễ sai nhất: flow sink lọt vào danh sách
    `sinks` của Runner thì `flows.jsonl` sẽ chứa event (ADR-25).
    """
    events, flows, _ = run(LAB_PCAP)
    assert flows
    only_event = set(event_keys) - set(flow_keys)
    for record in flows:
        assert tuple(record) == tuple(flow_keys)
        assert not (set(record) & only_event)
        assert record["schema_version"] == 1          # bộ đếm riêng (REQ-35.3)
        json.loads(json.dumps(record))                # chỉ chứa kiểu JSON (C-18)
    for event in events:
        assert "close_reason" not in event            # và ngược lại: event không mang khoá flow


# --- NFR-10: dữ liệu hỏng không sinh lỗi của bốn tầng ---------------------

BROKEN_PCAPS = [
    BAI2 / "T04_invalid-bytes" / "input.pcap",
    BAI2 / "T06_missing-field" / "input.pcap",
    BAI2 / "T14_malformed-event" / "input.pcap",
    BAI1 / "TC-11_unknown-protocol" / "input.pcap",
    BAI1 / "TC-12_malformed-packet" / "input.pcap",
]


@pytest.mark.parametrize("pcap", BROKEN_PCAPS, ids=lambda p: p.parent.name)
def test_broken_input_never_raises_in_a_stage(pcap, tmp_path):
    """exit 0 · số dòng event = số packet · 0 lỗi decoder/preprocessor/flow/internal."""
    out, flows = tmp_path / "events.jsonl", tmp_path / "flows.jsonl"
    result = run_pcap(pcap, out, flows)
    assert result.returncode == 0, result.stderr

    events = jsonl(out)
    assert len(events) == count_records(pcap)

    stage_errors = [error for event in events for error in event["errors"]
                    if error["layer"] in STAGE_LAYERS]
    assert stage_errors == []

    # Dòng thống kê thứ hai phải nói cùng một điều (REQ-37.5) — hai nguồn số
    # độc lập: một đếm trong tệp, một do ProcessingChain tự đếm.
    stats = dict(part.split("=", 1) for part in result.stdout.split()
                 if "=" in part and not part.startswith("config="))
    assert stats["decode_errors"] == "0"
    assert stats["preprocess_errors"] == "0"
    assert stats["flow_errors"] == "0"


# --- NFR-16: tracker chỉ cần event dạng dict, không cần parser ------------

def test_flow_records_match_events_fed_by_hand(run):
    """Nạp lại event đã ghi ra tệp vào một FlowTracker mới → CÙNG flow record.

    Chứng minh `idps/process/` không phụ thuộc object của thư viện bắt gói: đầu
    vào của tracker là dict đã chuẩn hoá, và một dict đọc từ JSON Lines là đầu
    vào hợp lệ y như dict do parser dựng (design §5.2, I-20).

    `close_time` được so luôn chứ không bỏ: nó lấy từ đồng hồ packet
    (REQ-33.2), nên hai đường đi phải cho cùng giá trị — bỏ nó đi thì mất đúng
    phép kiểm ấy.
    """
    events, flows, _ = run(LAB_PCAP)
    sink = CollectingSink()
    tracker = FlowTracker(Config.load(), [sink])
    for event in copy.deepcopy(events):
        tracker.process(event)
    tracker.close()

    assert sink.records == flows
    assert sink.closed == 1


# --- REQ-39: bài 1 không đổi hành vi, chỉ lên schema v2 -------------------

def task1_cases():
    """(PCAP, tệp output đã commit) của mọi ca bài 1: input<x>.pcap ↔ output<x>.jsonl."""
    for pcap in sorted(BAI1.glob("TC-*/input*.pcap")):
        suffix = pcap.name[len("input"):-len(".pcap")]
        yield pcap, pcap.parent / f"output{suffix}.jsonl"


@pytest.mark.parametrize("pcap,committed", list(task1_cases()),
                         ids=lambda p: p.parent.name + "/" + p.name)
def test_task1_evidence_keeps_every_value(pcap, committed, tmp_path):
    """Chạy lại PCAP bài 1 → mọi khoá dùng chung giữ NGUYÊN giá trị, v2 thêm ba khoá.

    So với tệp đã commit chứ không với một bản dựng lại trong test: tệp đó là
    bằng chứng đã nộp của bài 1. Phép so bỏ qua `schema_version` (1 → 2, REQ-39.3)
    và chấp nhận ba khoá mới — mọi khoá còn lại lệch một giá trị là bài 2 đã
    làm đổi hành vi bài 1, tức REQ-39.1/39.2 vỡ.
    """
    out, flows = tmp_path / "events.jsonl", tmp_path / "flows.jsonl"
    result = run_pcap(pcap, out, flows)

    # Mã thoát không đổi. Chỉ TC-11/TC-12 ghi `exit=` vào run.log (bài 1 thêm
    # dòng đó từ T10.2, các ca trước không có) — nên so với run.log khi nó có,
    # còn lại dựa vào tính chất chung của bài 1: PCAP đọc được thì exit 0.
    recorded = [line for line in (pcap.parent / "run.log").read_text().splitlines()
                if line.startswith("exit=")]
    assert set(recorded) <= {"exit=0"}
    assert result.returncode == 0, result.stderr

    fresh, old = jsonl(out), jsonl(committed)
    assert len(fresh) == len(old) == count_records(pcap)
    for new_event, old_event in zip(fresh, old):
        assert new_event["schema_version"] == 2
        for key in NEW_EVENT_KEYS:
            assert key in new_event
        shared = set(old_event) & set(new_event) - {"schema_version"}
        for key in sorted(shared):
            assert new_event[key] == old_event[key], f"{key} đổi giá trị"
