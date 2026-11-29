"""Integration bài 3: engine nối vào main.py (Requirement 2.4, 13.5, 14.10, 15.2, 15.4, 16.3, 16.4).

PCAP dựng ngay trong test (lối test_cli.py) nên không phụ thuộc bằng chứng đã commit.
Chạy `main.py` bằng subprocess: exit code, stdout, stderr là một phần hợp đồng.
"""
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from idps.core.runner import Runner
from idps.core.sink import EventSink
from idps.decode.pipeline import process_frame
from idps.detect.engine import DetectionEngine
from idps.detect.repository import Repository
from idps.detect.parser import parse_rule
from idps.process.chain import ProcessingChain
from idps.process.config import Config
from idps.process.decoder import Decoder
from idps.process.flow import FlowTracker
from idps.process.preprocessor import Preprocessor
from idps.core.frame import RawFrame

ROOT = Path(__file__).resolve().parent.parent
MAIN = ROOT / "main.py"
ETH_C2S = bytes.fromhex("02420a14000a" "02420a0a000a" "0800")
ETH_S2C = bytes.fromhex("02420a0a000a" "02420a14000a" "0800")
CLIENT, SERVER = (10, 10, 0, 10), (10, 20, 0, 10)


def frame(eth, src, dst, sport, dport, seq, ack, flags, payload=b""):
    """Ethernet/IPv4/TCP (checksum 0, như test_cli.py)."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0,
                     bytes(src), bytes(dst))
    return eth + ip + tcp


def conversation():
    """Bắt tay ba bước, một GET, trả lời, rồi một packet cụt giữa chừng IPv4."""
    c = lambda *a, **k: frame(ETH_C2S, CLIENT, SERVER, 40000, 80, *a, **k)
    s = lambda *a, **k: frame(ETH_S2C, SERVER, CLIENT, 80, 40000, *a, **k)
    return [c(100, 0, 0x02), s(500, 101, 0x12), c(101, 501, 0x10),
            c(101, 501, 0x18, b"GET /../etc/passwd HTTP/1.1\r\n\r\n"),
            s(501, 130, 0x18, b"HTTP/1.1 200 OK\r\n\r\n"),
            ETH_C2S + b"\x45\x00\x00"]


def write_pcap(path, frames):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, data in enumerate(frames, start=1):
        out += struct.pack("<IIII", 1790486520 + i, i, len(data), len(data)) + data
    path.write_bytes(bytes(out))
    return path


@pytest.fixture
def work(tmp_path):
    write_pcap(tmp_path / "in.pcap", conversation())
    return tmp_path


def run(work, *args):
    """Chạy main.py trong thư mục tạm (không để rác ở gốc repo)."""
    return subprocess.run([sys.executable, str(MAIN), *[str(a) for a in args]], cwd=str(work),
                          env=dict(os.environ, PYTHONPATH=str(ROOT)), capture_output=True, text=True)


def run_pcap(work, rules=None, tag="a", *extra):
    """Một lần chạy PCAP; `rules` = nội dung file rule (None = không cấu hình rule)."""
    args = ["--pcap", "in.pcap", "-o", f"{tag}-events.jsonl", "--flow-output", f"{tag}-flows.jsonl"]
    if rules is not None:
        (work / "t.rules").write_text(rules)
        args += ["--set", "rules.files=t.rules", "--detection-output", f"{tag}-det.jsonl",
                 "--rule-report", f"{tag}-report.jsonl"]
    return run(work, *args, *extra)


RULE_GET = 'alert tcp any any -> any 80 (msg:"trav"; content:"../"; sid:1000001;)\n'


def has_config_line(stdout):
    """Dòng `config=` của bài 2 (khác `rules_config=`)."""
    return any(line.startswith("config=") for line in stdout.splitlines())


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_without_rules_no_detection_file_and_no_rule_lines(work):
    result = run_pcap(work)
    assert result.returncode == 0, result.stderr
    assert not (work / "detections.jsonl").exists()
    assert "rules_" not in result.stdout and "detect_" not in result.stdout
    assert [ln.split("=")[0] for ln in result.stdout.splitlines()][0] == "config"


def test_engine_detects_and_prints_counts(work):
    result = run_pcap(work, RULE_GET)
    assert result.returncode == 0, result.stderr
    found = lines(work / "a-det.jsonl")
    assert [d["sid"] for d in found] == [1000001] and found[0]["packet_id"] == 4
    assert found[0]["match"]["contents"][0]["data"] == "../"
    out = result.stdout.splitlines()
    assert out[0].startswith("rules_config=") and out[1].startswith("rules_valid=1 ")
    assert out[-1].startswith("detect_events=6 ") and "matches=1 " in out[-1]


def test_property_19_two_runs_are_byte_identical(work):
    first, second = run_pcap(work, RULE_GET, "a"), run_pcap(work, RULE_GET, "b")
    assert first.stdout == second.stdout and first.stderr == second.stderr
    assert (work / "a-det.jsonl").read_bytes() == (work / "b-det.jsonl").read_bytes()
    assert (work / "a-report.jsonl").read_bytes() == (work / "b-report.jsonl").read_bytes()
    assert (work / "a-det.jsonl").stat().st_size > 0


def test_property_20_events_and_flows_same_with_and_without_engine(work):
    run_pcap(work, None, "off")
    run_pcap(work, RULE_GET + "alert ip any any -> any any (msg:\"all\"; sid:1000002;)\n", "on")
    assert (work / "off-events.jsonl").read_bytes() == (work / "on-events.jsonl").read_bytes()
    assert (work / "off-flows.jsonl").read_bytes() == (work / "on-flows.jsonl").read_bytes()


def test_property_23_signature_comes_from_the_rule_file(work):
    run_pcap(work, RULE_GET, "a")
    run_pcap(work, RULE_GET.replace("../", "ZZZ-not-in-pcap"), "b")
    assert len(lines(work / "a-det.jsonl")) == 1
    assert (work / "b-det.jsonl").exists() and lines(work / "b-det.jsonl") == []


def test_bad_config_exits_1_before_first_packet(work):
    result = run_pcap(work, None, "a", "--set", "rules.disabled_sids=abc")
    assert result.returncode == 1 and "rules.disabled_sids" in result.stderr
    assert not has_config_line(result.stdout) and not (work / "a-events.jsonl").exists()


def test_unwritable_detection_output_exits_1_before_first_packet(work):
    result = run_pcap(work, RULE_GET, "a", "--detection-output", "nodir/d.jsonl")
    assert result.returncode == 1 and "cannot open output" in result.stderr
    assert not has_config_line(result.stdout)


def test_check_rules_with_bad_rule_exits_0_and_reads_no_packet(work):
    (work / "bad.rules").write_text(RULE_GET + "alert tcp any any -> any 80 (pcre:\"/x/\"; sid:2;)\nnot a rule\n")
    result = run(work, "--check-rules", "--set", "rules.files=bad.rules", "--rule-report", "r.jsonl")
    assert result.returncode == 0, result.stderr
    assert result.stderr.count("rule warning: ") == 2
    assert "rules_valid=1 rules_invalid=1 rules_unsupported=1" in result.stdout
    assert "processed=" not in result.stdout and not has_config_line(result.stdout)
    assert [r["status"] for r in lines(work / "r.jsonl")] == ["valid", "unsupported", "invalid"]


def test_missing_rule_file_warns_and_still_runs(work):
    result = run_pcap(work, RULE_GET, "a", "--set", "rules.files=none.rules")
    assert result.returncode == 0 and "cannot read none.rules" in result.stderr
    assert "0 valid rules" in result.stderr and "processed=6" in result.stdout
    assert lines(work / "a-det.jsonl") == []


# ---- ADR-28, Requirement 15.4: event `invalid` vẫn tới engine (Runner thật, chain thật)

class Collect(EventSink):
    def __init__(self):
        self.items = []

    def handle(self, item):
        self.items.append(item)


def test_invalid_event_reaches_engine_through_real_runner():
    config = Config.load()
    tracker = FlowTracker(config)
    chain = ProcessingChain([Decoder(config), Preprocessor(config), tracker])
    rule = parse_rule("alert ip any any -> any any (msg:\"all\"; sid:1;)", "t.rules", 1).rule
    found, seen = Collect(), Collect()
    engine = DetectionEngine(Repository([rule]), [found], tracker.flow_context, lambda m: None)

    def decode(raw, packet_id):
        event = process_frame(raw, packet_id)
        event["dst_port"] = 70000                  # ngoài 0..65535 -> Preprocessor đánh invalid (G.4)
        return event

    class Source:
        def frames(self):
            yield RawFrame(frame(ETH_C2S, CLIENT, SERVER, 40000, 80, 1, 0, 0x02), 1790486521, 0, 54, 1, "pcap")

    class Spy(EventSink):                          # đứng chỗ JsonlWriter: thấy event sau chain
        def handle(self, event):
            seen.items.append(event["preprocess"]["status"])

    Runner(Source(), [chain, Spy(), engine], decode).run()
    assert seen.items == ["invalid"]
    assert [d["sid"] for d in found.items] == [1] and found.items[0]["flow_id"] is None
