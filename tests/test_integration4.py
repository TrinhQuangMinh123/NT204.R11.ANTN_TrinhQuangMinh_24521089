"""Integration bài 4: Alert nối vào main.py (Requirement 1.x, 2.5, 7.4, 9.2, 9.5, 13.3).

Lối test_integration3.py: chạy `main.py` bằng subprocess trong thư mục tạm; exit code,
stdout, stderr là một phần hợp đồng.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAIN = ROOT / "main.py"


def event(pid, sid=1000001, ts="2026-11-15T08:00:00Z", **over):
    e = {"schema_version": 1, "timestamp": ts, "packet_id": pid, "sid": sid, "rev": 1,
         "msg": "m", "priority": 1, "classtype": "c", "src_ip": "10.0.0.1", "src_port": 4000,
         "dst_ip": "10.0.0.2", "dst_port": 80, "protocol": "tcp", "application_protocol": "http",
         "flow_id": 1, "match": {}}
    e.update(over)
    return e


def write_events(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return path


@pytest.fixture
def work(tmp_path):
    write_events(tmp_path / "det.jsonl", [event(1), event(2, sid=1000002, priority=3)])
    return tmp_path


def run(work, *args):
    return subprocess.run([sys.executable, str(MAIN), *[str(a) for a in args]], cwd=str(work),
                          env=dict(os.environ, PYTHONPATH=str(ROOT)), capture_output=True, text=True)


def run_from(work, source="det.jsonl", *extra):
    return run(work, "--alerts-from", source, *extra)


def store(work, name="alerts.jsonl"):
    return [json.loads(line) for line in (work / name).read_text().splitlines()]


# --- 4.1 --alerts-from ------------------------------------------------------

def test_alerts_from_two_events(work):
    result = run_from(work)
    assert result.returncode == 0, result.stderr
    out = result.stdout.splitlines()
    assert out[0].startswith("alert_config=")
    assert sum(1 for ln in out if ln.startswith("[A00000")) == 2
    assert "alert_in=2 " in out[-1]
    assert [a["alert_id"] for a in store(work)] == ["A000001", "A000002"]
    assert not any(ln.startswith(("rules_", "config=")) for ln in out)


def test_alerts_from_rerun_on_empty_store_is_byte_identical(work):
    first = run_from(work)
    first_store = (work / "alerts.jsonl").read_bytes()
    (work / "alerts.jsonl").unlink()
    second = run_from(work)
    assert first.stdout == second.stdout and first.stderr == second.stderr
    assert (work / "alerts.jsonl").read_bytes() == first_store


def test_brief_path_receives_lines_not_stdout(work):
    result = run_from(work, "det.jsonl", "--set", "alert.brief_path=brief.txt")
    assert result.returncode == 0, result.stderr
    assert "[A" not in result.stdout
    assert len((work / "brief.txt").read_text().splitlines()) == 2


def test_missing_input_file_exits_1(work):
    result = run_from(work, "nope.jsonl")
    assert result.returncode == 1 and "nope.jsonl" in result.stderr
    assert "[A" not in result.stdout


def test_unwritable_store_exits_1(work):
    result = run_from(work, "det.jsonl", "--set", "alert.storage_path=nodir/a.jsonl")
    assert result.returncode == 1 and "nodir/a.jsonl" in result.stderr
    assert "[A" not in result.stdout


def test_unwritable_brief_path_exits_1(work):
    result = run_from(work, "det.jsonl", "--set", "alert.brief_path=nodir/b.txt")
    assert result.returncode == 1 and "nodir/b.txt" in result.stderr
    assert "[A" not in result.stdout
    assert not (work / "nodir").exists()


def test_all_lines_invalid_still_exits_0(work):
    (work / "bad.jsonl").write_bytes(b"garbage\n[1,2]\n\xff\xfe\n")
    result = run_from(work, "bad.jsonl")
    assert result.returncode == 0, result.stderr
    assert "alert_in=3 alert_rejected=3 " in result.stdout
    assert result.stderr.count("alert reject: line=") == 3


def test_rules_files_is_ignored_in_alerts_from(work):
    (work / "t.rules").write_text('alert tcp any any -> any 80 (msg:"x"; sid:1000001;)\n')
    result = run_from(work, "det.jsonl", "--set", "rules.files=t.rules")
    assert result.returncode == 0, result.stderr
    assert "rules_config=" not in result.stdout and "rules_valid=" not in result.stdout


def test_alerts_from_runs_with_alert_disabled(work):
    result = run_from(work, "det.jsonl", "--set", "alert.enabled=false")
    assert result.returncode == 0 and "alert_accepted=2" in result.stdout


# --- 4.2 chế độ packet --------------------------------------------------------

BT3 = ROOT / "TEST" / "BT3" / "TC-14_detection-event"


@pytest.fixture
def pcap(tmp_path):
    out = tmp_path / "pcap"
    subprocess.run([sys.executable, str(ROOT / "tests" / "tools" / "make_bt3_pcaps.py"),
                    "--out-dir", str(out), "TC-14"], check=True, capture_output=True)
    found = list(out.rglob("input.pcap"))
    assert len(found) == 1
    return found[0]


def run_packet(work, pcap, tag, *extra):
    return run(work, "--pcap", pcap, "-o", f"{tag}-ev.jsonl", "--flow-output", f"{tag}-fl.jsonl",
               "--detection-output", f"{tag}-det.jsonl", "--set", f"rules.files={BT3 / 'local.rules'}",
               "--set", f"alert.storage_path={tag}-alerts.jsonl", *extra)


def test_alert_on_off_leaves_other_outputs_identical(work, pcap):
    off = run_packet(work, pcap, "off")
    on = run_packet(work, pcap, "on", "--set", "alert.enabled=true")
    assert off.returncode == 0 and on.returncode == 0, on.stderr
    for name in ("ev", "fl", "det"):
        assert (work / f"off-{name}.jsonl").read_bytes() == (work / f"on-{name}.jsonl").read_bytes()
    assert not (work / "off-alerts.jsonl").exists()
    assert len(store(work, "on-alerts.jsonl")) == 2


def test_packet_store_equals_alerts_from_store(work, pcap):
    run_packet(work, pcap, "on", "--set", "alert.enabled=true")
    offline = run_from(work, work / "on-det.jsonl", "--set", "alert.storage_path=off-alerts.jsonl")
    assert offline.returncode == 0, offline.stderr
    assert (work / "on-alerts.jsonl").read_bytes() == (work / "off-alerts.jsonl").read_bytes()


def test_alert_config_line_order(work, pcap):
    out = run_packet(work, pcap, "on", "--set", "alert.enabled=true").stdout.splitlines()
    heads = [ln.split("=")[0] for ln in out]
    assert heads.index("rules_valid") < heads.index("alert_config") < heads.index("config")
    assert out[-1].startswith("alert_in=2 ")
    assert out[-2].startswith("detect_events=")


def test_enabled_without_rules_warns_and_runs_as_task3(work, pcap):
    result = run(work, "--pcap", pcap, "-o", "ev.jsonl", "--flow-output", "fl.jsonl",
                 "--set", "alert.enabled=true")
    assert result.returncode == 0, result.stderr
    assert "alert warning: alert enabled but no rules" in result.stderr
    assert "alert_" not in result.stdout and not (work / "alerts.jsonl").exists()


def test_disabled_stdout_has_no_alert_lines(work, pcap):
    result = run_packet(work, pcap, "off")
    assert "alert_" not in result.stdout and "[A" not in result.stdout


def test_unwritable_store_in_packet_mode_exits_1_before_processing(work, pcap):
    result = run_packet(work, pcap, "on", "--set", "alert.enabled=true",
                        "--set", "alert.storage_path=nodir/a.jsonl")
    assert result.returncode == 1 and "nodir/a.jsonl" in result.stderr
    assert "processed=" not in result.stdout
