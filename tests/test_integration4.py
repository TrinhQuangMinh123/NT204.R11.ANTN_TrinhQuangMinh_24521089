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


# --- 4.3 --query-alerts -------------------------------------------------------

@pytest.fixture
def filled(tmp_path):
    """Kho 4 alert: sid/IP/giờ khác nhau, tạo bằng chính --alerts-from."""
    write_events(tmp_path / "q.jsonl", [
        event(1, sid=1000001, ts="2026-11-15T07:30:00Z", priority=1),
        event(2, sid=1000002, ts="2026-11-15T08:00:00Z", priority=3, src_ip="10.0.0.9"),
        event(3, sid=1000001, ts="2026-11-15T09:00:00Z", priority=1, dst_ip="10.0.0.7"),
        event(4, sid=1000001, ts="2026-11-15T09:30:00Z", priority=2),
    ])
    assert run_from(tmp_path, "q.jsonl").returncode == 0
    return tmp_path


def ids(result):
    return [json.loads(line)["alert_id"] for line in result.stdout.splitlines()]


def test_query_period_and_sid(filled):
    result = run(filled, "--query-alerts", "--from", "2026-11-15T08:00", "--to", "2026-11-15T09:00",
                 "--sid", "1000001")
    assert result.returncode == 0, result.stderr
    assert ids(result) == ["A000003"]                       # hai biên đóng, A000002 sai sid


def test_query_other_criteria(filled):
    assert ids(run(filled, "--query-alerts", "--severity", "CRITICAL")) == ["A000001", "A000003"]
    assert ids(run(filled, "--query-alerts", "--src-ip", "10.0.0.9")) == ["A000002"]
    assert ids(run(filled, "--query-alerts", "--dst-ip", "10.0.0.7")) == ["A000003"]


def test_query_no_match_is_empty_exit_0(filled):
    result = run(filled, "--query-alerts", "--from", "2030-01-01")
    assert result.returncode == 0 and result.stdout == ""


def test_query_without_criteria_equals_store(filled):
    result = run(filled, "--query-alerts", "--query-output", "out.jsonl")
    assert result.returncode == 0 and result.stdout == ""
    assert (filled / "out.jsonl").read_bytes() == (filled / "alerts.jsonl").read_bytes()
    assert run(filled, "--query-alerts").stdout.encode() == (filled / "alerts.jsonl").read_bytes()


@pytest.mark.parametrize("args, shown", [
    (("--from", "x"), "'x'"),
    (("--severity", "URGENT"), "'URGENT'"),
    (("--sid", "0"), "'0'"),
    (("--src-ip", "1.2.3"), "'1.2.3'"),
    (("--from", "2026-11-16", "--to", "2026-11-15"), "--from"),
])
def test_bad_query_flags_exit_2(filled, args, shown):
    result = run(filled, "--query-alerts", *args)
    assert result.returncode == 2 and args[0] in result.stderr and shown in result.stderr
    assert result.stdout == ""


def test_criteria_with_other_mode_exit_2(filled):
    result = run(filled, "--sid", "1", "--pcap", "x.pcap")
    assert result.returncode == 2 and "--sid" in result.stderr


def test_query_missing_store_is_empty_exit_0(tmp_path):
    result = run(tmp_path, "--query-alerts")
    assert result.returncode == 0 and result.stdout == ""


# --- 5.3 --report -------------------------------------------------------------

def report_files(work):
    return (work / "report.json").read_bytes(), (work / "report.txt").read_bytes()


def run_report(work, *extra):
    return run(work, "--report", "--report-json", "report.json", "--report-text", "report.txt",
               *extra)


def test_report_writes_one_line_json_and_matching_text(filled):
    result = run_report(filled)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "" and result.stderr == ""
    raw = (filled / "report.json").read_text()
    assert raw.endswith("\n") and raw.count("\n") == 1
    data = json.loads(raw)
    assert data["summary"] == {"total_alerts": 4, "total_events": 4}
    assert data["source"] == {"path": "alerts.jsonl", "skipped_records": 0}
    assert "Total alerts: 4 | Events: 4 |" in (filled / "report.txt").read_text()


def test_report_period_filters_by_first_seen(filled):
    result = run_report(filled, "--from", "2026-11-15T08:00", "--to", "2026-11-15T09:00")
    assert result.returncode == 0, result.stderr
    data = json.loads((filled / "report.json").read_text())
    assert data["summary"]["total_alerts"] == 2
    assert data["period"]["to"] == "2026-11-15T09:00:00.000000Z"


def test_report_twice_is_byte_identical_and_store_untouched(filled):
    store_before = (filled / "alerts.jsonl").read_bytes()
    assert run_report(filled).returncode == 0
    first = report_files(filled)
    assert run_report(filled).returncode == 0
    assert report_files(filled) == first
    assert (filled / "alerts.jsonl").read_bytes() == store_before


def test_report_text_defaults_to_stdout(filled):
    result = run(filled, "--report", "--report-json", "report.json")
    assert result.returncode == 0 and result.stdout.startswith("IDS SECURITY REPORT\n")
    assert run_report(filled).returncode == 0
    assert result.stdout.encode() == (filled / "report.txt").read_bytes()


def test_report_default_json_name(filled):
    assert run(filled, "--report").returncode == 0
    assert (filled / "report.json").exists()


def test_report_missing_store_warns_and_is_empty(tmp_path):
    result = run_report(tmp_path)
    assert result.returncode == 0
    assert result.stderr == "report warning: alert store not found: alerts.jsonl\n"
    data = json.loads((tmp_path / "report.json").read_text())
    assert data["summary"] == {"total_alerts": 0, "total_events": 0}
    assert (tmp_path / "report.txt").read_text().count("(none)") == 7
    assert not (tmp_path / "alerts.jsonl").exists()          # Report không tạo kho


def test_report_counts_skipped_records(filled):
    with open(filled / "alerts.jsonl", "ab") as f:
        f.write(b"not json\n")
    result = run_report(filled)
    assert result.returncode == 0
    assert "alerts.jsonl:5:" in result.stderr
    assert json.loads((filled / "report.json").read_text())["source"]["skipped_records"] == 1
    assert "(skipped records: 1)" in (filled / "report.txt").read_text()


def test_report_reads_store_from_alert_storage_path(filled):
    (filled / "alerts.jsonl").rename(filled / "other.jsonl")
    result = run_report(filled, "--set", "alert.storage_path=other.jsonl")
    assert result.returncode == 0, result.stderr
    assert json.loads((filled / "report.json").read_text())["summary"]["total_alerts"] == 4


def test_report_unwritable_output_exits_1(filled):
    result = run(filled, "--report", "--report-json", "no/such/dir/r.json")
    assert result.returncode == 1 and "no/such/dir/r.json" in result.stderr
    result = run(filled, "--report", "--report-text", "no/such/dir/r.txt")
    assert result.returncode == 1 and "no/such/dir/r.txt" in result.stderr


@pytest.mark.parametrize("args", [
    ("--severity", "HIGH"), ("--sid", "1000001"), ("--src-ip", "10.0.0.1"),
    ("--dst-ip", "10.0.0.2"), ("--query-output", "o.jsonl"), ("--from", "x"),
    ("--from", "2026-11-16", "--to", "2026-11-15"),
])
def test_report_bad_flags_exit_2(filled, args):
    result = run(filled, "--report", *args)
    assert result.returncode == 2 and args[0] in result.stderr
    assert not (filled / "report.json").exists()


def test_report_flags_without_report_exit_2(filled):
    result = run(filled, "--query-alerts", "--report-json", "r.json")
    assert result.returncode == 2 and "--report-json" in result.stderr
    assert run(filled, "--report", "--query-alerts").returncode == 2    # nhóm loại trừ
