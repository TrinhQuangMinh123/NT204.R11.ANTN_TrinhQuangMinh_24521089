#!/usr/bin/env python3
"""Sinh `ket-qua.txt` cho từng test case trong `TEST/` — bản ghi kết quả đọc được ngay.

**Vì sao cần thêm một tệp nữa khi đã có `output.jsonl`.** `output.jsonl` là
định dạng cho máy đọc: một dòng dài hàng nghìn ký tự cho mỗi event. Người chấm
mở thư mục test case ra thì cần thấy *lệnh đã chạy*, *chương trình in ra gì*, và
*event ra sao* mà không phải cài Docker hay tự `json.tool` từng dòng.
`ket-qua.txt` ghép đúng ba thứ đó vào một tệp văn bản.

**Vì sao script chỉ ĐỌC, không chạy lại pipeline.** Nếu nó tự chạy `main.py` thì
nó cần Scapy + Docker, và một lần chạy script là một lần ghi đè bằng chứng đã
commit — hỏng là mất, mà mất thì không biết mất lúc nào. Ở đây nguồn dữ liệu duy
nhất là các tệp đã có trong thư mục test case, nên chạy script bao nhiêu lần
cũng không đổi bằng chứng. Việc chạy lại pipeline vẫn là lệnh trong README của
từng test case (mục "Lệnh tái hiện"), làm trước, rồi mới sinh lại tệp này.

**Vì sao tệp không chứa ngày, PID, id container, thời gian chạy.** Điều kiện của
bằng chứng là chạy lại ra **y hệt**. Mọi giá trị đổi theo lần chạy đều phải nằm
ngoài tệp — đây cũng là lý do `run.log` của các test case đã lọc bỏ dòng
`Container … Creating` của Docker Compose. Nhờ vậy `--check` so được từng byte:
lệch một ký tự là có thứ thật sự đã đổi.

**Vì sao in JSON nhiều dòng thay vì dán nguyên dòng gốc.** Dán nguyên thì tệp
`.txt` chỉ là bản sao của `.jsonl`, không đọc được hơn. In `indent=2` giữ đủ
từng khoá, từng giá trị, đúng thứ tự khoá mà chương trình đã ghi — chỉ khác chỗ
xuống dòng. Bản gốc một-dòng-một-event vẫn nằm cạnh đó, và `md5` của nó được ghi
trong tệp để đối chiếu.

**Bài 3 (có `*.rules`).** Thư mục có `*.rules` cũng là test case, kể cả khi không có
PCAP (TC1–TC4 chỉ nạp rule bằng `--check-rules`). Khi đó mục LỆNH in đúng `RUN3` của
`tasks.md`, và mục ĐẦU VÀO in nguyên văn từng tệp rule cùng md5 — người chấm đọc
được rule đã chạy ngay trong `ket-qua.txt`. Thư mục không có `*.rules` thì đầu ra
không đổi một byte so với bài 1–2.

**Bài 4 (có `run.sh`).** Thư mục có `run.sh` là test case của bài 4 và được xét TRƯỚC `*.rules`
(TC-01 có cả `local.rules`). Lệnh không suy ra từ tệp có mặt nữa mà là chính `run.sh`, in nguyên văn
ở mục [1]; ĐẦU VÀO thêm `config.json` (kèm md5). Đầu ra của bài 4 có thêm `alerts.jsonl`,
`query*.jsonl` (nhãn "alert"), `report*.json` (in lại `indent=2`) và `report*.txt` (nguyên văn).
`.jsonl` đọc bằng `backslashreplace` vì TC-03 cố ý chứa byte `\\xff\\xfe`: `read_text()` ném
`UnicodeDecodeError`, còn `backslashreplace` in đúng chữ `\\xff\\xfe` mà README ghi. Thư mục không có
`run.sh` thì `ket-qua.txt` không đổi một byte so với bài 1–3.

Chạy:  python3 tests/tools/make_evidence.py                     # ghi lại cả 28 test case
       python3 tests/tools/make_evidence.py --check             # so, không ghi; lệch -> exit 1
       python3 tests/tools/make_evidence.py --check TEST/Bai-tap-02       # một bài tập
       python3 tests/tools/make_evidence.py TEST/Bai-tap-02/T07_tcp-handshake
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

EVIDENCE_NAME = "ket-qua.txt"
RULE = "=" * 78
THIN = "-" * 78

# Tham số thêm của riêng một test case. T12 đo chính ngưỡng hết hạn, nên nó phải
# hạ ngưỡng xuống 1 giây; chạy bằng mặc định 60 giây thì không flow nào rời bảng
# và test case mất ý nghĩa. Giữ ở một chỗ để lệnh in ra khớp với README của nó.
CASE_EXTRA_ARGS = {
    "T12_idle-timeout": "--set tcp.new=1",
    "TC-01_rule-loading": "--set rules.disabled_files=$TC/off.rules --set rules.disabled_sids=1000002",
}

# Tệp không sinh lại được bằng `--pcap`: nó đến từ một lần bắt gói trực tiếp,
# nên nhãn thời gian và cổng nguồn của lần chạy sau sẽ khác (xem README của E2E-01).
# Tên nhãn của bản ghi trong hai tệp mới của bài 3; tệp khác giữ nhãn "event".
RECORD_KIND = {"detections.jsonl": "Detection Event", "rule-report.jsonl": "rule"}

# Bài 4: nhãn theo tiền tố tên tệp (alerts.jsonl, query-sid.jsonl, ...).
ALERT_PREFIXES = ("alerts", "query")

NOT_REPRODUCIBLE = {"live.jsonl": "bắt trực tiếp trên interface, không sinh lại bằng --pcap"}


def digest(path: Path) -> str:
    return hashlib.md5(path.read_bytes()).hexdigest()


def variants(case_dir: Path):
    """[(input.pcap, output|None, flows|None)] — một phần tử cho mỗi lần chạy.

    Quy ước tên của repo: `input<hậu tố>.pcap` đi với `output<hậu tố>.jsonl` và
    `flows<hậu tố>.jsonl`, nên một test case hai ca (`-single`/`-multi`) tự ra
    hai lần chạy mà không cần khai ở đâu cả. E2E-01 là ngoại lệ duy nhất: nó đặt
    tên `pcap.jsonl` để phân biệt với `live.jsonl` của cùng kịch bản.
    """
    plan = []
    for pcap in sorted(case_dir.glob("input*.pcap")):
        suffix = pcap.stem[len("input"):]
        output = case_dir / f"output{suffix}.jsonl"
        if not output.exists():
            output = case_dir / "pcap.jsonl"
        flows = case_dir / f"flows{suffix}.jsonl"
        plan.append((pcap, output if output.exists() else None,
                     flows if flows.exists() else None))
    return plan


def rule_files(case_dir: Path) -> list:
    """Các `*.rules` trong thư mục, xếp theo tên (thứ tự nạp = thứ tự tên)."""
    return sorted(case_dir.glob("*.rules"))


def run3_block(case_dir: Path, plan, rules) -> list:
    """`RUN3` của tasks.md, suy từ tệp có mặt: có PCAP -> chạy pipeline + engine,
    không có -> chỉ `--check-rules`. `2>&1` nằm TRONG container để thứ tự dòng
    stdout/stderr không phụ thuộc host (đo ở tasks.md, mục "Chốt stdout/stderr")."""
    args = []
    if plan:
        pcap, output, flows = plan[0]
        args.append(f"--pcap $TC/{pcap.name}")
        if output is not None:
            args.append(f"-o $TC/{output.name}")
        if flows is not None:
            args.append(f"--flow-output $TC/{flows.name}")
        if (case_dir / "detections.jsonl").exists():
            args.append("--detection-output $TC/detections.jsonl")
    else:
        args.append("--check-rules")
    if (case_dir / "rule-report.jsonl").exists():
        args.append("--rule-report $TC/rule-report.jsonl")
    args.append("--set rules.files=" + ",".join(f"$TC/{r.name}" for r in rules))
    extra = CASE_EXTRA_ARGS.get(case_dir.name, "")
    if extra:
        args.append(extra)
    return ["export HOST_UID=$(id -u) HOST_GID=$(id -g)",
            f"TC={case_dir.as_posix()}",
            'docker compose run --rm -T idps-offline sh -c "python main.py '
            + " ".join(args) + ' 2>&1" > /tmp/raw.log 2>&1; code=$?',
            "grep -v '^ *Container ' /tmp/raw.log > $TC/run.log; "
            'echo "exit=$code" >> $TC/run.log']


def command_block(case_dir: Path, plan) -> list:
    """Lệnh tái hiện, viết lại từ đúng các tệp đang có trong thư mục."""
    rules = rule_files(case_dir)
    if rules:
        return run3_block(case_dir, plan, rules)
    extra = CASE_EXTRA_ARGS.get(case_dir.name, "")
    lines = ["export HOST_UID=$(id -u) HOST_GID=$(id -g)",
             f"TC={case_dir.as_posix()}"]
    for pcap, output, flows in plan:
        args = [f"--pcap $TC/{pcap.name}"]
        if output is not None:
            args.append(f"-o $TC/{output.name}")
        if flows is not None:
            args.append(f"--flow-output $TC/{flows.name}")
        if extra:
            args.append(extra)
        lines.append("docker compose run --rm idps-offline python main.py \\")
        lines.append("    " + " ".join(args))
    return lines


def records_block(path: Path, kind: str) -> list:
    """Nội dung một tệp JSON Lines, mỗi bản ghi in nhiều dòng cho dễ đọc."""
    raw = path.read_bytes().decode("utf-8", "backslashreplace").splitlines()
    out = [f"{path.name} — {len(raw)} dòng, mỗi dòng một {kind}"
           f"  (md5 {digest(path)})", ""]
    for index, line in enumerate(raw, start=1):
        marker = f"-- dòng {index}/{len(raw)} "
        out.append(marker + "-" * max(0, len(THIN) - len(marker)))
        try:
            out.append(json.dumps(json.loads(line), indent=2))
        except json.JSONDecodeError as exc:
            # Không bao giờ nên xảy ra: bộ ghi của bài 1 ghi một dòng JSON hợp lệ
            # rồi flush. Nếu xảy ra thì giữ nguyên văn dòng đó — bằng chứng của
            # một lỗi thật, không được làm đẹp hộ.
            out.append(f"[không parse được: {exc}]")
            out.append(line)
    return out


def kind_of(path: Path) -> str:
    """Nhãn bản ghi của một `.jsonl` trong test case bài 4."""
    if path.name in RECORD_KIND:
        return RECORD_KIND[path.name]
    if path.name.startswith("flows"):
        return "flow record"
    if path.stem.startswith(ALERT_PREFIXES):
        return "alert"
    return "event"


def render4(case_dir: Path) -> str:
    """`ket-qua.txt` của test case bài 4 (thư mục có `run.sh`)."""
    lines = [RULE,
             f"TEST CASE : {case_dir.name}",
             f"BÀI TẬP   : {case_dir.parent.name}",
             f"THƯ MỤC   : {case_dir.as_posix()}",
             RULE, "",
             "[1] LỆNH CHẠY LẠI (run.sh, nguyên văn)", THIN]
    lines += (case_dir / "run.sh").read_text().splitlines() + [""]

    lines += ["[2] ĐẦU VÀO", THIN]
    inputs = [case_dir / "config.json"] + rule_files(case_dir) + sorted(case_dir.glob("input*.pcap"))
    for path in inputs:
        if not path.exists():
            continue
        raw = path.read_bytes()
        lines.append(f"{path.name} — {len(raw)} byte  (md5 {hashlib.md5(raw).hexdigest()})")
        if path.suffix in (".json", ".rules"):
            lines += raw.decode("utf-8", "backslashreplace").splitlines() + [""]
    lines.append("")

    section = 2
    run_log = case_dir / "run.log"
    if run_log.exists():
        section += 1
        lines += [f"[{section}] CHƯƠNG TRÌNH IN RA (run.log, nguyên văn)", THIN]
        lines += run_log.read_text().splitlines() + [""]

    for path in sorted(case_dir.glob("*.jsonl")):
        section += 1
        lines += [f"[{section}] KẾT QUẢ — {path.name}", THIN]
        lines += records_block(path, kind_of(path)) + [""]

    for path in sorted(case_dir.glob("report*.json")):
        section += 1
        raw = path.read_bytes()
        lines += [f"[{section}] KẾT QUẢ — {path.name}  (md5 {hashlib.md5(raw).hexdigest()}, "
                  "tệp gốc một dòng, in lại indent=2)", THIN]
        lines += json.dumps(json.loads(raw), indent=2).splitlines() + [""]

    for path in sorted(case_dir.glob("report*.txt")):
        section += 1
        lines += [f"[{section}] KẾT QUẢ — {path.name}  (nguyên văn)", THIN]
        lines += path.read_text().splitlines() + [""]

    section += 1
    lines += [f"[{section}] GHI CHÚ", THIN,
              "Bản gốc một-dòng-một-bản-ghi nằm trong các tệp .jsonl / .json cùng thư mục; mục",
              "KẾT QUẢ ở trên là chính các tệp đó in nhiều dòng, không sửa giá trị nào.",
              "Kịch bản, mong đợi tính tay trước khi chạy, thực tế và nhận xét: README.md cùng thư mục.",
              "Tệp này do script ghép lại từ các tệp đã commit, nên sinh lại luôn ra kết quả",
              "giống từng byte:",
              f"    python3 tests/tools/make_evidence.py {case_dir.as_posix()}",
              f"    python3 tests/tools/make_evidence.py --check {case_dir.as_posix()}",
              ""]
    return "\n".join(lines)


def render(case_dir: Path) -> str:
    if (case_dir / "run.sh").exists():
        return render4(case_dir)
    plan = variants(case_dir)
    lines = [RULE,
             f"TEST CASE : {case_dir.name}",
             f"BÀI TẬP   : {case_dir.parent.name}",
             f"THƯ MỤC   : {case_dir.as_posix()}",
             RULE, ""]

    section = 1
    lines += [f"[{section}] LỆNH CHẠY LẠI", THIN] + command_block(case_dir, plan) + [""]

    section += 1
    lines += [f"[{section}] ĐẦU VÀO", THIN]
    for rules_file in rule_files(case_dir):
        raw = rules_file.read_bytes()
        lines.append(f"{rules_file.name} — {len(raw)} byte  (md5 {hashlib.md5(raw).hexdigest()})")
        lines += raw.decode().splitlines()
        lines.append("")
    for pcap, _output, _flows in plan:
        data = pcap.read_bytes()
        lines.append(f"{pcap.name} — {len(data)} byte")
        lines.append(f"    md5    {hashlib.md5(data).hexdigest()}")
        lines.append(f"    sha256 {hashlib.sha256(data).hexdigest()}")
    lines.append("")

    run_log = case_dir / "run.log"
    if run_log.exists():
        section += 1
        lines += [f"[{section}] CHƯƠNG TRÌNH IN RA (run.log, nguyên văn)", THIN]
        lines += run_log.read_text().splitlines() + [""]

    shown = set()
    for _pcap, output, flows in plan:
        for path, kind in ((output, "event"), (flows, "flow record")):
            if path is None or path.name in shown:
                continue
            shown.add(path.name)
            section += 1
            lines += [f"[{section}] KẾT QUẢ — {path.name}", THIN]
            lines += records_block(path, kind) + [""]

    # Tệp .jsonl còn lại trong thư mục mà không gắn với lần chạy nào ở trên.
    for path in sorted(case_dir.glob("*.jsonl")):
        if path.name in shown:
            continue
        shown.add(path.name)
        section += 1
        note = NOT_REPRODUCIBLE.get(path.name, "")
        title = f"[{section}] KẾT QUẢ — {path.name}"
        lines += [title + (f"  ({note})" if note else ""), THIN]
        lines += records_block(path, RECORD_KIND.get(path.name, "event")) + [""]

    section += 1
    lines += [f"[{section}] GHI CHÚ", THIN,
              "Bản gốc một-dòng-một-bản-ghi nằm trong các tệp .jsonl cùng thư mục; mục",
              "KẾT QUẢ ở trên là chính các tệp đó in nhiều dòng, không sửa giá trị nào.",
              "Kịch bản, yêu cầu được kiểm chứng và điều kiện dừng: README.md cùng thư mục.",
              "Test case nhiều ca thì mục LỆNH CHẠY LẠI xếp theo tên tệp; thứ tự của lần chạy",
              "gốc đọc trong run.log.",
              "Tệp này do script ghép lại từ các tệp đã commit, nên sinh lại luôn ra kết quả",
              "giống từng byte:",
              f"    python3 tests/tools/make_evidence.py {case_dir.as_posix()}",
              f"    python3 tests/tools/make_evidence.py --check {case_dir.as_posix()}",
              ""]
    return "\n".join(lines)


def is_case(path: Path) -> bool:
    return (path / "run.sh").exists() or any(path.glob("input*.pcap")) or any(path.glob("*.rules"))


def case_dirs(targets) -> list:
    """Mọi thư mục test case nằm trong các đường dẫn đã cho.

    Dấu hiệu của một test case là có `run.sh`, `input*.pcap` hoặc `*.rules` (TC1–TC4 của
    bài 3 không có PCAP) — không phải tên thư mục, không phải độ sâu. Nhờ vậy cùng một lệnh nhận cả `TEST`, cả `TEST/Bai-tap-02`, cả
    một test case cụ thể, và thêm một bài tập nữa thì không phải sửa script.
    """
    found = []
    for target in targets or ["TEST"]:
        path = Path(target)
        if is_case(path):
            found.append(path)
            continue
        found += sorted(child for child in path.rglob("*")
                        if child.is_dir() and is_case(child))
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cases", nargs="*", metavar="DIR",
                        help="thư mục test case hoặc thư mục chứa chúng (mặc định: TEST)")
    parser.add_argument("--check", action="store_true",
                        help=f"so với {EVIDENCE_NAME} đang có, không ghi; lệch -> exit 1")
    args = parser.parse_args()

    cases = case_dirs(args.cases)
    if not cases:
        print("không có thư mục test case nào (thư mục test case là thư mục có run.sh, input*.pcap hoặc *.rules)",
              file=sys.stderr)
        return 1

    stale = 0
    for case_dir in cases:
        path = case_dir / EVIDENCE_NAME
        text = render(case_dir)
        if args.check:
            current = path.read_text() if path.exists() else None
            same = current == text
            stale += 0 if same else 1
            print(f"{'khớp ' if same else 'LỆCH '} {path.as_posix()}")
        else:
            path.write_text(text)
            print(f"{path.as_posix()}  {len(text)} ký tự")
    if args.check and stale:
        print(f"\n{stale} tệp lệch — chạy lại không có --check để ghi lại", file=sys.stderr)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
