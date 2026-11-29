"""CLI của bài tập 1: bắt/đọc packet -> parse -> ghi JSON Lines (design §5.5).

Đây là nơi DUY NHẤT nối dây giữa các tầng: chọn nguồn, dựng danh sách module
phía sau, đưa process_frame cho Runner. Mọi tầng còn lại không biết gì về
nhau, nên bài sau thêm một module chỉ phải sửa file này (NFR-9, ADR-12).

Thông báo và trợ giúp viết bằng tiếng Anh cho đồng nhất với phần argparse tự
in ra (usage/error) và với thông báo lỗi của hệ điều hành.
"""
import argparse
import ipaddress
import json
import os
import signal
import sys

from idps.alert.aggregate import Aggregator
from idps.alert.filter import AlertFilter
from idps.alert.manager import AlertManager
from idps.alert.severity import LEVELS, SeverityPolicy
from idps.alert.store import open_store, query, read_alerts
from idps.alert.timefmt import parse_ts
from idps.capture import SourceError
from idps.capture.live import LiveSource
from idps.capture.pcap import PcapSource
from idps.core.runner import Runner
from idps.decode.pipeline import process_frame
from idps.detect.engine import DetectionEngine
from idps.detect.loader import load_rules
from idps.detect.repository import Repository
from idps.output.jsonl import JsonlWriter
from idps.process.chain import ProcessingChain
from idps.process.config import Config, ConfigError
from idps.process.decoder import Decoder
from idps.process.flow import CLOSE_REASONS, FlowTracker
from idps.process.preprocessor import Preprocessor
from idps.report.render import render_text
from idps.report.stats import build_report

PROG = "main.py"
DEFAULT_OUTPUT = "events.jsonl"
DEFAULT_FLOW_OUTPUT = "flows.jsonl"
DEFAULT_CONFIG = "idps-config.json"
DEFAULT_DETECTION_OUTPUT = "detections.jsonl"
DEFAULT_REPORT_JSON = "report.json"

EXIT_OK = 0
EXIT_ERROR = 1          # lỗi đầu vào / môi trường (design §5.5)
# Exit 2 do argparse tự trả khi cú pháp tham số sai — không tự đặt ở đây.


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Capture or read packets, parse them and write JSON Lines events.",
    )
    # required=True + nhóm loại trừ: truyền cả hai HOẶC không truyền cái nào
    # đều ra usage + exit 2 (REQ-3.3, C-2). Để argparse lo thay vì tự kiểm
    # bằng if, vì đó đúng là lỗi cú pháp tham số.
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--interface", metavar="IFACE", help="capture live on this interface")
    mode.add_argument("--pcap", metavar="FILE", help="read packets from a pcap file")
    # Chế độ thứ ba (ADR-32): chỉ nạp + kiểm rule rồi thoát, không đọc packet nào.
    mode.add_argument("--check-rules", action="store_true",
                      help="load and check the rule files, print the counts, then exit 0")
    # Chế độ thứ tư (bài 4, ADR-41): đọc Detection Event từ tệp JSONL, không có packet nào.
    mode.add_argument("--alerts-from", metavar="FILE",
                      help="read Detection Event JSON Lines from FILE and run them through Alert")
    # Chế độ thứ năm (bài 4, đề §2.3): chỉ đọc kho, không đọc packet.
    mode.add_argument("--query-alerts", action="store_true",
                      help="read the alert store, filter it and write matching alerts as JSON Lines")
    # Chế độ thứ sáu (bài 4, đề §2.4): đọc kho, xuất thống kê văn bản + JSON.
    mode.add_argument("--report", action="store_true",
                      help="read the alert store and write a statistics report (text + JSON)")
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        default=DEFAULT_OUTPUT,
        help=f"write events here (default: {DEFAULT_OUTPUT})",
    )
    # --- bài 2 (REQ-35, REQ-36) ---
    parser.add_argument(
        "--flow-output",
        metavar="FILE",
        default=DEFAULT_FLOW_OUTPUT,
        help=f"write flow records here (default: {DEFAULT_FLOW_OUTPUT})",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        default=None,
        help=f"config file (default: {DEFAULT_CONFIG} if present, else built-in)",
    )
    # default=None chứ không [] để tránh bẫy của action="append" (cộng dồn vào
    # list mặc định); main() đổi None thành [].
    parser.add_argument(
        "--set",
        action="append",
        default=None,
        dest="overrides",
        metavar="KEY=VALUE",
        help="override one config parameter, repeatable (e.g. --set tcp.new=5)",
    )
    # --- bài 3 (ADR-32) ---
    parser.add_argument(
        "--detection-output",
        metavar="FILE",
        default=DEFAULT_DETECTION_OUTPUT,
        help=f"write Detection Events here when rules.files is set (default: {DEFAULT_DETECTION_OUTPUT})",
    )
    parser.add_argument(
        "--rule-report",
        metavar="FILE",
        default=None,
        help="write one JSON line per logical rule line (status, reason, parsed rule)",
    )
    # --- bài 4: tiêu chí truy vấn (8.1, 8.2, 8.5). `type=` để sai dạng ra exit 2 của argparse.
    parser.add_argument("--from", dest="frm", metavar="TIME", type=_time_arg,
                        help="first_seen >= TIME (ISO 8601; a date alone means 00:00 UTC)")
    parser.add_argument("--to", metavar="TIME", type=_time_arg,
                        help="first_seen <= TIME (ISO 8601)")
    parser.add_argument("--severity", metavar="LEVEL", type=_severity_arg,
                        help="one of: " + ", ".join(LEVELS))
    parser.add_argument("--sid", metavar="SID", type=_sid_arg, help="rule SID (integer > 0)")
    parser.add_argument("--src-ip", metavar="IP", type=_ipv4_arg, help="source IPv4 address")
    parser.add_argument("--dst-ip", metavar="IP", type=_ipv4_arg, help="destination IPv4 address")
    parser.add_argument("--query-output", metavar="FILE", default=None,
                        help="write --query-alerts results here (default: stdout)")
    parser.add_argument("--report-json", metavar="FILE", default=None,
                        help=f"write the --report JSON here (default: {DEFAULT_REPORT_JSON})")
    parser.add_argument("--report-text", metavar="FILE", default=None,
                        help="write the --report text here (default: stdout)")
    return parser


def _bad(value):
    return argparse.ArgumentTypeError(f"invalid value: {value!r}")


def _time_arg(value):
    moment = parse_ts(value)
    if moment is None:
        raise _bad(value)
    return moment


def _severity_arg(value):
    if value not in LEVELS:
        raise argparse.ArgumentTypeError(f"invalid value: {value!r} (expected one of: {', '.join(LEVELS)})")
    return value


def _sid_arg(value):
    try:
        number = int(value)
    except ValueError:
        raise _bad(value)
    if number <= 0:
        raise _bad(value)
    return number


def _ipv4_arg(value):
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        raise _bad(value)
    return value


def check_query_flags(args, parser):
    """Tiêu chí dùng sai chế độ hoặc `from > to` là lỗi CÚ PHÁP -> exit 2 (8.6, 10.6).

    `--from/--to` dùng được với cả `--query-alerts` và `--report` (kỳ báo cáo, 10.1);
    năm tiêu chí còn lại chỉ có nghĩa với truy vấn, `--report-*` chỉ với `--report`.
    """
    period = (("--from", args.frm), ("--to", args.to))
    query_only = (("--severity", args.severity), ("--sid", args.sid),
                  ("--src-ip", args.src_ip), ("--dst-ip", args.dst_ip),
                  ("--query-output", args.query_output))
    report_only = (("--report-json", args.report_json), ("--report-text", args.report_text))

    def given(pairs):
        return [flag for flag, value in pairs if value is not None]

    if not args.query_alerts and given(query_only):
        parser.error(f"{', '.join(given(query_only))} only apply to --query-alerts")
    if not (args.query_alerts or args.report) and given(period):
        parser.error(f"{', '.join(given(period))} only apply to --query-alerts or --report")
    if not args.report and given(report_only):
        parser.error(f"{', '.join(given(report_only))} only apply to --report")
    if args.frm is not None and args.to is not None and args.frm > args.to:
        parser.error(f"--from {args.frm.isoformat()} is later than --to {args.to.isoformat()}")


def build_chain(config, flow_sinks):
    """Chuỗi stage của bài 2 + tracker (để main đọc thống kê của nó).

    Thứ tự Decoder → Preprocessor → FlowTracker là C-17: Flow Tracker chỉ nhận event
    đã giải mã và chuẩn hoá. FlowTracker nhận `flow_sinks` — vòng đời của chúng
    thuộc tracker (nó xả flow còn lại rồi mới đóng chúng, ADR-25).
    """
    tracker = FlowTracker(config, flow_sinks)
    return ProcessingChain([Decoder(config), Preprocessor(config), tracker]), tracker


def build_sinks(args, chain) -> list:
    """Các module phía sau của lần chạy này, theo thứ tự nhận event (REQ-20.1).

    `ProcessingChain` đứng TRƯỚC bộ ghi event, nên event chỉ được ghi SAU khi đã
    đi qua các stage (ADR-17). Runner, JsonlWriter của bài 1 không đổi.
    """
    return [chain, JsonlWriter(args.output)]


def build_flow_sinks(args) -> list:
    """Kênh xuất flow record (ADR-25). Mở ở đây để lỗi ghi lộ ra TRƯỚC nguồn.

    Dùng lại chính JsonlWriter của bài 1: hợp đồng của nó là "một dict → một dòng
    JSON + flush", không đọc khoá nào của event, nên ghi flow record y nguyên.
    Danh sách này KHÔNG nằm trong `sinks` của Runner — nếu nằm, Runner sẽ gọi
    handle() với *event* và ghi sai schema vào flows.jsonl (ADR-25).
    """
    return [JsonlWriter(args.flow_output)]


def warn(message):
    """Cảnh báo nạp rule -> stderr, flush ngay để thứ tự với stdout không lệch (ADR-38)."""
    print(f"rule warning: {message}", file=sys.stderr, flush=True)


def stderr_line(message):
    """Một dòng lỗi của engine -> stderr."""
    print(message, file=sys.stderr, flush=True)


def print_rule_counts(config, report):
    """Hai dòng stdout sau khi nạp xong: bộ rule đã dùng và năm bộ đếm (ADR-38)."""
    used = {"disabled_files": config["rules.disabled_files"],
            "disabled_sids": config["rules.disabled_sids"],
            "files": config["rules.files"]}
    print("rules_config=" + json.dumps(used, sort_keys=True, separators=(",", ":")))
    c = report.counts
    print(f"rules_valid={c['valid']} rules_invalid={c['invalid']} "
          f"rules_unsupported={c['unsupported']} rules_disabled={c['disabled']} "
          f"rules_duplicate={c['duplicate']}")


def write_rule_report(path, report):
    """Mỗi dòng logic của file rule -> một dòng JSON. Ném nếu không ghi được `path`."""
    writer = JsonlWriter(path)
    try:
        for entry in report.entries:
            writer.handle(entry.to_dict())
    finally:
        writer.close()


def alert_err(message):
    """Lỗi của Alert -> stderr. Manager tự thêm "\n", nên đây là một ghi + flush."""
    sys.stderr.write(message)
    sys.stderr.flush()


class _Stderr:
    """Giao diện `write` mà AlertManager cần (`err`), trỏ vào stderr hiện hành."""

    @staticmethod
    def write(text):
        alert_err(text)


def alert_config_line(config) -> str:
    """Dòng `alert_config=` = mọi khoá `alert.*` và `report.*` (ADR-50), lối `rules_config=`."""
    used = {k: v for k, v in config.values.items() if k.startswith(("alert.", "report."))}
    return "alert_config=" + json.dumps(used, sort_keys=True, separators=(",", ":"))


def build_alert_manager(config):
    """Dựng AlertManager theo một chiều: kho -> aggregator -> manager (design §AlertManager).

    Thứ tự mở: kho (7.4) rồi `brief_path` (9.5); cái sau lỗi thì đóng kho đã mở.
    Ném OSError nếu không mở được; main bắt và exit 1.
    """
    def store_warn(message):
        alert_err(message + "\n")

    appender = open_store(config["alert.storage_path"], config["alert.storage_type"], store_warn)
    brief_path = config["alert.brief_path"]
    try:
        brief_out = open(brief_path, "w", encoding="ascii", newline="\n") if brief_path else sys.stdout
    except OSError as exc:
        appender.close()
        raise OSError(exc.errno, exc.strerror, brief_path) from exc
    policy = SeverityPolicy(config["alert.severity_map"], config["alert.default_severity"])
    alert_filter = AlertFilter(config["alert.min_severity"], config["alert.suppress_sids"],
                               config["alert.suppress_src_ips"], config["alert.suppress_dst_ips"])
    aggregator = Aggregator(config["alert.aggregation_enabled"], config["alert.aggregation_window"],
                            appender.next_seq)
    return AlertManager(policy, alert_filter, aggregator, appender, brief_out, _Stderr)


def run_alerts_from(args, config) -> int:
    """`--alerts-from`: không nạp rule, không dựng Runner; chọn chế độ này đã là yêu cầu chạy
    Alert nên không xét `alert.enabled` (design §main.py)."""
    try:
        source = open(args.alerts_from, "rb")
    except OSError as exc:
        return fail(f"cannot open input: {args.alerts_from}: {exc.strerror}")
    try:
        manager = build_alert_manager(config)
    except OSError as exc:
        source.close()
        return fail(f"cannot open output: {exc.filename}: {exc.strerror}")
    print(alert_config_line(config))
    try:
        # try/finally: Ctrl+C / SIGTERM vẫn lưu alert còn mở và in dòng thống kê (ADR-49).
        try:
            for line_no, data in enumerate(source, 1):
                manager.handle_line(line_no, data.rstrip(b"\n"))
        except KeyboardInterrupt:
            pass
    finally:
        source.close()
        manager.close()
    print(manager.line())
    return EXIT_OK


def run_query(args, config) -> int:
    """`--query-alerts`: kho -> lọc -> JSONL. Không dựng Runner, không in dòng thống kê."""
    alerts, _ = read_alerts(config["alert.storage_path"], lambda message: alert_err(message + "\n"))
    found = query(alerts, args.frm, args.to, args.severity, args.sid, args.src_ip, args.dst_ip)
    try:
        out = (open(args.query_output, "w", encoding="ascii", newline="\n")
               if args.query_output else sys.stdout)
    except OSError as exc:
        return fail(f"cannot open output: {args.query_output}: {exc.strerror}")
    try:
        for alert in found:
            out.write(json.dumps(alert, ensure_ascii=True, separators=(",", ":")) + "\n")
    finally:
        if out is sys.stdout:
            out.flush()
        else:
            out.close()
    return EXIT_OK


def run_report(args, config) -> int:
    """`--report`: kho -> thống kê -> `report.json` (một dòng) + văn bản. Chỉ đọc kho (D26):
    không nạp rule, không dựng Runner, không in dòng thống kê.

    Mở hai tệp ra TRƯỚC khi đọc kho, như mọi chế độ khác: không ghi được thì exit 1 ngay.
    Văn bản dựng từ chính dict ghi ra JSON (12.3).
    """
    json_path = args.report_json or DEFAULT_REPORT_JSON
    opened = []
    try:
        out_json = open(json_path, "w", encoding="ascii", newline="\n")
        opened.append(out_json)
        out_text = (open(args.report_text, "w", encoding="utf-8", newline="\n")
                    if args.report_text else sys.stdout)
        if out_text is not sys.stdout:
            opened.append(out_text)
    except OSError as exc:
        for f in opened:
            f.close()
        return fail(f"cannot open output: {exc.filename}: {exc.strerror}")
    store_path = config["alert.storage_path"]
    if not os.path.exists(store_path):                           # 10.4
        print(f"report warning: alert store not found: {store_path}", file=sys.stderr, flush=True)
    alerts, skipped = read_alerts(store_path, lambda message: alert_err(message + "\n"))
    result = build_report(alerts, skipped, store_path, args.frm, args.to,
                          config["report.top_n"], config["report.time_bucket"])
    try:
        out_json.write(json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n")
        out_text.write(render_text(result))
        out_text.flush()
    except OSError as exc:
        return fail(f"cannot write output: {exc.filename or json_path}: {exc.strerror}")
    finally:
        for f in opened:
            f.close()
    return EXIT_OK


def build_engine(args, report, tracker, extra_sinks=()):
    """Engine bài 3: chỉ mục từ rule valid + detections.jsonl + flow context của tracker.

    `tracker.flow_context` được TIÊM vào để engine không import idps.process (ADR-29).
    Mở file output ở đây nên lỗi ghi lộ ra trước packet đầu tiên (Requirement 14.10).
    """
    writer = JsonlWriter(args.detection_output)
    return DetectionEngine(Repository(report.rules), [writer, *extra_sinks],
                           tracker.flow_context, stderr_line)


def flow_stats_line(chain, tracker) -> str:
    """Dòng thống kê thứ hai (REQ-35.5, design §5.5), cùng kiểu `khoá=giá trị`.

    Chỉ in lý do đóng có xuất hiện, theo thứ tự cố định của Phụ lục H. Ba số lỗi là
    số ngoại lệ bất ngờ của từng stage — bộ dữ liệu hỏng vẫn phải ra 0 (NFR-10),
    vì lỗi dự kiến là dữ liệu chứ không phải ngoại lệ.
    """
    closed = tracker.closed_by_reason
    parts = [f"flows_created={tracker.flows_created}",
             f"flows_closed={sum(closed.values())}"]
    parts += [f"close.{reason}={closed[reason]}" for reason in CLOSE_REASONS if reason in closed]
    errors = chain.error_counts
    parts += [f"decode_errors={errors.get('decoder', 0)}",
              f"preprocess_errors={errors.get('preprocessor', 0)}",
              f"flow_errors={errors.get('flow', 0)}"]
    return " ".join(parts)


def parse_overrides(raw_list, parser):
    """Tách mỗi `--set KEY=VALUE` thành cặp (khoá, giá trị-chuỗi).

    Thiếu dấu `=` là lỗi CÚ PHÁP tham số dòng lệnh → `parser.error` in usage và
    exit 2, cùng lối argparse của bài 1 (design §5.4). Ngữ nghĩa (khoá lạ, sai
    kiểu) để Config lo → ConfigError → exit 1. partition giữ được `=` trong giá
    trị (vd một đường dẫn), chỉ tách ở dấu `=` đầu tiên.
    """
    pairs = []
    for raw in raw_list:
        key, sep, value = raw.partition("=")
        if not sep:
            parser.error(f"invalid --set, expected KEY=VALUE: {raw}")
        pairs.append((key, value))
    return pairs


def resolve_config_path(explicit):
    """`--config X` → X (Config lỗi nếu thiếu). Không có `--config` → tệp mặc định
    `idps-config.json` nếu tồn tại, ngược lại None (dùng mặc định Phụ lục J)."""
    if explicit is not None:
        return explicit
    return DEFAULT_CONFIG if os.path.exists(DEFAULT_CONFIG) else None


class _ConfigEchoSource:
    """Bọc nguồn để in dòng `config={…}` NGAY TRƯỚC frame đầu tiên (REQ-36.4).

    In đúng lúc đó, không sớm hơn: một nguồn hỏng mà lỗi chỉ lộ ra khi frames()
    chạy (vd thiếu CAP_NET_RAW — LiveSource mở socket lúc lặp, không lúc __init__)
    sẽ KHÔNG để lại dòng config lạc trên stdout. Nhờ vậy hành vi "stdout rỗng khi
    nguồn hỏng" của bài 1 giữ nguyên, và Runner không phải đổi một dòng (D11).

    Không đụng tới frame: chỉ quan sát "frame đầu tiên" để in một lần, rồi chuyển
    tiếp y nguyên mọi frame. Một lần chạy không có packet nào (PCAP rỗng) in đúng
    những gì bài 1 in — không có dòng config, vì không có "packet đầu tiên".
    """

    def __init__(self, source, config):
        self._source = source
        self._config = config

    def frames(self):
        printed = False
        for frame in self._source.frames():
            if not printed:
                print(self._config.line())
                printed = True
            yield frame


def build_source(args):
    """Chọn nguồn theo mode. Ném SourceError nếu nguồn không dùng được.

    Hai nguồn có cùng hợp đồng `frames() -> Iterator[RawFrame]` (design §6),
    nên đây là chỗ DUY NHẤT trong chương trình phân biệt live với pcap — mọi
    tầng sau nó xử lý một frame của lab y như một frame đọc từ file (REQ-3.2).
    """
    if args.pcap is not None:
        return PcapSource(args.pcap)
    return LiveSource(args.interface)


def on_sigterm(signum, frame):
    """SIGTERM -> KeyboardInterrupt, để dừng êm đi chung một đường (ADR-8).

    Ba lý do phải tự đăng ký thay vì để mặc định:

    1. Tiến trình chạy làm PID 1 của container (`docker compose up` gọi thẳng
       chương trình) KHÔNG có hành vi mặc định cho SIGTERM: kernel chỉ giao
       tín hiệu cho PID 1 nếu nó đã cài handler. Không cài thì `docker compose
       stop` gửi SIGTERM, đợi hết thời gian chờ rồi SIGKILL — mất dòng thống kê
       và mất luôn cơ hội đóng sink.
    2. Kể cả khi không phải PID 1 (`docker compose exec`), hành vi mặc định là
       chết ngay, không chạy `finally` nào.
    3. Ctrl+C (SIGINT) đã có sẵn đường đi này vì Python biến nó thành
       KeyboardInterrupt. Biến SIGTERM thành cùng một ngoại lệ thì chỉ có MỘT
       đường dừng phải test và phải giải thích, thay vì hai (REQ-1.6, 1.7).

    Ném ngoại lệ từ trong handler là cách duy nhất cắt được vòng lặp đang chờ
    trong `recv`: syscall bị ngắt, Python chạy handler rồi ném tại đúng chỗ
    đang chờ, nên `with` của LiveSource và `finally` của Runner đều chạy.
    """
    raise KeyboardInterrupt


def fail(message: str) -> int:
    print(f"{PROG}: {message}", file=sys.stderr)
    return EXIT_ERROR


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    check_query_flags(args, parser)

    # Đăng ký trước khi mở tài nguyên nào. Cửa sổ còn hở: SIGTERM đến đúng lúc
    # đang dựng sink/nguồn thì KeyboardInterrupt lọt ra khỏi main() -> exit
    # khác 0, nhưng lúc đó chưa có event nào được ghi nên không mất dữ liệu.
    signal.signal(signal.SIGTERM, on_sigterm)

    # --set sai cú pháp -> exit 2 (trước mọi tài nguyên). Config lỗi -> exit 1
    # TRƯỚC khi mở nguồn và trước packet đầu tiên (REQ-36.3).
    overrides = parse_overrides(args.overrides or [], parser)
    try:
        config = Config.load(resolve_config_path(args.config), overrides)
    except ConfigError as exc:
        return fail(str(exc))

    if args.alerts_from is not None:
        return run_alerts_from(args, config)
    if args.query_alerts:
        return run_query(args, config)
    if args.report:
        return run_report(args, config)

    # Nạp rule xong HOÀN TOÀN trước packet đầu tiên và không đọc lại file khi chạy
    # (Requirement 1.6, 1.10). `rules.files` rỗng và không có --check-rules/--rule-report
    # thì không đụng gì: đầu ra bài 1-2 y hệt (ADR-31).
    rule_files = config["rules.files"]
    report = None
    if rule_files or args.check_rules or args.rule_report:
        report = load_rules(rule_files, config["rules.disabled_files"],
                            config["rules.disabled_sids"], warn)
        print_rule_counts(config, report)
        if args.rule_report:
            try:
                write_rule_report(args.rule_report, report)
            except Exception as exc:  # noqa: BLE001
                return fail(f"cannot open output: {exc}")
        if args.check_rules:
            return EXIT_OK              # rule hỏng vẫn exit 0 (Requirement 16.4)

    # Alert chỉ chạy khi bật VÀ có rule (1.7); tắt thì không in gì thêm (13.4).
    manager = None
    if config["alert.enabled"]:
        if not rule_files:
            print("alert warning: alert enabled but no rules", file=sys.stderr, flush=True)
        else:
            try:
                manager = build_alert_manager(config)
            except OSError as exc:
                return fail(f"cannot open output: {exc.filename}: {exc.strerror}")
            print(alert_config_line(config))

    # Flow writer + sink TRƯỚC nguồn (REQ-13.4, 20.4, 35.7, §8.2): chạy live 10
    # phút rồi mới phát hiện không ghi được file là mất trắng. Bắt Exception chứ
    # không chỉ OSError vì module bài sau có thể mở tài nguyên khác.
    try:
        flow_sinks = build_flow_sinks(args)
    except Exception as exc:  # noqa: BLE001 - lỗi khởi động của module phía sau
        return fail(f"cannot open output: {exc}")
    chain, tracker = build_chain(config, flow_sinks)
    try:
        sinks = build_sinks(args, chain)
    except Exception as exc:  # noqa: BLE001
        for sink in flow_sinks:
            sink.close()
        return fail(f"cannot open output: {exc}")

    engine = None
    if rule_files:
        try:
            engine = build_engine(args, report, tracker, [manager] if manager else ())
        except Exception as exc:  # noqa: BLE001
            for sink in sinks:
                sink.close()
            if manager is not None:
                manager.close()
            return fail(f"cannot open output: {exc}")
        # Sau bộ ghi events (ADR-28): engine chỉ đọc, và nhận cả event bị chain chặn.
        sinks.append(engine)

    try:
        source = build_source(args)
    except SourceError as exc:
        # Sink đã mở ở trên -> phải tự đóng, vì chưa có Runner nào lo hộ. Đóng
        # chain cũng đóng flow_sinks (tracker.close, chưa có flow nào để xả).
        for sink in sinks:
            sink.close()
        return fail(str(exc))

    # _ConfigEchoSource in dòng config (REQ-36.4) ngay trước packet đầu tiên —
    # run.log tự giải thích được vì sao flow hết hạn (T12). Không in nếu nguồn
    # hỏng trước khi có frame nào (giữ hành vi stdout rỗng của bài 1).
    runner = Runner(_ConfigEchoSource(source, config), sinks, process_frame)
    try:
        stats = runner.run()
    except KeyboardInterrupt:
        # Dừng theo yêu cầu người dùng = kết thúc bình thường (REQ-1.6): sink
        # đã được Runner đóng trong finally, chỉ còn in thống kê rồi exit 0.
        stats = runner.stats
    except SourceError as exc:
        # Nguồn hỏng giữa chừng (vd global header cụt): Runner đã đóng sink.
        return fail(str(exc))

    # REQ-13.5 + REQ-20.3: in SAU khi mọi sink đã đóng — kể cả flow sink, do
    # tracker.close() xả flow còn lại rồi đóng chúng — nên con số trong các dòng
    # này luôn khớp với số dòng đã nằm trong file. Dòng bài 1 giữ nguyên từng ký tự.
    print(stats.line())
    print(flow_stats_line(chain, tracker))
    if engine is not None:
        print(engine.line())
    if manager is not None:
        print(manager.line())
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
