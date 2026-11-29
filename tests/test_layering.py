"""I-9: kiểm tra chiều phụ thuộc giữa các package bằng cách quét mã nguồn.

Đọc cây cú pháp (ast) chứ không grep chuỗi, để comment/docstring có chữ
"import scapy" không bị tính, còn import tương đối vẫn bị bắt.
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "idps"


def source_files():
    files = sorted(PKG.rglob("*.py"))
    main = ROOT / "main.py"
    if main.exists():
        files.append(main)
    return files


def module_name(path):
    """idps/core/frame.py -> ['idps', 'core', 'frame']; __init__.py -> tên package."""
    parts = list(path.relative_to(ROOT).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return parts


def imported_modules(path):
    """Tên tuyệt đối của mọi module mà file này import."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                base = node.module
            else:
                # from ..decode import x  (trong idps/core/a.py) -> idps.decode
                pkg = module_name(path)
                if path.name != "__init__.py":
                    pkg = pkg[:-1]
                pkg = pkg[: len(pkg) - (node.level - 1)]
                base = ".".join(pkg + ([node.module] if node.module else []))
            names.append(base)
            # from idps import decode -> cũng là import idps.decode
            names.extend(f"{base}.{alias.name}" for alias in node.names)
    return names


def is_under(name, prefix):
    return name == prefix or name.startswith(prefix + ".")


def is_in(path, package):
    return (PKG / package) in path.parents


def test_no_scapy_import():
    bad = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if not is_in(p, "capture")
        for name in imported_modules(p)
        if is_under(name, "scapy")
    ]
    assert bad == [], "chỉ idps/capture/ được import scapy"


def test_core_is_independent():
    bad = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if is_in(p, "core")
        for name in imported_modules(p)
        if is_under(name, "idps.decode") or is_under(name, "idps.output")
    ]
    assert bad == [], "idps/core/ không được phụ thuộc decode/output"


def test_process_is_independent():
    """I-20/NFR-16: idps/process/ chỉ được phụ thuộc idps/core/.

    Ba module bài 2 (Decoder, Preprocessor, FlowTracker) chỉ đọc event trong
    bộ nhớ, nên KHÔNG được import scapy, idps.capture hay idps.decode. Giữ
    chiều phụ thuộc một chiều `process -> core` chính là cách bảo đảm object
    của thư viện (Scapy) không lọt sang tầng xử lý (đề bài §6): một frame của
    Scapy không có đường nào bám tới đây vì tầng này không biết tới capture.
    Quét bằng ast như I-9 nên chữ "import scapy" trong docstring không bị tính.
    """
    forbidden = ("scapy", "idps.capture", "idps.decode")
    bad = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if is_in(p, "process")
        for name in imported_modules(p)
        if any(is_under(name, prefix) for prefix in forbidden)
    ]
    assert bad == [], "idps/process/ chỉ được phụ thuộc idps/core/"


def test_detect_is_independent():
    """Bài 3: idps/detect/ chỉ được phụ thuộc idps/core/ (và thư viện chuẩn).

    Tầng phát hiện chỉ nhận event chuẩn hoá + flow context (dict thuần) nên
    không được import scapy, capture, decode, process hay output. Cấu hình,
    sink ghi tệp và FlowTracker.flow_context được main.py tiêm vào.
    """
    forbidden = ("scapy", "idps.capture", "idps.decode", "idps.process", "idps.output")
    bad = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if is_in(p, "detect")
        for name in imported_modules(p)
        if any(is_under(name, prefix) for prefix in forbidden)
    ]
    assert bad == [], "idps/detect/ chỉ được phụ thuộc idps/core/"


def test_alert_is_independent():
    """Bài 4 (P17, D25): idps/alert/ chỉ phụ thuộc idps/core/ và thư viện chuẩn.

    AlertManager chỉ nhận dict, nên không được import scapy, capture, decode,
    process, detect hay output — đường vào từ engine/tệp do main.py nối.
    """
    forbidden = ("scapy", "idps.capture", "idps.decode", "idps.process",
                 "idps.detect", "idps.output")
    bad = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if is_in(p, "alert")
        for name in imported_modules(p)
        if any(is_under(name, prefix) for prefix in forbidden)
    ]
    assert bad == [], "idps/alert/ chỉ được phụ thuộc idps/core/"


def test_report_reads_only_the_store():
    """Bài 4 (P17, D26): idps/report/ chỉ import thêm alert.{store,severity,timefmt}.

    Danh sách trắng thay vì cấm: bất kỳ module idps nào ngoài tập này (manager,
    aggregate, detect...) đều làm test đỏ. `idps` và `idps.alert` đứng một mình
    là tên package cha mà `from idps.alert.store import x` sinh ra, không phải
    phụ thuộc thật.
    """
    allowed = ("idps.report", "idps.core", "idps.alert.store",
               "idps.alert.severity", "idps.alert.timefmt")
    bad = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if is_in(p, "report")
        for name in imported_modules(p)
        if (name == "idps" or name.startswith("idps.")) and name not in ("idps", "idps.alert")
        and not any(is_under(name, prefix) for prefix in allowed)
    ]
    assert bad == [], "idps/report/ chỉ được import idps.alert.{store,severity,timefmt}"
    scapy = [
        f"{p.relative_to(ROOT)}: {name}"
        for p in source_files()
        if is_in(p, "report")
        for name in imported_modules(p)
        if is_under(name, "scapy")
    ]
    assert scapy == []
