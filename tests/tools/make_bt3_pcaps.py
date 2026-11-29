#!/usr/bin/env python3
"""Sinh `input.pcap` cho các test case TC5–TC14 của bài 3 (engine phát hiện).

**Vì sao dựng PCAP thay vì bắt thật.** Đề §7 không đòi traffic thật. Dựng thì ta
biết trước từng byte, từng offset, từng cờ TCP — nên README của mỗi test case
tính tay được kết quả mong đợi (rule nào khớp bao nhiêu lần) rồi đối chiếu với
`detections.jsonl`. Bắt thật thì payload, cổng nguồn, thời gian đều đổi theo lần
chạy và không ai tính trước được.

**Tất định.** Không `time.time()`, không số ngẫu nhiên: nhãn thời gian lấy từ
`pcap_bytes` (mốc cố định + chỉ số gói), cổng và số seq là hằng số. Chạy hai lần
→ cùng `sha256`, nên `git diff` trên `input.pcap` chỉ đổi khi kịch bản đổi thật.

**Dùng lại, không chép lại.** `pcap_bytes`, `tcp` (và `udp`, `dns_header`, `QUESTION` khi TC cần)
lấy từ `make_bad_pcaps.py` (cùng thư mục). Riêng `ip()` phải viết mới: `ipv4()`
cũ cố định chiều attacker → victim, mà bài 3 cần cả chiều ngược lại (response).

**Thêm một test case.** Viết một hàm `tcNN()` trả về danh sách
`(tên, frame, 0)` rồi thêm một dòng vào `CASES`; không phải sửa `main()`.

Chạy:  python3 tests/tools/make_bt3_pcaps.py                      # ghi mọi TC vào TEST/BT3/
       python3 tests/tools/make_bt3_pcaps.py TC-05                # chỉ TC-05
       python3 tests/tools/make_bt3_pcaps.py --check              # in sha256, không ghi
       python3 tests/tools/make_bt3_pcaps.py --out-dir tmp/bt3 TC-05
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_bad_pcaps import (IP_ATTACKER, IP_VICTIM, LINKTYPE_ETHERNET,  # noqa: E402
                            PROTO_ICMP, PROTO_TCP, PROTO_UDP, QUESTION, dns_header,
                            ethernet, pcap_bytes, tcp, udp)

# Cờ TCP (byte thứ 14 của header): FIN=0x01, SYN=0x02, ACK=0x10, PSH=0x08.
SYN, SYN_ACK, ACK, PSH_ACK, FIN_ACK = 0x02, 0x12, 0x10, 0x18, 0x11

CLIENT_PORT = 40000
SERVER_PORT = 80
CLIENT_ISN = 1000       # seq khởi đầu của client
SERVER_ISN = 5000       # seq khởi đầu của server


def ip(src, dst, payload, proto=PROTO_TCP):
    """20 byte header IPv4 + payload, nguồn/đích tuỳ ý (checksum 0 như bài 1)."""
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234,
                       0x4000, 64, proto, 0, src, dst) + payload


def tcp_session(req, resp, sport=CLIENT_PORT, dport=SERVER_PORT):
    """Một phiên TCP hoàn chỉnh, 8 gói: SYN, SYN-ACK, ACK, request, response,
    FIN-ACK (client), FIN-ACK (server), ACK (client). Số seq/ack tính theo độ dài
    thật của `req`/`resp` nên tracker thấy một phiên hợp lệ."""
    c, s = CLIENT_ISN, SERVER_ISN

    def to_server(flags, payload, seq, ack):
        segment = tcp(payload, sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        return ethernet(ip(IP_ATTACKER, IP_VICTIM, segment))

    def to_client(flags, payload, seq, ack):
        segment = tcp(payload, sport=dport, dport=sport, flags=flags, seq=seq, ack=ack)
        return ethernet(ip(IP_VICTIM, IP_ATTACKER, segment))

    c_end, s_end = c + 1 + len(req), s + 1 + len(resp)   # SYN và FIN tốn 1 seq
    return [
        ("syn", to_server(SYN, b"", c, 0), 0),
        ("syn-ack", to_client(SYN_ACK, b"", s, c + 1), 0),
        ("ack", to_server(ACK, b"", c + 1, s + 1), 0),
        ("request", to_server(PSH_ACK, req, c + 1, s + 1), 0),
        ("response", to_client(PSH_ACK, resp, s + 1, c_end), 0),
        ("fin-ack-client", to_server(FIN_ACK, b"", c_end, s_end), 0),
        ("fin-ack-server", to_client(FIN_ACK, b"", s_end, c_end + 1), 0),
        ("ack-last", to_server(ACK, b"", c_end + 1, s_end + 1), 0),
    ]


# --- từng test case ---------------------------------------------------------

def tc05():
    """TC-05 hướng rule: một phiên HTTP, request đi `->` server, response đi về.
    Cả hai đều chứa "HTTP/1.1" nên rule `->`, `<>` và rule ngược hướng khác nhau
    ở số lần khớp."""
    return tcp_session(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n")


def tc06():
    """TC-06 Indexer: ba gói khác họ giao thức, cùng đi từ attacker tới victim.
    1 = TCP có payload tới :80, 2 = DNS query UDP tới :53, 3 = ICMP echo request.
    Rule của TC không có content, nên mỗi candidate qua header là một Detection Event."""
    http = tcp(b"GET / HTTP/1.1\r\n\r\n", sport=CLIENT_PORT, dport=SERVER_PORT, flags=PSH_ACK)
    dns = udp(dns_header(flags=0x0100, ancount=0) + QUESTION, sport=CLIENT_PORT, dport=53)
    echo = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"abcdefgh"    # type 8 code 0, id, seq
    return [
        ("tcp-80", ethernet(ip(IP_ATTACKER, IP_VICTIM, http)), 0),
        ("dns-query", ethernet(ip(IP_ATTACKER, IP_VICTIM, dns, PROTO_UDP)), 0),
        ("icmp-echo", ethernet(ip(IP_ATTACKER, IP_VICTIM, echo, PROTO_ICMP)), 0),
    ]


def tc07():
    """TC-07 header không khớp: một gói TCP tới :80 mang chuỗi "secret". Mọi rule của TC đều
    có cổng 80 ở một đầu nên Indexer vẫn trả chúng; IP/chiều lệch thì bị loại ở bước header."""
    segment = tcp(b"POST /login HTTP/1.1\r\n\r\nsecret=1", sport=CLIENT_PORT,
                  dport=SERVER_PORT, flags=PSH_ACK)
    return [("tcp-secret", ethernet(ip(IP_ATTACKER, IP_VICTIM, segment)), 0)]


def tc08():
    """TC-08 trạng thái flow: phiên HTTP GET/200 (8 gói, id 1-8) rồi một cặp DNS query/response
    (id 9, 10) cùng 5-tuple đảo chiều. Rule flow đo cả trạng thái TCP lẫn bộ đếm hai chiều của UDP."""
    records = tcp_session(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n")
    dport = CLIENT_PORT + 1
    query = dns_header(flags=0x0100, ancount=0) + QUESTION
    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + IP_VICTIM)   # trỏ về tên ở byte 12
    response = dns_header(flags=0x8180, ancount=1) + QUESTION + answer
    q = ethernet(ip(IP_ATTACKER, IP_VICTIM, udp(query, sport=dport, dport=53), PROTO_UDP))
    r = ethernet(ip(IP_VICTIM, IP_ATTACKER, udp(response, sport=53, dport=dport), PROTO_UDP))
    return records + [("dns-query", q, 0), ("dns-response", r, 0)]


def tc09():
    """TC-09 nocase: một gói có `/Admin` (A hoa, còn lại thường) để phân biệt hoa/thường."""
    segment = tcp(b"GET /Admin HTTP/1.1\r\nHost: victim\r\n\r\n", sport=CLIENT_PORT,
                  dport=SERVER_PORT, flags=PSH_ACK)
    return [("get-admin", ethernet(ip(IP_ATTACKER, IP_VICTIM, segment)), 0)]


def tc10():
    """TC-10 offset/depth: một gói `GET /index.html HTTP/1.1…`. Byte 0-2 = `GET`, byte 16-19 = `HTTP`
    (đếm: `GET ` 0-3, `/index.html` 4-14, dấu cách 15), nên mỗi rule chọn một cửa sổ khác nhau."""
    segment = tcp(b"GET /index.html HTTP/1.1\r\nHost: victim\r\n\r\n", sport=CLIENT_PORT,
                  dport=SERVER_PORT, flags=PSH_ACK)
    return [("get-index", ethernet(ip(IP_ATTACKER, IP_VICTIM, segment)), 0)]


def tc11():
    """TC-11 distance/within: payload 31 byte `GET /aaaaaaaaaaaa?r=GET /../etc`. `GET` ở byte 0 và 20
    (lần đầu là "mồi"), `../` duy nhất ở byte 25. Đếm: `GET /` 0-4, 12 chữ `a` 5-16, `?r=` 17-19."""
    segment = tcp(b"GET /aaaaaaaaaaaa?r=GET /../etc", sport=CLIENT_PORT,
                  dport=SERVER_PORT, flags=PSH_ACK)
    return [("get-decoy", ethernet(ip(IP_ATTACKER, IP_VICTIM, segment)), 0)]


def tc12():
    """TC-12 flags và dsize: 6 gói TCP rồi 1 gói UDP, id 1-7. 1 SYN, 2 SYN-ACK, 3 ACK, 4 PSH-ACK 10 byte,
    5 PSH-ACK 20 byte, 6 FIN-ACK (đều client -> server trừ gói 2), 7 UDP 5 byte tới :53. Độ dài 10 và 20 đặt ở
    đúng hai biên của `dsize:10<>20`."""
    c, s = CLIENT_ISN, SERVER_ISN
    ten, twenty = b"0123456789", b"abcdefghijklmnopqrst"

    def to_server(flags, payload, seq, ack):
        segment = tcp(payload, sport=CLIENT_PORT, dport=SERVER_PORT, flags=flags, seq=seq, ack=ack)
        return ethernet(ip(IP_ATTACKER, IP_VICTIM, segment))

    synack = tcp(b"", sport=SERVER_PORT, dport=CLIENT_PORT, flags=SYN_ACK, seq=s, ack=c + 1)
    datagram = udp(b"abcde", sport=CLIENT_PORT + 1, dport=53)
    return [
        ("syn", to_server(SYN, b"", c, 0), 0),
        ("syn-ack", ethernet(ip(IP_VICTIM, IP_ATTACKER, synack)), 0),
        ("ack", to_server(ACK, b"", c + 1, s + 1), 0),
        ("data-10", to_server(PSH_ACK, ten, c + 1, s + 1), 0),
        ("data-20", to_server(PSH_ACK, twenty, c + 11, s + 1), 0),
        ("fin-ack", to_server(FIN_ACK, b"", c + 31, s + 1), 0),
        ("udp-5", ethernet(ip(IP_ATTACKER, IP_VICTIM, datagram, PROTO_UDP)), 0),
    ]


def tc13():
    """TC-13 nhiều rule cùng khớp: một gói `GET /../etc/passwd HTTP/1.1…`, vừa có `GET`, vừa có `../`,
    vừa có payload (dsize > 0)."""
    segment = tcp(b"GET /../etc/passwd HTTP/1.1\r\nHost: victim\r\n\r\n", sport=CLIENT_PORT,
                  dport=SERVER_PORT, flags=PSH_ACK)
    return [("get-traversal", ethernet(ip(IP_ATTACKER, IP_VICTIM, segment)), 0)]


def tc14():
    """TC-14 Detection Event: phiên HTTP 8 gói (id 1-8), request `GET /../../etc/passwd HTTP/1.1…` ở gói 4.
    `../` đầu tiên ở byte 5. Gói 1 (SYN) là gói duy nhất rule không-content `flags:S; dsize:0` của TC khớp."""
    return tcp_session(b"GET /../../etc/passwd HTTP/1.1\r\nHost: victim\r\n\r\n",
                       b"HTTP/1.1 404 Not Found\r\n\r\n")


# Tên thư mục -> (hàm dựng). Thêm TC mới = thêm một dòng.
CASES = {
    "TC-05": ("TC-05_direction", tc05),
    "TC-06": ("TC-06_indexer", tc06),
    "TC-07": ("TC-07_header-mismatch", tc07),
    "TC-08": ("TC-08_flow-state", tc08),
    "TC-09": ("TC-09_nocase", tc09),
    "TC-10": ("TC-10_offset-depth", tc10),
    "TC-11": ("TC-11_distance-within", tc11),
    "TC-12": ("TC-12_flags-dsize", tc12),
    "TC-13": ("TC-13_multi-match", tc13),
    "TC-14": ("TC-14_detection-event", tc14),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cases", nargs="*", metavar="TC-nn",
                        help="test case cần sinh (mặc định: tất cả trong CASES)")
    parser.add_argument("--out-dir", default="TEST/BT3", type=Path,
                        help="thư mục chứa các TC-nn_… (mặc định TEST/BT3)")
    parser.add_argument("--check", action="store_true",
                        help="chỉ in sha256 và bảng gói, không ghi tệp")
    args = parser.parse_args()

    unknown = [name for name in args.cases if name not in CASES]
    if unknown:
        parser.error(f"không có test case {unknown}; có: {sorted(CASES)}")

    for name in args.cases or sorted(CASES):
        folder, build = CASES[name]
        records = build()
        blob = pcap_bytes(LINKTYPE_ETHERNET, records)
        path = args.out_dir / folder / "input.pcap"
        if not args.check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
        print(f"{'(check) ' if args.check else ''}{path}  "
              f"{len(records)} gói  {len(blob)} byte")
        print(f"    sha256 {hashlib.sha256(blob).hexdigest()}")
        for index, (label, data, _cut) in enumerate(records, start=1):
            print(f"    {index:2}. {label:16} {len(data):4} byte")


if __name__ == "__main__":
    main()
