#!/usr/bin/env python3
"""T7.4 — sinh PCAP cho T14 (event malformed): một packet hỏng + một packet hợp lệ.

**Vì sao không copy tệp của TC-12.** T14 chỉ cần **một** hình dạng trong mười
packet hỏng của bài 1: `ipv4-truncated-header` — Ethernet hợp lệ nhưng chỉ còn
12 byte cho header IPv4, nên parser dừng ở tầng mạng và event ra **không có**
`transport_proto`, **không có** port. Đó đúng là event mà Preprocessor phải chấm
`invalid` và FlowTracker phải trả `flow_id` = `null`. Chín packet kia hỏng ở
tầng khác, để chung thì `output.jsonl` của T14 có 10 dòng mà 9 dòng không liên
quan tới điều đang kiểm.

**Vì sao không `editcap -r … 1-1`.** `editcap` ghi ra **pcapng** và nhúng cả
chuỗi phiên bản của chính nó vào tệp, nên (a) bài 1 chỉ đọc PCAP cổ điển
(Phụ lục D) và (b) `md5sum` đổi khi máy khác có `editcap` phiên bản khác —
bằng chứng không còn tái lập được. Dựng lại từ **cùng** bộ ghép header của bài 1
thì packet 1 giống TC-12 packet 1 **từng byte** mà tệp vẫn tất định.

**Vì sao có packet thứ hai hợp lệ.** REQ-26.4 đòi "ghi lý do rồi **tiếp tục với
event kế tiếp**". Một PCAP chỉ có packet hỏng không chứng minh được nửa sau của
câu đó: không có event kế tiếp nào để xem nó có được xử lý bình thường không.
Packet 2 là một `GET / HTTP/1.1` đủ ba tầng, nên nếu nó nhận `flow_id` = 1 thì
chuỗi xử lý đã không bị packet 1 làm hỏng trạng thái.

**Vì sao ca "sai kiểu dữ liệu" KHÔNG có ở đây.** Port là chuỗi, timestamp là số
— không PCAP nào sinh ra được hình dạng đó: bài 1 đọc port bằng `struct.unpack`
nên nó luôn là `int`, muốn có `str` thì phải dựng bản ghi trong Python. Ca đó
nằm ở `tests/test_preprocessor.py` (`-k wrong_type`), đúng ranh giới REQ-38.7.

**Tất định:** timestamp là hằng số (`BASE_TS_SEC` + index × 1000 µs, cùng quy
ước với `make_bad_pcaps.py`). Chạy hai lần → `sha256sum` giống nhau (I-21).

Chạy:  python tests/tools/make_t14_pcap.py          # ghi vào TEST/Bai-tap-02/
       python tests/tools/make_t14_pcap.py --check  # in sha256, không ghi
"""
import argparse
import hashlib
from pathlib import Path

# Xem ghi chú import ở `make_timeout_pcap.py`: chạy script trực tiếp thì thư mục
# của nó nằm ở sys.path[0]. Dùng lại `pcap_bytes` nguyên vẹn vì T14 không cần
# điều khiển khoảng thời gian giữa hai packet (khác T12).
from make_bad_pcaps import (LINKTYPE_ETHERNET, ethernet, ipv4, pcap_bytes, tcp)


def t14_records():
    """Hai bản ghi: packet 1 hỏng ở tầng mạng, packet 2 hợp lệ cả ba tầng.

    `bytes(range(12))` là đúng payload mà TC-12 dùng cho `ipv4-truncated-header`:
    12 byte đầu tiên 0x00…0x0B. Byte đầu 0x00 nên `version`/`ihl` cũng vô nghĩa,
    nhưng chỗ parser dừng trước tiên là độ dài: cần 20 byte, chỉ có 12.
    """
    return [
        ("ipv4-truncated-header", ethernet(bytes(range(12))), 0),
        ("http-get-valid", ethernet(ipv4(tcp(b"GET / HTTP/1.1\r\n\r\n"))), 0),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out-dir", default="TEST/Bai-tap-02", type=Path,
                        help="thư mục chứa T14_… (mặc định TEST/Bai-tap-02)")
    parser.add_argument("--check", action="store_true",
                        help="chỉ in sha256 và bảng packet, không ghi file")
    args = parser.parse_args()

    records = t14_records()
    blob = pcap_bytes(LINKTYPE_ETHERNET, records)
    path = args.out_dir / "T14_malformed-event/input.pcap"
    if not args.check:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    print(f"{'(check) ' if args.check else ''}{path}  "
          f"linktype={LINKTYPE_ETHERNET}  {len(records)} record  {len(blob)} byte")
    print(f"    sha256 {hashlib.sha256(blob).hexdigest()}")
    for index, (name, data, _cut) in enumerate(records, start=1):
        print(f"    {index:2}. {name:24} {len(data):4} byte")


if __name__ == "__main__":
    main()
