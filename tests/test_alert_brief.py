"""Bài 4 — dòng ngắn (task 3.2): idps/alert/brief.py."""
import random

from idps.alert.aggregate import ALERT_KEYS
from idps.alert.brief import brief_line


def mk(**over):
    a = dict.fromkeys(ALERT_KEYS)
    a.update(alert_id="A000002", severity="CRITICAL", sid=1000001,
             message="Directory traversal detected", src_ip="10.10.0.10", src_port=40000,
             dst_ip="10.20.0.10", dst_port=80, protocol="TCP", application_protocol="HTTP", count=1)
    a.update(over)
    return a


def test_design_sample_exact():
    assert brief_line(mk()) == ('[A000002] CRITICAL sid=1000001 "Directory traversal detected" '
                                "10.10.0.10:40000 -> 10.20.0.10:80 TCP/HTTP count=1")


def test_null_message_is_dash_without_quotes():
    assert ' sid=1000001 - 10.10.0.10' in brief_line(mk(message=None))


def test_null_ports_are_dash():
    assert "10.10.0.10:- -> 10.20.0.10:- TCP" in brief_line(mk(src_port=None, dst_port=None))


def test_null_protocols_are_dash_per_side():
    assert brief_line(mk(application_protocol=None)).endswith(" TCP/- count=1")
    assert brief_line(mk(protocol=None)).endswith(" -/HTTP count=1")
    assert brief_line(mk(protocol=None, application_protocol=None)).endswith(" -/- count=1")


def test_control_and_unicode_message_is_one_ascii_line():
    out = brief_line(mk(message="a\nb\x1b[0m é\x7f"))
    assert "\n" not in out and out.isascii()
    assert '"a\\nb\\u001b[0m \\u00e9\\u007f"' in out


def test_property_13_brief_line_is_printable_ascii():
    rng = random.Random(13)
    pool = ["a", "Z", " ", '"', "\\", "\n", "\r", "\t", "\x1b", "\x00", "\x7f", "é", "☃", "\U0001F600"]
    for _ in range(500):
        text = lambda: "".join(rng.choice(pool) for _ in range(rng.randint(0, 12)))
        pick = lambda: rng.choice([None, text()])
        out = brief_line(mk(message=pick(), protocol=pick(), application_protocol=pick(),
                            src_port=rng.choice([None, 1]), dst_port=rng.choice([None, 65535])))
        assert all(" " <= c <= "~" for c in out)
        assert out.startswith("[A000002] CRITICAL sid=1000001 ")
    out = brief_line(mk(message=None, protocol=None, application_protocol=None,
                        src_port=None, dst_port=None))
    assert out == "[A000002] CRITICAL sid=1000001 - 10.10.0.10:- -> 10.20.0.10:- -/- count=1"
