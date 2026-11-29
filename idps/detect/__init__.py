"""Tầng phát hiện (bài 3): nạp rule Snort, đối chiếu event chuẩn hoá, sinh Detection Event.

Chỉ được import `idps.core` và thư viện chuẩn (đề §6): module ở đây chỉ nhận
event dạng dict và flow context dạng dict do `main.py` tiêm vào, không biết
Scapy, capture, decode hay process.
"""
