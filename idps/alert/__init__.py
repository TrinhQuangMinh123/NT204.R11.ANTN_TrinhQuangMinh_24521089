"""Bài 4 — Alert: nhận Detection Event (dict), kiểm, gán severity, lọc, gom nhóm, lưu.

Package này chỉ phụ thuộc idps.core và thư viện chuẩn (design D25, P17): nó không
biết engine bài 3 tồn tại, nên cùng một AlertManager nhận được event từ engine
lẫn từ tệp `--alerts-from`.
"""
