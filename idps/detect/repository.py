"""Repository + Indexer: chọn candidate rules từ header, không duyệt cả bộ (design §Repository, ADR-34).

Mỗi rule `tcp`/`udp` nằm trong đúng MỘT nhóm, chọn theo port của rule:
  1. port đích là một số  -> `by_port[proto][port đích]`
  2. không thì port nguồn là một số -> `by_port[proto][port nguồn]`
  3. không thì có khoảng port -> `ranges[proto]`
  4. còn lại (cả hai `any`) -> `any_port[proto]`
Rule `ip` nằm riêng trong `ip_rules`. Chỉ mục chỉ nhìn protocol và port; IP để bước so khớp header.
"""


def _contains(spec, port):
    return spec.low <= port <= spec.high


def _port_may_match(rule, sp, dp):
    """Rule nhóm `ranges`: port của event có thể thoả header không (kể cả chiều hoán đổi của `<>`)."""
    if _contains(rule.src_ports, sp) and _contains(rule.dst_ports, dp):
        return True
    return rule.direction == "<>" and _contains(rule.dst_ports, sp) and _contains(rule.src_ports, dp)


class Repository:
    """Tập rule valid + enabled, bất biến sau khi dựng."""

    def __init__(self, rules):
        self._rules = tuple(rules)
        self._ip_rules = []
        self._by_port = {"tcp": {}, "udp": {}}
        self._ranges = {"tcp": [], "udp": []}
        self._any_port = {"tcp": [], "udp": []}
        for rule in self._rules:
            self._index(rule)

    def _index(self, rule):
        proto = rule.protocol
        if proto == "ip":
            self._ip_rules.append(rule)
        elif rule.dst_ports.kind == "single":
            self._by_port[proto].setdefault(rule.dst_ports.low, []).append(rule)
        elif rule.src_ports.kind == "single":
            self._by_port[proto].setdefault(rule.src_ports.low, []).append(rule)
        elif "range" in (rule.src_ports.kind, rule.dst_ports.kind):
            self._ranges[proto].append(rule)
        else:
            self._any_port[proto].append(rule)

    def size(self):
        return len(self._rules)

    def candidates(self, view):
        """Rule có thể khớp header của `view`, tăng dần theo `order`, không trùng. Không ném."""
        proto, sp, dp = view.proto, view.src_port, view.dst_port
        if proto not in ("tcp", "udp") or sp is None or dp is None:
            return sorted(self._ip_rules, key=lambda r: r.order)       # Requirement 6.5
        found = list(self._ip_rules) + self._any_port[proto]
        for port in {sp, dp}:               # tập: sp == dp thì chỉ tra một lần, tránh trùng
            found.extend(self._by_port[proto].get(port, ()))
        found.extend(r for r in self._ranges[proto] if _port_may_match(r, sp, dp))
        return sorted(found, key=lambda r: r.order)
