"""Core types, constants, and strict input-validation helpers for wallproof."""

from __future__ import annotations

import ipaddress
from typing import Any

Span = tuple[int, int]
OptSpan = Span | None
Box4D = tuple[Span, Span, OptSpan, OptSpan]
FullBox4D = tuple[Span, Span, Span, Span]
Rule = tuple[str, bool, int, Box4D]
FamilyRule = tuple[str, bool, FullBox4D]

VERSION = "2.0.0"

# Canonical protocol spans [lo, hi). Wildcards span the full 8-bit protocol space [0, 256).
PROTOS: dict[str, Span] = {
    "any": (0, 256),
    "ip": (0, 256),
    "ipv6": (0, 256),
    "all": (0, 256),
    "-1": (0, 256),
    "icmp": (1, 2),
    "igmp": (2, 3),
    "tcp": (6, 7),
    "udp": (17, 18),
    "gre": (47, 48),
    "esp": (50, 51),
    "ah": (51, 52),
    "icmpv6": (58, 59),
    "ospf": (89, 90),
    "sctp": (132, 133),
}

# Reverse map from single protocol number to human-readable canonical name.
PNAME: dict[int, str] = {
    span[0]: name for name, span in PROTOS.items() if span[1] == span[0] + 1
}

# Cisco IOS symbolic destination port aliases.
PORTS: dict[str, int] = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "tacacs": 49,
    "domain": 53,
    "dns": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "http": 80,
    "www": 80,
    "pop3": 110,
    "ntp": 123,
    "imap": 143,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "isakmp": 500,
    "syslog": 514,
    "ldaps": 636,
    "non500-isakmp": 4500,
}

# Stateful or L3-option keywords outside our stateless 4-tuple model; must fail closed.
UNSUP: frozenset[str] = frozenset({
    "established",
    "reflect",
    "time-range",
    "neq",
    "dscp",
    "tos",
    "fragments",
})

IP: dict[int, type[ipaddress.IPv4Address] | type[ipaddress.IPv6Address]] = {
    4: ipaddress.IPv4Address,
    6: ipaddress.IPv6Address,
}

MAX_COLLECT_BOXES = 128
MAX_INPUT_BYTES = 10_000_000


class BudgetExceeded(Exception):
    """Raised when the FDD internal state budget (--max-states) is exhausted (CLI exit 3)."""


def require_strict_int(value: Any, field: str) -> int:
    """Validate that value is a genuine JSON/Python integer (rejects bool, float, str, None).

    Python's bool subclasses int, so isinstance(True, int) is True; rejecting bool explicitly
    prevents malformed JSON like {"RuleNumber": true} or {"From": 443.9} from silently passing.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"expected integer for {field}, got {type(value).__name__}: {value!r}")
    return value


def require_strict_bool(value: Any, field: str) -> bool:
    """Validate that value is an explicit boolean (rejects string 'false', 0, 1, None).

    In Python bool('false') evaluates to True, which would silently invert an AWS NACL entry's
    ingress/egress direction on malformed JSON.
    """
    if not isinstance(value, bool):
        raise ValueError(f"expected boolean for {field}, got {type(value).__name__}: {value!r}")
    return value


def validate_max_states(max_states: int) -> int:
    """Validate that max_states is a strictly positive integer."""
    val = require_strict_int(max_states, "max_states")
    if val <= 0:
        raise ValueError(f"max_states must be positive, got {val}")
    return val


def validate_af(af: int) -> int:
    """Validate that an IP address family is explicitly 4 (IPv4) or 6 (IPv6)."""
    val = require_strict_int(af, "af")
    if val not in {4, 6}:
        raise ValueError(f"unsupported IP family: {val} (expected 4 or 6)")
    return val


def tick(budget: list[int]) -> None:
    """Consume one internal FDD state or fail closed with BudgetExceeded."""
    budget[0] -= 1
    if budget[0] < 0:
        raise BudgetExceeded()


def validate_family_rules(rules: list[FamilyRule], af: int) -> None:
    """Validate raw half-open 4D spans on direct API calls (lo < hi within domain bounds)."""
    af_val = validate_af(af)
    hi_ip = 1 << (32 if af_val == 4 else 128)
    limits = (256, 65536, hi_ip, hi_ip)
    for rid, allow, box in rules:
        if type(allow) is not bool:
            raise ValueError(f"expected boolean for rule {rid} allow, got {type(allow).__name__}: {allow!r}")
        if len(box) != 4:
            raise ValueError(f"rule {rid}: expected 4D box, got {len(box)}")
        for dim, span in enumerate(box):
            if type(span) is not tuple or len(span) != 2:
                raise ValueError(f"rule {rid}: invalid span on dim {dim}: {span!r}")
            lo, hi = span
            if type(lo) is not int or type(hi) is not int:
                raise ValueError(f"rule {rid}: span bounds must be strict int on dim {dim}")
            if not 0 <= lo < hi <= limits[dim]:
                raise ValueError(f"rule {rid}: invalid half-open span ({lo}, {hi}) on dim {dim}")
