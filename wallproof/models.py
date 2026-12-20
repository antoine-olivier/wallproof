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

# Canonical protocol spans [lo, hi). Wildcards span the full 8-bit protocol space [0, 256).
PROTOS: dict[str, Span] = {
    "any": (0, 256),
    "ip": (0, 256),
    "ipv6": (0, 256),
    "all": (0, 256),
    "-1": (0, 256),
    "icmp": (1, 2),
    "tcp": (6, 7),
    "udp": (17, 18),
    "gre": (47, 48),
    "esp": (50, 51),
    "icmpv6": (58, 59),
}

# Reverse map from single protocol number to human-readable canonical name.
PNAME: dict[int, str] = {
    span[0]: name for name, span in PROTOS.items() if span[1] == span[0] + 1
}

# Cisco IOS symbolic destination port aliases.
PORTS: dict[str, int] = {
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "dns": 53,
    "http": 80,
    "www": 80,
    "ntp": 123,
    "snmp": 161,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "syslog": 514,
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
