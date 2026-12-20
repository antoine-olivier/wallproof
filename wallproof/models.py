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

# Cisco IOS symbolic destination port aliases and their valid L4 protocol sets.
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

# Protocol compatibility for Cisco IOS symbolic ports: TCP (6), UDP (17), or both.
PORT_PROTOS: dict[str, frozenset[int]] = {
    "ftp-data": frozenset({6}),
    "ftp": frozenset({6}),
    "ssh": frozenset({6}),
    "telnet": frozenset({6}),
    "smtp": frozenset({6}),
    "tacacs": frozenset({6, 17}),
    "domain": frozenset({6, 17}),
    "dns": frozenset({6, 17}),
    "bootps": frozenset({17}),
    "bootpc": frozenset({17}),
    "tftp": frozenset({17}),
    "http": frozenset({6}),
    "www": frozenset({6}),
    "pop3": frozenset({6}),
    "ntp": frozenset({17}),
    "imap": frozenset({6}),
    "imap4": frozenset({6}),
    "snmp": frozenset({17}),
    "snmptrap": frozenset({17}),
    "bgp": frozenset({6}),
    "ldap": frozenset({6, 17}),
    "https": frozenset({6}),
    "isakmp": frozenset({17}),
    "syslog": frozenset({17}),
    "ldaps": frozenset({6}),
    "non500-isakmp": frozenset({17}),
}

L4_PORT_SPANS: frozenset[Span] = frozenset({(6, 7), (17, 18)})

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


class _IptPolicyId(str):
    """Internal str subclass tagging genuine iptables-save terminal `:CHAIN` fallback policies."""

    __slots__ = ()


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


def validate_policy_text(text: str) -> str:
    """Validate raw policy text type, byte ceiling, NUL bytes, and strip UTF-8 BOM."""
    if not isinstance(text, str):
        raise ValueError(f"expected policy text string, got {type(text).__name__}")
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError(f"policy input exceeds {MAX_INPUT_BYTES} byte safety limit")
    if "\x00" in text:
        raise ValueError("NUL byte is not allowed in policy input")
    return text.lstrip("\ufeff")


def split_strict_lines(text: str) -> list[str]:
    """Split policy text strictly on LF/CRLF; fail closed on control or non-ASCII whitespace.

    Python's str.splitlines(), str.split(), and str.isspace() accept exotic line breaks
    (\\x0b-\\x0c, \\x1c-\\x1e, \\x85, U+2028, U+2029, bare \\r) AND non-ASCII/control whitespace
    (NBSP U+00A0, \\x1f, U+2000-U+200A, U+3000), whereas C parsers (iptables-restore) split
    strictly on '\\n' and ASCII space/tab. Failing closed prevents comment/argument smuggling.
    """
    normalized = text.replace("\r\n", "\n")
    for ch in normalized:
        if ch in {" ", "\t", "\n"}:
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch.isspace():
            raise ValueError(f"unsupported control or non-ASCII whitespace U+{code:04X} in policy input")
    return normalized.split("\n")


def split_ascii_tokens(line: str) -> list[str]:
    """Split a line strictly on ASCII spaces and tabs (matching C parsers, never Unicode isspace)."""
    tokens: list[str] = []
    idx = 0
    n = len(line)
    while idx < n:
        while idx < n and line[idx] in {" ", "\t"}:
            idx += 1
        if idx >= n:
            break
        start = idx
        while idx < n and line[idx] not in {" ", "\t"}:
            idx += 1
        tokens.append(line[start:idx])
    return tokens


def _validate_rule_id(rid: Any, label: str) -> None:
    """Validate that a rule identifier is a non-blank UTF-8-encodable string (no surrogates)."""
    if not isinstance(rid, str):
        raise ValueError(f"{label}: rule id must be str, got {type(rid).__name__}")
    if not rid.strip():
        raise ValueError(f"{label}: rule id must be non-blank")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in rid):
        raise ValueError(f"{label}: rule id contains invalid Unicode surrogate")


def _validate_icmp_family(proto: Span, fam: int, rid: str) -> None:
    """Enforce strict IPv4 for ICMPv4 (1) and strict IPv6 for ICMPv6 (58), rejecting af=0 too."""
    if proto == (1, 2) and fam != 4:
        raise ValueError(f"rule {rid}: ICMPv4 protocol (1) requires IPv4 family (af=4)")
    if proto == (58, 59) and fam != 6:
        raise ValueError(f"rule {rid}: ICMPv6 protocol (58) requires IPv6 family (af=6)")


def validate_raw_rules(rules: list[Rule]) -> None:
    """Validate top-level Rule tuples passed to direct Python APIs (strict af, bool, spans)."""
    if not isinstance(rules, (list, tuple)):
        raise ValueError(f"expected rule sequence, got {type(rules).__name__}")
    for idx, item in enumerate(rules):
        if type(item) is not tuple or len(item) != 4:
            raise ValueError(f"rule[{idx}]: expected 4-tuple (id, allow, af, box)")
        rid, allow, fam, box = item
        _validate_rule_id(rid, f"rule[{idx}]")
        if type(allow) is not bool:
            raise ValueError(f"rule {rid}: allow must be strict bool, got {type(allow).__name__}")
        if type(fam) is not int or fam not in {0, 4, 6}:
            raise ValueError(f"rule {rid}: unsupported IP family {fam!r} (expected 0, 4, or 6)")
        if type(box) is not tuple or len(box) != 4:
            raise ValueError(f"rule {rid}: expected 4D box tuple")
        proto, port, src, dst = box
        for dim, span, limit in ((0, proto, 256), (1, port, 65536)):
            if type(span) is not tuple or len(span) != 2:
                raise ValueError(f"rule {rid}: invalid span on dim {dim}: {span!r}")
            lo, hi = span
            if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= limit:
                raise ValueError(f"rule {rid}: invalid half-open span ({lo!r}, {hi!r}) on dim {dim}")
        if port != (0, 65536) and proto not in L4_PORT_SPANS:
            raise ValueError(f"rule {rid}: destination ports are only valid for TCP/UDP")
        _validate_icmp_family(proto, fam, rid)
        ip_limit = 1 << (32 if fam == 4 else 128)
        for dim, span in ((2, src), (3, dst)):
            if span is None:
                continue
            if fam == 0:
                raise ValueError(f"rule {rid}: dual-stack af=0 rule cannot carry explicit IP span on dim {dim}")
            if type(span) is not tuple or len(span) != 2:
                raise ValueError(f"rule {rid}: invalid IP span on dim {dim}: {span!r} (use None for wildcard)")
            lo, hi = span
            if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= ip_limit:
                raise ValueError(f"rule {rid}: invalid half-open IP span ({lo!r}, {hi!r}) on dim {dim}")


def validate_family_rules(rules: list[FamilyRule] | tuple[FamilyRule, ...], af: int) -> None:
    """Validate raw half-open 4D spans on direct API calls (lo < hi within domain bounds)."""
    af_val = validate_af(af)
    if not isinstance(rules, (list, tuple)):
        raise ValueError(f"expected family rule sequence, got {type(rules).__name__}")
    hi_ip = 1 << (32 if af_val == 4 else 128)
    limits = (256, 65536, hi_ip, hi_ip)
    for idx, item in enumerate(rules):
        if type(item) is not tuple or len(item) != 3:
            raise ValueError(f"rule[{idx}]: expected 3-tuple (id, allow, box)")
        rid, allow, box = item
        _validate_rule_id(rid, f"rule[{idx}]")
        if type(allow) is not bool:
            raise ValueError(f"expected boolean for rule {rid} allow, got {type(allow).__name__}: {allow!r}")
        if type(box) is not tuple or len(box) != 4:
            raise ValueError(f"rule {rid}: expected 4D box tuple")
        for dim, span in enumerate(box):
            if type(span) is not tuple or len(span) != 2:
                raise ValueError(f"rule {rid}: invalid span on dim {dim}: {span!r}")
            lo, hi = span
            if type(lo) is not int or type(hi) is not int:
                raise ValueError(f"rule {rid}: span bounds must be strict int on dim {dim}")
            if not 0 <= lo < hi <= limits[dim]:
                raise ValueError(f"rule {rid}: invalid half-open span ({lo}, {hi}) on dim {dim}")
        if box[1] != (0, 65536) and box[0] not in L4_PORT_SPANS:
            raise ValueError(f"rule {rid}: destination ports are only valid for TCP/UDP")
        _validate_icmp_family(box[0], af_val, rid)
