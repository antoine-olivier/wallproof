"""Fail-closed Linux iptables-save and ip6tables-save (*filter table) policy parser."""

from __future__ import annotations

import re

from .models import (
    L4_PORT_SPANS,
    OptSpan,
    Rule,
    Span,
    _IptPolicyId,
    require_strict_bool,
    split_strict_lines,
    validate_policy_text,
)
from .parsers import make_rule, net_range, parse_proto, port_span

_IPT_START_TOKENS: frozenset[str] = frozenset({"-A", "-P", "-I", "-D", "-R", "-N", "-F", "-X"})
_KNOWN_IPT_TABLES: frozenset[str] = frozenset({"filter", "nat", "mangle", "raw", "security"})
_BUILTIN_CHAINS_BY_TABLE: dict[str, frozenset[str]] = {
    "filter": frozenset({"INPUT", "FORWARD", "OUTPUT"}),
    "nat": frozenset({"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"}),
    "mangle": frozenset({"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}),
    "raw": frozenset({"PREROUTING", "OUTPUT"}),
    "security": frozenset({"INPUT", "FORWARD", "OUTPUT"}),
}
_IPT_REJECT_V4: frozenset[str] = frozenset({
    "icmp-net-unreachable",
    "icmp-host-unreachable",
    "icmp-port-unreachable",
    "icmp-proto-unreachable",
    "icmp-net-prohibited",
    "icmp-host-prohibited",
    "icmp-admin-prohibited",
})
_IPT_REJECT_V6: frozenset[str] = frozenset({
    "icmp6-no-route",
    "no-route",
    "icmp6-adm-prohibited",
    "adm-prohibited",
    "icmp6-addr-unreachable",
    "addr-unreach",
    "icmp6-port-unreachable",
    "port-unreach",
})
_IPT_REJECT_TCP: frozenset[str] = frozenset({"tcp-reset"})
_IPT_RESERVED_TARGETS: frozenset[str] = frozenset({"ACCEPT", "DROP", "REJECT", "RETURN", "QUEUE"})
_IPT_BANNER_RE = re.compile(r"^#[ \t]*Generated[ \t]+by[ \t]+(iptables|ip6tables)-save(?:[ \t]|$)", re.IGNORECASE)


def _tokenize_iptables_line(raw: str, lineno: int) -> list[tuple[str, bool]]:
    """Tokenize an iptables-save line strictly on ASCII space/tab and double-quote semantics.

    Returns `[(token, was_quoted), ...]` so every structural directive, policy, counter, flag,
    and target can reject quoted tokens while double-quoted `--comment` values remain valid.
    """
    tokens: list[tuple[str, bool]] = []
    idx = 0
    n = len(raw)
    while idx < n:
        while idx < n and raw[idx] in {" ", "\t"}:
            idx += 1
        if idx >= n:
            break
        if raw[idx] == "#":
            break
        if raw[idx] == '"':
            idx += 1
            buf: list[str] = []
            closed = False
            while idx < n:
                ch = raw[idx]
                if ch == "\\":
                    if idx + 1 >= n or raw[idx + 1] not in {'"', "\\"}:
                        raise ValueError(f"line {lineno}: unsupported backslash escape in iptables-save quotes")
                    buf.append(raw[idx + 1])
                    idx += 2
                    continue
                if ch == '"':
                    closed = True
                    idx += 1
                    break
                buf.append(ch)
                idx += 1
            if not closed:
                raise ValueError(f"line {lineno}: unclosed double quote in iptables-save line")
            if idx < n and raw[idx] not in {" ", "\t"}:
                raise ValueError(f"line {lineno}: trailing text attached to closing quote in iptables-save line")
            tokens.append(("".join(buf), True))
            continue

        start = idx
        while idx < n and raw[idx] not in {" ", "\t"}:
            ch = raw[idx]
            if ch == "#":
                raise ValueError(f"line {lineno}: inline '#' comment must be preceded by ASCII whitespace")
            if ch in {"\\", "'", '"'}:
                raise ValueError(
                    f"line {lineno}: unsupported unquoted '{ch}' in iptables-save line (use double quotes)"
                )
            if ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F:
                raise ValueError(f"line {lineno}: unsupported control or non-ASCII whitespace U+{ord(ch):04X}")
            idx += 1
        tokens.append((raw[start:idx], False))
    return tokens


def looks_like_iptables(cleaned_text: str) -> bool:
    """Return True if non-empty, non-comment policy text uses iptables-save syntax."""
    for raw in cleaned_text.replace("\r\n", "\n").split("\n"):
        stripped = raw.strip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        first = stripped.split(" ", 1)[0].split("\t", 1)[0]
        if first.startswith(("*", ":", "[")) or first in _IPT_START_TOKENS or first == "COMMIT":
            return True
        return False
    return False


def _strict_ascii_port(token: str) -> int:
    """Parse a canonical ASCII base-10 non-negative integer port token (no leading zeros)."""
    if not (token.isascii() and token.isdigit()):
        raise ValueError(f"invalid iptables port value: {token!r}")
    if len(token) > 1 and token.startswith("0"):
        raise ValueError(f"iptables port must not contain leading zeros: {token!r}")
    return int(token)


def _parse_ipt_port_token(token: str) -> Span:
    """Parse an iptables port or lo:hi range token into a half-open span."""
    if not token:
        raise ValueError("empty iptables port token")
    if ":" in token:
        parts = token.split(":")
        if len(parts) != 2:
            raise ValueError(f"invalid iptables port range: {token!r}")
        lo_str, hi_str = parts
        if lo_str == "" and hi_str == "":
            raise ValueError("ambiguous empty iptables port range ':'")
        lo_val = 0 if lo_str == "" else _strict_ascii_port(lo_str)
        hi_val = 65535 if hi_str == "" else _strict_ascii_port(hi_str)
        return port_span(lo_val, hi_val)
    val = _strict_ascii_port(token)
    return port_span(val, val)


def _parse_multiport_dports(spec: str) -> list[Span]:
    """Parse comma-separated iptables multiport --dports (max 15 slots per netfilter)."""
    if not spec or not spec.strip():
        raise ValueError("empty --dports specification")
    spans: list[Span] = []
    slots = 0
    for item in spec.split(","):
        if not item:
            raise ValueError(f"empty entry in --dports: {spec!r}")
        span = _parse_ipt_port_token(item)
        slots += 2 if ":" in item else 1
        if slots > 15:
            raise ValueError(f"iptables multiport exceeds 15-slot limit: {spec!r}")
        spans.append(span)
    return spans


def _validate_counter_bracket(token: str, lineno: int) -> None:
    """Validate iptables-save [packets:bytes] counter bracket."""
    if not (token.startswith("[") and token.endswith("]") and ":" in token):
        raise ValueError(f"line {lineno}: invalid iptables counter bracket {token!r}")
    pkts, nbytes = token[1:-1].split(":", 1)
    if not (pkts.isascii() and pkts.isdigit() and nbytes.isascii() and nbytes.isdigit()):
        raise ValueError(f"line {lineno}: invalid iptables counter values {token!r}")


def _parse_append_rule(tokens: list[str], lineno: int) -> tuple[str, list[Rule]]:
    """Parse and validate a single -A <CHAIN> rule; returns `(chain_name, normalized_rules)`."""
    if len(tokens) < 3:
        raise ValueError(f"line {lineno}: truncated iptables -A rule")
    chain_name = tokens[1]

    proto: Span = (0, 256)
    proto_seen = False
    proto_af = 0
    src: OptSpan = None
    saf = 0
    src_seen = False
    dst: OptSpan = None
    daf = 0
    dst_seen = False
    dports: list[Span] | None = None
    used_multiport_dports = False
    used_single_dport = False
    action: bool | None = None
    is_reject = False
    reject_with: str | None = None
    comment_seen = False
    active_modules: set[str] = set()

    idx = 2
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "!":
            raise ValueError(f"line {lineno}: negated iptables match '!' is not supported")

        if tok in {"-p", "--protocol"}:
            if proto_seen or idx + 1 >= n:
                raise ValueError(f"line {lineno}: invalid or duplicate {tok}")
            raw_proto = tokens[idx + 1]
            if raw_proto == "!":
                raise ValueError(f"line {lineno}: negated protocol '!' is not supported")
            low_p = raw_proto.lower()
            if low_p in {"ipv6", "-1", "any", "ip"}:
                raise ValueError(
                    f"line {lineno}: invalid or ambiguous iptables protocol {raw_proto!r}"
                )
            if low_p == "0":
                proto = (0, 256)
            elif low_p == "ipv6-icmp":
                proto = (58, 59)
                proto_af = 6
            else:
                proto = parse_proto(raw_proto, allow_minus_one=False)
                if proto == (58, 59):
                    proto_af = 6
                elif proto == (1, 2):
                    proto_af = 4
            proto_seen = True
            idx += 2
        elif tok in {"-s", "--source", "--src"}:
            if src_seen or idx + 1 >= n:
                raise ValueError(f"line {lineno}: invalid or duplicate {tok}")
            if "," in tokens[idx + 1]:
                raise ValueError(f"line {lineno}: comma-separated source addresses are not supported")
            src, saf = net_range(tokens[idx + 1], allow_dotted_netmask=True)
            src_seen = True
            idx += 2
        elif tok in {"-d", "--destination", "--dst"}:
            if dst_seen or idx + 1 >= n:
                raise ValueError(f"line {lineno}: invalid or duplicate {tok}")
            if "," in tokens[idx + 1]:
                raise ValueError(f"line {lineno}: comma-separated destination addresses are not supported")
            dst, daf = net_range(tokens[idx + 1], allow_dotted_netmask=True)
            dst_seen = True
            idx += 2
        elif tok in {"-m", "--match"}:
            if idx + 1 >= n:
                raise ValueError(f"line {lineno}: missing module name after {tok}")
            mod = tokens[idx + 1].lower()
            if mod not in {"tcp", "udp", "multiport", "comment"}:
                raise ValueError(f"line {lineno}: unsupported stateful/extended iptables module '{mod}'")
            if mod in active_modules:
                raise ValueError(f"line {lineno}: duplicate iptables module '-m {mod}'")
            active_modules.add(mod)
            idx += 2
        elif tok == "--comment":
            if "comment" not in active_modules or comment_seen or idx + 1 >= n:
                raise ValueError(f"line {lineno}: --comment requires -m comment and a single value")
            comment_seen = True
            idx += 2
        elif tok in {"--dport", "--destination-port"}:
            if not proto_seen or proto not in L4_PORT_SPANS:
                raise ValueError(f"line {lineno}: {tok} requires preceding -p tcp or -p udp")
            if dports is not None or idx + 1 >= n:
                raise ValueError(f"line {lineno}: invalid or duplicate {tok}")
            dports = [_parse_ipt_port_token(tokens[idx + 1])]
            used_single_dport = True
            idx += 2
        elif tok in {"--dports", "--destination-ports"}:
            if not proto_seen or proto not in L4_PORT_SPANS:
                raise ValueError(f"line {lineno}: {tok} requires preceding -p tcp or -p udp")
            if "multiport" not in active_modules or dports is not None or idx + 1 >= n:
                raise ValueError(f"line {lineno}: invalid {tok} (requires -m multiport)")
            dports = _parse_multiport_dports(tokens[idx + 1])
            used_multiport_dports = True
            idx += 2
        elif tok in {"-j", "--jump"}:
            if action is not None or idx + 1 >= n:
                raise ValueError(f"line {lineno}: invalid or duplicate {tok}")
            target = tokens[idx + 1]
            if target == "ACCEPT":
                action = True
            elif target == "DROP":
                action = False
            elif target == "REJECT":
                action = False
                is_reject = True
            else:
                raise ValueError(f"line {lineno}: unsupported iptables jump target '{target}'")
            idx += 2
        elif tok == "--reject-with":
            if not is_reject or reject_with is not None or idx + 1 >= n:
                raise ValueError(f"line {lineno}: --reject-with requires -j REJECT and a single reject type")
            rej_val = tokens[idx + 1]
            if rej_val not in (_IPT_REJECT_V4 | _IPT_REJECT_V6 | _IPT_REJECT_TCP):
                raise ValueError(f"line {lineno}: invalid or unsupported --reject-with type {rej_val!r}")
            reject_with = rej_val
            idx += 2
        else:
            raise ValueError(f"line {lineno}: unsupported iptables option '{tok}'")

    if action is None:
        raise ValueError(f"line {lineno}: iptables rule missing required -j ACCEPT|DROP|REJECT target")
    if reject_with == "tcp-reset" and proto != (6, 7):
        raise ValueError(f"line {lineno}: --reject-with tcp-reset requires -p tcp")
    if reject_with in _IPT_REJECT_V4:
        if proto_af == 6:
            raise ValueError(f"line {lineno}: IPv4 --reject-with '{reject_with}' incompatible with IPv6 protocol")
        proto_af = 4
    elif reject_with in _IPT_REJECT_V6:
        if proto_af == 4:
            raise ValueError(f"line {lineno}: IPv6 --reject-with '{reject_with}' incompatible with IPv4 protocol")
        proto_af = 6
    if "tcp" in active_modules and proto != (6, 7):
        raise ValueError(f"line {lineno}: -m tcp requires -p tcp")
    if "udp" in active_modules and proto != (17, 18):
        raise ValueError(f"line {lineno}: -m udp requires -p udp")
    if "multiport" in active_modules and (not used_multiport_dports or used_single_dport):
        raise ValueError(f"line {lineno}: -m multiport requires --dports")
    if "comment" in active_modules and not comment_seen:
        raise ValueError(f"line {lineno}: -m comment requires --comment")
    if dports is not None and proto not in L4_PORT_SPANS:
        raise ValueError(f"line {lineno}: destination port match requires -p tcp or -p udp")

    port_list = dports if dports is not None else [(0, 65536)]
    out: list[Rule] = []
    for sub_idx, port in enumerate(port_list, 1):
        rid = f"IPT#{lineno}" if len(port_list) == 1 else f"IPT#{lineno}.{sub_idx}"
        out.append(make_rule(rid, action, proto, port, src, saf, dst, daf, proto_af))
    return chain_name, out


def parse_iptables_save(text: str, egress: bool = False, chain: str | None = None) -> list[Rule]:
    """Parse Linux iptables-save or ip6tables-save (*filter table) into normalized rules.

    Requires complete `*filter ... COMMIT` table structure, supports `iptables-save -c`
    `[pkts:bytes]` per-rule counters, validates every `*filter` rule across all chains, infers
    IPv4 vs IPv6 table family globally, and appends the target chain's `:CHAIN` policy.
    """
    cleaned = validate_policy_text(text)
    eg = require_strict_bool(egress, "egress")
    if chain is not None:
        if not isinstance(chain, str) or not chain.strip():
            raise ValueError(f"expected non-empty chain name, got {chain!r}")
        target_chain = chain.strip()
    else:
        target_chain = "OUTPUT" if eg else "INPUT"

    current_table: str | None = None
    seen_tables: set[str] = set()
    target_policy: bool | None = None
    target_chain_seen = False
    seen_policies_by_table: dict[str, set[str]] = {}
    all_filter_families: set[int] = set()
    rules: list[Rule] = []

    for lineno, raw in enumerate(split_strict_lines(cleaned), 1):
        stripped = raw.strip(" \t")
        if not stripped:
            continue
        if stripped.startswith("#"):
            banner = _IPT_BANNER_RE.match(stripped)
            if banner:
                all_filter_families.add(6 if banner.group(1).lower() == "ip6tables" else 4)
            continue

        token_pairs = _tokenize_iptables_line(raw, lineno)
        if not token_pairs:
            continue
        tokens = [tok for tok, _q in token_pairs]
        quoted = [q for _tok, q in token_pairs]
        if quoted[0]:
            raise ValueError(f"line {lineno}: iptables-save structural directives cannot be quoted")

        if len(tokens) == 1 and tokens[0].startswith("*"):
            if current_table is not None:
                raise ValueError(f"line {lineno}: table '*{current_table}' missing COMMIT before {tokens[0]}")
            table_name = tokens[0][1:]
            if table_name not in _KNOWN_IPT_TABLES:
                raise ValueError(f"line {lineno}: invalid or unsupported iptables table header {tokens[0]!r}")
            if table_name in seen_tables:
                raise ValueError(f"line {lineno}: duplicate iptables table '*{table_name}'")
            seen_tables.add(table_name)
            current_table = table_name
            continue

        if len(tokens) == 1 and tokens[0] == "COMMIT":
            if current_table is None:
                raise ValueError(f"line {lineno}: COMMIT outside any iptables table block")
            current_table = None
            continue

        if current_table is None:
            raise ValueError(f"line {lineno}: iptables statement outside '*filter ... COMMIT' block")

        head = tokens[0]
        if head.startswith(":"):
            if any(quoted):
                raise ValueError(f"line {lineno}: iptables chain policy declaration cannot contain quoted tokens")
            chain_name = head[1:]
            if (
                not chain_name
                or chain_name.startswith("-")
                or chain_name in _IPT_RESERVED_TARGETS
                or len(tokens) < 2
                or len(tokens) > 3
            ):
                raise ValueError(f"line {lineno}: malformed iptables chain declaration")
            pol = tokens[1]
            if len(tokens) == 3:
                _validate_counter_bracket(tokens[2], lineno)
            table_policies = seen_policies_by_table.setdefault(current_table, set())
            if chain_name in table_policies:
                raise ValueError(
                    f"line {lineno}: duplicate chain policy declaration ':{chain_name}' in '*{current_table}'"
                )
            table_policies.add(chain_name)
            if pol not in {"ACCEPT", "DROP", "-"}:
                raise ValueError(
                    f"line {lineno}: invalid chain policy '{pol}' on ':{chain_name}' in '*{current_table}'"
                )
            builtin_chains = _BUILTIN_CHAINS_BY_TABLE[current_table]
            if chain_name not in builtin_chains and pol != "-":
                raise ValueError(
                    f"line {lineno}: custom chain ':{chain_name}' in '*{current_table}' cannot have policy '{pol}'"
                )
            if chain_name in builtin_chains and pol == "-":
                raise ValueError(
                    f"line {lineno}: built-in chain ':{chain_name}' in '*{current_table}' requires ACCEPT or DROP"
                )
            if current_table != "filter":
                if pol == "DROP":
                    raise ValueError(
                        f"line {lineno}: unsupported DROP policy in non-filter table '*{current_table}'"
                    )
                continue
            if chain_name == target_chain:
                if pol == "-":
                    raise ValueError(f"line {lineno}: target chain '{target_chain}' has no built-in policy")
                target_policy = pol == "ACCEPT"
                target_chain_seen = True
            continue

        if current_table != "filter":
            raise ValueError(
                f"line {lineno}: unsupported active rule in non-filter table '*{current_table}'"
            )

        if head.startswith("[") and len(tokens) >= 2 and tokens[1] == "-A":
            _validate_counter_bracket(head, lineno)
            tokens = tokens[1:]
            quoted = quoted[1:]
            head = tokens[0]

        if head == "-A":
            if quoted[0] or (len(quoted) > 1 and quoted[1]):
                raise ValueError(f"line {lineno}: iptables-save '-A' directive and chain name cannot be quoted")
            expect_comment_val = False
            for tok, is_q in zip(tokens[2:], quoted[2:]):
                if expect_comment_val:
                    expect_comment_val = False
                    continue
                if is_q:
                    raise ValueError(f"line {lineno}: quoted token only allowed as --comment value")
                if tok == "--comment":
                    expect_comment_val = True
            rule_chain, parsed_rules = _parse_append_rule(tokens, lineno)
            if rule_chain not in seen_policies_by_table.get("filter", set()):
                raise ValueError(
                    f"line {lineno}: iptables -A references undeclared chain '{rule_chain}' in '*filter'"
                )
            for rule in parsed_rules:
                if rule[2] != 0:
                    all_filter_families.add(rule[2])
            if rule_chain == target_chain:
                rules.extend(parsed_rules)
            continue

        raise ValueError(f"line {lineno}: unsupported iptables directive '{head}'")

    if current_table is not None:
        raise ValueError(f"truncated iptables-save table '*{current_table}': missing COMMIT")
    if "filter" not in seen_tables:
        raise ValueError("iptables-save input missing required '*filter' table")
    if not target_chain_seen or target_policy is None:
        raise ValueError(f"chain '{target_chain}' missing required built-in ACCEPT/DROP policy in '*filter'")

    if len(all_filter_families) > 1:
        raise ValueError("mixed IPv4 and IPv6 rules in single iptables-save file")
    table_af = next(iter(all_filter_families), 4)

    if table_af != 0:
        rules = [(rid, allow, table_af, box) for rid, allow, _af, box in rules]

    if target_policy is not None:
        rules.append(
            (_IptPolicyId(f"IPT:{target_chain}:POLICY"), target_policy, table_af, ((0, 256), (0, 65536), None, None))
        )

    return rules
