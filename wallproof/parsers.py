"""Fail-closed firewall policy parsers for Cisco IOS, AWS NACL/SG JSON, and compact .acl."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from .models import (
    MAX_INPUT_BYTES,
    PORTS,
    PROTOS,
    UNSUP,
    OptSpan,
    Rule,
    Span,
    require_strict_bool,
    require_strict_int,
)

_ANY_FAMILY: dict[str, int] = {"any": 0, "any4": 4, "any6": 6}
_PROTO_FAMILY: dict[str, int] = {"ip": 4, "ipv6": 6}
_ICMP_SPANS: frozenset[Span] = frozenset({(1, 2), (58, 59)})


def net_range(cidr: Any) -> tuple[Span, int]:
    """Parse an explicit string CIDR or IP address into a half-open integer span and IP version.

    Rejects non-string inputs (such as raw integer IPs in malformed JSON) so ip_network never
    silently coerces numbers into IPv4 addresses.
    """
    if not isinstance(cidr, str) or not cidr.strip():
        raise ValueError(f"expected non-empty CIDR string, got {cidr!r}")
    if "%" in cidr:
        raise ValueError(f"IPv6 scope IDs are not supported in stateless rules: {cidr!r}")
    net = ipaddress.ip_network(cidr, strict=False)
    return (int(net.network_address), int(net.broadcast_address) + 1), net.version


def port_span(lo: int, hi: int) -> Span:
    """Validate an inclusive TCP/UDP port range [lo, hi] and return half-open (lo, hi + 1)."""
    lo_int = require_strict_int(lo, "port_lo")
    hi_int = require_strict_int(hi, "port_hi")
    if not 0 <= lo_int <= hi_int <= 65535:
        raise ValueError(f"invalid port range: {lo_int}-{hi_int}")
    return (lo_int, hi_int + 1)


def parse_proto(token: Any) -> Span:
    """Parse a protocol name or numeric ID (0..255) into a half-open span."""
    if isinstance(token, bool) or not isinstance(token, (str, int)):
        raise ValueError(f"invalid protocol: {token!r}")
    key = str(token).lower()
    if key in PROTOS:
        return PROTOS[key]
    if key.isascii() and key.isdigit():
        num = int(key)
        if 0 <= num < 256:
            return (num, num + 1)
    raise ValueError(f"invalid protocol: {token}")


def _port_number(token: str) -> int:
    """Resolve a Cisco named port or non-negative ASCII base-10 integer string."""
    key = token.lower()
    if key in PORTS:
        return PORTS[key]
    if key.isascii() and key.isdigit():
        return int(key)
    raise ValueError(f"invalid port token: {token}")


def parse_port(tokens: list[str]) -> Span:
    """Parse empty/any, single port, a-b range, or Cisco eq/gt/lt/range port clauses."""
    if not tokens or [tok.lower() for tok in tokens] == ["any"]:
        return (0, 65536)

    op = tokens[0].lower()
    rest = tokens[1:]

    if not rest:
        if "-" in op:
            lo_tok, hi_tok = op.split("-", 1)
            return port_span(_port_number(lo_tok), _port_number(hi_tok))
        val = _port_number(op)
        return port_span(val, val)

    if len(rest) == 1 and op in {"eq", "gt", "lt"}:
        val = _port_number(rest[0])
        if not 0 <= val <= 65535:
            raise ValueError(f"port value out of bounds: {val}")
        if op == "eq":
            return port_span(val, val)
        if op == "gt":
            return port_span(val + 1, 65535)
        return port_span(0, val - 1)

    if len(rest) == 2 and op == "range":
        return port_span(_port_number(rest[0]), _port_number(rest[1]))

    raise ValueError(f"invalid port clause: {' '.join(tokens)}")


def _looks_like_address(token: str) -> bool:
    """Return True if a lookahead token starts an address clause rather than a port clause."""
    return token in {"any", "any4", "any6", "host"} or any(ch in token for ch in "./:")


def parse_addr(
    tokens: list[str],
    idx: int,
    is_src: bool = False,
    cisco: bool = True,
) -> tuple[OptSpan, int, int]:
    """Parse an address clause: any/any4/any6, CIDR, Cisco host, bare IP, or contiguous wildcard.

    Cisco inverted wildcards (e.g. 0.0.0.255) are enabled only on Cisco permit/deny rules so
    compact allow/drop host pairs followed by an 'any' port stay unambiguous. Contiguous masks
    are verified in O(1) via (wc & (wc + 1)) == 0; non-contiguous masks fail loudly.
    """
    if idx >= len(tokens):
        raise ValueError("missing address token")

    tok = tokens[idx].lower()
    if tok in _ANY_FAMILY:
        return None, _ANY_FAMILY[tok], idx + 1
    if "/" in tok:
        span, family = net_range(tok)
        return span, family, idx + 1

    is_host = tok == "host"
    if is_host:
        if idx + 1 >= len(tokens):
            raise ValueError("missing IP after 'host'")
        ip_tok = tokens[idx + 1]
        nxt = idx + 2
    else:
        ip_tok = tokens[idx]
        nxt = idx + 1

    if "%" in ip_tok:
        raise ValueError(f"IPv6 scope IDs are not supported in stateless rules: {ip_tok!r}")
    addr = ipaddress.ip_address(ip_tok)
    ahead = tokens[nxt + 1].lower() if nxt + 1 < len(tokens) else ""

    if (
        cisco
        and not is_host
        and addr.version == 4
        and nxt < len(tokens)
        and tokens[nxt].count(".") == 3
        and "/" not in tokens[nxt]
        and (not is_src or _looks_like_address(ahead))
    ):
        wc = int(ipaddress.IPv4Address(tokens[nxt]))
        if wc & (wc + 1):
            raise ValueError(f"non-contiguous Cisco wildcard: {tokens[nxt]}")
        base = int(addr) & ~wc
        return (base, base + wc + 1), 4, nxt + 1

    addr_int = int(addr)
    return (addr_int, addr_int + 1), addr.version, nxt


def make_rule(
    rid: str,
    allow: bool,
    proto: Span,
    port: Span,
    src: OptSpan,
    saf: int,
    dst: OptSpan,
    daf: int,
    paf: int = 0,
) -> Rule:
    """Construct a normalized rule after enforcing IPv4/IPv6 isolation and ICMP port rules."""
    families = {saf, daf, paf} - {0}
    if len(families) > 1:
        raise ValueError(f"mixed IPv4 and IPv6 families in rule {rid}")
    if proto in _ICMP_SPANS and port != (0, 65536):
        raise ValueError(f"unsupported ICMP port or type/code filter in rule {rid}")
    return (rid, allow, next(iter(families), 0), (proto, port, src, dst))


def _extract_single_cidr(obj: dict[str, Any], v4_key: str, v6_key: str) -> tuple[Span, int]:
    """Extract exactly one IPv4 or IPv6 CIDR field; fail closed if both or neither are set."""
    if not isinstance(obj, dict):
        raise ValueError(f"expected JSON object for CIDR entry, got {type(obj).__name__}")
    v4 = obj.get(v4_key)
    v6 = obj.get(v6_key)
    has_v4 = v4 is not None
    has_v6 = v6 is not None
    if has_v4 and has_v6:
        raise ValueError(f"ambiguous dual CIDR entry with both {v4_key} and {v6_key}")
    if not has_v4 and not has_v6:
        raise ValueError(f"missing {v4_key} or {v6_key} in AWS entry")
    span, family = net_range(v4 if has_v4 else v6)
    expected_family = 4 if has_v4 else 6
    if family != expected_family:
        field = v4_key if has_v4 else v6_key
        raise ValueError(f"{field} must be an IPv{expected_family} CIDR, got IPv{family}")
    return span, family


def _side_endpoints(cidr: tuple[Span, int], egress: bool) -> tuple[OptSpan, int, OptSpan, int]:
    """Map an AWS CIDR to (src, saf, dst, daf) depending on ingress vs egress direction."""
    span, family = cidr
    if egress:
        return None, 0, span, family
    return span, family, None, 0


def _parse_aws_nacl(entries: list[Any], egress: bool) -> list[Rule]:
    """Parse AWS Network ACL Entries sorted by strict integer RuleNumber."""
    filtered: list[tuple[int, dict[str, Any]]] = []
    seen_numbers: set[int] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("AWS NACL entry must be a JSON object")
        entry_egress = False
        if "Egress" in entry:
            entry_egress = require_strict_bool(entry["Egress"], "Egress")
        if entry_egress != egress:
            continue

        rule_num = require_strict_int(entry["RuleNumber"], "RuleNumber")
        if not 1 <= rule_num <= 32767:
            raise ValueError(f"AWS NACL RuleNumber must be in 1..32767, got {rule_num}")
        if rule_num in seen_numbers:
            raise ValueError(f"duplicate AWS NACL RuleNumber: {rule_num}")
        seen_numbers.add(rule_num)

        action = entry["RuleAction"]
        if not isinstance(action, str) or action.lower() not in {"allow", "deny"}:
            raise ValueError(f"invalid AWS NACL RuleAction: {action!r}")

        if "IcmpTypeCode" in entry and entry["IcmpTypeCode"] is not None:
            ic = entry["IcmpTypeCode"]
            if not isinstance(ic, dict):
                raise ValueError("AWS NACL IcmpTypeCode must be an object")
            ic_type = require_strict_int(ic["Type"], "IcmpTypeCode.Type")
            ic_code = require_strict_int(ic["Code"], "IcmpTypeCode.Code")
            if ic_type != -1 or ic_code != -1:
                raise ValueError(f"unsupported specific ICMP type/code: {ic_type}/{ic_code}")

        filtered.append((rule_num, entry))

    filtered.sort(key=lambda item: item[0])
    rules: list[Rule] = []
    for rule_num, entry in filtered:
        raw_proto = entry["Protocol"]
        proto = parse_proto(raw_proto)
        has_port_range = "PortRange" in entry and entry["PortRange"] is not None
        if has_port_range:
            if str(raw_proto).lower() == "-1":
                raise ValueError("AWS NACL Protocol '-1' (all traffic) does not support explicit PortRange")
            if proto in _ICMP_SPANS:
                raise ValueError(f"unsupported PortRange on ICMP NACL rule #{rule_num}")
            pr = entry["PortRange"]
            if not isinstance(pr, dict):
                raise ValueError("AWS NACL PortRange must be a JSON object")
            port = port_span(
                require_strict_int(pr["From"], "PortRange.From"),
                require_strict_int(pr["To"], "PortRange.To"),
            )
        else:
            port = (0, 65536)

        cidr = _extract_single_cidr(entry, "CidrBlock", "Ipv6CidrBlock")
        rules.append(
            make_rule(
                f"NACL#{rule_num}",
                entry["RuleAction"].lower() == "allow",
                proto,
                port,
                *_side_endpoints(cidr, egress),
            )
        )
    return rules


def _parse_aws_sg_ports(perm: dict[str, Any]) -> tuple[Span, bool]:
    """Parse AWS Security Group FromPort/ToPort; return (span, has_explicit_bounds)."""
    lo = perm.get("FromPort")
    hi = perm.get("ToPort")
    if lo is None and hi is None:
        return (0, 65536), False
    lo_int = require_strict_int(lo, "FromPort")
    hi_int = require_strict_int(hi, "ToPort")
    if lo_int == -1 and hi_int == -1:
        return (0, 65536), False
    return port_span(lo_int, hi_int), True


def _parse_aws_sg(perms: list[Any], egress: bool) -> list[Rule]:
    """Parse AWS Security Group IpPermissions / IpPermissionsEgress; fail closed on dynamic refs."""
    rules: list[Rule] = []
    for perm_idx, perm in enumerate(perms, 1):
        if not isinstance(perm, dict):
            raise ValueError("AWS SG permission must be a JSON object")
        for dyn_key in ("UserIdGroupPairs", "PrefixListIds"):
            if dyn_key in perm and perm[dyn_key] not in (None, []):
                raise ValueError(f"unsupported dynamic AWS SG reference ({dyn_key})")
        if "IpProtocol" not in perm:
            raise ValueError(f"AWS SG permission #{perm_idx} missing required IpProtocol")

        raw_proto = perm["IpProtocol"]
        proto = parse_proto(raw_proto)
        port, has_explicit_ports = _parse_aws_sg_ports(perm)
        if has_explicit_ports and str(raw_proto).lower() == "-1":
            raise ValueError("AWS SG IpProtocol '-1' (all traffic) does not support explicit port bounds")
        if has_explicit_ports and proto in _ICMP_SPANS:
            raise ValueError(f"unsupported ICMP type/code port bounds in SG permission #{perm_idx}")
        ip_ranges = perm.get("IpRanges", [])
        ipv6_ranges = perm.get("Ipv6Ranges", [])
        if not isinstance(ip_ranges, list) or not isinstance(ipv6_ranges, list):
            raise ValueError("AWS SG IpRanges and Ipv6Ranges must be lists")

        for rng_idx, rng in enumerate(ip_ranges, 1):
            cidr = _extract_single_cidr(rng, "CidrIp", "CidrIpv6")
            if cidr[1] != 4:
                raise ValueError("AWS SG IpRanges entry must contain IPv4 CidrIp")
            rules.append(
                make_rule(
                    f"SG#{perm_idx}.{rng_idx}",
                    True,
                    proto,
                    port,
                    *_side_endpoints(cidr, egress),
                )
            )
        offset = len(ip_ranges)
        for rng_idx, rng in enumerate(ipv6_ranges, 1):
            cidr = _extract_single_cidr(rng, "CidrIp", "CidrIpv6")
            if cidr[1] != 6:
                raise ValueError("AWS SG Ipv6Ranges entry must contain IPv6 CidrIpv6")
            rules.append(
                make_rule(
                    f"SG#{perm_idx}.{offset + rng_idx}",
                    True,
                    proto,
                    port,
                    *_side_endpoints(cidr, egress),
                )
            )
    return rules


def parse_aws_json(doc: Any, egress: bool = False) -> list[Rule]:
    """Parse single-object AWS Network ACL or Security Group JSON; fail closed on malformed input."""
    eg = require_strict_bool(egress, "egress")
    try:
        if isinstance(doc, dict):
            wrappers = [key for key in ("NetworkAcls", "SecurityGroups") if key in doc]
            if len(wrappers) > 1:
                raise ValueError("ambiguous JSON containing both NetworkAcls and SecurityGroups")
            if len(wrappers) == 1:
                wrapped = doc[wrappers[0]]
                if not isinstance(wrapped, list) or len(wrapped) != 1:
                    raise ValueError(f"{wrappers[0]} wrapper must contain exactly 1 object")
                doc = wrapped[0]

        if not isinstance(doc, dict):
            raise ValueError("unrecognized JSON firewall format")

        has_entries = "Entries" in doc
        has_sg = "IpPermissions" in doc or "IpPermissionsEgress" in doc
        if has_entries and has_sg:
            raise ValueError("ambiguous JSON containing both NACL Entries and SG IpPermissions")

        if has_entries:
            if not isinstance(doc["Entries"], list):
                raise ValueError("AWS NACL Entries must be a list")
            return _parse_aws_nacl(doc["Entries"], eg)

        sg_key = "IpPermissionsEgress" if eg else "IpPermissions"
        if sg_key in doc:
            if not isinstance(doc[sg_key], list):
                raise ValueError(f"AWS SG {sg_key} must be a list")
            return _parse_aws_sg(doc[sg_key], eg)
    except (KeyError, TypeError, AttributeError, OverflowError) as err:
        raise ValueError(f"malformed AWS JSON: {err}") from None

    raise ValueError("unrecognized JSON firewall format")


def _reject_json_constant(token: str) -> Any:
    """Reject non-standard JSON NaN/Infinity/-Infinity tokens loudly."""
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys in a JSON object to prevent key-smuggling ambiguities."""
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError(f"ambiguous duplicate JSON key: {key!r}")
        result[key] = val
    return result


def parse_policy(text: str, egress: bool = False, chain: str | None = None) -> list[Rule]:
    """Auto-dispatch AWS JSON, Linux iptables-save, or Cisco IOS / compact .acl policy text.

    Strips UTF-8 BOM, rejects null bytes, duplicate JSON keys, NaN/Infinity constants, and
    oversized inputs (>10 MB), and fails closed with ValueError on any unsupported clause.
    """
    if not isinstance(text, str):
        raise ValueError(f"expected policy text string, got {type(text).__name__}")
    eg = require_strict_bool(egress, "egress")
    if chain is not None and (not isinstance(chain, str) or not chain.strip()):
        raise ValueError(f"expected non-empty chain name, got {chain!r}")
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ValueError(f"policy input exceeds {MAX_INPUT_BYTES} byte safety limit")
    if "\x00" in text:
        raise ValueError("NUL byte is not allowed in policy input")

    cleaned = text.lstrip("\ufeff")
    if cleaned.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(
                cleaned,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except RecursionError:
            raise ValueError("malformed JSON: nesting depth exceeded") from None
        return parse_aws_json(data, egress=eg)

    from .iptables import looks_like_iptables, parse_iptables_save

    if looks_like_iptables(cleaned):
        return parse_iptables_save(cleaned, egress=eg, chain=chain)

    rules: list[Rule] = []
    for lineno, raw in enumerate(cleaned.splitlines(), 1):
        stripped = raw.split("#", 1)[0].split("!", 1)[0]
        tokens = stripped.split()
        if not tokens:
            continue
        lower = [tok.lower() for tok in tokens]

        if lower[0] in {"ip", "ipv6"} and len(lower) >= 2 and lower[1] == "access-list":
            if lower[0] == "ip" and len(lower) == 4 and lower[2] == "extended":
                continue
            if lower[0] == "ipv6" and len(lower) == 3 and lower[2] not in {"standard", "extended"}:
                continue
            raise ValueError(f"line {lineno}: invalid or unsupported Cisco access-list header")

        if lower[0].isascii() and lower[0].isdigit():
            rid, pos = f"#{tokens[0]}", 1
        else:
            rid, pos = f"#{lineno}", 0

        if lower[0] == "access-list" and len(tokens) > 2:
            pos = 3 if len(tokens) > 3 and lower[2] == "extended" else 2

        if pos < len(tokens) and lower[pos] == "remark":
            continue

        if lower[-1] in {"log", "log-input"}:
            tokens = tokens[:-1]
            lower = lower[:-1]

        if pos + 3 >= len(tokens):
            raise ValueError(f"line {lineno}: truncated or malformed rule")
        if UNSUP & set(lower[pos:]):
            bad = sorted(UNSUP & set(lower[pos:]))
            raise ValueError(f"line {lineno}: unsupported stateful/L3 keyword(s): {', '.join(bad)}")

        action = lower[pos]
        if action not in {"allow", "permit", "deny", "drop"}:
            raise ValueError(f"line {lineno}: invalid rule action '{tokens[pos]}'")

        is_cisco = action in {"permit", "deny"}
        proto_span = parse_proto(tokens[pos + 1])
        proto_family = _PROTO_FAMILY.get(lower[pos + 1], 0)
        src, saf, nxt = parse_addr(tokens, pos + 2, is_src=True, cisco=is_cisco)
        dst, daf, nxt = parse_addr(tokens, nxt, is_src=False, cisco=is_cisco)
        port_tokens = tokens[nxt:]
        if proto_span in _ICMP_SPANS and port_tokens and [tok.lower() for tok in port_tokens] != ["any"]:
            raise ValueError(f"line {lineno}: unsupported port clause on ICMP rule")
        port = parse_port(port_tokens)

        rules.append(
            make_rule(
                rid,
                action in {"allow", "permit"},
                proto_span,
                port,
                src,
                saf,
                dst,
                daf,
                proto_family,
            )
        )
    return rules
