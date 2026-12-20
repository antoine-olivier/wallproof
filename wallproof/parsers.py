"""Fail-closed firewall policy parsers for Cisco IOS, AWS NACL/SG JSON, and compact .acl."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from .models import (
    L4_PORT_SPANS,
    PORT_PROTOS,
    PORTS,
    PROTOS,
    UNSUP,
    OptSpan,
    Rule,
    Span,
    _validate_rule_id,
    require_strict_bool,
    require_strict_int,
    split_ascii_tokens,
    split_strict_lines,
    validate_policy_text,
)

_ANY_FAMILY: dict[str, int] = {"any": 0, "any4": 4, "any6": 6}
_PROTO_FAMILY: dict[str, int] = {"ip": 4, "ipv6": 6}
_ICMP_FAMILY: dict[Span, int] = {(1, 2): 4, (58, 59): 6}
_AWS_WRAPPER_KEYS: frozenset[str] = frozenset({"NetworkAcls", "SecurityGroups"})
_AWS_NACL_WRAPPER_ALLOWED: frozenset[str] = frozenset({"NetworkAcls", "NextToken", "ResponseMetadata"})
_AWS_SG_WRAPPER_ALLOWED: frozenset[str] = frozenset({"SecurityGroups", "NextToken", "ResponseMetadata"})
_AWS_NACL_DOC_ALLOWED: frozenset[str] = frozenset({
    "Entries",
    "NetworkAclId",
    "VpcId",
    "IsDefault",
    "Associations",
    "Tags",
    "OwnerId",
    "NextToken",
})
_AWS_SG_DOC_ALLOWED: frozenset[str] = frozenset({
    "IpPermissions",
    "IpPermissionsEgress",
    "GroupId",
    "GroupName",
    "Description",
    "VpcId",
    "OwnerId",
    "Tags",
    "SecurityGroupArn",
    "NextToken",
})
_AWS_NACL_ENTRY_KEYS: frozenset[str] = frozenset({
    "RuleNumber",
    "Protocol",
    "RuleAction",
    "Egress",
    "CidrBlock",
    "Ipv6CidrBlock",
    "PortRange",
    "IcmpTypeCode",
})
_AWS_PORT_RANGE_KEYS: frozenset[str] = frozenset({"From", "To"})
_AWS_ICMP_KEYS: frozenset[str] = frozenset({"Type", "Code"})
_AWS_SG_PERM_KEYS: frozenset[str] = frozenset({
    "IpProtocol",
    "FromPort",
    "ToPort",
    "IpRanges",
    "Ipv6Ranges",
    "UserIdGroupPairs",
    "PrefixListIds",
})
_AWS_V4_RANGE_KEYS: frozenset[str] = frozenset({"CidrIp", "Description"})
_AWS_V6_RANGE_KEYS: frozenset[str] = frozenset({"CidrIpv6", "Description"})
_AWS_SG_PAIR_KEYS: frozenset[str] = frozenset({
    "GroupId",
    "GroupName",
    "UserId",
    "VpcId",
    "VpcPeeringConnectionId",
    "PeeringStatus",
    "Description",
})
_AWS_SG_PREFIX_KEYS: frozenset[str] = frozenset({"PrefixListId", "Description"})
_AWS_TAG_KEYS: frozenset[str] = frozenset({"Key", "Value"})
_AWS_ASSOC_KEYS: frozenset[str] = frozenset({"NetworkAclAssociationId", "NetworkAclId", "SubnetId"})
_AWS_STR_META_KEYS: frozenset[str] = frozenset({
    "NetworkAclId",
    "VpcId",
    "OwnerId",
    "GroupId",
    "GroupName",
    "Description",
    "SecurityGroupArn",
})


def net_range(
    cidr: Any,
    require_prefix: bool = False,
    allow_dotted_netmask: bool = False,
    strict_host_bits: bool = False,
) -> tuple[Span, int]:
    """Parse an explicit string CIDR or IP address into a half-open integer span and IP version.

    Rejects non-string inputs, IPv6 scope IDs, leading-zero prefix lengths (e.g. '/08'), and
    all inverted hostmasks after '/' (e.g. '10.0.0.1/0.0.0.255'). When `allow_dotted_netmask`
    is True (iptables-save), accepts strictly contiguous big-endian IPv4 netmasks only.
    """
    if not isinstance(cidr, str) or not cidr.strip():
        raise ValueError(f"expected non-empty CIDR string, got {cidr!r}")
    if "%" in cidr:
        raise ValueError(f"IPv6 scope IDs are not supported in stateless rules: {cidr!r}")
    if "/" in cidr:
        addr_part, mask_part = cidr.split("/", 1)
        if mask_part.isascii() and mask_part.isdigit():
            if len(mask_part) > 1 and mask_part.startswith("0"):
                raise ValueError(f"CIDR prefix must not contain leading zeros: {cidr!r}")
        elif allow_dotted_netmask and mask_part.count(".") == 3:
            addr_v4 = ipaddress.IPv4Address(addr_part)
            mask_v4 = ipaddress.IPv4Address(mask_part)
            mask_int = int(mask_v4)
            inv = (~mask_int) & 0xFFFFFFFF
            if inv & (inv + 1):
                raise ValueError(f"non-contiguous or inverted IPv4 mask not allowed after '/': {cidr!r}")
            if strict_host_bits and (int(addr_v4) & inv) != 0:
                raise ValueError(f"CIDR has non-zero host bits set: {cidr!r}")
            base = int(addr_v4) & mask_int
            return (base, base + inv + 1), 4
        else:
            raise ValueError(f"CIDR prefix must be a numeric bit length, got {cidr!r}")
    elif require_prefix:
        raise ValueError(f"AWS CIDR must include an explicit /prefix length: {cidr!r}")
    net = ipaddress.ip_network(cidr, strict=strict_host_bits)
    return (int(net.network_address), int(net.broadcast_address) + 1), net.version


def port_span(lo: int, hi: int) -> Span:
    """Validate an inclusive TCP/UDP port range [lo, hi] and return half-open (lo, hi + 1)."""
    lo_int = require_strict_int(lo, "port_lo")
    hi_int = require_strict_int(hi, "port_hi")
    if not 0 <= lo_int <= hi_int <= 65535:
        raise ValueError(f"invalid port range: {lo_int}-{hi_int}")
    return (lo_int, hi_int + 1)


def parse_proto(token: Any, allow_minus_one: bool = False, aws_mode: bool = False) -> Span:
    """Parse a protocol name or canonical numeric ID (0..255, no leading zeros) into a span."""
    require_strict_bool(allow_minus_one, "allow_minus_one")
    require_strict_bool(aws_mode, "aws_mode")
    if isinstance(token, bool) or not isinstance(token, (str, int)):
        raise ValueError(f"invalid protocol: {token!r}")
    if isinstance(token, str) and not token.isascii():
        raise ValueError(f"protocol token must be ASCII: {token!r}")
    key = str(token).lower()
    if key == "-1" and not (allow_minus_one or aws_mode):
        raise ValueError(f"invalid protocol: {token}")
    if aws_mode and key in {"any", "ip", "ipv6", "all"}:
        raise ValueError(f"invalid AWS protocol token: {token!r}")
    if key in PROTOS:
        return PROTOS[key]
    if key.isascii() and key.isdigit():
        if len(key) > 1 and key.startswith("0"):
            raise ValueError(f"numeric protocol must not contain leading zeros: {token!r}")
        num = int(key)
        if 0 <= num < 256:
            return (num, num + 1)
    raise ValueError(f"invalid protocol: {token}")


def _port_number(token: str, proto: Span | None = None) -> int:
    """Resolve a Cisco named port or canonical ASCII base-10 integer string (no leading zeros)."""
    if not isinstance(token, str) or not token.isascii():
        raise ValueError(f"port token must be ASCII: {token!r}")
    key = token.lower()
    if key in PORTS:
        if proto is not None and proto in L4_PORT_SPANS:
            allowed = PORT_PROTOS.get(key)
            if allowed is not None and proto[0] not in allowed:
                proto_name = "TCP" if proto[0] == 6 else "UDP"
                raise ValueError(f"symbolic port {token!r} is not valid for {proto_name}")
        return PORTS[key]
    if key.isascii() and key.isdigit():
        if len(key) > 1 and key.startswith("0"):
            raise ValueError(f"numeric port must not contain leading zeros: {token!r}")
        return int(key)
    raise ValueError(f"invalid port token: {token}")


def parse_port(tokens: list[str], cisco_only: bool = False, proto: Span | None = None) -> Span:
    """Parse empty/any, single port, a-b range, or Cisco eq/gt/lt/range port clauses."""
    require_strict_bool(cisco_only, "cisco_only")
    if not isinstance(tokens, (list, tuple)) or any(not isinstance(tok, str) for tok in tokens):
        raise ValueError(f"expected sequence of port strings, got {tokens!r}")
    if proto is not None:
        if (
            type(proto) is not tuple
            or len(proto) != 2
            or type(proto[0]) is not int
            or type(proto[1]) is not int
            or not 0 <= proto[0] < proto[1] <= 256
        ):
            raise ValueError(f"invalid protocol span: {proto!r}")
    if not tokens:
        return (0, 65536)
    if len(tokens) == 1 and tokens[0].isascii() and tokens[0].lower() == "any":
        if cisco_only:
            raise ValueError("Cisco IOS rules do not accept trailing 'any' port tokens")
        return (0, 65536)
    if proto is not None and proto not in L4_PORT_SPANS:
        raise ValueError("destination ports are only valid for TCP/UDP")

    raw_first = tokens[0]
    rest = tokens[1:]

    if not rest:
        if cisco_only:
            raise ValueError(f"Cisco IOS port clause requires eq/gt/lt/range, got '{raw_first}'")
        if "-" in raw_first:
            lo_tok, hi_tok = raw_first.split("-", 1)
            if lo_tok.isascii() and hi_tok.isascii() and raw_first.lower() in PORTS:
                val = _port_number(raw_first, proto=proto)
                return port_span(val, val)
            return port_span(_port_number(lo_tok, proto=proto), _port_number(hi_tok, proto=proto))
        val = _port_number(raw_first, proto=proto)
        return port_span(val, val)

    if not raw_first.isascii():
        raise ValueError(f"invalid non-ASCII port operator: {raw_first!r}")
    op = raw_first.lower()

    if len(rest) == 1 and op in {"eq", "gt", "lt"}:
        val = _port_number(rest[0], proto=proto)
        if not 0 <= val <= 65535:
            raise ValueError(f"port value out of bounds: {val}")
        if op == "eq":
            return port_span(val, val)
        if op == "gt":
            return port_span(val + 1, 65535)
        return port_span(0, val - 1)

    if len(rest) == 2 and op == "range":
        return port_span(_port_number(rest[0], proto=proto), _port_number(rest[1], proto=proto))

    raise ValueError(f"invalid port clause: {' '.join(tokens)}")


def parse_addr(
    tokens: list[str],
    idx: int,
    is_src: bool = False,
    cisco: bool = True,
) -> tuple[OptSpan, int, int]:
    """Parse an address clause: any/any4/any6, CIDR, Cisco host, bare IP, or contiguous wildcard.

    In Cisco IOS mode (`cisco=True`, `permit`/`deny`), every bare IPv4 address without `host` or
    `/prefix` MUST be followed by a contiguous inverted wildcard mask verified in O(1) via
    `(wc & (wc + 1)) == 0`. This prevents truncated rules or non-contiguous wildcards from being
    silently coerced into bare /32 destination addresses. In compact `.acl` mode (`allow`/`drop`),
    bare IPv4 tokens represent single `/32` hosts without wildcard masks.
    """
    _ = is_src
    require_strict_bool(cisco, "cisco")
    if not isinstance(tokens, (list, tuple)) or any(not isinstance(t, str) for t in tokens):
        raise ValueError(f"expected sequence of address token strings, got {tokens!r}")
    idx_val = require_strict_int(idx, "idx")
    if idx_val < 0 or idx_val >= len(tokens):
        raise ValueError("missing address token")
    idx = idx_val

    if not tokens[idx].isascii():
        raise ValueError(f"address token must be ASCII: {tokens[idx]!r}")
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

    if cisco and not is_host:
        if addr.version == 6:
            raise ValueError(
                f"bare IPv6 address '{ip_tok}' in Cisco rule requires 'host' or /prefix "
                "(IPv6 wildcards are not supported)"
            )
        if nxt >= len(tokens):
            raise ValueError(
                f"bare IPv4 address '{ip_tok}' in Cisco rule requires 'host' or a contiguous wildcard mask"
            )
        wc_tok = tokens[nxt]
        if wc_tok.count(".") != 3 or "/" in wc_tok:
            raise ValueError(
                f"bare IPv4 address '{ip_tok}' in Cisco rule requires 'host' or a contiguous wildcard mask"
            )
        wc = int(ipaddress.IPv4Address(wc_tok))
        if wc & (wc + 1):
            raise ValueError(f"non-contiguous Cisco wildcard: {wc_tok}")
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
    """Construct a normalized rule after enforcing strict spans, IPv4/IPv6 isolation, and L4 ports."""
    _validate_rule_id(rid, "make_rule")
    require_strict_bool(allow, "allow")
    for label, fam_val in (("saf", saf), ("daf", daf), ("paf", paf)):
        if type(fam_val) is not int or fam_val not in {0, 4, 6}:
            raise ValueError(f"invalid IP family {label}={fam_val!r} in rule {rid}")
    for dim_name, span, limit in (("proto", proto, 256), ("port", port, 65536)):
        if type(span) is not tuple or len(span) != 2:
            raise ValueError(f"invalid {dim_name} span {span!r} in rule {rid}")
        lo, hi = span
        if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= limit:
            raise ValueError(f"invalid half-open {dim_name} span ({lo!r}, {hi!r}) in rule {rid}")
    for dim_name, opt_span, fam_val in (("src", src, saf), ("dst", dst, daf)):
        if opt_span is None:
            continue
        if fam_val == 0:
            raise ValueError(f"explicit {dim_name} IP span requires af 4 or 6 in rule {rid}")
        ip_limit = 1 << (32 if fam_val == 4 else 128)
        if type(opt_span) is not tuple or len(opt_span) != 2:
            raise ValueError(f"invalid {dim_name} IP span {opt_span!r} in rule {rid}")
        lo, hi = opt_span
        if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= ip_limit:
            raise ValueError(f"invalid half-open {dim_name} IP span ({lo!r}, {hi!r}) in rule {rid}")
    icmp_af = _ICMP_FAMILY.get(proto, 0)
    families = {saf, daf, paf, icmp_af} - {0}
    if len(families) > 1:
        raise ValueError(f"mixed IPv4 and IPv6 families in rule {rid}")
    if port != (0, 65536) and proto not in L4_PORT_SPANS:
        raise ValueError(f"destination ports are only valid for TCP/UDP in rule {rid}")
    return (rid, allow, next(iter(families), 0), (proto, port, src, dst))


def _extract_single_cidr(obj: dict[str, Any], v4_key: str, v6_key: str) -> tuple[Span, int]:
    """Extract exactly one strict AWS IPv4 or IPv6 CIDR field; fail closed if both or neither."""
    if not isinstance(obj, dict):
        raise ValueError(f"expected JSON object for CIDR entry, got {type(obj).__name__}")
    has_v4 = v4_key in obj
    has_v6 = v6_key in obj
    if has_v4 and has_v6:
        raise ValueError(f"ambiguous dual CIDR entry with both {v4_key} and {v6_key}")
    if not has_v4 and not has_v6:
        raise ValueError(f"missing {v4_key} or {v6_key} in AWS entry")
    raw_cidr = obj[v4_key] if has_v4 else obj[v6_key]
    span, family = net_range(raw_cidr, require_prefix=True, strict_host_bits=True)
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
    """Parse AWS Network ACL Entries sorted by strict integer RuleNumber.

    Validates EVERY entry in the file (both ingress and egress) so malformed rules in the
    non-selected direction never fail silently. Enforces RuleNumber uniqueness per
    `(egress, RuleNumber)`, while allowing both IPv4 and IPv6 to carry the AWS default
    RuleNumber 32767 entry.
    """
    filtered: list[tuple[int, int, Rule]] = []
    seen_keys: set[tuple[bool, int, int]] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("AWS NACL entry must be a JSON object")
        extra_entry_keys = sorted(set(entry.keys()) - _AWS_NACL_ENTRY_KEYS)
        if extra_entry_keys:
            raise ValueError(
                f"AWS NACL entry contains unknown or misplaced key(s): {', '.join(extra_entry_keys)}"
            )
        if "Egress" not in entry:
            raise ValueError("AWS NACL entry missing required boolean 'Egress' field")
        entry_egress = require_strict_bool(entry["Egress"], "Egress")

        rule_num = require_strict_int(entry["RuleNumber"], "RuleNumber")
        if not 1 <= rule_num <= 32767:
            raise ValueError(f"AWS NACL RuleNumber must be in 1..32767, got {rule_num}")

        action = entry["RuleAction"]
        if not isinstance(action, str) or action.lower() not in {"allow", "deny"}:
            raise ValueError(f"invalid AWS NACL RuleAction: {action!r}")

        proto = parse_proto(entry["Protocol"], aws_mode=True)
        if "IcmpTypeCode" in entry and entry["IcmpTypeCode"] is not None:
            if proto not in _ICMP_FAMILY:
                raise ValueError(f"AWS NACL IcmpTypeCode is only valid for ICMP/ICMPv6 (rule #{rule_num})")
            ic = entry["IcmpTypeCode"]
            if not isinstance(ic, dict):
                raise ValueError("AWS NACL IcmpTypeCode must be an object")
            extra_ic = sorted(set(ic.keys()) - _AWS_ICMP_KEYS)
            if extra_ic:
                raise ValueError(f"AWS NACL IcmpTypeCode contains unknown key(s): {', '.join(extra_ic)}")
            ic_type = require_strict_int(ic["Type"], "IcmpTypeCode.Type")
            ic_code = require_strict_int(ic["Code"], "IcmpTypeCode.Code")
            if ic_type != -1 or ic_code != -1:
                raise ValueError(f"unsupported specific ICMP type/code: {ic_type}/{ic_code}")

        has_port_range = "PortRange" in entry and entry["PortRange"] is not None
        if has_port_range:
            if proto not in L4_PORT_SPANS:
                raise ValueError(f"AWS NACL PortRange is only valid for TCP/UDP (rule #{rule_num})")
            pr = entry["PortRange"]
            if not isinstance(pr, dict):
                raise ValueError("AWS NACL PortRange must be a JSON object")
            extra_pr = sorted(set(pr.keys()) - _AWS_PORT_RANGE_KEYS)
            if extra_pr:
                raise ValueError(f"AWS NACL PortRange contains unknown key(s): {', '.join(extra_pr)}")
            port = port_span(
                require_strict_int(pr["From"], "PortRange.From"),
                require_strict_int(pr["To"], "PortRange.To"),
            )
        elif proto in L4_PORT_SPANS:
            raise ValueError(f"AWS NACL TCP/UDP entry #{rule_num} missing required PortRange")
        else:
            port = (0, 65536)

        cidr = _extract_single_cidr(entry, "CidrBlock", "Ipv6CidrBlock")
        uniq_key = (entry_egress, rule_num, cidr[1] if rule_num == 32767 else 0)
        if uniq_key in seen_keys:
            raise ValueError(f"duplicate AWS NACL RuleNumber {rule_num}")
        seen_keys.add(uniq_key)

        rule = make_rule(
            f"NACL#{rule_num}",
            action.lower() == "allow",
            proto,
            port,
            *_side_endpoints(cidr, entry_egress),
        )
        if entry_egress == egress:
            filtered.append((rule_num, cidr[1], rule))

    filtered.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in filtered]


def _parse_aws_sg_ports(perm: dict[str, Any], proto: Span, perm_idx: int) -> Span:
    """Parse AWS Security Group FromPort/ToPort with strict L4 vs non-L4 validation."""
    lo = perm.get("FromPort")
    hi = perm.get("ToPort")
    is_l4 = proto in L4_PORT_SPANS

    if lo is None and hi is None:
        if is_l4:
            raise ValueError(f"AWS SG TCP/UDP permission #{perm_idx} missing required FromPort/ToPort")
        return (0, 65536)

    lo_int = require_strict_int(lo, "FromPort")
    hi_int = require_strict_int(hi, "ToPort")
    if lo_int == -1 and hi_int == -1:
        if is_l4:
            raise ValueError(f"AWS SG TCP/UDP permission #{perm_idx} does not allow -1/-1 ports")
        return (0, 65536)
    if not is_l4:
        raise ValueError(f"AWS SG non-TCP/UDP permission #{perm_idx} does not support explicit port bounds")
    return port_span(lo_int, hi_int)


def _parse_aws_sg(perms: list[Any], egress: bool, allow_dynamic_refs: bool = False) -> list[Rule]:
    """Parse AWS Security Group IpPermissions / IpPermissionsEgress; fail closed on dynamic refs."""
    rules: list[Rule] = []
    for perm_idx, perm in enumerate(perms, 1):
        if not isinstance(perm, dict):
            raise ValueError("AWS SG permission must be a JSON object")
        extra_perm_keys = sorted(set(perm.keys()) - _AWS_SG_PERM_KEYS)
        if extra_perm_keys:
            keys_str = ", ".join(extra_perm_keys)
            raise ValueError(f"AWS SG permission #{perm_idx} contains unknown or misplaced key(s): {keys_str}")
        has_dyn_ref = False
        for dyn_key in ("UserIdGroupPairs", "PrefixListIds"):
            if dyn_key in perm:
                if not isinstance(perm[dyn_key], list):
                    raise ValueError(f"AWS SG {dyn_key} must be a list")
                if perm[dyn_key]:
                    has_dyn_ref = True
                    if not allow_dynamic_refs:
                        raise ValueError(f"unsupported dynamic AWS SG reference ({dyn_key})")
                    allowed_dyn = _AWS_SG_PAIR_KEYS if dyn_key == "UserIdGroupPairs" else _AWS_SG_PREFIX_KEYS
                    for item in perm[dyn_key]:
                        if not isinstance(item, dict):
                            raise ValueError(f"AWS SG {dyn_key} entry must be a JSON object")
                        extra_dyn = sorted(set(item.keys()) - allowed_dyn)
                        if extra_dyn:
                            raise ValueError(
                                f"AWS SG {dyn_key} entry contains unsupported key(s): {', '.join(extra_dyn)}"
                            )
                        if any(not isinstance(v, str) for v in item.values()):
                            raise ValueError(f"AWS SG {dyn_key} entry fields must be strings")
                        if dyn_key == "UserIdGroupPairs":
                            if not item.get("GroupId", "").strip() and not item.get("GroupName", "").strip():
                                raise ValueError(
                                    "AWS SG UserIdGroupPairs entry must contain non-empty GroupId or GroupName"
                                )
                        elif not item.get("PrefixListId", "").strip():
                            raise ValueError("AWS SG PrefixListIds entry must contain non-empty PrefixListId")
        if "IpProtocol" not in perm:
            raise ValueError(f"AWS SG permission #{perm_idx} missing required IpProtocol")

        proto = parse_proto(perm["IpProtocol"], aws_mode=True)
        port = _parse_aws_sg_ports(perm, proto, perm_idx)

        ip_ranges = perm.get("IpRanges", [])
        ipv6_ranges = perm.get("Ipv6Ranges", [])
        if not isinstance(ip_ranges, list) or not isinstance(ipv6_ranges, list):
            raise ValueError("AWS SG IpRanges and Ipv6Ranges must be lists")
        if not ip_ranges and not ipv6_ranges and not (allow_dynamic_refs and has_dyn_ref):
            raise ValueError(f"AWS SG permission #{perm_idx} has no IpRanges or Ipv6Ranges")

        for rng_idx, rng in enumerate(ip_ranges, 1):
            cidr = _extract_single_cidr(rng, "CidrIp", "CidrIpv6")
            if cidr[1] != 4:
                raise ValueError("AWS SG IpRanges entry must contain IPv4 CidrIp")
            extra_v4 = sorted(set(rng.keys()) - _AWS_V4_RANGE_KEYS)
            if extra_v4:
                raise ValueError(f"AWS SG IpRanges entry contains unsupported key(s): {', '.join(extra_v4)}")
            if "Description" in rng and not isinstance(rng["Description"], str):
                raise ValueError("AWS SG IpRanges Description must be a string")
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
            extra_v6 = sorted(set(rng.keys()) - _AWS_V6_RANGE_KEYS)
            if extra_v6:
                raise ValueError(f"AWS SG Ipv6Ranges entry contains unsupported key(s): {', '.join(extra_v6)}")
            if "Description" in rng and not isinstance(rng["Description"], str):
                raise ValueError("AWS SG Ipv6Ranges Description must be a string")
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


def _validate_aws_metadata(doc: dict[str, Any], is_nacl: bool) -> None:
    """Validate optional EC2 metadata containers so malformed Tags/Associations never pass silently."""
    for key in _AWS_STR_META_KEYS:
        if key in doc and not isinstance(doc[key], str):
            raise ValueError(f"AWS metadata field '{key}' must be a string")
    if is_nacl and "IsDefault" in doc:
        require_strict_bool(doc["IsDefault"], "IsDefault")
    if "Tags" in doc:
        tags = doc["Tags"]
        if not isinstance(tags, list):
            raise ValueError("AWS Tags must be a list")
        for tag in tags:
            if not isinstance(tag, dict) or not tag:
                raise ValueError("AWS Tags entry must be a non-empty JSON object")
            extra_tag = sorted(set(tag.keys()) - _AWS_TAG_KEYS)
            if extra_tag:
                raise ValueError(f"AWS Tags entry contains unsupported key(s): {', '.join(extra_tag)}")
            if "Key" not in tag or any(not isinstance(v, str) for v in tag.values()):
                raise ValueError("AWS Tags entry requires string Key/Value fields")
    if is_nacl and "Associations" in doc:
        assocs = doc["Associations"]
        if not isinstance(assocs, list):
            raise ValueError("AWS NACL Associations must be a list")
        for assoc in assocs:
            if not isinstance(assoc, dict) or not assoc:
                raise ValueError("AWS NACL Associations entry must be a non-empty JSON object")
            extra_assoc = sorted(set(assoc.keys()) - _AWS_ASSOC_KEYS)
            if extra_assoc:
                raise ValueError(f"AWS NACL Associations entry contains unsupported key(s): {', '.join(extra_assoc)}")
            if any(not isinstance(v, str) for v in assoc.values()):
                raise ValueError("AWS NACL Associations entry fields must be strings")


_AWS_FORBIDDEN_META_KEYS: frozenset[str] = frozenset({
    "NetworkAcls",
    "SecurityGroups",
    "Entries",
    "IpPermissions",
    "IpPermissionsEgress",
})


def _validate_response_metadata(meta: Any) -> None:
    """Reject nested pagination tokens or smuggled AWS policy keys inside ResponseMetadata."""
    if not isinstance(meta, dict):
        raise ValueError("AWS ResponseMetadata must be a JSON object")
    stack: list[Any] = [meta]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if cur.get("NextToken") not in (None, ""):
                raise ValueError("truncated AWS paginated export (NextToken present in ResponseMetadata)")
            bad = sorted(_AWS_FORBIDDEN_META_KEYS & cur.keys())
            if bad:
                raise ValueError(f"ambiguous AWS ResponseMetadata containing policy key(s): {', '.join(bad)}")
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def parse_aws_json(doc: Any, egress: bool = False) -> list[Rule]:
    """Parse single-object AWS Network ACL or Security Group JSON; fail closed on malformed input."""
    eg = require_strict_bool(egress, "egress")
    try:
        wrapper_kind: str | None = None
        if isinstance(doc, dict):
            if doc.get("NextToken") not in (None, ""):
                raise ValueError("truncated AWS paginated export (NextToken present); fetch all pages first")
            wrappers = [key for key in ("NetworkAcls", "SecurityGroups") if key in doc]
            if len(wrappers) > 1:
                raise ValueError("ambiguous JSON containing both NetworkAcls and SecurityGroups")
            if len(wrappers) == 1:
                wrapper_kind = wrappers[0]
                allowed_top = _AWS_NACL_WRAPPER_ALLOWED if wrapper_kind == "NetworkAcls" else _AWS_SG_WRAPPER_ALLOWED
                extra_top = sorted(set(doc.keys()) - allowed_top)
                if extra_top:
                    raise ValueError(
                        f"ambiguous JSON mixing '{wrapper_kind}' wrapper with key(s): {', '.join(extra_top)}"
                    )
                if "ResponseMetadata" in doc:
                    _validate_response_metadata(doc["ResponseMetadata"])
                wrapped = doc[wrapper_kind]
                if not isinstance(wrapped, list) or len(wrapped) != 1:
                    raise ValueError(f"{wrapper_kind} wrapper must contain exactly 1 object")
                doc = wrapped[0]

        if not isinstance(doc, dict):
            raise ValueError("unrecognized JSON firewall format")
        if doc.get("NextToken") not in (None, ""):
            raise ValueError("truncated AWS paginated export (NextToken present); fetch all pages first")
        nested_wrappers = sorted(_AWS_WRAPPER_KEYS & doc.keys())
        if nested_wrappers:
            raise ValueError(
                f"ambiguous JSON containing nested AWS wrapper key(s): {', '.join(nested_wrappers)}"
            )

        has_entries = "Entries" in doc
        has_sg = "IpPermissions" in doc or "IpPermissionsEgress" in doc
        if has_entries and has_sg:
            raise ValueError("ambiguous JSON containing both NACL Entries and SG IpPermissions")
        if wrapper_kind == "NetworkAcls" and not has_entries:
            raise ValueError("NetworkAcls wrapper object must contain 'Entries'")
        if wrapper_kind == "SecurityGroups" and not has_sg:
            raise ValueError("SecurityGroups wrapper object must contain 'IpPermissions' or 'IpPermissionsEgress'")

        if has_entries:
            extra_nacl_doc = sorted(set(doc.keys()) - _AWS_NACL_DOC_ALLOWED)
            if extra_nacl_doc:
                raise ValueError(
                    f"ambiguous AWS NACL JSON containing unsupported key(s): {', '.join(extra_nacl_doc)}"
                )
            if not isinstance(doc["Entries"], list):
                raise ValueError("AWS NACL Entries must be a list")
            _validate_aws_metadata(doc, is_nacl=True)
            return _parse_aws_nacl(doc["Entries"], eg)

        if has_sg:
            extra_sg_doc = sorted(set(doc.keys()) - _AWS_SG_DOC_ALLOWED)
            if extra_sg_doc:
                raise ValueError(
                    f"ambiguous AWS SG JSON containing unsupported key(s): {', '.join(extra_sg_doc)}"
                )
            _validate_aws_metadata(doc, is_nacl=False)
            sg_key = "IpPermissionsEgress" if eg else "IpPermissions"
            other_sg_key = "IpPermissions" if eg else "IpPermissionsEgress"
            if sg_key not in doc:
                direction = "--egress" if eg else "ingress"
                raise ValueError(f"AWS Security Group JSON missing '{sg_key}' for {direction}")
            if not isinstance(doc[sg_key], list):
                raise ValueError(f"AWS SG {sg_key} must be a list")
            if other_sg_key in doc:
                if not isinstance(doc[other_sg_key], list):
                    raise ValueError(f"AWS SG {other_sg_key} must be a list")
                _parse_aws_sg(doc[other_sg_key], not eg, allow_dynamic_refs=True)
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


def _strip_inline_comment(raw: str, lineno: int) -> str:
    """Strip spaced '#' or '!' inline comments; reject unspaced '#' or '!' attached to tokens."""
    for idx, ch in enumerate(raw):
        if ch in {"#", "!"}:
            if idx > 0 and raw[idx - 1] not in {" ", "\t"}:
                raise ValueError(f"line {lineno}: inline '{ch}' comment must be preceded by ASCII whitespace")
            return raw[:idx]
    return raw


def _flush_cisco_block(
    block_items: list[tuple[int | None, str, bool, Rule]],
    is_named_block: bool,
) -> list[Rule]:
    """Sort sequenced Cisco ACL rules ascending by sequence number; reject duplicates/mixing."""
    if not block_items:
        return []
    seqs = [seq for seq, _act, _compact_syn, _rule in block_items]
    has_permit = any(act == "permit" for _seq, act, _compact_syn, _rule in block_items)
    has_cisco = any(act in {"permit", "deny"} for _seq, act, _compact_syn, _rule in block_items)
    has_compact = any(act in {"allow", "drop"} for _seq, act, _compact_syn, _rule in block_items)
    has_seq = any(seq is not None for seq in seqs)
    has_unseq = any(seq is None for seq in seqs)
    if (has_permit and has_compact) or (has_cisco and has_compact and has_seq):
        raise ValueError(
            "ambiguous mix of Cisco permit/deny and compact allow/drop actions in the same policy block"
        )
    if (has_permit or is_named_block) and any(compact_syn for _seq, _act, compact_syn, _rule in block_items):
        raise ValueError("ambiguous mix of compact .acl syntax and Cisco permit rules in the same block")
    enforce_seq = is_named_block or (has_cisco and not has_compact and has_seq)
    if not enforce_seq:
        return [rule for _seq, _act, _compact_syn, rule in block_items]
    if has_seq and has_unseq:
        raise ValueError("ambiguous mix of sequenced and unsequenced rules inside a Cisco ACL")
    if has_seq:
        seen: set[int] = set()
        for seq in seqs:
            assert seq is not None
            if seq in seen:
                raise ValueError(f"duplicate Cisco IOS sequence number #{seq} in ACL block")
            seen.add(seq)
        block_items.sort(key=lambda item: item[0] or 0)
    return [rule for _seq, _act, _compact_syn, rule in block_items]


def _validate_cisco_id(token: str, lineno: int, label: str) -> int:
    """Parse a positive canonical base-10 Cisco sequence or ACL ID (rejecting leading zeros)."""
    if not (token.isascii() and token.isdigit()):
        raise ValueError(f"line {lineno}: invalid Cisco {label} {token!r}")
    if len(token) > 1 and token.startswith("0"):
        raise ValueError(f"line {lineno}: Cisco {label} must not have leading zeros: {token!r}")
    val = int(token)
    if val <= 0:
        raise ValueError(f"line {lineno}: Cisco {label} must be >= 1, got {val}")
    return val


def _parse_cisco_remark_line(raw: str, lineno: int) -> tuple[bool, str | None]:
    """Return `(True, numbered_acl_id)` for Cisco remark lines before comment stripping; reject bad IDs."""
    raw_tokens = split_ascii_tokens(raw)
    if not raw_tokens:
        return False, None
    rl = [tok.lower() for tok in raw_tokens]
    if rl[0] == "remark":
        return True, None
    if len(raw_tokens) >= 2 and rl[1] == "remark":
        _validate_cisco_id(raw_tokens[0], lineno, "sequence number")
        return True, None
    if rl[0] == "access-list" and len(raw_tokens) >= 3:
        remark_pos = 3 if len(raw_tokens) >= 4 and rl[2] == "extended" else 2
        if rl[remark_pos] == "remark":
            acl_num = _validate_cisco_id(raw_tokens[1], lineno, "numbered access-list ID")
            if not (100 <= acl_num <= 199 or 2000 <= acl_num <= 2699):
                raise ValueError(f"line {lineno}: standard Cisco ACL {acl_num} is not supported (extended only)")
            return True, raw_tokens[1]
    return False, None


def parse_policy(text: str, egress: bool = False, chain: str | None = None) -> list[Rule]:
    """Auto-dispatch AWS JSON, Linux iptables-save, or Cisco IOS / compact .acl policy text.

    Strips UTF-8 BOM, rejects null bytes, exotic line separators, duplicate JSON keys,
    NaN/Infinity constants, and oversized inputs (>10 MB), failing closed with ValueError.
    """
    cleaned = validate_policy_text(text)
    eg = require_strict_bool(egress, "egress")
    if chain is not None and (not isinstance(chain, str) or not chain.strip()):
        raise ValueError(f"expected non-empty chain name, got {chain!r}")

    if cleaned.lstrip().startswith(("{", "[")):
        if chain is not None:
            raise ValueError("--chain is only supported for Linux iptables-save input")
        try:
            data = json.loads(
                cleaned,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except RecursionError:
            raise ValueError("malformed JSON: nesting depth exceeded") from None
        return parse_aws_json(data, egress=eg)

    strict_lines = split_strict_lines(cleaned)

    from .iptables import looks_like_iptables, parse_iptables_save

    if looks_like_iptables(cleaned):
        return parse_iptables_save(cleaned, egress=eg, chain=chain)
    if chain is not None:
        raise ValueError("--chain is only supported for Linux iptables-save input")

    rules: list[Rule] = []
    block_items: list[tuple[int | None, str, bool, Rule]] = []
    current_af: int | None = None
    seen_named_afs: set[int] = set()
    numbered_acl_id: str | None = None
    has_bare_rules = False

    for lineno, raw in enumerate(strict_lines, 1):
        lead = raw.lstrip(" \t")
        if not lead or lead[0] in {"#", "!"}:
            continue
        is_remark, remark_acl_id = _parse_cisco_remark_line(raw, lineno)
        if is_remark:
            if remark_acl_id is not None:
                if seen_named_afs or has_bare_rules:
                    raise ValueError(
                        f"line {lineno}: cannot mix named or bare rules with numbered Cisco access-lists"
                    )
                if numbered_acl_id is not None and numbered_acl_id != remark_acl_id:
                    raise ValueError(
                        f"line {lineno}: multiple numbered Cisco access-lists ({numbered_acl_id} vs {remark_acl_id})"
                    )
                numbered_acl_id = remark_acl_id
            continue
        stripped = _strip_inline_comment(raw, lineno)
        tokens = split_ascii_tokens(stripped)
        if not tokens:
            continue
        if any(not tok.isascii() for tok in tokens):
            raise ValueError(f"line {lineno}: non-ASCII characters are not allowed in firewall rule tokens")
        lower = [tok.lower() for tok in tokens]

        if lower[0] in {"ip", "ipv6"} and len(lower) >= 2 and lower[1] == "access-list":
            if numbered_acl_id is not None or has_bare_rules:
                raise ValueError(f"line {lineno}: cannot mix bare or numbered rules with named Cisco access-lists")
            if lower[0] == "ip" and len(lower) == 4 and lower[2] == "extended":
                acl_name = tokens[3]
                if not acl_name.isascii():
                    raise ValueError(f"line {lineno}: Cisco access-list name must be ASCII: {acl_name!r}")
                if acl_name[0] in {"-", "+"} and acl_name[1:].isdigit():
                    raise ValueError(f"line {lineno}: invalid signed numeric Cisco access-list ID: {acl_name!r}")
                if acl_name.isdigit():
                    acl_num = _validate_cisco_id(acl_name, lineno, "extended access-list ID")
                    if not (100 <= acl_num <= 199 or 2000 <= acl_num <= 2699):
                        raise ValueError(
                            f"line {lineno}: standard Cisco ACL {acl_num} is not supported (extended only)"
                        )
                hdr_af = 4
            elif lower[0] == "ipv6" and len(lower) == 3 and lower[2] not in {"standard", "extended"}:
                acl_name = tokens[2]
                if not acl_name.isascii():
                    raise ValueError(f"line {lineno}: Cisco access-list name must be ASCII: {acl_name!r}")
                if acl_name[0] in {"-", "+"} and acl_name[1:].isdigit():
                    raise ValueError(f"line {lineno}: invalid signed numeric IPv6 access-list name: {acl_name!r}")
                if acl_name.isdigit():
                    _validate_cisco_id(acl_name, lineno, "IPv6 access-list name")
                hdr_af = 6
            else:
                raise ValueError(f"line {lineno}: invalid or unsupported Cisco access-list header")
            if hdr_af in seen_named_afs:
                raise ValueError(f"line {lineno}: multiple IPv{hdr_af} Cisco access-lists in one file")
            rules.extend(_flush_cisco_block(block_items, current_af is not None))
            block_items = []
            seen_named_afs.add(hdr_af)
            current_af = hdr_af
            continue

        seq_num: int | None = None
        if lower[0].isascii() and lower[0].isdigit():
            seq_num = _validate_cisco_id(tokens[0], lineno, "sequence number")
            rid, pos = f"#{tokens[0]}", 1
        else:
            rid, pos = f"#{lineno}", 0

        is_numbered_acl = False
        acl_num_tok: str | None = None
        if lower[0] == "access-list" and len(tokens) > 2:
            acl_num_tok = tokens[1]
            pos = 3 if len(tokens) > 3 and lower[2] == "extended" else 2
            is_numbered_acl = True

        if is_numbered_acl:
            assert acl_num_tok is not None
            if seen_named_afs or has_bare_rules:
                raise ValueError(f"line {lineno}: cannot mix named or bare rules with numbered Cisco access-lists")
            acl_num = _validate_cisco_id(acl_num_tok, lineno, "numbered access-list ID")
            if not (100 <= acl_num <= 199 or 2000 <= acl_num <= 2699):
                raise ValueError(f"line {lineno}: standard Cisco ACL {acl_num} is not supported (extended only)")
            if numbered_acl_id is not None and numbered_acl_id != acl_num_tok:
                raise ValueError(
                    f"line {lineno}: multiple numbered Cisco access-lists ({numbered_acl_id} vs {acl_num_tok})"
                )
            numbered_acl_id = acl_num_tok
        elif current_af is None:
            if numbered_acl_id is not None:
                raise ValueError(f"line {lineno}: cannot mix numbered Cisco access-list with bare rules")
            has_bare_rules = True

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

        in_cisco_acl = current_af is not None or is_numbered_acl
        if in_cisco_acl and action not in {"permit", "deny"}:
            raise ValueError(f"line {lineno}: Cisco access-list only supports 'permit'/'deny', got '{tokens[pos]}'")

        strict_cisco = in_cisco_acl or action == "permit"

        is_cisco = action in {"permit", "deny"}
        proto_tok_low = lower[pos + 1]
        if strict_cisco and proto_tok_low in {"all", "any"}:
            raise ValueError(
                f"line {lineno}: Cisco IOS rules require 'ip' or 'ipv6' instead of '{tokens[pos + 1]}'"
            )
        proto_span = parse_proto(tokens[pos + 1], allow_minus_one=False)
        proto_family = _PROTO_FAMILY.get(proto_tok_low, 0)
        block_af = 4 if is_numbered_acl else (current_af or 0)
        if proto_family and block_af and proto_family != block_af:
            raise ValueError(f"line {lineno}: IPv{proto_family} protocol inside IPv{block_af} ACL block")
        effective_paf = proto_family or block_af

        src, saf, nxt = parse_addr(tokens, pos + 2, is_src=True, cisco=is_cisco)
        dst, daf, nxt = parse_addr(tokens, nxt, is_src=False, cisco=is_cisco)
        port_tokens = tokens[nxt:]
        port_low: list[str] = []
        if port_tokens:
            port_low = [tok.lower() for tok in port_tokens]
            if (strict_cisco or (is_cisco and proto_tok_low != "any" and proto_span not in L4_PORT_SPANS)) and (
                port_low == ["any"]
            ):
                raise ValueError(f"line {lineno}: Cisco IOS rules do not accept trailing 'any' port tokens")
            if port_low != ["any"] and proto_span not in L4_PORT_SPANS:
                raise ValueError(f"line {lineno}: destination ports are only valid for TCP/UDP rules")
        port = parse_port(port_tokens, cisco_only=strict_cisco, proto=proto_span)
        used_compact_syntax = not strict_cisco and (
            proto_tok_low in {"all", "any"}
            or (bool(port_tokens) and (port_low == ["any"] or port_low[0] not in {"eq", "gt", "lt", "range"}))
        )

        rule = make_rule(
            rid,
            action in {"allow", "permit"},
            proto_span,
            port,
            src,
            saf,
            dst,
            daf,
            effective_paf,
        )
        block_items.append((seq_num, action, used_compact_syntax, rule))

    rules.extend(_flush_cisco_block(block_items, current_af is not None))
    return rules
