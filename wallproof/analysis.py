"""High-level dual-stack equivalence, shadowing, and security-invariant analyses."""

from __future__ import annotations

import ipaddress
from typing import Any

from .fdd import diff_family, family_rules, shadow_family
from .models import (
    IP,
    PNAME,
    BudgetExceeded,
    FamilyRule,
    FullBox4D,
    Rule,
    Span,
    require_strict_bool,
    validate_af,
    validate_max_states,
)


def ip_cidrs(af: int, span: Span) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Convert a half-open integer IP range [lo, hi) into minimal CIDR prefix blocks."""
    af_val = validate_af(af)
    return list(ipaddress.summarize_address_range(IP[af_val](span[0]), IP[af_val](span[1] - 1)))


def fmt_witness(
    witness: tuple[int, ...] | None,
    af: int,
    rules_a: list[FamilyRule],
    rules_b: list[FamilyRule],
    def_a: bool,
    def_b: bool,
) -> dict[str, str] | None:
    """Format a concrete 4-tuple counterexample packet with matching old and new rules."""
    af_val = validate_af(af)
    if witness is None:
        return None

    proto, port, src_int, dst_int, idx_a, idx_b = witness
    src_str = str(IP[af_val](src_int))
    has_l4_port = proto in {6, 17}
    dst_str = f"[{IP[6](dst_int)}]" if (af_val == 6 and has_l4_port) else str(IP[af_val](dst_int))
    proto_str = PNAME.get(proto, str(proto))

    def format_decision(rules: list[FamilyRule], idx: int, default_allow: bool) -> str:
        if idx >= 0:
            rid, allow, _ = rules[idx]
        else:
            rid, allow = "(def)", default_allow
        return f"{'ALLOW' if allow else 'DENY'} {rid}"

    packet_str = (
        f"{src_str} -> {dst_str}:{port}/{proto_str}"
        if has_l4_port
        else f"{src_str} -> {dst_str}/{proto_str}"
    )
    return {
        "packet": packet_str,
        "old": format_decision(rules_a, idx_a, def_a),
        "new": format_decision(rules_b, idx_b, def_b),
    }


def _collapse_box_cidrs(
    boxes: list[tuple[str, FullBox4D]],
    af: int,
    kind: str,
    axis: int = 2,
) -> list[str]:
    """Collapse source (axis=2) or destination (axis=3) IP spans of collected boxes into CIDRs."""
    nets = [net for box_kind, box in boxes if box_kind == kind for net in ip_cidrs(af, box[axis])]
    return [str(net) for net in ipaddress.collapse_addresses(nets)]


def _active_families(rules: list[Rule]) -> list[int]:
    """Evaluate IPv6 whenever any rule is IPv6 (af=6) or dual-stack (af=0).

    Evaluating both IPv4 and IPv6 on af=0 rules guarantees equivalence transitivity across
    mixed-family policies (e.g. 'allow any any' vs 'allow any4 any4').
    """
    return [4, 6] if any(rule[2] != 4 for rule in rules) else [4]


def run_diff(
    rules_a: list[Rule],
    rules_b: list[Rule],
    def_a: bool = False,
    def_b: bool = False,
    max_states: int = 100000,
    egress: bool = False,
) -> dict[str, Any]:
    """Compare two policies across all active IP families and return witnesses and CIDRs."""
    state_limit = validate_max_states(max_states)
    require_strict_bool(def_a, "def_a")
    require_strict_bool(def_b, "def_b")
    eg = require_strict_bool(egress, "egress")
    cidr_axis = 3 if eg else 2
    families: list[dict[str, Any]] = []

    for af in _active_families(rules_a + rules_b):
        fa = family_rules(rules_a, af)
        fb = family_rules(rules_b, af)
        res = diff_family(fa, fb, def_a, def_b, af, state_limit)
        families.append({
            "af": res["af"],
            "leaked": res["leaked"],
            "tightened": res["tightened"],
            "states": res["states"],
            "boxes": res["boxes"],
            "leak_info": fmt_witness(res["leak_witness"], af, fa, fb, def_a, def_b),
            "tight_info": fmt_witness(res["tight_witness"], af, fa, fb, def_a, def_b),
            "leaked_cidrs": _collapse_box_cidrs(res["boxes"], af, "leak", axis=cidr_axis),
            "tight_cidrs": _collapse_box_cidrs(res["boxes"], af, "tight", axis=cidr_axis),
            "leaked_cidrs_truncated": res["leak_truncated"],
            "tight_cidrs_truncated": res["tight_truncated"],
        })

    is_equiv = all(fam["leaked"] == 0 and fam["tightened"] == 0 for fam in families)
    return {
        "verdict": "EQUIVALENT" if is_equiv else "NOT_EQUIVALENT",
        "egress": eg,
        "families": families,
    }


def run_shadow(rules: list[Rule], max_states: int = 100000) -> list[dict[str, Any]]:
    """Return rules completely shadowed by earlier rules across every IP family they apply to.

    Rules are internally tagged with their list index (`f"{idx}\\0{rid}"`) so duplicate rule IDs
    across numbered/unnumbered lines or multi-block Cisco ACLs never collide. A dual-stack
    `af=0` rule is reported DEAD only if it is shadowed in BOTH IPv4 and IPv6.
    """
    state_limit = validate_max_states(max_states)
    families = _active_families(rules)
    tagged: list[Rule] = [(f"{idx}\0{rule[0]}", rule[1], rule[2], rule[3]) for idx, rule in enumerate(rules)]

    shadowed_by_af: dict[int, dict[str, dict[str, Any]]] = {}
    for af in families:
        fam_shadows = shadow_family(family_rules(tagged, af), af, state_limit)
        shadowed_by_af[af] = {entry["rule"]: entry for entry in fam_shadows}

    dead: list[dict[str, Any]] = []
    for idx, (rid, _allow, rule_af, _box) in enumerate(rules):
        if rid.startswith("IPT:") and rid.endswith(":POLICY"):
            # Built-in netfilter chain policies are mandatory fallbacks, never deletable dead rules.
            continue
        key = f"{idx}\0{rid}"
        required_afs = [rule_af] if rule_af else families
        if not all(key in shadowed_by_af[af] for af in required_afs):
            continue

        hits = [shadowed_by_af[af][key] for af in required_afs]
        unique_tagged_covers = list(dict.fromkeys(src for hit in hits for src in hit["shadowed_by"]))
        dead.append({
            "af": rule_af,
            "rule": rid,
            "action": hits[0]["action"],
            "cooperative": len(unique_tagged_covers) > 1,
            "shadowed_by": [tag.split("\0", 1)[1] for tag in unique_tagged_covers],
            "contradictory": any(hit["contradictory"] for hit in hits),
        })
    return dead


def run_verify(
    rules: list[Rule],
    specs: list[Rule],
    def_allow: bool = False,
    max_states: int = 100000,
) -> dict[str, Any]:
    """Verify Zelkova-style must-allow / must-deny security invariants against a policy.

    Why exact reduction works: prepending invariant Q to policy P creates policy `[Q] + P`.
    - For a must-deny spec (`want=False`), any packet allowed by P inside Q appears as a
      DENY->ALLOW (`leaked`) divergence between `[Q] + P` and `P`.
    - For a must-allow spec (`want=True`), any packet denied by P inside Q appears as an
      ALLOW->DENY (`tightened`) divergence between `[Q] + P` and `P`.
    """
    state_limit = validate_max_states(max_states)
    require_strict_bool(def_allow, "def_allow")
    if not specs:
        raise ValueError("verify requires at least one invariant specification")
    results: list[dict[str, Any]] = []
    remaining_states = state_limit

    for rid, want, af_q, box in specs:
        required_afs = [af_q] if af_q else [4, 6]
        spec_rule: Rule = (rid, want, af_q, box)
        violations = 0
        witness: dict[str, str] | None = None
        for af in required_afs:
            if remaining_states <= 0:
                raise BudgetExceeded()
            fa = family_rules([spec_rule] + rules, af)
            fb = family_rules(rules, af)
            res = diff_family(fa, fb, def_allow, def_allow, af, remaining_states)
            remaining_states -= max(1, res["states"])
            violations += res["tightened"] if want else res["leaked"]
            if witness is None:
                raw_w = res["tight_witness"] if want else res["leak_witness"]
                witness = fmt_witness(raw_w, af, fa, fb, def_allow, def_allow)
        results.append({
            "spec": rid,
            "expect": "ALLOW" if want else "DENY",
            "passed": violations == 0,
            "violations": violations,
            "witness": witness,
        })

    verdict = "PASS" if all(item["passed"] for item in results) else "FAIL"
    return {"verdict": verdict, "results": results}
