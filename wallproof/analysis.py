"""High-level dual-stack equivalence, shadowing, and security-invariant analyses."""

from __future__ import annotations

import ipaddress
from typing import Any

from .fdd import diff_family, family_rules, prep_policy, shadow_family
from .models import (
    IP,
    PNAME,
    BudgetExceeded,
    FamilyRule,
    FullBox4D,
    Rule,
    Span,
    _IptPolicyId,
    require_strict_bool,
    require_strict_int,
    validate_af,
    validate_family_rules,
    validate_max_states,
    validate_raw_rules,
)


def ip_cidrs(af: int, span: Span) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Convert a validated half-open integer IP range [lo, hi) into minimal CIDR prefix blocks."""
    af_val = validate_af(af)
    hi_ip = 1 << (32 if af_val == 4 else 128)
    if type(span) is not tuple or len(span) != 2:
        raise ValueError(f"invalid IP span: {span!r}")
    lo, hi = span
    if type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= hi_ip:
        raise ValueError(f"invalid half-open IPv{af_val} span: ({lo!r}, {hi!r})")
    return list(ipaddress.summarize_address_range(IP[af_val](lo), IP[af_val](hi - 1)))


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
    require_strict_bool(def_a, "def_a")
    require_strict_bool(def_b, "def_b")
    validate_family_rules(rules_a, af_val)
    validate_family_rules(rules_b, af_val)
    if witness is None:
        return None
    if not isinstance(witness, tuple) or len(witness) != 6:
        raise ValueError(f"expected 6-tuple witness, got {witness!r}")

    proto, port, src_int, dst_int, idx_a, idx_b = (
        require_strict_int(v, f"witness[{i}]") for i, v in enumerate(witness)
    )
    if not 0 <= proto < 256:
        raise ValueError(f"witness protocol out of range: {proto}")
    if not 0 <= port < 65536:
        raise ValueError(f"witness port out of range: {port}")
    hi_ip = 1 << (32 if af_val == 4 else 128)
    if not (0 <= src_int < hi_ip and 0 <= dst_int < hi_ip):
        raise ValueError(f"witness IP out of IPv{af_val} bounds")

    src_str = str(IP[af_val](src_int))
    has_l4_port = proto in {6, 17}
    dst_str = f"[{IP[6](dst_int)}]" if (af_val == 6 and has_l4_port) else str(IP[af_val](dst_int))
    proto_str = PNAME.get(proto, str(proto))

    def _matches_box(box: FullBox4D) -> bool:
        rpr, rpt, rsrc, rdst = box
        return (
            rpr[0] <= proto < rpr[1]
            and rpt[0] <= port < rpt[1]
            and rsrc[0] <= src_int < rsrc[1]
            and rdst[0] <= dst_int < rdst[1]
        )

    def format_decision(rules: list[FamilyRule], idx: int, default_allow: bool) -> str:
        if idx < -1 or idx >= len(rules):
            raise ValueError(f"witness rule index {idx} out of bounds for {len(rules)} rules")
        prior_limit = idx if idx >= 0 else len(rules)
        for prior_idx in range(prior_limit):
            if _matches_box(rules[prior_idx][2]):
                raise ValueError(
                    f"witness index {idx} is shadowed by earlier matching rule {rules[prior_idx][0]}"
                )
        if idx >= 0:
            rid, allow, box = rules[idx]
            if not _matches_box(box):
                raise ValueError(f"witness packet does not match referenced rule {rid} at index {idx}")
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


def _active_families(rules: list[Rule], def_a: bool = False, def_b: bool = False) -> list[int]:
    """Evaluate IPv6 whenever any rule is IPv6/dual-stack (af != 4) or default actions differ.

    Evaluating IPv6 on af=0 rules AND on asymmetric defaults (`def_a != def_b`) guarantees
    exact verdicts and strict equivalence transitivity across all 2^88 IPv4 and 2^280 IPv6
    packet tuples.
    """
    if any(rule[2] != 4 for rule in rules) or def_a != def_b:
        return [4, 6]
    return [4]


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
    validate_raw_rules(rules_a)
    validate_raw_rules(rules_b)
    cidr_axis = 3 if eg else 2
    families: list[dict[str, Any]] = []

    for af in _active_families(list(rules_a) + list(rules_b), def_a, def_b):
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
    validate_raw_rules(rules)
    families = _active_families(rules)
    tagged: list[Rule] = [(f"{idx}\0{rule[0]}", rule[1], rule[2], rule[3]) for idx, rule in enumerate(rules)]

    shadowed_by_af: dict[int, dict[str, dict[str, Any]]] = {}
    for af in families:
        fam_shadows = shadow_family(family_rules(tagged, af), af, state_limit)
        shadowed_by_af[af] = {entry["rule"]: entry for entry in fam_shadows}

    dead: list[dict[str, Any]] = []
    last_idx_by_af: dict[int, int] = {}
    for idx, (_rid, _allow, rule_af, _box) in enumerate(rules):
        last_idx_by_af[rule_af] = idx
    last_af0_idx = last_idx_by_af.get(0, -1)
    full_policy_box = ((0, 256), (0, 65536), None, None)
    builtin_ipt_policies = {"IPT:INPUT:POLICY", "IPT:FORWARD:POLICY", "IPT:OUTPUT:POLICY"}
    for idx, (rid, _allow, rule_af, rule_box) in enumerate(rules):
        is_terminal_for_af = (
            isinstance(rid, _IptPolicyId)
            and rule_af in {4, 6}
            and idx == last_idx_by_af.get(rule_af)
            and idx > last_af0_idx
        )
        if is_terminal_for_af and rule_box == full_policy_box and rid in builtin_ipt_policies:
            # Built-in netfilter terminal chain policy is a mandatory fallback, never a deletable rule.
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
            "rule_index": idx,
            "action": hits[0]["action"],
            "cooperative": len(unique_tagged_covers) > 1,
            "shadowed_by": [tag.split("\0", 1)[1] for tag in unique_tagged_covers],
            "shadowed_by_indices": [int(tag.split("\0", 1)[0]) for tag in unique_tagged_covers],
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
    validate_raw_rules(rules)
    validate_raw_rules(specs)
    if not specs:
        raise ValueError("verify requires at least one invariant specification")
    results: list[dict[str, Any]] = []
    remaining_states = state_limit
    shared_work_budget = [state_limit * 256]

    fb_cache: dict[int, list[FamilyRule]] = {}
    prepped_b_cache: dict[int, tuple[list[list[Span]], int, list[int]]] = {}

    for rid, want, af_q, box in specs:
        required_afs = [af_q] if af_q else [4, 6]
        spec_rule: Rule = (rid, want, af_q, box)
        violations = 0
        witness: dict[str, str] | None = None
        for af in required_afs:
            if remaining_states <= 0:
                raise BudgetExceeded()
            if af not in fb_cache:
                fb_val = family_rules(rules, af)
                validate_family_rules(fb_val, af)
                hi = 1 << (32 if af == 4 else 128)
                fb_cache[af] = fb_val
                prepped_b_cache[af] = prep_policy(
                    fb_val,
                    ((0, 256), (0, 65536), (0, hi), (0, hi)),
                    shared_work_budget,
                )
            fb = fb_cache[af]
            fa = family_rules([spec_rule], af) + fb
            res = diff_family(
                fa,
                fb,
                def_allow,
                def_allow,
                af,
                remaining_states,
                _work_budget=shared_work_budget,
                _prepped_b=prepped_b_cache[af],
            )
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
