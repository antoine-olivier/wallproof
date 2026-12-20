"""Exact 4D memoized Firewall Decision Diagram (FDD) engine over IPv4 and IPv6 packet spaces.

Packet coordinates are ordered along 4 half-open integer axes:
  dim=0: protocol         [0, 256)
  dim=1: destination port [0, 65536)
  dim=2: source IP        [0, 2^32) or [0, 2^128)
  dim=3: destination IP   [0, 2^32) or [0, 2^128)

Active rule sets are represented as arbitrary-precision Python int bitmasks where bit i
corresponds to rule i (0 = highest priority).
"""

from __future__ import annotations

import functools
from typing import Any, Iterator

from .models import (
    MAX_COLLECT_BOXES,
    BudgetExceeded,
    FamilyRule,
    FullBox4D,
    Rule,
    Span,
    require_strict_bool,
    tick,
    validate_af,
    validate_max_states,
)

WitnessTuple = tuple[int, int, int, int, int, int]


def family_rules(rules: list[Rule], af: int) -> list[FamilyRule]:
    """Filter rules active for IPv4 (4) or IPv6 (6) and materialize full-domain IP spans."""
    af_val = validate_af(af)
    hi = 1 << (32 if af_val == 4 else 128)
    result: list[FamilyRule] = []
    for rid, allow, fam, (proto, port, src, dst) in rules:
        if fam in {0, af_val}:
            result.append((rid, allow, (proto, port, src or (0, hi), dst or (0, hi))))
    return result


def prune(mask: int, wild: int) -> int:
    """Strip rules strictly below the highest-priority active full-suffix wildcard in O(1).

    Why this works: if rule k is active in `mask` AND covers 100% of the remaining axes
    (bit k is set in `wild`), then rule k matches every remaining packet in the current
    sub-box, so no lower-priority rule j > k can ever win.
    `(wild_active & -wild_active)` isolates the lowest-index (highest-priority) set bit 2^k,
    and `((2^k) << 1) - 1` keeps only bits 0..k.
    """
    wild_active = mask & wild
    if not wild_active:
        return mask
    first_wild_bit = wild_active & -wild_active
    return mask & ((first_wild_bit << 1) - 1)


def sweep_events(lo: int, hi: int, intervals: list[Span], mask: int) -> tuple[int, dict[int, int]]:
    """Run a 1D sweep-line over [lo, hi) for all rules active in `mask`.

    Returns `(active_at_lo, toggle_events)` where `toggle_events[x]` XOR-flips the bitmask
    at every interior rule endpoint `lo < x < hi`.
    """
    active = 0
    events: dict[int, int] = {}
    remaining = mask
    while remaining:
        bit = remaining & -remaining
        remaining &= remaining - 1
        start, end = intervals[bit.bit_length() - 1]
        if start < hi and end > lo:
            if start <= lo:
                active ^= bit
            if start > lo:
                events[start] = events.get(start, 0) ^ bit
            if end < hi:
                events[end] = events.get(end, 0) ^ bit
    return active, events


def prep_policy(rules: list[FamilyRule], box: FullBox4D) -> tuple[list[list[Span]], int, list[int]]:
    """Precompute per-axis intervals, the allow bitmask, and suffix-wildcard masks wild[0..4].

    Bit i is set in `wild[dim]` iff rule i completely covers `box[k]` for every axis k >= dim.
    At dim == 4 (past the last axis), every rule vacuously covers the empty suffix.
    """
    intervals = [[rule[2][dim] for rule in rules] for dim in range(4)]
    all_rules_mask = (1 << len(rules)) - 1
    wild = [all_rules_mask] * 5
    for dim in range(3, -1, -1):
        box_lo, box_hi = box[dim]
        mask_d = 0
        for idx, rule in enumerate(rules):
            bit = 1 << idx
            rule_lo, rule_hi = rule[2][dim]
            if (wild[dim + 1] & bit) and rule_lo <= box_lo and rule_hi >= box_hi:
                mask_d |= bit
        wild[dim] = mask_d
    allow_mask = sum(1 << idx for idx, rule in enumerate(rules) if rule[1])
    return intervals, allow_mask, wild


def diff_family(
    rules_a: list[FamilyRule],
    rules_b: list[FamilyRule],
    def_a: bool,
    def_b: bool,
    af: int,
    max_states: int = 100000,
) -> dict[str, Any]:
    """Prove exact equivalence over 2^88 (IPv4) or 2^280 (IPv6) 4-tuples via leaf-free FDD.

    Only internal FDD nodes enter `@lru_cache(maxsize=None)`, so the cache holds strictly at
    most `max_states` entries: leaf evaluations never evict internal states or cause spurious
    BudgetExceeded errors during box collection.
    """
    state_limit = validate_max_states(max_states)
    af_val = validate_af(af)
    require_strict_bool(def_a, "def_a")
    require_strict_bool(def_b, "def_b")
    hi = 1 << (32 if af_val == 4 else 128)
    bounds = (256, 65536, hi, hi)
    unit_vol = [256 * 65536 * hi * hi, 65536 * hi * hi, hi * hi, hi, 1]
    full_box: FullBox4D = ((0, 256), (0, 65536), (0, hi), (0, hi))

    budget = [state_limit]
    leak_boxes: list[FullBox4D] = []
    tight_boxes: list[FullBox4D] = []

    iv_a, act_a, wild_a = prep_policy(rules_a, full_box)
    iv_b, act_b, wild_b = prep_policy(rules_b, full_box)

    def is_leaf(dim: int, mask_a: int, mask_b: int) -> bool:
        return mask_a == (mask_a & wild_a[dim]) and mask_b == (mask_b & wild_b[dim])

    def sweep_dim(dim: int, mask_a: int, mask_b: int) -> Iterator[tuple[int, int, int, int]]:
        cur_a, ev_a = sweep_events(0, bounds[dim], iv_a[dim], mask_a)
        cur_b, ev_b = sweep_events(0, bounds[dim], iv_b[dim], mask_b)
        pos = 0
        for nxt in sorted(ev_a.keys() | ev_b.keys()) + [bounds[dim]]:
            yield pos, nxt, prune(cur_a, wild_a[dim + 1]), prune(cur_b, wild_b[dim + 1])
            cur_a ^= ev_a.get(nxt, 0)
            cur_b ^= ev_b.get(nxt, 0)
            pos = nxt

    @functools.lru_cache(maxsize=None)
    def solve_node(
        dim: int, mask_a: int, mask_b: int
    ) -> tuple[int, int, WitnessTuple | None, WitnessTuple | None]:
        tick(budget)
        leaked = 0
        tightened = 0
        w_leak: WitnessTuple | None = None
        w_tight: WitnessTuple | None = None
        for pos, nxt, next_a, next_b in sweep_dim(dim, mask_a, mask_b):
            sub_l, sub_t, sub_wl, sub_wt = solve(dim + 1, next_a, next_b)
            width = nxt - pos
            # Prefer canonical TCP (proto 6) when a protocol wildcard span covers TCP.
            coord = 6 if dim == 0 and pos <= 6 < nxt else pos
            leaked += width * sub_l
            tightened += width * sub_t
            if sub_wl is not None and w_leak is None:
                w_leak = (coord, *sub_wl)  # type: ignore[assignment]
            if sub_wt is not None and w_tight is None:
                w_tight = (coord, *sub_wt)  # type: ignore[assignment]
        return leaked, tightened, w_leak, w_tight

    def solve(
        dim: int, mask_a: int, mask_b: int
    ) -> tuple[int, int, tuple[int, ...] | None, tuple[int, ...] | None]:
        if not is_leaf(dim, mask_a, mask_b):
            return solve_node(dim, mask_a, mask_b)

        # Invariant: every call to solve() receives pruned masks, and at a leaf every active
        # bit is a full-suffix wildcard (mask == mask & wild[dim]). Because prune() keeps only
        # bits <= lowest active wildcard, at most ONE bit can remain set (popcount <= 1).
        # Therefore bool(act & mask) is the winning rule's decision, and mask.bit_length() - 1
        # is its exact rule index (-1 when mask == 0, meaning default policy applies).
        dec_a = bool(act_a & mask_a) if mask_a else def_a
        dec_b = bool(act_b & mask_b) if mask_b else def_b
        if dec_a == dec_b:
            return 0, 0, None, None

        tail = tuple(6 if k == 0 else 0 for k in range(dim, 4)) + (
            mask_a.bit_length() - 1,
            mask_b.bit_length() - 1,
        )
        if dec_b:
            return unit_vol[dim], 0, tail, None
        return 0, unit_vol[dim], None, tail

    def collect(dim: int, mask_a: int, mask_b: int, prefix: tuple[Span, ...]) -> None:
        """Collect representative divergent 4D boxes with independent 128-box leak/tight caps."""
        leaked_v, tight_v, _, _ = solve(dim, mask_a, mask_b)
        need_leak = leaked_v > 0 and len(leak_boxes) < MAX_COLLECT_BOXES
        need_tight = tight_v > 0 and len(tight_boxes) < MAX_COLLECT_BOXES
        if not (need_leak or need_tight):
            return
        if is_leaf(dim, mask_a, mask_b):
            is_leak = bool(act_b & mask_b) if mask_b else def_b
            full = prefix + full_box[dim:]
            if is_leak and len(leak_boxes) < MAX_COLLECT_BOXES:
                leak_boxes.append(full)  # type: ignore[arg-type]
            elif not is_leak and len(tight_boxes) < MAX_COLLECT_BOXES:
                tight_boxes.append(full)  # type: ignore[arg-type]
            return
        for pos, nxt, next_a, next_b in sweep_dim(dim, mask_a, mask_b):
            collect(dim + 1, next_a, next_b, prefix + ((pos, nxt),))

    root_a = prune((1 << len(rules_a)) - 1, wild_a[0])
    root_b = prune((1 << len(rules_b)) - 1, wild_b[0])
    leaked, tightened, w_leak, w_tight = solve(0, root_a, root_b)
    collect(0, root_a, root_b, ())

    return {
        "af": af_val,
        "leaked": leaked,
        "tightened": tightened,
        "leak_witness": w_leak,
        "tight_witness": w_tight,
        "boxes": [("leak", b) for b in leak_boxes] + [("tight", b) for b in tight_boxes],
        "states": state_limit - budget[0],
    }


def shadow_family(rules: list[FamilyRule], af: int, max_states: int = 100000) -> list[dict[str, Any]]:
    """Detect single and cooperatively shadowed dead rules within one IP family.

    Uses an O(N log N) minimum-overlap-axis sweep-line over unique 4D boxes (strictly bounded
    by `max_states`) to avoid quadratic scans on disjoint or duplicate rules, then restricts
    the 4D FDD to each rule's exact box to compute its exact covering subset.
    """
    state_limit = validate_max_states(max_states)
    af_val = validate_af(af)
    if not rules:
        return []
    if len(rules) > state_limit:
        raise BudgetExceeded()

    intervals = [[rule[2][dim] for rule in rules] for dim in range(4)]
    budget = [state_limit]

    first_by_box: dict[FullBox4D, int] = {}
    reps: list[int] = []
    dup_of: dict[int, int] = {}
    for idx, rule in enumerate(rules):
        rbox = rule[2]
        prev_same = first_by_box.get(rbox)
        if prev_same is None:
            first_by_box[rbox] = idx
            reps.append(idx)
        else:
            dup_of[idx] = prev_same

    best_dim = 0
    best_pairs = -1
    for dim in range(4):
        events_1d: list[tuple[int, int]] = []
        dim_iv = intervals[dim]
        for idx in reps:
            lo, hi = dim_iv[idx]
            events_1d.append((lo, 1))
            events_1d.append((hi, 0))
        events_1d.sort()
        active_cnt = 0
        pair_cnt = 0
        for _coord, kind in events_1d:
            if kind == 0:
                active_cnt -= 1
            else:
                pair_cnt += active_cnt
                active_cnt += 1
        if best_pairs < 0 or pair_cnt < best_pairs:
            best_pairs = pair_cnt
            best_dim = dim

    sweep: list[tuple[int, int, int]] = []
    dim_iv = intervals[best_dim]
    for idx in reps:
        lo, hi = dim_iv[idx]
        sweep.append((lo, 1, idx))
        sweep.append((hi, 0, idx))
    sweep.sort()

    other_dims = tuple(d for d in range(4) if d != best_dim)
    prev_masks: dict[int, int] = {}
    active_reps: set[int] = set()
    for _coord, kind, idx in sweep:
        if kind == 0:
            active_reps.remove(idx)
            continue
        box_i = rules[idx][2]
        for other in active_reps:
            tick(budget)
            box_o = rules[other][2]
            if all(box_o[d][0] < box_i[d][1] and box_o[d][1] > box_i[d][0] for d in other_dims):
                if other < idx:
                    prev_masks[idx] = prev_masks.get(idx, 0) | (1 << other)
                else:
                    prev_masks[other] = prev_masks.get(other, 0) | (1 << idx)
        active_reps.add(idx)

    def _prove_cover(rbox: FullBox4D, prev_mask: int) -> tuple[bool, int]:
        cover_wild = [prev_mask] * 5
        for dim in range(3, -1, -1):
            r_lo, r_hi = rbox[dim]
            d_iv = intervals[dim]
            mask_d = 0
            rem = cover_wild[dim + 1]
            while rem:
                bit = rem & -rem
                rem &= rem - 1
                e_lo, e_hi = d_iv[bit.bit_length() - 1]
                if e_lo <= r_lo and e_hi >= r_hi:
                    mask_d |= bit
            cover_wild[dim] = mask_d

        @functools.lru_cache(maxsize=None)
        def cover_node(dim: int, mask: int) -> tuple[bool, int]:
            tick(budget)
            cur, events = sweep_events(rbox[dim][0], rbox[dim][1], intervals[dim], mask)
            used_mask = 0
            for nxt in sorted(events) + [rbox[dim][1]]:
                covered, sub_used = cover(dim + 1, prune(cur, cover_wild[dim + 1]))
                if not covered:
                    return False, 0
                used_mask |= sub_used
                cur ^= events.get(nxt, 0)
            return True, used_mask

        def cover(dim: int, mask: int) -> tuple[bool, int]:
            if mask == (mask & cover_wild[dim]):
                return (mask != 0), mask
            return cover_node(dim, mask)

        return cover(0, prune(prev_mask, cover_wild[0]))

    dead: list[dict[str, Any]] = []
    rep_dead_used: dict[int, int] = {}
    dup_cached_used: dict[int, int] = {}

    for idx, (rid, allow, rbox) in enumerate(rules):
        tick(budget)
        base_idx = dup_of.get(idx)
        if base_idx is not None:
            if base_idx in rep_dead_used:
                is_covered, used_mask = True, rep_dead_used[base_idx]
            elif base_idx in dup_cached_used:
                is_covered, used_mask = True, dup_cached_used[base_idx]
            else:
                dup_prev = prev_masks.get(base_idx, 0) | (1 << base_idx)
                is_covered, used_mask = _prove_cover(rbox, dup_prev)
                dup_cached_used[base_idx] = used_mask
        else:
            prev_mask = prev_masks.get(idx, 0)
            if not prev_mask:
                continue
            is_covered, used_mask = _prove_cover(rbox, prev_mask)
            if is_covered:
                rep_dead_used[idx] = used_mask

        if is_covered:
            covering_rules: list[FamilyRule] = []
            rem_used = used_mask
            while rem_used:
                bit = rem_used & -rem_used
                rem_used &= rem_used - 1
                covering_rules.append(rules[bit.bit_length() - 1])
            dead.append({
                "af": af_val,
                "rule": rid,
                "action": "ALLOW" if allow else "DENY",
                "cooperative": len(covering_rules) > 1,
                "shadowed_by": [rule[0] for rule in covering_rules],
                "contradictory": any(rule[1] != allow for rule in covering_rules),
            })
    return dead
