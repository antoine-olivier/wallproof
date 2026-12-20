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
    L4_PORT_SPANS,
    MAX_COLLECT_BOXES,
    BudgetExceeded,
    FamilyRule,
    FullBox4D,
    Rule,
    Span,
    _validate_rule_id,
    require_strict_bool,
    tick,
    validate_af,
    validate_family_rules,
    validate_max_states,
    validate_raw_rules,
)

WitnessTuple = tuple[int, int, int, int, int, int]


def family_rules(rules: list[Rule], af: int) -> list[FamilyRule]:
    """Filter rules active for IPv4 (4) or IPv6 (6) and materialize full-domain IP spans."""
    af_val = validate_af(af)
    validate_raw_rules(rules)
    hi = 1 << (32 if af_val == 4 else 128)
    result: list[FamilyRule] = []
    for rid, allow, fam, (proto, port, src, dst) in rules:
        if fam in {0, af_val}:
            src_span = (0, hi) if src is None else src
            dst_span = (0, hi) if dst is None else dst
            result.append((rid, allow, (proto, port, src_span, dst_span)))
    return result


def prune(mask: int, wild: int) -> int:
    """Strip rules strictly below the highest-priority active full-suffix wildcard.

    Runs in word-parallel bigint bit-ops O(n/w) (O(1) on <= 64-rule machine-word policies).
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


def _bits_to_mask(indices: list[int], total_len: int) -> int:
    """Build an arbitrary-precision Python bitmask from distinct indices sized to max(indices)."""
    if not indices:
        return 0
    if len(indices) == 1:
        return 1 << indices[0]
    if total_len <= 64:
        mask = 0
        for idx in indices:
            mask |= 1 << idx
        return mask
    max_idx = max(indices)
    buf = bytearray((max_idx >> 3) + 1)
    for idx in indices:
        buf[idx >> 3] |= 1 << (idx & 7)
    return int.from_bytes(buf, "little")


def _iter_set_bits(mask: int) -> Iterator[int]:
    """Yield set bit indices of `mask` in ascending order without O(N^2) bigint slicing."""
    if mask <= 0:
        return
    if mask.bit_length() <= 64:
        while mask:
            bit = mask & -mask
            yield bit.bit_length() - 1
            mask &= mask - 1
        return
    raw = mask.to_bytes((mask.bit_length() + 7) >> 3, "little")
    for byte_idx, byte_val in enumerate(raw):
        if byte_val:
            base = byte_idx << 3
            cur = byte_val
            while cur:
                lsb = cur & -cur
                yield base + lsb.bit_length() - 1
                cur &= cur - 1


def sweep_events(
    lo: int,
    hi: int,
    intervals: list[Span],
    mask: int,
    work_budget: list[int] | None = None,
) -> tuple[int, dict[int, int]]:
    """Run a 1D sweep-line over [lo, hi) for all rules active in `mask` with memory-bounded work.

    Returns `(active_at_lo, toggle_events)` where `toggle_events[x]` XOR-flips the bitmask
    at every interior rule endpoint `lo < x < hi`. Charges actual bigint word allocation against
    `work_budget` so sparse high-index masks cannot allocate quadratic memory uncharged.
    """
    if type(lo) is not int or type(hi) is not int or lo >= hi:
        raise ValueError(f"invalid sweep bounds ({lo!r}, {hi!r}): expected strict int lo < hi")
    if not isinstance(intervals, (list, tuple)):
        raise ValueError(f"expected intervals sequence, got {type(intervals).__name__}")
    if type(mask) is not int or mask < 0:
        raise ValueError(f"expected non-negative int mask, got {mask!r}")
    if not mask:
        return 0, {}
    n_rules = len(intervals)
    if mask.bit_length() > n_rules:
        raise ValueError(f"mask references rule index >= {n_rules}")
    if work_budget is not None:
        work_budget[0] -= mask.bit_count()
        if work_budget[0] < 0:
            raise BudgetExceeded()
    if n_rules < 65:
        active = 0
        events: dict[int, int] = {}
        remaining = mask
        while remaining:
            bit = remaining & -remaining
            remaining &= remaining - 1
            iv = intervals[bit.bit_length() - 1]
            if type(iv) is not tuple or len(iv) != 2:
                raise ValueError(f"invalid sweep interval: {iv!r}")
            start, end = iv
            if type(start) is not int or type(end) is not int or start >= end:
                raise ValueError(f"invalid half-open sweep interval ({start!r}, {end!r})")
            if start < hi and end > lo:
                if start <= lo:
                    active ^= bit
                if start > lo:
                    events[start] = events.get(start, 0) ^ bit
                if end < hi:
                    events[end] = events.get(end, 0) ^ bit
        return active, events

    active_idx: list[int] = []
    ev_idx: dict[int, list[int]] = {}
    for idx in _iter_set_bits(mask):
        iv = intervals[idx]
        if type(iv) is not tuple or len(iv) != 2:
            raise ValueError(f"invalid sweep interval: {iv!r}")
        start, end = iv
        if type(start) is not int or type(end) is not int or start >= end:
            raise ValueError(f"invalid half-open sweep interval ({start!r}, {end!r})")
        if start < hi and end > lo:
            if start <= lo:
                active_idx.append(idx)
            if start > lo:
                ev_idx.setdefault(start, []).append(idx)
            if end < hi:
                ev_idx.setdefault(end, []).append(idx)
    if work_budget is not None:
        words = sum((max(idxs) >> 6) + 1 for idxs in ev_idx.values())
        if active_idx:
            words += (max(active_idx) >> 6) + 1
        work_budget[0] -= words
        if work_budget[0] < 0:
            raise BudgetExceeded()
    return _bits_to_mask(active_idx, n_rules), {
        coord: _bits_to_mask(idxs, n_rules) for coord, idxs in ev_idx.items()
    }


def _validate_prep_inputs(rules: Any, box: Any) -> None:
    """Validate direct public `prep_policy(rules, box)` calls strictly (bounds, bools, rule IDs)."""
    if not isinstance(rules, (list, tuple)):
        raise ValueError(f"expected family rule sequence, got {type(rules).__name__}")
    if type(box) is not tuple or len(box) != 4:
        raise ValueError(f"expected 4D box tuple, got {box!r}")
    max_limits = (256, 65536, 1 << 128, 1 << 128)
    for dim, span in enumerate(box):
        if type(span) is not tuple or len(span) != 2:
            raise ValueError(f"invalid box span on dim {dim}: {span!r}")
        blo, bhi = span
        if type(blo) is not int or type(bhi) is not int or not 0 <= blo < bhi <= max_limits[dim]:
            raise ValueError(f"invalid half-open box span ({blo!r}, {bhi!r}) on dim {dim}")
    for idx, item in enumerate(rules):
        if type(item) is not tuple or len(item) != 3:
            raise ValueError(f"rule[{idx}]: expected 3-tuple (id, allow, box)")
        rid, allow, rbox = item
        _validate_rule_id(rid, f"rule[{idx}]")
        if type(allow) is not bool:
            raise ValueError(f"rule {rid}: allow must be strict bool, got {type(allow).__name__}")
        if type(rbox) is not tuple or len(rbox) != 4:
            raise ValueError(f"rule {rid}: expected 4D box tuple")
        for dim, span in enumerate(rbox):
            if type(span) is not tuple or len(span) != 2:
                raise ValueError(f"rule {rid}: invalid span on dim {dim}: {span!r}")
            rlo, rhi = span
            if type(rlo) is not int or type(rhi) is not int or not 0 <= rlo < rhi <= max_limits[dim]:
                raise ValueError(f"rule {rid}: invalid half-open span ({rlo!r}, {rhi!r}) on dim {dim}")
        if rbox[1] != (0, 65536) and rbox[0] not in L4_PORT_SPANS:
            raise ValueError(f"rule {rid}: destination ports are only valid for TCP/UDP")


def prep_policy(
    rules: list[FamilyRule],
    box: FullBox4D,
    work_budget: list[int] | None = None,
    _validated: bool = False,
) -> tuple[list[list[Span]], int, list[int]]:
    """Precompute per-axis intervals, the allow bitmask, and suffix-wildcard masks in O(N) time.

    Bit i is set in `wild[dim]` iff rule i completely covers `box[k]` for every axis k >= dim.
    At dim == 4 (past the last axis), every rule vacuously covers the empty suffix.
    """
    if not _validated:
        _validate_prep_inputs(rules, box)
    n_rules = len(rules)
    if work_budget is not None:
        if n_rules:
            work_budget[0] -= n_rules
            if work_budget[0] < 0:
                raise BudgetExceeded()
    intervals = [[rule[2][dim] for rule in rules] for dim in range(4)]
    all_rules_mask = (1 << n_rules) - 1
    wild = [all_rules_mask] * 5
    live_indices = list(range(n_rules))
    for dim in range(3, -1, -1):
        box_lo, box_hi = box[dim]
        dim_iv = intervals[dim]
        next_indices: list[int] = []
        for idx in live_indices:
            rule_lo, rule_hi = dim_iv[idx]
            if rule_lo <= box_lo and rule_hi >= box_hi:
                next_indices.append(idx)
        wild[dim] = _bits_to_mask(next_indices, n_rules)
        live_indices = next_indices
    allow_mask = _bits_to_mask([idx for idx, rule in enumerate(rules) if rule[1]], n_rules)
    return intervals, allow_mask, wild


def diff_family(
    rules_a: list[FamilyRule],
    rules_b: list[FamilyRule],
    def_a: bool,
    def_b: bool,
    af: int,
    max_states: int = 100000,
    _work_budget: list[int] | None = None,
    _prepped_b: tuple[list[list[Span]], int, list[int]] | None = None,
) -> dict[str, Any]:
    """Prove exact equivalence over 2^88 (IPv4) or 2^280 (IPv6) 4-tuples via leaf-free FDD.

    Only internal FDD nodes enter `@lru_cache(maxsize=None)`, so the cache holds strictly at
    most `max_states` entries: leaf evaluations never evict internal states or cause spurious
    BudgetExceeded errors during box collection. Both box collection and per-rule sweep work
    are strictly bounded against `max_states` (or a shared cumulative `_work_budget`) to
    prevent algorithmic DoS.
    """
    state_limit = validate_max_states(max_states)
    af_val = validate_af(af)
    require_strict_bool(def_a, "def_a")
    require_strict_bool(def_b, "def_b")
    validate_family_rules(rules_a, af_val)
    if _prepped_b is None:
        validate_family_rules(rules_b, af_val)
    hi = 1 << (32 if af_val == 4 else 128)
    bounds = (256, 65536, hi, hi)
    unit_vol = [256 * 65536 * hi * hi, 65536 * hi * hi, hi * hi, hi, 1]
    full_box: FullBox4D = ((0, 256), (0, 65536), (0, hi), (0, hi))

    budget = [state_limit]
    work_budget = _work_budget if _work_budget is not None else [state_limit * 256]
    collect_budget = [state_limit]
    leak_boxes: list[FullBox4D] = []
    tight_boxes: list[FullBox4D] = []
    leak_truncated = False
    tight_truncated = False

    iv_a, act_a, wild_a = prep_policy(rules_a, full_box, work_budget, _validated=True)
    iv_b, act_b, wild_b = (
        _prepped_b if _prepped_b is not None else prep_policy(rules_b, full_box, work_budget, _validated=True)
    )

    def is_leaf(dim: int, mask_a: int, mask_b: int) -> bool:
        return mask_a == (mask_a & wild_a[dim]) and mask_b == (mask_b & wild_b[dim])

    @functools.lru_cache(maxsize=min(state_limit * 2, 200000))
    def sweep_side(is_b: bool, dim: int, mask: int) -> tuple[int, dict[int, int]]:
        iv_side = iv_b[dim] if is_b else iv_a[dim]
        return sweep_events(0, bounds[dim], iv_side, mask, work_budget)

    def sweep_dim(dim: int, mask_a: int, mask_b: int) -> Iterator[tuple[int, int, int, int]]:
        cur_a, ev_a = sweep_side(False, dim, mask_a)
        cur_b, ev_b = sweep_side(True, dim, mask_b)
        coords = sorted(ev_a.keys() | ev_b.keys())
        coords.append(bounds[dim])
        work_budget[0] -= len(coords)
        if work_budget[0] < 0:
            raise BudgetExceeded()
        pos = 0
        for nxt in coords:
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
        nonlocal leak_truncated, tight_truncated
        leaked_v, tight_v, _, _ = solve(dim, mask_a, mask_b)
        if leaked_v > 0 and len(leak_boxes) >= MAX_COLLECT_BOXES:
            leak_truncated = True
        if tight_v > 0 and len(tight_boxes) >= MAX_COLLECT_BOXES:
            tight_truncated = True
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
        tick(collect_budget)
        for pos, nxt, next_a, next_b in sweep_dim(dim, mask_a, mask_b):
            collect(dim + 1, next_a, next_b, prefix + ((pos, nxt),))
            if (len(leak_boxes) >= MAX_COLLECT_BOXES or leaked_v == 0) and (
                len(tight_boxes) >= MAX_COLLECT_BOXES or tight_v == 0
            ):
                if (leaked_v > 0 and not leak_truncated) or (tight_v > 0 and not tight_truncated):
                    continue
                break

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
        "leak_truncated": leak_truncated,
        "tight_truncated": tight_truncated,
        "states": state_limit - budget[0],
    }


def shadow_family(rules: list[FamilyRule], af: int, max_states: int = 100000) -> list[dict[str, Any]]:
    """Detect single and cooperatively shadowed dead rules within one IP family.

    Uses an O(N log N + K) minimum-overlap-axis sweep-line over unique 4D boxes (where K is
    the 1D projection overlap count on the most selective axis, strictly bounded by
    `max_states`) to avoid quadratic scans on disjoint or duplicate rules, then restricts the
    4D FDD to each rule's exact box to compute its exact covering subset.
    """
    state_limit = validate_max_states(max_states)
    af_val = validate_af(af)
    validate_family_rules(rules, af_val)
    if not rules:
        return []
    if len(rules) > state_limit:
        raise BudgetExceeded()

    intervals = [[rule[2][dim] for rule in rules] for dim in range(4)]
    budget = [state_limit]
    work_budget = [state_limit * 256]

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
    prev_lists: dict[int, list[int]] = {}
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
                    prev_lists.setdefault(idx, []).append(other)
                else:
                    prev_lists.setdefault(other, []).append(idx)
        active_reps.add(idx)

    def _prove_cover(rbox: FullBox4D, prior_indices: list[int]) -> tuple[bool, list[int]]:
        prior_sorted = sorted(prior_indices)
        m_loc = len(prior_sorted)
        work_budget[0] -= m_loc
        if work_budget[0] < 0:
            raise BudgetExceeded()
        loc_iv = [[intervals[dim][gidx] for gidx in prior_sorted] for dim in range(4)]
        full_loc_mask = (1 << m_loc) - 1
        cover_wild = [full_loc_mask] * 5
        for dim in range(3, -1, -1):
            r_lo, r_hi = rbox[dim]
            d_iv = loc_iv[dim]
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
            cur, events = sweep_events(rbox[dim][0], rbox[dim][1], loc_iv[dim], mask, work_budget)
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

        ok, used_loc = cover(0, prune(full_loc_mask, cover_wild[0]))
        if not ok:
            return False, []
        return True, [prior_sorted[lidx] for lidx in _iter_set_bits(used_loc)]

    dead: list[dict[str, Any]] = []
    rep_dead_used: dict[int, list[int]] = {}
    dup_cached_used: dict[int, list[int]] = {}

    for idx, (rid, allow, rbox) in enumerate(rules):
        tick(budget)
        base_idx = dup_of.get(idx)
        if base_idx is not None:
            if base_idx in rep_dead_used:
                is_covered, covering_indices = True, rep_dead_used[base_idx]
            elif base_idx in dup_cached_used:
                is_covered, covering_indices = True, dup_cached_used[base_idx]
            else:
                dup_prior = [*prev_lists.get(base_idx, ()), base_idx]
                is_covered, covering_indices = _prove_cover(rbox, dup_prior)
                dup_cached_used[base_idx] = covering_indices
        else:
            prior_indices = prev_lists.get(idx)
            if not prior_indices:
                continue
            is_covered, covering_indices = _prove_cover(rbox, prior_indices)
            if is_covered:
                rep_dead_used[idx] = covering_indices

        if is_covered:
            work_budget[0] -= len(covering_indices)
            if work_budget[0] < 0:
                raise BudgetExceeded()
            covering_rules = [rules[cidx] for cidx in covering_indices]
            dead.append({
                "af": af_val,
                "rule": rid,
                "rule_index": idx,
                "action": "ALLOW" if allow else "DENY",
                "cooperative": len(covering_rules) > 1,
                "shadowed_by": [rule[0] for rule in covering_rules],
                "shadowed_by_indices": list(covering_indices),
                "contradictory": any(rule[1] != allow for rule in covering_rules),
            })
    return dead
