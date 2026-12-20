#!/usr/bin/env python3
# ==============================================================================
# wallproof - Exact IPv4/IPv6 firewall equivalence, shadowing & invariant prover.
#
# Standard library only (0 external dependencies). Core architecture:
#   1. Parsers  : Cisco IOS Extended ACLs (contiguous inverted wildcards), AWS
#                 Network ACL JSON, AWS Security Group JSON, and compact .acl.
#                 Unsupported stateful, dynamic, or ICMP-type clauses fail
#                 loudly with ValueError instead of silently misparsing.
#   2. 4D FDD   : Exact memoized Firewall Decision Diagram over half-open 4D
#                 boxes (proto [0,256), port [0,65536), src_ip, dst_ip) using
#                 1D sweep-lines and arbitrary-precision Python int bitmasks.
#   3. Analyses : diff (equivalence + witness), shadow (cooperative dead rules),
#                 verify (Zelkova-style security invariants), and 2D SVG Leak Map.
# ==============================================================================
import argparse, functools, html, ipaddress, json, pathlib, sys

# Canonical protocol spans [lo, hi), reverse names, Cisco port aliases, and
# stateful/L3-option Cisco keywords that must fail closed with ValueError.
PROTOS = {"any": (0, 256), "ip": (0, 256), "ipv6": (0, 256), "all": (0, 256), "-1": (0, 256),
          "icmp": (1, 2), "tcp": (6, 7), "udp": (17, 18), "gre": (47, 48), "esp": (50, 51), "icmpv6": (58, 59)}
PNAME = {v[0]: k for k, v in PROTOS.items() if v[1] == v[0] + 1}
PORTS = {"ssh": 22, "smtp": 25, "domain": 53, "dns": 53, "http": 80, "www": 80, "https": 443}
UNSUP = {"established", "reflect", "time-range", "neq", "dscp", "tos", "fragments"}
IP = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}


# Raised when the FDD state budget (--max-states) is exhausted (CLI exit 3).
class BudgetExceeded(Exception): ...


def tick(budget):
    budget[0] -= 1
    if budget[0] < 0:
        raise BudgetExceeded()


# ==============================================================================
# 1. PARSERS (Cisco IOS, AWS NACL/SG JSON, compact .acl)
#    Every rule normalizes to: (rid, allow: bool, af: 0|4|6, (pr, pt, src, dst))
# ==============================================================================

def net_range(cidr):
    # Require explicit string CIDR/IP (rejects integer IPs in malformed JSON).
    n = ipaddress.ip_network(cidr if isinstance(cidr, str) else "", strict=False)
    return (int(n.network_address), int(n.broadcast_address) + 1), n.version


def port_span(a, b):
    if not 0 <= a <= b <= 65535:
        raise ValueError(f"invalid port range: {a}-{b}")
    return (a, b + 1)


def parse_proto(tok):
    if (t := str(tok).lower()) in PROTOS or (t.isdigit() and int(t) < 256):
        return PROTOS[t] if t in PROTOS else (int(t), int(t) + 1)
    raise ValueError(f"invalid protocol: {tok}")


def parse_port(toks):
    # Supports: empty/any (case-insensitive), single port, a-b, and Cisco eq/gt/lt/range.
    if not toks or [t.lower() for t in toks] == ["any"]:
        return (0, 65536)
    pv = lambda s: PORTS[s.lower()] if s.lower() in PORTS else int(s)
    op, r = toks[0].lower(), toks[1:]
    a, b = (((pv(x) for x in op.split("-", 1)) if "-" in op else (pv(op),) * 2) if not r else
            {"eq": (v, v), "gt": (v + 1, 65535), "lt": (0, v - 1)}[op]
            if len(r) == 1 and op in {"eq", "gt", "lt"} and 0 <= (v := pv(r[0])) <= 65535 else
            (pv(r[0]), pv(r[1])) if len(r) == 2 and op == "range" else (-1, -2))
    return port_span(a, b)


def parse_addr(toks, i, is_src=False, cisco=True):
    # Supports any/any4/any6, CIDR, Cisco "host <ip>", bare IPv4/IPv6, and
    # contiguous Cisco inverted wildcards (wc & (wc + 1) == 0, enabled only on
    # Cisco permit/deny rules so compact allow/drop host pairs with "any" port
    # stay unambiguous). For source IPs, consumes a wildcard only if an address follows.
    t = toks[i].lower() if i < len(toks) else ""
    if t in {"any", "any4", "any6"} or "/" in t:
        return (*net_range(t), i + 1) if "/" in t else (None, {"any": 0, "any4": 4, "any6": 6}[t], i + 1)
    ip, nxt = ipaddress.ip_address(toks[i + 1] if t == "host" and i + 1 < len(toks) else t), i + 1 + (t == "host")
    a2 = toks[nxt + 1].lower() if nxt + 1 < len(toks) else ""
    if (cisco and t != "host" and ip.version == 4 and nxt < len(toks) and (w := toks[nxt]).count(".") == 3
            and "/" not in w and (not is_src or a2 in {"any", "any4", "any6", "host"} or any(c in a2 for c in "./:"))):
        if (wc := int(ipaddress.IPv4Address(w))) & (wc + 1):
            raise ValueError(f"non-contiguous Cisco wildcard: {w}")
        return (int(ip) & ~wc, (int(ip) & ~wc) + wc + 1), 4, nxt + 1
    return (int(ip), int(ip) + 1), ip.version, nxt


def make_rule(rid, allow, proto, port, src, saf, dst, daf, paf=0):
    # Enforce strict IPv4/IPv6 isolation and forbid L4 ports/type-codes on ICMP/ICMPv6.
    if len(afs := {saf, daf, paf} - {0}) > 1 or (proto in {(1, 2), (58, 59)} and port != (0, 65536)):
        raise ValueError(f"incompatible family or ICMP port in rule {rid}")
    return (rid, allow, next(iter(afs), 0), (proto, port, src, dst))


def parse_aws_json(d, egress=False):
    # Accepts single-object AWS CLI wrappers (NetworkAcls/SecurityGroups) or
    # bare objects. Rejects multi-object wrappers, duplicate NACL RuleNumbers,
    # specific ICMP type/code filters, and dynamic SG/PrefixList references.
    try:
        if isinstance(d, dict) and (k := next((x for x in ("NetworkAcls", "SecurityGroups") if x in d), None)):
            d = d[k][0] if isinstance(d[k], list) and len(d[k]) == 1 else None
        eg, side = bool(egress), lambda c: (None, 0, *net_range(c)) if egress else (*net_range(c), None, 0)
        if isinstance(d, dict) and isinstance(d.get("Entries"), list):
            rs = sorted((e for e in d["Entries"] if bool(e.get("Egress")) == eg), key=lambda e: int(e["RuleNumber"]))
            if len({int(e["RuleNumber"]) for e in rs}) < len(rs) or any(e["RuleAction"].lower() not in {"allow", "deny"}
                    or ((ic := e.get("IcmpTypeCode")) and (int(ic["Type"]) >= 0 or int(ic["Code"]) >= 0)) for e in rs):
                raise ValueError("invalid, duplicate, or unsupported AWS NACL entry")
            return [make_rule(f"NACL#{int(e['RuleNumber'])}", e["RuleAction"].lower() == "allow",
                    parse_proto(e["Protocol"]), port_span(int(r["From"]), int(r["To"])) if (r := e.get("PortRange"))
                    else (0, 65536), *side(e.get("CidrBlock") or e.get("Ipv6CidrBlock"))) for e in rs]
        if isinstance(d, dict) and isinstance(d.get(sg := "IpPermissionsEgress" if eg else "IpPermissions"), list):
            if any(p.get("UserIdGroupPairs") or p.get("PrefixListIds") for p in d[sg]):
                raise ValueError("unsupported dynamic AWS SG reference")
            pt = lambda a, b: (0, 65536) if a == b and a in {None, -1} else port_span(int(a), int(b))
            return [make_rule(f"SG#{i}.{j}", True, parse_proto(p.get("IpProtocol", "-1")), pt(p.get("FromPort"),
                    p.get("ToPort")), *side(r.get("CidrIp") or r.get("CidrIpv6"))) for i, p in enumerate(d[sg], 1)
                    for j, r in enumerate(p.get("IpRanges", []) + p.get("Ipv6Ranges", []), 1)]
    except (KeyError, TypeError, AttributeError, OverflowError) as e:
        raise ValueError(f"malformed AWS JSON: {e}") from None
    raise ValueError("unrecognized JSON firewall format")


def parse_policy(text, egress=False):
    # Strip UTF-8 BOM and auto-dispatch AWS JSON vs Cisco IOS / compact .acl.
    if (text := text.lstrip("\ufeff")).lstrip()[:1] in "{[":
        return parse_aws_json(json.loads(text), egress=egress)
    rules = []
    for ln, raw in enumerate(text.splitlines(), 1):
        toks, low = (t := raw.split("#", 1)[0].split("!", 1)[0].split()), [x.lower() for x in t]
        if not toks or (low[0] in {"ip", "ipv6"} and "access-list" in low[:3]):
            continue
        rid, pos = (f"#{toks[0]}", 1) if low[0].isdigit() else (f"#{ln}", 0)
        pos = (3 if len(toks) > 3 and low[2] == "extended" else 2) if low[0] == "access-list" and len(toks) > 2 else pos
        if pos < len(toks) and low[pos] == "remark":
            continue
        toks, low = (toks[:-1], low[:-1]) if low[-1] in {"log", "log-input"} else (toks, low)
        if pos + 3 >= len(toks) or (UNSUP & set(low[pos:])) or low[pos] not in {"allow", "permit", "deny", "drop"}:
            raise ValueError(f"line {ln}: unsupported or invalid rule")
        src, saf, nxt = parse_addr(toks, pos + 2, True, low[pos] in {"permit", "deny"})
        dst, daf, nxt = parse_addr(toks, nxt, False, low[pos] in {"permit", "deny"})
        rules.append(make_rule(rid, low[pos] in {"allow", "permit"}, parse_proto(toks[pos + 1]),
            parse_port(toks[nxt:]), src, saf, dst, daf, {"ip": 4, "ipv6": 6}.get(low[pos + 1], 0)))
    return rules


# ==============================================================================
# 2. EXACT 4D MEMOIZED FIREWALL DECISION DIAGRAM (FDD) ENGINE
#    Bit i of a Python int mask encodes rule i (0 = highest priority).
#    Axes: d=0 proto [0,256), d=1 port [0,65536), d=2 src_ip, d=3 dst_ip.
# ==============================================================================

def family_rules(rules, af):
    hi = 1 << (32 if af == 4 else 128)
    return [(r, a, (p, pt, s or (0, hi), d or (0, hi))) for r, a, f, (p, pt, s, d) in rules if f in {0, af}]


def prune(mask, wild):
    # Priority-pruning invariant: if rule k is active in mask AND covers 100% of
    # all remaining axes (bit k set in wild), no lower-priority rule > k can win.
    # (wm & -wm) isolates that highest-priority wildcard; ((wm & -wm) << 1) - 1
    # masks out every strictly lower-priority bit in O(1) arbitrary-precision ops.
    wm = mask & wild
    return mask & (((wm & -wm) << 1) - 1) if wm else mask


def sweep_events(lo, hi, ivs, mask):
    # 1D interval sweep over [lo, hi): returns active bitmask at lo and interior
    # XOR toggle events {coord: mask} for lo < coord < hi.
    cur, ev = 0, {}
    while mask:
        bit, mask = mask & -mask, mask & (mask - 1)
        a, b = ivs[bit.bit_length() - 1]
        if a < hi and b > lo:
            cur ^= bit if a <= lo else 0
            for p in ((a,) if a > lo else ()) + ((b,) if b < hi else ()):
                ev[p] = ev.get(p, 0) ^ bit
    return cur, ev


def prep_policy(rules, box):
    # Suffix-wildcard masks wild[d]: bit i set iff rule i covers box[k] for all k >= d.
    ivs, wild = [[r[2][d] for r in rules] for d in range(4)], [(1 << len(rules)) - 1] * 5
    for d in range(3, -1, -1):
        wild[d] = sum((1 << i) for i, r in enumerate(rules) if (wild[d + 1] & (1 << i))
                      and r[2][d][0] <= box[d][0] and r[2][d][1] >= box[d][1])
    return ivs, sum((1 << i) for i, r in enumerate(rules) if r[1]), wild


def diff_family(ra_list, rb_list, def_a, def_b, af, max_states=100000):
    # Exact equivalence over 2^88 (IPv4) or 2^280 (IPv6) 4-tuples. Only internal
    # nodes enter the unbounded memo (strictly <= max_states entries), so leaf
    # traffic never evicts internal states or causes spurious BudgetExceeded.
    hi = 1 << (32 if af == 4 else 128)
    dom, vol = (256, 65536, hi, hi), [256 * 65536 * hi * hi, 65536 * hi * hi, hi * hi, hi, 1]
    full, budget, bl, bt = tuple((0, x) for x in dom), [max_states], [], []
    (iv_a, act_a, wa), (iv_b, act_b, wb) = prep_policy(ra_list, full), prep_policy(rb_list, full)
    done = lambda d, ma, mb: ma == (ma & wa[d]) and mb == (mb & wb[d])

    def steps(d, ma, mb):
        (ca, eva), (cb, evb), x = sweep_events(0, dom[d], iv_a[d], ma), sweep_events(0, dom[d], iv_b[d], mb), 0
        for nxt in sorted(eva.keys() | evb.keys()) + [dom[d]]:
            yield x, nxt, prune(ca, wa[d + 1]), prune(cb, wb[d + 1])
            ca, cb, x = ca ^ eva.get(nxt, 0), cb ^ evb.get(nxt, 0), nxt

    @functools.lru_cache(maxsize=None)
    def solve_node(d, ma, mb):
        tick(budget)
        tl, tt, wl, wt = 0, 0, None, None
        for x, nxt, na, nb in steps(d, ma, mb):
            lv, tv, lw, tw = solve(d + 1, na, nb)
            w, c = nxt - x, (6 if d == 0 and x <= 6 < nxt else x)
            tl, tt = tl + w * lv, tt + w * tv
            wl, wt = ((c,) + lw if lw and not wl else wl), ((c,) + tw if tw and not wt else wt)
        return (tl, tt, wl, wt)

    def solve(d, ma, mb):
        if not done(d, ma, mb):
            return solve_node(d, ma, mb)
        da, db = (bool(act_a & ma) if ma else def_a), (bool(act_b & mb) if mb else def_b)
        t = tuple(6 if k == 0 else 0 for k in range(d, 4)) + (ma.bit_length() - 1, mb.bit_length() - 1)
        return (0, 0, None, None) if da == db else ((vol[d], 0, t, None) if db else (0, vol[d], None, t))

    def collect(d, ma, mb, box):
        # Separate 128-box caps (bl/bt) ensure tightened regions never starve leaks.
        if ((s := solve(d, ma, mb))[0] and len(bl) < 128) or (s[1] and len(bt) < 128):
            if done(d, ma, mb):
                (bl if (bool(act_b & mb) if mb else def_b) else bt).append(box + full[d:])
            else:
                for x, nxt, na, nb in steps(d, ma, mb):
                    collect(d + 1, na, nb, box + ((x, nxt),))

    lv, tv, lw, tw = solve(0, *(r0 := (prune((1 << len(ra_list)) - 1, wa[0]), prune((1 << len(rb_list)) - 1, wb[0]))))
    collect(0, *r0, ())
    return {"af": af, "leaked": lv, "tightened": tv, "leak_witness": lw, "tight_witness": tw,
            "boxes": [("leak", b) for b in bl] + [("tight", b) for b in bt], "states": max_states - budget[0]}


def shadow_family(rules, af, max_states=100000):
    # Exact cooperative shadowing: restricts the 4D FDD to rule idx's box and
    # returns the exact set of earlier winning rules jointly covering 100% of it.
    ivs, budget, out = [[r[2][d] for r in rules] for d in range(4)], [max_states], []
    for idx, (rid, allow, rbox) in enumerate(rules):
        if prev := sum((1 << i) for i in range(idx)
                       if all(rules[i][2][d][0] < rbox[d][1] and rules[i][2][d][1] > rbox[d][0] for d in range(4))):
            cw = prep_policy(rules[:idx], rbox)[2]

            @functools.lru_cache(maxsize=None)
            def cover_node(d, m):
                tick(budget)
                cur, ev, used = *sweep_events(rbox[d][0], rbox[d][1], ivs[d], m), 0
                for nxt in sorted(ev) + [rbox[d][1]]:
                    ok, u = cover(d + 1, prune(cur, cw[d + 1]))
                    if not ok:
                        return (False, 0)
                    used, cur = used | u, cur ^ ev.get(nxt, 0)
                return (True, used)

            cover = lambda d, m: (m != 0, m) if m == (m & cw[d]) else cover_node(d, m)
            if (res := cover(0, prune(prev, cw[0])))[0]:
                by = [rules[i] for i in range(idx) if res[1] & (1 << i)]
                out.append({"af": af, "rule": rid, "action": "ALLOW" if allow else "DENY", "cooperative": len(by) > 1,
                            "shadowed_by": [r[0] for r in by], "contradictory": any(r[1] != allow for r in by)})
    return out


# ==============================================================================
# 3. REPORTING, INVARIANT PROVER, 2D SVG LEAK MAP & CLI
# ==============================================================================

def fmt_witness(w, af, ra, rb, da, db):
    t = lambda rs, i, df: f"{'ALLOW' if (rs[i][1] if i >= 0 else df) else 'DENY'} {rs[i][0] if i >= 0 else '(def)'}"
    return None if w is None else {
        "packet": f"{IP[af](w[2])} -> {f'[{IP[6](w[3])}]' if af == 6 else IP[4](w[3])}:{w[1]}/{PNAME.get(w[0], w[0])}",
        "old": t(ra, w[4], da), "new": t(rb, w[5], db)}


def ip_cidrs(af, rng):
    return list(ipaddress.summarize_address_range(IP[af](rng[0]), IP[af](rng[1] - 1)))


def render_svg(rep, path, shadows=()):
    # Zero-dependency 2D matrix SVG (Source CIDR x Port/Proto) + proof footer.
    # Prioritizes LEAK over TIGHT across dual-stack families and compacts counts.
    rn = lambda a, b, h, m={}: "any" if (a, b) == (0, h) else m.get(a, f"{a}") if b == a + 1 else f"{a}-{b - 1}"
    fc = lambda n: f"2^{n.bit_length() - 1}" if n > 10**12 and not n & (n - 1) else f"{n:.2e}" if n > 10**12 else n
    fams, g = rep["families"], {}
    pts = [(k, str(c), f"{rn(*b[1], 65536)}/{rn(*b[0], 256, PNAME)}")
           for f in fams for k, b in f["boxes"] for c in ip_cidrs(f["af"], b[2])[:2]]
    cs, cols = list(dict.fromkeys(c for _, c, _ in pts))[:8], list(dict.fromkeys(p for _, _, p in pts))[:6]
    for k, c, p in pts:
        g[(c, p)] = k if g.get((c, p), k) == k else "both"
    cw, cy, ch = 604 // max(1, len(cols)), (112 + len(cs) * 36 if cs else 132), 100 if shadows else 74
    h, mid = cy + ch + 22, 'text-anchor="middle" font-weight="bold"'
    pill = "#22c55e" if rep["verdict"] == "EQUIVALENT" else "#ef4444"
    rc = lambda x, y, w, ht, f, r=5: f'<rect x="{x}" y="{y}" width="{w}" height="{ht}" rx="{r}" fill="{f}"/>'
    tx = lambda x, y, s, f="#e2e8f0", ex="": f'<text x="{x}" y="{y}" fill="{f}" {ex}>{html.escape(s[:100])}</text>'
    st = {"leak": ("#ef4444", "LEAK"), "tight": ("#22c55e", "TIGHT"), "both": ("#f59e0b", "MIXED")}
    w = next((x for k in ("leak_info", "tight_info") for f in fams if (x := f[k])), None)
    cl = ", ".join(([c for f in fams for c in f["leaked_cidrs"]] or [c for f in fams for c in f["tight_cidrs"]])[:4])
    lk, tg = sum(f["leaked"] for f in fams), sum(f["tightened"] for f in fams)
    cell = lambda x, y, v: (rc(x, y, cw - 8, 28, st.get(v, ("#1e293b",))[0])
        + tx(x + (cw - 8) // 2, y + 18, st.get(v, ("", "OK"))[1], "#0f172a" if v else "#64748b", mid))
    grid = ([rc(24, 78, 812, 40, "#14532d", 6), tx(430, 103, "PROVEN EQUIVALENT — 0 divergences", "#bbf7d0", mid)]
        if not cs else [tx(24, 92, "Source CIDR", "#94a3b8", 'font-weight="bold"')]
        + [tx(240 + j * cw + (cw - 8) // 2, 92, p[:13], "#94a3b8", mid) for j, p in enumerate(cols)]
        + [el for i, c in enumerate(cs) for el in [tx(24, 123 + i * 36, c[:27])]
           + [cell(240 + j * cw, 104 + i * 36, g.get((c, p))) for j, p in enumerate(cols)]])
    pathlib.Path(path).write_text("\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{h}" viewBox="0 0 860 {h}">',
        rc(0, 0, 860, h, "#0f172a", 12), '<g font-family="Consolas,Menlo,monospace" font-size="12">',
        tx(24, 34, "wallproof — Exact 4D Firewall Equivalence Map", "#f8fafc", 'font-size="18" font-weight="bold"'),
        tx(24, 56, "2D Matrix: Source CIDR x Port/Proto | LEAK = DENY->ALLOW | TIGHT = ALLOW->DENY", "#94a3b8"),
        rc(668, 14, 168, 30, pill, 6), tx(752, 34, rep["verdict"], "#0f172a", mid),
        *grid, rc(24, cy, 812, ch, "#1e293b", 8), rc(24, cy, 5, ch, pill, 2),
        tx(42, cy + 26, f"WITNESS : {w['packet']} ({w['old']} vs {w['new']})" if w else "WITNESS : None", "#f8fafc"),
        tx(42, cy + 52, f"SUMMARY : {fc(lk)} leaked | {fc(tg)} tightened | CIDRs: {cl or 'none'}", "#94a3b8"),
        *[tx(42, cy + 78, f"SHADOWED: {s['rule']} <- {', '.join(s['shadowed_by'])}"
          + (f" (+{len(shadows) - 1})" if len(shadows) > 1 else ""), "#fbbf24") for s in shadows[:1]],
        "</g></svg>"]), "utf-8")


def run_diff(ra, rb, def_a=False, def_b=False, max_states=100000):
    # Evaluate IPv6 whenever any rule is IPv6 (af=6) or dual-stack (af=0),
    # preserving transitivity across mixed af=0 / af=4 / af=6 policies.
    col = lambda bs, af, k: [str(n) for n in ipaddress.collapse_addresses(
        [n for kd, b in bs if kd == k for n in ip_cidrs(af, b[2])])]
    fams = [{**{k: r[k] for k in ("af", "leaked", "tightened", "states", "boxes")},
             "leak_info": fmt_witness(r["leak_witness"], af, fa, fb, def_a, def_b),
             "tight_info": fmt_witness(r["tight_witness"], af, fa, fb, def_a, def_b),
             "leaked_cidrs": col(r["boxes"], af, "leak"), "tight_cidrs": col(r["boxes"], af, "tight")}
            for af in ([4, 6] if any(r[2] != 4 for r in ra + rb) else [4])
            for fa, fb in ((family_rules(ra, af), family_rules(rb, af)),)
            for r in (diff_family(fa, fb, def_a, def_b, af, max_states),)]
    return {"verdict": "EQUIVALENT" if all(f["leaked"] == f["tightened"] == 0 for f in fams) else "NOT_EQUIVALENT",
            "families": fams}


def run_shadow(rules, max_states=100000):
    # Tag rules by list index so duplicate IDs never collide; an af=0 rule is
    # truly DEAD only if shadowed in BOTH IPv4 and IPv6.
    afs = [4, 6] if any(r[2] != 4 for r in rules) else [4]
    tag = [(f"{i}\0{r[0]}", *r[1:]) for i, r in enumerate(rules)]
    by = {a: {s["rule"]: s for s in shadow_family(family_rules(tag, a), a, max_states)} for a in afs}
    return [{"af": f, "rule": rid, "action": hs[0]["action"], "cooperative": len(tc) > 1,
             "shadowed_by": [x.split("\0", 1)[1] for x in tc], "contradictory": any(h["contradictory"] for h in hs)}
            for i, (rid, _, f, _) in enumerate(rules) for k, need in ((f"{i}\0{rid}", [f] if f else afs),)
            if all(k in by[a] for a in need) for hs in ([by[a][k] for a in need],)
            for tc in (list(dict.fromkeys(x for h in hs for x in h["shadowed_by"])),)]


def run_verify(rules, specs, def_allow=False, max_states=100000):
    # Zelkova-style security invariant proof via exact reduction to diff([Q]+P, P).
    out = [{"spec": rid, "expect": "ALLOW" if want else "DENY", "passed": not (v := sum(f[k] for f in fs)),
            "violations": v, "witness": next((f[ik] for f in fs if f[ik]), None)}
           for rid, want, af_q, box in specs
           for fs in (run_diff([(rid, want, af_q, box)] + rules, rules, def_allow, def_allow, max_states)["families"],)
           for k, ik in ((("tightened", "tight_info") if want else ("leaked", "leak_info")),)]
    return {"verdict": "PASS" if all(x["passed"] for x in out) else "FAIL", "results": out}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="wallproof")
    for f, k in [("cmd", dict(choices=["diff", "shadow", "verify", "demo"])), ("files", dict(nargs="*")), ("--svg", {}),
                 ("--default", dict(choices=["deny", "allow"], default="deny")), ("--json", dict(action="store_true")),
                 ("--egress", dict(action="store_true")), ("--max-states", dict(type=int, default=100000))]:
        ap.add_argument(f, **k)
    ns = ap.parse_args(argv)
    if len(ns.files) != {"demo": 0, "shadow": 1}.get(ns.cmd, 2) or (ns.svg and ns.cmd in {"shadow", "verify"}):
        ap.error(f"invalid arguments for {ns.cmd}")
    da, ms = ns.default == "allow", ns.max_states
    d = (r := pathlib.Path(__file__).resolve().parent) / ("fixtures" if (r / "fixtures").is_dir() else "../runs")
    fs = [str(d / f) for f in ("demo_cisco_old.txt", "demo_cisco_new.txt")] if ns.cmd == "demo" else ns.files
    rd = lambda p: parse_policy(pathlib.Path(p).read_text("utf-8"), ns.egress)
    sh_l = lambda rs: [f"  DEAD {s['rule']} ({s['action']}) <- {s['shadowed_by']}" for s in rs]
    try:
        if ns.cmd == "shadow":
            txt, rc = ("\n".join(sh_l(obj := run_shadow(rd(fs[0]), ms))) or "0 shadowed"), int(bool(obj))
        elif ns.cmd == "verify":
            txt, rc = "\n".join([f"Verdict: {(obj := run_verify(rd(fs[0]), rd(fs[1]), da, ms))['verdict']}"] + [
                f"  {'PASS' if x['passed'] else 'FAIL'} {x['spec']} ({x['expect']})"
                + (f" -> {x['witness']['packet']} ({x['witness']['new']})" if x["witness"] else "")
                for x in obj["results"]]), int(obj["verdict"] != "PASS")
        else:
            rep, sh = run_diff(ra := rd(fs[0]), rd(fs[1]), da, da, ms), (run_shadow(ra, ms) if ns.cmd == "demo" else [])
            if ns.svg:
                render_svg(rep, ns.svg, sh)
            wln = lambda k, i: f"\n    {k}: {i['packet']} ({i['old']} vs {i['new']})" if i else ""
            obj = {**rep, "shadowed": sh,
                   "families": [{k: v for k, v in f.items() if k != "boxes"} for f in rep["families"]]}
            txt, rc = "\n".join([f"Verdict: {rep['verdict']}"] + [
                f"  IPv{f['af']}: leaked={f['leaked']} tightened={f['tightened']} states={f['states']}"
                + wln("LEAK ", f["leak_info"]) + wln("TIGHT", f["tight_info"])
                + (f"\n    CIDRs: {', '.join(f['leaked_cidrs'][:6])}" if f["leaked_cidrs"] else "")
                for f in rep["families"]] + sh_l(sh)), int(rep["verdict"] != "EQUIVALENT")
        print(json.dumps(obj, indent=2) if ns.json else txt)
        return rc
    except BudgetExceeded:
        print("INCONCLUSIVE: state budget exceeded; raise --max-states", file=sys.stderr)
        return 3
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
