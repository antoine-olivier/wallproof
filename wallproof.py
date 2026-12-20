#!/usr/bin/env python3
"""wallproof: Exact IPv4/IPv6 firewall equivalence, shadowing, and invariant prover.

Standard library only (0 external dependencies). Architecture:
  1. Parsers   : Cisco IOS Extended ACLs (contiguous inverted wildcards), AWS
                 Network ACL JSON, AWS Security Group JSON, and compact .acl.
                 Unsupported stateful, dynamic, or ICMP-type clauses fail
                 loudly with ValueError instead of silently misparsing.
  2. 4D FDD    : Exact memoized Firewall Decision Diagram over half-open 4D
                 boxes (proto [0,256), port [0,65536), src_ip, dst_ip) using
                 1D sweep-lines and arbitrary-precision Python int bitmasks.
  3. Analyses  : diff (equivalence + witness), shadow (cooperative dead rules),
                 verify (Zelkova-style security invariants), and 2D SVG map.
"""
import argparse, functools, html, ipaddress, json, pathlib, sys

PROTOS = {"any": (0, 256), "ip": (0, 256), "ipv6": (0, 256), "all": (0, 256), "-1": (0, 256),
          "icmp": (1, 2), "tcp": (6, 7), "udp": (17, 18), "gre": (47, 48), "esp": (50, 51), "icmpv6": (58, 59)}
PNAME = {span[0]: name for name, span in PROTOS.items() if span[1] == span[0] + 1}
PORTS = {"ssh": 22, "smtp": 25, "domain": 53, "dns": 53, "http": 80, "www": 80, "https": 443}
UNSUP = {"established", "reflect", "time-range", "neq", "dscp", "tos", "fragments"}
IP = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}


class BudgetExceeded(Exception):
    """Raised when the FDD state budget (--max-states) is exhausted (CLI exit 3)."""


def tick(budget):
    """Consume one internal FDD state or raise BudgetExceeded."""
    budget[0] -= 1
    if budget[0] < 0:
        raise BudgetExceeded()


# ==============================================================================
# 1. PARSERS (Cisco IOS, AWS NACL/SG JSON, compact .acl)
#    Normalized rule tuple: (rid, allow: bool, af: 0|4|6, (proto, port, src, dst))
# ==============================================================================

def net_range(cidr):
    """Parse a string CIDR or IP into a half-open integer span and IP family."""
    net = ipaddress.ip_network(cidr if isinstance(cidr, str) else "", strict=False)
    return (int(net.network_address), int(net.broadcast_address) + 1), net.version


def port_span(lo, hi):
    """Validate an inclusive port range [lo, hi] and return half-open (lo, hi + 1)."""
    if not 0 <= lo <= hi <= 65535:
        raise ValueError(f"invalid port range: {lo}-{hi}")
    return (lo, hi + 1)


def parse_proto(token):
    """Parse a protocol name or numeric ID (0..255) into a half-open span."""
    if (key := str(token).lower()) in PROTOS or (key.isdigit() and int(key) < 256):
        return PROTOS[key] if key in PROTOS else (int(key), int(key) + 1)
    raise ValueError(f"invalid protocol: {token}")


def parse_port(tokens):
    """Parse empty/any, single port, a-b, or Cisco eq/gt/lt/range port clauses."""
    if not tokens or [tok.lower() for tok in tokens] == ["any"]:
        return (0, 65536)

    def pnum(tok):
        return PORTS[tok.lower()] if tok.lower() in PORTS else int(tok)

    op, rest = tokens[0].lower(), tokens[1:]
    lo, hi = (((pnum(p) for p in op.split("-", 1)) if "-" in op else (pnum(op),) * 2) if not rest else
              {"eq": (v, v), "gt": (v + 1, 65535), "lt": (0, v - 1)}[op]
              if len(rest) == 1 and op in {"eq", "gt", "lt"} and 0 <= (v := pnum(rest[0])) <= 65535 else
              (pnum(rest[0]), pnum(rest[1])) if len(rest) == 2 and op == "range" else (-1, -2))
    return port_span(lo, hi)


def parse_addr(toks, i, is_src=False, cisco=True):
    """Parse any/any4/any6, CIDR, Cisco host, bare IP, or contiguous Cisco wildcard."""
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
    """Build a canonical rule after checking IPv4/IPv6 isolation and ICMP port rules."""
    if len(fams := {saf, daf, paf} - {0}) > 1 or (proto in {(1, 2), (58, 59)} and port != (0, 65536)):
        raise ValueError(f"incompatible family or ICMP port in rule {rid}")
    return (rid, allow, next(iter(fams), 0), (proto, port, src, dst))


def parse_aws_json(d, egress=False):
    """Parse single-object AWS Network ACL or Security Group JSON; fail closed on dynamic refs."""
    def side(cidr):
        return (None, 0, *net_range(cidr)) if egress else (*net_range(cidr), None, 0)

    try:
        if isinstance(d, dict) and (wrap := next((k for k in ("NetworkAcls", "SecurityGroups") if k in d), None)):
            d = d[wrap][0] if isinstance(d[wrap], list) and len(d[wrap]) == 1 else None
        if isinstance(d, dict) and isinstance(es := d.get("Entries"), list):
            rs = sorted((e for e in es if bool(e.get("Egress")) == bool(egress)), key=lambda e: int(e["RuleNumber"]))
            if len({int(e["RuleNumber"]) for e in rs}) < len(rs) or any(e["RuleAction"].lower() not in {"allow", "deny"}
                    or ((ic := e.get("IcmpTypeCode")) and (int(ic["Type"]) >= 0 or int(ic["Code"]) >= 0)) for e in rs):
                raise ValueError("invalid, duplicate, or unsupported AWS NACL entry")
            return [make_rule(f"NACL#{int(e['RuleNumber'])}", e["RuleAction"].lower() == "allow",
                    parse_proto(e["Protocol"]), port_span(int(pr["From"]), int(pr["To"])) if (pr := e.get("PortRange"))
                    else (0, 65536), *side(e.get("CidrBlock") or e.get("Ipv6CidrBlock"))) for e in rs]
        if isinstance(d, dict) and isinstance(ps := d.get("IpPermissionsEgress" if egress else "IpPermissions"), list):
            if any(p.get("UserIdGroupPairs") or p.get("PrefixListIds") for p in ps):
                raise ValueError("unsupported dynamic AWS SG reference")
            return [make_rule(f"SG#{i}.{j}", True, parse_proto(p.get("IpProtocol", "-1")),
                    (0, 65536) if (a := p.get("FromPort")) == (b := p.get("ToPort")) and a in {None, -1}
                    else port_span(int(a), int(b)), *side(r.get("CidrIp") or r.get("CidrIpv6")))
                for i, p in enumerate(ps, 1) for j, r in enumerate(p.get("IpRanges", []) + p.get("Ipv6Ranges", []), 1)]
    except (KeyError, TypeError, AttributeError, OverflowError) as err:
        raise ValueError(f"malformed AWS JSON: {err}") from None
    raise ValueError("unrecognized JSON firewall format")


def parse_policy(text, egress=False):
    """Auto-dispatch AWS JSON vs Cisco IOS / compact .acl text after stripping UTF-8 BOM."""
    if (text := text.lstrip("\ufeff")).lstrip()[:1] in "{[":
        return parse_aws_json(json.loads(text), egress=egress)
    rules = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        toks, low = (t := raw.split("#", 1)[0].split("!", 1)[0].split()), [x.lower() for x in t]
        if not toks or (low[0] in {"ip", "ipv6"} and "access-list" in low[:3]):
            continue
        rid, pos = (f"#{toks[0]}", 1) if low[0].isdigit() else (f"#{lineno}", 0)
        pos = (3 if len(low) > 3 and low[2] == "extended" else 2) if low[0] == "access-list" and len(low) > 2 else pos
        if pos < len(low) and low[pos] == "remark":
            continue
        toks, low = (toks[:-1], low[:-1]) if low[-1] in {"log", "log-input"} else (toks, low)
        if pos + 3 >= len(low) or (UNSUP & set(low[pos:])) or low[pos] not in {"allow", "permit", "deny", "drop"}:
            raise ValueError(f"line {lineno}: unsupported or invalid rule")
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
    """Filter rules active for IPv4 (4) or IPv6 (6) and materialize full-domain wildcards."""
    hi = 1 << (32 if af == 4 else 128)
    return [(r, al, (pr, pt, s or (0, hi), d or (0, hi))) for r, al, f, (pr, pt, s, d) in rules if f in {0, af}]


def prune(mask, wild):
    """Strip rules strictly below the highest-priority active full-suffix wildcard in O(1)."""
    wild_active = mask & wild
    return mask & (((wild_active & -wild_active) << 1) - 1) if wild_active else mask


def sweep_events(lo, hi, intervals, mask):
    """Sweep active rule intervals over [lo, hi): return initial mask and interior XOR toggles."""
    active, events = 0, {}
    while mask:
        bit, mask = mask & -mask, mask & (mask - 1)
        start, end = intervals[bit.bit_length() - 1]
        if start < hi and end > lo:
            active ^= bit if start <= lo else 0
            for coord in ((start,) if start > lo else ()) + ((end,) if end < hi else ()):
                events[coord] = events.get(coord, 0) ^ bit
    return active, events


def prep_policy(rules, box):
    """Precompute per-axis intervals, allow bitmask, and suffix-wildcard masks wild[0..4]."""
    intervals, wild = [[rule[2][dim] for rule in rules] for dim in range(4)], [(1 << len(rules)) - 1] * 5
    for dim in range(3, -1, -1):
        wild[dim] = sum(1 << i for i, r in enumerate(rules)
                        if (wild[dim + 1] & (1 << i)) and r[2][dim][0] <= box[dim][0] and r[2][dim][1] >= box[dim][1])
    return intervals, sum(1 << i for i, rule in enumerate(rules) if rule[1]), wild


def diff_family(ra, rb, def_a, def_b, af, max_states=100000):
    """Prove exact equivalence over 2^88 (IPv4) or 2^280 (IPv6) 4-tuples via leaf-free FDD."""
    hi = 1 << (32 if af == 4 else 128)
    bounds, vol = (256, 65536, hi, hi), [256 * 65536 * hi * hi, 65536 * hi * hi, hi * hi, hi, 1]
    full_box, budget, leaks, tights = tuple((0, b) for b in bounds), [max_states], [], []
    (iv_a, act_a, wa), (iv_b, act_b, wb) = prep_policy(ra, full_box), prep_policy(rb, full_box)

    def is_leaf(d, ma, mb):
        return ma == (ma & wa[d]) and mb == (mb & wb[d])

    def sweep_dim(d, ma, mb):
        (ca, eva), (cb, evb), pos = sweep_events(0, bounds[d], iv_a[d], ma), sweep_events(0, bounds[d], iv_b[d], mb), 0
        for nxt in sorted(eva.keys() | evb.keys()) + [bounds[d]]:
            yield pos, nxt, prune(ca, wa[d + 1]), prune(cb, wb[d + 1])
            ca, cb, pos = ca ^ eva.get(nxt, 0), cb ^ evb.get(nxt, 0), nxt

    @functools.lru_cache(maxsize=None)
    def solve_node(d, ma, mb):
        tick(budget)
        leaked, tightened, wl, wt = 0, 0, None, None
        for pos, nxt, na, nb in sweep_dim(d, ma, mb):
            lv, tv, lw, tw = solve(d + 1, na, nb)
            w, c = nxt - pos, (6 if d == 0 and pos <= 6 < nxt else pos)
            leaked, tightened = leaked + w * lv, tightened + w * tv
            wl, wt = ((c,) + lw if lw and not wl else wl), ((c,) + tw if tw and not wt else wt)
        return leaked, tightened, wl, wt

    def solve(d, ma, mb):
        if not is_leaf(d, ma, mb):
            return solve_node(d, ma, mb)
        da, db = (bool(act_a & ma) if ma else def_a), (bool(act_b & mb) if mb else def_b)
        tail = tuple(6 if k == 0 else 0 for k in range(d, 4)) + (ma.bit_length() - 1, mb.bit_length() - 1)
        return (0, 0, None, None) if da == db else ((vol[d], 0, tail, None) if db else (0, vol[d], None, tail))

    def collect(d, ma, mb, box):
        # Cap leak and tightened boxes separately at 128 so tightening never starves leak maps.
        if ((res := solve(d, ma, mb))[0] and len(leaks) < 128) or (res[1] and len(tights) < 128):
            if is_leaf(d, ma, mb):
                (leaks if (bool(act_b & mb) if mb else def_b) else tights).append(box + full_box[d:])
            else:
                for pos, nxt, na, nb in sweep_dim(d, ma, mb):
                    collect(d + 1, na, nb, box + ((pos, nxt),))

    leaked, tightened, wl, wt = solve(0, *(r0 := (prune((1 << len(ra)) - 1, wa[0]), prune((1 << len(rb)) - 1, wb[0]))))
    collect(0, *r0, ())
    return {"af": af, "leaked": leaked, "tightened": tightened, "leak_witness": wl, "tight_witness": wt,
            "boxes": [("leak", b) for b in leaks] + [("tight", b) for b in tights], "states": max_states - budget[0]}


def shadow_family(rules, af, max_states=100000):
    """Detect exact single and cooperative dead rules within one IP family."""
    intervals, budget, dead = [[rule[2][dim] for rule in rules] for dim in range(4)], [max_states], []
    for idx, (rid, allow, rbox) in enumerate(rules):
        if prev := sum(1 << i for i in range(idx)
                       if all(rules[i][2][d][0] < rbox[d][1] and rules[i][2][d][1] > rbox[d][0] for d in range(4))):
            cw = prep_policy(rules[:idx], rbox)[2]

            @functools.lru_cache(maxsize=None)
            def cover_node(d, m):
                tick(budget)
                cur, events, used = *sweep_events(rbox[d][0], rbox[d][1], intervals[d], m), 0
                for nxt in sorted(events) + [rbox[d][1]]:
                    ok, sub_u = cover(d + 1, prune(cur, cw[d + 1]))
                    if not ok:
                        return False, 0
                    used, cur = used | sub_u, cur ^ events.get(nxt, 0)
                return True, used

            def cover(d, m):
                return (m != 0, m) if m == (m & cw[d]) else cover_node(d, m)

            if (res := cover(0, prune(prev, cw[0])))[0]:
                by = [rules[i] for i in range(idx) if res[1] & (1 << i)]
                dead.append({"af": af, "rule": rid, "action": "ALLOW" if allow else "DENY", "cooperative": len(by) > 1,
                             "shadowed_by": [r[0] for r in by], "contradictory": any(r[1] != allow for r in by)})
    return dead


# ==============================================================================
# 3. REPORTING, INVARIANT PROVER, 2D SVG LEAK MAP & CLI
# ==============================================================================

def fmt_witness(w, af, ra, rb, da, db):
    """Format a concrete 4-tuple counterexample packet with matching old/new rules."""
    if w is None:
        return None
    a, b = (ra[w[4]] if w[4] >= 0 else ("(def)", da)), (rb[w[5]] if w[5] >= 0 else ("(def)", db))
    p = f"{IP[af](w[2])} -> {f'[{IP[6](w[3])}]' if af == 6 else IP[4](w[3])}:{w[1]}/{PNAME.get(w[0], w[0])}"
    return {"packet": p, "old": f"{'ALLOW' if a[1] else 'DENY'} {a[0]}", "new": f"{'ALLOW' if b[1] else 'DENY'} {b[0]}"}


def ip_cidrs(af, span):
    """Convert a half-open integer IP range into minimal CIDR networks."""
    return list(ipaddress.summarize_address_range(IP[af](span[0]), IP[af](span[1] - 1)))


def render_svg(report, path, sh=()):
    """Render a deterministic, zero-dependency 2D SVG Leak Map (Source CIDR x Port/Proto)."""
    def span_s(lo, hi, lim, names=None):
        return "any" if (lo, hi) == (0, lim) else (names or {}).get(lo, f"{lo}") if hi == lo + 1 else f"{lo}-{hi - 1}"

    def rect(x, y, w, h, fill, rx=5):
        return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}"/>'

    def text(x, y, body, fill="#e2e8f0", extra=""):
        return f'<text x="{x}" y="{y}" fill="{fill}" {extra}>{html.escape(body[:100])}</text>'

    fams, cell_map = report["families"], {}
    pts = [(kind, str(cidr), f"{span_s(*box[1], 65536)}/{span_s(*box[0], 256, PNAME)}")
           for fam in fams for kind, box in fam["boxes"] for cidr in ip_cidrs(fam["af"], box[2])[:2]]
    cidrs, cols = list(dict.fromkeys(c for _, c, _ in pts))[:8], list(dict.fromkeys(p for _, _, p in pts))[:6]
    for kind, cidr, col in pts:
        cell_map[(cidr, col)] = kind if cell_map.get((cidr, col), kind) == kind else "both"
    cw, cy, ch = 604 // max(1, len(cols)), (112 + len(cidrs) * 36 if cidrs else 132), 100 if sh else 74
    bw, height, mid = cw - 8, cy + ch + 22, 'text-anchor="middle" font-weight="bold"'
    pill, st = ("#22c55e" if report["verdict"] == "EQUIVALENT" else "#ef4444"), {
        "leak": ("#ef4444", "LEAK"), "tight": ("#22c55e", "TIGHT"), "both": ("#f59e0b", "MIXED")}
    w = next((fam[k] for k in ("leak_info", "tight_info") for fam in fams if fam[k]), None)
    cl = ", ".join(([c for f in fams for c in f["leaked_cidrs"]] or [c for f in fams for c in f["tight_cidrs"]])[:4])
    lk, tg = (f"2^{n.bit_length() - 1}" if n > 10**12 and not n & (n - 1) else f"{n:.2e}" if n > 10**12 else n
              for n in (sum(f["leaked"] for f in fams), sum(f["tightened"] for f in fams)))
    grid = ([rect(24, 78, 812, 40, "#14532d", 6), text(430, 103, "PROVEN EQUIVALENT — 0 divergences", "#bbf7d0", mid)]
        if not cidrs else [text(24, 92, "Source CIDR", "#94a3b8", 'font-weight="bold"')]
        + [text(240 + j * cw + bw // 2, 92, col[:13], "#94a3b8", mid) for j, col in enumerate(cols)]
        + [el for i, cidr in enumerate(cidrs) for el in [text(24, 123 + i * 36, cidr[:27])] + [
            rect(240 + j * cw, 104 + i * 36, bw, 28, st.get(v, ("#1e293b", "OK"))[0])
            + text(240 + j * cw + bw // 2, 122 + i * 36, st.get(v, ("", "OK"))[1], "#0f172a" if v else "#64748b", mid)
            for j, col in enumerate(cols) for v in (cell_map.get((cidr, col)),)]])
    pathlib.Path(path).write_text("\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{height}" viewBox="0 0 860 {height}">',
        rect(0, 0, 860, height, "#0f172a", 12), '<g font-family="Consolas,Menlo,monospace" font-size="12">',
        text(24, 34, "wallproof — Exact 4D Firewall Equivalence Map", "#f8fafc", 'font-size="18" font-weight="bold"'),
        text(24, 56, "2D Matrix: Source CIDR x Port/Proto | LEAK = DENY->ALLOW | TIGHT = ALLOW->DENY", "#94a3b8"),
        rect(668, 14, 168, 30, pill, 6), text(752, 34, report["verdict"], "#0f172a", mid),
        *grid, rect(24, cy, 812, ch, "#1e293b", 8), rect(24, cy, 5, ch, pill, 2),
        text(42, cy + 26, f"WITNESS : {w['packet']} ({w['old']} vs {w['new']})" if w else "WITNESS : None", "#f8fafc"),
        text(42, cy + 52, f"SUMMARY : {lk} leaked | {tg} tightened | CIDRs: {cl or 'none'}", "#94a3b8"),
        *[text(42, cy + 78, f"SHADOWED: {s['rule']} <- {', '.join(s['shadowed_by'])}"
               + (f" (+{len(sh) - 1})" if len(sh) > 1 else ""), "#fbbf24") for s in sh[:1]], "</g></svg>"]), "utf-8")


def run_diff(ra, rb, def_a=False, def_b=False, max_states=100000):
    """Compare two policies across all active IP families and return exact witnesses and CIDRs."""
    def cidrs(bs, af, k):
        return [str(n) for n in ipaddress.collapse_addresses([n for x, b in bs if x == k for n in ip_cidrs(af, b[2])])]

    fams = []
    for af in ([4, 6] if any(r[2] != 4 for r in ra + rb) else [4]):
        fa, fb = family_rules(ra, af), family_rules(rb, af)
        r = diff_family(fa, fb, def_a, def_b, af, max_states)
        fams.append({**{k: r[k] for k in ("af", "leaked", "tightened", "states", "boxes")},
                     "leak_info": fmt_witness(r["leak_witness"], af, fa, fb, def_a, def_b),
                     "tight_info": fmt_witness(r["tight_witness"], af, fa, fb, def_a, def_b),
                     "leaked_cidrs": cidrs(r["boxes"], af, "leak"), "tight_cidrs": cidrs(r["boxes"], af, "tight")})
    return {"verdict": "EQUIVALENT" if all(f["leaked"] == f["tightened"] == 0 for f in fams) else "NOT_EQUIVALENT",
            "families": fams}


def run_shadow(rs, max_states=100000):
    """Return rules completely shadowed by earlier rules across every active IP family."""
    afs, tag = ([4, 6] if any(r[2] != 4 for r in rs) else [4]), [(f"{i}\0{r[0]}", *r[1:]) for i, r in enumerate(rs)]
    by_af = {af: {s["rule"]: s for s in shadow_family(family_rules(tag, af), af, max_states)} for af in afs}
    dead = []
    for i, (rid, _, fam, _) in enumerate(rs):
        key, need = f"{i}\0{rid}", [fam] if fam else afs
        if all(key in by_af[af] for af in need):
            hs = [by_af[af][key] for af in need]
            cov = list(dict.fromkeys(x for h in hs for x in h["shadowed_by"]))
            dead.append({"af": fam, "rule": rid, "action": hs[0]["action"], "cooperative": len(cov) > 1,
            "shadowed_by": [c.split("\0", 1)[1] for c in cov], "contradictory": any(h["contradictory"] for h in hs)})
    return dead


def run_verify(rules, specs, def_allow=False, max_states=100000):
    """Verify Zelkova-style security invariants via exact reduction to diff([Q] + P, P)."""
    out = []
    for rid, want, af_q, box in specs:
        fams = run_diff([(rid, want, af_q, box)] + rules, rules, def_allow, def_allow, max_states)["families"]
        mk, ik = ("tightened", "tight_info") if want else ("leaked", "leak_info")
        out.append({"spec": rid, "expect": "ALLOW" if want else "DENY", "passed": not (v := sum(f[mk] for f in fams)),
                    "violations": v, "witness": next((f[ik] for f in fams if f[ik]), None)})
    return {"verdict": "PASS" if all(item["passed"] for item in out) else "FAIL", "results": out}


def main(argv=None):
    """CLI entrypoint for demo, diff, shadow, and verify subcommands."""
    ap = argparse.ArgumentParser(prog="wallproof")
    for f, k in [("cmd", dict(choices=["diff", "shadow", "verify", "demo"])), ("files", dict(nargs="*")), ("--svg", {}),
                 ("--default", dict(choices=["deny", "allow"], default="deny")), ("--json", dict(action="store_true")),
                 ("--egress", dict(action="store_true")), ("--max-states", dict(type=int, default=100000))]:
        ap.add_argument(f, **k)
    ns = ap.parse_args(argv)
    if len(ns.files) != {"demo": 0, "shadow": 1}.get(ns.cmd, 2) or (ns.svg and ns.cmd in {"shadow", "verify"}):
        ap.error(f"invalid arguments for {ns.cmd}")
    da, ms, base = ns.default == "allow", ns.max_states, pathlib.Path(__file__).resolve().parent / "fixtures"
    files = [str(base / f) for f in ("demo_cisco_old.txt", "demo_cisco_new.txt")] if ns.cmd == "demo" else ns.files
    try:
        pols = [parse_policy(pathlib.Path(p).read_text("utf-8"), ns.egress) for p in files]
        if ns.cmd == "shadow":
            obj, sh, lines, rc = (s := run_shadow(pols[0], ms)), s, [], int(bool(s))
        elif ns.cmd == "verify":
            obj, sh = run_verify(pols[0], pols[1], da, ms), []
            lines, rc = [f"  {'PASS' if x['passed'] else 'FAIL'} {x['spec']} ({x['expect']})"
                + (f" -> {x['witness']['packet']} ({x['witness']['new']})" if x["witness"] else "")
                for x in obj["results"]], int(obj["verdict"] != "PASS")
        else:
            r, sh = run_diff(pols[0], pols[1], da, da, ms), (run_shadow(pols[0], ms) if ns.cmd == "demo" else [])
            if ns.svg:
                render_svg(r, ns.svg, sh)
            obj = {**r, "shadowed": sh, "families": [{k: f[k] for k in f if k != "boxes"} for f in r["families"]]}
            lines, rc = [f"  IPv{f['af']}: leaked={f['leaked']} tightened={f['tightened']} states={f['states']}"
                + "".join(f"\n    {t}: {w['packet']} ({w['old']} vs {w['new']})"
                          for t, w in (("LEAK ", f["leak_info"]), ("TIGHT", f["tight_info"])) if w)
                + (f"\n    CIDRs: {', '.join(f['leaked_cidrs'][:6])}" if f["leaked_cidrs"] else "")
                for f in r["families"]], int(r["verdict"] != "EQUIVALENT")
        hdr = [f"Verdict: {obj['verdict']}"] if isinstance(obj, dict) else []
        sh_txt = [f"  DEAD {s['rule']} ({s['action']}) <- {s['shadowed_by']}" for s in sh]
        print(json.dumps(obj, indent=2) if ns.json else "\n".join(hdr + lines + sh_txt or ["0 shadowed"]))
        return rc
    except (BudgetExceeded, OSError, ValueError) as err:
        is_b = isinstance(err, BudgetExceeded)
        print("INCONCLUSIVE: state budget exceeded; raise --max-states" if is_b else f"ERROR: {err}", file=sys.stderr)
        return 3 if is_b else 2


if __name__ == "__main__":
    sys.exit(main())
