#!/usr/bin/env python3
# aclproof - Exact IPv4/IPv6 firewall equivalence & cooperative shadowing prover (stdlib only).
import argparse, html, ipaddress, json, pathlib, sys
from functools import lru_cache

PROTOS = {"any": (0, 256), "ip": (0, 256), "all": (0, 256), "-1": (0, 256), "icmp": (1, 2),
          "tcp": (6, 7), "udp": (17, 18), "gre": (47, 48), "esp": (50, 51), "icmpv6": (58, 59)}
PNAME = {v[0]: k for k, v in PROTOS.items() if v[1] == v[0] + 1}
PORTS = {"ssh": 22, "smtp": 25, "domain": 53, "dns": 53, "http": 80, "www": 80, "https": 443}
UNSUP = {"established", "reflect", "time-range", "neq", "dscp", "tos", "fragments"}
IP = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}


class BudgetExceeded(Exception): ...


def tick(budget):
    budget[0] -= 1
    if budget[0] < 0:
        raise BudgetExceeded()


# --- Parsers: compact .acl, Cisco IOS wildcards, AWS Network ACL & Security Group JSON ---

def net_range(cidr):
    n = ipaddress.ip_network(cidr, strict=False)
    return (int(n.network_address), int(n.broadcast_address) + 1), n.version


def port_span(a, b):
    if not 0 <= a <= b <= 65535:
        raise ValueError(f"invalid port range: {a}-{b}")
    return (a, b + 1)


def parse_proto(tok):
    t = str(tok).lower()
    if t in PROTOS or (t.isdigit() and int(t) < 256):
        return PROTOS[t] if t in PROTOS else (int(t), int(t) + 1)
    raise ValueError(f"invalid protocol: {tok}")


def parse_port(toks):
    if not toks or toks == ["any"]:
        return (0, 65536)
    pv = lambda s: PORTS[s.lower()] if s.lower() in PORTS else int(s)
    op, r = toks[0].lower(), toks[1:]
    ops = {"eq": lambda x: (x, x), "gt": lambda x: (x + 1, 65535), "lt": lambda x: (0, x - 1)}
    a, b = (((pv(x) for x in op.split("-", 1)) if "-" in op else (pv(op),) * 2) if not r else
            ops[op](pv(r[0])) if len(r) == 1 and op in ops else
            (pv(r[0]), pv(r[1])) if len(r) == 2 and op == "range" else (-1, -2))
    return port_span(a, b)


def parse_addr(toks, i):
    t = toks[i].lower() if i < len(toks) else ""
    if t in {"any", "any4", "any6"}:
        return None, {"any": 0, "any4": 4, "any6": 6}[t], i + 1
    if "/" in t:
        return (*net_range(t), i + 1)
    ip, nxt = ipaddress.ip_address(toks[i + 1] if t == "host" and i + 1 < len(toks) else t), i + 1 + (t == "host")
    if t != "host" and ip.version == 4 and nxt < len(toks) and toks[nxt].count(".") == 3:
        wc = int(ipaddress.IPv4Address(toks[nxt]))
        if wc & (wc + 1):
            raise ValueError(f"non-contiguous Cisco wildcard: {toks[nxt]}")
        return (int(ip) & ~wc, (int(ip) & ~wc) + wc + 1), 4, nxt + 1
    return (int(ip), int(ip) + 1), ip.version, nxt


def make_rule(rid, allow, proto, port, src, saf, dst, daf):
    if saf and daf and saf != daf:
        raise ValueError(f"mixed IPv4/IPv6 in rule {rid}")
    return (rid, allow, saf or daf, (proto, port, src, dst))


def parse_aws_json(d, egress=False):
    d = next((d[k][0] for k in ("NetworkAcls", "SecurityGroups") if d.get(k)), d) if isinstance(d, dict) else d
    side = lambda c: (None, 0, *net_range(c)) if egress else (*net_range(c), None, 0)
    if isinstance(d, dict) and "Entries" in d:
        rows = sorted((e for e in d["Entries"] if bool(e.get("Egress")) == egress), key=lambda e: int(e["RuleNumber"]))
        if any(e.get("RuleAction", "").lower() not in {"allow", "deny"} or ((ic := e.get("IcmpTypeCode"))
               and (ic.get("Type", -1) >= 0 or ic.get("Code", -1) >= 0)) for e in rows):
            raise ValueError("invalid or unsupported AWS NACL entry")
        pr = lambda r: port_span(int(r["From"]), int(r["To"])) if r else (0, 65536)
        return [make_rule(f"NACL#{e['RuleNumber']}", e["RuleAction"].lower() == "allow", parse_proto(e["Protocol"]),
                          pr(e.get("PortRange")), *side(e.get("CidrBlock") or e.get("Ipv6CidrBlock"))) for e in rows]
    if isinstance(d, dict) and (sg := "IpPermissionsEgress" if egress else "IpPermissions") in d:
        if any(p.get("UserIdGroupPairs") or p.get("PrefixListIds") for p in d[sg]):
            raise ValueError("unsupported dynamic AWS SG reference")
        pt = lambda a, b: (0, 65536) if a == b and a in {None, -1} else port_span(int(a), int(b))
        return [make_rule(f"SG#{i}.{j}", True, parse_proto(p.get("IpProtocol", "-1")),
                          pt(p.get("FromPort"), p.get("ToPort")), *side(r.get("CidrIp") or r.get("CidrIpv6")))
            for i, p in enumerate(d[sg], 1) for j, r in enumerate(p.get("IpRanges", []) + p.get("Ipv6Ranges", []), 1)]
    raise ValueError("unrecognized JSON firewall format")


def parse_policy(text, egress=False):
    if text.lstrip()[:1] in "{[":
        return parse_aws_json(json.loads(text), egress=egress)
    rules = []
    for ln, raw in enumerate(text.splitlines(), 1):
        toks = raw.split("#", 1)[0].split("!", 1)[0].split()
        low = [t.lower() for t in toks]
        if not toks or (low[0] in {"ip", "ipv6"} and "access-list" in low[:3]):
            continue
        rid, pos = (f"#{toks[0]}", 1) if low[0].isdigit() else (f"#{ln}", 0)
        pos = (3 if low[2] == "extended" else 2) if (low[0] == "access-list" and len(toks) > 3) else pos
        if pos < len(toks) and low[pos] == "remark":
            continue
        toks, low = (toks[:-1], low[:-1]) if low[-1] in {"log", "log-input"} else (toks, low)
        if pos + 3 >= len(toks) or (UNSUP & set(low[pos:])) or low[pos] not in {"allow", "permit", "deny", "drop"}:
            raise ValueError(f"line {ln}: unsupported or invalid rule")
        src, saf, nxt = parse_addr(toks, pos + 2)
        dst, daf, nxt = parse_addr(toks, nxt)
        rules.append(make_rule(rid, low[pos] in {"allow", "permit"}, parse_proto(toks[pos + 1]),
                               parse_port(toks[nxt:]), src, saf, dst, daf))
    return rules


# --- Exact 4D memoized Firewall Decision Diagram (sweep-line + arbitrary-precision bitmasks) ---

def family_rules(rules, af):
    hi = 1 << (32 if af == 4 else 128)
    return [(r, a, (p, pt, s or (0, hi), d or (0, hi))) for r, a, f, (p, pt, s, d) in rules if f in {0, af}]


def prune(mask, wild):
    wm = mask & wild
    return mask & (((wm & -wm) << 1) - 1) if wm else mask


def sweep_events(lo, hi, ivs, mask):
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
    ivs, wild = [[r[2][d] for r in rules] for d in range(4)], [(1 << len(rules)) - 1] * 5
    for d in range(3, -1, -1):
        wild[d] = sum((1 << i) for i, r in enumerate(rules) if (wild[d + 1] & (1 << i))
                      and r[2][d][0] <= box[d][0] and r[2][d][1] >= box[d][1])
    return ivs, sum((1 << i) for i, r in enumerate(rules) if r[1]), wild


def diff_family(ra_list, rb_list, def_a, def_b, af, max_states=100000):
    hi = 1 << (32 if af == 4 else 128)
    dom, vol = (256, 65536, hi, hi), [256 * 65536 * hi * hi, 65536 * hi * hi, hi * hi, hi, 1]
    full, budget, boxes = tuple((0, x) for x in dom), [max_states], []
    (iv_a, act_a, wa), (iv_b, act_b, wb) = prep_policy(ra_list, full), prep_policy(rb_list, full)
    done = lambda d, ma, mb: ma == (ma & wa[d]) and mb == (mb & wb[d])

    def steps(d, ma, mb):
        (ca, eva), (cb, evb), x = sweep_events(0, dom[d], iv_a[d], ma), sweep_events(0, dom[d], iv_b[d], mb), 0
        for nxt in sorted(eva.keys() | evb.keys()) + [dom[d]]:
            yield x, nxt, prune(ca, wa[d + 1]), prune(cb, wb[d + 1])
            ca, cb, x = ca ^ eva.get(nxt, 0), cb ^ evb.get(nxt, 0), nxt

    @lru_cache(maxsize=65536)
    def solve(d, ma, mb):
        if done(d, ma, mb):
            da, db = (bool(act_a & ma) if ma else def_a), (bool(act_b & mb) if mb else def_b)
            t = tuple(6 if k == 0 else 0 for k in range(d, 4)) + (ma.bit_length() - 1, mb.bit_length() - 1)
            return (0, 0, None, None) if da == db else ((vol[d], 0, t, None) if db else (0, vol[d], None, t))
        tick(budget)
        tl, tt, bl, bt = 0, 0, None, None
        for x, nxt, na, nb in steps(d, ma, mb):
            lv, tv, lw, tw = solve(d + 1, na, nb)
            w, c = nxt - x, (6 if d == 0 and x <= 6 < nxt else x)
            tl, tt = tl + w * lv, tt + w * tv
            bl, bt = ((c,) + lw if lw and not bl else bl), ((c,) + tw if tw and not bt else bt)
        return (tl, tt, bl, bt)

    def collect(d, ma, mb, box):
        if len(boxes) < 128 and solve(d, ma, mb)[:2] != (0, 0):
            if done(d, ma, mb):
                boxes.append(("leak" if (bool(act_b & mb) if mb else def_b) else "tight", box + full[d:]))
            else:
                for x, nxt, na, nb in steps(d, ma, mb):
                    collect(d + 1, na, nb, box + ((x, nxt),))

    r0 = (prune((1 << len(ra_list)) - 1, wa[0]), prune((1 << len(rb_list)) - 1, wb[0]))
    lv, tv, lw, tw = solve(0, *r0)
    collect(0, *r0, ())
    return {"af": af, "leaked": lv, "tightened": tv, "leak_witness": lw, "tight_witness": tw,
            "boxes": boxes, "states": max_states - budget[0]}


def shadow_family(rules, af, max_states=100000):
    ivs, budget, out = [[r[2][d] for r in rules] for d in range(4)], [max_states], []
    for idx, (rid, allow, rbox) in enumerate(rules):
        prev = sum((1 << i) for i in range(idx)
                   if all(rules[i][2][d][0] < rbox[d][1] and rules[i][2][d][1] > rbox[d][0] for d in range(4)))
        if prev:
            cw = prep_policy(rules[:idx], rbox)[2]

            @lru_cache(maxsize=16384)
            def cover(d, m):
                if m == (m & cw[d]):
                    return (m != 0, m)
                tick(budget)
                cur, ev, used = *sweep_events(rbox[d][0], rbox[d][1], ivs[d], m), 0
                for nxt in sorted(ev) + [rbox[d][1]]:
                    ok, u = cover(d + 1, prune(cur, cw[d + 1]))
                    if not ok:
                        return (False, 0)
                    used, cur = used | u, cur ^ ev.get(nxt, 0)
                return (True, used)

            if (res := cover(0, prune(prev, cw[0])))[0]:
                by = [i for i in range(idx) if res[1] & (1 << i)]
                out.append({"af": af, "rule": rid, "action": "ALLOW" if allow else "DENY",
                            "shadowed_by": [rules[i][0] for i in by], "cooperative": len(by) > 1,
                            "contradictory": any(rules[i][1] != allow for i in by)})
    return out


# --- Reporting, canonical CIDR collapse, 2D SVG Leak Map & CLI ---

def fmt_witness(w, af, ra, rb, da, db):
    t = lambda rs, i, df: f"{'ALLOW' if (rs[i][1] if i >= 0 else df) else 'DENY'} {rs[i][0] if i >= 0 else '(def)'}"
    return None if w is None else {
        "packet": f"{IP[af](w[2])} -> {f'[{IP[6](w[3])}]' if af == 6 else IP[4](w[3])}:{w[1]}/{PNAME.get(w[0], w[0])}",
        "old": t(ra, w[4], da), "new": t(rb, w[5], db)}


def ip_cidrs(af, rng):
    return list(ipaddress.summarize_address_range(IP[af](rng[0]), IP[af](rng[1] - 1)))


def render_svg(rep, path, shadows=()):
    rn = lambda a, b, h, m={}: "any" if (a, b) == (0, h) else m.get(a, f"{a}") if b == a + 1 else f"{a}-{b - 1}"
    fams = rep["families"]
    pts = [(k, str(c), f"{rn(*b[1], 65536)}/{rn(*b[0], 256, PNAME)}")
           for f in fams for k, b in f["boxes"][:48] for c in ip_cidrs(f["af"], b[2])[:2]]
    cs, cols, g = list(dict.fromkeys(c for _, c, _ in pts))[:8], list(dict.fromkeys(p for _, _, p in pts))[:6], {}
    for k, c, p in pts:
        g[(c, p)] = k if g.get((c, p), k) == k else "both"
    cw, cy, ch = 604 // max(1, len(cols)), (112 + len(cs) * 36 if cs else 132), 100 if shadows else 74
    h, mid = cy + ch + 22, 'text-anchor="middle" font-weight="bold"'
    pill = "#22c55e" if rep["verdict"] == "EQUIVALENT" else "#ef4444"
    rc = lambda x, y, w, ht, f, r=5: f'<rect x="{x}" y="{y}" width="{w}" height="{ht}" rx="{r}" fill="{f}"/>'
    tx = lambda x, y, s, f="#e2e8f0", ex="": f'<text x="{x}" y="{y}" fill="{f}" {ex}>{html.escape(s[:100])}</text>'
    st = {"leak": ("#ef4444", "LEAK"), "tight": ("#22c55e", "TIGHT"), "both": ("#f59e0b", "MIXED")}
    w = next((f["leak_info"] or f["tight_info"] for f in fams if f["leak_info"] or f["tight_info"]), None)
    cl = ", ".join([c for f in fams for c in (f["leaked_cidrs"] or f["tight_cidrs"])][:4]) or "none"
    lk, tg = sum(f["leaked"] for f in fams), sum(f["tightened"] for f in fams)
    cell = lambda x, y, v: (rc(x, y, cw - 8, 28, st.get(v, ("#1e293b",))[0])
        + tx(x + (cw - 8) // 2, y + 18, st.get(v, ("", "OK"))[1], "#0f172a" if v else "#64748b", mid))
    grid = ([rc(24, 78, 812, 40, "#14532d", 6), tx(430, 103, "PROVEN EQUIVALENT — 0 divergences", "#bbf7d0", mid)]
        if not cs else [tx(24, 92, "Source CIDR", "#94a3b8", 'font-weight="bold"')]
        + [tx(240 + j * cw + (cw - 8) // 2, 92, p[:13], "#94a3b8", mid) for j, p in enumerate(cols)]
        + [el for i, c in enumerate(cs) for el in [tx(24, 123 + i * 36, c[:27])]
           + [cell(240 + j * cw, 104 + i * 36, g.get((c, p))) for j, p in enumerate(cols)]])
    sh = [tx(42, cy + 78, f"SHADOWED: {s['rule']} <- {', '.join(s['shadowed_by'])}", "#fbbf24") for s in shadows[:1]]
    pathlib.Path(path).write_text("\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{h}" viewBox="0 0 860 {h}">',
        rc(0, 0, 860, h, "#0f172a", 12), '<g font-family="Consolas,Menlo,monospace" font-size="12">',
        tx(24, 34, "aclproof — Exact 4D Firewall Equivalence Map", "#f8fafc", 'font-size="18" font-weight="bold"'),
        tx(24, 56, "2D Matrix: Source CIDR x Port/Proto | LEAK = DENY->ALLOW | TIGHT = ALLOW->DENY", "#94a3b8"),
        rc(668, 14, 168, 30, pill, 6), tx(752, 34, rep["verdict"], "#0f172a", mid),
        *grid, rc(24, cy, 812, ch, "#1e293b", 8), rc(24, cy, 5, ch, pill, 2),
        tx(42, cy + 26, f"WITNESS : {w['packet']} ({w['old']} vs {w['new']})" if w else "WITNESS : None", "#f8fafc"),
        tx(42, cy + 52, f"SUMMARY : {lk} leaked | {tg} tightened | CIDRs: {cl}", "#94a3b8"), *sh, "</g></svg>"]),
        encoding="utf-8")


def run_diff(ra, rb, def_a=False, def_b=False, max_states=100000):
    col = lambda bs, af, k: [str(n) for n in ipaddress.collapse_addresses(
        [n for kd, b in bs if kd == k for n in ip_cidrs(af, b[2])])]
    fams = []
    for af in [4] + ([6] if any(r[2] == 6 for r in ra + rb) else []):
        fa, fb = family_rules(ra, af), family_rules(rb, af)
        r = diff_family(fa, fb, def_a, def_b, af, max_states)
        fams.append({**r, "leak_info": fmt_witness(r["leak_witness"], af, fa, fb, def_a, def_b),
                     "tight_info": fmt_witness(r["tight_witness"], af, fa, fb, def_a, def_b),
                     "leaked_cidrs": col(r["boxes"], af, "leak"), "tight_cidrs": col(r["boxes"], af, "tight")})
    return {"verdict": "EQUIVALENT" if all(f["leaked"] == f["tightened"] == 0 for f in fams) else "NOT_EQUIVALENT",
            "families": fams}


def run_shadow(rules, max_states=100000):
    return [f for af in [4] + ([6] if any(r[2] == 6 for r in rules) else [])
            for f in shadow_family(family_rules(rules, af), af, max_states)]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aclproof")
    for f, k in [("cmd", dict(choices=["diff", "shadow", "demo"])), ("files", dict(nargs="*")), ("--svg", {}),
                 ("--default", dict(choices=["deny", "allow"], default="deny")), ("--json", dict(action="store_true")),
                 ("--egress", dict(action="store_true")), ("--max-states", dict(type=int, default=100000))]:
        ap.add_argument(f, **k)
    ns = ap.parse_args(argv)
    d = (r := pathlib.Path(__file__).resolve().parent) / ("fixtures" if (r / "fixtures").is_dir() else "../runs")
    fs = [str(d / f) for f in ("demo_cisco_old.txt", "demo_cisco_new.txt")] if ns.cmd == "demo" else ns.files
    if len(fs) < (1 if ns.cmd == "shadow" else 2):
        ap.error("missing policy file(s)")
    read = lambda p: parse_policy(pathlib.Path(p).read_text("utf-8"), ns.egress)
    sh_l = lambda rs: [f"  DEAD {s['rule']} ({s['action']}) <- {s['shadowed_by']}" for s in rs]
    try:
        if ns.cmd == "shadow":
            res = run_shadow(read(fs[0]), ns.max_states)
            print(json.dumps(res, indent=2) if ns.json else ("\n".join(sh_l(res)) or "0 shadowed"))
            return int(bool(res))
        ra, rb = read(fs[0]), read(fs[1])
        rep = run_diff(ra, rb, ns.default == "allow", ns.default == "allow", ns.max_states)
        sh = run_shadow(ra, ns.max_states) if ns.cmd == "demo" else []
        if ns.svg:
            render_svg(rep, ns.svg, sh)
        wln = lambda k, i: f"\n    {k}: {i['packet']} ({i['old']} vs {i['new']})" if i else ""
        clean = {"verdict": rep["verdict"], "shadowed": sh, "families": [
            {k: v for k, v in f.items() if k not in {"boxes", "leak_witness", "tight_witness"}}
            for f in rep["families"]]}
        lines = [f"Verdict: {rep['verdict']}"] + [
            f"  IPv{f['af']}: leaked={f['leaked']} tightened={f['tightened']} states={f['states']}"
            + wln("LEAK ", f["leak_info"]) + wln("TIGHT", f["tight_info"])
            + (f"\n    CIDRs: {', '.join(f['leaked_cidrs'][:6])}" if f["leaked_cidrs"] else "")
            for f in rep["families"]] + sh_l(sh)
        print(json.dumps(clean, indent=2) if ns.json else "\n".join(lines))
        return 0 if rep["verdict"] == "EQUIVALENT" else 1
    except BudgetExceeded:
        print("INCONCLUSIVE: state budget exceeded; raise --max-states", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
