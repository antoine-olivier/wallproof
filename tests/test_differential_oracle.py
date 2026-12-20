"""Independent brute-force differential oracle and scale benchmark test suite."""

from __future__ import annotations

import io
import ipaddress
import json
import pathlib
import random
import tempfile
import time
import unittest
from contextlib import redirect_stdout

import wallproof


def eval_linear(rules, pkt, default_allow):
    pr, pt, s, d = pkt
    for idx, (_rid, allow, (rpr, rpt, rsrc, rdst)) in enumerate(rules):
        if rpr[0] <= pr < rpr[1] and rpt[0] <= pt < rpt[1] and rsrc[0] <= s < rsrc[1] and rdst[0] <= d < rdst[1]:
            return allow, idx
    return default_allow, -1


def gen_mini_policy(rng, n_rules):
    src_base = int(ipaddress.IPv4Address("10.0.0.0"))
    dst_base = int(ipaddress.IPv4Address("172.16.0.0"))
    rules = []
    for i in range(n_rules):
        allow = rng.choice([True, False])
        pr = rng.choice([(6, 7), (17, 18), (6, 18)])
        if pr == (6, 18):
            # Restrict strictly to {6, 17} via single proto or two rules; keep exact mini-world {6, 17}
            pr = rng.choice([(6, 7), (17, 18)])
        p_lo = rng.randint(0, 15)
        p_hi = rng.randint(p_lo, 15) + 1
        s_pref = rng.choice([28, 29, 30, 31, 32])
        s_size = 1 << (32 - s_pref)
        s_off = rng.randrange(0, 16, s_size)
        d_pref = rng.choice([28, 29, 30, 31, 32])
        d_size = 1 << (32 - d_pref)
        d_off = rng.randrange(0, 16, d_size)
        rules.append((
            f"#{i + 1}",
            allow,
            (pr, (p_lo, p_hi), (src_base + s_off, src_base + s_off + s_size), (dst_base + d_off, dst_base + d_off + d_size)),
        ))
    return rules


class DifferentialOracleAndSpikeTests(unittest.TestCase):
    def test_100_random_miniworlds_exact_diff_and_shadow(self) -> None:
        rng = random.Random(20261220)
        src_base = int(ipaddress.IPv4Address("10.0.0.0"))
        dst_base = int(ipaddress.IPv4Address("172.16.0.0"))
        t0 = time.perf_counter()

        for trial in range(100):
            ra = gen_mini_policy(rng, rng.randint(4, 15))
            rb = gen_mini_policy(rng, rng.randint(4, 15))
            if trial % 5 == 0:
                rb = list(ra)  # Force exact equivalence cases too

            res = wallproof.diff_family(ra, rb, False, False, 4, max_states=100000)

            brute_leaked = 0
            brute_tight = 0
            for pr in (6, 17):
                for pt in range(16):
                    for s in range(src_base, src_base + 16):
                        for d in range(dst_base, dst_base + 16):
                            da, _ = eval_linear(ra, (pr, pt, s, d), False)
                            db, _ = eval_linear(rb, (pr, pt, s, d), False)
                            if not da and db:
                                brute_leaked += 1
                            elif da and not db:
                                brute_tight += 1

            self.assertEqual(res["leaked"], brute_leaked, f"trial {trial}: leaked mismatch")
            self.assertEqual(res["tightened"], brute_tight, f"trial {trial}: tightened mismatch")

            if brute_leaked > 0:
                self.assertIsNotNone(res["leak_witness"])
                pr, pt, s, d, ia, ib = res["leak_witness"]
                da, ra_hit = eval_linear(ra, (pr, pt, s, d), False)
                db, rb_hit = eval_linear(rb, (pr, pt, s, d), False)
                self.assertFalse(da)
                self.assertTrue(db)
                self.assertEqual((ia, ib), (ra_hit, rb_hit))
            else:
                self.assertIsNone(res["leak_witness"])

            if brute_tight > 0:
                self.assertIsNotNone(res["tight_witness"])
                pr, pt, s, d, ia, ib = res["tight_witness"]
                da, ra_hit = eval_linear(ra, (pr, pt, s, d), False)
                db, rb_hit = eval_linear(rb, (pr, pt, s, d), False)
                self.assertTrue(da)
                self.assertFalse(db)
                self.assertEqual((ia, ib), (ra_hit, rb_hit))
            else:
                self.assertIsNone(res["tight_witness"])

            # Verify shadow_family against brute force on ra for first 40 trials
            if trial < 40:
                sh = wallproof.shadow_family(ra, 4, max_states=100000)
                sh_map = {f["rule"]: f for f in sh}
                hit_by_rule = [False] * len(ra)
                covers_by_rule = [set() for _ in range(len(ra))]
                for pr in (6, 17):
                    for pt in range(16):
                        for s in range(src_base, src_base + 16):
                            for d in range(dst_base, dst_base + 16):
                                pkt = (pr, pt, s, d)
                                _, win = eval_linear(ra, pkt, False)
                                if win >= 0:
                                    hit_by_rule[win] = True
                                for r_idx, (_rid, _al, (rpr, rpt, rsrc, rdst)) in enumerate(ra):
                                    if (rpr[0] <= pr < rpr[1] and rpt[0] <= pt < rpt[1]
                                            and rsrc[0] <= s < rsrc[1] and rdst[0] <= d < rdst[1]):
                                        if win >= 0 and win < r_idx:
                                            covers_by_rule[r_idx].add(ra[win][0])
                for r_idx, (rid, _al, _dims) in enumerate(ra):
                    expected_dead = not hit_by_rule[r_idx]
                    self.assertEqual(rid in sh_map, expected_dead, f"trial {trial} rule {rid} shadow mismatch")
                    if expected_dead:
                        self.assertEqual(set(sh_map[rid]["shadowed_by"]), covers_by_rule[r_idx])

        elapsed = time.perf_counter() - t0
        print(f"\n[ORACLE] 100/100 mini-worlds (819,200 packets) + 40 shadow worlds: 0 discrepancies in {elapsed:.3f}s")

    def test_cooperative_shadowing_and_single_host_leak(self) -> None:
        acl_a = "\n".join([
            "allow tcp 10.0.0.0/25 any 443",
            "deny tcp 10.0.0.128/25 any 443",
            "deny tcp 10.0.0.0/24 any 443",
        ])
        rules = wallproof.parse_policy(acl_a)
        sh = wallproof.run_shadow(rules)
        self.assertEqual(len(sh), 1)
        self.assertEqual(sh[0]["rule"], "#3")
        self.assertEqual(sh[0]["shadowed_by"], ["#1", "#2"])
        self.assertTrue(sh[0]["cooperative"])
        self.assertTrue(sh[0]["contradictory"])

        # Single /32 on single port leak hidden among 150 rules
        base_lines = [f"allow tcp 10.{i // 16}.{i % 16}.0/24 172.16.0.0/24 {1000 + i}" for i in range(150)]
        old_rules = wallproof.parse_policy("\n".join(base_lines))
        new_lines = list(base_lines)
        new_lines.insert(75, "allow tcp 10.4.12.5/32 172.16.0.9/32 8443")
        new_rules = wallproof.parse_policy("\n".join(new_lines))
        rep = wallproof.run_diff(old_rules, new_rules)
        self.assertEqual(rep["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(rep["families"][0]["leaked"], 1)
        self.assertEqual(rep["families"][0]["leak_info"]["packet"], "10.4.12.5 -> 172.16.0.9:8443/tcp")

    def test_cisco_wildcards_aws_and_rejections(self) -> None:
        cisco = """
        ip access-list extended EDGE_IN
         10 permit tcp 10.4.12.0 0.0.0.255 host 172.16.0.9 eq https
         20 deny ip any any
        """
        compact = """
        allow tcp 10.4.12.0/24 172.16.0.9/32 443
        deny any any any any
        """
        rep = wallproof.run_diff(wallproof.parse_policy(cisco), wallproof.parse_policy(compact))
        self.assertEqual(rep["verdict"], "EQUIVALENT")

        # Non-contiguous Cisco wildcard MUST be rejected
        with self.assertRaises(ValueError):
            wallproof.parse_policy("permit ip 10.0.0.0 0.0.255.0 any")

        # Stateful Cisco clause MUST be rejected
        with self.assertRaises(ValueError):
            wallproof.parse_policy("permit tcp any any eq 443 established")

        # AWS NACL ordering + ingress/egress separation
        nacl = json.dumps({
            "Entries": [
                {"RuleNumber": 200, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                 "CidrBlock": "10.0.0.0/16", "PortRange": {"From": 443, "To": 443}},
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "deny", "Egress": False,
                 "CidrBlock": "10.0.1.0/24", "PortRange": {"From": 443, "To": 443}},
                {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": True,
                 "CidrBlock": "0.0.0.0/0"},
            ]
        })
        nacl_rules = wallproof.parse_policy(nacl, egress=False)
        self.assertEqual([r[0] for r in nacl_rules], ["NACL#100", "NACL#200"])

        # AWS SG dynamic UserIdGroupPairs MUST be rejected
        bad_sg = json.dumps({"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                                "UserIdGroupPairs": [{"GroupId": "sg-1234"}]}]})
        with self.assertRaises(ValueError):
            wallproof.parse_policy(bad_sg)

        # Dual-stack IPv4 + IPv6 isolation
        v6_a = wallproof.parse_policy("allow tcp 2001:db8:1::/48 any6 443\nallow tcp 10.0.0.0/24 any4 443")
        v6_b = wallproof.parse_policy("allow tcp 2001:db8:1::/48 any6 443\nallow tcp 2001:db8:2::1/128 2001:db8:9::1/128 8443\nallow tcp 10.0.0.0/24 any4 443")
        rep_v6 = wallproof.run_diff(v6_a, v6_b)
        self.assertEqual(rep_v6["families"][0]["leaked"], 0)
        self.assertEqual(rep_v6["families"][1]["af"], 6)
        self.assertEqual(rep_v6["families"][1]["leaked"], 1)
        self.assertEqual(rep_v6["families"][1]["leak_info"]["packet"], "2001:db8:2::1 -> [2001:db8:9::1]:8443/tcp")

    def test_benchmark_250_rules_and_budget_guard(self) -> None:
        rng = random.Random(999)
        lines_a = []
        for i in range(220):
            act = "allow" if i % 3 else "deny"
            pr = rng.choice(["tcp", "udp"])
            a, b = rng.randint(1, 200), rng.randint(0, 255)
            p = rng.choice([22, 53, 80, 443, 8080, 8443])
            lines_a.append(f"{act} {pr} 10.{a}.{b}.0/24 172.16.{i % 16}.0/24 {p}")
        for i in range(30):
            lines_a.append(f"allow tcp 2001:db8:{i:x}::/48 2001:db8:ff::/48 {443 if i % 2 else 8443}")
        lines_b = list(lines_a)
        lines_b[120] = "allow tcp 10.99.99.0/30 172.16.0.9/32 8443"

        ra = wallproof.parse_policy("\n".join(lines_a))
        rb = wallproof.parse_policy("\n".join(lines_b))
        t0 = time.perf_counter()
        rep = wallproof.run_diff(ra, rb)
        sh = wallproof.run_shadow(ra)
        dt = time.perf_counter() - t0
        print(f"[BENCH] 250 dual-stack rules diff+shadow: {dt:.3f}s (states v4={rep['families'][0]['states']}, v6={rep['families'][1]['states']}, shadowed={len(sh)})")
        self.assertLess(dt, 1.5, f"Benchmark exceeded 1.5s kill threshold: {dt:.3f}s")
        self.assertEqual(rep["verdict"], "NOT_EQUIVALENT")

        # BudgetExceeded guard test on adversarial policy with tiny budget
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_diff(ra, rb, max_states=5)

    def test_cli_demo_svg_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svg1 = pathlib.Path(td) / "map1.svg"
            svg2 = pathlib.Path(td) / "map2.svg"
            b1, b2 = io.StringIO(), io.StringIO()
            with redirect_stdout(b1):
                rc1 = wallproof.main(["demo", "--json", "--svg", str(svg1)])
            with redirect_stdout(b2):
                rc2 = wallproof.main(["demo", "--json", "--svg", str(svg2)])
            self.assertEqual((rc1, rc2), (1, 1))
            self.assertEqual(b1.getvalue(), b2.getvalue())
            self.assertEqual(svg1.read_bytes(), svg2.read_bytes())
            payload = json.loads(b1.getvalue())
            self.assertEqual(payload["verdict"], "NOT_EQUIVALENT")
            self.assertEqual(payload["families"][0]["leaked"], 4)
            self.assertEqual(payload["families"][0]["leaked_cidrs"], ["10.4.12.4/30"])
            self.assertIn("<svg", svg1.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
