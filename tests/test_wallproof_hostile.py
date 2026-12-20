import io
import ipaddress
import json
import pathlib
import random
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout

import wallproof

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIX_DIR = REPO_ROOT / "fixtures"


def eval_linear(rules, pkt, default_allow):
    pr, pt, s, d = pkt
    for idx, (_rid, allow, (rpr, rpt, rsrc, rdst)) in enumerate(rules):
        if rpr[0] <= pr < rpr[1] and rpt[0] <= pt < rpt[1] and rsrc[0] <= s < rsrc[1] and rdst[0] <= d < rdst[1]:
            return allow, idx
    return default_allow, -1


def gen_mini_policy(rng, n_rules, protos=((6, 7), (17, 18))):
    src_base = int(ipaddress.IPv4Address("10.0.0.0"))
    dst_base = int(ipaddress.IPv4Address("172.16.0.0"))
    rules = []
    for i in range(n_rules):
        allow = rng.choice([True, False])
        pr = rng.choice(protos)
        if pr in ((6, 7), (17, 18)):
            p_lo = rng.randint(0, 7)
            p_hi = rng.randint(p_lo, 7) + 1
            pt_span = (p_lo, p_hi)
        else:
            pt_span = (0, 65536)
        s_pref = rng.choice([29, 30, 31, 32])
        s_size = 1 << (32 - s_pref)
        s_off = rng.randrange(0, 8, s_size)
        d_pref = rng.choice([29, 30, 31, 32])
        d_size = 1 << (32 - d_pref)
        d_off = rng.randrange(0, 8, d_size)
        rules.append((
            f"#{i + 1}",
            allow,
            (pr, pt_span, (src_base + s_off, src_base + s_off + s_size),
             (dst_base + d_off, dst_base + d_off + d_size)),
        ))
    return rules


def brute_diff(ra, rb, def_a, def_b, protos=(6, 17)):
    src_base = int(ipaddress.IPv4Address("10.0.0.0"))
    dst_base = int(ipaddress.IPv4Address("172.16.0.0"))
    leaked = tight = 0
    for pr in protos:
        ports = range(8) if pr in (6, 17) else (0,)
        weight = 1 if pr in (6, 17) else 65536
        for pt in ports:
            for s in range(src_base, src_base + 8):
                for d in range(dst_base, dst_base + 8):
                    da, _ = eval_linear(ra, (pr, pt, s, d), def_a)
                    db, _ = eval_linear(rb, (pr, pt, s, d), def_b)
                    if not da and db:
                        leaked += weight
                    elif da and not db:
                        tight += weight
    return leaked, tight


class DifferentialOracleExhaustiveTests(unittest.TestCase):
    def _assert_miniworld_matches(self, ra, rb, def_a, def_b, protos=(6, 17)):
        res = wallproof.diff_family(ra, rb, def_a, def_b, 4, max_states=100000)
        bl, bt = brute_diff(ra, rb, def_a, def_b, protos)
        # When def_a != def_b, outside-miniworld space also diverges; restrict check accordingly
        if def_a == def_b:
            self.assertEqual((res["leaked"], res["tightened"]), (bl, bt))
        else:
            full_vol = 256 * 65536 * (1 << 32) * (1 << 32)
            mini_vol = len(protos) * 8 * 8 * 8
            extra = full_vol - mini_vol
            expected_l = bl + (extra if (not def_a and def_b) else 0)
            expected_t = bt + (extra if (def_a and not def_b) else 0)
            self.assertEqual((res["leaked"], res["tightened"]), (expected_l, expected_t))
        if res["leaked"] > 0:
            pr, pt, s, d, ia, ib = res["leak_witness"]
            da, ha = eval_linear(ra, (pr, pt, s, d), def_a)
            db, hb = eval_linear(rb, (pr, pt, s, d), def_b)
            self.assertEqual((da, db, ia, ib), (False, True, ha, hb))
        else:
            self.assertIsNone(res["leak_witness"])
        if res["tightened"] > 0:
            pr, pt, s, d, ia, ib = res["tight_witness"]
            da, ha = eval_linear(ra, (pr, pt, s, d), def_a)
            db, hb = eval_linear(rb, (pr, pt, s, d), def_b)
            self.assertEqual((da, db, ia, ib), (True, False, ha, hb))
        else:
            self.assertIsNone(res["tight_witness"])

    def test_oracle_200_random_miniworlds_default_deny(self) -> None:
        rng = random.Random(202601)
        for t in range(200):
            ra = gen_mini_policy(rng, rng.randint(2, 14))
            rb = list(ra) if t % 7 == 0 else gen_mini_policy(rng, rng.randint(2, 14))
            self._assert_miniworld_matches(ra, rb, False, False)

    def test_oracle_60_random_miniworlds_default_allow(self) -> None:
        rng = random.Random(202602)
        for _ in range(60):
            self._assert_miniworld_matches(gen_mini_policy(rng, 10), gen_mini_policy(rng, 10), True, True)

    def test_oracle_40_random_miniworlds_asymmetric_defaults(self) -> None:
        rng = random.Random(202603)
        for i in range(40):
            da, db = (False, True) if i % 2 == 0 else (True, False)
            self._assert_miniworld_matches(gen_mini_policy(rng, 8), gen_mini_policy(rng, 8), da, db)

    def test_oracle_60_random_miniworlds_shadow_exact_cover_sets(self) -> None:
        rng = random.Random(202604)
        src_base = int(ipaddress.IPv4Address("10.0.0.0"))
        dst_base = int(ipaddress.IPv4Address("172.16.0.0"))
        for _ in range(60):
            ra = gen_mini_policy(rng, rng.randint(4, 14))
            sh = {f["rule"]: f for f in wallproof.shadow_family(ra, 4)}
            hit = [False] * len(ra)
            cov = [set() for _ in range(len(ra))]
            for pr in (6, 17):
                for pt in range(8):
                    for s in range(src_base, src_base + 8):
                        for d in range(dst_base, dst_base + 8):
                            _, win = eval_linear(ra, (pr, pt, s, d), False)
                            if win >= 0:
                                hit[win] = True
                            for i, (_rid, _al, (rpr, rpt, rsrc, rdst)) in enumerate(ra):
                                if (rpr[0] <= pr < rpr[1] and rpt[0] <= pt < rpt[1]
                                        and rsrc[0] <= s < rsrc[1] and rdst[0] <= d < rdst[1]):
                                    if 0 <= win < i:
                                        cov[i].add(ra[win][0])
            for i, (rid, allow, _dims) in enumerate(ra):
                self.assertEqual(rid in sh, not hit[i])
                if not hit[i]:
                    self.assertEqual(set(sh[rid]["shadowed_by"]), cov[i])
                    self.assertEqual(sh[rid]["cooperative"], len(cov[i]) > 1)
                    by_actions = {ra[j][1] for j in range(i) if ra[j][0] in cov[i]}
                    self.assertEqual(sh[rid]["contradictory"], any(a != allow for a in by_actions))

    def test_oracle_any_proto_and_icmp_miniworld(self) -> None:
        rng = random.Random(202605)
        for _ in range(25):
            ra = gen_mini_policy(rng, 8, protos=((1, 2), (6, 7), (17, 18)))
            rb = gen_mini_policy(rng, 8, protos=((1, 2), (6, 7), (17, 18)))
            self._assert_miniworld_matches(ra, rb, False, False, protos=(1, 6, 17))

    def test_oracle_empty_policies_all_default_combinations(self) -> None:
        full_v4 = 256 * 65536 * (1 << 32) * (1 << 32)
        for da, db, el, et in [(False, False, 0, 0), (True, True, 0, 0),
                               (False, True, full_v4, 0), (True, False, 0, full_v4)]:
            rep = wallproof.run_diff([], [], da, db)
            self.assertEqual((rep["families"][0]["leaked"], rep["families"][0]["tightened"]), (el, et))
            self.assertEqual(rep["verdict"], "EQUIVALENT" if da == db else "NOT_EQUIVALENT")


class CiscoIOSHostileParserTests(unittest.TestCase):
    def test_cisco_all_33_contiguous_wildcards(self) -> None:
        for prefix in range(33):
            wc_int = (1 << (32 - prefix)) - 1
            wc_str = str(ipaddress.IPv4Address(wc_int))
            cisco = f"permit tcp 10.0.0.0 {wc_str} any eq 443"
            compact = f"allow tcp 10.0.0.0/{prefix} any 443"
            rep = wallproof.run_diff(wallproof.parse_policy(cisco), wallproof.parse_policy(compact))
            self.assertEqual(rep["verdict"], "EQUIVALENT", f"mismatch at /{prefix} ({wc_str})")

    def test_cisco_nonzero_host_bits_masked_canonically(self) -> None:
        a = wallproof.parse_policy("permit tcp 10.4.12.7 0.0.0.3 host 172.16.0.9 eq 8443")
        b = wallproof.parse_policy("allow tcp 10.4.12.4/30 172.16.0.9/32 8443")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT")

    def test_cisco_rejects_non_contiguous_wildcards(self) -> None:
        for bad_wc in ("0.0.255.0", "0.0.0.2", "128.0.0.0", "0.255.0.255", "255.0.0.0", "0.0.1.254"):
            with self.assertRaises(ValueError, msg=f"accepted non-contiguous wildcard {bad_wc}"):
                wallproof.parse_policy(f"permit ip 10.0.0.0 {bad_wc} any")

    def test_cisco_trailing_log_and_log_input(self) -> None:
        a = wallproof.parse_policy("10 deny tcp 10.0.0.0 0.0.0.255 any eq 22 log\n20 permit ip any any log-input")
        b = wallproof.parse_policy("deny tcp 10.0.0.0/24 any 22\nallow any any4 any4 any")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT")

    def test_cisco_headers_comments_and_remarks(self) -> None:
        text = """
        ! top comment
        # hash comment
        ip access-list extended PROD_IN
         remark allow web traffic
         10 remark numbered remark with log
         15 permit tcp any any eq https ! inline comment
        ipv6 access-list PROD_V6
         20 permit tcp 2001:db8::/32 any6 eq 443 # inline hash
        """
        rules = wallproof.parse_policy(text)
        self.assertEqual([r[0] for r in rules], ["#15", "#20"])
        numbered = wallproof.parse_policy("access-list 101 remark legacy remark\naccess-list 101 permit ip any any\n")
        self.assertEqual(len(numbered), 1)

    def test_cisco_numbered_and_extended_prefixes(self) -> None:
        a = wallproof.parse_policy("access-list 101 permit tcp any any eq 443\naccess-list 101 extended deny ip any any")
        b = wallproof.parse_policy("allow tcp any4 any4 443\ndeny any any4 any4 any")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT")

    def test_cisco_rejects_standard_acl_without_proto_dst(self) -> None:
        with self.assertRaises(ValueError):
            wallproof.parse_policy("access-list 10 standard permit 10.0.0.0 0.0.0.255")

    def test_cisco_named_ports_and_operators(self) -> None:
        pairs = [
            ("permit tcp any any eq ssh", "allow tcp any any 22"),
            ("permit tcp any any eq smtp", "allow tcp any any 25"),
            ("permit udp any any eq domain", "allow udp any any 53"),
            ("permit udp any any eq dns", "allow udp any any 53"),
            ("permit tcp any any eq http", "allow tcp any any 80"),
            ("permit tcp any any eq www", "allow tcp any any 80"),
            ("permit tcp any any eq https", "allow tcp any any 443"),
            ("permit tcp any any range http https", "allow tcp any any 80-443"),
            ("permit tcp any any gt 1023", "allow tcp any any 1024-65535"),
            ("permit tcp any any lt 1024", "allow tcp any any 0-1023"),
        ]
        for cisco, compact in pairs:
            rep = wallproof.run_diff(wallproof.parse_policy(cisco), wallproof.parse_policy(compact))
            self.assertEqual(rep["verdict"], "EQUIVALENT", f"mismatch: {cisco} vs {compact}")

    def test_cisco_port_boundaries_0_and_65535(self) -> None:
        self.assertEqual(wallproof.parse_port(["eq", "0"]), (0, 1))
        self.assertEqual(wallproof.parse_port(["eq", "65535"]), (65535, 65536))
        self.assertEqual(wallproof.parse_port(["gt", "65534"]), (65535, 65536))
        self.assertEqual(wallproof.parse_port(["lt", "1"]), (0, 1))
        self.assertEqual(wallproof.parse_port(["range", "0", "65535"]), (0, 65536))

    def test_cisco_rejects_invalid_port_clauses(self) -> None:
        bad = [
            "permit tcp any any gt 65535",
            "permit tcp any any lt 0",
            "permit tcp any any range 443 80",
            "allow tcp any any 8080-80",
            "allow tcp any any 65536",
            "allow tcp any any -1",
            "permit tcp any any eq 80 extra",
            "permit tcp any any neq 22",
            "permit tcp any any range 80",
        ]
        for line in bad:
            with self.assertRaises(ValueError, msg=f"accepted invalid port clause: {line}"):
                wallproof.parse_policy(line)

    def test_cisco_rejects_all_stateful_and_l3_options(self) -> None:
        for kw in ("established", "reflect", "time-range", "neq", "dscp", "tos", "fragments"):
            with self.assertRaises(ValueError, msg=f"accepted unsupported keyword {kw}"):
                wallproof.parse_policy(f"permit tcp any any eq 443 {kw}")

    def test_cisco_rejects_source_port_clause(self) -> None:
        with self.assertRaises(ValueError):
            wallproof.parse_policy("permit tcp any eq 1024 any eq 80")

    def test_cisco_rejects_truncated_and_malformed_rules(self) -> None:
        for bad in ("permit", "permit tcp", "permit tcp any", "permit tcp any host", "10", "log", "dropit tcp any any"):
            with self.assertRaises(ValueError, msg=f"accepted malformed rule: {bad!r}"):
                wallproof.parse_policy(bad)

    def test_cisco_rejects_invalid_protocols(self) -> None:
        for proto in ("256", "-2", "sctp_bad", "foo"):
            with self.assertRaises(ValueError, msg=f"accepted invalid proto {proto}"):
                wallproof.parse_policy(f"allow {proto} any any any")

    def test_cisco_numeric_protocols_0_to_255(self) -> None:
        for p in (0, 1, 6, 17, 47, 50, 89, 255):
            r = wallproof.parse_policy(f"allow {p} 10.0.0.0/24 any any")
            self.assertEqual(r[0][3][0], (p, p + 1))
        r_v6 = wallproof.parse_policy("allow 58 2001:db8::/32 any6 any")
        self.assertEqual((r_v6[0][2], r_v6[0][3][0]), (6, (58, 59)))


class AwsJsonAndCrossVendorTests(unittest.TestCase):
    def test_aws_nacl_out_of_order_rule_numbers_sorted(self) -> None:
        nacl = json.dumps({"Entries": [
            {"RuleNumber": 300, "Protocol": "6", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "10.0.0.0/16", "PortRange": {"From": 0, "To": 65535}},
            {"RuleNumber": 100, "Protocol": "6", "RuleAction": "deny", "Egress": False,
             "CidrBlock": "10.0.1.0/24", "PortRange": {"From": 0, "To": 65535}},
            {"RuleNumber": 200, "Protocol": "6", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "10.0.1.5/32", "PortRange": {"From": 0, "To": 65535}},
        ]})
        rules = wallproof.parse_policy(nacl)
        self.assertEqual([r[0] for r in rules], ["NACL#100", "NACL#200", "NACL#300"])
        sh = wallproof.run_shadow(rules)
        self.assertEqual(len(sh), 1)
        self.assertEqual(sh[0]["rule"], "NACL#200")
        self.assertTrue(sh[0]["contradictory"])

    def test_aws_nacl_ingress_vs_egress_isolation_and_direction(self) -> None:
        nacl = json.dumps({"Entries": [
            {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "10.1.0.0/16", "PortRange": {"From": 443, "To": 443}},
            {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": True,
             "CidrBlock": "198.51.100.0/24", "PortRange": {"From": 80, "To": 80}},
        ]})
        r_in = wallproof.parse_policy(nacl, egress=False)
        r_out = wallproof.parse_policy(nacl, egress=True)
        self.assertEqual(wallproof.run_diff(r_in, wallproof.parse_policy("allow tcp 10.1.0.0/16 any4 443"))["verdict"], "EQUIVALENT")
        self.assertEqual(wallproof.run_diff(r_out, wallproof.parse_policy("allow tcp any4 198.51.100.0/24 80"))["verdict"], "EQUIVALENT")

    def test_aws_nacl_bundled_fixtures_ingress_and_egress(self) -> None:
        old_t = (FIX_DIR / "demo_aws_nacl_old.json").read_text("utf-8")
        new_t = (FIX_DIR / "demo_aws_nacl_new.json").read_text("utf-8")
        rep_in = wallproof.run_diff(wallproof.parse_policy(old_t, False), wallproof.parse_policy(new_t, False))
        self.assertEqual(rep_in["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(rep_in["families"][0]["leaked"], 0)
        self.assertEqual(rep_in["families"][1]["leaked"], 1 << 128)
        self.assertEqual(rep_in["families"][1]["leak_info"]["packet"], "2001:db8:dead::42 -> [::]:8443/tcp")

        rep_out = wallproof.run_diff(wallproof.parse_policy(old_t, True), wallproof.parse_policy(new_t, True))
        self.assertEqual(rep_out["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(rep_out["families"][0]["leaked"], (443 - 80) * (1 << 32) * (1 << 32))

    def test_aws_nacl_icmp_wildcard_allowed_specific_rejected(self) -> None:
        ok = json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "1", "RuleAction": "allow", "Egress": False,
                                      "CidrBlock": "0.0.0.0/0", "IcmpTypeCode": {"Type": -1, "Code": -1}}]})
        self.assertEqual(len(wallproof.parse_policy(ok)), 1)
        bad = json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "1", "RuleAction": "allow", "Egress": False,
                                       "CidrBlock": "0.0.0.0/0", "IcmpTypeCode": {"Type": 8, "Code": 0}}]})
        with self.assertRaises(ValueError):
            wallproof.parse_policy(bad)

    def test_aws_nacl_rejects_invalid_action_and_port_range(self) -> None:
        bad_act = json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "permit",
                                           "Egress": False, "PortRange": {"From": 80, "To": 80},
                                           "CidrBlock": "0.0.0.0/0"}]})
        bad_pt = json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow",
                                          "Egress": False, "CidrBlock": "0.0.0.0/0",
                                          "PortRange": {"From": 443, "To": 80}}]})
        no_cidr = json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow",
                                           "Egress": False, "PortRange": {"From": 80, "To": 80}}]})
        for raw, expected in (
            (bad_act, "RuleAction"),
            (bad_pt, "invalid port range"),
            (no_cidr, "missing CidrBlock"),
        ):
            with self.assertRaises(ValueError) as ctx:
                wallproof.parse_policy(raw)
            self.assertIn(expected, str(ctx.exception))

    def test_aws_sg_multiple_cidrs_and_all_traffic_minus_one(self) -> None:
        sg = json.dumps({"IpPermissions": [
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}]},
            {"IpProtocol": "udp", "FromPort": 0, "ToPort": 0, "IpRanges": [{"CidrIp": "192.168.1.0/24"}]},
            {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "172.16.0.0/16"}]},
        ]})
        rules = wallproof.parse_policy(sg)
        self.assertEqual(len(rules), 4)
        self.assertEqual(rules[2][3][1], (0, 1))

    def test_aws_sg_rejects_dynamic_group_and_prefix_list(self) -> None:
        for key, val in [("UserIdGroupPairs", [{"GroupId": "sg-abc"}]), ("PrefixListIds", [{"PrefixListId": "pl-123"}])]:
            sg = json.dumps({"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, key: val}]})
            with self.assertRaises(ValueError):
                wallproof.parse_policy(sg)
            sg_with_cidr = json.dumps({"IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                key: val,
            }]})
            with self.assertRaises(ValueError):
                wallproof.parse_policy(sg_with_cidr)

    def test_aws_sg_rejects_partial_minus_one_and_inverted_ports(self) -> None:
        for fp, tp in [(8, -1), (-1, 8), (443, 80), (-2, -2), (0, 65536)]:
            sg = json.dumps({"IpPermissions": [{"IpProtocol": "tcp", "FromPort": fp, "ToPort": tp,
                                                "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]})
            with self.assertRaises(ValueError, msg=f"accepted bad SG ports ({fp}, {tp})"):
                wallproof.parse_policy(sg)

    def test_aws_wrapper_and_bare_object_and_empty_list(self) -> None:
        for bad in ("{}", "[]", '{"NetworkAcls": []}', '{"SecurityGroups": []}', '{"Other": 1}'):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad)

    def test_cross_vendor_aws_sg_equals_cisco_ios_dual_stack(self) -> None:
        sg = wallproof.parse_policy((FIX_DIR / "demo_aws_sg.json").read_text("utf-8"))
        cisco = wallproof.parse_policy((FIX_DIR / "demo_cisco_equiv_sg.txt").read_text("utf-8"))
        rep = wallproof.run_diff(sg, cisco)
        self.assertEqual(rep["verdict"], "EQUIVALENT")
        self.assertEqual([f["af"] for f in rep["families"]], [4, 6])

    def test_cross_vendor_aws_nacl_equals_compact_acl(self) -> None:
        nacl = json.dumps({"Entries": [
            {"RuleNumber": 100, "Protocol": "6", "RuleAction": "deny", "Egress": False,
             "CidrBlock": "10.0.1.0/24", "PortRange": {"From": 443, "To": 443}},
            {"RuleNumber": 200, "Protocol": "6", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "10.0.0.0/16", "PortRange": {"From": 443, "To": 443}},
        ]})
        compact = "deny tcp 10.0.1.0/24 any4 443\nallow tcp 10.0.0.0/16 any4 443"
        self.assertEqual(wallproof.run_diff(wallproof.parse_policy(nacl), wallproof.parse_policy(compact))["verdict"], "EQUIVALENT")

    def test_aws_sg_egress_mode(self) -> None:
        sg = json.dumps({"SecurityGroups": [{"IpPermissionsEgress": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ]}]})
        rep = wallproof.run_diff(wallproof.parse_policy(sg, egress=True), wallproof.parse_policy("allow tcp any4 0.0.0.0/0 443"))
        self.assertEqual(rep["verdict"], "EQUIVALENT")


class DualStackIPv6AndShadowingTests(unittest.TestCase):
    def test_ipv6_full_space_boundaries(self) -> None:
        r_all = wallproof.parse_policy("allow any ::/0 ::/0 any")
        r_one = wallproof.parse_policy("allow tcp ::/128 ::1/128 0\nallow tcp ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 65535")
        rep_all = wallproof.run_diff([], r_all)
        self.assertEqual(rep_all["families"][1]["leaked"], 256 * 65536 * (1 << 128) * (1 << 128))
        rep_two = wallproof.run_diff([], r_one)
        self.assertEqual(rep_two["families"][1]["leaked"], 2)
        self.assertEqual(rep_two["families"][1]["leak_info"]["packet"], ":: -> [::1]:0/tcp")

    def test_ipv6_single_128_leak_in_100_rules(self) -> None:
        base = [f"allow tcp 2001:db8:{i:x}::/48 2001:db8:ff::/48 {2000 + i}" for i in range(100)]
        leak = list(base)
        leak.insert(50, "allow tcp 2001:db8:cafe::1/128 2001:db8:beef::2/128 9443")
        rep = wallproof.run_diff(wallproof.parse_policy("\n".join(base)), wallproof.parse_policy("\n".join(leak)))
        self.assertEqual(rep["families"][0]["leaked"], 0)
        self.assertEqual(rep["families"][1]["leaked"], 1)
        self.assertEqual(rep["families"][1]["leak_info"]["packet"], "2001:db8:cafe::1 -> [2001:db8:beef::2]:9443/tcp")

    def test_ipv6_strict_isolation_from_ipv4(self) -> None:
        a = wallproof.parse_policy("allow tcp any4 any4 443\nallow tcp 2001:db8::/32 any6 443")
        b = wallproof.parse_policy("allow tcp 0.0.0.0/0 0.0.0.0/0 443\nallow tcp 2001:db8::/32 ::/0 443")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT")

    def test_rejects_mixed_ipv4_ipv6_single_rule(self) -> None:
        for line in ("allow tcp 10.0.0.0/24 2001:db8::/32 443", "allow tcp 10.0.0.0/24 any6 443",
                     "allow tcp 2001:db8::1 any4 443"):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(line)

    def test_shadow_single_redundant_vs_contradictory(self) -> None:
        r_red = wallproof.parse_policy("allow tcp 10.0.0.0/16 any 443\nallow tcp 10.0.1.0/24 any 443")
        sh_red = wallproof.run_shadow(r_red)
        self.assertEqual((len(sh_red), sh_red[0]["cooperative"], sh_red[0]["contradictory"]), (1, False, False))

        r_con = wallproof.parse_policy("allow tcp 10.0.0.0/16 any 443\ndeny tcp 10.0.1.0/24 any 443")
        sh_con = wallproof.run_shadow(r_con)
        self.assertEqual((len(sh_con), sh_con[0]["cooperative"], sh_con[0]["contradictory"]), (1, False, True))

    def test_shadow_cooperative_2_way_ip_split(self) -> None:
        rules = wallproof.parse_policy("allow tcp 10.0.0.0/25 any 443\nallow tcp 10.0.0.128/25 any 443\ndeny tcp 10.0.0.0/24 any 443")
        sh = wallproof.run_shadow(rules)
        self.assertEqual(sh[0]["shadowed_by"], ["#1", "#2"])
        self.assertTrue(sh[0]["cooperative"] and sh[0]["contradictory"])

    def test_shadow_cooperative_3_way_port_and_proto_split(self) -> None:
        covered = "\n".join([
            "allow tcp 10.0.0.0/24 any 0-79",
            "allow tcp 10.0.0.0/24 any 80-442",
            "allow tcp 10.0.0.0/24 any 443-65535",
            "deny tcp 10.0.0.0/24 any any",
        ])
        sh = wallproof.run_shadow(wallproof.parse_policy(covered))
        self.assertEqual((len(sh), sh[0]["rule"], sh[0]["shadowed_by"]), (1, "#4", ["#1", "#2", "#3"]))

        gap = covered.replace("80-442", "81-442")
        self.assertEqual(wallproof.run_shadow(wallproof.parse_policy(gap)), [])

    def test_shadow_cooperative_4d_ipv6_split(self) -> None:
        rules = wallproof.parse_policy("\n".join([
            "allow tcp 2001:db8:0::/49 any6 443",
            "deny tcp 2001:db8:0:8000::/49 any6 443",
            "allow tcp 2001:db8:0::/48 any6 443",
        ]))
        sh = wallproof.run_shadow(rules)
        self.assertEqual(len(sh), 1)
        self.assertEqual((sh[0]["af"], sh[0]["rule"], sh[0]["shadowed_by"], sh[0]["cooperative"]),
                         (6, "#3", ["#1", "#2"], True))

    def test_shadow_almost_covered_single_host_gap_not_dead(self) -> None:
        # Cover 255 of 256 hosts in 10.0.0.0/24, leaving ONLY 10.0.0.255/32 uncovered
        rules = wallproof.parse_policy("\n".join([
            "allow tcp 10.0.0.0/25 any 443",
            "allow tcp 10.0.0.128/26 any 443",
            "allow tcp 10.0.0.192/27 any 443",
            "allow tcp 10.0.0.224/28 any 443",
            "allow tcp 10.0.0.240/29 any 443",
            "allow tcp 10.0.0.248/30 any 443",
            "allow tcp 10.0.0.252/31 any 443",
            "allow tcp 10.0.0.254/32 any 443",
            "deny tcp 10.0.0.0/24 any 443",
        ]))
        self.assertEqual(wallproof.run_shadow(rules), [])

    def test_shadow_empty_and_single_rule_policies(self) -> None:
        self.assertEqual(wallproof.run_shadow([]), [])
        self.assertEqual(wallproof.run_shadow(wallproof.parse_policy("allow tcp any any 443")), [])


class EquivalenceAlgebraAndInvariantsTests(unittest.TestCase):
    def test_equivalence_reflexivity_symmetry_and_swap(self) -> None:
        ra = wallproof.parse_policy((FIX_DIR / "demo_cisco_old.txt").read_text("utf-8"))
        rb = wallproof.parse_policy((FIX_DIR / "demo_cisco_new.txt").read_text("utf-8"))
        self.assertEqual(wallproof.run_diff(ra, ra)["verdict"], "EQUIVALENT")
        ab = wallproof.run_diff(ra, rb)["families"][0]
        ba = wallproof.run_diff(rb, ra)["families"][0]
        self.assertEqual(ab["leaked"], ba["tightened"])
        self.assertEqual(ab["tightened"], ba["leaked"])

    def test_cidr_aggregation_preserves_equivalence(self) -> None:
        split = "\n".join(f"allow tcp 10.1.0.{i * 32}/27 any 443" for i in range(8))
        merged = "allow tcp 10.1.0.0/24 any 443"
        self.assertEqual(wallproof.run_diff(wallproof.parse_policy(split), wallproof.parse_policy(merged))["verdict"], "EQUIVALENT")

    def test_rule_reordering_disjoint_rules_equivalent(self) -> None:
        lines = [f"allow tcp 10.0.{i}.0/24 172.16.0.0/24 {1000 + i}" for i in range(20)]
        rev = list(reversed(lines))
        self.assertEqual(wallproof.run_diff(wallproof.parse_policy("\n".join(lines)),
                                           wallproof.parse_policy("\n".join(rev)))["verdict"], "EQUIVALENT")

    def test_rule_reordering_overlapping_opposite_action_detected(self) -> None:
        a = wallproof.parse_policy("deny tcp 10.0.1.0/24 any 443\nallow tcp 10.0.0.0/16 any 443")
        b = wallproof.parse_policy("allow tcp 10.0.0.0/16 any 443\ndeny tcp 10.0.1.0/24 any 443")
        rep = wallproof.run_diff(a, b)
        self.assertEqual(rep["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(rep["families"][0]["leaked"], 256 * (1 << 32))

    def test_removing_shadowed_rule_preserves_equivalence(self) -> None:
        # Fundamental algebraic soundness property: P minus all dead rules == P
        ra = wallproof.parse_policy((FIX_DIR / "demo_cisco_old.txt").read_text("utf-8"))
        dead_ids = {s["rule"] for s in wallproof.run_shadow(ra)}
        self.assertTrue(dead_ids)
        pruned = [r for r in ra if r[0] not in dead_ids]
        self.assertEqual(wallproof.run_diff(ra, pruned)["verdict"], "EQUIVALENT")

    def test_cidr_collapse_merges_adjacent_leaked_subnets(self) -> None:
        rb = wallproof.parse_policy("allow tcp 10.5.0.0/25 172.16.0.1/32 443\nallow tcp 10.5.0.128/25 172.16.0.1/32 443")
        rep = wallproof.run_diff([], rb)
        self.assertEqual(rep["families"][0]["leaked_cidrs"], ["10.5.0.0/24"])

    def test_proto_any_minus_tcp_splits_correctly(self) -> None:
        a = wallproof.parse_policy("allow any 10.0.0.1/32 172.16.0.1/32 any")
        b = wallproof.parse_policy("allow tcp 10.0.0.1/32 172.16.0.1/32 any")
        rep = wallproof.run_diff(a, b)
        self.assertEqual((rep["families"][0]["leaked"], rep["families"][0]["tightened"]), (0, 255 * 65536))

    def test_witness_prefers_tcp_when_proto_is_any(self) -> None:
        rep = wallproof.run_diff([], wallproof.parse_policy("allow any 10.0.0.1/32 172.16.0.1/32 any"))
        self.assertTrue(rep["families"][0]["leak_info"]["packet"].endswith(":0/tcp"))


class SvgSecurityDeterminismAndCliTests(unittest.TestCase):
    def test_svg_escapes_html_and_xss_in_rule_ids(self) -> None:
        ra = [('<script>alert(1)</script>', False, 4, ((6, 7), (443, 444), (0x0a000001, 0x0a000002), (0x0a000002, 0x0a000003)))]
        rb = [('<b>#2</b>', True, 4, ((6, 7), (443, 444), (0x0a000001, 0x0a000002), (0x0a000002, 0x0a000003)))]
        rep = wallproof.run_diff(ra, rb)
        with tempfile.TemporaryDirectory() as td:
            svg_p = pathlib.Path(td) / "xss.svg"
            wallproof.render_svg(rep, svg_p, [{"rule": "<img src=x>", "action": "DENY", "shadowed_by": ["<svg/>"]}])
            raw = svg_p.read_text("utf-8")
            self.assertNotIn("<script>", raw)
            self.assertIn("&lt;script&gt;", raw)
            ET.fromstring(raw)  # Must parse as valid XML

    def test_svg_valid_xml_for_diff_equiv_mixed_and_ipv6(self) -> None:
        scenarios = [
            (wallproof.parse_policy((FIX_DIR / "demo_cisco_old.txt").read_text("utf-8")),
             wallproof.parse_policy((FIX_DIR / "demo_cisco_new.txt").read_text("utf-8"))),
            (wallproof.parse_policy("allow tcp any any 443"), wallproof.parse_policy("allow tcp any any 443")),
            (wallproof.parse_policy("allow any 10.0.0.1/32 172.16.0.1/32 any"),
             wallproof.parse_policy("allow tcp 10.0.0.1/32 172.16.0.1/32 any")),
            (wallproof.parse_policy((FIX_DIR / "demo_aws_nacl_old.json").read_text("utf-8")),
             wallproof.parse_policy((FIX_DIR / "demo_aws_nacl_new.json").read_text("utf-8"))),
        ]
        with tempfile.TemporaryDirectory() as td:
            for i, (ra, rb) in enumerate(scenarios):
                p = pathlib.Path(td) / f"map_{i}.svg"
                wallproof.render_svg(wallproof.run_diff(ra, rb), p)
                root = ET.fromstring(p.read_text("utf-8"))
                self.assertTrue(root.tag.endswith("svg"))

    def test_svg_mixed_cell_detection(self) -> None:
        ra = wallproof.parse_policy("allow tcp 10.0.0.0/24 172.16.0.1/32 443")
        rb = wallproof.parse_policy("allow tcp 10.0.0.0/24 172.16.0.2/32 443")
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "mixed.svg"
            wallproof.render_svg(wallproof.run_diff(ra, rb), p)
            text = p.read_text("utf-8")
            self.assertIn("MIXED", text)
            ET.fromstring(text)

    def test_svg_long_ipv6_clipped_safely(self) -> None:
        ra = []
        rb = wallproof.parse_policy("allow tcp 2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff/128 2001:db8:1111:2222:3333:4444:5555:6666/128 8443")
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "v6.svg"
            wallproof.render_svg(wallproof.run_diff(ra, rb), p)
            root = ET.fromstring(p.read_text("utf-8"))
            for el in root.iter():
                if el.tag.endswith("text") and el.text:
                    self.assertLessEqual(len(el.text), 100)

    def test_cli_demo_text_json_and_exit_code(self) -> None:
        out_txt, out_json = io.StringIO(), io.StringIO()
        with redirect_stdout(out_txt):
            rc1 = wallproof.main(["demo"])
        with redirect_stdout(out_json):
            rc2 = wallproof.main(["demo", "--json"])
        self.assertEqual((rc1, rc2), (1, 1))
        self.assertIn("10.4.12.4 -> 172.16.0.9:8443/tcp", out_txt.getvalue())
        self.assertIn("DEAD #70", out_txt.getvalue())
        data = json.loads(out_json.getvalue())
        self.assertEqual(data["shadowed"][0]["rule"], "#70")

    def test_cli_diff_equivalent_exit_0_and_not_equivalent_exit_1(self) -> None:
        sg = str(FIX_DIR / "demo_aws_sg.json")
        ci = str(FIX_DIR / "demo_cisco_equiv_sg.txt")
        old = str(FIX_DIR / "demo_cisco_old.txt")
        new = str(FIX_DIR / "demo_cisco_new.txt")
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(wallproof.main(["diff", sg, ci]), 0)
            self.assertEqual(wallproof.main(["diff", old, new]), 1)
            self.assertEqual(wallproof.main(["diff", old, old, "--default", "allow"]), 0)

    def test_cli_shadow_clean_exit_0_and_dead_exit_1(self) -> None:
        old = str(FIX_DIR / "demo_cisco_old.txt")
        new = str(FIX_DIR / "demo_cisco_new.txt")
        b1, b2 = io.StringIO(), io.StringIO()
        with redirect_stdout(b1):
            rc_dead = wallproof.main(["shadow", old, "--json"])
        with redirect_stdout(b2):
            rc_clean = wallproof.main(["shadow", new])
        self.assertEqual((rc_dead, rc_clean), (1, 0))
        self.assertEqual(json.loads(b1.getvalue())[0]["rule"], "#70")
        self.assertIn("0 shadowed", b2.getvalue())

    def test_cli_missing_files_returns_usage_error_exit_2(self) -> None:
        for argv in (["diff", str(FIX_DIR / "demo_cisco_old.txt")], ["shadow"]):
            err = io.StringIO()
            with redirect_stderr(err):
                with self.assertRaises(SystemExit) as cm:
                    wallproof.main(argv)
            self.assertEqual(cm.exception.code, 2)

    def test_cli_budget_exceeded_returns_exit_3_and_stderr(self) -> None:
        old = str(FIX_DIR / "demo_cisco_old.txt")
        new = str(FIX_DIR / "demo_cisco_new.txt")
        err = io.StringIO()
        with redirect_stderr(err):
            rc = wallproof.main(["diff", old, new, "--max-states", "2"])
        self.assertEqual(rc, 3)
        self.assertIn("INCONCLUSIVE", err.getvalue())

    def test_cli_egress_flag_end_to_end(self) -> None:
        old = str(FIX_DIR / "demo_aws_nacl_old.json")
        new = str(FIX_DIR / "demo_aws_nacl_new.json")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = wallproof.main(["diff", old, new, "--egress", "--json"])
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertGreater(payload["families"][0]["leaked"], 0)


class AdversarialPerformanceAndBudgetTests(unittest.TestCase):
    def test_adversarial_4d_hyper_checkerboard_triggers_budget_cleanly(self) -> None:
        # Genuine overlapping 3D/4D interval cross-product producing > 150 distinct FDD states
        lines_a = [f"{'allow' if (i + j) % 2 else 'deny'} tcp 10.0.{i}.0/24 172.16.{j}.0/24 {100 + i}-{120 + j}"
                   for i in range(15) for j in range(15)]
        lines_b = [f"{'allow' if i % 2 else 'deny'} tcp 10.0.{i}.0/23 172.16.{i}.0/23 {105 + i}-{130 + i}"
                   for i in range(15)]
        ra, rb = wallproof.parse_policy("\n".join(lines_a)), wallproof.parse_policy("\n".join(lines_b))
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_diff(ra, rb, max_states=150)

    def test_scale_250_dual_stack_rules_under_half_second(self) -> None:
        rng = random.Random(777)
        lines = [f"{'allow' if i % 3 else 'deny'} {rng.choice(['tcp', 'udp'])} 10.{i // 16}.{i % 16}.0/24 172.16.{i % 8}.0/24 {rng.choice([22, 53, 80, 443, 8443])}"
                 for i in range(220)]
        lines += [f"allow tcp 2001:db8:{i:x}::/48 2001:db8:ff::/48 {443 if i % 2 else 8443}" for i in range(30)]
        lines_b = list(lines)
        lines_b[111] = "allow tcp 10.99.99.4/30 172.16.0.9/32 8443"
        ra, rb = wallproof.parse_policy("\n".join(lines)), wallproof.parse_policy("\n".join(lines_b))
        t0 = time.perf_counter()
        rep = wallproof.run_diff(ra, rb)
        wallproof.run_shadow(ra)
        dt = time.perf_counter() - t0
        self.assertEqual(rep["verdict"], "NOT_EQUIVALENT")
        self.assertLess(dt, 0.5, f"250 dual-stack rules took {dt:.3f}s")

    def test_scale_500_rules_sparse_enterprise_acl(self) -> None:
        lines_a = [f"allow tcp 10.{i // 256}.{i % 256}.0/24 172.16.{i % 16}.0/24 {443 if i % 2 else 80}" for i in range(500)]
        lines_b = list(lines_a)
        lines_b[250] = "allow tcp 10.0.250.0/24 172.16.10.0/24 8443"
        ra, rb = wallproof.parse_policy("\n".join(lines_a)), wallproof.parse_policy("\n".join(lines_b))
        t0 = time.perf_counter()
        rep = wallproof.run_diff(ra, rb)
        dt = time.perf_counter() - t0
        self.assertEqual(rep["verdict"], "NOT_EQUIVALENT")
        self.assertLess(dt, 1.0, f"500 rules diff took {dt:.3f}s")

    def test_shadow_budget_exceeded_guard(self) -> None:
        ra = wallproof.parse_policy((FIX_DIR / "demo_cisco_old.txt").read_text("utf-8"))
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_shadow(ra, max_states=1)


class VerifierHardeningAndInvariantsTests(unittest.TestCase):
    def test_p0_af0_diff_transitivity_and_congruence(self) -> None:
        a = wallproof.parse_policy("allow tcp any any 443")
        b = wallproof.parse_policy("allow tcp any4 any4 443")
        c = wallproof.parse_policy("allow tcp any4 any4 443\ndeny udp 2001:db8::1/128 ::1/128 9999")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(wallproof.run_diff(b, c)["verdict"], "EQUIVALENT")
        self.assertEqual(wallproof.run_diff(a, c)["verdict"], "NOT_EQUIVALENT")

    def test_p0_af0_live_rule_not_falsely_shadowed(self) -> None:
        rules = wallproof.parse_policy("allow tcp 0.0.0.0/0 0.0.0.0/0 443\ndeny tcp any any 443\nallow tcp ::/0 ::/0 443")
        sh = wallproof.run_shadow(rules)
        self.assertEqual([s["rule"] for s in sh], ["#3"])
        pruned = [r for r in rules if r[0] not in {s["rule"] for s in sh}]
        self.assertEqual(wallproof.run_diff(rules, pruned)["verdict"], "EQUIVALENT")

    def test_p0_aws_sg_icmp_type_code_rejected(self) -> None:
        for fp, tp in [(3, 4), (0, 0), (8, 8)]:
            sg = json.dumps({"IpPermissions": [{"IpProtocol": "icmp", "FromPort": fp, "ToPort": tp,
                                                "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]})
            with self.assertRaises(ValueError, msg=f"accepted AWS SG ICMP ({fp}, {tp})"):
                wallproof.parse_policy(sg)

    def test_p0_aws_multi_object_wrapper_rejected(self) -> None:
        multi_sg = json.dumps({"SecurityGroups": [
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        ]})
        with self.assertRaises(ValueError):
            wallproof.parse_policy(multi_sg)

    def test_p1_cli_missing_file_and_bad_syntax_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc_nf = wallproof.main(["diff", "nonexistent_policy_file.txt", str(FIX_DIR / "demo_cisco_new.txt")])
            rc_eg = wallproof.main(["diff", str(FIX_DIR / "demo_aws_sg.json"), str(FIX_DIR / "demo_aws_sg.json"), "--egress"])
        self.assertEqual((rc_nf, rc_eg), (2, 2))
        self.assertIn("ERROR:", err.getvalue())

    def test_p1_bare_ipv4_src_with_bare_ipv4_and_cidr_dst(self) -> None:
        r1 = wallproof.parse_policy("allow tcp 10.0.0.1 172.16.0.1 443")
        r2 = wallproof.parse_policy("allow tcp 10.0.0.1 172.16.0.1/32 443")
        r3 = wallproof.parse_policy("allow tcp 10.0.0.1/32 172.16.0.1/32 443")
        self.assertEqual(wallproof.run_diff(r1, r3)["verdict"], "EQUIVALENT")
        self.assertEqual(wallproof.run_diff(r2, r3)["verdict"], "EQUIVALENT")

    def test_p1_malformed_aws_json_raises_value_error_not_crash(self) -> None:
        cases = [
            '{"Entries":[{"Protocol":"6","RuleAction":"allow","Egress":false,"CidrBlock":"10.0.0.0/8","PortRange":{"From":80,"To":80}}]}',
            '{"Entries":[{"RuleNumber":100,"Protocol":"6","RuleAction":null,"Egress":false,"CidrBlock":"10.0.0.0/8","PortRange":{"From":80,"To":80}}]}',
            '{"Entries":[{"RuleNumber":100,"RuleAction":"allow","Egress":false,"CidrBlock":"10.0.0.0/8"}]}',
            '{"Entries":[{"RuleNumber":100,"Protocol":"6","RuleAction":"allow","Egress":false,"CidrBlock":"10.0.0.0/8","PortRange":{"From":443}}]}',
            '{"Entries":[{"RuleNumber":100,"Protocol":"1","RuleAction":"allow","Egress":false,"CidrBlock":"10.0.0.0/8","IcmpTypeCode":{"Type":null,"Code":null}}]}',
            '{"Entries":null}',
            '{"NetworkAcls":123}',
            '{"IpPermissions":[{"IpProtocol":"tcp","FromPort":443,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]}',
            '{"IpPermissions":[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":null}]}',
        ]
        for raw in cases:
            with self.assertRaises(ValueError, msg=f"did not raise ValueError on {raw}"):
                wallproof.parse_policy(raw)

    def test_p1_case_insensitive_any_port_and_gt_lt_bounds(self) -> None:
        a = wallproof.parse_policy("ALLOW TCP ANY ANY ANY")
        b = wallproof.parse_policy("allow tcp any any any")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT")
        for bad in ("permit tcp any any gt -1", "permit tcp any any lt 65536"):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad)

    def test_p1_128_tight_boxes_never_starve_leak_cidrs_or_svg(self) -> None:
        ra = wallproof.parse_policy("\n".join(f"allow tcp 10.0.0.1/32 172.16.0.1/32 {p}" for p in range(1, 135)))
        rb = wallproof.parse_policy("allow tcp 10.9.9.9/32 172.16.0.9/32 443")
        rep = wallproof.run_diff(ra, rb)
        self.assertEqual(rep["families"][0]["leaked_cidrs"], ["10.9.9.9/32"])
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "leak.svg"
            wallproof.render_svg(rep, p)
            self.assertIn("LEAK", p.read_text("utf-8"))

    def test_p1_svg_renders_leak_beyond_48_boxes(self) -> None:
        lines = [f"allow tcp 10.0.0.2/32 172.16.0.{i}/32 1" for i in range(1, 48)]
        lines += ["allow tcp 10.0.0.1/32 172.16.0.1/32 2", "allow tcp 10.0.0.2/32 172.16.0.1/32 2"]
        rep = wallproof.run_diff([], wallproof.parse_policy("\n".join(lines)))
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "b49.svg"
            wallproof.render_svg(rep, p)
            svg = p.read_text("utf-8")
            self.assertIn("10.0.0.2/32", svg)
            row2 = svg.split("10.0.0.2/32")[1].split("10.0.0.1/32")[0]
            self.assertEqual(row2.count(">LEAK<"), 2)
            self.assertNotIn(">OK<", row2)

    def test_p1_leaf_heavy_policy_no_cache_eviction_or_spurious_budget(self) -> None:
        ra = wallproof.parse_policy("\n".join(f"allow tcp 10.0.{i // 256}.{i % 256}/32 any4 443" for i in range(272)))
        rb = wallproof.parse_policy("\n".join(f"allow tcp any4 172.16.{j // 256}.{j % 256}/32 443" for j in range(270)))
        rep = wallproof.run_diff(ra, rb, max_states=400)
        self.assertEqual(rep["verdict"], "NOT_EQUIVALENT")
        self.assertLessEqual(rep["families"][0]["states"], 350)

    def test_p2_cisco_ipv6_proto_bom_and_empty_remark(self) -> None:
        text = "\ufeffipv6 access-list V6_IN\n remark\n 10 deny ipv6 any any\n"
        rules = wallproof.parse_policy(text)
        self.assertEqual((len(rules), rules[0][2]), (1, 6))
        num_rules = wallproof.parse_policy("access-list 101 remark\naccess-list 101 deny ip any any\n")
        self.assertEqual((len(num_rules), num_rules[0][2]), (1, 4))

    def test_p2_rejects_integer_cidr_duplicate_nacl_and_icmp_port(self) -> None:
        int_cidr = (
            '{"Entries":[{"RuleNumber":100,"Protocol":"6","RuleAction":"allow","Egress":false,'
            '"PortRange":{"From":80,"To":80},"CidrBlock":167772160}]}'
        )
        dup_nacl = (
            '{"Entries":[{"RuleNumber":100,"Protocol":"6","RuleAction":"allow","Egress":false,'
            '"PortRange":{"From":80,"To":80},"CidrBlock":"10.0.0.0/8"},'
            '{"RuleNumber":100,"Protocol":"6","RuleAction":"deny","Egress":false,'
            '"PortRange":{"From":80,"To":80},"CidrBlock":"10.0.0.0/8"}]}'
        )
        for raw, expected in (
            (int_cidr, "non-empty CIDR string"),
            (dup_nacl, "duplicate AWS NACL RuleNumber"),
            ("allow icmp 10.0.0.0/24 any 8", "only valid for TCP/UDP"),
        ):
            with self.assertRaises(ValueError) as ctx:
                wallproof.parse_policy(raw)
            self.assertIn(expected, str(ctx.exception))

    def test_p2_svg_dual_stack_prioritizes_leak_and_compacts_huge_counts(self) -> None:
        ra = wallproof.parse_policy("allow tcp 10.0.0.0/24 any4 22")
        rb = wallproof.parse_policy("allow tcp 2001:db8:dead::42/128 any6 8443")
        rep = wallproof.run_diff(ra, rb)
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "dual.svg"
            wallproof.render_svg(rep, p, [
                {"rule": "#70", "action": "DENY", "shadowed_by": ["#50", "#60"]},
                {"rule": "#75", "action": "DENY", "shadowed_by": ["#50"]},
            ])
            svg = p.read_text("utf-8")
            self.assertIn("2001:db8:dead::42", svg)
            self.assertIn("v4: 0L/2^40T, v6: 2^128L/0T", svg)
            self.assertIn("(+1)", svg)
            ET.fromstring(svg)

    def test_p2_cli_rejects_extra_positional_args_exit_2(self) -> None:
        for argv in (["demo", "extra.txt"], ["diff", "a", "b", "c"], ["shadow", "a", "b"]):
            err = io.StringIO()
            with redirect_stderr(err):
                with self.assertRaises(SystemExit) as cm:
                    wallproof.main(argv)
            self.assertEqual(cm.exception.code, 2)

    def test_verify_bundled_invariants_pass_old_and_fail_new(self) -> None:
        old_p = str(FIX_DIR / "demo_cisco_old.txt")
        new_p = str(FIX_DIR / "demo_cisco_new.txt")
        inv_p = str(FIX_DIR / "demo_invariants.txt")
        b_pass, b_fail = io.StringIO(), io.StringIO()
        with redirect_stdout(b_pass):
            rc_pass = wallproof.main(["verify", old_p, inv_p])
        with redirect_stdout(b_fail):
            rc_fail = wallproof.main(["verify", new_p, inv_p, "--json"])
        self.assertEqual((rc_pass, rc_fail), (0, 1))
        self.assertIn("Verdict: PASS", b_pass.getvalue())
        data = json.loads(b_fail.getvalue())
        self.assertEqual(data["verdict"], "FAIL")
        self.assertEqual([r["passed"] for r in data["results"]], [False, True, False])
        self.assertEqual(data["results"][0]["witness"]["packet"], "10.4.12.4 -> 172.16.0.9:8443/tcp")
        self.assertEqual(data["results"][2]["witness"]["packet"], "10.9.0.0 -> 172.16.0.9:22/tcp")

    def test_verify_dual_stack_ipv6_and_default_allow(self) -> None:
        rules = wallproof.parse_policy("deny tcp 2001:db8:bad::/48 any6 22\nallow tcp 2001:db8::/32 any6 443")
        specs = wallproof.parse_policy("deny tcp 2001:db8:bad::1/128 ::1/128 22\nallow tcp 2001:db8:1::1/128 ::1/128 443")
        self.assertEqual(wallproof.run_verify(rules, specs)["verdict"], "PASS")
        self.assertEqual(wallproof.run_verify([], wallproof.parse_policy("allow tcp 10.0.0.1/32 10.0.0.2/32 80"), True)["verdict"], "PASS")

    def test_verify_differential_oracle_20_random_worlds(self) -> None:
        rng = random.Random(202699)
        src_base = int(ipaddress.IPv4Address("10.0.0.0"))
        dst_base = int(ipaddress.IPv4Address("172.16.0.0"))
        for _ in range(20):
            ra = [(rid, al, 4, dims) for rid, al, dims in gen_mini_policy(rng, 8)]
            sp = [(rid, al, 4, dims) for rid, al, dims in gen_mini_policy(rng, 3)]
            res = wallproof.run_verify(ra, sp)
            self.assertEqual(len(res["results"]), len(sp))
            raw_ra = [(rid, al, dims) for rid, al, _af, dims in ra]
            for item, (_srid, want, _saf, (spr, spt, ssrc, sdst)) in zip(res["results"], sp):
                brute_viol = 0
                for pr in range(spr[0], spr[1]):
                    for pt in range(spt[0], spt[1]):
                        for s in range(ssrc[0], ssrc[1]):
                            for d in range(sdst[0], sdst[1]):
                                da, _ = eval_linear(raw_ra, (pr, pt, s, d), False)
                                if da != want:
                                    brute_viol += 1
                self.assertEqual(item["violations"], brute_viol)
                self.assertEqual(item["passed"], brute_viol == 0)

    def test_r2_p0_shadow_duplicate_rule_ids_never_collide(self) -> None:
        # Case A: unnumbered line #1 colliding with explicit sequence number 1.
        sh_a = wallproof.run_shadow(wallproof.parse_policy("allow tcp 10.0.0.0/24 any 443\n1 allow tcp 10.0.0.1/32 any 443\n"))
        self.assertEqual(len(sh_a), 1)
        self.assertEqual((sh_a[0]["rule"], sh_a[0]["action"], sh_a[0]["shadowed_by"]), ("#1", "ALLOW", ["#1"]))
        # Case B: dual-stack Cisco ACL with duplicate sequence #20 (v4 dead, v6 live).
        acl_b = (
            "ip access-list extended A\n"
            " 10 permit tcp 10.0.0.0 0.0.0.255 any eq 443\n"
            " 20 deny tcp host 10.0.0.5 any eq 443\n"
            "ipv6 access-list B\n"
            " 20 permit tcp host 2001:db8::9 any eq 80\n"
        )
        sh_b = wallproof.run_shadow(wallproof.parse_policy(acl_b))
        self.assertEqual(len(sh_b), 1)
        self.assertEqual((sh_b[0]["rule"], sh_b[0]["action"], sh_b[0]["contradictory"]), ("#20", "DENY", True))
        # Case C: live dual-stack af=0 #10 colliding with dead IPv4/IPv6 #10 rules.
        acl_c = "10 allow tcp any any 80\n10 allow tcp 10.0.0.0/24 any 80\n10 allow tcp 2001:db8::/32 any 80\n"
        sh_c = wallproof.run_shadow(wallproof.parse_policy(acl_c))
        self.assertEqual(len(sh_c), 2)
        self.assertEqual([x["af"] for x in sh_c], [4, 6])

    def test_r2_p0_shadow_duplicate_id_cooperative_cover(self) -> None:
        acl = (
            "10 allow tcp 10.0.0.0/25 any 443\n"
            "10 allow tcp 10.0.0.128/25 any 443\n"
            "20 allow tcp 10.0.0.0/24 any 443\n"
        )
        sh = wallproof.run_shadow(wallproof.parse_policy(acl))
        self.assertEqual(len(sh), 1)
        self.assertTrue(sh[0]["cooperative"])
        self.assertEqual(sh[0]["shadowed_by"], ["#10", "#10"])
        dual = (
            "10 allow tcp any4 any4 443\n"
            "10 allow tcp any6 any6 443\n"
            "20 allow tcp any any 443\n"
        )
        sh_dual = wallproof.run_shadow(wallproof.parse_policy(dual))
        self.assertEqual(len(sh_dual), 1)
        self.assertTrue(sh_dual[0]["cooperative"])
        self.assertEqual(sh_dual[0]["shadowed_by"], ["#10", "#10"])

    def test_r2_p1_compact_bare_ipv4_host_pairs_with_any_port(self) -> None:
        a = wallproof.parse_policy("allow tcp 10.0.0.1 172.16.0.1 any")
        b = wallproof.parse_policy("allow tcp 10.0.0.1/32 172.16.0.1/32 any")
        self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT")
        bcast = wallproof.parse_policy("allow udp 10.0.0.1 255.255.255.255 any")
        bcast_exp = wallproof.parse_policy("allow udp 10.0.0.1/32 255.255.255.255/32 any")
        self.assertEqual(wallproof.run_diff(bcast, bcast_exp)["verdict"], "EQUIVALENT")
        self.assertEqual(wallproof.run_diff(bcast, wallproof.parse_policy("allow udp any4 any4 any"))["verdict"], "NOT_EQUIVALENT")
        zero = wallproof.parse_policy("allow icmp 10.0.0.1 0.0.0.0 any")
        zero_exp = wallproof.parse_policy("allow icmp 10.0.0.1/32 0.0.0.0/32 any")
        self.assertEqual(wallproof.run_diff(zero, zero_exp)["verdict"], "EQUIVALENT")
        cisco_wc = wallproof.parse_policy("permit tcp 10.0.0.0 0.0.0.255 any eq 443")
        self.assertEqual(wallproof.run_diff(cisco_wc, wallproof.parse_policy("allow tcp 10.0.0.0/24 any 443"))["verdict"], "EQUIVALENT")
        with self.assertRaises(ValueError):
            wallproof.parse_policy("permit tcp 10.0.0.1 172.16.0.1 any")

    def test_r2_p2_json_infinity_raises_value_error_not_overflow(self) -> None:
        nacl_inf = '{"Entries":[{"RuleNumber":1e309,"Protocol":"6","RuleAction":"allow","CidrBlock":"10.0.0.0/8"}]}'
        sg_inf = '{"IpPermissions":[{"IpProtocol":"tcp","FromPort":1e309,"ToPort":443,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]}'
        for raw in (nacl_inf, sg_inf):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(raw)

    def test_r2_p2_cli_rejects_svg_on_shadow_and_verify(self) -> None:
        old_p = str(FIX_DIR / "demo_cisco_old.txt")
        inv_p = str(FIX_DIR / "demo_invariants.txt")
        with tempfile.TemporaryDirectory() as td:
            out_svg = pathlib.Path(td) / "should_not_exist.svg"
            for argv in (["shadow", old_p, "--svg", str(out_svg)], ["verify", old_p, inv_p, "--svg", str(out_svg)]):
                err = io.StringIO()
                with redirect_stderr(err):
                    with self.assertRaises(SystemExit) as cm:
                        wallproof.main(argv)
                self.assertEqual(cm.exception.code, 2)
                self.assertFalse(out_svg.exists())


if __name__ == "__main__":
    unittest.main()
