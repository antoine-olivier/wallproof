"""Hostile Linux iptables-save / ip6tables-save parser and OASIS SARIF 2.1.0 contract tests."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

import wallproof

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = str(REPO_ROOT / "wallproof.py")
FIXTURES = REPO_ROOT / "fixtures"


def _assert_valid_sarif_2_1_0(tc: unittest.TestCase, doc: dict) -> None:
    """Independent structural OASIS SARIF 2.1.0 schema validator (non-circular)."""
    tc.assertEqual(doc["version"], "2.1.0")
    tc.assertIn("sarif-schema-2.1.0.json", doc["$schema"])
    tc.assertIsInstance(doc["runs"], list)
    tc.assertEqual(len(doc["runs"]), 1)
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    tc.assertEqual(driver["name"], "wallproof")
    tc.assertIsInstance(driver["version"], str)
    rules = driver["rules"]
    tc.assertIsInstance(rules, list)
    valid_levels = {"error", "warning", "note", "none"}
    rule_ids = set()
    for rule_def in rules:
        tc.assertIsInstance(rule_def["id"], str)
        tc.assertIsInstance(rule_def["name"], str)
        tc.assertIsInstance(rule_def["shortDescription"]["text"], str)
        tc.assertIn(rule_def["defaultConfiguration"]["level"], valid_levels)
        tc.assertTrue(rule_def["helpUri"].startswith("https://"))
        rule_ids.add(rule_def["id"])
    tc.assertTrue({"WP001", "WP002", "WP003", "WP004"}.issubset(rule_ids))

    for res in run["results"]:
        tc.assertIn(res["ruleId"], rule_ids)
        r_idx = res["ruleIndex"]
        tc.assertIs(type(r_idx), int)
        tc.assertGreaterEqual(r_idx, 0)
        tc.assertLess(r_idx, len(rules))
        tc.assertEqual(rules[r_idx]["id"], res["ruleId"])
        tc.assertIn(res["level"], {"error", "warning", "note", "none"})
        if "kind" in res:
            tc.assertIn(res["kind"], {"notApplicable", "pass", "fail", "review", "open", "informational"})
        tc.assertIsInstance(res["message"]["text"], str)
        tc.assertGreater(len(res["message"]["text"]), 0)
        locs = res["locations"]
        tc.assertIsInstance(locs, list)
        tc.assertGreaterEqual(len(locs), 1)
        for loc in locs:
            phys = loc["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]
            tc.assertIsInstance(uri, str)
            tc.assertNotIn("\\", uri, "SARIF artifact URI must use forward slashes")
            if "region" in phys:
                start_line = phys["region"]["startLine"]
                tc.assertIs(type(start_line), int)
                tc.assertGreaterEqual(start_line, 1)


class LinuxIptablesSaveParserTests(unittest.TestCase):
    def test_iptables_cross_vendor_equivalence_with_cisco_and_aws_sg(self) -> None:
        ipt_old = wallproof.parse_policy((FIXTURES / "demo_iptables_equiv_cisco.rules").read_text(encoding="utf-8"))
        cisco_old = wallproof.parse_policy((FIXTURES / "demo_cisco_old.txt").read_text(encoding="utf-8"))
        cisco_new = wallproof.parse_policy((FIXTURES / "demo_cisco_new.txt").read_text(encoding="utf-8"))

        self.assertEqual(wallproof.run_diff(ipt_old, cisco_old)["verdict"], "EQUIVALENT")
        diff_new = wallproof.run_diff(ipt_old, cisco_new)
        self.assertEqual(diff_new["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(diff_new["families"][0]["leaked"], 4)
        self.assertEqual(diff_new["families"][0]["tightened"], 256)

        # Cross-vendor Linux iptables-save == AWS Security Group JSON (IPv4)
        sg_v4 = wallproof.parse_policy(json.dumps({
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }]
        }))
        ipt_v4 = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        self.assertEqual(wallproof.run_diff(ipt_v4, sg_v4)["verdict"], "EQUIVALENT")

    def test_iptables_chain_policy_accept_vs_drop_and_output_egress_chain(self) -> None:
        drop_pol = wallproof.parse_policy("*filter\n:INPUT DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
        accept_pol = wallproof.parse_policy("*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n")

        diff_in = wallproof.run_diff(drop_pol, accept_pol)
        self.assertEqual(diff_in["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(diff_in["families"][0]["leaked"], 1 << 88)

        # --egress selects OUTPUT chain cleanly
        out_a = wallproof.parse_policy("*filter\n:INPUT DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n", egress=True)
        out_b = wallproof.parse_policy("*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n", egress=True)
        diff_out = wallproof.run_diff(out_a, out_b)
        self.assertEqual(diff_out["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(diff_out["families"][0]["tightened"], 1 << 88)

        # Explicit --chain FORWARD works
        fwd = wallproof.parse_policy(
            "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -s 10.1.0.0/16 -p udp --dport 53 -j ACCEPT\nCOMMIT\n",
            chain="FORWARD",
        )
        self.assertEqual(len(fwd), 2)

    def test_iptables_multiport_port_ranges_reject_and_ip6tables(self) -> None:
        multi = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443,8000:8001 -j ACCEPT\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport :21 -j REJECT --reject-with tcp-reset\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 65530: -j DROP\n"
            "COMMIT\n"
        )
        equiv = wallproof.parse_policy(
            "allow tcp 10.0.0.0/8 any 80\n"
            "allow tcp 10.0.0.0/8 any 443\n"
            "allow tcp 10.0.0.0/8 any 8000-8001\n"
            "drop tcp 10.0.0.0/8 any 0-21\n"
            "drop tcp 10.0.0.0/8 any 65530-65535\n"
        )
        self.assertEqual(wallproof.run_diff(multi, equiv)["verdict"], "EQUIVALENT")

        # ip6tables-save IPv6 support
        v6_ipt = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 2001:db8::/32 -d fd00::1/128 -p tcp --dport 443 -j ACCEPT\n"
            "-A INPUT -p icmpv6 -j ACCEPT\n"
            "COMMIT\n"
        )
        v6_compact = wallproof.parse_policy(
            "allow tcp 2001:db8::/32 fd00::1/128 443\n"
            "allow icmpv6 any6 any6\n"
        )
        self.assertEqual(wallproof.run_diff(v6_ipt, v6_compact)["verdict"], "EQUIVALENT")

    def test_iptables_rejects_stateful_negation_nat_truncation_and_malformed(self) -> None:
        hostile_cases = [
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\n",  # Missing COMMIT
            "*filter\nCOMMIT\n*filter\nCOMMIT\n",  # Duplicate table
            "COMMIT\n",  # Orphan COMMIT
            "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp --dport 80 -j ACCEPT\nCOMMIT\n",  # Active NAT rule
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -m state --state NEW -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 22 -j DROP\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -i eth0 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --sport 1024:65535 --dport 443 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j CUSTOM_CHAIN\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j LOG\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport : -j ACCEPT\nCOMMIT\n",  # Ambiguous empty range
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p all --dport 80 -j ACCEPT\nCOMMIT\n",  # Port on proto all
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p icmp --dport 8 -j ACCEPT\nCOMMIT\n",  # Port on ICMP
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p ipv6 -j ACCEPT\nCOMMIT\n",  # Ambiguous ipv6 vs 41
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j DROP --reject-with tcp-reset\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -j ACCEPT\n-A INPUT -s 2001:db8::/32 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-I INPUT 1 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n",  # Imperative -I
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m multiport --dports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m comment --comment \"unclosed -j ACCEPT\nCOMMIT\n",
        ]
        for idx, raw in enumerate(hostile_cases):
            with self.subTest(case=idx, snippet=raw.splitlines()[-1][:55]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_r7_p0_iptables_table_af_propagates_to_addressless_rules_and_shadow(self) -> None:
        # Reproducer A: IPv4 iptables-save with address-less rule vs AWS SG must be EQUIVALENT
        ipt_v4 = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT\n"
            "-A INPUT -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        sg_v4 = wallproof.parse_policy(json.dumps({
            "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            ]
        }))
        self.assertEqual(wallproof.run_diff(ipt_v4, sg_v4)["verdict"], "EQUIVALENT")

        # Reproducer B: IPv6 ip6tables-save with address-less rule must not leak into IPv4
        ipt_v6 = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 2001:db8::/32 -p tcp --dport 22 -j ACCEPT\n"
            "-A INPUT -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        compact_v6 = wallproof.parse_policy(
            "allow tcp 2001:db8::/32 any6 22\n"
            "allow tcp any6 any6 443\n"
        )
        self.assertEqual(wallproof.run_diff(ipt_v6, compact_v6)["verdict"], "EQUIVALENT")

        # Reproducer C: IPv6 shadowed address-less rule must be detected as DEAD
        shadow_v6 = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s ::/0 -d ::/0 -p tcp --dport 443 -j DROP\n"
            "-A INPUT -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        dead = wallproof.run_shadow(shadow_v6)
        self.assertEqual(len(dead), 1)
        self.assertEqual(dead[0]["rule"], "IPT#4")

    def test_r7_p0_iptables_unknown_chain_fails_closed(self) -> None:
        raw = "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
        with self.assertRaises(ValueError):
            wallproof.parse_policy(raw, chain="INPTU")

    def test_r7_p1_iptables_multiport_comment_reject_with_ipv6_icmp_and_non_filter_policies(self) -> None:
        # Canonical ip6tables-save protocol 'ipv6-icmp' and inline COMMIT comment accepted
        ok_v6 = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -p ipv6-icmp -j ACCEPT\n"
            "COMMIT # end filter table\n"
        )
        self.assertEqual(len(ok_v6), 2)
        self.assertEqual(ok_v6[0][2], 6)

        bad_cases = [
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m multiport -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m multiport --dport 80 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m comment -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -j REJECT --reject-with -p\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p -1 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p any -j ACCEPT\nCOMMIT\n",
            "*nat\n:PREROUTING BOGUS [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
            "*nat\n:PREROUTING DROP [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
        ]
        for idx, raw in enumerate(bad_cases):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)


class Sarif210OutputContractTests(unittest.TestCase):
    def test_sarif_demo_diff_verify_and_shadow_conform_to_oasis_2_1_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)

            # 1. demo --sarif (produces WP001 leak error + WP002 tight warning + WP004 dead rule)
            demo_sarif = tmp_dir / "demo.sarif"
            p_demo = subprocess.run(
                [sys.executable, CLI, "demo", "--sarif", str(demo_sarif)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_demo.returncode, 1)
            doc_demo = json.loads(demo_sarif.read_text(encoding="utf-8"))
            _assert_valid_sarif_2_1_0(self, doc_demo)
            results = doc_demo["runs"][0]["results"]
            by_id = {r["ruleId"]: r for r in results}
            self.assertEqual(set(by_id.keys()), {"WP001", "WP002", "WP004"})
            self.assertEqual(by_id["WP001"]["level"], "error")
            self.assertEqual(by_id["WP002"]["level"], "warning")
            self.assertEqual(by_id["WP004"]["level"], "warning")  # contradictory dead rule #70

            # 2. equivalent diff --sarif -> 0 results, valid SARIF 2.1.0
            eq_sarif = tmp_dir / "equiv.sarif"
            p_eq = subprocess.run(
                [
                    sys.executable,
                    CLI,
                    "diff",
                    str(FIXTURES / "demo_iptables_equiv_cisco.rules"),
                    str(FIXTURES / "demo_cisco_old.txt"),
                    "--sarif",
                    str(eq_sarif),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_eq.returncode, 0)
            doc_eq = json.loads(eq_sarif.read_text(encoding="utf-8"))
            _assert_valid_sarif_2_1_0(self, doc_eq)
            self.assertEqual(doc_eq["runs"][0]["results"], [])

            # 3. verify FAIL --sarif -> WP003 errors
            ver_sarif = tmp_dir / "verify.sarif"
            p_ver = subprocess.run(
                [
                    sys.executable,
                    CLI,
                    "verify",
                    str(FIXTURES / "demo_cisco_new.txt"),
                    str(FIXTURES / "demo_invariants.txt"),
                    "--sarif",
                    str(ver_sarif),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ver.returncode, 1)
            doc_ver = json.loads(ver_sarif.read_text(encoding="utf-8"))
            _assert_valid_sarif_2_1_0(self, doc_ver)
            ver_results = doc_ver["runs"][0]["results"]
            self.assertEqual(len(ver_results), 2)
            self.assertTrue(all(r["ruleId"] == "WP003" and r["level"] == "error" for r in ver_results))

            # 4. shadow --sarif -> WP004
            sh_sarif = tmp_dir / "shadow.sarif"
            p_sh = subprocess.run(
                [sys.executable, CLI, "shadow", str(FIXTURES / "demo_cisco_old.txt"), "--sarif", str(sh_sarif)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_sh.returncode, 1)
            doc_sh = json.loads(sh_sarif.read_text(encoding="utf-8"))
            _assert_valid_sarif_2_1_0(self, doc_sh)
            self.assertEqual(len(doc_sh["runs"][0]["results"]), 1)
            self.assertEqual(doc_sh["runs"][0]["results"][0]["ruleId"], "WP004")

    def test_sarif_determinism_and_cli_error_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = pathlib.Path(tmp) / "a.sarif"
            p2 = pathlib.Path(tmp) / "b.sarif"
            subprocess.run([sys.executable, CLI, "demo", "--sarif", str(p1)], capture_output=True)
            subprocess.run([sys.executable, CLI, "demo", "--sarif", str(p2)], capture_output=True)
            self.assertEqual(p1.read_bytes(), p2.read_bytes(), "SARIF output must be byte-deterministic")

            # Empty --sarif "" or --chain "" rejected with exit 2
            self.assertEqual(subprocess.run([sys.executable, CLI, "demo", "--sarif", ""], capture_output=True).returncode, 2)
            self.assertEqual(subprocess.run([sys.executable, CLI, "demo", "--chain", "   "], capture_output=True).returncode, 2)
            # Unwritable SARIF path (existing directory) exits 2 cleanly
            self.assertEqual(subprocess.run([sys.executable, CLI, "demo", "--sarif", tmp], capture_output=True).returncode, 2)
            # Invalid SARIF command raises ValueError
            with self.assertRaises(ValueError):
                wallproof.build_sarif("invalid_cmd", "a.acl", {})

    def test_r7_p1_sarif_demo_shadow_file_uri_encoding_and_type_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            demo_sarif = pathlib.Path(tmp) / "demo.sarif"
            subprocess.run([sys.executable, CLI, "demo", "--sarif", str(demo_sarif)], capture_output=True)
            doc = json.loads(demo_sarif.read_text(encoding="utf-8"))
            by_id = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
            self.assertEqual(
                by_id["WP001"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "fixtures/demo_cisco_new.txt",
            )
            self.assertEqual(
                by_id["WP004"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "fixtures/demo_cisco_old.txt",
            )

        # RFC 3986 percent-encoding for relative paths with spaces/# and absolute file:/// URIs
        rep = wallproof.run_diff(
            wallproof.parse_policy("drop tcp 10.0.0.1/32 any 8443"),
            wallproof.parse_policy("allow tcp 10.0.0.1/32 any 8443"),
        )
        rel_doc = wallproof.build_sarif("diff", "dir with spaces/new #1.acl", rep)
        self.assertEqual(rel_doc["runs"][0]["results"][0]["level"], "error")
        rel_uri = rel_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(rel_uri, "dir%20with%20spaces/new%20%231.acl")

        abs_sample = pathlib.Path(REPO_ROOT) / "my folder" / "new #1.acl"
        abs_doc = wallproof.build_sarif("diff", str(abs_sample), rep)
        abs_uri = abs_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertTrue(abs_uri.startswith("file:///"))
        self.assertIn("my%20folder/new%20%231.acl", abs_uri)

        # Report type & empty target_file fail-closed guards
        with self.assertRaises(ValueError):
            wallproof.build_sarif("diff", "a.acl", [])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            wallproof.build_sarif("shadow", "a.acl", {})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            wallproof.build_sarif("diff", "", rep)


if __name__ == "__main__":
    unittest.main()
