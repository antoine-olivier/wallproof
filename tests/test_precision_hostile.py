"""Precision-lane hostile input, metamorphic law, and deterministic fuzzing test suite.

Organized explicitly around the four Precision attack classes:
  1. Empty inputs (policies, wrappers, specs)
  2. Malformed inputs (type confusion, non-ASCII digits, NUL/invalid UTF-8, bad budgets)
  3. Ambiguous inputs (duplicate JSON keys, dual IPv4/IPv6 CIDRs, mixed AWS schemas)
  4. Huge inputs (file size guard, 1,000-rule performance, exact 2^280 IPv6 integer math)
Plus non-circular algebraic/metamorphic verification and 1,000-input parser fuzzing.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import random
import subprocess
import sys
import tempfile
import time
import unittest

import wallproof

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = str(REPO_ROOT / "wallproof.py")


def _independent_eval_packet(
    rules: list[wallproof.Rule],
    af: int,
    proto: int,
    port: int,
    src_int: int,
    dst_int: int,
    default_allow: bool,
) -> tuple[bool, str]:
    """Completely independent linear first-match evaluator (non-circular oracle)."""
    for rid, allow, fam, (p_span, pt_span, s_span, d_span) in rules:
        if fam not in (0, af):
            continue
        if not (p_span[0] <= proto < p_span[1]):
            continue
        if not (pt_span[0] <= port < pt_span[1]):
            continue
        if s_span is not None and not (s_span[0] <= src_int < s_span[1]):
            continue
        if d_span is not None and not (d_span[0] <= dst_int < d_span[1]):
            continue
        return allow, rid
    return default_allow, "(def)"


def _parse_witness_packet(packet_str: str, af: int) -> tuple[int, int, int, int]:
    """Parse formatted witness 'src -> dst:port/proto' back into raw 4-tuple coordinates."""
    src_part, rest = packet_str.split(" -> ", 1)
    dst_port, proto_str = rest.rsplit("/", 1)
    if af == 6:
        dst_part, port_str = dst_port.rsplit("]:", 1)
        dst_part = dst_part.lstrip("[")
    else:
        dst_part, port_str = dst_port.rsplit(":", 1)
    proto = wallproof.PROTOS[proto_str][0] if proto_str in wallproof.PROTOS else int(proto_str)
    src_int = int(ipaddress.ip_address(src_part))
    dst_int = int(ipaddress.ip_address(dst_part))
    return proto, int(port_str), src_int, dst_int


def _random_policy(rng: random.Random, n_rules: int, include_v6: bool = True) -> list[wallproof.Rule]:
    """Generate a deterministic seeded random dual-stack policy for property testing."""
    protos = [(0, 256), (6, 7), (17, 18), (1, 2)]
    ports = [(0, 65536), (22, 23), (80, 81), (443, 444), (8000, 9000)]
    v4_cidrs = [None, "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.4/30", "172.16.0.0/12", "192.168.1.5/32"]
    v6_cidrs = [None, "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::1/128", "fd00::/8"]

    rules: list[wallproof.Rule] = []
    for i in range(1, n_rules + 1):
        allow = rng.choice([True, False])
        proto = rng.choice(protos)
        port = (0, 65536) if proto == (1, 2) else rng.choice(ports)
        fam = rng.choice([0, 4, 6] if include_v6 else [0, 4])
        if fam == 0:
            src, saf, dst, daf = None, 0, None, 0
        elif fam == 4:
            s_tok, d_tok = rng.choice(v4_cidrs), rng.choice(v4_cidrs)
            src, saf = wallproof.net_range(s_tok) if s_tok else (None, 0)
            dst, daf = wallproof.net_range(d_tok) if d_tok else (None, 0)
        else:
            s_tok, d_tok = rng.choice(v6_cidrs), rng.choice(v6_cidrs)
            src, saf = wallproof.net_range(s_tok) if s_tok else (None, 0)
            dst, daf = wallproof.net_range(d_tok) if d_tok else (None, 0)
        rules.append(wallproof.make_rule(f"R{i}", allow, proto, port, src, saf, dst, daf))
    return rules


class EmptyInputContractTests(unittest.TestCase):
    def test_empty_whitespace_and_comment_only_policies_parse_to_empty_rules(self) -> None:
        empty_inputs = [
            "",
            "   \n\t\r\n  ",
            "# compact comment only\n! cisco comment only\n",
            "\ufeff   \n! BOM + comment\n",
            "ip access-list extended EMPTY_V4\nipv6 access-list EMPTY_V6\n",
            "access-list 101 remark only remarks here\n",
        ]
        for text in empty_inputs:
            with self.subTest(text=text):
                parsed = wallproof.parse_policy(text)
                self.assertEqual(parsed, [])
                diff = wallproof.run_diff(parsed, [])
                self.assertEqual(diff["verdict"], "EQUIVALENT")
                self.assertEqual(wallproof.run_shadow(parsed), [])

    def test_empty_aws_nacl_and_sg_rule_lists_parse_cleanly(self) -> None:
        self.assertEqual(wallproof.parse_policy('{"Entries": []}'), [])
        self.assertEqual(wallproof.parse_policy('{"NetworkAcls": [{"Entries": []}]}'), [])
        self.assertEqual(wallproof.parse_policy('{"IpPermissions": []}'), [])
        self.assertEqual(wallproof.parse_policy('{"IpPermissionsEgress": []}', egress=True), [])
        self.assertEqual(wallproof.parse_policy('{"SecurityGroups": [{"IpPermissions": []}]}'), [])

    def test_empty_verify_specs_fails_loudly_to_prevent_vacuous_pass(self) -> None:
        policy = wallproof.parse_policy("allow tcp any any 443")
        with self.assertRaises(ValueError):
            wallproof.run_verify(policy, [])
        with tempfile.TemporaryDirectory() as tmp:
            p_file = pathlib.Path(tmp) / "p.acl"
            s_file = pathlib.Path(tmp) / "empty_specs.acl"
            p_file.write_text("allow tcp any any 443\n", encoding="utf-8")
            s_file.write_text("# comment only, no specs\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, CLI, "verify", str(p_file), str(s_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("ERROR:", proc.stderr)

    def test_empty_json_object_and_empty_array_rejected(self) -> None:
        for raw in ("{}", "[]", '{"NetworkAcls": []}', '{"SecurityGroups": []}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)


class MalformedInputContractTests(unittest.TestCase):
    def test_aws_nacl_rejects_string_egress_bool_coercion(self) -> None:
        for bad_egress in ("false", "true", 0, 1, None, []):
            doc = json.dumps({
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "Egress": bad_egress,
                    "CidrBlock": "10.0.0.0/8",
                }]
            })
            with self.subTest(egress=bad_egress):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(doc)

    def test_aws_nacl_rejects_empty_port_range_object(self) -> None:
        doc = json.dumps({
            "Entries": [{
                "RuleNumber": 100,
                "Protocol": "6",
                "RuleAction": "allow",
                "Egress": False,
                "CidrBlock": "10.0.0.0/8",
                "PortRange": {},
            }]
        })
        with self.assertRaises(ValueError):
            wallproof.parse_policy(doc)

    def test_aws_json_rejects_bool_and_float_integers(self) -> None:
        bad_docs = [
            {"Entries": [{"RuleNumber": True, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.0.0.0/8"}]},
            {"Entries": [{"RuleNumber": 100.9, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.0.0.0/8"}]},
            {
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": False, "To": 443},
                }]
            },
            {
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": 443, "To": 443.9},
                }]
            },
            {
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "1",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                    "IcmpTypeCode": {"Type": False, "Code": -1},
                }]
            },
            {
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": True,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }]
            },
            {
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 443.1,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }]
            },
            {
                "IpPermissions": [{
                    "IpProtocol": True,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }]
            },
        ]
        for idx, doc in enumerate(bad_docs):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(json.dumps(doc))

    def test_aws_nacl_rejects_out_of_range_rule_numbers(self) -> None:
        for valid_num in (1, 100, 32767):
            doc = json.dumps({
                "Entries": [{
                    "RuleNumber": valid_num,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                }]
            })
            self.assertEqual(len(wallproof.parse_policy(doc)), 1)

        for bad_num in (-100, 0, 32768, 999999):
            doc = json.dumps({
                "Entries": [{
                    "RuleNumber": bad_num,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                }]
            })
            with self.subTest(rule_number=bad_num):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(doc)

    def test_aws_json_rejects_nan_infinity_and_deep_nesting(self) -> None:
        for raw in (
            '{"Entries":[{"RuleNumber":NaN,"Protocol":"6","RuleAction":"allow","CidrBlock":"10.0.0.0/8"}]}',
            '{"Entries":[{"RuleNumber":Infinity,"Protocol":"6","RuleAction":"allow","CidrBlock":"10.0.0.0/8"}]}',
            '{"Entries":[{"RuleNumber":-Infinity,"Protocol":"6","RuleAction":"allow","CidrBlock":"10.0.0.0/8"}]}',
            "[" * 5000 + "]" * 5000,
        ):
            with self.subTest(prefix=raw[:25]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_parser_rejects_nul_bytes_invalid_utf8_and_non_ascii_digits(self) -> None:
        with self.assertRaises(ValueError):
            wallproof.parse_policy("allow tcp any any 443\x00")
        with self.assertRaises(ValueError):
            wallproof.parse_policy("allow \u0666 any any 443")  # Arabic-Indic 6
        with self.assertRaises(ValueError):
            wallproof.parse_policy("allow tcp any any \u0668\u0660")  # Arabic-Indic 80
        with self.assertRaises(ValueError):
            wallproof.parse_policy("allow \u00b2 any any")  # Superscript 2

        with tempfile.TemporaryDirectory() as tmp:
            bad_bin = pathlib.Path(tmp) / "binary.acl"
            bad_bin.write_bytes(b"\xff\xfe\x00\x80invalid-utf8")
            proc = subprocess.run(
                [sys.executable, CLI, "shadow", str(bad_bin)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("ERROR:", proc.stderr)

    def test_parser_rejects_ipv6_scope_ids_and_mismatched_aws_cidr_families(self) -> None:
        for bad_rule in (
            "allow tcp fe80::1%eth0 any 443",
            "allow tcp fe80::/64%eth0 any 443",
            "permit ipv6 host fe80::1%eth0 any",
        ):
            with self.subTest(rule=bad_rule):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad_rule)

        mismatched_aws = [
            {"Entries": [{"RuleNumber": 10, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "2001:db8::/32"}]},
            {"Entries": [{"RuleNumber": 10, "Protocol": "6", "RuleAction": "allow", "Ipv6CidrBlock": "10.0.0.0/8"}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "IpRanges": [{"CidrIp": "2001:db8::/32"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "IpRanges": [{"CidrIpv6": "2001:db8::/32"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "Ipv6Ranges": [{"CidrIpv6": "10.0.0.0/8"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "Ipv6Ranges": [{"CidrIp": "10.0.0.0/8"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "UserIdGroupPairs": False, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
        ]
        for idx, doc in enumerate(mismatched_aws):
            with self.subTest(aws_case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(json.dumps(doc))

    def test_cli_and_api_reject_non_positive_max_states_and_non_bool_defaults(self) -> None:
        for bad_ms in (0, -1, -100, True, False):
            with self.subTest(max_states=bad_ms):
                with self.assertRaises(ValueError):
                    wallproof.run_diff([], [], max_states=bad_ms)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.run_shadow([], max_states=bad_ms)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            wallproof.run_diff([], [], def_a="false")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            wallproof.run_verify([], wallproof.parse_policy("allow tcp any any 80"), def_allow="true")  # type: ignore[arg-type]

        for flag_val in ("0", "-5"):
            proc = subprocess.run(
                [sys.executable, CLI, "demo", "--max-states", flag_val],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)

    def test_cli_handles_unwritable_svg_path_and_module_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, CLI, "demo", "--svg", tmp],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("ERROR:", proc.stderr)

        mod_proc = subprocess.run(
            [sys.executable, "-m", "wallproof", "demo", "--json"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(mod_proc.returncode, 1)
        payload = json.loads(mod_proc.stdout)
        self.assertEqual(payload["verdict"], "NOT_EQUIVALENT")


class AmbiguousInputContractTests(unittest.TestCase):
    def test_aws_json_rejects_duplicate_keys_anti_smuggling(self) -> None:
        smuggled_nacl = (
            '{"Entries":[{"RuleNumber":100,"Protocol":"6",'
            '"RuleAction":"deny","RuleAction":"allow","CidrBlock":"0.0.0.0/0"}]}'
        )
        smuggled_top = '{"Entries":[],"Entries":[]}'
        for raw in (smuggled_nacl, smuggled_top):
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(ValueError) as ctx:
                    wallproof.parse_policy(raw)
                self.assertIn("duplicate JSON key", str(ctx.exception))

    def test_aws_json_rejects_dual_ipv4_and_ipv6_cidr_in_same_entry(self) -> None:
        dual_nacl = json.dumps({
            "Entries": [{
                "RuleNumber": 100,
                "Protocol": "6",
                "RuleAction": "allow",
                "CidrBlock": "10.0.0.0/8",
                "Ipv6CidrBlock": "2001:db8::/32",
            }]
        })
        dual_sg = json.dumps({
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "IpRanges": [{"CidrIp": "10.0.0.0/8", "CidrIpv6": "2001:db8::/32"}],
            }]
        })
        for raw in (dual_nacl, dual_sg):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(raw)

    def test_aws_json_rejects_mixed_nacl_and_sg_keys_or_wrappers(self) -> None:
        for doc in (
            {"NetworkAcls": [{"Entries": []}], "SecurityGroups": [{"IpPermissions": []}]},
            {"Entries": [], "IpPermissions": []},
            {"Entries": [], "IpPermissionsEgress": []},
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(json.dumps(doc))

    def test_cisco_rejects_ambiguous_extra_tokens_and_truncated_headers(self) -> None:
        for bad in (
            "ip access-list",
            "permit tcp any any log log",
            "access-list 100",
            "permit tcp 10.0.0.0 0.0.0.255 10.0.0.0 0.0.0.255 0.0.0.255",
            "ip bogus access-list extended MY_ACL",
        ):
            with self.subTest(line=bad):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad)


class HugeInputAndScaleContractTests(unittest.TestCase):
    def test_oversized_text_and_file_rejected_before_parsing_in_constant_time(self) -> None:
        too_big = "a" * (wallproof.models.MAX_INPUT_BYTES + 1)
        with self.assertRaises(ValueError):
            wallproof.parse_policy(too_big)

        with tempfile.TemporaryDirectory() as tmp:
            huge_path = pathlib.Path(tmp) / "huge.acl"
            with open(huge_path, "wb") as handle:
                handle.seek(wallproof.models.MAX_INPUT_BYTES + 1024)
                handle.write(b"\n")
            t0 = time.perf_counter()
            proc = subprocess.run(
                [sys.executable, CLI, "shadow", str(huge_path)],
                capture_output=True,
                text=True,
            )
            elapsed = time.perf_counter() - t0
            self.assertEqual(proc.returncode, 2)
            self.assertIn("safety limit", proc.stderr)
            self.assertLess(elapsed, 2.0)

    def test_1000_rule_dual_stack_policy_exact_diff_and_shadow_under_half_second(self) -> None:
        lines_old: list[str] = []
        for i in range(500):
            a, b = (i // 250) + 1, i % 250
            lines_old.append(f"{10 * i + 10} permit tcp 10.{a}.{b}.0 0.0.0.255 172.16.0.0 0.0.255.255 eq 443")
        for i in range(500):
            lines_old.append(f"{5010 + 10 * i} permit tcp 2001:db8:{i:x}::/48 fd00::/16 eq 443")
        lines_new = list(lines_old)
        # Single /128 IPv6 host leak injected into a 1,000-rule dual-stack policy!
        lines_new.insert(0, "5 permit tcp 2001:db8:dead::beef/128 fd00::1/128 eq 8443")

        rules_old = wallproof.parse_policy("\n".join(lines_old))
        rules_new = wallproof.parse_policy("\n".join(lines_new))
        self.assertEqual(len(rules_old), 1000)

        t0 = time.perf_counter()
        diff = wallproof.run_diff(rules_old, rules_new)
        shadows = wallproof.run_shadow(rules_old)
        elapsed = time.perf_counter() - t0

        self.assertEqual(diff["verdict"], "NOT_EQUIVALENT")
        v4, v6 = diff["families"]
        self.assertEqual((v4["leaked"], v4["tightened"]), (0, 0))
        self.assertEqual((v6["leaked"], v6["tightened"]), (1, 0))
        self.assertEqual(v6["leak_info"]["packet"], "2001:db8:dead::beef -> [fd00::1]:8443/tcp")
        self.assertEqual(shadows, [])
        self.assertLess(elapsed, 0.5)

    def test_ipv6_full_2_280_volume_exact_precision_no_float_rounding(self) -> None:
        all_v6 = wallproof.parse_policy("allow any any6 any6")
        minus_one_packet = wallproof.parse_policy(
            "drop tcp 2001:db8::1/128 2001:db8::2/128 443\nallow any any6 any6"
        )
        diff = wallproof.run_diff(all_v6, minus_one_packet)
        v6 = [f for f in diff["families"] if f["af"] == 6][0]
        self.assertEqual(v6["tightened"], 1)
        self.assertEqual(v6["leaked"], 0)
        full_diff = wallproof.run_diff([], all_v6)
        v6_full = [f for f in full_diff["families"] if f["af"] == 6][0]
        self.assertEqual(v6_full["leaked"], 1 << 280)


class AlgebraicAndPropertyFuzzingTests(unittest.TestCase):
    def test_metamorphic_algebraic_laws_200_seeded_random_policies(self) -> None:
        rng = random.Random(20261220)
        for trial in range(200):
            pol_a = _random_policy(rng, rng.randint(0, 10))
            pol_b = _random_policy(rng, rng.randint(0, 10))
            def_a = rng.choice([True, False])
            def_b = rng.choice([True, False])

            # 1. Reflexivity: diff(A, A) == EQUIVALENT
            refl = wallproof.run_diff(pol_a, pol_a, def_a, def_a)
            self.assertEqual(refl["verdict"], "EQUIVALENT", f"trial {trial}: reflexivity violated")

            # 2. Anti-symmetry: diff(A, B) vs diff(B, A)
            ab = wallproof.run_diff(pol_a, pol_b, def_a, def_b)
            ba = wallproof.run_diff(pol_b, pol_a, def_b, def_a)
            self.assertEqual(ab["verdict"], ba["verdict"])
            for fa, fb in zip(ab["families"], ba["families"]):
                self.assertEqual(fa["leaked"], fb["tightened"], f"trial {trial}: anti-symmetry leak/tight")
                self.assertEqual(fa["tightened"], fb["leaked"], f"trial {trial}: anti-symmetry tight/leak")

                # 3. Non-circular witness soundness: check EVERY witness with independent evaluator
                if fa["leak_info"]:
                    p, pt, s, d = _parse_witness_packet(fa["leak_info"]["packet"], fa["af"])
                    da, _ = _independent_eval_packet(pol_a, fa["af"], p, pt, s, d, def_a)
                    db, _ = _independent_eval_packet(pol_b, fa["af"], p, pt, s, d, def_b)
                    self.assertEqual((da, db), (False, True), f"trial {trial}: invalid leak witness")
                if fa["tight_info"]:
                    p, pt, s, d = _parse_witness_packet(fa["tight_info"]["packet"], fa["af"])
                    da, _ = _independent_eval_packet(pol_a, fa["af"], p, pt, s, d, def_a)
                    db, _ = _independent_eval_packet(pol_b, fa["af"], p, pt, s, d, def_b)
                    self.assertEqual((da, db), (True, False), f"trial {trial}: invalid tight witness")

            # 4. Default-flip action duality
            inv_a = [(rid, not allow, af, box) for rid, allow, af, box in pol_a]
            inv_b = [(rid, not allow, af, box) for rid, allow, af, box in pol_b]
            inv_ab = wallproof.run_diff(inv_a, inv_b, not def_a, not def_b)
            for fa, fi in zip(ab["families"], inv_ab["families"]):
                self.assertEqual(fa["leaked"], fi["tightened"], f"trial {trial}: duality failed")
                self.assertEqual(fa["tightened"], fi["leaked"], f"trial {trial}: duality failed")

            # 5. Shadow-deletion equivalence (under both default=deny and default=allow)
            dead_ids = {item["rule"] for item in wallproof.run_shadow(pol_a)}
            if dead_ids:
                pruned = [r for r in pol_a if r[0] not in dead_ids]
                self.assertEqual(wallproof.run_diff(pol_a, pruned, False, False)["verdict"], "EQUIVALENT")
                self.assertEqual(wallproof.run_diff(pol_a, pruned, True, True)["verdict"], "EQUIVALENT")

    def test_leaf_prune_popcount_at_most_one_invariant(self) -> None:
        rng = random.Random(4242)
        for _ in range(500):
            mask = rng.getrandbits(40)
            wild = mask | rng.getrandbits(40)  # leaf condition: mask == (mask & wild)
            pruned = wallproof.prune(mask, wild)
            self.assertLessEqual(pruned.bit_count(), 1)
            if mask:
                self.assertEqual(pruned, mask & -mask)

    def test_verify_soundness_and_completeness_against_independent_linear_oracle(self) -> None:
        """Non-circular bidirectional verify proof: checks BOTH FAIL (soundness) and PASS (completeness)."""
        rng = random.Random(777)
        mini_protos = [(6, 7), (17, 18)]
        mini_ports = [(80, 81), (443, 444), (0, 65536)]
        mini_ips = [(0, 1), (1, 2), (0, 4)]
        checked_pass = 0
        checked_fail = 0

        for trial in range(120):
            pol: list[wallproof.Rule] = []
            for i in range(1, rng.randint(1, 6)):
                pol.append(wallproof.make_rule(
                    f"P{i}", rng.choice([True, False]),
                    rng.choice(mini_protos), rng.choice(mini_ports),
                    rng.choice(mini_ips), 4, rng.choice(mini_ips), 4,
                ))
            spec = wallproof.make_rule(
                "S1", rng.choice([True, False]),
                rng.choice(mini_protos), rng.choice(mini_ports),
                rng.choice(mini_ips), 4, rng.choice(mini_ips), 4,
            )
            def_allow = rng.choice([True, False])
            res = wallproof.run_verify(pol, [spec], def_allow=def_allow)
            item = res["results"][0]
            want = spec[1]

            if not item["passed"]:
                checked_fail += 1
                self.assertIsNotNone(item["witness"])
                pkt = item["witness"]["packet"]
                p, pt, s, d = _parse_witness_packet(pkt, 4)
                spec_dec, spec_rid = _independent_eval_packet([spec], 4, p, pt, s, d, not want)
                pol_dec, _ = _independent_eval_packet(pol, 4, p, pt, s, d, def_allow)
                self.assertEqual(spec_rid, spec[0], f"trial {trial}: witness outside spec box")
                self.assertEqual(spec_dec, want)
                self.assertNotEqual(pol_dec, want, f"trial {trial}: witness did not violate spec")
            else:
                checked_pass += 1
                self.assertIsNone(item["witness"])
                # Exhaustively verify across the entire mini-world packet grid that 0 violations exist!
                for proto in (6, 17):
                    for port in (80, 443, 22):
                        for src in range(4):
                            for dst in range(4):
                                _, spec_rid = _independent_eval_packet([spec], 4, proto, port, src, dst, not want)
                                if spec_rid == spec[0]:
                                    pol_dec, _ = _independent_eval_packet(pol, 4, proto, port, src, dst, def_allow)
                                    self.assertEqual(
                                        pol_dec,
                                        want,
                                        f"trial {trial}: false PASS missed violation ({proto},{port},{src},{dst})",
                                    )

        self.assertGreater(checked_pass, 10, "Must exercise PASS (completeness) branch thoroughly")
        self.assertGreater(checked_fail, 10, "Must exercise FAIL (soundness) branch thoroughly")

    def test_r5_p1_aws_sg_missing_protocol_and_all_traffic_with_ports_rejected(self) -> None:
        bad_docs = [
            {"IpPermissions": [{"FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
            {"IpPermissions": [{"IpProtocol": "-1", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
            {
                "Entries": [{
                    "RuleNumber": 10,
                    "Protocol": "-1",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": 443, "To": 443},
                }]
            },
        ]
        for idx, doc in enumerate(bad_docs):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(json.dumps(doc))

    def test_r5_p1_icmp_negative_type_and_explicit_full_range_ports_rejected(self) -> None:
        bad_inputs = [
            json.dumps({
                "Entries": [{
                    "RuleNumber": 10,
                    "Protocol": "1",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                    "IcmpTypeCode": {"Type": -999, "Code": -2},
                }]
            }),
            json.dumps({
                "Entries": [{
                    "RuleNumber": 10,
                    "Protocol": "1",
                    "RuleAction": "allow",
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": 0, "To": 65535},
                }]
            }),
            json.dumps({
                "IpPermissions": [{
                    "IpProtocol": "icmp",
                    "FromPort": 0,
                    "ToPort": 65535,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }]
            }),
            "allow icmp 10.0.0.0/24 any 0-65535",
            "permit icmp 10.0.0.0 0.0.0.255 any range 0 65535",
        ]
        for idx, raw in enumerate(bad_inputs):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_r5_p1_truncated_standard_and_malformed_cisco_headers_rejected(self) -> None:
        for bad_hdr in (
            "ip access-list extended",
            "ip access-list standard MY_STD",
            "ip access-list bogus foo bar",
            "ipv6 access-list",
            "ipv6 access-list extended V6",
            "ipv6 access-list standard V6",
            "ipv6 access-list V6 EXTRA",
        ):
            with self.subTest(header=bad_hdr):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad_hdr)

    def test_r5_p1_direct_api_invalid_af_and_non_bool_egress_rejected(self) -> None:
        for bad_af in (0, 5, 99, True, False):
            with self.subTest(af=bad_af):
                with self.assertRaises(ValueError):
                    wallproof.family_rules([], bad_af)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.diff_family([], [], False, False, af=bad_af)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.shadow_family([], af=bad_af)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.ip_cidrs(bad_af, (0, 1))  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.fmt_witness((6, 80, 0, 0, -1, -1), bad_af, [], [], False, True)  # type: ignore[arg-type]
        for bad_egress in (0, 1, "false", None):
            with self.subTest(egress=bad_egress):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy("allow tcp any any 80", egress=bad_egress)  # type: ignore[arg-type]

    def test_r5_p2_empty_svg_negative_zero_port_empty_cidr_and_xml_ctrl_chars(self) -> None:
        proc = subprocess.run([sys.executable, CLI, "demo", "--svg", ""], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)

        with self.assertRaises(ValueError):
            wallproof.parse_port(["eq", "-0"])

        empty_v4_with_v6 = json.dumps({
            "Entries": [{
                "RuleNumber": 10,
                "Protocol": "6",
                "RuleAction": "allow",
                "CidrBlock": "",
                "Ipv6CidrBlock": "2001:db8::/32",
            }]
        })
        with self.assertRaises(ValueError):
            wallproof.parse_policy(empty_v4_with_v6)

        import xml.etree.ElementTree as ET
        pol_a = [("#1\x01\x07\x0bBAD", False, 4, ((6, 7), (80, 81), (0, 1), (0, 1)))]
        pol_b = [("#2\x1fOK", True, 4, ((6, 7), (80, 81), (0, 1), (0, 1)))]
        rep = wallproof.run_diff(pol_a, pol_b)
        with tempfile.TemporaryDirectory() as tmp:
            svg_path = pathlib.Path(tmp) / "ctrl.svg"
            wallproof.render_svg(rep, svg_path)
            ET.fromstring(svg_path.read_text(encoding="utf-8"))

    def test_adversarial_parser_fuzzing_1000_mutated_inputs_never_crash_unhandled(self) -> None:
        rng = random.Random(2026)
        seeds = [
            '{"Entries":[{"RuleNumber":100,"Protocol":"6","RuleAction":"allow","CidrBlock":"10.0.0.0/8","PortRange":{"From":80,"To":443}}]}',
            '{"IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]}',
            "10 permit tcp 10.0.0.0 0.0.0.255 172.16.0.0 0.0.255.255 range 80 443 log",
            "allow udp 2001:db8::/32 any6 53",
            "access-list 101 deny icmp any any",
        ]
        alphabet = list('{}[]":,.-0123456789abcdefxyz!#\n\t /\x00%truefalsenullNaN')

        for i in range(1000):
            base = rng.choice(seeds)
            chars = list(base)
            for _ in range(rng.randint(1, 6)):
                op = rng.randrange(4)
                if op == 0 and chars:
                    chars.pop(rng.randrange(len(chars)))
                elif op == 1:
                    chars.insert(rng.randrange(len(chars) + 1), rng.choice(alphabet))
                elif op == 2 and chars:
                    chars[rng.randrange(len(chars))] = rng.choice(alphabet)
                else:
                    cut = rng.randrange(len(chars) + 1)
                    chars = chars[:cut]
            mutated = "".join(chars)
            try:
                parsed = wallproof.parse_policy(mutated, egress=rng.choice([False, True]))
                self.assertIsInstance(parsed, list)
                for rule in parsed:
                    self.assertEqual(len(rule), 4)
                    self.assertIsInstance(rule[1], bool)
                    self.assertIn(rule[2], (0, 4, 6))
            except ValueError:
                pass
            except Exception as unexpected:
                self.fail(f"fuzz case {i} raised {type(unexpected).__name__} instead of ValueError: {mutated!r}")


if __name__ == "__main__":
    unittest.main()
