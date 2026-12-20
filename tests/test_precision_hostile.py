"""Precision-lane hostile input, metamorphic law, and deterministic fuzzing test suite.

Organized explicitly around the four Precision attack classes:
  1. Empty inputs (policies, wrappers, specs)
  2. Malformed inputs (type confusion, non-ASCII digits, NUL/invalid UTF-8, bad budgets)
  3. Ambiguous inputs (duplicate JSON keys, dual IPv4/IPv6 CIDRs, mixed AWS schemas)
  4. Huge inputs (file size guard, 1,000-rule performance, exact 2^280 IPv6 integer math)
Plus non-circular algebraic/metamorphic verification and 1,500-input parser fuzzing.
"""

from __future__ import annotations

import io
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
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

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
    """Parse formatted witness 'src -> dst:port/proto' or 'src -> dst/icmp' into raw coordinates."""
    src_part, rest = packet_str.split(" -> ", 1)
    dst_port, proto_str = rest.rsplit("/", 1)
    proto = wallproof.PROTOS[proto_str][0] if proto_str in wallproof.PROTOS else int(proto_str)
    if proto not in {6, 17}:
        dst_part = dst_port.strip("[]")
        port_val = 0
    elif af == 6:
        dst_part, port_str = dst_port.rsplit("]:", 1)
        dst_part = dst_part.lstrip("[")
        port_val = int(port_str)
    else:
        dst_part, port_str = dst_port.rsplit(":", 1)
        port_val = int(port_str)
    src_int = int(ipaddress.ip_address(src_part))
    dst_int = int(ipaddress.ip_address(dst_part))
    return proto, port_val, src_int, dst_int


def _random_policy(rng: random.Random, n_rules: int, include_v6: bool = True) -> list[wallproof.Rule]:
    """Generate a deterministic seeded random dual-stack policy for property testing."""
    ports = [(0, 65536), (22, 23), (80, 81), (443, 444), (8000, 9000)]
    v4_cidrs = [None, "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.4/30", "172.16.0.0/12", "192.168.1.5/32"]
    v6_cidrs = [None, "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::1/128", "fd00::/8"]

    rules: list[wallproof.Rule] = []
    for i in range(1, n_rules + 1):
        allow = rng.choice([True, False])
        fam = rng.choice([0, 4, 6] if include_v6 else [0, 4])
        if fam == 4:
            proto = rng.choice([(0, 256), (6, 7), (17, 18), (1, 2)])
            s_tok, d_tok = rng.choice(v4_cidrs), rng.choice(v4_cidrs)
            src, saf = wallproof.net_range(s_tok) if s_tok else (None, 0)
            dst, daf = wallproof.net_range(d_tok) if d_tok else (None, 0)
        elif fam == 6:
            proto = rng.choice([(0, 256), (6, 7), (17, 18), (58, 59)])
            s_tok, d_tok = rng.choice(v6_cidrs), rng.choice(v6_cidrs)
            src, saf = wallproof.net_range(s_tok) if s_tok else (None, 0)
            dst, daf = wallproof.net_range(d_tok) if d_tok else (None, 0)
        else:
            proto = rng.choice([(0, 256), (6, 7), (17, 18), (1, 2), (58, 59)])
            src, saf, dst, daf = None, 0, None, 0
        port = rng.choice(ports) if proto in {(6, 7), (17, 18)} else (0, 65536)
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
                    "PortRange": {"From": 80, "To": 80},
                    "CidrBlock": "10.0.0.0/8",
                }]
            })
            with self.subTest(egress=bad_egress):
                with self.assertRaises(ValueError) as ctx:
                    wallproof.parse_policy(doc)
                self.assertIn("Egress", str(ctx.exception))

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
            {"Entries": [{"RuleNumber": True, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "PortRange": {"From": 80, "To": 80}, "CidrBlock": "10.0.0.0/8"}]},
            {"Entries": [{"RuleNumber": 100.9, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "PortRange": {"From": 80, "To": 80}, "CidrBlock": "10.0.0.0/8"}]},
            {
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "Egress": False,
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": False, "To": 443},
                }]
            },
            {
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "Egress": False,
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": 443, "To": 443.9},
                }]
            },
            {
                "Entries": [{
                    "RuleNumber": 100,
                    "Protocol": "1",
                    "RuleAction": "allow",
                    "Egress": False,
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
                    "Egress": False,
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": 443, "To": 443},
                }]
            })
            self.assertEqual(len(wallproof.parse_policy(doc)), 1)

        for bad_num in (-100, 0, 32768, 999999):
            doc = json.dumps({
                "Entries": [{
                    "RuleNumber": bad_num,
                    "Protocol": "6",
                    "RuleAction": "allow",
                    "Egress": False,
                    "CidrBlock": "10.0.0.0/8",
                    "PortRange": {"From": 443, "To": 443},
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
            {"Entries": [{"RuleNumber": 10, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "PortRange": {"From": 80, "To": 80}, "CidrBlock": "2001:db8::/32"}]},
            {"Entries": [{"RuleNumber": 10, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "PortRange": {"From": 80, "To": 80}, "Ipv6CidrBlock": "10.0.0.0/8"}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                                "IpRanges": [{"CidrIp": "2001:db8::/32"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                                "IpRanges": [{"CidrIpv6": "2001:db8::/32"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                                "Ipv6Ranges": [{"CidrIpv6": "10.0.0.0/8"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                                "Ipv6Ranges": [{"CidrIp": "10.0.0.0/8"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                                "UserIdGroupPairs": False, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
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
                "Egress": False,
                "PortRange": {"From": 80, "To": 80},
                "CidrBlock": "10.0.0.0/8",
                "Ipv6CidrBlock": "2001:db8::/32",
            }]
        })
        dual_sg = json.dumps({
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "10.0.0.0/8", "CidrIpv6": "2001:db8::/32"}],
            }]
        })
        for raw in (dual_nacl, dual_sg):
            with self.assertRaises(ValueError) as ctx:
                wallproof.parse_policy(raw)
            self.assertIn("dual CIDR", str(ctx.exception))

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
            self.assertLess(elapsed, 5.0)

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

    def test_audit_p1_tick_exact_boundary_and_bounded_file_read(self) -> None:
        # Exact boundary: tick([1]) succeeds hitting 0; next tick([0]) raises BudgetExceeded
        budget = [1]
        wallproof.models.tick(budget)
        self.assertEqual(budget[0], 0)
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.models.tick(budget)

        # In-process bounded read rejects oversized file without loading full content
        import io
        from contextlib import redirect_stderr

        with tempfile.TemporaryDirectory() as tmp:
            huge_path = pathlib.Path(tmp) / "huge_inproc.acl"
            with open(huge_path, "wb") as handle:
                handle.seek(wallproof.models.MAX_INPUT_BYTES + 16)
                handle.write(b"\n")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = wallproof.main(["shadow", str(huge_path)])
            self.assertEqual(rc, 2)
            self.assertIn("safety limit", err.getvalue())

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
                self.assertEqual(fa["leak_info"] is not None, fa["leaked"] > 0, f"trial {trial}: leak witness presence")
                self.assertEqual(fa["tight_info"] is not None, fa["tightened"] > 0, f"trial {trial}: tight witness presence")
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
                    "Egress": False,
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
                    "Egress": False,
                    "CidrBlock": "10.0.0.0/8",
                    "IcmpTypeCode": {"Type": -999, "Code": -2},
                }]
            }),
            json.dumps({
                "Entries": [{
                    "RuleNumber": 10,
                    "Protocol": "1",
                    "RuleAction": "allow",
                    "Egress": False,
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

    def test_audit_p0_cisco_block_af_sequence_sorting_and_multi_acl_rejected(self) -> None:
        # 1. Two-line Cisco named ACL shadow: block header propagates af=4 to 'permit tcp any any'
        acl_v4 = (
            "ip access-list extended EDGE_IN\n"
            " 10 permit ip any any\n"
            " 20 permit tcp any any eq 443\n"
        )
        dead = wallproof.run_shadow(wallproof.parse_policy(acl_v4))
        self.assertEqual(len(dead), 1)
        self.assertEqual((dead[0]["af"], dead[0]["rule"], dead[0]["shadowed_by"]), (4, "#20", ["#10"]))

        # 2. Out-of-order Cisco sequence numbers are sorted ascending (#10 before #20)
        unordered = (
            "ip access-list extended SEQ_SORT\n"
            " 20 permit tcp any any eq 443\n"
            " 10 deny ip any any\n"
        )
        ordered = (
            "ip access-list extended SEQ_SORT\n"
            " 10 deny ip any any\n"
            " 20 permit tcp any any eq 443\n"
        )
        self.assertEqual(wallproof.run_diff(wallproof.parse_policy(unordered), wallproof.parse_policy(ordered))["verdict"], "EQUIVALENT")
        self.assertEqual([s["rule"] for s in wallproof.run_shadow(wallproof.parse_policy(unordered))], ["#20"])

        # 3. Standard Cisco named ports on their valid L4 protocol (TCP vs UDP)
        for proto_name, name, port_num in (
            ("tcp", "ftp", 21), ("tcp", "telnet", 23), ("udp", "ntp", 123),
            ("udp", "snmp", 161), ("tcp", "bgp", 179), ("tcp", "ldap", 389), ("udp", "syslog", 514),
        ):
            a = wallproof.parse_policy(f"permit {proto_name} any4 any4 eq {name}")
            b = wallproof.parse_policy(f"allow {proto_name} any4 any4 {port_num}")
            self.assertEqual(wallproof.run_diff(a, b)["verdict"], "EQUIVALENT", f"named port {name}")

        # 4. Reject duplicate named blocks, mixed af inside block, duplicate/mixed seqs, standard/multi numbered ACLs
        bad_cisco = [
            "ip access-list extended A\n 10 permit ip any any\nip access-list extended B\n 10 deny ip any any\n",
            "ipv6 access-list A\n 10 permit ipv6 any any\nipv6 access-list B\n 10 deny ipv6 any any\n",
            "ip access-list extended V4\n 10 permit tcp 2001:db8::/32 any eq 443\n",
            "ipv6 access-list V6\n 10 permit tcp 10.0.0.0 0.0.0.255 any eq 443\n",
            "ip access-list extended DUP\n 10 permit ip any any\n 10 deny ip any any\n",
            "ip access-list extended MIX\n 10 permit ip any any\n deny ip any any\n",
            "access-list 10 permit ip any any\n",
            "access-list 1300 permit ip any any\n",
            "access-list 101 permit ip any any\naccess-list 102 deny ip any any\n",
            "ip access-list extended A\n 10 permit ip any any\naccess-list 101 permit ip any any\n",
        ]
        for idx, raw in enumerate(bad_cisco):
            with self.subTest(bad_cisco=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_audit_p0_cisco_truncated_rule_and_wildcard_bypass_rejected(self) -> None:
        for bad in (
            "permit tcp 10.0.0.0 0.0.0.255 eq 80",
            "permit tcp 10.0.0.0 0.0.255.0 eq 80",
            "permit tcp 10.0.0.1 172.16.0.1 eq 80",
            "deny tcp 10.0.0.1 any eq 443",
            "permit -1 any any",
            "allow -1 any any",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad)

    def test_audit_p1_aws_dual_stack_32767_strict_cidr_non_l4_ports_and_icmp_family(self) -> None:
        # 1. Genuine AWS dual-stack describe-network-acls emits two RuleNumber 32767 entries (v4 + v6)
        dual_nacl = json.dumps({
            "Entries": [
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                 "CidrBlock": "10.0.0.0/16", "PortRange": {"From": 443, "To": 443}},
                {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "Egress": False,
                 "CidrBlock": "0.0.0.0/0"},
                {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "Egress": False,
                 "Ipv6CidrBlock": "::/0"},
            ]
        })
        parsed = wallproof.parse_policy(dual_nacl)
        self.assertEqual(len(parsed), 3)

        # 2. ICMP witness omits misleading ':0' port and uses symmetric IPv6 formatting
        rep_icmp = wallproof.run_diff([], wallproof.parse_policy("allow icmp 10.0.0.1/32 10.0.0.2/32"))
        self.assertEqual(rep_icmp["families"][0]["leak_info"]["packet"], "10.0.0.1 -> 10.0.0.2/icmp")
        rep_icmp6 = wallproof.run_diff([], wallproof.parse_policy("allow icmpv6 2001:db8::1/128 fd00::1/128"))
        self.assertEqual(rep_icmp6["families"][1]["leak_info"]["packet"], "2001:db8::1 -> fd00::1/icmpv6")

        # 3. Reject malformed inactive-direction NACL entry, bare/dotted AWS CIDR, missing SG TCP ports, empty SG ranges, non-L4 ports, ICMPv4/v6 family mismatch
        bad_aws_and_l4 = [
            json.dumps({"Entries": [
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/8"},
                {"RuleNumber": 200, "Protocol": "6", "RuleAction": "BOGUS", "Egress": True, "CidrBlock": "10.0.0.0/8"},
            ]}),
            json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.0.0.1"}]}),
            json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.0.0.0/0.0.0.255"}]}),
            json.dumps({"Entries": [{"RuleNumber": 100, "Protocol": "47", "RuleAction": "allow", "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 80, "To": 80}}]}),
            json.dumps({"IpPermissions": [{"IpProtocol": "tcp", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}),
            json.dumps({"IpPermissions": [{"IpProtocol": "tcp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}),
            json.dumps({"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": []}]}),
            json.dumps({"IpPermissions": [{"IpProtocol": "47", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}),
            "allow 47 10.0.0.0/24 any4 80",
            "allow icmp 2001:db8::/32 any6",
            "allow icmpv6 10.0.0.0/24 any4",
        ]
        for idx, raw in enumerate(bad_aws_and_l4):
            with self.subTest(bad_aws=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_audit_p1_shadow_o_n2_budget_guard_and_verify_family_isolation(self) -> None:
        # 1. 2,500 identical rules MUST fail closed fast on max_states=1 and finish < 0.2s at default budget
        ident = wallproof.parse_policy("allow tcp 10.0.0.0/24 any4 443\n" * 2500)
        t0 = time.perf_counter()
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_shadow(ident, max_states=1)
        self.assertLess(time.perf_counter() - t0, 0.2)

        t1 = time.perf_counter()
        dead = wallproof.run_shadow(ident)
        self.assertEqual(len(dead), 2499)
        self.assertLess(time.perf_counter() - t1, 0.5)

        # 2. run_verify with IPv4-only spec must NOT waste state budget evaluating complex IPv6 rules
        v6_noise = [
            f"allow tcp 2001:db8:{i:x}::/48 fd00:{j:x}::/48 {1000 + i}-{1020 + j}"
            for i in range(15)
            for j in range(15)
        ]
        pol = wallproof.parse_policy("allow tcp 10.0.0.0/24 any4 443\n" + "\n".join(v6_noise))
        spec = wallproof.parse_policy("allow tcp 10.0.0.1/32 172.16.0.1/32 443")
        res = wallproof.run_verify(pol, spec, max_states=10)
        self.assertEqual(res["verdict"], "PASS")

    def test_audit_p1_iptables_counters_required_filter_block_and_global_af(self) -> None:
        # 1. iptables-save -c per-rule [pkts:bytes] counters accepted cleanly
        with_counters = (
            "*filter\n"
            ":INPUT DROP [12:1024]\n"
            "[42:8192] -A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        without_counters = (
            "*filter\n"
            ":INPUT DROP [0:0]\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        self.assertEqual(
            wallproof.run_diff(wallproof.parse_policy(with_counters), wallproof.parse_policy(without_counters))["verdict"],
            "EQUIVALENT",
        )

        # 2. Global table_af inferred from other chains (OUTPUT has IPv6 -> INPUT address-less rule is IPv6!)
        ipt_global_v6 = (
            "*filter\n"
            ":INPUT DROP [0:0]\n"
            ":OUTPUT DROP [0:0]\n"
            "-A INPUT -p tcp --dport 443 -j ACCEPT\n"
            "-A OUTPUT -d 2001:db8::/32 -p tcp --dport 443 -j ACCEPT\n"
            "COMMIT\n"
        )
        parsed_in = wallproof.parse_policy(ipt_global_v6)
        self.assertTrue(all(rule[2] == 6 for rule in parsed_in))

        # 3. Bare -A without *filter/COMMIT and malformed non-target chain rules fail closed
        for bad in (
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n",
            "*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\n-A OUTPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/32 -p 1 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -p 58 -j ACCEPT\nCOMMIT\n",
        ):
            with self.subTest(bad_ipt=bad[:50]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad)

    def test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags(self) -> None:
        import io
        import xml.etree.ElementTree as ET
        from contextlib import redirect_stderr, redirect_stdout

        # 1. --egress projects Dest CIDR (box[3]) in report and SVG, and writes LF line endings
        eg_old = wallproof.parse_policy("allow tcp any4 198.51.100.0/24 443")
        eg_new = wallproof.parse_policy("allow tcp any4 198.51.100.0/24 443\nallow tcp any4 203.0.113.0/24 8443")
        rep_eg = wallproof.run_diff(eg_old, eg_new, egress=True)
        self.assertEqual(rep_eg["families"][0]["leaked_cidrs"], ["203.0.113.0/24"])

        with tempfile.TemporaryDirectory() as tmp:
            svg_eg = pathlib.Path(tmp) / "egress.svg"
            wallproof.render_svg(rep_eg, svg_eg)
            raw_bytes = svg_eg.read_bytes()
            self.assertNotIn(b"\r\n", raw_bytes, "SVG output must use deterministic LF line endings")
            svg_txt = raw_bytes.decode("utf-8")
            self.assertIn("Dest CIDR", svg_txt)
            self.assertIn(">203.0.113.0/24</text>", svg_txt)
            ET.fromstring(svg_txt)

            # 2. 10 IPv4 TIGHT rows MUST NOT starve an IPv6 LEAK row in SVG
            v4_tight = "\n".join(f"allow tcp 10.0.{i}.0/24 any4 80" for i in range(10))
            v6_leak = "allow tcp 2001:db8:cafe::42/128 any6 8443"
            rep_prio = wallproof.run_diff(wallproof.parse_policy(v4_tight), wallproof.parse_policy(v6_leak))
            svg_prio = pathlib.Path(tmp) / "prio.svg"
            wallproof.render_svg(rep_prio, svg_prio)
            prio_txt = svg_prio.read_text(encoding="utf-8")
            self.assertIn("2001:db8:cafe::42/128", prio_txt)
            self.assertIn(">LEAK<", prio_txt)
            ET.fromstring(prio_txt)

            # 3. Long IPv6 witness preserves old vs new rule decision on second line without clipping
            long_v6 = wallproof.run_diff(
                [],
                wallproof.parse_policy(
                    "allow tcp 2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff/128 "
                    "2001:db8:1111:2222:3333:4444:5555:6666/128 8443"
                ),
            )
            svg_long = pathlib.Path(tmp) / "long_v6.svg"
            wallproof.render_svg(long_v6, svg_long)
            long_txt = svg_long.read_text(encoding="utf-8")
            self.assertIn("RULES   : DENY (def) vs ALLOW #1", long_txt)
            ET.fromstring(long_txt)

            # 4. CLI diff --json omits 'shadowed'; --default-old/--default-new work; --default on shadow & --chain on Cisco rejected
            a_f = pathlib.Path(tmp) / "a.acl"
            b_f = pathlib.Path(tmp) / "b.acl"
            a_f.write_text("allow tcp 10.0.0.0/24 any4 443\n", encoding="utf-8")
            b_f.write_text("allow tcp 10.0.0.0/24 any4 443\n", encoding="utf-8")

            out_j = io.StringIO()
            with redirect_stdout(out_j):
                rc_eq = wallproof.main(["diff", str(a_f), str(b_f), "--json"])
            self.assertEqual(rc_eq, 0)
            self.assertNotIn("shadowed", json.loads(out_j.getvalue()))

            out_asym = io.StringIO()
            with redirect_stdout(out_asym):
                rc_asym = wallproof.main(
                    ["diff", str(a_f), str(b_f), "--default-old", "deny", "--default-new", "allow", "--json"]
                )
            self.assertEqual(rc_asym, 1)
            self.assertGreater(json.loads(out_asym.getvalue())["families"][0]["leaked"], 0)

            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                with self.assertRaises(SystemExit) as cm:
                    wallproof.main(["shadow", str(a_f), "--default", "allow"])
                self.assertEqual(cm.exception.code, 2)
                rc_chain_bad = wallproof.main(["shadow", str(a_f), "--chain", "INPUT"])
                self.assertEqual(rc_chain_bad, 2)

    def test_t0_p0_verify_af0_congruence_and_default_allow_ipv6_leak(self) -> None:
        # P0-1 Reproducer A: IPv4-only policy with --default allow MUST FAIL dual-stack af=0 deny spec on IPv6
        v4_pol = wallproof.parse_policy("deny tcp any4 any4 22")
        af0_spec = wallproof.parse_policy("deny tcp any any 22")
        res = wallproof.run_verify(v4_pol, af0_spec, def_allow=True)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertEqual(res["results"][0]["violations"], 1 << 256)
        self.assertEqual(res["results"][0]["witness"]["packet"], ":: -> [::]:22/tcp")

        # P0-1 Reproducer B: Congruence — equivalent policies p1 == p2 must yield identical verify verdict on af=0 spec
        p1 = wallproof.parse_policy("allow tcp any4 any4 443")
        p2 = wallproof.parse_policy("allow tcp any4 any4 443\ndeny udp 2001:db8::1/128 ::1/128 9999")
        sp = wallproof.parse_policy("allow tcp any any 443")
        self.assertEqual(wallproof.run_diff(p1, p2)["verdict"], "EQUIVALENT")
        v1 = wallproof.run_verify(p1, sp)
        v2 = wallproof.run_verify(p2, sp)
        self.assertEqual((v1["verdict"], v2["verdict"]), ("FAIL", "FAIL"))
        self.assertEqual(v1["results"][0]["violations"], 1 << 256)
        self.assertEqual(v2["results"][0]["violations"], 1 << 256)

    def test_t0_p0_cisco_ipv6_wildcard_bare_ipv6_strict_ports_seq0_and_mixed_blocks_rejected(self) -> None:
        bad_cisco = [
            "ipv6 access-list V6\n 10 permit ipv6 2001:db8:: ::ffff any\n",
            "ipv6 access-list V6\n 10 permit tcp 2001:db8:: ::ffff eq 443\n",
            "deny tcp 2001:db8::1 any eq 443\n",
            "permit ip any any any\n",
            "permit icmp any any any\n",
            "permit tcp any any 443\n",
            "permit tcp any any 80-443\n",
            "0 permit ip any any\n",
            "ip access-list extended A\n 10 allow tcp any any eq 443\n",
            "access-list 100 permit tcp any any eq 80\npermit tcp any any eq 443\n",
            "permit tcp any any eq 80\nip access-list extended A\n 10 permit tcp any any eq 443\n",
        ]
        for idx, raw in enumerate(bad_cisco):
            with self.subTest(bad_cisco=idx, snippet=raw.strip()[:55]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_t0_p1_shadow_disjoint_o_nlogn_and_overlapping_budget_enforced(self) -> None:
        # 5,000 disjoint rules finish in O(N log N) without quadratic slowdown
        disjoint = wallproof.parse_policy(
            "\n".join(f"allow tcp 10.{i // 256}.{i % 256}.1/32 any4 443" for i in range(5000))
        )
        t0 = time.perf_counter()
        self.assertEqual(wallproof.run_shadow(disjoint, max_states=5005), [])
        self.assertLess(time.perf_counter() - t0, 0.5)

        # True 2D overlapping cross-product respects max_states strictly (no quadratic budget bypass)
        cross_src = [f"allow tcp 10.0.{i}.0/24 any4 443" for i in range(200)]
        cross_dst = [f"allow tcp any4 172.16.{j}.0/24 443" for j in range(200)]
        cross_pol = wallproof.parse_policy("\n".join(cross_src + cross_dst))
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_shadow(cross_pol, max_states=500)

    def test_t0_p1_iptables_missing_chain_policy_aws_proto_cidrs_non_l4_witness_and_demo_default(self) -> None:
        import io
        from contextlib import redirect_stderr

        # Non-L4 witnesses (GRE/ESP/proto 0) omit misleading ':0' port
        rep_gre = wallproof.run_diff([], wallproof.parse_policy("allow 47 10.0.0.1/32 172.16.0.1/32"))
        self.assertEqual(rep_gre["families"][0]["leak_info"]["packet"], "10.0.0.1 -> 172.16.0.1/gre")

        # Reject missing :CHAIN policy, custom chain without built-in policy, * filter, *bogus, unspaced #
        bad_ipt = [
            ("*filter\n:OUTPUT ACCEPT [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n", None),
            ("*filter\n:INPUT DROP [0:0]\n-A MYCHAIN -s 10.0.0.1/32 -j DROP\nCOMMIT\n", "MYCHAIN"),
            ("* filter\n:INPUT DROP [0:0]\nCOMMIT\n", None),
            ("*bogus\nCOMMIT\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n", None),
            ("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT#x\nCOMMIT\n", None),
        ]
        for raw, ch in bad_ipt:
            with self.subTest(bad_ipt=raw.splitlines()[0]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw, chain=ch)

        # Reject non-AWS protocol wildcards, leading-zero AWS CIDR prefixes, and corrupted inactive SG direction
        bad_aws = [
            {"Entries": [{"RuleNumber": 100, "Protocol": "ipv6", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/8"}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "ip", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/8"}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "any", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/8"}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "all", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/8"}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False, "CidrBlock": "10.0.0.0/08", "PortRange": {"From": 80, "To": 80}}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False, "CidrBlock": "0.0.0.0/00", "PortRange": {"From": 80, "To": 80}}]},
            {"IpPermissions": [], "IpPermissionsEgress": "BOGUS"},
        ]
        for idx, doc in enumerate(bad_aws):
            with self.subTest(bad_aws=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(json.dumps(doc))

        # demo --default allow exits 2 loudly
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                wallproof.main(["demo", "--default", "allow"])
            self.assertEqual(cm.exception.code, 2)

    def test_10_p0_inverted_ipv4_hostmasks_rejected_and_iptables_netmasks_accepted(self) -> None:
        # P0-1: ALL 31 inverted IPv4 hostmasks after '/' MUST be rejected across iptables, Cisco, compact, AWS
        for prefix in range(1, 32):
            hostmask = str(ipaddress.IPv4Address((1 << (32 - prefix)) - 1))
            ipt_bad = f"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.1/{hostmask} -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
            with self.subTest(hostmask=hostmask):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(ipt_bad)
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(f"permit tcp 10.0.0.1/{hostmask} any eq 443")
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(f"allow tcp 10.0.0.1/{hostmask} any 443")

        # All 33 contiguous big-endian netmasks MUST work on iptables-save
        for prefix in range(33):
            netmask_int = ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) if prefix else 0
            netmask = str(ipaddress.IPv4Address(netmask_int))
            ipt_ok = f"*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/{netmask} -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
            equiv = f"allow tcp 10.0.0.0/{prefix} any4 443"
            self.assertEqual(
                wallproof.run_diff(wallproof.parse_policy(ipt_ok), wallproof.parse_policy(equiv))["verdict"],
                "EQUIVALENT",
            )

        # Non-contiguous netmasks rejected in iptables too
        with self.assertRaises(ValueError):
            wallproof.parse_policy("*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/255.0.255.0 -j ACCEPT\nCOMMIT\n")

    def test_10_p0_diff_family_dos_budget_enforced_and_linear_bigints(self) -> None:
        # P0-2 Reproducer A: 120 proto rules + 10,000 rules + 1 leak MUST hit BudgetExceeded fast on max_states=5
        proto_rules = [f"deny {p} any4 any4" for p in range(0, 240, 2) if p != 58]
        bulk_rules = [f"allow any 10.{i // 256}.{i % 256}.0/32 any4" for i in range(10000)]
        ra = wallproof.parse_policy("\n".join(proto_rules + bulk_rules))
        rb = wallproof.parse_policy("\n".join(proto_rules + bulk_rules + ["allow any 200.0.0.1/32 200.0.0.1/32"]))
        t0 = time.perf_counter()
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_diff(ra, rb, max_states=5)
        self.assertLess(time.perf_counter() - t0, 1.0)

        # P0-2 Reproducer B: small rule count with 120 collect() branches STILL triggers collect_budget at max_states=5
        small_proto = [f"deny {p} any4 any4" for p in range(0, 120, 2) if p != 58]
        ra_s = wallproof.parse_policy("\n".join(small_proto))
        rb_s = wallproof.parse_policy("\n".join(small_proto + ["allow any 200.0.0.1/32 200.0.0.1/32"]))
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_diff(ra_s, rb_s, max_states=5)

    def test_10_p0_iptables_undeclared_chain_custom_policy_and_dup_module_rejected(self) -> None:
        bad_ipt = [
            # P0-3: typo -A INPTU silently dropped previously -> must fail closed!
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/16 -p tcp --dport 443 -j ACCEPT\n"
            "-A INPTU -s 10.0.1.0/24 -p tcp --dport 443 -j DROP\nCOMMIT\n",
            # -A appearing before :INPUT declaration
            "*filter\n-A INPUT -p tcp --dport 443 -j ACCEPT\n:INPUT DROP [0:0]\nCOMMIT\n",
            # Built-in ACCEPT/DROP policy on custom chain
            "*filter\n:INPUT DROP [0:0]\n:MY_CUSTOM ACCEPT [0:0]\nCOMMIT\n",
            # Duplicate -m tcp module
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp -m tcp --dport 443 -j ACCEPT\nCOMMIT\n",
        ]
        for idx, raw in enumerate(bad_ipt):
            with self.subTest(bad_ipt=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_10_p1_shadow_excludes_ipt_policy_leading_zeros_bare_deny_and_aws_strictness(self) -> None:
        # P1-1: CIS-hardened iptables with explicit -A INPUT -j DROP must NOT flag IPT:INPUT:POLICY as DEAD
        cis_ipt = (
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n"
            "-A INPUT -j DROP\nCOMMIT\n"
        )
        self.assertEqual(wallproof.run_shadow(wallproof.parse_policy(cis_ipt)), [])

        # P1-2: Leading-zero numeric protocol ('00', '06') and CIDR prefixes ('/08') rejected uniformly
        for bad in (
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p 00 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p 06 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/08 -j ACCEPT\nCOMMIT\n",
            "allow 06 10.0.0.0/24 any4 443",
            "allow tcp 10.0.0.0/08 any4 443",
            "permit tcp 10.0.0.0/08 any eq 443",
        ):
            with self.subTest(leading_zero=bad[:45]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad)

        # P1-4: Sequenced Cisco deny sorts ascending consistently; pure compact drop preserves file order; seq 0 rejected
        with self.assertRaises(ValueError):
            wallproof.parse_policy("0 deny tcp any any 443")
        bare_denies = wallproof.parse_policy("20 deny tcp 10.0.0.0/24 any 443\n10 deny tcp 10.0.0.1/32 any 80")
        self.assertEqual([r[0] for r in bare_denies], ["#10", "#20"])
        bare_drops = wallproof.parse_policy("20 drop tcp 10.0.0.0/24 any 443\n10 drop tcp 10.0.0.1/32 any 80")
        self.assertEqual([r[0] for r in bare_drops], ["#20", "#10"])

        # P1-5: Real AWS SG ingress succeeds even when inactive IpPermissionsEgress contains PrefixListIds/UserIdGroupPairs
        real_sg = json.dumps({
            "SecurityGroups": [{
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }],
                "IpPermissionsEgress": [{
                    "IpProtocol": "-1",
                    "PrefixListIds": [{"PrefixListId": "pl-63a5400a"}],
                }],
            }]
        })
        self.assertEqual(len(wallproof.parse_policy(real_sg, egress=False)), 1)
        with self.assertRaises(ValueError):
            wallproof.parse_policy(real_sg, egress=True)

        # Clear --egress missing-key error on ingress-only SG JSON
        sg_in_only = json.dumps({"IpPermissions": []})
        with self.assertRaises(ValueError) as ctx:
            wallproof.parse_policy(sg_in_only, egress=True)
        self.assertIn("IpPermissionsEgress", str(ctx.exception))

        # P2-4: NextToken pagination, AWS non-zero host-bit CIDR, duplicate user RuleNumber < 32767, IcmpTypeCode on TCP
        bad_aws_strict = [
            {"NextToken": "abc123", "NetworkAcls": [{"Entries": []}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "CidrBlock": "10.0.0.5/24", "PortRange": {"From": 443, "To": 443}}]},
            {"Entries": [
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                 "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 443, "To": 443}},
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                 "Ipv6CidrBlock": "2001:db8::/32", "PortRange": {"From": 443, "To": 443}},
            ]},
            {"Entries": [{
                "RuleNumber": 100,
                "Protocol": "6",
                "RuleAction": "allow",
                "Egress": False,
                "CidrBlock": "10.0.0.0/8",
                "PortRange": {"From": 443, "To": 443},
                "IcmpTypeCode": {"Type": -1, "Code": -1},
            }]},
        ]
        for idx, doc in enumerate(bad_aws_strict):
            with self.subTest(bad_aws_strict=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(json.dumps(doc))

    def test_10_p1_truncation_flags_svg_8rows_ipv6_ellipsis_dual_volumes_and_empty_box_guard(self) -> None:
        import io
        import xml.etree.ElementTree as ET
        from contextlib import redirect_stdout

        # P1-3: 130 leaked ports hit MAX_COLLECT_BOXES=128 -> leaked_cidrs_truncated=True in JSON, CLI, SARIF, SVG
        lines = [f"allow tcp 10.0.0.1/32 172.16.0.1/32 {p}" for p in range(1, 130)]
        lines.append("allow tcp 10.9.9.9/32 172.16.0.1/32 443")
        rb = wallproof.parse_policy("\n".join(lines))
        rep = wallproof.run_diff([], rb)
        self.assertTrue(rep["families"][0]["leaked_cidrs_truncated"])
        sarif_doc = wallproof.build_sarif("diff", "new.acl", rep)
        self.assertTrue(sarif_doc["runs"][0]["results"][0]["properties"]["leaked_cidrs_truncated"])

        with tempfile.TemporaryDirectory() as tmp:
            svg_trunc = pathlib.Path(tmp) / "trunc.svg"
            wallproof.render_svg(rep, svg_trunc)
            trunc_txt = svg_trunc.read_text(encoding="utf-8")
            self.assertIn("(truncated)", trunc_txt)
            ET.fromstring(trunc_txt)

            # P1-6 (#1): Single 10.0.0.1..10.0.0.254 box (14 CIDRs) fills all 8 SVG rows instead of dropping to 2
            ra_hole = wallproof.parse_policy("allow tcp 10.0.0.0/32 any4 443\nallow tcp 10.0.0.255/32 any4 443")
            rb_hole = wallproof.parse_policy("allow tcp 10.0.0.0/24 any4 443")
            svg_hole = pathlib.Path(tmp) / "hole.svg"
            wallproof.render_svg(wallproof.run_diff(ra_hole, rb_hole), svg_hole)
            hole_txt = svg_hole.read_text(encoding="utf-8")
            self.assertEqual(hole_txt.count(">LEAK<"), 8)

            # P1-6 (#2): Two >27-char IPv6 /128 hosts stay visually distinct via middle ellipsis
            rb_v6 = wallproof.parse_policy(
                "allow tcp 2001:db8:aaaa:bbbb:cccc:dddd:0:1/128 any6 443\n"
                "allow tcp 2001:db8:aaaa:bbbb:cccc:dddd:0:2/128 any6 443\n"
            )
            svg_v6 = pathlib.Path(tmp) / "v6_ellip.svg"
            wallproof.render_svg(wallproof.run_diff([], rb_v6), svg_v6)
            v6_txt = svg_v6.read_text(encoding="utf-8")
            self.assertIn("...dddd:0:1/128", v6_txt)
            self.assertIn("...dddd:0:2/128", v6_txt)
            ET.fromstring(v6_txt)

            # P1-6 (#4): NOT_EQUIVALENT with empty boxes never displays green PROVEN EQUIVALENT banner
            fake_rep = {
                "verdict": "NOT_EQUIVALENT",
                "egress": False,
                "families": [{
                    "af": 4,
                    "leaked": 1,
                    "tightened": 0,
                    "states": 1,
                    "boxes": [],
                    "leak_info": None,
                    "tight_info": None,
                    "leaked_cidrs": [],
                    "tight_cidrs": [],
                }],
            }
            svg_empty = pathlib.Path(tmp) / "empty_div.svg"
            wallproof.render_svg(fake_rep, svg_empty)
            empty_txt = svg_empty.read_text(encoding="utf-8")
            self.assertNotIn("PROVEN EQUIVALENT", empty_txt)
            self.assertIn("DIVERGENCE DETECTED", empty_txt)

            # CLI text displays Tight CIDRs when only tightening occurred
            a_f = pathlib.Path(tmp) / "a.acl"
            b_f = pathlib.Path(tmp) / "b.acl"
            a_f.write_text("allow tcp 10.7.0.0/24 any4 443\n", encoding="utf-8")
            b_f.write_text("", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(wallproof.main(["diff", str(a_f), str(b_f)]), 1)
            self.assertIn("Tight CIDRs: 10.7.0.0/24", buf.getvalue())

    def test_10_p2_version_sarif_metadata_cisco_ports_cli_guards_and_direct_span_validation(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout

        # P2-1: __version__, --version, SARIF ruleIndex, helpUri, security-severity, region.startLine
        self.assertEqual(wallproof.__version__, "2.0.0")
        out_v = io.StringIO()
        with redirect_stdout(out_v):
            with self.assertRaises(SystemExit) as cm_v:
                wallproof.main(["--version"])
            self.assertEqual(cm_v.exception.code, 0)
        self.assertIn("2.0.0", out_v.getvalue())

        ipt_pol = wallproof.parse_policy(
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n"
            "-A INPUT -s 10.0.1.0/24 -p tcp --dport 443 -j DROP\nCOMMIT\n"
        )
        sh_doc = wallproof.build_sarif("shadow", "fw.rules", wallproof.run_shadow(ipt_pol))
        res0 = sh_doc["runs"][0]["results"][0]
        self.assertEqual(res0["ruleIndex"], 3)
        self.assertEqual(res0["locations"][0]["physicalLocation"]["region"]["startLine"], 4)
        self.assertIn("security-severity", sh_doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"])

        # P2-2: Extended Cisco IOS ports (protocol-checked) & protocols
        for proto_name, name, port_num in (
            ("tcp", "ftp-data", 20), ("tcp", "tacacs", 49), ("udp", "bootps", 67), ("udp", "bootpc", 68),
            ("udp", "tftp", 69), ("tcp", "pop3", 110), ("tcp", "imap", 143), ("tcp", "imap4", 143),
            ("udp", "snmptrap", 162), ("udp", "isakmp", 500), ("tcp", "ldaps", 636), ("udp", "non500-isakmp", 4500),
        ):
            self.assertEqual(
                wallproof.run_diff(
                    wallproof.parse_policy(f"permit {proto_name} any4 any4 eq {name}"),
                    wallproof.parse_policy(f"allow {proto_name} any4 any4 {port_num}"),
                )["verdict"],
                "EQUIVALENT",
            )
        for proto_name, proto_num in (("igmp", 2), ("ah", 51), ("ospf", 89), ("sctp", 132)):
            self.assertEqual(wallproof.parse_proto(proto_name), (proto_num, proto_num + 1))

        # Untested CLI/API guard branches + P2-6 direct span validation & cumulative verify budget
        with tempfile.TemporaryDirectory() as tmp:
            p_f = pathlib.Path(tmp) / "p.acl"
            s_f = pathlib.Path(tmp) / "s.acl"
            p_f.write_text("allow tcp any4 198.51.100.0/24 443\n", encoding="utf-8")
            s_f.write_text("allow tcp 10.0.0.1/32 10.0.0.2/32 80\n", encoding="utf-8")

            with redirect_stderr(io.StringIO()):
                for bad_argv in (
                    ["demo", "--chain", "INPUT"],
                    ["demo", "--egress"],
                    ["verify", str(p_f), str(s_f), "--default-old", "allow"],
                    ["shadow", str(p_f), "--default-new", "allow"],
                ):
                    with self.assertRaises(SystemExit) as cm:
                        wallproof.main(bad_argv)
                    self.assertEqual(cm.exception.code, 2)
                self.assertEqual(wallproof.main(["verify", str(p_f), str(s_f), "--chain", "INPUT"]), 2)

            out_ver = io.StringIO()
            with redirect_stdout(out_ver):
                self.assertEqual(wallproof.main(["verify", str(p_f), str(s_f), "--default", "allow"]), 0)
            self.assertIn("Verdict: PASS", out_ver.getvalue())

            out_eg = io.StringIO()
            with redirect_stdout(out_eg):
                self.assertEqual(wallproof.main(["diff", str(s_f), str(p_f), "--egress"]), 1)
            self.assertIn("Dest CIDRs:", out_eg.getvalue())

        with self.assertRaises(ValueError):
            wallproof.parse_policy(123)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            wallproof.parse_policy('{"Entries": []}', chain="INPUT")
        with self.assertRaises(ValueError):
            wallproof.diff_family([("R1", True, ((6, 6), (0, 65536), (0, 1), (0, 1)))], [], False, False, 4)

        # Cumulative run_verify state budget cannot be bypassed by 0-state leaf specs
        leaf_pol = wallproof.parse_policy("allow any any4 any4\n")
        leaf_specs = wallproof.parse_policy("allow any any4 any4\n" * 20)
        t0 = time.perf_counter()
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_verify(leaf_pol, leaf_specs, max_states=5)
        self.assertLess(time.perf_counter() - t0, 0.25)

    def test_v4_p0_asymmetric_defaults_ipv6_transitivity_and_strict_line_separators(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout

        # C-P0-1: IPv4-only policies with asymmetric defaults MUST evaluate IPv6 (2^280 leak/tighten)
        a = wallproof.parse_policy("deny ip any any")
        q_v6 = wallproof.parse_policy("deny ipv6 any any")
        rep_leak = wallproof.run_diff(a, a, False, True)
        self.assertEqual(rep_leak["verdict"], "NOT_EQUIVALENT")
        self.assertEqual([f["af"] for f in rep_leak["families"]], [4, 6])
        self.assertEqual(rep_leak["families"][0]["leaked"], 0)
        self.assertEqual(rep_leak["families"][1]["leaked"], 1 << 280)
        self.assertEqual(wallproof.run_verify(a, q_v6, True)["results"][0]["violations"], 1 << 280)

        rep_tight = wallproof.run_diff(a, a, True, False)
        self.assertEqual(rep_tight["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(rep_tight["families"][1]["tightened"], 1 << 280)

        # Transitivity holds across IPv4-only + dual-stack policies with differing defaults
        p_v4 = wallproof.parse_policy("permit ip any any")
        p_all = wallproof.parse_policy("allow any any any")
        self.assertEqual(wallproof.run_diff(p_v4, p_v4, False, True)["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(wallproof.run_diff(p_v4, p_all, True, False)["verdict"], "EQUIVALENT")
        self.assertEqual(wallproof.run_diff(p_v4, p_all, False, False)["verdict"], "NOT_EQUIVALENT")

        # CLI end-to-end check on bundled Cisco fixture
        old_fix = str(pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "demo_cisco_old.txt")
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = wallproof.main(["diff", old_fix, old_fix, "--default-old", "deny", "--default-new", "allow", "--json"])
        self.assertEqual(rc, 1)
        cli_json = json.loads(out_buf.getvalue())
        self.assertEqual(cli_json["verdict"], "NOT_EQUIVALENT")
        self.assertEqual(cli_json["families"][1]["af"], 6)
        self.assertEqual(cli_json["families"][1]["leaked"], 1 << 280)

        # C-P0-2: Exotic line separators (\x0c, \x1c, \x85, U+2028, U+2029, bare \r) fail closed (no Trojan-line smuggle)
        for sep in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029", "\r"):
            ipt_smuggle = (
                "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
                f"# block telnet{sep}-A INPUT -p tcp --dport 23 -j DROP\nCOMMIT\n"
            )
            cisco_smuggle = f"# note{sep}deny tcp any any eq 23\npermit ip any any\n"
            with self.subTest(sep=repr(sep)):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(ipt_smuggle)
                with self.assertRaises(ValueError):
                    wallproof.parse_iptables_save(ipt_smuggle)
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(cisco_smuggle)

        # Standard Windows CRLF still parses identically to LF
        crlf_ipt = "*filter\r\n:INPUT DROP [0:0]\r\n-A INPUT -p tcp --dport 443 -j ACCEPT\r\nCOMMIT\r\n"
        self.assertEqual(len(wallproof.parse_policy(crlf_ipt)), 2)

        with tempfile.TemporaryDirectory() as tmp:
            smuggle_f = pathlib.Path(tmp) / "h.rules"
            spec_f = pathlib.Path(tmp) / "s.spec"
            smuggle_f.write_bytes(
                b"*filter\n:INPUT ACCEPT [0:0]\n# block telnet\x0c-A INPUT -p tcp --dport 23 -j DROP\nCOMMIT\n"
            )
            spec_f.write_text("deny tcp any any 23\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(wallproof.main(["verify", str(smuggle_f), str(spec_f)]), 2)

    def test_v4_p1_parsers_mixed_seq_aws_wrappers_misplaced_keys_comments_and_ports(self) -> None:
        # C-P1-1: Mixing sequenced Cisco permit/deny with compact allow/drop fails closed
        for bad_mix in (
            "20 permit ip any any\n10 deny ip any any\n30 drop ipv6 any any\n",
            "20 deny tcp any any eq 80\n10 permit tcp any any eq 80\n5 allow udp any any 53\n",
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad_mix)

        # C-P1-2 + C-P1-3 + C-P2-3: AWS wrapper/sibling mix, nested NextToken, misplaced keys, missing PortRange/Egress, null CIDR
        bad_aws_v4 = [
            {"NetworkAcls": [{"Entries": []}], "IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
            {"SecurityGroups": [{"IpPermissions": []}], "Entries": []},
            {"NetworkAcls": [{"IpPermissions": []}]},
            {"SecurityGroups": [{"Entries": []}]},
            {"NetworkAcls": [{"Entries": [], "NextToken": "abc"}]},
            {"Entries": [{"RuleNumber": 1, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "CidrBlock": "0.0.0.0/0", "FromPort": 80, "ToPort": 80}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                          "CidrBlock": "0.0.0.0/0"}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow",
                          "CidrBlock": "0.0.0.0/0", "PortRange": {"From": 443, "To": 443}}]},
            {"Entries": [{"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": False,
                          "CidrBlock": None, "Ipv6CidrBlock": "2001:db8::/32"}]},
            {"IpPermissions": [{"IpProtocol": "icmp", "IcmpTypeCode": {"Type": 8, "Code": 0},
                                "IpRanges": [{"CidrIp": "192.0.2.0/24"}]}]},
            {"IpPermissions": [{"IpProtocol": "tcp", "PortRange": {"From": 80, "To": 80},
                                "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
        ]
        for idx, doc in enumerate(bad_aws_v4):
            with self.subTest(bad_aws_v4=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(json.dumps(doc))

        # C-P1-4: Unspaced '#' or '!' inline comment rejected (prevents port truncation & keyword bypass)
        for bad_comment in (
            "permit tcp any any#garbage eq 443",
            "deny ip any any!fragments",
            "permit tcp any any eq 80!established",
            "permit tcp any any eq 80#established",
        ):
            with self.subTest(bad_comment=bad_comment):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad_comment)
        self.assertEqual(len(wallproof.parse_policy("permit tcp any any eq https ! valid comment")), 1)

        # C-P2-1: Hyphenated Cisco symbolic ports work in compact syntax too
        self.assertEqual(wallproof.parse_policy("allow tcp any any ftp-data")[0][3][1], (20, 21))
        self.assertEqual(wallproof.parse_policy("allow udp any any non500-isakmp")[0][3][1], (4500, 4501))

        # C-P2-4 + C-P2-10: Leading-zero ports & protocol-mismatched symbolic ports rejected
        for bad_port in (
            "permit tcp any any eq 0080",
            "allow tcp any any 0080",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 0080 -j ACCEPT\nCOMMIT\n",
            "permit tcp any any eq syslog",
            "permit udp any any eq ssh",
            "allow tcp any any ntp",
        ):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad_port)

    def test_v4_p1_api_validation_cumulative_verify_budget_sparse_sweep_and_iptables(self) -> None:
        # C-P1-5: Direct Python API rejects invalid af (5, True, "4") and empty span ()
        full = ((6, 7), (80, 81), None, None)
        for bad_rule in (
            [("#1", True, 5, full)],
            [("#1", True, True, full)],
            [("#1", True, "4", full)],
            [("#1", True, 4, ((6, 7), (443, 444), (), None))],
            [("#1", True, 0, ((6, 7), (443, 444), (0, 10), None))],
        ):
            with self.subTest(bad_rule=bad_rule):
                with self.assertRaises(ValueError):
                    wallproof.run_diff(bad_rule, [])  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.run_shadow(bad_rule)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    wallproof.family_rules(bad_rule, 4)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            wallproof.make_rule("x", True, (6, 7), (443, 444), None, 5, None, 0)

        # C-P2-6: fmt_witness fails closed with ValueError (never IndexError)
        with self.assertRaises(ValueError):
            wallproof.fmt_witness((6, 80, 0, 0, 99, -1), 4, [], [], False, True)

        # C-P1-8: Cumulative work budget across run_verify specs prevents O(specs * rules) DoS
        pol_big = wallproof.parse_policy(
            "\n".join(f"{'allow' if i % 2 == 0 else 'drop'} tcp any4 any4 {i}" for i in range(5000))
        )
        specs_many = wallproof.parse_policy("deny udp any4 any4\n" * 40)
        t0 = time.perf_counter()
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.run_verify(pol_big, specs_many, max_states=100)
        self.assertLess(time.perf_counter() - t0, 0.5)

        # C-P1-9: sweep_events charges bigint word allocation so quadratic bits cannot slip past work_budget
        n = 1024
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.sweep_events(0, 1 << 32, [(2 * i, 2 * i + 1) for i in range(n)], (1 << n) - 1, [n])

        # C-P2-5: Secondary built-in iptables chain invalid policy '-' rejected; parse_iptables_save checks NUL & size
        with self.assertRaises(ValueError):
            wallproof.parse_policy("*filter\n:INPUT DROP\n:OUTPUT -\nCOMMIT\n")
        with self.assertRaises(ValueError):
            wallproof.parse_iptables_save("*filter\n:INPUT DROP\nCOMMIT\n#\x00")
        with self.assertRaises(ValueError):
            wallproof.parse_iptables_save("*filter\n:INPUT DROP\nCOMMIT\n#" + ("x" * 10_000_001))

        # C-P2-7: run_shadow emits unambiguous rule_index and shadowed_by_indices on duplicate IDs
        dup_rules = wallproof.parse_policy("allow tcp 10.0.0.0/24 any 443\n1 allow tcp 10.0.0.1/32 any 443\n")
        sh = wallproof.run_shadow(dup_rules)
        self.assertEqual(sh[0]["rule_index"], 1)
        self.assertEqual(sh[0]["shadowed_by_indices"], [0])

    def test_v4_p1_svg_overlap_cells_truncation_xml_and_cli_collision_json(self) -> None:
        import io
        import xml.etree.ElementTree as ET
        from contextlib import redirect_stderr, redirect_stdout

        from wallproof.svg import _format_volume

        # C-P2-9: Non-power-of-2 huge volumes carry explicit '~' approximation marker
        self.assertTrue(str(_format_volume((1 << 64) + 1)).startswith("~"))
        self.assertEqual(_format_volume(1 << 64), "2^64")

        with tempfile.TemporaryDirectory() as tmp:
            # C-P1-6 (#1): CIDR containment (/32 in /24) renders LEAK, never false OK
            r_contain = wallproof.parse_policy("allow tcp 10.0.0.0/24 any4 80\nallow tcp 10.0.0.1/32 any4 443\n")
            svg_c = pathlib.Path(tmp) / "contain.svg"
            wallproof.render_svg(wallproof.run_diff([], r_contain), svg_c)
            txt_c = svg_c.read_text(encoding="utf-8")
            row_32 = txt_c.split("10.0.0.1/32")[1].split("WITNESS")[0]
            self.assertEqual(row_32.count(">LEAK<"), 2)
            self.assertNotIn(">OK<", row_32)

            # C-P1-6 (#2): Box with >8 summarized CIDRs still marks 10.0.2.0/23 x 80/tcp as LEAK
            r_cap = wallproof.parse_policy(
                "allow tcp 10.0.2.0/23 any4 22\ndrop tcp 10.0.0.1 any4 80\nallow tcp 10.0.0.0/22 any4 80\n"
            )
            svg_cap = pathlib.Path(tmp) / "cap.svg"
            wallproof.render_svg(wallproof.run_diff([], r_cap), svg_cap)
            txt_cap = svg_cap.read_text(encoding="utf-8")
            row_23 = txt_cap.split("10.0.2.0/23")[1].split("10.0.0.0/32")[0]
            self.assertEqual(row_23.count(">LEAK<"), 2)
            self.assertNotIn(">OK<", row_23)

            # C-P1-6 (#3): tight_cidrs_truncated does NOT contaminate non-truncated leaked CIDRs;
            # 130 long IPv6 CIDRs keep '(truncated)' intact; 7-port grid signals 'View'; max IPv6 witness keeps '/tcp'
            ra_t = wallproof.parse_policy("\n".join(f"allow tcp 10.0.0.1/32 any4 {p}" for p in range(1, 135)))
            rb_l = wallproof.parse_policy("allow tcp 10.9.9.9/32 any4 443\n")
            svg_sep = pathlib.Path(tmp) / "sep.svg"
            wallproof.render_svg(wallproof.run_diff(ra_t, rb_l), svg_sep)
            self.assertNotIn("(truncated)", svg_sep.read_text(encoding="utf-8"))

            rb_v6_many = wallproof.parse_policy(
                "\n".join(f"allow tcp 2001:db8:aaaa:bbbb:cccc:{i:x}::/96 any6 443" for i in range(130))
            )
            svg_v6_t = pathlib.Path(tmp) / "v6t.svg"
            wallproof.render_svg(wallproof.run_diff([], rb_v6_many), svg_v6_t)
            txt_v6_t = svg_v6_t.read_text(encoding="utf-8")
            self.assertIn("(truncated)", txt_v6_t)
            ET.fromstring(txt_v6_t)

            r_7p = wallproof.parse_policy("\n".join(f"allow tcp 10.0.0.1/32 any4 {p}" for p in range(1, 8)))
            svg_7p = pathlib.Path(tmp) / "p7.svg"
            wallproof.render_svg(wallproof.run_diff([], r_7p), svg_7p)
            self.assertIn("View 1/1x6/7", svg_7p.read_text(encoding="utf-8"))

            r_maxv6 = wallproof.parse_policy(
                "allow tcp ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 "
                "eeee:eeee:eeee:eeee:eeee:eeee:eeee:eeee/128 65535\n"
            )
            svg_maxv6 = pathlib.Path(tmp) / "maxv6.svg"
            wallproof.render_svg(wallproof.run_diff([], r_maxv6), svg_maxv6)
            self.assertIn(":65535/tcp", svg_maxv6.read_text(encoding="utf-8"))

            # C-P2-2: XML 1.0 illegal non-characters \ufffe / \uffff stripped from SVG
            svg_nc = pathlib.Path(tmp) / "nonchar.svg"
            wallproof.render_svg(
                wallproof.run_diff([("#1\ufffe\uffff", True, 4, ((6, 7), (80, 81), None, None))], []),
                svg_nc,
            )
            ET.fromstring(svg_nc.read_text(encoding="utf-8"))

            # C-P1-7: CLI refuses --svg / --sarif overwriting inputs or colliding with each other
            fa = pathlib.Path(tmp) / "a.acl"
            fb = pathlib.Path(tmp) / "b.acl"
            out_same = pathlib.Path(tmp) / "out.dat"
            fa.write_text("allow tcp 10.0.0.1/32 any4 80\n", encoding="utf-8")
            fb.write_text("allow tcp 10.0.0.2/32 any4 443\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(wallproof.main(["diff", str(fa), str(fb), "--svg", str(fa)]), 2)
                self.assertEqual(wallproof.main(["diff", str(fa), str(fb), "--sarif", str(fb)]), 2)
                self.assertEqual(
                    wallproof.main(["diff", str(fa), str(fb), "--svg", str(out_same), "--sarif", str(out_same)]), 2
                )
            self.assertEqual(fa.read_text(encoding="utf-8"), "allow tcp 10.0.0.1/32 any4 80\n")

            # C-P2-8: Text output shows BOTH CIDRs and Tight CIDRs; --json on BudgetExceeded emits JSON + exit 3
            out_txt = io.StringIO()
            with redirect_stdout(out_txt):
                self.assertEqual(wallproof.main(["diff", str(fa), str(fb)]), 1)
            self.assertIn("CIDRs: 10.0.0.2/32", out_txt.getvalue())
            self.assertIn("Tight CIDRs: 10.0.0.1/32", out_txt.getvalue())

            big_a = pathlib.Path(tmp) / "ba.acl"
            big_b = pathlib.Path(tmp) / "bb.acl"
            big_a.write_text("\n".join(f"allow tcp 10.0.{i // 256}.{i % 256}/32 any4 {i}" for i in range(30)), encoding="utf-8")
            big_b.write_text("\n".join(f"allow tcp any4 172.16.{i // 256}.{i % 256}/32 {i}" for i in range(30)), encoding="utf-8")
            out_j3 = io.StringIO()
            with redirect_stdout(out_j3), redirect_stderr(io.StringIO()):
                rc3 = wallproof.main(["diff", str(big_a), str(big_b), "--max-states", "2", "--json"])
            self.assertEqual(rc3, 3)
            self.assertEqual(json.loads(out_j3.getvalue())["verdict"], "INCONCLUSIVE")

    def test_v5_p1_iptables_strict_tokenizer_and_reject_with_semantics(self) -> None:
        """Close iptables shlex tokenizer differentials (unquoted \\ / ') and validate --reject-with."""
        smug_cases = [
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment x\\ --source=10.0.0.0/8 -j DROP\nCOMMIT\n",
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment x\\ -j DROP\nCOMMIT\n",
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment 'ops' -j DROP\nCOMMIT\n",
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment 'a --source=10.0.0.0/8' -j DROP\nCOMMIT\n",
            '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment "ok"glued -j DROP\nCOMMIT\n',
            '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment "bad\\x" -j DROP\nCOMMIT\n',
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -j REJECT --reject-with totally-fake\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p udp -j REJECT --reject-with tcp-reset\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/32 -j REJECT --reject-with icmp-port-unreachable\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -j REJECT --reject-with icmp6-adm-prohibited\nCOMMIT\n",
        ]
        for idx, raw in enumerate(smug_cases):
            with self.subTest(ipt_case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

        ok_ipt = (
            '*filter\n:INPUT DROP [0:0]\n'
            '-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -m comment --comment "allow \\"ops\\" ssh" -j ACCEPT\n'
            '-A INPUT -p tcp --dport 23 -j REJECT --reject-with tcp-reset\n'
            '-A INPUT -p udp --dport 53 -j REJECT --reject-with icmp-port-unreachable\n'
            'COMMIT\n'
        )
        self.assertEqual(len(wallproof.parse_policy(ok_ipt)), 4)

    def test_v5_p1_aws_nested_wrappers_range_whitelist_and_cisco_remarks(self) -> None:
        """Reject nested AWS wrappers, misplaced range keys, bad Cisco IDs/mixes; allow remarks with !/#."""
        sg = {"IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
        bad_aws = [
            {"NetworkAcls": [{"Entries": [], "SecurityGroups": [sg]}]},
            {"SecurityGroups": [{"IpPermissions": [], "NetworkAcls": [{"Entries": []}]}]},
            {"IpPermissions": [{"IpProtocol": "icmp", "IpRanges": [{"CidrIp": "0.0.0.0/0", "FromPort": 8, "ToPort": 0}]}]},
            {"IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0", "PrefixListIds": [{"PrefixListId": "pl-1"}]}]}]},
            {"IpPermissions": [{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0", "UserIdGroupPairs": [{"GroupId": "sg-1"}]}]}]},
        ]
        for idx, doc in enumerate(bad_aws):
            with self.subTest(aws_case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_aws_json(doc)

        ok_sg = wallproof.parse_aws_json({
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "prod"}],
                "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32", "Description": "prod-v6"}],
            }]
        })
        self.assertEqual(len(ok_sg), 2)

        # Cisco remarks with punctuation (! and #) are valid free-form prose to EOL
        ok_remarks = (
            "ip access-list extended EDGE\n"
            " remark Do NOT remove! ticket#1234\n"
            " 10 remark Alert! #ops\n"
            " 20 permit tcp any any eq 443\n"
        )
        self.assertEqual(len(wallproof.parse_policy(ok_remarks)), 1)
        self.assertEqual(len(wallproof.parse_policy("access-list 101 remark DO NOT DELETE!\naccess-list 101 permit ip any any\n")), 1)

        bad_cisco = [
            "permit ip any any\ndrop ip any any\n",
            "deny ip any any any\n",
            "0 remark invalid zero seq\n",
            "010 permit ip any any\n",
            "access-list 0101 permit ip any any\n",
            "access-list xyz remark bad id\n",
        ]
        for raw in bad_cisco:
            with self.subTest(cisco_raw=raw.strip()):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)

    def test_v5_p1_svg_truncated_unknown_cells_view_count_fit_and_sarif_copy(self) -> None:
        """SVG renders '?' on truncated box samples, accurate View counts, intact (truncated), and pure SARIF."""
        # 1. Truncated >128 boxes must render '?' instead of false 'OK'
        a = wallproof.parse_policy(
            "\n".join(f"allow tcp 10.0.0.1 192.0.2.{i} 443" for i in range(128))
            + "\nallow tcp 10.0.0.3 192.0.2.1 443"
        )
        b = wallproof.parse_policy("allow tcp 10.0.0.3 192.0.2.1 80\nallow tcp 10.0.0.2 192.0.2.1 443")
        rep_trunc = wallproof.run_diff(a, b)
        with tempfile.TemporaryDirectory() as tmp:
            svg_p = pathlib.Path(tmp) / "trunc.svg"
            wallproof.render_svg(rep_trunc, svg_p)
            xml_t = svg_p.read_text(encoding="utf-8")
        row_chunk = xml_t.split("10.0.0.3/32")[1].split("10.0.0.2/32")[0]
        self.assertNotIn(">OK<", row_chunk)
        self.assertIn(">?<", row_chunk)
        self.assertIn("?=Truncated (&gt;128)", xml_t)

        # 2. Single box expanding to 14 CIDRs must show exact View 8/14x1/1 (before [:8] cap)
        r_a = wallproof.parse_policy("allow tcp 10.0.0.0/32 any4 443\nallow tcp 10.0.0.255/32 any4 443")
        r_b = wallproof.parse_policy("allow tcp 10.0.0.0/24 any4 443")
        with tempfile.TemporaryDirectory() as tmp:
            svg_v = pathlib.Path(tmp) / "view.svg"
            wallproof.render_svg(wallproof.run_diff(r_a, r_b), svg_v)
            xml_v = svg_v.read_text(encoding="utf-8")
        self.assertIn("View 8/14x1/1", xml_v)

        # 3. _fit_summary_line never exceeds limit or chops '(truncated)' mid-word
        from wallproof.svg import _fit_summary_line

        long_prefix = "SUMMARY : v4: ~1.23e+14L/~4.56e+14T, v6: ~7.89e+50L/~9.87e+50T | CIDRs: "
        fitted = _fit_summary_line(long_prefix, ["2001:db8:dead:beef::/64"] * 12, True, limit=100)
        self.assertLessEqual(len(fitted), 100)
        self.assertTrue(fitted.endswith("(truncated)"), fitted)

        # 4. SARIF rules catalog is deep-copied and shadow results carry rule_index & shadowed_by_indices
        rep_d = wallproof.run_diff([], wallproof.parse_policy("allow tcp any4 any4 443"))
        s1 = wallproof.build_sarif("diff", "x", rep_d)
        s1["runs"][0]["tool"]["driver"]["rules"].clear()
        s2 = wallproof.build_sarif("diff", "x", rep_d)
        self.assertEqual(len(s2["runs"][0]["tool"]["driver"]["rules"]), 4)

        dup_sh = wallproof.run_shadow(wallproof.parse_policy("1 allow tcp any any 1\n1 drop tcp any any 1\n1 drop tcp any any 1"))
        sarif_sh = wallproof.build_sarif("shadow", "x", dup_sh)["runs"][0]["results"]
        self.assertEqual(len(sarif_sh), 2)
        self.assertNotEqual(sarif_sh[0], sarif_sh[1])
        self.assertEqual(sarif_sh[0]["properties"]["rule_index"], 1)
        self.assertEqual(sarif_sh[1]["properties"]["rule_index"], 2)

    def test_v5_p1_cli_samefile_shadow_policy_guard_api_parity_and_work_budget(self) -> None:
        """Verify samefile hardlink collision guard, terminal IPT:POLICY guard, strict API ValueError, and work budget."""
        from wallproof.cli import _validate_output_paths

        with patch("os.path.samefile", return_value=True):
            with self.assertRaises(ValueError):
                _validate_output_paths(["in_a.acl"], "hardlink_alias.svg", None)
            with self.assertRaises(ValueError):
                _validate_output_paths(["in_a.acl"], None, "hardlink_alias.sarif")
            with self.assertRaises(ValueError):
                _validate_output_paths(["in_a.acl"], "out_a.svg", "out_b.sarif")

        # Narrow rule renamed to IPT:INPUT:POLICY MUST still be reported as shadowed
        q = wallproof.parse_policy("drop ip any4 any4\nallow tcp any4 any4 80")
        q[1] = ("IPT:INPUT:POLICY", *q[1][1:])
        self.assertEqual(len(wallproof.run_shadow(q)), 1)

        # Direct Python API enforces ValueError uniformly (no TypeError/IndexError/bool coercion) and forbids ICMP ports
        self.assertEqual(wallproof.run_diff((), [])["verdict"], "EQUIVALENT")
        bad_calls = [
            lambda: wallproof.run_diff([], [("a", True, 4, ((1, 2), (80, 81), (0, 1), (0, 1)))]),
            lambda: wallproof.diff_family(123, [], False, False, 4),  # type: ignore[arg-type]
            lambda: wallproof.diff_family([(123, True, ((6, 7), (80, 81), (0, 1), (0, 1)))], [], False, False, 4),  # type: ignore[list-item]
            lambda: wallproof.diff_family([("r", True, None)], [], False, False, 4),  # type: ignore[list-item]
            lambda: wallproof.diff_family([("r", True, ((1, 2), (80, 81), (0, 1), (0, 1)))], [], False, False, 4),
            lambda: wallproof.ip_cidrs(4, ()),  # type: ignore[arg-type]
            lambda: wallproof.ip_cidrs(4, (True, 2)),  # type: ignore[arg-type]
            lambda: wallproof.make_rule("r", True, (6, 7), (22, 22), None, 4, None, 4),
        ]
        for idx, fn in enumerate(bad_calls):
            with self.subTest(api_case=idx):
                with self.assertRaises(ValueError):
                    fn()

        # Orthogonal 160x160 bands charge sweep_dim iterations against work_budget
        n = 160
        hi = 1 << 32
        ra = [(str(i), False, ((0, 256), (0, 65536), (2 * i, 2 * i + 1), (0, hi))) for i in range(n)]
        rb = [(str(i), False, ((0, 256), (0, 65536), (0, hi), (2 * i, 2 * i + 1))) for i in range(n)]
        with self.assertRaises(wallproof.BudgetExceeded):
            wallproof.diff_family(ra, rb, False, False, 4, n + 4, _work_budget=[256 * (n + 4)])

    def test_v6_p0_unicode_whitespace_and_iptables_quoted_directives(self) -> None:
        """Fail closed on NBSP/control whitespace smuggling, quoted iptables directives, and bad non-filter chains."""
        bad_inputs = [
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment tag\u00a0-s\u00a010.0.0.0/8 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 23 -m comment --comment tag\x1f-s\x1f10.0.0.0/8 -j ACCEPT\nCOMMIT\n",
            "permit tcp any any eq 443\u00a0! established\n",
            "permit tcp any any eq 443\u3000# note\n",
            "remark note\u00a0text\npermit ip any any\n",
            '*filter\n":INPUT" DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP [0:0]\n"-A" INPUT -s 10.0.0.0/8 -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP [0:0]\n"COMMIT"\n',
            '"*filter"\n:INPUT ACCEPT\nCOMMIT\n',
            "*nat\n:OUTPUT -\n:FAKE ACCEPT\nCOMMIT\n*filter\n:INPUT ACCEPT\nCOMMIT\n",
            "10 deny icmp any any any\n20 permit ip any any\n",
        ]
        for idx, raw in enumerate(bad_inputs):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)
        with self.assertRaises(ValueError):
            wallproof.parse_iptables_save('"*filter"\n:INPUT ACCEPT\nCOMMIT\n')

    def test_v6_p1_aws_strict_keys_svg_tight_maybe_disambig_and_cli_win_norm(self) -> None:
        """Verify strict AWS whitelists, SVG TIGHT?/IPv6 disambiguation/UTF-8 guard, Windows path norm, and API."""
        bad_aws = [
            {"Entries": [], "IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "CidrIp": "0.0.0.0/0"}]},
            {"IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "NextToken": "more"}]},
            {
                "Entries": [{
                    "RuleNumber": 1, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                    "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 80, "To": 80, "Egress": True},
                }]
            },
            {
                "Entries": [{
                    "RuleNumber": 1, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                    "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 80, "To": 80}, "ruleaction": "deny",
                }]
            },
            {
                "Entries": [{
                    "RuleNumber": 1, "Protocol": "1", "RuleAction": "allow", "Egress": False,
                    "CidrBlock": "10.0.0.0/8", "IcmpTypeCode": {"Type": -1, "Code": -1, "Extra": 1},
                }]
            },
        ]
        for idx, doc in enumerate(bad_aws):
            with self.subTest(aws_case=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_aws_json(doc)

        # SVG truncated leak must render TIGHT? (never solid green TIGHT) when leaked_cidrs_truncated=True
        a_s = wallproof.parse_policy("allow tcp 10.0.0.3 192.0.2.2 443")
        b_s = wallproof.parse_policy(
            "\n".join(f"allow tcp 10.0.0.1 192.0.2.{i} 443" for i in range(128))
            + "\nallow tcp 10.0.0.3 192.0.2.1 443"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p_svg = pathlib.Path(tmp) / "t.svg"
            wallproof.render_svg(wallproof.run_diff(a_s, b_s), p_svg)
            xml_s = p_svg.read_text(encoding="utf-8")
        row_seg = xml_s.split("10.0.0.3/32")[1]
        self.assertIn(">TIGHT?<", row_seg)
        self.assertNotIn(">TIGHT<", row_seg)

        # Distinct IPv6 /128 addresses differing only in clipped middle hextet must render distinct row labels
        v6_a = wallproof.parse_policy("allow tcp 2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff/128 any6 443")
        v6_b = wallproof.parse_policy("allow tcp 2001:db8:aaaa:fff:cccc:dddd:eeee:ffff/128 any6 443")
        with tempfile.TemporaryDirectory() as tmp:
            p_v6 = pathlib.Path(tmp) / "v6.svg"
            wallproof.render_svg(wallproof.run_diff(v6_a, v6_b), p_v6)
            xml_v6 = p_v6.read_text(encoding="utf-8")
        import xml.etree.ElementTree as ET
        root_v6 = ET.fromstring(xml_v6)
        row_texts = [el.text for el in root_v6.iter() if el.tag.endswith("text") and el.get("x") == "24"]
        # First 3 x="24" texts are title, subtitle, axis header; last 2 are the two IPv6 rows
        self.assertNotEqual(row_texts[-2], row_texts[-1])

        # Windows trailing dot / space collision caught before any file write (cross-OS via os.name patch)
        from wallproof.cli import _validate_output_paths
        with tempfile.TemporaryDirectory() as tmp:
            p_abs = str(pathlib.Path(tmp) / "map.svg")
            in_abs = str(pathlib.Path(tmp) / "in.acl")
            with patch("wallproof.cli.os.name", "nt"):
                with self.assertRaises(ValueError):
                    _validate_output_paths([], p_abs, p_abs + ".")
                with self.assertRaises(ValueError):
                    _validate_output_paths([], p_abs, p_abs + " ")
                with self.assertRaises(ValueError):
                    _validate_output_paths([in_abs], in_abs + ".", None)
            if os.name == "nt":
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(wallproof.main(["demo", "--svg", p_abs, "--sarif", p_abs + "."]), 2)
                self.assertFalse(pathlib.Path(p_abs).exists())

        # Direct API parity: ICMPv6 in IPv4, surrogate/blank rule IDs, fake IPT policy, fmt_witness, sweep_events
        b_tcp = ((6, 7), (80, 81), None, None)
        bad_api = [
            lambda: wallproof.run_diff([], [("x", True, 4, ((58, 59), (0, 65536), None, None))]),
            lambda: wallproof.run_diff([], [("x", True, 6, ((1, 2), (0, 65536), None, None))]),
            lambda: wallproof.run_diff([], [(" ", True, 4, b_tcp)]),
            lambda: wallproof.run_diff([], [(chr(0xD800), True, 4, b_tcp)]),
            lambda: wallproof.fmt_witness((6, 80, 0, 0, 0, -1), 4, None, [], False, True),  # type: ignore[arg-type]
            lambda: wallproof.fmt_witness((17, 53, 0, 0, -1, 0), 4, [], wallproof.family_rules(wallproof.parse_policy("allow tcp any4 any4 80"), 4), False, False),
            lambda: wallproof.sweep_events(0, 10, [(6, 2)], 1),
        ]
        for idx, fn in enumerate(bad_api):
            with self.subTest(api_v6=idx):
                with self.assertRaises(ValueError):
                    fn()

        q_fake = wallproof.parse_policy("allow any any any\ndrop any any any")
        q_fake[1] = ("IPT:FAKE:POLICY", *q_fake[1][1:])
        self.assertEqual(len(wallproof.run_shadow(q_fake)), 1)

        # SARIF results do not alias the same mutable locations list object
        rep_demo = wallproof.run_diff(
            wallproof.parse_policy("allow tcp 10.0.0.1/32 any4 22"),
            wallproof.parse_policy("allow tcp 10.0.0.2/32 any4 80"),
        )
        sarif_doc = wallproof.build_sarif("diff", "x.acl", rep_demo)
        res_list = sarif_doc["runs"][0]["results"]
        self.assertEqual(len(res_list), 2)
        self.assertIsNot(res_list[0]["locations"], res_list[1]["locations"])

    def test_v7_p1_iptables_quoted_tokens_ordering_and_icmp_af0_rejected(self) -> None:
        # IPT-01 / Neon P1-2: quoted directives, targets, flags, or counters must fail closed everywhere
        bad_ipt = [
            '*filter\n:INPUT DROP\n[1:2] "-A" INPUT -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT "DROP"\n-A INPUT -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP "[0:0]"\n-A INPUT -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP\n-A INPUT -p tcp "--dport" 80 -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP\n-A INPUT -m comment "--comment" "ok" -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP\n-A INPUT -p tcp --dport "443" -j ACCEPT\nCOMMIT\n',
            # Neon P2-4: --dport / --dports before -p tcp/udp must fail closed
            '*filter\n:INPUT DROP\n-A INPUT --dport 443 -p tcp -j ACCEPT\nCOMMIT\n',
            '*filter\n:INPUT DROP\n-A INPUT -m multiport --dports 80,443 -p tcp -j ACCEPT\nCOMMIT\n',
        ]
        for idx, raw in enumerate(bad_ipt):
            with self.subTest(ipt_v7=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(raw)
                with self.assertRaises(ValueError):
                    wallproof.parse_iptables_save(raw)

        # Valid counter + quoted --comment value still parses cleanly
        ok_ipt = '*filter\n:INPUT DROP [0:0]\n[1:2] -A INPUT -p tcp --dport 443 -m comment --comment "web ok" -j ACCEPT\nCOMMIT\n'
        self.assertEqual(len(wallproof.parse_policy(ok_ipt)), 2)

        # Neon P1-3 / Astra API-05: af=0 with ICMPv4 (1) or ICMPv6 (58) fails uniformly across ALL APIs
        bad_icmp_v4 = [("x", True, 0, ((1, 2), (0, 65536), None, None))]
        bad_icmp_v6 = [("x", True, 0, ((58, 59), (0, 65536), None, None))]
        for bad_rules in (bad_icmp_v4, bad_icmp_v6):
            for fn in (
                lambda r=bad_rules: wallproof.validate_raw_rules(r),
                lambda r=bad_rules: wallproof.run_diff(r, []),
                lambda r=bad_rules: wallproof.run_verify(r, wallproof.parse_policy("deny tcp any4 any4 eq 80")),
                lambda r=bad_rules: wallproof.run_shadow(r),
            ):
                with self.assertRaises(ValueError):
                    fn()

        # Astra API-01..API-04: direct public API parity (make_rule, parse_port, fmt_witness, sweep_events)
        fam_one = wallproof.family_rules(wallproof.parse_policy("allow tcp any4 any4 80"), 4)
        fam_two = wallproof.family_rules(wallproof.parse_policy("allow tcp any4 any4 80\ndeny tcp any4 any4 80"), 4)
        bad_api_v7 = [
            lambda: wallproof.make_rule(" ", True, (6, 7), (80, 81), None, 4, None, 4),
            lambda: wallproof.make_rule(chr(0xD800), True, (6, 7), (80, 81), None, 4, None, 4),
            lambda: wallproof.parse_port(["eq", "https"], True, (1, 2)),
            lambda: wallproof.parse_port(["443"], False, (0, 256)),
            lambda: wallproof.fmt_witness((6, 80, 0, 0, -1, 0), 4, fam_one, fam_one, False, False),
            lambda: wallproof.fmt_witness((6, 80, 0, 0, 1, 1), 4, fam_two, fam_two, False, False),
            lambda: wallproof.fmt_witness(None, 4, None, [], False, False),  # type: ignore[arg-type]
            lambda: wallproof.sweep_events(0, 10, [(0, 1.5)], 1),  # type: ignore[list-item]
            lambda: wallproof.sweep_events(0, 1, [(0, 1)], 2),
            lambda: wallproof.sweep_events(5, 5, [(0, 10)], 1),
            lambda: wallproof.sweep_events(0, 10, [(0, 10)], -1),
        ]
        for idx, fn in enumerate(bad_api_v7):
            with self.subTest(api_v7=idx):
                with self.assertRaises(ValueError):
                    fn()

    def test_v7_p1_svg_disambig_no_double_suffix_cols_sarif_deepcopy_aws_dyn_and_cli_win(self) -> None:
        import xml.etree.ElementTree as ET
        from tests.test_iptables_and_sarif import _assert_valid_sarif_2_1_0
        from wallproof.cli import _canonical_path_key
        from wallproof.svg import _disambiguate_labels

        # Neon P1-1: _disambiguate_labels never duplicates /128 suffix on colliding 32-char IPv6 CIDRs
        raw_v6 = [
            "2001:db8:111:a:bbbb:cccc:ddd/128",
            "2001:db8:111:b:bbbb:cccc:ddd/128",
        ]
        dis_v6 = _disambiguate_labels(raw_v6, 28)
        self.assertEqual(len(set(dis_v6)), 2)
        for lbl in dis_v6:
            self.assertLessEqual(len(lbl), 28)
            self.assertNotIn("/128/128", lbl)
            self.assertEqual(lbl.count("/128"), 1)

        # Astra SVG-01: 3 distinct IPv6 hosts differing at two positions produce 3 distinct row labels
        pol_3v6 = wallproof.parse_policy(
            "\n".join(
                f"allow tcp aaaa:bbbb:cc{a}c:dddd:eeee:ffff:{b}111:2222 any {p}"
                for a, b, p in [("a", 1, 80), ("a", 2, 81), ("b", 1, 82)]
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            p_3v6 = pathlib.Path(tmp) / "three_v6.svg"
            wallproof.render_svg(wallproof.run_diff([], pol_3v6), p_3v6)
            root_3 = ET.fromstring(p_3v6.read_text(encoding="utf-8"))
        row_lbls = [el.text for el in root_3.iter() if el.tag.endswith("text") and el.get("x") == "24"][-3:]
        self.assertEqual(len(set(row_lbls)), 3, f"Expected 3 distinct IPv6 row labels, got {row_lbls}")

        # Astra SVG-02 / Neon P2-2: dual-stack colliding TCP port range column headers render distinct labels
        pol_cols = wallproof.parse_policy("allow tcp any4 any4 10000-20001\nallow tcp any6 any6 10000-20011")
        with tempfile.TemporaryDirectory() as tmp:
            p_cols = pathlib.Path(tmp) / "cols.svg"
            wallproof.render_svg(wallproof.run_diff([], pol_cols), p_cols)
            root_c = ET.fromstring(p_cols.read_text(encoding="utf-8"))
        col_lbls = [
            el.text for el in root_c.iter()
            if el.tag.endswith("text") and el.get("text-anchor") == "middle" and el.get("y") == "92"
        ]
        self.assertEqual(len(col_lbls), 2)
        self.assertEqual(len(set(col_lbls)), 2, f"Expected 2 distinct column labels, got {col_lbls}")

        # Astra SAR-01: build_sarif deep-copies nested properties so source report mutation cannot corrupt it
        rep = wallproof.run_diff([], wallproof.parse_policy("allow tcp any4 any4 80"))
        sarif_doc = wallproof.build_sarif("diff", "x.acl", rep)
        rep["families"][0]["leak_info"].clear()
        rep["families"][0]["leaked_cidrs"].clear()
        res0 = sarif_doc["runs"][0]["results"][0]
        self.assertEqual(res0["properties"]["witness"]["packet"], "0.0.0.0 -> 0.0.0.0:80/tcp")
        self.assertTrue(res0["properties"]["leaked_cidrs"])

        # Astra QA-01: SARIF validator inspects ALL locations and rejects invalid kind values
        bad_sarif_loc = wallproof.build_sarif("diff", "x.acl", wallproof.run_diff([], wallproof.parse_policy("permit ip any any")))
        bad_sarif_loc["runs"][0]["results"][0]["locations"].append(
            {"physicalLocation": {"artifactLocation": {"uri": "x.acl"}, "region": {"startLine": 0}}}
        )
        with self.assertRaises(AssertionError):
            _assert_valid_sarif_2_1_0(self, bad_sarif_loc)
        bad_sarif_kind = wallproof.build_sarif("diff", "x.acl", wallproof.run_diff([], wallproof.parse_policy("permit ip any any")))
        bad_sarif_kind["runs"][0]["results"][0]["kind"] = "INVALID"
        with self.assertRaises(AssertionError):
            _assert_valid_sarif_2_1_0(self, bad_sarif_kind)

        # Astra AWS-01: malformed elements in inactive SG dynamic refs rejected; valid inactive refs accepted
        for bad_dyn in (
            {"PrefixListIds": [None]},
            {"PrefixListIds": [42]},
            {"PrefixListIds": [{}]},
            {"PrefixListIds": [{"Unknown": "x"}]},
            {"PrefixListIds": [{"PrefixListId": ""}]},
            {"UserIdGroupPairs": [{}]},
            {"UserIdGroupPairs": [{"GroupId": 123}]},
        ):
            doc_bad = {"IpPermissions": [], "IpPermissionsEgress": [{"IpProtocol": "-1", **bad_dyn}]}
            with self.assertRaises(ValueError):
                wallproof.parse_aws_json(doc_bad)
        doc_ok = {
            "IpPermissions": [],
            "IpPermissionsEgress": [{
                "IpProtocol": "-1",
                "PrefixListIds": [{"PrefixListId": "pl-12345", "Description": "s3"}],
                "UserIdGroupPairs": [{"GroupId": "sg-12345", "Description": "app"}],
            }],
        }
        self.assertEqual(wallproof.parse_aws_json(doc_ok), [])

        # Astra IOS-01, IOS-02, Neon P2-4: uniform Cisco grammar, leading-zero named IDs, no permit all/any
        for bad_cisco in (
            "10 deny tcp any4 any4 any\n20 permit tcp any4 any4 eq 443",
            "ip access-list extended 0101\npermit ip any any",
            "ip access-list extended 50\npermit ip any any",
            "ipv6 access-list 0101\npermit ipv6 any any",
            "ip access-list extended EDGE\n10 permit all any any",
            "ip access-list extended EDGE\n10 permit any any any",
        ):
            with self.subTest(bad_cisco=bad_cisco):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad_cisco)

        # Neon P2-3: Windows extended-length \\?\ and \\?\UNC\ prefixes normalize identically
        with patch("wallproof.cli.os.name", "nt"), patch("wallproof.cli.os.path.realpath", side_effect=lambda p: p):
            self.assertEqual(
                _canonical_path_key(r"\\?\C:\tmp\map.svg"),
                _canonical_path_key(r"C:\tmp\map.svg"),
            )
            self.assertEqual(
                _canonical_path_key(r"\\?\UNC\srv\share\map.svg"),
                _canonical_path_key(r"\\srv\share\map.svg"),
            )

    def test_v8_p0_iptables_banner_family_and_comment_double_flag_guard(self) -> None:
        # P0-01: Official iptables-save / ip6tables-save banners lock table family even on policy-only INPUT
        base_v4 = (
            "# Generated by iptables-save v1.8.9 (nf_tables)\n"
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
        )
        mod_v4 = (
            "# Generated by iptables-save v1.8.9 (nf_tables)\n"
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
            "-A OUTPUT -s 192.0.2.1/32 -j DROP\nCOMMIT\n"
        )
        p_v4_a = wallproof.parse_policy(base_v4, chain="INPUT")
        p_v4_b = wallproof.parse_policy(mod_v4, chain="INPUT")
        self.assertEqual(p_v4_a[0][2], 4)
        self.assertEqual(wallproof.run_diff(p_v4_a, p_v4_b)["verdict"], "EQUIVALENT")

        base_v6 = (
            "# Generated by ip6tables-save v1.8.9 (nf_tables)\n"
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
        )
        mod_v6 = (
            "# Generated by ip6tables-save v1.8.9 (nf_tables)\n"
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
            "-A OUTPUT -s 2001:db8::1/128 -j DROP\nCOMMIT\n"
        )
        p_v6_a = wallproof.parse_policy(base_v6, chain="INPUT")
        p_v6_b = wallproof.parse_policy(mod_v6, chain="INPUT")
        self.assertEqual(p_v6_a[0][2], 6)
        self.assertEqual(wallproof.run_diff(p_v6_a, p_v6_b)["verdict"], "EQUIVALENT")
        spec_v6 = wallproof.parse_policy("allow tcp any6 any6 443")
        self.assertEqual(wallproof.run_verify(p_v6_a, spec_v6)["verdict"], "PASS")
        self.assertEqual(wallproof.run_verify(p_v6_b, spec_v6)["verdict"], "PASS")

        # Banner-less iptables table defaults to IPv4 (never dual-stack), so OUTPUT IPv4 change leaves INPUT EQUIVALENT
        bare_a = "*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
        bare_b = "*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -s 192.0.2.1/32 -j DROP\nCOMMIT\n"
        self.assertEqual(wallproof.run_diff(wallproof.parse_policy(bare_a), wallproof.parse_policy(bare_b))["verdict"], "EQUIVALENT")

        # Conflicting banner vs rules or dual banners must fail closed
        for bad_banner in (
            "# Generated by iptables-save v1.8.9\n*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/32 -j ACCEPT\nCOMMIT\n",
            "# Generated by ip6tables-save v1.8.9\n*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -j ACCEPT\nCOMMIT\n",
            "# Generated by iptables-save v1.8.9\n# Generated by ip6tables-save v1.8.9\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n",
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad_banner)

        # P1-01: Double --comment smuggling cannot smuggle a quoted flag/target token
        smug = '*filter\n:INPUT DROP [0:0]\n-A INPUT -m comment --comment --comment "-j" ACCEPT\nCOMMIT\n'
        with self.assertRaises(ValueError):
            wallproof.parse_policy(smug)
        with self.assertRaises(ValueError):
            wallproof.parse_iptables_save(smug)

        # P1-05: Combining IPv4 and IPv6 iptables policies never flags the first table's terminal policy as DEAD
        comb_v4 = wallproof.parse_policy(
            "# Generated by iptables-save v1.8.9\n*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\nCOMMIT\n"
        )
        comb_v6 = wallproof.parse_policy(
            "# Generated by ip6tables-save v1.8.9\n*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\nCOMMIT\n"
        )
        self.assertEqual(wallproof.run_shadow(comb_v4 + comb_v6), [])
        # Non-terminal IPT:INPUT:POLICY followed by another rule of the same family IS still reported DEAD
        mid_pol = comb_v4 + wallproof.parse_policy("allow tcp 10.0.0.1/32 any4 80")
        self.assertEqual([d["rule"] for d in wallproof.run_shadow(mid_pol)], ["IPT:INPUT:POLICY", "#1"])

    def test_v8_p1_cisco_ascii_aws_meta_null_prep_policy_float_proto_svg_lf_and_sarif(self) -> None:
        # P1-02: Signed numeric and non-ASCII Cisco named ACL identifiers fail closed
        for bad_acl in (
            "ip access-list extended -1\npermit ip any any\n",
            "ip access-list extended +101\npermit ip any any\n",
            "ip access-list extended \u0661\npermit ip any any\n",
            "ipv6 access-list -1\npermit ipv6 any any\n",
            "ipv6 access-list \u0661\npermit ipv6 any any\n",
        ):
            with self.subTest(bad_acl=bad_acl.splitlines()[0]):
                with self.assertRaises(ValueError):
                    wallproof.parse_policy(bad_acl)

        # P1-03 & P1-04: Malformed AWS Associations/Tags/metadata and null SG dynamic ref lists fail closed
        bad_aws_v8 = [
            {"Entries": [], "Associations": [{"Bad": 1}]},
            {"Entries": [], "Tags": [{"Bad": 1}]},
            {"Entries": [], "Tags": "not-a-list"},
            {"Entries": [], "IsDefault": "true"},
            {"Entries": [], "VpcId": 123},
            {"NetworkAcls": [{"Entries": []}], "ResponseMetadata": "bad"},
            {
                "IpPermissions": [],
                "IpPermissionsEgress": [{
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                    "PrefixListIds": None,
                }],
            },
            {
                "IpPermissions": [],
                "IpPermissionsEgress": [{
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                    "UserIdGroupPairs": None,
                }],
            },
        ]
        for idx, doc in enumerate(bad_aws_v8):
            with self.subTest(aws_v8=idx):
                with self.assertRaises(ValueError):
                    wallproof.parse_aws_json(doc)
        ok_meta = {
            "NetworkAcls": [{
                "Entries": [],
                "VpcId": "vpc-123",
                "IsDefault": False,
                "Tags": [{"Key": "env", "Value": "prod"}],
                "Associations": [{"NetworkAclAssociationId": "aclassoc-1", "SubnetId": "subnet-1"}],
            }],
            "ResponseMetadata": {"HTTPStatusCode": 200},
        }
        self.assertEqual(wallproof.parse_aws_json(ok_meta), [])

        # P1-06: Direct prep_policy and parse_port validate strict int spans, rule IDs, and bool actions
        full_v4 = ((0, 256), (0, 65536), (0, 1 << 32), (0, 1 << 32))
        bad_direct = [
            lambda: wallproof.prep_policy([("#1", True, ((6, 6), (0, 65536), (0, 1), (0, 1)))], full_v4),
            lambda: wallproof.prep_policy([(" ", True, ((6, 7), (0, 65536), (0, 1), (0, 1)))], full_v4),
            lambda: wallproof.prep_policy([("#1", "false", ((6, 7), (0, 65536), (0, 1), (0, 1)))], full_v4),  # type: ignore[list-item]
            lambda: wallproof.prep_policy([], ((0, 0), (0, 65536), (0, 1), (0, 1))),
            lambda: wallproof.parse_port(["80"], False, (6.0, 7.0)),  # type: ignore[arg-type]
            lambda: wallproof.parse_port(["eq", "80"], True, (True, 7)),  # type: ignore[arg-type]
        ]
        for idx, fn in enumerate(bad_direct):
            with self.subTest(direct_v8=idx):
                with self.assertRaises(ValueError):
                    fn()

        # P1-07: Embedded CRLF in direct API rule IDs is normalized so rendered SVG stays 100% LF-only
        crlf_rules = [("a\r\nb", True, 4, ((6, 7), (80, 81), (0x0A000001, 0x0A000002), (0x0A000002, 0x0A000003)))]
        with tempfile.TemporaryDirectory() as tmp:
            p_lf = pathlib.Path(tmp) / "crlf_id.svg"
            wallproof.render_svg(wallproof.run_diff([], crlf_rules), p_lf)
            raw_svg = p_lf.read_bytes()
        self.assertNotIn(b"\r", raw_svg)
        self.assertIn(b"ALLOW a b", raw_svg)

        # P2-01 & P2-02: shadow_family exposes rule_index/shadowed_by_indices; SARIF labels multiport sub-rules clearly
        dup_fam = wallproof.family_rules(
            wallproof.parse_policy("1 allow tcp any4 any4 80\n1 drop tcp any4 any4 80\n1 drop tcp any4 any4 80"),
            4,
        )
        sh_fam = wallproof.shadow_family(dup_fam, 4)
        self.assertEqual([e["rule_index"] for e in sh_fam], [1, 2])
        self.assertEqual(sh_fam[0]["shadowed_by_indices"], [0])

        mp_ipt = wallproof.parse_policy(
            "# Generated by iptables-save v1.8.9\n"
            "*filter\n:INPUT DROP [0:0]\n"
            "-A INPUT -p tcp --dport 80 -j DROP\n"
            "-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT\n"
            "COMMIT\n"
        )
        mp_sh = wallproof.run_shadow(mp_ipt)
        mp_sarif = wallproof.build_sarif("shadow", "fw.rules", mp_sh)
        mp_res = mp_sarif["runs"][0]["results"][0]
        self.assertIn("multiport sub-rule", mp_res["message"]["text"])
        self.assertIn("partial match on line 5", mp_res["message"]["text"])
        self.assertTrue(mp_res["properties"]["multiport_subrule"])

    def test_v9_p0_af0_ipt_policy_chain_comment_and_kelvin_ascii_rejected(self) -> None:
        # P0-01: Forged IPT:INPUT:POLICY on an af=0 dual-stack rule must NEVER suppress a real shadow finding
        r_af0 = wallproof.parse_policy("drop any any any\nallow any any any")
        r_af0[1] = ("IPT:INPUT:POLICY", *r_af0[1][1:])
        wallproof.validate_raw_rules(r_af0)
        sh_af0 = wallproof.run_shadow(r_af0)
        self.assertEqual(len(sh_af0), 1)
        self.assertEqual(sh_af0[0]["rule"], "IPT:INPUT:POLICY")
        self.assertTrue(sh_af0[0]["contradictory"])

        # P1-01: Custom iptables chain named '--comment' or leading '-' cannot smuggle quoted flags
        bad_chain_comment = '*filter\n:INPUT ACCEPT\n:--comment -\n-A --comment "-p" ipv6-icmp -j ACCEPT\nCOMMIT\n'
        with self.assertRaises(ValueError):
            wallproof.parse_policy(bad_chain_comment)
        with self.assertRaises(ValueError):
            wallproof.parse_iptables_save(bad_chain_comment)
        bad_quoted_chain = '*filter\n:INPUT ACCEPT\n-A "INPUT" -p tcp --dport 80 -j ACCEPT\nCOMMIT\n'
        with self.assertRaises(ValueError):
            wallproof.parse_policy(bad_quoted_chain)

        # P1-02: Unicode case-folding Kelvin sign (U+212A) fails closed in both policy parser and direct APIs
        for bad_kelvin in (
            "permit udp any any eq isa\u212amp\n",
            "permit udp any any eq non500-isa\u212amp\n",
            "allow udp any4 any4 isa\u212amp\n",
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad_kelvin)
        with self.assertRaises(ValueError):
            wallproof.parse_port(["eq", "isa\u212amp"], True, (17, 18))
        with self.assertRaises(ValueError):
            wallproof.parse_proto("tc\u212a")

    def test_v9_p2_direct_parser_types_sarif_exact_ipt_sg_desc_and_cli_strict_flags(self) -> None:
        # P2-01: Direct parse_port and parse_addr reject non-sequence, non-str, and negative indices cleanly
        for fn in (
            lambda: wallproof.parse_port(None),  # type: ignore[arg-type]
            lambda: wallproof.parse_port([80]),  # type: ignore[list-item]
            lambda: wallproof.parse_port(["80"], cisco_only="yes"),  # type: ignore[arg-type]
            lambda: wallproof.parse_addr(["any4"], -2),
            lambda: wallproof.parse_addr(["any4"], -1),
            lambda: wallproof.parse_addr([123], 0),  # type: ignore[list-item]
        ):
            with self.assertRaises(ValueError):
                fn()

        # P2-02: Free-form rule ID 'manual IPT#99' does not produce a synthetic SARIF region.startLine
        s_doc = wallproof.build_sarif(
            "shadow",
            "x.acl",
            [{
                "af": 4, "rule": "manual IPT#99", "rule_index": 1, "action": "ALLOW",
                "cooperative": False, "shadowed_by": ["#1"], "shadowed_by_indices": [0], "contradictory": True,
            }],
        )
        self.assertNotIn("region", s_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"])

        # P2-03: AWS SG IpRanges / Ipv6Ranges Description must be str
        for bad_desc in (
            {"IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": 12}]}]},
            {"IpPermissions": [{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32", "Description": 12}]}]},
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_aws_json(bad_desc)

        # P2-04: CLI rejects abbreviated --ver and catches invalid --max-states even when overridden later
        for bad_argv in (
            ["diff", "absent_A", "absent_B", "--ver"],
            ["demo", "--max-states", "0", "--max-states", "100"],
        ):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    wallproof.main(bad_argv)
                self.assertEqual(cm.exception.code, 2)

    def test_v10_p1_iptables_banner_reserved_chain_cisco_remark_aws_meta_and_port_ascii(self) -> None:
        # P1-01: Synthetic comments '# Generated by ip6tables-save.txt' / '-backup' must NOT flip family to IPv6
        base_tbl = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"
        for fake_hdr in ("# Generated by ip6tables-save.txt\n", "# Generated by ip6tables-save-backup\n"):
            parsed = wallproof.parse_policy(fake_hdr + base_tbl)
            self.assertEqual(parsed[0][2], 4)

        # P1-02: Custom chains colliding with reserved targets DROP/ACCEPT/REJECT fail closed
        for bad_target_chain in (
            "*filter\n:INPUT DROP [0:0]\n:DROP - [0:0]\n-A INPUT -j DROP\n-A DROP -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n:ACCEPT - [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n:REJECT - [0:0]\n-A INPUT -j REJECT\nCOMMIT\n",
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad_target_chain)

        # P1-03: Numbered Cisco remarks enforce single-ACL and no-mixing boundaries
        for bad_remark in (
            "access-list 101 remark first\naccess-list 102 permit ip any any\n",
            "access-list 102 permit ip any any\naccess-list 101 remark second\n",
            "ip access-list extended EDGE\n10 permit ip any any\naccess-list 101 remark mixed\n",
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_policy(bad_remark)

        # P1-04: Nested NextToken or policy keys inside AWS ResponseMetadata fail closed
        for bad_meta in (
            {"NetworkAcls": [{"Entries": []}], "ResponseMetadata": {"NextToken": "more"}},
            {"NetworkAcls": [{"Entries": []}], "ResponseMetadata": {"SecurityGroups": []}},
            {"SecurityGroups": [{"IpPermissions": []}], "ResponseMetadata": {"nested": {"NextToken": "p2"}}},
        ):
            with self.assertRaises(ValueError):
                wallproof.parse_aws_json(bad_meta)

        # P1-05 & P2-02: Direct parse_port / parse_proto reject Kelvin sign before lowercasing and non-bool/float args
        for fn in (
            lambda: wallproof.parse_port(["isa\u212amp"], proto=(17, 18)),
            lambda: wallproof.parse_port(["499-isa\u212amp"], proto=(17, 18)),
            lambda: wallproof.parse_port([], proto=(6.0, 7.0)),  # type: ignore[arg-type]
            lambda: wallproof.parse_proto("-1", allow_minus_one="false"),  # type: ignore[arg-type]
        ):
            with self.assertRaises(ValueError):
                fn()

    def test_v10_p1_ipt_provenance_svg_global_unique_compact_shadow_and_sarif_strict(self) -> None:
        import xml.etree.ElementTree as ET

        # P1-06: Plain str 'IPT:INPUT:POLICY' in direct API cannot spoof iptables terminal policy provenance
        p_spoof = wallproof.parse_policy("drop ip any4 any4\nallow ip any4 any4")
        p_spoof[1] = ("IPT:INPUT:POLICY", *p_spoof[1][1:])
        self.assertEqual(len(wallproof.run_shadow(p_spoof)), 1)
        # Genuine parsed iptables terminal policy is still excluded from dead-rule reports
        p_real = wallproof.parse_policy("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\nCOMMIT\n")
        self.assertEqual(wallproof.run_shadow(p_real), [])

        # P1-07: Global uniqueness across colliding IPv6 label groups in SVG (zero duplicate #1 suffixes)
        cidrs = [
            f"aaaa:aaaa:aaaa:{x}:ffff:ffff:fff:ffe/{n}"
            for n in (128, 127)
            for x in ("aaaa", "aaa")
        ] + ["aaaa:aaaa:aaaa:aaaa:ffff:ffff:fff:fff/128"]
        pol_5v6 = wallproof.parse_policy("\n".join(f"allow tcp {c} any6 {80 + i}" for i, c in enumerate(cidrs)))
        with tempfile.TemporaryDirectory() as tmp:
            p_5v6 = pathlib.Path(tmp) / "five_v6.svg"
            wallproof.render_svg(wallproof.run_diff([], pol_5v6), p_5v6)
            root_5 = ET.fromstring(p_5v6.read_text(encoding="utf-8"))
        row_lbls = [el.text for el in root_5.iter() if el.tag.endswith("text") and el.get("x") == "24"][-5:]
        self.assertEqual(len(row_lbls), 5)
        self.assertEqual(len(set(row_lbls)), 5, f"Duplicate SVG row labels found: {row_lbls}")

        # P1-08: Compact O(N log N + K) shadow_family handles 4,000 rules (2,000 overlapping pairs) fast with O(K) masks
        pairs: list[tuple[str, bool, tuple[tuple[int, int], tuple[int, int], tuple[int, int], tuple[int, int]]]] = []
        for i in range(2000):
            pairs.append((f"A{i}", True, ((6, 7), (443, 444), (4 * i, 4 * i + 2), (1, 2))))
            pairs.append((f"B{i}", False, ((6, 7), (443, 444), (4 * i + 1, 4 * i + 2), (1, 2))))
        t0 = time.perf_counter()
        sh_pairs = wallproof.shadow_family(pairs, 4, max_states=100000)
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(sh_pairs), 2000)
        self.assertLess(elapsed, 1.5)

        # P2-03: Strict \A...\Z ASCII regex rejects IPT#0.1 and trailing-newline IPT#99\n in SARIF
        sarif_bad_ids = wallproof.build_sarif(
            "shadow",
            "fw.rules",
            [
                {
                    "af": 4, "rule": "IPT#0.1", "rule_index": 0, "action": "ALLOW",
                    "cooperative": False, "shadowed_by": ["#1"], "shadowed_by_indices": [0], "contradictory": True,
                },
                {
                    "af": 4, "rule": "IPT#99\n", "rule_index": 1, "action": "ALLOW",
                    "cooperative": False, "shadowed_by": ["#1"], "shadowed_by_indices": [0], "contradictory": True,
                },
            ],
        )
        for res in sarif_bad_ids["runs"][0]["results"]:
            self.assertNotIn("region", res["locations"][0]["physicalLocation"])
            self.assertNotIn("multiport_subrule", res["properties"])
            self.assertNotIn("line None", res["message"]["text"])

    def test_adversarial_parser_fuzzing_1500_mutated_inputs_never_crash_unhandled(self) -> None:
        rng = random.Random(2026)
        seeds = [
            '{"Entries":[{"RuleNumber":100,"Protocol":"6","RuleAction":"allow","Egress":false,"CidrBlock":"10.0.0.0/8","PortRange":{"From":80,"To":443}}]}',
            '{"IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]}',
            "10 permit tcp 10.0.0.0 0.0.0.255 172.16.0.0 0.0.255.255 range 80 443 log",
            "allow udp 2001:db8::/32 any6 53",
            "access-list 101 deny icmp any any",
            "*filter\n:INPUT DROP [0:0]\n[10:640] -A INPUT -s 10.0.0.0/8 -p tcp -m multiport --dports 80,443 -j ACCEPT\nCOMMIT\n",
            "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/32 -p ipv6-icmp -j ACCEPT\nCOMMIT\n",
        ]
        alphabet = list('{}[]":,.-0123456789abcdefxyz!#\n\t /\x00%truefalsenullNaN*')

        for i in range(1500):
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
            if mutated == base:
                mutated = base + rng.choice(alphabet)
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
