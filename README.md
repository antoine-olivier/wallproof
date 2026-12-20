# wallproof

**Prove two firewall tables match or show the exact leaked packet.**

![wallproof 10-second offline demo](docs/demo.gif)

`wallproof` is a zero-dependency, offline Python standard-library firewall verifier built for Code Olympics Winter Championship 2026 in the **Precision** lane.

It proves whether two firewall tables make the exact same allow or deny decision across all $2^{88}$ IPv4 and $2^{280}$ IPv6 packet tuples. It also verifies formal security invariants, detects cooperatively shadowed dead rules, and renders a deterministic 2D leak map. Empty, malformed, ambiguous, and oversized inputs fail loudly with clear errors.

---

## Run the Full Test Suite in 1 Command

You only need Python 3.10 or newer. No package install, no network access, no containers, and no external solver are required.

```bash
python -m unittest discover -s tests -v
```

This single command runs **125 deterministic tests** in ~8 seconds, covering:
- **445 brute-forced mini-worlds** spanning over 1.15 million concrete packets against an independent non-circular oracle.
- **200 seeded random dual-stack policies** checked for reflexivity, anti-symmetry, default-flip duality, shadow-deletion equivalence, and independent witness soundness.
- **1,000 mutated hostile inputs** fuzzed against the parsers to verify zero unhandled crashes.
- **Empty, malformed, ambiguous, and huge input contracts**, plus an automated meta-test proving every named claim in this README maps to an actual test.

---

## Try the Offline Demo in 1 Command

```bash
python wallproof.py demo --svg demo_diff_map.svg
```

Both `python wallproof.py ...` and `python -m wallproof ...` work offline in ~15 ms on the bundled Cisco edge refactor fixtures:

```text
Verdict: NOT_EQUIVALENT
  IPv4: leaked=4 tightened=256 states=12
    LEAK : 10.4.12.4 -> 172.16.0.9:8443/tcp (DENY #20 vs ALLOW #20)
    TIGHT: 10.9.0.0 -> 172.16.0.9:22/tcp (ALLOW #35 vs DENY #50)
    CIDRs: 10.4.12.4/30
  DEAD #70 (DENY) <- ['#50', '#60']
```

![wallproof 2D Firewall Equivalence Map](docs/demo_diff_map.svg)

---

## More Offline Examples

### Security Invariant Verification

Verify formal must-deny and must-allow security invariants against any firewall table:

```bash
python wallproof.py verify fixtures/demo_cisco_old.txt fixtures/demo_invariants.txt
python wallproof.py verify fixtures/demo_cisco_new.txt fixtures/demo_invariants.txt
```

The original table passes every invariant. The refactored table fails with concrete counterexample packets for both the port 8443 leak and the broken SSH reachability.

### Cross-Vendor Equivalence Proof

Prove that a cloud Security Group file matches an equivalent Cisco extended table across both IPv4 and IPv6:

```bash
python wallproof.py diff fixtures/demo_aws_sg.json fixtures/demo_cisco_equiv_sg.txt
```

```text
Verdict: EQUIVALENT
  IPv4: leaked=0 tightened=0 states=4
  IPv6: leaked=0 tightened=0 states=3
```

### Cloud Network Table Ingress, Egress, and IPv6

Catch a single leaked IPv6 host on port 8443 or an egress port expansion:

```bash
python wallproof.py diff fixtures/demo_aws_nacl_old.json fixtures/demo_aws_nacl_new.json
python wallproof.py diff fixtures/demo_aws_nacl_old.json fixtures/demo_aws_nacl_new.json --egress
```

### Cooperative Shadowing Detection

```bash
python wallproof.py shadow fixtures/demo_cisco_old.txt --json
```

Rule `#70` is completely unreachable. Neither `#50` nor `#60` covers `#70` alone, yet together they cover its entire `/24` subnet and `#50` contradicts its deny action.

---

## Precision Claims and Edge-Case Matrix

Every claim below is backed by at least one named test in `tests/`. `test_readme_claims_matrix_every_claim_maps_to_real_passing_test` automatically parses this README and fails the build if any cited test is missing.

### 1. Empty Inputs

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Empty, whitespace-only, BOM, header-only, and comment-only policies parse cleanly to `[]` | `test_empty_whitespace_and_comment_only_policies_parse_to_empty_rules`, `test_oracle_empty_policies_all_default_combinations` |
| Empty cloud rule arrays like `{"Entries": []}` and `{"IpPermissions": []}` parse cleanly to `[]` | `test_empty_aws_nacl_and_sg_rule_lists_parse_cleanly` |
| Empty `verify` specification files fail loudly with exit `2` to prevent vacuous `PASS` | `test_empty_verify_specs_fails_loudly_to_prevent_vacuous_pass` |
| Empty JSON shells `{}`, `[]`, or empty wrapper arrays fail loudly with `ValueError` | `test_empty_json_object_and_empty_array_rejected` |

### 2. Malformed Inputs

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| String `"Egress": "false"`, `0`, `1`, or `null` rejected instead of Python `bool()` coercion | `test_aws_nacl_rejects_string_egress_bool_coercion` |
| Empty `"PortRange": {}` rejected instead of silently widening to all 65,536 ports | `test_aws_nacl_rejects_empty_port_range_object` |
| JSON booleans and floats rejected for integer rule numbers, ports, and ICMP fields | `test_aws_json_rejects_bool_and_float_integers` |
| Cloud `RuleNumber` outside `1..32767` rejected loudly | `test_aws_nacl_rejects_out_of_range_rule_numbers` |
| Non-standard JSON `NaN`, `Infinity`, `-Infinity`, and 5,000-level deep nesting fail with `ValueError` | `test_aws_json_rejects_nan_infinity_and_deep_nesting`, `test_p1_malformed_aws_json_raises_value_error_not_crash` |
| NUL bytes, invalid UTF-8 binary files, and non-ASCII Unicode digits rejected loudly | `test_parser_rejects_nul_bytes_invalid_utf8_and_non_ascii_digits` |
| IPv6 interface scope IDs and mismatched IPv4 or IPv6 JSON CIDR fields rejected | `test_parser_rejects_ipv6_scope_ids_and_mismatched_aws_cidr_families` |
| Missing `IpProtocol` in Security Groups, explicit ports on AWS `Protocol: "-1"`, invalid ICMP type or explicit ICMP port ranges, bad direct API `af` or `egress`, and empty `--svg ""` fail closed | `test_r5_p1_aws_sg_missing_protocol_and_all_traffic_with_ports_rejected`, `test_r5_p1_icmp_negative_type_and_explicit_full_range_ports_rejected`, `test_r5_p1_direct_api_invalid_af_and_non_bool_egress_rejected`, `test_r5_p2_empty_svg_negative_zero_port_empty_cidr_and_xml_ctrl_chars` |
| Non-positive `--max-states`, non-bool API defaults, bad CLI args, missing files, and unwritable SVG paths exit `2` | `test_cli_and_api_reject_non_positive_max_states_and_non_bool_defaults`, `test_cli_handles_unwritable_svg_path_and_module_entrypoint`, `test_p1_cli_missing_file_and_bad_syntax_exit_2`, `test_p2_cli_rejects_extra_positional_args_exit_2`, `test_r2_p2_cli_rejects_svg_on_shadow_and_verify` |

### 3. Ambiguous Inputs

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Duplicate JSON keys rejected via `object_pairs_hook` to prevent action key smuggling | `test_aws_json_rejects_duplicate_keys_anti_smuggling` |
| Entries defining both `CidrBlock` and `Ipv6CidrBlock`, or both `CidrIp` and `CidrIpv6`, rejected | `test_aws_json_rejects_dual_ipv4_and_ipv6_cidr_in_same_entry` |
| Mixed NACL and Security Group keys or multi-object cloud wrappers rejected | `test_aws_json_rejects_mixed_nacl_and_sg_keys_or_wrappers`, `test_p0_aws_multi_object_wrapper_rejected` |
| Extra trailing tokens, double `log`, standard ACL headers, and truncated Cisco headers rejected | `test_cisco_rejects_ambiguous_extra_tokens_and_truncated_headers`, `test_r5_p1_truncated_standard_and_malformed_cisco_headers_rejected` |
| Duplicate rule IDs across numbered or unnumbered ACL blocks never collide in shadowing proofs | `test_r2_p0_shadow_duplicate_rule_ids_never_collide` |

### 4. Huge Inputs and Fail-Closed State Budget

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Files exceeding the 10 MB safety cap are rejected via `stat()` before allocating RAM | `test_oversized_text_and_file_rejected_before_parsing_in_constant_time` |
| 1,000-rule dual-stack diff plus shadowing catches a single `/128` IPv6 leak in `< 0.5 s` | `test_1000_rule_dual_stack_policy_exact_diff_and_shadow_under_half_second` |
| Exact arbitrary-precision integer arithmetic across all $2^{280}$ IPv6 tuples with zero float loss | `test_ipv6_full_2_280_volume_exact_precision_no_float_rounding` |
| Adversarial 4D hyper-checkerboards hit `--max-states` cleanly and exit `3` (`INCONCLUSIVE`) | `test_adversarial_4d_hyper_checkerboard_triggers_budget_cleanly`, `test_cli_budget_exceeded_returns_exit_3_and_stderr` |
| Leaf-heavy policies never evict cached internal FDD states or trigger spurious budget errors | `test_p1_leaf_heavy_policy_no_cache_eviction_or_spurious_budget` |

### 5. Non-Circular Oracles, Algebraic Laws, Vendors, and SVG Security

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Exhaustive brute-force differential oracle across 445 random worlds and >1.15M packets | `test_oracle_200_random_miniworlds_default_deny`, `test_oracle_60_random_miniworlds_shadow_exact_cover_sets`, `test_100_random_miniworlds_exact_diff_and_shadow` |
| Metamorphic algebraic laws across 200 seeded dual-stack policies with independent witness verification | `test_metamorphic_algebraic_laws_200_seeded_random_policies`, `test_verify_soundness_and_completeness_against_independent_linear_oracle`, `test_leaf_prune_popcount_at_most_one_invariant` |
| 1,000-input adversarial parser fuzzer guarantees zero unhandled crashes | `test_adversarial_parser_fuzzing_1000_mutated_inputs_never_crash_unhandled` |
| All 33 contiguous Cisco wildcards, cross-vendor AWS↔Cisco equivalence, 4D IPv6 shadowing, invariants, and dual-stack transitivity | `test_cisco_all_33_contiguous_wildcards`, `test_cross_vendor_aws_sg_equals_cisco_ios_dual_stack`, `test_cross_vendor_aws_nacl_equals_compact_acl`, `test_shadow_cooperative_4d_ipv6_split`, `test_verify_bundled_invariants_pass_old_and_fail_new`, `test_p0_af0_diff_transitivity_and_congruence` |
| XSS-escaped SVG output, independent 128-box leak and tightened caps, stdlib-only and PEP 8 checks | `test_svg_escapes_html_and_xss_in_rule_ids`, `test_p1_128_tight_boxes_never_starve_leak_cidrs_or_svg`, `test_stdlib_only_across_entire_package`, `test_pep8_code_quality_docstrings_and_line_length`, `test_readme_claims_matrix_every_claim_maps_to_real_passing_test` |

---

## Explicit Non-Goals

`wallproof` models stateless 4-tuple filters only. Rather than returning an unsound proof, it exits with code `2` and raises `ValueError` on every unsupported construct below:

- **Non-contiguous Cisco wildcards** such as `0.0.255.0` or `128.0.0.0` — verified by `test_cisco_rejects_non_contiguous_wildcards`.
- **Stateful or option clauses** including `established`, `reflect`, `time-range`, `neq`, `dscp`, `tos`, `fragments`, source ports, and standard Cisco ACLs without protocol or destination — verified by `test_cisco_rejects_all_stateful_and_l3_options`, `test_cisco_rejects_source_port_clause`, `test_cisco_rejects_standard_acl_without_proto_dst`.
- **Dynamic cloud references and duplicate NACL rule numbers** including `UserIdGroupPairs`, `PrefixListIds`, integer CIDRs, and duplicate `RuleNumber` entries — verified by `test_aws_sg_rejects_dynamic_group_and_prefix_list`, `test_p2_rejects_integer_cidr_duplicate_nacl_and_icmp_port`.
- **Specific ICMP type or code filters** and L4 port clauses attached to ICMP rules — verified by `test_aws_nacl_icmp_wildcard_allowed_specific_rejected`, `test_p0_aws_sg_icmp_type_code_rejected`.
- **Mixed IPv4 and IPv6 rules**, routing tables, network translation, and IPv6 scope IDs — verified by `test_rejects_mixed_ipv4_ipv6_single_rule` and `test_parser_rejects_ipv6_scope_ids_and_mismatched_aws_cidr_families`.

Visual and network summaries cap independently at 128 leak boxes and 128 tightened boxes. Exact packet counts and witness proofs stay completely uncapped, verified by `test_p1_128_tight_boxes_never_starve_leak_cidrs_or_svg`.

---

## Architecture and Key Engineering Decisions

`wallproof` is structured as a modular, zero-dependency Python package under `wallproof/`:

| Module | Responsibility |
| :--- | :--- |
| `wallproof/models.py` | Strict type guards (`require_strict_int`, `require_strict_bool`), positive state-budget checks, and domain constants |
| `wallproof/parsers.py` | Fail-closed parsers for Cisco IOS, AWS NACL, AWS Security Group JSON, and compact `.acl` rules |
| `wallproof/fdd.py` | Exact 4D sweep-line Firewall Decision Diagram engine with $O(1)$ bitmask suffix pruning and leaf-free memoization |
| `wallproof/analysis.py` | Dual-stack `run_diff`, index-tagged `run_shadow`, and exact `run_verify` invariant reduction |
| `wallproof/svg.py` | Deterministic, HTML-escaped 2D SVG Leak Map renderer |
| `wallproof/cli.py` | CLI dispatcher (`demo`, `diff`, `shadow`, `verify`) with pre-read `stat()` file-size protection and explicit exit codes |

### Main Decisions Behind the Design

1. **Exact 4D memoized decision diagram instead of sampling or external solvers** — Sampling misses single leaked `/32` or `/128` hosts, while external solvers require heavy native runtimes. Splitting each axis only at active rule endpoints compresses $2^{128}$ IPv6 addresses into $O(N)$ atomic spans with zero external dependencies.
2. **Leaf-free bounded memoization** — Only internal states enter `@lru_cache(maxsize=None)`, bounded strictly by `--max-states`. At a leaf, `prune()` guarantees at most one active bit (`popcount <= 1`), so leaves evaluate in $O(1)$ without evicting internal states.
3. **Fail-closed parser over permissive coercion** — A security verifier must never guess intent on malformed policies. Duplicate keys, string booleans, float integers, empty `PortRange: {}`, non-ASCII digits, and files over 10 megabytes fail closed instead of causing silent false verdicts.
4. **Exact invariant reduction** — `run_verify` reduces every must-deny or must-allow invariant $Q$ on policy $P$ to `diff([Q] + P, P)`. This reuses the exact same oracle-verified engine without duplicating decision logic.

---

## Commands and Exit Codes

```text
python wallproof.py demo [--json] [--svg OUT.svg] [--max-states N]
python wallproof.py diff OLD NEW [--default deny|allow] [--egress] [--json] [--svg OUT.svg] [--max-states N]
python wallproof.py verify POLICY SPECS [--default deny|allow] [--egress] [--json] [--max-states N]
python wallproof.py shadow POLICY [--egress] [--json] [--max-states N]
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Proven `EQUIVALENT`, `PASS` for `verify`, or `0` shadowed rules |
| `1` | `NOT_EQUIVALENT`, `FAIL` with witness, or dead rules found |
| `2` | Invalid CLI usage, missing or oversized file, empty verify specs, or malformed or ambiguous syntax |
| `3` | `INCONCLUSIVE` because `--max-states` was reached cleanly |

---

## AI Usage and Explainability

AI coding assistants assisted with ideation, independent adversarial review, modular refactoring, and expanding the hostile test suite.

The author directly reviewed every module in `wallproof/`. The engine is verified against non-circular brute-force oracles across 445 random worlds, 200 algebraic trials, and 1,000 parser fuzz mutations. The author can explain the 4D sweep-line engine, bitmask wildcard pruning, leaf-free memoization, fail-closed parser guards, invariant reduction, and vector renderer in full.

## License

MIT — see `LICENSE`.
