# wallproof

**Prove two firewall tables match or show the exact leaked packet.**

![wallproof 10-second offline demo](docs/demo.gif)

`wallproof` is a zero-dependency, offline Python standard-library firewall verifier built for Code Olympics Winter Championship 2026 in the **Precision** lane.

It proves whether two firewall tables make the exact same allow or deny decision across all $2^{88}$ IPv4 and $2^{280}$ IPv6 packet tuples. It parses Cisco extended tables, cloud network tables, cloud security groups, and Linux `iptables-save` files. It also verifies security invariants, detects shadowed dead rules, emits SARIF 2.1.0 security reports, and renders a deterministic 2D leak map.

---

## Run the Full Test Suite in 1 Command

You only need Python 3.10 or newer. No package install, no network access, no containers, and no external solver are required.

```bash
python -m unittest discover -s tests -v
```

This single command runs **172 deterministic tests** in ~10–20 seconds locally, covering:
- **445 brute-forced mini-worlds** spanning over 1.15 million concrete packets against an independent non-circular oracle.
- **54/54 in-memory AST self-mutants killed (100% kill rate)** across all 8 production modules using real test-suite methods, demonstrating non-circular fault detection.
- **200 seeded algebraic trials** across 400 generated policies verify algebraic laws and independent witness soundness. Another **1,500 mutated hostile inputs** fuzz all four parsers.
- **Empty, malformed, ambiguous, and huge input contracts**, plus a meta-test verifying all headline README counts (`172`, `54/54`, `445`, `1.15M`, `200`, `1,500`) and mapping every named claim to an actual test.

---

## Try the Offline Demo in 1 Command

```bash
python wallproof.py demo --svg demo_diff_map.svg --sarif wallproof.sarif
```

Both `python wallproof.py ...` and `python -m wallproof ...` run completely offline in under 0.2 s via CLI, or ~10 ms in-process, on the bundled Cisco edge refactor fixtures:

```text
Verdict: NOT_EQUIVALENT
  IPv4: leaked=4 tightened=256 states=12
    LEAK : 10.4.12.4 -> 172.16.0.9:8443/tcp (DENY #20 vs ALLOW #20)
    TIGHT: 10.9.0.0 -> 172.16.0.9:22/tcp (ALLOW #35 vs DENY #50)
    CIDRs: 10.4.12.4/30
    Tight CIDRs: 10.9.0.0/24
  DEAD #70 (DENY) <- ['#50', '#60']
```

![wallproof 2D Firewall Equivalence Map](docs/demo_diff_map.svg)

---

## More Offline Examples

### Three-Vendor Cross-Platform Equivalence

Prove that a Linux `iptables-save` table matches a Cisco extended table (IPv4):

```bash
python wallproof.py diff fixtures/demo_iptables_equiv_cisco.rules fixtures/demo_cisco_old.txt
```

```text
Verdict: EQUIVALENT
  IPv4: leaked=0 tightened=0 states=12
```

Or prove that a dual-stack cloud Security Group matches a dual-stack Cisco table:

```bash
python wallproof.py diff fixtures/demo_aws_sg.json fixtures/demo_cisco_equiv_sg.txt
```

```text
Verdict: EQUIVALENT
  IPv4: leaked=0 tightened=0 states=4
  IPv6: leaked=0 tightened=0 states=3
```

### Security Invariant Verification and CI SARIF Output

Verify formal must-deny and must-allow security invariants against any firewall table and emit a standard SARIF 2.1.0 report for GitHub Code Scanning:

```bash
python wallproof.py verify fixtures/demo_cisco_old.txt fixtures/demo_invariants.txt
python wallproof.py verify fixtures/demo_cisco_new.txt fixtures/demo_invariants.txt --sarif verify.sarif
```

The original table passes every invariant. The refactored table fails with concrete counterexample packets for both the port 8443 leak and the broken SSH reachability.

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
| NUL bytes, exotic control or Unicode line separators and non-ASCII whitespace such as `\x0c`, `\x1f`, `\x85`, `\u00a0`, `U+2028`, and bare `\r` in text policy formats, invalid UTF-8 binary files, and non-ASCII Unicode digits rejected loudly | `test_parser_rejects_nul_bytes_invalid_utf8_and_non_ascii_digits`, `test_v4_p0_asymmetric_defaults_ipv6_transitivity_and_strict_line_separators`, `test_v6_p0_unicode_whitespace_and_iptables_quoted_directives` |
| IPv6 interface scope IDs and mismatched IPv4 or IPv6 JSON CIDR fields rejected | `test_parser_rejects_ipv6_scope_ids_and_mismatched_aws_cidr_families` |
| Missing `IpProtocol` in Security Groups, missing `Egress` or `PortRange` in TCP or UDP NACLs, strict AWS schema key and metadata whitelists including `Tags`, `Associations`, `ResponseMetadata`, and string `Description` fields, malformed or `null` inactive dynamic references, missing or `-1` TCP or UDP ports, empty ranges, bare or non-canonical cloud CIDRs, top-level or nested paginated `NextToken` exports, inverted `/hostmask` forms, leading-zero, signed, or non-ASCII Cisco ACL names, prefixes, sequences, protocols, or Unicode case-folding ports such as `isaKmp`, protocol-mismatched symbolic ports, non-L4 ports, and invalid ICMP families including `af=0` fail closed | `test_r5_p1_aws_sg_missing_protocol_and_all_traffic_with_ports_rejected`, `test_r5_p1_icmp_negative_type_and_explicit_full_range_ports_rejected`, `test_audit_p1_aws_dual_stack_32767_strict_cidr_non_l4_ports_and_icmp_family`, `test_10_p0_inverted_ipv4_hostmasks_rejected_and_iptables_netmasks_accepted`, `test_10_p1_shadow_excludes_ipt_policy_leading_zeros_bare_deny_and_aws_strictness`, `test_r5_p1_direct_api_invalid_af_and_non_bool_egress_rejected`, `test_r5_p2_empty_svg_negative_zero_port_empty_cidr_and_xml_ctrl_chars`, `test_v4_p1_parsers_mixed_seq_aws_wrappers_misplaced_keys_comments_and_ports`, `test_v5_p1_aws_nested_wrappers_range_whitelist_and_cisco_remarks`, `test_v6_p1_aws_strict_keys_svg_tight_maybe_disambig_and_cli_win_norm`, `test_v7_p1_iptables_quoted_tokens_ordering_and_icmp_af0_rejected`, `test_v7_p1_svg_disambig_no_double_suffix_cols_sarif_deepcopy_aws_dyn_and_cli_win`, `test_v8_p1_cisco_ascii_aws_meta_null_prep_policy_float_proto_svg_lf_and_sarif`, `test_v9_p0_af0_ipt_policy_chain_comment_and_kelvin_ascii_rejected`, `test_v9_p2_direct_parser_types_sarif_exact_ipt_sg_desc_and_cli_strict_flags`, `test_v10_p1_iptables_banner_reserved_chain_cisco_remark_aws_meta_and_port_ascii` |
| Non-positive `--max-states` on any occurrence, unabbreviated CLI flags (`allow_abbrev=False`), non-bool API defaults, `--default` on `shadow` or `demo`, `--chain` on non-iptables files, CLI output-path, hardlink, and Windows extended-prefix or trailing-dot collisions where `--svg` or `--sarif` would overwrite inputs or each other, bad CLI args, missing files, invalid direct API `af`, `prep_policy`, `parse_port`, `parse_addr`, float or non-L4 ports, ICMP families, blank or surrogate IDs, spans, sweeps, or shadowed witnesses, and unwritable SVG or SARIF paths exit `2` or raise `ValueError` | `test_cli_and_api_reject_non_positive_max_states_and_non_bool_defaults`, `test_cli_handles_unwritable_svg_path_and_module_entrypoint`, `test_p1_cli_missing_file_and_bad_syntax_exit_2`, `test_p2_cli_rejects_extra_positional_args_exit_2`, `test_r2_p2_cli_rejects_svg_on_shadow_and_verify`, `test_sarif_determinism_and_cli_error_guards`, `test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags`, `test_t0_p1_iptables_missing_chain_policy_aws_proto_cidrs_non_l4_witness_and_demo_default`, `test_10_p2_version_sarif_metadata_cisco_ports_cli_guards_and_direct_span_validation`, `test_v4_p1_api_validation_cumulative_verify_budget_sparse_sweep_and_iptables`, `test_v4_p1_svg_overlap_cells_truncation_xml_and_cli_collision_json`, `test_v5_p1_cli_samefile_shadow_policy_guard_api_parity_and_work_budget`, `test_v6_p1_aws_strict_keys_svg_tight_maybe_disambig_and_cli_win_norm`, `test_v7_p1_iptables_quoted_tokens_ordering_and_icmp_af0_rejected`, `test_v7_p1_svg_disambig_no_double_suffix_cols_sarif_deepcopy_aws_dyn_and_cli_win`, `test_v8_p1_cisco_ascii_aws_meta_null_prep_policy_float_proto_svg_lf_and_sarif`, `test_v9_p2_direct_parser_types_sarif_exact_ipt_sg_desc_and_cli_strict_flags` |

### 3. Ambiguous Inputs

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Duplicate JSON keys rejected via `object_pairs_hook` to prevent action key smuggling | `test_aws_json_rejects_duplicate_keys_anti_smuggling` |
| Entries defining both `CidrBlock` and `Ipv6CidrBlock`, including `null`, or both `CidrIp` and `CidrIpv6`, rejected; dual-stack AWS `RuleNumber: 32767` pairs accepted | `test_aws_json_rejects_dual_ipv4_and_ipv6_cidr_in_same_entry`, `test_audit_p1_aws_dual_stack_32767_strict_cidr_non_l4_ports_and_icmp_family`, `test_v4_p1_parsers_mixed_seq_aws_wrappers_misplaced_keys_comments_and_ports` |
| Mixed NACL and Security Group keys, nested or wrapper-plus-sibling keys, wrapper mismatches, or multi-object cloud wrappers rejected | `test_aws_json_rejects_mixed_nacl_and_sg_keys_or_wrappers`, `test_p0_aws_multi_object_wrapper_rejected`, `test_v4_p1_parsers_mixed_seq_aws_wrappers_misplaced_keys_comments_and_ports`, `test_v5_p1_aws_nested_wrappers_range_whitelist_and_cisco_remarks` |
| Extra trailing tokens, unspaced inline `#` or `!` comments on rules while accepting punctuation inside `remark` lines, double `log`, standard or multiple numbered Cisco ACLs, duplicate named blocks, mixed sequence numbers, mixed compact and Cisco `permit` syntax, `all` or `any` protocol inside Cisco blocks, sequence `0`, bare IPv6 or IPv6 wildcards, mixed bare and named Cisco blocks, truncated rules, wildcard bypasses, and `-1` outside AWS JSON rejected | `test_cisco_rejects_ambiguous_extra_tokens_and_truncated_headers`, `test_r5_p1_truncated_standard_and_malformed_cisco_headers_rejected`, `test_audit_p0_cisco_block_af_sequence_sorting_and_multi_acl_rejected`, `test_audit_p0_cisco_truncated_rule_and_wildcard_bypass_rejected`, `test_t0_p0_cisco_ipv6_wildcard_bare_ipv6_strict_ports_seq0_and_mixed_blocks_rejected`, `test_v4_p1_parsers_mixed_seq_aws_wrappers_misplaced_keys_comments_and_ports`, `test_v5_p1_aws_nested_wrappers_range_whitelist_and_cisco_remarks`, `test_v7_p1_svg_disambig_no_double_suffix_cols_sarif_deepcopy_aws_dyn_and_cli_win` |
| Duplicate rule IDs across unnumbered compact rules or dual-stack Cisco blocks never collide in shadowing proofs and expose exact `rule_index` and `shadowed_by_indices` | `test_r2_p0_shadow_duplicate_rule_ids_never_collide`, `test_v4_p1_api_validation_cumulative_verify_budget_sparse_sweep_and_iptables` |

### 4. Huge Inputs and Fail-Closed State Budget

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Files exceeding the 10 MB safety cap are rejected via bounded binary read `read(MAX + 1)` with zero `stat()` race | `test_oversized_text_and_file_rejected_before_parsing_in_constant_time`, `test_audit_p1_tick_exact_boundary_and_bounded_file_read` |
| 1,000-rule dual-stack diff plus shadowing catches a single `/128` IPv6 leak in `< 0.5 s` | `test_1000_rule_dual_stack_policy_exact_diff_and_shadow_under_half_second` |
| 5,000 source-disjoint rules, 4,000 overlapping-pair rules, and 2,500 identical rules run `shadow` with compact $O(N \log N + K)$ local bitmasks under `< 1.5 s` (`< 0.5 s` on disjoint and identical benchmarks); overlapping cross-products enforce `max_states` cleanly; `verify` checks dual-stack invariants cleanly | `test_audit_p1_shadow_o_n2_budget_guard_and_verify_family_isolation`, `test_t0_p1_shadow_disjoint_o_nlogn_and_overlapping_budget_enforced`, `test_t0_p0_verify_af0_congruence_and_default_allow_ipv6_leak`, `test_v10_p1_ipt_provenance_svg_global_unique_compact_shadow_and_sarif_strict` |
| Exact arbitrary-precision integer arithmetic across all $2^{280}$ IPv6 tuples with zero float loss | `test_ipv6_full_2_280_volume_exact_precision_no_float_rounding` |
| Adversarial 4D hyper-checkerboards, orthogonal band sweeps, memory-bounded `sweep_events`, cumulative `verify` work budgets, and large `diff` or `collect` DoS inputs enforce `--max-states` and work budgets cleanly, exiting `3` with `INCONCLUSIVE`, including JSON on `--json` | `test_adversarial_4d_hyper_checkerboard_triggers_budget_cleanly`, `test_cli_budget_exceeded_returns_exit_3_and_stderr`, `test_10_p0_diff_family_dos_budget_enforced_and_linear_bigints`, `test_v4_p1_api_validation_cumulative_verify_budget_sparse_sweep_and_iptables`, `test_v4_p1_svg_overlap_cells_truncation_xml_and_cli_collision_json`, `test_v5_p1_cli_samefile_shadow_policy_guard_api_parity_and_work_budget` |
| Leaf-heavy policies never evict cached internal FDD states or trigger spurious budget errors | `test_p1_leaf_heavy_policy_no_cache_eviction_or_spurious_budget` |

### 5. Non-Circular Oracles, Self-Mutation, Linux iptables, SARIF 2.1.0, and SVG Security

| Edge Case & Guaranteed Behavior | Named Test Coverage |
| :--- | :--- |
| Exhaustive brute-force differential oracle across 445 random worlds and >1.15M packets | `test_oracle_200_random_miniworlds_default_deny`, `test_oracle_60_random_miniworlds_shadow_exact_cover_sets`, `test_100_random_miniworlds_exact_diff_and_shadow` |
| 54/54 surgical AST self-mutants killed across all 8 modules by real tests (100% kill rate) + 200 algebraic trials + 1,500 parser fuzz mutations | `test_surgical_ast_mutants_across_all_8_modules_killed_by_real_suite`, `test_metamorphic_algebraic_laws_200_seeded_random_policies`, `test_verify_soundness_and_completeness_against_independent_linear_oracle`, `test_leaf_prune_popcount_at_most_one_invariant`, `test_adversarial_parser_fuzzing_1500_mutated_inputs_never_crash_unhandled` |
| Linux `iptables-save` and `ip6tables-save` `*filter` chains, strict `# Generated by iptables-save` and `ip6tables-save` banner family inference, validated `:CHAIN` policies rejecting reserved target chain names, strict ASCII space/tab double-quote tokenizer rejecting any quoted token outside `--comment` values including `--comment --comment` and dash-prefixed chain smuggling and enforcing `-p` before `--dport`, semantic `--reject-with` validation, undeclared `-A` chain guards, contiguous netmasks, `-c` counters, `--egress` and `--chain`, multiport ranges, `ipv6-icmp`, provenance-tagged IPv4/IPv6 terminal policy shadow guards, and cross-vendor equivalence | `test_iptables_cross_vendor_equivalence_with_cisco_and_aws_sg`, `test_iptables_chain_policy_accept_vs_drop_and_output_egress_chain`, `test_iptables_multiport_port_ranges_reject_and_ip6tables`, `test_iptables_rejects_stateful_negation_nat_truncation_and_malformed`, `test_r7_p0_iptables_table_af_propagates_to_addressless_rules_and_shadow`, `test_r7_p0_iptables_unknown_chain_fails_closed`, `test_r7_p1_iptables_multiport_comment_reject_with_ipv6_icmp_and_non_filter_policies`, `test_audit_p1_iptables_counters_required_filter_block_and_global_af`, `test_10_p0_iptables_undeclared_chain_custom_policy_and_dup_module_rejected`, `test_v4_p1_api_validation_cumulative_verify_budget_sparse_sweep_and_iptables`, `test_v5_p1_iptables_strict_tokenizer_and_reject_with_semantics`, `test_v6_p0_unicode_whitespace_and_iptables_quoted_directives`, `test_v7_p1_iptables_quoted_tokens_ordering_and_icmp_af0_rejected`, `test_v8_p0_iptables_banner_family_and_comment_double_flag_guard`, `test_v9_p0_af0_ipt_policy_chain_comment_and_kelvin_ascii_rejected`, `test_v10_p1_iptables_banner_reserved_chain_cisco_remark_aws_meta_and_port_ascii`, `test_v10_p1_ipt_provenance_svg_global_unique_compact_shadow_and_sarif_strict` |
| Cisco block family propagation, sequence sorting, extended protocol-checked symbolic ports and protocols, all 33 contiguous wildcards, cross-vendor AWS↔Cisco equivalence, 4D IPv6 shadowing, invariants, and dual-stack transitivity including asymmetric defaults | `test_cisco_all_33_contiguous_wildcards`, `test_audit_p0_cisco_block_af_sequence_sorting_and_multi_acl_rejected`, `test_cross_vendor_aws_sg_equals_cisco_ios_dual_stack`, `test_cross_vendor_aws_nacl_equals_compact_acl`, `test_shadow_cooperative_4d_ipv6_split`, `test_verify_bundled_invariants_pass_old_and_fail_new`, `test_p0_af0_diff_transitivity_and_congruence`, `test_10_p2_version_sarif_metadata_cisco_ports_cli_guards_and_direct_span_validation`, `test_v4_p0_asymmetric_defaults_ipv6_transitivity_and_strict_line_separators` |
| Deterministic OASIS SARIF 2.1.0 with deep-copied properties, isolated rule catalog and locations, `ruleIndex`, `rule_index`, multiport sub-rule annotations, strict `region.startLine` for positive `IPT#line` IDs, and RFC 3986 URIs, explicit truncation indicators, strictly LF XSS-escaped XML-1.0-safe SVG with 3D interval-overlap cells, `?` and `TIGHT?` cells on truncated samples, globally unique disambiguated IPv6 row and TCP column labels, exact `View` truncation counts, `--version`, asymmetric defaults, stdlib-only and PEP 8 checks, and README claims and counts guard | `test_sarif_demo_diff_verify_and_shadow_conform_to_oasis_2_1_0`, `test_r7_p1_sarif_demo_shadow_file_uri_encoding_and_type_guards`, `test_svg_escapes_html_and_xss_in_rule_ids`, `test_p1_128_tight_boxes_never_starve_leak_cidrs_or_svg`, `test_audit_p1_egress_dst_cidrs_svg_leak_priority_lf_and_cli_flags`, `test_10_p1_truncation_flags_svg_8rows_ipv6_ellipsis_dual_volumes_and_empty_box_guard`, `test_v4_p1_svg_overlap_cells_truncation_xml_and_cli_collision_json`, `test_v5_p1_svg_truncated_unknown_cells_view_count_fit_and_sarif_copy`, `test_v6_p1_aws_strict_keys_svg_tight_maybe_disambig_and_cli_win_norm`, `test_v7_p1_svg_disambig_no_double_suffix_cols_sarif_deepcopy_aws_dyn_and_cli_win`, `test_v8_p1_cisco_ascii_aws_meta_null_prep_policy_float_proto_svg_lf_and_sarif`, `test_v10_p1_ipt_provenance_svg_global_unique_compact_shadow_and_sarif_strict`, `test_stdlib_only_across_entire_package`, `test_pep8_code_quality_docstrings_and_line_length`, `test_test_suite_hygiene_no_sys_path_hacks_or_multi_imports`, `test_readme_claims_matrix_every_claim_maps_to_real_passing_test` |

---

## Explicit Non-Goals

`wallproof` models stateless 4-tuple filters only. Rather than returning an unsound proof, it exits with code `2` and raises `ValueError` on unsupported constructs.

### Modeling Boundaries

- **Stateful cloud return traffic**: AWS Security Groups are evaluated strictly as stateless directional filters (`IpPermissions` or `IpPermissionsEgress`). Dynamic references on the unselected direction never block auditing the active direction.
- **Headerless dual-stack rules**: Rules using protocol `any`, `tcp`, or `udp` without an IP family header or address match both IPv4 and IPv6. Protocols `ip` and `icmp` are IPv4-only, while `ipv6` and `icmpv6` are IPv6-only; add `ip access-list extended` or `any4` for IPv4-only scope.
- **Linux `iptables` family, `-j REJECT`, and chain policies**: Netfilter separates IPv4 and IPv6 tables. `wallproof` infers table family from `# Generated by iptables-save` or `# Generated by ip6tables-save` banners, addresses, ICMP protocols, and `--reject-with` types, defaulting banner-less address-less dumps to IPv4 and failing closed on conflicts. `-j REJECT` is modeled as `DENY`, and terminal built-in `:CHAIN` policies are preserved per IP family and excluded from `shadow` dead-rule reports — verified by `test_iptables_multiport_port_ranges_reject_and_ip6tables`, `test_10_p1_shadow_excludes_ipt_policy_leading_zeros_bare_deny_and_aws_strictness`, `test_v5_p1_iptables_strict_tokenizer_and_reject_with_semantics`, `test_v8_p0_iptables_banner_family_and_comment_double_flag_guard`.
- **Compact `.acl` vs Cisco syntax**: `allow` and `drop` accept bare hosts and file order. Cisco `permit` and `deny` require `any`, `host`, `/prefix`, or an IPv4 wildcard, and sort sequenced blocks ascending. Spaced inline `#` and `!` comments are supported on rules, free-form punctuation is preserved in `remark` lines, and unspaced `#` or `!` tokens fail closed — verified by `test_audit_p0_cisco_truncated_rule_and_wildcard_bypass_rejected`, `test_t0_p0_cisco_ipv6_wildcard_bare_ipv6_strict_ports_seq0_and_mixed_blocks_rejected`, `test_v4_p1_parsers_mixed_seq_aws_wrappers_misplaced_keys_comments_and_ports`, `test_v5_p1_aws_nested_wrappers_range_whitelist_and_cisco_remarks`.

### Rejected Unsupported Constructs

- **Non-contiguous Cisco wildcards** such as `0.0.255.0` or `128.0.0.0` — verified by `test_cisco_rejects_non_contiguous_wildcards`.
- **Stateful or option clauses** including `established`, `reflect`, `time-range`, `neq`, `dscp`, `tos`, `fragments`, source ports, and standard Cisco ACLs — verified by `test_cisco_rejects_all_stateful_and_l3_options`, `test_cisco_rejects_source_port_clause`, `test_cisco_rejects_standard_acl_without_proto_dst`.
- **Linux `iptables` non-stateless features** including active `*nat` or `*mangle` rules, `-m conntrack` or `-m state`, `!` negation, `-i` or `-o` interfaces, custom jump chains, `-I` inserts, bare `-A` snippets without `*filter` and `COMMIT`, and truncated tables — verified by `test_iptables_rejects_stateful_negation_nat_truncation_and_malformed` and `test_audit_p1_iptables_counters_required_filter_block_and_global_af`.
- **Dynamic cloud references and specific ICMP filters** including `UserIdGroupPairs`, `PrefixListIds`, integer CIDRs, same-family duplicate `RuleNumber` values, and non-wildcard types — verified by `test_aws_sg_rejects_dynamic_group_and_prefix_list`, `test_p2_rejects_integer_cidr_duplicate_nacl_and_icmp_port`, `test_aws_nacl_icmp_wildcard_allowed_specific_rejected`, `test_p0_aws_sg_icmp_type_code_rejected`.
- **Mixed IPv4 and IPv6 rules**, routing tables, network translation, and IPv6 scope IDs — verified by `test_rejects_mixed_ipv4_ipv6_single_rule` and `test_parser_rejects_ipv6_scope_ids_and_mismatched_aws_cidr_families`.

Visual and network summaries cap independently at 128 leak boxes and 128 tightened boxes, while exact packet counts and witness proofs stay completely uncapped. State budgets (`--max-states`) apply per active IP family in `diff` and `shadow`, and cumulatively across all specs in `verify` — verified by `test_p1_128_tight_boxes_never_starve_leak_cidrs_or_svg` and `test_v4_p1_api_validation_cumulative_verify_budget_sparse_sweep_and_iptables`.

---

## Architecture and Key Engineering Decisions

`wallproof` is structured as a modular, zero-dependency Python package under `wallproof/`:

| Module | Responsibility |
| :--- | :--- |
| `wallproof/models.py` | Strict type guards (`require_strict_int`, `require_strict_bool`, `validate_af`), positive state-budget checks, and constants |
| `wallproof/parsers.py` | Fail-closed parsers for Cisco IOS, AWS NACL, AWS Security Group JSON, compact `.acl`, and auto-dispatch |
| `wallproof/iptables.py` | Fail-closed Linux `iptables-save` and `ip6tables-save` `*filter` parser with chain policy and multiport support |
| `wallproof/fdd.py` | Exact 4D sweep-line Firewall Decision Diagram engine with word-parallel bitmask suffix pruning and leaf-free memoization |
| `wallproof/analysis.py` | Dual-stack `run_diff`, index-tagged `run_shadow`, and exact `run_verify` invariant reduction |
| `wallproof/svg.py` | Deterministic, HTML-escaped 2D SVG Leak Map renderer |
| `wallproof/sarif.py` | Deterministic OASIS SARIF 2.1.0 security report emitter for CI and GitHub Code Scanning |
| `wallproof/cli.py` | CLI dispatcher (`demo`, `diff`, `shadow`, `verify`) with bounded binary reads, strict flag guards, and explicit exit codes |

### Main Decisions Behind the Design

1. **Exact 4D memoized decision diagram instead of sampling or external solvers** — Sampling misses single leaked `/32` or `/128` hosts, while external solvers require heavy native runtimes. Splitting each axis only at active rule endpoints compresses $2^{128}$ IPv6 addresses into $O(N)$ atomic spans with zero external dependencies.
2. **Leaf-free bounded memoization** — Only internal states enter `@lru_cache(maxsize=None)`, bounded strictly by `--max-states`. At a leaf, `prune()` reduces active bits via word-parallel bigint bit-ops to at most one active bit (`popcount <= 1`), evaluating leaves without evicting internal states.
3. **Fail-closed parsing over permissive coercion** — A security verifier must never guess intent on malformed policies. Duplicate keys, string booleans, float integers, empty `PortRange: {}`, non-ASCII digits, stateful modules, truncated rules, and files over 10 MB fail closed.
4. **Exact invariant reduction and real-suite self-mutation gate** — `run_verify` reduces each invariant $Q$ on policy $P$ to `diff([Q] + P, P)` over required families. An AST mutation suite injects 54 live bugs across all 8 modules and runs real tests to achieve a 100% kill rate.

---

## Commands and Exit Codes

```text
python wallproof.py --version
python wallproof.py demo [--json] [--svg OUT.svg] [--sarif OUT.sarif] [--max-states N]
python wallproof.py diff OLD NEW [--default deny|allow] [--default-old deny|allow] [--default-new deny|allow] [--egress] [--chain CHAIN] [--json] [--svg OUT.svg] [--sarif OUT.sarif] [--max-states N]
python wallproof.py verify POLICY SPECS [--default deny|allow] [--egress] [--chain CHAIN] [--json] [--sarif OUT.sarif] [--max-states N]
python wallproof.py shadow POLICY [--egress] [--chain CHAIN] [--json] [--sarif OUT.sarif] [--max-states N]
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Proven `EQUIVALENT`, `PASS` for `verify`, or `0` shadowed rules |
| `1` | `NOT_EQUIVALENT`, `FAIL` with witness, or dead rules found |
| `2` | Invalid CLI usage, missing or oversized file, empty verify specs, or malformed or ambiguous syntax |
| `3` | `INCONCLUSIVE` because `--max-states` was reached cleanly |

---

## AI Usage and Explainability

AI coding assistants assisted with ideation, independent adversarial review, modular refactoring, and expanding the hostile and mutation test suites.

The author directly reviewed every module in `wallproof/`. Brute-force oracles verify 445 random worlds, 200 algebraic trials, 1,500 parser fuzz mutations, and 54 live AST self-mutants across all 8 modules. The author can explain the 4D sweep-line engine, wildcard pruning, leaf-free caching, fail-closed parsers, invariant reduction, SARIF output, and vector renderer in full.

## License

MIT — see `LICENSE`.
