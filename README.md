# aclproof

**Prove two firewall tables match or show the exact leaked packet.**

![aclproof 2D Firewall Equivalence Map](docs/demo_diff_map.svg)

`aclproof` is a 272-line, zero-dependency, offline Python standard-library firewall verifier for Code Olympics Winter Championship 2026 in the Sprint lane.

It checks whether two firewall tables make the exact same allow or deny decision for every IPv4 and IPv6 packet. When they differ, it prints the exact leaked packet, collapsed source networks, dead shadowed rules, and a 2D leak map.

---

## Try It in 1 Command

You only need Python 3.10 or newer. No package install, no network access, no containers, and no external solver are required.

```bash
python aclproof.py demo --svg demo_diff_map.svg
```

This runs in about 15 ms on the bundled Cisco edge refactor fixtures:

```text
Verdict: NOT_EQUIVALENT
  IPv4: leaked=4 tightened=256 states=12
    LEAK : 10.4.12.4 -> 172.16.0.9:8443/tcp (DENY #20 vs ALLOW #20)
    TIGHT: 10.9.0.0 -> 172.16.0.9:22/tcp (ALLOW #35 vs DENY #50)
    CIDRs: 10.4.12.4/30
  DEAD #70 (DENY) <- ['#50', '#60']
```

Run the full 73-test verification suite in one command. It runs the Sprint budget check, 425 brute-forced random worlds over 1.15 million packets, and hostile parser checks in ~3.5 s:

```bash
python -m unittest discover -s tests -v
```

---

## More Offline Examples

### Cross-Vendor Equivalence Proof

Prove that a cloud Security Group file matches an equivalent Cisco extended table across both IPv4 and IPv6:

```bash
python aclproof.py diff fixtures/demo_aws_sg.json fixtures/demo_cisco_equiv_sg.txt
```

```text
Verdict: EQUIVALENT
  IPv4: leaked=0 tightened=0 states=4
  IPv6: leaked=0 tightened=0 states=3
```

### Cloud Network Table Ingress, Egress, and IPv6

Catch a single leaked IPv6 host on port 8443 or an egress port expansion:

```bash
python aclproof.py diff fixtures/demo_aws_nacl_old.json fixtures/demo_aws_nacl_new.json
python aclproof.py diff fixtures/demo_aws_nacl_old.json fixtures/demo_aws_nacl_new.json --egress
```

### Cooperative Shadowing Detection

```bash
python aclproof.py shadow fixtures/demo_cisco_old.txt --json
```

Rule `#70` is completely unreachable. Neither `#50` nor `#60` covers `#70` alone, yet together they partition its entire `/24` range and `#50` contradicts its deny action.

---

## How 272 Lines Work Under the Hood

Packet sampling can miss a single leaked `/32` or `/128` host. External solvers require heavy runtimes. Instead, `aclproof` evaluates an exact 4D memoized Firewall Decision Diagram over protocol, destination port, source address, and destination address:

1. **Axis Sweep-Line** — `sweep_events` splits each dimension only at active rule endpoints. That turns $2^{128}$ IPv6 addresses into $O(N)$ atomic spans.
2. **Wildcard Priority Pruning** — `prune` uses precomputed suffix masks to strip lower-priority rules behind an active wildcard via `mask & (((wm & -wm) << 1) - 1)`.
3. **Memoized Exact Volume and Witness** — `solve` caches identical `(depth, mask_a, mask_b)` subproblems with `@lru_cache`. It returns exact leaked counts and a minimal witness using bracketed IPv6 host-port notation.
4. **Cooperative Shadowing** — `shadow_family` restricts the same 4D engine to rule `r`'s box. It returns the exact set of earlier rules that jointly cover 100 % of `r`.
5. **Fail-Closed Budget Guard** — `--max-states` defaults to `100000`. On adversarial state-explosion policies, `aclproof` stops cleanly with exit code `3` instead of hanging or claiming equivalence.

### Sprint Discipline Budget

Verified automatically by `tests/test_sprint_budget.py`:

| Metric | Measured | Sprint Limit |
| :--- | :--- | :--- |
| Source lines in `aclproof.py` | **272** | `<= 300`, target `<= 275` |
| Weighted lines at 120 chars | **272**, max 119 chars | `<= 300` |
| External dependencies | **0**, stdlib only | Stdlib only |
| Semicolons, `eval`, or `exec` | **0** | Clean readable code |

---

## Commands and Exit Codes

```text
python aclproof.py demo [--json] [--svg OUT.svg] [--max-states N]
python aclproof.py diff OLD NEW [--default deny|allow] [--egress] [--json] [--svg OUT.svg] [--max-states N]
python aclproof.py shadow POLICY [--egress] [--json] [--max-states N]
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Proven `EQUIVALENT` for `diff`, or `0` shadowed rules for `shadow` |
| `1` | `NOT_EQUIVALENT` with exact witness, or dead rules found |
| `2` | Invalid command usage or missing policy files |
| `3` | `INCONCLUSIVE` because `--max-states` was reached cleanly |

---

## Supported Formats and Tested Edge Cases

Every item below has automated test coverage in `tests/`:

- **Cisco Extended Tables** — Named and numbered headers, remarks, `!` and `#` comments, trailing `log` or `log-input`, `host`, `any4`, `any6`, all 33 contiguous inverted wildcards with canonical host-bit masking, named ports, and `eq`, `gt`, `lt`, and `range`.
- **Cloud Network Tables** — Wrapped `NetworkAcls` or bare `Entries` files, numeric `RuleNumber` sorting regardless of file order, strict ingress vs `--egress` isolation, IPv4 and IPv6 blocks, and wildcard `IcmpTypeCode` of `-1`.
- **Cloud Security Groups** — Wrapped `SecurityGroups` or bare `IpPermissions` and `IpPermissionsEgress`, multiple address ranges, protocol `-1`, and cross-vendor equivalence proofs against Cisco and compact `.acl` tables.
- **Dual-Stack Invariants** — Strict IPv4 and IPv6 isolation with exact $2^{128}$ and $2^{280}$ volumes. Tests also verify `diff(A, B)` symmetry, network aggregation, and equivalence after deleting dead rules.
- **Security and Determinism** — Escaped vector markup parsed with `xml.etree.ElementTree`, 100-character label clipping, and byte-identical outputs across repeated runs.

---

## Explicit Non-Goals

`aclproof` models stateless 4-tuple filters only. It raises `ValueError` instead of producing an unsound proof on any of these constructs:

- **Non-contiguous Cisco wildcards** — Masks such as `0.0.255.0`, `0.0.0.2`, or `128.0.0.0` are rejected.
- **Stateful or option clauses** — `established`, `reflect`, `time-range`, `neq`, `dscp`, `tos`, `fragments`, source-port clauses, and Cisco standard tables without protocol or destination are rejected.
- **Dynamic cloud references** — `UserIdGroupPairs` and `PrefixListIds` require live cloud state and are rejected.
- **Specific type or code filters** — Non-wildcard `IcmpTypeCode` values and partial `-1` security-group port bounds are rejected.
- **Mixed-family rules and multi-hop topologies** — Mixing IPv4 and IPv6 in one rule raises `ValueError`. Routing and address translation are out of scope. Visual boxes cap at 128 regions while exact counts and witnesses stay uncapped.

---

## AI Usage and Explainability

AI coding assistants helped with ideation, adversarial edge-case review, and test suite expansion.

The author directly reviewed every line of `aclproof.py` and verified it against a brute-force oracle across 425 random worlds. The author can explain the 4D sweep-line engine, bitmask wildcard pruning, memoized cover recursion, contiguous wildcard check, and vector map renderer in full.

## License

MIT — see `LICENSE`.
