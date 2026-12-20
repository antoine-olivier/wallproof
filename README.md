# wallproof

**Prove two firewall tables match or show the exact leaked packet.**

![wallproof 10-second offline demo](docs/demo.gif)

`wallproof` is a 298-line, zero-dependency, offline Python standard-library firewall verifier for Code Olympics Winter Championship 2026 in the Sprint lane.

It proves whether two firewall tables make the exact same allow or deny decision for every IPv4 and IPv6 packet. It also checks formal security invariants, finds cooperatively shadowed dead rules, and renders a deterministic 2D leak map.

---

## Try It in 1 Command

You only need Python 3.10 or newer. No package install, no network access, no containers, and no external solver are required.

```bash
python wallproof.py demo --svg demo_diff_map.svg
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

![wallproof 2D Firewall Equivalence Map](docs/demo_diff_map.svg)

Run the full 96-test verification suite in one command. It executes the Sprint budget guard, 445 brute-forced random worlds over 1.15 million packets, and hostile parser checks in ~3.6 s:

```bash
python -m unittest discover -s tests -v
```

---

## More Offline Examples

### Security Invariant Verification

Verify formal must-deny and must-allow security invariants against any firewall table:

```bash
python wallproof.py verify fixtures/demo_cisco_old.txt fixtures/demo_invariants.txt
python wallproof.py verify fixtures/demo_cisco_new.txt fixtures/demo_invariants.txt
```

The original table passes all invariants. The refactored table fails with exact counterexample packets for both the port 8443 leak and the broken SSH reachability.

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

Rule `#70` is completely unreachable. Neither `#50` nor `#60` covers `#70` alone, yet together they partition its entire `/24` range and `#50` contradicts its deny action.

---

## How 298 Lines Work Under the Hood

Packet sampling can miss a single leaked `/32` or `/128` host. External solvers require heavy runtimes. Instead, `wallproof` evaluates an exact 4D memoized Firewall Decision Diagram over protocol, destination port, source address, and destination address:

1. **Axis Sweep-Line** — `sweep_events` splits each dimension only at active rule endpoints. That turns $2^{128}$ IPv6 addresses into $O(N)$ atomic spans.
2. **Wildcard Priority Pruning** — `prune` uses precomputed suffix masks to strip lower-priority rules behind an active wildcard via `mask & (((wm & -wm) << 1) - 1)`.
3. **Leaf-Free Bounded Memo** — `solve_node` caches only internal FDD states via `@lru_cache`, bounded by `--max-states`. Leaves bypass the cache so they never evict internal states.
4. **Cooperative Shadowing and Invariants** — `shadow_family` checks full 4D coverage across active families. `run_verify` proves security invariants by exact reduction to `diff([Q] + P, P)`.
5. **Fail-Closed Budget Guard** — `--max-states` defaults to `100000`. On adversarial state-explosion policies, `wallproof` stops cleanly with exit code `3` instead of hanging or claiming equivalence.

### Sprint Discipline Budget

Verified automatically by both `tests/test_sprint_budget.py` and the official Code Olympics `sprint_count.py`:

```text
   298  wallproof.py
   298  TOTAL of 300: inside the limit
        3 test file(s) not counted
```

| Metric | Measured | Sprint Limit |
| :--- | :--- | :--- |
| Source lines in `wallproof.py` | **298** | `<= 300` |
| Weighted lines at 120 chars | **298**, max 120 chars | `<= 300` |
| External dependencies | **0**, stdlib only | Stdlib only |
| Semicolons, `eval`, `exec`, or E731 lambdas | **0**, full docstrings | Clean idiomatic code |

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
| `2` | Invalid command usage, missing file, or malformed policy syntax |
| `3` | `INCONCLUSIVE` because `--max-states` was reached cleanly |

---

## Supported Formats and Tested Edge Cases

Every item below has automated test coverage in `tests/`:

- **Cisco Extended and Compact Tables** — Named and numbered headers, remarks, `!` and `#` comments, trailing `log` or `log-input`, `host`, `any4`, `any6`, and bare host pairs on compact `allow` or `drop` rules. Cisco `permit` and `deny` rules support all 33 contiguous inverted wildcards with host-bit masking, `ipv6` protocol, named ports, and `eq`, `gt`, `lt`, and `range`.
- **Cloud Network Tables** — Single-object `NetworkAcls` wrappers or bare `Entries` files, numeric `RuleNumber` sorting, strict ingress vs `--egress` isolation, IPv4 and IPv6 blocks, and wildcard `IcmpTypeCode` of `-1`.
- **Cloud Security Groups** — Single-object `SecurityGroups` wrappers or bare `IpPermissions` and `IpPermissionsEgress`, multiple address ranges, protocol `-1`, and cross-vendor equivalence proofs against Cisco and compact `.acl` tables.
- **Dual-Stack Invariants** — Strict IPv4 and IPv6 isolation with exact $2^{88}$ and $2^{280}$ volumes. Tests also verify transitivity across mixed-family rules, `diff(A, B)` symmetry, network aggregation, and equivalence after deleting dead rules.
- **Security and Determinism** — Escaped vector markup parsed with `xml.etree.ElementTree`, leak-first dual-stack summaries, 100-character label clipping, and byte-identical outputs across repeated runs.

---

## Explicit Non-Goals

`wallproof` models stateless 4-tuple filters only. It exits with code `2` and raises `ValueError` instead of producing an unsound proof on any of these constructs:

- **Non-contiguous Cisco wildcards** — Masks such as `0.0.255.0`, `0.0.0.2`, or `128.0.0.0` are rejected.
- **Stateful or option clauses** — `established`, `reflect`, `time-range`, `neq`, `dscp`, `tos`, `fragments`, source-port clauses, and Cisco standard tables without protocol or destination are rejected.
- **Dynamic or multi-object cloud inputs** — `UserIdGroupPairs`, `PrefixListIds`, duplicate `RuleNumber` values, non-string network values, and multi-object wrappers are rejected.
- **Specific type or code filters** — Non-wildcard `IcmpTypeCode` values, security-group ICMP port bounds, and L4 ports on ICMP rules are rejected.
- **Mixed-family rules and region caps** — Mixing IPv4 and IPv6 in one rule raises `ValueError`. Routing and address translation are out of scope. Collected regions for network lists and vector cells cap independently at 128 leak and 128 tightened boxes, while exact packet counts and witnesses remain uncapped.

---

## AI Usage and Explainability

AI coding assistants helped with ideation, independent adversarial review, and test suite expansion.

The author directly reviewed every line of `wallproof.py` and verified it against brute-force oracles across 445 random worlds. The author can explain the 4D sweep-line engine, bitmask wildcard pruning, leaf-free memoization, invariant reduction, contiguous wildcard check, and vector map renderer in full.

## License

MIT — see `LICENSE`.
