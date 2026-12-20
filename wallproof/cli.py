"""Command-line interface for wallproof (demo, diff, shadow, verify)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from .analysis import run_diff, run_shadow, run_verify
from .models import MAX_INPUT_BYTES, BudgetExceeded
from .parsers import parse_policy
from .sarif import write_sarif
from .svg import render_svg

_EXPECTED_ARGS: dict[str, int] = {
    "demo": 0,
    "shadow": 1,
    "diff": 2,
    "verify": 2,
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallproof",
        description="Exact IPv4/IPv6 firewall equivalence, shadowing, and security invariant prover.",
    )
    parser.add_argument("cmd", choices=["diff", "shadow", "verify", "demo"])
    parser.add_argument("files", nargs="*")
    parser.add_argument("--svg", help="Write a 2D SVG Leak Map (supported on demo and diff).")
    parser.add_argument("--sarif", help="Write an OASIS SARIF 2.1.0 security report (all commands).")
    parser.add_argument("--default", choices=["deny", "allow"], default="deny")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--egress", action="store_true", help="Parse AWS egress or iptables OUTPUT rules.")
    parser.add_argument(
        "--chain",
        help="Select Linux iptables-save filter chain (default INPUT, or OUTPUT with --egress).",
    )
    parser.add_argument("--max-states", type=int, default=100000, help="Positive FDD state budget.")
    return parser


def _format_shadow_lines(shadows: list[dict[str, Any]]) -> list[str]:
    return [f"  DEAD {item['rule']} ({item['action']}) <- {item['shadowed_by']}" for item in shadows]


def _format_diff_family(fam: dict[str, Any]) -> str:
    line = f"  IPv{fam['af']}: leaked={fam['leaked']} tightened={fam['tightened']} states={fam['states']}"
    for label, key in (("LEAK ", "leak_info"), ("TIGHT", "tight_info")):
        info = fam[key]
        if info:
            line += f"\n    {label}: {info['packet']} ({info['old']} vs {info['new']})"
    if fam["leaked_cidrs"]:
        line += f"\n    CIDRs: {', '.join(fam['leaked_cidrs'][:6])}"
    return line


def _format_verify_item(item: dict[str, Any]) -> str:
    status = "PASS" if item["passed"] else "FAIL"
    line = f"  {status} {item['spec']} ({item['expect']})"
    if item["witness"]:
        line += f" -> {item['witness']['packet']} ({item['witness']['new']})"
    return line


def _load_policy_file(path: str, egress: bool, chain: str | None = None) -> list[Any]:
    file_path = pathlib.Path(path)
    if file_path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"policy file exceeds {MAX_INPUT_BYTES} byte safety limit: {path}")
    return parse_policy(file_path.read_text(encoding="utf-8"), egress=egress, chain=chain)


def main(argv: list[str] | None = None) -> int:
    """Run the wallproof CLI and return exit code 0 (OK), 1 (mismatch/fail), 2 (error), or 3 (budget)."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if len(args.files) != _EXPECTED_ARGS[args.cmd]:
        parser.error(f"invalid arguments for {args.cmd}")
    if args.svg is not None and args.cmd in {"shadow", "verify"}:
        parser.error(f"--svg is not supported for {args.cmd}")
    if args.svg is not None and not args.svg.strip():
        parser.error("--svg path cannot be empty")
    if args.sarif is not None and not args.sarif.strip():
        parser.error("--sarif path cannot be empty")
    if args.chain is not None and not args.chain.strip():
        parser.error("--chain cannot be empty")
    if args.max_states <= 0:
        parser.error("--max-states must be a positive integer")

    default_allow = args.default == "allow"
    max_states = args.max_states
    fixtures_dir = pathlib.Path(__file__).resolve().parent.parent / "fixtures"
    if args.cmd == "demo":
        files = [str(fixtures_dir / "demo_cisco_old.txt"), str(fixtures_dir / "demo_cisco_new.txt")]
        sarif_target = "fixtures/demo_cisco_new.txt"
        sarif_shadow_target: str | None = "fixtures/demo_cisco_old.txt"
    else:
        files = args.files
        sarif_target = files[1] if args.cmd == "diff" else files[0]
        sarif_shadow_target = None

    try:
        policies = [_load_policy_file(path, args.egress, args.chain) for path in files]
        if args.cmd == "shadow":
            shadows = run_shadow(policies[0], max_states=max_states)
            if args.sarif:
                write_sarif(args.sarif, "shadow", sarif_target, shadows)
            payload: Any = shadows
            lines = _format_shadow_lines(shadows) or ["0 shadowed"]
            exit_code = int(bool(shadows))
        elif args.cmd == "verify":
            verify_res = run_verify(policies[0], policies[1], def_allow=default_allow, max_states=max_states)
            if args.sarif:
                write_sarif(args.sarif, "verify", sarif_target, verify_res)
            payload = verify_res
            lines = [f"Verdict: {verify_res['verdict']}"] + [
                _format_verify_item(item) for item in verify_res["results"]
            ]
            exit_code = int(verify_res["verdict"] != "PASS")
        else:
            report = run_diff(policies[0], policies[1], default_allow, default_allow, max_states)
            shadows = run_shadow(policies[0], max_states=max_states) if args.cmd == "demo" else []
            if args.svg:
                render_svg(report, args.svg, shadows)
            if args.sarif:
                write_sarif(args.sarif, args.cmd, sarif_target, report, shadows, shadow_file=sarif_shadow_target)
            payload = {
                **report,
                "shadowed": shadows,
                "families": [{k: v for k, v in fam.items() if k != "boxes"} for fam in report["families"]],
            }
            lines = (
                [f"Verdict: {report['verdict']}"]
                + [_format_diff_family(fam) for fam in report["families"]]
                + _format_shadow_lines(shadows)
            )
            exit_code = int(report["verdict"] != "EQUIVALENT")

        print(json.dumps(payload, indent=2) if args.json else "\n".join(lines))
        return exit_code
    except BudgetExceeded:
        print("INCONCLUSIVE: state budget exceeded; raise --max-states", file=sys.stderr)
        return 3
    except (OSError, ValueError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 2
