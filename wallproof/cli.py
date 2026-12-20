"""Command-line interface for wallproof (demo, diff, shadow, verify)."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import Any

from .analysis import run_diff, run_shadow, run_verify
from .iptables import looks_like_iptables
from .models import MAX_INPUT_BYTES, VERSION, BudgetExceeded
from .parsers import parse_policy
from .sarif import write_sarif
from .svg import render_svg

_EXPECTED_ARGS: dict[str, int] = {
    "demo": 0,
    "shadow": 1,
    "diff": 2,
    "verify": 2,
}

_CLI_EPILOG = """examples:
  python wallproof.py demo --svg leak_map.svg --sarif report.sarif
  python wallproof.py diff old.acl new.json --default-old deny --default-new allow
  python wallproof.py diff iptables.rules cisco.acl --chain FORWARD
  python wallproof.py shadow old.acl --json
  python wallproof.py verify policy.acl invariants.txt
"""


def _positive_int_arg(raw: str) -> int:
    """Parse a strictly positive integer CLI flag on every occurrence (prevents override masking)."""
    try:
        val = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid int value: {raw!r}") from None
    if val <= 0:
        raise argparse.ArgumentTypeError("--max-states must be a positive integer")
    return val


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallproof",
        description="Exact IPv4/IPv6 firewall equivalence, shadowing, and security invariant prover.",
        epilog=_CLI_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("cmd", choices=["diff", "shadow", "verify", "demo"])
    parser.add_argument("files", nargs="*")
    parser.add_argument("--svg", help="Write a 2D SVG Leak Map (supported on demo and diff).")
    parser.add_argument("--sarif", help="Write an OASIS SARIF 2.1.0 security report (all commands).")
    parser.add_argument(
        "--default",
        choices=["deny", "allow"],
        default=None,
        help="Default fallback policy when no rule matches (default: deny; not valid on shadow or demo).",
    )
    parser.add_argument(
        "--default-old",
        choices=["deny", "allow"],
        default=None,
        help="Override default fallback policy for the old (first) file on diff.",
    )
    parser.add_argument(
        "--default-new",
        choices=["deny", "allow"],
        default=None,
        help="Override default fallback policy for the new (second) file on diff.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument(
        "--egress",
        action="store_true",
        help="Parse AWS egress or iptables OUTPUT rules and project Dest CIDR summaries (not valid on demo).",
    )
    parser.add_argument(
        "--chain",
        help="Select Linux iptables-save filter chain (default INPUT, or OUTPUT with --egress; not valid on demo).",
    )
    parser.add_argument(
        "--max-states",
        type=_positive_int_arg,
        default=100000,
        help="Positive FDD state budget (default: 100000).",
    )
    return parser


def _format_shadow_lines(shadows: list[dict[str, Any]]) -> list[str]:
    return [f"  DEAD {item['rule']} ({item['action']}) <- {item['shadowed_by']}" for item in shadows]


def _format_cidr_summary(cidrs: list[str], truncated: bool) -> str:
    text = ", ".join(cidrs[:6])
    if len(cidrs) > 6:
        text += f" (+{len(cidrs) - 6} more)"
    if truncated:
        text += " (truncated)"
    return text


def _format_diff_family(fam: dict[str, Any], egress: bool = False) -> str:
    line = f"  IPv{fam['af']}: leaked={fam['leaked']} tightened={fam['tightened']} states={fam['states']}"
    for label, key in (("LEAK ", "leak_info"), ("TIGHT", "tight_info")):
        info = fam[key]
        if info:
            line += f"\n    {label}: {info['packet']} ({info['old']} vs {info['new']})"
    if fam["leaked_cidrs"]:
        cidr_label = "Dest CIDRs" if egress else "CIDRs"
        summary = _format_cidr_summary(fam["leaked_cidrs"], bool(fam.get("leaked_cidrs_truncated")))
        line += f"\n    {cidr_label}: {summary}"
    if fam["tight_cidrs"]:
        cidr_label = "Tight Dest CIDRs" if egress else "Tight CIDRs"
        summary = _format_cidr_summary(fam["tight_cidrs"], bool(fam.get("tight_cidrs_truncated")))
        line += f"\n    {cidr_label}: {summary}"
    return line


def _format_verify_item(item: dict[str, Any]) -> str:
    status = "PASS" if item["passed"] else "FAIL"
    line = f"  {status} {item['spec']} ({item['expect']})"
    if item["witness"]:
        line += f" -> {item['witness']['packet']} ({item['witness']['new']})"
    return line


def _read_policy_text(path: str) -> str:
    """Read a policy file with a hard byte ceiling before UTF-8 decoding (no stat TOCTOU)."""
    with open(path, "rb") as handle:
        raw = handle.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"policy file exceeds {MAX_INPUT_BYTES} byte safety limit: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ValueError(f"invalid UTF-8 in policy file {path}: {err}") from None


def _canonical_path_key(path: str) -> str:
    """Canonicalize a path for collision checks, including Windows extended prefixes and trailing dots."""
    real = os.path.realpath(path)
    if os.name == "nt":
        if real.upper().startswith("\\\\?\\UNC\\"):
            real = "\\\\" + real[8:]
        elif real.startswith("\\\\?\\"):
            real = real[4:]
        drive, tail = os.path.splitdrive(real)
        parts = tail.replace("/", "\\").split("\\")
        cleaned = [part.rstrip(". ") if part not in {"", ".", ".."} else part for part in parts]
        real = drive + "\\".join(cleaned)
    return os.path.normcase(real)


def _same_file_or_path(path_a: str, path_b: str) -> bool:
    """Return True if two paths resolve to the same canonical path or same OS file (incl. hardlinks)."""
    if _canonical_path_key(path_a) == _canonical_path_key(path_b):
        return True
    try:
        return os.path.samefile(path_a, path_b)
    except OSError:
        return False


def _validate_output_paths(
    input_files: list[str],
    svg_path: str | None,
    sarif_path: str | None,
) -> None:
    """Reject CLI output paths that would overwrite an input policy file or collide with each other."""
    for in_path in input_files:
        if svg_path is not None and _same_file_or_path(svg_path, in_path):
            raise ValueError(f"--svg output path must not overwrite an input file: {svg_path}")
        if sarif_path is not None and _same_file_or_path(sarif_path, in_path):
            raise ValueError(f"--sarif output path must not overwrite an input file: {sarif_path}")
    if svg_path is not None and sarif_path is not None and _same_file_or_path(svg_path, sarif_path):
        raise ValueError(f"--svg and --sarif must write to distinct paths: {svg_path}")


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
    if args.chain is not None and args.cmd == "demo":
        parser.error("--chain is not supported for demo")
    if args.egress and args.cmd == "demo":
        parser.error("--egress is not supported for demo")
    if args.default is not None and args.cmd == "demo":
        parser.error("--default is not supported for demo")
    if args.cmd == "shadow" and any(
        flag is not None for flag in (args.default, args.default_old, args.default_new)
    ):
        parser.error("--default flags are not supported for shadow")
    if args.cmd != "diff" and (args.default_old is not None or args.default_new is not None):
        parser.error("--default-old and --default-new are only supported for diff")
    if args.max_states <= 0:
        parser.error("--max-states must be a positive integer")

    default_base = args.default or "deny"
    def_old = (args.default_old or default_base) == "allow"
    def_new = (args.default_new or default_base) == "allow"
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
        _validate_output_paths(files, args.svg, args.sarif)
        raw_texts = [_read_policy_text(path) for path in files]
        is_ipt = [looks_like_iptables(txt.lstrip("\ufeff")) for txt in raw_texts]
        if args.chain is not None:
            if args.cmd == "verify" and not is_ipt[0]:
                raise ValueError("--chain requires an iptables-save policy file")
            if args.cmd in {"diff", "shadow"} and not any(is_ipt):
                raise ValueError("--chain requires an iptables-save policy file")

        policies = [
            parse_policy(txt, egress=args.egress, chain=args.chain if ipt else None)
            for txt, ipt in zip(raw_texts, is_ipt)
        ]
        if args.cmd == "shadow":
            shadows = run_shadow(policies[0], max_states=max_states)
            if args.sarif:
                write_sarif(args.sarif, "shadow", sarif_target, shadows)
            payload: Any = shadows
            lines = _format_shadow_lines(shadows) or ["0 shadowed"]
            exit_code = int(bool(shadows))
        elif args.cmd == "verify":
            verify_res = run_verify(policies[0], policies[1], def_allow=def_old, max_states=max_states)
            if args.sarif:
                write_sarif(args.sarif, "verify", sarif_target, verify_res)
            payload = verify_res
            lines = [f"Verdict: {verify_res['verdict']}"] + [
                _format_verify_item(item) for item in verify_res["results"]
            ]
            exit_code = int(verify_res["verdict"] != "PASS")
        else:
            report = run_diff(
                policies[0],
                policies[1],
                def_old,
                def_new,
                max_states,
                egress=args.egress,
            )
            shadows = run_shadow(policies[0], max_states=max_states) if args.cmd == "demo" else []
            if args.svg:
                render_svg(report, args.svg, shadows)
            if args.sarif:
                write_sarif(args.sarif, args.cmd, sarif_target, report, shadows, shadow_file=sarif_shadow_target)
            payload = {
                **report,
                "families": [{k: v for k, v in fam.items() if k != "boxes"} for fam in report["families"]],
            }
            if args.cmd == "demo":
                payload["shadowed"] = shadows
            lines = (
                [f"Verdict: {report['verdict']}"]
                + [_format_diff_family(fam, egress=args.egress) for fam in report["families"]]
                + _format_shadow_lines(shadows)
            )
            exit_code = int(report["verdict"] != "EQUIVALENT")

        print(json.dumps(payload, indent=2) if args.json else "\n".join(lines))
        return exit_code
    except BudgetExceeded:
        msg = "INCONCLUSIVE: state budget exceeded; raise --max-states"
        if args.json:
            print(json.dumps({"verdict": "INCONCLUSIVE", "error": msg}, indent=2))
        print(msg, file=sys.stderr)
        return 3
    except (OSError, ValueError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 2
