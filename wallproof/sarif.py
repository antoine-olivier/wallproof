"""Deterministic OASIS SARIF 2.1.0 report emitter for CI and GitHub Code Scanning."""

from __future__ import annotations

import copy
import json
import pathlib
import re
import urllib.parse
from typing import Any

from .models import VERSION

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
TOOL_NAME = "wallproof"
TOOL_VERSION = VERSION
TOOL_URI = "https://github.com/antoine-olivier/wallproof"
_IPT_LINE_RE = re.compile(r"\AIPT#([1-9]\d*)(?:\.\d+)?\Z", re.ASCII)
_IPT_MULTIPORT_RE = re.compile(r"\AIPT#([1-9]\d*)\.(\d+)\Z", re.ASCII)

_RULES_CATALOG: list[dict[str, Any]] = [
    {
        "id": "WP001",
        "name": "FirewallPolicyLeak",
        "shortDescription": {"text": "Firewall refactor leaks previously denied packets (DENY -> ALLOW)."},
        "fullDescription": {
            "text": (
                "Exact 4D equivalence verification proved that the refactored firewall policy "
                "permits packets that were denied by the baseline policy."
            )
        },
        "helpUri": f"{TOOL_URI}#commands-and-exit-codes",
        "defaultConfiguration": {"level": "error"},
        "properties": {"security-severity": "8.0"},
    },
    {
        "id": "WP002",
        "name": "FirewallPolicyTightening",
        "shortDescription": {"text": "Firewall refactor blocks previously allowed traffic (ALLOW -> DENY)."},
        "fullDescription": {
            "text": (
                "Exact 4D equivalence verification proved that the refactored firewall policy "
                "denies packets that were previously allowed."
            )
        },
        "helpUri": f"{TOOL_URI}#commands-and-exit-codes",
        "defaultConfiguration": {"level": "warning"},
        "properties": {"security-severity": "5.0"},
    },
    {
        "id": "WP003",
        "name": "SecurityInvariantViolation",
        "shortDescription": {"text": "Firewall policy violates a declared must-allow or must-deny invariant."},
        "fullDescription": {
            "text": (
                "Formal invariant verification found concrete packets inside the specified "
                "box that violate a declared security contract."
            )
        },
        "helpUri": f"{TOOL_URI}#security-invariant-verification-and-ci-sarif-output",
        "defaultConfiguration": {"level": "error"},
        "properties": {"security-severity": "8.0"},
    },
    {
        "id": "WP004",
        "name": "ShadowedDeadRule",
        "shortDescription": {"text": "Firewall rule is completely unreachable behind earlier rules."},
        "fullDescription": {
            "text": (
                "One or more earlier rules completely cover this rule's 4D packet space, "
                "rendering it dead (redundant or contradictory)."
            )
        },
        "helpUri": f"{TOOL_URI}#cooperative-shadowing-detection",
        "defaultConfiguration": {"level": "warning"},
        "properties": {"security-severity": "3.0"},
    },
]


def _normalize_uri(path_str: str) -> str:
    """Convert an OS file path into a valid RFC 3986 percent-encoded SARIF URI reference."""
    if not isinstance(path_str, str) or not path_str.strip():
        raise ValueError(f"SARIF target URI path must be a non-empty string, got {path_str!r}")
    path = pathlib.Path(path_str)
    if path.is_absolute():
        return path.as_uri()
    return urllib.parse.quote(path.as_posix(), safe="/-._~")


def _extract_ipt_line(rule_desc: str, allow_decision_prefix: bool = False) -> int | None:
    """Extract an exact 1-based source line number when a rule ID is line-indexed (IPT#<line>)."""
    if not isinstance(rule_desc, str) or not rule_desc:
        return None
    token = rule_desc
    if allow_decision_prefix:
        if token.startswith("ALLOW "):
            token = token[6:]
        elif token.startswith("DENY "):
            token = token[5:]
        else:
            return None
    match = _IPT_LINE_RE.match(token)
    if match:
        line_no = int(match.group(1))
        return line_no if line_no >= 1 else None
    return None


def _artifact_location(uri: str, start_line: int | None = None) -> list[dict[str, Any]]:
    phys: dict[str, Any] = {"artifactLocation": {"uri": _normalize_uri(uri)}}
    if start_line is not None:
        phys["region"] = {"startLine": start_line}
    return [{"physicalLocation": phys}]


def build_sarif(
    cmd: str,
    target_file: str,
    report: dict[str, Any] | list[dict[str, Any]],
    shadows: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    shadow_file: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic OASIS SARIF 2.1.0 document from diff, verify, demo, or shadow output."""
    if cmd not in {"demo", "diff", "verify", "shadow"}:
        raise ValueError(f"unsupported SARIF command: {cmd!r}")
    if cmd == "shadow" and not isinstance(report, list):
        raise ValueError(f"SARIF shadow report must be a list, got {type(report).__name__}")
    if cmd in {"demo", "diff", "verify"} and not isinstance(report, dict):
        raise ValueError(f"SARIF {cmd} report must be a dict, got {type(report).__name__}")

    results: list[dict[str, Any]] = []
    # Validate target/shadow URIs eagerly even when results is empty.
    _normalize_uri(target_file)
    shadow_uri = shadow_file if shadow_file is not None else target_file
    _normalize_uri(shadow_uri)

    if cmd in {"diff", "demo"} and isinstance(report, dict):
        for fam in report["families"]:
            af = fam["af"]
            if fam["leaked"] > 0 and fam["leak_info"]:
                info = fam["leak_info"]
                line_no = _extract_ipt_line(info.get("new", ""), allow_decision_prefix=True)
                results.append({
                    "ruleId": "WP001",
                    "ruleIndex": 0,
                    "level": "error",
                    "message": {
                        "text": (
                            f"IPv{af} policy leak ({fam['leaked']} packets): "
                            f"{info['packet']} ({info['old']} vs {info['new']})"
                        )
                    },
                    "locations": _artifact_location(target_file, line_no),
                    "properties": copy.deepcopy({
                        "af": af,
                        "leaked_packets": str(fam["leaked"]),
                        "witness": info,
                        "leaked_cidrs": fam["leaked_cidrs"],
                        "leaked_cidrs_truncated": bool(fam.get("leaked_cidrs_truncated", False)),
                    }),
                })
            if fam["tightened"] > 0 and fam["tight_info"]:
                info = fam["tight_info"]
                line_no = _extract_ipt_line(info.get("new", ""), allow_decision_prefix=True)
                results.append({
                    "ruleId": "WP002",
                    "ruleIndex": 1,
                    "level": "warning",
                    "message": {
                        "text": (
                            f"IPv{af} policy tightening ({fam['tightened']} packets): "
                            f"{info['packet']} ({info['old']} vs {info['new']})"
                        )
                    },
                    "locations": _artifact_location(target_file, line_no),
                    "properties": copy.deepcopy({
                        "af": af,
                        "tightened_packets": str(fam["tightened"]),
                        "witness": info,
                        "tight_cidrs": fam["tight_cidrs"],
                        "tight_cidrs_truncated": bool(fam.get("tight_cidrs_truncated", False)),
                    }),
                })

    if cmd == "verify" and isinstance(report, dict):
        for item in report["results"]:
            if not item["passed"]:
                info = item["witness"]
                pkt_desc = f" -> {info['packet']} ({info['new']})" if info else ""
                line_no = _extract_ipt_line(info.get("new", ""), allow_decision_prefix=True) if info else None
                results.append({
                    "ruleId": "WP003",
                    "ruleIndex": 2,
                    "level": "error",
                    "message": {
                        "text": (
                            f"Invariant {item['spec']} ({item['expect']}) violated "
                            f"by {item['violations']} packets{pkt_desc}"
                        )
                    },
                    "locations": _artifact_location(target_file, line_no),
                    "properties": copy.deepcopy({
                        "spec": item["spec"],
                        "expect": item["expect"],
                        "violations": str(item["violations"]),
                        "witness": info,
                    }),
                })

    shadow_items = report if (cmd == "shadow" and isinstance(report, list)) else list(shadows)
    for item in shadow_items:
        kind = "contradictory" if item["contradictory"] else "redundant"
        level = "warning" if item["contradictory"] else "note"
        line_no = _extract_ipt_line(item["rule"])
        is_multiport_sub = bool(_IPT_MULTIPORT_RE.match(item["rule"]))
        props: dict[str, Any] = {
            "rule": item["rule"],
            "action": item["action"],
            "cooperative": item["cooperative"],
            "contradictory": item["contradictory"],
            "shadowed_by": item["shadowed_by"],
        }
        if is_multiport_sub:
            props["multiport_subrule"] = True
        if "rule_index" in item:
            props["rule_index"] = item["rule_index"]
        if "shadowed_by_indices" in item:
            props["shadowed_by_indices"] = item["shadowed_by_indices"]
        rule_label = (
            f"multiport sub-rule {item['rule']} ({item['action']}, partial match on line {line_no})"
            if is_multiport_sub
            else f"rule {item['rule']} ({item['action']})"
        )
        results.append({
            "ruleId": "WP004",
            "ruleIndex": 3,
            "level": level,
            "message": {
                "text": f"Dead {kind} {rule_label} shadowed by {item['shadowed_by']}"
            },
            "locations": _artifact_location(shadow_uri, line_no),
            "properties": copy.deepcopy(props),
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_URI,
                        "rules": copy.deepcopy(_RULES_CATALOG),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(
    path: str | pathlib.Path,
    cmd: str,
    target_file: str,
    report: dict[str, Any] | list[dict[str, Any]],
    shadows: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    shadow_file: str | None = None,
) -> dict[str, Any]:
    """Serialize a deterministic OASIS SARIF 2.1.0 report to disk and return the dict."""
    doc = build_sarif(cmd, target_file, report, shadows, shadow_file=shadow_file)
    payload = json.dumps(doc, indent=2) + "\n"
    try:
        payload.encode("utf-8")
    except UnicodeEncodeError as err:
        raise ValueError(f"invalid Unicode surrogate in SARIF output: {err}") from None
    pathlib.Path(path).write_text(payload, encoding="utf-8", newline="\n")
    return doc
