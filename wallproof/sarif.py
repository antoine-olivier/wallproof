"""Deterministic OASIS SARIF 2.1.0 report emitter for CI and GitHub Code Scanning."""

from __future__ import annotations

import json
import pathlib
from typing import Any

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
TOOL_NAME = "wallproof"
TOOL_VERSION = "2.0.0"
TOOL_URI = "https://github.com/antoine-olivier/wallproof"

_RULES_CATALOG: list[dict[str, Any]] = [
    {
        "id": "WP001",
        "name": "FirewallPolicyLeak",
        "shortDescription": {"text": "Firewall refactor leaks previously denied packets (DENY -> ALLOW)."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "WP002",
        "name": "FirewallPolicyTightening",
        "shortDescription": {"text": "Firewall refactor blocks previously allowed traffic (ALLOW -> DENY)."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "WP003",
        "name": "SecurityInvariantViolation",
        "shortDescription": {"text": "Firewall policy violates a declared must-allow or must-deny invariant."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "WP004",
        "name": "ShadowedDeadRule",
        "shortDescription": {"text": "Firewall rule is completely unreachable behind earlier rules."},
        "defaultConfiguration": {"level": "warning"},
    },
]


def _normalize_uri(path_str: str) -> str:
    """Convert an OS file path into a clean forward-slash SARIF artifact URI."""
    return pathlib.Path(path_str).as_posix()


def _artifact_location(uri: str) -> list[dict[str, Any]]:
    return [{"physicalLocation": {"artifactLocation": {"uri": _normalize_uri(uri)}}}]


def build_sarif(
    cmd: str,
    target_file: str,
    report: dict[str, Any] | list[dict[str, Any]],
    shadows: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    """Build a deterministic OASIS SARIF 2.1.0 document from diff, verify, demo, or shadow output."""
    if cmd not in {"demo", "diff", "verify", "shadow"}:
        raise ValueError(f"unsupported SARIF command: {cmd!r}")
    results: list[dict[str, Any]] = []
    locations = _artifact_location(target_file)

    if cmd in {"diff", "demo"} and isinstance(report, dict):
        for fam in report["families"]:
            af = fam["af"]
            if fam["leaked"] > 0 and fam["leak_info"]:
                info = fam["leak_info"]
                results.append({
                    "ruleId": "WP001",
                    "level": "error",
                    "message": {
                        "text": (
                            f"IPv{af} policy leak ({fam['leaked']} packets): "
                            f"{info['packet']} ({info['old']} vs {info['new']})"
                        )
                    },
                    "locations": locations,
                    "properties": {
                        "af": af,
                        "leaked_packets": str(fam["leaked"]),
                        "witness": info,
                        "leaked_cidrs": fam["leaked_cidrs"],
                    },
                })
            if fam["tightened"] > 0 and fam["tight_info"]:
                info = fam["tight_info"]
                results.append({
                    "ruleId": "WP002",
                    "level": "warning",
                    "message": {
                        "text": (
                            f"IPv{af} policy tightening ({fam['tightened']} packets): "
                            f"{info['packet']} ({info['old']} vs {info['new']})"
                        )
                    },
                    "locations": locations,
                    "properties": {
                        "af": af,
                        "tightened_packets": str(fam["tightened"]),
                        "witness": info,
                        "tight_cidrs": fam["tight_cidrs"],
                    },
                })

    if cmd == "verify" and isinstance(report, dict):
        for item in report["results"]:
            if not item["passed"]:
                info = item["witness"]
                pkt_desc = f" -> {info['packet']} ({info['new']})" if info else ""
                results.append({
                    "ruleId": "WP003",
                    "level": "error",
                    "message": {
                        "text": (
                            f"Invariant {item['spec']} ({item['expect']}) violated "
                            f"by {item['violations']} packets{pkt_desc}"
                        )
                    },
                    "locations": locations,
                    "properties": {
                        "spec": item["spec"],
                        "expect": item["expect"],
                        "violations": str(item["violations"]),
                        "witness": info,
                    },
                })

    shadow_items = report if (cmd == "shadow" and isinstance(report, list)) else list(shadows)
    for item in shadow_items:
        kind = "contradictory" if item["contradictory"] else "redundant"
        level = "warning" if item["contradictory"] else "note"
        results.append({
            "ruleId": "WP004",
            "level": level,
            "message": {
                "text": (
                    f"Dead {kind} rule {item['rule']} ({item['action']}) "
                    f"shadowed by {item['shadowed_by']}"
                )
            },
            "locations": locations,
            "properties": {
                "rule": item["rule"],
                "action": item["action"],
                "cooperative": item["cooperative"],
                "contradictory": item["contradictory"],
                "shadowed_by": item["shadowed_by"],
            },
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
                        "rules": _RULES_CATALOG,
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
) -> dict[str, Any]:
    """Serialize a deterministic OASIS SARIF 2.1.0 report to disk and return the dict."""
    doc = build_sarif(cmd, target_file, report, shadows)
    pathlib.Path(path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc
