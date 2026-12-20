"""Deterministic, zero-dependency, XSS-safe 2D SVG Leak Map renderer."""

from __future__ import annotations

import html
import pathlib
import re
from typing import Any

from .analysis import ip_cidrs
from .models import PNAME

_CENTER_BOLD = 'text-anchor="middle" font-weight="bold"'
_CELL_STYLES: dict[str, tuple[str, str]] = {
    "leak": ("#ef4444", "LEAK"),
    "tight": ("#22c55e", "TIGHT"),
    "both": ("#f59e0b", "MIXED"),
}


def _format_span(lo: int, hi: int, limit: int, names: dict[int, str] | None = None) -> str:
    """Format a half-open port or protocol span compactly for SVG column headers."""
    if (lo, hi) == (0, limit):
        return "any"
    if hi == lo + 1:
        return (names or {}).get(lo, str(lo))
    return f"{lo}-{hi - 1}"


def _format_volume(count: int) -> str | int:
    """Compact huge IPv6 packet volumes as exact powers of 2 or scientific notation."""
    if count <= 10**12:
        return count
    if not count & (count - 1):
        return f"2^{count.bit_length() - 1}"
    return f"{count:.2e}"


def _svg_rect(x: int, y: int, width: int, height: int, fill: str, rx: int = 5) -> str:
    return f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="{rx}" fill="{fill}"/>'


_XML_ILLEGAL_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clip_middle(text: str, limit: int) -> str:
    """Shorten long IPv6 CIDRs/labels via middle ellipsis so prefix and host suffix stay distinct."""
    if len(text) <= limit:
        return text
    if limit <= 5:
        return text[:limit]
    head = (limit - 3) // 2
    tail = limit - 3 - head
    return f"{text[:head]}...{text[-tail:]}"


def _svg_text(x: int, y: int, body: str, fill: str = "#e2e8f0", extra: str = "") -> str:
    safe_body = _XML_ILLEGAL_CTRL.sub("", body)[:100]
    return f'<text x="{x}" y="{y}" fill="{fill}" {extra}>{html.escape(safe_body)}</text>'


def _svg_cell(x: int, y: int, box_width: int, status: str | None) -> str:
    fill, label = _CELL_STYLES.get(status or "", ("#1e293b", "OK"))
    text_fill = "#0f172a" if status else "#64748b"
    return _svg_rect(x, y, box_width, 28, fill) + _svg_text(
        x + box_width // 2, y + 18, label, text_fill, _CENTER_BOLD
    )


def render_svg(
    report: dict[str, Any],
    path: str | pathlib.Path,
    shadows: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
) -> None:
    """Render a deterministic 2D SVG Leak Map (Source/Dest CIDR x Port/Proto) with proof footer."""
    families = report["families"]
    is_egress = bool(report.get("egress", False))
    cidr_axis = 3 if is_egress else 2
    axis_label = "Dest CIDR" if is_egress else "Source CIDR"

    # Collect LEAK boxes across all IP families before TIGHT boxes so IPv4 TIGHT never starves IPv6 LEAK.
    leak_points: list[tuple[str, str, str]] = []
    tight_points: list[tuple[str, str, str]] = []
    for fam in families:
        for kind, box in fam["boxes"]:
            col_label = f"{_format_span(*box[1], 65536)}/{_format_span(*box[0], 256, PNAME)}"
            target = leak_points if kind == "leak" else tight_points
            for cidr in ip_cidrs(fam["af"], box[cidr_axis])[:8]:
                target.append((kind, str(cidr), col_label))
    points = leak_points + tight_points

    cidrs = list(dict.fromkeys(cidr for _, cidr, _ in points))[:8]
    cols = list(dict.fromkeys(col for _, _, col in points))[:6]

    cell_map: dict[tuple[str, str], str] = {}
    for kind, cidr, col in points:
        prev = cell_map.get((cidr, col), kind)
        cell_map[(cidr, col)] = kind if prev == kind else "both"

    col_width = 604 // max(1, len(cols))
    box_width = col_width - 8
    card_y = 112 + len(cidrs) * 36 if cidrs else 132
    pill_color = "#22c55e" if report["verdict"] == "EQUIVALENT" else "#ef4444"

    # Prioritize LEAK witness over TIGHT witness across dual-stack families.
    witness = next(
        (fam[key] for key in ("leak_info", "tight_info") for fam in families if fam[key]),
        None,
    )
    all_cidrs = [c for f in families for c in f["leaked_cidrs"]] or [
        c for f in families for c in f["tight_cidrs"]
    ]
    any_truncated = any(
        f.get("leaked_cidrs_truncated") or f.get("tight_cidrs_truncated") for f in families
    )
    if all_cidrs:
        cidr_summary = ", ".join(all_cidrs[:4])
        if len(all_cidrs) > 4:
            cidr_summary += f" (+{len(all_cidrs) - 4} more)"
        if any_truncated:
            cidr_summary += " (truncated)"
    else:
        cidr_summary = "none"

    div_fams = [f for f in families if f["leaked"] or f["tightened"]]
    if len(div_fams) > 1:
        vol_parts = [
            f"v{f['af']}: {_format_volume(f['leaked'])}L/{_format_volume(f['tightened'])}T"
            for f in div_fams
        ]
        summary_line = f"SUMMARY : {', '.join(vol_parts)} | CIDRs: {cidr_summary}"
    else:
        leaked_total = _format_volume(sum(f["leaked"] for f in families))
        tight_total = _format_volume(sum(f["tightened"] for f in families))
        summary_line = f"SUMMARY : {leaked_total} leaked | {tight_total} tightened | CIDRs: {cidr_summary}"

    grid_elements: list[str]
    if not cidrs and report["verdict"] == "EQUIVALENT":
        grid_elements = [
            _svg_rect(24, 78, 812, 40, "#14532d", 6),
            _svg_text(430, 103, "PROVEN EQUIVALENT — 0 divergences", "#bbf7d0", _CENTER_BOLD),
        ]
    elif not cidrs:
        grid_elements = [
            _svg_rect(24, 78, 812, 40, "#7f1d1d", 6),
            _svg_text(430, 103, "DIVERGENCE DETECTED — no CIDR boxes collected", "#fecaca", _CENTER_BOLD),
        ]
    else:
        grid_elements = [_svg_text(24, 92, axis_label, "#94a3b8", 'font-weight="bold"')]
        for col_idx, col in enumerate(cols):
            grid_elements.append(
                _svg_text(
                    240 + col_idx * col_width + box_width // 2,
                    92,
                    _clip_middle(col, 13),
                    "#94a3b8",
                    _CENTER_BOLD,
                )
            )
        for row_idx, cidr in enumerate(cidrs):
            grid_elements.append(_svg_text(24, 123 + row_idx * 36, _clip_middle(cidr, 27)))
            for col_idx, col in enumerate(cols):
                grid_elements.append(
                    _svg_cell(240 + col_idx * col_width, 104 + row_idx * 36, box_width, cell_map.get((cidr, col)))
                )

    footer_elements: list[str] = []
    y_cursor = card_y + 26
    if witness:
        full_witness = f"WITNESS : {witness['packet']} ({witness['old']} vs {witness['new']})"
        if len(full_witness) <= 100:
            footer_elements.append(_svg_text(42, y_cursor, full_witness, "#f8fafc"))
            y_cursor += 26
        else:
            footer_elements.append(_svg_text(42, y_cursor, f"WITNESS : {witness['packet']}", "#f8fafc"))
            y_cursor += 22
            footer_elements.append(
                _svg_text(42, y_cursor, f"RULES   : {witness['old']} vs {witness['new']}", "#cbd5e1")
            )
            y_cursor += 26
    else:
        footer_elements.append(_svg_text(42, y_cursor, "WITNESS : None", "#f8fafc"))
        y_cursor += 26

    footer_elements.append(_svg_text(42, y_cursor, summary_line, "#94a3b8"))

    if shadows:
        y_cursor += 26
        first = shadows[0]
        extra_suffix = f" (+{len(shadows) - 1})" if len(shadows) > 1 else ""
        prefix = f"SHADOWED: {first['rule']} <- "
        max_covers = max(8, 100 - len(prefix) - len(extra_suffix))
        covers = ", ".join(first["shadowed_by"])
        if len(covers) > max_covers:
            covers = covers[: max_covers - 3] + "..."
        shadow_line = f"{prefix}{covers}{extra_suffix}"
        footer_elements.append(_svg_text(42, y_cursor, shadow_line, "#fbbf24"))

    card_height = (y_cursor - card_y) + 22
    svg_height = card_y + card_height + 22

    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{svg_height}" viewBox="0 0 860 {svg_height}">',
        _svg_rect(0, 0, 860, svg_height, "#0f172a", 12),
        '<g font-family="Consolas,Menlo,monospace" font-size="12">',
        _svg_text(
            24, 34, "wallproof — Exact 4D Firewall Equivalence Map", "#f8fafc", 'font-size="18" font-weight="bold"'
        ),
        _svg_text(
            24,
            56,
            f"2D Matrix: {axis_label} x Port/Proto | LEAK = DENY->ALLOW | TIGHT = ALLOW->DENY",
            "#94a3b8",
        ),
        _svg_rect(668, 14, 168, 30, pill_color, 6),
        _svg_text(752, 34, report["verdict"], "#0f172a", _CENTER_BOLD),
        *grid_elements,
        _svg_rect(24, card_y, 812, card_height, "#1e293b", 8),
        _svg_rect(24, card_y, 5, card_height, pill_color, 2),
        *footer_elements,
        "</g></svg>",
    ]
    pathlib.Path(path).write_text("\n".join(svg_lines) + "\n", encoding="utf-8", newline="\n")
