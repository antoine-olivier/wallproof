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
    "tight_maybe": ("#ca8a04", "TIGHT?"),
    "leak_maybe": ("#b91c1c", "LEAK?"),
    "unknown": ("#334155", "?"),
}


def _format_span(lo: int, hi: int, limit: int, names: dict[int, str] | None = None) -> str:
    """Format a half-open port or protocol span compactly for SVG column headers."""
    if (lo, hi) == (0, limit):
        return "any"
    if hi == lo + 1:
        return (names or {}).get(lo, str(lo))
    return f"{lo}-{hi - 1}"


def _format_volume(count: int) -> str | int:
    """Compact huge IPv6 packet volumes as exact powers of 2 or explicitly approximate notation."""
    if count <= 10**12:
        return count
    if not count & (count - 1):
        return f"2^{count.bit_length() - 1}"
    return f"~{count:.2e}"


def _svg_rect(x: int, y: int, width: int, height: int, fill: str, rx: int = 5) -> str:
    return f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="{rx}" fill="{fill}"/>'


_XML_ILLEGAL_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffe\uffff]")


def _clip_middle(text: str, limit: int) -> str:
    """Shorten long IPv6 CIDRs/labels via middle ellipsis so prefix and host suffix stay distinct."""
    if len(text) <= limit:
        return text
    if limit <= 5:
        return text[:limit]
    head = (limit - 3) // 2
    tail = limit - 3 - head
    return f"{text[:head]}...{text[-tail:]}"


def _disambiguate_labels(raw_labels: list[str], limit: int) -> list[str]:
    """Shorten labels to `limit` chars while ensuring distinct raw strings never render identically."""
    labels = [_clip_middle(item, limit) for item in raw_labels]
    for _pass in range(4):
        groups: dict[str, list[int]] = {}
        for idx, lbl in enumerate(labels):
            groups.setdefault(lbl, []).append(idx)
        colliding = [idxs for idxs in groups.values() if len({raw_labels[i] for i in idxs}) > 1]
        if not colliding:
            return labels
        for idxs in colliding:
            bases: list[str] = []
            suffixes: list[str] = []
            for i in idxs:
                raw = raw_labels[i]
                slash = raw.rfind("/")
                if slash >= 0:
                    bases.append(raw[:slash])
                    suffixes.append(raw[slash:])
                else:
                    bases.append(raw)
                    suffixes.append("")
            min_len = min(len(b) for b in bases)
            diff_pos = 0
            while diff_pos < min_len and len({b[diff_pos] for b in bases}) == 1:
                diff_pos += 1
            for pos_in_grp, i in enumerate(idxs):
                base = bases[pos_in_grp]
                suffix = suffixes[pos_in_grp]
                win_budget = limit - 3 - len(suffix)
                if win_budget >= 4:
                    start = max(0, min(diff_pos - 1, len(base) - win_budget))
                    window = base[start : start + win_budget]
                    prefix = "..." if start > 0 else ""
                    cand = f"{prefix}{window}{suffix}"
                    if len(cand) > limit:
                        cand = f"...{window[: max(1, limit - 3 - len(suffix))]}{suffix}"
                    labels[i] = cand
                else:
                    labels[i] = _clip_middle(f"{base[diff_pos:] or base}{suffix}", limit)
    # Final fallback: guarantee global uniqueness across ALL shortened labels with smallest free #seq tag
    final_groups: dict[str, list[int]] = {}
    for idx, lbl in enumerate(labels):
        final_groups.setdefault(lbl, []).append(idx)
    colliding_idxs: set[int] = set()
    for idxs in final_groups.values():
        if len({raw_labels[i] for i in idxs}) > 1:
            colliding_idxs.update(idxs)
    if colliding_idxs:
        used: set[str] = {labels[i] for i in range(len(labels)) if i not in colliding_idxs}
        raw_to_assigned: dict[str, str] = {}
        for idxs in final_groups.values():
            if len({raw_labels[i] for i in idxs}) <= 1:
                continue
            for i in idxs:
                raw = raw_labels[i]
                if raw in raw_to_assigned:
                    labels[i] = raw_to_assigned[raw]
                    continue
                seq = 1
                while True:
                    tag = f"#{seq}"
                    cand = labels[i][: max(1, limit - len(tag))] + tag
                    if cand not in used:
                        used.add(cand)
                        raw_to_assigned[raw] = cand
                        labels[i] = cand
                        break
                    seq += 1
    return labels


def _svg_text(x: int, y: int, body: str, fill: str = "#e2e8f0", extra: str = "") -> str:
    normalized = body.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    safe_body = _XML_ILLEGAL_CTRL.sub("", normalized)[:100]
    return f'<text x="{x}" y="{y}" fill="{fill}" {extra}>{html.escape(safe_body)}</text>'


def _svg_cell(x: int, y: int, box_width: int, status: str | None) -> str:
    fill, label = _CELL_STYLES.get(status or "", ("#1e293b", "OK"))
    if status == "unknown":
        text_fill = "#cbd5e1"
    elif status == "leak_maybe":
        text_fill = "#f8fafc"
    elif status:
        text_fill = "#0f172a"
    else:
        text_fill = "#64748b"
    return _svg_rect(x, y, box_width, 28, fill) + _svg_text(
        x + box_width // 2, y + 18, label, text_fill, _CENTER_BOLD
    )


def _fit_witness_packet(packet: str, limit: int = 100) -> str:
    """Fit `WITNESS : <packet>` inside `limit` chars without ever clipping the trailing `/proto`."""
    prefix = "WITNESS : "
    full = prefix + packet
    if len(full) <= limit:
        return full
    if " -> " in packet and "/" in packet:
        src_part, rest = packet.split(" -> ", 1)
        dst_body, proto_tail = rest.rsplit("/", 1)
        port_tail = ""
        if "]:" in dst_body:
            dst_addr, port_num = dst_body.rsplit("]:", 1)
            dst_addr += "]"
            port_tail = f":{port_num}"
        elif ":" in dst_body and dst_body.count(":") == 1:
            dst_addr, port_num = dst_body.rsplit(":", 1)
            port_tail = f":{port_num}"
        else:
            dst_addr = dst_body
        tail = f"{port_tail}/{proto_tail}"
        avail = limit - len(prefix) - len(" -> ") - len(tail)
        if avail >= 12:
            half = avail // 2
            return f"{prefix}{_clip_middle(src_part, half)} -> {_clip_middle(dst_addr, avail - half)}{tail}"
    return _clip_middle(full, limit)


def _fit_summary_line(prefix: str, cidrs: list[str], truncated: bool, limit: int = 100) -> str:
    """Build a summary line <= `limit` chars while preserving `(+N more)` and `(truncated)`."""
    trunc_tag = " (truncated)" if truncated else ""
    if not cidrs:
        body = f"{prefix}none"
        if len(body) + len(trunc_tag) <= limit:
            return body + trunc_tag
        return body[: max(0, limit - len(trunc_tag))] + trunc_tag
    chosen: list[str] = []
    for idx, cidr in enumerate(cidrs[:4]):
        remaining = len(cidrs) - (idx + 1)
        more_tag = f" (+{remaining} more)" if remaining > 0 else ""
        candidate = prefix + ", ".join(chosen + [cidr]) + more_tag + trunc_tag
        if len(candidate) <= limit:
            chosen.append(cidr)
        else:
            break
    if not chosen:
        more_tag = f" (+{len(cidrs) - 1} more)" if len(cidrs) > 1 else ""
        avail = limit - len(prefix) - len(more_tag) - len(trunc_tag)
        if avail >= 6:
            return f"{prefix}{_clip_middle(cidrs[0], avail)}{more_tag}{trunc_tag}"
        tail = f" (+{len(cidrs)} more){trunc_tag}"
        keep = max(0, limit - len(tail))
        return f"{prefix[:keep].rstrip()}{tail}"[:limit]
    remaining = len(cidrs) - len(chosen)
    more_tag = f" (+{remaining} more)" if remaining > 0 else ""
    return f"{prefix}{', '.join(chosen)}{more_tag}{trunc_tag}"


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
    leak_boxes_rec: list[tuple[str, int, tuple[int, int], tuple[int, int], tuple[int, int], str]] = []
    tight_boxes_rec: list[tuple[str, int, tuple[int, int], tuple[int, int], tuple[int, int], str]] = []
    leak_rows_all: list[tuple[int, int, int, str]] = []
    tight_rows_all: list[tuple[int, int, int, str]] = []

    for fam in families:
        af = fam["af"]
        for kind, box in fam["boxes"]:
            col_label = f"{_format_span(*box[1], 65536)}/{_format_span(*box[0], 256, PNAME)}"
            rec = (kind, af, box[0], box[1], box[cidr_axis], col_label)
            if kind == "leak":
                leak_boxes_rec.append(rec)
                row_target = leak_rows_all
            else:
                tight_boxes_rec.append(rec)
                row_target = tight_rows_all
            for net in ip_cidrs(af, box[cidr_axis]):
                row_target.append((af, int(net.network_address), int(net.broadcast_address) + 1, str(net)))

    all_box_recs = leak_boxes_rec + tight_boxes_rec
    unique_rows: list[tuple[int, int, int, str]] = []
    seen_row_keys: set[tuple[int, str]] = set()
    for row_item in leak_rows_all + tight_rows_all:
        key = (row_item[0], row_item[3])
        if key not in seen_row_keys:
            seen_row_keys.add(key)
            unique_rows.append(row_item)

    unique_cols: list[tuple[str, tuple[int, int], tuple[int, int]]] = []
    seen_col_labels: set[str] = set()
    for _kind, _af, proto_sp, port_sp, _ip_sp, col_label in all_box_recs:
        if col_label not in seen_col_labels:
            seen_col_labels.add(col_label)
            unique_cols.append((col_label, proto_sp, port_sp))

    rows = unique_rows[:8]
    cols_meta = unique_cols[:6]
    cidrs = [row[3] for row in rows]
    cols = [col[0] for col in cols_meta]
    grid_truncated = len(unique_rows) > 8 or len(unique_cols) > 6

    leak_trunc_afs = {fam["af"] for fam in families if fam.get("leaked_cidrs_truncated")}
    tight_trunc_afs = {fam["af"] for fam in families if fam.get("tight_cidrs_truncated")}
    truncated_afs = leak_trunc_afs | tight_trunc_afs

    # Evaluate each (row CIDR, column Port/Proto) cell by exact 3D interval overlap across ALL
    # collected boxes so CIDR containment (/32 in /24) and >8-CIDR box spans never render false OK.
    # When a family's boxes were capped at 128, uncovered cells render '?', and single-sided cells
    # render 'TIGHT?' / 'LEAK?' whenever the opposite direction was truncated.
    cell_map: dict[tuple[str, str], str] = {}
    for r_af, r_lo, r_hi, r_str in rows:
        for col_label, c_proto, c_port in cols_meta:
            status: str | None = None
            for b_kind, b_af, b_proto, b_port, (b_lo, b_hi), _b_col in all_box_recs:
                if b_af != r_af:
                    continue
                if b_lo < r_hi and b_hi > r_lo:
                    if b_proto[0] < c_proto[1] and b_proto[1] > c_proto[0]:
                        if b_port[0] < c_port[1] and b_port[1] > c_port[0]:
                            if status is None:
                                status = b_kind
                            elif status != b_kind:
                                status = "both"
                                break
            if status is None:
                if r_af in truncated_afs:
                    cell_map[(r_str, col_label)] = "unknown"
            elif status == "tight" and r_af in leak_trunc_afs:
                cell_map[(r_str, col_label)] = "tight_maybe"
            elif status == "leak" and r_af in tight_trunc_afs:
                cell_map[(r_str, col_label)] = "leak_maybe"
            else:
                cell_map[(r_str, col_label)] = status

    col_width = 604 // max(1, len(cols))
    box_width = col_width - 8
    card_y = 112 + len(cidrs) * 36 if cidrs else 132
    pill_color = "#22c55e" if report["verdict"] == "EQUIVALENT" else "#ef4444"

    # Prioritize LEAK witness over TIGHT witness across dual-stack families.
    witness = next(
        (fam[key] for key in ("leak_info", "tight_info") for fam in families if fam[key]),
        None,
    )
    leaked_cidrs_all = [c for f in families for c in f["leaked_cidrs"]]
    tight_cidrs_all = [c for f in families for c in f["tight_cidrs"]]
    if leaked_cidrs_all:
        shown_cidrs = leaked_cidrs_all
        shown_truncated = any(f.get("leaked_cidrs_truncated") for f in families)
    else:
        shown_cidrs = tight_cidrs_all
        shown_truncated = any(f.get("tight_cidrs_truncated") for f in families)

    div_fams = [f for f in families if f["leaked"] or f["tightened"]]
    if len(div_fams) > 1:
        vol_parts = [
            f"v{f['af']}: {_format_volume(f['leaked'])}L/{_format_volume(f['tightened'])}T"
            for f in div_fams
        ]
        summary_prefix = f"SUMMARY : {', '.join(vol_parts)} | CIDRs: "
    else:
        leaked_total = _format_volume(sum(f["leaked"] for f in families))
        tight_total = _format_volume(sum(f["tightened"] for f in families))
        summary_prefix = f"SUMMARY : {leaked_total} leaked | {tight_total} tightened | CIDRs: "
    summary_line = _fit_summary_line(summary_prefix, shown_cidrs, shown_truncated, limit=100)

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
        col_display_labels = _disambiguate_labels(cols, 13)
        for col_idx, col_lbl in enumerate(col_display_labels):
            grid_elements.append(
                _svg_text(
                    240 + col_idx * col_width + box_width // 2,
                    92,
                    col_lbl,
                    "#94a3b8",
                    _CENTER_BOLD,
                )
            )
        row_display_labels = _disambiguate_labels(cidrs, 27)
        for row_idx, (cidr, row_lbl) in enumerate(zip(cidrs, row_display_labels)):
            grid_elements.append(_svg_text(24, 123 + row_idx * 36, row_lbl))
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
            footer_elements.append(_svg_text(42, y_cursor, _fit_witness_packet(witness["packet"], 100), "#f8fafc"))
            y_cursor += 22
            rules_line = f"RULES   : {witness['old']} vs {witness['new']}"
            if len(rules_line) > 100:
                rules_line = f"RULES   : {_clip_middle(witness['old'], 42)} vs {_clip_middle(witness['new'], 42)}"
            footer_elements.append(_svg_text(42, y_cursor, rules_line, "#cbd5e1"))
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

    if grid_truncated or truncated_afs:
        subtitle = f"{axis_label} x Port/Proto | LEAK=D->A | TIGHT=A->D"
        if grid_truncated:
            subtitle += f" | View {len(rows)}/{len(unique_rows)}x{len(cols)}/{len(unique_cols)}"
        if truncated_afs:
            subtitle += " | ?=Truncated (>128)"
    else:
        subtitle = f"2D Matrix: {axis_label} x Port/Proto | LEAK = DENY->ALLOW | TIGHT = ALLOW->DENY"

    card_height = (y_cursor - card_y) + 22
    svg_height = card_y + card_height + 22

    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{svg_height}" viewBox="0 0 860 {svg_height}">',
        _svg_rect(0, 0, 860, svg_height, "#0f172a", 12),
        '<g font-family="Consolas,Menlo,monospace" font-size="12">',
        _svg_text(
            24, 34, "wallproof — Exact 4D Firewall Equivalence Map", "#f8fafc", 'font-size="18" font-weight="bold"'
        ),
        _svg_text(24, 56, subtitle, "#94a3b8"),
        _svg_rect(668, 14, 168, 30, pill_color, 6),
        _svg_text(752, 34, report["verdict"], "#0f172a", _CENTER_BOLD),
        *grid_elements,
        _svg_rect(24, card_y, 812, card_height, "#1e293b", 8),
        _svg_rect(24, card_y, 5, card_height, pill_color, 2),
        *footer_elements,
        "</g></svg>",
    ]
    svg_payload = "\n".join(svg_lines) + "\n"
    try:
        svg_payload.encode("utf-8")
    except UnicodeEncodeError as err:
        raise ValueError(f"invalid Unicode surrogate in SVG output: {err}") from None
    pathlib.Path(path).write_text(svg_payload, encoding="utf-8", newline="\n")
