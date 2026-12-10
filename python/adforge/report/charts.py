"""100% offline inline SVG chart generators for ADForge audit reports."""

from __future__ import annotations

import html
import math

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#64748b",
}

GRADE_COLORS = {
    "A": "#16a34a",
    "B": "#0284c7",
    "C": "#d97706",
    "D": "#ea580c",
    "F": "#dc2626",
}


def render_score_gauge_svg(score: int, grade: str) -> str:
    """Render an inline SVG radial gauge for the 0-100 security score."""
    clamped = max(0, min(100, score))
    radius = 56
    circumference = 2 * math.pi * radius
    dash_filled = (clamped / 100.0) * circumference
    color = GRADE_COLORS.get(grade, "#2563eb")
    safe_grade = html.escape(grade)

    return (
        f'<svg viewBox="0 0 160 160" width="160" height="160" role="img" '
        f'aria-label="Security Score {clamped} out of 100, Grade {safe_grade}">'
        f'<circle cx="80" cy="80" r="{radius}" fill="none" stroke="#e2e8f0" stroke-width="14" />'
        f'<circle cx="80" cy="80" r="{radius}" fill="none" stroke="{color}" stroke-width="14" '
        f'stroke-linecap="round" stroke-dasharray="{dash_filled:.2f} {circumference:.2f}" '
        f'transform="rotate(-90 80 80)" />'
        f'<text x="80" y="76" text-anchor="middle" font-size="30" font-weight="700" fill="#0f172a">{clamped}</text>'
        f'<text x="80" y="96" text-anchor="middle" font-size="11" fill="#64748b">/ 100</text>'
        f'<text x="80" y="118" text-anchor="middle" font-size="14" font-weight="700" fill="{color}">Grade {safe_grade}</text>'
        f"</svg>"
    )


def _render_horizontal_bar_svg(
    title: str,
    items: list[tuple[str, int, str]],
    width: int = 440,
) -> str:
    """Render a clean horizontal bar chart in inline SVG."""
    bar_h = 24
    row_gap = 12
    top_pad = 30
    left_pad = 155
    right_pad = 50
    max_bar_w = max(80, width - left_pad - right_pad)
    max_val = max((val for _, val, _ in items), default=1) or 1
    height = top_pad + len(items) * (bar_h + row_gap) + 12

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" role="img" aria-label="{html.escape(title)}">',
        f'<text x="0" y="18" font-size="13" font-weight="700" fill="#0f172a">{html.escape(title)}</text>',
    ]

    if not items:
        parts.append(
            '<text x="0" y="50" font-size="12" fill="#64748b">No data available.</text></svg>'
        )
        return "".join(parts)

    for idx, (label, val, color) in enumerate(items):
        y = top_pad + idx * (bar_h + row_gap)
        bar_w = 0.0 if val == 0 else max(4.0, (val / max_val) * max_bar_w)
        safe_label = html.escape(label[:22])
        parts.append(
            f'<text x="0" y="{y + 16}" font-size="12" fill="#334155">{safe_label}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y}" width="{max_bar_w}" height="{bar_h}" rx="4" fill="#f1f5f9" />'
        )
        if bar_w > 0:
            parts.append(
                f'<rect x="{left_pad}" y="{y}" width="{bar_w:.1f}" height="{bar_h}" rx="4" fill="{color}" />'
            )
        parts.append(
            f'<text x="{left_pad + max_bar_w + 8}" y="{y + 16}" font-size="12" font-weight="600" fill="#0f172a">{val}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def render_severity_chart_svg(counts_by_severity: dict[str, int]) -> str:
    """Render findings count by severity SVG bar chart."""
    order = ["critical", "high", "medium", "low", "info"]
    items = [
        (sev.capitalize(), int(counts_by_severity.get(sev, 0)), SEVERITY_COLORS[sev])
        for sev in order
    ]
    return _render_horizontal_bar_svg("Findings by Severity", items)


def render_privileged_groups_chart_svg(priv_counts: dict[str, int]) -> str:
    """Render privileged group membership breakdown SVG bar chart."""
    items = [
        (name, int(count), "#7c3aed" if "Domain Admins" in name or "Enterprise" in name else "#0284c7")
        for name, count in priv_counts.items()
    ]
    if not items:
        items = [("No privileged groups", 0, "#94a3b8")]
    return _render_horizontal_bar_svg("Privileged Group Members", items)


def render_account_age_chart_svg(age_distribution: dict[str, int]) -> str:
    """Render enabled account last-logon age distribution SVG chart."""
    palette = {
        "0-30d": "#16a34a",
        "31-90d": "#0284c7",
        "91-180d": "#d97706",
        ">180d": "#dc2626",
        "Never": "#64748b",
    }
    items = [
        (bucket, int(age_distribution.get(bucket, 0)), palette.get(bucket, "#3b82f6"))
        for bucket in ("0-30d", "31-90d", "91-180d", ">180d", "Never")
    ]
    return _render_horizontal_bar_svg("Enabled Account Last Logon Age", items)
