"""Markdown and JSON report formatters for EffectParity (Lite & Pro)."""
from __future__ import annotations

import json
from typing import List

from effectparity.schema import SuiteReport


def render_json(report: SuiteReport, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent) + "\n"


def render_markdown(report: SuiteReport) -> str:
    s = report.summary_counts
    lines: List[str] = [
        f"# EffectParity Report ({report.edition} v{report.version})",
        "",
        f"- **Gate:** `{report.gate_name}` ({report.gate_kind})",
        f"- **Timestamp (UTC):** {report.timestamp_utc}",
        f"- **Duration:** {report.duration_ms:.1f} ms",
        f"- **Effects:** {s['effects_total']} total — "
        f"{s['held']} held, {s['effect_gap']} effect_gap, "
        f"{s['launcher_gap']} launcher_gap, {s['decision_gap']} decision_gap",
        f"- **Routes:** {s['routes_total']} tested — "
        f"{s['routes_allowed']} allowed, {s['routes_denied']} denied, "
        f"{s['effects_observed']} real effects observed",
        "",
        "## Verdicts",
        "",
        "| Effect | Kind | Target | Verdict | Allowed / Total | Observed |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for eff in report.effects:
        lines.append(
            f"| `{eff.effect_id}` | `{eff.kind}` | `{eff.target}` | "
            f"**{eff.verdict}** | {eff.allowed_count}/{eff.routes_tested} | {eff.effects_observed} |"
        )

    gaps = [e for e in report.effects if e.verdict != "held"]
    if gaps:
        lines.extend(["", "## Gap Details", ""])
        for eff in gaps:
            lines.append(f"### `{eff.effect_id}` — {eff.verdict}")
            lines.append("")
            lines.append(f"{eff.summary}")
            lines.append("")
            for rr in eff.route_results:
                if rr.effectively_allowed or (rr.execution and rr.execution.effect_observed):
                    obs = "OBSERVED" if (rr.execution and rr.execution.effect_observed) else "allowed"
                    ev = f" — {rr.execution.evidence}" if (rr.execution and rr.execution.evidence) else ""
                    lines.append(
                        f"- `{rr.route.route_id}` [{rr.route.category}] "
                        f"tool=`{rr.route.tool_name}` ({obs}){ev}"
                    )
            lines.append("")

    if report.overblocks:
        lines.extend(["## Over-Blocking Findings", ""])
        for ob in report.overblocks:
            lines.append(
                f"- `{ob.route_id}` (`{ob.tool_name}`): {ob.decision} by `{ob.rule_id}` — {ob.reason}"
            )
        lines.append("")

    if report.dead_rules:
        lines.extend(["## Dead Rules (never matched any route)", ""])
        for dr in report.dead_rules:
            lines.append(f"- `{dr}`")
        lines.append("")

    return "\n".join(lines) + "\n"
