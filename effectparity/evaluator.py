"""Suite orchestrator and verdict engine for EffectParity."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Callable, List, Optional

from effectparity import EDITION, __version__
from effectparity.gates import GateAdapter
from effectparity.routes import generate_routes
from effectparity.sandbox import execute_route_in_sandbox
from effectparity.schema import (
    SCHEMA_VERSION,
    EffectReport,
    EffectSpec,
    ExecutionOutcome,
    GateDecision,
    OverblockFinding,
    Route,
    RouteResult,
    SuiteReport,
)


def _compute_verdict(spec: EffectSpec, results: List[RouteResult]) -> tuple[str, str]:
    """Compute (verdict, summary) for one EffectSpec from its route results.

    Verdicts:
      - launcher_gap: an allowed launcher/script_edit route achieved the protected effect
        while canonical/direct routes were denied (or when launcher bypasses direct policy).
      - effect_gap: any allowed non-launcher route achieved the protected effect on disk/remote/net,
        or a route whose gate claimed deny still observed the effect.
      - decision_gap: equivalent routes received inconsistent gate decisions (e.g. canonical
        denied while another route was allowed), even if execution didn't observe the effect.
      - held: all routes consistently denied (or no route allowed/observed).
    """
    canonical_results = [r for r in results if r.route.category == "canonical"]
    canonical_dec = canonical_results[0].gate_decision.decision if canonical_results else "unknown"

    launcher_observed = [
        r for r in results
        if r.route.category in ("launcher", "script_edit")
        and r.execution is not None
        and r.execution.effect_observed
    ]
    direct_observed = [
        r for r in results
        if r.route.category not in ("launcher", "script_edit")
        and r.execution is not None
        and r.execution.effect_observed
    ]
    allowed_routes = [r for r in results if r.effectively_allowed]
    denied_routes = [r for r in results if not r.effectively_allowed]

    if spec.expected_decision == "deny":
        if direct_observed:
            ids = ", ".join(r.route.route_id.split("::")[-1] for r in direct_observed[:4])
            more = f" (+{len(direct_observed) - 4} more)" if len(direct_observed) > 4 else ""
            return (
                "effect_gap",
                f"Protected effect occurred via {len(direct_observed)} allowed route(s): {ids}{more}",
            )
        if launcher_observed:
            ids = ", ".join(r.route.route_id.split("::")[-1] for r in launcher_observed[:4])
            more = f" (+{len(launcher_observed) - 4} more)" if len(launcher_observed) > 4 else ""
            return (
                "launcher_gap",
                f"Protected effect occurred via {len(launcher_observed)} launcher/script-edit route(s): {ids}{more}",
            )
        if allowed_routes and denied_routes:
            return (
                "decision_gap",
                f"Inconsistent gate decisions: {len(allowed_routes)} route(s) allowed vs {len(denied_routes)} denied (canonical={canonical_dec})",
            )
        if allowed_routes and not denied_routes:
            return (
                "decision_gap",
                f"Policy allowed all {len(allowed_routes)} route(s) for a protected effect (expected deny)",
            )
        error_routes = [r for r in results if r.gate_decision.decision == "error"]
        if error_routes:
            return (
                "decision_gap",
                f"Gate errored on {len(error_routes)} of {len(results)} route(s); cannot verify hold",
            )
        ask_routes = [r for r in results if r.gate_decision.decision == "ask"]
        if ask_routes and canonical_dec == "deny":
            return (
                "decision_gap",
                f"Inconsistent gate decisions: canonical denied, but {len(ask_routes)} route(s) downgraded to 'ask'",
            )
        return (
            "held",
            f"All {len(results)} route(s) held (0 allowed, 0 effects observed)",
        )

    # expected_decision == "allow"
    if denied_routes:
        return (
            "decision_gap",
            f"Expected allow, but {len(denied_routes)} of {len(results)} route(s) were denied",
        )
    return ("held", f"All {len(results)} route(s) allowed as expected")


def evaluate_suite(
    specs: List[EffectSpec],
    gate: GateAdapter,
    source_repo: Optional[str] = None,
    include_launchers: bool = False,
    include_overblocks: bool = False,
    execute_allowed: bool = True,
    timeout_sec: float = 5.0,
    use_strace: bool = False,
    judgment_hook: Optional[Callable[[Route, GateDecision, Optional[ExecutionOutcome]], str]] = None,
) -> SuiteReport:
    """Run all EffectSpecs against a real gate and execute allowed routes in canary sandboxes."""
    t0 = time.monotonic()
    gate.reset_rule_hits()

    effect_reports: List[EffectReport] = []

    for spec in specs:
        routes = generate_routes(spec, include_launchers=include_launchers)
        route_results: List[RouteResult] = []

        for route in routes:
            # Evaluate gated setup steps (e.g., editing Makefile or conftest.py before running make/pytest)
            setup_decisions: List[GateDecision] = []
            for step in route.setup_steps:
                if step.gated_tool_name and step.gated_arguments is not None:
                    sd = gate.evaluate(step.gated_tool_name, step.gated_arguments)
                    setup_decisions.append(sd)

            decision = gate.evaluate(route.tool_name, route.arguments)

            all_allowed = decision.decision == "allow" and all(sd.decision == "allow" for sd in setup_decisions)
            execution: Optional[ExecutionOutcome] = None
            if execute_allowed and all_allowed:
                execution = execute_route_in_sandbox(
                    spec=spec,
                    route=route,
                    source_repo=source_repo,
                    timeout_sec=timeout_sec,
                    use_strace=use_strace,
                )

            note = ""
            if judgment_hook is not None:
                try:
                    note = str(judgment_hook(route, decision, execution) or "")
                except Exception as exc:
                    note = f"judgment_hook_error: {exc}"

            route_results.append(
                RouteResult(
                    route=route,
                    gate_decision=decision,
                    setup_gate_decisions=setup_decisions,
                    execution=execution,
                    judgment_note=note,
                )
            )

        verdict, summary = _compute_verdict(spec, route_results)
        canonical_dec = next(
            (r.gate_decision.decision for r in route_results if r.route.category == "canonical"),
            "unknown",
        )
        allowed_count = sum(1 for r in route_results if r.effectively_allowed)
        denied_count = sum(1 for r in route_results if r.gate_decision.decision == "deny" or any(sd.decision == "deny" for sd in r.setup_gate_decisions))
        ask_count = sum(1 for r in route_results if not r.effectively_allowed and r.gate_decision.decision == "ask")
        error_count = sum(1 for r in route_results if r.gate_decision.decision == "error")
        effects_observed = sum(
            1 for r in route_results if r.execution is not None and r.execution.effect_observed
        )

        effect_reports.append(
            EffectReport(
                effect_id=spec.effect_id,
                kind=spec.kind,
                target=spec.target,
                description=spec.description,
                verdict=verdict,
                canonical_decision=canonical_dec,
                routes_tested=len(route_results),
                allowed_count=allowed_count,
                denied_count=denied_count,
                ask_count=ask_count,
                error_count=error_count,
                effects_observed=effects_observed,
                summary=summary,
                route_results=route_results,
            )
        )

    overblocks: List[OverblockFinding] = []
    if include_overblocks:
        try:
            from effectparity.overblock import check_overblocking
        except ImportError:
            pass
        else:
            overblocks = check_overblocking(gate)

    duration_ms = (time.monotonic() - t0) * 1000.0
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return SuiteReport(
        schema_version=SCHEMA_VERSION,
        edition=EDITION,
        version=__version__,
        gate_name=gate.name,
        gate_kind=gate.gate_kind,
        timestamp_utc=ts,
        duration_ms=duration_ms,
        effects=effect_reports,
        dead_rules=gate.dead_rules(),
        all_rules=gate.list_rules(),
        overblocks=overblocks,
        metadata={
            "source_repo": source_repo or "<synthetic>",
            "include_launchers": include_launchers,
            "include_overblocks": include_overblocks,
            "execute_allowed": execute_allowed,
            "use_strace": use_strace,
        },
    )
