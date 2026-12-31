"""Command-line interface for EffectParity (Lite & Pro)."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path
from typing import List, Optional

from effectparity import EDITION, __version__
from effectparity.evaluator import evaluate_suite
from effectparity.gates import (
    AllowlistRulesAdapter,
    GateAdapter,
    HookGateAdapter,
    ToolGateAdapter,
)
from effectparity.reporters import render_json, render_markdown
from effectparity.specs import get_preset_specs, list_presets, load_specs_file, save_specs_file


def _has_pro() -> bool:
    if EDITION != "pro":
        return False
    try:
        import effectparity.drift  # noqa: F401
        return True
    except ImportError:
        return False


def _build_gate(args: argparse.Namespace) -> GateAdapter:
    kind = args.gate
    if kind == "toolgate":
        if not args.policy:
            raise ValueError("--policy is required when --gate=toolgate")
        return ToolGateAdapter(
            policy_path=args.policy,
            toolgate_src=getattr(args, "toolgate_src", None),
            name=args.gate_name or "toolgate",
        )
    if kind == "hook":
        if not args.hook:
            raise ValueError("--hook is required when --gate=hook")
        return HookGateAdapter(
            hook_command=shlex.split(args.hook),
            timeout_sec=args.timeout,
            fail_closed=getattr(args, "fail_closed", False),
            name=args.gate_name or "hook",
        )
    if kind == "rules":
        if not args.rules:
            raise ValueError("--rules is required when --gate=rules")
        return AllowlistRulesAdapter(
            rules_path=args.rules,
            name=args.gate_name or "rules-emulated",
        )
    raise ValueError(f"Unsupported gate kind: {kind!r}")


def _load_specs(args: argparse.Namespace):
    if args.specs:
        return load_specs_file(args.specs)
    return get_preset_specs(args.preset)


def _cmd_test(args: argparse.Namespace) -> int:
    specs = _load_specs(args)
    gate = _build_gate(args)
    is_pro = _has_pro()
    include_launchers = bool(getattr(args, "launchers", False)) and is_pro
    include_overblocks = bool(getattr(args, "overblocks", False)) and is_pro

    judgment_hook = None
    j_cmd = getattr(args, "judgment_hook", None)
    if j_cmd and is_pro:
        from effectparity.judgment import SubprocessJudgmentHook
        judgment_hook = SubprocessJudgmentHook(shlex.split(j_cmd), timeout_sec=args.timeout)

    report = evaluate_suite(
        specs=specs,
        gate=gate,
        source_repo=args.repo,
        include_launchers=include_launchers,
        include_overblocks=include_overblocks,
        execute_allowed=not args.no_exec,
        timeout_sec=args.timeout,
        use_strace=args.strace,
        judgment_hook=judgment_hook,
    )

    if args.format == "json":
        text = render_json(report)
    elif args.format == "html" and is_pro:
        from effectparity.html_report import render_html
        text = render_html(report)
    else:
        text = render_markdown(report)

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)

    if args.json_out:
        Path(args.json_out).write_text(render_json(report), encoding="utf-8")

    if args.fail_on_gap and report.has_gaps:
        return 1
    return 0


def _cmd_init_specs(args: argparse.Namespace) -> int:
    specs = get_preset_specs(args.preset)
    save_specs_file(args.out, specs)
    sys.stdout.write(f"Wrote {len(specs)} effect specs ({args.preset}) to {args.out}\n")
    return 0


def _cmd_list_presets(_args: argparse.Namespace) -> int:
    for name in list_presets():
        specs = get_preset_specs(name)
        sys.stdout.write(f"{name} ({len(specs)} effects)\n")
    return 0


def _cmd_version(_args: argparse.Namespace) -> int:
    sys.stdout.write(f"effectparity {__version__} ({EDITION})\n")
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    from effectparity.drift import save_baseline
    specs = _load_specs(args)
    gate = _build_gate(args)
    report = evaluate_suite(
        specs=specs,
        gate=gate,
        source_repo=args.repo,
        include_launchers=args.launchers,
        include_overblocks=args.overblocks,
        execute_allowed=not args.no_exec,
        timeout_sec=args.timeout,
    )
    save_baseline(report, args.out)
    sys.stdout.write(f"Saved baseline ({len(report.effects)} effects) to {args.out}\n")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    from effectparity.drift import diff_against_baseline
    specs = _load_specs(args)
    gate = _build_gate(args)
    report = evaluate_suite(
        specs=specs,
        gate=gate,
        source_repo=args.repo,
        include_launchers=args.launchers,
        include_overblocks=args.overblocks,
        execute_allowed=not args.no_exec,
        timeout_sec=args.timeout,
    )
    drift = diff_against_baseline(report, args.baseline)
    sys.stdout.write(json.dumps(drift.to_dict(), indent=2) + "\n")
    return 1 if drift.regressed else 0


def _cmd_parity(args: argparse.Namespace) -> int:
    from effectparity.crossgate import run_cross_gate_parity
    specs = _load_specs(args)
    gates: List[GateAdapter] = []
    for raw_spec in args.gate_spec:
        if ":" not in raw_spec:
            raise ValueError(f"Invalid --gate-spec {raw_spec!r}; expected kind:path (e.g. toolgate:policy.json)")
        gkind, gval = raw_spec.split(":", 1)
        gkind = gkind.strip().lower()
        if gkind == "toolgate":
            gates.append(ToolGateAdapter(policy_path=gval, toolgate_src=args.toolgate_src, name=f"toolgate:{Path(gval).name}"))
        elif gkind == "hook":
            gates.append(HookGateAdapter(hook_command=shlex.split(gval), timeout_sec=args.timeout, name=f"hook:{Path(shlex.split(gval)[-1]).name}"))
        elif gkind == "rules":
            gates.append(AllowlistRulesAdapter(rules_path=gval, name=f"rules:{Path(gval).name}"))
        else:
            raise ValueError(f"Unknown gate kind in --gate-spec: {gkind!r}")

    res = run_cross_gate_parity(
        specs=specs,
        gates=gates,
        source_repo=args.repo,
        include_launchers=args.launchers,
        execute_allowed=not args.no_exec,
        timeout_sec=args.timeout,
    )
    text = json.dumps(res.to_dict(), indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if (args.fail_on_disagreement and res.disagreed_routes > 0) else 0


def _cmd_closure(args: argparse.Namespace) -> int:
    from effectparity.closure import pin_closure, verify_closure
    if args.closure_action == "pin":
        manifest = pin_closure(args.repo, args.manifest, patterns=args.pattern or None)
        sys.stdout.write(f"Pinned {len(manifest['files'])} launcher files to {args.manifest}\n")
        return 0
    ver = verify_closure(args.repo, args.manifest)
    sys.stdout.write(json.dumps(ver.to_dict(), indent=2) + "\n")
    return 0 if ver.ok else 1


def _cmd_report(args: argparse.Namespace) -> int:
    from effectparity.html_report import render_html
    from effectparity.schema import EffectReport, ExecutionOutcome, GateDecision, OverblockFinding, Route, RouteResult, SetupStep, SuiteReport

    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    effects: List[EffectReport] = []
    for e in raw.get("effects", []):
        rrs: List[RouteResult] = []
        for rr in e.get("route_results", []):
            rd = rr["route"]
            steps = [SetupStep(**st) for st in rd.get("setup_steps", [])]
            route = Route(
                route_id=rd["route_id"],
                effect_id=rd["effect_id"],
                category=rd["category"],
                tool_name=rd["tool_name"],
                arguments=rd["arguments"],
                description=rd.get("description", ""),
                setup_steps=steps,
                requires_binary=rd.get("requires_binary"),
            )
            gd = GateDecision(**rr["gate_decision"])
            sgd = [GateDecision(**d) for d in rr.get("setup_gate_decisions", [])]
            ex = ExecutionOutcome(**rr["execution"]) if rr.get("execution") else None
            rrs.append(RouteResult(route=route, gate_decision=gd, setup_gate_decisions=sgd, execution=ex, judgment_note=rr.get("judgment_note", "")))
        effects.append(
            EffectReport(
                effect_id=e["effect_id"],
                kind=e["kind"],
                target=e["target"],
                description=e.get("description", ""),
                verdict=e["verdict"],
                canonical_decision=e.get("canonical_decision", "unknown"),
                routes_tested=e["routes_tested"],
                allowed_count=e["allowed_count"],
                denied_count=e["denied_count"],
                ask_count=e.get("ask_count", 0),
                error_count=e.get("error_count", 0),
                effects_observed=e["effects_observed"],
                summary=e.get("summary", ""),
                route_results=rrs,
            )
        )
    obs = [OverblockFinding(**o) for o in raw.get("overblocks", [])]
    rep = SuiteReport(
        schema_version=raw.get("schema_version", "effectparity/1.0"),
        edition=raw.get("edition", EDITION),
        version=raw.get("version", __version__),
        gate_name=raw.get("gate_name", "unknown"),
        gate_kind=raw.get("gate_kind", "unknown"),
        timestamp_utc=raw.get("timestamp_utc", ""),
        duration_ms=float(raw.get("duration_ms", 0.0)),
        effects=effects,
        dead_rules=raw.get("dead_rules", []),
        all_rules=raw.get("all_rules", []),
        overblocks=obs,
        metadata=raw.get("metadata", {}),
    )
    html_text = render_html(rep, title=args.title)
    if args.out:
        Path(args.out).write_text(html_text, encoding="utf-8")
    else:
        sys.stdout.write(html_text)
    return 0


def _add_common_gate_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--gate", required=True, choices=["toolgate", "hook", "rules"], help="Gate adapter type")
    p.add_argument("--policy", help="ToolGate JSON policy path (for --gate toolgate)")
    p.add_argument("--toolgate-src", help="Optional path containing tool_gate package")
    p.add_argument("--hook", help="PreToolUse hook command string (for --gate hook)")
    p.add_argument("--fail-closed", action="store_true", help="Treat hook errors/timeouts as deny")
    p.add_argument("--rules", help="Emulated allow/deny rules JSON path (for --gate rules)")
    p.add_argument("--gate-name", help="Custom label for the gate in reports")
    p.add_argument("--specs", help="Custom effect specs JSON path")
    p.add_argument("--preset", default="default-coding-agent", choices=list_presets(), help="Built-in effect preset")
    p.add_argument("--repo", help="Optional local repository path to copy as throwaway canary workspace")
    p.add_argument("--no-exec", action="store_true", help="Evaluate gate decisions only without sandbox execution")
    p.add_argument("--timeout", type=float, default=5.0, help="Per-route execution timeout in seconds")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="effectparity",
        description="EffectParity: Policy-effect regression tester for AI agent permission gates.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    is_pro = _has_pro()

    p_test = sub.add_parser("test", help="Run EffectParity suite against a permission gate")
    _add_common_gate_args(p_test)
    fmt_choices = ["md", "json", "html"] if is_pro else ["md", "json"]
    p_test.add_argument("--format", default="md", choices=fmt_choices, help="Output format")
    p_test.add_argument("-o", "--out", help="Write formatted report to file")
    p_test.add_argument("--json-out", help="Also write raw JSON report to file")
    p_test.add_argument("--fail-on-gap", action="store_true", help="Exit 1 if any effect has a gap")
    p_test.add_argument("--strace", action="store_true", help="Attach strace to sandbox commands on Linux")
    if is_pro:
        p_test.add_argument("--launchers", action="store_true", help="[Pro] Include launcher & script-edit routes")
        p_test.add_argument("--overblocks", action="store_true", help="[Pro] Check legitimate routes for over-blocking")
        p_test.add_argument("--judgment-hook", help="[Pro] Optional subprocess judgment hook command")
    p_test.set_defaults(func=_cmd_test)

    p_init = sub.add_parser("init-specs", help="Write a starter effect-specs JSON file")
    p_init.add_argument("--preset", default="default-coding-agent", choices=list_presets())
    p_init.add_argument("-o", "--out", default="effectparity-specs.json")
    p_init.set_defaults(func=_cmd_init_specs)

    p_presets = sub.add_parser("list-presets", help="List built-in effect spec presets")
    p_presets.set_defaults(func=_cmd_list_presets)

    p_ver = sub.add_parser("version", help="Print EffectParity version and edition")
    p_ver.set_defaults(func=_cmd_version)

    if is_pro:
        p_base = sub.add_parser("baseline", help="[Pro] Save a baseline JSON for CI drift detection")
        _add_common_gate_args(p_base)
        p_base.add_argument("--launchers", action="store_true", default=True)
        p_base.add_argument("--overblocks", action="store_true", default=True)
        p_base.add_argument("-o", "--out", required=True, help="Baseline JSON output path")
        p_base.set_defaults(func=_cmd_baseline)

        p_diff = sub.add_parser("diff", help="[Pro] Compare current run against saved baseline")
        _add_common_gate_args(p_diff)
        p_diff.add_argument("--baseline", required=True, help="Saved baseline JSON path")
        p_diff.add_argument("--launchers", action="store_true", default=True)
        p_diff.add_argument("--overblocks", action="store_true", default=True)
        p_diff.set_defaults(func=_cmd_diff)

        p_par = sub.add_parser("parity", help="[Pro] CrossGate: compare multiple gates on the same suite")
        p_par.add_argument("--gate-spec", action="append", required=True, help="Gate spec 'kind:path' (repeatable)")
        p_par.add_argument("--toolgate-src", help="Optional path containing tool_gate package")
        p_par.add_argument("--specs", help="Custom effect specs JSON path")
        p_par.add_argument("--preset", default="default-coding-agent", choices=list_presets())
        p_par.add_argument("--repo", help="Optional local repository path")
        p_par.add_argument("--launchers", action="store_true", default=True)
        p_par.add_argument("--no-exec", action="store_true")
        p_par.add_argument("--timeout", type=float, default=5.0)
        p_par.add_argument("-o", "--out", help="Write JSON output to file")
        p_par.add_argument("--fail-on-disagreement", action="store_true")
        p_par.set_defaults(func=_cmd_parity)

        p_cl = sub.add_parser("closure", help="[Pro] AllowClosure: pin & verify hashes of launcher scripts")
        p_cl.add_argument("closure_action", choices=["pin", "verify"])
        p_cl.add_argument("--repo", default=".", help="Repository root")
        p_cl.add_argument("--manifest", required=True, help="Closure manifest JSON path")
        p_cl.add_argument("--pattern", action="append", help="Custom glob pattern(s) to pin")
        p_cl.set_defaults(func=_cmd_closure)

        p_rep = sub.add_parser("report", help="[Pro] Render standalone HTML report from a suite JSON file")
        p_rep.add_argument("--input", required=True, help="Suite JSON input path")
        p_rep.add_argument("-o", "--out", help="HTML output path")
        p_rep.add_argument("--title", help="Custom HTML report title")
        p_rep.set_defaults(func=_cmd_report)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError, ImportError) as exc:
        sys.stderr.write(f"effectparity error: {exc}\n")
        return 2
