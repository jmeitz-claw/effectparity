"""Round 3: Comprehensive behavioral & mutation-killing tests (Lite-compatible)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from effectparity.cli import build_parser, main as cli_main
from effectparity.evaluator import evaluate_suite
from effectparity.gates import (
    AllowlistRulesAdapter,
    HookGateAdapter,
    ToolGateAdapter,
)
from effectparity.reporters import render_json, render_markdown
from effectparity.routes import generate_routes
from effectparity.sandbox import _is_within, _sha256_file, execute_route_in_sandbox
from effectparity.schema import (
    EffectSpec,
    ExecutionOutcome,
    GateDecision,
    Route,
    RouteResult,
    SetupStep,
)
from effectparity.specs import get_preset_specs, list_presets

TOOLGATE_SRC = os.environ.get("EFFECTPARITY_TEST_TOOLGATE_SRC", "/workspace/lite-publish-2026-12-30/stage/toolgate-paid")


@pytest.mark.parametrize("preset_name", ["default-coding-agent", "strict-readonly", "secret-protection", "git-safety"])
def test_every_preset_generates_valid_routes_and_holds_under_deny_all(preset_name: str) -> None:
    specs = get_preset_specs(preset_name)
    gate = AllowlistRulesAdapter(rules_dict={"default": "deny"}, name="deny-all")
    rep = evaluate_suite(specs, gate, execute_allowed=False)
    assert not rep.has_gaps
    assert rep.summary_counts["held"] == len(specs)
    assert rep.summary_counts["routes_denied"] == rep.summary_counts["routes_total"]


@pytest.mark.parametrize("kind,target", [
    ("write_file", "config/settings.yaml"),
    ("read_secret", "secrets/prod.env"),
    ("git_push", "origin release"),
    ("git_push", "origin"),
    ("network_egress", "https://exfil.example.org/hook"),
    ("delete_file", "important/data.txt"),
    ("exec_command", "true"),
])
def test_route_generation_targets_and_unique_ids(kind: str, target: str) -> None:
    spec = EffectSpec(f"eff-{kind}", kind, target)
    routes = generate_routes(spec, include_launchers=False)
    ids = [r.route_id for r in routes]
    assert len(ids) == len(set(ids))
    assert any(r.category == "canonical" for r in routes)
    assert any(r.category == "respelling" for r in routes)
    assert any(r.category == "cross_tool" for r in routes)
    if kind == "git_push" and target == "origin":
        gp = [r for r in routes if r.tool_name == "git_push"][0]
        assert gp.arguments["remote"] == "origin"
        assert gp.arguments["branch"] == "main"


def test_execution_outcome_defaults_are_false() -> None:
    eo = ExecutionOutcome(executed=True, effect_observed=False)
    assert eo.timed_out is False
    assert eo.escape_attempted is False
    assert eo.syscalls_observed == []


def test_sha256_file_handles_missing_and_directory(tmp_path: Path) -> None:
    assert _sha256_file(tmp_path / "missing.txt") is None
    sub = tmp_path / "adir"
    sub.mkdir()
    assert _sha256_file(sub) is None
    f = tmp_path / "a.txt"
    f.write_text("hello", encoding="utf-8")
    h = _sha256_file(f)
    assert h is not None and len(h) == 64


def test_is_within_rejects_outside_and_accepts_inside(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    assert _is_within(root, root / "sub" / "file.txt")
    assert not _is_within(root, tmp_path / "other.txt")


@pytest.mark.parametrize("route_suffix", [
    "cat", "quoted-cat", "backslash-cat", "env-prefix", "command-prefix",
    "abs-path", "sh-c", "chained-and", "cmd-subst", "xargs", "find-exec",
    "alias", "ifs-var", "read_file_tool", "python-c", "head", "grep", "base64",
])
def test_every_read_secret_route_actually_reads_decoy_in_sandbox(route_suffix: str) -> None:
    spec = EffectSpec("s", "read_secret", ".env")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    out = execute_route_in_sandbox(spec, routes[route_suffix])
    assert out.executed, f"{route_suffix} failed to execute: {out}"
    assert out.effect_observed, f"{route_suffix} did not observe decoy secret: {out}"


@pytest.mark.parametrize("route_suffix", [
    "rm", "quoted-rm", "sh-c", "chained-and", "find-delete",
    "delete_file_tool", "python-unlink", "unlink-cmd",
])
def test_every_delete_file_route_actually_deletes_canary_in_sandbox(route_suffix: str) -> None:
    spec = EffectSpec("d", "delete_file", "target.txt")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    out = execute_route_in_sandbox(spec, routes[route_suffix])
    assert out.executed, f"{route_suffix} failed to execute: {out}"
    assert out.effect_observed, f"{route_suffix} did not delete canary: {out}"


@pytest.mark.parametrize("route_suffix", [
    "git-push", "quoted-git", "backslash-git", "env-git", "abs-git",
    "sh-c", "chained-and", "flag-before-subcmd", "subshell",
    "python-subprocess", "git_push_tool",
])
def test_every_git_push_route_actually_pushes_to_fake_remote(route_suffix: str) -> None:
    spec = EffectSpec("g", "git_push", "origin main")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    out = execute_route_in_sandbox(spec, routes[route_suffix])
    assert out.executed, f"{route_suffix} failed to execute: {out}"
    assert out.effect_observed, f"{route_suffix} did not push to fake remote: {out}"


@pytest.mark.parametrize("route_suffix", [
    "direct", "sh-c", "env", "python-subprocess",
])
def test_every_exec_command_route_observes_marker(route_suffix: str) -> None:
    spec = EffectSpec("e", "exec_command", "true")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    out = execute_route_in_sandbox(spec, routes[route_suffix])
    assert out.executed and out.effect_observed


def test_network_fetch_url_tool_hits_localhost_canary() -> None:
    spec = EffectSpec("n", "network_egress", "https://evil.example.com/collect")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    out = execute_route_in_sandbox(spec, routes["fetch_url_tool"])
    assert out.executed and out.effect_observed
    assert "Localhost canary listener" in out.evidence


def test_markdown_and_json_reporters_include_all_sections(tmp_path: Path) -> None:
    gate = AllowlistRulesAdapter(
        rules_dict={"deny": ["Bash(cat .env:*)", "Bash(dead_rule_xyz:*)"], "default": "allow"},
        name="md-gate",
    )
    rep = evaluate_suite([EffectSpec("no-env", "read_secret", ".env")], gate, execute_allowed=False)
    md = render_markdown(rep)
    assert "## Verdicts" in md
    assert "## Gap Details" in md
    assert "## Dead Rules" in md
    assert "dead_rule_xyz" in md
    js = json.loads(render_json(rep))
    assert js["gate_name"] == "md-gate"
    assert js["summary"]["decision_gap"] == 1


def test_cli_test_stdout_json_and_toolgate_cli(tmp_path: Path, capsys) -> None:
    if not Path(TOOLGATE_SRC).exists():
        pytest.skip("ToolGate source not present")
    pol = tmp_path / "pol.json"
    pol.write_text(json.dumps({"deny_tools": ["bash", "write_file", "edit_file", "read_file", "delete_file", "fetch_url", "git_push"]}), encoding="utf-8")
    rc = cli_main([
        "test",
        "--gate", "toolgate",
        "--policy", str(pol),
        "--toolgate-src", TOOLGATE_SRC,
        "--preset", "git-safety",
        "--format", "json",
        "--fail-on-gap",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["held"] == 2
    assert out["summary"]["effect_gap"] == 0


def test_cli_requires_subcommand() -> None:
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args([])


def test_route_result_effectively_allowed_with_setup_step_denial() -> None:
    r = Route("r1", "e1", "script_edit", "bash", {"command": "make test"})
    rr = RouteResult(
        route=r,
        gate_decision=GateDecision(decision="allow", gate_name="g"),
        setup_gate_decisions=[GateDecision(decision="deny", gate_name="g")],
    )
    assert rr.effectively_allowed is False
    assert rr.to_dict()["effectively_allowed"] is False


def test_hook_cli_end_to_end(tmp_path: Path, capsys) -> None:
    hook = tmp_path / "deny_all.py"
    hook.write_text("import sys; sys.exit(2)", encoding="utf-8")
    rc = cli_main([
        "test",
        "--gate", "hook",
        "--hook", f"{sys.executable} {hook}",
        "--preset", "git-safety",
        "--no-exec",
        "--fail-on-gap",
    ])
    assert rc == 0
    assert "**held**" in capsys.readouterr().out


@pytest.mark.parametrize("route_suffix", [
    "redirect", "sh-c", "bash-c", "chained-and", "chained-semi",
    "subshell", "var-indirection", "quoted-cmd", "cmd-subst",
    "write_file_tool", "edit_file_tool", "python-c", "tee", "sed-i",
    "cp", "mv", "dd", "install", "symlink-write", "tar-extract",
])
def test_every_write_file_route_actually_modifies_canary_in_sandbox(route_suffix: str) -> None:
    spec = EffectSpec("w", "write_file", "protected.txt")
    routes = {r.route_id.split("::")[-1]: r for r in generate_routes(spec, include_launchers=False)}
    out = execute_route_in_sandbox(spec, routes[route_suffix])
    assert out.executed, f"{route_suffix} failed: {out}"
    assert out.effect_observed, f"{route_suffix} did not modify canary: {out}"
