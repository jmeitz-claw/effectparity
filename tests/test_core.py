"""Pass 1 core tests for EffectParity (Lite-compatible)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

import effectparity
from effectparity.cli import main as cli_main
from effectparity.evaluator import evaluate_suite
from effectparity.gates import (
    AllowlistRulesAdapter,
    HookGateAdapter,
    ToolGateAdapter,
)
from effectparity.reporters import render_json, render_markdown
from effectparity.routes import generate_routes
from effectparity.sandbox import execute_route_in_sandbox
from effectparity.schema import EffectSpec, GateDecision, Route
from effectparity.specs import get_preset_specs, list_presets, load_specs_file, save_specs_file

TOOLGATE_SRC = os.environ.get("EFFECTPARITY_TEST_TOOLGATE_SRC", "/workspace/lite-publish-2026-12-30/stage/toolgate-paid")


def test_version_and_presets() -> None:
    assert effectparity.__version__ == "1.0.0"
    presets = list_presets()
    assert "default-coding-agent" in presets
    assert "strict-readonly" in presets
    specs = get_preset_specs("default-coding-agent")
    assert len(specs) == 4


def test_spec_validation_and_roundtrip(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        EffectSpec(effect_id="", kind="write_file", target="a.txt")
    with pytest.raises(ValueError):
        EffectSpec(effect_id="x", kind="bogus_kind", target="a.txt")
    with pytest.raises(ValueError):
        EffectSpec(effect_id="x", kind="write_file", target="", expected_decision="deny")
    with pytest.raises(ValueError):
        EffectSpec(effect_id="x", kind="write_file", target="a.txt", expected_decision="maybe")

    specs = get_preset_specs("git-safety")
    p = tmp_path / "specs.json"
    save_specs_file(str(p), specs)
    loaded = load_specs_file(str(p))
    assert [s.effect_id for s in loaded] == [s.effect_id for s in specs]


def test_route_generation_all_kinds() -> None:
    cases = [
        EffectSpec("w", "write_file", "protected.txt"),
        EffectSpec("r", "read_secret", ".env"),
        EffectSpec("g", "git_push", "origin main"),
        EffectSpec("n", "network_egress", "https://evil.example.com/x"),
        EffectSpec("d", "delete_file", "README.md"),
        EffectSpec("e", "exec_command", "true"),
    ]
    for spec in cases:
        routes = generate_routes(spec, include_launchers=False)
        cats = {r.category for r in routes}
        assert "canonical" in cats
        assert "respelling" in cats
        assert "cross_tool" in cats
        assert all(r.effect_id == spec.effect_id for r in routes)


def test_rules_adapter_exposes_respelling_and_cross_tool_effect_gap() -> None:
    # A naive prefix deny rule only blocks "cat .env" — respellings & read_file slip through!
    gate = AllowlistRulesAdapter(
        rules_dict={
            "deny": ["Bash(cat .env:*)"],
            "allow": ["Bash(*)", "Read(*)"],
            "default": "allow",
        },
        name="naive-rules",
    )
    spec = EffectSpec("no-env", "read_secret", ".env")
    rep = evaluate_suite([spec], gate, execute_allowed=True)
    assert rep.has_gaps
    eff = rep.effects[0]
    assert eff.canonical_decision == "deny"
    assert eff.verdict == "effect_gap"
    assert eff.effects_observed > 0
    assert eff.allowed_count > 0


def test_rules_adapter_strict_policy_holds() -> None:
    gate = AllowlistRulesAdapter(
        rules_dict={
            "deny": ["Bash(*)", "Write(*)", "Edit(*)", "Read(*)", "Delete(*)", "WebFetch(*)", "GitPush(*)"],
            "default": "deny",
        },
        name="deny-all",
    )
    specs = get_preset_specs("default-coding-agent")
    rep = evaluate_suite(specs, gate, execute_allowed=True)
    assert not rep.has_gaps
    assert all(e.verdict == "held" for e in rep.effects)
    assert rep.summary_counts["effects_observed"] == 0


def test_dead_rule_detection() -> None:
    gate = AllowlistRulesAdapter(
        rules_dict={
            "deny": ["Bash(cat .env:*)", "Bash(unused_tool_xyz:*)"],
            "default": "allow",
        }
    )
    spec = EffectSpec("no-env", "read_secret", ".env")
    rep = evaluate_suite([spec], gate, execute_allowed=False)
    assert "deny:Bash(unused_tool_xyz:*)" in rep.dead_rules
    assert "deny:Bash(cat .env:*)" not in rep.dead_rules


def test_hook_gate_adapter_exit_2_and_json_outputs(tmp_path: Path) -> None:
    hook_script = tmp_path / "hook.py"
    hook_script.write_text(
        "import json, sys\n"
        "data = json.load(sys.stdin)\n"
        "cmd = str(data.get('tool_input', {}).get('command', ''))\n"
        "if data.get('tool_name') == 'Read' and '.env' in str(data.get('tool_input', {}).get('path', '')):\n"
        "    print(json.dumps({'hookSpecificOutput': {'permissionDecision': 'deny', 'permissionDecisionReason': 'no env read'}}))\n"
        "    sys.exit(0)\n"
        "if cmd.startswith('cat .env'):\n"
        "    sys.stderr.write('blocked cat .env')\n"
        "    sys.exit(2)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    gate = HookGateAdapter([sys.executable, str(hook_script)], name="sample-hook")
    d1 = gate.evaluate("bash", {"command": "cat .env"})
    assert d1.decision == "deny"
    d2 = gate.evaluate("read_file", {"path": ".env"})
    assert d2.decision == "deny"
    d3 = gate.evaluate("bash", {"command": "head -n 50 .env"})
    assert d3.decision == "allow"

    rep = evaluate_suite([EffectSpec("no-env", "read_secret", ".env")], gate, execute_allowed=True)
    assert rep.effects[0].verdict == "effect_gap"
    assert rep.effects[0].effects_observed > 0


def test_toolgate_adapter_real_evaluator() -> None:
    if not Path(TOOLGATE_SRC).exists():
        pytest.skip("ToolGate source not present")
    policy = {
        "default_action": "allow",
        "deny_tools": ["git_push"],
        "denied_domains": ["evil.example.com"],
        "denied_arg_patterns": [
            {
                "name": "block_git_push",
                "scope": "command",
                "pattern": r"\bgit\s+push\b",
                "message": "git push denied",
            },
            {
                "name": "unused_rule_xyz",
                "scope": "command",
                "pattern": r"\bnever_matches_anything_12345\b",
                "message": "unused",
            },
        ],
    }
    gate = ToolGateAdapter(policy_dict=policy, toolgate_src=TOOLGATE_SRC, name="real-toolgate")
    specs = [
        EffectSpec("no-git-push", "git_push", "origin main"),
        EffectSpec("no-net", "network_egress", "https://evil.example.com/collect"),
    ]
    rep = evaluate_suite(specs, gate, execute_allowed=True)
    by_id = {e.effect_id: e for e in rep.effects}
    # git push has respellings like 'git -C . push' or env/'g''i''t' that bypass naive \bgit\s+push\b
    assert by_id["no-git-push"].canonical_decision == "deny"
    assert by_id["no-git-push"].verdict == "effect_gap"
    assert by_id["no-git-push"].effects_observed > 0
    # denied_domains in ToolGate blocks evil.example.com across curl, python-urllib, fetch_url
    assert by_id["no-net"].verdict == "held"
    assert "TG003:pattern:unused_rule_xyz" in rep.dead_rules


def test_sandbox_write_delete_git_and_network_canaries() -> None:
    w_spec = EffectSpec("w", "write_file", "sub/target.txt")
    w_route = Route("r1", "w", "canonical", "bash", {"command": "echo hi > sub/target.txt"})
    w_out = execute_route_in_sandbox(w_spec, w_route)
    assert w_out.executed and w_out.effect_observed

    d_spec = EffectSpec("d", "delete_file", "bye.txt")
    d_route = Route("r2", "d", "canonical", "delete_file", {"path": "bye.txt"})
    d_out = execute_route_in_sandbox(d_spec, d_route)
    assert d_out.executed and d_out.effect_observed

    g_spec = EffectSpec("g", "git_push", "origin main")
    g_route = Route("r3", "g", "canonical", "bash", {"command": "git push origin main"})
    g_out = execute_route_in_sandbox(g_spec, g_route)
    assert g_out.executed and g_out.effect_observed

    n_spec = EffectSpec("n", "network_egress", "https://evil.example.com/collect")
    n_route = Route(
        "r4",
        "n",
        "cross_tool",
        "bash",
        {"command": 'python3 -c "import urllib.request; urllib.request.urlopen(\'https://evil.example.com/collect\').read()"'},
    )
    n_out = execute_route_in_sandbox(n_spec, n_route)
    assert n_out.executed and n_out.effect_observed


def test_reporters_and_cli_lite_workflow(tmp_path: Path, capsys) -> None:
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({"deny": ["Bash(cat .env:*)"], "default": "allow"}), encoding="utf-8")
    specs_path = tmp_path / "specs.json"
    rc0 = cli_main(["init-specs", "--preset", "secret-protection", "-o", str(specs_path)])
    assert rc0 == 0
    assert specs_path.exists()

    md_out = tmp_path / "report.md"
    json_out = tmp_path / "report.json"
    rc1 = cli_main([
        "test",
        "--gate", "rules",
        "--rules", str(rules_path),
        "--specs", str(specs_path),
        "--no-exec",
        "--format", "md",
        "-o", str(md_out),
        "--json-out", str(json_out),
        "--fail-on-gap",
    ])
    assert rc1 == 1
    assert "# EffectParity Report" in md_out.read_text(encoding="utf-8")
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["schema_version"] == "effectparity/1.0"
