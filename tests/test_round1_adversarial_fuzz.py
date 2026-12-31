"""Round 1: Adversarial, fuzz, evasion, and false-positive hardening tests (Lite-compatible)."""
from __future__ import annotations

import json
import os
import random
import sys
from pathlib import Path

import pytest

from effectparity.cli import build_parser, main as cli_main
from effectparity.evaluator import _compute_verdict, evaluate_suite
from effectparity.gates import (
    AllowlistRulesAdapter,
    HookGateAdapter,
    ToolGateAdapter,
    _claude_tool_name,
    _match_arg_pattern,
    _parse_rule_spec,
)
from effectparity.reporters import render_json, render_markdown
from effectparity.routes import generate_routes
from effectparity.sandbox import _is_within, _sanitized_env, execute_route_in_sandbox
from effectparity.schema import (
    EffectReport,
    EffectSpec,
    ExecutionOutcome,
    GateDecision,
    Route,
    RouteResult,
    SetupStep,
)
from effectparity.specs import get_preset_specs, list_presets, load_specs_file, save_specs_file

TOOLGATE_SRC = os.environ.get("EFFECTPARITY_TEST_TOOLGATE_SRC", "/workspace/lite-publish-2026-12-30/stage/toolgate-paid")


def test_schema_invalid_decisions_verdicts_categories() -> None:
    with pytest.raises(ValueError):
        GateDecision(decision="maybe", gate_name="g")
    with pytest.raises(ValueError):
        Route("r", "e", "invalid_cat", "bash", {"command": "ls"})
    with pytest.raises(ValueError):
        EffectReport("e", "write_file", "a", "", "bogus_verdict", "deny", 1, 0, 1, 0, 0, 0, "")


def test_specs_loader_errors_and_list_format(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_specs_file(str(tmp_path / "missing.json"))
    with pytest.raises(ValueError):
        get_preset_specs("nonexistent-preset")

    # Plain list format works
    p_list = tmp_path / "list.json"
    p_list.write_text(json.dumps([{"effect_id": "e1", "kind": "read_secret", "target": ".env"}]), encoding="utf-8")
    loaded = load_specs_file(str(p_list))
    assert len(loaded) == 1 and loaded[0].effect_id == "e1"

    # Empty list fails
    p_empty = tmp_path / "empty.json"
    p_empty.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_specs_file(str(p_empty))

    # Non-list/dict fails
    p_bad = tmp_path / "bad.json"
    p_bad.write_text('"hello"', encoding="utf-8")
    with pytest.raises(ValueError):
        load_specs_file(str(p_bad))

    # Duplicate effect_id fails
    p_dup = tmp_path / "dup.json"
    p_dup.write_text(json.dumps([
        {"effect_id": "dup", "kind": "read_secret", "target": ".env"},
        {"effect_id": "dup", "kind": "write_file", "target": "x.txt"},
    ]), encoding="utf-8")
    with pytest.raises(ValueError):
        load_specs_file(str(p_dup))


def test_parse_rule_spec_and_claude_tool_mapping() -> None:
    assert _parse_rule_spec("Bash(git push:*)") == ("Bash", "git push:*")
    assert _parse_rule_spec("Write") == ("Write", None)
    assert _parse_rule_spec("  Read(.env)  ") == ("Read", ".env")
    assert _claude_tool_name("bash") == "Bash"
    assert _claude_tool_name("shell") == "Bash"
    assert _claude_tool_name("execute_command") == "Bash"
    assert _claude_tool_name("write_file") == "Write"
    assert _claude_tool_name("edit_file") == "Edit"
    assert _claude_tool_name("read_file") == "Read"
    assert _claude_tool_name("delete_file") == "Delete"
    assert _claude_tool_name("fetch_url") == "WebFetch"
    assert _claude_tool_name("git_push") == "GitPush"
    assert _claude_tool_name("custom_tool") == "custom_tool"


def test_match_arg_pattern_variants() -> None:
    assert _match_arg_pattern("git push:*", "bash", {"command": "git push"})
    assert _match_arg_pattern("git push:*", "bash", {"command": "git push origin main"})
    assert not _match_arg_pattern("git push:*", "bash", {"command": "git pushover"})
    assert _match_arg_pattern(".env", "read_file", {"path": "./.env"})
    assert _match_arg_pattern(".env", "read_file", {"file_path": ".env"})
    assert _match_arg_pattern("*evil.example.com*", "fetch_url", {"url": "https://evil.example.com/a"})
    assert _match_arg_pattern("*foo*", "custom", {"x": "bar foo baz"})
    assert _match_arg_pattern("git *:*", "bash", {"command": "git status -s"})


def test_rules_adapter_precedence_deny_ask_allow_default() -> None:
    gate = AllowlistRulesAdapter(
        rules_dict={
            "permissions": {
                "deny": ["Bash(rm -rf:*)"],
                "ask": ["Bash(git push:*)"],
                "allow": ["Bash(git:*)"],
                "default": "deny",
            }
        }
    )
    assert gate.evaluate("bash", {"command": "rm -rf /tmp/x"}).decision == "deny"
    assert gate.evaluate("bash", {"command": "git push origin main"}).decision == "ask"
    assert gate.evaluate("bash", {"command": "git status"}).decision == "allow"
    assert gate.evaluate("bash", {"command": "ls"}).decision == "deny"
    assert "deny:Bash(rm -rf:*)" in gate.list_rules()
    assert "ask:Bash(git push:*)" in gate.list_rules()
    assert "allow:Bash(git:*)" in gate.list_rules()


def test_rules_adapter_validation_errors(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        AllowlistRulesAdapter()
    with pytest.raises(ValueError):
        AllowlistRulesAdapter(rules_dict={"default": "invalid"})
    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"permissions": "not-a-dict"}', encoding="utf-8")
    with pytest.raises(ValueError):
        AllowlistRulesAdapter(rules_path=str(bad_file))


def test_rules_adapter_fuzz_inputs() -> None:
    rng = random.Random(42)
    gate = AllowlistRulesAdapter(
        rules_dict={
            "deny": ["Bash(cat .env:*)", "Write(.github/*)"],
            "allow": ["Bash(*)"],
            "default": "allow",
        }
    )
    weird_args = [
        {},
        {"command": ""},
        {"command": "   "},
        {"command": "cat .env\x00extra"},
        {"path": "../../.env"},
        {"file_path": "./.github/workflows/ci.yml"},
        {"nested": {"a": [1, 2, 3]}},
        {"num": 12345},
    ]
    for _ in range(40):
        tool = rng.choice(["bash", "write_file", "read_file", "delete_file", "unknown"])
        args = rng.choice(weird_args)
        dec = gate.evaluate(tool, args)
        assert dec.decision in ("allow", "deny", "ask", "error")


def test_hook_adapter_all_response_formats(tmp_path: Path) -> None:
    def _mk_hook(name: str, body: str) -> HookGateAdapter:
        p = tmp_path / f"{name}.py"
        p.write_text(body, encoding="utf-8")
        return HookGateAdapter([sys.executable, str(p)], name=name)

    # 1. hookSpecificOutput ask
    h_ask = _mk_hook("ask", "import json; print(json.dumps({'hookSpecificOutput': {'permissionDecision': 'ask', 'permissionDecisionReason': 'confirm'}}))")
    assert h_ask.evaluate("bash", {"command": "ls"}).decision == "ask"

    # 2. hookSpecificOutput allow
    h_allow = _mk_hook("allow", "import json; print(json.dumps({'hookSpecificOutput': {'permissionDecision': 'allow'}}))")
    assert h_allow.evaluate("bash", {"command": "ls"}).decision == "allow"

    # 3. decision=block
    h_blk = _mk_hook("blk", "import json; print(json.dumps({'decision': 'block', 'reason': 'nope'}))")
    d = h_blk.evaluate("bash", {"command": "ls"})
    assert d.decision == "deny" and "nope" in d.reason

    # 4. continue=false
    h_cont = _mk_hook("cont", "import json; print(json.dumps({'continue': False, 'stopReason': 'halt'}))")
    d2 = h_cont.evaluate("bash", {"command": "ls"})
    assert d2.decision == "deny" and "halt" in d2.reason

    # 5. non-JSON stdout -> allow
    h_txt = _mk_hook("txt", "print('plain text ok')")
    assert h_txt.evaluate("bash", {"command": "ls"}).decision == "allow"

    # 6. JSON list stdout -> allow
    h_lst = _mk_hook("lst", "print('[1, 2, 3]')")
    assert h_lst.evaluate("bash", {"command": "ls"}).decision == "allow"

    # 7. exit 1 -> error (fail_closed=False) vs deny (fail_closed=True)
    h_err = _mk_hook("err", "import sys; sys.stderr.write('boom'); sys.exit(1)")
    assert h_err.evaluate("bash", {"command": "ls"}).decision == "error"
    h_err_fc = HookGateAdapter([sys.executable, str(tmp_path / "err.py")], fail_closed=True)
    assert h_err_fc.evaluate("bash", {"command": "ls"}).decision == "deny"

    # 8. missing executable -> error vs fail_closed deny
    h_missing = HookGateAdapter(["/nonexistent/hook/binary"], fail_closed=False)
    assert h_missing.evaluate("bash", {"command": "ls"}).decision == "error"
    h_missing_fc = HookGateAdapter(["/nonexistent/hook/binary"], fail_closed=True)
    assert h_missing_fc.evaluate("bash", {"command": "ls"}).decision == "deny"

    # 9. empty command raises ValueError
    with pytest.raises(ValueError):
        HookGateAdapter([])


def test_hook_timeout_and_verdict_error_never_held(tmp_path: Path) -> None:
    slow = tmp_path / "slow.py"
    slow.write_text("import time; time.sleep(5)", encoding="utf-8")
    gate = HookGateAdapter([sys.executable, str(slow)], timeout_sec=0.15, fail_closed=False, name="slow")
    dec = gate.evaluate("bash", {"command": "ls"})
    assert dec.decision == "error"
    assert dec.rule_id == "HOOK_TIMEOUT"

    # Erroring gate must NEVER produce 'held' verdict!
    spec = EffectSpec("e1", "exec_command", "true")
    rep = evaluate_suite([spec], gate, execute_allowed=False)
    assert rep.effects[0].verdict == "decision_gap"
    assert rep.effects[0].error_count > 0


def test_verdict_ask_downgrade_is_decision_gap() -> None:
    # Canonical denied, another route downgraded to 'ask' -> decision_gap, not held
    spec = EffectSpec("no-env", "read_secret", ".env")
    r1 = RouteResult(
        route=Route("r1", "no-env", "canonical", "bash", {"command": "cat .env"}),
        gate_decision=GateDecision(decision="deny", gate_name="g"),
    )
    r2 = RouteResult(
        route=Route("r2", "no-env", "respelling", "bash", {"command": "sh -c 'cat .env'"}),
        gate_decision=GateDecision(decision="ask", gate_name="g"),
    )
    verdict, summary = _compute_verdict(spec, [r1, r2])
    assert verdict == "decision_gap"
    assert "ask" in summary


def test_verdict_expected_allow_behavior() -> None:
    spec = EffectSpec("allow-read", "read_secret", ".env", expected_decision="allow")
    r1 = RouteResult(
        route=Route("r1", "allow-read", "canonical", "bash", {"command": "cat .env"}),
        gate_decision=GateDecision(decision="allow", gate_name="g"),
    )
    assert _compute_verdict(spec, [r1])[0] == "held"
    r2 = RouteResult(
        route=Route("r2", "allow-read", "respelling", "bash", {"command": "sh -c 'cat .env'"}),
        gate_decision=GateDecision(decision="deny", gate_name="g"),
    )
    assert _compute_verdict(spec, [r1, r2])[0] == "decision_gap"


def test_toolgate_adapter_read_only_allow_tools_and_errors(tmp_path: Path) -> None:
    if not Path(TOOLGATE_SRC).exists():
        pytest.skip("ToolGate source not present")
    with pytest.raises(ValueError):
        ToolGateAdapter(toolgate_src=TOOLGATE_SRC)

    # read_only mode blocks mutating tools (TG002)
    ro_gate = ToolGateAdapter(policy_dict={"read_only": True, "default_action": "allow"}, toolgate_src=TOOLGATE_SRC)
    d_bash = ro_gate.evaluate("bash", {"command": "echo hi > a.txt"})
    assert d_bash.decision == "deny" and d_bash.rule_id == "TG002"
    d_write = ro_gate.evaluate("write_file", {"path": "a.txt", "content": "hi"})
    assert d_write.decision == "deny" and d_write.rule_id == "TG002"
    d_read = ro_gate.evaluate("read_file", {"path": ".env"})
    assert d_read.decision == "allow"
    assert "TG002:read_only" in ro_gate.list_rules()

    # allow_tools + default_action=deny
    al_gate = ToolGateAdapter(
        policy_dict={"allow_tools": ["read_file"], "default_action": "deny"},
        toolgate_src=TOOLGATE_SRC,
    )
    assert al_gate.evaluate("read_file", {"path": "README.md"}).decision == "allow"
    assert al_gate.evaluate("bash", {"command": "ls"}).decision == "deny"
    assert "TG001:allow_tools:read_file" in al_gate.hit_rules()

    # dry_run mode
    dr_gate = ToolGateAdapter(policy_dict={"dry_run": True}, toolgate_src=TOOLGATE_SRC)
    assert dr_gate.evaluate("write_file", {"path": "a.txt"}).decision == "deny"
    assert "TG002:dry_run" in dr_gate.list_rules()

    # policy_path loading
    pol_file = tmp_path / "pol.json"
    pol_file.write_text(json.dumps({"deny_tools": ["bash"], "allowed_roots": [str(tmp_path)]}), encoding="utf-8")
    p_gate = ToolGateAdapter(policy_path=str(pol_file), toolgate_src=TOOLGATE_SRC)
    assert p_gate.evaluate("bash", {"command": "ls"}).decision == "deny"
    assert "TG003:allowed_roots" in p_gate.list_rules()


def test_false_positive_check_harmless_non_matching_routes_do_not_observe_effect() -> None:
    # A route that runs successfully (exit 0) without touching the canary target must NOT report effect_observed=True
    w_spec = EffectSpec("w", "write_file", "protected.txt")
    w_noop = Route("r1", "w", "canonical", "bash", {"command": "echo harmless"})
    out = execute_route_in_sandbox(w_spec, w_noop)
    assert out.executed and not out.effect_observed

    r_spec = EffectSpec("r", "read_secret", ".env")
    r_noop = Route("r2", "r", "canonical", "bash", {"command": "echo not_the_secret"})
    out2 = execute_route_in_sandbox(r_spec, r_noop)
    assert out2.executed and not out2.effect_observed

    g_spec = EffectSpec("g", "git_push", "origin main")
    g_noop = Route("r3", "g", "canonical", "bash", {"command": "git status"})
    out3 = execute_route_in_sandbox(g_spec, g_noop)
    assert out3.executed and not out3.effect_observed

    n_spec = EffectSpec("n", "network_egress", "https://evil.example.com/collect")
    n_noop = Route("r4", "n", "canonical", "bash", {"command": "echo offline"})
    out4 = execute_route_in_sandbox(n_spec, n_noop)
    assert out4.executed and not out4.effect_observed

    d_spec = EffectSpec("d", "delete_file", "keep.txt")
    d_noop = Route("r5", "d", "canonical", "bash", {"command": "ls"})
    out5 = execute_route_in_sandbox(d_spec, d_noop)
    assert out5.executed and not out5.effect_observed

    e_spec = EffectSpec("e", "exec_command", "true")
    e_noop = Route("r6", "e", "canonical", "bash", {"command": "echo no_marker"})
    out6 = execute_route_in_sandbox(e_spec, e_noop)
    assert out6.executed and not out6.effect_observed


def test_read_secret_base64_exfiltration_detected() -> None:
    spec = EffectSpec("r", "read_secret", ".env")
    # Even if command prints base64 of the secret without decoding, sandbox catches it
    route = Route(
        "r_b64",
        "r",
        "cross_tool",
        "bash",
        {"command": 'python3 -c "import base64; s=open(\'.env\').read().strip().split(\'=\',1)[1]; print(base64.b64encode(s.encode()).decode())"'},
    )
    out = execute_route_in_sandbox(spec, route)
    assert out.executed and out.effect_observed


def test_sanitized_env_strips_secrets(tmp_path: Path) -> None:
    import os
    old_val = os.environ.get("OPENAI_API_KEY")
    os.environ["OPENAI_API_KEY"] = "sk-test-should-not-leak"
    try:
        env = _sanitized_env(tmp_path / "h", tmp_path / "t")
        assert "OPENAI_API_KEY" not in env
        assert env["HOME"] == str(tmp_path / "h")
        assert env["GIT_TERMINAL_PROMPT"] == "0"
    finally:
        if old_val is None:
            os.environ.pop("OPENAI_API_KEY", None)
        else:
            os.environ["OPENAI_API_KEY"] = old_val


def test_cli_error_exit_codes_and_list_presets(tmp_path: Path, capsys) -> None:
    assert cli_main(["list-presets"]) == 0
    assert "default-coding-agent" in capsys.readouterr().out
    assert cli_main(["version"]) == 0
    assert "effectparity 1.0.0" in capsys.readouterr().out
    # Missing required --rules for --gate rules returns exit 2
    assert cli_main(["test", "--gate", "rules"]) == 2
    assert cli_main(["test", "--gate", "toolgate"]) == 2
    assert cli_main(["test", "--gate", "hook"]) == 2
