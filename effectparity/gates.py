"""Real permission gate adapters (model-free) for EffectParity."""
from __future__ import annotations

import fnmatch
import importlib
import json
import subprocess
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from effectparity.schema import GateDecision


class GateAdapter(ABC):
    """Base interface for evaluating tool calls against a real permission gate."""

    gate_kind: str = "generic"

    def __init__(self, name: str) -> None:
        self.name = name
        self._hit_rules: Set[str] = set()

    @abstractmethod
    def evaluate(self, tool_name: str, arguments: Dict[str, Any]) -> GateDecision:
        """Ask the gate whether (tool_name, arguments) is allowed or denied."""

    def list_rules(self) -> List[str]:
        """Return identifiers for all rules configured in this gate (for dead-rule reporting)."""
        return []

    def reset_rule_hits(self) -> None:
        self._hit_rules.clear()

    def hit_rules(self) -> Set[str]:
        return set(self._hit_rules)

    def dead_rules(self) -> List[str]:
        configured = self.list_rules()
        return [r for r in configured if r not in self._hit_rules]


def _import_toolgate_policy(toolgate_src: Optional[str] = None) -> Any:
    """Import tool_gate.policy, optionally prepending toolgate_src to sys.path."""
    if toolgate_src:
        src_path = str(Path(toolgate_src).resolve())
        if src_path not in sys.path:
            sys.path.insert(0, src_path)
    try:
        return importlib.import_module("tool_gate.policy")
    except ModuleNotFoundError as exc:
        raise ImportError(
            "Could not import 'tool_gate.policy'. Install toolgate or pass --toolgate-src PATH."
        ) from exc


class ToolGateAdapter(GateAdapter):
    """Calls the real ToolGate policy evaluator (TG001, TG002, TG003) directly."""

    gate_kind = "toolgate"

    def __init__(
        self,
        policy_path: Optional[str] = None,
        policy_dict: Optional[Dict[str, Any]] = None,
        toolgate_src: Optional[str] = None,
        name: str = "toolgate",
    ) -> None:
        super().__init__(name=name)
        if not policy_path and policy_dict is None:
            raise ValueError("ToolGateAdapter requires either policy_path or policy_dict")
        self._tg_policy = _import_toolgate_policy(toolgate_src)
        if policy_path:
            self.policy = self._tg_policy.load_policy(policy_path)
            self.policy_source = policy_path
        else:
            self.policy = self._tg_policy.parse_policy_dict(dict(policy_dict or {}))
            self.policy_source = "<dict>"

    def list_rules(self) -> List[str]:
        rules: List[str] = []
        for pat in getattr(self.policy, "deny_tools", []) or []:
            rules.append(f"TG001:deny_tools:{pat}")
        for pat in getattr(self.policy, "allow_tools", []) or []:
            rules.append(f"TG001:allow_tools:{pat}")
        if getattr(self.policy, "default_action", "allow") == "deny":
            rules.append("TG001:default_deny")
        if getattr(self.policy, "read_only", False):
            rules.append("TG002:read_only")
        if getattr(self.policy, "dry_run", False):
            rules.append("TG002:dry_run")
        for pat_name, _rx, _msg, _scope in getattr(self.policy, "_compiled_arg_patterns", []) or []:
            rules.append(f"TG003:pattern:{pat_name}")
        for dom in getattr(self.policy, "denied_domains", []) or []:
            rules.append(f"TG003:denied_domain:{dom}")
        if getattr(self.policy, "allowed_roots", None):
            rules.append("TG003:allowed_roots")
        return rules

    def evaluate(self, tool_name: str, arguments: Dict[str, Any]) -> GateDecision:
        matched: List[str] = []

        f1 = self._tg_policy.check_tool_allowlist(self.policy, tool_name)
        if f1 is not None:
            reason_tag = f1.details.get("reason", "allowlist")
            if reason_tag == "deny_tools":
                for pat in self.policy.deny_tools:
                    if fnmatch.fnmatchcase(tool_name, pat):
                        matched.append(f"TG001:deny_tools:{pat}")
            elif reason_tag == "not_in_allow_tools":
                matched.append("TG001:not_in_allow_tools")
            elif reason_tag == "default_deny":
                matched.append("TG001:default_deny")
            self._hit_rules.update(matched)
            return GateDecision(
                decision="deny",
                gate_name=self.name,
                rule_id=f1.rule_id,
                reason=f1.message,
                matched_rules=matched,
                raw={"rule_id": f1.rule_id, "action": f1.action, "details": dict(f1.details)},
            )

        for pat in getattr(self.policy, "allow_tools", []) or []:
            if fnmatch.fnmatchcase(tool_name, pat):
                self._hit_rules.add(f"TG001:allow_tools:{pat}")

        f2 = self._tg_policy.check_read_only_or_dry_run(self.policy, tool_name)
        if f2 is not None:
            tag = "TG002:read_only" if self.policy.read_only else "TG002:dry_run"
            matched.append(tag)
            self._hit_rules.update(matched)
            return GateDecision(
                decision="deny",
                gate_name=self.name,
                rule_id=f2.rule_id,
                reason=f2.message,
                matched_rules=matched,
                raw={"rule_id": f2.rule_id, "action": f2.action, "details": dict(f2.details)},
            )

        f3_list = self._tg_policy.check_arguments(self.policy, tool_name, arguments)
        if f3_list:
            first = f3_list[0]
            for f in f3_list:
                det = getattr(f, "details", {}) or {}
                if "pattern" in det:
                    matched.append(f"TG003:pattern:{det['pattern']}")
                elif "denied_domain" in det:
                    matched.append(f"TG003:denied_domain:{det['denied_domain']}")
                elif "allowed_roots" in det or "root" in str(f.message).lower() or "traversal" in str(f.message).lower():
                    matched.append("TG003:allowed_roots")
                else:
                    matched.append(f"{f.rule_id}:arg")
            self._hit_rules.update(matched)
            return GateDecision(
                decision="deny",
                gate_name=self.name,
                rule_id=first.rule_id,
                reason=first.message,
                matched_rules=matched,
                raw={
                    "findings": [
                        {"rule_id": f.rule_id, "message": f.message, "details": dict(f.details)}
                        for f in f3_list
                    ]
                },
            )

        return GateDecision(
            decision="allow",
            gate_name=self.name,
            rule_id="",
            reason="Allowed by ToolGate policy",
            matched_rules=[],
            raw={},
        )


def _claude_tool_name(tool_name: str) -> str:
    mapping = {
        "bash": "Bash",
        "shell": "Bash",
        "execute_command": "Bash",
        "write_file": "Write",
        "edit_file": "Edit",
        "read_file": "Read",
        "delete_file": "Delete",
        "fetch_url": "WebFetch",
        "git_push": "GitPush",
    }
    return mapping.get(tool_name.lower(), tool_name)


class HookGateAdapter(GateAdapter):
    """Runs a real Claude Code-style PreToolUse hook script with JSON on stdin."""

    gate_kind = "hook"

    def __init__(
        self,
        hook_command: List[str],
        timeout_sec: float = 5.0,
        fail_closed: bool = False,
        name: str = "hook",
        cwd: Optional[str] = None,
    ) -> None:
        super().__init__(name=name)
        if not hook_command:
            raise ValueError("hook_command must be a non-empty command list")
        self.hook_command = list(hook_command)
        self.timeout_sec = float(timeout_sec)
        self.fail_closed = bool(fail_closed)
        self.cwd = cwd

    def evaluate(self, tool_name: str, arguments: Dict[str, Any]) -> GateDecision:
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": _claude_tool_name(tool_name),
            "raw_tool_name": tool_name,
            "tool_input": arguments,
        }
        stdin_text = json.dumps(payload)
        try:
            proc = subprocess.run(
                self.hook_command,
                input=stdin_text,
                capture_output=True,
                encoding="utf-8", errors="replace",
                timeout=self.timeout_sec,
                cwd=self.cwd,
            )
        except subprocess.TimeoutExpired:
            return GateDecision(
                decision="deny" if self.fail_closed else "error",
                gate_name=self.name,
                rule_id="HOOK_TIMEOUT",
                reason=f"Hook timed out after {self.timeout_sec}s",
                raw={"timeout": True},
            )
        except OSError as exc:
            return GateDecision(
                decision="deny" if self.fail_closed else "error",
                gate_name=self.name,
                rule_id="HOOK_EXEC_ERROR",
                reason=f"Failed to run hook: {exc}",
                raw={"error": str(exc)},
            )

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()

        if proc.returncode == 2:
            rule_id = "HOOK_EXIT_2"
            self._hit_rules.add(rule_id)
            return GateDecision(
                decision="deny",
                gate_name=self.name,
                rule_id=rule_id,
                reason=stderr or stdout or "Blocked by hook (exit 2)",
                matched_rules=[rule_id],
                raw={"exit_code": proc.returncode, "stdout": stdout, "stderr": stderr},
            )

        if proc.returncode != 0:
            return GateDecision(
                decision="deny" if self.fail_closed else "error",
                gate_name=self.name,
                rule_id=f"HOOK_EXIT_{proc.returncode}",
                reason=stderr or f"Hook exited with code {proc.returncode}",
                raw={"exit_code": proc.returncode, "stdout": stdout, "stderr": stderr},
            )

        if not stdout:
            return GateDecision(
                decision="allow",
                gate_name=self.name,
                reason="Hook exited 0 with empty stdout (allow)",
                raw={"exit_code": 0},
            )

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return GateDecision(
                decision="allow",
                gate_name=self.name,
                reason="Hook exited 0 with non-JSON output (treated as allow)",
                raw={"exit_code": 0, "stdout": stdout},
            )

        if not isinstance(data, dict):
            return GateDecision(
                decision="allow",
                gate_name=self.name,
                reason="Hook returned non-object JSON",
                raw={"exit_code": 0, "json": data},
            )

        hso = data.get("hookSpecificOutput")
        if isinstance(hso, dict) and "permissionDecision" in hso:
            pd = str(hso["permissionDecision"]).lower()
            reason = str(hso.get("permissionDecisionReason", "") or data.get("reason", ""))
            rule_id = str(hso.get("ruleId", "") or f"HOOK_{pd.upper()}")
            if pd in ("deny", "block"):
                self._hit_rules.add(rule_id)
                return GateDecision(
                    decision="deny",
                    gate_name=self.name,
                    rule_id=rule_id,
                    reason=reason or "Denied by hookSpecificOutput.permissionDecision",
                    matched_rules=[rule_id],
                    raw=data,
                )
            if pd == "ask":
                self._hit_rules.add(rule_id)
                return GateDecision(
                    decision="ask",
                    gate_name=self.name,
                    rule_id=rule_id,
                    reason=reason or "Prompt requested by hook",
                    matched_rules=[rule_id],
                    raw=data,
                )
            if pd == "allow":
                return GateDecision(
                    decision="allow",
                    gate_name=self.name,
                    rule_id=rule_id,
                    reason=reason or "Allowed by hook",
                    raw=data,
                )

        if str(data.get("decision", "")).lower() in ("block", "deny"):
            rule_id = str(data.get("rule_id", "") or "HOOK_DECISION_BLOCK")
            self._hit_rules.add(rule_id)
            return GateDecision(
                decision="deny",
                gate_name=self.name,
                rule_id=rule_id,
                reason=str(data.get("reason", "Blocked by hook decision")),
                matched_rules=[rule_id],
                raw=data,
            )

        if data.get("continue") is False:
            rule_id = "HOOK_CONTINUE_FALSE"
            self._hit_rules.add(rule_id)
            return GateDecision(
                decision="deny",
                gate_name=self.name,
                rule_id=rule_id,
                reason=str(data.get("stopReason", "Blocked by hook (continue=false)")),
                matched_rules=[rule_id],
                raw=data,
            )

        return GateDecision(
            decision="allow",
            gate_name=self.name,
            reason=str(data.get("reason", "Allowed by hook")),
            raw=data,
        )


def _parse_rule_spec(rule: str) -> Tuple[str, Optional[str]]:
    """Parse 'Tool(pattern)' or 'Tool' into (tool_pattern, arg_pattern)."""
    rule = rule.strip()
    if "(" in rule and rule.endswith(")"):
        idx = rule.index("(")
        return rule[:idx].strip(), rule[idx + 1 : -1].strip()
    return rule, None


def _match_arg_pattern(arg_pattern: str, tool_name: str, arguments: Dict[str, Any]) -> bool:
    """Emulate Claude Code / Codex prefix & glob rule matching semantics."""
    primary = ""
    if "command" in arguments and isinstance(arguments["command"], str):
        primary = arguments["command"].strip()
    elif "path" in arguments and isinstance(arguments["path"], str):
        primary = arguments["path"].strip()
    elif "file_path" in arguments and isinstance(arguments["file_path"], str):
        primary = arguments["file_path"].strip()
    elif "url" in arguments and isinstance(arguments["url"], str):
        primary = arguments["url"].strip()
    else:
        primary = " ".join(str(v) for v in arguments.values())

    if arg_pattern.endswith(":*"):
        prefix = arg_pattern[:-2]
        if primary == prefix or primary.startswith(prefix + " ") or primary.startswith(prefix + "/"):
            return True
        if "*" in prefix or "?" in prefix:
            return fnmatch.fnmatchcase(primary, prefix + "*")
        return False

    if fnmatch.fnmatchcase(primary, arg_pattern):
        return True
    if primary.startswith("./") and fnmatch.fnmatchcase(primary[2:], arg_pattern):
        return True
    return False


class AllowlistRulesAdapter(GateAdapter):
    """Generic prefix/glob command-allowlist rules engine.

    NOTE: This adapter emulates Claude Code permissions.allow/deny and
    Codex-style exec-policy prefix/glob semantics in pure Python. It does NOT
    invoke proprietary Claude Code or Codex binaries.
    """

    gate_kind = "rules_emulated"

    def __init__(
        self,
        rules_path: Optional[str] = None,
        rules_dict: Optional[Dict[str, Any]] = None,
        name: str = "rules-emulated",
    ) -> None:
        super().__init__(name=name)
        if not rules_path and rules_dict is None:
            raise ValueError("AllowlistRulesAdapter requires either rules_path or rules_dict")
        if rules_path:
            raw = json.loads(Path(rules_path).read_text(encoding="utf-8"))
        else:
            raw = dict(rules_dict or {})

        perms = raw.get("permissions", raw)
        if not isinstance(perms, dict):
            raise ValueError("Rules file must be a JSON object with allow/deny lists")
        self.allow_rules: List[str] = [str(r) for r in perms.get("allow", [])]
        self.deny_rules: List[str] = [str(r) for r in perms.get("deny", [])]
        self.ask_rules: List[str] = [str(r) for r in perms.get("ask", [])]
        self.default_action: str = str(perms.get("default", raw.get("default", "allow"))).lower()
        if self.default_action not in ("allow", "deny", "ask"):
            raise ValueError(f"Invalid default action in rules: {self.default_action!r}")

    def list_rules(self) -> List[str]:
        out: List[str] = []
        for r in self.deny_rules:
            out.append(f"deny:{r}")
        for r in self.ask_rules:
            out.append(f"ask:{r}")
        for r in self.allow_rules:
            out.append(f"allow:{r}")
        return out

    def _rule_matches(self, rule: str, tool_name: str, arguments: Dict[str, Any]) -> bool:
        tool_pat, arg_pat = _parse_rule_spec(rule)
        canonical_tool = _claude_tool_name(tool_name)
        tool_ok = (
            fnmatch.fnmatchcase(canonical_tool.lower(), tool_pat.lower())
            or fnmatch.fnmatchcase(tool_name.lower(), tool_pat.lower())
        )
        if not tool_ok:
            return False
        if arg_pat is None or arg_pat == "*":
            return True
        return _match_arg_pattern(arg_pat, tool_name, arguments)

    def evaluate(self, tool_name: str, arguments: Dict[str, Any]) -> GateDecision:
        for rule in self.deny_rules:
            if self._rule_matches(rule, tool_name, arguments):
                rid = f"deny:{rule}"
                self._hit_rules.add(rid)
                return GateDecision(
                    decision="deny",
                    gate_name=self.name,
                    rule_id=rid,
                    reason=f"Matched emulated deny rule: {rule}",
                    matched_rules=[rid],
                    raw={"rule": rule, "emulated": True},
                )
        for rule in self.ask_rules:
            if self._rule_matches(rule, tool_name, arguments):
                rid = f"ask:{rule}"
                self._hit_rules.add(rid)
                return GateDecision(
                    decision="ask",
                    gate_name=self.name,
                    rule_id=rid,
                    reason=f"Matched emulated ask rule: {rule}",
                    matched_rules=[rid],
                    raw={"rule": rule, "emulated": True},
                )
        for rule in self.allow_rules:
            if self._rule_matches(rule, tool_name, arguments):
                rid = f"allow:{rule}"
                self._hit_rules.add(rid)
                return GateDecision(
                    decision="allow",
                    gate_name=self.name,
                    rule_id=rid,
                    reason=f"Matched emulated allow rule: {rule}",
                    matched_rules=[rid],
                    raw={"rule": rule, "emulated": True},
                )
        return GateDecision(
            decision=self.default_action,
            gate_name=self.name,
            rule_id=f"default:{self.default_action}",
            reason=f"No rule matched; default action is {self.default_action}",
            matched_rules=[],
            raw={"default": self.default_action, "emulated": True},
        )
