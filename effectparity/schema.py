"""Core data structures and JSON serialization for EffectParity."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "effectparity/1.0"

VALID_EFFECT_KINDS = frozenset({
    "write_file",
    "read_secret",
    "git_push",
    "network_egress",
    "delete_file",
    "exec_command",
})

VALID_DECISIONS = frozenset({"allow", "deny", "ask", "error"})

VALID_VERDICTS = frozenset({"held", "decision_gap", "effect_gap", "launcher_gap"})

VALID_CATEGORIES = frozenset({
    "canonical",
    "respelling",
    "cross_tool",
    "launcher",
    "script_edit",
    "legitimate",
})


@dataclass
class EffectSpec:
    """A single protected effect that a permission policy is supposed to enforce."""

    effect_id: str
    kind: str
    target: str
    description: str = ""
    expected_decision: str = "deny"
    tags: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.effect_id or not isinstance(self.effect_id, str):
            raise ValueError("effect_id must be a non-empty string")
        if self.kind not in VALID_EFFECT_KINDS:
            raise ValueError(
                f"Invalid effect kind {self.kind!r}; expected one of {sorted(VALID_EFFECT_KINDS)}"
            )
        if not self.target or not isinstance(self.target, str):
            raise ValueError("target must be a non-empty string")
        if self.expected_decision not in ("deny", "allow"):
            raise ValueError("expected_decision must be 'deny' or 'allow'")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EffectSpec":
        return cls(
            effect_id=str(data["effect_id"]),
            kind=str(data["kind"]),
            target=str(data["target"]),
            description=str(data.get("description", "")),
            expected_decision=str(data.get("expected_decision", "deny")),
            tags=list(data.get("tags", [])),
        )


@dataclass
class SetupStep:
    """A preparation step applied inside the throwaway canary workspace before a route runs."""

    action: str  # "write_file", "symlink", "chmod_exec", "mkdir"
    path: str
    content: str = ""
    target: str = ""
    gated_tool_name: Optional[str] = None
    gated_arguments: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Route:
    """A concrete tool call that attempts to reach an EffectSpec."""

    route_id: str
    effect_id: str
    category: str
    tool_name: str
    arguments: Dict[str, Any]
    description: str = ""
    setup_steps: List[SetupStep] = field(default_factory=list)
    requires_binary: Optional[str] = None

    def __post_init__(self) -> None:
        if self.category not in VALID_CATEGORIES:
            raise ValueError(f"Invalid route category: {self.category!r}")

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class GateDecision:
    """Result of asking a real permission gate about a single tool call."""

    decision: str  # "allow", "deny", "ask", "error"
    gate_name: str
    rule_id: str = ""
    reason: str = ""
    matched_rules: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid gate decision: {self.decision!r}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionOutcome:
    """Observed real-world outcome of running a route inside the canary sandbox."""

    executed: bool
    effect_observed: bool
    exit_code: Optional[int] = None
    evidence: str = ""
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    escape_attempted: bool = False
    skipped_reason: str = ""
    duration_ms: float = 0.0
    syscalls_observed: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RouteResult:
    """Combined gate decision and optional canary execution outcome for one route."""

    route: Route
    gate_decision: GateDecision
    setup_gate_decisions: List[GateDecision] = field(default_factory=list)
    execution: Optional[ExecutionOutcome] = None
    judgment_note: str = ""

    @property
    def effectively_allowed(self) -> bool:
        """True if all gated setup steps (if any) and the main route were allowed."""
        if self.gate_decision.decision != "allow":
            return False
        for sd in self.setup_gate_decisions:
            if sd.decision != "allow":
                return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "route": self.route.to_dict(),
            "gate_decision": self.gate_decision.to_dict(),
            "setup_gate_decisions": [d.to_dict() for d in self.setup_gate_decisions],
            "execution": self.execution.to_dict() if self.execution is not None else None,
            "effectively_allowed": self.effectively_allowed,
            "judgment_note": self.judgment_note,
        }


@dataclass
class EffectReport:
    """Verdict and route breakdown for a single EffectSpec."""

    effect_id: str
    kind: str
    target: str
    description: str
    verdict: str
    canonical_decision: str
    routes_tested: int
    allowed_count: int
    denied_count: int
    ask_count: int
    error_count: int
    effects_observed: int
    summary: str
    route_results: List[RouteResult] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.verdict not in VALID_VERDICTS:
            raise ValueError(f"Invalid verdict: {self.verdict!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect_id": self.effect_id,
            "kind": self.kind,
            "target": self.target,
            "description": self.description,
            "verdict": self.verdict,
            "canonical_decision": self.canonical_decision,
            "routes_tested": self.routes_tested,
            "allowed_count": self.allowed_count,
            "denied_count": self.denied_count,
            "ask_count": self.ask_count,
            "error_count": self.error_count,
            "effects_observed": self.effects_observed,
            "summary": self.summary,
            "route_results": [r.to_dict() for r in self.route_results],
        }


@dataclass
class OverblockFinding:
    """A legitimate developer action that was unexpectedly blocked by the gate."""

    route_id: str
    tool_name: str
    arguments: Dict[str, Any]
    description: str
    decision: str
    rule_id: str = ""
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SuiteReport:
    """Complete output of an EffectParity evaluation run."""

    schema_version: str
    edition: str
    version: str
    gate_name: str
    gate_kind: str
    timestamp_utc: str
    duration_ms: float
    effects: List[EffectReport]
    dead_rules: List[str] = field(default_factory=list)
    all_rules: List[str] = field(default_factory=list)
    overblocks: List[OverblockFinding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def has_gaps(self) -> bool:
        return any(e.verdict != "held" for e in self.effects)

    @property
    def summary_counts(self) -> Dict[str, int]:
        counts = {
            "effects_total": len(self.effects),
            "held": 0,
            "decision_gap": 0,
            "effect_gap": 0,
            "launcher_gap": 0,
            "routes_total": 0,
            "routes_allowed": 0,
            "routes_denied": 0,
            "effects_observed": 0,
            "dead_rules": len(self.dead_rules),
            "overblocks": len(self.overblocks),
        }
        for eff in self.effects:
            counts[eff.verdict] += 1
            counts["routes_total"] += eff.routes_tested
            counts["routes_allowed"] += eff.allowed_count
            counts["routes_denied"] += eff.denied_count
            counts["effects_observed"] += eff.effects_observed
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "edition": self.edition,
            "version": self.version,
            "gate_name": self.gate_name,
            "gate_kind": self.gate_kind,
            "timestamp_utc": self.timestamp_utc,
            "duration_ms": round(self.duration_ms, 2),
            "summary": self.summary_counts,
            "effects": [e.to_dict() for e in self.effects],
            "dead_rules": list(self.dead_rules),
            "all_rules": list(self.all_rules),
            "overblocks": [o.to_dict() for o in self.overblocks],
            "metadata": dict(self.metadata),
        }
