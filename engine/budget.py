"""Tool call budget and timeout management.

Prevents runaway execution by tracking tool calls per phase and per agent.
"""

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

try:
    from .storage import atomic_write_json
except ImportError:
    from storage import atomic_write_json


DEFAULT_LIMITS = {
    "recon": 150,
    "mapped": 50,
    "hunting": 200,
    "chaining": 80,
    "validating": 100,
    "reporting": 50,
    "default": 100,
}

DEFAULT_TIMEOUT_SECONDS = 120
HARD_TIMEOUT_SECONDS = 1200  # 20 minutes
MAX_IDENTICAL_RETRIES = 3
WARN_THRESHOLD = 0.8  # warn at 80% budget

# Where a tool call spent effort. Lets the engine measure how much of a run
# actually touched the target vs. analysis/overhead (the "17% on target"
# metric). "uncategorized" is the default so existing callers keep working;
# an unknown label is refused rather than silently miscounted.
CALL_CATEGORIES = ("on_target", "analysis", "overhead")
_ALLOWED_CATEGORIES = set(CALL_CATEGORIES) | {"uncategorized"}


@dataclass
class BudgetTracker:
    phase: str
    limit: int = 0
    used: int = 0
    identical_commands: dict = field(default_factory=dict)
    calls_by_category: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.limit:
            self.limit = DEFAULT_LIMITS.get(self.phase, DEFAULT_LIMITS["default"])

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)

    @property
    def usage_ratio(self) -> float:
        return self.used / self.limit if self.limit > 0 else 1.0

    def record_call(self, command: str, category: str = "uncategorized") -> dict:
        """Record a tool call. Returns status dict with warnings.

        ``category`` is one of CALL_CATEGORIES (or "uncategorized"); an unknown
        label is refused so the on-target metric is never quietly skewed.
        """
        if category not in _ALLOWED_CATEGORIES:
            raise ValueError(
                f"Unknown call category '{category}'. "
                f"Use one of {CALL_CATEGORIES} or 'uncategorized'.")
        self.used += 1
        cmd_key = command.strip()[:200]
        self.identical_commands[cmd_key] = self.identical_commands.get(cmd_key, 0) + 1
        self.calls_by_category[category] = self.calls_by_category.get(category, 0) + 1

        result = {
            "allowed": True,
            "used": self.used,
            "remaining": self.remaining,
            "warnings": [],
        }

        if self.identical_commands[cmd_key] > MAX_IDENTICAL_RETRIES:
            result["allowed"] = False
            result["warnings"].append(
                f"Command retried {self.identical_commands[cmd_key]} times "
                f"(max {MAX_IDENTICAL_RETRIES}). Change approach."
            )

        if self.used >= self.limit:
            result["allowed"] = False
            result["warnings"].append(
                f"Budget exhausted: {self.used}/{self.limit} calls in phase {self.phase}. "
                f"Escalate to operator."
            )
        elif self.usage_ratio >= WARN_THRESHOLD:
            result["warnings"].append(
                f"Budget warning: {self.used}/{self.limit} calls "
                f"({self.usage_ratio:.0%}) in phase {self.phase}."
            )

        return result


class BudgetManager:
    def __init__(self, audit_dir: str):
        self.state_dir = Path(audit_dir) / ".pentest-state"
        self.budget_file = self.state_dir / "budget.json"
        self._trackers: dict[str, BudgetTracker] = {}
        self._load()

    def _load(self):
        if self.budget_file.exists():
            data = json.loads(self.budget_file.read_text())
            for phase, td in data.get("trackers", {}).items():
                self._trackers[phase] = BudgetTracker(**td)

    def _save(self):
        self.state_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.budget_file, {
            "trackers": {k: asdict(v) for k, v in self._trackers.items()},
            "updated_at": datetime.now(timezone.utc).isoformat(),
        })

    def get_tracker(self, phase: str) -> BudgetTracker:
        if phase not in self._trackers:
            self._trackers[phase] = BudgetTracker(phase=phase)
        return self._trackers[phase]

    def record_call(self, phase: str, command: str,
                    category: str = "uncategorized") -> dict:
        tracker = self.get_tracker(phase)
        result = tracker.record_call(command, category=category)
        self._save()
        return result

    def record_cost(self, phase: str, input_tokens: int = 0,
                    output_tokens: int = 0, model: str = ""):
        """Track token cost per phase for ROI analysis."""
        tracker = self.get_tracker(phase)
        if not hasattr(tracker, "token_cost"):
            tracker.token_cost = {"input": 0, "output": 0, "models": {}}
        tracker.token_cost["input"] += input_tokens
        tracker.token_cost["output"] += output_tokens
        if model:
            tracker.token_cost["models"][model] = (
                tracker.token_cost["models"].get(model, 0) + 1
            )
        self._save()

    def roi_summary(self) -> dict:
        """Cost vs findings ROI summary."""
        total_calls = sum(t.used for t in self._trackers.values())
        total_input = sum(
            getattr(t, "token_cost", {}).get("input", 0)
            for t in self._trackers.values()
        )
        total_output = sum(
            getattr(t, "token_cost", {}).get("output", 0)
            for t in self._trackers.values()
        )
        by_category: dict[str, int] = {}
        for t in self._trackers.values():
            for cat, n in t.calls_by_category.items():
                by_category[cat] = by_category.get(cat, 0) + n
        on_target = by_category.get("on_target", 0)
        on_target_ratio = on_target / total_calls if total_calls else 0.0
        return {
            "total_tool_calls": total_calls,
            "total_input_tokens": total_input,
            "total_output_tokens": total_output,
            "calls_by_category": by_category,
            "on_target_ratio": on_target_ratio,
            "by_phase": {
                phase: {
                    "calls": t.used,
                    "calls_by_category": dict(t.calls_by_category),
                    "tokens": getattr(t, "token_cost", {}),
                }
                for phase, t in self._trackers.items()
            },
        }

    def exhaustion_report(self, coverage_summary: dict | None = None,
                          open_leads: list[dict] | None = None) -> dict:
        exhausted = {phase: t for phase, t in self._trackers.items()
                     if t.remaining == 0}
        near_exhaustion = {phase: t for phase, t in self._trackers.items()
                           if 0 < t.remaining <= t.limit * 0.2}

        untested_surface = []
        if coverage_summary:
            not_tested = coverage_summary.get("by_status", {}).get("not_tested", 0)
            total = coverage_summary.get("applicable_cells", 0)
            if not_tested > 0:
                untested_surface.append(
                    f"{not_tested}/{total} cells not tested "
                    f"({not_tested/total:.0%} of applicable surface)"
                )

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "exhausted_phases": {
                phase: {"used": t.used, "limit": t.limit}
                for phase, t in exhausted.items()
            },
            "near_exhaustion_phases": {
                phase: {"used": t.used, "limit": t.limit, "remaining": t.remaining}
                for phase, t in near_exhaustion.items()
            },
            "open_leads": open_leads or [],
            "open_leads_count": len(open_leads) if open_leads else 0,
            "untested_surface": untested_surface,
            "coverage_ratio": coverage_summary.get("coverage_ratio", 0.0) if coverage_summary else None,
            "roi": self.roi_summary(),
            "recommendation": self._exhaustion_recommendation(
                len(exhausted), len(open_leads or []),
                coverage_summary.get("coverage_ratio", 0.0) if coverage_summary else 0.0,
            ),
        }

    @staticmethod
    def _exhaustion_recommendation(exhausted_count: int, open_leads: int,
                                    coverage_ratio: float) -> str:
        parts = []
        if exhausted_count:
            parts.append(f"{exhausted_count} phase(s) exhausted")
        if open_leads:
            parts.append(f"{open_leads} leads still open — engagement CANNOT close")
        if coverage_ratio < 0.5:
            parts.append(f"coverage at {coverage_ratio:.0%} — significant gaps remain")
        elif coverage_ratio < 0.8:
            parts.append(f"coverage at {coverage_ratio:.0%} — moderate gaps")
        if not parts:
            return "Budget healthy, no action needed."
        return "ESCALATE TO OPERATOR: " + "; ".join(parts) + "."

    def summary(self) -> dict:
        return {
            phase: {"used": t.used, "limit": t.limit, "remaining": t.remaining}
            for phase, t in self._trackers.items()
        }
