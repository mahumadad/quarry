"""Cross-engagement knowledge base: technique effectiveness memory.

engine.brain tracks intelligence WITHIN one engagement. This module persists
what worked ACROSS engagements — anonymized (no client names, no real
targets) so the plugin gets cumulatively better: which bypass defeated which
WAF, which payload shape worked on which stack, which techniques exhausted.

Stored OUTSIDE the engagement dir (default ~/.pentest/knowledge.json) so it
survives engagement cleanup. All records must be anonymized before writing —
see CLAUDE.md Memory-first rules ({target_domain}, {target_ip} placeholders).
"""

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_KB_PATH = Path.home() / ".pentest" / "knowledge.json"

# A positive outcome asserts a reusable primitive, so it may only be written
# with evidence behind it (a saved run). A negative outcome is a caution, cheap
# to record and safe to be wrong about (worst case: a re-test), so it needs no
# basis. See CLAUDE.md anti-fabrication: memory that outlives its evidence is
# hallucination with a filing system.
POSITIVE_OUTCOMES = {"worked", "partial"}
NEGATIVE_OUTCOMES = {"blocked", "not-applicable"}


def _polarity(outcome: str) -> str:
    if outcome in POSITIVE_OUTCOMES:
        return "positive"
    if outcome in NEGATIVE_OUTCOMES:
        return "negative"
    return "unknown"


@dataclass
class TechniqueRecord:
    """One anonymized observation of a technique against a stack."""
    technique: str                 # e.g. "ssrf-decimal-ip-bypass", "jwt-alg-confusion"
    vuln_class: str = ""
    stack: list[str] = field(default_factory=list)   # ["nginx", "django", "postgres"]
    waf: str = ""                  # "cloudflare", "akamai", "" if none
    outcome: str = ""              # "worked" | "blocked" | "partial" | "not-applicable"
    bypass_of: str = ""            # what control it defeated, if any
    notes: str = ""                # anonymized detail — NO client/target identifiers
    basis_run: str = ""            # pointer to a saved run (finding_id / custody hash)
    superseded_by: str = ""        # key() of the newer record that contradicted this
    superseded_at: str = ""        # when it was superseded
    first_seen: str = ""
    last_seen: str = ""
    times_seen: int = 1

    def __post_init__(self):
        now = datetime.now(timezone.utc).isoformat()
        if not self.first_seen:
            self.first_seen = now
        if not self.last_seen:
            self.last_seen = now

    def key(self) -> str:
        stack_key = ",".join(sorted(self.stack))
        return f"{self.technique}|{self.vuln_class}|{stack_key}|{self.waf}|{self.outcome}"

    def context_key(self) -> str:
        """Identity of the observed situation, independent of the outcome.

        Two records with the same context_key but opposite polarity contradict
        each other; the newer one supersedes the older.
        """
        stack_key = ",".join(sorted(self.stack))
        return f"{self.technique}|{self.vuln_class}|{stack_key}|{self.waf}"

    @property
    def is_live(self) -> bool:
        return not self.superseded_by


class KnowledgeBase:
    """Append/merge/query interface over the persistent technique store."""

    def __init__(self, path: str | Path = DEFAULT_KB_PATH):
        self.kb_file = Path(path)
        self._records: dict[str, TechniqueRecord] = {}
        self._load()

    def _load(self):
        if self.kb_file.exists():
            data = json.loads(self.kb_file.read_text())
            for r in data.get("records", []):
                rec = TechniqueRecord(**r)
                self._records[rec.key()] = rec

    def _save(self):
        self.kb_file.parent.mkdir(parents=True, exist_ok=True)
        self.kb_file.write_text(json.dumps({
            "records": [asdict(r) for r in self._records.values()],
            "count": len(self._records),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }, indent=2))

    def record(self, rec: TechniqueRecord) -> TechniqueRecord:
        """Insert or merge an observation, enforcing the evidence gate and
        retiring any live record it contradicts.

        A positive outcome (worked/partial) without a ``basis_run`` is refused:
        the plugin does not let unbacked model opinion enter memory as fact.
        When the new observation contradicts an existing live record for the
        same context (opposite polarity), the older record is marked
        ``superseded_by`` the new one instead of coexisting with it.
        """
        if _polarity(rec.outcome) == "positive" and not rec.basis_run:
            raise ValueError(
                f"Refusing to record '{rec.outcome}' for '{rec.technique}' with no "
                f"basis_run: a positive technique memory needs a saved run "
                f"(finding_id or custody hash) behind it.")

        now = datetime.now(timezone.utc).isoformat()
        existing = self._records.get(rec.key())
        if existing:
            existing.times_seen += 1
            existing.last_seen = now
            if rec.notes and rec.notes not in existing.notes:
                existing.notes = (existing.notes + " | " + rec.notes).strip(" |")
            if rec.basis_run and rec.basis_run != existing.basis_run:
                existing.basis_run = rec.basis_run
            # A fresh observation revives a record a past contradiction retired.
            existing.superseded_by = ""
            existing.superseded_at = ""
            rec = existing
        else:
            self._records[rec.key()] = rec

        self._retire_contradicted(rec, now)
        self._save()
        return rec

    def _retire_contradicted(self, rec: TechniqueRecord, now: str) -> None:
        """Mark every live record of the same context but opposite polarity as
        superseded by ``rec`` (the newer observation)."""
        new_polarity = _polarity(rec.outcome)
        if new_polarity == "unknown":
            return
        ctx = rec.context_key()
        for other in self._records.values():
            if other is rec or not other.is_live:
                continue
            if other.context_key() != ctx:
                continue
            if _polarity(other.outcome) in (new_polarity, "unknown"):
                continue
            other.superseded_by = rec.key()
            other.superseded_at = now

    def what_worked(self, stack: list[str] | None = None, waf: str = "",
                    vuln_class: str = "") -> list[TechniqueRecord]:
        """Query before testing: techniques with outcome=worked for a similar
        stack/WAF. Feeds research-first skill with empirical priors."""
        out = []
        for r in self._records.values():
            if not r.is_live:
                continue
            if r.outcome != "worked":
                continue
            if vuln_class and r.vuln_class != vuln_class:
                continue
            if waf and r.waf and r.waf != waf:
                continue
            if stack and r.stack and not set(r.stack) & set(stack):
                continue
            out.append(r)
        return sorted(out, key=lambda r: r.times_seen, reverse=True)

    def what_failed(self, stack: list[str] | None = None, waf: str = "") -> list[TechniqueRecord]:
        """Techniques already seen blocked on similar stacks — avoid re-burning budget."""
        return [r for r in self._records.values()
                if r.is_live
                and r.outcome == "blocked"
                and (not waf or not r.waf or r.waf == waf)
                and (not stack or not r.stack or set(r.stack) & set(stack))]

    def record_episode(self, vuln_class: str, tech_stack: list[str],
                        waf: str, technique: str, outcome: str,
                        context: str = "", basis_run: str = "") -> TechniqueRecord:
        """Record an episodic memory pattern (Gap 9).

        Higher-level than record(): captures the full episode context
        (vuln_class + stack + WAF + technique + outcome) as a reusable
        pattern for future engagements. A positive outcome requires
        ``basis_run`` (a saved finding_id / custody hash), same as record().
        """
        rec = TechniqueRecord(
            technique=technique,
            vuln_class=vuln_class,
            stack=tech_stack,
            waf=waf,
            outcome=outcome,
            notes=context,
            basis_run=basis_run,
        )
        return self.record(rec)

    def suggest_for_context(self, vuln_class: str, tech_stack: list[str],
                             waf: str = "") -> dict:
        """Given a target context, suggest techniques based on episodic memory.

        Returns prioritized list: what worked first, then untried, then
        explicitly marks what was blocked.
        """
        worked = self.what_worked(stack=tech_stack, waf=waf, vuln_class=vuln_class)
        blocked = self.what_failed(stack=tech_stack, waf=waf)
        blocked_techniques = {r.technique for r in blocked}

        all_for_class = [r for r in self._records.values()
                         if r.vuln_class == vuln_class]
        all_techniques = {r.technique for r in all_for_class}
        tried_techniques = {r.technique for r in worked} | blocked_techniques

        return {
            "recommended": [
                {"technique": r.technique, "times_worked": r.times_seen,
                 "notes": r.notes, "bypass_of": r.bypass_of}
                for r in worked[:10]
            ],
            "avoid": [
                {"technique": r.technique, "times_blocked": r.times_seen,
                 "waf": r.waf, "notes": r.notes}
                for r in blocked[:10]
            ],
            "untried_known": sorted(all_techniques - tried_techniques),
            "context": {
                "vuln_class": vuln_class,
                "stack": tech_stack,
                "waf": waf,
                "total_episodes": len(all_for_class),
            },
        }

    def summary(self) -> dict:
        by_outcome: dict[str, int] = {}
        for r in self._records.values():
            by_outcome[r.outcome] = by_outcome.get(r.outcome, 0) + r.times_seen
        return {"techniques": len(self._records), "observations_by_outcome": by_outcome}
