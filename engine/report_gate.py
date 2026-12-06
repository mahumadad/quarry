"""Deterministic report-readiness gate for findings.

A finding is report-ready only when it carries, in code-checkable form, what a
report needs: an observation (evidence with content), reproduction steps, a
stated impact, a CVSS vector, and an evidence tag that is not 'unproven'.
`check_finding` returns the list of missing pieces (empty = ready) so a caller
can block the report and say exactly why — the gate lives in code, not in a
prompt the agent may ignore.

Kept free of any `engine.findings` import so `findings` can import it without a
cycle; it reads a finding-like object by attribute. Evidence-hash integrity is
a separate concern (`FindingsStore.verify_evidence_integrity`), checked by the
caller that holds the store.
"""
from __future__ import annotations

from typing import Any

# Mirrors engine.findings.EvidenceTag.UNPROVEN.value (not imported, to avoid a
# circular import with findings).
_UNPROVEN = "unproven"


def check_finding(f: Any) -> list[str]:
    """Return a finding's report-readiness gaps (empty list = report-ready)."""
    reasons: list[str] = []
    if not any((e.get("content") or "").strip() for e in (f.evidence or [])):
        reasons.append("no evidence with content")
    if (f.evidence_tag or _UNPROVEN) == _UNPROVEN:
        reasons.append("evidence_tag is 'unproven'")
    if not any((s or "").strip() for s in (f.steps_to_reproduce or [])):
        reasons.append("no steps_to_reproduce")
    if not (f.impact or "").strip():
        reasons.append("no impact stated")
    if not (f.cvss_vector or "").strip():
        reasons.append("no cvss_vector")
    return reasons


def is_report_ready(f: Any) -> bool:
    """True when the finding has no report-readiness gaps."""
    return not check_finding(f)
