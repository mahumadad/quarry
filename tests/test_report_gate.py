#!/usr/bin/env python3
"""Tests for engine.report_gate — deterministic report-readiness check.

Written against the contract: a finding is report-ready only when it carries
an observation (evidence with content), reproduction steps, a stated impact, a
CVSS vector, and an evidence tag that is not 'unproven'. Each missing piece
must be reported by name so the gate explains itself.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.findings import Finding, EvidenceTag
from engine.report_gate import check_finding, is_report_ready


def _complete() -> Finding:
    """A finding that satisfies every report-readiness requirement."""
    return Finding(
        title="IDOR en invoices",
        vuln_class="idor",
        severity="high",
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        cvss_score=7.1,
        impact="User B reads user A's invoices",
        steps_to_reproduce=["GET /api/invoices/42 as user B returns user A's invoice"],
        evidence_tag=EvidenceTag.DEMONSTRATED.value,
        evidence=[{"type": "request_response", "content": "GET /api/invoices/42 -> 200"}],
    )


def test_complete_finding_is_report_ready():
    f = _complete()
    assert check_finding(f) == []
    assert is_report_ready(f) is True


def test_missing_impact_is_reported():
    f = _complete()
    f.impact = "   "
    reasons = check_finding(f)
    assert any("impact" in r for r in reasons)
    assert is_report_ready(f) is False


def test_missing_cvss_vector_is_reported():
    f = _complete()
    f.cvss_vector = ""
    assert any("cvss" in r.lower() for r in check_finding(f))


def test_unproven_evidence_tag_is_reported():
    f = _complete()
    f.evidence_tag = EvidenceTag.UNPROVEN.value
    assert any("evidence_tag" in r or "unproven" in r for r in check_finding(f))


def test_no_steps_is_reported():
    f = _complete()
    f.steps_to_reproduce = ["   "]  # whitespace-only does not count
    assert any("step" in r.lower() for r in check_finding(f))


def test_evidence_without_content_is_reported():
    f = _complete()
    f.evidence = [{"type": "request_response", "content": "  "}]
    assert any("evidence" in r.lower() for r in check_finding(f))
    f.evidence = []
    assert any("evidence" in r.lower() for r in check_finding(f))


def test_all_reasons_accumulate():
    bare = Finding(title="bare", vuln_class="xss")
    reasons = check_finding(bare)
    # evidence, steps, impact, cvss, evidence_tag — all missing at once
    assert len(reasons) >= 5
    assert is_report_ready(bare) is False
