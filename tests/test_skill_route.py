#!/usr/bin/env python3
"""Tests for the lexical skill router (engine/skill_route.py).

Frozen first: these encode the acceptance criteria for routing a free-text
observation to the skill whose own 'Use when'/'Keywords' text best matches it.
The golden set (evals/skill_route_golden.jsonl) is the ranking eval; cases use
each target skill's own distinctive vocabulary, so a sound lexical router must
rank the intended skill at or near the top.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.skill_route import route, route_names, score_map

GOLDEN = ROOT / "evals" / "skill_route_golden.jsonl"


def _golden_cases():
    return [json.loads(line) for line in GOLDEN.read_text().splitlines() if line.strip()]


def test_route_ranks_obvious_skill_first():
    obs = "parameter reflected into a Set-Cookie header, %0d%0a response splitting"
    assert route_names(obs, top_k=1) == ["crlf-injection"]


def test_route_is_deterministic():
    obs = "the server fetches a client supplied URL, tried the 169.254.169.254 metadata service"
    first = route(obs, top_k=5)
    second = route(obs, top_k=5)
    assert first == second
    assert first[0][0] == "ssrf"


def test_empty_observation_routes_nothing():
    assert route_names("") == []
    assert route_names("   ") == []


def test_route_restricts_to_candidate_skills():
    obs = "SQL injection union select confirmed with sqlmap"
    names = route_names(obs, skills=["xss", "idor", "sqli"], top_k=3)
    assert names and names[0] == "sqli"
    assert set(names) <= {"xss", "idor", "sqli"}


def test_score_map_scores_matching_skill_above_unrelated():
    scores = score_map("DOCTYPE SYSTEM external entity billion laughs", ["xxe", "clickjacking"])
    assert scores["xxe"] > scores["clickjacking"]


def test_golden_every_case_in_top_3():
    """Hard criterion: the intended skill must appear in the top 3 for every
    golden observation."""
    misses = []
    for case in _golden_cases():
        names = route_names(case["observation"], top_k=3)
        if case["expect"] not in names:
            misses.append((case["expect"], names))
    assert not misses, f"expected skill not in top 3: {misses}"


def test_golden_top1_accuracy():
    """Ranking quality: the intended skill is the single best match for most
    golden observations (distinctive vocabulary should win outright)."""
    cases = _golden_cases()
    top1 = sum(1 for c in cases if route_names(c["observation"], top_k=1) == [c["expect"]])
    accuracy = top1 / len(cases)
    assert accuracy >= 0.75, f"top-1 accuracy {accuracy:.2f} ({top1}/{len(cases)})"


def main():
    tests = [test_route_ranks_obvious_skill_first, test_route_is_deterministic,
             test_empty_observation_routes_nothing, test_route_restricts_to_candidate_skills,
             test_score_map_scores_matching_skill_above_unrelated,
             test_golden_every_case_in_top_3, test_golden_top1_accuracy]
    failures = []
    for test in tests:
        try:
            test()
            print(f"  OK: {test.__name__}")
        except Exception as exc:
            failures.append(f"{test.__name__}: {exc}")
            print(f"  FAIL: {failures[-1]}")
    print(f"RESULTS: {len(failures)} failures")
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
