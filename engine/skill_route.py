"""Lexical skill router: rank skills by relevance to a free-text observation.

The static workflow decides which skills a phase *may* run; this decides, among
them, which to reach for *now*, by matching what the operator actually observed
(a surface, its parameters, the stack, a header) against each skill's own
'Use when' / 'Keywords' text. So when a response reflects into a `Location`
header the CRLF skill surfaces first, not whatever comes first in list order.

The scoring is deterministic and lives in code, not in a prompt the agent may
drift from: the same observation over the same skills always yields the same
order. It is a lexical prior, not a decision — it ranks candidates; the operator
and the evidence gates still decide what is real.

Each skill's searchable text comes from its `SKILL.md` frontmatter (`name` and
`description`; the `Keywords:` tail of the description is weighted higher, the
slug highest). Parsed once and cached.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML ships with the engine
    yaml = None

try:
    from .vuln_class_weights import class_weight
except ImportError:  # pragma: no cover - script/relative import fallback
    from vuln_class_weights import class_weight

_SKILL_ROOT = Path(__file__).resolve().parent.parent / "skills"
_TOKEN = re.compile(r"[a-z0-9_]{2,}")
_STOPWORDS = frozenset(
    "the and for with that this into from via are was can not but out off per "
    "any all its his her they them then than when what which who whom whose how "
    "use used uses when where while over under onto upon your you our their a an "
    "is of to in on at it as or if be by do so we i".split()
)
# Weight of a token hit by where it matches in a skill's text.
_W_NAME = 5.0
_W_KEYWORD = 3.0
_W_DESC = 1.0


def _tokens(text: str) -> set[str]:
    return {t for t in _TOKEN.findall(text.lower()) if t not in _STOPWORDS}


@lru_cache(maxsize=1)
def _skill_models() -> dict[str, dict[str, set[str]]]:
    """Map every skill slug to its token sets: name, keyword, description.

    A token appears in exactly one set, strongest wins (name > keyword > desc),
    so scoring never double-counts the same word for one skill.
    """
    models: dict[str, dict[str, set[str]]] = {}
    for path in sorted(_SKILL_ROOT.glob("*/*/SKILL.md")):
        slug = path.parent.name
        name_tokens = _tokens(slug.replace("-", " "))
        description = ""
        front = _frontmatter(path)
        if front:
            description = str(front.get("description") or "")
        kw_text, desc_text = _split_keywords(description)
        keyword_tokens = _tokens(kw_text) - name_tokens
        desc_tokens = _tokens(desc_text) - name_tokens - keyword_tokens
        models[slug] = {
            "name": name_tokens,
            "keyword": keyword_tokens,
            "desc": desc_tokens,
        }
    return models


def _frontmatter(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text.startswith("---"):
        return {}
    parts = text.split("---", 2)
    if len(parts) < 3 or yaml is None:
        return {}
    try:
        data = yaml.safe_load(parts[1])
    except yaml.YAMLError:  # pragma: no cover - malformed frontmatter
        return {}
    return data if isinstance(data, dict) else {}


def _split_keywords(description: str) -> tuple[str, str]:
    """Return (keyword_text, rest_of_description). The 'Keywords:' tail of a
    SKILL.md description lists the distinctive terms, so it is weighted apart."""
    match = re.search(r"keywords\s*:", description, re.IGNORECASE)
    if not match:
        return "", description
    return description[match.end():], description[:match.start()]


def _score(obs_tokens: set[str], model: dict[str, set[str]]) -> float:
    score = 0.0
    for token in obs_tokens:
        if token in model["name"]:
            score += _W_NAME
        elif token in model["keyword"]:
            score += _W_KEYWORD
        elif token in model["desc"]:
            score += _W_DESC
    return score


def route(
    observation: str,
    skills: list[str] | None = None,
    top_k: int | None = None,
    min_score: float = 1.0,
) -> list[tuple[str, float]]:
    """Rank skills by lexical relevance to `observation`.

    Returns (slug, score) pairs, highest first, keeping only scores at or above
    `min_score` (so an empty/irrelevant observation yields nothing). Ties break
    deterministically by bounty weight, then slug. `skills` restricts the
    candidate set to those slugs; `top_k` caps the result length.
    """
    obs_tokens = _tokens(observation)
    if not obs_tokens:
        return []
    models = _skill_models()
    candidates = skills if skills is not None else list(models)
    scored: list[tuple[str, float]] = []
    for slug in candidates:
        model = models.get(slug)
        if model is None:
            continue
        value = _score(obs_tokens, model)
        if value >= min_score:
            scored.append((slug, value))
    scored.sort(key=lambda item: (-item[1], -class_weight(item[0]), item[0]))
    return scored[:top_k] if top_k is not None else scored


def route_names(
    observation: str,
    skills: list[str] | None = None,
    top_k: int | None = None,
    min_score: float = 1.0,
) -> list[str]:
    """`route`, returning just the ordered slugs."""
    return [slug for slug, _ in route(observation, skills, top_k, min_score)]


def score_map(observation: str, skills: list[str]) -> dict[str, float]:
    """Raw relevance score per slug (0.0 for no match). Used to blend lexical
    relevance into an existing ordering (e.g. hunt priority) without dropping
    non-matching skills."""
    obs_tokens = _tokens(observation)
    models = _skill_models()
    out: dict[str, float] = {}
    for slug in skills:
        model = models.get(slug)
        out[slug] = _score(obs_tokens, model) if model else 0.0
    return out
