"""Nonce-delimited isolation for attacker-influenced text in LLM prompts.

Target-derived content — HTTP responses, headers, error bodies, a model's raw
output under test — can contain text crafted to read as instructions to the
agent that later processes it. Wrap such content in :func:`untrusted_block`
before interpolating it into a prompt: it is fenced by XML-style tags carrying a
per-prompt random nonce on both the opening and closing tag, and any closing-tag
lookalike inside the content is neutralized first, so the block cannot be made
to terminate early. The nonce is generated after the content exists, so the
content cannot contain a matching closing tag by construction.

This is distinct from :func:`engine.redaction.neutralize_untrusted`, which
renders bidi / invisible Unicode inert for exported deliverables (what a human
reads). This module is about what an LLM is told is data versus instruction.
"""
from __future__ import annotations

import re
import secrets

_CLOSING_TAG = re.compile(r"</\s*untrusted_data", re.IGNORECASE)


def make_nonce() -> str:
    """Per-prompt random delimiter id for an ``<untrusted_data>`` block."""
    return secrets.token_hex(16)


def sanitize_untrusted(text: str) -> str:
    """Neutralize anything that could close an ``<untrusted_data>`` block early.

    A forged ``</untrusted_data ...>`` in the content is rewritten to an opening
    ``<untrusted_data`` lookalike: the text is preserved (evidence is not
    dropped) but it can no longer act as a closing delimiter.
    """
    return _CLOSING_TAG.sub("<untrusted_data", text)


def untrusted_block(text: str, nonce: str | None = None) -> str:
    """Wrap attacker-influenced ``text`` in nonce-delimited isolation tags.

    A fresh nonce is minted when ``nonce`` is omitted. The result is a single
    ``<untrusted_data id="...">…</untrusted_data id="...">`` span whose body is
    ``text`` with closing-tag lookalikes neutralized.
    """
    nonce = nonce or make_nonce()
    return (
        f'<untrusted_data id="{nonce}">\n'
        f"{sanitize_untrusted(text)}\n"
        f'</untrusted_data id="{nonce}">'
    )
