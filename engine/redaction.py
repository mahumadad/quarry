"""Bidirectional secret redaction — output to humans AND input to LLM providers.

Redacts secrets in two directions:
- Output: findings, reports, exported evidence (original purpose)
- Input: prompts and context sent to external LLM providers via llm_gateway
  (prevents leaking target tokens/cookies/keys to DeepSeek, GLM, etc.)
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

SENSITIVE_KEYS = {"authorization", "cookie", "set-cookie", "proxy-authorization",
                  "x-api-key", "api_key", "apikey", "password", "passwd", "secret",
                  "token", "access_token", "refresh_token", "session", "sessionid"}
BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
KEY_VALUE_RE = re.compile(
    r"(?i)(authorization|cookie|set-cookie|x-api-key|api[_-]?key|password|secret|"
    r"access[_-]?token|refresh[_-]?token|sessionid)(\s*[:=]\s*)([^\s,;&]+)")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
IP_PORT_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?\b")

# Invisible Unicode that an attacker-controlled string can hide inside to
# reorder or conceal text in a report ("Trojan Source", CVE-2021-42574):
# bidi controls, zero-width characters, and C0/C1 control codes other than
# tab / newline / carriage return. We never render these raw in a deliverable.
_UNTRUSTED_INVISIBLE_RE = re.compile(
    "[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f"   # C0/C1 (keep \t\n\r)
    "؜"                                                   # Arabic letter mark
    "​-‏"                                            # ZWSP, ZWNJ, ZWJ, LRM, RLM
    "‪-‮"                                            # LRE RLE PDF LRO RLO
    "⁠⁦-⁩"                                      # WJ, LRI RLI FSI PDI
    "﻿]"                                                  # BOM / ZWNBSP
)


def neutralize_untrusted(text: str) -> str:
    """Make invisible/bidi Unicode in attacker-influenced text visible and inert.

    Every neutralized character becomes a literal ``<U+XXXX>`` token so the
    operator still sees that the target sent a control character (evidence is
    preserved) while it can no longer reorder or hide the surrounding text in
    an exported report. Use only on output deliverables — never on code being
    sent to an analysis LLM, which must see such characters to flag them.
    """
    return _UNTRUSTED_INVISIBLE_RE.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def neutralize(value: Any) -> Any:
    """Recursively apply :func:`neutralize_untrusted` to every string in value."""
    if isinstance(value, dict):
        return {k: neutralize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [neutralize(v) for v in value]
    if isinstance(value, str):
        return neutralize_untrusted(value)
    return value


def redact_text(text: str) -> str:
    text = BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = JWT_RE.sub("[JWT_REDACTED]", text)
    return KEY_VALUE_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)


def redact_for_provider(text: str, anonymize_ips: bool = True) -> str:
    """Heavier redaction for text leaving to external LLM providers."""
    text = redact_text(text)
    if anonymize_ips:
        seen: dict[str, str] = {}
        counter = [0]

        def _replace_ip(m: re.Match) -> str:
            ip = m.group(1)
            # Private/loopback ranges stay readable (RFC 1918 etc.). The check
            # uses ipaddress so public 172.x (e.g. 172.217.x.x = Google) IS
            # anonymized — the old '172.' prefix check let it leak to providers.
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local:
                    return m.group(0)
            except ValueError:
                return m.group(0)
            if ip not in seen:
                counter[0] += 1
                seen[ip] = f"[HOST_{counter[0]}]"
            port = m.group(2) or ""
            return f"{seen[ip]}{port}"

        text = IP_PORT_RE.sub(_replace_ip, text)
    return text


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if str(k).lower() in SENSITIVE_KEYS else redact(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
