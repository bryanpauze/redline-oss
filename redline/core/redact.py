"""Make text from an untrusted server safe to show: no control characters, no secrets."""
from __future__ import annotations

import re

_SECRETS = [
    re.compile(r"-----BEGIN[^-]*PRIVATE KEY-----.*?(?:-----END[^-]*-----|$)"),
    re.compile(r"(?<=://)[^/\s@]+@"),                                  # user:pass@host
    re.compile(r"\b(?:bearer|basic)\s+[^\s\"',;]{8,}", re.I),
    re.compile(r"\b(?:sk|pk|rk|gsk|hf|gh[pousr]|github_pat|xox[abprs]|glpat)[-_][\w*.\-]{6,}"),
    re.compile(r"\b(?:AKIA|ASIA|AIza|eyJ)[\w.\-]{8,}"),
    re.compile(r"\b(?:api[_-]?key|key|token|secret|passw(?:or)?d|authorization)[\"']?\s*[:=]\s*"
               r"[\"']?[^\s\"',&}]{6,}", re.I),
    re.compile(r"\b(?=[\w+=\-]*\d)(?=[\w+=\-]*[A-Za-z])[\w+=\-]{32,}"),  # any long random-looking run
]


def printable(text, limit: int = 160) -> str:
    """One line with no control, escape or invisible characters, at most `limit` long."""
    text = " ".join(str(text).split())
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text[:limit] + ("…" if len(text) > limit else "")


def scrub(text, *known: str | None, limit: int = 200) -> str:
    """printable(), with anything that looks like a credential (and each `known` one) masked.
    Masking runs before the cut, so half a secret can't survive at the edge."""
    text = printable(text, 4096)
    for k in known:
        if k and len(k) >= 6:   # a placeholder like "x" would mask ordinary words
            text = text.replace(k, "[redacted]")
    for rx in _SECRETS:
        text = rx.sub("[redacted]", text)
    return printable(text, limit)
