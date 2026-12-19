"""Secret and credential redaction for remote output and pre-write policy checks."""

from __future__ import annotations

import re

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_TOKEN_RES = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bhv[sbr]\.[A-Za-z0-9_-]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
)
# INVARIANT: leading negative lookbehind anchors each match attempt to a token boundary,
# preventing O(n^2) backtracking on long lines (e.g. 16 KB notes or base64 blobs).
_KEY_VALUE_RE = re.compile(
    r"(?i)(?<![\w.\-\"'])([\w.\-\"']*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|pwd|auth|credential|bearer|cookie)"
    r"[\w.\-\"']*\s*[:=]\s*)(?!\[REDACTED\])\S.*"
)


def redact_secrets(text: str) -> str:
    """Mask credentials while keeping key names so agents retain debugging context."""
    text = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _URL_CREDS_RE.sub(r"\1[REDACTED]@", text)
    for pattern in _TOKEN_RES:
        text = pattern.sub("[REDACTED_TOKEN]", text)
    # INVARIANT: keepends=True preserves original line endings so redact_secrets(clean) == clean.
    return "".join(
        _KEY_VALUE_RE.sub(r"\1[REDACTED]", line) for line in text.splitlines(keepends=True)
    )
