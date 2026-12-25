"""Secret masking utilities.

Enforces the KeyGuard security rule:
- Standard secrets show only the first 4 characters followed by masking bullets.
- Private keys show only the key type (e.g. "RSA PRIVATE KEY"), never key material.
"""

from __future__ import annotations

import re

_MASK_TAIL = "\u2022" * 12
_PEM_HEADER_RE = re.compile(r"-----BEGIN\s+([A-Z0-9 ]+?)\s*-----")


def mask_secret(raw_value: str, kind: str = "secret") -> str:
    """Return a safely masked representation of a secret or private key header."""
    if kind == "private_key":
        match = _PEM_HEADER_RE.search(raw_value)
        if match:
            return match.group(1).strip()
        return "PRIVATE KEY"

    cleaned = raw_value.strip()
    if len(cleaned) <= 4:
        return cleaned + _MASK_TAIL
    return cleaned[:4] + _MASK_TAIL
