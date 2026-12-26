"""Test fixtures and runtime fake-secret generators.

No key-like strings are stored in this repository; all fake test secrets are
assembled dynamically at test runtime.
"""

from __future__ import annotations

import random
import string
from dataclasses import dataclass

import pytest

_ALNUM = string.ascii_letters + string.digits
_URLSAFE = _ALNUM + "_-"
_UPPER_ALNUM = string.ascii_uppercase + string.digits
_B64 = _ALNUM + "/+"


def _rand_chars(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


@dataclass(frozen=True)
class FakeSecretFactory:
    """Deterministic generator for synthetic test credentials."""

    seed: int = 20261225

    def __post_init__(self) -> None:
        object.__setattr__(self, "_rng", random.Random(self.seed))

    def openai_project_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "-".join(["sk", "proj", _rand_chars(rng, _URLSAFE, 64)])

    def openai_service_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "-".join(["sk", "svcacct", _rand_chars(rng, _URLSAFE, 64)])

    def openai_legacy_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "sk-" + _rand_chars(rng, _ALNUM, 48)

    def anthropic_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "-".join(["sk", "ant", "api03", _rand_chars(rng, _URLSAFE, 95)])

    def github_pat(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "".join(["gh", "p_"]) + _rand_chars(rng, _ALNUM, 36)

    def github_fine_grained_pat(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        prefix = "".join(["git", "hub_pat_"])
        return prefix + _rand_chars(rng, _ALNUM, 22) + "_" + _rand_chars(rng, _ALNUM, 59)

    def github_oauth_token(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "".join(["gh", "o_"]) + _rand_chars(rng, _ALNUM, 36)

    def aws_access_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "".join(["AK", "IA"]) + _rand_chars(rng, _UPPER_ALNUM, 16)

    def aws_temp_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return "".join(["AS", "IA"]) + _rand_chars(rng, _UPPER_ALNUM, 16)

    def aws_secret_key(self) -> str:
        rng: random.Random = getattr(self, "_rng")
        return _rand_chars(rng, _B64, 40)

    def pem_private_key(self, key_type: str = "RSA PRIVATE KEY") -> str:
        rng: random.Random = getattr(self, "_rng")
        dashes = "-" * 5
        header = f"{dashes}BEGIN {key_type}{dashes}"
        footer = f"{dashes}END {key_type}{dashes}"
        body = _rand_chars(rng, _B64, 64)
        return f"{header}\n{body}\n{footer}\n"

    def unknown_high_entropy_token(self, length: int = 32) -> str:
        rng: random.Random = getattr(self, "_rng")
        # Ensure at least one digit and one letter with high character diversity
        pool = list(_ALNUM)
        chars = [rng.choice(string.digits), rng.choice(string.ascii_letters)]
        chars.extend(rng.choice(pool) for _ in range(max(0, length - 2)))
        rng.shuffle(chars)
        return "".join(chars)


@pytest.fixture
def fake_secrets() -> FakeSecretFactory:
    """Provide a fresh deterministic fake-secret factory per test."""
    return FakeSecretFactory()
