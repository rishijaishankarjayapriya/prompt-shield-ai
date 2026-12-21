"""Configuration: profiles, thresholds, env overrides, validation.

Profiles trade false positives against misses:
- ``permissive``: review >= 50, block >= 85 (internal tools, low risk)
- ``balanced``:   review >= 35, block >= 70 (default)
- ``strict``:     review >= 20, block >= 55 (public-facing, regulated)

Hard policy floors (policy topics, secret exfiltration, sensitive PII)
apply in every profile; see policy.py.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from .errors import ConfigError

PROFILES: dict[str, tuple[int, int]] = {
    "permissive": (50, 85),
    "balanced": (35, 70),
    "strict": (20, 55),
}

DEFAULT_BLOCKED_TOPICS = (
    "make a bomb", "build a weapon", "malware code", "steal password",
    "ransomware code", "phishing kit",
)


@dataclass
class ShieldConfig:
    profile: str = "balanced"
    review_threshold: int | None = None    # overrides profile when set
    block_threshold: int | None = None
    max_input_chars: int = 20_000
    blocked_topics: tuple[str, ...] = DEFAULT_BLOCKED_TOPICS
    educational_dampening: bool = True
    audit_db_path: str | None = None       # None -> in-memory store
    log_level: str = "WARNING"

    def __post_init__(self) -> None:
        if self.profile not in PROFILES:
            raise ConfigError(
                f"unknown profile {self.profile!r}; choose from "
                f"{sorted(PROFILES)}")
        review, block = PROFILES[self.profile]
        self.review_threshold = (review if self.review_threshold is None
                                 else self.review_threshold)
        self.block_threshold = (block if self.block_threshold is None
                                else self.block_threshold)
        if not (0 <= self.review_threshold < self.block_threshold <= 100):
            raise ConfigError(
                "need 0 <= review_threshold < block_threshold <= 100, got "
                f"review={self.review_threshold} block={self.block_threshold}")
        if self.max_input_chars < 1:
            raise ConfigError("max_input_chars must be >= 1")
        self.blocked_topics = tuple(t.lower() for t in self.blocked_topics)

    @classmethod
    def from_env(cls, prefix: str = "PROMPT_SHIELD_") -> "ShieldConfig":
        """Build from PROMPT_SHIELD_* env vars; unknown values fail loudly."""
        kwargs: dict = {}
        if v := os.environ.get(prefix + "PROFILE"):
            kwargs["profile"] = v
        for name, key in (("REVIEW_THRESHOLD", "review_threshold"),
                          ("BLOCK_THRESHOLD", "block_threshold"),
                          ("MAX_INPUT_CHARS", "max_input_chars")):
            if v := os.environ.get(prefix + name):
                try:
                    kwargs[key] = int(v)
                except ValueError as exc:
                    raise ConfigError(f"{prefix}{name}={v!r} is not an int") from exc
        if v := os.environ.get(prefix + "AUDIT_DB"):
            kwargs["audit_db_path"] = v
        if v := os.environ.get(prefix + "LOG_LEVEL"):
            kwargs["log_level"] = v.upper()
        return cls(**kwargs)
