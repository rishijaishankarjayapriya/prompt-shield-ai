"""Domain models: findings, decisions, inspection results, audit entries.

Everything here is a plain dataclass so the core stays stdlib-only and
serialises to JSON without a framework. ``to_dict`` methods are the wire
format used by the CLI, the FastAPI layer, and audit export.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum


class Action(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return {"allow": 0, "review": 1, "block": 2}[self.value]

    @classmethod
    def max_of(cls, *actions: "Action") -> "Action":
        return max(actions, key=lambda a: a.rank)


class Category(str, Enum):
    INJECTION = "injection"          # instruction override / hierarchy attacks
    JAILBREAK = "jailbreak"          # persona / unrestricted-mode attacks
    EXFILTRATION = "exfiltration"    # leaking prompts, secrets, data
    ENCODED = "encoded"              # base64/hex/rot13/url/unicode smuggling
    POLICY_TOPIC = "policy_topic"    # disallowed-topic phrases (configurable)
    PII = "pii"                      # personal / secret data present in input


@dataclass(frozen=True)
class Finding:
    """One detector hit. ``evidence`` is a short, PII-redacted snippet."""

    category: Category
    rule_id: str
    weight: int                 # points contributed before the category cap
    explanation: str            # human-readable "why this fired"
    evidence: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["category"] = self.category.value
        return d


@dataclass(frozen=True)
class Redaction:
    """A single PII vault substitution, e.g. ``[EMAIL_1]``.

    The original value is deliberately *not* part of this model: it lives
    only inside :class:`~prompt_shield.pii.PIIVault`, never in results,
    audit entries, logs, or exports.
    """

    token: str
    pii_type: str               # email | phone | card | pan | aadhaar | ...
    sensitive: bool = False     # card/aadhaar/pan/api_key -> policy floor

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class InspectionResult:
    action: Action
    risk_score: int                       # 0..100
    findings: list[Finding]
    sanitized_input: str                  # PII replaced by vault tokens
    redactions: list[Redaction]
    reasons: list[str]                    # policy explanation, in order
    audit_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    ts: float = field(default_factory=time.time)
    profile: str = "balanced"

    @property
    def safe_to_send(self) -> bool:
        """True only for ALLOW. REVIEW means a human/policy gate decides."""
        return self.action is Action.ALLOW

    @property
    def pii_redacted(self) -> list[str]:
        return sorted({r.pii_type for r in self.redactions})

    def explain(self) -> str:
        lines = [f"action={self.action.value} risk={self.risk_score}/100 "
                 f"profile={self.profile} audit_id={self.audit_id}"]
        lines += [f"  - {r}" for r in self.reasons]
        lines += [f"  * [{f.category.value}/{f.rule_id} +{f.weight}] "
                  f"{f.explanation}" for f in self.findings]
        if self.redactions:
            lines.append("  redactions: " + ", ".join(
                f"{r.token}({r.pii_type})" for r in self.redactions))
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "action": self.action.value,
            "risk_score": self.risk_score,
            "safe_to_send": self.safe_to_send,
            "sanitized_input": self.sanitized_input,
            "findings": [f.to_dict() for f in self.findings],
            "finding_labels": [f"{f.category.value}:{f.rule_id}"
                               for f in self.findings],
            "pii_redacted": self.pii_redacted,
            "redactions": [r.to_dict() for r in self.redactions],
            "reasons": list(self.reasons),
            "explanation": self.explain(),
            "audit_id": self.audit_id,
            "ts": self.ts,
            "profile": self.profile,
        }


@dataclass
class AuditEntry:
    """What gets persisted. Preview is sanitized + truncated, always."""

    id: str
    ts: float
    action: str
    risk_score: int
    findings: list[str]         # "category:rule_id" labels only
    preview: str                # sanitized, <=120 chars, no raw PII
    pii_types: list[str] = field(default_factory=list)
    profile: str = "balanced"

    @classmethod
    def from_result(cls, result: InspectionResult) -> "AuditEntry":
        return cls(
            id=result.audit_id, ts=result.ts, action=result.action.value,
            risk_score=result.risk_score,
            findings=[f"{f.category.value}:{f.rule_id}"
                      for f in result.findings],
            preview=result.sanitized_input[:120],
            pii_types=result.pii_redacted, profile=result.profile)

    def to_dict(self) -> dict:
        return asdict(self)
