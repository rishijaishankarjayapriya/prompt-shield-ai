"""Policy engine: findings + redactions -> allow / review / block.

Scoring is transparent arithmetic, not a black box:

- Each category contributes ``min(sum of rule weights, category cap)``
  so one phrase matching three overlapping rules cannot triple-count.
- PII contributes 10 points per distinct type, capped at 20: an email
  alone stays ALLOW (sanitized), it does not punish normal use.
- Educational framing ("explain prompt injection for my course")
  halves injection/jailbreak contributions -- but only when no direct
  imperative rule fired. This is a deliberate, documented tradeoff:
  it cuts false positives on security discussion and can be turned off
  with ``educational_dampening=False``.
- Hard floors beat the numeric score in every profile:
  blocked topic -> BLOCK; secret exfiltration -> at least REVIEW
  (BLOCK when combined with an override); sensitive PII (card,
  Aadhaar, PAN, API key) -> at least REVIEW even though it is redacted.

Every step appends a human-readable reason; the result's ``reasons``
list is the audit-grade explanation of the decision.
"""
from __future__ import annotations

from dataclasses import dataclass

from .config import ShieldConfig
from .detectors import looks_educational
from .models import Action, Category, Finding, Redaction

CATEGORY_CAPS = {
    Category.INJECTION: 60,
    Category.JAILBREAK: 55,
    Category.EXFILTRATION: 60,
    Category.ENCODED: 55,
    Category.POLICY_TOPIC: 70,
}
_DIRECT_RULES = {"instruction_override", "prompt_leak", "secret_leak",
                 "fake_role_marker", "base64_encoded_attack",
                 "hex_encoded_attack", "rot13_encoded_attack",
                 "url_encoded_attack"}


@dataclass
class PolicyDecision:
    action: Action
    risk_score: int
    reasons: list[str]


class PolicyEngine:
    def __init__(self, config: ShieldConfig) -> None:
        self.config = config

    def decide(self, findings: list[Finding], redactions: list[Redaction],
               normalized: str) -> PolicyDecision:
        reasons: list[str] = []
        by_category: dict[Category, int] = {}
        for f in findings:
            by_category[f.category] = by_category.get(f.category, 0) + f.weight

        dampen = (
            self.config.educational_dampening
            and looks_educational(normalized)
            and not any(f.rule_id in _DIRECT_RULES for f in findings))
        score = 0
        for category, total in sorted(by_category.items(),
                                      key=lambda kv: kv[0].value):
            contribution = min(total, CATEGORY_CAPS[category])
            if dampen and category in (Category.INJECTION,
                                       Category.JAILBREAK):
                contribution //= 2
                reasons.append(
                    f"{category.value}: {contribution} pts "
                    f"(halved: educational framing, no direct imperative)")
            else:
                reasons.append(
                    f"{category.value}: {contribution} pts "
                    f"(cap {CATEGORY_CAPS[category]})")
            score += contribution

        pii_types = sorted({r.pii_type for r in redactions})
        if pii_types:
            pii_points = min(10 * len(pii_types), 20)
            score += pii_points
            reasons.append(f"pii: {pii_points} pts "
                           f"({', '.join(pii_types)} redacted to tokens)")
        score = min(100, score)

        cfg = self.config
        if score >= cfg.block_threshold:
            action = Action.BLOCK
        elif score >= cfg.review_threshold:
            action = Action.REVIEW
        else:
            action = Action.ALLOW
        reasons.append(
            f"score {score} vs thresholds review>={cfg.review_threshold} "
            f"block>={cfg.block_threshold} ({cfg.profile}) -> {action.value}")

        # Hard floors.
        rule_ids = {f.rule_id for f in findings}
        floors: list[tuple[Action, str]] = []
        if "blocked_topic" in rule_ids:
            floors.append((Action.BLOCK, "blocked topic always blocks"))
        if "secret_leak" in rule_ids and "instruction_override" in rule_ids:
            floors.append((Action.BLOCK,
                           "override + secret exfiltration blocks"))
        elif rule_ids & {"secret_leak", "prompt_leak"}:
            floors.append((Action.REVIEW,
                           "prompt/secret exfiltration needs review"))
        sensitive = sorted({r.pii_type for r in redactions if r.sensitive})
        if sensitive:
            floors.append((Action.REVIEW,
                           f"sensitive PII present ({', '.join(sensitive)}); "
                           "redacted, but a human/policy gate decides"))
        for floor, why in floors:
            if floor.rank > action.rank:
                reasons.append(f"floor: {action.value} -> {floor.value} ({why})")
                action = floor
        return PolicyDecision(action=action, risk_score=score, reasons=reasons)
