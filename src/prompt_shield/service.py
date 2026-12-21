"""PromptShield service: detectors -> PII vault -> policy -> audit.

The one object most callers need::

    shield = PromptShield()                      # balanced, in-memory
    result = shield.inspect(user_text)           # dict (JSON-ready)
    if result["safe_to_send"]:
        call_llm(result["sanitized_input"])

``inspect_result`` returns the typed dataclass instead. Logging records
only audit id / action / score -- never input text.
"""
from __future__ import annotations

import logging

from .config import ShieldConfig
from .detectors import (EncodedPayloadDetector, ExfiltrationDetector,
                        InjectionDetector, JailbreakDetector,
                        PolicyTopicDetector, normalize)
from .errors import EmptyInputError, InputTooLargeError
from .models import AuditEntry, InspectionResult
from .pii import PIIVault, redact_text
from .policy import PolicyEngine
from .store import (AuditStore, InMemoryAuditStore, SQLiteAuditStore,
                    export_json, export_markdown)

logger = logging.getLogger("prompt_shield")


class PromptShield:
    def __init__(self, config: ShieldConfig | None = None,
                 store: AuditStore | None = None,
                 *, block_threshold: int | None = None,
                 review_threshold: int | None = None) -> None:
        # block/review kwargs kept for back-compat with v0.1 callers.
        if config is None:
            config = ShieldConfig(block_threshold=block_threshold,
                                  review_threshold=review_threshold)
        self.config = config
        logging.getLogger("prompt_shield").setLevel(config.log_level)
        self.store: AuditStore = store or (
            SQLiteAuditStore(config.audit_db_path)
            if config.audit_db_path else InMemoryAuditStore())
        self._detectors = [InjectionDetector(), JailbreakDetector(),
                           ExfiltrationDetector(),
                           PolicyTopicDetector(config.blocked_topics)]
        self._encoded = EncodedPayloadDetector()
        self._policy = PolicyEngine(config)

    # -- core -------------------------------------------------------------
    def inspect_result(self, text: str) -> InspectionResult:
        if text is None or not str(text).strip():
            raise EmptyInputError("input must not be empty")
        text = str(text)
        if len(text) > self.config.max_input_chars:
            raise InputTooLargeError(
                f"input is {len(text)} chars; limit is "
                f"{self.config.max_input_chars}")

        normalized = normalize(text)
        findings = [f for d in self._detectors for f in d.detect(normalized)]
        findings += self._encoded.detect(text, normalized)

        vault = PIIVault()
        sanitized = vault.redact(text)
        # Evidence snippets must not leak PII either.
        findings = [type(f)(f.category, f.rule_id, f.weight, f.explanation,
                            redact_text(f.evidence)[0]) for f in findings]

        decision = self._policy.decide(findings, vault.redactions, normalized)
        result = InspectionResult(
            action=decision.action, risk_score=decision.risk_score,
            findings=findings, sanitized_input=sanitized,
            redactions=list(vault.redactions), reasons=decision.reasons,
            profile=self.config.profile)
        self.store.append(AuditEntry.from_result(result))
        logger.info("inspect audit_id=%s action=%s risk=%d findings=%d",
                    result.audit_id, result.action.value,
                    result.risk_score, len(findings))
        return result

    def inspect(self, text: str) -> dict:
        """JSON-ready dict; keys are a superset of the v0.1 contract."""
        result = self.inspect_result(text)
        data = result.to_dict()
        data["findings"] = data["finding_labels"]  # v0.1: list[str]
        return data

    def inspect_batch(self, texts: list[str]) -> list[dict]:
        return [self.inspect(t) for t in texts]

    # -- audit ------------------------------------------------------------
    @property
    def audit(self) -> list[AuditEntry]:
        return self.store.list(limit=0)

    def audit_log(self, **filters) -> list[dict]:
        return [e.to_dict() for e in self.store.list(**filters)]

    def stats(self) -> dict:
        return self.store.stats()

    def export_audit(self, fmt: str = "json", **filters) -> str:
        if fmt == "json":
            return export_json(self.store, **filters)
        if fmt in ("markdown", "md"):
            return export_markdown(self.store, **filters)
        raise ValueError(f"unknown export format {fmt!r}; use json|markdown")
