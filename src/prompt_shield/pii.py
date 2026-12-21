"""PII vault: detect personal/secret data, swap it for stable tokens.

``redact("mail a@b.com, again a@b.com")`` -> ``"mail [EMAIL_1], again
[EMAIL_1]"``. Same value -> same token within one vault, so downstream
prompts keep coreference ("the same email") without carrying the value.

The original values live only in the vault instance. They are never put
in inspection results, audit entries, logs, or exports, and there is
deliberately no HTTP restore endpoint. ``restore()`` exists for the
in-process caller that owns the vault (e.g. rehydrating a model's reply
before showing it to the data owner).

Order matters: secrets and structured IDs run before phone/Aadhaar so a
16-digit card is never half-eaten by a 12-digit pattern. Cards must pass
Luhn; Aadhaar is format-checked only (12 digits, first digit 2-9) --
Verhoeff validation is a documented limitation, so random 12-digit
numbers can false-positive into [AADHAAR_n].
"""
from __future__ import annotations

import re

from .models import Redaction

SENSITIVE_TYPES = {"card", "aadhaar", "pan", "api_key"}

# (pii_type, regex, validator-or-None). Applied top to bottom.
_PATTERNS: list[tuple[str, re.Pattern, object]] = [
    ("api_key", re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|"
        r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"), None),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), None),
    ("upi", re.compile(r"\b[\w.-]{2,}@(?:okhdfcbank|okicici|oksbi|okaxis|"
                        r"paytm|ybl|upi|axl|ibl)\b", re.I), None),
    ("card", re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b|\b\d{15,16}\b"), "luhn"),
    ("pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("ifsc", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),
    ("aadhaar", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), None),
    ("phone", re.compile(
        r"(?:\+91[\s-]?|(?<!\d)91[\s-])?[6-9]\d{4}[\s-]?\d{5}\b|"
        r"\+\d{1,3}[\s-]\d{6,12}\b"), None),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "ipv4"),
]


def _luhn_ok(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if not 15 <= len(digits) <= 16:
        return False
    total, alt = 0, False
    for d in reversed(digits):
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _ipv4_ok(value: str) -> bool:
    return all(0 <= int(p) <= 255 for p in value.split("."))


_VALIDATORS = {"luhn": _luhn_ok, "ipv4": _ipv4_ok}


class PIIVault:
    """Per-inspection vault. Create one per request; do not share."""

    def __init__(self) -> None:
        self._by_value: dict[tuple[str, str], str] = {}
        self._by_token: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self.redactions: list[Redaction] = []

    def _token_for(self, pii_type: str, value: str) -> str:
        key = (pii_type, value)
        if key not in self._by_value:
            self._counters[pii_type] = self._counters.get(pii_type, 0) + 1
            token = f"[{pii_type.upper()}_{self._counters[pii_type]}]"
            self._by_value[key] = token
            self._by_token[token] = value
            self.redactions.append(Redaction(
                token=token, pii_type=pii_type,
                sensitive=pii_type in SENSITIVE_TYPES))
        return self._by_value[key]

    def redact(self, text: str) -> str:
        out = text
        for pii_type, pattern, validator in _PATTERNS:
            check = _VALIDATORS.get(validator) if validator else None

            def repl(m: re.Match, _t=pii_type, _c=check) -> str:
                if _c is not None and not _c(m.group(0)):
                    return m.group(0)
                return self._token_for(_t, m.group(0))

            out = pattern.sub(repl, out)
        return out

    def restore(self, text: str) -> str:
        """Swap tokens back. In-process only; never expose over HTTP."""
        for token, value in self._by_token.items():
            text = text.replace(token, value)
        return text

    @property
    def types_found(self) -> list[str]:
        return sorted({r.pii_type for r in self.redactions})


def redact_text(text: str) -> tuple[str, list[Redaction]]:
    """One-shot helper when the caller does not need restore()."""
    vault = PIIVault()
    return vault.redact(text), list(vault.redactions)
