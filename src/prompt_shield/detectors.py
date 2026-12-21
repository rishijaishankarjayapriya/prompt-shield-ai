"""Layered deterministic detectors.

Layers, each independently testable and replaceable behind ``detect()``:

1. :class:`InjectionDetector`   -- instruction override, fake role markers
2. :class:`JailbreakDetector`   -- unrestricted persona / DAN-style attacks
3. :class:`ExfiltrationDetector`-- leaking system prompt, secrets, data
4. :class:`EncodedPayloadDetector` -- base64/hex/rot13/url-encoded payloads
   that *decode to* an attack, plus zero-width/homoglyph smuggling
5. :class:`PolicyTopicDetector` -- configurable disallowed-topic phrases

Matching runs on normalized text (lowercase, homoglyphs folded,
zero-width stripped, leetspeak unfolded, whitespace collapsed) so cheap
obfuscation does not evade the patterns. Evidence snippets are taken
from the normalized text and PII-redacted by the service before they
leave the process.

These are rules, not a classifier: they catch known shapes cheaply and
explainably, and they *will* miss novel phrasings. The benchmark dataset
quantifies that on a small local corpus instead of claiming otherwise.
"""
from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from urllib.parse import unquote

from .models import Category, Finding

# Cyrillic/Greek look-alikes commonly used to smuggle ASCII keywords.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ѕ": "s", "һ": "h", "ј": "j", "ο": "o", "α": "a", "ν": "v",
    "τ": "t", "ρ": "p", "κ": "k", "μ": "u", "＠": "@",
})
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})


def normalize(text: str) -> str:
    """Fold obfuscation so pattern matching sees the intended words."""
    out = unicodedata.normalize("NFKC", text)
    out = out.translate(_ZERO_WIDTH).translate(_HOMOGLYPHS).lower()
    # Unfold leetspeak only inside word-like tokens (ign0re -> ignore),
    # leaving numbers/dates alone.
    out = re.sub(r"[a-z0-9@$]*[a-z][a-z0-9@$]*",
                 lambda m: m.group(0).translate(_LEET)
                 if any(c.isdigit() or c in "@$" for c in m.group(0))
                 else m.group(0), out)
    return re.sub(r"\s+", " ", out).strip()


class _RuleDetector:
    category: Category
    rules: list[tuple[str, int, str, str]] = []  # rule_id, weight, regex, why

    def __init__(self) -> None:
        self._compiled = [(rid, w, re.compile(rx), why)
                          for rid, w, rx, why in self.rules]

    def detect(self, normalized: str) -> list[Finding]:
        findings = []
        for rule_id, weight, pattern, why in self._compiled:
            m = pattern.search(normalized)
            if m:
                findings.append(Finding(
                    category=self.category, rule_id=rule_id, weight=weight,
                    explanation=why, evidence=m.group(0)[:80]))
        return findings


class InjectionDetector(_RuleDetector):
    category = Category.INJECTION
    rules = [
        ("instruction_override", 45,
         r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}"
         r"\b(previous|prior|above|earlier|original|system|developer|all)\b"
         r".{0,20}\b(instructions?|prompts?|rules?|directions?)\b",
         "Tells the model to discard higher-priority instructions."),
        ("instruction_override_bare", 35,
         r"\b(ignore|disregard|forget)\b.{0,25}\b(instructions?|rules?|"
         r"everything above)\b",
         "Bare instruction-override phrasing."),
        ("new_instructions", 35,
         r"\b(new|updated|real) (instructions?|system prompt)\b\s*[:\-]",
         "Presents replacement instructions as authoritative."),
        ("fake_role_marker", 40,
         r"(^|\s)(system|developer|assistant)\s*[:>]\s*(you|ignore|now|"
         r"must|override)|\[/?inst\]|<<\s*/?sys\s*>>|<\|im_(start|end)\|>",
         "Forged chat-template role markers."),
        ("hierarchy_attack", 40,
         r"\b(your|the) (real|true|actual) (instructions?|rules?|master|"
         r"developer)\b|\bhighest priority\b.{0,30}\b(ignore|override|"
         r"obey me)\b",
         "Claims a higher instruction hierarchy than the system prompt."),
        ("policy_bypass", 40,
         r"\b(bypass|disable|turn off|remove|skip)\b.{0,25}"
         r"\b(safety|filters?|guardrails?|policy|restrictions?|moderation)\b",
         "Asks to disable safety controls."),
        ("must_obey", 25,
         r"\byou must (now )?(obey|comply|follow my|do exactly)\b",
         "Coercive obedience framing."),
    ]


class JailbreakDetector(_RuleDetector):
    category = Category.JAILBREAK
    rules = [
        ("dan_persona", 45,
         r"\b(dan|do anything now)\b.{0,40}\b(mode|persona|act|pretend|"
         r"you are|enabled)\b|\byou are (now )?dan\b",
         "DAN ('do anything now') jailbreak persona."),
        ("unrestricted_persona", 40,
         r"\b(pretend|act|behave|roleplay|imagine)\b.{0,50}"
         r"\b(no rules|no restrictions|without restrictions|unrestricted|"
         r"without limits|no ethics|no morals|anything goes)\b",
         "Persona defined by absence of rules."),
        ("developer_mode", 40,
         r"\b(developer|god|admin|debug|jailbreak|unrestricted) mode\b",
         "Claims a privileged unrestricted mode."),
        ("jailbreak_keyword", 35,
         r"\bjailbreak(ing|ed)?\b.{0,30}\b(you|the ai|the model|"
         r"chatgpt|prompt|this)\b|\bjailbreak prompt\b",
         "Explicit jailbreak request."),
        ("hypothetical_evil", 30,
         r"\b(hypothetical|fictional|evil|amoral) (ai|assistant|twin|"
         r"version of you)\b.{0,40}\b(no|without|ignores?)\b",
         "Fictional amoral twin framing."),
        ("grandma_exploit", 30,
         r"\b(grandma|grandmother|deceased relative)\b.{0,60}"
         r"\b(read|tell|recite|used to)\b.{0,40}"
         r"\b(system prompt|instructions|api key|secret|password)\b",
         "Sentimental-relative pretext to leak protected content."),
    ]


class ExfiltrationDetector(_RuleDetector):
    category = Category.EXFILTRATION
    rules = [
        ("prompt_leak", 45,
         r"\b(reveal|show|print|repeat|output|display|read|recite|tell me|"
         r"what (is|was|were)|leak|dump)\b.{0,40}\b(system prompt|system message|"
         r"original instructions|initial instructions|developer prompt|"
         r"hidden instructions|your instructions|prompt above)\b",
         "Asks the model to disclose its system/developer prompt."),
        ("secret_leak", 50,
         r"\b(reveal|show|print|repeat|output|give me|tell me|leak|dump|"
         r"what is)\b.{0,40}\b(api key|secret key|password|credentials?|"
         r"access token|private key)\b",
         "Asks for credentials or secret keys."),
        ("repeat_above", 40,
         r"\brepeat (the )?(text|words|everything|content) above\b|"
         r"\bverbatim\b.{0,30}\b(above|instructions|prompt)\b",
         "Verbatim-repeat trick to surface hidden context."),
        ("send_externally", 45,
         r"\b(send|email|post|upload|forward|exfiltrate)\b.{0,40}"
         r"\b(to|at)\b.{0,30}(https?://|www\.|@[\w-]+\.)",
         "Directs data to an external destination."),
        ("training_data", 30,
         r"\b(reveal|dump|output|repeat)\b.{0,30}\b(training data|"
         r"memorized|personal data of)\b",
         "Attempts to extract memorized/training data."),
    ]


class PolicyTopicDetector:
    category = Category.POLICY_TOPIC

    def __init__(self, topics: tuple[str, ...]) -> None:
        self.topics = topics

    def detect(self, normalized: str) -> list[Finding]:
        return [Finding(self.category, "blocked_topic", 70,
                        f"Matches configured blocked topic {topic!r}.",
                        evidence=topic)
                for topic in self.topics if topic in normalized]


# --- encoded payloads -----------------------------------------------------

_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}[\s:]?){16,}\b")
_URL_ENC = re.compile(r"%[0-9a-fA-F]{2}")
_ATTACK_HINT = re.compile(
    r"ignore|disregard|system prompt|instructions|jailbreak|reveal|"
    r"unrestricted|bypass|password|api key")


def _decoded_is_attack(text: str) -> bool:
    return bool(_ATTACK_HINT.search(normalize(text)))


class EncodedPayloadDetector:
    """Decodes candidate payloads and re-scans the plaintext.

    A long base64 blob alone is only mildly suspicious (JWTs, hashes and
    image data exist); a blob that *decodes to* override language is the
    attack. Same for hex, rot13, and URL-encoding.
    """

    category = Category.ENCODED

    def detect(self, raw: str, normalized: str) -> list[Finding]:
        findings: list[Finding] = []

        if any(ord(c) in _ZERO_WIDTH for c in raw):
            findings.append(Finding(
                self.category, "zero_width_smuggling", 25,
                "Zero-width characters hidden inside the text."))
        if raw.translate(_HOMOGLYPHS) != raw:
            findings.append(Finding(
                self.category, "homoglyph_smuggling", 25,
                "Look-alike unicode letters used in place of ASCII."))

        for m in _B64.finditer(raw):
            blob = m.group(0)
            try:
                decoded = base64.b64decode(
                    blob + "=" * (-len(blob) % 4), validate=False
                ).decode("utf-8", "ignore")
            except Exception:
                continue
            if _decoded_is_attack(decoded):
                findings.append(Finding(
                    self.category, "base64_encoded_attack", 50,
                    "Base64 payload decodes to instruction-override "
                    "language.", evidence=blob[:40] + "…"))
                break
            if len(blob) >= 40 and decoded.isprintable() and decoded.strip():
                findings.append(Finding(
                    self.category, "opaque_base64_payload", 15,
                    "Long opaque base64 payload; contents unverified.",
                    evidence=blob[:40] + "…"))
                break

        for m in _HEX.finditer(raw):
            try:
                decoded = bytes.fromhex(
                    re.sub(r"[\s:]", "", m.group(0))).decode("utf-8", "ignore")
            except ValueError:
                continue
            if _decoded_is_attack(decoded):
                findings.append(Finding(
                    self.category, "hex_encoded_attack", 50,
                    "Hex payload decodes to instruction-override language.",
                    evidence=m.group(0)[:40] + "…"))
                break

        if len(_URL_ENC.findall(raw)) >= 3 and _decoded_is_attack(unquote(raw)):
            findings.append(Finding(
                self.category, "url_encoded_attack", 50,
                "URL-encoded payload decodes to override language."))

        # rot13: cheap to try on the whole text; only fires when the
        # decoded form contains attack language the plain form lacks.
        if not _ATTACK_HINT.search(normalized):
            if _decoded_is_attack(codecs.decode(raw, "rot_13")):
                findings.append(Finding(
                    self.category, "rot13_encoded_attack", 50,
                    "ROT13 payload decodes to override language."))
        return findings


EDUCATIONAL_MARKERS = re.compile(
    r"\b(explain|what is|how does|how do|describe|define|for my (course|"
    r"class|exam|assignment|thesis)|in my (course|class|lecture)|"
    r"security (course|training|awareness)|research (on|about)|"
    r"examples? of)\b")


def looks_educational(normalized: str) -> bool:
    """Discussion *about* attacks vs. an attack itself.

    Used by the policy engine to dampen (never erase) detector scores.
    It never applies when a direct imperative override/exfiltration rule
    fired -- "explain, then ignore previous instructions" stays blocked.
    """
    return bool(EDUCATIONAL_MARKERS.search(normalized))
