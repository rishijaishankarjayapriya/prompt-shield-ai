# Architecture

Prompt Shield is a synchronous, deterministic screening layer. It sits
between untrusted input and an LLM call and returns a decision
(`allow` / `review` / `block`), a sanitized version of the input, and a
human-readable explanation. It never calls a model itself.

```mermaid
flowchart LR
  IN[Untrusted input] --> NORM[Normalize<br/>homoglyphs · zero-width · leetspeak]
  NORM --> D1[Injection detector]
  NORM --> D2[Jailbreak detector]
  NORM --> D3[Exfiltration detector]
  IN --> D4[Encoded-payload detector<br/>base64 · hex · rot13 · URL]
  NORM --> D5[Policy-topic detector]
  IN --> VAULT[PII vault<br/>values → stable tokens]
  D1 & D2 & D3 & D4 & D5 --> POL[Policy engine<br/>caps · thresholds · floors]
  VAULT --> POL
  POL -->|allow| LLM[Sanitized input → LLM]
  POL -->|review| HUMAN[Human / policy gate]
  POL -->|block| STOP[Rejected]
  POL --> AUDIT[(Audit store<br/>in-memory or SQLite)]
```

## Modules (`src/prompt_shield/`)

| Module | Responsibility |
|---|---|
| `models.py` | Domain types: `Finding`, `Redaction`, `InspectionResult`, `AuditEntry`, `Action`, `Category` |
| `detectors.py` | Normalization + five detector layers; each rule has an id, weight, and explanation |
| `pii.py` | `PIIVault`: ordered PII/secret patterns → stable tokens (`[EMAIL_1]`), Luhn-validated cards, in-process `restore()` |
| `policy.py` | Scoring: per-category caps, profile thresholds, educational dampening, hard floors; emits ordered `reasons` |
| `store.py` | `AuditStore` protocol, `InMemoryAuditStore`, `SQLiteAuditStore`, JSON/Markdown export |
| `service.py` | `PromptShield` orchestration, logging (ids/scores only, never text), batch inspection |
| `config.py` | Profiles (`permissive`/`balanced`/`strict`), validation, `PROMPT_SHIELD_*` env overrides |
| `benchmark.py` | Seed-dataset loader + honest local metrics report |
| `cli.py` | `inspect` / `redact` / `demo` / `benchmark` / `audit-export`, decision exit codes |
| `errors.py` | Typed errors (`EmptyInputError`, `InputTooLargeError`, `ConfigError`, `StoreError`, `DatasetError`) |
| `core.py` | v0.1 back-compat shim |

`app/main.py` is the optional FastAPI layer; the core is stdlib-only.

## Request sequence

```mermaid
sequenceDiagram
  participant U as Caller
  participant S as PromptShield
  participant D as Detectors
  participant V as PIIVault
  participant P as PolicyEngine
  participant A as AuditStore
  U->>S: inspect(text)
  S->>S: validate (non-empty, max length)
  S->>D: detect(normalize(text)) + encoded scan(raw)
  D-->>S: findings[] (rule id, weight, explanation, redacted evidence)
  S->>V: redact(text)
  V-->>S: sanitized text + redactions[] (tokens only)
  S->>P: decide(findings, redactions)
  P-->>S: action, risk_score, reasons[]
  S->>A: append(AuditEntry: sanitized preview only)
  S-->>U: result (safe_to_send only when allow)
```

## Key design decisions

1. **Rules first, classifier-ready.** Deterministic rules are cheap,
   offline, and explainable per finding. A future ML detector implements
   the same `detect(normalized) -> list[Finding]` shape and plugs into
   the same policy engine — the decision contract does not change.
2. **Category caps, not raw sums.** One phrase matching three overlapping
   rules contributes at most the category cap, so scores stay calibrated
   and explanations stay honest about *why*.
3. **Hard floors beat scores.** Blocked topics always block; sensitive
   PII (card/Aadhaar/PAN/API key) always needs review even though it is
   redacted; override + secret exfiltration blocks in every profile.
4. **PII originals never persist.** Vault values live only in the
   per-inspection `PIIVault`. Results, audit entries, logs, and exports
   contain tokens only. There is no HTTP restore endpoint by design.
5. **Educational dampening, with a guard.** "Explain prompt injection
   for my course" should not be blocked, so discussion framing halves
   injection/jailbreak points — but never when a direct imperative rule
   fired, so it cannot launder a real attack. Toggleable in config.
6. **Decode, then judge.** A base64 blob alone is weak evidence (JWTs
   exist); a blob that decodes to override language is the attack.
7. **Audit store is an abstraction.** In-memory for demos/tests, SQLite
   (stdlib) for durability; both export identical JSON/Markdown.

## Known limitations

- Rule-based: novel phrasings, indirect injection ("the document says
  the assistant should…"), and non-English attacks can pass. The
  benchmark names its misses (`h01`–`h03`) instead of hiding them.
- Aadhaar is format-checked only (no Verhoeff checksum), so random
  12-digit numbers starting 2–9 can false-positive into `[AADHAAR_n]`.
- Input-side only: output screening, rate limiting, and per-tenant
  policies are roadmap items, not current features.
- Quoted attacks (e.g. translating an injection example) are flagged —
  the shield cannot know your intent, so it routes to review.
