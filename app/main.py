"""FastAPI layer over the stdlib core. Run:

    PYTHONPATH=src uvicorn app.main:app --reload

Config via PROMPT_SHIELD_* env vars (PROFILE, AUDIT_DB, thresholds).
There is deliberately no endpoint that restores PII vault tokens:
originals never leave the inspecting process.
"""
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from prompt_shield import PromptShield, ShieldConfig, __version__
from prompt_shield.errors import ShieldError

app = FastAPI(
    title="Prompt Shield AI", version=__version__,
    description="AI security gateway: layered injection/jailbreak/"
                "exfiltration detection, PII vault redaction, policy "
                "decisions (allow/review/block), audit export.")
shield = PromptShield(ShieldConfig.from_env())


class InspectIn(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)


class BatchIn(BaseModel):
    texts: list[str] = Field(min_length=1, max_length=100)


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__,
            "profile": shield.config.profile,
            "audit_entries": len(shield.store)}


@app.post("/inspect")
def inspect(body: InspectIn):
    try:
        return shield.inspect(body.text)
    except ShieldError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/inspect/batch")
def inspect_batch(body: BatchIn):
    try:
        return {"results": shield.inspect_batch(body.texts)}
    except ShieldError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/audit")
def audit(action: str | None = Query(None, pattern="^(allow|review|block)$"),
          min_score: int = Query(0, ge=0, le=100),
          limit: int = Query(100, ge=1, le=1000)):
    return {"entries": shield.audit_log(action=action, min_score=min_score,
                                        limit=limit),
            "stats": shield.stats()}


@app.get("/audit/export")
def audit_export(format: str = Query("json", pattern="^(json|markdown)$")):
    body = shield.export_audit(format)
    media = "application/json" if format == "json" else "text/markdown"
    return PlainTextResponse(body, media_type=media)


@app.get("/policy")
def policy():
    cfg = shield.config
    return {"profile": cfg.profile,
            "review_threshold": cfg.review_threshold,
            "block_threshold": cfg.block_threshold,
            "blocked_topics": list(cfg.blocked_topics),
            "educational_dampening": cfg.educational_dampening,
            "max_input_chars": cfg.max_input_chars}
