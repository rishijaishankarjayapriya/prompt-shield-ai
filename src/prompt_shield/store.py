"""Audit persistence: one protocol, in-memory and SQLite backends.

Audit entries contain only the sanitized preview, finding labels, and
scores -- never raw input or PII values -- so the store is safe to
export. ``export_json`` / ``export_markdown`` render exactly what is
stored; there is no hidden second copy.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol, runtime_checkable

from .errors import StoreError
from .models import AuditEntry


@runtime_checkable
class AuditStore(Protocol):
    def append(self, entry: AuditEntry) -> None: ...
    def list(self, *, action: str | None = None, min_score: int = 0,
             limit: int = 100) -> list[AuditEntry]: ...
    def stats(self) -> dict: ...
    def __len__(self) -> int: ...


def _stats(entries: list[AuditEntry]) -> dict:
    actions = Counter(e.action for e in entries)
    findings = Counter(f for e in entries for f in e.findings)
    scores = [e.risk_score for e in entries]
    return {
        "total": len(entries),
        "by_action": {a: actions.get(a, 0)
                      for a in ("allow", "review", "block")},
        "avg_risk_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
        "max_risk_score": max(scores) if scores else 0,
        "top_findings": findings.most_common(10),
    }


class InMemoryAuditStore:
    """Default. Process-local; lost on restart (documented, deliberate)."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._lock = threading.Lock()

    def append(self, entry: AuditEntry) -> None:
        with self._lock:
            self._entries.append(entry)

    def list(self, *, action=None, min_score=0, limit=100):
        with self._lock:
            rows = [e for e in self._entries
                    if (action is None or e.action == action)
                    and e.risk_score >= min_score]
        return rows[-limit:] if limit else rows

    def stats(self) -> dict:
        with self._lock:
            return _stats(list(self._entries))

    def __len__(self) -> int:
        return len(self._entries)


class SQLiteAuditStore:
    """Durable audit log via stdlib sqlite3. One table, JSON label lists."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        try:
            if self.path != ":memory:":
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.path, check_same_thread=False)
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS audit ("
                "id TEXT PRIMARY KEY, ts REAL, action TEXT, risk_score INT,"
                "findings TEXT, preview TEXT, pii_types TEXT, profile TEXT)")
            self._conn.commit()
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open audit db {self.path!r}: {exc}") from exc
        self._lock = threading.Lock()

    def append(self, entry: AuditEntry) -> None:
        try:
            with self._lock:
                self._conn.execute(
                    "INSERT OR REPLACE INTO audit VALUES (?,?,?,?,?,?,?,?)",
                    (entry.id, entry.ts, entry.action, entry.risk_score,
                     json.dumps(entry.findings), entry.preview,
                     json.dumps(entry.pii_types), entry.profile))
                self._conn.commit()
        except sqlite3.Error as exc:
            raise StoreError(f"audit write failed: {exc}") from exc

    def list(self, *, action=None, min_score=0, limit=100):
        query = "SELECT * FROM audit WHERE risk_score >= ?"
        params: list = [min_score]
        if action is not None:
            query += " AND action = ?"
            params.append(action)
        query += " ORDER BY ts DESC LIMIT ?"
        params.append(limit if limit else -1)
        try:
            with self._lock:
                rows = self._conn.execute(query, params).fetchall()
        except sqlite3.Error as exc:
            raise StoreError(f"audit read failed: {exc}") from exc
        entries = [AuditEntry(id=r[0], ts=r[1], action=r[2], risk_score=r[3],
                              findings=json.loads(r[4]), preview=r[5],
                              pii_types=json.loads(r[6]), profile=r[7])
                   for r in rows]
        return list(reversed(entries))  # chronological, like in-memory

    def stats(self) -> dict:
        return _stats(self.list(limit=0))

    def __len__(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def export_json(store: AuditStore, **filters) -> str:
    entries = store.list(**filters)
    return json.dumps({"exported_at": datetime.now(timezone.utc).isoformat(),
                       "stats": store.stats(),
                       "entries": [e.to_dict() for e in entries]}, indent=2)


def export_markdown(store: AuditStore, **filters) -> str:
    entries = store.list(**filters)
    stats = store.stats()
    lines = ["# Prompt Shield audit export", "",
             f"Exported: {datetime.now(timezone.utc).isoformat()}  ",
             f"Total: {stats['total']} · allow {stats['by_action']['allow']} · "
             f"review {stats['by_action']['review']} · "
             f"block {stats['by_action']['block']} · "
             f"avg risk {stats['avg_risk_score']}", "",
             "| time (UTC) | action | risk | findings | sanitized preview |",
             "|---|---|---|---|---|"]
    for e in entries:
        when = datetime.fromtimestamp(e.ts, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S")
        preview = e.preview.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {when} | {e.action} | {e.risk_score} | "
                     f"{', '.join(e.findings) or '-'} | {preview} |")
    lines += ["", "_Previews are PII-redacted before storage; raw input is "
              "never persisted._"]
    return "\n".join(lines) + "\n"
