"""Append-only, hash-chained audit log.

Each entry stores the hash of the one before it, so any edit or deletion of a
past entry breaks the chain and `verify()` reports where. Entries never hold
memory content, only ids and outcomes.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from typing import Optional

from .schema import now

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.lock = threading.Lock()
        conn.execute(
            """CREATE TABLE IF NOT EXISTS audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                owner TEXT, entry TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL)"""
        )

    @staticmethod
    def _hash(prev: str, entry: str) -> str:
        return hashlib.sha256((prev + entry).encode()).hexdigest()

    def write(self, *, actor: str, acting_for: Optional[str], action: str, outcome: str,
              owner: Optional[str] = None, targets: list[str] | None = None,
              detail: dict | None = None) -> None:
        entry = json.dumps({
            "ts": now().isoformat(), "actor": actor, "acting_for": acting_for, "action": action,
            "outcome": outcome, "owner": owner, "targets": targets or [], "detail": detail or {},
        }, sort_keys=True)
        with self.lock:
            row = self.conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            self.conn.execute(
                "INSERT INTO audit(owner, entry, prev, hash) VALUES (?,?,?,?)",
                (owner, entry, prev, self._hash(prev, entry)),
            )

    def read(self, owner: str, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT seq, entry, hash FROM audit WHERE owner=? ORDER BY seq DESC LIMIT ?", (owner, limit)
        ).fetchall()
        return [{"seq": s, **json.loads(e), "hash": h} for s, e, h in rows]

    def verify(self) -> dict:
        prev = GENESIS
        for seq, entry, p, h in self.conn.execute("SELECT seq, entry, prev, hash FROM audit ORDER BY seq"):
            if p != prev or self._hash(p, entry) != h:
                return {"ok": False, "broken_at": seq}
            prev = h
        return {"ok": True, "head": prev}
