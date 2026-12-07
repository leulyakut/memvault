"""Storage tiers.

* Hot: an in-process LRU of decrypted records (sub-millisecond reads).
* Warm: SQLite with metadata in clear columns for fast filtering, content
  encrypted per owner, embeddings packed as float32 for similarity search.

The `Store` class is the only place that touches the database, so swapping in
Postgres + pgvector (or any other backend) means re-implementing this file.
"""
from __future__ import annotations

import array
import json
import sqlite3
import threading
from collections import OrderedDict
from datetime import datetime
from typing import Iterable, Optional

from .crypto import KeyStore

try:
    import numpy as _np
except ImportError:  # pure-Python fallback
    _np = None
from .schema import Grant, MemoryRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    owner TEXT NOT NULL,
    team TEXT,
    type TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    tags TEXT NOT NULL,
    meta TEXT NOT NULL,          -- record fields except content (JSON)
    content BLOB NOT NULL,       -- encrypted with the owner's data key
    embedding BLOB NOT NULL,     -- float32 vector
    expires_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_mem_owner ON memories(scope, owner);
CREATE TABLE IF NOT EXISTS history (
    id TEXT NOT NULL, version INTEGER NOT NULL, meta TEXT NOT NULL, content BLOB NOT NULL,
    PRIMARY KEY (id, version)
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY, grantor TEXT NOT NULL, grantee TEXT NOT NULL, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_grant_grantee ON grants(grantee);
"""


def _pack(v: list[float]) -> bytes:
    return array.array("f", v).tobytes()


def _unpack(b: bytes) -> list[float]:
    a = array.array("f")
    a.frombytes(b)
    return a.tolist()


class HotCache:
    def __init__(self, size: int = 2048):
        self.size = size
        self._d: OrderedDict[str, tuple[MemoryRecord, list[float]]] = OrderedDict()

    def get(self, key: str):
        item = self._d.get(key)
        if item is not None:
            self._d.move_to_end(key)
        return item

    def put(self, key: str, value) -> None:
        self._d[key] = value
        self._d.move_to_end(key)
        while len(self._d) > self.size:
            self._d.popitem(last=False)

    def drop(self, key: str) -> None:
        self._d.pop(key, None)


class VectorIndex:
    """Warm tier in RAM: per-(scope, owner) matrix of embeddings plus content-free
    metadata. Ranking and access checks run here; only the top results get decrypted."""

    def __init__(self, loader):
        self._load = loader            # (scope, owner) -> list[(id, meta_record, embedding)]
        self._parts: dict[tuple[str, str], dict] = {}

    def _part(self, scope: str, owner: str) -> dict:
        key = (scope, owner)
        if key not in self._parts:
            rows = self._load(scope, owner)
            self._parts[key] = {"ids": [r[0] for r in rows], "meta": {r[0]: r[1] for r in rows},
                                "vecs": {r[0]: r[2] for r in rows}, "mat": None}
        return self._parts[key]

    def upsert(self, scope: str, owner: str, mem_id: str, meta: MemoryRecord, emb: list[float]) -> None:
        if (scope, owner) not in self._parts:
            return  # loaded lazily on first search
        part = self._parts[(scope, owner)]
        if mem_id not in part["meta"]:
            part["ids"].append(mem_id)
        part["meta"][mem_id], part["vecs"][mem_id], part["mat"] = meta, emb, None

    def remove(self, scope: str, owner: str, mem_id: str) -> None:
        part = self._parts.get((scope, owner))
        if part and mem_id in part["meta"]:
            part["ids"].remove(mem_id)
            del part["meta"][mem_id], part["vecs"][mem_id]
            part["mat"] = None

    def drop_owner(self, scope: str, owner: str) -> None:
        self._parts.pop((scope, owner), None)

    def search(self, scope: str, owner: str, q: list[float]):
        """Yield (score, meta_record) best first."""
        part = self._part(scope, owner)
        if not part["ids"]:
            return
        if _np is not None:
            if part["mat"] is None:
                part["mat"] = _np.asarray([part["vecs"][i] for i in part["ids"]], dtype=_np.float32)
            scores = part["mat"] @ _np.asarray(q, dtype=_np.float32)
            order = _np.argsort(-scores)
            for j in order:
                yield float(scores[j]), part["meta"][part["ids"][j]]
        else:
            scored = sorted(((sum(a * b for a, b in zip(part["vecs"][i], q)), i) for i in part["ids"]),
                            reverse=True)
            for sc, i in scored:
                yield sc, part["meta"][i]


class Store:
    def __init__(self, path: str = "memvault.db", master_key: bytes | None = None, cache_size: int = 2048):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.keys = KeyStore(self.conn, master_key)
        self.hot = HotCache(cache_size)
        self.index = VectorIndex(self._load_partition)
        self.lock = threading.RLock()

    def _load_partition(self, scope: str, owner: str):
        rows = self.conn.execute(
            "SELECT id, meta, embedding FROM memories WHERE scope=? AND owner=?", (scope, owner)).fetchall()
        return [(i, MemoryRecord.model_validate({**json.loads(m), "content": ""}), _unpack(e))
                for i, m, e in rows]

    def search(self, scope: str, owner: str, q: list[float]):
        return self.index.search(scope, owner, q)

    # ---- memories -------------------------------------------------------
    def _meta(self, r: MemoryRecord) -> str:
        return r.model_dump_json(exclude={"content"})

    def put(self, r: MemoryRecord, embedding: list[float]) -> None:
        with self.lock:
            prev = self.conn.execute("SELECT meta, content FROM memories WHERE id=?", (r.id,)).fetchone()
            if prev:
                old_version = json.loads(prev[0])["version"]
                self.conn.execute(
                    "INSERT OR REPLACE INTO history(id, version, meta, content) VALUES (?,?,?,?)",
                    (r.id, old_version, prev[0], prev[1]),
                )
            self.conn.execute(
                "INSERT OR REPLACE INTO memories VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    r.id, r.scope.value, r.owner, r.team, r.type.value, r.sensitivity.value,
                    json.dumps(r.tags), self._meta(r), self.keys.encrypt(r.owner, r.content),
                    _pack(embedding), r.expires_at.isoformat() if r.expires_at else None,
                ),
            )
            self.hot.put(r.id, (r, embedding))
            self.index.upsert(r.scope.value, r.owner, r.id, r.model_copy(update={"content": ""}), embedding)

    def _row_to(self, meta: str, owner: str, content: bytes, emb: bytes):
        data = json.loads(meta)
        data["content"] = self.keys.decrypt(owner, content)
        return MemoryRecord.model_validate(data), _unpack(emb)

    def get(self, mem_id: str) -> Optional[tuple[MemoryRecord, list[float]]]:
        cached = self.hot.get(mem_id)
        if cached:
            return cached
        row = self.conn.execute(
            "SELECT meta, owner, content, embedding FROM memories WHERE id=?", (mem_id,)
        ).fetchone()
        if not row:
            return None
        item = self._row_to(*row)
        self.hot.put(mem_id, item)
        return item

    def candidates(self, owners_by_scope: dict[str, Iterable[str]]) -> list[tuple[MemoryRecord, list[float]]]:
        """All records whose (scope, owner) is in the given map. Policy filters further."""
        out = []
        for scope, owners in owners_by_scope.items():
            owners = list(set(owners))
            if not owners:
                continue
            q = ",".join("?" * len(owners))
            rows = self.conn.execute(
                f"SELECT id, meta, owner, content, embedding FROM memories WHERE scope=? AND owner IN ({q})",
                (scope, *owners),
            ).fetchall()
            for mem_id, meta, owner, content, emb in rows:
                cached = self.hot.get(mem_id)
                out.append(cached or self._row_to(meta, owner, content, emb))
        return out

    def history(self, mem_id: str, owner: str) -> list[MemoryRecord]:
        rows = self.conn.execute(
            "SELECT meta, content FROM history WHERE id=? ORDER BY version", (mem_id,)
        ).fetchall()
        out = []
        for meta, content in rows:
            data = json.loads(meta)
            data["content"] = self.keys.decrypt(owner, content)
            out.append(MemoryRecord.model_validate(data))
        return out

    def delete(self, mem_id: str) -> bool:
        with self.lock:
            row = self.conn.execute("SELECT scope, owner FROM memories WHERE id=?", (mem_id,)).fetchone()
            if row:
                self.index.remove(row[0], row[1], mem_id)
            cur = self.conn.execute("DELETE FROM memories WHERE id=?", (mem_id,))
            self.conn.execute("DELETE FROM history WHERE id=?", (mem_id,))
            self.hot.drop(mem_id)
            return cur.rowcount > 0

    def delete_owner(self, scope: str, owner: str) -> int:
        with self.lock:
            ids = [r[0] for r in self.conn.execute(
                "SELECT id FROM memories WHERE scope=? AND owner=?", (scope, owner))]
            for i in ids:
                self.delete(i)
            self.keys.shred(owner)
            self.index.drop_owner(scope, owner)
            return len(ids)

    def purge_expired(self, at: datetime) -> int:
        ids = [r[0] for r in self.conn.execute(
            "SELECT id FROM memories WHERE expires_at IS NOT NULL AND expires_at <= ?", (at.isoformat(),))]
        for i in ids:
            self.delete(i)
        return len(ids)

    # ---- grants ---------------------------------------------------------
    def put_grant(self, g: Grant) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO grants VALUES (?,?,?,?)", (g.id, g.grantor, g.grantee, g.model_dump_json())
        )

    def get_grant(self, grant_id: str) -> Optional[Grant]:
        row = self.conn.execute("SELECT body FROM grants WHERE id=?", (grant_id,)).fetchone()
        return Grant.model_validate_json(row[0]) if row else None

    def grants_for(self, grantees: Iterable[str]) -> list[Grant]:
        grantees = list(set(grantees))
        q = ",".join("?" * len(grantees))
        rows = self.conn.execute(f"SELECT body FROM grants WHERE grantee IN ({q})", grantees).fetchall()
        return [Grant.model_validate_json(r[0]) for r in rows]

    def grants_by(self, grantor: str) -> list[Grant]:
        rows = self.conn.execute("SELECT body FROM grants WHERE grantor=?", (grantor,)).fetchall()
        return [Grant.model_validate_json(r[0]) for r in rows]
