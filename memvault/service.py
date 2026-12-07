"""MemoryService: the seven verbs (remember, recall, update, forget, grant,
export, audit) with access checks and auditing on every call.

The REST API, the MCP server and the Python SDK are all thin wrappers over
this class, so behaviour is identical whichever way an AI plugs in.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, Optional

from . import policy
from .audit import AuditLog
from .auth import Principal
from .embed import Embedder, HashingEmbedder, cosine
from .schema import (
    Consent, Grant, MemoryRecord, MemoryType, RecallHit, Scope, Sensitivity, Source, now,
)
from .store import Store


class NotFound(Exception):
    pass


class Forbidden(Exception):
    pass


class ScopeUnclear(Exception):
    def __init__(self, suggestion: dict):
        super().__init__("Scope is unclear; ask the person whether this is personal or company memory")
        self.suggestion = suggestion


_PERSONAL = re.compile(r"\b(i|i'm|i am|my|me|mine|prefer|allerg\w*|favou?rite|birthday|family|partner|"
                       r"diet|vegetarian|vegan|health|sleep|hobby)\b", re.I)
_COMPANY = re.compile(r"\b(customer|client|account|contract|invoice|policy|process|procedure|q[1-4]|"
                      r"roadmap|team|project|vendor|supplier|pricing|sla|our company|revenue|okr)\b", re.I)


def suggest_scope(content: str) -> dict:
    """A light heuristic. Swap for a model-based classifier in production."""
    p, c = len(_PERSONAL.findall(content)), len(_COMPANY.findall(content))
    if p and not c:
        return {"scope": "personal", "confident": p >= 1}
    if c and not p:
        return {"scope": "company", "confident": c >= 1}
    return {"scope": "personal" if p >= c else "company", "confident": False}


class MemoryService:
    def __init__(self, store: Store, embedder: Embedder | None = None):
        self.store = store
        self.embedder = embedder or HashingEmbedder()
        self.audit_log = AuditLog(store.conn)

    # ---- helpers --------------------------------------------------------
    def _owner_for(self, p: Principal, scope: Scope) -> str:
        owner = p.acting_for if scope == Scope.personal else p.org
        if not owner:
            raise Forbidden(f"Token has no {'acting_for' if scope == Scope.personal else 'org'} for {scope.value} memory")
        return owner

    def _audit(self, p: Principal, action: str, outcome: str, owner=None, targets=None, **detail):
        self.audit_log.write(actor=p.sub, acting_for=p.acting_for, action=action, outcome=outcome,
                             owner=owner, targets=targets, detail={"purpose": p.purpose, **detail})

    def _grants(self, p: Principal) -> list[Grant]:
        return [g for g in self.store.grants_for(p.identities()) if g.is_active()]

    def _readable(self, p: Principal, mem_id: str) -> tuple[MemoryRecord, list[float], Optional[str]]:
        item = self.store.get(mem_id)
        if item is None:
            raise NotFound(mem_id)
        rec, emb = item
        ok, via = policy.can_read(p, rec, self._grants(p))
        if not ok:
            self._audit(p, "read", "denied", owner=rec.owner, targets=[mem_id])
            raise NotFound(mem_id)  # do not reveal that it exists
        return rec, emb, via

    # ---- remember -------------------------------------------------------
    def remember(self, p: Principal, content: str, *, scope: Optional[Scope] = None,
                 type: MemoryType = MemoryType.fact, tags: list[str] | None = None,
                 sensitivity: Sensitivity = Sensitivity.internal, team: Optional[str] = None,
                 consent: Optional[Consent] = None, source: Optional[Source] = None,
                 expires_at: Optional[datetime] = None) -> MemoryRecord:
        if scope is None:
            s = suggest_scope(content)
            if not s["confident"]:
                raise ScopeUnclear(s)
            scope = Scope(s["scope"])
        scope = Scope(scope)
        if source is None:
            source = Source(kind="agent_run" if p.sub.startswith("agent:") else "manual",
                            agent=p.sub if p.sub.startswith("agent:") else None)
        rec = MemoryRecord(
            scope=scope, owner=self._owner_for(p, scope), team=team if scope == Scope.company else None,
            type=type, content=content, tags=tags or [], sensitivity=sensitivity,
            consent=consent or Consent(), source=source, expires_at=expires_at,
        )
        if not policy.can_write(p, rec):
            self._audit(p, "remember", "denied", owner=rec.owner)
            raise Forbidden("Token may not write this memory")
        self.store.put(rec, self.embedder.embed(content))
        self._audit(p, "remember", "ok", owner=rec.owner, targets=[rec.id], scope=scope.value)
        return rec

    # ---- recall ---------------------------------------------------------
    def recall(self, p: Principal, query: str, *, k: int = 5, scopes: list[Scope] | None = None,
               types: list[MemoryType] | None = None, tags: list[str] | None = None,
               min_score: float = 0.05) -> list[RecallHit]:
        grants = self._grants(p)
        wanted = set(scopes or [Scope.personal, Scope.company])
        owners: dict[str, list[str]] = {"personal": [], "company": []}
        if Scope.personal in wanted:
            if p.acting_for and "personal" in p.scopes:
                owners["personal"].append(p.acting_for)
            owners["personal"] += [g.grantor for g in grants]
        if Scope.company in wanted and p.org and "company" in p.scopes:
            owners["company"].append(p.org)

        q = self.embedder.embed(query)
        hits: list[RecallHit] = []
        for scope, owner_list in owners.items():
            for owner in set(owner_list):
                found = 0
                for score, meta in self.store.search(scope, owner, q):
                    if score < min_score or found >= k:
                        break
                    ok, via = policy.can_read(p, meta, grants)  # metadata only, nothing decrypted
                    if not ok or (types and meta.type not in types) or (tags and not set(tags) & set(meta.tags)):
                        continue
                    rec, _ = self.store.get(meta.id)  # decrypt only what will be returned
                    hits.append(RecallHit(record=rec, score=round(score, 4), via_grant=via))
                    found += 1
        hits.sort(key=lambda h: h.score, reverse=True)
        hits = hits[:k]

        # One audit entry per owner, so a person can see exactly who read their memory.
        by_owner: dict[str, list[str]] = {}
        for h in hits:
            by_owner.setdefault(h.record.owner, []).append(h.record.id)
        for owner, ids in by_owner.items():
            grants_used = sorted({h.via_grant for h in hits if h.record.owner == owner and h.via_grant})
            self._audit(p, "recall", "ok", owner=owner, targets=ids, grants=grants_used)
        return hits

    def get(self, p: Principal, mem_id: str) -> MemoryRecord:
        rec, _, via = self._readable(p, mem_id)
        self._audit(p, "read", "ok", owner=rec.owner, targets=[mem_id], grant=via)
        return rec

    def history(self, p: Principal, mem_id: str) -> list[MemoryRecord]:
        rec, _, via = self._readable(p, mem_id)
        if via:
            raise Forbidden("Grants expose current values only, not history")
        return self.store.history(mem_id, rec.owner) + [rec]

    # ---- update ---------------------------------------------------------
    def update(self, p: Principal, mem_id: str, *, content: Optional[str] = None,
               tags: Optional[list[str]] = None, sensitivity: Optional[Sensitivity] = None,
               type: Optional[MemoryType] = None, consent: Optional[Consent] = None,
               expires_at: Optional[datetime] = None) -> MemoryRecord:
        rec, emb, via = self._readable(p, mem_id)
        if via or not policy.can_write(p, rec):
            self._audit(p, "update", "denied", owner=rec.owner, targets=[mem_id])
            raise Forbidden("Token may not change this memory")
        changes = {k: v for k, v in dict(content=content, tags=tags, sensitivity=sensitivity, type=type,
                                          consent=consent, expires_at=expires_at).items() if v is not None}
        new = rec.model_copy(update={**changes, "version": rec.version + 1, "updated_at": now()})
        new = MemoryRecord.model_validate(new.model_dump())
        if not policy.can_write(p, new):
            raise Forbidden("Token may not raise the record above its sensitivity ceiling")
        self.store.put(new, self.embedder.embed(new.content) if content is not None else emb)
        self._audit(p, "update", "ok", owner=rec.owner, targets=[mem_id], fields=sorted(changes))
        return new

    # ---- forget ---------------------------------------------------------
    def forget(self, p: Principal, mem_id: str) -> None:
        rec, _, _ = self._readable(p, mem_id)
        if not policy.can_forget(p, rec):
            self._audit(p, "forget", "denied", owner=rec.owner, targets=[mem_id])
            raise Forbidden("Token may not forget this memory")
        self.store.delete(mem_id)  # removes record, history, embedding and cache entry
        self._audit(p, "forget", "ok", owner=rec.owner, targets=[mem_id])

    def forget_me(self, p: Principal) -> dict:
        """Erase all of a person's personal memory, revoke their grants, shred their key."""
        if not policy.can_manage_grants(p, p.acting_for or ""):
            raise Forbidden("Only the person themself can erase their memory")
        for g in self.store.grants_by(p.acting_for):
            if g.revoked_at is None:
                self.store.put_grant(g.model_copy(update={"revoked_at": now()}))
        n = self.store.delete_owner("personal", p.acting_for)
        self._audit(p, "forget_me", "ok", owner=p.acting_for, deleted=n)
        return {"deleted": n, "key_shredded": True}

    # ---- grants ---------------------------------------------------------
    def grant(self, p: Principal, *, grantee: str, purpose: str, types: list[MemoryType] | None = None,
              tags: list[str] | None = None, max_sensitivity: Sensitivity = Sensitivity.internal,
              expires_at: Optional[datetime] = None) -> Grant:
        if not policy.can_manage_grants(p, p.acting_for or ""):
            raise Forbidden("Only the person can share their own memory")
        g = Grant(grantor=p.acting_for, grantee=grantee, purpose=purpose, types=types or [], tags=tags or [],
                  max_sensitivity=max_sensitivity, expires_at=expires_at)
        self.store.put_grant(g)
        self._audit(p, "grant", "ok", owner=p.acting_for, targets=[g.id], grantee=grantee)
        return g

    def revoke(self, p: Principal, grant_id: str) -> Grant:
        g = self.store.get_grant(grant_id)
        if g is None or not policy.can_manage_grants(p, g.grantor):
            raise NotFound(grant_id)
        g = g.model_copy(update={"revoked_at": now()})
        self.store.put_grant(g)
        self._audit(p, "revoke", "ok", owner=g.grantor, targets=[grant_id])
        return g

    def list_grants(self, p: Principal) -> list[Grant]:
        if not p.acting_for:
            return []
        return self.store.grants_by(p.acting_for)

    # ---- export & audit -------------------------------------------------
    def export(self, p: Principal, scope: Scope = Scope.personal) -> Iterator[str]:
        """Everything the caller OWNS, as open-format JSON Lines."""
        scope = Scope(scope)
        if scope == Scope.personal:
            if not policy.can_manage_grants(p, p.acting_for or ""):
                raise Forbidden("Only the person can export their personal memory")
            owner = p.acting_for
        else:
            if "admin" not in p.perms or not p.org or "company" not in p.scopes:
                raise Forbidden("Company export needs an admin token")
            owner = p.org
        self._audit(p, "export", "ok", owner=owner, scope=scope.value)
        for rec, _ in self.store.candidates({scope.value: [owner]}):
            yield rec.model_dump_json()

    def audit(self, p: Principal, scope: Scope = Scope.personal, limit: int = 200) -> list[dict]:
        scope = Scope(scope)
        if scope == Scope.personal:
            if not p.acting_for or "personal" not in p.scopes:
                raise Forbidden("No person on this token")
            return self.audit_log.read(p.acting_for, limit)
        if "admin" not in p.perms or not p.org:
            raise Forbidden("Company audit needs an admin token")
        return self.audit_log.read(p.org, limit)

    def purge_expired(self) -> int:
        return self.store.purge_expired(now())
