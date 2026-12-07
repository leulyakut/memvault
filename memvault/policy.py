"""Access rules, evaluated on every call. The service never trusts the app.

Personal memory
  read   : the person themself (token acting_for == owner, 'personal' scope)
           OR anyone holding a matching, active grant (read-only)
  write  : only the person, with 'write'
  forget : only the person

Company memory
  read   : same org, 'company' scope, team match if the record has a team
  write  : same, plus 'write'
  forget : same org, 'admin'

Everywhere: the record's sensitivity must not exceed the token's ceiling.
"""
from __future__ import annotations

from typing import Optional

from .auth import Principal
from .schema import SENSITIVITY_RANK, Grant, MemoryRecord, Scope


def _within(level, ceiling) -> bool:
    return SENSITIVITY_RANK[level] <= SENSITIVITY_RANK[ceiling]


def grant_matches(g: Grant, p: Principal, r: MemoryRecord) -> bool:
    return (
        g.is_active()
        and r.scope == Scope.personal
        and g.grantor == r.owner
        and g.grantee in p.identities()
        and (g.purpose == "*" or g.purpose == p.purpose)
        and r.consent.shareable
        and (not r.consent.allowed_purposes or p.purpose in r.consent.allowed_purposes)
        and (not g.types or r.type in g.types)
        and (not g.tags or bool(set(g.tags) & set(r.tags)))
        and _within(r.sensitivity, g.max_sensitivity)
    )


def can_read(p: Principal, r: MemoryRecord, grants: list[Grant]) -> tuple[bool, Optional[str]]:
    """Returns (allowed, grant_id_used)."""
    if "read" not in p.perms or r.is_expired() or not _within(r.sensitivity, p.max_sensitivity):
        return False, None
    if r.scope == Scope.personal:
        if "personal" in p.scopes and p.acting_for == r.owner:
            return True, None
        for g in grants:
            if grant_matches(g, p, r):
                return True, g.id
        return False, None
    return _company_ok(p, r), None


def _company_ok(p: Principal, r: MemoryRecord) -> bool:
    return (
        "company" in p.scopes
        and p.org is not None
        and p.org == r.owner
        and (r.team is None or r.team in p.teams)
    )


def can_write(p: Principal, r: MemoryRecord) -> bool:
    if "write" not in p.perms or not _within(r.sensitivity, p.max_sensitivity):
        return False
    if r.scope == Scope.personal:
        return "personal" in p.scopes and p.acting_for == r.owner
    return _company_ok(p, r)


def can_forget(p: Principal, r: MemoryRecord) -> bool:
    if r.scope == Scope.personal:
        return "write" in p.perms and "personal" in p.scopes and p.acting_for == r.owner
    return "admin" in p.perms and _company_ok(p, r)


def can_manage_grants(p: Principal, grantor: str) -> bool:
    return "write" in p.perms and "personal" in p.scopes and p.acting_for == grantor
