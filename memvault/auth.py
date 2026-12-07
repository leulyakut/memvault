"""Scoped, short-lived access tokens.

A token says WHO is calling (`sub`), on WHOSE behalf (`acting_for`), in which
org, which scopes and permissions it holds, WHY (`purpose`) and until when.
The dispatcher mints one per agent run, so an agent never holds blanket access.

Format: base64url(JSON claims) + "." + base64url(HMAC-SHA256). The same claims
can be carried in a JWT or an OAuth access token in production.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Optional

from pydantic import BaseModel, Field

from .schema import Sensitivity


class AuthError(Exception):
    pass


class Principal(BaseModel):
    sub: str = Field(..., description="Caller identity, e.g. 'agent:ops' or 'user:alex'")
    acting_for: Optional[str] = Field(None, description="Person id the caller acts for")
    org: Optional[str] = Field(None, description="Org id, for company memory")
    teams: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=lambda: ["personal"])
    perms: list[str] = Field(default_factory=lambda: ["read"])
    purpose: str = "general"
    max_sensitivity: Sensitivity = Sensitivity.internal
    exp: float = 0

    def identities(self) -> set[str]:
        ids = {self.sub}
        if self.org:
            ids.add(f"org:{self.org}")
        return ids


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _secret(secret: str | None) -> bytes:
    s = secret or os.environ.get("MEMVAULT_TOKEN_SECRET", "")
    if len(s) < 32:
        raise RuntimeError("MEMVAULT_TOKEN_SECRET must be set to at least 32 characters")
    return s.encode()


def issue_token(principal: Principal, ttl_seconds: int = 1800, secret: str | None = None) -> str:
    claims = principal.model_copy(update={"exp": time.time() + ttl_seconds})
    body = _b64(claims.model_dump_json().encode())
    sig = _b64(hmac.new(_secret(secret), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_token(token: str, secret: str | None = None) -> Principal:
    try:
        body, sig = token.split(".")
    except ValueError as e:
        raise AuthError("Malformed token") from e
    expected = _b64(hmac.new(_secret(secret), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise AuthError("Bad signature")
    p = Principal.model_validate(json.loads(_unb64(body)))
    if p.exp < time.time():
        raise AuthError("Token expired")
    return p
