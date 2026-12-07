"""REST API. Run with:  uvicorn memvault.api:app

Every route except /schema and /health needs `Authorization: Bearer <token>`.
POST /tokens mints tokens and needs `X-Admin-Secret` (your dispatcher calls it).
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from . import open_vault
from .auth import AuthError, Principal, issue_token, verify_token
from .schema import Consent, MemoryType, Scope, Sensitivity, Source, export_json_schemas
from .service import Forbidden, NotFound, ScopeUnclear

app = FastAPI(title="MemVault", version="0.1.0",
              description="Open, secure memory for any AI system: personal and company scopes.")
_vault = None


def vault():
    global _vault
    if _vault is None:
        _vault = open_vault(os.environ.get("MEMVAULT_DB", "memvault.db"))
    return _vault


def principal(authorization: str = Header(...)) -> Principal:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Use: Authorization: Bearer <token>")
    try:
        return verify_token(authorization[7:])
    except AuthError as e:
        raise HTTPException(401, str(e))


@app.exception_handler(NotFound)
async def _nf(_, e):
    return JSONResponse({"detail": f"Not found: {e}"}, status_code=404)


@app.exception_handler(Forbidden)
async def _fb(_, e):
    return JSONResponse({"detail": str(e)}, status_code=403)


@app.exception_handler(ScopeUnclear)
async def _su(_, e):
    return JSONResponse({"detail": str(e), "suggestion": e.suggestion}, status_code=409)


# ---- request bodies -----------------------------------------------------
class RememberIn(BaseModel):
    content: str
    scope: Optional[Scope] = Field(None, description="Omit to let MemVault suggest; 409 if unsure")
    type: MemoryType = MemoryType.fact
    tags: list[str] = []
    sensitivity: Sensitivity = Sensitivity.internal
    team: Optional[str] = None
    consent: Optional[Consent] = None
    source: Optional[Source] = None
    expires_at: Optional[datetime] = None


class RecallIn(BaseModel):
    query: str
    k: int = Field(5, ge=1, le=100)
    scopes: Optional[list[Scope]] = None
    types: Optional[list[MemoryType]] = None
    tags: Optional[list[str]] = None


class UpdateIn(BaseModel):
    content: Optional[str] = None
    tags: Optional[list[str]] = None
    sensitivity: Optional[Sensitivity] = None
    type: Optional[MemoryType] = None
    consent: Optional[Consent] = None
    expires_at: Optional[datetime] = None


class GrantIn(BaseModel):
    grantee: str
    purpose: str
    types: list[MemoryType] = []
    tags: list[str] = []
    max_sensitivity: Sensitivity = Sensitivity.internal
    expires_at: Optional[datetime] = None


class TokenIn(BaseModel):
    principal: Principal
    ttl_seconds: int = Field(1800, ge=60, le=86400)


# ---- routes -------------------------------------------------------------
@app.get("/health")
def health():
    return {"ok": True}


@app.get("/schema")
def schema():
    return export_json_schemas()


@app.post("/tokens")
def mint(body: TokenIn, x_admin_secret: str = Header(...)):
    expected = os.environ.get("MEMVAULT_ADMIN_SECRET", "")
    if not expected or x_admin_secret != expected:
        raise HTTPException(403, "Bad admin secret")
    return {"token": issue_token(body.principal, body.ttl_seconds)}


@app.post("/memories", status_code=201)
def remember(body: RememberIn, p: Principal = Depends(principal)):
    return vault().remember(p, **body.model_dump())


@app.post("/recall")
def recall(body: RecallIn, p: Principal = Depends(principal)):
    return vault().recall(p, **body.model_dump())


@app.get("/memories/{mem_id}")
def get(mem_id: str, p: Principal = Depends(principal)):
    return vault().get(p, mem_id)


@app.get("/memories/{mem_id}/history")
def history(mem_id: str, p: Principal = Depends(principal)):
    return vault().history(p, mem_id)


@app.patch("/memories/{mem_id}")
def update(mem_id: str, body: UpdateIn, p: Principal = Depends(principal)):
    return vault().update(p, mem_id, **body.model_dump())


@app.delete("/memories/{mem_id}", status_code=204)
def forget(mem_id: str, p: Principal = Depends(principal)):
    vault().forget(p, mem_id)


@app.post("/forget-me")
def forget_me(p: Principal = Depends(principal)):
    return vault().forget_me(p)


@app.post("/grants", status_code=201)
def grant(body: GrantIn, p: Principal = Depends(principal)):
    return vault().grant(p, **body.model_dump())


@app.get("/grants")
def grants(p: Principal = Depends(principal)):
    return vault().list_grants(p)


@app.delete("/grants/{grant_id}")
def revoke(grant_id: str, p: Principal = Depends(principal)):
    return vault().revoke(p, grant_id)


@app.get("/export")
def export(scope: Scope = Scope.personal, p: Principal = Depends(principal)):
    lines = list(vault().export(p, scope))  # raise auth errors before streaming starts
    return StreamingResponse((line + "\n" for line in lines), media_type="application/x-ndjson")


@app.get("/audit")
def audit(scope: Scope = Scope.personal, limit: int = 200, p: Principal = Depends(principal)):
    return vault().audit(p, scope, limit)


@app.get("/audit/verify")
def audit_verify(p: Principal = Depends(principal)):
    return vault().audit_log.verify()
