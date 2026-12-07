"""MCP server, so Claude (or any MCP-capable agent) can use MemVault as its memory.

Run:   MEMVAULT_TOKEN=<token> python -m memvault.mcp_server
The token decides what this agent may see; the server enforces it on every call.
"""
from __future__ import annotations

import os
from typing import Optional

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import FastMCP as _Server

from . import open_vault
from .auth import verify_token
from .schema import MemoryType, Scope, Sensitivity
from .service import ScopeUnclear

server = _Server("memvault", instructions=(
    "Long-term memory. Call `recall` before answering questions that may depend on what you "
    "know about the person or company. Call `remember` for durable facts and preferences. "
    "If remember reports the scope is unclear, ask the person: personal or company?"))

_vault = None


def _ctx():
    global _vault
    if _vault is None:
        _vault = open_vault(os.environ.get("MEMVAULT_DB", "memvault.db"))
    return _vault, verify_token(os.environ["MEMVAULT_TOKEN"])


@server.tool()
def remember(content: str, scope: Optional[str] = None, type: str = "fact",
             tags: Optional[list[str]] = None, sensitivity: str = "internal") -> dict:
    """Store a memory. scope: personal | company (omit to auto-suggest).
    type: fact | preference | episode | document | skill."""
    v, p = _ctx()
    try:
        rec = v.remember(p, content, scope=Scope(scope) if scope else None, type=MemoryType(type),
                         tags=tags or [], sensitivity=Sensitivity(sensitivity))
    except ScopeUnclear as e:
        return {"stored": False, "reason": "scope_unclear", "suggestion": e.suggestion}
    return {"stored": True, "id": rec.id, "scope": rec.scope.value}


@server.tool()
def recall(query: str, k: int = 5, scope: Optional[str] = None) -> list[dict]:
    """Find the memories most relevant to `query` that this agent is allowed to see."""
    v, p = _ctx()
    hits = v.recall(p, query, k=k, scopes=[Scope(scope)] if scope else None)
    return [{"id": h.record.id, "content": h.record.content, "scope": h.record.scope.value,
             "type": h.record.type.value, "score": h.score, "shared_via_grant": h.via_grant}
            for h in hits]


@server.tool()
def update(id: str, content: str) -> dict:
    """Correct a memory's content. Keeps the old version in history."""
    v, p = _ctx()
    rec = v.update(p, id, content=content)
    return {"id": rec.id, "version": rec.version}


@server.tool()
def forget(id: str) -> dict:
    """Permanently delete one memory."""
    v, p = _ctx()
    v.forget(p, id)
    return {"forgotten": id}


if __name__ == "__main__":
    server.run()
