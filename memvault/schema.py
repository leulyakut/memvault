"""The open MemVault record format (v1).

Every memory is a small, typed, self-describing record. The JSON Schema for
these models is published (see `export_json_schemas`) so any system can read,
write, or migrate MemVault data without this codebase.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

FORMAT_VERSION = "memvault/1.0"


def now() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


class Scope(str, Enum):
    personal = "personal"   # owned by a person, travels with them
    company = "company"     # owned by an organization, stays with it


class MemoryType(str, Enum):
    fact = "fact"                   # "Alex is allergic to sesame"
    preference = "preference"       # "Prefers meetings after 10am"
    episode = "episode"             # "On 3 Dec the pod 04 order was late"
    document = "document"           # a chunk of a document
    skill = "skill"                 # a reusable procedure or how-to


class Sensitivity(str, Enum):
    public = "public"
    internal = "internal"
    confidential = "confidential"
    restricted = "restricted"


SENSITIVITY_RANK = {s: i for i, s in enumerate(Sensitivity)}


class Source(BaseModel):
    kind: str = Field("manual", description="chat, email, agent_run, import, manual …")
    ref: Optional[str] = Field(None, description="Pointer to the origin, e.g. a message id")
    agent: Optional[str] = Field(None, description="Agent that wrote the memory, if any")
    confidence: float = Field(1.0, ge=0, le=1)


class Consent(BaseModel):
    shareable: bool = Field(True, description="Personal only: may grants expose this record?")
    allowed_purposes: list[str] = Field(
        default_factory=list, description="If set, grants must name one of these purposes"
    )


class MemoryRecord(BaseModel):
    format: str = FORMAT_VERSION
    id: str = Field(default_factory=lambda: new_id("mem"))
    version: int = 1
    scope: Scope
    owner: str = Field(..., description="person id (personal) or org id (company)")
    team: Optional[str] = Field(None, description="Company only: limit to one team")
    type: MemoryType = MemoryType.fact
    content: str
    tags: list[str] = Field(default_factory=list)
    sensitivity: Sensitivity = Sensitivity.internal
    source: Source = Field(default_factory=Source)
    consent: Consent = Field(default_factory=Consent)
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)
    expires_at: Optional[datetime] = None

    def is_expired(self, at: Optional[datetime] = None) -> bool:
        return self.expires_at is not None and self.expires_at <= (at or now())


class Grant(BaseModel):
    """A person lending a read-only slice of their personal memory."""

    format: str = FORMAT_VERSION
    id: str = Field(default_factory=lambda: new_id("grant"))
    grantor: str = Field(..., description="The person whose memory is shared")
    grantee: str = Field(..., description="An org id ('org:acme') or agent id ('agent:ops')")
    purpose: str = Field(..., description="Why, e.g. 'scheduling'. '*' means any purpose")
    types: list[MemoryType] = Field(default_factory=list, description="Empty = all types")
    tags: list[str] = Field(default_factory=list, description="Record must carry one of these; empty = any")
    max_sensitivity: Sensitivity = Sensitivity.internal
    created_at: datetime = Field(default_factory=now)
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None

    def is_active(self, at: Optional[datetime] = None) -> bool:
        at = at or now()
        if self.revoked_at is not None:
            return False
        return self.expires_at is None or self.expires_at > at


class RecallHit(BaseModel):
    record: MemoryRecord
    score: float
    via_grant: Optional[str] = None


def export_json_schemas() -> dict:
    return {
        "format": FORMAT_VERSION,
        "MemoryRecord": MemoryRecord.model_json_schema(),
        "Grant": Grant.model_json_schema(),
    }
