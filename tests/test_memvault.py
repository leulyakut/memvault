import json
import sqlite3
import time
from datetime import timedelta

import pytest
from cryptography.fernet import Fernet

from memvault import (
    Forbidden, MemoryService, MemoryType, NotFound, Principal, Scope, ScopeUnclear, Sensitivity, Store,
    issue_token, verify_token,
)
from memvault.auth import AuthError
from memvault.schema import now

SECRET = "t" * 40


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("MEMVAULT_TOKEN_SECRET", SECRET)
    monkeypatch.setenv("MEMVAULT_ADMIN_SECRET", "admin-secret")


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "vault.db")


@pytest.fixture
def svc(db):
    return MemoryService(Store(db, Fernet.generate_key()))


alex = Principal(sub="user:alex", acting_for="alex", scopes=["personal"], perms=["read", "write"],
                 max_sensitivity="restricted")
sam = Principal(sub="user:sam", acting_for="sam", scopes=["personal"], perms=["read", "write"])
acme_agent = Principal(sub="agent:ops", org="acme", teams=["kitchen"], scopes=["company"],
                       perms=["read", "write"], purpose="scheduling")
acme_admin = Principal(sub="user:boss", org="acme", scopes=["company"], perms=["read", "write", "admin"],
                       max_sensitivity="restricted")
globex_agent = Principal(sub="agent:x", org="globex", scopes=["company"], perms=["read", "write"])


def contents(hits):
    return [h.record.content for h in hits]


def test_personal_memory_is_private(svc):
    svc.remember(alex, "I am allergic to sesame", scope=Scope.personal, type=MemoryType.fact)
    assert contents(svc.recall(alex, "sesame allergy")) == ["I am allergic to sesame"]
    assert svc.recall(sam, "sesame allergy") == []
    assert svc.recall(acme_agent, "sesame allergy") == []


def test_company_memory_by_org_and_team(svc):
    svc.remember(acme_agent, "Customer Brightside prefers Tuesday deliveries", scope=Scope.company)
    svc.remember(acme_agent, "Kitchen pod 04 restock process", scope=Scope.company, team="kitchen")
    other_team = acme_agent.model_copy(update={"teams": ["finance"]})
    assert len(svc.recall(acme_agent, "Brightside deliveries pod restock", k=10)) == 2
    assert contents(svc.recall(other_team, "Brightside deliveries pod restock", k=10)) == [
        "Customer Brightside prefers Tuesday deliveries"]
    assert svc.recall(globex_agent, "Brightside deliveries") == []


def test_grant_slice_purpose_and_revoke(svc):
    svc.remember(alex, "I prefer meetings after 10am", scope=Scope.personal, type=MemoryType.preference,
                 tags=["calendar"])
    svc.remember(alex, "My blood pressure is high", scope=Scope.personal, tags=["health"],
                 sensitivity=Sensitivity.confidential)
    g = svc.grant(alex, grantee="org:acme", purpose="scheduling", tags=["calendar"])

    hits = svc.recall(acme_agent, "meetings preference blood pressure", k=10)
    assert contents(hits) == ["I prefer meetings after 10am"]
    assert hits[0].via_grant == g.id

    wrong_purpose = acme_agent.model_copy(update={"purpose": "marketing"})
    assert svc.recall(wrong_purpose, "meetings") == []

    with pytest.raises(Forbidden):  # grants are read-only
        svc.update(acme_agent, hits[0].record.id, content="changed")

    log = svc.audit(alex)
    assert any(e["action"] == "recall" and e["actor"] == "agent:ops" and g.id in e["detail"]["grants"]
               for e in log)

    svc.revoke(alex, g.id)
    assert svc.recall(acme_agent, "meetings") == []


def test_grant_expiry_and_unshareable(svc):
    svc.remember(alex, "I prefer window seats", scope=Scope.personal, type=MemoryType.preference,
                 consent={"shareable": False})
    svc.grant(alex, grantee="agent:ops", purpose="*")
    assert svc.recall(acme_agent, "window seats") == []
    svc.remember(alex, "I prefer aisle seats on trains", scope=Scope.personal)
    svc.grant(alex, grantee="agent:travel", purpose="*", expires_at=now() - timedelta(seconds=1))
    travel = Principal(sub="agent:travel", scopes=[], perms=["read"])
    assert svc.recall(travel, "aisle seats") == []


def test_only_person_can_grant(svc):
    with pytest.raises(Forbidden):
        svc.grant(acme_agent, grantee="org:acme", purpose="*")


def test_sensitivity_ceiling(svc):
    svc.remember(acme_admin, "Acquisition target is Globex", scope=Scope.company,
                 sensitivity=Sensitivity.restricted)
    assert svc.recall(acme_agent, "acquisition target") == []
    assert len(svc.recall(acme_admin, "acquisition target")) == 1
    with pytest.raises(Forbidden):  # cannot write above your own ceiling
        svc.remember(acme_agent, "Secret pricing", scope=Scope.company, sensitivity=Sensitivity.restricted)


def test_scope_suggestion(svc):
    with pytest.raises(ScopeUnclear):
        svc.remember(alex, "Tuesday is good")
    rec = svc.remember(alex, "My favourite dish is miso salmon")
    assert rec.scope == Scope.personal and rec.owner == "alex"


def test_update_versions_and_history(svc):
    rec = svc.remember(alex, "I live in Brooklyn", scope=Scope.personal)
    svc.update(alex, rec.id, content="I live in Queens")
    hist = svc.history(alex, rec.id)
    assert [h.version for h in hist] == [1, 2]
    assert [h.content for h in hist] == ["I live in Brooklyn", "I live in Queens"]
    assert contents(svc.recall(alex, "where do I live")) == ["I live in Queens"]
    with pytest.raises(NotFound):
        svc.update(sam, rec.id, content="hacked")


def test_forget_and_forget_me(svc, db):
    rec = svc.remember(alex, "I am training for a marathon", scope=Scope.personal)
    svc.forget(alex, rec.id)
    with pytest.raises(NotFound):
        svc.get(alex, rec.id)
    svc.remember(alex, "I like spicy food", scope=Scope.personal)
    g = svc.grant(alex, grantee="org:acme", purpose="*")
    out = svc.forget_me(alex)
    assert out["deleted"] == 1
    assert svc.store.get_grant(g.id).revoked_at is not None
    raw = sqlite3.connect(db)
    assert raw.execute("SELECT count(*) FROM keys WHERE owner='alex'").fetchone()[0] == 0


def test_company_forget_needs_admin(svc):
    rec = svc.remember(acme_agent, "Vendor Freshco contract renews in March", scope=Scope.company)
    with pytest.raises(Forbidden):
        svc.forget(acme_agent, rec.id)
    svc.forget(acme_admin, rec.id)


def test_encrypted_at_rest(svc, db):
    svc.remember(alex, "I am allergic to penicillin", scope=Scope.personal)
    raw = open(db, "rb").read() + open(db + "-wal", "rb").read()
    assert b"penicillin" not in raw


def test_audit_chain_detects_tampering(svc, db):
    svc.remember(alex, "I like jazz", scope=Scope.personal)
    svc.recall(alex, "music")
    assert svc.audit_log.verify()["ok"]
    svc.store.conn.execute("UPDATE audit SET entry = replace(entry, 'remember', 'nothing') WHERE seq=1")
    assert svc.audit_log.verify() == {"ok": False, "broken_at": 1}


def test_tokens():
    t = issue_token(alex, 60)
    assert verify_token(t).acting_for == "alex"
    body, sig = t.split(".")
    with pytest.raises(AuthError):
        verify_token(body + "." + sig[:-2] + "xx")
    expired = issue_token(alex, -1)
    with pytest.raises(AuthError):
        verify_token(expired)


def test_export_is_open_jsonl(svc):
    svc.remember(alex, "I prefer tea", scope=Scope.personal)
    lines = list(svc.export(alex))
    assert json.loads(lines[0])["format"] == "memvault/1.0"
    with pytest.raises(Forbidden):
        list(svc.export(acme_agent, Scope.company))
    assert list(svc.export(acme_admin, Scope.company)) == []


def test_rest_api(db, monkeypatch):
    monkeypatch.setenv("MEMVAULT_DB", db)
    monkeypatch.setenv("MEMVAULT_MASTER_KEY", Fernet.generate_key().decode())
    from fastapi.testclient import TestClient
    import memvault.api as api
    api._vault = None
    c = TestClient(api.app)

    r = c.post("/tokens", headers={"X-Admin-Secret": "admin-secret"},
               json={"principal": alex.model_dump(mode="json")})
    tok = {"Authorization": f"Bearer {r.json()['token']}"}
    assert c.post("/tokens", headers={"X-Admin-Secret": "nope"}, json={"principal": alex.model_dump(mode="json")}).status_code == 403

    r = c.post("/memories", headers=tok, json={"content": "Tuesday works"})
    assert r.status_code == 409 and "suggestion" in r.json()
    r = c.post("/memories", headers=tok, json={"content": "I prefer oat milk", "scope": "personal", "type": "preference"})
    assert r.status_code == 201
    mem_id = r.json()["id"]
    assert c.post("/recall", headers=tok, json={"query": "milk preference"}).json()[0]["record"]["id"] == mem_id

    sam_tok = {"Authorization": f"Bearer {issue_token(sam)}"}
    assert c.get(f"/memories/{mem_id}", headers=sam_tok).status_code == 404
    assert c.get("/memories/x", headers={"Authorization": "Bearer bad.token"}).status_code == 401
    assert c.get("/export", headers=tok).text.count("\n") == 1
    assert c.get("/audit/verify", headers=tok).json()["ok"]
    assert c.delete(f"/memories/{mem_id}", headers=tok).status_code == 204


def test_mcp_tools(db, monkeypatch):
    import asyncio
    monkeypatch.setenv("MEMVAULT_DB", db)
    monkeypatch.setenv("MEMVAULT_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("MEMVAULT_TOKEN", issue_token(alex))
    import memvault.mcp_server as m
    m._vault = None
    names = {t.name for t in asyncio.run(m.server.list_tools())}
    assert {"remember", "recall", "update", "forget"} <= names
    assert m.remember("Tuesday works")["reason"] == "scope_unclear"
    out = m.remember("I prefer green tea", scope="personal", type="preference")
    assert m.recall("tea")[0]["id"] == out["id"]


def test_survives_restart(db):
    key = Fernet.generate_key()
    a = MemoryService(Store(db, key))
    a.remember(alex, "I prefer early flights", scope=Scope.personal)
    b = MemoryService(Store(db, key))  # fresh process, cold caches
    assert contents(b.recall(alex, "flights")) == ["I prefer early flights"]
    with pytest.raises(Exception):     # wrong master key cannot read anything
        MemoryService(Store(db, Fernet.generate_key())).recall(alex, "flights")
