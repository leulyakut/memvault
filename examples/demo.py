"""Personal vs company memory in one script.

    python examples/demo.py
"""
import os
import tempfile

from cryptography.fernet import Fernet

os.environ.setdefault("MEMVAULT_TOKEN_SECRET", "demo-secret-demo-secret-demo-secret-1234")

from memvault import MemoryService, MemoryType, Principal, Scope, Store  # noqa: E402

vault = MemoryService(Store(os.path.join(tempfile.mkdtemp(), "demo.db"), Fernet.generate_key()))

alex = Principal(sub="user:alex", acting_for="alex", scopes=["personal"], perms=["read", "write"],
                 max_sensitivity="restricted")
scheduler = Principal(sub="agent:scheduler", org="acme", scopes=["company"], perms=["read", "write"],
                      purpose="scheduling")

print("1. Alex stores personal memories")
vault.remember(alex, "I prefer meetings after 10am", scope=Scope.personal,
               type=MemoryType.preference, tags=["calendar"])
vault.remember(alex, "I am allergic to sesame", scope=Scope.personal, tags=["health"])

print("2. The company stores its own memory")
vault.remember(scheduler, "Client Brightside wants a weekly sync on Tuesdays", scope=Scope.company)

print("3. Before sharing, the scheduler sees only company memory:")
for h in vault.recall(scheduler, "when should I book the Brightside meeting", k=5):
    print("   ", h.record.scope.value, "|", h.record.content)

print("4. Alex shares ONLY calendar preferences with Acme, for scheduling")
g = vault.grant(alex, grantee="org:acme", purpose="scheduling", tags=["calendar"])

print("5. Now the scheduler sees the calendar slice, never the health record:")
for h in vault.recall(scheduler, "when should I book the Brightside meeting meetings", k=5):
    print("   ", h.record.scope.value, "|", h.record.content, "| via", h.via_grant or "own access")

print("6. Alex checks who read their memory:")
for e in vault.audit(alex)[:3]:
    print("   ", e["action"], "by", e["actor"], e["detail"].get("grants", ""))

print("7. Alex revokes; access stops immediately:")
vault.revoke(alex, g.id)
print("   ", [h.record.content for h in vault.recall(scheduler, "meetings after 10am", k=5)
              if h.record.scope == Scope.personal])

print("Audit chain intact:", vault.audit_log.verify()["ok"])
