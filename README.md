# MemVault

Open, secure memory that plugs into any AI system. It keeps **personal memory**
(owned by a person, travels with them) separate from **company memory** (owned by
an organization, stays with it). The two meet only through consent grants that
the person controls.

It's the first reusable building block of the agent engine. Use it from Python,
over REST, or as an MCP server, so Claude and other agents can use it as their
memory directly.

## What you get

- **Open format.** Plain JSON records with a published schema. Export everything as JSON Lines. See [SPEC.md](SPEC.md).
- **Personal vs company scopes**, each with its own owner, encryption key, access model and lifecycle.
- **Consent grants.** For example: "Acme's scheduler may read my calendar preferences, for scheduling, for 90 days." Grants are read-only, scoped by tag, type and sensitivity, and revocable instantly.
- **Encryption at rest** with one key per owner. `forget-me` shreds the key, so the data is unreadable even in backups.
- **Scoped, short-lived tokens.** Each call says who is calling, for whom, why, and up to what sensitivity level.
- **Hash-chained audit log.** People can see every read of their memory, including reads through grants.
- **Fast recall.** About 4 ms over 20,000 memories on one core. Only the results returned are decrypted.
- **Scope suggestion.** If it's unclear whether a memory is personal or company, the service says so, and the agent asks the person.

## Quick start

```bash
pip install -e ".[api,mcp]"

export MEMVAULT_MASTER_KEY=$(python -m memvault.admin new-master-key)
export MEMVAULT_TOKEN_SECRET=$(python -m memvault.admin new-secret)
export MEMVAULT_ADMIN_SECRET=$(python -m memvault.admin new-secret)

python examples/demo.py          # personal vs company, grant, audit, revoke
python -m pytest -q              # 17 tests
```

Keep these three secrets in a secrets manager. Losing `MEMVAULT_MASTER_KEY` means losing the data.

### Python

```python
from memvault import open_vault, Principal, Scope, MemoryType

vault = open_vault("memvault.db")
alex = Principal(sub="user:alex", acting_for="alex", scopes=["personal"],
                 perms=["read", "write"], max_sensitivity="restricted")

vault.remember(alex, "I prefer meetings after 10am", scope=Scope.personal,
               type=MemoryType.preference, tags=["calendar"])
vault.grant(alex, grantee="org:acme", purpose="scheduling", tags=["calendar"])
hits = vault.recall(alex, "when do I like meetings?")
```

### REST

```bash
uvicorn memvault.api:app --port 8080
# Your dispatcher mints a token per agent run:
curl -X POST localhost:8080/tokens -H "X-Admin-Secret: $MEMVAULT_ADMIN_SECRET" \
  -H 'content-type: application/json' \
  -d '{"principal":{"sub":"agent:scheduler","org":"acme","scopes":["company"],"perms":["read"],"purpose":"scheduling"}}'
curl -X POST localhost:8080/recall -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"query":"Brightside meeting"}'
```

Interactive API docs are at `http://localhost:8080/docs`.

### MCP (Claude Desktop, Claude Code, any MCP client)

```bash
TOKEN=$(python -m memvault.admin token --sub agent:claude --acting-for alex \
        --scopes personal --perms read,write --ttl 86400)
```

```json
{
  "mcpServers": {
    "memvault": {
      "command": "python",
      "args": ["-m", "memvault.mcp_server"],
      "env": {
        "MEMVAULT_DB": "/path/to/memvault.db",
        "MEMVAULT_MASTER_KEY": "...",
        "MEMVAULT_TOKEN_SECRET": "...",
        "MEMVAULT_TOKEN": "<TOKEN>"
      }
    }
  }
}
```

Tools: `remember`, `recall`, `update`, `forget`.

## Layout

| File | Role |
|---|---|
| `memvault/schema.py` | The open record and grant format |
| `memvault/service.py` | The seven verbs. Every interface wraps this. |
| `memvault/policy.py` | Access rules (personal, company, grants, sensitivity) |
| `memvault/auth.py` | Scoped, signed, expiring tokens |
| `memvault/store.py` | Hot cache, in-RAM vector index, SQLite storage |
| `memvault/crypto.py` | Per-owner envelope encryption, crypto-shredding |
| `memvault/audit.py` | Hash-chained audit log |
| `memvault/embed.py` | Pluggable embedder (local hashing embedder by default) |
| `memvault/api.py`, `mcp_server.py`, `admin.py` | REST, MCP and admin CLI |

## Swapping parts for production

| Part | Reference | Production option |
|---|---|---|
| Embeddings | Local hashing embedder (keyword-level matching) | Any embedding model. Implement `Embedder.embed()`. |
| Storage | SQLite | Postgres + pgvector. Re-implement `Store`. |
| Keys | Master key in env | Cloud KMS / HSM, or person-held keys for personal memory |
| Scope suggestion | Keyword heuristic | A small classifier model |
| Tokens | HMAC tokens | OAuth/JWT from your identity provider, with the same claims |

## Known limits

See SPEC.md §9. In short: embeddings are not encrypted, and personal keys are held
server-side for now.
