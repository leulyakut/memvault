# MemVault Open Memory Specification, v1.0

Status: draft · Format id: `memvault/1.0`

This spec defines a memory layer that any AI system can use. An implementation is
conformant if it stores the records below, exposes the seven verbs, and enforces the
access rules on every call. The reference implementation in this repository is one
such implementation. Others are welcome.

## 1. Design goals

1. **Open.** Records are plain JSON with a published schema (`GET /schema`). Everything
   a party owns can be exported as JSON Lines and imported elsewhere.
2. **Secure by default.** Content is encrypted at rest with one key per owner. Every
   call carries a scoped token. Every read and write is audited.
3. **Personal and company memory are different things.** They have different owners,
   keys, access models and lifecycles. They meet only through explicit grants.
4. **Fast.** Ranking and access checks run on metadata and vectors. Only results
   that will be returned are decrypted.
5. **Pluggable.** Storage, embeddings, key management and the scope classifier are
   replaceable without changing the API.

## 2. Memory record

| Field | Type | Notes |
|---|---|---|
| `format` | string | `memvault/1.0` |
| `id` | string | `mem_<hex>`, stable |
| `version` | int | Increments on every update. Prior versions are kept. |
| `scope` | `personal` \| `company` | |
| `owner` | string | Person id (personal) or org id (company) |
| `team` | string? | Company only. Restricts reads to members of the team. |
| `type` | `fact` \| `preference` \| `episode` \| `document` \| `skill` | |
| `content` | string | Encrypted at rest |
| `tags` | string[] | Used by grants and filters |
| `sensitivity` | `public` \| `internal` \| `confidential` \| `restricted` | Ordered |
| `source` | `{kind, ref, agent, confidence}` | Provenance |
| `consent` | `{shareable, allowed_purposes[]}` | Personal only. Limits what grants can expose. |
| `created_at`, `updated_at`, `expires_at` | RFC 3339 | `expires_at` drives retention |

## 3. Grant

A grant lets a person lend a **read-only slice** of their personal memory.

| Field | Notes |
|---|---|
| `grantor` | The person sharing |
| `grantee` | `org:<id>` or an agent id such as `agent:scheduler` |
| `purpose` | Must equal the caller's token purpose, or `*` |
| `types`, `tags` | The slice. Empty means all. |
| `max_sensitivity` | Records above this level are never exposed |
| `expires_at`, `revoked_at` | Inactive once either has passed |

Grants never copy data. Revoking a grant cuts off access on the next call.

## 4. Access token (principal)

| Claim | Meaning |
|---|---|
| `sub` | Who is calling (`user:alex`, `agent:ops`) |
| `acting_for` | The person the caller acts for |
| `org`, `teams` | Company context |
| `scopes` | `personal` and/or `company` |
| `perms` | `read`, `write`, `admin` |
| `purpose` | Why the caller is asking. Matched against grants. |
| `max_sensitivity` | Ceiling for reads and writes |
| `exp` | Expiry. Tokens should be short-lived and minted per agent run. |

## 5. Access rules

| | Read | Write | Forget |
|---|---|---|---|
| Personal | Owner (`acting_for == owner`), or a matching active grant | Owner only | Owner only |
| Company | Same org, `company` scope, team match | Same, plus `write` | Same org, `admin` |

On every operation, the record's `sensitivity` must not exceed the token's
`max_sensitivity`. A record the caller cannot read is reported as **not found**,
so its existence is never revealed.

## 6. The seven verbs

| Verb | REST | Description |
|---|---|---|
| remember | `POST /memories` | If `scope` is omitted, the service suggests one. When unsure it returns `409` with a suggestion, so the agent asks the person. |
| recall | `POST /recall` | Similarity search over everything the token may read, with optional scope, type and tag filters |
| update | `PATCH /memories/{id}` | New version. Old versions remain at `GET /memories/{id}/history`. |
| forget | `DELETE /memories/{id}` · `POST /forget-me` | Deletes the record, its history, embedding and cache entries. `forget-me` also revokes all grants and shreds the person's key. |
| grant | `POST /grants` · `DELETE /grants/{id}` · `GET /grants` | Create, revoke and list grants |
| export | `GET /export?scope=` | JSON Lines of everything the caller owns |
| audit | `GET /audit?scope=` · `GET /audit/verify` | Who did what to my memory. Hash-chain verification. |

## 7. Audit log

The log is append-only. Each entry holds `ts, actor, acting_for, action, outcome,
owner, targets[], detail` and `hash = sha256(prev_hash + entry)`. Entries never
contain memory content. A recall that returns another person's memory through a
grant writes an entry under **that person's** owner id, so they can always see who
read their memory and through which grant.

## 8. Storage and keys (informative)

* Hot tier: an in-process LRU of decrypted records.
* Warm tier: embeddings and content-free metadata in RAM, partitioned by
  (scope, owner), backed by the database.
* Cold tier: the database. Content is encrypted per owner. Metadata is kept in
  clear for filtering.
* Keys: envelope encryption. Each owner's data key is wrapped by a master key.
  Deleting a data key makes that owner's data unreadable everywhere ("crypto-shredding").

## 9. Known limits of v1

* Embeddings are stored unencrypted. A vector can leak hints about its content.
  Deployments with strict requirements should keep embeddings in the owner's
  encrypted store, or use a private embedding model.
* Personal data keys are held by the service, wrapped by the master key. A
  stronger mode, where the person holds their own key on their device, fits the
  same `KeyStore` interface and is planned for v1.1.
