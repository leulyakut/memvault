"""Encryption at rest with one data key per owner (envelope encryption).

* Each owner (a person, or an org) gets its own data key.
* Data keys are stored wrapped (encrypted) by a master key.
* Deleting an owner's data key makes every copy of their data unreadable,
  including backups ("crypto-shredding"). That is how `forget_owner` works.

The master key comes from MEMVAULT_MASTER_KEY. In production, replace
`KeyStore` with a KMS/HSM adapter, or with client-held keys for personal
memory, keeping the same three methods.
"""
from __future__ import annotations

import os
import sqlite3

from cryptography.fernet import Fernet, InvalidToken


class KeyStore:
    def __init__(self, conn: sqlite3.Connection, master_key: bytes | None = None):
        key = master_key or os.environ.get("MEMVAULT_MASTER_KEY", "").encode()
        if not key:
            raise RuntimeError(
                "Set MEMVAULT_MASTER_KEY (generate one with: python -m memvault.admin new-master-key)"
            )
        self._master = Fernet(key)
        self._conn = conn
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS keys (owner TEXT PRIMARY KEY, wrapped BLOB NOT NULL)"
        )
        self._cache: dict[str, Fernet] = {}

    def _key_for(self, owner: str, create: bool) -> Fernet | None:
        if owner in self._cache:
            return self._cache[owner]
        row = self._conn.execute("SELECT wrapped FROM keys WHERE owner=?", (owner,)).fetchone()
        if row:
            f = Fernet(self._master.decrypt(row[0]))
        elif create:
            raw = Fernet.generate_key()
            self._conn.execute(
                "INSERT INTO keys(owner, wrapped) VALUES (?, ?)", (owner, self._master.encrypt(raw))
            )
            f = Fernet(raw)
        else:
            return None
        self._cache[owner] = f
        return f

    def encrypt(self, owner: str, plaintext: str) -> bytes:
        return self._key_for(owner, create=True).encrypt(plaintext.encode())

    def decrypt(self, owner: str, ciphertext: bytes) -> str:
        f = self._key_for(owner, create=False)
        if f is None:
            raise PermissionError(f"No key for {owner}: data was shredded")
        try:
            return f.decrypt(ciphertext).decode()
        except InvalidToken as e:  # pragma: no cover
            raise PermissionError("Ciphertext could not be decrypted") from e

    def shred(self, owner: str) -> None:
        self._conn.execute("DELETE FROM keys WHERE owner=?", (owner,))
        self._cache.pop(owner, None)
