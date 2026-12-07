"""Admin CLI.

  python -m memvault.admin new-master-key
  python -m memvault.admin new-secret
  python -m memvault.admin token --sub user:alex --acting-for alex --scopes personal --perms read,write
  python -m memvault.admin verify-audit
"""
from __future__ import annotations

import argparse
import os
import secrets

from cryptography.fernet import Fernet


def main(argv=None):
    ap = argparse.ArgumentParser(prog="memvault.admin")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("new-master-key")
    sub.add_parser("new-secret")
    t = sub.add_parser("token")
    t.add_argument("--sub", required=True)
    t.add_argument("--acting-for")
    t.add_argument("--org")
    t.add_argument("--teams", default="")
    t.add_argument("--scopes", default="personal")
    t.add_argument("--perms", default="read")
    t.add_argument("--purpose", default="general")
    t.add_argument("--max-sensitivity", default="internal")
    t.add_argument("--ttl", type=int, default=1800)
    sub.add_parser("verify-audit")
    a = ap.parse_args(argv)

    if a.cmd == "new-master-key":
        print(Fernet.generate_key().decode())
    elif a.cmd == "new-secret":
        print(secrets.token_urlsafe(48))
    elif a.cmd == "token":
        from .auth import Principal, issue_token
        split = lambda s: [x for x in s.split(",") if x]
        p = Principal(sub=a.sub, acting_for=a.acting_for, org=a.org, teams=split(a.teams),
                      scopes=split(a.scopes), perms=split(a.perms), purpose=a.purpose,
                      max_sensitivity=a.max_sensitivity)
        print(issue_token(p, a.ttl))
    elif a.cmd == "verify-audit":
        from . import open_vault
        print(open_vault(os.environ.get("MEMVAULT_DB", "memvault.db")).audit_log.verify())


if __name__ == "__main__":
    main()
