"""MemVault: open, secure, reusable memory for any AI system."""
from .auth import Principal, issue_token, verify_token
from .schema import Consent, Grant, MemoryRecord, MemoryType, Scope, Sensitivity, Source
from .service import Forbidden, MemoryService, NotFound, ScopeUnclear
from .store import Store

__version__ = "0.1.0"

__all__ = [
    "Consent", "Forbidden", "Grant", "MemoryRecord", "MemoryService", "MemoryType", "NotFound",
    "Principal", "Scope", "ScopeUnclear", "Sensitivity", "Source", "Store", "issue_token", "verify_token",
]


def open_vault(path: str = "memvault.db", master_key: bytes | None = None) -> MemoryService:
    """Convenience: open (or create) a vault at `path`."""
    return MemoryService(Store(path, master_key))
