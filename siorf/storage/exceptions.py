"""Storage-layer exceptions (explicit, production-friendly)."""

from typing import Optional


class MigrationRollbackUnsupported(Exception):
    """Raised when a migration defines no rollback path."""

    def __init__(self, version: str, message: Optional[str] = None) -> None:
        self.version = version
        default = (
            f"Rollback is not defined for migration {version}. "
            "Restore from database backup or redeploy a prior schema snapshot."
        )
        super().__init__(message or default)
