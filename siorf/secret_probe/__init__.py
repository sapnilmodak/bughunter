"""Secret / credential HTTP probe (scoped)."""

from siorf.secret_probe.validator import (
    probe_authorization,
    redact_secret,
    live_validate_secret,
    is_live_validation_enabled,
)
from siorf.secret_probe.finding_bridge import (
    extract_credential_hints,
    build_authorization_header_from_user_secret,
)

__all__ = [
    "probe_authorization",
    "redact_secret",
    "live_validate_secret",
    "is_live_validation_enabled",
    "extract_credential_hints",
    "build_authorization_header_from_user_secret",
]
