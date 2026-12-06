"""Local-account MFA: enrolment, verification, recovery codes and the per-role requirement.

The TOTP secret is encrypted with the platform credential key
(CREDENTIAL_ENCRYPTION_KEY); recovery codes are stored only as SHA-256 hashes
(they carry 80 random bits, so a slow hash adds nothing).
"""

import hashlib
import json
import secrets
import time
from typing import Any, Dict, List, Optional

from siorf.api.auth import totp
from siorf.api.auth.identity_schema import ensure_schema
from siorf.api.auth.login_throttle import LoginThrottle
from siorf.api.auth.rbac import Role
from siorf.utils.credential_crypto import decrypt_credential, encrypt_credential

# Separate from the password throttle: counts code/password checks of MFA operations per account.
mfa_throttle = LoginThrottle(scope="mfa")

RECOVERY_CODE_COUNT = 10
_ROLES_KEY = "mfa_required_roles"


def _hash_recovery(code: str) -> str:
    normalised = "".join(ch for ch in code.lower() if ch.isalnum())
    return hashlib.sha256(normalised.encode()).hexdigest()


class MfaService:
    def __init__(self, db: Any):
        self.db = db

    # --- policy ------------------------------------------------------------------

    async def required_roles(self) -> List[str]:
        await ensure_schema(self.db)
        row = await self.db.fetchone(
            "SELECT setting_value FROM identity_settings WHERE setting_key = ?", (_ROLES_KEY,)
        )
        return json.loads(row["setting_value"]) if row else []

    async def set_required_roles(self, roles: List[str], actor: str) -> List[str]:
        await ensure_schema(self.db)
        known = {r.value for r in Role}
        unknown = sorted(set(roles) - known)
        if unknown:
            raise ValueError(f"Unknown role(s): {', '.join(unknown)}")
        value = sorted(set(roles))
        await self.db.execute(
            "INSERT INTO identity_settings (setting_key, setting_value, updated_by, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (setting_key) DO UPDATE SET setting_value = excluded.setting_value, "
            "updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            (_ROLES_KEY, json.dumps(value), actor, time.time()),
        )
        await self.db.add_audit(actor, "auth.mfa.policy_changed", {"required_roles": value})
        return value

    # --- state -------------------------------------------------------------------

    async def _record(self, user_id: str) -> Optional[Dict[str, Any]]:
        await ensure_schema(self.db)
        row = await self.db.fetchone("SELECT * FROM identity_mfa WHERE user_id = ?", (user_id,))
        return dict(row) if row else None

    async def is_enabled(self, user_id: str) -> bool:
        record = await self._record(user_id)
        return bool(record and record["enabled"])

    async def status(self, user_id: str, role: str) -> Dict[str, Any]:
        enabled = await self.is_enabled(user_id)
        remaining = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM identity_mfa_recovery WHERE user_id = ?", (user_id,)
        )
        return {"enabled": enabled, "required": role in await self.required_roles(),
                "recovery_codes_remaining": int(remaining["c"]) if remaining else 0}

    async def login_requirement(self, user: Dict[str, Any]) -> Optional[str]:
        """What a correct password still needs: None, "verify" or "enroll"."""
        if await self.is_enabled(user["user_id"]):
            return "verify"
        if (user.get("role") or "viewer") in await self.required_roles():
            return "enroll"
        return None

    # --- enrolment ----------------------------------------------------------------

    async def begin_enrollment(self, user_id: str, username: str) -> Dict[str, str]:
        if await self.is_enabled(user_id):
            raise ValueError("MFA is already enabled; disable it before enrolling again")
        secret = totp.generate_secret()
        await self.db.execute("DELETE FROM identity_mfa WHERE user_id = ? AND enabled = 0", (user_id,))
        await self.db.execute(
            "INSERT INTO identity_mfa (user_id, secret_enc, enabled, last_used_step, created_at) VALUES (?, ?, 0, 0, ?)",
            (user_id, encrypt_credential(secret), time.time()),
        )
        return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, username)}

    async def confirm_enrollment(self, user_id: str, code: str) -> Optional[List[str]]:
        """Recovery codes (shown once) when ``code`` proves the authenticator has the secret."""
        record = await self._record(user_id)
        if not record or record["enabled"]:
            return None
        step = totp.matching_step(decrypt_credential(record["secret_enc"]), code.strip())
        if step is None:
            return None
        result = await self.db.execute(
            "UPDATE identity_mfa SET enabled = 1, last_used_step = ?, enabled_at = ? WHERE user_id = ? AND enabled = 0",
            (step, time.time(), user_id),
        )
        if not result.rowcount:
            return None
        codes = await self.new_recovery_codes(user_id)
        await self.db.add_audit(user_id, "auth.mfa.enabled", {})
        return codes

    async def new_recovery_codes(self, user_id: str) -> List[str]:
        raw = [secrets.token_hex(10) for _ in range(RECOVERY_CODE_COUNT)]
        await self.db.execute("DELETE FROM identity_mfa_recovery WHERE user_id = ?", (user_id,))
        for code in raw:
            await self.db.execute(
                "INSERT INTO identity_mfa_recovery (user_id, code_hash, created_at) VALUES (?, ?, ?)",
                (user_id, _hash_recovery(code), time.time()),
            )
        return ["-".join(code[i:i + 5] for i in range(0, 20, 5)) for code in raw]

    # --- verification ---------------------------------------------------------------

    async def verify_code(self, user_id: str, code: str) -> Optional[str]:
        """"totp" or "recovery" when accepted. Each TOTP step and recovery code works once."""
        record = await self._record(user_id)
        if not record or not record["enabled"]:
            return None
        code = code.strip().replace(" ", "")
        step = totp.matching_step(
            decrypt_credential(record["secret_enc"]), code, after_step=int(record["last_used_step"])
        )
        if step is not None:
            # Conditional update: of two parallel requests with one code only one wins.
            result = await self.db.execute(
                "UPDATE identity_mfa SET last_used_step = ? WHERE user_id = ? AND last_used_step < ?",
                (step, user_id, step),
            )
            return "totp" if result.rowcount else None
        result = await self.db.execute(
            "DELETE FROM identity_mfa_recovery WHERE user_id = ? AND code_hash = ?",
            (user_id, _hash_recovery(code)),
        )
        if result.rowcount:
            await self.db.add_audit(user_id, "auth.mfa.recovery_code_used", {})
            return "recovery"
        return None

    async def remove(self, user_id: str) -> None:
        await ensure_schema(self.db)
        await self.db.execute("DELETE FROM identity_mfa WHERE user_id = ?", (user_id,))
        await self.db.execute("DELETE FROM identity_mfa_recovery WHERE user_id = ?", (user_id,))
