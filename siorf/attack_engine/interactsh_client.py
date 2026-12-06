"""
Interactsh-compatible OOB client.

Implements the standard Interactsh client protocol (as used by
projectdiscovery/interactsh and nuclei) against a configurable server:
generate an RSA keypair, POST /register with the public key + correlation
ID, embed the resulting `{correlation_id}.{server_domain}` in blind
SSRF/XXE/RCE payloads, then periodically POST /poll and decrypt whatever
interactions came back - the server returns each interaction log AES-
encrypted, with the AES key itself RSA-encrypted against the public key
this client registered, so only this client (holding the matching private
key) can decrypt them.

Off by default and unlike oob_listener.py's self-hosted HTTP/DNS/SMTP/LDAP
pair, there is no air-gapped mode here - this genuinely requires outbound
internet access to a public or self-hosted Interactsh server. Feeds into
the same AirgappedCollaborator.record_observation() sink as the self-
hosted listeners, so every downstream consumer (observations_for(), scan
findings) works unchanged regardless of which path produced the
observation - exactly oob_collaborator.py's existing docstring contract.
"""

from __future__ import annotations

import base64
import json
import secrets
import string
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _random_id(length: int) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


class InteractshClient:
    """One Interactsh registration/session. Construct one per scan (or per
    engagement) rather than sharing across concurrent scans - correlation_id
    and the RSA keypair are per-instance, matching how a real interaction
    domain must be unique per session to attribute callbacks correctly."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        collaborator: Optional[AirgappedCollaborator] = None,
    ):
        self.config = config or {}
        self.server_url = str(self.config.get("server_url") or "").rstrip("/")
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.collaborator = collaborator or AirgappedCollaborator(self.config.get("storage_path"))

        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.correlation_id = _random_id(20)
        self.secret_key = _random_id(32)
        self.registered = False
        self.interaction_domain: Optional[str] = None

    @property
    def available(self) -> bool:
        """False when no server_url is configured - callers should treat
        this as an additive, best-effort feature and skip it entirely
        rather than erroring, same convention as every other optional
        external-network feature in this codebase (EXPLOITDB_SYNC_ENABLED,
        SIORF_FEED_NVD_RECENT_ENABLED, ...)."""
        return bool(self.server_url)

    def _public_key_b64(self) -> str:
        pem = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(pem).decode("ascii")

    async def register(self) -> bool:
        """Register this session's keypair with the Interactsh server.
        Never raises - returns False on any failure (unreachable server,
        unexpected response shape, ...) so callers can treat this exactly
        like every other best-effort optional feature."""
        if not self.available:
            return False
        try:
            response = await self.http_client.post(
                f"{self.server_url}/register",
                json={
                    "public-key": self._public_key_b64(),
                    "secret-key": self.secret_key,
                    "correlation-id": self.correlation_id,
                },
            )
            if not response or response.status_code != 200:
                logger.debug(f"Interactsh register failed: HTTP {getattr(response, 'status_code', None)}")
                return False
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"Interactsh register failed: {exc}")
            return False

        # The interaction domain is the same host server_url points at -
        # /register doesn't return a separate domain field in the real
        # protocol; the operator's configured server IS the pool domain.
        self.interaction_domain = urlparse(self.server_url).netloc
        self.registered = True
        return True

    def payload_domain(self) -> Optional[str]:
        """The subdomain to embed in blind SSRF/XXE/RCE payloads (e.g.
        `http://{payload_domain()}/`). None until register() has
        succeeded."""
        if not self.registered or not self.interaction_domain:
            return None
        return f"{self.correlation_id}.{self.interaction_domain}"

    async def poll(self, family: str = "oob") -> List[Dict[str, Any]]:
        """Poll for new interactions, decrypt them, and record each one as
        an observation via the shared AirgappedCollaborator sink (same sink
        oob_listener.py's self-hosted listeners write to). Returns the
        decrypted interaction dicts (already recorded as a side effect);
        never raises - any failure (network, decrypt) yields an empty list."""
        if not self.registered:
            return []
        try:
            response = await self.http_client.get(
                f"{self.server_url}/poll?id={self.correlation_id}&secret={self.secret_key}"
            )
            if not response or response.status_code != 200 or not response.body:
                return []
            payload = json.loads(response.body.decode("utf-8", errors="ignore"))
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"Interactsh poll failed: {exc}")
            return []

        data = payload.get("data") or []
        aes_key_b64 = payload.get("aes_key")
        if not data or not aes_key_b64:
            return []

        try:
            aes_key = self._private_key.decrypt(
                base64.b64decode(aes_key_b64),
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"Interactsh AES key decryption failed: {exc}")
            return []

        interactions: List[Dict[str, Any]] = []
        for item in data:
            try:
                decrypted = self._decrypt_interaction(item, aes_key)
                interaction = json.loads(decrypted)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"Interactsh interaction decrypt failed: {exc}")
                continue

            interactions.append(interaction)
            # correlation_id (not the full interaction payload) becomes the
            # token so this stays queryable via the same
            # observations_for(token) contract every other observation
            # source already uses.
            token = f"siorf-{family}-{self.correlation_id[:16]}"
            self.collaborator.record_observation(
                token,
                source="interactsh_client",
                raw_event=interaction,
            )

        return interactions

    @staticmethod
    def _decrypt_interaction(encoded: str, aes_key: bytes) -> bytes:
        """Interactsh encodes each interaction as base64(iv[16] || ciphertext),
        AES-CFB mode, decrypted with the session's own AES key (itself
        delivered RSA-OAEP-encrypted in the same /poll response)."""
        raw = base64.b64decode(encoded)
        iv, ciphertext = raw[:16], raw[16:]
        cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

    async def close(self) -> None:
        await self.http_client.close()
