import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from siorf.attack_engine.interactsh_client import InteractshClient
from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.utils.http_client import HTTPResponse


def _fake_server_poll_response(client: InteractshClient, interaction: dict) -> bytes:
    """Build a /poll response shaped exactly like a real Interactsh server
    would, encrypted against the CLIENT's own public key - proving the
    client's decrypt path is the real mathematical inverse of a real
    server's encrypt path, not just "returns whatever I mocked"."""
    aes_key = b"0123456789abcdef"  # 16 bytes = AES-128
    iv = b"fedcba9876543210"  # 16 bytes

    public_key = client._private_key.public_key()
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    plaintext = json.dumps(interaction).encode("utf-8")
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    encoded_interaction = base64.b64encode(iv + ciphertext).decode("ascii")
    encoded_aes_key = base64.b64encode(encrypted_aes_key).decode("ascii")

    body = json.dumps({"data": [encoded_interaction], "aes_key": encoded_aes_key}).encode("utf-8")
    return body


class TestInteractshClient(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.storage_path = str(Path(self.tmpdir.name) / "oob.jsonl")
        self.collaborator = AirgappedCollaborator(self.storage_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    async def test_unavailable_without_server_url(self):
        client = InteractshClient(config={}, collaborator=self.collaborator)
        self.assertFalse(client.available)
        self.assertFalse(await client.register())

    async def test_register_sets_payload_domain(self):
        client = InteractshClient(
            config={"server_url": "https://oast.example.com"}, collaborator=self.collaborator,
        )
        client.http_client.post = AsyncMock(
            return_value=HTTPResponse(status_code=200, headers={}, body=b"{}", url="https://oast.example.com/register", elapsed_time=0.1)
        )

        registered = await client.register()

        self.assertTrue(registered)
        domain = client.payload_domain()
        self.assertIsNotNone(domain)
        self.assertTrue(domain.endswith("oast.example.com"))
        self.assertTrue(domain.startswith(client.correlation_id))

    async def test_register_failure_leaves_payload_domain_none(self):
        client = InteractshClient(
            config={"server_url": "https://oast.example.com"}, collaborator=self.collaborator,
        )
        client.http_client.post = AsyncMock(
            return_value=HTTPResponse(status_code=500, headers={}, body=b"", url="https://oast.example.com/register", elapsed_time=0.1)
        )

        registered = await client.register()

        self.assertFalse(registered)
        self.assertIsNone(client.payload_domain())

    async def test_poll_decrypts_real_rsa_aes_roundtrip_and_records_observation(self):
        client = InteractshClient(
            config={"server_url": "https://oast.example.com"}, collaborator=self.collaborator,
        )
        client.http_client.post = AsyncMock(
            return_value=HTTPResponse(status_code=200, headers={}, body=b"{}", url="https://oast.example.com/register", elapsed_time=0.1)
        )
        await client.register()

        interaction = {
            "protocol": "dns",
            "unique-id": client.correlation_id,
            "full-id": f"{client.correlation_id}.oast.example.com",
            "remote-address": "203.0.113.5",
        }
        response_body = _fake_server_poll_response(client, interaction)
        client.http_client.get = AsyncMock(
            return_value=HTTPResponse(status_code=200, headers={}, body=response_body, url="https://oast.example.com/poll", elapsed_time=0.1)
        )

        results = await client.poll(family="ssrf")

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["protocol"], "dns")
        self.assertEqual(results[0]["remote-address"], "203.0.113.5")

        token = f"siorf-ssrf-{client.correlation_id[:16]}"
        observations = self.collaborator.observations_for(token)
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["source"], "interactsh_client")

    async def test_poll_before_register_returns_empty(self):
        client = InteractshClient(
            config={"server_url": "https://oast.example.com"}, collaborator=self.collaborator,
        )
        client.http_client.get = AsyncMock()

        results = await client.poll()

        self.assertEqual(results, [])
        client.http_client.get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
