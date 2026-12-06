import unittest
from unittest.mock import AsyncMock, patch, MagicMock

from siorf.scanner_modules.p1_handlers import run_ssrf_deep
from siorf.utils.http_client import HTTPResponse


def _plain_response(status=404, body=b"not found"):
    return HTTPResponse(status_code=status, headers={}, body=body, url="http://example.test/", elapsed_time=0.05)


class TestSsrfDeepInteractsh(unittest.IsolatedAsyncioTestCase):
    TARGET = "https://example.test/fetch?url=http://example.com"

    async def test_without_interactsh_config_uses_airgapped_canary(self):
        """No SIORF_INTERACTSH_SERVER_URL / config.interactsh.server_url -
        must behave exactly as before (canary/dns_label path), never
        constructing an InteractshClient at all."""
        mock_http = AsyncMock()
        mock_http.get = AsyncMock(return_value=_plain_response())
        mock_http.put = AsyncMock(return_value=_plain_response(status=401))
        mock_http.close = AsyncMock()

        with patch("siorf.utils.http_client.HTTPClient", return_value=mock_http), \
             patch("siorf.attack_engine.interactsh_client.InteractshClient") as MockInteractsh:
            result = await run_ssrf_deep(self.TARGET, {"scan_id": "s1"})

        MockInteractsh.assert_not_called()
        callback_finding = next(f for f in result["findings"] if f["id"].startswith("ssrf-deep-callback"))
        self.assertEqual(callback_finding["evidence"]["oob_source"], "airgapped_collaborator")

    async def test_with_interactsh_configured_and_registered_uses_payload_domain(self):
        mock_http = AsyncMock()
        mock_http.get = AsyncMock(return_value=_plain_response())
        mock_http.put = AsyncMock(return_value=_plain_response(status=401))
        mock_http.close = AsyncMock()

        mock_interactsh = MagicMock()
        mock_interactsh.register = AsyncMock(return_value=True)
        mock_interactsh.payload_domain = MagicMock(return_value="abc123def456.oast.example.com")
        mock_interactsh.correlation_id = "abc123def456ghij7890"
        mock_interactsh.poll = AsyncMock(return_value=[])
        mock_interactsh.close = AsyncMock()

        with patch("siorf.utils.http_client.HTTPClient", return_value=mock_http), \
             patch("siorf.attack_engine.interactsh_client.InteractshClient", return_value=mock_interactsh), \
             patch("asyncio.sleep", new=AsyncMock()):
            result = await run_ssrf_deep(
                self.TARGET,
                {"scan_id": "s1", "interactsh": {"server_url": "https://oast.example.com"}},
            )

        mock_interactsh.register.assert_awaited_once()
        mock_interactsh.poll.assert_awaited_once()
        mock_interactsh.close.assert_awaited_once()

        callback_finding = next(f for f in result["findings"] if f["id"].startswith("ssrf-deep-callback"))
        self.assertEqual(callback_finding["evidence"]["oob_source"], "interactsh_client")
        self.assertIn("abc123def456.oast.example.com", callback_finding["evidence"]["callback_url"])
        self.assertEqual(callback_finding["evidence"]["oob_token"], "siorf-ssrf-abc123def456ghij")

    async def test_interactsh_registration_failure_falls_back_gracefully(self):
        mock_http = AsyncMock()
        mock_http.get = AsyncMock(return_value=_plain_response())
        mock_http.put = AsyncMock(return_value=_plain_response(status=401))
        mock_http.close = AsyncMock()

        mock_interactsh = MagicMock()
        mock_interactsh.register = AsyncMock(return_value=False)
        mock_interactsh.close = AsyncMock()

        with patch("siorf.utils.http_client.HTTPClient", return_value=mock_http), \
             patch("siorf.attack_engine.interactsh_client.InteractshClient", return_value=mock_interactsh):
            result = await run_ssrf_deep(
                self.TARGET,
                {"scan_id": "s1", "interactsh": {"server_url": "https://oast.example.com"}},
            )

        mock_interactsh.register.assert_awaited_once()
        callback_finding = next(f for f in result["findings"] if f["id"].startswith("ssrf-deep-callback"))
        self.assertEqual(callback_finding["evidence"]["oob_source"], "airgapped_collaborator")

    async def test_interactsh_observed_interaction_escalates_finding(self):
        """End-to-end: an Interactsh poll() that actually records an
        observation (via the shared AirgappedCollaborator) must upgrade the
        callback finding to critical/confirmed, same as the self-hosted
        listener path already does."""
        mock_http = AsyncMock()
        mock_http.get = AsyncMock(return_value=_plain_response())
        mock_http.put = AsyncMock(return_value=_plain_response(status=401))
        mock_http.close = AsyncMock()

        captured_collaborator = {}

        def _fake_interactsh_ctor(config=None, collaborator=None):
            captured_collaborator["instance"] = collaborator
            client = MagicMock()
            client.register = AsyncMock(return_value=True)
            client.payload_domain = MagicMock(return_value="xyz789.oast.example.com")
            client.correlation_id = "xyz789correlationid1"

            async def _poll(family="ssrf"):
                token = f"siorf-{family}-{client.correlation_id[:16]}"
                collaborator.record_observation(token, source="interactsh_client", raw_event={"protocol": "http"})
                return [{"protocol": "http"}]

            client.poll = _poll
            client.close = AsyncMock()
            return client

        with patch("siorf.utils.http_client.HTTPClient", return_value=mock_http), \
             patch("siorf.attack_engine.interactsh_client.InteractshClient", side_effect=_fake_interactsh_ctor), \
             patch("asyncio.sleep", new=AsyncMock()):
            result = await run_ssrf_deep(
                self.TARGET,
                {"scan_id": "s1", "interactsh": {"server_url": "https://oast.example.com"}},
            )

        callback_finding = next(f for f in result["findings"] if f["id"].startswith("ssrf-deep-callback"))
        self.assertEqual(callback_finding["severity"], "critical")
        self.assertTrue(callback_finding["evidence"]["oob_confirmed"])


if __name__ == "__main__":
    unittest.main()
