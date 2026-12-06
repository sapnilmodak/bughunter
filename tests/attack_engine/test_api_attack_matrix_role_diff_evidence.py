import pytest

from siorf.attack_engine.api_attack_matrix import APIAttackMatrix


class FakeResponse:
    def __init__(self, body: bytes):
        self.status_code = 200
        self.headers = {"Set-Cookie": "session=secret"}
        self.body = body
        self.elapsed_time = 0.05


@pytest.mark.asyncio
async def test_api_attack_matrix_attaches_role_diff_replay_evidence(monkeypatch):
    matrix = APIAttackMatrix(config={"access_control": {"min_diff": 0.15}})

    async def fake_request(method, url, headers, json_body=None):
        if headers.get("X-Role") == "viewer":
            return FakeResponse(b'{"admin": true, "id": 2}')
        return FakeResponse(b'{"admin": true, "id": 2}')

    monkeypatch.setattr(matrix, "_request", fake_request)

    result = await matrix.run(
        [{"url": "https://app.example.test/api/users/1", "method": "GET"}],
        auth_profiles={
            "primary": {"name": "admin", "headers": {"X-Role": "admin"}},
            "secondary": {"name": "viewer", "headers": {"X-Role": "viewer"}},
        },
    )

    role_findings = [f for f in result["findings"] if f["vulnerability"] == "api_bola_idor"]
    assert role_findings
    evidence = role_findings[0]["evidence"]
    assert evidence["proof_type"] == "role_diff_replay"
    assert evidence["low_role"] == "viewer"
    assert evidence["high_role"] == "admin"
    assert evidence["low_role_response"]["headers"]["Set-Cookie"] == "[REDACTED]"
    assert evidence["replay_steps"][0]["role"] == "viewer"
