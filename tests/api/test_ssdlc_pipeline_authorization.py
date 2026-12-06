"""The SSDLC pipeline must apply the same run gates as POST /scanner-modules/runs."""

import asyncio

import pytest
from fastapi import HTTPException

from siorf.api.auth.rbac import TenantScope
from siorf.api.routers import ssdlc
from siorf.scanner_modules.access import ScannerAccessDenied

USER = {"user_id": "u1", "role": "operator"}


class _Service:
    def __init__(self):
        self.calls = 0

    async def pipeline_plan(self, *args):
        self.calls += 1
        return {"runs": []}


def _run(service, modules, config=None):
    payload = ssdlc.PipelinePlan(target="https://app.example.com", modules=modules, config=config or {})
    return asyncio.run(ssdlc.pipeline("w1", payload, s=service, u=USER, scope=TenantScope("ws"), db=object()))


def test_unauthorized_target_queues_nothing(monkeypatch):
    async def deny(db, user, module_id, target, config, workspace_id=None):
        if module_id == "sqlmap-injection":
            raise ScannerAccessDenied("Target is not in Authorized Targets")

    async def gate(*args):
        return None

    monkeypatch.setattr(ssdlc, "check_run_access", deny)
    monkeypatch.setattr(ssdlc, "enforce_campaign_gate", gate)
    service = _Service()
    with pytest.raises(HTTPException) as exc:
        _run(service, ["api-security", "sqlmap-injection"])
    assert exc.value.status_code == 403
    assert service.calls == 0


def test_active_modules_pass_campaign_gate_with_overridden_url(monkeypatch):
    gated = []

    async def allow(*args, **kwargs):
        return None

    async def gate(db, user, workspace_id, campaign_id, url, action):
        gated.append((workspace_id, campaign_id, url, action))
        raise HTTPException(403, "campaign suspended")

    monkeypatch.setattr(ssdlc, "check_run_access", allow)
    monkeypatch.setattr(ssdlc, "enforce_campaign_gate", gate)
    service = _Service()
    config = {"target_url": "https://other.example.com", "campaign_id": "c1"}
    with pytest.raises(HTTPException):
        _run(service, ["nuclei-templates"], config)
    assert gated == [("ws", "c1", "https://other.example.com", "scanner_module")]
    assert service.calls == 0
