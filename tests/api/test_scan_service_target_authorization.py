"""Integration tests for the scan-launch target-authorization gate.

``ScanService._authorize_target`` is the single front door every web-scan
launch passes through. These tests prove the gate now routes through the
centralized ``TargetAuthorizationService`` (registry allow-list AND a
fail-closed IP policy with DNS-rebinding protection) rather than the old bare
hostname allow-list, while the loopback opt-in still lets local lab fixtures
run.
"""

from __future__ import annotations

import ipaddress

import pytest

from siorf.api.services.scan_service import ScanService

pytestmark = pytest.mark.asyncio


class _FakeRepo:
    """Patched in for AuthorizedTargetsRepository(storage)."""

    names: set = set()
    nets: set = set()

    def __init__(self, storage=None):
        self.storage = storage

    async def is_authorized(self, host):
        ok = host in self.names
        return ok, ({"target": host, "engagement_name": "e"} if ok else None)

    async def is_network_authorized(self, cidr_or_ip):
        try:
            req = ipaddress.ip_network(cidr_or_ip, strict=False)
        except ValueError:
            return False, None
        for n in self.nets:
            net = ipaddress.ip_network(n, strict=False)
            if req.version == net.version and req.subnet_of(net):
                return True, {"target": n}
        return False, None


class _FakeOrchestrator:
    storage = object()

    async def _ensure_storage(self):
        return None


def _patch(monkeypatch, *, names=(), nets=(), resolves=None):
    _FakeRepo.names = set(names)
    _FakeRepo.nets = set(nets)
    monkeypatch.setattr(
        "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository",
        _FakeRepo,
    )
    mapping = dict(resolves or {})

    async def resolver(host):
        return mapping.get(host, [])

    monkeypatch.setattr("siorf.core.target_authorization._default_resolver", resolver)


PUBLIC = "93.184.216.34"


async def test_gate_allows_registered_public_target(monkeypatch):
    _patch(monkeypatch, names={"scope.example"}, resolves={"scope.example": [PUBLIC]})
    svc = ScanService(_FakeOrchestrator())
    d = await svc._authorize_target("https://scope.example/app", "scope.example")
    assert d.allowed and d.resolved_ips == [PUBLIC]


async def test_gate_rejects_unregistered_target(monkeypatch):
    _patch(monkeypatch, names={"scope.example"}, resolves={"evil.example": [PUBLIC]})
    svc = ScanService(_FakeOrchestrator())
    d = await svc._authorize_target("https://evil.example", "evil.example")
    assert not d.allowed and d.code == "not_authorized"


async def test_gate_blocks_dns_rebinding_to_internal(monkeypatch):
    # Registered hostname that (now) resolves to loopback: the bare allow-list
    # would have allowed it; the new gate fails closed.
    _patch(monkeypatch, names={"scope.example"}, resolves={"scope.example": ["127.0.0.1"]})
    svc = ScanService(_FakeOrchestrator())
    d = await svc._authorize_target("http://scope.example", "scope.example")
    assert not d.allowed and d.code == "dns_rebinding"
    assert d.matched_record is not None  # it WAS in the registry


async def test_gate_allows_loopback_lab_when_opted_in(monkeypatch):
    monkeypatch.setenv("SIORF_TARGET_AUTH_ALLOW_LOOPBACK", "1")
    _patch(monkeypatch, names={"lab.local"}, resolves={"lab.local": ["127.0.0.1"]})
    svc = ScanService(_FakeOrchestrator())
    d = await svc._authorize_target("http://lab.local", "lab.local")
    assert d.allowed
