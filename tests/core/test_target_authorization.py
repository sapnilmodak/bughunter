"""Tests for the centralized target-authorization service.

Covers the fail-closed IP policy, DNS-rebinding protection, redirect
validation, userinfo smuggling rejection, literal-IP / CIDR authorization, and
the loopback opt-in used by local-only lab engagements.
"""

from __future__ import annotations

import ipaddress

import pytest

from siorf.core.target_authorization import (
    TargetAuthorizationError,
    TargetAuthorizationService,
)

pytestmark = pytest.mark.asyncio


class FakeRepo:
    """Stand-in for AuthorizedTargetsRepository with deterministic membership."""

    def __init__(self, names=(), nets=()):
        self.names = set(names)
        self.nets = set(nets)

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


def make_resolver(mapping):
    async def resolver(host):
        return mapping.get(host, [])
    return resolver


PUBLIC = "93.184.216.34"  # genuinely public (example.com); not RFC1918/doc range


async def test_authorized_public_host_allowed():
    repo = FakeRepo(names={"scope.example"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example/path?q=1")
    assert d.allowed and d.resolved_ips == [PUBLIC]


async def test_unregistered_host_denied():
    repo = FakeRepo(names={"scope.example"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({"evil.example": [PUBLIC]}))
    d = await svc.authorize("https://evil.example")
    assert not d.allowed and d.code == "not_authorized"


async def test_dns_rebinding_to_loopback_denied():
    repo = FakeRepo(names={"rebind.example"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({"rebind.example": ["127.0.0.1"]}))
    d = await svc.authorize("http://rebind.example")
    assert not d.allowed and d.code == "dns_rebinding"


async def test_every_resolved_ip_must_pass():
    repo = FakeRepo(names={"multi.example"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({"multi.example": [PUBLIC, "10.0.0.5"]}))
    d = await svc.authorize("http://multi.example")
    assert not d.allowed and d.code == "dns_rebinding"


async def test_userinfo_smuggling_rejected():
    repo = FakeRepo(names={"scope.example"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("http://scope.example@evil.example/")
    assert not d.allowed and d.code == "ambiguous_target"


async def test_empty_and_whitespace_targets_denied():
    svc = TargetAuthorizationService(FakeRepo(), resolver=make_resolver({}))
    for bad in ["", "   ", "ht tp://x", "http://a\\b"]:
        d = await svc.authorize(bad)
        assert not d.allowed and d.code == "ambiguous_target"


async def test_metadata_literal_denied_even_if_resolution_opts_exist():
    repo = FakeRepo(names={"169.254.169.254"})  # even if someone registered it
    svc = TargetAuthorizationService(repo, resolver=make_resolver({}))
    d = await svc.authorize("http://169.254.169.254")
    assert not d.allowed and d.code == "ip_policy"


async def test_loopback_optin_allows_rebind_for_local_lab():
    repo = FakeRepo(names={"rebind.example"})
    svc = TargetAuthorizationService(
        repo, resolver=make_resolver({"rebind.example": ["127.0.0.1"]}), allow_loopback=True)
    d = await svc.authorize("http://rebind.example")
    assert d.allowed


async def test_literal_ip_authorized_via_cidr_row():
    repo = FakeRepo(nets={"93.184.216.0/24"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({}))
    assert (await svc.authorize("93.184.216.7")).allowed
    d = await svc.authorize("198.51.100.7")
    assert not d.allowed and d.code == "not_authorized"


async def test_redirect_validation_reauthorizes_destination():
    repo = FakeRepo(names={"rebind.example"})
    svc = TargetAuthorizationService(repo, resolver=make_resolver({"rebind.example": ["127.0.0.1"]}))
    d = await svc.validate_redirect("http://rebind.example/next")
    assert not d.allowed and "redirect blocked" in d.reason


async def test_resolution_failure_fails_closed():
    async def boom(host):
        raise OSError("dns down")
    repo = FakeRepo(names={"scope.example"})
    svc = TargetAuthorizationService(repo, resolver=boom)
    d = await svc.authorize("http://scope.example")
    assert not d.allowed and d.code == "resolution_failed"


async def test_raise_for_status():
    svc = TargetAuthorizationService(FakeRepo(), resolver=make_resolver({}))
    d = await svc.authorize("http://nope.example")
    with pytest.raises(TargetAuthorizationError):
        d.raise_for_status()


class GovRepo:
    """Repo returning a fixed governance record, for enforcement tests."""

    def __init__(self, record, *, categories_feature=True):
        self._record = record
        self._categories_feature = categories_feature

    async def is_authorized(self, host):
        return True, dict(self._record)

    @staticmethod
    def is_category_approved(record, category):
        if not category or not record:
            return True
        cats = record.get("approved_categories")
        if not cats:
            return True
        return category in cats


async def test_governance_backward_compat_no_fields_allows():
    # A record with no governance fields must still authorize (legacy rows).
    svc = TargetAuthorizationService(GovRepo({"target": "scope.example"}),
                                     resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example", operation="web_scan")
    assert d.allowed


async def test_governance_pending_denied():
    svc = TargetAuthorizationService(GovRepo({"target": "scope.example", "approval_status": "pending"}),
                                     resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")
    assert not d.allowed and d.code == "not_approved"


async def test_governance_authorized_from_future_denied():
    import time as _t
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "approval_status": "approved",
                 "authorized_from": _t.time() + 86400}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")
    assert not d.allowed and d.code == "not_yet_authorized"


async def test_governance_authorized_from_past_allows():
    import time as _t
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "approval_status": "approved",
                 "authorized_from": _t.time() - 10}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")
    assert d.allowed


async def test_governance_ownership_required_and_unverified_denied():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "ownership_verified": False}),
        resolver=make_resolver({"scope.example": [PUBLIC]}),
        require_ownership_verified=True)
    d = await svc.authorize("https://scope.example")
    assert not d.allowed and d.code == "ownership_unverified"


async def test_governance_ownership_required_and_verified_allows():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "ownership_verified": True}),
        resolver=make_resolver({"scope.example": [PUBLIC]}),
        require_ownership_verified=True)
    d = await svc.authorize("https://scope.example")
    assert d.allowed


async def test_governance_category_not_approved_denied():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "approved_categories": ["recon"]}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example", operation="web_scan")
    assert not d.allowed and d.code == "category_not_approved"


async def test_governance_category_approved_allows():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "approved_categories": ["web_scan", "recon"]}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example", operation="web_scan")
    assert d.allowed


async def test_global_freeze_denies_everything():
    svc = TargetAuthorizationService(GovRepo({"target": "scope.example"}),
                                     resolver=make_resolver({"scope.example": [PUBLIC]}),
                                     frozen=True)
    d = await svc.authorize("https://scope.example")
    assert not d.allowed and d.code == "maintenance_freeze"


async def test_authorize_target_helper_one_call():
    from siorf.core.target_authorization import authorize_target, RECON
    repo = GovRepo({"target": "scope.example", "approved_categories": ["recon"]})
    d = await authorize_target(repo, "https://scope.example", operation=RECON,
                               resolver=make_resolver({"scope.example": [PUBLIC]}))
    assert d.allowed


async def test_tenant_mismatch_denied():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "workspace_id": "ws-1"}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example", workspace_id="ws-2")
    assert not d.allowed and d.code == "tenant_mismatch"


async def test_tenant_match_allowed():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "workspace_id": "ws-1"}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example", workspace_id="ws-1")
    assert d.allowed


async def test_tenant_global_record_allows_any_workspace():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "workspace_id": None}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example", workspace_id="ws-2")
    assert d.allowed


async def test_tenant_check_skipped_when_caller_passes_no_workspace():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "workspace_id": "ws-1"}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")  # no workspace_id
    assert d.allowed


async def test_maintenance_window_active_denied():
    import time as _t
    now = _t.time()
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example",
                 "maintenance_windows": [{"start_epoch": now - 60, "end_epoch": now + 60}]}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")
    assert not d.allowed and d.code == "maintenance_window"


async def test_maintenance_window_past_allows():
    import time as _t
    now = _t.time()
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example",
                 "maintenance_windows": [{"start_epoch": now - 3600, "end_epoch": now - 1800}]}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")
    assert d.allowed


async def test_malformed_maintenance_window_ignored_not_fail_open():
    svc = TargetAuthorizationService(
        GovRepo({"target": "scope.example", "maintenance_windows": [{"start_epoch": "oops"}]}),
        resolver=make_resolver({"scope.example": [PUBLIC]}))
    d = await svc.authorize("https://scope.example")
    assert d.allowed  # malformed entry skipped; other gates still apply
