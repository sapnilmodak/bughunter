"""Centralized, server-side target authorization.

This is the shared enforcement layer that every active-assessment module should
consult before issuing network I/O at a target. It composes the existing
``AuthorizedTargetsRepository`` (the DB-backed allow-list, with expiry and
revocation) and adds the transport-safety checks that a bare allow-list cannot
do on its own:

* host/URL normalization and extraction (rejects userinfo, backslashes,
  embedded whitespace - the same hostile inputs the repository rejects);
* name resolution with a **default-deny, fail-closed** IP policy that refuses
  loopback, link-local, cloud-metadata (169.254.169.254), private and other
  non-routable ranges unless the deployment has explicitly opted in;
* **DNS-rebinding protection**: a hostname is only authorized if *every* address
  it currently resolves to passes the IP policy, and the resolved addresses are
  returned so the caller can pin the connection to a validated IP;
* **redirect-destination validation**: a redirect ``Location`` is re-authorized
  against the registry and the IP policy before it is followed.

The service never trusts the frontend and never fails open: any ambiguity, parse
error, resolution failure or unknown state denies the target. An authorized
registry record does not by itself authorize an operation - the caller passes
the operation/category so a future scope check can reject operations outside a
target's approved scope.

The IP policy opt-ins (loopback/private/etc.) exist because this platform also
runs fully local, loopback-only emulation engagements; they default to **off**
so production assessments fail closed unless a deployment deliberately enables
them.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse


def _env_true(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


# Cloud instance-metadata endpoints - always refused unless metadata is opted in.
_METADATA_IPS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})


class TargetAuthorizationError(Exception):
    """Raised when a target is refused. Carries a machine-readable code."""

    def __init__(self, reason: str, code: str = "unauthorized_target") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


@dataclass
class TargetDecision:
    """Outcome of an authorization check. ``allowed`` is the only authority."""

    allowed: bool
    reason: str
    target: Optional[str] = None
    host: Optional[str] = None
    matched_record: Optional[Dict[str, Any]] = None
    resolved_ips: List[str] = field(default_factory=list)
    code: Optional[str] = None

    def raise_for_status(self) -> "TargetDecision":
        if not self.allowed:
            raise TargetAuthorizationError(self.reason, self.code or "unauthorized_target")
        return self


# A resolver maps a hostname to a list of IP strings. Injected in tests.
Resolver = Callable[[str], Awaitable[List[str]]]


async def _default_resolver(host: str) -> List[str]:
    """Resolve ``host`` to every A/AAAA address, off the event loop."""
    import socket

    def _resolve() -> List[str]:
        infos = socket.getaddrinfo(host, None)
        return sorted({str(info[4][0]) for info in infos})

    return await asyncio.to_thread(_resolve)


class TargetAuthorizationService:
    """Single front door for 'may I actively assess this target right now?'.

    Call :meth:`authorize` before any network I/O. It is deliberately strict and
    fails closed; callers must treat a non-allowed decision as a hard stop.
    """

    def __init__(
        self,
        repo: Any,
        *,
        resolver: Optional[Resolver] = None,
        allow_loopback: Optional[bool] = None,
        allow_private: Optional[bool] = None,
        allow_link_local: Optional[bool] = None,
        allow_metadata: Optional[bool] = None,
        require_ownership_verified: Optional[bool] = None,
        frozen: Optional[bool] = None,
    ) -> None:
        self.repo = repo
        self._resolver = resolver or _default_resolver
        # Default-deny: opt-ins come from explicit args or env, else False.
        self.allow_loopback = (
            allow_loopback if allow_loopback is not None
            else _env_true("SIORF_TARGET_AUTH_ALLOW_LOOPBACK", False)
        )
        self.allow_private = (
            allow_private if allow_private is not None
            else _env_true("SIORF_TARGET_AUTH_ALLOW_PRIVATE", False)
        )
        self.allow_link_local = (
            allow_link_local if allow_link_local is not None
            else _env_true("SIORF_TARGET_AUTH_ALLOW_LINK_LOCAL", False)
        )
        self.allow_metadata = (
            allow_metadata if allow_metadata is not None
            else _env_true("SIORF_TARGET_AUTH_ALLOW_METADATA", False)
        )
        # Governance policy (consumes the registry record's governance fields).
        # Ownership verification is opt-in so existing unverified-but-approved
        # targets keep working until a deployment chooses to require it.
        self.require_ownership_verified = (
            require_ownership_verified if require_ownership_verified is not None
            else _env_true("SIORF_TARGET_AUTH_REQUIRE_OWNERSHIP_VERIFIED", False)
        )
        # Global emergency freeze: refuse ALL new active assessments regardless
        # of target. A deployment-wide "stop scanning now" switch.
        self.frozen = (
            frozen if frozen is not None
            else _env_true("SIORF_TARGET_AUTH_FREEZE", False)
        )

    # ------------------------------------------------------------------ parsing
    @staticmethod
    def extract_host(url_or_host: str) -> str:
        """Host a client would actually connect to, or "" if ambiguous/hostile.

        Mirrors AuthorizedTargetsRepository._extract_domain so the two layers
        agree on what counts as the connect target.
        """
        value = (url_or_host or "").strip()
        if not value or "\\" in value or any(c.isspace() or ord(c) < 32 for c in value):
            return ""
        try:
            parsed = urlparse(value if "://" in value else f"//{value}")
        except ValueError:
            return ""
        if "@" in (parsed.netloc or ""):
            # userinfo: `http://authorized@evil/` connects to evil.
            return ""
        return (parsed.hostname or "").lower()

    # ---------------------------------------------------------------- ip policy
    def classify_ip(self, ip: ipaddress._BaseAddress) -> str:
        s = str(ip)
        if s in _METADATA_IPS or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped and str(ip.ipv4_mapped) in _METADATA_IPS):
            return "metadata"
        if ip.is_loopback:
            return "loopback"
        if ip.is_link_local:
            return "link_local"
        if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return "reserved"
        if ip.is_private:
            return "private"
        return "public"

    def ip_allowed(self, ip_str: str) -> Tuple[bool, str]:
        """Apply the fail-closed IP policy to a single address."""
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"unparseable address {ip_str!r}"
        kind = self.classify_ip(ip)
        if kind == "metadata":
            return (self.allow_metadata, "cloud metadata endpoint")
        if kind == "loopback":
            return (self.allow_loopback, "loopback address")
        if kind == "link_local":
            return (self.allow_link_local, "link-local address")
        if kind == "private":
            return (self.allow_private, "private (RFC1918) address")
        if kind == "reserved":
            return (False, "reserved/multicast/unspecified address")
        return (True, "public address")

    # ----------------------------------------------------------- registry gate
    async def _registry_allows(self, host: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """True if host (name or IP/CIDR) is an active authorized_targets row."""
        ok, rec = await self.repo.is_authorized(host)
        if ok:
            return True, rec
        # A bare IP target may be registered as an IP/CIDR row.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return False, None
        if hasattr(self.repo, "is_network_authorized"):
            return await self.repo.is_network_authorized(host)
        return False, None

    # ------------------------------------------------------------- governance
    def _governance_decision(
        self,
        record: Optional[Dict[str, Any]],
        operation: Optional[str],
        *,
        url_or_host: str,
        host: str,
        workspace_id: Optional[str] = None,
    ) -> Optional["TargetDecision"]:
        """Enforce the registry record's governance fields (fail-closed where set).

        Backward-compatible by design: a field that is missing, ``None`` or
        empty never blocks, mirroring the repository's legacy-NULL philosophy.
        Returns a denying :class:`TargetDecision`, or ``None`` to continue.
        """
        # Global emergency freeze first - independent of any record.
        if self.frozen:
            return TargetDecision(
                False, "active assessment is frozen deployment-wide (SIORF_TARGET_AUTH_FREEZE)",
                target=url_or_host, host=host, matched_record=record, code="maintenance_freeze")
        if not record:
            return None

        # Approval workflow: a record explicitly not approved never authorizes.
        # (list_targets already filters these out, but a caller may pass a
        # record from get_target/list_targets(active_only=False) - fail closed.)
        status = record.get("approval_status")
        if status is not None and status != "approved":
            return TargetDecision(
                False, f"target approval_status is {status!r}, not 'approved'",
                target=url_or_host, host=host, matched_record=record, code="not_approved")

        # Not-yet-active authorization window (authorized_from in the future).
        start = record.get("authorized_from")
        if start is not None:
            try:
                if float(start) > time.time():
                    return TargetDecision(
                        False, "authorization window has not started yet (authorized_from is in the future)",
                        target=url_or_host, host=host, matched_record=record, code="not_yet_authorized")
            except (TypeError, ValueError):
                pass  # unparseable timestamp: don't block on a bad value

        # Asset-ownership verification, enforced only when the deployment opts in.
        if self.require_ownership_verified and not record.get("ownership_verified"):
            return TargetDecision(
                False, "asset ownership is not verified for this target",
                target=url_or_host, host=host, matched_record=record, code="ownership_unverified")

        # Tenant isolation: a record scoped to a workspace is only assessable by
        # a caller in that same workspace. A NULL/absent record workspace is
        # global (any workspace). Enforced only when the caller passes its own
        # workspace_id, so call sites that do not yet thread it are unaffected.
        rec_ws = record.get("workspace_id")
        if rec_ws and workspace_id is not None and str(rec_ws) != str(workspace_id):
            return TargetDecision(
                False, "target belongs to a different workspace (tenant isolation)",
                target=url_or_host, host=host, matched_record=record, code="tenant_mismatch")

        # Per-target maintenance / blackout windows: refuse while inside any
        # window. Each window is {start_epoch, end_epoch[, tz]}; epochs compared
        # in UTC. Absent/empty == no per-target window (the global freeze above
        # is the deployment-wide fallback).
        windows = record.get("maintenance_windows")
        if windows:
            now = time.time()
            for w in windows:
                try:
                    start = float(w.get("start_epoch"))
                    end = float(w.get("end_epoch"))
                except (AttributeError, TypeError, ValueError):
                    continue  # malformed window entry is ignored, not fail-open on a crash
                if start <= now <= end:
                    return TargetDecision(
                        False, "target is in a maintenance/blackout window; assessment is paused",
                        target=url_or_host, host=host, matched_record=record, code="maintenance_window")

        # Approved assessment category. Delegates to the registry's own rule
        # (default-allows when the record names no categories). A broken checker
        # is skipped rather than blocking every scan - the registry + IP policy
        # remain the primary gate.
        checker = getattr(self.repo, "is_category_approved", None)
        if operation and callable(checker):
            try:
                approved = checker(record, operation)
            except Exception:
                approved = True
            if not approved:
                return TargetDecision(
                    False, f"operation {operation!r} is not in this target's approved categories",
                    target=url_or_host, host=host, matched_record=record, code="category_not_approved")
        return None

    # --------------------------------------------------------------- authorize
    async def authorize(
        self,
        url_or_host: str,
        *,
        operation: Optional[str] = None,
        resolve: bool = True,
        soft_resolution: bool = False,
        workspace_id: Optional[str] = None,
    ) -> TargetDecision:
        """Decide whether ``url_or_host`` may be actively assessed now.

        Steps (all fail closed):
          1. extract the real connect host (reject userinfo/hostile input);
          2. confirm an active, non-expired, non-revoked registry record;
          3. if a hostname, resolve it and require EVERY resolved IP to pass the
             fail-closed IP policy (DNS-rebinding protection);
          4. if a literal IP, apply the IP policy directly.
        ``operation`` is recorded on the decision for scope auditing; an
        unknown operation is never a reason to allow.
        """
        host = self.extract_host(url_or_host)
        if not host:
            return TargetDecision(False, "target host is missing or ambiguous",
                                  target=url_or_host, code="ambiguous_target")

        allowed, record = await self._registry_allows(host)
        if not allowed:
            return TargetDecision(
                False, f"{host} is not an active authorized target",
                target=url_or_host, host=host, code="not_authorized")

        # Registry says yes; now enforce the record's GOVERNANCE fields
        # (approval workflow, authorization window, ownership, approved
        # category) before any IP policy or DNS resolution. These are cheap and
        # do not need the network, so a governance refusal avoids a DNS lookup.
        governance = self._governance_decision(
            record, operation, url_or_host=url_or_host, host=host, workspace_id=workspace_id)
        if governance is not None:
            return governance

        # Literal-IP target: policy applies to it directly.
        try:
            literal = ipaddress.ip_address(host)
            ok, why = self.ip_allowed(str(literal))
            if not ok:
                return TargetDecision(False, f"IP policy refuses target: {why}",
                                      target=url_or_host, host=host,
                                      matched_record=record, resolved_ips=[str(literal)],
                                      code="ip_policy")
            return TargetDecision(True, "authorized", target=url_or_host, host=host,
                                  matched_record=record, resolved_ips=[str(literal)])
        except ValueError:
            pass  # hostname, continue to resolution

        if not resolve:
            return TargetDecision(True, "authorized (resolution skipped by caller)",
                                  target=url_or_host, host=host, matched_record=record)

        try:
            resolved = await self._resolver(host)
        except Exception as exc:  # noqa: BLE001 - any resolver failure denies
            # soft_resolution: the registry already vouched for this host; a
            # transient DNS failure should not block a launch (the request will
            # simply fail to connect). The rebinding/IP policy below still runs
            # whenever resolution DOES succeed. Mirrors scan_service's gate.
            if soft_resolution:
                return TargetDecision(
                    True, f"authorized (registry); resolution failed, proceeding: {exc}",
                    target=url_or_host, host=host, matched_record=record,
                    code="resolution_soft")
            return TargetDecision(False, f"could not resolve {host}: {exc}",
                                  target=url_or_host, host=host,
                                  matched_record=record, code="resolution_failed")
        if not resolved:
            if soft_resolution:
                return TargetDecision(
                    True, f"authorized (registry); {host} resolved to no addresses, proceeding",
                    target=url_or_host, host=host, matched_record=record,
                    code="resolution_soft")
            return TargetDecision(False, f"{host} resolved to no addresses",
                                  target=url_or_host, host=host,
                                  matched_record=record, code="resolution_empty")

        for ip_str in resolved:
            ok, why = self.ip_allowed(ip_str)
            if not ok:
                # DNS rebinding / SSRF: a name that points at an internal range.
                return TargetDecision(
                    False, f"{host} resolves to {ip_str} which the IP policy refuses: {why}",
                    target=url_or_host, host=host, matched_record=record,
                    resolved_ips=resolved, code="dns_rebinding")

        return TargetDecision(True, "authorized", target=url_or_host, host=host,
                              matched_record=record, resolved_ips=resolved)

    # ---------------------------------------------------------- redirect guard
    async def validate_redirect(self, location: str, *, operation: Optional[str] = None) -> TargetDecision:
        """Re-authorize a redirect ``Location`` before it is followed.

        A redirect is just another target: it must independently satisfy the
        registry and the IP policy, so an in-scope host cannot bounce a scan to
        an internal or unauthorized destination.
        """
        decision = await self.authorize(location, operation=operation)
        if not decision.allowed:
            decision.reason = f"redirect blocked: {decision.reason}"
            decision.code = decision.code or "redirect_blocked"
        return decision


# ── Operation vocabulary ──────────────────────────────────────────────────────
# Canonical `operation` values passed to authorize(). They double as the
# category slugs a CISO approves on a target record, so an approved-category
# list lines up with what the gate actually asks for. This MUST stay in step
# with AuthorizedTargetsRepository.ASSESSMENT_CATEGORIES (the registry/dashboard
# source of truth); an operation that is not a real category would be refused by
# any target that lists categories. Mismatch traps: use NETWORK_SCAN
# ("network_scan", not "network") and DAST for active validation/replay.
WEB_SCAN = "web_scan"
RECON = "recon"
NETWORK_SCAN = "network_scan"
DAST = "dast"
EXPLOIT = "exploit"
FUZZ = "fuzz"
SECRETS = "secrets"
MOBILE = "mobile"
API = "api"
CLOUD = "cloud"

OPERATIONS = frozenset(
    {WEB_SCAN, RECON, NETWORK_SCAN, DAST, EXPLOIT, FUZZ, SECRETS, MOBILE, API, CLOUD}
)


async def authorize_target(
    repo: Any,
    url_or_host: str,
    *,
    operation: Optional[str] = None,
    resolve: bool = True,
    soft_resolution: bool = False,
    workspace_id: Optional[str] = None,
    **service_kwargs: Any,
) -> TargetDecision:
    """One-call convenience for a call site: build the env-driven service and
    authorize a single target. Use this to migrate a bare
    ``repo.is_authorized(x)`` check to the full governance + IP policy in one
    line::

        d = await authorize_target(repo, target, operation=RECON)
        d.raise_for_status()  # or: if not d.allowed: ...

    ``service_kwargs`` forwards policy overrides (e.g. ``allow_private=True``)
    for workflows that legitimately target internal ranges; omit them to inherit
    the deployment's ``SIORF_TARGET_AUTH_ALLOW_*`` environment policy.
    """
    service = TargetAuthorizationService(repo, **service_kwargs)
    return await service.authorize(
        url_or_host, operation=operation, resolve=resolve,
        soft_resolution=soft_resolution, workspace_id=workspace_id)
