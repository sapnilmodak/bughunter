"""Validation adapter framework + the safe built-in adapters.

Contract (every adapter): identity (`adapter_id`, `version`), supported module categories, `network` (does it touch the network), `validate_config(config)` (reviewed at registration),
`async run(ctx) -> AdapterOutput` (the validation operation), normalised output (status, verification level, confidence, observations, redacted evidence, cleanup status).

Safety rules enforced by the framework, not by trust in the adapter:
* adapters are PLATFORM CODE selected by id; a module manifest can only parameterise one (no code in modules);
* network adapters receive `ctx.allowed_targets` (the campaign-authorised host/port allowlist) and must go through `ctx.guard(host, port)`, which refuses anything else; no redirects are followed;
* the host is then resolved once by `checked_addresses`, EVERY address must be allowed, and the connection goes to those addresses only (no DNS rebinding between check and connect);
  private networks need VALIDATION_ALLOWED_PRIVATE_NETWORKS, link-local / cloud metadata / multicast / reserved addresses are never allowed, and environment proxies are not used;
* every request counts against `ctx.limits.max_requests`, output is truncated to `max_output_bytes`;
* nothing here exploits anything: version/config/TLS/header observations only. A version match is `potentially_vulnerable` (INCONCLUSIVE), never VALIDATED.
"""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

TLS_ORDER = {"TLSv1": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}
PRIVATE_ENV = "VALIDATION_ALLOWED_PRIVATE_NETWORKS"          # comma-separated CIDRs; empty (default) = public addresses only
LOOPBACK_ENV = "REDTEAM_ALLOW_LOOPBACK_ENDPOINTS"            # the development opt-in the input check already uses
_METADATA = ("fd00:ec2::254", "100.100.100.200")             # cloud metadata services outside the link-local ranges


class PolicyViolation(Exception):
    """Raised when an adapter tries something outside what the authorised plan allows (becomes BLOCKED_BY_POLICY)."""


def _allowed_networks() -> List[Any]:
    out = []
    for item in os.getenv(PRIVATE_ENV, "").split(","):
        if item.strip():
            try:
                out.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                continue                                      # a malformed entry allows nothing
    return out


def address_allowed(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6:
        ip = ip.ipv4_mapped or ip.sixtofour or ip
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or any(ip == ipaddress.ip_address(m) for m in _METADATA):
        return False
    listed = any(ip.version == n.version and ip in n for n in _allowed_networks())
    if ip.is_loopback:
        return listed or os.getenv(LOOPBACK_ENV, "false").lower() in ("1", "true", "yes")
    if ip.is_reserved:
        return False
    return ip.is_global or listed


def checked_addresses(host: str, port: int) -> List[str]:
    """Resolve `host` (a literal address resolves to itself) and return its addresses only if ALL of them are allowed. Fails closed."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise PolicyViolation(f"cannot resolve {host}")
    addresses = list(dict.fromkeys(i[4][0] for i in infos))
    refused = [a for a in addresses if not address_allowed(a)]
    if not addresses or refused:
        raise PolicyViolation(f"{host} resolves to an address that is not allowed ({(refused or ['none'])[0]}); private networks must be listed in {PRIVATE_ENV}")
    return addresses


def _connect(addresses: List[str], port: int, timeout: Any) -> socket.socket:
    """TCP connection to the first reachable CHECKED address; the host name is not looked up again."""
    last: Optional[OSError] = None
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last = exc
    raise last or OSError("no address to connect to")


@dataclass
class Limits:
    timeout_seconds: int = 30
    max_requests: int = 5
    max_output_bytes: int = 200_000


@dataclass
class RunContext:
    asset: Optional[Dict[str, Any]]
    input: Dict[str, Any]
    config: Dict[str, Any]
    allowed_targets: List[Tuple[str, Optional[int]]]
    limits: Limits
    cadata: Optional[str] = None
    requests_made: int = 0
    clock: Any = time.time

    def guard(self, host: str, port: Optional[int]) -> None:
        # host names are case-insensitive (and URL parsing lower-cases them), so compare them that way
        if not any(h.lower() == str(host).lower() and (p is None or p == port) for h, p in self.allowed_targets):
            raise PolicyViolation(f"{host}:{port} is not in the authorised target allowlist")
        if self.requests_made >= self.limits.max_requests:
            raise PolicyViolation(f"request budget of {self.limits.max_requests} exhausted")
        self.requests_made += 1


@dataclass
class Observation:
    kind: str                       # fact | measurement | derived
    name: str
    value: Any = None
    expected: Any = None


@dataclass
class AdapterOutput:
    status: str
    verification_level: str
    confidence: str
    summary: str
    observations: List[Observation] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    cleanup_status: str = "not_required"
    error: Optional[str] = None


class Adapter:
    adapter_id = ""
    version = "1.0.0"
    categories: Tuple[str, ...] = ()
    network = False
    description = ""

    def validate_config(self, config: Dict[str, Any]) -> List[str]:
        return []

    async def run(self, ctx: RunContext) -> AdapterOutput:                 # pragma: no cover (interface)
        raise NotImplementedError

    def describe(self) -> Dict[str, Any]:
        return {"adapter_id": self.adapter_id, "version": self.version, "categories": list(self.categories), "network": self.network, "description": self.description}


# ------------------------------------------------------------------------------------------------------------------------------------ software version
class SoftwareVersionAdapter(Adapter):
    adapter_id = "software-version-check"
    categories = ("software_version_exposure", "vulnerability_prerequisite")
    description = "Compares a recorded or supplied software version with an affected range. Offline: no packets are sent. A match is a prerequisite, never confirmation."

    def validate_config(self, config: Dict[str, Any]) -> List[str]:
        errs = []
        if not config.get("software") or not isinstance(config.get("software"), str):
            errs.append("config.software (string) is required")
        r = config.get("affected")
        if not isinstance(r, dict) or not set(r) & {"min", "max_exclusive", "max", "exact"} or set(r) - {"min", "max_exclusive", "max", "exact"}:
            errs.append("config.affected must be an object with min/max_exclusive/max/exact")
        return errs

    async def run(self, ctx: RunContext) -> AdapterOutput:
        # imported here, not at module level: this is the only adapter that needs it, and keeping the module-level import list free of
        # siorf.campaigns.governance (preconditions.py's own import) lets the two NETWORK adapters below be imported, alone, inside the
        # minimal 4D execution sandbox container without pulling in the campaign governance stack (see docker/purple-execution-sandbox/).
        from siorf.validation.preconditions import in_range
        name, rng = ctx.config["software"], ctx.config["affected"]
        at = (ctx.asset or {}).get("attributes") or {}
        sw = at.get("software") if isinstance(at.get("software"), dict) else {}
        supplied = ctx.input.get("observed_version")
        observed, source = (supplied, "supplied by the operator") if supplied else (sw.get(name), "asset inventory")
        obs = [Observation("fact", "software", name), Observation("fact", "affected_range", rng)]
        if not observed:
            return AdapterOutput("INCONCLUSIVE", "inconclusive", "none", f"no version of {name} is recorded for the asset", obs + [Observation("fact", "observed_version", None)],
                                 {"source": None})
        r = in_range(str(observed), rng)
        obs.append(Observation("measurement", "observed_version", str(observed), expected=rng))
        obs.append(Observation("fact", "version_source", source))
        if r is None:
            return AdapterOutput("INCONCLUSIVE", "inconclusive", "none", f"version '{observed}' could not be parsed", obs, {"source": source})
        if r:
            return AdapterOutput("INCONCLUSIVE", "potentially_vulnerable", "low", f"{name} {observed} is inside the affected range; this is a version match, not a confirmation (no exploitation was attempted or implied)", obs,
                                 {"source": source, "advisory": ctx.config.get("advisory")})
        return AdapterOutput("NOT_REPRODUCED", "not_applicable", "medium", f"{name} {observed} is outside the affected range", obs, {"source": source})


# ------------------------------------------------------------------------------------------------------------------------------------ asset configuration (inventory)
class AssetConfigAdapter(Adapter):
    adapter_id = "asset-configuration-check"
    categories = ("identity_configuration", "cloud_iam", "container_configuration", "kubernetes_policy", "security_control", "network_configuration")
    description = "Evaluates recorded configuration conditions of an asset (inventory data from earlier collection). Offline. It reports what the inventory says, not a live probe."

    def validate_config(self, config: Dict[str, Any]) -> List[str]:
        conds = config.get("conditions")
        if not isinstance(conds, list) or not conds or len(conds) > 20:
            return ["config.conditions must be a list of 1-20 conditions"]
        bad = [c for c in conds if not (isinstance(c, dict) and c.get("key") and c.get("op") in ("eq", "ne", "in", "exists", "absent"))]
        return [f"invalid condition {bad[0]}"] if bad else []

    async def run(self, ctx: RunContext) -> AdapterOutput:
        cfg = ((ctx.asset or {}).get("attributes") or {}).get("config")
        cfg = cfg if isinstance(cfg, dict) else {}
        obs, missing, violated = [], [], []
        for c in ctx.config["conditions"]:
            k, op, want = c["key"], c["op"], c.get("value")
            if k not in cfg and op != "absent":
                missing.append(k)
                obs.append(Observation("fact", f"config.{k}", None, expected=f"{op} {want!r}"))
                continue
            have = cfg.get(k)
            bad = (have == want) if op == "eq" and c.get("violation") else (have != want) if op == "eq" else (have == want) if op == "ne" else (have not in want) if op == "in" else (k not in cfg) if op == "exists" else (k in cfg)
            obs.append(Observation("fact", f"config.{k}", have, expected=f"{op} {want!r}"))
            if bad:
                violated.append(k)
        ev = {"source": "asset inventory attributes", "evaluated": len(ctx.config["conditions"])}
        if violated:
            return AdapterOutput("VALIDATED", "verified_non_destructive", "medium", f"{len(violated)} recorded configuration condition(s) are violated: {', '.join(violated)} (inventory data, not a live probe)", obs, ev)
        if missing:
            return AdapterOutput("INCONCLUSIVE", "inconclusive", "none", f"configuration not recorded for: {', '.join(missing)}", obs, ev)
        return AdapterOutput("NOT_REPRODUCED", "not_reproduced", "medium", "all recorded configuration conditions are satisfied", obs, ev)


# ------------------------------------------------------------------------------------------------------------------------------------ TLS
def _peer_info(host: str, port: int, timeout: float, cadata: Optional[str], addresses: List[str]) -> Dict[str, Any]:
    """One handshake WITH verification (chain + hostname) to learn whether the certificate is trusted, then, if it failed only on verification, a second handshake without it to read the
    certificate details. Sends no application data."""
    out: Dict[str, Any] = {"verified": False, "verify_error": None, "version": None, "cipher": None, "not_after": None, "subject": None, "issuer": None}

    def handshake(verify: bool, legacy: bool = False) -> Dict[str, Any]:
        ctx = ssl.create_default_context()
        if cadata:
            ctx.load_verify_locations(cadata=cadata)
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if legacy:                                     # observation only, never verified: lets an obsolete server be SEEN instead of failing the check
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with _connect(addresses, port, timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                der = s.getpeercert(binary_form=True)
                return {"version": s.version(), "cipher": (s.cipher() or (None,))[0], "der": der, "peer": s.getpeercert() if verify else None}

    def unverified(r: Dict[str, Any]) -> None:
        out.update(version=r["version"], cipher=r["cipher"])
        if r.get("der"):
            from cryptography import x509
            c = x509.load_der_x509_certificate(r["der"])
            na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=__import__("datetime").timezone.utc)
            out["not_after"] = na.timestamp()
            out["subject"], out["issuer"] = c.subject.rfc4514_string()[:200], c.issuer.rfc4514_string()[:200]

    peer: Dict[str, Any] = {}
    try:
        r = handshake(True)
        out.update(verified=True, version=r["version"], cipher=r["cipher"])
        peer = r["peer"] or {}
    except ssl.SSLCertVerificationError as exc:
        out["verify_error"] = str(exc.verify_message or exc)[:160]
        unverified(handshake(False))
    except ssl.SSLError as exc:
        # Python's default context refuses TLS < 1.2. Only that case is reported from the legacy handshake; any other TLS failure stays an execution failure.
        try:
            r = handshake(False, legacy=True)
        except (ssl.SSLError, OSError):
            raise exc
        if TLS_ORDER.get(r["version"], 99) >= TLS_ORDER["TLSv1.2"]:
            raise exc
        out["verify_error"] = f"not verified: {r['version']} is refused by the default TLS settings"
        unverified(r)
    if peer.get("notAfter"):
        out["not_after"] = ssl.cert_time_to_seconds(peer["notAfter"])
        out["subject"] = ",".join("=".join(x) for rdn in peer.get("subject", ()) for x in rdn)[:200]
        out["issuer"] = ",".join("=".join(x) for rdn in peer.get("issuer", ()) for x in rdn)[:200]
    return out


class TlsConfigAdapter(Adapter):
    adapter_id = "tls-configuration-check"
    categories = ("tls_certificate", "network_configuration")
    network = True
    description = "One TLS handshake to an authorised host:port: negotiated protocol, cipher, certificate validity/expiry and (with workspace trust anchors) chain + hostname verification. No application data is sent."

    def validate_config(self, config: Dict[str, Any]) -> List[str]:
        errs = []
        if config.get("min_tls", "TLSv1.2") not in TLS_ORDER:
            errs.append(f"config.min_tls must be one of {list(TLS_ORDER)}")
        if not 0 <= int(config.get("min_cert_days", 14)) <= 3650:
            errs.append("config.min_cert_days must be 0-3650")
        return errs

    async def run(self, ctx: RunContext) -> AdapterOutput:
        host, port = ctx.input["host"], int(ctx.input.get("port", 443))
        ctx.guard(host, port)
        loop = asyncio.get_running_loop()
        addresses = await loop.run_in_executor(None, checked_addresses, host, port)
        info = await loop.run_in_executor(None, _peer_info, host, port, min(10, ctx.limits.timeout_seconds), ctx.cadata, addresses)
        min_tls, min_days = ctx.config.get("min_tls", "TLSv1.2"), int(ctx.config.get("min_cert_days", 14))
        now = ctx.clock()
        days = None if info["not_after"] is None else round((info["not_after"] - now) / 86400, 1)
        obs = [Observation("fact", "negotiated_protocol", info["version"], expected=f">= {min_tls}"), Observation("fact", "cipher", info["cipher"]),
               Observation("measurement", "certificate_days_remaining", days, expected=f">= {min_days}"), Observation("fact", "chain_and_hostname_verified", info["verified"]),
               Observation("fact", "certificate_subject", info["subject"]), Observation("fact", "certificate_issuer", info["issuer"])]
        if info["verify_error"]:
            obs.append(Observation("fact", "verification_error", info["verify_error"]))
        problems = []
        if TLS_ORDER.get(info["version"], 0) < TLS_ORDER[min_tls]:
            problems.append(f"negotiated {info['version']} (< {min_tls})")
        if days is not None and days < 0:
            problems.append("certificate expired")
        elif days is not None and days < min_days:
            problems.append(f"certificate expires in {days} days (< {min_days})")
        if not info["verified"] and ctx.config.get("require_trusted_chain", False):
            problems.append(f"certificate chain/hostname not verified: {info['verify_error']}")
        ev = {"host": host, "port": port, "protocol": info["version"], "cipher": info["cipher"], "not_after": info["not_after"], "verified": info["verified"]}
        if problems:
            return AdapterOutput("VALIDATED", "verified_non_destructive", "high", "observed: " + "; ".join(problems), obs, ev)
        return AdapterOutput("NOT_REPRODUCED", "not_reproduced", "high", f"{info['version']} negotiated; certificate valid for {days} more days", obs, ev)


# ------------------------------------------------------------------------------------------------------------------------------------ HTTP headers
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _pinned_handlers(addresses: List[str], context: ssl.SSLContext) -> Tuple[Any, Any]:
    """urllib handlers whose connections go to the checked addresses while the URL's host name still drives the Host header, SNI and certificate verification."""
    class Plain(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _connect(addresses, self.port, self.timeout)

    class Secure(http.client.HTTPSConnection):
        def connect(self) -> None:
            self.sock = context.wrap_socket(_connect(addresses, self.port, self.timeout), server_hostname=self.host)

    class HttpHandler(urllib.request.HTTPHandler):
        def http_open(self, req: Any) -> Any:
            return self.do_open(Plain, req)

    class HttpsHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: Any) -> Any:
            return self.do_open(Secure, req, context=context)

    return HttpHandler(), HttpsHandler(context=context)


def _http_head(url: str, timeout: float, cadata: Optional[str], addresses: List[str]) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    if cadata:
        ctx.load_verify_locations(cadata=cadata)
    # an environment proxy would resolve the name itself, undoing the address check
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}), *_pinned_handlers(addresses, ctx))
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "anaveshak-validation/1"})
    try:
        with opener.open(req, timeout=timeout) as r:
            return {"status": r.status, "headers": {k.lower(): v for k, v in r.headers.items()}}
    except urllib.error.HTTPError as exc:                     # includes 3xx (redirects are not followed) and 4xx/5xx: headers are still observations
        return {"status": exc.code, "headers": {k.lower(): v for k, v in exc.headers.items()}}


class HttpHeadersAdapter(Adapter):
    adapter_id = "http-security-headers-check"
    categories = ("web_application", "security_control")
    network = True
    description = "A single GET to an authorised URL (no redirects followed, body discarded) to observe which security headers the response carries."

    def validate_config(self, config: Dict[str, Any]) -> List[str]:
        req = config.get("required")
        if not isinstance(req, list) or not req or not all(isinstance(x, str) and re.fullmatch(r"[a-z0-9-]{3,64}", x) for x in req):
            return ["config.required must be a list of lower-case header names"]
        return []

    async def run(self, ctx: RunContext) -> AdapterOutput:
        from urllib.parse import urlparse
        u = urlparse(ctx.input["url"])
        port = u.port or (443 if u.scheme == "https" else 80)
        ctx.guard(u.hostname, port)
        loop = asyncio.get_running_loop()
        addresses = await loop.run_in_executor(None, checked_addresses, u.hostname, port)
        r = await loop.run_in_executor(None, _http_head, ctx.input["url"], min(10, ctx.limits.timeout_seconds), ctx.cadata, addresses)
        want = [h.lower() for h in ctx.config["required"]]
        missing = [h for h in want if h not in r["headers"]]
        obs = [Observation("fact", "http_status", r["status"])] + [Observation("fact", f"header.{h}", r["headers"].get(h), expected="present") for h in want]
        ev = {"url": ctx.input["url"], "status": r["status"], "present": [h for h in want if h in r["headers"]], "missing": missing}
        if missing:
            return AdapterOutput("VALIDATED", "verified_non_destructive", "high", "response is missing: " + ", ".join(missing), obs, ev)
        return AdapterOutput("NOT_REPRODUCED", "not_reproduced", "high", "all required security headers are present", obs, ev)


REGISTRY: Dict[str, Adapter] = {a.adapter_id: a for a in (SoftwareVersionAdapter(), AssetConfigAdapter(), TlsConfigAdapter(), HttpHeadersAdapter())}


def get_adapter(adapter_id: str) -> Adapter:
    if adapter_id not in REGISTRY:
        raise KeyError(adapter_id)
    return REGISTRY[adapter_id]
