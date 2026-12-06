"""What an API-requested scanner-module run may touch.

Applied to interactive and scheduled runs before they are queued:

* every module that sends traffic to a destination the caller chooses needs an Authorized Targets row for each such destination (and, in the callers, the campaign gate);
* any server path named in the target or config must be the caller's own upload (admins:
  any upload) or lie in a directory the operator listed, and must not exceed the size cap.

Direct ``ScannerModuleEngine().run()`` callers (tests, server scripts) are trusted code.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple
from urllib.parse import urlparse

import yaml

from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

from .engine import ScannerModuleEngine

# Modules that never send traffic to a destination the caller chooses: they read files or stored results, or call fixed vendor APIs
# (OSV.dev, package registries, secret providers, the operator's own cloud account). EVERY OTHER module is gated, including ones added later.
OFFLINE_MODULES = frozenset({
    "sarif-hub", "dependency-reachability", "secret-validator", "cloud-posture", "firmware-analysis", "fuzz-crash-triage",
    "compliance-mapper", "cicd-secrets-misconfig", "scap-compliance-audit", "malware-scan", "vulnerability-plugin-library",
    "mobile-app-security", "license-compliance", "cloud-live-posture", "cloud-snapshot-scan", "dependency-confusion",
    "compliance-evidence-deep", "finding-dedup",
})
# Which config keys replace the target field, exactly as each handler reads them. Modules not listed use `config.target_url or target`.
_PRIMARY_KEYS: Dict[str, Tuple[str, ...]] = {
    "ssrf-deep": (), "authenticated-browser-dast": (), "nuclei-compatible-runner": (), "nuclei-native-templates": (),
    "business-logic": (), "authz-write-diff": (),
    "tls-crypto": ("target_host",), "port-scan": ("target_host",), "credentialed-infrastructure": ("target_host",),
    "network-device-posture": ("target_host",),
    "email-security": ("domain", "root_domain"), "dns-security": ("domain", "root_domain"), "subdomain-takeover": ("domain", "root_domain"),
    "dns-zone-transfer": ("domain",), "certificate-transparency-monitor": ("domain",),
    "websocket-security": ("websocket_url",), "graphql-advanced": ("graphql_url",), "graphql-authz-deep": ("graphql_url",),
    "llm-api-prompt-injection": ("api_url",), "active-directory-ldap": ("ldap_url",), "brute-force-protection": ("login_url",),
    "password-reset-flow": ("reset_request_url",), "business-logic-abuse": ("checkout_endpoint",),
}
# Modules whose destination is not simply "the target field or its override".
_SPECIAL_MODULES = frozenset({
    "semantic-sast", "jwt-oauth-oidc", "kubernetes-runtime", "docker-runtime", "container-image-scan", "object-storage-exposure",
    "auth-attack-jwt-oauth-saml",
})
_PROFILE_KEYS = {
    "authenticated-browser-dast": ("login_profile_id", "role_a_profile_id", "role_b_profile_id", "role_c_profile_id"),
    "authz-write-diff": ("role_a_profile_id", "role_b_profile_id"),
}
# Request payloads: a field called "url" or "domain" in here is data sent to the target, not a place the module connects to.
_PAYLOAD_KEYS = frozenset({"request_template", "request_body", "login_credentials", "form_fields"})
_LOCAL_DOCKER_SCHEMES = ("unix://", "npipe://", "http+unix://")
DEFAULT_MAX_ARTIFACT_BYTES = 262_144_000
_BUNDLED_DATA = Path(__file__).resolve().parent.parent / "tests_yaml"


# Config keys naming a host or URL a module connects to; allowed only on the scan target's host.
_HOST_KEYS = frozenset({
    "url", "target_url", "target_host", "domain", "root_domain", "graphql_url", "websocket_url", "api_url", "ldap_url",
    "login_url", "spec_url", "issuer_url", "jwks_url", "docker_host", "reset_request_url", "endpoint", "endpoints",
    "authorize_url", "sso_endpoint", "checkout_endpoint", "workflow_steps", "journey_steps", "known_subdomains",
    "bucket_or_container",
})
# Keys that bring their own targets, read server files, or reach the server's own infrastructure.
_FORBIDDEN_OVERRIDE_KEYS = frozenset({
    "spec_content", "artifact_path", "firmware_path", "binary_path", "target_binary", "source_archive",
    "kubeconfig_path", "scap_results_path", "yara_rules_path", "template_root", "crash_dir", "in_cluster",
})


def strip_retargeting_overrides(
    overrides: Dict[str, Any], target: str
) -> Tuple[Dict[str, Any], List[str]]:
    """(overrides safe to apply inside a scan of ``target``, keys that were dropped).

    Only ``target`` passed the scan's authorized-target and campaign checks, so a
    per-module override in a scan config must not move the module anywhere else.
    """
    allowed_host = _host_of(target)
    kept: Dict[str, Any] = {}
    dropped: List[str] = []
    for key, value in overrides.items():
        if key in _FORBIDDEN_OVERRIDE_KEYS or not _stays_on_host(value, key in _HOST_KEYS, allowed_host):
            dropped.append(str(key))
        else:
            kept[key] = value
    return kept, sorted(dropped)


def _host_of(value: str) -> str:
    """Host a URL or bare host name points at; "" when it is ambiguous."""
    text = str(value).strip()
    if "\\" in text or any(c.isspace() or ord(c) < 32 for c in text):
        return ""
    try:
        parsed = urlparse(text if "://" in text or text.startswith("//") else f"//{text}")
        # Userinfo makes URL parsers disagree about which host is meant.
        if "@" in parsed.netloc:
            return ""
        return (parsed.hostname or "").rstrip(".")
    except ValueError:
        return ""


def _stays_on_host(value: Any, names_target: bool, allowed_host: str) -> bool:
    if isinstance(value, dict):
        return all(
            k not in _FORBIDDEN_OVERRIDE_KEYS
            and _stays_on_host(v, k in _HOST_KEYS or (names_target and k == "path"), allowed_host)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return all(_stays_on_host(item, names_target, allowed_host) for item in value)
    if not names_target or not isinstance(value, str) or not value.strip():
        return True
    text = value.strip()
    # A path relative to the target ("/api/login") names no host of its own.
    if text.startswith("/") and not text.startswith("//") and "\\" not in text:
        return True
    return bool(allowed_host) and _host_of(text) == allowed_host


class ScannerAccessDenied(Exception):
    def __init__(self, message: str, status_code: int = 403):
        super().__init__(message)
        self.status_code = status_code


async def check_run_access(
    db: Any, user: Dict[str, Any], module_id: str, target: str, config: Dict[str, Any],
    workspace_id: Optional[str] = None,
) -> None:
    """Raise ScannerAccessDenied unless this run may be started for this user.

    ``workspace_id`` is the workspace the run is made in: stored records the config names must then
    belong to it (or be the caller's own unassigned ones), not merely to any of their workspaces.
    """
    if any(True for _ in _record_references(module_id, config)):
        from siorf.api.services.record_tenancy import resolve_record_access

        await check_record_references(
            db, await resolve_record_access(user, workspace_id, db=db), module_id, config
        )
    _check_local_docker(user, module_id, target, config)
    # Paths first: working out the destinations may read a named file (a kubeconfig).
    for value in _strings([target, config]):
        await _check_server_path(db, user, value)
    for destination in await network_destinations(module_id, target, config):
        await _check_authorized(db, destination.value)


# Modules whose ``config.scan_id`` names a stored scanner-module run that they read.
_RUN_READERS = frozenset({"compliance-mapper", "sarif-hub"})


def _record_references(module_id: str, config: Any) -> Iterator[Tuple[str, str]]:
    """("run" or "profile", id) for every stored record this run's config would read."""
    if module_id in _RUN_READERS and isinstance(config, dict) and config.get("scan_id"):
        yield "run", str(config["scan_id"])

    def profiles(value: Any) -> Iterator[Tuple[str, str]]:
        if isinstance(value, dict):
            for key, item in value.items():
                if str(key).endswith("profile_id") and isinstance(item, (str, int)) and item:
                    yield "profile", str(item)
                else:
                    yield from profiles(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from profiles(item)

    yield from profiles(config)


async def check_record_references(db: Any, access: Any, module_id: str, config: Dict[str, Any]) -> None:
    """Refuse a config that names another tenant's scanner-module run or login profile."""
    for kind, record_id in _record_references(module_id, config):
        if kind == "run":
            from siorf.api.services.scanner_modules_service import ScannerModulesService

            if not await ScannerModulesService(db).get_run(record_id, access):
                raise ScannerAccessDenied("Scanner module run not found", 404)
            continue
        from siorf.api.services.authenticated_dast_service import get_authenticated_dast_profile_service

        service = await get_authenticated_dast_profile_service()
        # An unknown id is left to the module's own handling.
        if await service.get_profile(record_id) and not await service.get_profile(record_id, access):
            raise ScannerAccessDenied("A named login profile cannot be loaded", 400)


def _check_local_docker(user: Dict[str, Any], module_id: str, target: str, config: Dict[str, Any]) -> None:
    """docker-runtime against the server's own Docker daemon (socket, pipe, or the default when no
    docker_host is given) inspects this platform's containers, so only an administrator may run it."""
    if module_id != "docker-runtime" or str(user.get("role", "")).lower() == "admin":
        return
    host = str(config.get("docker_host") or "").strip()
    if not host and target.startswith("tcp://"):
        host = target
    if not host.lower().startswith(("tcp://", "ssh://", "http://", "https://")):
        raise ScannerAccessDenied(
            "Only an administrator may inspect this server's own Docker daemon. "
            "Provide a remote docker_host (tcp://...) that is an authorized target."
        )


class Destination(NamedTuple):
    value: str
    # True: something the run tests, so a campaign must have it in scope. False: infrastructure the caller pointed the run at
    # (a proxy, a callback server, an image registry), which only needs to be an authorized target.
    in_campaign_scope: bool = True


async def campaign_targets(module_id: str, target: str, config: Dict[str, Any]) -> List[str]:
    """What the campaign gate must authorise for this run; empty when the run tests nothing over the network."""
    return [d.value for d in await network_destinations(module_id, target, config) if d.in_campaign_scope]


async def network_destinations(module_id: str, target: str, config: Dict[str, Any]) -> List[Destination]:
    """Every destination named by the request that the module would contact, the main one first.

    Redirects, links and form actions that the module only discovers while running are not known here.
    """
    if module_id in OFFLINE_MODULES:
        return []
    found: List[Destination] = []

    def add(value: Any, in_scope: bool = True) -> None:
        text = str(value or "").strip()
        # "/api/login" is relative to the target, which is checked itself.
        if not text or (text.startswith("/") and not text.startswith("//") and "\\" not in text):
            return
        if all(d.value != text for d in found):
            found.append(Destination(text, in_scope))

    def require(value: Any) -> None:
        text = str(value or "").strip()
        if not text or text.startswith("/"):
            raise ScannerAccessDenied("Target must be a plain URL or host name", 400)
        add(text)

    interactsh = config.get("interactsh")
    if isinstance(interactsh, dict):
        add(interactsh.get("server_url"), False)
    http = config.get("http")
    if isinstance(http, dict):
        rotation = http.get("proxy_rotation")
        for proxy in [http.get("proxy"), *(rotation if isinstance(rotation, list) else [])]:
            add(proxy, False)

    if module_id == "semantic-sast":
        ruleset = str(config.get("ruleset") or "")
        if "://" in ruleset:
            add(ruleset, False)
        return found
    if module_id == "kubernetes-runtime":
        if config.get("in_cluster"):
            require("https://kubernetes.default.svc")
        elif config.get("kubeconfig_path"):
            for server in _kubeconfig_servers(str(config["kubeconfig_path"])):
                require(server)
        return found
    if module_id in ("docker-runtime", "container-image-scan"):
        docker_host = str(config.get("docker_host") or "").strip()
        if not docker_host and module_id == "docker-runtime" and target.startswith("tcp://"):
            docker_host = target
        if docker_host and not docker_host.startswith(_LOCAL_DOCKER_SCHEMES):
            require(docker_host)
        if module_id == "container-image-scan" and config.get("pull", True):
            registry, slash, _ = str(config.get("image") or target).strip().partition("/")
            if slash and ("." in registry or ":" in registry or registry == "localhost"):
                add(registry, False)
        return found
    if module_id == "object-storage-exposure":
        bucket = str(config.get("bucket_or_container") or target).strip()
        # A bare name is interpolated into the provider URL, so it must not be able to change the host.
        if not bucket.startswith(("http://", "https://")) and not re.fullmatch(r"[A-Za-z0-9._-]+", bucket):
            raise ScannerAccessDenied("Provide a storage URL or a plain bucket/container name", 400)
        require(bucket)
    elif module_id == "auth-attack-jwt-oauth-saml":
        if config.get("sample_token"):
            require(config.get("endpoint") or target)
    elif module_id not in _SPECIAL_MODULES:
        keys = _PRIMARY_KEYS.get(module_id, ("target_url",))
        # These two use the explicit endpoint list instead of the target when one is given.
        if not (module_id in ("business-logic", "authz-write-diff") and config.get("endpoints")):
            require(next((config[k] for k in keys if config.get(k)), target))

    for value in _config_destinations(config):
        add(value)

    if module_id == "api-security" and config.get("spec_content"):
        # The probes go to the server the supplied specification names.
        engine = ScannerModuleEngine()
        spec = config["spec_content"]
        spec = spec if isinstance(spec, dict) else engine._parse_structured_text(str(spec))
        if spec and spec.get("paths"):
            add(engine._openapi_base_url(target, spec))

    for key in _PROFILE_KEYS.get(module_id, ()):
        if config.get(key):
            from .p0_handlers import _load_auth_dast_profile

            profile = await _load_auth_dast_profile(config[key])
            if not profile:
                raise ScannerAccessDenied(f"{key} does not name a login profile that can be loaded", 400)
            add(profile.get("login_url"))
    return found


def _config_destinations(value: Any, names_target: bool = False) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _PAYLOAD_KEYS or key in ("bucket_or_container", "known_subdomains", "docker_host"):
                continue
            yield from _config_destinations(item, key in _HOST_KEYS or (names_target and key == "path"))
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _config_destinations(item, names_target)
    elif names_target and isinstance(value, str):
        yield value


def _kubeconfig_servers(path: str) -> List[str]:
    """API servers a kubeconfig would connect to. Refused when that cannot be told from the file."""
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        clusters = [entry["cluster"] for entry in document["clusters"]]
        users = [entry.get("user") or {} for entry in document.get("users") or []]
        servers = [str(cluster["server"]) for cluster in clusters]
        # exec/auth-provider run programs or contact other hosts; proxy-url reroutes the connection.
        unsafe = any("proxy-url" in c for c in clusters) or any("exec" in u or "auth-provider" in u for u in users)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError) as exc:
        raise ScannerAccessDenied("kubeconfig_path must be a readable kubeconfig that names its cluster servers", 400) from exc
    if unsafe:
        raise ScannerAccessDenied("kubeconfig files using exec, auth-provider or proxy-url are not accepted", 400)
    if not servers:
        raise ScannerAccessDenied("kubeconfig_path names no cluster server", 400)
    return servers


async def _check_authorized(db: Any, value: str) -> None:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        network = None
    host = str(network.network_address) if network is not None else _host_of(value)
    if not host:
        raise ScannerAccessDenied("Target must be a plain URL or host name", 400)
    repo = AuthorizedTargetsRepository(db)
    if network is not None and network.num_addresses > 1:
        # A range is authorized only as a whole (registry-only: scanning an
        # internal CIDR is legitimate, so the web IP policy does not apply here).
        authorized, _ = await repo.is_network_authorized(value)
        if not authorized:
            raise ScannerAccessDenied(
                f"Target {host} is not in Authorized Targets. An administrator must add it first."
            )
        return
    # Single host (or single-address network): route through the full service
    # so scanner modules pick up the fail-closed IP/DNS-rebinding policy and the
    # record's governance state, not just the registry boolean. The service
    # already falls back to is_network_authorized for a bare IP in a CIDR row.
    from siorf.core.target_authorization import authorize_target

    decision = await authorize_target(
        repo, f"[{host}]" if ":" in host else host, soft_resolution=True)
    if not decision.allowed:
        raise ScannerAccessDenied(
            f"Target {host} is not in Authorized Targets. An administrator must add it first."
            if decision.code == "not_authorized"
            else f"Target {host} refused by target authorization: {decision.reason}"
        )


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _artifact_roots() -> List[Path]:
    extra = os.getenv("SIORF_SCANNER_ARTIFACT_ROOTS", "")
    return [_BUNDLED_DATA] + [Path(p.strip()).resolve() for p in extra.split(os.pathsep) if p.strip()]


async def _check_server_path(db: Any, user: Dict[str, Any], value: str) -> None:
    text = value.strip()
    if not text or len(text) > 4096:
        return
    try:
        path = Path(text)
        if not path.exists():
            return
        resolved = path.resolve()
        size = resolved.stat().st_size if resolved.is_file() else 0
    except (OSError, ValueError):
        return
    limit = int(os.getenv("SIORF_SCANNER_ARTIFACT_MAX_BYTES", str(DEFAULT_MAX_ARTIFACT_BYTES)))
    if size > limit:
        raise ScannerAccessDenied(f"Server file exceeds the {limit} byte limit for scanner modules", 413)
    if any(resolved.is_relative_to(root) for root in _artifact_roots()):
        return
    uploads = Path(os.getenv("STORAGE_PATH", "./storage/uploads")).resolve()
    if resolved.is_file() and resolved.is_relative_to(uploads):
        if str(user.get("role", "")).lower() == "admin":
            return
        row = await db.fetchone("SELECT uploaded_by FROM files WHERE file_id = ?", (resolved.name,))
        if row and user.get("user_id") and row["uploaded_by"] == str(user["user_id"]):
            return
    raise ScannerAccessDenied(
        "Server paths are limited to your own uploaded files and the directories listed in "
        "SIORF_SCANNER_ARTIFACT_ROOTS"
    )
