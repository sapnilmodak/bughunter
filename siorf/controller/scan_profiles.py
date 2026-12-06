"""
Scan profile contract: the single list of profile names, and what the restricted
ones are allowed to do.

``apply_profile_gates`` is enforced twice - when the scan is created
(ScanService) and again when it executes (Orchestrator), so a job that did not
come through the API (continuous loop, resume, direct callers) is held to the
same limits. Gates only ever narrow a config; they never widen it.
"""

from typing import Any, Dict, Optional

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    "quick": {"description": "Fast bounded baseline scan", "active_testing": True, "authenticated": False, "deep": False},
    "balanced": {"description": "Balanced discovery and active checks", "active_testing": True, "authenticated": False, "deep": False},
    "comprehensive": {"description": "Broad authorized assessment", "active_testing": True, "authenticated": True, "deep": False},
    "owasp-full": {"description": "Full OWASP-oriented assessment", "active_testing": True, "authenticated": True, "deep": True},
    "passive": {"description": "Discovery and observation only", "active_testing": False, "authenticated": False, "deep": False},
    "active-safe": {"description": "Bounded active checks with safety gates", "active_testing": True, "authenticated": False, "deep": False},
    "authenticated": {"description": "Active checks using an approved auth profile", "active_testing": True, "authenticated": True, "deep": False},
    "deep": {"description": "Full authorized assessment with verification", "active_testing": True, "authenticated": True, "deep": True},
}

# Profiles under which no state-changing test traffic may be sent.
RESTRICTED_PROFILES = frozenset({"passive", "active-safe"})

# HTTP methods active-safe attack traffic may use.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Upper bounds for active-safe. A caller may lower them, never raise them.
ACTIVE_SAFE_CAPS = {"max_endpoints": 60, "max_parameters": 10, "max_yaml_tests": 50}

# Scanner modules active-safe may run: a GET or a TLS handshake against the scan target.
ACTIVE_SAFE_MODULES = ("security-headers", "tls-crypto", "insecure-deserialization")


def profile_name(config: Any) -> Optional[str]:
    """The profile a job config asks for, or None if it names none.

    Raises ValueError for a name that is not a known profile.
    """
    if not isinstance(config, dict):
        return None
    attack = config.get("attack") if isinstance(config.get("attack"), dict) else {}
    raw = config.get("profile") or attack.get("profile")
    if not raw:
        return None
    name = str(raw).strip().lower()
    if name not in SCAN_PROFILES:
        raise ValueError(f"Unknown scan profile '{raw}'. Valid profiles: {', '.join(SCAN_PROFILES)}")
    return name


def has_login_config(config: Any) -> bool:
    """True if config["auth"] describes a login the auth phase can actually run."""
    auth = config.get("auth") if isinstance(config, dict) else None
    if not isinstance(auth, dict):
        return False
    if auth.get("mode") == "auto":
        return bool(auth.get("username") and auth.get("password"))
    if auth.get("mode") == "browser":
        return bool(auth.get("login_url"))
    return isinstance(auth.get("steps"), list) and bool(auth.get("steps"))


def _section(config: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = config.get(key)
    return dict(value) if isinstance(value, dict) else {}


def _capped(value: Any, cap: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):  # None / "unlimited" / junk
        return cap
    return max(0, min(number, cap))


def apply_profile_gates(config: Dict[str, Any]) -> Optional[str]:
    """Force ``config`` (in place) to obey its profile. Returns the profile name."""
    name = profile_name(config)
    if name is None:
        return None
    config["scan_profile"] = dict(SCAN_PROFILES[name])

    if name == "authenticated":
        auth = _section(config, "auth")
        if auth:
            auth["require_success"] = True
            config["auth"] = auth
        return name

    if name not in RESTRICTED_PROFILES:
        return name

    attack = _section(config, "attack")
    for key, cap in ACTIVE_SAFE_CAPS.items():
        attack[key] = _capped(attack.get(key, config.get(key)), cap)
    attack.update({
        "deep_unauthenticated": False,
        "aggressive_yaml_matching": False,
        "run_unmatched_yaml_tests": False,
        "continuous_queue_enabled": False,
        "exploitdb_guided_testing": False,
        "ai_fuzzing_enabled": False,
        "mutation": {"enabled": False, "strategy": "encoding", "depth": 0},
        "waf_bypass": {"enabled": False},
    })
    config["attack"] = attack

    discovery = _section(config, "discovery")
    discovery.update({
        "pre_scan_recon": False,
        "directory_bruteforce": False,
        "hidden_api_discovery": False,
        "deep_unauthenticated": False,
        "graphql_schema_expansion_enabled": False,
    })
    if name == "passive":
        # An explicitly supplied api_spec is still parsed; guessing spec/GraphQL paths is probing.
        discovery.update({"graphql_detection_enabled": False, "openapi_probe_enabled": False})
    config["discovery"] = discovery

    exploitation = _section(config, "exploitation")
    exploitation["deep_exploitation_enabled"] = False
    if name == "passive":
        exploitation["verify_generated_pocs"] = False
    config["exploitation"] = exploitation

    config.update({
        "deep_scan": False,
        "test_rate_limits": False,
        "enable_graphql_scan": False,
        "enable_websocket_scan": False,
        "race_condition": {"enabled": False},
        "exploitdb_guided_testing": {"enabled": False},
    })
    config.pop("recon_chained", None)
    if name == "passive":
        config.pop("auth", None)
        config["enable_ssl_tls_scan"] = False
    return name
