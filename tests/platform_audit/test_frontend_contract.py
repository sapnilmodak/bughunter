"""Contract test: every call in the Phase 0 frontend API client must resolve to a real backend route.

Uses the audit engine itself against this repository (no mocks): it parses frontend/lib/api/platform-audit.ts for
apiClient.<verb>(...) call sites and the backend routers for decorated routes, then requires a 1:1 match on method
and path shape. This catches a renamed/removed endpoint or a typo in the client without a browser.
"""
from pathlib import Path

from siorf.platform_audit.scanner import RepoScanner

ROOT = Path(__file__).resolve().parents[2]
CLIENT = "frontend/lib/api/platform-audit.ts"


def _calls_and_routes():
    sc = RepoScanner(ROOT)
    calls = [c for c in sc.frontend_api_calls() if c["client"] == CLIENT]
    routes = [(e["method"], sc._segments(e["path"])) for e in sc.api_endpoints() if e["path"].startswith("/api/v1/platform-audit")]
    return sc, calls, routes


def test_every_client_call_has_a_matching_backend_route():
    sc, calls, routes = _calls_and_routes()
    assert len(calls) >= 25, f"expected the client to expose >= 25 endpoints, parsed {len(calls)} (parser regression?)"
    missing = [f"{c['method']} {c['url']} ({c['client']}:{c['line']})" for c in calls
               if not any(m == c["method"] and sc._same_route(segs, c["segments"]) for m, segs in routes)]
    assert missing == [], "frontend calls with no backend route:\n  " + "\n  ".join(missing)


def test_every_backend_route_the_ui_depends_on_is_actually_exposed():
    """Inverse direction: the routes the UI relies on are all discovered (guards the scanner against missing routes)."""
    sc, calls, routes = _calls_and_routes()
    declared = {(m, "/".join(segs)) for m, segs in routes}
    assert any(m == "GET" and p.endswith("summary") for m, p in declared)
    assert any(m == "POST" and p.endswith("apis/{}/check") for m, p in declared)
    assert any(m == "PATCH" and p.endswith("findings/{}") for m, p in declared)
    assert any(m == "GET" and p.endswith("inventory/{}") for m, p in declared)
    assert len(routes) >= 30


def test_intelligence_client_calls_all_resolve_to_real_routes():
    """Same guarantee for the Phase 1 Intelligence Core client (frontend/lib/api/intelligence.ts)."""
    sc = RepoScanner(ROOT)
    calls = [c for c in sc.frontend_api_calls() if c["client"] == "frontend/lib/api/intelligence.ts"]
    routes = [(e["method"], sc._segments(e["path"])) for e in sc.api_endpoints() if e["path"].startswith("/api/v1/intelligence")]
    assert len(calls) >= 17, f"parsed only {len(calls)} intelligence client calls (parser regression?)"
    missing = [f"{c['method']} {c['url']} (line {c['line']})" for c in calls if not any(m == c["method"] and sc._same_route(segs, c["segments"]) for m, segs in routes)]
    assert missing == [], "intelligence client calls with no backend route:\n  " + "\n  ".join(missing)


def test_identity_client_calls_all_resolve_to_real_routes():
    """Same guarantee for the Phase 2 Identity Intelligence client (frontend/lib/api/identity.ts)."""
    sc = RepoScanner(ROOT)
    calls = [c for c in sc.frontend_api_calls() if c["client"] == "frontend/lib/api/identity.ts"]
    routes = [(e["method"], sc._segments(e["path"])) for e in sc.api_endpoints() if e["path"].startswith("/api/v1/identity")]
    assert len(calls) >= 18, f"parsed only {len(calls)} identity client calls (parser regression?)"
    missing = [f"{c['method']} {c['url']} (line {c['line']})" for c in calls if not any(m == c["method"] and sc._same_route(segs, c["segments"]) for m, segs in routes)]
    assert missing == [], "identity client calls with no backend route:\n  " + "\n  ".join(missing)

def test_const_prefix_and_template_params_resolve(tmp_path):
    (tmp_path / "frontend/lib/api").mkdir(parents=True)
    (tmp_path / "frontend/lib/api/x.ts").write_text(
        "const B = '/things';\nexport const a = { l: () => apiClient.get<Page<T>>(`${B}/list`), g: (id: string) => apiClient.post(`${B}/${id}/go`, {}) };\n")
    calls = RepoScanner(tmp_path).frontend_api_calls()
    assert [(c["method"], c["segments"]) for c in calls] == [("GET", ["things", "list"]), ("POST", ["things", "{}", "go"])]
