import re
from pathlib import Path

SERVER_PY = Path(__file__).resolve().parents[2] / "siorf" / "api" / "server.py"

# Matches "from siorf.auth..." or "from siorf.routers..." (missing the .api.
# segment) but not the correct "from siorf.api.auth..." / "from siorf.api.routers...".
_BROKEN_IMPORT = re.compile(r"from siorf\.(auth|routers)\b")


def test_no_broken_legacy_module_imports_in_server():
    """Regression test: server.py's backward-compat 404 handler used to
    import from siorf.auth.* and siorf.routers.*, which don't exist (the
    real package is siorf.api.auth.* / siorf.api.routers.*). The
    ModuleNotFoundError was swallowed by a bare except in
    _get_current_user_or_none, silently treating every caller as
    unauthenticated on every legacy-route 404. Fail the build if that typo
    pattern reappears anywhere in server.py."""
    source = SERVER_PY.read_text(encoding="utf-8")
    matches = _BROKEN_IMPORT.findall(source)
    assert not matches, f"Found broken 'siorf.{{auth,routers}}' imports (missing .api.) in server.py: {matches}"


def test_expected_correct_imports_are_present():
    """Sanity check the fix actually landed the corrected paths, not just
    that the broken pattern is gone."""
    source = SERVER_PY.read_text(encoding="utf-8")
    assert "from siorf.api.auth.dependencies import get_current_user_dependency" in source
    assert "from siorf.api.auth.rbac import Role, get_permissions_for_role" in source
    assert "from siorf.api.routers.status import get_system_status" in source
    assert "from siorf.api.routers.status import get_statistics" in source
    assert "from siorf.api.routers.scans import list_scans" in source
    assert "from siorf.api.routers.findings import get_all_findings" in source


def test_backward_compat_imports_actually_resolve():
    """The real regression check: import the exact symbols server.py's
    backward-compat handler needs and confirm they exist at the paths it
    now references."""
    from siorf.api.auth.dependencies import get_current_user_dependency  # noqa: F401
    from siorf.api.auth.rbac import Role, get_permissions_for_role  # noqa: F401
    from siorf.api.routers.status import get_system_status, get_statistics  # noqa: F401
    from siorf.api.routers.scans import list_scans  # noqa: F401
    from siorf.api.routers.findings import get_all_findings  # noqa: F401
