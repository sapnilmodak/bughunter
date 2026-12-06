from siorf.api.auth import rbac


def test_rbac_module_no_longer_shadows_real_auth_dependency():
    """Regression test: rbac.py used to define its own require_permission/
    require_role/get_current_user_dependency, entirely shadowed by the real
    (and only actually-imported-anywhere) versions in
    siorf/api/auth/dependencies.py. get_current_user_dependency() here was
    a stub that always returned None — if anything had ever imported
    require_permission/require_role from rbac.py instead of dependencies.py,
    every permission check would silently break. Confirm the dead stub is
    gone rather than just unused."""
    assert not hasattr(rbac, "get_current_user_dependency")
    assert not hasattr(rbac, "require_permission")
    assert not hasattr(rbac, "require_role")


def test_rbac_module_still_exposes_the_real_shared_helpers():
    """These ARE actually imported by dependencies.py and used throughout
    the app — must not be removed along with the dead stub."""
    assert hasattr(rbac, "check_permission")
    assert hasattr(rbac, "check_role")
    assert hasattr(rbac, "get_permissions_for_role")
    assert hasattr(rbac, "Role")
    assert hasattr(rbac, "Permission")
