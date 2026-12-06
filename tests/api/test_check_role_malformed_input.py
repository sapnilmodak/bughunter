from siorf.api.auth.rbac import Role, check_role


def test_check_role_with_valid_role_string():
    assert check_role("admin", Role.VIEWER) is True
    assert check_role("viewer", Role.ADMIN) is False


def test_check_role_with_malformed_role_string_does_not_raise():
    """Regression test: check_role called Role(user_role) unguarded, unlike
    get_permissions_for_role which already catches ValueError for the same
    Role(...) construction. A role string outside the enum (malformed/
    legacy data, a manually-edited DB row) raised an uncaught ValueError,
    producing a raw 500 instead of a clean 403 for require_role's caller."""
    # Should not raise; should fail closed (no role level -> denied).
    assert check_role("not-a-real-role", Role.VIEWER) is False


def test_check_role_with_empty_string_does_not_raise():
    assert check_role("", Role.VIEWER) is False


def test_check_role_with_none_does_not_raise():
    assert check_role(None, Role.VIEWER) is False
