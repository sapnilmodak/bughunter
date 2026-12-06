"""RBAC tests for the CISO security-governance role.

The authorized-target scope must only be managed by ADMIN and CISO. Normal
operators (and lower) must not be able to create, approve or revoke targets, and
the CISO must NOT inherit operator powers (scan creation, PoC execution).
"""

from __future__ import annotations

from siorf.api.auth.rbac import (
    Permission,
    Role,
    check_permission,
    check_role,
    get_permissions_for_role,
)


def test_ciso_role_exists_and_round_trips():
    assert Role("ciso") is Role.CISO


def test_ciso_can_manage_authorized_targets():
    perms = get_permissions_for_role("ciso")
    assert Permission.AUTHORIZED_TARGETS_MANAGE in perms
    assert Permission.AUTHORIZED_TARGETS_READ in perms


def test_ciso_has_no_operator_powers():
    perms = get_permissions_for_role("ciso")
    for forbidden in (
        Permission.SCANS_CREATE,
        Permission.POC_EXECUTE,
        Permission.RECON_CREATE,
        Permission.NETWORK_DISCOVERY_CREATE,
    ):
        assert forbidden not in perms, f"CISO must not hold {forbidden}"


def test_operator_cannot_manage_targets_but_can_read():
    perms = get_permissions_for_role("operator")
    assert Permission.AUTHORIZED_TARGETS_MANAGE not in perms
    assert Permission.AUTHORIZED_TARGETS_READ in perms


def test_viewer_and_auditor_cannot_manage_targets():
    for role in ("viewer", "auditor"):
        assert Permission.AUTHORIZED_TARGETS_MANAGE not in get_permissions_for_role(role)


def test_admin_has_everything():
    assert get_permissions_for_role("admin") == set(Permission)


def test_permission_gate_strings():
    ciso = [p.value for p in get_permissions_for_role("ciso")]
    operator = [p.value for p in get_permissions_for_role("operator")]
    assert check_permission(ciso, Permission.AUTHORIZED_TARGETS_MANAGE)
    assert not check_permission(operator, Permission.AUTHORIZED_TARGETS_MANAGE)


def test_ciso_role_hierarchy_is_oversight_not_operator():
    # CISO passes auditor/viewer role gates (oversight) but not operator/admin.
    assert check_role("ciso", Role.AUDITOR)
    assert check_role("ciso", Role.VIEWER)
    assert not check_role("ciso", Role.OPERATOR)
    assert not check_role("ciso", Role.ADMIN)


def test_unknown_role_fails_closed():
    assert get_permissions_for_role("martian") == set()
    assert not check_role("martian", Role.VIEWER)
