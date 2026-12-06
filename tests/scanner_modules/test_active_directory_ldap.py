"""
Tests for the Active Directory / LDAP scanner-module handler in
siorf.scanner_modules.p1_handlers - specifically the Kerberoasting-exposure,
AS-REP-Roasting-exposure, disabled-account, and password-policy checks added
alongside the pre-existing anonymous-bind and Domain Admins checks.

Uses real ldap3 (already a project dependency) for its constants (BASE,
SUBTREE) but a hand-rolled fake Connection/Entry so no real LDAP server is
needed - only connection.search()/.entries/.unbind() are ever touched by
these handlers.
"""
import ldap3
import pytest

from siorf.scanner_modules.p1_handlers import (
    _ldap_check_asrep_roasting_exposure,
    _ldap_check_disabled_accounts,
    _ldap_check_domain_admins,
    _ldap_check_kerberoasting_exposure,
    _ldap_check_password_policy,
)


class _FakeAttr:
    def __init__(self, value):
        self.value = value
        self.values = value if isinstance(value, list) else [value]

    def __str__(self):
        return str(self.value)

    def __len__(self):
        # Real ldap3.Attribute has no __bool__, so Python falls back to
        # __len__ (number of values present) for truthiness - NOT whether
        # the value itself is falsy. A present attribute with value 0 (e.g.
        # pwdProperties=0, meaning complexity is off) must still be truthy.
        return 1 if self.values else 0


class _FakeEntry:
    def __init__(self, **attrs):
        for name, value in attrs.items():
            setattr(self, name, _FakeAttr(value))


class _FakeConnection:
    """search() looks up entries by the first matching substring key."""

    def __init__(self, entries_by_filter_substring):
        self.entries_by_filter_substring = entries_by_filter_substring
        self.entries = []
        self.searches = []

    def search(self, search_base, search_filter, search_scope, attributes):
        self.searches.append(search_filter)
        for substring, entries in self.entries_by_filter_substring.items():
            if substring in search_filter:
                self.entries = entries
                return
        self.entries = []


@pytest.mark.asyncio
async def test_kerberoasting_exposure_flags_spn_accounts():
    connection = _FakeConnection({
        "servicePrincipalName=*": [
            _FakeEntry(sAMAccountName="svc-sql", adminCount=None),
            _FakeEntry(sAMAccountName="svc-backup", adminCount=1),
        ],
    })

    findings = await _ldap_check_kerberoasting_exposure(connection, ldap3, "dc=example,dc=com")

    assert len(findings) == 1
    finding = findings[0]
    assert finding["id"] == "active-directory-ldap-kerberoasting-exposure"
    assert finding["severity"] == "high"  # a privileged (adminCount=1) account is present
    assert finding["evidence"]["spn_account_count"] == 2
    assert "svc-backup" in finding["evidence"]["privileged_accounts"]


@pytest.mark.asyncio
async def test_kerberoasting_exposure_medium_severity_without_privileged_accounts():
    connection = _FakeConnection({
        "servicePrincipalName=*": [_FakeEntry(sAMAccountName="svc-app", adminCount=None)],
    })

    findings = await _ldap_check_kerberoasting_exposure(connection, ldap3, "dc=example,dc=com")

    assert findings[0]["severity"] == "medium"
    assert findings[0]["evidence"]["privileged_accounts"] == []


@pytest.mark.asyncio
async def test_kerberoasting_exposure_no_finding_when_no_spn_accounts():
    connection = _FakeConnection({})

    findings = await _ldap_check_kerberoasting_exposure(connection, ldap3, "dc=example,dc=com")

    assert findings == []


@pytest.mark.asyncio
async def test_asrep_roasting_exposure_flags_preauth_disabled_accounts():
    connection = _FakeConnection({
        "4194304": [_FakeEntry(sAMAccountName="legacy-svc")],
    })

    findings = await _ldap_check_asrep_roasting_exposure(connection, ldap3, "dc=example,dc=com")

    assert len(findings) == 1
    assert findings[0]["id"] == "active-directory-ldap-asrep-roasting-exposure"
    assert findings[0]["severity"] == "high"
    assert "legacy-svc" in findings[0]["evidence"]["accounts"]


@pytest.mark.asyncio
async def test_disabled_accounts_flags_present_but_disabled_users():
    connection = _FakeConnection({
        f"1.2.840.113556.1.4.803:=2": [_FakeEntry(sAMAccountName="old-contractor")],
    })

    findings = await _ldap_check_disabled_accounts(connection, ldap3, "dc=example,dc=com")

    assert len(findings) == 1
    assert findings[0]["severity"] == "low"
    assert findings[0]["evidence"]["disabled_account_count"] == 1


@pytest.mark.asyncio
async def test_password_policy_flags_weak_settings():
    connection = _FakeConnection({
        "objectClass=domain": [_FakeEntry(minPwdLength=6, lockoutThreshold=0, pwdProperties=0)],
    })

    findings = await _ldap_check_password_policy(connection, ldap3, "dc=example,dc=com")

    assert len(findings) == 1
    description = findings[0]["description"]
    assert "minimum password length is 6" in description
    assert "complexity requirements are disabled" in description
    assert "account lockout is disabled" in description


@pytest.mark.asyncio
async def test_password_policy_no_finding_when_policy_is_strong():
    connection = _FakeConnection({
        "objectClass=domain": [_FakeEntry(minPwdLength=14, lockoutThreshold=10, pwdProperties=1)],
    })

    findings = await _ldap_check_password_policy(connection, ldap3, "dc=example,dc=com")

    assert findings == []


@pytest.mark.asyncio
async def test_domain_admins_membership_severity_scales_with_member_count():
    connection = _FakeConnection({
        "cn=Domain Admins": [_FakeEntry(member=["u1", "u2", "u3", "u4"])],
    })

    findings = await _ldap_check_domain_admins(connection, ldap3, "dc=example,dc=com")

    assert findings[0]["severity"] == "medium"
    assert findings[0]["evidence"]["member_count"] == 4
