"""Unit tests: the state machines (pure) and input validators."""
import pytest

from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops import states as st
from siorf.redteam_ops.base import addr_allowed, check_host, clean, parse_networks, valid_name


def move(table, kind, a, b):
    st.check(table, kind, a, b)


@pytest.mark.parametrize("a,b", [("REGISTERED", "INITIALIZING"), ("INITIALIZING", "READY"), ("READY", "DEGRADED"), ("DEGRADED", "READY"), ("READY", "MAINTENANCE"),
                                 ("MAINTENANCE", "READY"), ("READY", "STOPPING"), ("STOPPING", "STOPPED"), ("STOPPED", "INITIALIZING"), ("FAILED", "INITIALIZING"), ("READY", "REVOKED")])
def test_controller_allowed_transitions(a, b):
    move(st.CONTROLLER_TRANSITIONS, "controller", a, b)


@pytest.mark.parametrize("a,b", [("REGISTERED", "READY"), ("STOPPED", "READY"), ("REVOKED", "READY"), ("REVOKED", "INITIALIZING"), ("STOPPING", "READY"), ("READY", "REGISTERED"), ("MAINTENANCE", "STOPPED")])
def test_controller_rejected_transitions(a, b):
    with pytest.raises(IntelligenceError) as e:
        move(st.CONTROLLER_TRANSITIONS, "controller", a, b)
    assert e.value.status_code == 409


def test_controller_revoked_is_terminal_and_every_state_can_be_revoked_except_itself():
    assert st.CONTROLLER_TRANSITIONS["REVOKED"] == frozenset()
    for s in st.CONTROLLER_STATES:
        if s not in ("REVOKED", "STOPPED", "REGISTERED", "FAILED", "STOPPING"):
            assert "REVOKED" in st.CONTROLLER_TRANSITIONS[s]
    assert set(st.CONTROLLER_TRANSITIONS) == set(st.CONTROLLER_STATES)


def test_session_machine_terminal_states_are_final():
    for terminal in ("EXPIRED", "REVOKED", "FAILED"):
        assert st.SESSION_TRANSITIONS[terminal] == frozenset()
    move(st.SESSION_TRANSITIONS, "session", "REGISTERED", "CONNECTING")
    move(st.SESSION_TRANSITIONS, "session", "CONNECTING", "CONNECTED")
    move(st.SESSION_TRANSITIONS, "session", "CONNECTED", "IDLE")
    move(st.SESSION_TRANSITIONS, "session", "IDLE", "CONNECTED")
    with pytest.raises(IntelligenceError):
        move(st.SESSION_TRANSITIONS, "session", "REVOKED", "CONNECTED")      # a revoked session can never come back
    with pytest.raises(IntelligenceError):
        move(st.SESSION_TRANSITIONS, "session", "EXPIRED", "CONNECTED")
    with pytest.raises(IntelligenceError):
        move(st.SESSION_TRANSITIONS, "session", "REGISTERED", "CONNECTED")   # must pass through CONNECTING


def test_revocation_enforced_is_final_and_failures_can_be_retried():
    assert st.REVOCATION_TRANSITIONS["REVOCATION_ENFORCED"] == frozenset()
    move(st.REVOCATION_TRANSITIONS, "revocation", "REVOCATION_REQUESTED", "REVOCATION_ENFORCED")
    move(st.REVOCATION_TRANSITIONS, "revocation", "REVOCATION_FAILED", "REVOCATION_ENFORCED")
    move(st.REVOCATION_TRANSITIONS, "revocation", "REVOCATION_PENDING", "REVOCATION_FAILED")
    with pytest.raises(IntelligenceError):
        move(st.REVOCATION_TRANSITIONS, "revocation", "REVOCATION_ENFORCED", "REVOCATION_PENDING")


def test_enrollment_and_endpoint_machines():
    move(st.ENROLLMENT_TRANSITIONS, "enrollment", "pending", "enrolled")
    move(st.ENROLLMENT_TRANSITIONS, "enrollment", "enrolled", "revoked")
    for bad in (("expired", "enrolled"), ("revoked", "pending"), ("enrolled", "pending")):
        with pytest.raises(IntelligenceError):
            move(st.ENROLLMENT_TRANSITIONS, "enrollment", *bad)
    with pytest.raises(IntelligenceError):
        move(st.ENDPOINT_TRANSITIONS, "endpoint", "revoked", "active")


def test_validators():
    assert valid_name("edge-1.prod") == "edge-1.prod"
    for bad in ("", " ", "-x", "a" * 101, "x;drop", "a\nb"):
        with pytest.raises(IntelligenceError):
            valid_name(bad)
    assert parse_networks(["10.0.0.0/24", "192.168.1.5"]) == ["10.0.0.0/24", "192.168.1.5/32"]
    with pytest.raises(IntelligenceError):
        parse_networks(["not-a-net"])
    assert addr_allowed([], None)                                      # no policy = unrestricted
    assert addr_allowed(["10.0.0.0/24"], "10.0.0.9") and not addr_allowed(["10.0.0.0/24"], "10.0.1.9")
    assert not addr_allowed(["10.0.0.0/24"], None) and not addr_allowed(["10.0.0.0/24"], "garbage")   # fail closed


def test_endpoint_host_rules(monkeypatch):
    assert check_host("GW.Example.com.") == "gw.example.com"
    for bad in ("169.254.169.254", "224.0.0.1", "0.0.0.0", "evil host", "a..b", "http://x"):
        with pytest.raises(IntelligenceError):
            check_host(bad)
    monkeypatch.setenv("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "false")
    with pytest.raises(IntelligenceError):
        check_host("127.0.0.1")
    monkeypatch.setenv("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")
    assert check_host("127.0.0.1") == "127.0.0.1"


def test_clean_redacts_secrets_and_bounds_size():
    out = clean({"token": "abc", "enrollment_token": "t", "signature": "s", "ok": "fine", "nested": {"password": "p", "keep": 1}, "csr_pem": "x", "long": "y" * 2000})
    assert out["token"] == out["enrollment_token"] == out["signature"] == out["csr_pem"] == "[redacted]" and out["nested"]["password"] == "[redacted]"
    assert out["ok"] == "fine" and out["nested"]["keep"] == 1 and out["long"].endswith("[truncated]") and len(out["long"]) < 600
