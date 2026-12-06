"""Trusted-proxy client address handling, production CA guard, and the narrower agents:operate role."""
import pytest

from siorf.campaigns.agents import AgentCA
from siorf.redteam_ops.netutil import client_ip, parse_trusted

T = parse_trusted("10.0.0.0/8, 192.168.1.5, not-a-cidr")


def test_forwarded_for_is_ignored_unless_the_peer_is_a_trusted_proxy():
    assert client_ip("203.0.113.9", "1.2.3.4", []) == "203.0.113.9"                      # no proxies configured: the socket peer is the client
    assert client_ip("203.0.113.9", "1.2.3.4", T) == "203.0.113.9"                       # peer is not a trusted proxy: header ignored (spoof attempt)
    assert client_ip("10.1.1.1", None, T) == "10.1.1.1"                                  # no header
    assert client_ip("10.1.1.1", "198.51.100.7", T) == "198.51.100.7"                    # trusted proxy: use the forwarded client
    assert client_ip("10.1.1.1", "6.6.6.6, 198.51.100.7", T) == "198.51.100.7"           # attacker-prepended entry is ignored (walk from the right)
    assert client_ip("10.1.1.1", "198.51.100.7, 10.2.2.2", T) == "198.51.100.7"          # chained trusted proxies are skipped
    assert client_ip("10.1.1.1", "10.3.3.3, 10.2.2.2", T) == "10.1.1.1"                  # only proxies in the chain: fall back to the peer
    assert client_ip("10.1.1.1", "garbage, 10.2.2.2", T) == "10.1.1.1"                   # malformed header: do not guess
    assert client_ip(None, "1.1.1.1", T) == "unknown" and client_ip("testclient", "1.1.1.1", T) == "testclient"
    assert len(T) == 2                                                                   # the typo did not widen trust


def test_agent_ca_is_not_generated_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("AGENT_CA_ALLOW_GENERATE", raising=False)
    with pytest.raises(RuntimeError, match="generating one is disabled in production"):
        AgentCA.load(str(tmp_path / "ca"))
    assert not (tmp_path / "ca").exists()                                                # nothing was written
    monkeypatch.setenv("AGENT_CA_ALLOW_GENERATE", "true")                                # explicit first bootstrap
    ca = AgentCA.load(str(tmp_path / "ca"))
    monkeypatch.delenv("AGENT_CA_ALLOW_GENERATE")
    assert AgentCA.load(str(tmp_path / "ca")).pem == ca.pem                              # an existing (provisioned) CA loads fine in production
    monkeypatch.setenv("ENVIRONMENT", "development")
    assert AgentCA.load(str(tmp_path / "ca2")).pem                                       # development still auto-generates
