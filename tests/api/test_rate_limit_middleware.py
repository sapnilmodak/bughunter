from siorf.api.middleware.rate_limit import (
    DEFAULT_TRUSTED_PROXIES,
    RateLimitMiddleware,
    _client_ip_from_forwarded_for,
    _parse_networks,
)


async def _app(scope, receive, send):
    pass


def test_uses_forwarded_client_before_docker_bridge_proxy():
    trusted = _parse_networks(DEFAULT_TRUSTED_PROXIES)

    client_ip = _client_ip_from_forwarded_for(
        "203.0.113.10, 172.18.0.1",
        "172.18.0.1",
        trusted,
    )

    assert client_ip == "203.0.113.10"


def test_ignores_spoofed_forwarded_for_from_untrusted_peer():
    trusted = _parse_networks(DEFAULT_TRUSTED_PROXIES)

    client_ip = _client_ip_from_forwarded_for(
        "203.0.113.10",
        "198.51.100.44",
        trusted,
    )

    assert client_ip is None


def test_exempts_health_and_metrics_paths_from_rate_limit():
    middleware = RateLimitMiddleware(
        _app,
        trusted_proxies=("127.0.0.1",),
        exempt_paths=("/api/v1/health", "/api/v1/metrics"),
    )

    assert middleware._is_exempt_path("/api/v1/health")
    assert middleware._is_exempt_path("/api/v1/metrics")
    assert not middleware._is_exempt_path("/api/v1/scans")
