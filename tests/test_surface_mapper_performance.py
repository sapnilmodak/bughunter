import time

from siorf.discovery.surface_mapper import SurfaceMapper


def _endpoint(i: int, base: str = "resource") -> dict:
    return {
        "url": f"https://example.test/api/{base}/{i}",
        "method": "GET",
        "parameters": ["id"],
    }


def test_same_base_path_endpoints_are_connected_in_graph():
    """base_path is the first path segment (path.split('/')[0:2], which
    includes the leading empty string from the leading slash) — so all
    endpoints under /api/* share the same base_path and get connected, not
    just ones under the same second-level segment (e.g. /api/users vs
    /api/orders). This matches the pre-existing behavior; the fix here is
    purely about *how* that connectivity is computed (O(1) index lookup
    instead of an O(n) scan per endpoint), not what it connects."""
    mapper = SurfaceMapper(config={})
    endpoints = [
        {"url": "https://example.test/api/users/1", "method": "GET", "parameters": []},
        {"url": "https://example.test/api/users/2", "method": "GET", "parameters": []},
        {"url": "https://example.test/api/orders/1", "method": "GET", "parameters": []},
        {"url": "https://example.test/static/logo.png", "method": "GET", "parameters": []},
    ]

    surface = mapper.build_surface(endpoints)

    users1 = "https://example.test/api/users/1"
    users2 = "https://example.test/api/users/2"
    orders1 = "https://example.test/api/orders/1"
    static_asset = "https://example.test/static/logo.png"

    # All /api/* endpoints share base_path ('', 'api') -> connected.
    assert users2 in surface.graph[users1]
    assert users1 in surface.graph[users2]
    assert orders1 in surface.graph[users1]
    # /static/* has a different base_path -> not connected to /api/* ones.
    assert static_asset not in surface.graph[users1]
    assert users1 not in surface.graph.get(static_asset, set())


def test_build_surface_scales_subquadratically_for_large_endpoint_count():
    """Regression test: _add_to_graph used to scan every existing endpoint
    for each new one (O(n) per add, O(n^2) total), and add_endpoint also
    recomputed every endpoint's priority on each call. On a scan with
    thousands of discovered endpoints this became the dominant cost. This
    test doesn't assert a hard time bound (flaky across machines) — instead
    it checks that going from N to 4N endpoints doesn't take ~16x longer
    (which is what O(n^2) would produce), only moderately longer."""
    def _time_build(n: int) -> float:
        mapper = SurfaceMapper(config={})
        endpoints = [_endpoint(i, base=f"group{i % 20}") for i in range(n)]
        start = time.perf_counter()
        mapper.build_surface(endpoints)
        return time.perf_counter() - start

    # Warm up (import caches, JIT-ish effects) before timing.
    _time_build(50)

    small_n = 300
    large_n = small_n * 4

    small_time = _time_build(small_n)
    large_time = _time_build(large_n)

    # O(n^2) would predict large_time ~= 16x small_time. Allow generous
    # headroom (8x) for timing noise on shared/slow CI machines while still
    # catching a real quadratic regression, which would blow well past this.
    assert large_time < small_time * 8 + 0.5, (
        f"build_surface scaling looks quadratic: {small_n} endpoints took {small_time:.3f}s, "
        f"{large_n} endpoints took {large_time:.3f}s"
    )


def test_add_endpoint_only_scores_the_new_endpoint():
    """Regression test: add_endpoint called _calculate_priorities() (full
    recompute over all endpoints) on every single incremental add. Verify
    an existing endpoint's priority object identity/value isn't needlessly
    recomputed by monkeypatching the scorer and counting calls."""
    mapper = SurfaceMapper(config={})
    mapper.add_endpoint("https://example.test/api/a", method="GET")
    mapper.add_endpoint("https://example.test/api/b", method="GET")

    call_count = {"n": 0}
    original_score = SurfaceMapper._score_priority

    def counting_score(endpoint):
        call_count["n"] += 1
        return original_score(endpoint)

    SurfaceMapper._score_priority = staticmethod(counting_score)
    try:
        mapper.add_endpoint("https://example.test/api/c", method="GET")
    finally:
        SurfaceMapper._score_priority = staticmethod(original_score)

    # Only the newly added endpoint should have been scored, not all 3.
    assert call_count["n"] == 1


def test_add_endpoint_sets_a_valid_priority():
    mapper = SurfaceMapper(config={})
    mapper.add_endpoint("https://example.test/admin/login", method="POST", parameters=["username", "password"])

    endpoint = mapper.endpoints["https://example.test/admin/login"]
    assert 0.0 <= endpoint.priority <= 1.0
    # Admin + auth keyword + POST + params should all add up to a high score.
    assert endpoint.priority > 0.5
