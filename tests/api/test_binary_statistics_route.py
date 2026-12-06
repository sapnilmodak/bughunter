"""`/statistics` must not be captured by `/{analysis_id}`."""

from starlette.routing import Match

from siorf.api.routers.binary_analysis import router


def _first_match(path: str) -> str:
    scope = {"type": "http", "method": "GET", "path": path, "root_path": "", "headers": []}
    for route in router.routes:
        if route.matches(scope)[0] == Match.FULL:
            return route.endpoint.__name__
    raise AssertionError(f"no route for {path}")


def test_static_statistics_route_wins():
    assert _first_match(f"{router.prefix}/statistics") == "get_global_statistics"


def test_ids_still_resolve():
    assert _first_match(f"{router.prefix}/abc123") != "get_global_statistics"
    assert _first_match(f"{router.prefix}/abc123/statistics") == "get_analysis_statistics"
