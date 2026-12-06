"""The correlation list must answer with and without a trailing slash (the web proxy strips it)."""

from siorf.api.server import create_app


def test_list_route_matches_both_spellings():
    app = create_app()
    paths = {route.path for route in app.routes if "GET" in (getattr(route, "methods", None) or set())}
    assert "/api/v1/blast-radius" in paths
    assert "/api/v1/blast-radius/" in paths
