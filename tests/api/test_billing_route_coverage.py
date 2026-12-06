"""Every entry point that can launch work is behind the plan check. A new state-changing route,
websocket, GraphQL mutation, pipeline step or schedule type fails here until it is gated or listed,
with its reason, in billing_route_policy.py."""
import inspect

import pytest

from billing_route_policy import EXEMPT

# Reading and deleting launch nothing; everything else must be classified.
NO_LAUNCH = {"GET", "HEAD", "DELETE"}


def _routes(routes, prefix=""):
    for route in routes:
        if hasattr(route, "endpoint"):
            yield prefix + route.path, route
        elif hasattr(route, "routes"):
            yield from _routes(route.routes, prefix + getattr(route, "path", ""))


def _gated(route) -> bool:
    return any(hasattr(d.dependency, "billing") for d in getattr(route, "dependencies", None) or [])


def _launch_candidates():
    """(key, path, gated) of every websocket and every route that can create or start something."""
    from siorf.api.server import app

    for path, route in _routes(app.routes):
        methods = set(getattr(route, "methods", None) or ())
        if methods and methods <= NO_LAUNCH:
            continue
        key = f"{route.endpoint.__module__.replace('siorf.api.routers.', '')}:{route.endpoint.__name__}"
        yield key, path, _gated(route)


def test_every_state_changing_route_is_gated_or_explicitly_exempt():
    unclassified = sorted(f"{key} {path}" for key, path, gated in _launch_candidates()
                          if not gated and key not in EXEMPT)
    assert not unclassified, (
        "New route(s) without a plan check. Add Depends(require_entitlement(...)) if the route launches "
        f"work, otherwise list it in tests/api/billing_route_policy.py: {unclassified}"
    )


def test_the_exemption_list_has_no_stale_or_gated_entries():
    found = {}
    for key, _, gated in _launch_candidates():
        found[key] = found.get(key, False) or gated
    assert sorted(set(EXEMPT) - set(found)) == [], "exempt routes that no longer exist"
    assert sorted(key for key, gated in found.items() if gated and key in EXEMPT) == []


def test_a_new_ungated_route_is_detected():
    from fastapi import APIRouter

    from siorf.api.server import app

    probe = APIRouter()

    @probe.post("/api/v1/billing-probe/start")
    async def start_probe_scan():
        return {}

    before = len(app.router.routes)
    app.include_router(probe)
    try:
        with pytest.raises(AssertionError, match="start_probe_scan"):
            test_every_state_changing_route_is_gated_or_explicitly_exempt()
    finally:
        del app.router.routes[before:]


def test_graphql_mutations_are_the_known_gated_ones():
    from siorf.api.graphql.schema import Mutation, schema

    fields = [f.python_name for f in schema.schema_converter.type_map["Mutation"].definition.fields]
    assert fields == ["create_scan"], "gate the new mutation with billing.entitled, then list it here"
    assert "entitled(db, user" in inspect.getsource(Mutation)


def test_every_launching_pipeline_step_is_charged():
    from siorf.billing.entitlements import MODULE_PACK
    from siorf.scan_pipeline import graph, runners

    free = [n for n in (*graph.INVENTORY, *graph.SCANNERS)
            if runners._BILLING_ALIASES.get(n, n) not in MODULE_PACK]
    assert free == []
    # Every other step only works on what those produced.
    assert set(graph.CATALOG) - {*graph.INVENTORY, *graph.SCANNERS} == {"git_source", "verify", "gate", "report"}


def test_every_schedule_type_is_charged():
    from siorf.api.services import schedule_service as schedules

    types = {value for name, value in vars(schedules).items() if name.startswith("SCHEDULE_TYPE_")}
    # _dispatch_schedule maps each one to a billing module; "web_scan" is its default.
    assert types == {schedules.SCHEDULE_TYPE_WEB_SCAN, schedules.SCHEDULE_TYPE_NETWORK_DISCOVERY,
                     schedules.SCHEDULE_TYPE_SCANNER_MODULE}
    assert "entitlements.entitled(" in inspect.getsource(schedules.ScheduleService._dispatch_schedule)
