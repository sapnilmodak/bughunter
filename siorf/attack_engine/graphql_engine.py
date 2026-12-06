"""
GraphQL Engine - GraphQL-specific attack testing (OWASP API Security Top 10
overlap: excessive data exposure, lack of resources/rate limiting, broken
function-level authorization).

Endpoint-level: for a detected GraphQL endpoint, runs introspection
detection, batching-abuse, query-depth/DoS testing (reusing the existing
depth-attack logic from AppLayerDoSEngine rather than duplicating it), and
a best-effort unauthenticated-vs-authenticated field-access diff to catch
missing per-field authorization. Findings are returned as a list since one
endpoint can carry several independent GraphQL-specific issues at once,
matching SecurityMisconfigEngine's shape.
"""

import json
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse

_GRAPHQL_INDICATORS = ("/graphql", "/api/graphql", "/graph", "/gql")

_INTROSPECTION_QUERY = {
    "query": """
    {
        __schema {
            queryType { name }
            mutationType { name }
            types { name kind fields { name } }
        }
    }
    """
}


class GraphQLEngine:
    """GraphQL attack engine for SIORF."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

        self.depth_test_levels = self.config.get("graphql_depth_levels", [10, 20, 50, 100])
        # Floored at 1: a configured/misconfigured value of 0 would make
        # `json=[]` in _check_batching falsy, which HTTPClient._request's
        # `elif json:` truthiness check silently treats as "no JSON body
        # provided" rather than sending an intentional empty-array batch -
        # the request would go out with no body at all against an endpoint
        # expecting one, producing a silent false negative instead of a
        # clear configuration error.
        self.batch_size = max(1, int(self.config.get("graphql_batch_size", 25)))
        self.slow_response_threshold_seconds = float(
            self.config.get("graphql_slow_response_seconds", 5.0)
        )

    def is_graphql_endpoint(self, endpoint: str) -> bool:
        return any(indicator in endpoint.lower() for indicator in _GRAPHQL_INDICATORS)

    async def test(
        self, endpoint: str, session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Run all GraphQL checks against one endpoint. Returns [] if not a GraphQL endpoint."""
        if not self.is_graphql_endpoint(endpoint):
            return []

        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        self.logger.info(f"Testing GraphQL endpoint {endpoint}")
        findings: List[Dict[str, Any]] = []

        introspection_finding, schema = await self._check_introspection(endpoint, session_id)
        if introspection_finding:
            findings.append(introspection_finding)

        batching_finding = await self._check_batching(endpoint, session_id)
        if batching_finding:
            findings.append(batching_finding)

        depth_finding = await self._check_depth_dos(endpoint, session_id)
        if depth_finding:
            findings.append(depth_finding)

        if schema:
            field_auth_finding = await self._check_field_authorization(endpoint, schema, session_id)
            if field_auth_finding:
                findings.append(field_auth_finding)

        return findings

    async def _post_query(
        self, endpoint: str, query: Dict[str, Any], session_id: Optional[str],
    ) -> Optional[HTTPResponse]:
        try:
            return await self.http_client.post(
                endpoint, json=query, headers={"Content-Type": "application/json"},
                session_id=session_id,
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"GraphQL request failed for {endpoint}: {exc}")
            return None

    async def _check_introspection(
        self, endpoint: str, session_id: Optional[str],
    ) -> "tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]":
        """Introspection being enabled/reachable without auth is itself a finding -
        it hands an attacker the full API surface (queries, mutations, field names)."""
        response = await self._post_query(endpoint, _INTROSPECTION_QUERY, session_id)
        if response is None or response.status_code != 200:
            return None, None

        try:
            result = json.loads(response.body.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None, None

        schema = result.get("data", {}).get("__schema") if isinstance(result, dict) else None
        if not schema:
            return None, None

        type_count = len(schema.get("types", []) or [])
        finding = {
            "vulnerability": "graphql_introspection_enabled",
            "endpoint": endpoint,
            "severity": "medium",
            "confidence": 0.9,
            "evidence": {
                "types_exposed": type_count,
                "query_type": (schema.get("queryType") or {}).get("name"),
                "mutation_type": (schema.get("mutationType") or {}).get("name"),
            },
            "description": (
                f"GraphQL introspection is enabled and reachable without authentication, "
                f"exposing {type_count} schema type(s) - the full API surface (queries, "
                "mutations, field names) is discoverable by any client. Introspection "
                "should be disabled in production."
            ),
        }
        return finding, schema

    async def _check_batching(
        self, endpoint: str, session_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """Query batching (sending an array of queries in one request) can bypass
        per-request rate limiting if the server executes every item in the batch."""
        single_query = {"query": "{ __typename }"}
        batch_query = [single_query for _ in range(self.batch_size)]

        try:
            response = await self.http_client.post(
                endpoint, json=batch_query, headers={"Content-Type": "application/json"},
                session_id=session_id,
            )
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"GraphQL batch request failed for {endpoint}: {exc}")
            return None

        if response is None or response.status_code != 200:
            return None

        try:
            result = json.loads(response.body.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

        if not isinstance(result, list):
            return None

        executed = sum(1 for item in result if isinstance(item, dict) and "data" in item)
        if executed < 2:
            return None

        return {
            "vulnerability": "graphql_query_batching_unrestricted",
            "endpoint": endpoint,
            "severity": "medium",
            "confidence": 0.7,
            "evidence": {"batch_size_sent": self.batch_size, "batch_size_executed": executed},
            "description": (
                f"The server executed {executed} of {self.batch_size} batched queries in a "
                "single request with no apparent limit - query batching can be used to bypass "
                "per-request rate limiting, multiplying the effective request rate."
            ),
        }

    async def _check_depth_dos(
        self, endpoint: str, session_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """Deeply-nested queries can be computationally expensive to resolve;
        a server with no depth/complexity limit is vulnerable to resource-exhaustion DoS."""
        import time

        previous_elapsed: Optional[float] = None
        # Circuit breaker: even if a level's response is still under the
        # hard slow-response threshold, a large jump vs. the prior
        # (shallower) level already shows resolution cost scaling with
        # depth — the signature this check exists to find. Previously the
        # loop always proceeded to the next, larger depth regardless, so a
        # target that was merely "slow but under threshold" at depth 10
        # still got hit with depth 20/50/100 on top, compounding load on
        # a target already showing degraded response times.
        escalation_factor_threshold = 3.0

        for depth in self.depth_test_levels:
            query = self._generate_deep_query(depth)
            start = time.time()
            try:
                response = await self.http_client.post(
                    endpoint, json={"query": query}, session_id=session_id,
                )
                elapsed = time.time() - start
            except Exception:  # noqa: BLE001
                elapsed = time.time() - start
                response = None

            if elapsed > self.slow_response_threshold_seconds or (
                response and response.status_code == 500
            ):
                return {
                    "vulnerability": "graphql_unbounded_query_depth",
                    "endpoint": endpoint,
                    "severity": "medium",
                    "confidence": 0.7,
                    "evidence": {"depth_tested": depth, "response_time_seconds": round(elapsed, 2)},
                    "description": (
                        f"A GraphQL query nested {depth} levels deep took {elapsed:.1f}s to "
                        "respond (or errored) - the server does not appear to enforce a query "
                        "depth/complexity limit, allowing resource-exhaustion DoS via "
                        "deeply-nested queries."
                    ),
                }

            if (
                previous_elapsed is not None
                and previous_elapsed > 0
                and elapsed >= previous_elapsed * escalation_factor_threshold
            ):
                return {
                    "vulnerability": "graphql_unbounded_query_depth",
                    "endpoint": endpoint,
                    "severity": "medium",
                    "confidence": 0.55,
                    "evidence": {
                        "depth_tested": depth,
                        "response_time_seconds": round(elapsed, 2),
                        "previous_response_time_seconds": round(previous_elapsed, 2),
                        "note": "stopped escalating to deeper levels once cost-per-depth trend was clear",
                    },
                    "description": (
                        f"Response time scaled sharply with query depth (level {depth} took "
                        f"{elapsed:.1f}s vs {previous_elapsed:.1f}s at a shallower depth), "
                        "indicating resolution cost grows with nesting and no depth/complexity "
                        "limit is enforced. Stopped before testing deeper levels to avoid "
                        "compounding load on a target already showing degraded response times."
                    ),
                }

            previous_elapsed = elapsed
        return None

    def _generate_deep_query(self, depth: int) -> str:
        query = "query {"
        for i in range(depth):
            query += f"level{i} {{ "
        query += "id " * depth
        query += "}" * depth
        query += "}"
        return query

    async def _check_field_authorization(
        self, endpoint: str, schema: Dict[str, Any], session_id: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        """
        Best-effort broken-function-level-authorization check: query every
        top-level field on the Mutation type (these are almost always the
        state-changing, higher-privilege operations) completely
        unauthenticated and flag any that return data rather than an
        auth/permission error.

        Uses a dedicated, freshly-created HTTPClient for these probes
        rather than self.http_client - aiohttp's ClientSession.cookie_jar
        is shared and session-wide across every call made through one
        HTTPClient instance, so passing session_id=None on self.http_client
        would only skip THIS engine's own session_id->cookie lookup layer
        without clearing any Set-Cookie the target may have already issued
        to self.http_client from an earlier (e.g. introspection) request
        in this same test() run - a fresh client guarantees a clean,
        genuinely cookie-less request instead of relying on that coincidence.
        """
        mutation_type_name = (schema.get("mutationType") or {}).get("name")
        if not mutation_type_name:
            return None

        mutation_type = next(
            (t for t in schema.get("types", []) or [] if t.get("name") == mutation_type_name),
            None,
        )
        if not mutation_type:
            return None

        field_names = [f.get("name") for f in (mutation_type.get("fields") or []) if f.get("name")]
        if not field_names:
            return None

        exposed_fields: List[str] = []
        unauthenticated_client = HTTPClient(config=self.config.get("http", {}))
        try:
            for field_name in field_names[:20]:  # bounded - schemas can have hundreds of mutations
                probe_query = {"query": f"mutation {{ {field_name} }}"}
                try:
                    response = await unauthenticated_client.post(
                        endpoint, json=probe_query, headers={"Content-Type": "application/json"},
                    )
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug(f"GraphQL field-auth probe failed for {field_name}: {exc}")
                    continue
                if response is None:
                    continue
                try:
                    result = json.loads(response.body.decode("utf-8", errors="replace"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if not isinstance(result, dict):
                    continue
                errors = result.get("errors") or []
                error_text = " ".join(
                    str(e.get("message", "")) for e in errors if isinstance(e, dict)
                ).lower()
                looks_unauthorized = any(
                    keyword in error_text
                    for keyword in ("auth", "permission", "forbidden", "unauthorized", "login")
                )
                # A GraphQL validation error (wrong arguments/shape) is
                # expected and not a finding; only flag when the server
                # actually attempted execution (returned "data") without
                # any auth-shaped rejection.
                if result.get("data") is not None and not looks_unauthorized:
                    exposed_fields.append(field_name)
        finally:
            await unauthenticated_client.close()

        if not exposed_fields:
            return None

        return {
            "vulnerability": "graphql_broken_function_level_authorization",
            "endpoint": endpoint,
            "severity": "high",
            "confidence": 0.5,
            "evidence": {"unauthenticated_mutations_responded": exposed_fields},
            "description": (
                f"{len(exposed_fields)} mutation field(s) responded with data to a completely "
                f"unauthenticated request without an auth-shaped error: {', '.join(exposed_fields)}. "
                "This is a low-confidence, best-effort signal (some mutations may legitimately "
                "be public or fail for unrelated reasons) - manual verification is required "
                "before treating this as confirmed broken authorization."
            ),
        }

    async def cleanup(self) -> None:
        await self.http_client.close()
