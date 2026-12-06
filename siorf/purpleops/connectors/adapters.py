"""Connector adapters. Read-only by construction: each adapter issues only a fixed set of read requests (the paths, and any search/filter text sent to the vendor, are built here from the connector's
OWN configuration, never from a caller's per-request input), through the SSRF-safe client.

Only adapters that exist are listed in ADAPTERS; `COMPATIBILITY` records what was actually run against a real system. A status of "implemented_unverified" means the adapter was built against the
vendor's own documented REST API (request shape, auth scheme, response parsing) but there is no real tenant/instance in this environment to run it against — it is NOT "verified" and must never be
read as such. Vendors without an adapter are reported as not implemented."""
from __future__ import annotations

import asyncio
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from siorf.utils.safe_http import OutboundBlocked, SafeHTTPClient

COMPATIBILITY = {
    "opensearch": {"status": "verified", "against": "OpenSearch 2.11.1 (single node, isolated test container)", "formats": ["generic", "ecs", "wazuh", "suricata_eve", "zeek"]},
    "elasticsearch": {"status": "unverified", "against": None, "note": "uses the same read API subset; not run against an Elasticsearch instance", "formats": ["ecs", "generic", "suricata_eve", "zeek"]},
    "generic_rest": {"status": "verified_with_test_server", "against": "a local HTTP test server; every real API needs its own check", "formats": ["generic", "ecs", "wazuh"]},
    "push": {"status": "verified", "against": "the platform ingestion endpoint (webhook, syslog lines, OTLP/JSON, Suricata EVE, Zeek JSON posted by a forwarder)", "formats": ["generic", "ecs", "suricata_eve", "zeek", "wazuh", "syslog", "otlp"]},
    "splunk": {"status": "implemented_unverified", "against": None, "note": "built against Splunk's documented REST API (/services/search/jobs, blocking search + /results, output_mode=json); no live Splunk instance available here to run it against", "formats": ["splunk"]},
    "microsoft_sentinel": {"status": "implemented_unverified", "against": None, "note": "built against the Azure Monitor Log Analytics query API (POST /v1/workspaces/{id}/query against the SecurityAlert table) with Azure AD client-credentials auth; no live Sentinel workspace/tenant available here to run it against", "formats": ["ms_sentinel"]},
    "microsoft_defender": {"status": "implemented_unverified", "against": None, "note": "built against the Microsoft Graph Security API (GET /v1.0/security/alerts_v2) with Azure AD client-credentials auth; no live Defender tenant available here to run it against", "formats": ["ms_defender"]},
    "crowdstrike_falcon": {"status": "implemented_unverified", "against": None, "note": "built against the CrowdStrike Falcon Alerts API (OAuth2 client-credentials /oauth2/token, then /alerts/queries/alerts/v2 + /alerts/entities/alerts/v2); no live Falcon tenant available here to run it against", "formats": ["crowdstrike_falcon"]},
    "palo_alto": {"status": "implemented_unverified", "against": None, "note": "built against the PAN-OS XML API's log job endpoint (/api/?type=log, async job then action=get&job-id=) with an X-PAN-KEY API key; no live firewall/Panorama available here to run it against", "formats": ["pan_os"]},
    "fortinet": {"status": "implemented_unverified", "against": None, "note": "built against the FortiOS REST API's log monitor endpoint (GET /api/v2/monitor/log/{log-type}/select) with a bearer API token; no live FortiGate/FortiAnalyzer available here to run it against", "formats": ["fortinet"]},
}
NOT_IMPLEMENTED = {}
NOT_IMPLEMENTED.update(wazuh_server_api="not implemented; Wazuh alerts can be read from the Wazuh indexer with the opensearch adapter (unverified against a Wazuh install)",
                       syslog_listener="no network listener; a forwarder posts syslog lines to the push endpoint", otlp_receiver="no OTLP gRPC/protobuf receiver; OTLP/JSON can be posted to the push endpoint")


class ConnectorError(Exception):
    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.kind = kind                                           # auth | blocked | rate_limited | unreachable | invalid | error


INDEX = re.compile(r"^[a-z0-9][a-z0-9._*-]{0,200}(,[a-z0-9][a-z0-9._*-]{0,200}){0,9}$")
FIELD = re.compile(r"^[A-Za-z0-9_@.-]{1,120}$")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class BaseAdapter:
    SECRETS: Tuple[str, ...] = ("username", "password", "api_key", "bearer_token")
    MAX_RETRIES = 3

    def __init__(self, config: Dict[str, Any], secrets: Dict[str, str], sleep: Any = asyncio.sleep):
        self.config, self.sleep = config, sleep
        headers: Dict[str, str] = {"Accept": "application/json"}
        client: Dict[str, Any] = {"base_url": config["base_url"], "timeout": config.get("timeout", 20), "ca_pem": config.get("ca_pem"), "max_response": 8 * 1024 * 1024}
        if secrets.get("api_key"):
            headers["Authorization"] = f"ApiKey {secrets['api_key']}"
        elif secrets.get("bearer_token"):
            headers["Authorization"] = f"Bearer {secrets['bearer_token']}"
        elif secrets.get("username") and secrets.get("password"):
            client["auth"] = {"type": "basic", "username": secrets["username"], "password": secrets["password"]}
        self.headers = headers
        try:
            self.http = SafeHTTPClient(client)
        except Exception:
            raise ConnectorError("the CA certificate cannot be read", "invalid")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        base = str(config.get("base_url") or "").strip().rstrip("/")
        if not re.match(r"^https?://[^\s/?#@]+(/[^\s?#]*)?$", base):
            raise ConnectorError("base_url must be an http(s) URL without credentials or query", "invalid")
        out: Dict[str, Any] = {"base_url": base, "timeout": min(max(int(config.get("timeout") or 20), 1), 60)}
        if config.get("ca_pem"):
            out["ca_pem"] = str(config["ca_pem"])[:20000]
        return out

    async def _raw(self, method: str, url: str, *, headers: Optional[Dict[str, str]] = None, body: Any = None, data: Any = None, query_errors: bool = False, parse_json: bool = True) -> Any:
        """Shared retry/error/status handling for a request to an absolute URL or a `/`-prefixed path (joined to base_url by SafeHTTPClient). `headers` defaults to the adapter's own auth headers;
        pass an explicit dict (e.g. for an OAuth2 token endpoint, which needs no bearer/basic auth) to override them. Bounded retries for 429 (honouring Retry-After, capped) and 502/503/504. Error
        messages carry status codes only, never response bodies or URLs. `parse_json=False` returns the raw SafeResponse (used for XML APIs such as PAN-OS)."""
        hdrs = self.headers if headers is None else headers
        delay = 1.0
        for attempt in range(self.MAX_RETRIES + 1):
            try:
                r = await self.http.request(method, url, headers=hdrs, json=body, data=data)
            except OutboundBlocked as exc:
                raise ConnectorError(str(exc), "blocked")
            except (asyncio.TimeoutError, OSError) as exc:
                raise ConnectorError(f"cannot reach the service ({type(exc).__name__})", "unreachable")
            except Exception as exc:                                    # aiohttp client errors
                raise ConnectorError(f"cannot reach the service ({type(exc).__name__})", "unreachable")
            if r.status_code in (429, 502, 503, 504) and attempt < self.MAX_RETRIES:
                try:
                    wait = float(r.headers.get("Retry-After", delay))
                except ValueError:
                    wait = delay
                await self.sleep(min(max(wait, 0.1), 30.0))
                delay *= 2
                continue
            if r.status_code in (401, 403):
                raise ConnectorError(f"authentication or permission refused (HTTP {r.status_code})", "auth")
            if r.status_code == 429:
                raise ConnectorError("the service keeps rate limiting (HTTP 429)", "rate_limited")
            if r.status_code == 400 and query_errors:              # the analyst's own query was refused: return the parser's reason (bounded), nothing else of the response
                try:
                    reason = r.json()["error"]
                    reason = reason.get("root_cause", [reason])[0].get("reason") or reason.get("type")
                except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                    reason = "the query was refused"
                raise ConnectorError(str(reason)[:400], "invalid")
            if r.status_code >= 300:
                raise ConnectorError(f"the service answered HTTP {r.status_code}", "error")
            if not parse_json:
                return r
            try:
                return r.json()
            except ValueError:
                raise ConnectorError("the service did not answer with JSON", "error")
        raise ConnectorError("retries exhausted", "error")              # pragma: no cover

    async def request(self, method: str, path: str, body: Any = None, query_errors: bool = False) -> Any:
        return await self._raw(method, path, body=body, query_errors=query_errors)


class OpenSearchAdapter(BaseAdapter):
    kind = "opensearch"
    languages = ("lucene",)
    capabilities = ("authentication", "connection_test", "capability_discovery", "health", "event_retrieval", "alert_retrieval", "query_execution", "query_validation", "field_check", "pagination",
                    "rate_limit_handling", "incremental_sync", "credential_rotation")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        index = str(config.get("index") or "").strip()
        if not INDEX.match(index):
            raise ConnectorError("index is required: lower case index names or patterns, comma separated (system indices are not allowed)", "invalid")
        tf = str(config.get("time_field") or "@timestamp")
        if not FIELD.match(tf):
            raise ConnectorError("invalid time_field", "invalid")
        return {**out, "index": index, "time_field": tf}

    @property
    def _idx(self) -> str:
        return quote(self.config["index"], safe="*,")

    async def discover(self) -> Dict[str, Any]:
        info = await self.request("GET", "/")
        v = info.get("version") or {}
        return {"product": v.get("distribution") or "elasticsearch", "version": v.get("number"), "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        """Health as seen with read access to the configured index only: the index must be searchable."""
        d = await self.request("POST", f"/{self._idx}/_search", {"size": 0, "track_total_hits": True})
        shards = d.get("_shards") or {}
        total = (d.get("hits") or {}).get("total", {}).get("value")
        if shards.get("failed"):
            return "degraded", f"{shards['failed']} of {shards.get('total')} shards failed"
        if not shards.get("total"):
            return "degraded", "no index matches the configured name"
        return "healthy", f"index searchable, {total} documents"

    async def fields(self, names: List[str]) -> Dict[str, Any]:
        names = [n for n in names[:100] if FIELD.match(n)]
        if not names:
            raise ConnectorError("give field names", "invalid")
        d = await self.request("GET", f"/{self._idx}/_field_caps?{urlencode({'fields': ','.join(names)})}")
        present = d.get("fields") or {}
        return {"available": {n: sorted(present[n]) for n in names if n in present}, "missing": [n for n in names if n not in present]}

    def _query(self, query: Optional[str], since: float, until: float) -> Dict[str, Any]:
        must: List[Any] = [{"range": {self.config["time_field"]: {"gte": int(since * 1000), "lte": int(until * 1000), "format": "epoch_millis"}}}]
        if query:
            if len(query) > 4000:
                raise ConnectorError("the query is longer than 4000 characters", "invalid")
            if re.search(r"(^|[\s(])_exists_\s*:\s*_|_script|\{\{", query):
                raise ConnectorError("this query construct is not allowed", "invalid")
            # query_string is a search expression only: it cannot write, delete or run scripts
            must.append({"query_string": {"query": query, "analyze_wildcard": True, "allow_leading_wildcard": True, "default_operator": "AND", "max_determinized_states": 10000}})
        return {"bool": {"filter": must}}

    async def validate_query(self, query: str) -> Dict[str, Any]:
        d = await self.request("POST", f"/{self._idx}/_validate/query?explain=true", {"query": self._query(query, 0, 4102444800)})
        errors = [str(e.get("error"))[:400] for e in d.get("explanations") or [] if e.get("error")]
        if d.get("valid") and not (d.get("_shards") or {}).get("total"):
            return {"valid": False, "errors": ["no index matches the configured name, so the query could not be checked"]}
        return {"valid": bool(d.get("valid")), "errors": errors or ([str(d["error"])[:400]] if d.get("error") else [])}

    async def count_matches(self, language: str, query: str, since: float, until: float) -> int:
        """How many records of a recorded window the query matches (read-only)."""
        if language not in self.languages:
            raise ConnectorError(f"this connector does not run {language} queries", "invalid")
        res = await self.search(query, since, until, 1)
        if res.get("timed_out"):
            raise ConnectorError("the search timed out; the result is incomplete", "error")
        return int(res["total"] or 0)

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Optional[list] = None) -> Dict[str, Any]:
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        body: Dict[str, Any] = {"query": self._query(query, since, until), "size": min(max(size, 1), 500), "sort": [{self.config["time_field"]: "asc"}, {"_id": "asc"}], "timeout": "20s", "track_total_hits": True}
        if after:
            body["search_after"] = after
        d = await self.request("POST", f"/{self._idx}/_search", body)
        hits = (d.get("hits") or {}).get("hits") or []
        return {"total": (d.get("hits") or {}).get("total", {}).get("value"), "timed_out": bool(d.get("timed_out")), "records": [{**(h.get("_source") or {}), "_index": h.get("_index"), "_id": h.get("_id")} for h in hits],
                "next": hits[-1].get("sort") if len(hits) == body["size"] else None, "last": hits[-1].get("sort") if hits else None}


class ElasticsearchAdapter(OpenSearchAdapter):
    """The OpenSearch read API subset plus ES|QL and EQL, both read-only query languages."""
    kind = "elasticsearch"
    languages = ("lucene", "esql", "eql")

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        """Elasticsearch does not allow sorting on `_id`: pages are read from a point in time and ordered by (time, _shard_doc). The cursor carries the point-in-time id."""
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        cursor = after if isinstance(after, dict) and isinstance(after.get("pit"), str) and isinstance(after.get("sort"), list) else None
        window = self._query(query, since, until)
        pit = cursor["pit"] if cursor else (await self.request("POST", f"/{self._idx}/_pit?keep_alive=2m"))["id"]
        body: Dict[str, Any] = {"query": window, "size": min(max(size, 1), 500), "sort": [{self.config["time_field"]: "asc"}, {"_shard_doc": "asc"}], "pit": {"id": pit, "keep_alive": "2m"}, "timeout": "20s", "track_total_hits": True}
        if cursor:
            body["search_after"] = cursor["sort"]
        d = await self.request("POST", "/_search", body, query_errors=True)
        hits = (d.get("hits") or {}).get("hits") or []
        pit = d.get("pit_id") or pit
        more = len(hits) == body["size"]
        if not more:
            try:
                await self.request("DELETE", "/_pit", {"id": pit})          # releases the server-side snapshot; it expires by itself anyway
            except ConnectorError:
                pass
        position = {"pit": pit, "sort": hits[-1].get("sort")} if hits else None
        return {"total": (d.get("hits") or {}).get("total", {}).get("value"), "timed_out": bool(d.get("timed_out")) or bool((d.get("_shards") or {}).get("failed")),
                "records": [{**(h.get("_source") or {}), "_index": h.get("_index"), "_id": h.get("_id")} for h in hits], "next": position if more else None, "last": position}

    def _esql(self, query: str) -> str:
        """ES|QL names its own data source, so it is held to the configured index, and commands that read other indices are refused."""
        if len(query) > 4000:
            raise ConnectorError("the query is longer than 4000 characters", "invalid")
        text = re.sub(r"\"(?:\\.|[^\"\\])*\"", "\"\"", query)
        if re.search(r"/\*|//", text):
            raise ConnectorError("comments are not allowed in a query", "invalid")
        if re.search(r"(?i)\|\s*(enrich|lookup)\b", text):
            raise ConnectorError("ENRICH and LOOKUP read other indices and are not allowed", "invalid")
        m = re.match(r"(?is)^\s*from\s+([^|]+)", text)
        sources = [x.strip() for x in re.split(r"(?i)\bmetadata\b", m.group(1))[0].split(",")] if m else []
        allowed = set(self.config["index"].split(","))
        if not sources or any(x not in allowed for x in sources):
            raise ConnectorError(f"the query must start with FROM and name only the configured index: {self.config['index']}", "invalid")
        return query

    async def validate_language(self, language: str, query: str) -> Dict[str, Any]:
        if language == "lucene":
            return await self.validate_query(query)
        try:
            await self._run(language, query, 0, 4102444800, probe=True)
        except ConnectorError as exc:
            if exc.kind != "invalid":
                raise
            return {"valid": False, "errors": [str(exc)]}
        return {"valid": True, "errors": []}

    async def _run(self, language: str, query: str, since: float, until: float, probe: bool = False) -> int:
        window = self._query(None, since, until)
        if language == "esql":
            q = self._esql(query) + (" | LIMIT 0" if probe else " | LIMIT 1000")
            d = await self.request("POST", "/_query", {"query": q, "filter": window}, query_errors=True)
            if d.get("is_partial"):
                raise ConnectorError("the search returned partial results", "error")
            return len(d.get("values") or [])
        if language == "eql":
            if len(query) > 4000:
                raise ConnectorError("the query is longer than 4000 characters", "invalid")
            d = await self.request("POST", f"/{self._idx}/_eql/search", {"query": query, "filter": window, "timestamp_field": self.config["time_field"], "size": 1 if probe else 100, "wait_for_completion_timeout": "30s"}, query_errors=True)
            if d.get("timed_out") or d.get("is_partial"):
                raise ConnectorError("the search did not complete", "error")
            hits = d.get("hits") or {}
            return len(hits.get("events") or hits.get("sequences") or [])
        raise ConnectorError(f"unsupported query language {language}", "invalid")

    async def count_matches(self, language: str, query: str, since: float, until: float) -> int:
        if language == "lucene":
            return await super().count_matches(language, query, since, until)
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        return await self._run(language, query, since, until)


class GenericRestAdapter(BaseAdapter):
    """GET <path> returning JSON. `records_path` locates the list; `cursor_param`/`cursor_path` page through it. The path is fixed at configuration time."""
    kind = "generic_rest"
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "pagination", "rate_limit_handling", "incremental_sync", "credential_rotation")
    PARAM = re.compile(r"^[A-Za-z0-9_.-]{1,60}$")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        path = str(config.get("path") or "")
        if not re.match(r"^/[A-Za-z0-9._~/-]{0,500}$", path) or ".." in path or path.startswith("//"):
            raise ConnectorError("path must be an absolute URL path without query string", "invalid")
        out["path"] = path
        for k in ("records_path", "cursor_param", "cursor_path", "since_param"):
            if config.get(k):
                if not cls.PARAM.match(str(config[k])):
                    raise ConnectorError(f"invalid {k}", "invalid")
                out[k] = str(config[k])
        return out

    async def discover(self) -> Dict[str, Any]:
        return {"product": "generic REST", "version": None, "capabilities": list(self.capabilities)}

    async def _page(self, params: Dict[str, str]) -> Tuple[list, Any]:
        d = await self.request("GET", self.config["path"] + (("?" + urlencode(params)) if params else ""))
        node, cursor = d, None
        for part in (self.config.get("records_path") or "").split("."):
            if part:
                node = node.get(part) if isinstance(node, dict) else None
        if not isinstance(node, list):
            raise ConnectorError("the response has no list at records_path", "error")
        if self.config.get("cursor_path") and isinstance(d, dict):
            c: Any = d
            for part in self.config["cursor_path"].split("."):
                c = c.get(part) if isinstance(c, dict) else None
            cursor = c
        return node, cursor

    async def health(self) -> Tuple[str, str]:
        records, _ = await self._page({})
        return "healthy", f"endpoint answered with {len(records)} records"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not support queries", "invalid")
        params: Dict[str, str] = {}
        if self.config.get("since_param"):
            params[self.config["since_param"]] = str(int(since))
        if after is not None and self.config.get("cursor_param"):
            params[self.config["cursor_param"]] = str(after)
        records, cursor = await self._page(params)
        cursor = cursor if self.config.get("cursor_param") and cursor not in (None, "") else None
        return {"total": None, "timed_out": False, "records": records[:1000], "next": cursor, "last": cursor}


class SplunkAdapter(BaseAdapter):
    """Splunk Enterprise/Cloud REST API (https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTsearch): a search job is created at `POST /services/search/jobs` with `exec_mode=blocking`
    (the call itself blocks until the job finishes, so no separate poll loop is needed) and its rows are read from `GET /services/search/jobs/{sid}/results`, both with `output_mode=json`. The SPL
    text sent is built here from the connector's configured index and a fixed, narrow field list (`FIELDS`); it never includes caller-supplied search text."""
    kind = "splunk"
    SECRETS = ("username", "password", "bearer_token")
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "pagination", "credential_rotation")
    FIELDS = ("_time", "host", "source", "sourcetype", "action", "user", "src_ip", "dest_ip", "signature", "severity")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        index = str(config.get("index") or "main").strip()
        if not INDEX.match(index):
            raise ConnectorError("index must be a lower-case Splunk index name or pattern", "invalid")
        out["index"] = index
        return out

    async def discover(self) -> Dict[str, Any]:
        d = await self.request("GET", "/services/server/info?output_mode=json")
        content = ((d.get("entry") or [{}])[0]).get("content") or {}
        return {"product": "Splunk", "version": content.get("version"), "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        await self.request("GET", "/services/server/info?output_mode=json")
        return "healthy", "server/info answered"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not accept a caller-supplied search; it reads the configured index only", "invalid")
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        offset = int(after) if isinstance(after, (int, float, str)) and str(after).isdigit() else 0
        size = min(max(size, 1), 500)
        spl = f"search index={self.config['index']} | fields {' '.join(self.FIELDS)}"
        d = await self._raw("POST", "/services/search/jobs", headers={**self.headers, "Content-Type": "application/x-www-form-urlencoded"},
                             data=urlencode({"search": spl, "earliest_time": _iso(since), "latest_time": _iso(until), "exec_mode": "blocking", "output_mode": "json"}))
        sid = d.get("sid")
        if not sid:
            raise ConnectorError("the search job did not return a job id", "error")
        results = await self.request("GET", f"/services/search/jobs/{quote(sid, safe='')}/results?{urlencode({'output_mode': 'json', 'count': size, 'offset': offset})}")
        rows = results.get("results") or []
        nxt = offset + len(rows) if len(rows) == size else None
        return {"total": None, "timed_out": False, "records": rows, "next": nxt, "last": offset}


class _AzureADAdapter(BaseAdapter):
    """Shared Azure AD v2 client-credentials flow (https://learn.microsoft.com/azure/active-directory/develop/v2-oauth2-client-creds-grant-flow), used by both the Sentinel and Defender adapters:
    a bearer token is fetched once per adapter instance from the tenant's own token endpoint (a different host than `base_url`) and cached in `self.headers` for the rest of this instance's life."""
    SECRETS = ("client_id", "client_secret")
    SCOPE = ""

    def __init__(self, config: Dict[str, Any], secrets: Dict[str, str], sleep: Any = asyncio.sleep):
        self._client_id, self._client_secret = secrets.get("client_id"), secrets.get("client_secret")
        super().__init__(config, secrets, sleep)
        if not (self._client_id and self._client_secret):
            raise ConnectorError("client_id and client_secret are required", "invalid")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        tenant = str(config.get("tenant_id") or "").strip()
        if not GUID.match(tenant):
            raise ConnectorError("tenant_id must be an Azure AD tenant GUID", "invalid")
        out["tenant_id"] = tenant
        return out

    async def _bearer(self) -> None:
        if "Authorization" in self.headers:
            return
        d = await self._raw("POST", f"https://login.microsoftonline.com/{self.config['tenant_id']}/oauth2/v2.0/token",
                             headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
                             data=urlencode({"grant_type": "client_credentials", "client_id": self._client_id, "client_secret": self._client_secret, "scope": self.SCOPE}))
        token = d.get("access_token")
        if not token:
            raise ConnectorError("the token endpoint did not return an access token", "auth")
        self.headers["Authorization"] = f"Bearer {token}"

    async def request(self, method: str, path: str, body: Any = None, query_errors: bool = False) -> Any:
        await self._bearer()
        return await super().request(method, path, body, query_errors)


class MicrosoftDefenderAdapter(_AzureADAdapter):
    """Microsoft Graph Security API (https://learn.microsoft.com/graph/api/resources/alert-v2): read-only `GET /v1.0/security/alerts_v2`. `base_url` is normally `https://graph.microsoft.com`;
    the path, `$filter` and `$top` are all built here from the connector's own time window, never from caller text."""
    kind = "microsoft_defender"
    SCOPE = "https://graph.microsoft.com/.default"
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "pagination", "credential_rotation")

    async def discover(self) -> Dict[str, Any]:
        await self.request("GET", "/v1.0/security/alerts_v2?$top=1")
        return {"product": "Microsoft Defender (Graph Security API)", "version": "v1.0", "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        d = await self.request("GET", "/v1.0/security/alerts_v2?$top=1")
        return "healthy", f"{len(d.get('value') or [])} alert(s) visible with $top=1"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not accept a caller-supplied filter", "invalid")
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        size = min(max(size, 1), 500)
        base = self.config["base_url"]
        if isinstance(after, str) and after.startswith(base + "/"):
            d = await self.request("GET", after[len(base):])
        else:
            filt = f"createdDateTime ge {_iso(since)} and createdDateTime le {_iso(until)}"
            d = await self.request("GET", f"/v1.0/security/alerts_v2?{urlencode({'$filter': filt, '$top': size, '$orderby': 'createdDateTime asc'})}")
        records = d.get("value") or []
        nxt = d.get("@odata.nextLink")
        if nxt and not str(nxt).startswith(base + "/"):
            nxt = None                                            # never follow a cursor pointing somewhere other than the configured host
        return {"total": None, "timed_out": False, "records": records, "next": nxt, "last": None}


class MicrosoftSentinelAdapter(_AzureADAdapter):
    """Azure Monitor Log Analytics query API (https://learn.microsoft.com/azure/azure-monitor/logs/api/overview), the documented way to read Sentinel's `SecurityAlert` table:
    `POST /v1/workspaces/{workspace_id}/query`. The KQL sent is fixed here (table, time filter, order, take); it is never caller-supplied free text -- ad hoc KQL is a separate, syntax-only
    check (see `siorf.purpleops.querylang.kql`), not something this adapter executes."""
    kind = "microsoft_sentinel"
    SCOPE = "https://api.loganalytics.io/.default"
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "credential_rotation")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        ws = str(config.get("workspace_id") or "").strip()
        if not GUID.match(ws):
            raise ConnectorError("workspace_id must be a Log Analytics workspace GUID", "invalid")
        out["workspace_id"] = ws
        return out

    def _kql(self, since: float, until: float, size: int) -> str:
        return (f"SecurityAlert | where TimeGenerated >= datetime({_iso(since)}) and TimeGenerated <= datetime({_iso(until)}) | order by TimeGenerated asc | take {size}")

    async def discover(self) -> Dict[str, Any]:
        d = await self.request("GET", f"/v1/workspaces/{self.config['workspace_id']}/metadata")
        return {"product": "Microsoft Sentinel (Log Analytics)", "version": d.get("applicationVersion") or "v1", "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        await self.request("GET", f"/v1/workspaces/{self.config['workspace_id']}/metadata")
        return "healthy", "workspace metadata answered"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not accept a caller-supplied query", "invalid")
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        size = min(max(size, 1), 500)
        d = await self.request("POST", f"/v1/workspaces/{self.config['workspace_id']}/query", {"query": self._kql(since, until, size)})
        table = (d.get("tables") or [{}])[0]
        cols = [c.get("name") for c in table.get("columns") or []]
        rows = [dict(zip(cols, row)) for row in table.get("rows") or []]
        return {"total": len(rows), "timed_out": False, "records": rows, "next": None, "last": None}


class CrowdStrikeFalconAdapter(BaseAdapter):
    """CrowdStrike Falcon Alerts API (https://assets.falcon.crowdstrike.com API reference, "Alerts"): OAuth2 client-credentials against `POST /oauth2/token`, then alert ids from
    `GET /alerts/queries/alerts/v2` and full alert detail from `POST /alerts/entities/alerts/v2`. The FQL filter sent to `/queries/alerts/v2` is built here from the connector's own time
    window, never from caller text."""
    kind = "crowdstrike_falcon"
    SECRETS = ("client_id", "client_secret")
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "pagination", "credential_rotation")

    def __init__(self, config: Dict[str, Any], secrets: Dict[str, str], sleep: Any = asyncio.sleep):
        self._client_id, self._client_secret = secrets.get("client_id"), secrets.get("client_secret")
        super().__init__(config, secrets, sleep)
        if not (self._client_id and self._client_secret):
            raise ConnectorError("client_id and client_secret are required", "invalid")

    async def _bearer(self) -> None:
        if "Authorization" in self.headers:
            return
        d = await self._raw("POST", "/oauth2/token", headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
                             data=urlencode({"client_id": self._client_id, "client_secret": self._client_secret}))
        token = d.get("access_token")
        if not token:
            raise ConnectorError("the token endpoint did not return an access token", "auth")
        self.headers["Authorization"] = f"Bearer {token}"

    async def request(self, method: str, path: str, body: Any = None, query_errors: bool = False) -> Any:
        await self._bearer()
        return await super().request(method, path, body, query_errors)

    async def discover(self) -> Dict[str, Any]:
        await self.request("GET", "/alerts/queries/alerts/v2?limit=1")
        return {"product": "CrowdStrike Falcon", "version": "alerts/v2", "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        d = await self.request("GET", "/alerts/queries/alerts/v2?limit=1")
        return "healthy", f"{len(d.get('resources') or [])} alert id(s) visible"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not accept a caller-supplied filter", "invalid")
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        size = min(max(size, 1), 500)
        offset = int(after) if isinstance(after, (int, float, str)) and str(after).lstrip("-").isdigit() else 0
        fql = f"created_timestamp:>'{_iso(since)}'+created_timestamp:<'{_iso(until)}'"
        ids = await self.request("GET", f"/alerts/queries/alerts/v2?{urlencode({'filter': fql, 'limit': size, 'offset': offset, 'sort': 'created_timestamp.asc'})}")
        resources = ids.get("resources") or []
        if not resources:
            return {"total": 0, "timed_out": False, "records": [], "next": None, "last": offset}
        details = await self.request("POST", "/alerts/entities/alerts/v2", {"ids": resources})
        records = details.get("resources") or []
        nxt = offset + len(resources) if len(resources) == size else None
        return {"total": ((ids.get("meta") or {}).get("pagination") or {}).get("total"), "timed_out": False, "records": records, "next": nxt, "last": offset}


class PaloAltoAdapter(BaseAdapter):
    """PAN-OS XML API, log retrieval (https://docs.paloaltonetworks.com/pan-os/.../pan-os-xml-api, "Log API"): log reads are asynchronous jobs -- `GET /api/?type=log&log-type=...` starts the
    job and returns a job id (XML); `GET /api/?type=log&action=get&job-id=...` is polled, bounded, until it finishes, and its `<entry>` elements are the log records. Auth is PAN-OS's
    `X-PAN-KEY` header carrying an API key the admin generates once, out of band, with PAN-OS's own `type=keygen` call -- not the Authorization header BaseAdapter builds by default."""
    kind = "palo_alto"
    SECRETS = ("api_key",)
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "pagination")
    LOG_TYPES = ("threat", "traffic", "system", "config", "hipmatch", "userid", "decryption", "wildfire")
    MAX_POLLS = 10

    def __init__(self, config: Dict[str, Any], secrets: Dict[str, str], sleep: Any = asyncio.sleep):
        super().__init__(config, secrets, sleep)
        if not secrets.get("api_key"):
            raise ConnectorError("api_key is required", "invalid")
        self.headers = {"Accept": "application/xml", "X-PAN-KEY": secrets["api_key"]}

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        lt = str(config.get("log_type") or "traffic").strip().lower()
        if lt not in cls.LOG_TYPES:
            raise ConnectorError(f"log_type must be one of {list(cls.LOG_TYPES)}", "invalid")
        out["log_type"] = lt
        return out

    async def _xml(self, path: str) -> ET.Element:
        r = await self._raw("GET", path, parse_json=False)
        try:
            return ET.fromstring(r.body)                           # the device's own answer; stdlib expat does not resolve external entities by default
        except ET.ParseError:
            raise ConnectorError("the device did not answer with well-formed XML", "error")

    async def discover(self) -> Dict[str, Any]:
        root = await self._xml("/api/?" + urlencode({"type": "op", "cmd": "<show><system><info></info></system></show>"}))
        if root.get("status") != "success":
            raise ConnectorError("the device refused the request", "error")
        return {"product": "PAN-OS", "version": root.findtext(".//sw-version"), "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        info = await self.discover()
        return "healthy", f"PAN-OS {info.get('version')}"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not accept a caller-supplied query", "invalid")
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        size = min(max(size, 1), 500)
        since_s = datetime.fromtimestamp(since, timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
        until_s = datetime.fromtimestamp(until, timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
        skip = int(after) if isinstance(after, (int, float, str)) and str(after).isdigit() else 0
        path = "/api/?" + urlencode({"type": "log", "log-type": self.config["log_type"], "query": f"(receive_time geq '{since_s}') and (receive_time leq '{until_s}')", "nlogs": size, "skip": skip})
        root = await self._xml(path)
        if root.get("status") != "success":
            raise ConnectorError("the log query was refused", "error")
        job_id = root.findtext(".//job")
        if not job_id:
            raise ConnectorError("the device did not return a job id", "error")
        records: List[Dict[str, Any]] = []
        for attempt in range(self.MAX_POLLS):
            poll = await self._xml("/api/?" + urlencode({"type": "log", "action": "get", "job-id": job_id}))
            if poll.findtext(".//status") == "FIN":
                for entry in poll.findall(".//log/logs/entry"):
                    rec = dict(entry.attrib)
                    for child in entry:
                        if child.tag not in rec and child.text:
                            rec[child.tag] = child.text
                    records.append(rec)
                break
            await self.sleep(min(1.0 * (attempt + 1), 5.0))
        else:
            raise ConnectorError("the log job did not finish in time", "unreachable")
        nxt = skip + len(records) if len(records) == size else None
        return {"total": None, "timed_out": False, "records": records, "next": nxt, "last": skip}


class FortinetAdapter(BaseAdapter):
    """FortiOS REST API, log monitor (FortiGate/FortiAnalyzer "Monitor API", log access): read-only `GET /api/v2/monitor/log/{log-type}/select` with a bearer API token (an admin REST API
    token created once in the FortiOS GUI/CLI). The time filter is built here from the connector's own window, never from caller text."""
    kind = "fortinet"
    SECRETS = ("bearer_token",)
    capabilities = ("authentication", "connection_test", "health", "event_retrieval", "pagination")
    LOG_TYPES = ("traffic", "event", "virus", "webfilter", "ips", "app-ctrl", "anomaly", "voip", "dlp", "waf")

    @classmethod
    def validate_config(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        out = super().validate_config(config)
        lt = str(config.get("log_type") or "traffic").strip().lower()
        if lt not in cls.LOG_TYPES:
            raise ConnectorError(f"log_type must be one of {list(cls.LOG_TYPES)}", "invalid")
        out["log_type"] = lt
        return out

    async def discover(self) -> Dict[str, Any]:
        d = await self.request("GET", "/api/v2/monitor/system/status")
        return {"product": "FortiOS", "version": d.get("version"), "capabilities": list(self.capabilities)}

    async def health(self) -> Tuple[str, str]:
        d = await self.request("GET", "/api/v2/monitor/system/status")
        if d.get("status") != "success":
            return "degraded", "system/status did not report success"
        return "healthy", f"FortiOS {d.get('version')}"

    async def search(self, query: Optional[str], since: float, until: float, size: int = 100, after: Any = None) -> Dict[str, Any]:
        if query:
            raise ConnectorError("this connector does not accept a caller-supplied filter", "invalid")
        if not (since < until) or until - since > 31 * 86400:
            raise ConnectorError("a time range of at most 31 days is required", "invalid")
        size = min(max(size, 1), 500)
        start = int(after) if isinstance(after, (int, float, str)) and str(after).isdigit() else 0
        d = await self.request("GET", f"/api/v2/monitor/log/{self.config['log_type']}/select?{urlencode({'filter': f'time=={int(since)}-{int(until)}', 'rows': size, 'start': start})}")
        if d.get("status") != "success":
            raise ConnectorError("the device refused the log query", "error")
        rows = d.get("results") or []
        nxt = start + len(rows) if len(rows) == size else None
        return {"total": None, "timed_out": False, "records": rows, "next": nxt, "last": start}


ADAPTERS = {a.kind: a for a in (OpenSearchAdapter, ElasticsearchAdapter, GenericRestAdapter, SplunkAdapter, MicrosoftSentinelAdapter, MicrosoftDefenderAdapter, CrowdStrikeFalconAdapter,
                                 PaloAltoAdapter, FortinetAdapter)}
