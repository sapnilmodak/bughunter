"""
OSV.dev API Client - queries the real OSV.dev vulnerability database
(https://osv.dev, https://google.github.io/osv.dev/api/). No local CVE
mirror, no cache of fabricated results - every finding is a live API
response for the exact (ecosystem, name, version) triple submitted.

Uses the OSV /v1/querybatch endpoint to resolve which of the submitted
packages have any known vulnerability IDs, then /v1/vulns/{id} to fetch
full details (severity, CVSS, fixed versions, references) only for the
IDs that batch query actually returned - keeps request volume bounded to
what's needed rather than pulling full detail for every dependency.
"""

import asyncio
import json
from typing import Any, Dict, List, Optional

from siorf.sca.models import ParsedDependency
from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_BATCH_SIZE = 1000  # OSV querybatch documented max is 1000 queries per request
_MAX_PAGES = 50  # safety bound on next_page_token follow-ups


class OSVClient:
    """Thin async wrapper around the OSV.dev REST API."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.base_url = str(self.config.get("base_url", "https://api.osv.dev")).rstrip("/")
        self.max_concurrency = int(self.config.get("detail_fetch_concurrency", 10))
        self._http = HTTPClient(config={
            "timeout": float(self.config.get("timeout_seconds", 30.0)),
            "max_retries": int(self.config.get("max_retries", 3)),
            "user_agent": "SIORF-SCA/1.0",
        })

    async def close(self) -> None:
        await self._http.close()

    async def query_batch(
        self, dependencies: List[ParsedDependency]
    ) -> "tuple[Dict[int, List[str]], int]":
        """
        Query OSV.dev's batch endpoint for every dependency that has a
        resolvable exact version. Returns (matches, failed_count):
        - matches: {dependency_index: [osv_ids]} for dependencies with at
          least one match.
        - failed_count: number of dependencies whose chunk failed to query
          (non-200 response) and were therefore never actually checked -
          the caller must surface this rather than silently presenting an
          incomplete scan as fully covered.

        Dependencies with version=None are skipped - OSV's batch API requires
        either a version or a commit hash to evaluate range-affected checks
        meaningfully, and querying by name alone would misattribute results.
        """
        indexed = [(i, d) for i, d in enumerate(dependencies) if d.version]
        if not indexed:
            return {}, 0

        results: Dict[int, List[str]] = {}
        failed: set = set()
        for chunk_start in range(0, len(indexed), _BATCH_SIZE):
            pending = [
                (
                    orig_index,
                    {"version": dep.version, "package": {"name": dep.name, "ecosystem": dep.ecosystem}},
                )
                for orig_index, dep in indexed[chunk_start:chunk_start + _BATCH_SIZE]
            ]
            for _page in range(_MAX_PAGES):
                page_results = await self._post_batch([query for _, query in pending])
                if page_results is None:
                    failed.update(index for index, _ in pending)
                    pending = []
                    break
                failed.update(index for index, _ in pending[len(page_results):])
                more = []
                for (orig_index, query), result in zip(pending, page_results):
                    ids = [v["id"] for v in (result.get("vulns") or []) if v.get("id")]
                    if ids:
                        results.setdefault(orig_index, []).extend(ids)
                    token = result.get("next_page_token")
                    if token:
                        more.append((orig_index, {**query, "page_token": token}))
                pending = more
                if not pending:
                    break
            # Anything still paginating was only partly checked.
            failed.update(index for index, _ in pending)
        return results, len(failed)

    async def _post_batch(self, queries: List[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
        """One querybatch request; None when it failed."""
        try:
            response = await self._http.post(
                f"{self.base_url}/v1/querybatch",
                json={"queries": queries},
            )
            if response.status_code != 200:
                logger.error(
                    "OSV querybatch failed (status=%s): %s",
                    response.status_code, response.body[:500],
                )
                return None
            return list(json.loads(response.body).get("results", []))
        except Exception as exc:  # noqa: BLE001
            logger.error("OSV querybatch failed: %s", exc)
            return None

    async def get_vuln_details(self, vuln_id: str) -> Optional[Dict[str, Any]]:
        """Fetch full vulnerability detail (severity, CVSS, fixed ranges, references)."""
        response = await self._http.get(f"{self.base_url}/v1/vulns/{vuln_id}")
        if response.status_code != 200:
            logger.warning(
                "OSV vuln detail fetch failed for %s (status=%s)", vuln_id, response.status_code,
            )
            return None
        return json.loads(response.body)

    async def get_vuln_details_bulk(self, vuln_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """Fetch details for many vuln IDs concurrently, bounded by max_concurrency."""
        unique_ids = sorted(set(vuln_ids))
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _fetch(vid: str) -> tuple:
            async with semaphore:
                try:
                    detail = await self.get_vuln_details(vid)
                except Exception as exc:  # noqa: BLE001 - one bad record keeps the rest
                    logger.warning("OSV vuln detail fetch failed for %s: %s", vid, exc)
                    detail = None
                return vid, detail

        pairs = await asyncio.gather(*[_fetch(v) for v in unique_ids], return_exceptions=False)
        return {vid: detail for vid, detail in pairs if detail}
