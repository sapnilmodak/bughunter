"""Feed-based vulnerability intelligence sync.

This module downloads optional public/private feeds, normalizes them into a
local CVE/alias keyed store, and lets the scanner enrich findings without
calling external APIs during analysis.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import aiohttp

from siorf.utils.logger import Logger
from siorf.utils.safe_http import SafeHTTPClient


DEFAULT_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_OSV_ALL_ZIP_URL = "https://osv-vulnerabilities.storage.googleapis.com/all.zip"


class FeedIntelStore:
    """Read-only lookup helper for normalized local feed intelligence."""

    def __init__(self, normalized_path: Optional[str] = None):
        self.normalized_path = Path(
            normalized_path
            or os.getenv("SIORF_FEED_INTEL_NORMALIZED_PATH", "storage/intel_feeds/normalized/vulnerability_intel.json")
        )
        self._cache: Optional[Dict[str, Dict[str, Any]]] = None
        self._mtime: Optional[float] = None
        self._aliases: Optional[tuple] = None          # (records snapshot, alias -> records)

    def _by_alias(self, records: Dict[str, Dict[str, Any]], alias: str) -> List[Dict[str, Any]]:
        """Records are keyed by CVE id when one exists, so a GHSA/OSV id is only reachable through `aliases`."""
        if self._aliases is None or self._aliases[0] is not records:
            index: Dict[str, List[Dict[str, Any]]] = {}
            for key, record in records.items():
                if not isinstance(record, dict) or key != record.get("id"):
                    continue
                for name in record.get("aliases") or []:
                    index.setdefault(str(name).upper(), []).append(record)
            self._aliases = (records, index)
        return self._aliases[1].get(alias, [])

    def _load(self) -> Dict[str, Dict[str, Any]]:
        try:
            mtime = self.normalized_path.stat().st_mtime
        except FileNotFoundError:
            return {}
        if self._cache is not None and self._mtime == mtime:
            return self._cache
        try:
            data = json.loads(self.normalized_path.read_text(encoding="utf-8"))
            records = data.get("records", {}) if isinstance(data, dict) else {}
            self._cache = records if isinstance(records, dict) else {}
            self._mtime = mtime
            return self._cache
        except Exception:
            return {}

    def lookup_many(self, ids: Iterable[str]) -> List[Dict[str, Any]]:
        records = self._load()
        found: List[Dict[str, Any]] = []
        seen: set[str] = set()
        for item in ids:
            key = str(item).upper()
            if key in seen:
                continue
            seen.add(key)
            record = records.get(key)
            for match in ([record] if record else self._by_alias(records, key)):
                if match not in found:
                    found.append(match)
        return found

    def public_advisories(
        self, limit: int, offset: int, kev_only: bool = False,
    ) -> Dict[str, Any]:
        """Read a page of public CVE summaries from a single feed snapshot."""
        records = self._load()
        public_sources = {"cisa_kev", "nvd_recent", "osv_all"}
        advisories = []
        for key, record in records.items():
            if not isinstance(record, dict) or key != record.get("id"):
                continue
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", key):
                continue
            sources = record.get("sources")
            if not isinstance(sources, list) or not sources or any(
                not isinstance(source, str) or source not in public_sources for source in sources
            ):
                continue
            kev = record.get("kev") is True
            if kev_only and not kev:
                continue
            summary = {"id": key, "sources": sources, "kev": kev}
            for field in ("title", "vendor_project", "product", "severity", "last_modified", "modified", "published", "kev_added"):
                value = record.get(field)
                if isinstance(value, str):
                    summary[field] = value[:500]
            advisories.append(summary)
        advisories.sort(
            key=lambda row: (
                max(row.get(field, "")[:10] for field in ("last_modified", "modified", "published", "kev_added")),
                row["id"],
            ),
            reverse=True,
        )
        return {
            "items": advisories[offset:offset + limit],
            "total": len(advisories),
            "snapshot_at": self._mtime,
        }


class FeedIntelManager:
    """Sync CISA/NVD/OSV/custom feeds into a local normalized intel file."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.root_dir = Path(self.config.get("root_dir") or os.getenv("SIORF_FEED_INTEL_ROOT", "storage/intel_feeds"))
        self.raw_dir = Path(self.config.get("raw_dir") or str(self.root_dir / "raw"))
        self.normalized_path = Path(
            self.config.get("normalized_path")
            or os.getenv("SIORF_FEED_INTEL_NORMALIZED_PATH", str(self.root_dir / "normalized" / "vulnerability_intel.json"))
        )
        self.manifest_path = Path(
            self.config.get("manifest_path")
            or os.getenv("SIORF_FEED_INTEL_MANIFEST", str(self.root_dir / "manifest.json"))
        )
        self.timeout_seconds = float(self.config.get("timeout_seconds", os.getenv("SIORF_FEED_INTEL_TIMEOUT_SECONDS", "120")))
        self.max_records = int(self.config.get("max_records", os.getenv("SIORF_FEED_INTEL_MAX_RECORDS", "50000")))

    def enabled(self) -> bool:
        value = self.config.get("sync_enabled", os.getenv("SIORF_FEED_INTEL_SYNC_ENABLED", "false"))
        return value.lower() == "true" if isinstance(value, str) else bool(value)

    def auto_sync_enabled(self) -> bool:
        value = self.config.get("auto_sync", os.getenv("SIORF_FEED_INTEL_AUTO_SYNC", "false"))
        return value.lower() == "true" if isinstance(value, str) else bool(value)

    async def sync(self) -> Dict[str, Any]:
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.normalized_path.parent.mkdir(parents=True, exist_ok=True)
        started = time.time()
        result: Dict[str, Any] = {
            "enabled": self.enabled(),
            "started_at": started,
            "sources": [],
            "records": 0,
            "normalized_path": str(self.normalized_path),
        }
        if not self.enabled():
            result["reason"] = "feed intel sync disabled"
            self._write_manifest(result)
            return result

        records: Dict[str, Dict[str, Any]] = {}
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            if self._source_enabled("cisa_kev", True):
                source_result = await self._sync_cisa_kev(records)
                result["sources"].append(source_result)
            if self._source_enabled("nvd_recent", False):
                source_result = await self._sync_nvd_recent(session, records)
                result["sources"].append(source_result)
            if self._source_enabled("osv_all", False):
                source_result = await self._sync_osv_all(session, records)
                result["sources"].append(source_result)
            for url in self.configured_custom_urls():
                source_result = await self._sync_custom_json(records, url)
                result["sources"].append(source_result)

        normalized = {
            "generated_at": time.time(),
            "record_count": len(records),
            "records": dict(sorted(records.items())),
        }
        if result["sources"] and not any("error" in source for source in result["sources"]):
            self._write_snapshot(self.normalized_path, normalized)
            result["records"] = len(records)
        else:
            result["reason"] = "No complete source synchronization. Previous snapshot retained."
        result["finished_at"] = time.time()
        self._write_manifest(result)
        return result

    def _source_enabled(self, name: str, default: bool) -> bool:
        source_config = self.config.get("sources", {}).get(name, {}) if isinstance(self.config.get("sources"), dict) else {}
        env_name = f"SIORF_FEED_{name.upper()}_ENABLED"
        value = source_config.get("enabled", os.getenv(env_name, str(default).lower()))
        return value.lower() == "true" if isinstance(value, str) else bool(value)

    def configured_custom_urls(self) -> List[str]:
        urls = self.config.get("custom_json_urls", os.getenv("SIORF_FEED_CUSTOM_JSON_URLS", ""))
        if isinstance(urls, str):
            return [item.strip() for item in urls.split(",") if item.strip()]
        if isinstance(urls, list):
            return [str(item).strip() for item in urls if str(item).strip()]
        return []

    async def _fetch_json(self, url: str, raw_name: str) -> Any:
        response = await SafeHTTPClient({
            "timeout": self.timeout_seconds,
            "max_response": 16 * 1024 * 1024,
        }).request("GET", url)
        if not 200 <= response.status_code < 300:
            raise ValueError(f"Feed returned HTTP {response.status_code}")
        data = response.json()
        (self.raw_dir / raw_name).write_bytes(response.body)
        return data

    async def _fetch_bytes(self, session: aiohttp.ClientSession, url: str, raw_name: str) -> bytes:
        async with session.get(url) as response:
            response.raise_for_status()
            data = await response.read()
        (self.raw_dir / raw_name).write_bytes(data)
        return data

    async def _sync_cisa_kev(self, records: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        url = self.config.get("cisa_kev_url") or os.getenv("SIORF_FEED_CISA_KEV_URL", DEFAULT_CISA_KEV_URL)
        status = {"source": "cisa_kev", "url": url, "records": 0}
        try:
            data = await self._fetch_json(url, "cisa_kev.json")
            items = data.get("vulnerabilities") if isinstance(data, dict) else None
            if not isinstance(items, list) or not items:
                raise ValueError("KEV catalog contains no vulnerability records")
            for item in items:
                cve = str(item.get("cveID") or item.get("cve") or "").upper()
                if not cve:
                    continue
                self._merge(records, cve, {
                    "id": cve,
                    "aliases": [cve],
                    "sources": ["cisa_kev"],
                    "kev": True,
                    "title": item.get("vulnerabilityName"),
                    "vendor_project": item.get("vendorProject"),
                    "product": item.get("product"),
                    "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse"),
                    "required_action": item.get("requiredAction"),
                    "due_date": item.get("dueDate"),
                    "kev_added": item.get("dateAdded"),
                    "notes": item.get("notes"),
                })
                status["records"] += 1
            return status
        except Exception as exc:  # noqa: BLE001
            status["error"] = str(exc)
            return status

    async def _sync_nvd_recent(self, session: aiohttp.ClientSession, records: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        base_url = self.config.get("nvd_url") or os.getenv("SIORF_FEED_NVD_URL", DEFAULT_NVD_URL)
        api_key = self.config.get("nvd_api_key") or os.getenv("NVD_API_KEY")
        max_results = int(self.config.get("nvd_results_per_page", os.getenv("SIORF_FEED_NVD_RESULTS", "2000")))
        url = f"{base_url}?resultsPerPage={max_results}"
        status = {"source": "nvd_recent", "url": base_url, "records": 0}
        try:
            headers = {"apiKey": api_key} if api_key else {}
            async with session.get(url, headers=headers) as response:
                response.raise_for_status()
                text = await response.text()
            (self.raw_dir / "nvd_recent.json").write_text(text, encoding="utf-8")
            data = json.loads(text)
            for wrapper in data.get("vulnerabilities", []) if isinstance(data, dict) else []:
                cve_obj = wrapper.get("cve", {}) if isinstance(wrapper, dict) else {}
                cve_id = str(cve_obj.get("id") or "").upper()
                if not cve_id:
                    continue
                severity, cvss_score, cvss_vector = self._extract_nvd_cvss(cve_obj)
                aliases = [cve_id]
                self._merge(records, cve_id, {
                    "id": cve_id,
                    "aliases": aliases,
                    "sources": ["nvd_recent"],
                    "published": cve_obj.get("published"),
                    "last_modified": cve_obj.get("lastModified"),
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "cvss_vector": cvss_vector,
                    "cwes": self._extract_nvd_cwes(cve_obj),
                    "references": self._extract_nvd_references(cve_obj),
                    "description": self._first_english_description(cve_obj.get("descriptions", [])),
                    "cpe_matches": self._extract_nvd_cpe_matches(cve_obj),
                })
                status["records"] += 1
                if status["records"] >= self.max_records:
                    break
            return status
        except Exception as exc:  # noqa: BLE001
            status["error"] = str(exc)
            return status

    async def _sync_osv_all(self, session: aiohttp.ClientSession, records: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        url = self.config.get("osv_all_zip_url") or os.getenv("SIORF_FEED_OSV_ALL_ZIP_URL", DEFAULT_OSV_ALL_ZIP_URL)
        status = {"source": "osv_all", "url": url, "records": 0}
        try:
            data = await self._fetch_bytes(session, url, "osv_all.zip")
            zip_path = self.raw_dir / "osv_all.zip"
            await asyncio.to_thread(self._process_osv_zip, zip_path, records, status)
            return status
        except Exception as exc:  # noqa: BLE001
            status["error"] = str(exc)
            return status

    def _process_osv_zip(self, zip_path: Path, records: Dict[str, Dict[str, Any]], status: Dict[str, Any]) -> None:
        with zipfile.ZipFile(zip_path) as archive:
            for name in archive.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    item = json.loads(archive.read(name).decode("utf-8", errors="ignore"))
                except Exception:
                    continue
                vuln_id = str(item.get("id") or "").upper()
                aliases = [str(alias).upper() for alias in item.get("aliases", []) or [] if alias]
                keys = [vuln_id] + aliases
                key = next((entry for entry in keys if entry.startswith("CVE-")), vuln_id)
                if not key:
                    continue
                severity, score, vector = self._extract_osv_cvss(item)
                affected_ranges, affected_versions = self._extract_osv_affected(item)
                self._merge(records, key, {
                    "id": key,
                    "aliases": sorted(set(keys)),
                    "sources": ["osv_all"],
                    "severity": severity,
                    "cvss_score": score,
                    "cvss_vector": vector,
                    "published": item.get("published"),
                    "modified": item.get("modified"),
                    "summary": item.get("summary"),
                    "details": item.get("details"),
                    "references": [ref.get("url") for ref in item.get("references", []) if isinstance(ref, dict) and ref.get("url")],
                    "affected_ranges": affected_ranges,
                    "affected_versions": affected_versions,
                    "packages": self._extract_osv_packages(item),
                })
                status["records"] += 1
                if status["records"] >= self.max_records:
                    break

    async def _sync_custom_json(self, records: Dict[str, Dict[str, Any]], url: str) -> Dict[str, Any]:
        raw_name = f"custom_{abs(hash(url))}.json"
        status = {"source": "custom_json", "url": url, "records": 0}
        try:
            data = await self._fetch_json(url, raw_name)
            items = data.get("vulnerabilities") or data.get("records") or data if isinstance(data, dict) else data
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict):
                    continue
                vuln_id = str(item.get("cve") or item.get("cveID") or item.get("id") or "").upper()
                if not vuln_id:
                    continue
                aliases = [vuln_id] + [str(alias).upper() for alias in item.get("aliases", []) or [] if alias]
                self._merge(records, vuln_id, {**item, "id": vuln_id, "aliases": aliases, "sources": ["custom_json"]})
                status["records"] += 1
            return status
        except Exception as exc:  # noqa: BLE001
            status["error"] = str(exc)
            return status

    def _merge(self, records: Dict[str, Dict[str, Any]], key: str, incoming: Dict[str, Any]) -> None:
        canonical = str(key).upper()
        existing = records.get(canonical, {"id": canonical, "aliases": [canonical], "sources": []})
        sources = sorted(set(existing.get("sources", []) + incoming.get("sources", [])))
        aliases = sorted(set([str(item).upper() for item in existing.get("aliases", []) + incoming.get("aliases", []) if item]))
        merged = {**existing, **{k: v for k, v in incoming.items() if v not in (None, "", [])}}
        merged["id"] = canonical
        merged["aliases"] = aliases or [canonical]
        merged["sources"] = sources
        if incoming.get("kev"):
            merged["kev"] = True
        records[canonical] = merged
        for alias in aliases:
            if alias.startswith("CVE-"):
                records.setdefault(alias, merged)

    @staticmethod
    def _first_english_description(descriptions: List[Dict[str, Any]]) -> Optional[str]:
        for item in descriptions:
            if item.get("lang") == "en" and item.get("value"):
                return item.get("value")
        return None

    @staticmethod
    def _extract_nvd_cpe_matches(cve_obj: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract versionStart/EndIncluding/Excluding bounds from NVD's
        configurations[].nodes[].cpeMatch[] - previously dropped entirely,
        needed by siorf/intel/version_matcher.py for exact product/version
        matching against CVE affected ranges."""
        matches: List[Dict[str, Any]] = []
        for config in cve_obj.get("configurations", []) or []:
            for node in config.get("nodes", []) or []:
                for cpe_match in node.get("cpeMatch", []) or []:
                    if not isinstance(cpe_match, dict):
                        continue
                    matches.append({
                        "criteria": cpe_match.get("criteria"),
                        "version_start_including": cpe_match.get("versionStartIncluding"),
                        "version_start_excluding": cpe_match.get("versionStartExcluding"),
                        "version_end_excluding": cpe_match.get("versionEndExcluding"),
                        "version_end_including": cpe_match.get("versionEndIncluding"),
                        "vulnerable": cpe_match.get("vulnerable", True),
                    })
        return matches

    @staticmethod
    def _extract_osv_packages(item: Dict[str, Any]) -> List[Dict[str, str]]:
        """Extract affected[].package.{ecosystem,name} - previously dropped
        entirely, needed by siorf/intel/cve_template_generator.py to build a
        vendor/product index for CPE-less OSV records (most OSV entries have
        no cpe_matches, only a package ecosystem+name)."""
        packages: List[Dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for affected in item.get("affected", []) or []:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package")
            if not isinstance(package, dict):
                continue
            ecosystem = str(package.get("ecosystem") or "").strip()
            name = str(package.get("name") or "").strip()
            if not name:
                continue
            key = (ecosystem.lower(), name.lower())
            if key in seen:
                continue
            seen.add(key)
            packages.append({"ecosystem": ecosystem, "name": name})
        return packages

    @staticmethod
    def _extract_osv_affected(item: Dict[str, Any]) -> tuple[List[Dict[str, Any]], List[str]]:
        """Extract affected[].ranges[].events and affected[].versions from an
        OSV record - previously dropped entirely, needed by
        siorf/intel/version_matcher.py for exact product/version matching."""
        ranges: List[Dict[str, Any]] = []
        exact_versions: List[str] = []
        for affected in item.get("affected", []) or []:
            if not isinstance(affected, dict):
                continue
            for vrange in affected.get("ranges", []) or []:
                if not isinstance(vrange, dict):
                    continue
                events = [event for event in vrange.get("events", []) or [] if isinstance(event, dict)]
                if events:
                    ranges.append({"type": vrange.get("type"), "events": events})
            for version in affected.get("versions", []) or []:
                if version:
                    exact_versions.append(str(version))
        return ranges, sorted(set(exact_versions))

    @staticmethod
    def _extract_nvd_cwes(cve_obj: Dict[str, Any]) -> List[str]:
        cwes: List[str] = []
        for weakness in cve_obj.get("weaknesses", []) or []:
            for desc in weakness.get("description", []) or []:
                value = desc.get("value")
                if value:
                    cwes.append(str(value))
        return sorted(set(cwes))

    @staticmethod
    def _extract_nvd_references(cve_obj: Dict[str, Any]) -> List[str]:
        references = cve_obj.get("references", []) or []
        if isinstance(references, dict):
            references = references.get("referenceData", []) or []
        urls = [
            ref.get("url")
            for ref in references
            if isinstance(ref, dict) and ref.get("url")
        ]
        return sorted(set(str(url) for url in urls))

    @staticmethod
    def _extract_nvd_cvss(cve_obj: Dict[str, Any]) -> tuple[Optional[str], Optional[float], Optional[str]]:
        metrics = cve_obj.get("metrics", {}) or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            items = metrics.get(key) or []
            if not items:
                continue
            item = items[0]
            data = item.get("cvssData", {}) or {}
            return item.get("baseSeverity") or data.get("baseSeverity"), data.get("baseScore"), data.get("vectorString")
        return None, None, None

    @staticmethod
    def _extract_osv_cvss(item: Dict[str, Any]) -> tuple[Optional[str], Optional[float], Optional[str]]:
        for severity in item.get("severity", []) or []:
            if isinstance(severity, dict) and severity.get("score"):
                vector = severity.get("score")
                score = None
                return severity.get("type"), score, vector
        return None, None, None

    def _write_manifest(self, data: Dict[str, Any]) -> None:
        try:
            self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
            self._write_snapshot(self.manifest_path, data)
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Failed to write feed intel manifest: {exc}")

    @staticmethod
    def _write_snapshot(path: Path, data: Dict[str, Any]) -> None:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False,
        ) as output:
            temp_path = Path(output.name)
        try:
            with temp_path.open("w", encoding="utf-8") as output:
                json.dump(data, output, indent=2, default=str)
            temp_path.replace(path)
        finally:
            temp_path.unlink(missing_ok=True)
