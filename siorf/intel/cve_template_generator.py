"""CVE/NVD/OSV-derived template library generator.

Two-tier output, both written via siorf.storage.cve_template_repository:

  Tier 1 (metadata) - every ingested CVE record with a derivable vendor/
  product identity (NVD CPE match or OSV package) becomes a searchable
  cve_templates row + cve_template_cpe_index rows. This is intel, not an
  active test - it's what the search/browse UI and the guided-testing
  product/version prefilter run against.

  Tier 2 (active) - a small subset: CVEs that are also cross-referenced in
  the already-synced ExploitDB mapping (exploitdb_cve_map) get a real,
  non-destructive YAML rulepack test rendered (http: + matchers: blocks -
  the same execution path siorf/yaml_interpreter/test_runner.py already
  runs for hand-written templates), stored in yaml_content, and written to
  disk under active_templates_dir so the existing TestLoader picks it up
  for free once that directory is added to tests_dirs.

Ingestion itself is NOT reimplemented here - FeedIntelManager already
downloads/normalizes CISA KEV, NVD, and OSV's full "all.zip" dump (the real
source of "lakhs of records" volume - not NVD's paginated API) into a flat
JSON file. This module reads that output and turns it into structured,
queryable rows.
"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from siorf.intel.feed_manager import FeedIntelManager
from siorf.storage.cve_template_repository import CveTemplateRepository
from siorf.storage.exploitdb_repository import ExploitDBRepository
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_PROGRESS_FLUSH_EVERY = 500


def _parse_cpe23(criteria: Optional[str]) -> Optional[Tuple[Optional[str], str]]:
    """Extract (vendor, product) from an NVD CPE 2.3 URI, e.g.
    'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*' -> ('apache', 'http_server').
    Best-effort: does not fully un-escape CPE quoting, matching this repo's
    existing "documented lossy fallback" approach (see version_matcher.py)."""
    if not criteria or not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
        return None
    parts = criteria.split(":")
    if len(parts) < 5:
        return None
    vendor = parts[3].replace("\\", "").strip()
    product = parts[4].replace("\\", "").strip()
    if not product or product in ("*", "-"):
        return None
    if vendor in ("*", "-", ""):
        vendor = None
    return vendor, product


def _parse_timestamp(value: Any) -> Optional[float]:
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


class CveTemplateGenerator:
    """Reads FeedIntelManager's normalized CVE/OSV/KEV output and populates
    the cve_templates/cve_template_cpe_index tables (Tier 1), plus a small
    ExploitDB-cross-referenced Tier 2 subset of executable YAML templates."""

    def __init__(self, db: Any, feed_manager: Optional[FeedIntelManager] = None, config: Optional[Dict[str, Any]] = None):
        self.db = db
        self.config = config or {}
        self.repo = CveTemplateRepository(db)
        self.exploitdb_repo = ExploitDBRepository(db)
        self.feed_manager = feed_manager or FeedIntelManager(self.config.get("feed_intel"))
        self.active_templates_dir = Path(
            self.config.get("active_templates_dir")
            or os.getenv("SIORF_CVE_TEMPLATES_ACTIVE_DIR", "storage/cve_templates/active")
        )

    async def run(self, run_id: str, trigger_source: str) -> Dict[str, Any]:
        await self.repo.create_sync_run(run_id, trigger_source)
        started = time.time()
        try:
            await self.feed_manager.sync()
            records = self._load_normalized_records()
            tier1_count = await self._generate_tier1(run_id, records)
            tier2_count = await self._generate_tier2(records)
            result = {
                "run_id": run_id,
                "records_processed": len(records),
                "tier1_count": tier1_count,
                "tier2_count": tier2_count,
                "duration_seconds": time.time() - started,
            }
            await self.repo.update_sync_run(
                run_id,
                finished_at=time.time(),
                records_processed=len(records),
                templates_created=tier1_count,
                tier1_count=tier1_count,
                tier2_count=tier2_count,
                status="completed",
            )
            return result
        except Exception as exc:  # noqa: BLE001
            logger.error(f"CVE template generation run {run_id} failed: {exc}", exc_info=True)
            await self.repo.update_sync_run(run_id, finished_at=time.time(), status="failed", error=str(exc))
            raise

    def _load_normalized_records(self) -> Dict[str, Dict[str, Any]]:
        path = self.feed_manager.normalized_path
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Failed to read normalized feed intel at {path}: {exc}")
            return {}
        records = data.get("records", {}) if isinstance(data, dict) else {}
        return records if isinstance(records, dict) else {}

    @staticmethod
    def _derive_cpe_entries(record: Dict[str, Any]) -> List[Dict[str, Optional[str]]]:
        entries: List[Dict[str, Optional[str]]] = []
        seen: set = set()
        for cpe_match in record.get("cpe_matches") or []:
            if not isinstance(cpe_match, dict):
                continue
            parsed = _parse_cpe23(cpe_match.get("criteria"))
            if not parsed:
                continue
            vendor, product = parsed
            key = ((vendor or "").lower(), product.lower())
            if key in seen:
                continue
            seen.add(key)
            entries.append({
                "cpe_vendor": vendor,
                "cpe_product": product,
                "version_start": cpe_match.get("version_start_including"),
                "version_end": cpe_match.get("version_end_excluding") or cpe_match.get("version_end_including"),
            })
        for package in record.get("packages") or []:
            if not isinstance(package, dict):
                continue
            name = str(package.get("name") or "").strip()
            if not name:
                continue
            key = (str(package.get("ecosystem") or "").lower(), name.lower())
            if key in seen:
                continue
            seen.add(key)
            entries.append({
                "cpe_vendor": package.get("ecosystem"),
                "cpe_product": name,
                "version_start": None,
                "version_end": None,
            })
        return entries

    async def _generate_tier1(self, run_id: str, records: Dict[str, Dict[str, Any]]) -> int:
        seen_object_ids: set = set()
        count = 0
        since_flush = 0
        for record in records.values():
            if not isinstance(record, dict) or id(record) in seen_object_ids:
                continue
            seen_object_ids.add(id(record))

            cve_id = str(record.get("id") or "").upper()
            if not cve_id.startswith("CVE-"):
                continue

            cpe_entries = self._derive_cpe_entries(record)
            if not cpe_entries:
                # No derivable product identity - not useful for search/guided
                # matching, skip rather than store a dead metadata row.
                continue

            meta = {
                "cve_id": cve_id,
                "source": (record.get("sources") or ["unknown"])[0],
                "title": record.get("title") or record.get("vendor_project"),
                "description": record.get("description") or record.get("summary") or record.get("details"),
                "severity": (str(record.get("severity")).lower() if record.get("severity") else None),
                "cvss_score": record.get("cvss_score"),
                "cvss_vector": record.get("cvss_vector"),
                "cwes": record.get("cwes") or [],
                "references": record.get("references") or [],
                "raw_ranges": {
                    "cpe_matches": record.get("cpe_matches") or [],
                    "affected_ranges": record.get("affected_ranges") or [],
                    "affected_versions": record.get("affected_versions") or [],
                },
                "published_at": _parse_timestamp(record.get("published")),
                "modified_at": _parse_timestamp(record.get("modified") or record.get("last_modified")),
            }
            await self.repo.upsert_metadata_batch([meta])
            await self.repo.replace_cpe_index(cve_id, cpe_entries)
            count += 1
            since_flush += 1
            if since_flush >= _PROGRESS_FLUSH_EVERY:
                since_flush = 0
                await self.repo.update_sync_run(run_id, records_processed=count, tier1_count=count)
        return count

    async def _generate_tier2(self, records: Dict[str, Dict[str, Any]]) -> int:
        seen_object_ids: set = set()
        count = 0
        for record in records.values():
            if not isinstance(record, dict) or id(record) in seen_object_ids:
                continue
            seen_object_ids.add(id(record))

            cve_id = str(record.get("id") or "").upper()
            if not cve_id.startswith("CVE-"):
                continue

            try:
                exploitdb_hits = await self.exploitdb_repo.search_by_cve(cve_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"ExploitDB cross-reference lookup failed for {cve_id}: {exc}")
                continue
            if not exploitdb_hits:
                continue

            cpe_entries = self._derive_cpe_entries(record)
            if not cpe_entries:
                continue

            yaml_content = self._render_verification_yaml(cve_id, record, cpe_entries[0], exploitdb_hits[0])
            if not yaml_content:
                continue

            await self.repo.upsert_active_template(cve_id, yaml_content)
            self._write_template_file(cve_id, yaml_content)
            count += 1
        return count

    @staticmethod
    def _render_verification_yaml(
        cve_id: str,
        record: Dict[str, Any],
        cpe_entry: Dict[str, Optional[str]],
        exploitdb_entry: Dict[str, Any],
    ) -> Optional[str]:
        product = cpe_entry.get("cpe_product")
        if not product:
            return None
        severity = str(record.get("severity") or "medium").lower()
        edb_id = exploitdb_entry.get("edb_id", "unknown")
        doc = {
            "test": {
                "id": f"cve-template-{cve_id.lower()}",
                "name": f"{cve_id} - {product} version-signature verification",
                "description": (
                    f"Auto-generated from the local CVE/OSV/ExploitDB intelligence "
                    f"store (siorf/intel/cve_template_generator.py) for {cve_id}, "
                    f"cross-referenced against a known ExploitDB entry (EDB-ID "
                    f"{edb_id}). Non-destructive: only inspects a normal GET "
                    f"response for the product banner already associated with this "
                    f"CVE; does not execute the ExploitDB PoC. A match raises "
                    f"confidence, it does not authorize exploit execution - see "
                    f"docs/playbooks/exploit-verification-playbook.md."
                ),
                "version": "1.0",
                "family": "cve-verification",
                "subtype": "signature",
                "priority": "P1",
                "resource_cost": "low",
                "safe_mode": True,
                "tags": ["cve", "auto-generated", "exploitdb-candidate", cve_id.lower()],
            },
            "target": {
                "endpoint": "*",
                "method": ["GET"],
                "parameters": [],
                "content_types": ["*"],
                "auth_required": "auto",
            },
            "http": {"path": "/", "method": "GET"},
            "matchers": [
                {"type": "regex", "name": "product_version_banner", "pattern": re.escape(product)},
            ],
            "matcher_logic": "AND",
            "detection": {
                "mode": "signature-only",
                "metrics": ["signature", "yaml_match"],
                "thresholds": {
                    "mode": "fixed",
                    "initial": 0.7,
                    "min_confidence": 0.7,
                    "metric_weights": {"signature": 0.7, "yaml_match": 0.3},
                },
                "multi_metric": {"required": 1, "combination": "any"},
            },
            "exploitation": {"enabled": False},
            "reporting": {
                "severity": severity,
                "category": "known-exploited-vulnerability" if record.get("kev") else "exploitdb-candidate-verification",
                "confidence": "calculated",
                "impact_analysis": True,
                "include_attack_flow": False,
                "notes": f"Auto-generated verification template for {cve_id}. Full metadata: GET /api/v1/cve-templates/{cve_id}.",
            },
        }
        return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, width=100)

    def _write_template_file(self, cve_id: str, yaml_content: str) -> None:
        try:
            self.active_templates_dir.mkdir(parents=True, exist_ok=True)
            path = self.active_templates_dir / f"{cve_id.lower()}.yaml"
            path.write_text(yaml_content, encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Failed to write CVE template file for {cve_id}: {exc}")
