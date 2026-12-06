#!/usr/bin/env python3
"""
Bootstrap security intelligence data for production/smoke deployments.

Safe to run multiple times. It uses the same DB/storage/service layers as the
API server, so it validates real wiring instead of writing ad hoc tables.

Environment knobs:
  SIORF_BOOTSTRAP_AUTHORIZED_TARGETS=example.com,*.example.com
  SIORF_BOOTSTRAP_ENGAGEMENT=Client authorized engagement
  SIORF_BOOTSTRAP_NVD_JSON=storage/nvd/nvdcve-2.0-recent.json
  SIORF_BOOTSTRAP_NVD_CVES=CVE-2024-0001,CVE-2025-0002
  SIORF_BOOTSTRAP_EXPLOITDB=true
  SIORF_BOOTSTRAP_EXPLOITDB_LIMIT=5000
  NVD_SYNC_ENABLED=true
  EXPLOITDB_SYNC_ENABLED=true
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterable, List

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from siorf.api.services.exploit_intel_service import ExploitIntelService
from siorf.api.services.nvd_playbook_service import NVDPlaybookService
from siorf.exploitation.exploitdb_sync import ExploitDBSync
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database_factory import create_database
from siorf.storage.exploitdb_repository import ExploitDBRepository


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in value.replace("\n", ",").split(",") if item.strip()]


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


async def _table_count(db: Any, table: str) -> int:
    try:
        row = await db.fetchone(f"SELECT COUNT(*) AS count FROM {table}", ())
        return int(row.get("count", 0) if row else 0)
    except Exception:
        return -1


async def _seed_authorized_targets(db: Any, targets: Iterable[str]) -> int:
    repo = AuthorizedTargetsRepository(db)
    existing = {row["target"] for row in await repo.list_targets(active_only=False)}
    engagement = os.getenv("SIORF_BOOTSTRAP_ENGAGEMENT", "Bootstrap authorized engagement")
    added = 0
    expires_days = int(os.getenv("SIORF_BOOTSTRAP_AUTHORIZED_DAYS", "90"))
    expires_at = time.time() + expires_days * 86400
    for target in targets:
        if target in existing:
            continue
        await repo.add_target(
            target=target,
            engagement_name=engagement,
            added_by="bootstrap-security-intel",
            expires_at=expires_at,
            notes="Seeded by scripts/bootstrap_security_intel.py",
        )
        added += 1
    return added


async def main() -> int:
    db = create_database()
    await db.connect()

    nvd = NVDPlaybookService(db)
    await nvd.ensure_tables()
    print("[OK] ensured NVD/playbook tables")

    intel = ExploitIntelService(db)
    await intel._ensure_tables()
    print("[OK] ensured Exploit Intel/AI Brain tables")

    targets = _split_csv(os.getenv("SIORF_BOOTSTRAP_AUTHORIZED_TARGETS", ""))
    if targets:
        added = await _seed_authorized_targets(db, targets)
        print(f"[OK] authorized targets ensured: added={added}, requested={len(targets)}")
    else:
        print("[INFO] authorized target seed skipped; set SIORF_BOOTSTRAP_AUTHORIZED_TARGETS")

    nvd_json_path = os.getenv("SIORF_BOOTSTRAP_NVD_JSON", "").strip()
    if nvd_json_path:
        path = Path(nvd_json_path)
        if not path.is_absolute():
            path = REPO_ROOT / path
        payload = json.loads(path.read_text(encoding="utf-8"))
        result = await nvd.import_nvd_json(payload, source=f"bootstrap:{path.name}")
        print(f"[OK] NVD JSON imported: {result['imported']} from {path}")
    else:
        print("[INFO] NVD JSON import skipped; set SIORF_BOOTSTRAP_NVD_JSON")

    nvd_cves = _split_csv(os.getenv("SIORF_BOOTSTRAP_NVD_CVES", ""))
    if nvd_cves:
        try:
            result = await nvd.sync_cves_from_nvd(nvd_cves)
            print(f"[OK] NVD CVE sync: requested={result['requested']} synced={result['synced']} errors={len(result['errors'])}")
            if result["errors"]:
                print(f"[WARN] first NVD sync error: {result['errors'][0]}")
        except Exception as exc:
            print(f"[WARN] NVD CVE sync skipped/failed: {exc}")
    else:
        print("[INFO] NVD CVE sync skipped; set SIORF_BOOTSTRAP_NVD_CVES")

    if _truthy(os.getenv("SIORF_BOOTSTRAP_EXPLOITDB")):
        max_entries_raw = os.getenv("SIORF_BOOTSTRAP_EXPLOITDB_LIMIT", "").strip()
        max_entries = int(max_entries_raw) if max_entries_raw else None
        # Feed sync hits an external git mirror (gitlab.com). On an offline/
        # air-gapped host it will fail - that is OPTIONAL and must never abort
        # the bootstrap (mirrors the NVD CVE sync block above). Tables are
        # already ensured; the index rebuild still runs over whatever is local.
        try:
            sync = ExploitDBSync(repository=ExploitDBRepository(db))
            result = await sync.sync(max_entries=max_entries)
            print(f"[OK] ExploitDB synced: entries={result.get('entries_synced', 0)}")
        except Exception as exc:
            print(f"[WARN] ExploitDB feed sync skipped/failed (offline?): {exc}")
        try:
            intel_result = await intel.rebuild_index(limit=max_entries)
            print(f"[OK] Exploit intel index rebuilt: {intel_result.get('indexed_entries', 0)}")
        except Exception as exc:
            print(f"[WARN] Exploit intel index rebuild skipped/failed: {exc}")
    else:
        print("[INFO] ExploitDB sync skipped; set SIORF_BOOTSTRAP_EXPLOITDB=true")

    counts = {
        "authorized_targets": await _table_count(db, "authorized_targets"),
        "exploitdb_entries": await _table_count(db, "exploitdb_entries"),
        "exploit_intel_index": await _table_count(db, "exploit_intel_index"),
        "nvd_cve_cache": await _table_count(db, "nvd_cve_cache"),
        "exploit_playbooks": await _table_count(db, "exploit_playbooks"),
    }
    print("[OK] smoke counts: " + json.dumps(counts, sort_keys=True))

    close = getattr(db, "close", None)
    if close:
        await close()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
