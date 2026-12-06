"""
AI Brain training playbook.

Runs the full, air-gapped training loop end to end in one command:

    feed sync (CISA KEV / NVD / OSV, optional/opt-in)
    -> Exploit-DB sync (optional/opt-in)
    -> rebuild local RAG index
    -> train the sklearn model on real scan/finding evidence
    -> evaluate the trained model against real Exploit-DB/CVE records

Nothing here invents new logic - every step calls an existing service
(FeedIntelManager, ExploitDBSync, ExploitIntelService) exactly the way the
corresponding API routers already do. This script exists so an operator (or
a cron job) doesn't have to call four separate endpoints by hand.

No cloud/LLM API calls are made anywhere in this script. The only network
calls are the explicit, already-existing, opt-in feed/Exploit-DB syncs -
skip them with --skip-feed-sync / --skip-exploitdb-sync to run fully
offline against whatever is already synced locally.

Usage:
    python -m siorf.scripts.playbooks.train_ai_brain_playbook
    python -m siorf.scripts.playbooks.train_ai_brain_playbook --skip-feed-sync --skip-exploitdb-sync
    python -m siorf.scripts.playbooks.train_ai_brain_playbook --limit 2000 --cve CVE-2021-44228
"""

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.config import get_config
from siorf.storage.database_factory import create_database
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _print_step(title: str) -> None:
    print()
    print("=" * 70)
    print(title)
    print("=" * 70)


def _print_kv(label: str, value) -> None:
    print(f"  {label:<28} {value}")


async def run_playbook(args: argparse.Namespace) -> Dict[str, Any]:
    config = get_config()
    summary: Dict[str, Any] = {"steps": []}

    db = create_database()
    await db.connect()

    # --- Step 1: feed sync (CISA KEV / NVD / OSV) -------------------------
    _print_step("Step 1/5: Sync vulnerability intel feeds (CISA KEV / NVD / OSV)")
    if args.skip_feed_sync:
        print("  Skipped (--skip-feed-sync)")
        summary["steps"].append({"step": "feed_sync", "status": "skipped"})
    else:
        from siorf.intel import FeedIntelManager

        feed_config = dict(config.get("feed_intel", {}) or {})
        manager = FeedIntelManager(config=feed_config)
        if not manager.enabled():
            print(
                "  feed_intel.sync_enabled is false - skipping (network call to "
                "CISA/NVD/OSV would otherwise happen here).\n"
                "  Enable with: SIORF_FEED_INTEL_SYNC_ENABLED=true"
            )
            summary["steps"].append({"step": "feed_sync", "status": "disabled"})
        else:
            result = await manager.sync()
            _print_kv("Records normalized", result.get("records"))
            for source in result.get("sources", []):
                _print_kv(f"  source: {source.get('source')}", source.get("records", source.get("error")))
            summary["steps"].append({"step": "feed_sync", "status": "completed", "result": result})

    # --- Step 2: Exploit-DB sync -------------------------------------------
    _print_step("Step 2/5: Sync local Exploit-DB mirror")
    if args.skip_exploitdb_sync:
        print("  Skipped (--skip-exploitdb-sync)")
        summary["steps"].append({"step": "exploitdb_sync", "status": "skipped"})
    else:
        from siorf.exploitation.exploitdb_sync import ExploitDBSync
        from siorf.storage.exploitdb_repository import ExploitDBRepository

        try:
            repo = ExploitDBRepository(db)
            sync = ExploitDBSync(repo)
            result = await sync.sync(max_entries=args.exploitdb_max_entries)
            _print_kv("Entries synced", result.get("entries_synced"))
            _print_kv("Cloned / pulled", f"{result.get('cloned')} / {result.get('pulled')}")
            if result.get("errors"):
                _print_kv("Parse errors", len(result["errors"]))
            summary["steps"].append({"step": "exploitdb_sync", "status": "completed", "result": result})
        except RuntimeError as exc:
            print(f"  Skipped: {exc}")
            summary["steps"].append({"step": "exploitdb_sync", "status": "disabled", "reason": str(exc)})

    # --- Step 3: rebuild local RAG index ------------------------------------
    _print_step("Step 3/5: Rebuild local Exploit-DB intelligence index")
    from siorf.api.services.exploit_intel_service import ExploitIntelService

    intel_service = ExploitIntelService(db)
    rebuild_result = await intel_service.rebuild_index(limit=args.rebuild_limit)
    _print_kv("Indexed entries", rebuild_result.get("indexed_entries"))
    summary["steps"].append({"step": "rebuild_index", "status": "completed", "result": rebuild_result})

    # --- Step 4: train the sklearn model on real scan/finding evidence -----
    _print_step("Step 4/5: Train ML model on real scan/finding evidence")
    train_result = await intel_service.train_ai_brain(limit=args.limit)
    _print_kv("Status", train_result.get("status"))
    _print_kv("Training samples", train_result.get("training_samples"))
    _print_kv("Model version", train_result.get("model_version"))
    _print_kv("Message", train_result.get("message"))
    summary["steps"].append({"step": "train", "status": train_result.get("status"), "result": train_result})

    # --- Step 5: evaluate against real Exploit-DB/CVE records --------------
    _print_step("Step 5/5: Evaluate trained model against real Exploit-DB/CVE corpus")
    eval_result = await intel_service.test_ai_brain_with_exploitdb(
        limit=args.eval_limit,
        cve=args.cve,
        include_negative_controls=True,
        persist_corpus=args.persist_corpus,
    )
    metrics = eval_result.get("metrics", {})
    _print_kv("Samples tested", eval_result.get("samples_tested"))
    _print_kv("CVE-linked samples", eval_result.get("cve_linked_samples"))
    _print_kv("Model trained", eval_result.get("model_trained"))
    _print_kv("Accuracy", f"{metrics.get('accuracy', 0.0):.3f}")
    _print_kv("Precision", f"{metrics.get('precision', 0.0):.3f}")
    _print_kv("Recall", f"{metrics.get('recall', 0.0):.3f}")
    _print_kv("F1 score", f"{metrics.get('f1_score', 0.0):.3f}")
    summary["steps"].append({"step": "evaluate", "status": "completed", "result": eval_result})

    _print_step("Playbook complete")
    for step in summary["steps"]:
        _print_kv(step["step"], step["status"])

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--skip-feed-sync", action="store_true", help="Skip CISA KEV/NVD/OSV feed sync (no network call)")
    parser.add_argument("--skip-exploitdb-sync", action="store_true", help="Skip Exploit-DB mirror sync (no network call)")
    parser.add_argument("--exploitdb-max-entries", type=int, default=None, help="Cap Exploit-DB entries parsed during sync")
    parser.add_argument("--rebuild-limit", type=int, default=None, help="Cap entries indexed into the local RAG index")
    parser.add_argument("--limit", type=int, default=5000, help="Max real scan/finding samples to train on")
    parser.add_argument("--eval-limit", type=int, default=1000, help="Max Exploit-DB rows to build the evaluation corpus from")
    parser.add_argument("--cve", type=str, default=None, help="Restrict evaluation to a single CVE, e.g. CVE-2021-44228")
    parser.add_argument("--persist-corpus", action="store_true", help="Save the generated evaluation corpus under data/training")
    args = parser.parse_args()

    asyncio.run(run_playbook(args))


if __name__ == "__main__":
    main()
