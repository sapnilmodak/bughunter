#!/usr/bin/env python
"""Run live Phase 4 benchmark lab probes and accuracy gate."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from siorf.benchmarks.accuracy import BenchmarkGate
from siorf.benchmarks.live_lab import load_manifest, run_live_lab


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(ROOT / "tests" / "fixtures" / "benchmarks" / "live-lab-manifest.json"))
    parser.add_argument("--compose-file", default=str(ROOT / "docker-compose.benchmarks.yml"))
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--no-start-lab", action="store_true", help="Use already-running targets instead of docker compose up/down.")
    parser.add_argument("--keep-lab", action="store_true", help="Leave Docker benchmark targets running after completion.")
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--min-precision", type=float, default=0.95)
    parser.add_argument("--min-recall", type=float, default=0.90)
    parser.add_argument("--min-f1", type=float, default=0.92)
    parser.add_argument("--max-false-positive-rate", type=float, default=0.05)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    output_dir = args.output_dir or str(ROOT / ".phase4-benchmark-runs" / time.strftime("%Y%m%d-%H%M%S"))
    try:
        manifest = load_manifest(args.manifest)
        result = run_live_lab(
            manifest,
            output_dir=output_dir,
            compose_file=args.compose_file,
            start_lab=not args.no_start_lab,
            keep_lab=args.keep_lab,
            timeout_seconds=args.timeout,
            gate=BenchmarkGate(
                min_precision=args.min_precision,
                min_recall=args.min_recall,
                min_f1=args.min_f1,
                max_false_positive_rate=args.max_false_positive_rate,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: live benchmark lab failed: {exc}", file=sys.stderr)
        return 2

    report = result["report"]
    metrics = report["metrics"]
    counts = report["counts"]
    status = "PASSED" if report["passed"] else "FAILED"
    print(
        f"Phase 4 live lab {status}: "
        f"precision={metrics['precision']:.4f} recall={metrics['recall']:.4f} "
        f"f1={metrics['f1']:.4f} fp_rate={metrics['false_positive_rate']:.4f} "
        f"tp={counts['true_positive']} fp={counts['false_positive']} fn={counts['false_negative']}"
    )
    print(json.dumps({"benchmark_file": result["benchmark_file"], "report_file": result["report_file"]}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
