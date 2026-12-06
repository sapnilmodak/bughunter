#!/usr/bin/env python
"""Score the real scanner (through its API) on the live benchmark lab.

Unlike phase4_live_benchmark_lab.py (which scores a hand-written probe), this
runs full scans against the lab apps and grades the findings the scanner itself
produced. Start the lab first:  docker compose -f docker-compose.benchmarks.yml up -d

Credentials come from env vars so they never land in shell history:
  ANAVESHAK_API_URL (default http://localhost:8000)
  ANAVESHAK_TOKEN   or   ANAVESHAK_USERNAME + ANAVESHAK_PASSWORD
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from siorf.benchmarks.accuracy import BenchmarkGate
from siorf.benchmarks.live_lab import load_manifest
from siorf.benchmarks.scanner_runner import ScannerApiError, run_scanner_benchmark


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--manifest", default=str(ROOT / "tests" / "fixtures" / "benchmarks" / "live-lab-manifest.json"))
    p.add_argument("--api-url", default=os.environ.get("ANAVESHAK_API_URL", "http://localhost:8000"))
    p.add_argument("--profile", default="active-safe")
    p.add_argument("--scan-timeout", type=float, default=1800.0)
    p.add_argument("--output-dir", default=None)
    p.add_argument("--min-precision", type=float, default=0.80)
    p.add_argument("--min-recall", type=float, default=0.60)
    p.add_argument("--min-f1", type=float, default=0.70)
    p.add_argument("--max-false-positive-rate", type=float, default=0.20)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    out = args.output_dir or str(ROOT / ".phase4-benchmark-runs" / ("scanner-" + time.strftime("%Y%m%d-%H%M%S")))
    try:
        result = run_scanner_benchmark(
            load_manifest(args.manifest),
            base_url=args.api_url,
            output_dir=out,
            username=os.environ.get("ANAVESHAK_USERNAME"),
            password=os.environ.get("ANAVESHAK_PASSWORD"),
            token=os.environ.get("ANAVESHAK_TOKEN"),
            profile=args.profile,
            scan_timeout=args.scan_timeout,
            gate=BenchmarkGate(
                min_precision=args.min_precision,
                min_recall=args.min_recall,
                min_f1=args.min_f1,
                max_false_positive_rate=args.max_false_positive_rate,
            ),
        )
    except (ScannerApiError, OSError, ValueError) as exc:
        print(f"ERROR: scanner benchmark failed: {exc}", file=sys.stderr)
        return 2

    report = result["report"]
    m, c = report["metrics"], report["counts"]
    print(
        f"Real-scanner benchmark {'PASSED' if report['passed'] else 'FAILED'}: "
        f"precision={m['precision']:.4f} recall={m['recall']:.4f} f1={m['f1']:.4f} "
        f"fp_rate={m['false_positive_rate']:.4f} tp={c['true_positive']} fp={c['false_positive']} fn={c['false_negative']}"
    )
    for case in report["cases"]:
        cc = case["counts"]
        if cc["false_positive"] or cc["false_negative"]:
            print(f"  - {case['case_id']}: fp={cc['false_positive']} fn={cc['false_negative']}", file=sys.stderr)
    print(json.dumps({"report_file": result["report_file"]}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
