#!/usr/bin/env python
"""Run the Phase 4 scanner accuracy benchmark gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from siorf.benchmarks.accuracy import BenchmarkGate, evaluate_benchmark, load_benchmark


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        default=str(ROOT / "tests" / "fixtures" / "phase4_accuracy_benchmark.json"),
        help="Benchmark JSON with cases, expected findings, and scanner findings.",
    )
    parser.add_argument("--output", default=None, help="Optional JSON output path for the full benchmark report.")
    parser.add_argument("--min-precision", type=float, default=0.90)
    parser.add_argument("--min-recall", type=float, default=0.80)
    parser.add_argument("--min-f1", type=float, default=0.84)
    parser.add_argument("--max-false-positive-rate", type=float, default=0.10)
    parser.add_argument("--min-evidence-tier", choices=["weak", "probable", "confirmed"], default="probable")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        benchmark = load_benchmark(args.input)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: could not load benchmark fixture: {exc}", file=sys.stderr)
        return 2

    gate = BenchmarkGate(
        min_precision=args.min_precision,
        min_recall=args.min_recall,
        min_f1=args.min_f1,
        max_false_positive_rate=args.max_false_positive_rate,
        min_evidence_tier=args.min_evidence_tier,
    )
    report = evaluate_benchmark(benchmark, gate=gate)

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")

    metrics = report["metrics"]
    counts = report["counts"]
    status = "PASSED" if report["passed"] else "FAILED"
    print(
        f"Phase 4 benchmark {status}: "
        f"precision={metrics['precision']:.4f} recall={metrics['recall']:.4f} "
        f"f1={metrics['f1']:.4f} fp_rate={metrics['false_positive_rate']:.4f} "
        f"tp={counts['true_positive']} fp={counts['false_positive']} fn={counts['false_negative']} "
        f"weak_suppressed={counts['weak_suppressed']}"
    )

    if not report["passed"]:
        for case in report["cases"]:
            if case["counts"]["false_positive"] or case["counts"]["false_negative"]:
                print(f"  - {case['case_id']}: fp={case['counts']['false_positive']} fn={case['counts']['false_negative']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
