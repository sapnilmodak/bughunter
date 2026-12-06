# Phase 4: Scanner Accuracy, False-Positive Reduction, and Benchmarks

Phase 4 adds a repeatable accuracy contract for scanner output. The goal is to prove that findings are not only numerous, but matched to expected vulnerable endpoints with acceptable false-positive rates.

## What Is Included

- `siorf.benchmarks.accuracy` evaluates scanner results against labeled benchmark cases.
- Findings are normalized by vulnerability, endpoint path, and parameter so query strings and naming variants do not break matching.
- Benchmark cases can load scanner outputs from separate files with `findings_path`.
- Supported scanner export shapes include native SIORF JSON, raw finding arrays, benchmark case JSON, SARIF 2.1.0, and GitLab SAST JSON.
- Evidence-aware filtering suppresses weak keyword-only signals before they become blocking benchmark false positives.
- Lifecycle-suppressed findings such as `accepted-risk`, `false-positive`, `fixed`, and `verified` are excluded from active benchmark failures.
- The benchmark reports TP, FP, FN, precision, recall, F1, false-positive rate, severity accuracy, weak suppressed signals, and lifecycle-suppressed signals.
- `scripts/phase4_accuracy_benchmark.py` provides a CI-friendly exit code: `0` pass, `1` benchmark gate failure, `2` usage/input failure.
- `scripts/phase4_live_benchmark_lab.py` can start a local Docker benchmark lab, collect live proof exports, generate a hydrated benchmark file, and run the gate.

## Run It

```powershell
.\scripts\phase4_smoke_check.ps1
```

Strict local regression pass:

```powershell
.\scripts\phase4_smoke_check.ps1 -Strict
```

Run only the benchmark gate:

```powershell
.\.venv\Scripts\python.exe scripts\phase4_accuracy_benchmark.py --input tests\fixtures\phase4_accuracy_benchmark.json
```

Run the expanded external-target suite:

```powershell
.\.venv\Scripts\python.exe scripts\phase4_accuracy_benchmark.py --input tests\fixtures\benchmarks\external-target-suite.json
```

Run the live Docker benchmark lab:

```powershell
.\.venv\Scripts\python.exe scripts\phase4_live_benchmark_lab.py --keep-lab
```

The live runner writes generated exports and reports under `.phase4-benchmark-runs/`.

## Benchmark Fixture Shape

```json
{
  "name": "scanner-accuracy",
  "version": "2026.07",
  "cases": [
    {
      "case_id": "reflected-xss-positive",
      "target": "https://app.test/search",
      "expected": [
        {
          "vulnerability": "reflected_xss",
          "endpoint": "/search",
          "parameter": "q",
          "severity": "high"
        }
      ],
      "findings_path": "exports/reflected-xss-positive.json"
    }
  ]
}
```

Each export file may be one of these shapes:

```json
{"findings": [{"vulnerability": "sql_injection", "endpoint": "/items", "parameter": "id"}]}
```

```json
[{"rule_id": "xss", "url": "https://app.test/search?q=x", "param": "q"}]
```

SARIF and GitLab SAST are also supported when endpoint/parameter are present in `properties`, `location.url`, or equivalent fields.

## Gate Defaults

- Minimum precision: `0.90`
- Minimum recall: `0.80`
- Minimum F1: `0.84`
- Maximum false-positive rate: `0.10`
- Minimum blocking evidence tier: `probable`

Raise these thresholds as scanner modules mature. For enterprise demos, keep the default gate and show the full JSON report with `--output`.

## Evidence Tiers

- `confirmed`: exploit-verified, behavioral, replayed, or strong multi-signal proof.
- `probable`: differential, reflection, signature, timing, or medium/high confidence with supporting evidence.
- `weak`: keyword-only, low reflection, generic error-page, or unsupported single-signal claims.

Weak signals are still reported in the benchmark output as `weak_suppressed`; they are not silently deleted.

## Next Dataset Expansion

The expanded suite lives at `tests/fixtures/benchmarks/external-target-suite.json` and includes labeled cases for:

- OWASP Benchmark SQL injection and reflected XSS style cases.
- OWASP Juice Shop search XSS.
- DVWA SQL injection.
- WebGoat path traversal.
- Client negative-control app examples.

For real client proof, replace files under `tests/fixtures/benchmarks/exports/` with fresh scanner exports from controlled benchmark runs. Keep negative controls in the dataset; without negative cases, precision and false-positive-rate numbers are not meaningful.

## Production Benchmark Workflow

1. Run benchmark targets in an isolated lab.
2. Run Anaveshak scanner modules against each target.
3. Export findings as native JSON, SARIF, or GitLab SAST.
4. Put exports under `tests/fixtures/benchmarks/exports/`.
5. Update `external-target-suite.json` labels and `findings_path` values.
6. Run the Phase 4 gate in CI.

## Live Lab Workflow

The live lab manifest is `tests/fixtures/benchmarks/live-lab-manifest.json` and the Docker services are in `docker-compose.benchmarks.yml`.

The runner does all of this:

- Starts Juice Shop, DVWA, and WebGoat with Docker Compose.
- Waits for health URLs.
- Sends manifest-defined safe proof probes only to local benchmark URLs.
- Writes scanner-compatible export JSON per case.
- Builds `live-benchmark.json`.
- Runs the same Phase 4 precision/recall gate.

Use `--no-start-lab` when the targets are already running, and `--keep-lab` when you want to inspect them after the run.
