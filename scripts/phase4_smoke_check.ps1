param(
    [switch]$Strict
)

$ErrorActionPreference = "Stop"

function Step($Name) {
    Write-Host "`n== $Name ==" -ForegroundColor Cyan
}

function PythonExe {
    if (Test-Path ".\.venv\Scripts\python.exe") {
        return ".\.venv\Scripts\python.exe"
    }
    return "python"
}

$python = PythonExe

Step "Phase 4 benchmark tests"
& $python -m pytest tests/benchmarks/test_accuracy_benchmark.py -q

Step "Phase 4 benchmark gate"
& $python scripts/phase4_accuracy_benchmark.py `
    --input tests/fixtures/phase4_accuracy_benchmark.json `
    --min-precision 0.90 `
    --min-recall 0.80 `
    --min-f1 0.84 `
    --max-false-positive-rate 0.10

Step "Phase 4 expanded external-target gate"
& $python scripts/phase4_accuracy_benchmark.py `
    --input tests/fixtures/benchmarks/external-target-suite.json `
    --min-precision 0.90 `
    --min-recall 0.80 `
    --min-f1 0.84 `
    --max-false-positive-rate 0.10

Step "Phase 4 compile check"
& $python -m py_compile `
    siorf/benchmarks/__init__.py `
    siorf/benchmarks/accuracy.py `
    siorf/benchmarks/live_lab.py `
    scripts/phase4_live_benchmark_lab.py `
    scripts/phase4_accuracy_benchmark.py

if ($Strict) {
    Step "Phase 4 strict backend subset"
    & $python -m pytest tests/benchmarks tests/detection tests/scanner_modules -q
}

Write-Host "`nPhase 4 smoke check passed." -ForegroundColor Green
