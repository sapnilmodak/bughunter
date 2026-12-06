"""Score the platform's SAST on the OWASP Benchmark suites (Java and Python).

Runs inside a disposable, networkless container made from the API image (it has
Semgrep, the prefetched Semgrep rule files, the CodeQL bundle and a JDK) with the
repository's siorf/ on the import path. docs/benchmarks/sast-accuracy.md has the
exact docker commands.

    python benchmark_sast_owasp.py --benchmark /bench/BenchmarkJava --language java \
        --engines native,semgrep,codeql --out /out

What is measured
  native   siorf.sast.SASTEngine with its built-in rules only
  semgrep  SASTEngine with built-in rules + Semgrep, rule files as deployed
  semgrep-raw  diagnostic only: the same rule files without the platform's adapter
  codeql   the CodeQL CLI called directly, --build-mode=none (no project build),
           <language>-security-extended suite. With --codeql-build-command the
           database is instead built by running that command (the benchmark's own
           build: only for this trusted public code).

Scoring: a test case counts as flagged when the tool reports at least one finding in
its file with the expected CWE, after the CWE translation the official OWASP
BenchmarkUtils readers apply. TPR, FPR and Youden (TPR - FPR) are given per
category; "overall" is the unweighted mean over categories, as the official
scorecard does. Nothing here changes any rule.
"""

import argparse
import asyncio
import csv
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

SEMGREP_RULES = ["/opt/semgrep-rules/security-audit.yml", "/opt/semgrep-rules/owasp-top-ten.yml",
                 "/opt/semgrep-rules/secrets.yml"]
SKIP_DIRS = {".git", "results", "scorecard", "target"}
TEST_NAME = re.compile(r"(BenchmarkTest\d+)\.(?:java|py)$")

# BenchmarkUtils SemgrepReader.translate (used for the built-in rules as well).
GENERIC_CWE = {**{n: 22 for n in range(22, 36)}, 326: 327, 329: 327, 696: 327, 338: 330}


def codeql_cwe(number, language):
    """BenchmarkUtils CodeQLReader.mapCwe. Its 94 -> 78 rule is meant for Java/JavaScript;
    Benchmark Python has its own code-injection category (CWE-94), so it is kept there."""
    if number == 335:
        return 330
    if number == 94 and language == "java":
        return 78
    return number


def expected_results(benchmark):
    path = sorted(benchmark.glob("expectedresults*.csv"))[0]
    rows = csv.reader(io.StringIO(path.read_text(encoding="utf-8")))
    return {r[0].strip(): (r[1].strip(), r[2].strip() == "true", int(r[3]))
            for r in rows if r and not r[0].startswith("#")}


def score(expected, flagged, language):
    """``flagged``: set of (test name, cwe)."""
    categories = {}
    for name, (category, real, cwe) in expected.items():
        c = categories.setdefault(category, {"cwe": cwe, "tp": 0, "fn": 0, "fp": 0, "tn": 0})
        hit = (name, cwe) in flagged
        c[("tp" if hit else "fn") if real else ("fp" if hit else "tn")] += 1
    for c in categories.values():
        c["tpr"] = c["tp"] / max(1, c["tp"] + c["fn"])
        c["fpr"] = c["fp"] / max(1, c["fp"] + c["tn"])
        c["youden"] = c["tpr"] - c["fpr"]
    mean = lambda key: sum(c[key] for c in categories.values()) / len(categories)  # noqa: E731
    totals = {k: sum(c[k] for c in categories.values()) for k in ("tp", "fn", "fp", "tn")}
    return {"categories": dict(sorted(categories.items())),
            "overall": {"tpr": mean("tpr"), "fpr": mean("fpr"), "youden": mean("youden"), **totals}}


def source_zip(benchmark):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(benchmark.rglob("*")):
            relative = path.relative_to(benchmark)
            if path.is_file() and not path.is_symlink() and not SKIP_DIRS & set(relative.parts):
                archive.write(path, relative.as_posix())
    return buffer.getvalue()


def run_engine(benchmark, with_semgrep):
    from siorf.sast import SASTEngine

    config = {
        "enable_semgrep": with_semgrep, "enable_codeql": False,
        "semgrep": {"ruleset": SEMGREP_RULES, "timeout_seconds": 7200.0, "semgrep_timeout": 300},
        "max_total_uncompressed_bytes": 2 * 1024 ** 3, "max_file_count": 200_000,
        "max_file_size_bytes": 64 * 1024 * 1024, "max_depth": 200, "max_findings": 1_000_000,
    }
    result = asyncio.run(SASTEngine(config=config).analyze_upload(source_zip(benchmark), "benchmark.zip"))
    if with_semgrep:
        meta = result.get("semgrep") or {}
        if not meta.get("available") or meta.get("error"):
            raise RuntimeError(f"Semgrep did not run: {meta.get('error') or meta.get('reason')}")
    return result


def engine_flags(findings, tiers):
    flagged = set()
    for f in findings:
        name = TEST_NAME.search(str(f.get("file") or ""))
        number = re.search(r"CWE-?0*(\d+)", str(f.get("cwe") or ""), re.I)
        if name and number and (tiers is None or f.get("confidence_tier") in tiers):
            cwe = int(number.group(1))
            cwe = GENERIC_CWE.get(cwe, cwe) if f.get("engine") != "codeql" else cwe
            flagged.add((name.group(1), cwe))
    return flagged


def run_semgrep_raw(benchmark):
    """Semgrep itself with the same rule files, without the platform's adapter (which drops
    rules marked "audit"). A diagnostic: it shows what that filter costs and saves."""
    config = [arg for path in SEMGREP_RULES for arg in ("--config", path)]
    command = ["semgrep", *config, "--json", "--quiet", "--metrics", "off", "--timeout", "300", str(benchmark)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"semgrep exit {done.returncode}: {done.stderr[-2000:]}")
    findings = []
    for item in json.loads(done.stdout)["results"]:
        cwe = item["extra"].get("metadata", {}).get("cwe") or ""
        findings.append({"file": item["path"], "cwe": str(cwe[0] if isinstance(cwe, list) else cwe),
                         "engine": "semgrep", "rule_id": item["check_id"], "line": item["start"]["line"]})
    return findings


def run_codeql(benchmark, language, build_command, work):
    database, sarif = work / "db", work / "codeql.sarif"
    create = ["codeql", "database", "create", str(database), f"--language={language}",
              f"--source-root={benchmark}", "--threads=0", "--overwrite"]
    create.append(f"--command={build_command}" if build_command else "--build-mode=none")
    analyze = ["codeql", "database", "analyze", str(database),
               f"codeql/{language}-queries:codeql-suites/{language}-security-extended.qls",
               "--format=sarif-latest", f"--output={sarif}", "--threads=0", "--rerun"]
    for command, log in ((create, "codeql-create.log"), (analyze, "codeql-analyze.log")):
        with open(work / log, "w", encoding="utf-8") as stream:
            code = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=False).returncode
        if code:
            raise RuntimeError(f"codeql failed ({code}):\n" + (work / log).read_text()[-3000:])
    return json.loads(sarif.read_text(encoding="utf-8"))


def codeql_flags(sarif, language):
    """As BenchmarkUtils: the first CWE tag of the rule, then mapCwe."""
    flagged = set()
    for run in sarif["runs"]:
        components = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
        rule_cwe = {}
        for component in components:
            for rule in component.get("rules", []):
                for tag in rule.get("properties", {}).get("tags", []):
                    number = re.search(r"cwe-0*(\d+)", tag, re.I)
                    if number:
                        rule_cwe.setdefault(rule["id"], codeql_cwe(int(number.group(1)), language))
        for result in run.get("results", []):
            location = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            name = TEST_NAME.search(location)
            if name and result["ruleId"] in rule_cwe:
                flagged.add((name.group(1), rule_cwe[result["ruleId"]]))
    return flagged


def version_of(command):
    try:
        return subprocess.run(command, capture_output=True, text=True, check=False).stdout.strip().splitlines()[0]
    except (OSError, IndexError):
        return "unavailable"


def markdown(title, scored):
    lines = [f"### {title}", "", "| Category | CWE | TP | FN | FP | TN | TPR | FPR | Youden |",
             "|---|---|---|---|---|---|---|---|---|"]
    for name, c in scored["categories"].items():
        lines.append(f"| {name} | {c['cwe']} | {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | "
                     f"{c['tpr']:.1%} | {c['fpr']:.1%} | {c['youden']:+.1%} |")
    o = scored["overall"]
    lines.append(f"| **overall (category mean)** | | {o['tp']} | {o['fn']} | {o['fp']} | {o['tn']} | "
                 f"**{o['tpr']:.1%}** | **{o['fpr']:.1%}** | **{o['youden']:+.1%}** |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--benchmark", required=True, type=Path)
    parser.add_argument("--language", required=True, choices=["java", "python"])
    parser.add_argument("--engines", default="native,semgrep,codeql")
    parser.add_argument("--codeql-build-command", default="")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    expected = expected_results(args.benchmark)
    label = args.language + ("-built" if args.codeql_build_command else "")
    report = {"language": args.language, "test_cases": len(expected),
              "versions": {"semgrep": version_of(["semgrep", "--version"]),
                           "codeql": version_of(["codeql", "version", "--format=terse"]),
                           "codeql_queries": version_of(["sh", "-c", "ls /opt/codeql/qlpacks/codeql/"
                                                         f"{args.language}-queries"]),
                           "python": sys.version.split()[0]},
              "semgrep_rule_files": {p: len(re.findall(r"^\s*- id:|\"id\":", Path(p).read_text(), re.M))
                                     for p in SEMGREP_RULES if Path(p).is_file()},
              "runs": {}}
    tables = []

    def record(key, title, flagged, extra):
        scored = score(expected, flagged, args.language)
        report["runs"][key] = {**extra, **scored}
        tables.append(markdown(title, scored))
        print(f"{key}: {json.dumps(scored['overall'])}", flush=True)
        # Even-numbered cases are the ones engine work may look at; the odd ones are
        # held out, so a gap between the two shows tuning to individual cases.
        for part, parity in (("even", 0), ("odd-held-out", 1)):
            subset = {n: v for n, v in expected.items() if int(n[-1]) % 2 == parity}
            split = score(subset, flagged, args.language)
            report["runs"][f"{key}-{part}"] = split
            print(f"{key}-{part}: {json.dumps(split['overall'])}", flush=True)

    for engine in [e for e in args.engines.split(",") if e]:
        started = time.time()
        if engine == "codeql":
            work = Path(tempfile.mkdtemp(prefix="bench-codeql-", dir=args.out))
            sarif = run_codeql(args.benchmark, args.language, args.codeql_build_command, work)
            (args.out / f"{label}-codeql.sarif").write_text(json.dumps(sarif), encoding="utf-8")
            create_log = (work / "codeql-create.log").read_text(errors="replace")
            (args.out / f"{label}-codeql-create.log").write_text(create_log, encoding="utf-8")
            subprocess.run(["rm", "-rf", str(work)], check=False)
            mode = "built" if args.codeql_build_command else "build-mode none"
            record("codeql", f"CodeQL security-extended ({mode})", codeql_flags(sarif, args.language),
                   {"seconds": round(time.time() - started), "mode": mode,
                    "results": sum(len(r.get("results", [])) for r in sarif["runs"])})
            continue
        if engine == "semgrep-raw":
            findings = run_semgrep_raw(args.benchmark)
            (args.out / f"{label}-semgrep-raw-findings.json").write_text(json.dumps(findings), encoding="utf-8")
            record("semgrep-raw", "Semgrep alone, no platform filtering (diagnostic)", engine_flags(findings, None),
                   {"seconds": round(time.time() - started), "findings": len(findings)})
            continue
        result = run_engine(args.benchmark, engine == "semgrep")
        findings = [{k: f.get(k) for k in ("file", "line", "cwe", "engine", "rule_id", "confidence_tier",
                                           "confidence_reason")}
                    for f in result["findings"] + result.get("advisory_findings", [])]
        (args.out / f"{label}-{engine}-findings.json").write_text(json.dumps(findings), encoding="utf-8")
        semgrep = result.get("semgrep") or {}
        extra = {"seconds": round(time.time() - started), "files_scanned": result["files_scanned"],
                 "files_skipped": result["files_skipped"], "tier_counts": result["tier_counts"],
                 "findings": len(findings), "semgrep_errors": len(semgrep.get("errors") or []),
                 "findings_without_cwe": sum(1 for f in findings if "CWE" not in str(f["cwe"]).upper())}
        name = "built-in rules" if engine == "native" else "built-in rules + Semgrep"
        # all: the findings list, hidden ones included. shown: what counts. visible: shown + advisory.
        for view, tiers in (("all", {"confirmed", "needs_review", "suppressed"}),
                            ("shown", {"confirmed", "needs_review"}), ("confirmed", {"confirmed"}),
                            ("visible", {"confirmed", "needs_review", "advisory"})):
            record(f"{engine}-{view}", f"SAST engine, {name}: {view} findings", engine_flags(findings, tiers), extra)

    stem = f"{label}-{'-'.join(e for e in args.engines.split(',') if e)}"
    (args.out / f"{stem}-scores.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (args.out / f"{stem}-scores.md").write_text("\n".join(tables), encoding="utf-8")


if __name__ == "__main__":
    main()
