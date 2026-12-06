# SAST accuracy on the OWASP Benchmark

## Python with the built-in data-flow engine (`siorf/sast/pytaint`)

Measured 2026-11-27 on the working tree on top of commit `97bbb3a`, same Python
suite and scoring as below (1230 cases). Java is unchanged: the engine reads Python only.

| View | TPR | FPR | Youden |
|---|---|---|---|
| Counted, before this engine (Semgrep as shipped) | 2.8% | 1.1% | +1.6 |
| Counted (confirmed + needs review) | 98.7% | 5.0% | +93.7 |
| Counted, even-numbered cases (read during development) | 98.6% | 4.5% | +94.1 |
| Counted, odd-numbered cases (never opened) | 98.6% | 5.6% | +93.0 |
| Confirmed only | 77.2% | 4.0% | +73.3 |
| Counted, engine + Semgrep | 98.7% | 5.1% | +93.6 |

**Do not read this as real-world accuracy.**

* The engine was developed while measuring against this suite. The suite is generated
  from templates, so holding out the odd-numbered cases does **not** show how it
  behaves on code that is written differently. A bug in `from module import name`
  flows was invisible here and was found by a hand-written test.
* The weakest categories are false alarms in code injection (36% of safe cases),
  deserialization (14%) and path traversal (11%).
* On this repository's own `siorf/` (940 files, about 245,000 lines, about 25 seconds,
  one file unfinished, one not parsed) the engine's traced findings were checked by
  hand. One was a real defect (unescaped URL text in the legacy `/scans/{scan_id}`
  page, now fixed). After precision fixes, seven traced findings remain and all seven
  are false alarms: values looked up in a database or checked by a separate function
  are still treated as attacker-controlled. This is one code base, not a precision rate.
* Not modelled: Django/FastAPI behaviour beyond request sources and common sinks,
  stored (second-order) injection, dynamic dispatch, decorators that validate input,
  and most third-party libraries.

Next measurement needed: precision and recall on independent vulnerable and
well-maintained real projects that are not used while developing the rules.

## Java, JavaScript and Go data-flow engine (`siorf/sast/flow`)

Measured 2026-11-28 on the working tree on top of commit `6ea83ea`. A finding is
**confirmed** only when the whole source-to-sink path was understood; a path through
an unmodelled call, a possible check, or a sink recognised only by its name is
**needs review**. "Counted" is both.

### OWASP Benchmark (synthetic)

| Suite | Tools | View | TPR | FPR |
|---|---|---|---|---|
| Java | own engine only | Counted | 63.6% | 0.0% (0 of 1325 safe cases) |
| Java | own engine only | Confirmed | 48.4% | 0.0% |
| Java | engine + Semgrep | Counted | 97.2% | 7.1% |
| Java | engine + Semgrep | Confirmed | 51.0% | 7.1% (all 106 from Semgrep's path-traversal taint rule) |
| Python | engine + Semgrep | Counted | 98.7% | 5.1% |
| Python | engine + Semgrep | Confirmed | 62.6% | 0.6% (5 of 778) |

Even-numbered and held-out odd-numbered cases differ by at most a few points. The
Java engine scores 100% / 0% on the seven injection categories before the confirmed
rule is applied. **This is not real-world accuracy:** the suites are generated from
templates, and the engine was developed while measuring on them.

### Real projects, confirmed tier (hand-checked, one reviewer)

Pinned shallow clones, parsed only. These nine were first opened after the tier
rules were final.

| Project (commit) | Confirmed correct / reported | Needs review (not checked) |
|---|---|---|
| veracode/verademo `d2d1a34`, Java, vulnerable | 17 / 17 | 4 |
| appsecco/dvna `9ba473a`, JS, vulnerable | 3 / 3 | 1 |
| snyk-labs/nodejs-goof `add14ba`, JS, vulnerable | 0 / 0 | 2 |
| Contrast-Security-OSS/go-test-bench `9244570`, Go, vulnerable | 0 / 1 | 3 |
| stamparm/DSVW `9ca3c9a`, Python, vulnerable | 0 / 0 (all missed) | 0 |
| miguelgrinberg/microblog `a975ef6`, Python, maintained | 0 / 1 | 17 |
| gothinkster realworld apps: Spring `ee17e31`, Express `30b68e1`, Gin `de2be2a` | 0 / 0 | 0 |
| **Total** | **20 / 22 (91%)** | 27 |

The two wrong ones: a redirect built from the `Host` header, and a request to a fixed
host reported as server-side request forgery. Zero false positives is not achieved.

### Real projects, first holdout (all traced findings, before the confirmed rule)

Run with rules frozen before the projects were downloaded; hand-checked.

| Project (commit) | Correct / reported |
|---|---|
| WebGoat `4e98f1c` | 21 / 24 |
| java-sec-code `4711f4e` | 23 / 31 |
| spring-petclinic `3aae6cc` | 0 / 0 |
| NodeGoat `c5cb68a` | 5 / 5 |
| juice-shop `c9f9922` | 17 / 28 |
| express `43fca52` (examples folder; none in the library) | 1 / 8 |
| govwa `4058f79` | 1 / 1 |
| gin-gonic/examples `2661f00` | 0 / 0 |
| dvpwa `4a8f4a4`, flask `49943b5`, Vulnerable-Flask-App `b6a4f97` (Python) | 2 / 11 |

The Python false alarms (`jsonify`, auto-escaped templates), a hash digest and a
redirect to a fixed local path were fixed afterwards, so these projects are no longer
independent for those engines. Mostly intentionally vulnerable applications: precision
there is optimistic compared with maintained code.

### Not measured or not covered

* Recall on real projects. Known misses seen: DSVW and dvpwa (frameworks not
  modelled, e.g. aiohttp and the standard-library HTTP server).
* Needs-review precision on the fresh projects.
* Go and JavaScript have no benchmark score; only hand-written tests and the
  projects above.
* Parse errors: 41 of 676 files in juice-shop, 9 of 615 in this repository's frontend.
* Not modelled: most frameworks outside Servlet/Spring/JAX-RS, Express/Nest,
  net/http/Gin/Echo/Fiber; stored injection; templates (JSP, Thymeleaf, Vue).

## Java with counted API-misuse audit rules

Measured 2026-11-28 on the working tree on top of commit `6ea83ea`, engine + Semgrep,
same pinned suite and scoring. Semgrep audit rules where the call itself is the
weakness (MD5/SHA-1, broken ciphers, `java.util.Random`, cookie without `Secure`;
the list is in `siorf/sast/triage.py`) are now counted as needs review.

| View | Before (TPR / FPR) | After (TPR / FPR) |
|---|---|---|
| Confirmed only | 8.2 / 7.1 | 8.2 / 7.1 |
| Counted (confirmed + needs review) | 8.2 / 7.1 | 41.7 / 7.1 |
| All visible (+ advisory) | 87.1 / 42.1 | 87.1 / 42.1 |

* The rule classes were chosen after seeing which categories scored well here, so
  this is not independent evidence. Even and odd cases agree, which for template
  generated suites says little.
* On real code these rules also flag non-security uses (a checksum with SHA-1, a
  shuffle with `Random`). They stay needs review and do not move the risk score.
* The injection categories are unchanged: they need Java data-flow analysis.

## Proven (confirmed) findings only

Measured 2026-11-28, working tree on top of commit `8d9fdd3`, uncommitted changes.

* Semgrep's `httpservlet-path-traversal` trace is no longer confirmed (it produced all
  288 confirmed Semgrep entries on Java and the 106 false alarms). Java, engine +
  Semgrep: confirmed TPR 48.4%, FPR 0.0% (0 of 1325 safe cases); counted unchanged at
  97.2% / 7.1%. Zero on this suite is not zero on real code.
* Code Audit engine alone on the 20 holdout projects: 54 confirmed findings before
  fixing the JavaScript dead-code detector (browser-script globals and a comment were
  reported, line numbers were wrong), 17 after. Each of the 17 was checked by one
  reviewer with the same single-occurrence test the detector uses (plus the Python
  syntax tree): 16 dead-code items and 1 hardcoded private key. All 20 projects had
  now been seen, so this is no longer holdout evidence, and it says nothing about
  recall.

## Earlier measurement (Semgrep and CodeQL)

Measured 2026-11-27 with `scripts/benchmark_sast_owasp.py`, before and after two
general fixes the first measurement led to (below). No rule was added, edited or
selected for these suites.

## Result

The counted results (what the risk score and gates see) are still poor: Java TPR 8% /
FPR 7%, Python TPR 3% / FPR 1%. Semgrep audit-rule matches are now visible as a
separate advisory tier, which raises Java coverage to TPR 87% **with FPR 42%** (Python
26% / 24%, barely better than guessing). CodeQL called directly does much better on
Java when the project's dependencies can be resolved (TPR 91%, FPR 35%), poorly without
them, and modestly on Python (TPR 32%). The platform does not run CodeQL on Java unless
it is allowed to run the project's build.

## Before and after

TPR / FPR / Youden in percent, engine with Semgrep as shipped.

| Suite | View | Before | After |
|---|---|---|---|
| Java | Confirmed | 8.2 / 7.1 / +1.1 | 8.2 / 7.1 / +1.1 |
| Java | Counted (confirmed + needs review) | 8.2 / 7.1 / +1.1 | 8.2 / 7.1 / +1.1 |
| Java | All visible (counted + advisory) | 8.2 / 7.1 / +1.1 | 87.1 / 42.1 / +45.0 |
| Python | Confirmed | 0.0 / 0.0 / +0.0 | 0.5 / 0.0 / +0.5 |
| Python | Counted | 0.5 / 0.0 / +0.5 | 2.8 / 1.1 / +1.6 |
| Python | All visible | 0.5 / 0.0 / +0.5 | 26.0 / 24.3 / +1.8 |

Built-in rules only: Java stays at 0 / 0; Python counted goes from 0.0 / 0.0 to
2.0 / 1.0.

The two changes:

1. **Semgrep "audit" rules are kept, apart.** They used to be dropped. They are now
   returned as `advisory_findings` (tier `advisory`, own tab in the SAST view, with a
   count). They are not in `findings`, so counts, risk score, release gates and the
   code-audit verdict ignore them. Advisory entries: Java 1750, Python 342.
2. **Reachability no longer hides findings.** "not imported" is claimed only when the
   static import graph can be taken as complete (an entrypoint exists, no dynamic
   loading or unparsable source in that language) and nothing imports the file;
   otherwise the status is "unknown" and changes nothing. A "not imported" file only
   lowers a confirmed finding to needs review, labelled as demoted. `from package import
   module` and projects wrapped in a top folder are now resolved.

Hidden findings that remain are low or medium confidence pattern rules and duplicates.

## All runs, first measurement (before the changes)

TPR = vulnerable cases flagged, FPR = safe cases flagged, Youden = TPR - FPR (0 is no
better than guessing). "Overall" is the unweighted mean over categories.

| Suite | Run | TPR | FPR | Youden |
|---|---|---|---|---|
| Java (2740 cases) | Engine, built-in rules (any view) | 0.0% | 0.0% | +0.0 |
| Java | **Engine + Semgrep, as shipped** (all = shown = confirmed) | **8.2%** | **7.1%** | **+1.1** |
| Java | CodeQL CLI, build-mode none, no dependencies | 16.0% | 9.6% | +6.4 |
| Java | CodeQL CLI, build-mode none, dependencies resolved by Maven (see below) | 90.9% | 35.2% | +55.7 |
| Java | CodeQL CLI, database built with the project's own Maven build | 90.9% | 35.2% | +55.7 |
| Java | Diagnostic: Semgrep alone, same rule files | 87.1% | 42.1% | +45.0 |
| Python (1230 cases) | Engine, built-in rules, all findings | 13.5% | 9.5% | +4.0 |
| Python | Engine, built-in rules, shown | 0.0% | 0.0% | +0.0 |
| Python | Engine + Semgrep, all findings (including suppressed) | 13.7% | 9.7% | +4.1 |
| Python | **Engine + Semgrep, shown** | **0.5%** | **0.0%** | **+0.5** |
| Python | Engine + Semgrep, confirmed | 0.0% | 0.0% | +0.0 |
| Python | CodeQL CLI, build-mode none | 32.2% | 19.0% | +13.2 |
| Python | Diagnostic: Semgrep alone, same rule files | 26.0% | 24.3% | +1.8 |

The diagnostic rows are **not** what the product reports. CodeQL and "Semgrep alone"
rows are unaffected by the changes.

## CodeQL on Java without a project build

`--build-mode=none` depends heavily on knowing the dependency jars. In the networkless
container with no Maven, types such as the servlet API stay unresolved and most
categories score zero. With Maven and a pre-filled local repository on the path, the
same mode asked Maven for the dependency graph and scored exactly as the real build did.
That does not compile or run the project's code, but it does run Maven against the
project's `pom.xml`, and Maven can load extensions a project declares. Treat it as
running untrusted input: it needs an isolated sandbox.

## Why the counted results stay low

* Most Semgrep matches on these suites come from audit rules (Java: 1878 of 2174 raw
  results have `.audit.` in the id). They flag a risky API whether or not input reaches
  it: counting them would trade the low detection rate for 42% false alarms on safe Java
  cases. Keeping them advisory is deliberate.
* Built-in rules are line patterns with little Java coverage, and most of their matches
  are low or medium confidence, which are hidden by default.
## Per category after the changes

### Java, engine + Semgrep after the changes (percent)

| Category (CWE) | Confirmed | Counted (confirmed + needs review) | All visible (+ advisory) |
|---|---|---|---|
| cmdi (78) | 0 / 0 / 0 | 0 / 0 / 0 | 89 / 77 / +12 |
| crypto (327) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 0 / +100 |
| hash (328) | 0 / 0 / 0 | 0 / 0 / 0 | 69 / 0 / +69 |
| ldapi (90) | 0 / 0 / 0 | 0 / 0 / 0 | 96 / 88 / +9 |
| pathtraver (22) | 90 / 79 / +12 | 90 / 79 / +12 | 90 / 79 / +12 |
| securecookie (614) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 0 / +100 |
| sqli (89) | 0 / 0 / 0 | 0 / 0 / 0 | 86 / 62 / +24 |
| trustbound (501) | 0 / 0 / 0 | 0 / 0 / 0 | 52 / 42 / +10 |
| weakrand (330) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 0 / +100 |
| xpathi (643) | 0 / 0 / 0 | 0 / 0 / 0 | 93 / 65 / +28 |
| xss (79) | 0 / 0 / 0 | 0 / 0 / 0 | 82 / 52 / +30 |
| **overall** | **8 / 7 / +1** | **8 / 7 / +1** | **87 / 42 / +45** |

### Python, engine + Semgrep after the changes (percent)

| Category (CWE) | Confirmed | Counted (confirmed + needs review) | All visible (+ advisory) |
|---|---|---|---|
| cmdi (78) | 8 / 0 / +8 | 8 / 0 / +8 | 54 / 100 / -46 |
| codeinj (94) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| deserialization (502) | 0 / 0 / 0 | 28 / 14 / +14 | 100 / 33 / +67 |
| hash (328) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| ldapi (90) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| pathtraver (22) | 0 / 0 / 0 | 3 / 2 / +1 | 3 / 2 / +1 |
| redirect (601) | 0 / 0 / 0 | 0 / 0 / 0 | 8 / 5 / +3 |
| securecookie (614) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 100 / 0 |
| sqli (89) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| trustbound (501) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| weakrand (330) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| xpathi (643) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| xss (79) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| xxe (611) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 100 / 0 |
| **overall** | **1 / 0 / +1** | **3 / 1 / +2** | **26 / 24 / +2** |

## Per category, first measurement

Each cell is TPR / FPR / Youden.

### Java (percent)

| Category (CWE) | Engine + Semgrep (shipped) | CodeQL, no dependencies | CodeQL, with dependencies | Semgrep alone (diagnostic) |
|---|---|---|---|---|
| cmdi (78) | 0 / 0 / 0 | 22 / 26 / -4 | 100 / 51 / +49 | 89 / 77 / +12 |
| crypto (327) | 0 / 0 / 0 | 100 / 23 / +77 | 100 / 23 / +77 | 100 / 0 / +100 |
| hash (328) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 69 / 0 / +69 |
| ldapi (90) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 41 / +59 | 96 / 88 / +9 |
| pathtraver (22) | 90 / 79 / +12 | 0 / 0 / 0 | 100 / 49 / +51 | 90 / 79 / +12 |
| securecookie (614) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 0 / +100 | 100 / 0 / +100 |
| sqli (89) | 0 / 0 / 0 | 54 / 56 / -2 | 100 / 89 / +11 | 86 / 62 / +24 |
| trustbound (501) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 56 / +44 | 52 / 42 / +10 |
| weakrand (330) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 0 / +100 | 100 / 0 / +100 |
| xpathi (643) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 35 / +65 | 93 / 65 / +28 |
| xss (79) | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 43 / +57 | 82 / 52 / +30 |
| **overall** | **8 / 7 / +1** | **16 / 10 / +6** | **91 / 35 / +56** | **87 / 42 / +45** |

### Python (percent)

| Category (CWE) | Engine + Semgrep, all | Engine + Semgrep, shown | CodeQL | Semgrep alone (diagnostic) |
|---|---|---|---|---|
| cmdi (78) | 54 / 100 / -46 | 8 / 0 / +8 | 85 / 29 / +56 | 54 / 100 / -46 |
| codeinj (94) | 0 / 0 / 0 | 0 / 0 / 0 | 60 / 48 / +12 | 0 / 0 / 0 |
| deserialization (502) | 100 / 33 / +67 | 0 / 0 / 0 | 72 / 17 / +56 | 100 / 33 / +67 |
| hash (328) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| ldapi (90) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| pathtraver (22) | 3 / 2 / +1 | 0 / 0 / 0 | 69 / 63 / +6 | 3 / 2 / +1 |
| redirect (601) | 0 / 0 / 0 | 0 / 0 / 0 | 77 / 52 / +25 | 8 / 5 / +3 |
| securecookie (614) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 100 / 100 / 0 |
| sqli (89) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| trustbound (501) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| weakrand (330) | 35 / 0 / +35 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| xpathi (643) | 0 / 0 / 0 | 0 / 0 / 0 | 37 / 30 / +8 | 0 / 0 / 0 |
| xss (79) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 12 / -12 | 0 / 0 / 0 |
| xxe (611) | 0 / 0 / 0 | 0 / 0 / 0 | 50 / 15 / +35 | 100 / 100 / 0 |
| **overall** | **14 / 10 / +4** | **1 / 0 / +1** | **32 / 19 / +13** | **26 / 24 / +2** |

## Method

* Suites: [BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) commit
  `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17` (expected results 1.2) and
  [BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) commit
  `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` (expected results 0.1).
* A case counts as flagged when a finding in its file carries the expected CWE after the
  CWE translation of the official BenchmarkUtils readers (commit
  `a52d37eeb79e29524999955931fe001229c4e72e`).
* Platform code: working tree on top of commit `bc52a0b`, including other uncommitted
  work in `siorf/sast/engine.py` (CodeQL summary note and time budget) and
  `siorf/sast/codeql_adapter.py` (not used by these runs). "After" adds the two changes
  above. The second run fetched the same pinned suite commits.
* Tools: Semgrep 1.86.0; CodeQL CLI 2.27.4 with `codeql/java-queries` 1.12.0 and
  `codeql/python-queries` 1.9.0, suite `security-extended`; Python 3.11.18.
* Semgrep rules: the files the API image prefetches (`security-audit` 225,
  `owasp-top-ten` 559, `secrets` 52 rule entries), as the deployed
  `SIORF_SAST_SEMGREP_RULESET` selects. The registry changes over time, so another image
  build can give other numbers. The code default (`p/...` registry names) needs network
  access and was not measured.
* Engine limits were raised so nothing was truncated; LLM enrichment and AI review,
  which run in the API after the engine, were not part of the run.

## Caveats

* Both suites are synthetic, small servlet / Flask cases generated from templates. They
  say nothing about other languages or about precision on real code bases.
* This is not an official OWASP scorecard: the scoring is re-implemented in the script.
* CWE matching is strict and follows the first CWE of a rule. For example CodeQL's weak
  hashing query is tagged CWE-327 first, so the `hash` category (CWE-328) scores zero
  even where the query fires.
* CodeQL was called directly. The platform's adapter was being changed at the time and
  was not measured; in that working copy it analyses Java only when builds are allowed
  (`SIORF_SAST_CODEQL_ALLOW_BUILD`). These numbers are not a product feature.
* For Python the platform's deep scan also runs CodeQL through the engine. That
  combination was not measured, so the Python "shown" figures are for built-in rules
  plus Semgrep only.
* One run per configuration.

## Reproduce

PowerShell, from the repository root. Only the first two steps use the network. A CodeQL
Java run takes about 25 minutes when its database sits on a Windows bind mount (8 CPUs,
16 GB), and a few minutes on the container's own file system.

```powershell
docker volume create sastbench; docker volume create sastbench-m2
docker run --rm -v sastbench:/bench --entrypoint sh bughuinter-api:latest -c "cd /bench && for r in BenchmarkJava BenchmarkPython; do git clone -q https://github.com/OWASP-Benchmark/`$r.git; done && git -C BenchmarkJava checkout -q 10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17 && git -C BenchmarkPython checkout -q f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
# Maven and dependencies, only for the two CodeQL Java runs that need them
docker run --rm -v sastbench:/bench:ro -v sastbench-m2:/m2 maven:3.9-eclipse-temurin-21 sh -c "cp -r /usr/share/maven /m2/maven && cp -r /bench/BenchmarkJava /tmp/b && cd /tmp/b && mvn -B -Dmaven.repo.local=/m2/repo dependency:go-offline dependency:tree compile"

$run = @("run", "--rm", "--network", "none", "-v", "sastbench:/bench:ro", "-v", "${PWD}\siorf:/snap/siorf:ro",
  "-v", "${PWD}\scripts:/snap/scripts:ro", "-v", "${PWD}\benchmark-out:/out", "-e", "PYTHONPATH=/snap",
  "-e", "PYTHONDONTWRITEBYTECODE=1", "-w", "/tmp")
$py = "/snap/scripts/benchmark_sast_owasp.py"
docker @run --entrypoint python bughuinter-api:latest $py --benchmark /bench/BenchmarkJava --language java --engines native,semgrep,semgrep-raw,codeql --out /out
docker @run --entrypoint python bughuinter-api:latest $py --benchmark /bench/BenchmarkPython --language python --engines native,semgrep,semgrep-raw,codeql --out /out
# CodeQL with the project's own build (trusted public code only)
docker @run -v sastbench-m2:/m2 --tmpfs /work:rw,exec,size=3g --entrypoint sh bughuinter-api:latest -c "cp -r /bench/BenchmarkJava /work/b && python $py --benchmark /work/b --language java --engines codeql --codeql-build-command '/m2/maven/bin/mvn -o -B -q -Dmaven.repo.local=/m2/repo clean compile' --out /out"
```

For CodeQL build-mode none **with** dependencies, run the CodeQL Java engine with Maven
available:

```powershell
docker @run -v sastbench-m2:/m2 --tmpfs /work:rw,exec,size=3g --entrypoint sh bughuinter-api:latest -c "mkdir -p /root/.m2 && echo '<settings><localRepository>/m2/repo</localRepository></settings>' > /root/.m2/settings.xml && export PATH=`$PATH:/m2/maven/bin && cp -r /bench/BenchmarkJava /work/b && python $py --benchmark /work/b --language java --engines codeql --out /out/deps"
```

Each run writes `*-scores.json`, `*-scores.md` and the raw findings or SARIF to `/out`.
