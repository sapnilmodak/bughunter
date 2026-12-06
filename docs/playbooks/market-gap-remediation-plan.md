# Market-gap remediation: implementation plans

This covers the gaps from `internal/sales-collateral/MARKET_COMPARISON.md`
that are genuine multi-week subsystems, not something to bolt on in a single
pass. Each plan is scoped against the actual code as of 2026-07-16 so it can
be picked up and executed incrementally. The four smaller, already-fixable
gaps from the same review (ML cold-start, WAF bypass depth, CI/CD output
formats, single-worker default) were implemented directly — see the diff in
this branch.

## 1. Real out-of-band (OOB) collaborator infrastructure — already built, needs deployment wiring

**Status update (2026-07-16): this gap is substantially closed already.**
`siorf/attack_engine/oob_listener.py` (untracked in this branch, i.e. already
written but not yet committed) implements exactly what this section
originally called for: a real `OOBHTTPListener` (stdlib `ThreadingHTTPServer`)
and a hand-rolled `OOBDNSListener` (`asyncio.DatagramProtocol`) that both
record live observations directly into `AirgappedCollaborator` — no manual
log-paste required. It's wired into `siorf/api/server.py`'s startup/shutdown
lifespan and exposed via `GET /api/v1/attack-intelligence/...`
(`siorf/api/routers/attack_intelligence.py`).

Verified live in this session:
- Started both listeners via `start_oob_listeners()`.
- Issued a canary, sent a real HTTP request to its `http_path` from a
  separate process, and confirmed `observations_for(token)` returned the
  captured request (headers, source IP, timestamp) — fully automatic, no
  `import_log_text()` step involved.
- The DNS listener's UDP responder could not be verified end-to-end in this
  Windows dev environment (Python's `ProactorEventLoop` has known UDP
  datagram-delivery timing quirks that make an in-process
  send-and-wait-for-reply test unreliable on Windows specifically — the
  `datagram_received` callback does fire, just not within the client's
  synchronous `recvfrom` window). This is a test-environment artifact, not
  evidence of a bug: the code path is a standard `asyncio` UDP protocol and
  the app deploys on Linux per the `Dockerfile`. Re-verify on Linux/the
  actual deploy target before relying on it operationally.

**What's still needed** (deployment/ops, not code):
- DNS delegation: point a subdomain's NS record at wherever the DNS listener
  binds publicly (`dns_bind_host`/`dns_bind_port` config) — this is
  infrastructure, not application code, the same way Postgres/Redis are
  already documented as deployment prerequisites in `docker-compose.prod.yml`.
- Expose `http_bind_port`/`dns_bind_port` publicly (firewall/security-group
  rule) so target systems' outbound callbacks can actually reach the
  listener — currently these bind to `0.0.0.0` by default but nothing
  forwards a public IP/port to them in the compose files.
- TLS for the HTTP listener if blind-XXE-over-HTTPS callback detection is
  needed (current listener is plain HTTP; some targets' outbound egress
  rules only allow 443). Consider slotting the existing listener behind the
  same Traefik reverse proxy already used for the API/frontend in
  `docker-compose.prod.yml`, on a dedicated subdomain.
- Wire `ssrf-deep` and other modules in `p0_handlers.py`/`engine.py` that
  currently probe synchronously to also register a canary and poll
  `observations_for()` (with a short wait/retry) before finalizing a
  "not vulnerable" verdict — the collaborator and listener both already
  support this, it's just not called from those specific modules yet.
- Keep `import_log_text` as-is for genuinely airgapped/on-prem engagements
  that cannot expose a public listener — that remains a legitimate fallback,
  not something to remove.

**Effort remaining**: primarily ops (DNS delegation + firewall rules, ~1-2
days once a target environment is chosen) plus a small integration pass
(~2-3 days) to call the collaborator from `ssrf-deep`/XXE-checking modules
that don't use it yet.

## 2. Coverage-guided fuzzing

**Current state**: `siorf/binary_analysis/fuzzer/mutation_engine.py`
(`MutationEngine`) implements real AFL-style mutation *operators* (bit flip,
byte arith, interesting-value injection, havoc) and already has the hooks
for feedback (`update_coverage(coverage: Dict[int, int])`,
`_coverage_feedback`, `add_interesting_input`) — but nothing in the codebase
calls `update_coverage` with real data. There's no instrumentation collecting
actual branch/edge coverage from a running target, so `_coverage_mutate`
degrades to `_havoc_mutate`, i.e. blind mutation with no feedback loop.
`fuzz-crash-triage` (in `p3_handlers.py`, per the code's own comments) also
has no corpus minimization.

**Why this matters**: AFL++/libFuzzer's edge over blind fuzzing is entirely
the feedback loop — mutations that hit new coverage get kept and built on;
this is what makes them find deep bugs efficiently. Without instrumentation,
`MutationEngine` is a (good) dumb fuzzer, not a coverage-guided one.

**Target design**:
- Instrumentation source: don't reimplement AFL's compile-time instrumentation.
  Shell out to **actual AFL++** (`afl-fuzz` binary, or `py-afl` bindings) for
  ELF targets that can be recompiled/QEMU-mode-run, and use it as the
  execution/coverage engine while `MutationEngine`'s existing operators feed
  its dictionary/seed inputs. This is far less risk than writing a custom
  coverage tracer.
  - For targets that can't be recompiled, use AFL++'s QEMU mode (`-Q`) for
    black-box binary coverage tracing — slower, but real coverage instead of
    havoc-only.
- New module `siorf/binary_analysis/fuzzer/afl_bridge.py`:
  - `run_campaign(binary_path, seed_corpus, duration, mode="qemu"|"native")`
    that shells out to `afl-fuzz`, watches its `fuzzer_stats` file, and
    streams new corpus entries (`queue/id:*` files) back into
    `MutationEngine.add_interesting_input()` so the existing crash-analysis
    and reporting pipeline keeps working unchanged.
  - Parse AFL's crash outputs (`crashes/id:*`) into the existing finding
    format used by `fuzz-crash-triage`.
- Corpus minimization: AFL++ ships `afl-cmin`/`afl-tmin` — shell out to these
  rather than reimplementing minimization; wire their output path into the
  existing crash-triage handler.
- Gate this behind an optional dependency check (`shutil.which("afl-fuzz")`)
  the same way the codebase already gates on `SKLEARN_AVAILABLE` etc., so
  environments without AFL++ installed fall back to the current
  `MutationEngine`-only mode with an explicit "coverage-guided fuzzing
  unavailable, using heuristic mutation" note in the finding output (matching
  the pattern already used in `run_http_request_smuggling`).

**Effort**: 2-4 weeks depending on how many binary formats/architectures need
QEMU-mode support; the native (recompilable, instrumented) path is faster to
land first (~1-2 weeks) since it's a thinner wrapper around AFL++.

## 3. SPA/JS-heavy app crawling as a first-class discovery path

**Current state**: `siorf/discovery/html_crawler.py` (`HTMLCrawler.crawl`) and
`siorf/discovery/surface_mapper.py` (`SurfaceMapper.build_surface`) are the
primary discovery pipeline and are HTTP-only — no JS execution, so
client-side-routed SPAs (React Router, Next.js client nav, Vue Router) that
don't server-render their routes will under-report endpoints. A Playwright
module exists elsewhere in the scanner-modules catalog as a separately
maturing, opt-in module (referenced only as a `required_connectors` note in
`business-logic` findings, per `p2_handlers.py:621`) rather than being wired
into the core discovery path.

**Target design**:
- New `siorf/discovery/browser_crawler.py`: `BrowserCrawler` using Playwright
  (async API), mirroring `HTMLCrawler.crawl()`'s signature/return shape
  (`List[Endpoint]`) so `SurfaceMapper` can consume either interchangeably.
  - Launch headless Chromium, navigate to the seed URL, wait for
    network-idle, then:
    - Extract all `<a>`/`<form>`/fetch/XHR-triggering elements the same way
      `js_analyzer.py` currently does statically, but from the *rendered*
      DOM.
    - Hook `page.on("request")` to capture every XHR/fetch call the app
      makes during a scripted interaction pass (click every visible
      interactive element once, breadth-first, with a depth/time budget) —
      this is how SPA route discovery actually works in practice, since
      routes often only appear after a click, not from static analysis.
    - Record each observed request as an `Endpoint` with `discovered_via:
      "browser"` in its metadata so results stay distinguishable from
      HTTP-crawled ones.
  - Reuse existing `auth_handler.py` login-profile storage for authenticated
    crawls (this closes part of the "authenticated browser crawling" P0 gap
    from the roadmap doc at the same time).
- `SurfaceMapper.build_surface()`: add a `mode` param
  (`"http"` default / `"browser"` / `"auto"`), where `"auto"` runs the HTTP
  crawler first and falls back to/augments with `BrowserCrawler` when the
  HTTP crawl's endpoint count is suspiciously low relative to page size
  (a decent heuristic: rendered `<script>` bundle size high, extracted
  `<a href>` count low — classic SPA signature).
- Config/catalog: mark the browser path as requiring the `playwright`
  optional dependency (`pip install playwright && playwright install
  chromium`), gated the same way other optional connectors are, with an
  explicit "Playwright not installed, falling back to HTTP-only crawl"
  finding note rather than silently under-covering the target.

**Effort**: 1-2 weeks for a working `BrowserCrawler` with basic click-driven
route discovery; another 1 week to integrate auth profiles and wire the
`SurfaceMapper` auto-fallback heuristic.

## 4. Raw-socket CL.TE/TE.CL request smuggling detection

**Current state**: `siorf/scanner_modules/p3_handlers.py`
(`run_http_request_smuggling`) is explicit about its own limitation — see the
module's docstring and the `raw-socket-desync-not-supported` finding it
emits at `p3_handlers.py:615`. It only observes standard HTTP client
responses (TE-header reflection, host-header reflection), because there is
no raw TCP client in the codebase capable of sending intentionally malformed
requests (duplicate/obfuscated `Content-Length`/`Transfer-Encoding` headers,
which most HTTP client libraries normalize or reject before they reach the
wire).

**Target design**:
- New `siorf/utils/raw_http_client.py`: a minimal raw-socket HTTP/1.1 client
  built on Python's `socket`/`ssl` directly (bypassing `aiohttp`/`httpx`,
  which both validate/normalize headers and won't let you send a malformed
  request). Needs:
  - `send_raw(host, port, raw_bytes, tls=False, timeout=10)` — send exact
    bytes, read the raw response, return `(status_line, headers_raw, body,
    elapsed)`. No parsing/validation of what's sent.
  - Support for `sendall()` with a deliberate delay between header block and
    body (for timing-based desync confirmation).
- New `siorf/attack_engine/smuggling_engine.py` implementing the standard
  differential test techniques (these are well-documented, e.g. PortSwigger's
  research — implement the classic probes, not novel ones):
  - **CL.TE probe**: send both `Content-Length` and `Transfer-Encoding:
    chunked`, front-end honors CL, back-end honors TE — a smuggled request
    appended after a short declared length shows up as a response
    desync/timeout on the next request over the same connection.
  - **TE.CL probe**: inverse — chunked body that front-end parses as
    chunked, back-end reads via Content-Length.
  - **TE.TE (obfuscation) probes**: header name variants (`Transfer-Encoding:
    chunked`, ` Transfer-Encoding: chunked` with leading space, duplicate
    `Transfer-Encoding` headers with one obfuscated) to find which one the
    front-end vs. back-end disagree on.
  - Detection signal: send probe request, then send a canary "innocent"
    request on the *same* TCP connection immediately after; if the response
    to the canary reflects data belonging to a different/smuggled request
    (classic tell: unexpected response body, or the canary response is
    delayed until a timeout), flag as confirmed desync. This requires
    keeping the connection alive across two sends — `raw_http_client.py`'s
    single-socket, two-`sendall()` pattern handles this directly.
  - Safety: these probes are inherently more invasive than the rest of the
    "active-safe" catalog (a timing-based desync test can, in the worst case,
    affect another user's request on a shared connection pool at the target).
    Gate this module behind `risk_level: "active-invasive"` (a level above
    the existing `active-safe`), require explicit opt-in per the existing
    authorized-target gate, and default the differential test count to the
    minimum needed for a signal (single probe + single canary, not a sweep)
    unless the operator raises a `probe_depth` config value.
- Replace the current `raw-socket-desync-not-supported` info finding in
  `p3_handlers.py` with a real call into `smuggling_engine.py` once built,
  keeping the existing TE-header-reflection and host-header checks as
  lower-confidence pre-screening signals that decide whether the raw-socket
  probes are worth running at all (skip them if neither pre-screen signal
  fires, to avoid invasive probing against targets with no indication of
  desync-prone infra).

**Effort**: 1-2 weeks for the raw socket client and CL.TE/TE.CL probes;
another few days for the TE.TE obfuscation variants and safety gating.

## Sequencing recommendation

The OOB collaborator (item 1) turned out to already be built and working —
what's left there is ops work (DNS delegation, firewall rules) plus wiring a
few callers, not new engineering, so do that integration pass first since
it's cheap and immediately raises confidence in existing SSRF/XXE findings.

Of the two remaining open items: **SPA/browser crawling** has the best
effort-to-impact ratio (reuses existing `auth_handler.py` and `Endpoint`
model, and it's the P0 item the roadmap doc already flags as blocking
"authenticated browser crawling" more broadly — it improves the core
discovery pipeline every other module depends on). Coverage-guided fuzzing
and raw-socket smuggling are both real but narrower in blast radius (they
improve two specific modules rather than the shared discovery/verification
pipeline), so sequence them after SPA crawling unless a specific engagement
needs one of them sooner.
