# Unified intelligence integration audit

| Surface | Verified repository wiring | Gap |
| --- | --- | --- |
| Red Team Operations | `/redteam-ops` renders the advisory lookup and existing operations app | Lookup requires a known ID |
| Purple Team Operations | `/purple-ops` renders the same lookup and its own operations app | Advisory browsing and detection correlation are missing |
| Agent Operations | `/agent-fleet` renders the same lookup above the fleet app | Advisory context is independent of device compatibility |
| Exploit-DB and Payloads | Existing search, sync and payload inventory routers | Separate from the normalized advisory store |
| CVE Templates | Existing template route and generator consuming CVE package data | Template results and operations views are independent |
| Binary Analysis | Existing results router and binary detail routes | Static results have no shared artifact registry |
| Validation and Evidence | Existing validation and evidence routers | No feed-backed evidence or validation relationship |
| Attack Graph | Existing dashboard route and separate intelligence graph API | No public-feed relationship wiring |
| Shared data | File-backed normalized feed, plus a separate tenant-scoped Intelligence Core | No shared public feed list with a consistent freshness indicator |

This audit describes source wiring. It does not certify runtime availability.

## Delivery status

**PARTIAL.** Added a read-only public advisory feed, shared by Red Team, Purple Team and Agent Fleet through the existing CVE component. The implementation reuses the file-backed normalized store. API paging, freshness timestamps, KEV filtering, access checks and last-good-snapshot recovery are covered in the [API reference](INTELLIGENCE_FEED_API.md) and [verification results](INTELLIGENCE_E2E_TEST_RESULTS.md).

Red Team and Purple Team now show existing workspace findings linked by exact CVE reference. The Payloads Library can generate fixed synthetic JSON fixtures and save them as hash-verified workspace evidence with custody history.

Advisory panels now show public Exploit-DB reference metadata joined by exact CVE ID. The fixture generator can recheck stored evidence integrity from its result panel.

The generation studio supports nine templates, including positive and negative detection fixtures. It accepts ATT&CK, CVE, platform and architecture metadata and stores the exact JSON or JSON Lines download in Evidence Vault.

The Payloads Library also lists active, newly classified generated fixtures through an evidence-backed paginated inventory. It uses existing workspace and campaign access checks.

Agent Fleet now displays recorded CVE findings for the registered asset after applying fleet visibility and intelligence read permissions. The association uses the registered asset ID and workspace.

The Binary Analysis overview can publish a completed analysis's format, architecture, file size, and recorded source digest to Evidence Vault. Publication requires ownership or administrator access plus workspace evidence write access. The endpoint reads stored metadata and does not start an analysis job.

Advisory panels support manual candidate checks against NVD CPE product identifiers and dotted numeric versions. Automated matching against stored asset observations and full configuration applicability remain open.

Detection Engineering can record or remove an explicit CVE association on a rule. Red Team and Purple Team display the current associations with both mapped and current rule versions.

Purple Team can attach positive and negative generated fixtures to Sigma rules and run the existing test engine. The API acceptance test exercises generation, evidence verification, case attachment, syntax validation, and recorded match results.

A Playwright acceptance test now covers that flow with the real fixture, evidence, and detection APIs behind an isolated test harness. Concurrent first-load requests can seed the relationship registry and default risk policy without duplicate insert failures.

The harness also seeds a separate approved validation with synthetic telemetry through the existing ingestion service. Browser acceptance generates and downloads a technical report and checks its verified coverage entry and evidence references. The service-level workflow additionally covers gap handling, remediation, retest, and report exports. Live sensor verification remains open.

Read-only compatibility for two built-in local diagnostics is available from Agent Fleet. General compatibility across approved validation modules remains open, along with live Exploit-DB synchronization verification, product and affected-version correlation, broader artifact inventory, static-analysis registry, detection mappings, event distribution, graph links, AI integration, and the validation-to-report workflow.
