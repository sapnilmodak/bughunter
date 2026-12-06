# Intelligence verification

| Check | Result |
| --- | --- |
| Live CISA KEV synchronization with an isolated normalized store | PASS. Imported 1,796 advisories and read the KEV page back from disk. |
| Public pagination, canonical IDs and custom provenance filtering | PASS. Covered by the focused backend suite. |
| Failed synchronization and last successful snapshot | PASS. Covered by the focused backend suite. |
| API authorization and bounds | PASS. The isolated FastAPI test rejects a missing permission and oversized pages, then browses and looks up a CVE using the same snapshot. |
| Focused advisory and outbound HTTP security tests | PASS. 34 tests, including rejection of a custom URL absent from deployment configuration. |
| Intelligence regression suite | 103 passed, one skipped, and one mobile adapter fixture failed during a positional insert. The failing test passed on targeted rerun with the current workspace fixture, which names the columns explicitly. |
| Frontend type checking and production build | PASS. `npm.cmd run type-check` and `npm.cmd run build`. Next.js used its WebAssembly fallback because Windows blocked the native compiler. |
| Running Compose frontend | The existing deployment returned HTTP 200 for the three operations routes on port 3000. Port 3002 refused a connection. |
| Database migration | The running Compose database reported revision 053 at its container's head. This change introduces no migration. |
| Browser fixture-to-Sigma workflow | PASS in Microsoft Edge. Two fixtures were generated through Payloads, attached to a new Sigma rule in Purple Team, validated, and tested. The browser verified the recorded result against real API routes on disposable SQLite and Evidence Vault storage. Test identity and workspace discovery were supplied by the harness. |
| Telemetry correlation, verified coverage, and report export | PASS on isolated synthetic telemetry. The service test exercised gap creation, remediation, retest, evidence integrity, and PDF/CSV/JSON export. The Edge test generated and downloaded a technical report and verified its content hash indicator, observed telemetry status, validated technique, and evidence reference. Production sensor ingestion was not tested. |
| Fixture generation and CVE observations | PASS. The combined 20-test suite verifies unauthorized and cross-workspace rejection, rejection of arbitrary fixture fields, exact CVE joins, persisted bytes, SHA-256 and custody entries. |
| Public reference projection and fixture re-verification | PASS. The combined 21-test suite covers exact CVE matching, permission checks, selected metadata fields, stored evidence re-verification and cross-workspace denial. |
